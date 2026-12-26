//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The daemon on the stack, run as a process: its version and refusals, a
// registry with no records, JSON logs, the 0.4 migrate command, a cluster of
// one that publishes the address against loopback services until its run
// ends, with key custody, Dagda's store opened beside it, the DNS listeners
// only where dns.listen names them, a store that refuses writes for a while,
// and a key-set signature due or run out, logged and counted only where DNS is
// served.

#include <arpa/inet.h>
#include <dannan/identity/signing.h>
#include <gtest/gtest.h>
#include <lugh/client/testing.h>
#include <netinet/in.h>
#include <spawn.h>
#ifdef __linux__
#include <poll.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <boost/asio/connect.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/write.hpp>
#include <boost/beast/core/flat_buffer.hpp>
#include <boost/beast/http.hpp>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iomanip>
#include <mutex>
#include <optional>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

#include "dannan/json/json.h"
#include "fixtures/custody_v1.h"
#include "fixtures/http_server.h"
#include "fixtures/support.h"
#include "fixtures/tls_server.h"
#include "manannan/version.h"

extern char** environ;

namespace {
namespace json = dannan::json;
using manannan::test::contains;
using manannan::test::HttpRequest;
using manannan::test::HttpResponse;
using manannan::test::HttpServer;
using manannan::test::ScopedEnvironment;
using manannan::test::work_directory;
using manannan::test::write_file;

// Called with the daemon's pid and everything it has written so far, after
// each read of its output.
using Watch = std::function<void(pid_t, const std::string&)>;

// A watch that sends the daemon a signal once its output first shows the marker.
Watch signal_on(std::string marker, int signal) {
  return [marker = std::move(marker), signal, sent = false](pid_t child, const std::string& output) mutable {
    if (!sent && contains(output, marker)) {
      ::kill(child, signal);
      sent = true;
    }
  };
}

// What is done with a running daemon, in order: each act once the output so far shows its sign.
struct Act {
  std::function<bool(const std::string&)> sign;
  std::function<void(pid_t)> act;
};
Watch in_turn(std::vector<Act> acts) {
  return [acts = std::move(acts), next = std::size_t{0}](pid_t child, const std::string& output) mutable {
    while (next < acts.size() && acts[next].sign(output)) acts[next++].act(child);
  };
}

// Runs the built daemon with the given arguments; returns its exit status and
// everything it wrote to standard output and standard error.
// `daemon`: the binary, the daemon itself unless a test names its stand-in.
std::pair<int, std::string> run_daemon(const std::vector<std::string>& arguments, const Watch& watch = {}, const std::string& input = {},
                                       const char* daemon = MANANNAN_TEST_DAEMON) {
  int pipe_ends[2];
  if (::pipe(pipe_ends) != 0) return {-1, {}};
  // Standard input: `input`, then its end.
  int input_ends[2];
  if (::pipe(input_ends) != 0) return {-1, {}};
  if (!input.empty() && ::write(input_ends[1], input.data(), input.size()) != static_cast<ssize_t>(input.size())) return {-1, {}};
  ::close(input_ends[1]);
  std::vector<std::string> storage{daemon};
  storage.insert(storage.end(), arguments.begin(), arguments.end());
  std::vector<char*> argv;
  for (auto& argument : storage) argv.push_back(argument.data());
  argv.push_back(nullptr);
#ifdef __linux__
  // Forked so the daemon dies with the test process, however that ends
  // (Decision 117's test daemons). PR_SET_PDEATHSIG fires when the THREAD that
  // forked exits, not the process: the tests fork from their own thread. The
  // child makes only async-signal-safe calls.
  const pid_t parent = ::getpid();
  const pid_t child = ::fork();
  if (child == 0) {
    ::prctl(PR_SET_PDEATHSIG, SIGKILL);
    if (::getppid() != parent) ::_exit(127);  // the parent died before the prctl
    ::dup2(input_ends[0], STDIN_FILENO);
    ::dup2(pipe_ends[1], STDOUT_FILENO);
    ::dup2(pipe_ends[1], STDERR_FILENO);
    ::close(pipe_ends[0]);
    ::execve(daemon, argv.data(), environ);
    ::_exit(127);
  }
  const int spawned = child > 0 ? 0 : errno;
#else
  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  posix_spawn_file_actions_adddup2(&actions, input_ends[0], STDIN_FILENO);
  posix_spawn_file_actions_adddup2(&actions, pipe_ends[1], STDOUT_FILENO);
  posix_spawn_file_actions_adddup2(&actions, pipe_ends[1], STDERR_FILENO);
  posix_spawn_file_actions_addclose(&actions, pipe_ends[0]);
  pid_t child = 0;
  const auto spawned = posix_spawn(&child, daemon, &actions, nullptr, argv.data(), environ);
  posix_spawn_file_actions_destroy(&actions);
#endif
  ::close(pipe_ends[1]);
  ::close(input_ends[0]);
  std::string output;
  char buffer[1024];
  for (ssize_t received; (received = ::read(pipe_ends[0], buffer, sizeof(buffer))) > 0;) {
    output.append(buffer, static_cast<std::size_t>(received));
    if (watch && spawned == 0) watch(child, output);
  }
  ::close(pipe_ends[0]);
  if (spawned != 0) return {-1, output};
  int status = 0;
  ::waitpid(child, &status, 0);
  return {WIFEXITED(status) ? WEXITSTATUS(status) : -1, output};
}

// A clean environment for the daemon's own settings.
struct Quiet {
  ScopedEnvironment level{"MANANNAN_LOG_LEVEL", std::nullopt};
  ScopedEnvironment format{"MANANNAN_LOG_FORMAT", std::nullopt};
  ScopedEnvironment config{"MANANNAN_CONFIG", std::nullopt};
};

std::filesystem::path configuration(const std::string& name, const std::string& body) { return write_file(work_directory(name) / "config.yaml", body); }

// Loopback stand-ins for checkip and Route 53: the address 192.0.2.1, and a zone that takes every change.
struct Services {
  HttpServer check_ip{[](const HttpRequest&) { return HttpResponse{200, "192.0.2.1\n"}; }};
  HttpServer route53{[](const HttpRequest& request) {
    return HttpResponse{200, request.method == "POST" ? "<ChangeResourceRecordSetsResponse/>" : "<ListResourceRecordSetsResponse/>"};
  }};

  // A configuration publishing to them, `records` as aws_route53's list, every hour.
  std::string config(const std::string& records = "[{name: a.example.com, hosted_zone_id: Z1}]") const {
    return "manannan:\n  cadence: 1h\n  source: amazon_check_ip\n  registries: [aws_route53]\nsource:\n  amazon_check_ip:\n    endpoint: " + check_ip.url() +
           "\nregistry:\n  aws_route53:\n    endpoint: " + route53.url() +
           "\n    credentials: {access_key_id: AKID, secret_access_key: secret}\n    records: " + records + "\n";
  }
};

// A daemon a test starts dies with the test process: a run killed part way
// (a timeout, a signal) leaves none behind to write into the next run's
// directories. And each run's directories are its own.
TEST(Daemon, DiesWithTheTestThatStartedIt) {
#ifndef __linux__
  GTEST_SKIP() << "the death signal (PR_SET_PDEATHSIG) is Linux's alone: elsewhere a daemon is not tied to the test that started it";
#else
  Quiet quiet;
  const auto config =
      configuration("daemon-orphan",
                    "manannan:\n  cadence: 1h\n  source: amazon_check_ip\n  registries: [aws_route53]\nsource:\n  amazon_check_ip:\n"
                    "    endpoint: http://127.0.0.1:1/\nregistry:\n  aws_route53:\n    endpoint: http://127.0.0.1:1/\n"
                    "    credentials: {access_key_id: AKID, secret_access_key: secret}\n    records: [{name: a.example.com, hosted_zone_id: Z1}]\n");
  EXPECT_EQ(config.parent_path().parent_path().filename().string(), "run-" + std::to_string(::getpid()));
  const std::vector<std::string> arguments{"--config", config.string(), "--cluster-state", (config.parent_path() / "state").string(), "--node-seconds", "600"};
  int told[2];
  ASSERT_EQ(::pipe(told), 0);
  // A runner, as a test process is: it starts the daemon, says its pid, and is killed.
  const pid_t runner = ::fork();
  ASSERT_GE(runner, 0);
  if (runner == 0) {
    ::close(told[0]);
    run_daemon(arguments, [&, sent = false](pid_t child, const std::string&) mutable {
      if (!sent && ::write(told[1], &child, sizeof child) == sizeof child) sent = true;
    });
    ::_exit(0);
  }
  ::close(told[1]);
  // Bounded: the runner says the daemon's pid within thirty seconds, or the test fails.
  pid_t daemon = 0;
  pollfd said{told[0], POLLIN, 0};
  const bool heard = ::poll(&said, 1, 30000) == 1 && ::read(told[0], &daemon, sizeof daemon) == static_cast<ssize_t>(sizeof daemon);
  ::close(told[0]);
  // Held before the runner dies, so its end is seen however soon it comes.
  const int handle = heard ? static_cast<int>(::syscall(SYS_pidfd_open, daemon, 0)) : -1;
  ::kill(runner, SIGKILL);
  ::waitpid(runner, nullptr, 0);
  ASSERT_TRUE(heard) << "the runner never said the daemon's pid";
  ASSERT_GE(handle, 0) << "the daemon " << daemon << " cannot be watched: " << std::strerror(errno);
  // Gone within ten seconds of its runner, or it was left behind.
  pollfd ended{handle, POLLIN, 0};
  const bool gone = ::poll(&ended, 1, 10000) == 1;
  ::close(handle);
  EXPECT_TRUE(gone) << "the daemon " << daemon << " outlived the test that started it";
  if (!gone) ::kill(daemon, SIGKILL);
#endif
}

TEST(Daemon, ReportsItsVersion) {
  Quiet quiet;
  const auto [status, output] = run_daemon({"--version"});
  EXPECT_EQ(status, 0);
  EXPECT_TRUE(contains(output, std::string("manannan ") + manannan::version + " (dannan ")) << output;
}

TEST(Daemon, RefusesWhatItCannotUse) {
  Quiet quiet;
  auto [status, output] = run_daemon({"stray"});
  EXPECT_EQ(status, 2);
  EXPECT_TRUE(contains(output, "unknown command stray")) << output;
  std::tie(status, output) = run_daemon({"--no-such-setting", "1"});
  EXPECT_EQ(status, 2) << output;
  std::tie(status, output) = run_daemon({"--config", (work_directory("daemon-absent") / "absent.yaml").string()});
  EXPECT_EQ(status, 2) << output;
}

TEST(Daemon, RefusesARegistryWithNoRecords) {
  Quiet quiet;
  const Services services;
  const auto config = configuration("daemon-no-records", services.config("[]"));
  const auto [status, output] = run_daemon({"--config", config.string(), "--cluster-state", (config.parent_path() / "state").string()});
  EXPECT_EQ(status, 1);
  EXPECT_TRUE(contains(output, "'records' must list at least one record")) << output;
  // The source and registry blocks are read, not warned of as unknown.
  EXPECT_FALSE(contains(output, "unknown key")) << output;
  // No custody given: the node runs without its store, and says how to make one.
  EXPECT_TRUE(contains(output, "no key custody: the store is not opened")) << output;
}

TEST(Daemon, LogsAsJsonWhenAsked) {
  Quiet quiet;
  ScopedEnvironment format("MANANNAN_LOG_FORMAT", "json");
  const Services services;
  const auto config = configuration("daemon-json", services.config("[]"));
  const auto [status, output] = run_daemon({"--config", config.string(), "--cluster-state", (config.parent_path() / "state").string()});
  EXPECT_EQ(status, 1);
  EXPECT_TRUE(contains(output, "\"no key custody: the store is not opened")) << output;
  EXPECT_TRUE(contains(output, "{\"")) << output;
}

TEST(Daemon, MigratesA03Installation) {
  Quiet quiet;
  const auto directory = work_directory("daemon-migrate");
  write_file(directory / "manannan.yaml", "manannan:\n  cadence: 5m\n  log_level: debug\n");
  write_file(directory / "environment", "AWS_SECRET_ACCESS_KEY=s\n");
  const std::vector<std::string> paths{(directory / "manannan.yaml").string(), (directory / "environment").string(), (directory / "config.yaml").string(),
                                       (directory / "secrets.yaml").string()};
  auto [status, output] = run_daemon({"migrate", paths[0], paths[1], paths[2], paths[3]});
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "migrated"));
  using std::filesystem::perms;
  EXPECT_EQ(std::filesystem::status(paths[2]).permissions() & perms::all, perms::owner_read | perms::owner_write | perms::group_read | perms::others_read);
  EXPECT_EQ(std::filesystem::status(paths[3]).permissions() & perms::all, perms::owner_read | perms::owner_write);
  EXPECT_FALSE(std::filesystem::exists(paths[3] + ".migrating"));
  // Somewhere it cannot write.
  std::tie(status, output) = run_daemon({"migrate", paths[0], paths[1], (directory / "absent" / "config.yaml").string(), paths[3]});
  EXPECT_EQ(status, 1) << output;
  EXPECT_TRUE(contains(output, "cannot write")) << output;
  // Refused, nothing is replaced.
  const auto before = std::filesystem::last_write_time(paths[2]);
  write_file(directory / "environment", "OTHER=1\n");
  std::tie(status, output) = run_daemon({"migrate", paths[0], paths[1], paths[2], paths[3]});
  EXPECT_EQ(status, 1) << output;
  EXPECT_EQ(std::filesystem::last_write_time(paths[2]), before);
  std::tie(status, output) = run_daemon({"migrate", paths[0]});
  EXPECT_EQ(status, 2);
  EXPECT_TRUE(contains(output, "usage: manannan migrate")) << output;
}

TEST(Daemon, PublishesTheAddressAsAClusterOfOne) {
  Quiet quiet;
  std::mutex mutex;
  std::string registered;
  HttpServer check_ip([](const HttpRequest&) { return HttpResponse{200, "203.0.113.7\n"}; });
  HttpServer route53([&](const HttpRequest& request) {
    std::lock_guard lock(mutex);
    if (request.method == "POST") {
      const auto start = request.body.find("<Value>") + 7;
      registered = request.body.substr(start, request.body.find("</Value>") - start);
      return HttpResponse{200, "<ChangeResourceRecordSetsResponse/>"};
    }
    return HttpResponse{200, registered.empty() ? std::string("<ListResourceRecordSetsResponse/>")
                                                : "<ResourceRecordSet><Name>home.example.com.</Name><Type>A</Type>"
                                                  "<ResourceRecords><ResourceRecord><Value>" +
                                                      registered + "</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>"};
  });
  // The keys come from secrets.yaml beside the configuration; the cadence from a flag.
  const auto config = configuration(
      "daemon-publish",
      "manannan:\n  cadence: 5m\n  source: amazon_check_ip\n  registries: [aws_route53]\nsource:\n  amazon_check_ip:\n    endpoint: " + check_ip.url() +
          "\nregistry:\n  aws_route53:\n    endpoint: " + route53.url() + "\n    records:\n      - {name: home.example.com, hosted_zone_id: Z1}\n");
  const auto secrets =
      write_file(config.parent_path() / "secrets.yaml", "registry:\n  aws_route53:\n    credentials: {access_key_id: AKID, secret_access_key: secret}\n");
  std::filesystem::permissions(secrets, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, std::filesystem::perm_options::replace);
  const auto state = config.parent_path() / "state";
  const auto [status, output] =
      run_daemon({"--config", config.string(), "--cluster-state", state.string(), "--manannan-cadence", "50ms", "--node-seconds", "2"});

  EXPECT_EQ(status, 0) << output;
  {
    std::lock_guard lock(mutex);
    EXPECT_EQ(registered, "203.0.113.7");
  }
  EXPECT_TRUE(contains(output, "managing aws_route53:home.example.com")) << output;
  EXPECT_TRUE(contains(output, std::string("Manannan ") + manannan::version + " started")) << output;
  EXPECT_TRUE(contains(output, "set aws_route53:home.example.com to 203.0.113.7")) << output;
  EXPECT_TRUE(contains(output, "shutting down")) << output;
  // One write, then reads only: the record is already current.
  int posts = 0;
  for (const auto& request : route53.requests()) posts += request.method == "POST";
  EXPECT_EQ(posts, 1);
  // A cluster of one: its own key, made at the first start and readable by its owner alone.
  const auto key = state / "cluster.key";
  ASSERT_TRUE(std::filesystem::exists(key));
  EXPECT_EQ(std::filesystem::status(key).permissions() & (std::filesystem::perms::group_all | std::filesystem::perms::others_all),
            std::filesystem::perms::none);
}

TEST(Daemon, RetriesEveryRecordOnReload) {
  Quiet quiet;
  const Services services;
  const auto config = configuration("daemon-reload", services.config());
  const auto state = (config.parent_path() / "state").string();
  // SIGHUP once the first cycle has set the record: the next cycle runs at once, not an hour later.
  const auto [status, output] = run_daemon({"--config", config.string(), "--cluster-state", state, "--node-seconds", "3"},
                                           signal_on("set aws_route53:a.example.com to 192.0.2.1", SIGHUP));
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "reload: retrying every record now")) << output;
}

// The root builds the cloudflare_trace source the configuration names, with
// its own client; nothing answers its trace URL, so no record is set, and
// the node runs on.
TEST(Daemon, RunsWithTheCloudflareTraceSource) {
  Quiet quiet;
  const Services services;
  const auto config =
      configuration("daemon-trace",
                    "manannan:\n  cadence: 1h\n  source: cloudflare_trace\n  registries: [aws_route53]\nsource:\n  cloudflare_trace:\n    endpoint: "
                    "https://127.0.0.1:1/cdn-cgi/trace\n"
                    "registry:\n  aws_route53:\n    endpoint: " +
                        services.route53.url() +
                        "\n    credentials: {access_key_id: AKID, secret_access_key: secret}\n    records: [{name: a.example.com, hosted_zone_id: Z1}]\n");
  const auto [status, output] = run_daemon({"--config", config.string(), "--cluster-state", (config.parent_path() / "state").string(), "--node-seconds", "2"});
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "managing aws_route53:a.example.com")) << output;
  EXPECT_FALSE(contains(output, "unknown source")) << output;
  EXPECT_FALSE(contains(output, "set aws_route53:a.example.com")) << output;
}

int free_port();

// Adds {name, hosted_zone_id: Z1} to aws_route53 through the admin API on
// `port`, bound to the first node it lists, signed in as the administrator:
// the answer.
std::string add_registry_record(int port, const std::string& name);

// Leaves the administrator's password for the node to take at its start.
std::pair<int, std::string> leave_password(const std::filesystem::path& config, const std::string& state) {
  return run_daemon({"admin-password", "admin", "--config", config.string(), "--cluster-state", state}, {}, "correct horse battery\n");
}

// The admin API is served and the registry is founded, so a record can be added.
bool takes_records(const std::string& output) {
  return contains(output, "serving the admin API over HTTPS") && contains(output, "the upstream targets in the store: 1");
}

const std::string not_in_the_store = "of aws_route53 is in the configuration but not in the store for this node, so it is not published";

// The configuration founds the registry in the store and puts no record
// there (Decision 148): one is published once it is added through the API.
TEST(Daemon, FoundsTheStoreFromItsConfiguration) {
  Quiet quiet;
  ScopedEnvironment passphrase("MANANNAN_TEST_CUSTODY", "correct horse battery staple");
  std::mutex mutex;
  std::string registered;
  std::string authorization;
  HttpServer check_ip([](const HttpRequest&) { return HttpResponse{200, "203.0.113.9\n"}; });
  HttpServer route53([&](const HttpRequest& request) {
    std::lock_guard lock(mutex);
    if (request.method == "POST") {
      const auto start = request.body.find("<Value>") + 7;
      registered = request.body.substr(start, request.body.find("</Value>") - start);
      return HttpResponse{200, "<ChangeResourceRecordSetsResponse/>"};
    }
    return HttpResponse{200, "<ListResourceRecordSetsResponse/>"};
  });
  const auto config = configuration(
      "daemon-found",
      "manannan:\n  cadence: 1h\n  source: amazon_check_ip\n  registries: [aws_route53]\nsource:\n  amazon_check_ip:\n    endpoint: " + check_ip.url() +
          "\nregistry:\n  aws_route53:\n    endpoint: " + route53.url() + "\n    records:\n      - {name: home.example.com, hosted_zone_id: Z1}\n");
  const auto secrets =
      write_file(config.parent_path() / "secrets.yaml", "registry:\n  aws_route53:\n    credentials: {access_key_id: AKID, secret_access_key: secret}\n");
  std::filesystem::permissions(secrets, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, std::filesystem::perm_options::replace);
  const auto state = (config.parent_path() / "state").string();
  const std::vector<std::string> custody{"--cluster-custody-passphrase-env", "MANANNAN_TEST_CUSTODY"};
  std::vector<std::string> init{"--config", config.string(), "--cluster-state", state, "--init-custody"};
  init.insert(init.end(), custody.begin(), custody.end());
  auto [status, output] = run_daemon(init);
  ASSERT_EQ(status, 0) << output;

  std::tie(status, output) = leave_password(config, state);
  ASSERT_EQ(status, 0) << output;

  // The first run puts the registry in the store, and keeps the record once it is added there.
  const int admin = free_port();
  std::vector<std::string> run{
      "--config", config.string(), "--cluster-state", state, "--node-seconds", "30", "--admin-listen", "127.0.0.1:" + std::to_string(admin)};
  run.insert(run.end(), custody.begin(), custody.end());
  std::string added;
  std::tie(status, output) = run_daemon(
      run,
      in_turn({{takes_records, [&](pid_t) { added = add_registry_record(admin, "home.example.com"); }},
               {[](const std::string& so_far) { return contains(so_far, "set aws_route53:home.example.com"); }, [](pid_t child) { ::kill(child, SIGTERM); }}}));
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(added, "201 ")) << added;
  EXPECT_TRUE(contains(output, not_in_the_store)) << output;
  EXPECT_TRUE(contains(output, "registry aws_route53 is kept in the store: its block in the configuration only lends its secrets")) << output;
  EXPECT_TRUE(contains(output, "the upstream targets changed: loading them again")) << output;
  {
    std::lock_guard lock(mutex);
    EXPECT_EQ(registered, "203.0.113.9");
  }
  // The credentials stayed in the node's files, and still sign its requests.
  for (const auto& request : route53.requests()) EXPECT_TRUE(contains(request.header("authorization"), "Credential=AKID/")) << request.header("authorization");

  // The next run finds the store's record at once.
  std::tie(status, output) = run_daemon(run, signal_on("managing aws_route53:home.example.com", SIGTERM));
  EXPECT_EQ(status, 0) << output;
  EXPECT_FALSE(contains(output, not_in_the_store)) << output;
  EXPECT_TRUE(contains(output, "the upstream targets in the store: 1")) << output;
  EXPECT_TRUE(contains(output, "managing aws_route53:home.example.com")) << output;
}

// A port free on loopback now, for TCP and UDP both, for a node to listen on. Taken below the
// kernel's ephemeral range (32768 and up on Linux), so that no outgoing socket of the node itself
// is handed it between here and its listening.
int free_port() {
  const auto bindable = [](int type, int port) {
    const int probe = ::socket(AF_INET, type, 0);
    if (probe < 0) throw std::runtime_error("socket failed");
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(static_cast<uint16_t>(port));
    const bool bound = ::bind(probe, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0;
    ::close(probe);
    return bound;
  };
  std::random_device seed;
  std::uniform_int_distribution<int> ports(20000, 32767);
  for (int attempt = 0; attempt < 1000; ++attempt) {
    const int port = ports(seed);
    if (bindable(SOCK_STREAM, port) && bindable(SOCK_DGRAM, port)) return port;
  }
  throw std::runtime_error("no free port below the ephemeral range");  // LCOV_EXCL_LINE
}

TEST(Daemon, JoinsAClusterAndKeepsOnlyItsOwnRecords) {
  Quiet quiet;
  ScopedEnvironment passphrase("MANANNAN_TEST_CUSTODY", "correct horse battery staple");
  std::mutex mutex;
  std::vector<std::string> posted;
  HttpServer check_ip([](const HttpRequest&) { return HttpResponse{200, "203.0.113.11\n"}; });
  HttpServer route53([&](const HttpRequest& request) {
    std::lock_guard lock(mutex);
    if (request.method == "POST") {
      const auto start = request.body.find("<Name>") + 6;
      posted.push_back(request.body.substr(start, request.body.find("</Name>") - start));
      return HttpResponse{200, "<ChangeResourceRecordSetsResponse/>"};
    }
    return HttpResponse{200, "<ListResourceRecordSetsResponse/>"};
  });
  const auto directory = work_directory("daemon-cluster");
  const auto key = write_file(directory / "cluster.key", std::string(64, 'c') + "\n");
  std::filesystem::permissions(key, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, std::filesystem::perm_options::replace);
  const auto port_a = free_port();
  const auto port_b = free_port();
  // a founds the cluster and keeps the record, added through its API; b joins later, configured with the same record.
  const auto node_config = [&](const std::string& name, int port, const std::string& bootstrap, const std::string& registries) {
    std::filesystem::create_directories(directory / name);
    return write_file(
        directory / name / "config.yaml",
        "cluster:\n  key: " + key.string() + "\n  listen: {address: 127.0.0.1, port: " + std::to_string(port) + ", advertise: 127.0.0.1}\n" + bootstrap +
            "manannan:\n  cadence: 1h\n  source: amazon_check_ip\n  registries: " + registries +
            "\nsource:\n  amazon_check_ip:\n    endpoint: " + check_ip.url() + "\nregistry:\n  aws_route53:\n    endpoint: " + route53.url() +
            "\n    credentials: {access_key_id: AKID, secret_access_key: secret}\n    records:\n      - {name: a.example.com, hosted_zone_id: Z1}\n");
  };
  const auto config_a = node_config("a", port_a, "", "[aws_route53]");
  const auto config_b = node_config("b", port_b, "  bootstrap: [127.0.0.1:" + std::to_string(port_a) + "]\n", "[aws_route53]");
  const std::vector<std::string> custody{"--cluster-custody-passphrase-env", "MANANNAN_TEST_CUSTODY"};
  const auto arguments = [&](const std::filesystem::path& config, std::vector<std::string> extra) {
    std::vector<std::string> words{"--config", config.string(), "--cluster-state", (config.parent_path() / "state").string()};
    words.insert(words.end(), extra.begin(), extra.end());
    words.insert(words.end(), custody.begin(), custody.end());
    return words;
  };
  for (const auto& config : {config_a, config_b}) {
    const auto [status, output] = run_daemon(arguments(config, {"--init-custody"}));
    ASSERT_EQ(status, 0) << output;
  }

  {
    const auto [status, output] = leave_password(config_a, (config_a.parent_path() / "state").string());
    ASSERT_EQ(status, 0) << output;
  }

  const int admin = free_port();
  std::string added;
  std::promise<void> kept;
  auto a = std::async(std::launch::async, [&] {
    return run_daemon(
        arguments(config_a, {"--node-seconds", "20", "--admin-listen", "127.0.0.1:" + std::to_string(admin)}),
        in_turn({{takes_records, [&](pid_t) { added = add_registry_record(admin, "a.example.com"); }},
                 {[](const std::string& so_far) { return contains(so_far, "set aws_route53:a.example.com"); }, [&](pid_t) { kept.set_value(); }}}));
  });
  ASSERT_EQ(kept.get_future().wait_for(std::chrono::seconds(60)), std::future_status::ready) << "a never kept its record: " << added;
  const auto [status_b, output_b] = run_daemon(arguments(config_b, {"--node-seconds", "8"}));
  const auto [status_a, output_a] = a.get();
  EXPECT_EQ(status_a, 0) << output_a;
  EXPECT_EQ(status_b, 0) << output_b;
  // b holds the record as a's, says its configuration's is not published, and never keeps it.
  EXPECT_TRUE(contains(output_b, "the upstream targets in the store: 1")) << output_b;
  EXPECT_TRUE(contains(output_b, "no record of aws_route53 is bound to this node")) << output_b;
  EXPECT_TRUE(contains(output_b, not_in_the_store)) << output_b;
  EXPECT_FALSE(contains(output_b, "managing aws_route53")) << output_b;
  std::lock_guard lock(mutex);
  ASSERT_FALSE(posted.empty());
  for (const auto& name : posted) EXPECT_EQ(name, "a.example.com.");
}

// A node that ran as a cluster of one founds a cluster of several with the key it made: its store
// is sealed under that key, so it opens under it and under no other. A node joining with another's
// key sets its own store aside first.
TEST(Daemon, FoundsAClusterWithTheKeyItMadeAlone) {
  Quiet quiet;
  ScopedEnvironment passphrase("MANANNAN_TEST_CUSTODY", "correct horse battery staple");
  const Services services;
  const auto config = configuration("daemon-named-cluster", services.config());
  const auto directory = config.parent_path();
  const auto state = directory / "state";
  const auto run = [&](std::vector<std::string> extra) {
    std::vector<std::string> words{"--config", config.string(), "--cluster-state", state.string(), "--cluster-custody-passphrase-env", "MANANNAN_TEST_CUSTODY"};
    words.insert(words.end(), extra.begin(), extra.end());
    return run_daemon(words);
  };
  auto [status, output] = run({"--init-custody"});
  ASSERT_EQ(status, 0) << output;
  std::tie(status, output) = leave_password(config, state.string());
  ASSERT_EQ(status, 0) << output;
  const int admin = free_port();
  std::string added;
  std::tie(status, output) = run_daemon(
      {"--config", config.string(), "--cluster-state", state.string(), "--cluster-custody-passphrase-env", "MANANNAN_TEST_CUSTODY", "--node-seconds", "30",
       "--admin-listen", "127.0.0.1:" + std::to_string(admin)},
      in_turn({{takes_records, [&](pid_t) { added = add_registry_record(admin, "a.example.com"); }},
               {[](const std::string& so_far) { return contains(so_far, "set aws_route53:a.example.com"); }, [](pid_t child) { ::kill(child, SIGTERM); }}}));
  ASSERT_EQ(status, 0) << output;
  ASSERT_TRUE(contains(output, "managing aws_route53:a.example.com")) << added << "\n" << output;

  const auto named = [&](const std::filesystem::path& key) {
    return run({"--cluster-key", key.string(), "--cluster-listen-address", "127.0.0.1", "--cluster-listen-port", std::to_string(free_port()),
                "--cluster-listen-advertise", "127.0.0.1", "--node-seconds", "3"});
  };
  // Its own key, named: the same store, its records still in it.
  std::tie(status, output) = named(state / "cluster.key");
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "the store is open")) << output;
  EXPECT_TRUE(contains(output, "managing aws_route53:a.example.com")) << output;

  // Another cluster's key.
  const auto other = write_file(directory / "other.key", std::string(64, 'd') + "\n");
  std::filesystem::permissions(other, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, std::filesystem::perm_options::replace);
  std::tie(status, output) = named(other);
  EXPECT_NE(status, 0) << output;
  EXPECT_TRUE(contains(output, "manannan: cannot open manannan/upstream: ")) << output;
  EXPECT_FALSE(contains(output, "the store is open")) << output;
  // The refusal changes nothing: under its own key the store still opens.
  std::tie(status, output) = named(state / "cluster.key");
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "managing aws_route53:a.example.com")) << output;

  // As a node joining does: its own store set aside, its custody kept. Its record stayed in that store.
  std::filesystem::rename(state / "store", directory / "store-alone");
  std::tie(status, output) = named(other);
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, not_in_the_store)) << output;
  EXPECT_FALSE(contains(output, "managing aws_route53")) << output;
}

TEST(Daemon, OpensTheStoreWithThePackagedCredential) {
  Quiet quiet;
  const Services services;
  const auto config = configuration("daemon-credential", services.config());
  const auto state = (config.parent_path() / "state").string();
  // As the postinst does: custody made for the credential, its root printed once for systemd-creds.
  auto [status, output] =
      run_daemon({"--config", config.string(), "--cluster-state", state, "--init-custody", "--cluster-custody-credential", "manannan-custody"});
  ASSERT_EQ(status, 0) << output;
  std::string root;
  for (std::size_t start = 0, end; start < output.size(); start = end + 1) {
    end = output.find('\n', start);
    if (end == std::string::npos) end = output.size();
    const auto line = output.substr(start, end - start);
    if (line.size() == 64 && line.find_first_not_of("0123456789abcdef") == std::string::npos) root = line;
  }
  ASSERT_FALSE(root.empty()) << output;
  // As the unit's ImportCredential= does: the root, decrypted, in $CREDENTIALS_DIRECTORY.
  const auto credentials = config.parent_path() / "credentials";
  std::filesystem::create_directories(credentials);
  write_file(credentials / "manannan-custody", root + "\n");
  {
    ScopedEnvironment directory("CREDENTIALS_DIRECTORY", credentials.string());
    std::tie(status, output) = run_daemon({"--config", config.string(), "--cluster-state", state, "--node-seconds", "2"});
    EXPECT_EQ(status, 0) << output;
    EXPECT_TRUE(contains(output, "the store is open")) << output;
  }
  // Without it the node runs as before, its store closed.
  std::tie(status, output) = run_daemon({"--config", config.string(), "--cluster-state", state, "--node-seconds", "2"});
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "no key custody: the store is not opened")) << output;
  // A credential with no custody behind it is not used: a fresh state runs without the store.
  ScopedEnvironment directory("CREDENTIALS_DIRECTORY", credentials.string());
  std::tie(status, output) = run_daemon({"--config", config.string(), "--cluster-state", state + "-fresh", "--node-seconds", "2"});
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "no key custody: the store is not opened")) << output;
}

TEST(Daemon, OpensTheStoreWithKeyCustody) {
  Quiet quiet;
  ScopedEnvironment passphrase("MANANNAN_TEST_CUSTODY", "correct horse battery staple");
  const Services services;
  const auto config = configuration("daemon-store", services.config());
  const auto state = (config.parent_path() / "state").string();
  const std::vector<std::string> custody{"--cluster-custody-passphrase-env", "MANANNAN_TEST_CUSTODY"};
  std::vector<std::string> init{"--config", config.string(), "--cluster-state", state, "--init-custody"};
  init.insert(init.end(), custody.begin(), custody.end());
  auto [status, output] = run_daemon(init);
  ASSERT_EQ(status, 0) << output;
  std::vector<std::string> run{"--config", config.string(), "--cluster-state", state, "--node-seconds", "2"};
  run.insert(run.end(), custody.begin(), custody.end());
  std::tie(status, output) = run_daemon(run);
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "the store is open")) << output;
  EXPECT_TRUE(contains(output, not_in_the_store)) << output;
  EXPECT_FALSE(contains(output, "set aws_route53:")) << output;
  EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(state) / "store"));
}

// The RCODE of the answer to `query`, which must carry ID 0x1234, over UDP, or -1 for none.
int ask_udp(int port, const std::vector<std::uint8_t>& query);

// The RCODE of the answer to a query for www.example.com over UDP, or -1 for none.
int ask_udp(int port) {
  // ID 0x1234, no flags, one question: www.example.com A IN.
  return ask_udp(port, {0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1});
}

// The answer to `query`, which must carry ID 0x1234, over UDP: the reply, or nothing for none.
std::vector<std::uint8_t> answer_udp(int port, const std::vector<std::uint8_t>& query) {
  const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return {};
  timeval timeout{1, 0};
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
  sockaddr_in to{};
  to.sin_family = AF_INET;
  to.sin_port = htons(static_cast<std::uint16_t>(port));
  to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  std::vector<std::uint8_t> reply(4096);
  ssize_t size = -1;
  if (::sendto(fd, query.data(), query.size(), 0, reinterpret_cast<sockaddr*>(&to), sizeof to) == static_cast<ssize_t>(query.size()))
    size = ::recv(fd, reply.data(), reply.size(), 0);
  ::close(fd);
  // Only a reply carrying the ID every query here is sent with, 0x1234, is this query's answer: a
  // query sent with another ID gets nothing, as a missing answer would, so every caller uses 0x1234.
  if (size < 12 || reply[0] != 0x12 || reply[1] != 0x34) return {};
  reply.resize(static_cast<std::size_t>(size));
  return reply;
}

int ask_udp(int port, const std::vector<std::uint8_t>& query) {
  const auto reply = answer_udp(port, query);
  return reply.empty() ? -1 : reply[3] & 0x0f;
}

// What an answer for a DNSKEY set says: its RCODE, how many DNSKEY records it
// answers and the TTL of each, and the expiration and original TTL of each
// RRSIG over the DNSKEY set it answers (RFC 4034 3.1); an RCODE of -1 for no
// answer or one that does not parse.
struct KeySetAnswer {
  int rcode = -1;
  int dnskeys = 0;
  std::vector<std::uint32_t> expirations;
  std::vector<std::uint32_t> ttls;
  std::vector<std::uint32_t> original_ttls;
};
KeySetAnswer key_set_answer(const std::vector<std::uint8_t>& reply) {
  KeySetAnswer out;
  if (reply.size() < 12) return out;
  const auto u16 = [&](std::size_t at) { return static_cast<unsigned>(reply[at] << 8 | reply[at + 1]); };
  const auto u32 = [&](std::size_t at) {
    return static_cast<std::uint32_t>(reply[at]) << 24 | static_cast<std::uint32_t>(reply[at + 1]) << 16 | static_cast<std::uint32_t>(reply[at + 2]) << 8 |
           reply[at + 3];
  };
  // Past the name at `at`, labels or a pointer; past the end when it runs over.
  const auto skip_name = [&](std::size_t at) {
    while (at < reply.size()) {
      const auto length = reply[at];
      if (length == 0) return at + 1;
      if ((length & 0xc0) == 0xc0) return at + 2;
      at += 1u + length;
    }
    return reply.size() + 1;
  };
  const unsigned questions = u16(4), answers = u16(6);
  std::size_t at = 12;
  for (unsigned i = 0; i < questions; ++i) at = skip_name(at) + 4;
  for (unsigned i = 0; i < answers; ++i) {
    at = skip_name(at);
    if (at + 10 > reply.size()) return {};
    const unsigned type = u16(at);
    const std::uint32_t ttl = u32(at + 4);
    const std::size_t length = u16(at + 8);
    at += 10;
    if (at + length > reply.size()) return {};
    if (type == 48) {
      ++out.dnskeys;
      out.ttls.push_back(ttl);
    }
    if (type == 46 && length >= 12 && u16(at) == 48) {
      out.expirations.push_back(u32(at + 8));
      out.original_ttls.push_back(u32(at + 4));
    }
    at += length;
  }
  out.rcode = reply[3] & 0x0f;
  return out;
}

TEST(Daemon, AnswersDnsOnlyWhereItIsToldTo) {
  Quiet quiet;
  const Services services;
  const auto config = configuration("daemon-dns", services.config());
  const auto state = (config.parent_path() / "state").string();
  // No dns.listen: no listener (Decision 28).
  auto [status, output] = run_daemon({"--config", config.string(), "--cluster-state", state, "--node-seconds", "1"});
  EXPECT_EQ(status, 0) << output;
  EXPECT_FALSE(contains(output, "answering DNS")) << output;

  // With it: answered, REFUSED until zones are served.
  const int port = free_port();
  int rcode = -1;
  const auto listen = "127.0.0.1:" + std::to_string(port);
  std::tie(status, output) = run_daemon({"--config", config.string(), "--cluster-state", state, "--node-seconds", "2", "--dns-listen", listen},
                                        [&, asked = false](pid_t, const std::string& so_far) mutable {
                                          if (!asked && contains(so_far, "answering DNS over TCP")) {
                                            asked = true;
                                            rcode = ask_udp(port);
                                          }
                                        });
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "answering DNS over UDP on 127.0.0.1 port " + std::to_string(port))) << output;
  EXPECT_EQ(rcode, 5);

  // An address it cannot read is a setting refused; one it cannot bind ends the start.
  std::tie(status, output) = run_daemon({"--config", config.string(), "--cluster-state", state, "--dns-listen", "localhost:53"});
  EXPECT_EQ(status, 2) << output;
  EXPECT_TRUE(contains(output, "dns.listen")) << output;
  std::tie(status, output) = run_daemon({"--config", config.string(), "--cluster-state", state, "--dns-internal-networks", "10.0.0.0"});
  EXPECT_EQ(status, 2) << output;
  EXPECT_TRUE(contains(output, "dns.internal_networks")) << output;
  // A resolver is never offered on a public address, and needs somewhere to forward.
  std::tie(status, output) =
      run_daemon({"--config", config.string(), "--cluster-state", state, "--resolver-listen", "192.0.2.1:53", "--resolver-forwarders", "127.0.0.1:53"});
  EXPECT_EQ(status, 2) << output;
  EXPECT_TRUE(contains(output, "resolver.listen")) << output;
  std::tie(status, output) = run_daemon({"--config", config.string(), "--cluster-state", state, "--resolver-forwarders", "127.0.0.1:53"});
  EXPECT_EQ(status, 2) << output;
  EXPECT_TRUE(contains(output, "resolver.listen")) << output;
  std::tie(status, output) = run_daemon({"--config", config.string(), "--cluster-state", state, "--resolver-listen", "127.0.0.1:" + std::to_string(free_port()),
                                         "--resolver-forwarders", "nowhere"});
  EXPECT_EQ(status, 2) << output;
  EXPECT_TRUE(contains(output, "resolver.forwarders")) << output;
  // With forwarders, a query is forwarded (to a loopback port nothing answers on: SERVFAIL, or no answer in time).
  const int forwarding_port = free_port();
  int forwarded = -2;
  std::tie(status, output) = run_daemon({"--config", config.string(), "--cluster-state", state, "--node-seconds", "3", "--resolver-listen",
                                         "127.0.0.1:" + std::to_string(forwarding_port), "--resolver-forwarders", "127.0.0.1:" + std::to_string(free_port())},
                                        [&, asked = false](pid_t, const std::string& so_far) mutable {
                                          if (!asked && contains(so_far, "resolving for internal clients over TCP")) {
                                            asked = true;
                                            forwarded = ask_udp(forwarding_port);
                                          }
                                        });
  EXPECT_EQ(status, 0) << output;
  EXPECT_NE(forwarded, -2) << output;
  EXPECT_NE(forwarded, 0) << output;
  // Without forwarders, a resolver that recurses from the roots.
  const int resolver_port = free_port();
  std::tie(status, output) = run_daemon(
      {"--config", config.string(), "--cluster-state", state, "--node-seconds", "1", "--resolver-listen", "127.0.0.1:" + std::to_string(resolver_port)});
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "resolving for internal clients over UDP on 127.0.0.1")) << output;
  // Validation off, and a toggle that is no toggle.
  std::tie(status, output) = run_daemon({"--config", config.string(), "--cluster-state", state, "--node-seconds", "1", "--resolver-listen",
                                         "127.0.0.1:" + std::to_string(free_port()), "--resolver-validate=false"});
  EXPECT_EQ(status, 0) << output;
  std::tie(status, output) = run_daemon({"--config", config.string(), "--cluster-state", state, "--node-seconds", "1", "--resolver-listen",
                                         "127.0.0.1:" + std::to_string(free_port()), "--resolver-validate=sometimes"});
  EXPECT_EQ(status, 2) << output;
  EXPECT_TRUE(contains(output, "resolver.validate")) << output;
  // The bounds on what waits for a thread, an update's records, the admin API's bodies and DNS over TCP: each set, and none of them nothing.
  std::tie(status, output) = run_daemon({"--config",
                                         config.string(),
                                         "--cluster-state",
                                         state,
                                         "--node-seconds",
                                         "1",
                                         "--dns-listen",
                                         "127.0.0.1:" + std::to_string(free_port()),
                                         "--dns-update-records",
                                         "13104",
                                         "--dns-update-queue",
                                         "4096",
                                         "--resolver-listen",
                                         "127.0.0.1:" + std::to_string(free_port()),
                                         "--resolver-queue",
                                         "4096",
                                         "--admin-body-limit",
                                         "1048576",
                                         "--admin-batch-limit",
                                         "67108864",
                                         "--dns-tcp-connections",
                                         "1024",
                                         "--dns-tcp-per-client",
                                         "64",
                                         "--dns-tcp-timeout",
                                         "2m",
                                         "--dns-transfer-timeout",
                                         "1s",
                                         "--dns-version",
                                         "Manannan",
                                         "--dns-hostname",
                                         "node-a",
                                         "--dns-server-id",
                                         "a",
                                         "--dns-change-tries",
                                         "64"});
  EXPECT_EQ(status, 0) << output;
  for (const auto& [flag, setting, value] :
       std::vector<std::tuple<std::string, std::string, std::string>>{{"--dns-update-records", "dns.update_records", "0"},
                                                                      {"--dns-update-records", "dns.update_records", "13105"},
                                                                      {"--dns-update-queue", "dns.update_queue", "0"},
                                                                      {"--resolver-queue", "resolver.queue", "0"},
                                                                      {"--admin-body-limit", "admin.body_limit", "1023"},
                                                                      {"--dns-tcp-connections", "dns.tcp_connections", "0"},
                                                                      {"--dns-tcp-per-client", "dns.tcp_per_client", "0"},
                                                                      {"--dns-tcp-timeout", "dns.tcp_timeout", "0s"},
                                                                      {"--dns-tcp-timeout", "dns.tcp_timeout", "soon"},
                                                                      {"--dns-transfer-timeout", "dns.transfer_timeout", "0ms"},
                                                                      {"--dns-transfer-timeout", "dns.transfer_timeout", "soon"},
                                                                      {"--admin-batch-limit", "admin.batch_limit", "1073741825"},
                                                                      {"--dns-version", "dns.version", std::string(256, 'v')},
                                                                      {"--dns-hostname", "dns.hostname", std::string(256, 'h')},
                                                                      {"--dns-server-id", "dns.server_id", std::string(256, 'i')},
                                                                      {"--dns-change-tries", "dns.change_tries", "0"},
                                                                      {"--dns-change-tries", "dns.change_tries", "1048577"},
                                                                      {"--dns-snapshot-entries", "dns.snapshot_entries", "0"},
                                                                      {"--dns-snapshot-entries", "dns.snapshot_entries", "4294967297"},
                                                                      {"--dns-snapshot-octets", "dns.snapshot_octets", "1099511627777"},
                                                                      {"--dns-journal-octets", "dns.journal_octets", "-1"},
                                                                      {"--dns-journal-depth", "dns.journal_depth", "1"},
                                                                      {"--dns-journal-depth", "dns.journal_depth", "4294967297"}}) {
    std::tie(status, output) = run_daemon({"--config", config.string(), "--cluster-state", state, "--node-seconds", "1", "--resolver-listen",
                                           "127.0.0.1:" + std::to_string(free_port()), flag, value});
    EXPECT_EQ(status, 2) << flag << " " << value << ": " << output;
    EXPECT_TRUE(contains(output, setting)) << output;
  }
  std::tie(status, output) = run_daemon({"--config", config.string(), "--cluster-state", state, "--node-seconds", "1", "--dns-listen", "192.0.2.1:53"});
  EXPECT_NE(status, 0) << output;
  EXPECT_TRUE(contains(output, "cannot listen for DNS on 192.0.2.1:53")) << output;
}

// dns.change_deadline bounds a change to a zone (an UPDATE from its arrival,
// its agreements and store calls, its wait for a reseed): an interval like the
// other timeouts, set, and never nothing.
TEST(Daemon, TakesAChangeDeadlineAndRefusesNone) {
  Quiet quiet;
  const Services services;
  const auto config = configuration("daemon-change-deadline", services.config());
  const auto state = (config.parent_path() / "state").string();
  auto [status, output] = run_daemon({"--config", config.string(), "--cluster-state", state, "--node-seconds", "1", "--dns-listen",
                                      "127.0.0.1:" + std::to_string(free_port()), "--dns-change-deadline", "2s"});
  EXPECT_EQ(status, 0) << output;
  std::tie(status, output) = run_daemon({"--config", config.string(), "--cluster-state", state, "--node-seconds", "1", "--dns-change-deadline", "0s"});
  EXPECT_EQ(status, 2) << output;
  EXPECT_TRUE(contains(output, "dns.change_deadline")) << output;
  std::tie(status, output) = run_daemon({"--config", config.string(), "--cluster-state", state, "--node-seconds", "1", "--dns-change-deadline", "soon"});
  EXPECT_EQ(status, 2) << output;
  EXPECT_TRUE(contains(output, "dns.change_deadline")) << output;
}

// dns.materialise_interval (Decision 121): how long a set's stored value
// stands before a pass may write it again; from 1 s to 1 h, refused outside.
TEST(Daemon, TakesAMaterialiseIntervalWithinItsRange) {
  Quiet quiet;
  const Services services;
  const auto config = configuration("daemon-materialise-interval", services.config());
  const auto state = (config.parent_path() / "state").string();
  for (const std::string value : {"1s", "1h"}) {
    const auto [status, output] = run_daemon({"--config", config.string(), "--cluster-state", state, "--node-seconds", "1", "--dns-listen",
                                              "127.0.0.1:" + std::to_string(free_port()), "--dns-materialise-interval", value});
    EXPECT_EQ(status, 0) << value << ": " << output;
  }
  for (const std::string value : {"0s", "999ms", "3601s", "soon"}) {
    const auto [status, output] =
        run_daemon({"--config", config.string(), "--cluster-state", state, "--node-seconds", "1", "--dns-materialise-interval", value});
    EXPECT_EQ(status, 2) << value << ": " << output;
    EXPECT_TRUE(contains(output, "dns.materialise_interval")) << output;
  }
}

TEST(Daemon, ServesTheZonesInItsStore) {
  Quiet quiet;
  ScopedEnvironment passphrase("MANANNAN_TEST_CUSTODY", "correct horse battery staple");
  const Services services;
  const auto config = configuration("daemon-zones", services.config());
  const auto state = (config.parent_path() / "state").string();
  const std::vector<std::string> custody{"--cluster-custody-passphrase-env", "MANANNAN_TEST_CUSTODY"};
  std::vector<std::string> init{"--config", config.string(), "--cluster-state", state, "--init-custody"};
  init.insert(init.end(), custody.begin(), custody.end());
  auto [status, output] = run_daemon(init);
  ASSERT_EQ(status, 0) << output;
  const int port = free_port();
  int rcode = -1;
  int update = -1;
  int hostname = -1;
  int version = -1;
  std::vector<std::string> run{
      "--config",       config.string(), "--cluster-state", state, "--node-seconds", "2", "--dns-listen", "127.0.0.1:" + std::to_string(port),
      "--dns-hostname", "node-a"};
  run.insert(run.end(), custody.begin(), custody.end());
  std::tie(status, output) = run_daemon(run, [&, asked = false](pid_t, const std::string& so_far) mutable {
    if (!asked && contains(so_far, "serving 0 zones")) {
      asked = true;
      rcode = ask_udp(port);
      // An UPDATE (opcode 5) for example.com, a zone it does not serve, through the update queue.
      update = ask_udp(port, {0x12, 0x34, 0x28, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 6, 0, 1});
      // TXT in class CH at hostname.bind, configured, and at version.bind, not.
      hostname = ask_udp(port, {0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 8, 'h', 'o', 's', 't', 'n', 'a', 'm', 'e', 4, 'b', 'i', 'n', 'd', 0, 0, 16, 0, 3});
      version = ask_udp(port, {0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'v', 'e', 'r', 's', 'i', 'o', 'n', 4, 'b', 'i', 'n', 'd', 0, 0, 16, 0, 3});
    }
  });
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "the store is open")) << output;
  // Its zone-signing key, derived from its custody, is published for the zones' DNSKEY sets.
  EXPECT_TRUE(contains(output, "this node's zone-signing key is published, key tag ")) << output;
  // A cluster of one makes its threshold key-signing key alone: one of one.
  EXPECT_TRUE(contains(output, "key-signing key: ceremony 1 opened: 1 of 1, a new key")) << output;
  // The store holds no zone yet: every query REFUSED, and an update answered NOTAUTH or REFUSED.
  EXPECT_EQ(rcode, 5) << output;
  EXPECT_TRUE(update == 5 || update == 9) << update << "\n" << output;
  // dns.hostname reaches the engine: hostname.bind answered, version.bind still refused.
  EXPECT_EQ(hostname, 0) << output;
  EXPECT_EQ(version, 5) << output;
}

// One HTTPS request to loopback `port`, the certificate taken as it is: the answer's status line
// and body, or the failure.
std::string ask_https(int port, const std::string& target, const std::string& method = "GET", const std::string& body = {}, const std::string& bearer = {},
                      const std::string& if_match = {}) {
  namespace asio = boost::asio;
  try {
    asio::io_context io;
    asio::ssl::context context(asio::ssl::context::tls_client);
    context.set_verify_mode(asio::ssl::verify_none);
    asio::ssl::stream<asio::ip::tcp::socket> stream(io, context);
    stream.next_layer().connect({asio::ip::make_address("127.0.0.1"), static_cast<std::uint16_t>(port)});
    stream.handshake(asio::ssl::stream_base::client);
    std::string request = method + " " + target + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n";
    if (!body.empty()) request += "Content-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
    if (!bearer.empty()) request += "Authorization: Bearer " + bearer + "\r\n";
    if (!if_match.empty()) request += "If-Match: " + if_match + "\r\n";
    request += "\r\n" + body;
    asio::write(stream, asio::buffer(request));
    boost::beast::flat_buffer buffer;
    boost::beast::http::response<boost::beast::http::string_body> answer;
    boost::beast::http::read(stream, buffer, answer);
    std::string out = std::to_string(answer.result_int()) + " " + answer.body();
    if (const auto cache = answer.find(boost::beast::http::field::cache_control); cache != answer.end())
      out += "\nCache-Control: " + std::string(cache->value());
    if (const auto tag = answer.find(boost::beast::http::field::etag); tag != answer.end()) out += "\nETag: " + std::string(tag->value());
    return out;
  } catch (const std::exception& error) {
    return std::string("failed: ") + error.what();
  }
}

// Signed in on the admin API at `port` as the local administrator: the session's bearer token, empty when refused.
std::string admin_session(int port) {
  const auto session = ask_https(port, "/session", "POST", R"({"username":"admin","password":"correct horse battery"})");
  const auto between = [&](const std::string& from, char to) {
    const auto at = session.find(from);
    if (at == std::string::npos) return std::string();
    const auto start = at + from.size();
    return session.substr(start, session.find(to, start) - start);
  };
  return between(R"("token":")", '"');
}

// Decision 80: a member without dns.listen opens the zones space and the key-signing key's
// (manannan/keys), so both are kept on it: it holds its share of the key, and reads the zones
// the serving node made.
TEST(Daemon, AMemberWithoutDnsKeepsTheZonesAndTheKeys) {
  Quiet quiet;
  ScopedEnvironment passphrase("MANANNAN_TEST_CUSTODY", "correct horse battery staple");
  const Services services;
  const auto directory = work_directory("daemon-member-without-dns");
  const auto key = write_file(directory / "cluster.key", std::string(64, 'e') + "\n");
  std::filesystem::permissions(key, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, std::filesystem::perm_options::replace);
  const int cluster_a = free_port(), cluster_b = free_port(), admin_a = free_port(), admin_b = free_port();
  const auto node_config = [&](const std::string& name, int port, const std::string& bootstrap) {
    std::filesystem::create_directories(directory / name);
    return write_file(directory / name / "config.yaml", "cluster:\n  key: " + key.string() + "\n  listen: {address: 127.0.0.1, port: " + std::to_string(port) +
                                                            ", advertise: 127.0.0.1}\n" + bootstrap + services.config());
  };
  const auto config_a = node_config("a", cluster_a, "");
  const auto config_b = node_config("b", cluster_b, "  bootstrap: [127.0.0.1:" + std::to_string(cluster_a) + "]\n");
  const auto arguments = [&](const std::filesystem::path& config, std::vector<std::string> extra) {
    std::vector<std::string> words{"--config", config.string(), "--cluster-state", (config.parent_path() / "state").string()};
    words.insert(words.end(), extra.begin(), extra.end());
    for (const auto* word : {"--cluster-custody-passphrase-env", "MANANNAN_TEST_CUSTODY"}) words.emplace_back(word);
    return words;
  };
  for (const auto& config : {config_a, config_b}) {
    auto [status, output] = run_daemon(arguments(config, {"--init-custody"}));
    ASSERT_EQ(status, 0) << output;
    std::tie(status, output) = run_daemon(
        {"admin-password", "admin", "--config", config.string(), "--cluster-state", (config.parent_path() / "state").string()}, {}, "correct horse battery\n");
    ASSERT_EQ(status, 0) << output;
  }

  // a serves DNS, and makes a signed zone through its admin API.
  std::promise<void> made;
  std::string made_answer;
  auto a = std::async(std::launch::async, [&, asked = false]() mutable {
    return run_daemon(arguments(config_a, {"--node-seconds", "40", "--dns-listen", "127.0.0.1:" + std::to_string(free_port()), "--admin-listen",
                                           "127.0.0.1:" + std::to_string(admin_a)}),
                      [&](pid_t, const std::string& output) {
                        if (asked || !contains(output, "serving the admin API over HTTPS")) return;
                        asked = true;
                        const auto token = admin_session(admin_a);
                        made_answer = ask_https(admin_a, "/api/v1/zones", "POST",
                                                R"({"name":"example.com","primary":"ns1.example.com.","contact":"h.example.com.","ttl":300,)"
                                                R"("ns":["ns1.example.com."],"dnssec":true})",
                                                token);
                        made.set_value();
                      });
  });
  ASSERT_EQ(made.get_future().wait_for(std::chrono::seconds(60)), std::future_status::ready) << "a never served its admin API";
  ASSERT_TRUE(contains(made_answer, "201 ")) << made_answer;

  // b joins without dns.listen. Once it holds its share, its admin API reads the zones space as
  // b keeps it; asked again at each line it writes until the zone is there or b stops.
  std::string zones_b;
  const auto [status_b, output_b] = run_daemon(arguments(config_b, {"--node-seconds", "25", "--admin-listen", "127.0.0.1:" + std::to_string(admin_b)}),
                                               [&](pid_t, const std::string& output) {
                                                 if (contains(zones_b, "example.com.") || !contains(output, "this node holds its share")) return;
                                                 const auto token = admin_session(admin_b);
                                                 zones_b = ask_https(admin_b, "/api/v1/zones", "GET", {}, token);
                                               });
  const auto [status_a, output_a] = a.get();
  EXPECT_EQ(status_a, 0) << output_a;
  EXPECT_EQ(status_b, 0) << output_b;
  EXPECT_FALSE(contains(output_b, "answering DNS")) << output_b;
  EXPECT_TRUE(contains(output_b, "this node holds its share")) << output_b << output_a;
  EXPECT_TRUE(contains(zones_b, "200 ")) << zones_b;
  EXPECT_TRUE(contains(zones_b, "\"example.com.\"")) << zones_b << output_b;
}

// The outgoing HTTPS clients check a server against the system's roots, which the composition root
// names: Dannan 0.16 has no default and refuses the connection. A real call over TLS, unlike the
// other daemon tests' plain HTTP, and with no ca_file, unlike the trace source's own tests.
TEST(Daemon, ReadsItsAddressOverHttpsOnTheSystemsRoots) {
  Quiet quiet;
  using manannan::test::KeyKind;
  const manannan::test::TestChain chain(KeyKind::ecdsa, KeyKind::ecdsa);
  manannan::test::TlsServer trace(chain, 200, "h=x\nip=192.0.2.7\n");
  const Services services;
  const auto directory = work_directory("daemon-system-roots");
  const auto config = write_file(directory / "config.yaml",
                                 "manannan:\n  cadence: 1h\n  source: cloudflare_trace\n  registries: [aws_route53]\nsource:\n"
                                 "  cloudflare_trace:\n    endpoint: " +
                                     trace.url() + "\nregistry:\n  aws_route53:\n    endpoint: " + services.route53.url() +
                                     "\n    credentials: {access_key_id: AKID, secret_access_key: secret}\n"
                                     "    records: [{name: a.example.com, hosted_zone_id: Z1}]\n");
  const auto run = [&](const std::filesystem::path& roots) {
    ScopedEnvironment system("SSL_CERT_FILE", roots.string());
    return run_daemon({"--config", config.string(), "--cluster-state", (directory / "state").string(), "--node-seconds", "3", "--log-level", "debug"});
  };
  const auto [status, output] = run(write_file(directory / "roots.pem", chain.root_pem()));
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "source value is 192.0.2.7")) << output;

  // Roots that do not vouch for the server: refused.
  const auto [other_status, other_output] = run(write_file(directory / "others.pem", manannan::test::TestChain(KeyKind::ecdsa, KeyKind::ecdsa).root_pem()));
  EXPECT_EQ(other_status, 0) << other_output;
  EXPECT_FALSE(contains(other_output, "source value is")) << other_output;
  EXPECT_TRUE(contains(other_output, "trace request failed: ")) << other_output;
}

// Lugh's sign-on (Decisions 159 and 161): admin.issuers' access tokens are taken beside the local
// administrator's sessions, each at its own scopes here. The keys come over TLS from an issuer
// with an ML-DSA-65 certificate, which admin.issuer_ca vouches for, with the Suite's algorithms.
TEST(Daemon, TakesTheAccessTokensOfTheIssuersItTrusts) {
  Quiet quiet;
  ScopedEnvironment passphrase("MANANNAN_TEST_CUSTODY", "correct horse battery staple");
  const Services services;
  const auto directory = work_directory("daemon-issuers");
  const auto config = write_file(directory / "config.yaml", services.config());
  const auto state = (directory / "state").string();

  // One document is the issuer's discovery and its keys: each reader takes its own members.
  using manannan::test::KeyKind;
  const manannan::test::TestChain chain(KeyKind::ml_dsa_65, KeyKind::ml_dsa_65);
  manannan::test::TlsServer lugh_server(chain, 200, "{}");
  const auto issuer = lugh_server.url("");
  const auto key = dannan::identity::SigningKey::generate(dannan::identity::SigningAlgorithm::es256);
  auto document = lugh::client::testing::jwks(key, "k1");
  document["issuer"] = issuer;
  document["jwks_uri"] = issuer + "/jwks.json";
  lugh_server.answer_with(boost::json::serialize(document));
  const auto roots = write_file(directory / "issuer-ca.pem", chain.root_pem());
  // Trusted as well, and nothing answers there: its keys never come.
  const auto silent = "https://127.0.0.1:" + std::to_string(free_port());

  const auto token = [&](const std::string& from, const std::string& audience, const std::string& scope) {
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    return lugh::client::testing::sign_access_token(
        key, "k1",
        {{"iss", from}, {"sub", "u1"}, {"aud", audience}, {"client_id", "console"}, {"iat", now}, {"exp", now + 300}, {"jti", "j1"}, {"scope", scope}});
  };

  const std::vector<std::string> common{"--config", config.string(), "--cluster-state", state, "--cluster-custody-passphrase-env", "MANANNAN_TEST_CUSTODY"};
  const auto with = [&](std::vector<std::string> extra) {
    extra.insert(extra.end(), common.begin(), common.end());
    return extra;
  };
  auto [status, output] = run_daemon(with({"--init-custody"}));
  ASSERT_EQ(status, 0) << output;
  std::tie(status, output) = run_daemon({"admin-password", "admin", "--config", config.string(), "--cluster-state", state}, {}, "correct horse battery\n");
  ASSERT_EQ(status, 0) << output;

  write_file(config, services.config() + "admin:\n  issuers: [\"" + issuer + "\", \"" + silent + "\"]\n  issuer_ca: " + roots.string() + "\n");
  const int port = free_port();
  std::string read, written, other_scope, other_audience, garbage, unread, session;
  std::tie(status, output) = run_daemon(
      with({"--node-seconds", "15", "--admin-listen", "127.0.0.1:" + std::to_string(port)}), [&, asked = false](pid_t, const std::string& so_far) mutable {
        if (asked || !contains(so_far, "the admin API is ready")) return;
        asked = true;
        const auto zones = [&](const std::string& bearer) { return ask_https(port, "/api/v1/zones", "GET", {}, bearer); };
        // The keys are asked for at the start and come a moment later: 503 until then.
        const auto reader = token(issuer, "manannan", "manannan:read");
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(8);
        while ((read = zones(reader)).starts_with("503") && std::chrono::steady_clock::now() < until)
          std::this_thread::sleep_for(std::chrono::milliseconds(50));
        written = ask_https(port, "/api/v1/zones", "POST",
                            R"({"name":"example.com","primary":"ns1.example.com.","contact":"h.example.com.","ns":["ns1.example.com."]})", reader);
        other_scope = zones(token(issuer, "manannan", "lir:read"));
        other_audience = zones(token(issuer, "lir", "manannan:read"));
        garbage = zones("no.such.token");
        unread = zones(token(silent, "manannan", "manannan:read"));
        session = zones(admin_session(port));
      });
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(read.starts_with("200 ")) << read << "\n" << output;
  EXPECT_TRUE(written.starts_with("403 ")) << written;
  EXPECT_TRUE(other_scope.starts_with("403 ")) << other_scope;
  EXPECT_TRUE(other_audience.starts_with("401 ")) << other_audience;
  EXPECT_TRUE(garbage.starts_with("401 ")) << garbage;
  EXPECT_TRUE(unread.starts_with("503 ")) << unread;
  EXPECT_TRUE(session.starts_with("200 ")) << session;
  EXPECT_TRUE(contains(output, "the admin API takes access tokens from " + issuer)) << output;

  // An issuer is an https URL with a port that is one, and a CA with no issuer vouches for nothing.
  write_file(config, services.config());
  for (const std::string refused : {"http://127.0.0.1:1", "https://127.0.0.1:1x", "https://127.0.0.1:65536"}) {
    std::tie(status, output) = run_daemon(with({"--node-seconds", "1", "--admin-issuers", refused}));
    EXPECT_EQ(status, 2) << refused << "\n" << output;
    EXPECT_TRUE(contains(output, "admin.issuers")) << output;
  }
  std::tie(status, output) = run_daemon(with({"--node-seconds", "1", "--admin-issuer-ca", roots.string()}));
  EXPECT_EQ(status, 2) << output;
  EXPECT_TRUE(contains(output, "admin.issuer_ca")) << output;
}

TEST(Daemon, UpgradesAZeroFiveCustodyOnceAndThenStartsOnIt) {
  Quiet quiet;
  ScopedEnvironment passphrase("MANANNAN_TEST_CUSTODY", "correct horse battery staple");
  const Services services;
  const auto config = configuration("daemon-upgrade-custody", services.config());
  const auto state = config.parent_path() / "state";
  const std::string phrase = "correct horse battery staple";
  manannan::test::write_custody_v1(state, dannan::identity::Secret(std::vector<std::uint8_t>(32, 5)),
                                   dannan::identity::Secret(std::span(reinterpret_cast<const std::uint8_t*>(phrase.data()), phrase.size())));
  write_file(state / "identity" / "revocations", "DNNREV01 a 0.5 revocation set");
  const std::vector<std::string> custody{"--cluster-custody-passphrase-env", "MANANNAN_TEST_CUSTODY"};
  std::vector<std::string> upgrade{"upgrade-custody", "--config", config.string(), "--cluster-state", state.string()};

  // A word too many; no custody source named: nothing is changed.
  auto [status, output] = run_daemon({"upgrade-custody", "now", "--config", config.string(), "--cluster-state", state.string()});
  EXPECT_EQ(status, 2) << output;
  std::tie(status, output) = run_daemon(upgrade);
  EXPECT_EQ(status, 1) << output;
  EXPECT_TRUE(contains(output, "no key custody source")) << output;
  EXPECT_TRUE(std::filesystem::exists(state / "identity" / "revocations"));

  upgrade.insert(upgrade.end(), custody.begin(), custody.end());
  std::tie(status, output) = run_daemon(upgrade);
  ASSERT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "is upgraded to version 2")) << output;
  EXPECT_TRUE(contains(output, "the 0.5 revocation set is kept as")) << output;
  EXPECT_FALSE(std::filesystem::exists(state / "identity" / "revocations"));
  EXPECT_TRUE(std::filesystem::exists(state / "identity" / "revocations.v1"));
  // Again: nothing to do.
  std::tie(status, output) = run_daemon(upgrade);
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "is version 2 already")) << output;

  // The node starts on it, its store open.
  std::vector<std::string> run{"--config", config.string(), "--cluster-state", state.string(), "--node-seconds", "3"};
  run.insert(run.end(), custody.begin(), custody.end());
  std::tie(status, output) = run_daemon(run);
  EXPECT_EQ(status, 0) << output;
  EXPECT_FALSE(contains(output, "no key custody")) << output;
}

// A version 1 custody that does not open under the passphrase given is left as it was.
TEST(Daemon, LeavesACustodyItCannotOpen) {
  Quiet quiet;
  ScopedEnvironment passphrase("MANANNAN_TEST_CUSTODY", "not the passphrase it was made under");
  const Services services;
  const auto config = configuration("daemon-upgrade-wrong", services.config());
  const auto state = config.parent_path() / "state";
  const std::string phrase = "correct horse battery staple";
  manannan::test::write_custody_v1(state, dannan::identity::Secret(std::vector<std::uint8_t>(32, 5)),
                                   dannan::identity::Secret(std::span(reinterpret_cast<const std::uint8_t*>(phrase.data()), phrase.size())));
  const auto [status, output] = run_daemon(
      {"upgrade-custody", "--config", config.string(), "--cluster-state", state.string(), "--cluster-custody-passphrase-env", "MANANNAN_TEST_CUSTODY"});
  EXPECT_EQ(status, 1) << output;
  EXPECT_TRUE(contains(output, "manannan upgrade-custody: ")) << output;
  std::ifstream input(state / "identity" / "custody", std::ios::binary);
  char magic[8] = {};
  input.read(magic, sizeof(magic));
  EXPECT_EQ(std::string(magic, sizeof(magic)), "DNNKEY01");
}

// Handed an acceptor store, a node of one founds the zone serials' agreement through its own
// serve() path, the founding a round of that space's acceptors, and journals zone changes.
TEST(Daemon, FoundsTheSerialsAgreementFromTheStoreItIsHanded) {
  Quiet quiet;
  ScopedEnvironment passphrase("MANANNAN_TEST_CUSTODY", "correct horse battery staple");
  const Services services;
  const auto config = configuration("daemon-serials", services.config());
  const auto state = (config.parent_path() / "state").string();
  const std::vector<std::string> custody{"--cluster-custody-passphrase-env", "MANANNAN_TEST_CUSTODY"};
  std::vector<std::string> init{"--config", config.string(), "--cluster-state", state, "--init-custody"};
  init.insert(init.end(), custody.begin(), custody.end());
  auto [status, output] = run_daemon(init);
  ASSERT_EQ(status, 0) << output;
  std::vector<std::string> run{"--config", config.string(), "--cluster-state", state, "--node-seconds", "3"};
  run.insert(run.end(), custody.begin(), custody.end());
  std::tie(status, output) = run_daemon(run, {}, {}, MANANNAN_TEST_SERIALS_DAEMON);
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "zone changes are journalled under the serials the cluster agrees on")) << output;
  EXPECT_FALSE(contains(output, "zone changes are not journalled")) << output;
}

TEST(Daemon, ServesTheAdminApiOnlyWhereItIsToldTo) {
  Quiet quiet;
  ScopedEnvironment passphrase("MANANNAN_TEST_CUSTODY", "correct horse battery staple");
  const Services services;
  const auto config = configuration("daemon-admin", services.config());
  const auto state = (config.parent_path() / "state").string();
  const std::vector<std::string> custody{"--cluster-custody-passphrase-env", "MANANNAN_TEST_CUSTODY"};
  std::vector<std::string> init{"--config", config.string(), "--cluster-state", state, "--init-custody"};
  init.insert(init.end(), custody.begin(), custody.end());
  auto [status, output] = run_daemon(init);
  ASSERT_EQ(status, 0) << output;

  // The local administrator's password, left for the node; a short one, or no name, refused.
  std::tie(status, output) = run_daemon({"admin-password", "admin", "--config", config.string(), "--cluster-state", state}, {}, "short\n");
  EXPECT_EQ(status, 1) << output;
  EXPECT_TRUE(contains(output, "at least 12 characters")) << output;
  std::tie(status, output) = run_daemon({"admin-password", "--config", config.string(), "--cluster-state", state}, {}, "correct horse battery\n");
  EXPECT_EQ(status, 2) << output;
  std::tie(status, output) = run_daemon({"admin-password", "two words", "--config", config.string(), "--cluster-state", state}, {}, "correct horse battery\n");
  EXPECT_EQ(status, 1) << output;
  std::tie(status, output) = run_daemon({"admin-password", "admin", "--config", config.string(), "--cluster-state", state}, {}, "correct horse battery\n");
  ASSERT_EQ(status, 0) << output;
  EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(state) / "admin-password"));

  // HTTPS with a certificate the node made: nobody without a session; the local administrator signs in.
  const int port = free_port();
  std::string nobody, signed_in, status_read, nodes_read;
  std::vector<std::string> run{
      "--config", config.string(), "--cluster-state", state, "--node-seconds", "30", "--admin-listen", "127.0.0.1:" + std::to_string(port)};
  run.insert(run.end(), custody.begin(), custody.end());
  // Up until the asks are answered, however long a signing-in takes: then stopped.
  std::tie(status, output) = run_daemon(run, [&, asked = false](pid_t child, const std::string& so_far) mutable {
    if (!asked && contains(so_far, "serving the admin API over HTTPS")) {
      asked = true;
      nobody = ask_https(port, "/api/v1/zones");
      signed_in = ask_https(port, "/session", "POST", R"({"username":"admin","password":"correct horse battery"})");
      const auto at = signed_in.find(R"("token":")");
      if (at != std::string::npos) {
        const auto value = signed_in.substr(at + 9);
        const auto token = value.substr(0, value.find('"'));
        status_read = ask_https(port, "/api/v1/status", "GET", {}, token);
        nodes_read = ask_https(port, "/api/v1/nodes", "GET", {}, token);
      }
      ::kill(child, SIGTERM);
    }
  });
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "made the admin API's self-signed certificate, SHA-256 fingerprint ")) << output;
  EXPECT_TRUE(contains(output, "serving the admin API over HTTPS on 127.0.0.1 port " + std::to_string(port))) << output;
  EXPECT_TRUE(contains(output, "the local administrator is now admin, for every node")) << output;
  EXPECT_FALSE(std::filesystem::exists(std::filesystem::path(state) / "admin-password"));
  EXPECT_TRUE(contains(nobody, "401 ")) << nobody;
  EXPECT_TRUE(contains(nobody, "\"unauthorized\"")) << nobody;
  EXPECT_TRUE(contains(signed_in, "200 ")) << signed_in;
  EXPECT_TRUE(contains(signed_in, "\"subject\":\"local:admin\"")) << signed_in;
  // Signed in, the cluster as this node sees it: its status, and itself among the nodes.
  EXPECT_TRUE(contains(status_read, "200 ")) << status_read;
  EXPECT_TRUE(contains(status_read, std::string("\"version\":\"") + manannan::version)) << status_read;
  EXPECT_TRUE(contains(status_read, "\"sealed_older\":{")) << status_read;
  // With no durable acceptor store handed in, the serials' agreement is neither served nor founded,
  // and the node says why it journals nothing (Decision 102).
  EXPECT_TRUE(contains(status_read, "\"journal\":{\"journalled\":false,\"why\":\"no durable acceptor store")) << status_read;
  EXPECT_TRUE(contains(output, "zone changes are not journalled: no durable acceptor store")) << output;
  EXPECT_TRUE(contains(nodes_read, "200 ")) << nodes_read;
  EXPECT_TRUE(contains(nodes_read, "\"active\":true")) << nodes_read;
  // Kept for the next start; with admin.local off, the local administrator cannot sign in. Serving DNS
  // too, the API shares the DNS server's zones (a space is opened once per node).
  run.push_back("--admin-local=false");
  run.push_back("--dns-listen");
  run.push_back("127.0.0.1:" + std::to_string(free_port()));
  std::string off;
  // A record it cannot read is left for the operator; a reload looks again.
  write_file(std::filesystem::path(state) / "admin-password", "not a record");
  std::tie(status, output) = run_daemon(run, [&, asked = false, reloaded = false](pid_t child, const std::string& so_far) mutable {
    if (!asked && contains(so_far, "serving the admin API over HTTPS")) {
      asked = true;
      off = ask_https(port, "/session", "POST", R"({"username":"admin","password":"correct horse battery"})");
      ::kill(child, SIGHUP);
    }
    if (!reloaded && contains(so_far, "reload: retrying every record now")) {
      reloaded = true;
      ::kill(child, SIGTERM);
    }
  });
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "using the admin API's self-signed certificate")) << output;
  EXPECT_TRUE(contains(output, "the local administrator's sign-in is off")) << output;
  EXPECT_TRUE(contains(off, "401 ")) << off;
  EXPECT_TRUE(contains(off, "\"unauthorized\"")) << off;
  EXPECT_TRUE(contains(output, "admin-password: set it again with manannan admin-password")) << output;
  EXPECT_TRUE(contains(output, "reload: retrying every record now")) << output;
  std::filesystem::remove(std::filesystem::path(state) / "admin-password");
  // A state directory it cannot write to.
  std::tie(status, output) =
      run_daemon({"admin-password", "admin", "--config", config.string(), "--cluster-state", state + "/missing/deeper"}, {}, "correct horse battery\n");
  EXPECT_EQ(status, 1) << output;
  EXPECT_TRUE(contains(output, "cannot write ")) << output;

  // A port another holds ends the start.
  {
    const int held = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(held, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(::bind(held, reinterpret_cast<sockaddr*>(&address), sizeof address), 0);
    ASSERT_EQ(::listen(held, 1), 0);
    socklen_t size = sizeof address;
    ASSERT_EQ(::getsockname(held, reinterpret_cast<sockaddr*>(&address), &size), 0);
    std::vector<std::string> taken{
        "--config", config.string(), "--cluster-state", state, "--node-seconds", "1", "--admin-listen", "127.0.0.1:" + std::to_string(ntohs(address.sin_port))};
    taken.insert(taken.end(), custody.begin(), custody.end());
    std::tie(status, output) = run_daemon(taken);
    ::close(held);
    EXPECT_NE(status, 0) << output;
    EXPECT_TRUE(contains(output, "cannot listen for the admin API on 127.0.0.1:")) << output;
  }

  // Never on a public address unless opened; a certificate needs its key.
  std::tie(status, output) = run_daemon({"--config", config.string(), "--cluster-state", state, "--admin-listen", "192.0.2.1:8443"});
  EXPECT_EQ(status, 2) << output;
  EXPECT_TRUE(contains(output, "admin.listen")) << output;
  std::tie(status, output) = run_daemon({"--config", config.string(), "--cluster-state", state, "--admin-listen", "127.0.0.1"});
  EXPECT_EQ(status, 2) << output;
  EXPECT_TRUE(contains(output, "admin.listen")) << output;
  std::tie(status, output) =
      run_daemon({"--config", config.string(), "--cluster-state", state, "--admin-listen", "127.0.0.1:8443", "--admin-certificate", "/nonexistent.crt"});
  EXPECT_EQ(status, 2) << output;
  EXPECT_TRUE(contains(output, "admin.key")) << output;
  // Opened, it may (this run has no custody, so it goes no further than the settings).
  std::tie(status, output) =
      run_daemon({"--config", config.string(), "--cluster-state", state, "--node-seconds", "1", "--admin-listen", "192.0.2.1:8443", "--admin-public=true"});
  EXPECT_EQ(status, 0) << output;
  // Without custody there is no store, so nothing to serve.
  std::tie(status, output) = run_daemon(
      {"--config", config.string(), "--cluster-state", state + "-bare", "--node-seconds", "1", "--admin-listen", "127.0.0.1:" + std::to_string(free_port())});
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "the admin API is not served: it needs the store")) << output;
}

// How many times `part` stands in `text`.
int times(const std::string& text, const std::string& part) {
  int count = 0;
  for (auto at = text.find(part); at != std::string::npos; at = text.find(part, at + part.size())) ++count;
  return count;
}

std::string add_registry_record(int port, const std::string& name) {
  const auto token = admin_session(port);
  const auto nodes = ask_https(port, "/api/v1/nodes", "GET", {}, token);
  const auto at = nodes.find(R"("id":")");
  if (at == std::string::npos) return nodes;
  return ask_https(port, "/api/v1/upstreams/aws_route53/records", "POST",
                   R"({"node":")" + nodes.substr(at + 6, 32) + R"(","record":{"name":")" + name + R"(","hosted_zone_id":"Z1"}})", token);
}

// A node as the daemon's root builds it, serving DNS and the admin API, with
// node_faults.cpp preloaded into the daemon alone. Every store write first
// moves the counters file, so while that file cannot be replaced the store
// refuses every write.
class FaultyNode {
 public:
  // `more` is added to its configuration.
  explicit FaultyNode(const std::string& name, const std::string& more = "")
      : _config(configuration(name, _services.config() + more)),
        _state(_config.parent_path() / "state"),
        _counters(_state / "identity" / "counters"),
        _preload("LD_PRELOAD", MANANNAN_TEST_NODE_FAULTS),
        _watched("MANANNAN_TEST_REFUSE_RENAME", _counters.string()),
        _asan("ASAN_OPTIONS", asan_options()) {}

  // Its custody, and its administrator's password left for it.
  std::pair<int, std::string> make() {
    auto made = run_daemon(arguments({"--init-custody"}));
    if (made.first != 0) return made;
    return run_daemon({"admin-password", "admin", "--config", _config.string(), "--cluster-state", _state.string()}, {}, "correct horse battery\n");
  }

  // Runs until an act ends it, or `seconds` pass.
  std::pair<int, std::string> run(int seconds, std::vector<Act> acts) {
    return run_daemon(arguments({"--node-seconds", std::to_string(seconds), "--dns-listen", "127.0.0.1:" + std::to_string(_dns), "--admin-listen",
                                 "127.0.0.1:" + std::to_string(_admin)}),
                      in_turn(std::move(acts)));
  }

  // As run, the admin API on `second` too, bound after its own port.
  std::pair<int, std::string> run_with_second_admin(int seconds, int second, std::vector<Act> acts) {
    return run_daemon(arguments({"--node-seconds", std::to_string(seconds), "--dns-listen", "127.0.0.1:" + std::to_string(_dns), "--admin-listen",
                                 "127.0.0.1:" + std::to_string(_admin), "--admin-listen", "127.0.0.1:" + std::to_string(second)}),
                      in_turn(std::move(acts)));
  }

  // As run, with no DNS listener: a member that serves nothing.
  std::pair<int, std::string> run_without_dns(int seconds, std::vector<Act> acts) {
    return run_daemon(arguments({"--node-seconds", std::to_string(seconds), "--admin-listen", "127.0.0.1:" + std::to_string(_admin)}),
                      in_turn(std::move(acts)));
  }

  void refuse() const { write_file(_counters.string() + ".refuse", ""); }
  void accept() const { std::filesystem::remove(_counters.string() + ".refuse"); }
  // The writes refused so far, as the preloaded library counted them.
  int refusals() const {
    std::ifstream input(_counters.string() + ".refused");
    int count = 0;
    for (std::string line; std::getline(input, line);) ++count;
    return count;
  }

  // The RCODE of the answer for example.com's SOA.
  int ask() const { return ask_udp(_dns, {0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 6, 0, 1}); }
  // The RCODE of the answer to `query`, ID 0x1234, over UDP.
  int ask(const std::vector<std::uint8_t>& query) const { return ask_udp(_dns, query); }
  // The answer to `query`, ID 0x1234, over UDP: the reply, or nothing.
  std::vector<std::uint8_t> answer(const std::vector<std::uint8_t>& query) const { return answer_udp(_dns, query); }

  // Made `seconds` ago, by the shifted wall clock: its custody, and example.com. made signed and
  // loaded again, so that its DNSKEY set is signed by the key-signing key then. The last run.
  std::pair<int, std::string> make_signed_zone_back(long seconds) {
    const ScopedEnvironment back("MANANNAN_TEST_CLOCK_BACK", std::to_string(seconds));
    auto made = make();
    if (made.first != 0) return made;
    std::string record, zone;
    auto ran = run(
        60,
        {{[](const std::string& so_far) { return contains(so_far, "ceremony 1 closed") && takes_records(so_far); },
          [&](pid_t) { record = add_record("a.example.com"); }},
         {[](const std::string& so_far) { return contains(so_far, "set aws_route53:a.example.com"); }, [&](pid_t) { zone = make_zone("example.com.", true); }},
         {[](const std::string& so_far) { return contains(so_far, "serving 1 zones: example.com."); }, [](pid_t child) { ::kill(child, SIGHUP); }},
         {[](const std::string& so_far) { return contains(so_far, "the DNSKEY set of example.com. is signed by the key-signing key"); },
          [](pid_t child) { ::kill(child, SIGTERM); }}});
    ran.second += "\nadding the record: " + record + "\nmaking the zone: " + zone;
    return ran;
  }

  // Adds a record to its registry through the admin API: the answer.
  std::string add_record(const std::string& name) const { return add_registry_record(_admin, name); }

  // Makes a zone through the admin API, signed in as the administrator: the last answer.
  std::string make_zone(const std::string& zone, bool dnssec) const {
    return admin_post("/api/v1/zones", R"({"name":")" + zone +
                                           R"(","primary":"ns1.example.com.","contact":"h.example.com.","ttl":300,"ns":["ns1.example.com."],)" +
                                           (dnssec ? R"("dnssec":true})" : R"("dnssec":false})"));
  }

  // A request to the admin API, signed in as the administrator, with `if_match` when it is given: the last answer.
  std::string admin_ask(const std::string& method, const std::string& path, const std::string& body, const std::string& if_match) const {
    const auto session = ask_https(_admin, "/session", "POST", R"({"username":"admin","password":"correct horse battery"})");
    const auto between = [&](const std::string& from, char to) {
      const auto at = session.find(from);
      if (at == std::string::npos) return std::string();
      const auto start = at + from.size();
      return session.substr(start, session.find(to, start) - start);
    };
    const auto token = between(R"("token":")", '"');
    if (token.empty()) return session;
    return ask_https(_admin, path, method, body, token, if_match);
  }

  // A GET to the admin listener with no credential: the answer.
  std::string open_ask(const std::string& path) const { return ask_https(_admin, path); }

  // A POST to the admin API, signed in as the administrator: the last answer.
  std::string admin_post(const std::string& path, const std::string& body) const { return admin_ask("POST", path, body, {}); }

 private:
  // The address sanitizer does not start behind another preloaded library unless told to.
  static std::string asan_options() {
    const char* set = std::getenv("ASAN_OPTIONS");
    return (set ? std::string(set) + ":" : std::string()) + "verify_asan_link_order=0";
  }
  std::vector<std::string> arguments(const std::vector<std::string>& more) const {
    std::vector<std::string> all{"--config", _config.string(), "--cluster-state", _state.string(), "--cluster-custody-passphrase-env", "MANANNAN_TEST_CUSTODY"};
    all.insert(all.end(), more.begin(), more.end());
    return all;
  }

  Quiet _quiet;
  ScopedEnvironment _passphrase{"MANANNAN_TEST_CUSTODY", "correct horse battery staple"};
  const Services _services;
  std::filesystem::path _config;
  std::filesystem::path _state;
  std::filesystem::path _counters;
  ScopedEnvironment _preload;
  ScopedEnvironment _watched;
  ScopedEnvironment _asan;
  int _dns = free_port();
  int _admin = free_port();
};

// Ready means serving: while the second admin listener's bind is held, a zone
// made through the first is loaded, and that load reads the store, yet the
// admin API is not said to be ready, by the log or by /ready, until every
// listener serves.
TEST(Daemon, SaysTheAdminApiIsReadyOnlyOnceEveryListenerServes) {
  FaultyNode node("daemon-admin-ready-held");
  auto [status, output] = node.make();
  ASSERT_EQ(status, 0) << output;

  const int second = free_port();
  const auto released = work_directory("daemon-admin-ready-held-release") / "released";
  const ScopedEnvironment hold("MANANNAN_TEST_HOLD_BIND", std::to_string(second) + ":" + released.string());
  const std::string admin_up = "the admin API is ready: its store can be read";
  const std::string second_serving = "serving the admin API over HTTPS on 127.0.0.1 port " + std::to_string(second);
  std::string zone, held, served;
  std::tie(status, output) =
      node.run_with_second_admin(60, second,
                                 {{[](const std::string& so_far) {
                                     return contains(so_far, "the local administrator is now admin") && contains(so_far, "serving the admin API over HTTPS");
                                   },
                                   [&](pid_t) { zone = node.make_zone("example.com.", false); }},
                                  {[](const std::string& so_far) { return contains(so_far, "serving 1 zones: example.com."); },
                                   [&](pid_t) {
                                     held = node.open_ask("/ready");
                                     write_file(released, "");
                                   }},
                                  {[&](const std::string& so_far) { return contains(so_far, second_serving) && contains(so_far, admin_up); },
                                   [&](pid_t child) {
                                     served = node.open_ask("/ready");
                                     ::kill(child, SIGTERM);
                                   }}});
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(zone, "201 ")) << zone;
  EXPECT_TRUE(contains(held, "503 ") && contains(held, "manannan.admin")) << held;
  EXPECT_FALSE(contains(served, "manannan.admin")) << served;
  const auto serving_at = output.find(second_serving);
  const auto ready_at = output.find(admin_up);
  ASSERT_NE(serving_at, std::string::npos) << output;
  ASSERT_NE(ready_at, std::string::npos) << output;
  EXPECT_GT(ready_at, serving_at) << output;
}

TEST(Daemon, StartsOverAStoreThatRefusesItsFirstWrites) {
  FaultyNode node("daemon-refused-start");
  auto [status, output] = node.make();
  ASSERT_EQ(status, 0) << output;

  const std::string registries = "the configuration's registries cannot be put in the store";
  const std::vector<std::string> warnings{"this node's sealing key cannot be published", "this node's zone-signing keys cannot be published",
                                          "the local administrator's password cannot be put in the store", registries};
  const std::vector<std::string> landings{"this node's zone-signing key is published", "the local administrator is now admin",
                                          "the upstream targets in the store: 1", "key-signing key: ceremony 1 closed"};
  std::string while_refused, zone;
  int refusals = 0, empty = -1, served = -1;
  node.refuse();
  std::tie(status, output) = node.run(60, {// Refused at the start, and again when the first service cycle tries it.
                                           {[&](const std::string& so_far) { return times(so_far, registries) == 2; },
                                            [&](pid_t child) {
                                              empty = node.ask();
                                              refusals = node.refusals();
                                              node.accept();
                                              ::kill(child, SIGHUP);
                                            }},
                                           {[&](const std::string& so_far) {
                                              if (while_refused.empty()) while_refused = so_far;
                                              return std::all_of(landings.begin(), landings.end(), [&](const auto& line) { return contains(so_far, line); });
                                            },
                                            [&](pid_t) { zone = node.make_zone("example.com.", true); }},
                                           {[](const std::string& so_far) { return contains(so_far, "serving 1 zones: example.com."); },
                                            [&](pid_t child) {
                                              served = node.ask();
                                              ::kill(child, SIGTERM);
                                            }}});
  EXPECT_EQ(status, 0) << output;
  // Up with nothing written: each write warned of, none landed, every query answered REFUSED.
  EXPECT_GE(refusals, static_cast<int>(warnings.size())) << output;
  for (const auto& line : warnings) EXPECT_TRUE(contains(while_refused, line)) << line << "\n" << output;
  for (const auto& line : landings) EXPECT_FALSE(contains(while_refused, line)) << line << "\n" << output;
  EXPECT_EQ(empty, 5) << output;
  // Accepted again: every one lands with no restart, and the node serves.
  for (const auto& line : landings) EXPECT_TRUE(contains(output, line)) << line << "\n" << output;
  EXPECT_TRUE(contains(zone, "201 ")) << zone << "\n" << output;
  EXPECT_EQ(served, 0) << output;
}

TEST(Daemon, RollsItsZoneSigningKeyOnceTheStoreTakesItsWrites) {
  FaultyNode node("daemon-refused-rollover");
  int status = -1;
  std::string output;
  {
    // Ninety-one days ago: a zone signed, with the next key in its DNSKEY set.
    const ScopedEnvironment back("MANANNAN_TEST_CLOCK_BACK", std::to_string(91 * 86400));
    std::tie(status, output) = node.make();
    ASSERT_EQ(status, 0) << output;
    std::string record, signed_zone, unsigned_zone;
    std::tie(status, output) =
        node.run(60, {{[](const std::string& so_far) { return contains(so_far, "ceremony 1 closed") && takes_records(so_far); },
                       [&](pid_t) { record = node.add_record("a.example.com"); }},
                      {[](const std::string& so_far) { return contains(so_far, "set aws_route53:a.example.com"); },
                       [&](pid_t) { signed_zone = node.make_zone("example.com.", true); }},
                      // A cycle records the address, and the zones are loaded again: then the set is signed.
                      {[](const std::string& so_far) { return contains(so_far, "serving 1 zones: example.com."); }, [](pid_t child) { ::kill(child, SIGHUP); }},
                      // One more load, for an unsigned zone: the rollover sees the next key in every signed set.
                      {[](const std::string& so_far) { return contains(so_far, "the DNSKEY set of example.com. is signed by the key-signing key"); },
                       [&](pid_t) { unsigned_zone = node.make_zone("example.net.", false); }},
                      {[](const std::string& so_far) { return contains(so_far, "serving 2 zones"); }, [](pid_t child) { ::kill(child, SIGTERM); }}});
    ASSERT_EQ(status, 0) << output;
    ASSERT_TRUE(contains(record, "201 ")) << record << "\n" << output;
    ASSERT_TRUE(contains(signed_zone, "201 ")) << signed_zone << "\n" << output;
    ASSERT_TRUE(contains(unsigned_zone, "201 ")) << unsigned_zone << "\n" << output;
    ASSERT_TRUE(contains(output, "serving 2 zones")) << output;
    ASSERT_EQ(node.refusals(), 0);
  }

  // Its period is over now. The first load knows no signed set yet; the second, a minute on, rolls.
  const std::string refused = "this node's zone-signing keys cannot be published, and will be tried again";
  const std::string rolled = "this node's zone-signing key rolled to generation 1";
  std::string while_refused;
  int refusals = 0, before = -1, after = -1;
  node.refuse();
  std::tie(status, output) = node.run(150, {{[&](const std::string& so_far) { return times(so_far, refused) == 2; },
                                             [&](pid_t child) {
                                               before = node.ask();
                                               refusals = node.refusals();
                                               node.accept();
                                               ::kill(child, SIGHUP);
                                             }},
                                            {[&](const std::string& so_far) {
                                               if (while_refused.empty()) while_refused = so_far;
                                               return contains(so_far, rolled);
                                             },
                                             [&](pid_t child) {
                                               after = node.ask();
                                               ::kill(child, SIGTERM);
                                             }}});
  EXPECT_EQ(status, 0) << output;
  // Refused: the process up, the old key kept, the zone answered.
  EXPECT_GE(refusals, 2) << output;
  EXPECT_EQ(times(while_refused, refused), 2) << output;
  EXPECT_FALSE(contains(while_refused, "rolled to generation")) << output;
  EXPECT_EQ(before, 0) << output;
  // Accepted: rolled, once, and the zone still answered.
  EXPECT_TRUE(contains(output, rolled)) << output;
  EXPECT_EQ(times(output, "rolled to generation"), 1) << output;
  EXPECT_EQ(after, 0) << output;
}

// A node that serves no DNS still holds its share (Decision 73): it publishes
// its sealing key and makes the key of a cluster of one, but holds no
// zone-signing key.
TEST(Daemon, ANonServingNodePublishesItsSealingKeyAndNoZoneSigningKey) {
  FaultyNode node("daemon-non-serving");
  auto [status, output] = node.make();
  ASSERT_EQ(status, 0) << output;
  std::tie(status, output) = node.run_without_dns(
      40, {{[](const std::string& so_far) { return contains(so_far, "key-signing key: ceremony 1 closed"); }, [](pid_t child) { ::kill(child, SIGTERM); }}});
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "key-signing key: ceremony 1 closed: the key-signing key, generation 1, 1 of 1")) << output;
  EXPECT_FALSE(contains(output, "zone-signing key is published")) << output;
}

// Its share signs: a signed zone's DNSKEY set is signed by the key a
// non-serving node holds alone.
TEST(Daemon, ANonServingHolderSignsItsPart) {
  FaultyNode node("daemon-non-serving-signs");
  auto [status, output] = node.make();
  ASSERT_EQ(status, 0) << output;
  std::string zone;
  std::tie(status, output) =
      node.run_without_dns(60, {{[](const std::string& so_far) {
                                   return contains(so_far, "key-signing key: ceremony 1 closed") && contains(so_far, "serving the admin API over HTTPS");
                                 },
                                 [&](pid_t) { zone = node.make_zone("example.com.", true); }},
                                {[](const std::string& so_far) { return contains(so_far, "the DNSKEY set of example.com. is signed by the key-signing key"); },
                                 [](pid_t child) { ::kill(child, SIGTERM); }}});
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(zone, "201 ")) << zone << "\n" << output;
  EXPECT_TRUE(contains(output, "signed its part of the DNSKEY set of example.com.")) << output;
}

// Update keys are sealed only to the serving nodes (Decision 73): a node
// without DNS, alone, has no node to seal a new one to, and makes none.
TEST(Daemon, ANodeWithoutDnsMakesNoUpdateKey) {
  FaultyNode node("daemon-non-serving-keys");
  auto [status, output] = node.make();
  ASSERT_EQ(status, 0) << output;
  std::string zone, key;
  std::tie(status, output) = node.run_without_dns(
      40, {{[](const std::string& so_far) {
              return contains(so_far, "key-signing key: ceremony 1 closed") && contains(so_far, "serving the admin API over HTTPS");
            },
            [&](pid_t child) {
              zone = node.make_zone("example.com.", false);
              key = node.admin_post("/api/v1/zones/example.com./keys", R"({"name":"acme.example.com","subtree":"_acme-challenge.example.com","lifetime":600})");
              ::kill(child, SIGTERM);
            }}});
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(zone, "201 ")) << zone << "\n" << output;
  EXPECT_TRUE(contains(key, "503 ")) << key << "\n" << output;
  EXPECT_TRUE(contains(key, "no_sealing_key")) << key << "\n" << output;
}

// An update key's roll through the node's admin API: a key no node keeps an
// ini for is refused unless external, and an external roll is staged with
// the node's own sealer to the serving nodes, its next secret given once.
TEST(Daemon, RollsAnUpdateKeyThroughTheAdminApi) {
  FaultyNode node("daemon-key-roll");
  auto [status, output] = node.make();
  ASSERT_EQ(status, 0) << output;
  std::string zone, key, plain, external;
  std::tie(status, output) =
      node.run(40, {{[](const std::string& so_far) {
                       return contains(so_far, "key-signing key: ceremony 1 closed") && contains(so_far, "serving the admin API over HTTPS");
                     },
                     [&](pid_t child) {
                       zone = node.make_zone("example.com.", false);
                       key = node.admin_post("/api/v1/zones/example.com./keys", R"({"name":"acme.example.com"})");
                       plain = node.admin_post("/api/v1/zones/example.com./keys/acme.example.com./roll", "{}");
                       external = node.admin_post("/api/v1/zones/example.com./keys/acme.example.com./roll", R"({"external":true})");
                       ::kill(child, SIGTERM);
                     }}});
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(zone, "201 ")) << zone << "\n" << output;
  EXPECT_TRUE(contains(key, "201 ")) << key << "\n" << output;
  EXPECT_TRUE(contains(plain, "409 ")) << plain << "\n" << output;
  EXPECT_TRUE(contains(plain, "roll_refused")) << plain << "\n" << output;
  EXPECT_TRUE(contains(external, "202 ")) << external << "\n" << output;
  EXPECT_TRUE(contains(external, R"("state":"waiting")")) << external << "\n" << output;
  EXPECT_TRUE(contains(external, R"("secret":")")) << external << "\n" << output;
  // The answer that carries a secret is never cached.
  EXPECT_TRUE(contains(external, "\nCache-Control: no-store")) << external;
}

// The certbot inis of update_keys (Decision 74): on a node without DNS none is
// kept, since it holds no update key; with DNS, one it can rewrite is kept and
// one without its secret line is said and dropped.
TEST(Daemon, KeepsTheCertbotInisItCanRewriteAndSaysWhichItCannot) {
  namespace fs = std::filesystem;
  const auto inis = work_directory("daemon-certbot-inis-files");
  fs::permissions(inis, fs::perms::owner_all);
  const auto good = write_file(inis / "good.ini", "dns_rfc2136_secret = b2xk\n");
  const auto bad = write_file(inis / "bad.ini", "dns_rfc2136_name = acme\n");
  for (const auto& path : {good, bad}) fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write);
  FaultyNode node("daemon-certbot-inis",
                  "update_keys:\n  acme.example.com:\n    certbot_ini: " + good.string() + "\n  other.example.com:\n    certbot_ini: " + bad.string() + "\n");
  auto [status, output] = node.make();
  ASSERT_EQ(status, 0) << output;
  const std::string unkept = " is not kept through its rolls: this node does not serve DNS with key custody, so it holds no update key";
  std::tie(status, output) =
      node.run_without_dns(40, {{[&](const std::string& so_far) { return contains(so_far, bad.string() + " of the update key other.example.com." + unkept); },
                                 [](pid_t child) { ::kill(child, SIGTERM); }}});
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "the certbot ini " + good.string() + " of the update key acme.example.com." + unkept)) << output;
  const std::string kept = "the certbot ini " + good.string() + " is kept through the rolls of the update key acme.example.com";
  // In the order of their keys: the one dropped is said after the one kept.
  const std::string dropped =
      "the certbot ini " + bad.string() + " of the update key other.example.com. is not kept through its rolls: the ini has no dns_rfc2136_secret line";
  std::tie(status, output) =
      node.run(40, {{[&](const std::string& so_far) { return contains(so_far, dropped); }, [](pid_t child) { ::kill(child, SIGTERM); }}});
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, kept)) << output;
  EXPECT_TRUE(contains(output, dropped)) << output;
}

// The node's own key holding and registry, as the root wires them to the
// admin API: it is never asked to retire or forget itself, nor forgets a node
// not in the roster; a registry record is bound only to a member, checked as
// its registry checks entries, added once and kept after.
TEST(Daemon, WiresRetirementForgettingAndRegistryRecordsToTheAdminApi) {
  FaultyNode node("daemon-admin-wiring");
  auto [status, output] = node.make();
  ASSERT_EQ(status, 0) << output;
  std::string nodes, retire_self, forget_self, forget_stranger, stranger, unchecked, added, again, listed, removed, settings, bad_settings, unknown,
      kept_registry;
  std::tie(status, output) =
      node.run(40, {{[](const std::string& so_far) {
                       return contains(so_far, "key-signing key: ceremony 1 closed") && contains(so_far, "serving the admin API over HTTPS");
                     },
                     [&](pid_t) {
                       nodes = node.admin_ask("GET", "/api/v1/nodes", {}, {});
                       const auto at = nodes.find(R"("id":")");
                       const std::string self = at == std::string::npos ? std::string(32, '0') : nodes.substr(at + 6, 32);
                       const std::string other(32, 'c');
                       // These routes take no body.
                       retire_self = node.admin_ask("POST", "/api/v1/nodes/" + self + "/retire", {}, {});
                       forget_self = node.admin_ask("POST", "/api/v1/nodes/" + self + "/forget", {}, {});
                       forget_stranger = node.admin_ask("POST", "/api/v1/nodes/" + other + "/forget", {}, {});
                       const auto record = [&](const std::string& id, const std::string& body) {
                         return node.admin_post("/api/v1/upstreams/aws_route53/records", R"({"node":")" + id + R"(","record":)" + body + "}");
                       };
                       stranger = record(other, R"({"name":"b.example.com","hosted_zone_id":"Z1"})");
                       unchecked = record(self, R"({"name":"b.example.com"})");
                       added = record(self, R"({"name":"b.example.com","hosted_zone_id":"Z1"})");
                       again = record(self, R"({"name":"b.example.com","hosted_zone_id":"Z1"})");
                       // Listed, then removed: the node deletes it at its registry once its service no longer keeps it.
                       listed = node.admin_ask("GET", "/api/v1/upstreams", {}, {});
                       const auto digest_at = added.find(R"("digest":")");
                       const std::string digest = digest_at == std::string::npos ? std::string("none") : added.substr(digest_at + 10, 64);
                       kept_registry = node.admin_ask("DELETE", "/api/v1/upstreams/aws_route53", {}, {});
                       settings = node.admin_ask("PUT", "/api/v1/upstreams/aws_route53", R"({"settings":{"ttl":120}})", {});
                       bad_settings = node.admin_ask("PUT", "/api/v1/upstreams/aws_route53", R"({"settings":{"ttl":0}})", {});
                       unknown = node.admin_ask("PUT", "/api/v1/upstreams/nowhere", R"({"settings":{}})", {});
                       removed = node.admin_ask("DELETE", "/api/v1/upstreams/aws_route53/records/" + digest, {}, {});
                     }},
                    {[](const std::string& so_far) { return contains(so_far, "settled 1 removed records at their registries"); },
                     [](pid_t child) { ::kill(child, SIGTERM); }}});
  EXPECT_EQ(status, 0) << output;
  ASSERT_TRUE(contains(nodes, R"("id":")")) << nodes;
  EXPECT_TRUE(contains(retire_self, "409 ") && contains(retire_self, "this_node")) << retire_self;
  EXPECT_TRUE(contains(forget_self, "409 ") && contains(forget_self, "this_node")) << forget_self;
  EXPECT_TRUE(contains(forget_stranger, "409 ") && contains(forget_stranger, "not_a_member")) << forget_stranger;
  EXPECT_TRUE(contains(stranger, "400 ") && contains(stranger, "not a member")) << stranger;
  EXPECT_TRUE(contains(unchecked, "400 ") && contains(unchecked, "invalid_record")) << unchecked;
  EXPECT_TRUE(contains(added, "201 ")) << added << "\n" << output;
  EXPECT_TRUE(contains(again, "200 ")) << again;
  EXPECT_TRUE(contains(listed, "200 ") && contains(listed, "b.example.com")) << listed;
  EXPECT_TRUE(contains(removed, "204 ")) << removed;
  EXPECT_TRUE(contains(kept_registry, "409 ") && contains(kept_registry, "has_records")) << kept_registry;
  EXPECT_TRUE(contains(settings, "200 ")) << settings;
  EXPECT_TRUE(contains(bad_settings, "400 ") && contains(bad_settings, "'ttl' must be")) << bad_settings;
  EXPECT_TRUE(contains(unknown, "400 ") && contains(unknown, "unknown registry")) << unknown;
  EXPECT_TRUE(contains(output, "settled 1 removed records at their registries")) << output;
}

// Dannan's own routes are mounted on the admin API (the kit's DannanRoutes):
// the members list names this node, and the clock route carries the node's
// clock offset bound, as the node was configured.
TEST(Daemon, ServesDannansRoutesOnTheAdminApi) {
  FaultyNode node("daemon-admin-dannan");
  auto [status, output] = node.make();
  ASSERT_EQ(status, 0) << output;
  std::string nodes, members, clock;
  std::tie(status, output) = node.run(30, {{[](const std::string& so_far) { return contains(so_far, "serving the admin API over HTTPS"); },
                                            [&](pid_t child) {
                                              nodes = node.admin_ask("GET", "/api/v1/nodes", {}, {});
                                              members = node.admin_ask("GET", "/api/v1/dannan/members", {}, {});
                                              clock = node.admin_ask("GET", "/api/v1/dannan/clock", {}, {});
                                              ::kill(child, SIGTERM);
                                            }}});
  EXPECT_EQ(status, 0) << output;
  const auto at = nodes.find(R"("id":")");
  ASSERT_NE(at, std::string::npos) << nodes;
  const std::string self = nodes.substr(at + 6, 32);
  EXPECT_TRUE(contains(members, "200 ") && contains(members, self)) << members;
  EXPECT_TRUE(contains(clock, "200 ") && contains(clock, R"("offset_bound_ms":2000)")) << clock;
}

// The kit's fixed routes (dannan::admin::Common): with admin.plugin naming
// the screens' directory, the manifest and the module are served open, as
// are /health and /ready, and cluster and node behind the sign-in, both
// naming this node, the cluster's id the one key's.
TEST(Daemon, ServesTheKitsFixedRoutesAndTheScreens) {
  const auto plugin = work_directory("daemon-admin-plugin");
  write_file(plugin / "tir-admin.json", R"({"contract":1,"version":"9.8.7","entry":"/admin/plugin-x1.js"})");
  write_file(plugin / "plugin-x1.js", "export function mount() {}\n");
  FaultyNode node("daemon-admin-common", "admin:\n  plugin: " + plugin.string() + "\n");
  auto [status, output] = node.make();
  ASSERT_EQ(status, 0) << output;
  std::string manifest, module, health, ready, cluster, self;
  std::tie(status, output) = node.run(30, {{[](const std::string& so_far) { return contains(so_far, "serving the admin API over HTTPS"); },
                                            [&](pid_t child) {
                                              manifest = node.open_ask("/.well-known/tir-admin.json");
                                              module = node.open_ask("/admin/plugin-x1.js");
                                              health = node.open_ask("/health");
                                              ready = node.open_ask("/ready");
                                              cluster = node.admin_ask("GET", "/api/v1/cluster", {}, {});
                                              self = node.admin_ask("GET", "/api/v1/node", {}, {});
                                              ::kill(child, SIGTERM);
                                            }}});
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(manifest, "200 ") && contains(manifest, R"("entry":"/admin/plugin-x1.js")")) << manifest;
  EXPECT_TRUE(contains(module, "200 ") && contains(module, "export function mount()") && contains(module, "immutable")) << module;
  EXPECT_TRUE(contains(health, "200 ")) << health;
  EXPECT_TRUE(contains(ready, "200 ") || contains(ready, "503 ")) << ready;
  const auto at = self.find(R"("id":")");
  ASSERT_NE(at, std::string::npos) << self;
  const std::string id = self.substr(at + 6, 32);
  EXPECT_TRUE(contains(self, "200 ") && contains(self, std::string(R"("version":")") + manannan::version + "\"")) << self;
  EXPECT_TRUE(contains(cluster, "200 ") && contains(cluster, R"("id":")" + id + R"(")") && contains(cluster, R"("state":"up")")) << cluster;
  EXPECT_FALSE(contains(cluster, R"({"id":"")")) << "the cluster has an id: " << cluster;
}

// A zone's access list reaches the node's transfers (Decision 108): once the
// zone is served, an IXFR over UDP from the network a rule allows is
// answered, its SOA for TCP to follow, where without the rules it was
// refused.
TEST(Daemon, TransfersAZoneItsAccessListAllows) {
  FaultyNode node("daemon-transfers");
  auto [status, output] = node.make();
  ASSERT_EQ(status, 0) << output;
  std::string zone;
  int served = -1, ixfr = -1;
  std::tie(status, output) =
      node.run(40, {{[](const std::string& so_far) {
                       return contains(so_far, "key-signing key: ceremony 1 closed") && contains(so_far, "serving the admin API over HTTPS");
                     },
                     [&](pid_t child) {
                       zone = node.admin_post("/api/v1/zones", R"({"name":"example.com.","primary":"ns1.example.com.","contact":"h.example.com.","ttl":300,)"
                                                               R"("ns":["ns1.example.com."],"acl":[{"action":"transfer","networks":["127.0.0.0/8"]}]})");
                       for (int tries = 0; tries < 100 && served != 0; ++tries) {
                         served = node.ask();
                         if (served != 0) std::this_thread::sleep_for(std::chrono::milliseconds(100));
                       }
                       // ID 0x1234, one question: example.com IXFR IN, the
                       // client's SOA (serial 0) in authority (RFC 1995 3).
                       std::vector<std::uint8_t> asked{0x12, 0x34, 0, 0, 0,   1, 0, 0,    0,    1, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c',
                                                       'o',  'm',  0, 0, 251, 0, 1, 0xc0, 0x0c, 0, 6, 0, 1, 0,   0,   0,   0,   0,   22,  0,   0};
                       asked.resize(asked.size() + 20, 0);
                       ixfr = node.ask(asked);
                       ::kill(child, SIGTERM);
                     }}});
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(zone, "201 ")) << zone << "\n" << output;
  EXPECT_EQ(served, 0) << output;
  EXPECT_EQ(ixfr, 0) << output;
}

// ID 0x1234, one question, example.com DNSKEY IN, and an OPT record asking for
// DNSSEC records (DO) in up to 1232 bytes (RFC 6891, RFC 3225).
const std::vector<std::uint8_t> dnskey_query{0x12, 0x34, 0,   0,   0, 1, 0,  0, 0, 0, 0, 1,  7,    'e',  'x', 'a', 'm',  'p', 'l', 'e',
                                             3,    'c',  'o', 'm', 0, 0, 48, 0, 1, 0, 0, 41, 0x04, 0xd0, 0,   0,   0x80, 0,   0,   0};

// The node's zones loaded with every store write refused for the whole run,
// so that no signing round lands: its output, and its answer for example.com's
// DNSKEY set, read once `line` has been logged by two loads. The admin status
// is not read here: signing in is a store write, and while writes are let
// through the coordinator signs the set again (its fields are admin_test's
// and the Zones tests').
struct KeySetRun {
  int status = -1;
  std::string output;
  KeySetAnswer answer;
};
KeySetRun run_refused_until_twice(FaultyNode& node, const std::string& line) {
  KeySetRun out;
  node.refuse();
  std::tie(out.status, out.output) =
      node.run(60, {{[&](const std::string& so_far) { return contains(so_far, "serving 1 zones: example.com.") && times(so_far, line) >= 2; },
                     [&](pid_t child) {
                       out.answer = key_set_answer(node.answer(dnskey_query));
                       ::kill(child, SIGTERM);
                     }}});
  node.accept();
  return out;
}

// The text of `output` before its first "serving" line: what the first load said.
std::string first_load(const std::string& output) { return output.substr(0, output.find("serving 1 zones: example.com.")); }

// The time `line` names right after it, as "2026-12-19T15:00:00Z", in seconds since the epoch; -1 when it is not there.
std::int64_t time_after(const std::string& output, const std::string& line) {
  const auto at = output.find(line);
  if (at == std::string::npos) return -1;
  std::tm parts{};
  std::istringstream text(output.substr(at + line.size() + 1, 20));
  text >> std::get_time(&parts, "%Y-%m-%dT%H:%M:%SZ");
  return text.fail() ? -1 : static_cast<std::int64_t>(::timegm(&parts));
}

// Decision 118, whole: made twenty-five days ago, the DNSKEY set's signature
// has five of its thirty days left. The daemon warns of it once a load, names
// the zone, and serves the set with it.
TEST(Daemon, WarnsOfAKeySetSignatureDueAndServesIt) {
  FaultyNode node("daemon-key-set-due");
  auto [status, output] = node.make_signed_zone_back(25 * 86400);
  ASSERT_EQ(status, 0) << output;
  ASSERT_TRUE(contains(output, "the DNSKEY set of example.com. is signed by the key-signing key")) << output;

  const std::string due = "WARN manannan: the key-set signature of example.com. expires at";
  const auto run = run_refused_until_twice(node, due);
  const auto now = static_cast<std::int64_t>(std::time(nullptr));
  EXPECT_EQ(run.status, 0) << run.output;
  EXPECT_EQ(times(first_load(run.output), due), 1) << run.output;
  EXPECT_TRUE(contains(run.output, "is due to be signed again")) << run.output;
  EXPECT_FALSE(contains(run.output, "the key-set signature of example.com. expired at")) << run.output;
  const auto expiration = time_after(run.output, due);
  EXPECT_GT(expiration, now) << run.output;
  EXPECT_LT(expiration, now + 15 * 86400) << run.output;

  // Served: the DNSKEY set answered with that signature.
  EXPECT_EQ(run.answer.rcode, 0) << run.output;
  EXPECT_GE(run.answer.dnskeys, 1) << run.output;
  EXPECT_NE(std::find(run.answer.expirations.begin(), run.answer.expirations.end(), static_cast<std::uint32_t>(expiration)), run.answer.expirations.end())
      << run.output;
}

// Made thirty-one days ago, the signature ran out a day ago. The daemon logs it
// at ERROR once a load, saying how long ago, and still answers the zone's
// DNSKEY set with it.
TEST(Daemon, LogsAKeySetSignaturePastExpiryAtErrorAndStillServesIt) {
  FaultyNode node("daemon-key-set-expired");
  auto [status, output] = node.make_signed_zone_back(31 * 86400);
  ASSERT_EQ(status, 0) << output;
  ASSERT_TRUE(contains(output, "the DNSKEY set of example.com. is signed by the key-signing key")) << output;

  const std::string expired = "ERROR manannan: the key-set signature of example.com. expired at";
  const auto run = run_refused_until_twice(node, expired);
  const auto now = static_cast<std::int64_t>(std::time(nullptr));
  EXPECT_EQ(run.status, 0) << run.output;
  EXPECT_EQ(times(first_load(run.output), expired), 1) << run.output;
  EXPECT_TRUE(contains(run.output, "seconds ago: the zone is still served with it")) << run.output;
  EXPECT_FALSE(contains(run.output, "the key-set signature of example.com. expires at")) << run.output;
  const auto expiration = time_after(run.output, expired);
  EXPECT_GT(expiration, 0) << run.output;
  EXPECT_LT(expiration, now) << run.output;

  // Still served: the DNSKEY set answered with the signature run out.
  EXPECT_EQ(run.answer.rcode, 0) << run.output;
  EXPECT_GE(run.answer.dnskeys, 1) << run.output;
  EXPECT_NE(std::find(run.answer.expirations.begin(), run.answer.expirations.end(), static_cast<std::uint32_t>(expiration)), run.answer.expirations.end())
      << run.output;
}

// A node without DNS serves no zone, so it says nothing of a key-set signature,
// even with one run out in its store. Writes stay refused, so the signature
// stays run out; the coordinator's refused request shows the zones were
// loaded, and the set found wanting, before it. A guard that cannot fail
// today: without DNS the node has no zone-signing key, so no load of its
// finds a threshold-signed set. The forcing test is
// Zones.ALoadNotServedCountsNoKeySetSignatureDecision118.
TEST(Daemon, ANodeWithoutDnsSaysNothingOfAKeySetSignature) {
  FaultyNode node("daemon-key-set-without-dns");
  auto [status, output] = node.make_signed_zone_back(31 * 86400);
  ASSERT_EQ(status, 0) << output;
  ASSERT_TRUE(contains(output, "the DNSKEY set of example.com. is signed by the key-signing key")) << output;

  const std::string refused = "the key-signing key's ceremony could not take its step: cannot write a signing request";
  node.refuse();
  std::tie(status, output) =
      node.run_without_dns(60, {{[&](const std::string& so_far) { return contains(so_far, refused); }, [](pid_t child) { ::kill(child, SIGTERM); }}});
  node.accept();
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, refused)) << output;
  EXPECT_FALSE(contains(output, "answering DNS")) << output;
  EXPECT_FALSE(contains(output, "the key-set signature of example.com.")) << output;
}

// The SOA serial an answer for example.com's SOA carries; 0 for none.
std::uint32_t soa_serial(const std::vector<std::uint8_t>& reply) {
  if (reply.size() < 12) return 0;
  const auto u16 = [&](std::size_t at) { return static_cast<unsigned>(reply[at] << 8 | reply[at + 1]); };
  const auto skip_name = [&](std::size_t at) {
    while (at < reply.size()) {
      const auto length = reply[at];
      if (length == 0) return at + 1;
      if ((length & 0xc0) == 0xc0) return at + 2;
      at += 1u + length;
    }
    return reply.size() + 1;
  };
  std::size_t at = skip_name(12) + 4;
  for (unsigned i = 0; i < u16(6); ++i) {
    at = skip_name(at);
    if (at + 10 > reply.size()) return 0;
    const unsigned type = u16(at);
    const std::size_t length = u16(at + 8);
    at += 10;
    if (at + length > reply.size()) return 0;
    if (type == 6) {
      const auto serial = skip_name(skip_name(at));
      if (serial + 4 > at + length) return 0;
      return static_cast<std::uint32_t>(reply[serial]) << 24 | static_cast<std::uint32_t>(reply[serial + 1]) << 16 |
             static_cast<std::uint32_t>(reply[serial + 2]) << 8 | reply[serial + 3];
    }
    at += length;
  }
  return 0;
}

// RFC 4034 3.1.4, RFC 4035 2.2: the RRSIG over the DNSKEY set, made by the
// threshold key, carries the TTL the set is served with, which is the zone's
// (300 here, not the 3600 the signature once always said). A changed TTL has
// the set signed again: the serial moves, and the set is served at the new
// TTL with a signature that says it.
TEST(Daemon, TheKeySetSignatureCarriesTheZonesTtlAndIsSignedAgainWhenItChanges) {
  FaultyNode node("daemon-key-set-ttl");
  auto [status, output] = node.make_signed_zone_back(0);
  ASSERT_EQ(status, 0) << output;
  ASSERT_TRUE(contains(output, "the DNSKEY set of example.com. is signed by the key-signing key")) << output;

  const std::vector<std::uint8_t> soa_query{0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 6, 0, 1};
  const std::string signed_line = "the DNSKEY set of example.com. is signed by the key-signing key";
  const std::string serving = "serving 1 zones: example.com.";
  // Logged once the admin API can sign in, which may come after the zone is served.
  const std::string admin_up = "the admin API is ready: its store can be read";
  // The DNSKEY answer once it is signed and `ready` holds of it, waiting up to ten seconds for a load to serve it.
  const auto answer_once = [&](const std::function<bool(const KeySetAnswer&)>& ready) {
    KeySetAnswer answer;
    for (int i = 0; i < 40; ++i) {
      answer = key_set_answer(node.answer(dnskey_query));
      if (!answer.original_ttls.empty() && ready(answer)) break;
      std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
    return answer;
  };
  const auto all_at = [](const std::vector<std::uint32_t>& ttls, std::uint32_t ttl) {
    return std::all_of(ttls.begin(), ttls.end(), [&](auto t) { return t == ttl; });
  };
  KeySetAnswer before, after;
  std::uint32_t serial_before = 0, serial_after = 0;
  std::string zone, patched;
  std::size_t mark = std::string::npos;  // the output's length when the TTL was changed
  std::tie(status, output) = node.run(90, {{[&](const std::string& so_far) {
                                              if (!contains(so_far, serving) || !contains(so_far, admin_up)) return false;
                                              mark = so_far.size();
                                              return true;
                                            },
                                            [&](pid_t) {
                                              before = answer_once([](const KeySetAnswer&) { return true; });
                                              serial_before = soa_serial(node.answer(soa_query));
                                              zone = node.admin_ask("GET", "/api/v1/zones/example.com.", {}, {});
                                              const auto at = zone.find("\nETag: ");
                                              const auto tag = at == std::string::npos ? std::string() : zone.substr(at + 7, zone.find('\n', at + 7) - at - 7);
                                              patched = node.admin_ask("PATCH", "/api/v1/zones/example.com.", R"({"ttl":7200})", tag);
                                            }},
                                           // Signed again after the change, and served once a load has it.
                                           {[&](const std::string& so_far) { return so_far.find(signed_line, mark) != std::string::npos; },
                                            [&](pid_t child) {
                                              after = answer_once([&](const KeySetAnswer& a) { return all_at(a.original_ttls, 7200) && all_at(a.ttls, 7200); });
                                              serial_after = soa_serial(node.answer(soa_query));
                                              ::kill(child, SIGTERM);
                                            }}});
  EXPECT_EQ(status, 0) << output;
  ASSERT_TRUE(patched.starts_with("200 ")) << patched << "\nthe zone read before it: " << zone;

  ASSERT_EQ(before.rcode, 0) << output;
  ASSERT_FALSE(before.original_ttls.empty()) << output;
  EXPECT_EQ(before.ttls, std::vector<std::uint32_t>(before.ttls.size(), 300u)) << output;
  EXPECT_EQ(before.original_ttls, std::vector<std::uint32_t>(before.original_ttls.size(), 300u)) << output;

  ASSERT_EQ(after.rcode, 0) << output;
  ASSERT_FALSE(after.original_ttls.empty()) << output;
  EXPECT_EQ(after.ttls, std::vector<std::uint32_t>(after.ttls.size(), 7200u)) << output;
  EXPECT_EQ(after.original_ttls, std::vector<std::uint32_t>(after.original_ttls.size(), 7200u)) << output;
  EXPECT_NE(serial_before, 0u);
  EXPECT_NE(serial_after, serial_before) << output;
}
}  // namespace
