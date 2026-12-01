//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The daemon on the stack, run as a process: its version and refusals, a
// registry with no records, JSON logs, the 0.4 migrate command, a cluster of
// one that publishes the address against loopback services until its run
// ends, and, with key custody, Dagda's store opened beside it.

#include <gtest/gtest.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <csignal>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "fixtures/http_server.h"
#include "fixtures/support.h"
#include "manannan/version.h"

extern char** environ;

namespace {
using manannan::test::check_ip_plugin_dir;
using manannan::test::contains;
using manannan::test::HttpRequest;
using manannan::test::HttpResponse;
using manannan::test::HttpServer;
using manannan::test::route53_plugin_dir;
using manannan::test::ScopedEnvironment;
using manannan::test::test_plugin_dir;
using manannan::test::work_directory;
using manannan::test::write_file;

// A signal sent to the daemon once its output first shows the marker.
struct SignalOn {
  std::string marker;
  int signal = 0;
};

// Runs the built daemon with the given arguments; returns its exit status and
// everything it wrote to standard output and standard error.
std::pair<int, std::string> run_daemon(const std::vector<std::string>& arguments, const std::optional<SignalOn>& signal_on = std::nullopt) {
  int pipe_ends[2];
  if (::pipe(pipe_ends) != 0) return {-1, {}};
  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  posix_spawn_file_actions_adddup2(&actions, pipe_ends[1], STDOUT_FILENO);
  posix_spawn_file_actions_adddup2(&actions, pipe_ends[1], STDERR_FILENO);
  posix_spawn_file_actions_addclose(&actions, pipe_ends[0]);
  std::vector<std::string> storage{MANANNAN_TEST_DAEMON};
  storage.insert(storage.end(), arguments.begin(), arguments.end());
  std::vector<char*> argv;
  for (auto& argument : storage) argv.push_back(argument.data());
  argv.push_back(nullptr);
  pid_t child = 0;
  const auto spawned = posix_spawn(&child, MANANNAN_TEST_DAEMON, &actions, nullptr, argv.data(), environ);
  posix_spawn_file_actions_destroy(&actions);
  ::close(pipe_ends[1]);
  std::string output;
  char buffer[1024];
  bool signalled = false;
  for (ssize_t received; (received = ::read(pipe_ends[0], buffer, sizeof(buffer))) > 0;) {
    output.append(buffer, static_cast<std::size_t>(received));
    if (signal_on && !signalled && spawned == 0 && contains(output, signal_on->marker)) {
      ::kill(child, signal_on->signal);
      signalled = true;
    }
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

const std::string no_records = "manannan:\n  cadence: 1s\n  source: test_source\n  registries: [test_registry]\n  plugin_directories: [" +
                               (test_plugin_dir / "good").string() + "]\nsource:\n  test_source: {value: x}\nregistry:\n  test_registry: {records: []}\n";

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
  const auto config = configuration("daemon-no-records", no_records);
  const auto [status, output] = run_daemon({"--config", config.string(), "--cluster-state", (config.parent_path() / "state").string()});
  EXPECT_EQ(status, 1);
  EXPECT_TRUE(contains(output, "registry test_registry has no records configured")) << output;
  // No custody given: the node runs without its store, and says how to make one.
  EXPECT_TRUE(contains(output, "no key custody: the store is not opened")) << output;
}

TEST(Daemon, LogsAsJsonWhenAsked) {
  Quiet quiet;
  ScopedEnvironment format("MANANNAN_LOG_FORMAT", "json");
  const auto config = configuration("daemon-json", no_records);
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
  EXPECT_TRUE(std::filesystem::exists(paths[3]));
  write_file(directory / "environment", "OTHER=1\n");
  std::tie(status, output) = run_daemon({"migrate", paths[0], paths[1], paths[2], paths[3]});
  EXPECT_EQ(status, 1) << output;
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
      "daemon-publish", "manannan:\n  cadence: 5m\n  source: amazon_check_ip\n  registries: [aws_route53]\n  plugin_directories: [" +
                            check_ip_plugin_dir.string() + ", " + route53_plugin_dir.string() +
                            "]\nsource:\n  amazon_check_ip:\n    endpoint: " + check_ip.url() + "\nregistry:\n  aws_route53:\n    endpoint: " + route53.url() +
                            "\n    records:\n      - {name: home.example.com, hosted_zone_id: Z1}\n");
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
  const auto config = configuration("daemon-reload", "manannan:\n  cadence: 1h\n  source: test_source\n  registries: [test_registry]\n  plugin_directories: [" +
                                                         (test_plugin_dir / "good").string() +
                                                         "]\nsource:\n  test_source: {value: 192.0.2.1}\nregistry:\n  test_registry: {records: [a]}\n");
  const auto state = (config.parent_path() / "state").string();
  // SIGHUP once the first cycle has set the record: the next cycle runs at once, not an hour later.
  const auto [status, output] =
      run_daemon({"--config", config.string(), "--cluster-state", state, "--node-seconds", "3"}, SignalOn{"set test_registry:a to 192.0.2.1", SIGHUP});
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "reload: retrying every record now")) << output;
}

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
      "daemon-found", "manannan:\n  cadence: 1h\n  source: amazon_check_ip\n  registries: [aws_route53]\n  plugin_directories: [" +
                          check_ip_plugin_dir.string() + ", " + route53_plugin_dir.string() +
                          "]\nsource:\n  amazon_check_ip:\n    endpoint: " + check_ip.url() + "\nregistry:\n  aws_route53:\n    endpoint: " + route53.url() +
                          "\n    records:\n      - {name: home.example.com, hosted_zone_id: Z1}\n");
  const auto secrets =
      write_file(config.parent_path() / "secrets.yaml", "registry:\n  aws_route53:\n    credentials: {access_key_id: AKID, secret_access_key: secret}\n");
  std::filesystem::permissions(secrets, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, std::filesystem::perm_options::replace);
  const auto state = (config.parent_path() / "state").string();
  const std::vector<std::string> custody{"--cluster-custody-passphrase-env", "MANANNAN_TEST_CUSTODY"};
  std::vector<std::string> init{"--config", config.string(), "--cluster-state", state, "--init-custody"};
  init.insert(init.end(), custody.begin(), custody.end());
  auto [status, output] = run_daemon(init);
  ASSERT_EQ(status, 0) << output;

  // The first run puts the registry in the store and keeps its records from there.
  std::vector<std::string> run{"--config", config.string(), "--cluster-state", state, "--node-seconds", "3"};
  run.insert(run.end(), custody.begin(), custody.end());
  std::tie(status, output) = run_daemon(run);
  EXPECT_EQ(status, 0) << output;
  EXPECT_TRUE(contains(output, "put registry aws_route53 in the store, its records bound to this node")) << output;
  EXPECT_TRUE(contains(output, "the upstream targets changed: loading them again")) << output;
  EXPECT_TRUE(contains(output, "the upstream targets are the store's: 1")) << output;
  {
    std::lock_guard lock(mutex);
    EXPECT_EQ(registered, "203.0.113.9");
  }
  // The credentials stayed in the node's files, and still sign its requests.
  for (const auto& request : route53.requests()) EXPECT_TRUE(contains(request.header("authorization"), "Credential=AKID/")) << request.header("authorization");

  // The next run finds the store's targets at once.
  std::tie(status, output) = run_daemon(run);
  EXPECT_EQ(status, 0) << output;
  EXPECT_FALSE(contains(output, "put registry aws_route53 in the store")) << output;
  EXPECT_TRUE(contains(output, "the upstream targets are the store's: 1")) << output;
  EXPECT_TRUE(contains(output, "managing aws_route53:home.example.com")) << output;
}

TEST(Daemon, OpensTheStoreWithKeyCustody) {
  Quiet quiet;
  ScopedEnvironment passphrase("MANANNAN_TEST_CUSTODY", "correct horse battery staple");
  const auto config = configuration("daemon-store", "manannan:\n  cadence: 1h\n  source: test_source\n  registries: [test_registry]\n  plugin_directories: [" +
                                                        (test_plugin_dir / "good").string() +
                                                        "]\nsource:\n  test_source: {value: 192.0.2.1}\nregistry:\n  test_registry: {records: [a]}\n");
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
  EXPECT_TRUE(contains(output, "set test_registry:a to 192.0.2.1")) << output;
  EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(state) / "store"));
}
}  // namespace
