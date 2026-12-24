//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The admin API mounted on Dannan's admin kit (spec 11.2, Decision 144), on
// loopback: the caller's bearer verified by the kit, each route at its scope,
// JSON bodies only, If-Match and the ETag and Location headers carried
// through, the contract's error codes, and the local administrator's sessions
// as bearer tokens. Every far end is a plain socket writing HTTP/1.1 by hand.

#include <dannan/admin/api.h>
#include <dannan/status/log.h>
#include <dannan/status/readiness.h>
#include <gtest/gtest.h>

#include <atomic>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/thread_pool.hpp>
#include <boost/asio/write.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <chrono>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

#include "fixtures/crypto.h"
#include "fixtures/memory_backend.h"
#include "fixtures/memory_store.h"
#include "manannan/admin/mount.h"

namespace {
namespace asio = boost::asio;
namespace bhttp = boost::beast::http;
namespace http = dannan::http;
namespace kit = dannan::admin;
using namespace manannan::admin;
using tcp = asio::ip::tcp;
using namespace std::chrono_literals;

const std::vector<std::string> every{scopes::read, scopes::records_write, scopes::keys_write, scopes::admin};

// "admin" is an administrator; "strong", one who signed on with acr "mfa";
// "reader", one who reads; "broken", a verifier that cannot answer; anything
// else, nobody.
class Verifier final : public kit::Verifier {
 public:
  void verify(std::string credential, asio::any_io_executor executor, std::function<void(kit::Verdict)> done) override {
    kit::Verdict verdict;
    if (credential == "admin") verdict = {kit::Verdict::Kind::resolved, {"local:admin", std::string("Admin"), every, std::nullopt, std::nullopt}, {}, ""};
    if (credential == "strong") verdict = {kit::Verdict::Kind::resolved, {"lugh:s", std::nullopt, every, std::string("mfa"), std::nullopt}, {}, ""};
    if (credential == "reader") verdict = {kit::Verdict::Kind::resolved, {"lugh:r", std::nullopt, {scopes::read}, std::nullopt, std::nullopt}, {}, ""};
    if (credential == "broken") verdict = {kit::Verdict::Kind::failed, {}, {}, "the issuer is not answering"};
    asio::post(executor, [done = std::move(done), verdict = std::move(verdict)] { done(verdict); });
  }
};

struct Io {
  asio::io_context context;
  asio::executor_work_guard<asio::io_context::executor_type> work{context.get_executor()};
  std::vector<std::thread> threads;
  Io() {
    for (int i = 0; i < 2; ++i) threads.emplace_back([this] { context.run(); });
  }
  ~Io() {
    work.reset();
    context.stop();
    for (auto& thread : threads) thread.join();
  }
};

dannan::listen::ListenerConfig plain() {
  dannan::listen::ListenerConfig config;
  config.name = "admin";
  config.host = "127.0.0.1";
  return config;
}

kit::ApiOptions api_options() {
  kit::ApiOptions options;
  options.service = "manannan";
  options.version = "test";
  return options;
}

dannan::status::ScopedLogger quiet() { return {std::make_shared<dannan::status::NullSink>(), "admin"}; }

bhttp::response<bhttp::string_body> ask_on(std::uint16_t port, const std::string& method, const std::string& target, const std::string& body,
                                           const std::string& more, const std::string& type) {
  asio::io_context client;
  tcp::socket socket{client};
  socket.connect({asio::ip::make_address("127.0.0.1"), port});
  std::string request = method + " " + target + " HTTP/1.1\r\nHost: x\r\n" + more;
  if (!body.empty()) request += "Content-Type: " + type + "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
  request += "\r\n" + body;
  asio::write(socket, asio::buffer(request));
  boost::beast::flat_buffer buffer;
  bhttp::response<bhttp::string_body> answer;
  bhttp::read(socket, buffer, answer);
  return answer;
}

// The API on a server of its own, over the in-memory backend; the workers are a pool of two.
struct Mounted {
  manannan::test::MemoryBackend backend;
  std::atomic<bool> full{false};
  std::atomic<std::int64_t> now{42};
  std::mutex warnings_mutex;
  std::vector<std::string> warnings;
  asio::thread_pool workers{2};
  dannan::contract::SteadyTimeSource time;
  dannan::contract::SystemWallClock wall;
  Verifier verifier;
  Io io;
  std::unique_ptr<kit::Api> api;
  dannan::listen::StreamListener listener{io.context, plain(), &time};
  std::unique_ptr<http::Server> server;

  // `in_flight`: the requests the server takes at once. `bodies`: the
  // bounds on a request's body (admin.body_limit, admin.batch_limit).
  // `step_up`: admin.step_up, its acr "mfa".
  explicit Mounted(std::size_t in_flight = 256, std::optional<std::pair<std::uint64_t, std::uint64_t>> bodies = std::nullopt,
                   std::vector<std::string> step_up = {}) {
    api = std::make_unique<kit::Api>(api_options(), verifier, time, wall, io.context.get_executor(), quiet());
    MountOptions options;
    if (bodies) std::tie(options.body_limit, options.batch_limit) = *bodies;
    // A pool that refuses while `full`.
    options.run = [this](std::function<void()> job) {
      if (full) return false;
      asio::post(workers, std::move(job));
      return true;
    };
    options.now_ns = [] { return std::int64_t{42}; };
    options.step_up = std::move(step_up);
    options.step_up_acr = {"mfa"};
    mount(*api, backend, std::move(options));
    http::Router router;
    api->install(router);
    http::ServerOptions server_options;
    server_options.error_body = error_responses(
        api->error_body(),
        [this](const std::string& line) {
          std::lock_guard lock(warnings_mutex);
          warnings.push_back(line);
        },
        [this] { return now.load(); });
    server_options.in_flight = in_flight;
    server_options.time = &time;
    server = std::make_unique<http::Server>(io.context.get_executor(), std::move(server_options), std::move(router), nullptr, quiet());
    server->serve(listener);
  }
  ~Mounted() {
    std::promise<void> stopped;
    server->stop([&] { stopped.set_value(); });
    stopped.get_future().wait_for(10s);
    listener.stop();
    workers.join();
  }

  std::vector<std::string> warned() {
    std::lock_guard lock(warnings_mutex);
    return warnings;
  }

  // One request on a connection of its own.
  bhttp::response<bhttp::string_body> ask(const std::string& method, const std::string& target, const std::string& body = {},
                                          const std::string& more = "Authorization: Bearer admin\r\n",
                                          const std::string& type = "application/json; charset=utf-8") {
    return ask_on(listener.port(), method, target, body, more, type);
  }
};

// The API with the local administrator's sessions over an in-memory store,
// its administrator "admin" with "correct horse battery"; a bearer that is no
// session goes to the test's Verifier.
// The fixture's clock as the kit's wall clock, so a session's end is read on
// the same clock as it was made by.
class Wall final : public dannan::contract::WallClock {
 public:
  explicit Wall(const std::atomic<std::int64_t>& now_ns) : _now_ns(now_ns) {}
  uint64_t unix_ms() const noexcept override { return static_cast<uint64_t>(_now_ns.load() / 1'000'000); }

 private:
  const std::atomic<std::int64_t>& _now_ns;
};

struct WithSessions {
  manannan::test::MemoryBackend backend;
  manannan::test::MemoryStore store;
  manannan::admin::KeyValue local = store.key_value();
  std::atomic<std::int64_t> now{1'000'000'000'000};
  manannan::test::CountingEntropy entropy;
  manannan::test::Sha256Ports crypto;
  manannan::test::PasswordPorts passwords;
  Sessions sessions{store.key_value(), [this] { return now.load(); }, entropy, crypto.sha256};
  std::atomic<bool> local_on{true};
  std::atomic<bool> full{false};
  std::vector<std::string> warnings;
  asio::thread_pool workers{2};
  dannan::contract::SteadyTimeSource time;
  Wall wall{now};
  Verifier next;
  std::function<bool(std::function<void()>)> run = [this](std::function<void()> job) {
    if (full) return false;
    asio::post(workers, std::move(job));
    return true;
  };
  SessionVerifier verifier{sessions, next, run};
  Io io;
  std::unique_ptr<kit::Api> api;
  dannan::listen::StreamListener listener{io.context, plain(), &time};
  std::unique_ptr<http::Server> server;

  WithSessions() {
    store.local_administrator("admin", "correct horse battery", passwords.argon2id);
    api = std::make_unique<kit::Api>(api_options(), verifier, time, wall, io.context.get_executor(), quiet());
    MountOptions options;
    options.run = run;
    options.now_ns = [this] { return now.load(); };
    mount(*api, backend, std::move(options));
    SessionOptions session_options;
    session_options.sessions = &sessions;
    session_options.local = &local;
    session_options.passwords = &passwords.argon2id;
    session_options.local_enabled = [this] { return local_on.load(); };
    session_options.run = run;
    session_options.now_ns = [this] { return now.load(); };
    session_options.warn = [this](const std::string& line) { warnings.push_back(line); };
    mount_sessions(*api, std::move(session_options));
    http::Router router;
    api->install(router);
    http::ServerOptions server_options;
    server_options.error_body = api->error_body();
    server_options.time = &time;
    server = std::make_unique<http::Server>(io.context.get_executor(), std::move(server_options), std::move(router), nullptr, quiet());
    server->serve(listener);
  }
  ~WithSessions() {
    std::promise<void> stopped;
    server->stop([&] { stopped.set_value(); });
    stopped.get_future().wait_for(10s);
    listener.stop();
    workers.join();
  }

  bhttp::response<bhttp::string_body> ask(const std::string& method, const std::string& target, const std::string& body = {}, const std::string& more = {}) {
    return ask_on(listener.port(), method, target, body, more, "application/json");
  }
};

std::string code_of(const bhttp::response<bhttp::string_body>& answer) {
  const auto body = json::parse(answer.body());
  if (!body || !body->is_object() || !body->as_object().contains("error")) return "";
  return std::string(body->at("error").at("code").as_string());
}

const std::string zone_body = R"({"name":"example.com","primary":"ns1.example.com.","contact":"h.example.com.","ns":["ns1.example.com."]})";

TEST(AdminMount, AnswersTheRoutesWithTheirHeaders) {
  Mounted mounted;
  const auto made = mounted.ask("POST", "/api/v1/zones", zone_body);
  ASSERT_EQ(made.result_int(), 201) << made.body();
  EXPECT_EQ(made[bhttp::field::location], "/api/v1/zones/example.com.");
  EXPECT_EQ(made[bhttp::field::content_type], "application/json");
  EXPECT_EQ(made[bhttp::field::cache_control], "no-store");
  const std::string tag(made[bhttp::field::etag]);
  EXPECT_FALSE(tag.empty());

  // The query reaches the route; the capture is decoded.
  const auto listed = mounted.ask("GET", "/api/v1/zones?limit=1");
  EXPECT_EQ(listed.result_int(), 200);
  EXPECT_NE(listed.body().find("example.com."), std::string::npos);
  EXPECT_EQ(code_of(mounted.ask("GET", "/api/v1/zones?colour=blue")), "manannan.unknown_parameter");
  EXPECT_EQ(mounted.ask("GET", "/api/v1/zones/example%2Ecom").result_int(), 200);

  // If-Match is carried to the route: missing, stale, then current.
  EXPECT_EQ(code_of(mounted.ask("PATCH", "/api/v1/zones/example.com", R"({"ttl":60})")), "if_match_required");
  EXPECT_EQ(code_of(mounted.ask("PATCH", "/api/v1/zones/example.com", R"({"ttl":60})", "Authorization: Bearer admin\r\nIf-Match: \"0\"\r\n")), "changed");
  const auto patched = mounted.ask("PATCH", "/api/v1/zones/example.com", R"({"ttl":60})", "Authorization: Bearer admin\r\nIf-Match: " + tag + "\r\n");
  ASSERT_EQ(patched.result_int(), 200) << patched.body();
  const std::string newer(patched[bhttp::field::etag]);
  EXPECT_NE(newer, tag);

  // A removal answers 204 with no body.
  const auto removed = mounted.ask("DELETE", "/api/v1/zones/example.com", {}, "Authorization: Bearer admin\r\nIf-Match: " + newer + "\r\n");
  EXPECT_EQ(removed.result_int(), 204);
  EXPECT_TRUE(removed.body().empty());
  EXPECT_EQ(removed.count(bhttp::field::content_type), 0u);
  EXPECT_TRUE(mounted.backend.zones.empty());

  // The kit's own description of the API names every route.
  const auto described = mounted.ask("GET", "/api/v1/openapi.json");
  ASSERT_EQ(described.result_int(), 200);
  EXPECT_NE(described.body().find("/api/v1/zones/{zone}/changes"), std::string::npos);
  // A list names its sort, filters and q there (Decision 145).
  const auto document = json::parse(described.body());
  ASSERT_TRUE(document && document->is_object());
  bool sorted = false;
  const auto* parameters = document->at("paths").at("/api/v1/zones").at("get").as_object().if_contains("parameters");
  if (parameters && parameters->is_array())
    for (const auto& parameter : parameters->as_array())
      sorted = sorted || (parameter.is_object() && parameter.as_object().contains("name") && parameter.at("name") == "sort");
  EXPECT_TRUE(sorted) << described.body();
}

TEST(AdminMount, RefusesWhoIsNotKnownOrLacksTheScope) {
  Mounted mounted;
  const auto nobody = mounted.ask("GET", "/api/v1/zones", {}, "");
  EXPECT_EQ(nobody.result_int(), 401);
  EXPECT_EQ(code_of(nobody), "unauthorized");
  EXPECT_EQ(code_of(mounted.ask("GET", "/api/v1/zones", {}, "Authorization: Bearer someone\r\n")), "unauthorized");
  const auto broken = mounted.ask("GET", "/api/v1/zones", {}, "Authorization: Bearer broken\r\n");
  EXPECT_EQ(broken.result_int(), 503);
  EXPECT_EQ(code_of(broken), "unavailable");
  // Each route at its scope: a reader reads and makes nothing.
  EXPECT_EQ(mounted.ask("GET", "/api/v1/zones", {}, "Authorization: Bearer reader\r\n").result_int(), 200);
  const auto refused = mounted.ask("POST", "/api/v1/zones", zone_body, "Authorization: Bearer reader\r\n");
  EXPECT_EQ(refused.result_int(), 403);
  EXPECT_EQ(code_of(refused), "forbidden");
  EXPECT_TRUE(mounted.backend.zones.empty());
}

TEST(AdminMount, RefusesWhatIsNotJson) {
  Mounted mounted;
  // A form posted across sites is refused unread; so is a body that is not JSON.
  const auto form = mounted.ask("POST", "/api/v1/zones", "name=example.com", "Authorization: Bearer admin\r\n", "application/x-www-form-urlencoded");
  EXPECT_EQ(form.result_int(), 400);
  EXPECT_EQ(code_of(form), "invalid");
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/zones", zone_body, "Authorization: Bearer admin\r\n", "text/plain")), "invalid");
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/zones", zone_body, "Authorization: Bearer admin\r\n", "application/jsonp")), "invalid");
  // As long as application/json, and not ASCII.
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/zones", zone_body, "Authorization: Bearer admin\r\n", "\xc1pplication/json")), "invalid");
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/zones", "{not json")), "invalid");
  EXPECT_TRUE(mounted.backend.zones.empty());
  EXPECT_EQ(mounted.ask("POST", "/api/v1/zones", zone_body, "Authorization: Bearer admin\r\n", "Application/JSON").result_int(), 201);
  EXPECT_TRUE(mounted.backend.zones.count("example.com."));

  // A pool with no room: answered at once, not left hanging.
  mounted.full = true;
  const auto busy = mounted.ask("GET", "/api/v1/zones");
  EXPECT_EQ(busy.result_int(), 503);
  EXPECT_EQ(code_of(busy), "busy");
}

// admin.step_up: the routes it names take only a credential signed on with
// one of admin.step_up_acr's values; the others take any.
TEST(AdminMount, AsksForAStrongerSignOnWhereTheOperatorSays) {
  Mounted mounted(256, std::nullopt, {"DELETE /api/v1/zones/{zone}"});
  ASSERT_EQ(mounted.ask("POST", "/api/v1/zones", zone_body).result_int(), 201);
  const auto weak = mounted.ask("DELETE", "/api/v1/zones/example.com", {}, "Authorization: Bearer admin\r\nIf-Match: *\r\n");
  EXPECT_EQ(weak.result_int(), 401);
  EXPECT_EQ(code_of(weak), "step_up_required");
  EXPECT_TRUE(mounted.backend.zones.count("example.com."));
  const std::string tag(mounted.ask("GET", "/api/v1/zones/example.com")[bhttp::field::etag]);
  EXPECT_EQ(mounted.ask("DELETE", "/api/v1/zones/example.com", {}, "Authorization: Bearer strong\r\nIf-Match: " + tag + "\r\n").result_int(), 204);
  EXPECT_TRUE(mounted.backend.zones.empty());
  EXPECT_TRUE(is_route("DELETE /api/v1/zones/{zone}"));
  EXPECT_FALSE(is_route("DELETE /api/v1/zones/{name}"));
}

TEST(AdminMount, SignsTheLocalAdministratorInWithABearerSession) {
  WithSessions mounted;
  const std::string sign_in = R"({"username":"admin","password":"correct horse battery"})";
  const auto made = mounted.ask("POST", "/api/v1/session", sign_in);
  ASSERT_EQ(made.result_int(), 201) << made.body();
  EXPECT_EQ(made.count(bhttp::field::set_cookie), 0u);
  const auto body = json::parse(made.body());
  ASSERT_TRUE(body);
  EXPECT_EQ(body->at("subject"), "local:admin");
  EXPECT_EQ(body->at("name"), "admin");
  EXPECT_EQ(body->at("scopes").as_array().size(), 4u);
  EXPECT_EQ(body->at("expires_unix_ms").to_number<std::int64_t>(), (mounted.now + std::int64_t{12} * 3600 * 1'000'000'000) / 1'000'000);
  const std::string token(body->at("token").as_string());
  const std::string bearer = "Authorization: Bearer " + token + "\r\n";

  // The session's token is the bearer, for reads and changes alike.
  EXPECT_EQ(mounted.ask("GET", "/api/v1/zones", {}, bearer).result_int(), 200);
  EXPECT_EQ(mounted.ask("POST", "/api/v1/zones", zone_body, bearer).result_int(), 201);
  // Each change records who made it.
  ASSERT_FALSE(mounted.backend.log.empty());
  EXPECT_EQ(mounted.backend.log.back().who, "local:admin");
  // A bearer that is no session goes on to the next verifier; one it does not know, or none, is nobody.
  EXPECT_EQ(mounted.ask("GET", "/api/v1/zones", {}, "Authorization: Bearer admin\r\n").result_int(), 200);
  EXPECT_EQ(mounted.ask("GET", "/api/v1/zones", {}, "Authorization: Bearer other\r\n").result_int(), 401);
  EXPECT_EQ(mounted.ask("GET", "/api/v1/zones", {}, "Authorization: Bearer " + std::string(64, 'a') + "\r\n").result_int(), 401);

  // The console, loaded again, reads its session.
  const auto again = mounted.ask("GET", "/api/v1/session", {}, bearer);
  ASSERT_EQ(again.result_int(), 200);
  EXPECT_EQ(json::parse(again.body())->at("subject"), "local:admin");
  EXPECT_EQ(mounted.ask("GET", "/api/v1/session").result_int(), 401);

  // Signing out ends it.
  EXPECT_EQ(mounted.ask("DELETE", "/api/v1/session").result_int(), 401);
  EXPECT_EQ(mounted.ask("DELETE", "/api/v1/session", {}, bearer).result_int(), 204);
  EXPECT_EQ(mounted.ask("GET", "/api/v1/zones", {}, bearer).result_int(), 401);

  // Idle past thirty minutes, a session ends.
  const auto later = mounted.ask("POST", "/api/v1/session", sign_in);
  const std::string later_bearer = "Authorization: Bearer " + std::string(json::parse(later.body())->at("token").as_string()) + "\r\n";
  mounted.now += std::int64_t{31} * 60 * 1'000'000'000;
  EXPECT_EQ(mounted.ask("GET", "/api/v1/session", {}, later_bearer).result_int(), 401);
}

TEST(AdminMount, RefusesSignInsThatAreWrongTooManyOrOff) {
  WithSessions mounted;
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/session", R"({"username":"admin"})")), "manannan.missing_field");
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/session", R"({"username":"a","password":"b","extra":1})")), "manannan.unknown_field");
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/session", "{not json")), "invalid");
  // Wrong, ten times from one address: then refused even when right, until fifteen minutes pass.
  for (int i = 0; i < 10; ++i) {
    const auto wrong = mounted.ask("POST", "/api/v1/session", R"({"username":"admin","password":"wrong"})");
    ASSERT_EQ(wrong.result_int(), 401) << i;
    EXPECT_EQ(code_of(wrong), "unauthorized");
  }
  EXPECT_EQ(mounted.warnings.size(), 10u);
  const std::string right = R"({"username":"admin","password":"correct horse battery"})";
  const auto many = mounted.ask("POST", "/api/v1/session", right);
  EXPECT_EQ(many.result_int(), 429);
  EXPECT_EQ(code_of(many), "rate_limited");
  mounted.now += std::int64_t{16} * 60 * 1'000'000'000;
  EXPECT_EQ(mounted.ask("POST", "/api/v1/session", right).result_int(), 201);

  // Off: refused whatever the password.
  mounted.local_on = false;
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/session", right)), "forbidden");
  mounted.local_on = true;
  // A store that does not answer, and a pool with no room.
  mounted.store.unreachable = true;
  const std::string unknown = "Authorization: Bearer " + std::string(64, 'a') + "\r\n";
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/session", right)), "unavailable");
  EXPECT_EQ(code_of(mounted.ask("GET", "/api/v1/session", {}, unknown)), "unavailable");
  EXPECT_EQ(code_of(mounted.ask("DELETE", "/api/v1/session", {}, unknown)), "unavailable");
  EXPECT_EQ(code_of(mounted.ask("GET", "/api/v1/zones", {}, unknown)), "unavailable");
  mounted.store.unreachable = false;
  mounted.full = true;
  for (const auto* method : {"POST", "GET", "DELETE"})
    EXPECT_EQ(code_of(mounted.ask(method, "/api/v1/session", std::string(method) == "POST" ? right : "")), "busy") << method;
  EXPECT_EQ(code_of(mounted.ask("GET", "/api/v1/zones", {}, unknown)), "unavailable");
}

// The bounds on a body are the operator's: a zone's whole change batch can be
// sent at once, and a node can be held to less.
TEST(AdminMount, BoundsABodyAsTheOperatorSays) {
  // Past the default 1 MiB of a change batch, and within the 4 MiB told.
  const std::string two_mib(2 * 1024 * 1024, ' ');
  {
    Mounted defaults;
    EXPECT_EQ(defaults.ask("POST", "/api/v1/zones/example.com/changes", two_mib).result_int(), 413);
  }
  Mounted told(256, std::pair<std::uint64_t, std::uint64_t>{1024, 4 * 1024 * 1024});
  // Read whole, then found not to be JSON: within the bound.
  EXPECT_EQ(told.ask("POST", "/api/v1/zones/example.com/changes", two_mib).result_int(), 400);
  EXPECT_EQ(told.ask("POST", "/api/v1/zones", std::string(1024, ' ')).result_int(), 400);
  const auto large = told.ask("POST", "/api/v1/zones", std::string(1025, ' '));
  EXPECT_EQ(large.result_int(), 413);
  EXPECT_EQ(code_of(large), "invalid");
}

TEST(AdminMount, GivesTheCoresOwnAnswersTheContractsErrorBody) {
  Mounted mounted;
  const auto missing = mounted.ask("GET", "/api/v1/nothing");
  EXPECT_EQ(missing.result_int(), 404);
  EXPECT_EQ(code_of(missing), "not_found");
  // Past the route's bound on its body (64 KiB but for a change batch).
  const auto large = mounted.ask("POST", "/api/v1/zones", std::string(70 * 1024, ' '));
  EXPECT_EQ(large.result_int(), 413);
  EXPECT_EQ(code_of(large), "invalid");
}

TEST(AdminMount, LogsTheServersOwnRefusalsOnceAMinute) {
  // A server with room for no request at all.
  Mounted mounted(0);
  for (int i = 0; i < 3; ++i) {
    const auto busy = mounted.ask("GET", "/api/v1/zones");
    ASSERT_EQ(busy.result_int(), 503);
    EXPECT_EQ(code_of(busy), "busy");
    EXPECT_EQ(busy[bhttp::field::retry_after], "1");
  }
  EXPECT_EQ(mounted.warned(), std::vector<std::string>{"answered 503: the server is busy"});

  // The next line counts what the last minute held back; then the count starts again.
  mounted.now += std::int64_t{60} * 1'000'000'000;
  mounted.ask("GET", "/api/v1/zones");
  ASSERT_EQ(mounted.warned().size(), 2u);
  EXPECT_EQ(mounted.warned()[1], "answered 503: the server is busy (and 2 more since the last such line)");
  mounted.now += std::int64_t{60} * 1'000'000'000;
  mounted.ask("GET", "/api/v1/zones");
  ASSERT_EQ(mounted.warned().size(), 3u);
  EXPECT_EQ(mounted.warned()[2], "answered 503: the server is busy");

  // A wall clock set back does not silence it.
  mounted.now = 1;
  mounted.ask("GET", "/api/v1/zones");
  EXPECT_EQ(mounted.warned().size(), 4u);

  // The core's other answers are the client's doing: no line.
  Mounted open;
  EXPECT_EQ(open.ask("GET", "/api/v1/nothing").result_int(), 404);
  EXPECT_EQ(open.ask("GET", "/api/v1/zones").result_int(), 200);
  EXPECT_TRUE(open.warned().empty());
}

// The fixed routes' view of the node (dannan::admin::Common).
namespace fixed {
namespace admin = manannan::admin;
using dannan::status::CheckState;
using dannan::status::Health;

// A member is up while active and not draining or worse, leaving while
// draining, down otherwise; reached at its IPv4 address before its IPv6;
// only this node's version is known.
TEST(AdminCommon, ShowsTheRosterAsTheClustersMembers) {
  const std::vector<admin::NodeInfo> nodes{
      {.id = "a", .ipv4 = "192.0.2.1", .ipv6 = "2001:db8::1", .active = true, .health = 1},
      {.id = "b", .ipv6 = "2001:db8::2", .active = true, .health = 2},
      {.id = "c", .active = true, .health = 3},
      {.id = "d", .ipv4 = "192.0.2.4", .health = 0},
  };
  const auto members = admin::cluster_members(nodes, "a", "1.2.3");
  ASSERT_EQ(members.size(), 4u);
  EXPECT_EQ(members[0].state, "up");
  EXPECT_EQ(members[0].address, "192.0.2.1");
  EXPECT_EQ(members[0].version, "1.2.3");
  EXPECT_EQ(members[1].state, "leaving");
  EXPECT_EQ(members[1].address, "2001:db8::2");
  EXPECT_EQ(members[1].version, "");
  EXPECT_EQ(members[2].state, "down");
  EXPECT_EQ(members[3].state, "down");
  EXPECT_EQ(members[3].id, "d");
}

// Ready while ready or degraded; otherwise not, naming the checks that hold
// it and never their reasons (/ready is open).
TEST(AdminCommon, SaysReadyOrNamesWhatHoldsIt) {
  const std::vector<CheckState> checks{{.name = "dannan.clock", .health = Health::degraded, .reason = "drift"},
                                       {.name = "manannan.store", .health = Health::not_ready, .reason = "/var/lib/secret"},
                                       {.name = "manannan.admin", .health = Health::draining, .reason = ""}};
  EXPECT_TRUE(admin::readiness_of(Health::degraded, checks).ready);
  const auto held = admin::readiness_of(Health::not_ready, checks);
  EXPECT_FALSE(held.ready);
  EXPECT_EQ(held.why, "held by manannan.store, manannan.admin");
  EXPECT_EQ(admin::readiness_of(Health::not_ready, {}).why, "the node is starting");
}

// A check passes while ready or degraded, its reason the detail.
TEST(AdminCommon, ShowsEachCheck) {
  const auto checks = admin::checks_of({{.name = "x", .health = Health::degraded, .reason = "short"}, {.name = "y", .health = Health::draining, .reason = ""}});
  ASSERT_EQ(checks.size(), 2u);
  EXPECT_TRUE(checks[0].ok);
  EXPECT_EQ(checks[0].detail, std::optional<std::string>("short"));
  EXPECT_FALSE(checks[1].ok);
  EXPECT_EQ(checks[1].detail, std::nullopt);
}

// The manifest the build writes is taken; anything else is refused, saying why.
TEST(AdminCommon, TakesOnlyAContractOneManifest) {
  const auto manifest = admin::plugin_manifest(R"({"contract":1,"version":"0.6.1","entry":"/admin/plugin-a.js"})");
  EXPECT_EQ(manifest.at("entry").as_string(), "/admin/plugin-a.js");
  const auto refused = [](const std::string& text) {
    try {
      (void)admin::plugin_manifest(text);
    } catch (const std::invalid_argument& error) {
      return std::string(error.what());
    }
    return std::string("taken");
  };
  EXPECT_EQ(refused("[1]"), "the plugin's tir-admin.json is not a JSON object");
  EXPECT_EQ(refused("{"), "the plugin's tir-admin.json is not a JSON object");
  EXPECT_EQ(refused(R"({"contract":2,"version":"1","entry":"/admin/a.js"})"), "the plugin's tir-admin.json is not of contract 1");
  EXPECT_EQ(refused(R"({"version":"1","entry":"/admin/a.js"})"), "the plugin's tir-admin.json is not of contract 1");
  EXPECT_EQ(refused(R"({"contract":1,"version":"","entry":"/admin/a.js"})"), "the plugin's tir-admin.json names no version");
  EXPECT_EQ(refused(R"({"contract":1,"version":1,"entry":"/admin/a.js"})"), "the plugin's tir-admin.json names no version");
  EXPECT_EQ(refused(R"({"contract":1,"version":"1","entry":"/other/a.js"})"), "the plugin's tir-admin.json names no entry module under /admin/");
  EXPECT_EQ(refused(R"({"contract":1,"version":"1","entry":"/admin/../a.js"})"), "the plugin's tir-admin.json names no entry module under /admin/");
  EXPECT_EQ(refused(R"({"contract":1,"version":"1"})"), "the plugin's tir-admin.json names no entry module under /admin/");
}
}  // namespace fixed

}  // namespace
