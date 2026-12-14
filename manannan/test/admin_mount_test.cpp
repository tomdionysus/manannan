//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The admin API mounted on Dannan's HTTP server (spec 11.2), on loopback: the
// caller authenticated off the server's executor, JSON bodies only, If-Match
// and the ETag and Location headers carried through, nothing cached, and the
// core's own answers in the API's error body. Every far end is a plain socket
// writing HTTP/1.1 by hand.

#include <dannan/status/log.h>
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
using namespace manannan::admin;
using tcp = asio::ip::tcp;
using namespace std::chrono_literals;

const Identity admin{"local:admin", "Admin", {{Role::administrator}}};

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

// The API on a server of its own, over the in-memory backend; the workers are a pool of two.
struct Mounted {
  manannan::test::MemoryBackend backend;
  std::atomic<bool> full{false};
  std::atomic<std::int64_t> now{42};
  std::mutex warnings_mutex;
  std::vector<std::string> warnings;
  asio::thread_pool workers{2};
  dannan::contract::SteadyTimeSource time;
  Io io;
  dannan::listen::StreamListener listener{io.context, plain(), &time};
  std::unique_ptr<http::Server> server;

  // `in_flight`: the requests the server takes at once. `bodies`: the
  // bounds on a request's body (admin.body_limit, admin.batch_limit).
  explicit Mounted(std::size_t in_flight = 256, std::optional<std::pair<std::uint64_t, std::uint64_t>> bodies = std::nullopt) {
    http::Router router;
    MountOptions options;
    if (bodies) std::tie(options.body_limit, options.batch_limit) = *bodies;
    // "Bearer admin" is the administrator; "Bearer broken", a plugin that fails; anything else, nobody.
    options.authenticate = [](const http::Exchange& exchange) -> std::optional<Identity> {
      const auto found = exchange.head().find(bhttp::field::authorization);
      if (found == exchange.head().end()) return std::nullopt;
      if (found->value() == "Bearer broken") throw std::runtime_error("the plugin is not answering");
      if (found->value() == "Bearer admin") return admin;
      return std::nullopt;
    };
    // A pool that refuses while `full`.
    options.run = [this](std::function<void()> job) {
      if (full) return false;
      asio::post(workers, std::move(job));
      return true;
    };
    options.now_ns = [] { return std::int64_t{42}; };
    mount(router, backend, std::move(options));
    http::ServerOptions server_options;
    server_options.error_body = error_responses(
        [this](const std::string& line) {
          std::lock_guard lock(warnings_mutex);
          warnings.push_back(line);
        },
        [this] { return now.load(); });
    server_options.in_flight = in_flight;
    server_options.time = &time;
    server = std::make_unique<http::Server>(io.context.get_executor(), std::move(server_options), std::move(router), nullptr,
                                            dannan::status::ScopedLogger(std::make_shared<dannan::status::NullSink>(), "admin"));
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
    asio::io_context client;
    tcp::socket socket{client};
    socket.connect({asio::ip::make_address("127.0.0.1"), listener.port()});
    std::string request = method + " " + target + " HTTP/1.1\r\nHost: x\r\n" + more;
    if (!body.empty()) request += "Content-Type: " + type + "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
    request += "\r\n" + body;
    asio::write(socket, asio::buffer(request));
    boost::beast::flat_buffer buffer;
    bhttp::response<bhttp::string_body> answer;
    bhttp::read(socket, buffer, answer);
    return answer;
  }
};

// The API with the dashboard's sessions over an in-memory store, its local
// administrator "admin" with "correct horse battery"; "Bearer admin" is a
// plugin's administrator.
struct WithSessions {
  manannan::test::MemoryBackend backend;
  manannan::test::MemoryStore store;
  manannan::admin::KeyValue local = store.key_value();
  std::int64_t now = 1'000'000'000'000;
  manannan::test::CountingEntropy entropy;
  manannan::test::Sha256Ports crypto;
  manannan::test::PasswordPorts passwords;
  Sessions sessions{store.key_value(), [this] { return now; }, entropy, crypto.sha256};
  std::atomic<bool> local_on{true};
  std::atomic<bool> full{false};
  std::vector<std::string> warnings;
  asio::thread_pool workers{2};
  dannan::contract::SteadyTimeSource time;
  Io io;
  dannan::listen::StreamListener listener{io.context, plain(), &time};
  std::unique_ptr<http::Server> server;

  WithSessions() {
    store.local_administrator("admin", "correct horse battery", passwords.argon2id);
    const auto run = [this](std::function<void()> job) {
      if (full) return false;
      asio::post(workers, std::move(job));
      return true;
    };
    http::Router router;
    MountOptions options;
    options.authenticate = session_authentication(sessions, [](const std::string& token) -> std::optional<Identity> {
      if (token == "admin") return admin;
      return std::nullopt;
    });
    options.run = run;
    options.now_ns = [this] { return now; };
    mount(router, backend, std::move(options));
    SessionOptions session_options;
    session_options.sessions = &sessions;
    session_options.local = &local;
    session_options.passwords = &passwords.argon2id;
    session_options.local_enabled = [this] { return local_on.load(); };
    session_options.run = run;
    session_options.now_ns = [this] { return now; };
    session_options.warn = [this](const std::string& line) { warnings.push_back(line); };
    mount_sessions(router, std::move(session_options));
    http::ServerOptions server_options;
    server_options.error_body = error_response;
    server_options.time = &time;
    server = std::make_unique<http::Server>(io.context.get_executor(), std::move(server_options), std::move(router), nullptr,
                                            dannan::status::ScopedLogger(std::make_shared<dannan::status::NullSink>(), "admin"));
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
    asio::io_context client;
    tcp::socket socket{client};
    socket.connect({asio::ip::make_address("127.0.0.1"), listener.port()});
    std::string request = method + " " + target + " HTTP/1.1\r\nHost: x\r\n" + more;
    if (!body.empty()) request += "Content-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
    request += "\r\n" + body;
    asio::write(socket, asio::buffer(request));
    boost::beast::flat_buffer buffer;
    bhttp::response<bhttp::string_body> answer;
    bhttp::read(socket, buffer, answer);
    return answer;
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
  EXPECT_EQ(code_of(mounted.ask("GET", "/api/v1/zones?colour=blue")), "unknown_parameter");
  EXPECT_EQ(mounted.ask("GET", "/api/v1/zones/example%2Ecom").result_int(), 200);

  // If-Match is carried to the route: missing, stale, then current.
  EXPECT_EQ(mounted.ask("PATCH", "/api/v1/zones/example.com", R"({"ttl":60})").result_int(), 428);
  EXPECT_EQ(mounted.ask("PATCH", "/api/v1/zones/example.com", R"({"ttl":60})", "Authorization: Bearer admin\r\nIf-Match: \"0\"\r\n").result_int(), 412);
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
}

TEST(AdminMount, RefusesWhoIsNotKnownAndWhatIsNotJson) {
  Mounted mounted;
  const auto nobody = mounted.ask("GET", "/api/v1/zones", {}, "");
  EXPECT_EQ(nobody.result_int(), 401);
  EXPECT_EQ(code_of(nobody), "unauthenticated");
  EXPECT_EQ(code_of(mounted.ask("GET", "/api/v1/zones", {}, "Authorization: Bearer someone\r\n")), "unauthenticated");
  const auto broken = mounted.ask("GET", "/api/v1/zones", {}, "Authorization: Bearer broken\r\n");
  EXPECT_EQ(broken.result_int(), 503);
  EXPECT_EQ(code_of(broken), "unavailable");

  // A form posted across sites is refused unread; so is a body that is not JSON.
  const auto form = mounted.ask("POST", "/api/v1/zones", "name=example.com", "Authorization: Bearer admin\r\n", "application/x-www-form-urlencoded");
  EXPECT_EQ(form.result_int(), 415);
  EXPECT_EQ(code_of(form), "unsupported_media_type");
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/zones", zone_body, "Authorization: Bearer admin\r\n", "text/plain")), "unsupported_media_type");
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/zones", zone_body, "Authorization: Bearer admin\r\n", "application/jsonp")), "unsupported_media_type");
  // As long as application/json, and not ASCII.
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/zones", zone_body, "Authorization: Bearer admin\r\n", "\xc1pplication/json")), "unsupported_media_type");
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/zones", "{not json")), "invalid_json");
  EXPECT_EQ(mounted.ask("POST", "/api/v1/zones", zone_body, "Authorization: Bearer admin\r\n", "Application/JSON").result_int(), 201);
  EXPECT_TRUE(mounted.backend.zones.count("example.com."));

  // A pool with no room: answered at once, not left hanging.
  mounted.full = true;
  const auto busy = mounted.ask("GET", "/api/v1/zones");
  EXPECT_EQ(busy.result_int(), 503);
  EXPECT_EQ(code_of(busy), "busy");
}

TEST(AdminMount, SignsTheLocalAdministratorInWithASessionAndItsCsrfToken) {
  WithSessions mounted;
  const std::string sign_in = R"({"username":"admin","password":"correct horse battery"})";
  const auto made = mounted.ask("POST", "/api/v1/session", sign_in);
  ASSERT_EQ(made.result_int(), 201) << made.body();
  const std::string set_cookie(made[bhttp::field::set_cookie]);
  for (const auto* part : {"__Host-manannan=", "Path=/", "Secure", "HttpOnly", "SameSite=Strict", "Max-Age=43200"})
    EXPECT_NE(set_cookie.find(part), std::string::npos) << set_cookie;
  const auto token = set_cookie.substr(16, 64);
  const auto body = json::parse(made.body());
  ASSERT_TRUE(body);
  EXPECT_EQ(body->at("subject"), "local:admin");
  EXPECT_EQ(body->at("grants").as_array()[0].at("role"), "administrator");
  const std::string csrf(body->at("csrf_token").as_string());
  const std::string cookie = "Cookie: __Host-manannan=" + token + "\r\n";

  // The cookie reads; a change needs the CSRF token too.
  EXPECT_EQ(mounted.ask("GET", "/api/v1/zones", {}, cookie).result_int(), 200);
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/zones", zone_body, cookie)), "csrf");
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/zones", zone_body, cookie + "X-CSRF-Token: " + std::string(64, '0') + "\r\n")), "csrf");
  EXPECT_EQ(mounted.ask("POST", "/api/v1/zones", zone_body, cookie + "X-CSRF-Token: " + csrf + "\r\n").result_int(), 201);
  // Each change records who made it.
  ASSERT_FALSE(mounted.backend.log.empty());
  EXPECT_EQ(mounted.backend.log.back().who, "local:admin");
  // A bearer token needs no CSRF token; an unknown one, or none, is nobody.
  EXPECT_EQ(mounted.ask("GET", "/api/v1/zones", {}, "Authorization: Bearer admin\r\n").result_int(), 200);
  EXPECT_EQ(mounted.ask("GET", "/api/v1/zones", {}, "Authorization: Bearer other\r\n").result_int(), 401);
  EXPECT_EQ(mounted.ask("GET", "/api/v1/zones", {}, "Cookie: __Host-manannan=" + std::string(64, 'a') + "\r\n").result_int(), 401);

  // The dashboard, loaded again, reads its session and token.
  const auto again = mounted.ask("GET", "/api/v1/session", {}, cookie);
  ASSERT_EQ(again.result_int(), 200);
  EXPECT_EQ(std::string(json::parse(again.body())->at("csrf_token").as_string()), csrf);
  EXPECT_EQ(mounted.ask("GET", "/api/v1/session").result_int(), 401);

  // Signing out needs the token; then the session is gone and the cookie cleared.
  EXPECT_EQ(code_of(mounted.ask("DELETE", "/api/v1/session", {}, cookie)), "csrf");
  EXPECT_EQ(mounted.ask("DELETE", "/api/v1/session").result_int(), 401);
  const auto out = mounted.ask("DELETE", "/api/v1/session", {}, cookie + "X-CSRF-Token: " + csrf + "\r\n");
  EXPECT_EQ(out.result_int(), 204);
  EXPECT_NE(std::string(out[bhttp::field::set_cookie]).find("Max-Age=0"), std::string::npos);
  EXPECT_EQ(mounted.ask("GET", "/api/v1/zones", {}, cookie).result_int(), 401);

  // Idle past thirty minutes, a session ends.
  const auto later = mounted.ask("POST", "/api/v1/session", sign_in);
  const std::string later_cookie = "Cookie: __Host-manannan=" + std::string(later[bhttp::field::set_cookie]).substr(16, 64) + "\r\n";
  mounted.now += std::int64_t{31} * 60 * 1'000'000'000;
  EXPECT_EQ(mounted.ask("GET", "/api/v1/session", {}, later_cookie).result_int(), 401);
}

TEST(AdminMount, RefusesSignInsThatAreWrongTooManyOrOff) {
  WithSessions mounted;
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/session", R"({"username":"admin"})")), "missing_field");
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/session", R"({"username":"a","password":"b","extra":1})")), "unknown_field");
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/session", "{not json")), "invalid_json");
  // Wrong, ten times from one address: then refused even when right, until fifteen minutes pass.
  for (int i = 0; i < 10; ++i) {
    const auto wrong = mounted.ask("POST", "/api/v1/session", R"({"username":"admin","password":"wrong"})");
    ASSERT_EQ(wrong.result_int(), 401) << i;
    EXPECT_EQ(code_of(wrong), "wrong_credentials");
  }
  EXPECT_EQ(mounted.warnings.size(), 10u);
  const std::string right = R"({"username":"admin","password":"correct horse battery"})";
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/session", right)), "too_many_attempts");
  mounted.now += std::int64_t{16} * 60 * 1'000'000'000;
  EXPECT_EQ(mounted.ask("POST", "/api/v1/session", right).result_int(), 201);

  // Off: refused whatever the password.
  mounted.local_on = false;
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/session", right)), "local_sign_in_off");
  mounted.local_on = true;
  // A store that does not answer, and a pool with no room.
  mounted.store.unreachable = true;
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/session", right)), "unavailable");
  EXPECT_EQ(code_of(mounted.ask("GET", "/api/v1/session", {}, "Cookie: __Host-manannan=" + std::string(64, 'a') + "\r\n")), "unavailable");
  EXPECT_EQ(code_of(mounted.ask("DELETE", "/api/v1/session", {}, "Cookie: __Host-manannan=" + std::string(64, 'a') + "\r\n")), "unavailable");
  EXPECT_EQ(code_of(mounted.ask("GET", "/api/v1/zones", {}, "Cookie: __Host-manannan=" + std::string(64, 'a') + "\r\n")), "unavailable");
  mounted.store.unreachable = false;
  mounted.full = true;
  for (const auto* method : {"POST", "GET", "DELETE"})
    EXPECT_EQ(code_of(mounted.ask(method, "/api/v1/session", std::string(method) == "POST" ? right : "")), "busy") << method;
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
  EXPECT_EQ(code_of(told.ask("POST", "/api/v1/zones/example.com/changes", two_mib)), "invalid_json");
  EXPECT_EQ(code_of(told.ask("POST", "/api/v1/zones", std::string(1024, ' '))), "invalid_json");
  const auto large = told.ask("POST", "/api/v1/zones", std::string(1025, ' '));
  EXPECT_EQ(large.result_int(), 413);
  EXPECT_EQ(code_of(large), "too_large");
}

TEST(AdminMount, GivesTheCoresOwnAnswersTheApisErrorBody) {
  Mounted mounted;
  const auto missing = mounted.ask("GET", "/api/v1/nothing");
  EXPECT_EQ(missing.result_int(), 404);
  EXPECT_EQ(code_of(missing), "not_found");
  const auto wrong = mounted.ask("PUT", "/api/v1/zones");
  EXPECT_EQ(wrong.result_int(), 405);
  EXPECT_EQ(code_of(wrong), "method_not_allowed");
  // Past the route's bound on its body (64 KiB but for a change batch).
  const auto large = mounted.ask("POST", "/api/v1/zones", std::string(70 * 1024, ' '));
  EXPECT_EQ(large.result_int(), 413);
  EXPECT_EQ(code_of(large), "too_large");

  const std::vector<std::pair<http::Status, std::string>> codes{{http::Status::bad_request, "bad_request"},
                                                                {http::Status::request_timeout, "timeout"},
                                                                {http::Status::request_header_fields_too_large, "headers_too_large"},
                                                                {http::Status::service_unavailable, "unavailable"},
                                                                {http::Status::internal_server_error, "internal"}};
  for (const auto& [status, code] : codes) {
    const auto response = error_response(status, "why");
    EXPECT_EQ(response.status, status);
    EXPECT_EQ(response.body, R"({"error":{"code":")" + code + R"(","message":"why"}})");
  }
}

TEST(AdminMount, LogsTheServersOwnRefusalsOnceAMinute) {
  // A server with room for no request at all.
  Mounted mounted(0);
  for (int i = 0; i < 3; ++i) {
    const auto busy = mounted.ask("GET", "/api/v1/zones");
    ASSERT_EQ(busy.result_int(), 503);
    EXPECT_EQ(code_of(busy), "unavailable");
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

}  // namespace
