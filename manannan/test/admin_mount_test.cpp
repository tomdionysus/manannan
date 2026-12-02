//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The admin API mounted on Dannan's HTTP server (spec 11.2), on loopback: the
// caller authenticated off the server's executor, JSON bodies only, If-Match
// and the ETag and Location headers carried through, nothing cached, and the
// core's own answers in the API's error body. Every far end is a plain socket
// writing HTTP/1.1 by hand.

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
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "fixtures/memory_backend.h"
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
  asio::thread_pool workers{2};
  Io io;
  dannan::listen::StreamListener listener{io.context, plain()};
  std::unique_ptr<http::Server> server;

  Mounted() {
    http::Router router;
    MountOptions options;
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
    server_options.error_body = error_response;
    server = std::make_unique<http::Server>(io.context.get_executor(), std::move(server_options), std::move(router));
    server->serve(listener);
  }
  ~Mounted() {
    std::promise<void> stopped;
    server->stop([&] { stopped.set_value(); });
    stopped.get_future().wait_for(10s);
    listener.stop();
    workers.join();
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
  EXPECT_EQ(code_of(mounted.ask("POST", "/api/v1/zones", "{not json")), "invalid_json");
  EXPECT_EQ(mounted.ask("POST", "/api/v1/zones", zone_body, "Authorization: Bearer admin\r\n", "Application/JSON").result_int(), 201);
  EXPECT_TRUE(mounted.backend.zones.count("example.com."));

  // A pool with no room: answered at once, not left hanging.
  mounted.full = true;
  const auto busy = mounted.ask("GET", "/api/v1/zones");
  EXPECT_EQ(busy.result_int(), 503);
  EXPECT_EQ(code_of(busy), "busy");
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

}  // namespace
