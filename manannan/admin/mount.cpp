//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/admin/mount.h"

#include <dannan/http/forms.h>
#include <dannan/identity/crypto.h>

#include <algorithm>
#include <boost/json/serialize.hpp>
#include <cctype>
#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>

namespace manannan::admin {
namespace {

namespace http = dannan::http;
namespace field = boost::beast::http;

// Whether two strings hold the same octets, in time that depends on their
// lengths alone.
bool same_octets(std::string_view a, std::string_view b) {
  return dannan::identity::constant_time_equal({reinterpret_cast<const std::uint8_t*>(a.data()), a.size()},
                                               {reinterpret_cast<const std::uint8_t*>(b.data()), b.size()});
}

http::Response json_response(int status, const json::value& body, const std::string& etag = {}, const std::string& location = {}) {
  http::Response response;
  response.status = static_cast<http::Status>(status);
  response.headers.set(field::field::cache_control, "no-store");
  if (!etag.empty()) response.headers.set(field::field::etag, etag);
  if (!location.empty()) response.headers.set(field::field::location, location);
  // 204 carries no body.
  if (status != 204) {
    response.headers.set(field::field::content_type, "application/json");
    response.body = boost::json::serialize(body);
  }
  return response;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

void fail(const std::shared_ptr<http::Exchange>& exchange, int status, const std::string& code, const std::string& message) {
  exchange->respond(json_response(status, error_body(code, message)));
}

// A JSON media type: "application/json", any parameters after it.
bool is_json(std::string_view type) {
  const auto end = type.find(';');
  type = type.substr(0, end);
  while (!type.empty() && type.back() == ' ') type.remove_suffix(1);
  return type.size() == 16 && std::equal(type.begin(), type.end(), "application/json", [](unsigned char a, char b) { return std::tolower(a) == b; });
}

// A change: what needs the CSRF token from a session.
bool changes(field::verb method) { return method != field::verb::get && method != field::verb::head && method != field::verb::options; }

std::string header(const http::Exchange& exchange, std::string_view name) {
  const auto found = exchange.head().find(name);
  return found == exchange.head().end() ? std::string() : std::string(found->value());
}

std::string cookie_value(const std::string& token, std::optional<std::chrono::seconds> max_age) {
  http::SetCookie cookie;
  cookie.name = session_cookie;
  cookie.value = token;
  cookie.path = "/";
  cookie.max_age = max_age;
  cookie.secure = true;
  cookie.http_only = true;
  cookie.same_site = http::SameSite::strict;
  return cookie.to_string();
}

json::object session_json(const Session& session) {
  json::array grants;
  for (const auto& grant : session.identity.grants) {
    json::array zones;
    for (const auto& zone : grant.zones) zones.emplace_back(zone);
    json::object out{{"role", role_name(grant.role)}};
    if (!zones.empty()) out["zones"] = std::move(zones);
    grants.push_back(std::move(out));
  }
  return {{"subject", session.identity.subject}, {"name", session.identity.name}, {"grants", std::move(grants)}, {"csrf_token", session.csrf}};
}

// Failed sign-ins by client address: past `most` in a window, refused until it passes.
class Attempts {
 public:
  bool allowed(const std::string& client, std::int64_t now_ns) {
    std::lock_guard lock(_mutex);
    const auto found = _failures.find(client);
    if (found == _failures.end()) return true;
    if (now_ns - found->second.first > window) {
      _failures.erase(found);
      return true;
    }
    return found->second.second < most;
  }
  void failed(const std::string& client, std::int64_t now_ns) {
    std::lock_guard lock(_mutex);
    auto& entry = _failures[client];
    if (entry.second == 0 || now_ns - entry.first > window) entry = {now_ns, 0};
    ++entry.second;
    // A bound on what strangers can make it hold.
    if (_failures.size() > 10000) _failures.clear();  // LCOV_EXCL_LINE
  }
  void succeeded(const std::string& client) {
    std::lock_guard lock(_mutex);
    _failures.erase(client);
  }

  static constexpr int most = 10;
  static constexpr std::int64_t window = std::int64_t{15} * 60 * 1'000'000'000;

 private:
  std::mutex _mutex;
  std::map<std::string, std::pair<std::int64_t, int>> _failures;
};

}  // namespace

std::function<std::optional<Identity>(const http::Exchange&)> session_authentication(Sessions& sessions, BearerCheck bearer) {
  return [&sessions, bearer = std::move(bearer)](const http::Exchange& exchange) -> std::optional<Identity> {
    const std::string authorization = header(exchange, "Authorization");
    if (authorization.size() > 7 && authorization.compare(0, 7, "Bearer ") == 0) return bearer ? bearer(authorization.substr(7)) : std::nullopt;
    const auto token = http::cookie(exchange.head(), session_cookie);
    if (!token) return std::nullopt;
    const auto session = sessions.find(*token);
    if (!session) return std::nullopt;
    if (changes(exchange.head().method())) {
      const std::string sent = header(exchange, csrf_header);
      if (!same_octets(sent, session->csrf)) throw ApiError(403, "csrf", "a change from the dashboard needs its session's X-CSRF-Token");
    }
    return session->identity;
  };
}

void mount_sessions(http::Router& router, SessionOptions options) {
  struct Shared {
    SessionOptions options;
    Attempts attempts;
  };
  const auto shared = std::make_shared<Shared>();
  shared->options = std::move(options);
  const std::string path = "/api/v1/session";
  http::RouteOptions bounds;
  bounds.body_limit = 4096;

  // Signs the local administrator in: {"username", "password"}.
  router.add(
      field::verb::post, path,
      [shared](std::shared_ptr<http::Exchange> exchange) {
        exchange->read_whole(4096, [shared, exchange](std::optional<std::string> body, std::string) {
          if (!body) return;
          if (!is_json(exchange->head()[field::field::content_type])) return fail(exchange, 415, "unsupported_media_type", "a body must be application/json");
          auto parsed = json::parse(*body);
          if (!parsed) return fail(exchange, 400, "invalid_json", "the body is not JSON");
          const std::string client = exchange->client().to_string();
          const bool taken = shared->options.run([shared, exchange, client, value = std::move(*parsed)] {
            const auto& o = shared->options;
            const auto now = o.now_ns();
            try {
              if (!o.local_enabled || !o.local_enabled())
                throw ApiError(403, "local_sign_in_off", "the local administrator is off: sign in through the authentication plugin");
              if (!shared->attempts.allowed(client, now))
                throw ApiError(429, "too_many_attempts", "too many failed sign-ins from this address: wait 15 minutes");
              Reader reader(value, "the sign-in");
              const auto username = reader.string("username");
              const auto password = reader.string("password");
              reader.done();
              const auto identity = sign_in_locally(*o.local, *o.passwords, username, password);
              if (!identity) {
                shared->attempts.failed(client, now);
                if (o.warn) o.warn("a local sign-in as " + username + " from " + client + " failed");
                throw ApiError(401, "wrong_credentials", "the username or password is wrong");
              }
              shared->attempts.succeeded(client);
              auto [token, session] = o.sessions->open(*identity);
              auto response = json_response(201, session_json(session));
              response.headers.set(field::field::set_cookie, cookie_value(token, std::chrono::duration_cast<std::chrono::seconds>(session_lifetime)));
              exchange->respond(std::move(response));
            } catch (const ApiError& error) {
              fail(exchange, error.status(), error.code(), error.what());
            } catch (const std::exception& error) {
              fail(exchange, 503, "unavailable", std::string("cannot sign in now: ") + error.what());
            }
          });
          if (!taken) fail(exchange, 503, "busy", "the node has too much work queued: try again shortly");
        });
      },
      bounds);

  // Who the session is, and its CSRF token: for a dashboard loaded again.
  router.add(field::verb::get, path, [shared](std::shared_ptr<http::Exchange> exchange) {
    const bool taken = shared->options.run([shared, exchange] {
      try {
        const auto token = http::cookie(exchange->head(), session_cookie);
        const auto session = token ? shared->options.sessions->find(*token) : std::nullopt;
        if (!session) return fail(exchange, 401, "unauthenticated", "no session: sign in");
        exchange->respond(json_response(200, session_json(*session)));
      } catch (const std::exception& error) {
        fail(exchange, 503, "unavailable", std::string("cannot read the session now: ") + error.what());
      }
    });
    if (!taken) fail(exchange, 503, "busy", "the node has too much work queued: try again shortly");
  });

  // Signs out: the session ends and its cookie is cleared. A change, so it needs the CSRF token.
  router.add(field::verb::delete_, path, [shared](std::shared_ptr<http::Exchange> exchange) {
    const bool taken = shared->options.run([shared, exchange] {
      try {
        const auto token = http::cookie(exchange->head(), session_cookie);
        const auto session = token ? shared->options.sessions->find(*token) : std::nullopt;
        if (!session) return fail(exchange, 401, "unauthenticated", "no session: sign in");
        const std::string sent = header(*exchange, csrf_header);
        if (!same_octets(sent, session->csrf)) return fail(exchange, 403, "csrf", "signing out needs the session's X-CSRF-Token");
        shared->options.sessions->close(*token);
        auto response = json_response(204, json::value());
        response.headers.set(field::field::set_cookie, cookie_value("", std::chrono::seconds(0)));
        exchange->respond(std::move(response));
      } catch (const std::exception& error) {
        fail(exchange, 503, "unavailable", std::string("cannot sign out now: ") + error.what());
      }
    });
    if (!taken) fail(exchange, 503, "busy", "the node has too much work queued: try again shortly");
  });
}

void mount(http::Router& router, Backend& backend, MountOptions options) {
  const auto shared = std::make_shared<const MountOptions>(std::move(options));
  for (const auto& route : routes()) {
    http::RouteOptions bounds;
    bounds.body_limit = route.batch ? shared->batch_limit : shared->body_limit;
    router.add(
        field::string_to_verb(route.method), route.pattern,
        [&route, &backend, shared, limit = bounds.body_limit](std::shared_ptr<http::Exchange> exchange) {
          exchange->read_whole(limit, [&route, &backend, shared, exchange](std::optional<std::string> body, std::string) {
            // Past the bound the core has answered 413; a connection that failed has nobody to answer.
            if (!body) return;
            Call call;
            call.method = route.method;
            call.parameters = exchange->parameters();
            call.query = exchange->query();
            if (const auto match = exchange->head().find(field::field::if_match); match != exchange->head().end()) call.if_match = std::string(match->value());
            if (!body->empty()) {
              // JSON only: a form a page posts across sites is refused before it is read.
              if (!is_json(exchange->head()[field::field::content_type]))
                return fail(exchange, 415, "unsupported_media_type", "a body must be application/json");
              auto parsed = json::parse(*body);
              if (!parsed) return fail(exchange, 400, "invalid_json", "the body is not JSON");
              call.body = std::move(*parsed);
            }
            const bool taken = shared->run([&route, &backend, shared, exchange, call = std::move(call)]() mutable {
              std::optional<Identity> identity;
              try {
                identity = shared->authenticate(*exchange);
              } catch (const ApiError& error) {
                return fail(exchange, error.status(), error.code(), error.what());
              } catch (const std::exception& error) {
                return fail(exchange, 503, "unavailable", std::string("the caller cannot be authenticated now: ") + error.what());
              }
              if (!identity) return fail(exchange, 401, "unauthenticated", "this needs a session or a bearer token");
              call.identity = std::move(*identity);
              call.now_ns = shared->now_ns();
              const Reply reply = dispatch(route, call, backend);
              exchange->respond(json_response(reply.status, reply.body, reply.etag, reply.location));
            });
            if (!taken) fail(exchange, 503, "busy", "the node has too much work queued: try again shortly");
          });
        },
        bounds);
  }
}

http::Response error_response(http::Status status, const std::string& reason) {
  const char* code = "error";
  switch (status) {
    case http::Status::bad_request:
      code = "bad_request";
      break;
    case http::Status::not_found:
      code = "not_found";
      break;
    case http::Status::method_not_allowed:
      code = "method_not_allowed";
      break;
    case http::Status::request_timeout:
      code = "timeout";
      break;
    case http::Status::payload_too_large:
      code = "too_large";
      break;
    case http::Status::request_header_fields_too_large:
      code = "headers_too_large";
      break;
    case http::Status::service_unavailable:
      code = "unavailable";
      break;
    default:
      code = "internal";
      break;
  }
  return json_response(static_cast<int>(status), error_body(code, reason));
}

std::function<http::Response(http::Status, const std::string&)> error_responses(std::function<void(const std::string&)> warn,
                                                                                std::function<std::int64_t()> now_ns) {
  struct Refusals {
    std::mutex mutex;
    std::optional<std::int64_t> logged_ns;
    std::uint64_t unlogged = 0;
  };
  return [refusals = std::make_shared<Refusals>(), warn = std::move(warn), now_ns = std::move(now_ns)](http::Status status, const std::string& reason) {
    if (status == http::Status::service_unavailable) {
      constexpr std::int64_t minute = std::int64_t{60} * 1'000'000'000;
      const auto now = now_ns();
      std::optional<std::uint64_t> before;
      {
        std::lock_guard lock(refusals->mutex);
        // A wall clock set back starts the minute again.
        if (!refusals->logged_ns || now < *refusals->logged_ns || now - *refusals->logged_ns >= minute) {
          refusals->logged_ns = now;
          before = std::exchange(refusals->unlogged, 0);
        } else {
          ++refusals->unlogged;
        }
      }
      if (before) warn("answered 503: " + reason + (*before ? " (and " + std::to_string(*before) + " more since the last such line)" : ""));
    }
    return error_response(status, reason);
  };
}

}  // namespace manannan::admin
