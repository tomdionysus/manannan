//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/admin/mount.h"

#include <algorithm>
#include <boost/json/serialize.hpp>
#include <cctype>
#include <memory>
#include <string>
#include <string_view>

namespace manannan::admin {
namespace {

namespace http = dannan::http;
namespace field = boost::beast::http;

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
}

void fail(const std::shared_ptr<http::Exchange>& exchange, int status, const std::string& code, const std::string& message) {
  exchange->respond(json_response(status, error_body(code, message)));
}

// A JSON media type: "application/json", any parameters after it.
bool is_json(std::string_view type) {
  const auto end = type.find(';');
  type = type.substr(0, end);
  while (!type.empty() && type.back() == ' ') type.remove_suffix(1);
  return type.size() == 16 && std::equal(type.begin(), type.end(), "application/json", [](char a, char b) { return std::tolower(a) == b; });
}

}  // namespace

void mount(http::Router& router, Backend& backend, MountOptions options) {
  const auto shared = std::make_shared<const MountOptions>(std::move(options));
  for (const auto& route : routes()) {
    http::RouteOptions bounds;
    bounds.body_limit = route.body_limit;
    router.add(
        field::string_to_verb(route.method), route.pattern,
        [&route, &backend, shared](std::shared_ptr<http::Exchange> exchange) {
          exchange->read_whole(route.body_limit, [&route, &backend, shared, exchange](std::optional<std::string> body, std::string) {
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

}  // namespace manannan::admin
