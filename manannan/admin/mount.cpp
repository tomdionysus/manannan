//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/admin/mount.h"

#include <algorithm>
#include <cctype>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#include "manannan/admin/reader.h"

namespace manannan::admin {
namespace {

namespace http = dannan::http;
namespace kit = dannan::admin;
namespace field = boost::beast::http;

// A JSON media type: "application/json", any parameters after it.
bool is_json(std::string_view type) {
  const auto end = type.find(';');
  type = type.substr(0, end);
  while (!type.empty() && type.back() == ' ') type.remove_suffix(1);
  return type.size() == 16 && std::equal(type.begin(), type.end(), "application/json", [](unsigned char a, char b) { return std::tolower(a) == b; });
}

// The body read whole, up to `limit`, and parsed: `done` gets none when the
// call has been answered (too large, not JSON, or a connection gone).
void read_body(const std::shared_ptr<kit::Call>& call, std::uint64_t limit, std::function<void(std::optional<json::value>)> done) {
  call->exchange()->read_whole(limit, [call, done = std::move(done)](std::optional<std::string> body, std::string) {
    // Past the bound the core has answered 413; a connection that failed has nobody to answer.
    if (!body) return;
    if (body->empty()) return done(json::value());
    // JSON only: a form a page posts across sites is refused before it is read.
    if (!is_json(call->exchange()->head()[field::field::content_type])) return (void)call->refuse(kit::Code::invalid(), "a body must be application/json");
    auto parsed = json::parse(*body);
    if (!parsed) return (void)call->refuse(kit::Code::invalid(), "the body is not JSON");
    done(std::move(*parsed));
  });
}

void answer(kit::Call& call, const Reply& reply) {
  http::Headers headers;
  if (!reply.etag.empty()) headers.set(field::field::etag, reply.etag);
  if (!reply.location.empty()) headers.set(field::field::location, reply.location);
  const auto status = static_cast<http::Status>(reply.status);
  if (reply.status == 204)
    call.respond_empty(status, std::move(headers));
  else
    call.respond(status, reply.body, std::move(headers));
}

}  // namespace

bool is_route(const std::string& route) {
  return std::any_of(routes().begin(), routes().end(), [&](const Route& one) { return one.method + " " + one.pattern == route; });
}

void mount(kit::Api& api, Backend& backend, MountOptions options) {
  const auto shared = std::make_shared<const MountOptions>(std::move(options));
  for (const auto& route : routes()) {
    kit::RouteOptions bounds;
    const std::uint64_t limit = route.batch ? shared->batch_limit : shared->body_limit;
    bounds.body_bytes = limit;
    if (std::find(shared->step_up.begin(), shared->step_up.end(), route.method + " " + route.pattern) != shared->step_up.end())
      bounds.acr_values = shared->step_up_acr;
    if (route.list) bounds.list = *route.list;
    api.add(
        field::string_to_verb(route.method), route.pattern, route.need.scope,
        [&route, &backend, shared, limit](std::shared_ptr<kit::Call> call) {
          read_body(call, limit, [&route, &backend, shared, call](std::optional<json::value> body) {
            Call request;
            request.method = route.method;
            request.parameters = call->exchange()->parameters();
            request.query = call->exchange()->query();
            request.paging = call->paging();
            const auto& head = call->exchange()->head();
            if (const auto match = head.find(field::field::if_match); match != head.end()) request.if_match = std::string(match->value());
            if (const auto held = head.find("If-Held"); held != head.end()) request.if_held = std::string(held->value());
            if (!body->is_null()) request.body = std::move(*body);
            request.identity = identity_from(call->principal(), shared->limits);
            const bool taken = shared->run([&route, &backend, shared, call, request = std::move(request)]() mutable {
              request.now_ns = shared->now_ns();
              answer(*call, dispatch(route, request, backend));
            });
            if (!taken) call->refuse(kit::Code::busy(), "the node has too much work queued: try again shortly");
          });
        },
        bounds);
  }
}

std::vector<kit::ClusterMember> cluster_members(const std::vector<NodeInfo>& nodes, const std::string& self, const std::string& version) {
  using dannan::status::Health;
  std::vector<kit::ClusterMember> out;
  out.reserve(nodes.size());
  for (const auto& node : nodes) {
    const auto health = static_cast<Health>(node.health);
    const char* state = health == Health::draining ? "leaving" : node.active && health != Health::not_ready ? "up" : "down";
    out.push_back({node.id, node.ipv4.empty() ? node.ipv6 : node.ipv4, state, node.id == self ? version : std::string()});
  }
  return out;
}

kit::Readiness readiness_of(dannan::status::Health health, const std::vector<dannan::status::CheckState>& checks) {
  using dannan::status::Health;
  if (health == Health::ready || health == Health::degraded) return {};
  std::string held;
  for (const auto& check : checks)
    if (check.health != Health::ready && check.health != Health::degraded) held += (held.empty() ? "" : ", ") + check.name;
  return {false, held.empty() ? "the node is starting" : "held by " + held};
}

std::vector<kit::Check> checks_of(const std::vector<dannan::status::CheckState>& checks) {
  using dannan::status::Health;
  std::vector<kit::Check> out;
  out.reserve(checks.size());
  for (const auto& check : checks)
    out.push_back({check.name, check.health == Health::ready || check.health == Health::degraded,
                   check.reason.empty() ? std::nullopt : std::optional<std::string>(check.reason)});
  return out;
}

json::object plugin_manifest(const std::string& text) {
  const auto parsed = json::parse(text);
  if (!parsed || !parsed->is_object()) throw std::invalid_argument("the plugin's tir-admin.json is not a JSON object");
  const auto& manifest = parsed->as_object();
  const auto* contract = manifest.if_contains("contract");
  if (!contract || !contract->is_int64() || contract->as_int64() != 1) throw std::invalid_argument("the plugin's tir-admin.json is not of contract 1");
  const auto* version = manifest.if_contains("version");
  if (!version || !version->is_string() || version->as_string().empty()) throw std::invalid_argument("the plugin's tir-admin.json names no version");
  const auto* entry = manifest.if_contains("entry");
  if (!entry || !entry->is_string() || !entry->as_string().starts_with("/admin/") || entry->as_string().find("..") != std::string::npos)
    throw std::invalid_argument("the plugin's tir-admin.json names no entry module under /admin/");
  return manifest;
}

std::function<http::Response(http::Status, const std::string&)> error_responses(std::function<http::Response(http::Status, const std::string&)> body,
                                                                                std::function<void(const std::string&)> warn,
                                                                                std::function<std::int64_t()> now_ns) {
  struct Refusals {
    std::mutex mutex;
    std::optional<std::int64_t> logged_ns;
    std::uint64_t unlogged = 0;
  };
  return [refusals = std::make_shared<Refusals>(), body = std::move(body), warn = std::move(warn), now_ns = std::move(now_ns)](http::Status status,
                                                                                                                               const std::string& reason) {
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
    return body(status, reason);
  };
}

}  // namespace manannan::admin
