//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The admin API on Dannan's admin kit (Decision 144): each route of the table
// added to a dannan::admin::Api, which checks the caller's bearer credential
// and the route's scope and keeps the contract's deadline, CORS and error
// shape. A request's body is read whole, up to its route's bound, and must be
// JSON; then, on a worker, never on the server's executor, the caller's zone
// limits are applied and the route dispatched. Every answer is JSON, with its
// ETag and Location.
#pragma once
#include <dannan/admin/api.h>
#include <dannan/admin/common.h>
#include <dannan/http/server.h>
#include <dannan/status/readiness.h>

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "manannan/admin/model.h"
#include "manannan/admin/routes.h"

namespace manannan::admin {

struct MountOptions {
  // Runs blocking work off the server's executor: the node's worker pool.
  // False when it was refused (a full queue, a pool stopping): 503 busy.
  std::function<bool(std::function<void()>)> run;
  // Wall nanoseconds, for the call.
  std::function<std::int64_t()> now_ns;
  // admin.limits: who reaches only some zones (Decision 143).
  std::vector<Limit> limits;
  // The most body read, in octets: a change batch's (admin.batch_limit), and
  // every other route's (admin.body_limit). Past it, 413.
  std::uint64_t body_limit = 64 * 1024;
  std::uint64_t batch_limit = 1024 * 1024;
  // admin.step_up: routes, "METHOD pattern" as routes() names them, that take
  // only a credential whose acr is one of step_up_acr.
  std::vector<std::string> step_up;
  std::vector<std::string> step_up_acr;
};

// Adds every route of routes() to `api`. `backend` must outlive the server
// `api` is installed on.
void mount(dannan::admin::Api& api, Backend& backend, MountOptions options);

// Whether `route` ("METHOD pattern") is one of routes(): what admin.step_up
// may name.
bool is_route(const std::string& route);

// ServerOptions::error_body for a node: `body` (the kit's Api::error_body),
// with a line to `warn` when the core itself answers 503 (too many requests
// at once), which reaches no route and would otherwise be seen by the client
// alone. One line a minute at most, by `now_ns` (wall nanoseconds), counting
// those since the last.
std::function<dannan::http::Response(dannan::http::Status, const std::string&)> error_responses(
    std::function<dannan::http::Response(dannan::http::Status, const std::string&)> body, std::function<void(const std::string&)> warn,
    std::function<std::int64_t()> now_ns);

// What the kit's fixed routes (dannan::admin::Common) say of the node.
//
// The roster's nodes as /api/v1/cluster's members: draining is leaving, an
// active node not draining or worse is up, every other down; where it is
// reached, the address it was last observed at; `version` for `self`, and
// none for the others, whose versions are not advertised.
std::vector<dannan::admin::ClusterMember> cluster_members(const std::vector<NodeInfo>& nodes, const std::string& self, const std::string& version);
// /ready: ready while the node's health is ready or degraded; otherwise
// not, saying which checks hold it, by name only (an open route: a check's
// reason stays behind a credential).
dannan::admin::Readiness readiness_of(dannan::status::Health health, const std::vector<dannan::status::CheckState>& checks);
// /api/v1/node's checks: each passes while ready or degraded, its reason the
// detail.
std::vector<dannan::admin::Check> checks_of(const std::vector<dannan::status::CheckState>& checks);
// The installed plugin's tir-admin.json, as the build writes it: contract 1,
// a version, and an entry module under /admin/.
// @throws std::invalid_argument saying what is wrong.
json::object plugin_manifest(const std::string& text);

}  // namespace manannan::admin
