//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The admin API on Dannan's HTTP server (spec 11.2): each route of the table
// added to a router. A request's body is read whole, up to its route's bound,
// and must be JSON; then, on a worker, never on the server's executor, the
// caller is authenticated and the route dispatched. Every answer is JSON,
// with its ETag and Location, and never cached.
#pragma once
#include <dannan/http/server.h>

#include <cstdint>
#include <functional>
#include <optional>

#include "manannan/admin/routes.h"
#include "manannan/admin/sessions.h"

namespace manannan::admin {

struct MountOptions {
  // Who calls, from the request: the dashboard's session cookie with its
  // CSRF token, or a bearer token the authentication plugin verifies. None:
  // 401. Runs on a worker, so it may block.
  std::function<std::optional<Identity>(const dannan::http::Exchange& exchange)> authenticate;
  // Runs blocking work off the server's executor: the node's worker pool.
  // False when it was refused (a full queue, a pool stopping): 503.
  std::function<bool(std::function<void()>)> run;
  // Wall nanoseconds, for the call.
  std::function<std::int64_t()> now_ns;
  // The most body read, in octets: a change batch's (admin.batch_limit), and
  // every other route's (admin.body_limit). Past it, 413.
  std::uint64_t body_limit = 64 * 1024;
  std::uint64_t batch_limit = 1024 * 1024;
};

// Adds every route of routes() to `router`. `backend` must outlive the
// router's server.
void mount(dannan::http::Router& router, Backend& backend, MountOptions options);

// The identity behind a bearer token (the authentication plugin's); none or
// a throw as MountOptions::authenticate.
using BearerCheck = std::function<std::optional<Identity>(const std::string& token)>;

// MountOptions::authenticate over sessions (spec 11.4): a bearer token
// through `bearer` (none: no bearer is known), else the session cookie's
// session, whose X-CSRF-Token must come with every change (POST, PUT, PATCH,
// DELETE): ApiError 403 "csrf" otherwise. `sessions` must outlive it.
std::function<std::optional<Identity>(const dannan::http::Exchange&)> session_authentication(Sessions& sessions, BearerCheck bearer);

struct SessionOptions {
  Sessions* sessions = nullptr;
  // The local administrator's record, and whether its sign-in is on (off
  // once an authentication plugin is configured, unless the operator says).
  KeyValue* local = nullptr;
  // Its password's check (Argon2id).
  const dannan::crypto::PasswordHash* passwords = nullptr;
  std::function<bool()> local_enabled;
  std::function<bool(std::function<void()>)> run;
  std::function<std::int64_t()> now_ns;
  std::function<void(const std::string&)> warn;
};

// /api/v1/session: POST {"username", "password"} signs the local
// administrator in (201, the session's cookie set, and its identity and
// CSRF token in the body; 401 wrong_credentials; 429 after ten failures
// from one address in fifteen minutes); GET gives the session's identity and
// CSRF token; DELETE, with the token, signs out (204, the cookie cleared).
void mount_sessions(dannan::http::Router& router, SessionOptions options);

// The core's own answers (ServerOptions::error_body) as the API's:
// {"error":{"code","message"}}, the code named for the status.
dannan::http::Response error_response(dannan::http::Status status, const std::string& reason);

// ServerOptions::error_body for a node: error_response, with a line to `warn`
// when the core itself answers 503 (too many requests at once), which reaches
// no route and would otherwise be seen by the client alone. One line a minute
// at most, by `now_ns` (wall nanoseconds), counting those since the last.
std::function<dannan::http::Response(dannan::http::Status, const std::string&)> error_responses(std::function<void(const std::string&)> warn,
                                                                                                std::function<std::int64_t()> now_ns);

}  // namespace manannan::admin
