//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Who may do what (Decisions 143 and 144): the scopes Tir Admin's contract
// names, which the kit checks on each route, and Manannan's own zone limits,
// checked after it, so a zone can be handed to someone without giving them
// the cluster.
//
// - manannan:read: reading zones, record sets and the cluster;
// - manannan:records.write: changing record sets;
// - manannan:keys.write: update keys and their rolls, read or changed (a
//   key's secret opens its zone to whoever holds it);
// - manannan:admin: zones made, changed and removed, and the cluster's own
//   changes.
//
// Each route needs its one scope, none implying another: a console grants
// an operator the set.
//
// A limit names a subject and the zones it may reach. A caller with no limit
// reaches every zone and the cluster; one with a limit, manannan:admin
// included, reaches only its zones and no cluster route.
#pragma once
#include <dannan/admin/api.h>

#include <optional>
#include <string>
#include <vector>

namespace manannan::admin {

namespace scopes {
inline constexpr const char* read = "manannan:read";
inline constexpr const char* records_write = "manannan:records.write";
inline constexpr const char* keys_write = "manannan:keys.write";
inline constexpr const char* admin = "manannan:admin";
}  // namespace scopes

// One row of admin.limits: a subject and the zones it may reach.
struct Limit {
  std::string subject;
  std::vector<std::string> zones;

  bool operator==(const Limit&) const = default;
};

// The caller: who the verifier resolved, and its zones by the limits.
struct Identity {
  std::string subject;  // stable: Lugh's sub, a token's subject, or "local:<user>"
  std::string name;     // for people to read
  std::vector<std::string> scopes;
  std::optional<std::vector<std::string>> zones;  // none: every zone, and the cluster

  bool operator==(const Identity&) const = default;
};

// `principal` as Manannan sees it: its zones are the limit naming its
// subject, every one such row's together; none when no row names it.
Identity identity_from(const dannan::admin::Principal& principal, const std::vector<Limit>& limits);

// What a route reaches past its scope: the cluster, the route's {zone}, or
// some zone (a list the handler narrows to the caller's zones).
enum class Reach { cluster, zone, some_zone };

// What a route needs: the kit's scope, and its reach.
struct Need {
  std::string scope = scopes::admin;
  Reach reach = Reach::cluster;
};

// Whether `identity` reaches `zone`, compared as a name (case and the final
// dot aside).
bool may_reach(const Identity& identity, const std::string& zone);

// Whether `identity` reaches the cluster: no limit names it.
bool reaches_cluster(const Identity& identity);

// Whether `identity` holds `scope`.
bool holds(const Identity& identity, const std::string& scope);

}  // namespace manannan::admin
