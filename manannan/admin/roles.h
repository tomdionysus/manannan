//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Who may do what (spec 11.4): three roles, each granted for every zone or
// for named ones, so a zone can be handed to someone without giving them
// the cluster.
//
// - administrator: everything, the cluster's settings and every zone;
// - editor: the record sets of its zones;
// - read_only: reading its zones.
//
// A role includes those below it. A grant for every zone (no zones named)
// also reads the cluster: its nodes, its status and its audit log.
#pragma once
#include <optional>
#include <string>
#include <vector>

namespace manannan::admin {

enum class Role { read_only, editor, administrator };

struct Grant {
  Role role = Role::read_only;
  std::vector<std::string> zones{};  // none: every zone

  bool operator==(const Grant&) const = default;
};

// The caller, as authentication gives it.
struct Identity {
  std::string subject;  // stable: Lugh's sub, or "local:<user>" for the local administrator
  std::string name;     // for people to read
  std::vector<Grant> grants;
};

// What a route needs: a role, over the cluster, over the route's {zone}, or
// over at least one zone (a list the handler narrows to the caller's zones).
enum class Scope { cluster, zone, some_zone };
struct Need {
  Role role = Role::administrator;
  Scope scope = Scope::cluster;
};

// Whether `identity` may do what `need` asks; `zone` is the route's {zone}
// for Scope::zone, compared as a name (case and the final dot aside).
bool allowed(const Identity& identity, const Need& need, const std::string& zone = "");

// Whether `identity` may read `zone`, for narrowing a list.
bool may_read(const Identity& identity, const std::string& zone);

// The grants Lugh groups give, by the API's table: each row a group and the
// grant its members hold. Rows for groups the caller is not in give nothing.
struct GroupGrant {
  std::string group;
  Grant grant;
};
std::vector<Grant> map_groups(const std::vector<std::string>& groups, const std::vector<GroupGrant>& table);

// "administrator", "editor", "read_only", and back; none for another word.
const char* role_name(Role role);
std::optional<Role> role_from_name(const std::string& name);

}  // namespace manannan::admin
