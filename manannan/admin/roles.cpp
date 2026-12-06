//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/admin/roles.h"

#include <algorithm>
#include <cctype>

namespace manannan::admin {
namespace {

// A zone's name as grants compare it: lowercase, without the final dot.
std::string plain(std::string name) {
  std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  if (!name.empty() && name.back() == '.') name.pop_back();
  return name;
}

bool covers(const Grant& grant, const std::string& zone) {
  if (grant.role == Role::administrator || grant.zones.empty()) return true;
  const std::string wanted = plain(zone);
  return std::any_of(grant.zones.begin(), grant.zones.end(), [&](const std::string& named) { return plain(named) == wanted; });
}

}  // namespace

bool allowed(const Identity& identity, const Need& need, const std::string& zone) {
  return std::any_of(identity.grants.begin(), identity.grants.end(), [&](const Grant& grant) {
    if (grant.role < need.role) return false;
    switch (need.scope) {
      case Scope::cluster:
        return grant.role == Role::administrator || grant.zones.empty();
      case Scope::zone:
        return covers(grant, zone);
      case Scope::some_zone:
        return true;
    }
    return false;  // LCOV_EXCL_LINE
  });
}

bool may_read(const Identity& identity, const std::string& zone) { return allowed(identity, {Role::read_only, Scope::zone}, zone); }

std::vector<Grant> map_groups(const std::vector<std::string>& groups, const std::vector<GroupGrant>& table) {
  std::vector<Grant> grants;
  for (const auto& row : table)
    if (std::find(groups.begin(), groups.end(), row.group) != groups.end()) grants.push_back(row.grant);
  return grants;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

const char* role_name(Role role) {
  switch (role) {
    case Role::read_only:
      return "read_only";
    case Role::editor:
      return "editor";
    case Role::administrator:
      return "administrator";
  }
  return "";  // LCOV_EXCL_LINE
}

std::optional<Role> role_from_name(const std::string& name) {
  for (const auto role : {Role::read_only, Role::editor, Role::administrator})
    if (name == role_name(role)) return role;
  return std::nullopt;
}

}  // namespace manannan::admin
