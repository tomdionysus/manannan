//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/admin/roles.h"

#include <algorithm>
#include <cctype>

namespace manannan::admin {
namespace {

// A zone's name as limits compare it: lowercase, without the final dot.
std::string plain(std::string name) {
  std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  if (!name.empty() && name.back() == '.') name.pop_back();
  return name;
}

}  // namespace

Identity identity_from(const dannan::admin::Principal& principal, const std::vector<Limit>& limits) {
  Identity identity;
  identity.subject = principal.subject;
  identity.name = principal.name.value_or(principal.subject);
  identity.scopes = principal.scopes;
  for (const auto& limit : limits) {
    if (limit.subject != principal.subject) continue;
    if (!identity.zones) identity.zones.emplace();
    identity.zones->insert(identity.zones->end(), limit.zones.begin(), limit.zones.end());
  }
  return identity;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

bool may_reach(const Identity& identity, const std::string& zone) {
  if (!identity.zones) return true;
  const std::string wanted = plain(zone);
  return std::any_of(identity.zones->begin(), identity.zones->end(), [&](const std::string& named) { return plain(named) == wanted; });
}

bool reaches_cluster(const Identity& identity) { return !identity.zones; }

bool holds(const Identity& identity, const std::string& scope) {
  return std::any_of(identity.scopes.begin(), identity.scopes.end(), [&](const std::string& held) { return held == scope; });
}

}  // namespace manannan::admin
