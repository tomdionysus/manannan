//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The change log in the admin space (spec 9.3): manannan/admin, a register
// space, holds "audit/<id>" for each change made through the API, its value
// the API's (admin/store_backend.h). An id orders by time; each entry expires
// after `audit_retention`, as Route 53's event history does, so the log
// compacts itself and stays out of the hot path. Up to 0.5 the space held the
// local administrator too ("local/administrator"), carried to a space of its
// own (admin/local_administrator.h, carry_administrator()).
#pragma once
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "manannan/daemon/register_space.h"

namespace manannan::daemon {

constexpr std::chrono::hours audit_retention{24 * 90};

class AdminLog : public RegisterSpace {
 public:
  static constexpr const char* space = spaces::admin.name;

  explicit AdminLog(Store& store, std::chrono::milliseconds deadline = std::chrono::seconds(30));

  // Writes an entry, expiring `audit_retention` after `now_ns`.
  void append(const std::string& id, const std::string& value, std::int64_t now_ns);
  // Entries newest first, each id and value: those with an id below `before`
  // when given, at most `limit`, from the cluster's newest head when it can
  // be had soon.
  std::vector<std::pair<std::string, std::string>> entries(const std::optional<std::string>& before, std::size_t limit);
};

}  // namespace manannan::daemon
