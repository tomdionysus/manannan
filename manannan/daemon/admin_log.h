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
// compacts itself and stays out of the hot path.
#pragma once
#include <dagda/context.h>

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "manannan/daemon/store.h"

namespace manannan::daemon {

constexpr std::chrono::hours audit_retention{24 * 90};

class AdminLog {
 public:
  static constexpr const char* space = spaces::admin.name;

  explicit AdminLog(Store& store, std::chrono::milliseconds deadline = std::chrono::seconds(30));

  // Opens or joins the space; it does not wait for the cluster. Every call
  // waits on the store and must not run on an io thread; each throws
  // std::runtime_error with the store's reason when it cannot be done.
  void open();
  // Writes an entry, expiring `audit_retention` after `now_ns`.
  void append(const std::string& id, const std::string& value, std::int64_t now_ns);
  // Entries newest first, each id and value: those with an id below `before`
  // when given, at most `limit`, from the cluster's newest head when it can
  // be had soon.
  std::vector<std::pair<std::string, std::string>> entries(const std::optional<std::string>& before, std::size_t limit);

  // The space's other registers, by key: the local administrators
  // ("local/...") (Decisions 34, 167 and 174). `get` reads this replica, and
  // when the key is not there, the cluster's newest head, so one made on
  // another node is found.
  std::optional<std::string> get(const std::string& key);
  // Expiring at `expires_ns` (wall nanoseconds); 0: never.
  void put(const std::string& key, const std::string& value, std::int64_t expires_ns = 0);
  // For good: the space's removals are final (spaces.h), so never an entry of
  // the log, nor a key that is to be written again.
  void remove(const std::string& key);
  // Those under `prefix`, each key and value, in the order of their keys:
  // this replica's, and the cluster's newest head's when it holds none or
  // `newest` asks for it. A head that cannot be had soon is done without.
  std::vector<std::pair<std::string, std::string>> list(const std::string& prefix, bool newest);

 private:
  Store& _store;
  std::chrono::milliseconds _deadline;
  dagda::heads::SpaceId _space{};
};

}  // namespace manannan::daemon
