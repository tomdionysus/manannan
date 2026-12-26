//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/admin_log.h"

#include <deque>
#include <stdexcept>

namespace manannan::daemon {
namespace {

constexpr const char* audit_prefix = "audit/";

}  // namespace

AdminLog::AdminLog(Store& store, std::chrono::milliseconds deadline) : RegisterSpace(store, spaces::admin, deadline) {}

void AdminLog::append(const std::string& id, const std::string& value, std::int64_t now_ns) {
  const auto expires = now_ns + std::chrono::duration_cast<std::chrono::nanoseconds>(audit_retention).count();
  const auto written =
      _store.commit(_space, {dagda::heads::RegisterOp::put(audit_prefix + id, dagda::store::Bytes(value.begin(), value.end()), {}, expires)}, _deadline);
  if (!written.mutation.finished) throw OutcomeUnknown("cannot write the change log: " + written.mutation.why);
}

std::vector<std::pair<std::string, std::string>> AdminLog::entries(const std::optional<std::string>& before, std::size_t limit) {
  converge();
  // Listed oldest first: the newest `limit` below `before` are the last kept.
  std::deque<std::pair<std::string, std::string>> kept;
  const std::size_t prefix = std::char_traits<char>::length(audit_prefix);
  dannan::sched::Cursor<std::string> from;
  while (limit > 0) {
    const auto listed = _store.list(_space, audit_prefix, from, page_operations, _deadline);
    if (!listed.finished) throw std::runtime_error("cannot read the change log: " + listed.why);
    for (const auto& [key, held] : listed.page.items) {
      std::string id = key.substr(prefix);
      if (before && id >= *before) continue;
      kept.emplace_back(std::move(id), std::string(held.value.begin(), held.value.end()));
      if (kept.size() > limit) kept.pop_front();
    }
    if (listed.page.complete()) break;
    from = listed.page.next;
  }
  return {kept.rbegin(), kept.rend()};
}

}  // namespace manannan::daemon
