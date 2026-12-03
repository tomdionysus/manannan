//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/admin_log.h"

#include <algorithm>
#include <deque>
#include <stdexcept>

namespace manannan::daemon {
namespace {

constexpr const char* audit_prefix = "audit/";
constexpr std::size_t page_operations = 256;
// How long a read waits for the cluster's newest head before it reads its own.
constexpr std::chrono::milliseconds converge_deadline{5000};

}  // namespace

AdminLog::AdminLog(dagda::Context& store, std::chrono::milliseconds deadline) : _store(store), _deadline(deadline) {}

void AdminLog::open() {
  const auto opened = _store.registers().open(space, dagda::Context::Registers::defaults(), _deadline);
  if (!opened.opened) throw std::runtime_error(std::string("cannot open ") + space + ": " + opened.why);
  _space = opened.space;
}

void AdminLog::append(const std::string& id, const std::string& value, std::int64_t now_ns) {
  const auto expires = now_ns + std::chrono::duration_cast<std::chrono::nanoseconds>(audit_retention).count();
  const auto written = _store.registers().commit(
      _space, {dagda::heads::RegisterOp::put(audit_prefix + id, dagda::store::Bytes(value.begin(), value.end()), {}, expires)}, _deadline);
  if (!written.mutation.finished) throw std::runtime_error("cannot write the change log: " + written.mutation.why);
}

std::vector<std::pair<std::string, std::string>> AdminLog::entries(const std::optional<std::string>& before, std::size_t limit) {
  (void)_store.heads().read(_space, dagda::HeadRead::converged, std::min(_deadline, converge_deadline));
  // Listed oldest first: the newest `limit` below `before` are the last kept.
  std::deque<std::pair<std::string, std::string>> kept;
  const std::size_t prefix = std::char_traits<char>::length(audit_prefix);
  dannan::sched::Cursor<std::string> from;
  while (limit > 0) {
    const auto listed = _store.registers().list(_space, audit_prefix, from, page_operations, _deadline);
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

std::optional<std::string> AdminLog::get(const std::string& key) {
  for (bool converged : {false, true}) {
    if (converged) (void)_store.heads().read(_space, dagda::HeadRead::converged, std::min(_deadline, converge_deadline));
    const auto held = _store.registers().get(_space, key, _deadline);
    if (!held.finished) throw std::runtime_error("cannot read " + key + ": " + held.why);
    if (held.value) return std::string(held.value->value.begin(), held.value->value.end());
  }
  return std::nullopt;
}

void AdminLog::put(const std::string& key, const std::string& value, std::int64_t expires_ns) {
  std::optional<std::int64_t> expiry;
  if (expires_ns != 0) expiry = expires_ns;
  const auto written =
      _store.registers().commit(_space, {dagda::heads::RegisterOp::put(key, dagda::store::Bytes(value.begin(), value.end()), {}, expiry)}, _deadline);
  if (!written.mutation.finished) throw std::runtime_error("cannot write " + key + ": " + written.mutation.why);
}

void AdminLog::remove(const std::string& key) {
  const auto written = _store.registers().commit(_space, {dagda::heads::RegisterOp::remove(key)}, _deadline);
  if (!written.mutation.finished) throw std::runtime_error("cannot remove " + key + ": " + written.mutation.why);
}

}  // namespace manannan::daemon
