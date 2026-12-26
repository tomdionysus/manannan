//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/register_space.h"

#include <algorithm>
#include <stdexcept>

namespace manannan::daemon {
namespace {

// How long a read waits for the cluster's newest head before it reads its own.
constexpr std::chrono::milliseconds converge_deadline{5000};

}  // namespace

RegisterSpace::RegisterSpace(Store& store, const Space& named, std::chrono::milliseconds deadline) : _store(store), _deadline(deadline), _named(named) {}

void RegisterSpace::open() {
  const auto opened = _store.open(_named, _deadline);
  if (!opened.opened) throw std::runtime_error(std::string("cannot open ") + _named.name + ": " + opened.why);
  _space = opened.space;
}

void RegisterSpace::converge() { (void)_store.read_head(_space, dagda::HeadRead::converged, std::min(_deadline, converge_deadline)); }

std::optional<std::string> RegisterSpace::get(const std::string& key) {
  for (bool converged : {false, true}) {
    if (converged) converge();
    const auto held = _store.get(_space, key, _deadline);
    if (!held.finished) throw std::runtime_error("cannot read " + key + ": " + held.why);
    if (held.value) return std::string(held.value->value.begin(), held.value->value.end());
  }
  return std::nullopt;
}

void RegisterSpace::put(const std::string& key, const std::string& value, std::int64_t expires_ns) {
  std::optional<std::int64_t> expiry;
  if (expires_ns != 0) expiry = expires_ns;
  const auto written = _store.commit(_space, {dagda::heads::RegisterOp::put(key, dagda::store::Bytes(value.begin(), value.end()), {}, expiry)}, _deadline);
  if (!written.mutation.finished) throw OutcomeUnknown("cannot write " + key + ": " + written.mutation.why);
}

void RegisterSpace::remove(const std::string& key) {
  const auto written = _store.commit(_space, {dagda::heads::RegisterOp::remove(key)}, _deadline);
  if (!written.mutation.finished) throw OutcomeUnknown("cannot remove " + key + ": " + written.mutation.why);
}

std::vector<std::pair<std::string, std::string>> RegisterSpace::list(const std::string& prefix, bool newest) {
  std::vector<std::pair<std::string, std::string>> held;
  for (bool converged : {newest, true}) {
    if (converged) converge();
    dannan::sched::Cursor<std::string> from;
    for (bool more = true; more;) {
      const auto listed = _store.list(_space, prefix, from, page_operations, _deadline);
      if (!listed.finished) throw std::runtime_error("cannot list " + prefix + ": " + listed.why);
      for (const auto& [key, found] : listed.page.items) held.emplace_back(key, std::string(found.value.begin(), found.value.end()));
      more = !listed.page.complete();
      from = listed.page.next;
    }
    if (converged || !held.empty()) break;
  }
  return held;
}

}  // namespace manannan::daemon
