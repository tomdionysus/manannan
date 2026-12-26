//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The store port as a test sees it: each call passed to the real adapter (so
// Dagda's own semantics hold, nothing re-implemented), its name, the wait it
// was given and the steady time it was made recorded.

#pragma once

#include <dannan/contract/time_source.h>

#include <chrono>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "manannan/daemon/store.h"

namespace manannan::test {

class RecordingStore final : public daemon::Store {
 public:
  struct Call {
    std::string name;
    std::optional<std::chrono::milliseconds> wait;  // none for a call that waits on nothing
    dannan::contract::TimePoint at;
  };

  // `inner` and `time` outlive this.
  RecordingStore(daemon::Store& inner, const dannan::contract::TimeSource& time) : _inner(inner), _time(time) {}

  dagda::SpaceOpened open(const daemon::Space& space, std::chrono::milliseconds wait) override {
    record("open", wait);
    {
      std::lock_guard lock(_mutex);
      _opened.push_back(space);
    }
    return _inner.open(space, wait);
  }
  dagda::RegisterEvidence commit(const dagda::heads::SpaceId& space, std::vector<dagda::heads::RegisterOp> ops, std::chrono::milliseconds wait) override {
    record("commit", wait);
    return _inner.commit(space, std::move(ops), wait);
  }
  dagda::RegisterRead get(const dagda::heads::SpaceId& space, const std::string& key, std::chrono::milliseconds wait) override {
    record("get", wait);
    return _inner.get(space, key, wait);
  }
  dagda::RegisterRead get_register(const dagda::heads::SpaceId& space, const std::string& key, std::chrono::milliseconds wait) override {
    record("get_register", wait);
    return _inner.get_register(space, key, wait);
  }
  dagda::RegisterList list(const dagda::heads::SpaceId& space, const std::string& prefix, dannan::sched::Cursor<std::string> from, std::size_t operations,
                           std::chrono::milliseconds wait) override {
    record("list", wait);
    return _inner.list(space, prefix, std::move(from), operations, wait);
  }
  dagda::HeadReadEvidence read_head(const dagda::heads::SpaceId& space, dagda::HeadRead how, std::chrono::milliseconds wait) override {
    record("read_head", wait);
    return _inner.read_head(space, how, wait);
  }
  dagda::CaughtUp caught_up(const dagda::heads::SpaceId& space, std::chrono::milliseconds wait) override {
    record("caught_up", wait);
    return _inner.caught_up(space, wait);
  }
  dagda::HeadWatch watch(const dagda::heads::SpaceId& space, boost::asio::any_io_executor executor,
                         std::function<void(dagda::heads::HeadMoved)> notice) override {
    record("watch", std::nullopt);
    return _inner.watch(space, std::move(executor), std::move(notice));
  }
  void unwatch(const dagda::heads::SpaceId& space, std::uint64_t token) override {
    record("unwatch", std::nullopt);
    _inner.unwatch(space, token);
  }
  dagda::lease::Acquisition acquire_lease(const std::string& scope, const std::string& name, std::chrono::milliseconds wait) override {
    record("acquire_lease", wait);
    return _inner.acquire_lease(scope, name, wait);
  }
  std::optional<dagda::lease::Lease> read_lease(const std::string& scope, const std::string& name) const override {
    record("read_lease", std::nullopt);
    return _inner.read_lease(scope, name);
  }
  dagda::lease::Standing standing(const std::string& scope, const std::string& name, const dagda::lease::Lease& mine) const override {
    record("standing", std::nullopt);
    return _inner.standing(scope, name, mine);
  }

  // What was called, in order; and the record emptied.
  std::vector<Call> calls() const {
    std::lock_guard lock(_mutex);
    return _calls;
  }
  // The spaces opened, in order, as each was asked for.
  std::vector<daemon::Space> opened() const {
    std::lock_guard lock(_mutex);
    return _opened;
  }
  void forget() {
    std::lock_guard lock(_mutex);
    _calls.clear();
  }

 private:
  void record(std::string name, std::optional<std::chrono::milliseconds> wait) const {
    std::lock_guard lock(_mutex);
    _calls.push_back({std::move(name), wait, _time.now()});
  }

  daemon::Store& _inner;
  const dannan::contract::TimeSource& _time;
  mutable std::mutex _mutex;
  mutable std::vector<Call> _calls;
  std::vector<daemon::Space> _opened;
};

}  // namespace manannan::test
