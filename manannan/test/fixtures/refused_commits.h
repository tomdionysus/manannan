//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The store port with its commits left unfinished, as when their deadline
// passed, not conflicted, once `refuse` is set, and its lists unfinished once
// `unlisted` is; every other call passed to the real adapter.

#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "manannan/daemon/store.h"

namespace manannan::test {

class RefusedCommits final : public daemon::Store {
 public:
  explicit RefusedCommits(Store& store) : _store(store) {}

  dagda::SpaceOpened open(const daemon::Space& space, std::chrono::milliseconds wait) override { return _store.open(space, wait); }
  dagda::RegisterEvidence commit(const dagda::heads::SpaceId& space, std::vector<dagda::heads::RegisterOp> ops, std::chrono::milliseconds wait) override {
    if (!refuse) return _store.commit(space, std::move(ops), wait);
    dagda::RegisterEvidence refused;
    refused.mutation.why = "the deadline passed";
    return refused;
  }
  dagda::RegisterRead get(const dagda::heads::SpaceId& space, const std::string& key, std::chrono::milliseconds wait) override {
    return _store.get(space, key, wait);
  }
  dagda::RegisterRead get_register(const dagda::heads::SpaceId& space, const std::string& key, std::chrono::milliseconds wait) override {
    return _store.get_register(space, key, wait);
  }
  dagda::RegisterList list(const dagda::heads::SpaceId& space, const std::string& prefix, dannan::sched::Cursor<std::string> from, std::size_t operations,
                           std::chrono::milliseconds wait) override {
    if (unlisted) {
      dagda::RegisterList refused;
      refused.why = "the store is not answering";
      return refused;
    }
    return _store.list(space, prefix, std::move(from), operations, wait);
  }
  dagda::HeadReadEvidence read_head(const dagda::heads::SpaceId& space, dagda::HeadRead how, std::chrono::milliseconds wait) override {
    return _store.read_head(space, how, wait);
  }
  dagda::CaughtUp caught_up(const dagda::heads::SpaceId& space, std::chrono::milliseconds wait) override { return _store.caught_up(space, wait); }
  dagda::HeadWatch watch(const dagda::heads::SpaceId& space, boost::asio::any_io_executor executor,
                         std::function<void(dagda::heads::HeadMoved)> notice) override {
    return _store.watch(space, std::move(executor), std::move(notice));
  }
  void unwatch(const dagda::heads::SpaceId& space, std::uint64_t token) override { _store.unwatch(space, token); }
  dagda::lease::Acquisition acquire_lease(const std::string& scope, const std::string& name, std::chrono::milliseconds wait) override {
    return _store.acquire_lease(scope, name, wait);
  }
  std::optional<dagda::lease::Lease> read_lease(const std::string& scope, const std::string& name) const override { return _store.read_lease(scope, name); }
  dagda::lease::Standing standing(const std::string& scope, const std::string& name, const dagda::lease::Lease& mine) const override {
    return _store.standing(scope, name, mine);
  }

  bool refuse = false;
  bool unlisted = false;

 private:
  Store& _store;
};

}  // namespace manannan::test
