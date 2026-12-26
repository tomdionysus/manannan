//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The store port's adapter: each call onto a Dagda node's context. Dagda's
// open takes no kind or merge rule yet, so a space is opened by its name with
// Dagda's default options, under which the later write stands, a write after a
// removal among them: Space::removal_final is not yet asked of Dagda.
#pragma once

#include <dagda/context.h>

#include <boost/asio/system_executor.hpp>
#include <future>
#include <memory>

#include "manannan/daemon/store.h"

namespace manannan::daemon {

// The adapter over a Dagda node's context.
class DagdaStore final : public Store {
 public:
  explicit DagdaStore(dagda::Context& context) : _context(context) {}

  dagda::SpaceOpened open(const Space& space, std::chrono::milliseconds wait) override {
    return _context.registers().open(space.name, dagda::Context::Registers::defaults(), wait);
  }
  dagda::RegisterEvidence commit(const dagda::heads::SpaceId& space, std::vector<dagda::heads::RegisterOp> ops, std::chrono::milliseconds wait) override {
    return _context.registers().commit(space, std::move(ops), wait);
  }
  dagda::RegisterRead get(const dagda::heads::SpaceId& space, const std::string& key, std::chrono::milliseconds wait) override {
    return _context.registers().get(space, key, wait);
  }
  dagda::RegisterRead get_register(const dagda::heads::SpaceId& space, const std::string& key, std::chrono::milliseconds wait) override {
    return _context.registers().get_register(space, key, wait);
  }
  dagda::RegisterList list(const dagda::heads::SpaceId& space, const std::string& prefix, dannan::sched::Cursor<std::string> from, std::size_t operations,
                           std::chrono::milliseconds wait) override {
    return _context.registers().list(space, prefix, std::move(from), operations, wait);
  }
  dagda::HeadReadEvidence read_head(const dagda::heads::SpaceId& space, dagda::HeadRead how, std::chrono::milliseconds wait) override {
    return _context.heads().read(space, how, wait);
  }
  // Dagda answers by the deadline, on the system executor, so the wait here ends.
  dagda::CaughtUp caught_up(const dagda::heads::SpaceId& space, std::chrono::milliseconds wait) override {
    auto answer = std::make_shared<std::promise<dagda::CaughtUp>>();
    auto answered = answer->get_future();
    _context.heads().caught_up(space, dagda::heads::Freshness::fresh, wait, boost::asio::system_executor(),
                               [answer](dagda::CaughtUp got) { answer->set_value(std::move(got)); });
    return answered.get();
  }
  dagda::HeadWatch watch(const dagda::heads::SpaceId& space, boost::asio::any_io_executor executor,
                         std::function<void(dagda::heads::HeadMoved)> notice) override {
    return _context.heads().watch(space, std::move(executor), std::move(notice));
  }
  void unwatch(const dagda::heads::SpaceId& space, std::uint64_t token) override { _context.heads().unwatch(space, token); }
  dagda::lease::Acquisition acquire_lease(const std::string& scope, const std::string& name, std::chrono::milliseconds wait) override {
    return _context.leases().acquire(scope, name, wait);
  }
  std::optional<dagda::lease::Lease> read_lease(const std::string& scope, const std::string& name) const override {
    return _context.leases().read(scope, name);
  }
  dagda::lease::Standing standing(const std::string& scope, const std::string& name, const dagda::lease::Lease& mine) const override {
    return _context.leases().standing(scope, name, mine);
  }

 private:
  dagda::Context& _context;
};

}  // namespace manannan::daemon
