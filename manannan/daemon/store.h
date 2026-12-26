//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The store port: every call the daemon makes on Dagda's store, each wait
// handed in by its caller. Dagda's value types (ops, registers, the results)
// are values and pass through as they are. DagdaStore (dagda_store.h) is the
// one adapter, built in node.cpp's root; tests wrap it to record each call.
#pragma once

#include <dagda/context.h>

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "manannan/daemon/spaces.h"

namespace manannan::daemon {

// A commit that did not finish and was not refused on a condition (a
// conflict commits nothing): Dagda cannot say whether it landed, as when
// its deadline passed, so it may yet. Every such write throws this, and the
// admin API answers it 503 timed_out, never unavailable, which says nothing
// was written (Decision 140).
class OutcomeUnknown : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

class Store {
 public:
  virtual ~Store() = default;

  // Registers: a space of spaces.h, opened with its kind and merge rule.
  virtual dagda::SpaceOpened open(const Space& space, std::chrono::milliseconds wait) = 0;
  virtual dagda::RegisterEvidence commit(const dagda::heads::SpaceId& space, std::vector<dagda::heads::RegisterOp> ops, std::chrono::milliseconds wait) = 0;
  virtual dagda::RegisterRead get(const dagda::heads::SpaceId& space, const std::string& key, std::chrono::milliseconds wait) = 0;
  virtual dagda::RegisterRead get_register(const dagda::heads::SpaceId& space, const std::string& key, std::chrono::milliseconds wait) = 0;
  virtual dagda::RegisterList list(const dagda::heads::SpaceId& space, const std::string& prefix, dannan::sched::Cursor<std::string> from,
                                   std::size_t operations, std::chrono::milliseconds wait) = 0;

  // Heads.
  virtual dagda::HeadReadEvidence read_head(const dagda::heads::SpaceId& space, dagda::HeadRead how, std::chrono::milliseconds wait) = 0;
  // Whether this node is caught up with its peers, every holder asked at the
  // call: when it is, every head a majority of the agreed members accepted
  // before the call is held here, so a read after it is a majority's.
  virtual dagda::CaughtUp caught_up(const dagda::heads::SpaceId& space, std::chrono::milliseconds wait) = 0;
  // Waits on nothing.
  virtual dagda::HeadWatch watch(const dagda::heads::SpaceId& space, boost::asio::any_io_executor executor,
                                 std::function<void(dagda::heads::HeadMoved)> notice) = 0;
  virtual void unwatch(const dagda::heads::SpaceId& space, std::uint64_t token) = 0;

  // Leases: acquired within `wait`; as this node holds them, waiting on nothing.
  virtual dagda::lease::Acquisition acquire_lease(const std::string& scope, const std::string& name, std::chrono::milliseconds wait) = 0;
  virtual std::optional<dagda::lease::Lease> read_lease(const std::string& scope, const std::string& name) const = 0;
  virtual dagda::lease::Standing standing(const std::string& scope, const std::string& name, const dagda::lease::Lease& mine) const = 0;
};

}  // namespace manannan::daemon
