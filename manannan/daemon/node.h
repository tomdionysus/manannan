//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The daemon composed on the stack (spec section 4.1): a Dannan node run by
// dannan::supervise::run_node_program, its settings on Dannan's reader under
// the prefix MANANNAN, and Manannan's service loop on a thread of its own,
// stopped by the program's stop and retried in full by its reload (SIGHUP).
// With no cluster named it is a cluster of one on loopback, as 0.4 was a
// single node. With key custody configured, Dagda's store opens beside it.
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <functional>
#include <memory>

namespace dannan::agree {
class AcceptorStore;
}  // namespace dannan::agree

namespace manannan::daemon {

class Founding;
class LatePort;

// What the process hands the node beyond its settings.
struct NodePorts {
  // The acceptor store the zones' serials' agreement space is served from,
  // made on the running node's io executor: durable before it says kept
  // (Dagda 0.9.0's DurableStore). None: the node neither serves nor founds
  // that space, journals no zone change, and says why in its status.
  std::function<std::shared_ptr<dannan::agree::AcceptorStore>(boost::asio::any_io_executor)> serials_store;
  // Where the node stands with its cluster's founding (founding.h), outliving
  // the run. None: a member of a founded cluster, until Dannan says otherwise.
  Founding* founding = nullptr;
  // The writes this node brings back that the store will not merge unasked
  // (late_inbox.h), outliving the run. None: the store hands none over.
  LatePort* late = nullptr;
};

// The process's main: the node program's exit code (0, 1 to start, 2 for a
// setting that cannot be used).
int run_node(int argc, char** argv, NodePorts ports = {});

}  // namespace manannan::daemon
