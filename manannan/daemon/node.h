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

#include <dagda/domain/storage_key.h>
#include <dannan/crypto/suite.h>
#include <dannan/status/log.h>
#include <dannan/storage/file_system.h>

#include <boost/asio/any_io_executor.hpp>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>

namespace dannan::agree {
class AcceptorStore;
}  // namespace dannan::agree

namespace manannan::daemon {

// What the acceptor store of the zones' serials is made with. The references
// and the executors outlive it.
struct SerialsStoreParts {
  dannan::storage::FileSystem& files;
  std::filesystem::path directory;                       // its own, under the node's state
  std::string space;                                     // the agreement space it is of
  std::shared_ptr<const dagda::domain::StorageKey> key;  // the node-local key
  boost::asio::any_io_executor disk;                     // where it may wait on the disk
  boost::asio::any_io_executor completions;
  dannan::status::ScopedLogger logger;
  const dannan::crypto::Suite& suite;
};

// What the process hands the node beyond its settings.
struct NodePorts {
  // The acceptor store the zones' serials' agreement space is served from,
  // opened before it is returned, and durable before it says kept. None, or
  // one that throws: the node neither serves nor founds that space, journals
  // no zone change, and says why in its status.
  std::function<std::shared_ptr<dannan::agree::AcceptorStore>(SerialsStoreParts)> serials_store;
};

// The process's main: the node program's exit code (0, 1 to start, 2 for a
// setting that cannot be used).
int run_node(int argc, char** argv, NodePorts ports = {});

}  // namespace manannan::daemon
