//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The daemon with its zone serials' agreement space served from memory: a
// stand-in behind the port for the durable store, so the whole-daemon tests
// found and agree through the node's own serve() path. Built for the tests
// alone and installed nowhere; a daemon never serves from memory.
#include <dannan/agree/memory_store.h>

#include <memory>
#include <utility>

#include "manannan/daemon/node.h"

int main(int argc, char** argv) {
  manannan::daemon::NodePorts ports;
  ports.serials_store = [](manannan::daemon::SerialsStoreParts parts) {
    return std::make_shared<dannan::agree::MemoryStore>(std::move(parts.completions), true);
  };
  return manannan::daemon::run_node(argc, argv, std::move(ports));
}
