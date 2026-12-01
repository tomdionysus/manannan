//
// Manannan - plugin-based dynamic DNS updater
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

namespace manannan::daemon {

// The process's main: the node program's exit code (0, 1 to start, 2 for a
// setting that cannot be used).
int run_node(int argc, char** argv);

}  // namespace manannan::daemon
