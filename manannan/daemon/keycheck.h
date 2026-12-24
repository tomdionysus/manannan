//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <dannan/crypto/ports.h>

#include <chrono>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

#include "manannan/daemon/sealing.h"
#include "manannan/daemon/store.h"
#include "manannan/daemon/threshold.h"

namespace manannan::daemon {

// What manannan-keycheck reports of a node's store (tools/keycheck), a
// tab-separated line each to `out`, never a value:
//   - each record of the key-signing key's space (Threshold::space): its
//     kind, its name, and whether 0.6 reads that kind;
//   - the key-signing key as 0.6 decodes it (generation, t, holders), whether
//     `node`'s own share opens with `sealing`, the nodes with a sealing key
//     published, the signed DNSKEY sets and the retired nodes;
//   - each update key, and whether `node`'s sealing of its secret opens;
//   - the values `sealing` opened with a relaxation, from `admitted`, which
//     its own callback fills as it opens them.
// It calls nothing that writes. Returns 0 when everything `node` should open
// opens, 3 when something does not, 1 when the space cannot be listed (said
// on `err`). `scheme`, `entropy` and `sha256` are Threshold's; `deadline`
// bounds each store call.
int keycheck(Store& store, const std::string& node, const Sealer& sealing, const ThresholdScheme& scheme, dannan::crypto::Entropy& entropy,
             const dannan::crypto::Hash& sha256, const std::vector<std::pair<Sealing::Form, std::string>>& admitted, std::ostream& out, std::ostream& err,
             std::chrono::milliseconds deadline = std::chrono::seconds(30));

}  // namespace manannan::daemon
