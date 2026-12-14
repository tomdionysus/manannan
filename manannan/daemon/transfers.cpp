//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/transfers.h"

#include <utility>

namespace manannan::daemon {

bool acl_rule_matches(const AclRule&, std::span<const std::uint8_t>, const std::string&) { return false; }

Transfers::Transfers(Zones& zones, std::string node, const Sealer& sealer, const dns::TsigMacs& macs)
    : _zones(zones), _node(std::move(node)), _sealer(sealer), _macs(macs) {}

std::vector<std::vector<std::uint8_t>> Transfers::handle(std::span<const std::uint8_t>, std::span<const std::uint8_t>, bool, const dns::Catalog&,
                                                         std::uint64_t) {
  return {};
}

}  // namespace manannan::daemon
