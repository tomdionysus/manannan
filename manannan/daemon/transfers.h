//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Zone transfers out, as the zone's access list allows them (Decision 108):
// the request's TSIG answered as RFC 8945 5.2 says before the list is read,
// then the first rule that matches the client's address and key decides,
// then the zone's NOTIFY targets when transfer_from_notify is set; anything
// else is REFUSED. What is served is the zone as the client's catalog
// answers it (RFC 5936 AXFR); IXFR is answered as AXFR over TCP (RFC 1995 4
// allows it) and with the SOA alone over UDP (RFC 1995 2).
#pragma once
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "manannan/daemon/sealing.h"
#include "manannan/daemon/zones.h"
#include "manannan/dns/tsig.h"
#include "manannan/dns/zone.h"

namespace manannan::daemon {

// Whether `rule` matches a client at `client` (4 or 16 octets) whose request
// was signed by `key` (lowered, with its final dot; empty: unsigned): every
// list it sets has a match, and a rule that sets neither matches all.
bool acl_rule_matches(const AclRule& rule, std::span<const std::uint8_t> client, const std::string& key);

class Transfers {
 public:
  // `sealer` opens this node's sealings of the zones' keys; `macs` check and
  // sign the TSIGs. Both outlive this.
  Transfers(Zones& zones, std::string node, const Sealer& sealer, const dns::TsigMacs& macs);

  // The messages answering `query`, an AXFR or IXFR from `client` (4 or 16
  // octets) over TCP (`tcp`) or UDP, served from `catalog`, the outside
  // catalog of the view named `view` ("" the default), at `now` (unix
  // seconds): empty when none should be sent. Reads the store; never on an
  // io thread.
  std::vector<std::vector<std::uint8_t>> handle(std::span<const std::uint8_t> query, std::span<const std::uint8_t> client, bool tcp,
                                                const dns::Catalog& catalog, const std::string& view, std::uint64_t now);

 private:
  Zones& _zones;
  std::string _node;
  const Sealer& _sealer;
  const dns::TsigMacs& _macs;
};

}  // namespace manannan::daemon
