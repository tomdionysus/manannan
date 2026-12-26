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
// else is REFUSED. What is served is the zone as the outside catalog of the
// client's view answers it, never the internal one (RFC 5936 AXFR). IXFR
// (RFC 1995) is answered from the journal with one condensed step from the
// client's serial, where that serial names the zone's content alone; else
// as AXFR over TCP (RFC 1995 4 allows it) and with the SOA alone over UDP
// (Decision 109). A request with an OPT record is answered with one in every
// message (RFC 6891 7), BADVERS for a version not spoken, EXPIRE when asked
// in an authoritative answer (RFC 7314 3.1), and over UDP within the payload
// both ends allow.
#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <optional>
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
  // sign the TSIGs. Both outlive this. `udp_payload` is the UDP payload this
  // server advertises (dns.udp_payload). `warn` is given a line for each
  // transfer refused for a fault here.
  Transfers(Zones& zones, std::string node, const Sealer& sealer, const dns::TsigMacs& macs, std::uint16_t udp_payload,
            std::function<void(const std::string&)> warn);

  // The messages answering `query`, an AXFR or IXFR from `client` (4 or 16
  // octets) over TCP (`tcp`) or UDP, served from `catalog`, the outside
  // catalog of the view named `view` ("" the default), at `now` (unix
  // seconds): empty when none should be sent. Reads the store; never on an
  // io thread.
  std::vector<std::vector<std::uint8_t>> handle(std::span<const std::uint8_t> query, std::span<const std::uint8_t> client, bool tcp,
                                                const dns::Catalog& catalog, const std::string& view, std::uint64_t now);
  // How many dynamic sets transfers left out for never having been resolved
  // (Decision 121), one per set per transfer.
  std::uint64_t unresolved_left_out() const { return _unresolved_left_out.load(); }
  // How many transfers of a journalled zone whose serial names its content
  // alone were answered SERVFAIL because its stored build at the served serial
  // failed: never live state under that serial (Decisions 121, 171).
  std::uint64_t stored_build_failures() const { return _stored_build_failures.load(); }

 private:
  // An IXFR's records (RFC 1995 4) from the serial `behind` changes before the
  // zone's `records` (its AXFR) as one condensed step, built from the journal
  // and taken from what the view's outside catalog served then; none where
  // the serial does not name the content alone, or the version is not here.
  std::optional<std::vector<dns::Record>> incremental(const dns::Zone& zone, const ZoneSettings& settings, const std::vector<dns::Record>& records,
                                                      std::uint32_t behind, const std::string& view, std::uint64_t now);
  // A version of a zone's AXFR records as its registers hold it, through the
  // view's outside catalog (Decision 121): a set bound to nodes or a service
  // as the materialiser stored it, one never resolved left out (counted when
  // `count`), and an expired one until a pass removes it; a signed zone with
  // its stored signatures, at `now` (unix seconds). None: the version is not
  // here, or does not build the zone.
  std::optional<std::vector<dns::Record>> stored_records(const dns::Name& origin, const ZoneVersion& version, const std::string& view, std::uint64_t now,
                                                         bool count);

  Zones& _zones;
  std::string _node;
  const Sealer& _sealer;
  const dns::TsigMacs& _macs;
  std::uint16_t _udp_payload;
  std::function<void(const std::string&)> _warn;
  std::atomic<std::uint64_t> _unresolved_left_out{0};
  std::atomic<std::uint64_t> _stored_build_failures{0};
};

}  // namespace manannan::daemon
