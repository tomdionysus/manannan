//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Any bytes as RRSIG RDATA, and as RDATA of the types canonical form
// lowers. Parsing, canonical form and verification accept or refuse and do
// nothing else; what parses is written back to the same octets, and no
// forgery verifies: a difference aborts.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <vector>

#include "manannan/dns/dnssec.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace manannan::dns;
  static const Ed25519Key key = Ed25519Key::generate();
  static const std::vector<std::uint8_t> dnskey = dnskey_rdata(257, algorithm_ed25519, key.public_key());
  const std::span<const std::uint8_t> rdata(data, size);

  if (const auto rrsig = parse_rrsig(rdata)) {
    if (rrsig_rdata(*rrsig) != std::vector<std::uint8_t>(rdata.begin(), rdata.end())) std::abort();
    const RRset rrset{*Name::from_text("www.example.com"), rr_type::a, rr_class::in, 60, {{192, 0, 2, 1}}};
    if (verify_rrsig(rrset, rdata, dnskey)) std::abort();  // nobody but the key's holder signs
  }
  for (const std::uint16_t type : {rr_type::rrsig, rr_type::soa, rr_type::mx, rr_type::srv, rr_type::txt}) {
    if (canonical_rdata(type, rdata).size() != size) std::abort();
  }
  return 0;
}
