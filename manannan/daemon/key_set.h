//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// A zone's key records as the threshold key signed them (Decision 127): what
// the threshold keeps in rrsig/<zone> and every zone holds in its own
// keystate/<zone>, in one form, so the serial decides the key records on
// every signing path.
#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "dannan/crypto/ports.h"
#include "manannan/dns/name.h"

namespace manannan::daemon {

// A DNSKEY set signed by the threshold key, with the CDS and CDNSKEY sets
// derived from it (key_set_records) signed as well.
struct SignedKeySet {
  std::vector<std::vector<std::uint8_t>> dnskeys;
  std::vector<std::uint8_t> rrsig;  // RRSIG RDATA, over the DNSKEY set
  std::uint32_t expiration = 0;
  std::uint32_t inception = 0;
  std::uint32_t ttl = 0;  // the TTL the three sets are signed for
  std::vector<std::uint8_t> cds_rrsig{};
  std::vector<std::uint8_t> cdnskey_rrsig{};
  // The coordinator's epoch and the round it signed in; round 0: a set
  // written before rounds, which orders by inception, then expiration.
  std::uint64_t epoch = 0;
  std::uint64_t round = 0;

  bool operator==(const SignedKeySet&) const = default;
};

// Whether `a` was signed after `b`: by (epoch, round) when both have a
// round; a set with a round is after one without; otherwise by inception,
// then expiration.
bool signed_after(const SignedKeySet& a, const SignedKeySet& b);

// A signed set as a register holds it, and back; none when the text does not
// decode. One written before rounds has none of the later fields, and reads
// with them empty or 0.
std::string encode_key_set(const SignedKeySet& set);
std::optional<SignedKeySet> decode_key_set(const std::string& text);

// The records of a signed set at `origin`: the DNSKEY set, then for each
// key-signing (SEP) key in it a CDNSKEY and a CDS with SHA-256 (RFC 7344,
// RFC 8078). By type, in that order, each set's RDATA in the order the set
// holds its keys. What the threshold signs and what a zone serves, alike.
struct KeySetRecords {
  std::vector<std::vector<std::uint8_t>> dnskey;
  std::vector<std::vector<std::uint8_t>> cds;
  std::vector<std::vector<std::uint8_t>> cdnskey;
};
KeySetRecords key_set_records(const dns::Name& origin, const std::vector<std::vector<std::uint8_t>>& dnskeys, const dannan::crypto::Hash& sha256);

}  // namespace manannan::daemon
