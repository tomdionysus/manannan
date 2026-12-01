//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// DNSSEC validation of other people's zones, for the internal resolver
// (spec 8.4, RFC 4035 5): signatures checked by the algorithms the zones of
// the internet use, DS digests matched to DNSKEYs, the root's trust
// anchors.
//
// RSA, only here (Decision 31): the root zone and most others sign with
// RSA (algorithms 8 and 10), so a validator has no alternative but to
// verify it. This is the one place Manannan touches RSA, and it only ever
// verifies a signature someone else made; Manannan never makes, serves or
// accepts an RSA key in its own zones (Decision 20, dnssec.h).
#pragma once
#include <cstdint>
#include <span>
#include <vector>

#include "manannan/dns/message.h"
#include "manannan/dns/name.h"

namespace manannan::dns {

// The algorithms validated: RSA/SHA-256 (8), RSA/SHA-512 (10), ECDSA P-256
// (13) and P-384 (14), Ed25519 (15), Ed448 (16). Others make a zone
// insecure, not bogus (RFC 4035 5.2).
bool validator_supports(std::uint8_t algorithm);
// The DS digests matched: SHA-256 (2) and SHA-384 (4).
bool validator_supports_digest(std::uint8_t digest);

// Whether `signature` over `data` verifies with the DNSKEY RDATA `dnskey`
// (its public key in the algorithm's wire form: RFC 3110, 6605, 8080).
bool verify_signature(std::span<const std::uint8_t> dnskey, std::span<const std::uint8_t> data, std::span<const std::uint8_t> signature);

// Whether the DS RDATA `ds` names the DNSKEY RDATA `dnskey` at `owner`: its
// key tag, algorithm and digest (RFC 4034 5.1.4).
bool ds_matches(const Name& owner, std::span<const std::uint8_t> dnskey, std::span<const std::uint8_t> ds);

// Whether one of `rrsigs` (RRSIG records) over `rrset` (the records of one
// owner and type) verifies with one of `dnskeys`, signed by `signer`, valid
// at `now` (unix seconds, RFC 1982 compared), with zone-key flags set.
bool rrset_verifies(const std::vector<Record>& rrset, const std::vector<Record>& rrsigs, const std::vector<std::vector<std::uint8_t>>& dnskeys,
                    const Name& signer, std::uint32_t now);

// The root's trust anchors, as DS RDATA: the IANA KSK-2017 (key tag 20326)
// and KSK-2024 (key tag 38696), both RSA/SHA-256 with SHA-256 digests.
std::vector<std::vector<std::uint8_t>> root_trust_anchors();

}  // namespace manannan::dns
