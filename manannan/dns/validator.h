//
// Manannan - distributed DNS backend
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
//
// The cryptography is Dannan's ports, handed in by the root: a Verifier per
// algorithm and a Hash per digest. What is Manannan's is the encoding: a
// DNSKEY's public key laid out as the SubjectPublicKeyInfo the Verifier
// reads. ECDSA signatures are raw r||s in both DNSSEC and the port.
#pragma once
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <vector>

#include "dannan/crypto/ports.h"
#include "manannan/dns/message.h"
#include "manannan/dns/name.h"

namespace manannan::dns {

// The ports validation runs on, one per algorithm and digest, from the root.
struct ValidatorPorts {
  const dannan::crypto::Verifier& rsa_sha256;  // 8: forced by the zones that sign with it
  const dannan::crypto::Verifier& rsa_sha512;  // 10: likewise
  const dannan::crypto::Verifier& ecdsa_p256;  // 13
  const dannan::crypto::Verifier& ecdsa_p384;  // 14
  const dannan::crypto::Verifier& ed25519;     // 15
  const dannan::crypto::Verifier& ed448;       // 16
  const dannan::crypto::Hash& sha256;          // DS digest 2
  const dannan::crypto::Hash& sha384;          // DS digest 4
  // NSEC3's SHA-1 (RFC 5155 defines no other hash): Manannan's relaxation
  // "dnssec.nsec3" (Decision 40). nullptr when it is refused: NSEC alone is
  // accepted, and an NSEC3 proof is bogus.
  const dannan::crypto::Hash* nsec3_sha1;
  // Asked before each NSEC3 proof is checked with it, naming the zone: the
  // relaxation's admit (its WARN line). False, the proof is bogus. Empty:
  // admitted, and nothing is told.
  std::function<bool(const Name& zone)> nsec3_admit{};
};

// The algorithms validated: RSA/SHA-256 (8), RSA/SHA-512 (10), ECDSA P-256
// (13) and P-384 (14), Ed25519 (15), Ed448 (16). Others make a zone
// insecure, not bogus (RFC 4035 5.2).
bool validator_supports(std::uint8_t algorithm);
// The DS digests matched: SHA-256 (2) and SHA-384 (4).
bool validator_supports_digest(std::uint8_t digest);

// The DNSKEY public key `key` of `algorithm` (RFC 3110, 6605, 8080) as a
// SubjectPublicKeyInfo (RFC 5280 4.1, 3279, 5480, 8410); nothing for a key
// of the wrong size, an RSA modulus outside 1024 to 4096 bits (RFC 8624
// 3.1), or an algorithm not validated.
std::optional<std::vector<std::uint8_t>> dnskey_spki(std::uint8_t algorithm, std::span<const std::uint8_t> key);

// Whether `signature` over `data` verifies with the DNSKEY RDATA `dnskey`
// (its public key in the algorithm's wire form: RFC 3110, 6605, 8080).
bool verify_signature(std::span<const std::uint8_t> dnskey, std::span<const std::uint8_t> data, std::span<const std::uint8_t> signature,
                      const ValidatorPorts& ports);

// Whether the DS RDATA `ds` names the DNSKEY RDATA `dnskey` at `owner`: its
// key tag, algorithm and digest (RFC 4034 5.1.4).
bool ds_matches(const Name& owner, std::span<const std::uint8_t> dnskey, std::span<const std::uint8_t> ds, const ValidatorPorts& ports);

// Whether one of `rrsigs` (RRSIG records) over `rrset` (the records of one
// owner and type) verifies with one of `dnskeys`, signed by `signer`, valid
// at `now` (unix seconds, RFC 1982 compared), with zone-key flags set.
bool rrset_verifies(const std::vector<Record>& rrset, const std::vector<Record>& rrsigs, const std::vector<std::vector<std::uint8_t>>& dnskeys,
                    const Name& signer, std::uint32_t now, const ValidatorPorts& ports);

// The root's trust anchors, as DS RDATA: the IANA KSK-2017 (key tag 20326)
// and KSK-2024 (key tag 38696), both RSA/SHA-256 with SHA-256 digests.
std::vector<std::vector<std::uint8_t>> root_trust_anchors();

}  // namespace manannan::dns
