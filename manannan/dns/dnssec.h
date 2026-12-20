//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The DNSSEC core: canonical form and order (RFC 4034 6), key tags and DS
// digests, Ed25519 keys and signatures (RFC 8080, algorithm 15), RRSIGs
// (RFC 4034 3), type bitmaps, NSEC3 hashing (RFC 5155 5), and the signing
// of a whole zone with NSEC or NSEC3 denial (RFC 4035 2, RFC 5155 7.1).
// Signing happens ahead of time, never on the query path.
//
// The cryptography is Dannan's ports, handed in by the root: an Ed25519
// Signer and Verifier, SHA-256 for DS digests, and SHA-1 for NSEC3 (RFC 5155
// defines no other hash): Manannan's relaxation "dnssec.nsec3" (Decision
// 40), which the root leaves out when it is refused.
#pragma once
#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "dannan/crypto/ports.h"
#include "manannan/dns/message.h"
#include "manannan/dns/name.h"
#include "manannan/dns/zone.h"

namespace manannan::dns {

inline constexpr std::uint8_t algorithm_ed25519 = 15;
inline constexpr std::uint8_t digest_sha256 = 2;
inline constexpr std::uint16_t dnskey_zone_key = 0x0100;  // RFC 4034 2.1.1
inline constexpr std::uint16_t dnskey_sep = 0x0001;       // RFC 3757

// RFC 4034 6.2: the RDATA with the names in it lowered, for the types that
// clause lists; any other type's RDATA as it is.
std::vector<std::uint8_t> canonical_rdata(std::uint16_t type, std::span<const std::uint8_t> rdata);
// RFC 4034 6.1: true when `a` sorts before `b`.
bool canonical_less(const Name& a, const Name& b);

// The RSA algorithms (RFC 8624 3.1: 1, 5, 7, 8, 10). Manannan neither makes,
// serves nor names an RSA key: a zone holding one is refused.
bool is_rsa_algorithm(std::uint8_t algorithm);

// The types a signer makes in the zone it signs: DNSKEY, RRSIG, NSEC, NSEC3,
// NSEC3PARAM, CDS and CDNSKEY. The type's mnemonic, or none for any other.
// In a zone with dnssec on these are the server's alone: never written by a
// client, and what the store holds of them is not served.
std::optional<std::string_view> signer_type_name(std::uint16_t type);

// RFC 4034 Appendix B.
std::uint16_t key_tag(std::span<const std::uint8_t> dnskey_rdata);
std::vector<std::uint8_t> dnskey_rdata(std::uint16_t flags, std::uint8_t algorithm, std::span<const std::uint8_t> public_key);
// RFC 4034 5.1.4 with SHA-256 (RFC 4509, `sha256`): the DS RDATA naming a
// DNSKEY. Throws std::invalid_argument for a DNSKEY too short or of an RSA
// algorithm.
std::vector<std::uint8_t> ds_rdata(const Name& owner, std::span<const std::uint8_t> dnskey_rdata, const dannan::crypto::Hash& sha256);

// An Ed25519 private key (RFC 8032, 8080): PKCS#8 in secure memory, signing
// through the Ed25519 Signer that made it, which outlives it. Movable, not
// copied.
class Ed25519Key {
 public:
  // A new key from `signer`'s entropy.
  static Ed25519Key generate(const dannan::crypto::Signer& signer);
  // The key of a 32-octet seed; std::invalid_argument for another size, or
  // a signer that is not Ed25519's.
  static Ed25519Key from_seed(const dannan::crypto::Signer& signer, std::span<const std::uint8_t> seed);

  const std::array<std::uint8_t, 32>& public_key() const { return _public; }
  std::array<std::uint8_t, 64> sign(std::span<const std::uint8_t> message) const;

 private:
  Ed25519Key(const dannan::crypto::Signer& signer, dannan::crypto::Secret private_key);

  const dannan::crypto::Signer* _signer;
  dannan::crypto::Secret _private;
  std::array<std::uint8_t, 32> _public{};
};

// RFC 4034 3.1.
struct Rrsig {
  std::uint16_t type_covered = 0;
  std::uint8_t algorithm = 0;
  std::uint8_t labels = 0;
  std::uint32_t original_ttl = 0;
  std::uint32_t expiration = 0;
  std::uint32_t inception = 0;
  std::uint16_t key_tag = 0;
  Name signer;
  std::vector<std::uint8_t> signature{};

  friend bool operator==(const Rrsig&, const Rrsig&) = default;
};

std::optional<Rrsig> parse_rrsig(std::span<const std::uint8_t> rdata);
std::vector<std::uint8_t> rrsig_rdata(const Rrsig& rrsig);
// RFC 4034 3.1.3: the owner's labels, not counting the root or a leading "*".
std::uint8_t rrsig_labels(const Name& owner);
// RFC 4034 3.1.8.1: what the signature covers, for an RRset of `type` at
// `owner`. A wildcard expansion (fewer labels in the RRSIG than in the
// owner) is signed under the wildcard (RFC 4035 5.3.2).
std::vector<std::uint8_t> signed_data(const Rrsig& rrsig, const Name& owner, std::uint16_t klass, const std::vector<std::vector<std::uint8_t>>& rdatas);

struct SignatureWindow {
  std::uint32_t inception = 0;
  std::uint32_t expiration = 0;
};

// The RRSIG RDATA for `rrset`, by `key`, whose DNSKEY has `tag`.
std::vector<std::uint8_t> sign_rrset(const RRset& rrset, const Ed25519Key& key, std::uint16_t tag, const Name& signer, SignatureWindow window);
// Whether `rrsig_rdata` is a valid Ed25519 signature over `rrset` by the
// DNSKEY `dnskey`, by `ed25519`, ignoring the validity window.
bool verify_rrsig(const RRset& rrset, std::span<const std::uint8_t> rrsig_rdata, std::span<const std::uint8_t> dnskey, const dannan::crypto::Verifier& ed25519);

// RFC 4034 4.1.2: the type bitmap for a set of types.
std::vector<std::uint8_t> type_bitmap(std::vector<std::uint16_t> types);

// RFC 5155 5: the SHA-1 hash of the lowered name, iterated, by `sha1`.
std::array<std::uint8_t, 20> nsec3_hash(const Name& name, std::span<const std::uint8_t> salt, std::uint16_t iterations, const dannan::crypto::Hash& sha1);
// RFC 4648 7, lowercase and unpadded, as NSEC3 owner labels are written.
std::string base32hex(std::span<const std::uint8_t> data);

enum class Denial { nsec, nsec3 };

struct ZoneSigning {
  SignatureWindow window;
  Denial denial = Denial::nsec3;  // with no salt and no extra iterations (RFC 9276)
  // Whether the key also signs the DNSKEY RRset. In a cluster the
  // key-signing key does that, and its RRSIG comes in with the records.
  bool sign_dnskey = false;
  // SHA-1, for NSEC3 denial alone (Decision 40); sign_zone throws
  // std::invalid_argument for NSEC3 without it.
  const dannan::crypto::Hash* nsec3_sha1 = nullptr;
  // An RRSIG to serve over an RRset in place of signing it (a signature
  // stored as the change was decided), or none to sign it; and each RRSIG
  // signed here, as made. RRSIGs already in the records are never offered.
  std::function<std::optional<std::vector<std::uint8_t>>(const RRset&)> stored{};
  std::function<void(const RRset&, const std::vector<std::uint8_t>&)> signed_now{};
};

// The zone's records, signed: an RRSIG by `key` (tag `tag`) over every
// authoritative RRset (RFC 4035 2.2: not the NS at a cut, nor glue), the
// NSEC or NSEC3 chain (with NSEC3PARAM) and its RRSIGs. RRSIGs already in
// `records` are kept and not re-signed. Throws std::invalid_argument if the
// records do not hold the apex SOA, or for NSEC3 without SHA-1.
std::vector<Record> sign_zone(const Name& origin, const std::vector<Record>& records, const Ed25519Key& key, std::uint16_t tag, const ZoneSigning& signing);

}  // namespace manannan::dns
