//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/dns/validator.h"

#include <algorithm>
#include <string>

#include "manannan/dns/dnssec.h"

namespace manannan::dns {
namespace {

using Octets = std::vector<std::uint8_t>;

// A DER tag and length (X.690 8.1.3), then `content`.
Octets der(std::uint8_t tag, std::span<const std::uint8_t> content) {
  Octets out{tag};
  const std::size_t n = content.size();
  if (n < 0x80) {
    out.push_back(static_cast<std::uint8_t>(n));
  } else {
    Octets length;
    for (std::size_t v = n; v != 0; v >>= 8) length.insert(length.begin(), static_cast<std::uint8_t>(v));
    out.push_back(static_cast<std::uint8_t>(0x80 | length.size()));
    out.insert(out.end(), length.begin(), length.end());
  }
  out.insert(out.end(), content.begin(), content.end());
  return out;
}

Octets joined(std::initializer_list<Octets> parts) {
  Octets out;
  for (const auto& part : parts) out.insert(out.end(), part.begin(), part.end());
  return out;
}

// An unsigned big-endian number as a DER INTEGER: no leading zeros, and one
// when the high bit is set, so it stays positive.
Octets der_unsigned(std::span<const std::uint8_t> value) {
  std::size_t skip = 0;
  while (skip + 1 < value.size() && value[skip] == 0) ++skip;
  Octets content;
  if (value[skip] & 0x80) content.push_back(0);
  content.insert(content.end(), value.begin() + static_cast<std::ptrdiff_t>(skip), value.end());
  return der(0x02, content);
}

// SEQUENCE { the algorithm identifier (already DER), BIT STRING { no unused bits, the key } }.
Octets spki(std::span<const std::uint8_t> algorithm, std::span<const std::uint8_t> key) {
  Octets bits{0};
  bits.insert(bits.end(), key.begin(), key.end());
  return der(0x30, joined({Octets(algorithm.begin(), algorithm.end()), der(0x03, bits)}));
}

// The algorithm identifiers (RFC 3279 2.3.1, RFC 5480 2.1.1, RFC 8410 3).
// Constant-initialized: a key built during another file's static
// initialization (a harness's root) reads them before any dynamic
// initializer here has run.
constexpr std::uint8_t rsa_encryption[] = {0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00};
constexpr std::uint8_t ec_p256[] = {0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
                                    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
constexpr std::uint8_t ec_p384[] = {0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22};
constexpr std::uint8_t id_ed25519[] = {0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70};
constexpr std::uint8_t id_ed448[] = {0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71};

// RFC 3110 2: an exponent length (one octet, or zero and two), the exponent, the modulus.
std::optional<Octets> rsa_spki(std::span<const std::uint8_t> key) {
  if (key.empty()) return std::nullopt;
  std::size_t at = 1;
  std::size_t exponent_length = key[0];
  if (exponent_length == 0) {
    if (key.size() < 3) return std::nullopt;
    exponent_length = std::size_t{key[1]} << 8 | key[2];
    at = 3;
  }
  if (exponent_length == 0 || at + exponent_length >= key.size()) return std::nullopt;
  const auto exponent = key.subspan(at, exponent_length);
  const auto modulus = key.subspan(at + exponent_length);
  if (modulus.size() * 8 < 1024 || modulus.size() * 8 > 4096) return std::nullopt;  // RFC 8624 3.1: too weak, or too costly
  // RFC 8017 A.1.1: RSAPublicKey ::= SEQUENCE { modulus, publicExponent }.
  return spki(rsa_encryption, der(0x30, joined({der_unsigned(modulus), der_unsigned(exponent)})));
}

// RFC 6605 4: the point's x and y, uncompressed.
std::optional<Octets> ec_spki(std::span<const std::uint8_t> algorithm, std::span<const std::uint8_t> key, std::size_t size) {
  if (key.size() != 2 * size) return std::nullopt;
  Octets point{0x04};
  point.insert(point.end(), key.begin(), key.end());
  return spki(algorithm, point);
}

bool serial_le(std::uint32_t a, std::uint32_t b) { return static_cast<std::int32_t>(b - a) >= 0; }

}  // namespace

bool validator_supports(std::uint8_t algorithm) {
  return algorithm == 8 || algorithm == 10 || algorithm == 13 || algorithm == 14 || algorithm == 15 || algorithm == 16;
}

bool validator_supports_digest(std::uint8_t digest) { return digest == 2 || digest == 4; }

std::optional<std::vector<std::uint8_t>> dnskey_spki(std::uint8_t algorithm, std::span<const std::uint8_t> key) {
  switch (algorithm) {
    case 8:
    case 10:
      return rsa_spki(key);
    case 13:
      return ec_spki(ec_p256, key, 32);
    case 14:
      return ec_spki(ec_p384, key, 48);
    case 15:
      if (key.size() != 32) return std::nullopt;
      return spki(id_ed25519, key);
    case 16:
      if (key.size() != 57) return std::nullopt;
      return spki(id_ed448, key);
    default:
      return std::nullopt;
  }
}

bool verify_signature(std::span<const std::uint8_t> dnskey, std::span<const std::uint8_t> data, std::span<const std::uint8_t> signature,
                      const ValidatorPorts& ports) {
  if (dnskey.size() < 5 || dnskey[2] != 3) return false;  // protocol 3 (RFC 4034 2.1.2)
  const std::uint8_t algorithm = dnskey[3];
  const auto key = dnskey_spki(algorithm, dnskey.subspan(4));
  if (!key) return false;
  switch (algorithm) {
    case 8:
      return ports.rsa_sha256.verify(*key, data, signature);
    case 10:
      return ports.rsa_sha512.verify(*key, data, signature);
    case 13:
      return ports.ecdsa_p256.verify(*key, data, signature);
    case 14:
      return ports.ecdsa_p384.verify(*key, data, signature);
    case 15:
      return ports.ed25519.verify(*key, data, signature);
    default:  // 16: dnskey_spki took no other
      return ports.ed448.verify(*key, data, signature);
  }
}

bool ds_matches(const Name& owner, std::span<const std::uint8_t> dnskey, std::span<const std::uint8_t> ds, const ValidatorPorts& ports) {
  if (ds.size() < 4 || dnskey.size() < 4) return false;
  if ((std::uint16_t{ds[0]} << 8 | ds[1]) != key_tag(dnskey) || ds[2] != dnskey[3]) return false;
  const dannan::crypto::Hash* hash = ds[3] == 2 ? &ports.sha256 : ds[3] == 4 ? &ports.sha384 : nullptr;
  if (hash == nullptr) return false;
  std::vector<std::uint8_t> input = owner.lowered().wire();
  input.insert(input.end(), dnskey.begin(), dnskey.end());
  const auto digest = hash->digest(input);
  return ds.size() == 4 + digest.size() && std::equal(digest.begin(), digest.end(), ds.begin() + 4);
}

bool rrset_verifies(const std::vector<Record>& rrset, const std::vector<Record>& rrsigs, const std::vector<std::vector<std::uint8_t>>& dnskeys,
                    const Name& signer, std::uint32_t now, const ValidatorPorts& ports) {
  if (rrset.empty()) return false;
  RRset set{rrset.front().name, rrset.front().type, rrset.front().klass, rrset.front().ttl, {}};
  for (const auto& r : rrset) set.rdatas.push_back(r.rdata);
  for (const auto& r : rrsigs) {
    if (r.type != rr_type::rrsig || !(r.name.lowered() == set.owner.lowered())) continue;
    const auto rrsig = parse_rrsig(r.rdata);
    if (!rrsig || rrsig->type_covered != set.type || !(rrsig->signer.lowered() == signer.lowered())) continue;
    if (!serial_le(rrsig->inception, now) || !serial_le(now, rrsig->expiration)) continue;
    if (rrsig->labels > rrsig_labels(set.owner)) continue;
    const auto data = signed_data(*rrsig, set.owner, set.klass, set.rdatas);
    for (const auto& key : dnskeys) {
      if (key.size() < 4 || (key[0] & 0x01) == 0 || key[3] != rrsig->algorithm || key_tag(key) != rrsig->key_tag) continue;  // a zone key (RFC 4034 2.1.1)
      if (verify_signature(key, data, rrsig->signature, ports)) return true;
    }
  }
  return false;
}

std::vector<std::vector<std::uint8_t>> root_trust_anchors() {
  // https://data.iana.org/root-anchors/root-anchors.xml
  const auto ds = [](std::uint16_t tag, const char* hex) {
    std::vector<std::uint8_t> out{static_cast<std::uint8_t>(tag >> 8), static_cast<std::uint8_t>(tag), 8, 2};
    for (std::size_t i = 0; hex[i] && hex[i + 1]; i += 2) out.push_back(static_cast<std::uint8_t>(std::stoi(std::string(hex + i, 2), nullptr, 16)));
    return out;
  };  // LCOV_EXCL_LINE
  return {ds(20326, "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"),
          ds(38696, "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16")};
}

}  // namespace manannan::dns
