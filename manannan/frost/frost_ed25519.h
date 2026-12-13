//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The threshold port's FROST(Ed25519, SHA-512) adapter, on frost.h. Its
// octets, every element and scalar 32 octets as frost.h has them:
// - a dealing's published part: the dealer's identifier (4 octets, big
//   endian), the proof's R and z, then the commitments, constant first;
// - a commitment: hiding then binding; the nonces likewise;
// - a share, a part, a value dealt: one scalar; a signature: R || z.
// It is classical: it runs only where the relaxation dnssec.sign is
// admitted, which the root decides.
#pragma once
#include "dannan/crypto/ports.h"
#include "manannan/daemon/threshold_scheme.h"

namespace manannan::frost {

class FrostEd25519 final : public daemon::ThresholdScheme {
 public:
  // `entropy` draws the dealings' coefficients and the nonces.
  explicit FrostEd25519(dannan::crypto::Entropy& entropy) : _entropy(entropy) {}

  std::uint8_t dnskey_algorithm() const override { return 15; }  // Ed25519, RFC 8080
  Dealing deal(std::uint32_t dealer, std::uint32_t t, std::span<const std::uint32_t> recipients, std::string_view context) const override;
  Dealing reshare(std::uint32_t dealer, std::span<const std::uint32_t> dealers, const Secret& share, std::uint32_t t, std::span<const std::uint32_t> recipients,
                  std::string_view context) const override;
  bool check_dealing(std::uint32_t recipient, const Secret& secret, std::span<const std::uint8_t> published, std::uint32_t t, std::uint32_t n,
                     std::string_view context) const override;
  std::optional<Secret> combine(std::span<const Secret> secrets) const override;
  std::optional<Octets> public_share(const Secret& share) const override;
  std::optional<Closed> close(std::span<const Octets> published, std::uint32_t t, std::span<const std::uint32_t> members) const override;
  RoundOne commit(std::uint32_t id, const Secret& share) const override;
  std::optional<Octets> sign(std::uint32_t id, const Secret& share, const Secret& nonces, std::span<const std::uint8_t> message,
                             const std::map<std::uint32_t, Octets>& commitments, std::span<const std::uint8_t> group_key) const override;
  bool check_part(std::uint32_t id, std::span<const std::uint8_t> public_share, std::span<const std::uint8_t> part, std::span<const std::uint8_t> message,
                  const std::map<std::uint32_t, Octets>& commitments, std::span<const std::uint8_t> group_key) const override;
  std::optional<Octets> aggregate(std::span<const std::uint8_t> message, const std::map<std::uint32_t, Octets>& commitments,
                                  const std::map<std::uint32_t, Octets>& parts, std::span<const std::uint8_t> group_key) const override;
  bool verify(std::span<const std::uint8_t> group_key, std::span<const std::uint8_t> message, std::span<const std::uint8_t> signature) const override;

 private:
  dannan::crypto::Entropy& _entropy;
};

}  // namespace manannan::frost
