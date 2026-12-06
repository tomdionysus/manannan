//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// FROST(Ed25519, SHA-512) (RFC 9591): t of n signers make one Ed25519
// signature that verifies under the group's key, which no signer holds.
// The zone's key-signing key is one (spec section 6). Beside the RFC's
// signing, the key's making and re-making: a Pedersen distributed key
// generation, each dealer proving it knows its polynomial's constant (the
// FROST paper's KeyGen), and re-sharing among a new set of nodes with the
// group's key unchanged. The group operations are libsodium's
// (Decision 29); every element and scalar read from outside is checked.
//
// This is cryptography no other part of Manannan sees inside, kept apart so
// it can move to Dannan if another project needs it.
#pragma once
#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include "dannan/crypto/ports.h"

namespace manannan::frost {

// A scalar mod L, 32 octets little-endian; an element, a compressed point.
using Scalar = std::array<std::uint8_t, 32>;
using Element = std::array<std::uint8_t, 32>;
using Signature = std::array<std::uint8_t, 64>;

// A participant's identifier as a scalar: 1 to n.
Scalar identifier(std::uint32_t id);
// Throws std::invalid_argument unless `octets` is a canonical scalar.
Scalar read_scalar(std::span<const std::uint8_t> octets);
// Throws std::invalid_argument unless `octets` is a valid element of the
// prime-order group, not the identity (RFC 9591 6.1 DeserializeElement).
Element read_element(std::span<const std::uint8_t> octets);
// G * s.
Element base_times(const Scalar& s);

// RFC 9591 6.1's hashes.
Scalar h1(std::span<const std::uint8_t> m);
Scalar h2(std::span<const std::uint8_t> m);
Scalar h3(std::span<const std::uint8_t> m);
std::array<std::uint8_t, 64> h4(std::span<const std::uint8_t> m);
std::array<std::uint8_t, 64> h5(std::span<const std::uint8_t> m);

struct Nonces {
  Scalar hiding;
  Scalar binding;
};

struct Commitment {
  std::uint32_t id = 0;
  Element hiding;
  Element binding;
};

// RFC 9591 4.1 nonce_generate, with its 32 random octets given.
Scalar nonce_generate(const Scalar& secret, std::span<const std::uint8_t, 32> random);

// Round one (RFC 9591 5.1): fresh nonces for `secret`'s holder, and the
// commitment it sends. The nonces are used once and then discarded.
struct RoundOne {
  Nonces nonces;
  Commitment commitment;
};
RoundOne commit(std::uint32_t id, const Scalar& secret, dannan::crypto::Entropy& entropy);
// The same, with the randomness given, for the RFC's vectors.
RoundOne commit(std::uint32_t id, const Scalar& secret, std::span<const std::uint8_t, 32> hiding_random, std::span<const std::uint8_t, 32> binding_random);

// RFC 9591 4.4: the binding factor input of each participant, and the factor.
std::vector<std::uint8_t> binding_factor_input(const Element& group_key, std::span<const Commitment> commitments, std::span<const std::uint8_t> message,
                                               std::uint32_t id);
Scalar binding_factor(const Element& group_key, std::span<const Commitment> commitments, std::span<const std::uint8_t> message, std::uint32_t id);
// RFC 9591 4.2: the Lagrange coefficient of `id` among `ids`.
Scalar interpolating_value(std::span<const std::uint32_t> ids, std::uint32_t id);

// Round two (RFC 9591 5.2): this signer's share of the signature. The
// commitments are every signer's, in any order. Throws
// std::invalid_argument when `id` is not among them, or one is repeated.
Scalar sign(std::uint32_t id, const Scalar& secret, const Nonces& nonces, std::span<const std::uint8_t> message, std::span<const Commitment> commitments,
            const Element& group_key);
// RFC 9591 5.4: whether `share` is the signer's, given its public share.
bool verify_share(std::uint32_t id, const Element& public_share, const Scalar& share, std::span<const std::uint8_t> message,
                  std::span<const Commitment> commitments, const Element& group_key);
// RFC 9591 5.3: the signature, an Ed25519 one under the group key (R || z).
Signature aggregate(std::span<const Commitment> commitments, std::span<const std::uint8_t> message, const Element& group_key,
                    const std::map<std::uint32_t, Scalar>& shares);

// Key generation and re-sharing.
//
// Each dealer picks a polynomial of degree t - 1, publishes its
// coefficients' commitments and a proof that it knows the constant, and
// sends each participant its value there. A participant checks each value
// against the dealer's commitments; its share is the sum of what every
// dealer sent, and the group key the sum of the dealers' constants'
// commitments. To re-share, each of t old holders deals with its share
// times its Lagrange coefficient as the constant: the group key stays.
struct Dealing {
  std::uint32_t dealer = 0;
  std::vector<Element> commitments;  // G * a_k, k = 0 .. t - 1
  Element proof_r;                   // the proof of knowledge of a_0
  Scalar proof_z;
  std::map<std::uint32_t, Scalar> shares;  // each recipient's value, sent to it alone
};

// A dealing to `recipients` with threshold `t`: a fresh constant, or
// `constant` to re-share; its coefficients and proof nonce from `entropy`.
// `context` binds the proof to one ceremony. Throws std::invalid_argument
// for t of 0, more than the recipients, or an identifier of 0.
Dealing deal(std::uint32_t dealer, std::uint32_t t, std::span<const std::uint32_t> recipients, std::string_view context, dannan::crypto::Entropy& entropy,
             const std::optional<Scalar>& constant = std::nullopt);
// Whether the dealing's proof holds for its first commitment.
bool check_proof(const Dealing& dealing, std::string_view context);
// Whether `share`, sent to `recipient`, lies on the dealer's polynomial.
bool check_share(std::uint32_t recipient, const Scalar& share, std::span<const Element> commitments);
// The sum of scalars mod L, and of elements.
Scalar add_scalars(std::span<const Scalar> scalars);
Element add_elements(std::span<const Element> elements);
Scalar multiply(const Scalar& a, const Scalar& b);
// A participant's public share from every dealer's commitments: the sum of
// each dealer's polynomial at `id`, in the exponent.
Element public_share(std::uint32_t id, std::span<const std::vector<Element>> commitments);

// Whether `signature` is a valid Ed25519 signature of `message` under `key`.
bool verify(const Element& key, std::span<const std::uint8_t> message, const Signature& signature);

}  // namespace manannan::frost
