//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The threshold signature scheme the key-signing key is made and signed
// with: Manannan's own port (Decision 37), so that the ceremony and the
// signing rounds (threshold.h) do not know which scheme runs. Its adapter
// today is FROST(Ed25519, SHA-512) (manannan/frost/frost_ed25519.h);
// design: TODO/2026-12-06-threshold-port.md.
//
// Participants are numbered 1 to n. Every value is octets the daemon stores
// as hex and hands back without looking inside. What comes from the store
// is parsed and checked here: one that does not parse is a check that
// fails, or no result, never an exception. Secrets (shares, nonces, what a
// dealer sends each member) are Dannan's Secret.
#pragma once
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include "dannan/identity/secure_memory.h"

namespace manannan::daemon {

class ThresholdScheme {
 public:
  using Octets = std::vector<std::uint8_t>;
  using Secret = dannan::identity::Secret;

  // A dealer's part of a key generation: what it publishes, and what it
  // sends each recipient alone (sealed to it).
  struct Dealing {
    Octets published;
    std::map<std::uint32_t, Secret> secrets;
  };
  // A ceremony's outcome from every dealing's published part: the group key
  // and the public share each member should have.
  struct Closed {
    Octets group_key;
    std::map<std::uint32_t, Octets> public_shares;
  };
  // Round one of signing: nonces kept in memory and used once, and the
  // commitment published.
  struct RoundOne {
    Secret nonces;
    Octets commitment;
  };

  virtual ~ThresholdScheme() = default;

  // The DNSKEY algorithm of the group key, whose octets are the DNSKEY's
  // public key field.
  virtual std::uint8_t dnskey_algorithm() const = 0;

  // A dealing to `recipients` at threshold `t`, of a fresh key. `context`
  // binds it to one ceremony. Throws std::invalid_argument for t of 0, more
  // than the recipients, or an identifier of 0.
  virtual Dealing deal(std::uint32_t dealer, std::uint32_t t, std::span<const std::uint32_t> recipients, std::string_view context) const = 0;
  // A re-sharing dealing: `dealer`, one of `dealers` (t holders of the old
  // key, by their old identifiers), deals what it holds so the group key
  // stays.
  virtual Dealing reshare(std::uint32_t dealer, std::span<const std::uint32_t> dealers, const Secret& share, std::uint32_t t,
                          std::span<const std::uint32_t> recipients, std::string_view context) const = 0;
  // Whether `published` holds for `context` as a dealing at threshold `t` to
  // `n` recipients, and `secret`, sent to `recipient`, agrees with it; never
  // for a `t` that is not from 1 to `n`.
  virtual bool check_dealing(std::uint32_t recipient, const Secret& secret, std::span<const std::uint8_t> published, std::uint32_t t, std::uint32_t n,
                             std::string_view context) const = 0;
  // A member's share from what every dealer sent it; none when one is not
  // a value of the scheme.
  virtual std::optional<Secret> combine(std::span<const Secret> secrets) const = 0;
  // The public share of `share`; none when `share` is not one (a sealed
  // value that opened, but to something else).
  virtual std::optional<Octets> public_share(const Secret& share) const = 0;
  // The group key and `members`' public shares of dealings at threshold
  // `t`; none when a dealing does not parse or is not at `t`, or `t` is not
  // from 1 to the members.
  virtual std::optional<Closed> close(std::span<const Octets> published, std::uint32_t t, std::span<const std::uint32_t> members) const = 0;

  virtual RoundOne commit(std::uint32_t id, const Secret& share) const = 0;
  // Round two: `id`'s part of the signature of `message`. `commitments`
  // are every chosen signer's, by identifier. None when one does not parse.
  virtual std::optional<Octets> sign(std::uint32_t id, const Secret& share, const Secret& nonces, std::span<const std::uint8_t> message,
                                     const std::map<std::uint32_t, Octets>& commitments, std::span<const std::uint8_t> group_key) const = 0;
  // Whether `part` is `id`'s, given its public share.
  virtual bool check_part(std::uint32_t id, std::span<const std::uint8_t> public_share, std::span<const std::uint8_t> part,
                          std::span<const std::uint8_t> message, const std::map<std::uint32_t, Octets>& commitments,
                          std::span<const std::uint8_t> group_key) const = 0;
  // The signature from every chosen signer's part.
  virtual std::optional<Octets> aggregate(std::span<const std::uint8_t> message, const std::map<std::uint32_t, Octets>& commitments,
                                          const std::map<std::uint32_t, Octets>& parts, std::span<const std::uint8_t> group_key) const = 0;
  virtual bool verify(std::span<const std::uint8_t> group_key, std::span<const std::uint8_t> message, std::span<const std::uint8_t> signature) const = 0;
};

}  // namespace manannan::daemon
