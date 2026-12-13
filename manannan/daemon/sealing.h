//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// What one node seals to another, or to itself (Decision 37): the update
// keys' secrets and the threshold key's shares. Dannan has no sealed box, so
// the construction is Manannan's own, built from Dannan's ports alone.
//
// - HybridSealer, the one that seals: X25519+ML-KEM-768 (the KEM port), the
//   shared secret through HKDF-SHA-384 to an AES-256-GCM key used once, with
//   a zero nonce. Its form: the version octet 01, the KEM ciphertext, then
//   the AEAD's output. The associated data binds the context (where the
//   value is kept), the ciphertext and the recipient's public key, so a
//   sealing moved to another place, or to another recipient, opens nowhere.
// - SodiumBoxSealer, 0.5's sealed box (X25519 and XSalsa20-Poly1305), kept
//   to open what 0.5 sealed. It binds no context.
// - Sealing, what the daemon holds: it seals with the hybrid alone, and
//   opens a value in the hybrid's form with it or, failing that, with the
//   previous hybrid key (the custody secret 0.5 derived with HKDF-SHA256,
//   before Dannan 0.15 derived it with SHA-384), and any other with the box.
//   Each value a fallback opens is a use of its relaxation (Decisions 39
//   and 79), asked of `admit`: "sealing.custody_v1" for the previous key,
//   "sealing.x25519" for the box. Both are sealed again by their holder and
//   then refused in the 0.6 deploy. A value that only a fallback opens is
//   not fresh, so its holder seals it again to the current key.
// - OlderForms, how many of a node's values are left in each fallback's
//   form, for the admin status: both reach zero once all is sealed again.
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
#include "dannan/crypto/relaxation.h"
#include "dannan/status/log.h"

namespace manannan::daemon {

class Sealer {
 public:
  using Octets = std::vector<std::uint8_t>;
  using Secret = dannan::identity::Secret;

  virtual ~Sealer() = default;
  // This node's public key, that the others seal to.
  virtual Octets public_key() const = 0;
  // `plaintext` sealed to the public key `to`, opening only under `context`;
  // none when `to` is not a public key of this sealer's.
  virtual std::optional<Octets> seal(std::span<const std::uint8_t> to, std::span<const std::uint8_t> plaintext, std::string_view context) const = 0;
  // `sealed` opened with this node's key, under `context`; none when it
  // does not open.
  virtual std::optional<Secret> open(std::span<const std::uint8_t> sealed, std::string_view context) const = 0;
  // Whether `sealed` has the form this sealer seals in.
  virtual bool current(std::span<const std::uint8_t> sealed) const = 0;
  // Whether `sealed`, kept for this node, opens under its current key in
  // the current form, so needs no sealing again.
  virtual bool fresh(std::span<const std::uint8_t> sealed, std::string_view context) const { return current(sealed) && open(sealed, context).has_value(); }
};

class HybridSealer final : public Sealer {
 public:
  static constexpr std::uint8_t version = 1;
  // The custody label the root derives `custody` under.
  static constexpr const char* custody_label = "manannan/sealing/1";

  // `kem` is X25519+ML-KEM-768, `kdf` HKDF-SHA-384 and `aead` AES-256-GCM;
  // they outlive the sealer. The key pair is derived from `custody`, this
  // node's secret for custody_label.
  HybridSealer(const dannan::crypto::Kem& kem, const dannan::crypto::Kdf& kdf, const dannan::crypto::Aead& aead, const Secret& custody);

  Octets public_key() const override { return _keys.public_key; }
  std::optional<Octets> seal(std::span<const std::uint8_t> to, std::span<const std::uint8_t> plaintext, std::string_view context) const override;
  std::optional<Secret> open(std::span<const std::uint8_t> sealed, std::string_view context) const override;
  bool current(std::span<const std::uint8_t> sealed) const override;

 private:
  // The AEAD key from the KEM's shared secret, and the associated data.
  Secret key(const Secret& shared) const;
  static Octets associated(std::string_view context, std::span<const std::uint8_t> ciphertext, std::span<const std::uint8_t> recipient);

  const dannan::crypto::Kem& _kem;
  const dannan::crypto::Kdf& _kdf;
  const dannan::crypto::Aead& _aead;
  dannan::crypto::KemKeyPair _keys;
  std::size_t _ciphertext_size;
};

// 0.5's sealing key pair (crypto_box), from a 32-octet seed: the custody
// secret "manannan/sealing/0"'s first 32 octets.
struct BoxKeys {
  std::array<std::uint8_t, 32> public_key{};
  std::array<std::uint8_t, 32> secret_key{};

  // std::invalid_argument for a seed of another size.
  static BoxKeys from_seed(std::span<const std::uint8_t> seed);
};

class SodiumBoxSealer final : public Sealer {
 public:
  static constexpr const char* custody_label = "manannan/sealing/0";

  explicit SodiumBoxSealer(BoxKeys keys) : _keys(keys) {}

  Octets public_key() const override { return {_keys.public_key.begin(), _keys.public_key.end()}; }
  // `context` is not bound: 0.5's box binds none.
  std::optional<Octets> seal(std::span<const std::uint8_t> to, std::span<const std::uint8_t> plaintext, std::string_view context) const override;
  std::optional<Secret> open(std::span<const std::uint8_t> sealed, std::string_view context) const override;
  bool current(std::span<const std::uint8_t> sealed) const override;

 private:
  BoxKeys _keys;
};

class Sealing final : public Sealer {
 public:
  // The forms a value sealed to this node may be in (Decision 79): the
  // current, or one of the two fallbacks, each a relaxation retired in the
  // 0.6 deploy: custody_v1, the previous hybrid key (custody version 1's
  // derivation, "sealing.custody_v1"), and box, 0.5's X25519 alone
  // ("sealing.x25519"). none: it opens under none of them.
  enum class Form { current, custody_v1, box, none };

  // Asked once for each value a fallback opens: true admits it (and has
  // WARNed), false refuses it. `context` names where the value is kept.
  using Admit = std::function<bool(Form fallback, std::string_view context)>;

  // `sealer` seals; `previous` opens what the previous hybrid key sealed,
  // and `legacy` what 0.5's box sealed. All outlive this.
  Sealing(const Sealer& sealer, const Sealer& previous, const Sealer& fallback_box, Admit admit);

  Octets public_key() const override { return _sealer.public_key(); }
  std::optional<Octets> seal(std::span<const std::uint8_t> to, std::span<const std::uint8_t> plaintext, std::string_view context) const override {
    return _sealer.seal(to, plaintext, context);
  }
  std::optional<Secret> open(std::span<const std::uint8_t> sealed, std::string_view context) const override;
  bool current(std::span<const std::uint8_t> sealed) const override { return _sealer.current(sealed); }
  bool fresh(std::span<const std::uint8_t> sealed, std::string_view context) const override { return _sealer.fresh(sealed, context); }
  // Which form `sealed` is in, for the count of what is left to seal again:
  // asks nothing and admits nothing.
  Form form(std::span<const std::uint8_t> sealed, std::string_view context) const;

 private:
  const Sealer& _sealer;
  const Sealer& _previous;
  const Sealer& _legacy;
  Admit _admit;
};

// The Admit of the node's root: a value the previous hybrid key opens under
// `custody_v1`, one the box opens under `box` (named "sealing.x25519"), each
// use WARNed, or refused, through `logger`. Both outlive what it returns.
Sealing::Admit admit_under(const dannan::crypto::Relaxation& custody_v1, const dannan::crypto::Relaxation& box, dannan::status::ScopedLogger logger);

// How many values are left sealed in each fallback's form.
struct OlderForms {
  std::size_t custody_v1 = 0;
  std::size_t box = 0;
  // Counts `form` when it is a fallback's.
  void add(Sealing::Form form);
  bool operator==(const OlderForms&) const = default;
};

}  // namespace manannan::daemon
