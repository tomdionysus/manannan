//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/sealing.h"

#include <sodium.h>

#include <stdexcept>
#include <utility>

namespace manannan::daemon {
namespace {

std::span<const std::uint8_t> octets_of(std::string_view text) { return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()}; }

// The KDF's info for the key pair's seed and for each AEAD key.
constexpr std::string_view seed_info = "manannan sealing seed 1";
constexpr std::string_view key_info = "manannan sealing 1";

}  // namespace

HybridSealer::HybridSealer(const dannan::crypto::Kem& kem, const dannan::crypto::Kdf& kdf, const dannan::crypto::Aead& aead, const Secret& custody)
    : _kem(kem), _kdf(kdf), _aead(aead), _keys(kem.derive(kdf.derive(custody.reveal(), {}, octets_of(seed_info), kem.seed_size()))) {
  // The KEM's ciphertexts are of one size: measured once, on this node's own key.
  const auto probe = _kem.encapsulate(_keys.public_key);
  if (!probe) throw std::logic_error("the KEM cannot encapsulate to the key it derived");  // LCOV_EXCL_LINE
  _ciphertext_size = probe->ciphertext.size();
}

HybridSealer::Secret HybridSealer::key(const Secret& shared) const { return _kdf.derive(shared.reveal(), {}, octets_of(key_info), _aead.key_size()); }

HybridSealer::Octets HybridSealer::associated(std::string_view context, std::span<const std::uint8_t> ciphertext, std::span<const std::uint8_t> recipient) {
  if (context.size() > 0xffff) throw std::invalid_argument("a sealing's context is at most 65535 octets");
  Octets out{static_cast<std::uint8_t>(context.size() >> 8), static_cast<std::uint8_t>(context.size() & 0xff)};
  out.insert(out.end(), context.begin(), context.end());
  out.insert(out.end(), ciphertext.begin(), ciphertext.end());
  out.insert(out.end(), recipient.begin(), recipient.end());
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

std::optional<HybridSealer::Octets> HybridSealer::seal(std::span<const std::uint8_t> to, std::span<const std::uint8_t> plaintext,
                                                       std::string_view context) const {
  const auto encapsulated = _kem.encapsulate(to);
  if (!encapsulated) return std::nullopt;
  const Octets nonce(_aead.nonce_size(), 0);  // each key seals once: it comes from a fresh encapsulation
  const auto body = _aead.seal(key(encapsulated->shared).reveal(), nonce, plaintext, associated(context, encapsulated->ciphertext, to));
  Octets out{version};
  out.insert(out.end(), encapsulated->ciphertext.begin(), encapsulated->ciphertext.end());
  out.insert(out.end(), body.begin(), body.end());
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

std::optional<HybridSealer::Secret> HybridSealer::open(std::span<const std::uint8_t> sealed, std::string_view context) const {
  if (!current(sealed)) return std::nullopt;
  const auto ciphertext = sealed.subspan(1, _ciphertext_size);
  const auto shared = _kem.decapsulate(_keys.private_key, ciphertext);
  if (!shared) return std::nullopt;
  const Octets nonce(_aead.nonce_size(), 0);
  return _aead.open(key(*shared).reveal(), nonce, sealed.subspan(1 + _ciphertext_size), associated(context, ciphertext, _keys.public_key));
}

bool HybridSealer::current(std::span<const std::uint8_t> sealed) const {
  return sealed.size() >= 1 + _ciphertext_size + _aead.tag_size() && sealed[0] == version;
}

BoxKeys BoxKeys::from_seed(std::span<const std::uint8_t> seed) {
  if (sodium_init() < 0) throw std::runtime_error("libsodium could not start");  // LCOV_EXCL_LINE
  if (seed.size() != crypto_box_SEEDBYTES) throw std::invalid_argument("a box seed is 32 octets");
  BoxKeys keys;
  crypto_box_seed_keypair(keys.public_key.data(), keys.secret_key.data(), seed.data());
  return keys;
}

std::optional<SodiumBoxSealer::Octets> SodiumBoxSealer::seal(std::span<const std::uint8_t> to, std::span<const std::uint8_t> plaintext,
                                                             std::string_view) const {
  if (to.size() != crypto_box_PUBLICKEYBYTES) return std::nullopt;
  Octets out(plaintext.size() + crypto_box_SEALBYTES);
  if (crypto_box_seal(out.data(), plaintext.data(), plaintext.size(), to.data()) != 0) return std::nullopt;  // LCOV_EXCL_LINE
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

std::optional<SodiumBoxSealer::Secret> SodiumBoxSealer::open(std::span<const std::uint8_t> sealed, std::string_view) const {
  if (!current(sealed)) return std::nullopt;
  dannan::identity::SecureBytes plain(sealed.size() - crypto_box_SEALBYTES);
  if (crypto_box_seal_open(plain.data(), sealed.data(), sealed.size(), _keys.public_key.data(), _keys.secret_key.data()) != 0) return std::nullopt;
  return Secret(std::move(plain));
}

bool SodiumBoxSealer::current(std::span<const std::uint8_t> sealed) const { return sealed.size() > crypto_box_SEALBYTES; }

Sealing::Sealing(const Sealer& sealer, const Sealer& previous, const Sealer& fallback_box, Admit admit)
    : _sealer(sealer), _previous(previous), _legacy(fallback_box), _admit(std::move(admit)) {}

std::optional<Sealing::Secret> Sealing::open(std::span<const std::uint8_t> sealed, std::string_view context) const {
  // A value that does not open used nothing: only one that opens is a use of a relaxation.
  if (_sealer.current(sealed)) {
    if (auto opened = _sealer.open(sealed, context)) return opened;
    auto opened = _previous.open(sealed, context);
    if (!opened || !_admit(Form::custody_v1, context)) return std::nullopt;
    return opened;
  }
  auto opened = _legacy.open(sealed, context);
  if (!opened || !_admit(Form::box, context)) return std::nullopt;
  return opened;
}

Sealing::Form Sealing::form(std::span<const std::uint8_t> sealed, std::string_view context) const {
  if (_sealer.current(sealed)) {
    if (_sealer.open(sealed, context)) return Form::current;
    return _previous.open(sealed, context) ? Form::custody_v1 : Form::none;
  }
  return _legacy.open(sealed, context) ? Form::box : Form::none;
}

Sealing::Admit admit_under(const dannan::crypto::Relaxation& custody_v1, const dannan::crypto::Relaxation& box, dannan::status::ScopedLogger logger) {
  return [&custody_v1, &box, logger = std::move(logger)](Sealing::Form fallback, std::string_view context) {
    try {
      if (fallback == Sealing::Form::custody_v1) return custody_v1.admit(logger, context, "a value sealed to custody version 1's key, to be sealed again");
      return box.admit(logger, context, "a value 0.5 sealed with X25519 alone, to be sealed again");
    } catch (const std::exception&) {  // LCOV_EXCL_LINE
      return false;                    // LCOV_EXCL_LINE
    }
  };
}

void OlderForms::add(Sealing::Form form) {
  if (form == Sealing::Form::custody_v1) ++custody_v1;
  if (form == Sealing::Form::box) ++box;
}

}  // namespace manannan::daemon
