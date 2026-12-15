//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Dannan's real crypto adapters, as the root builds them, for the tests whose
// answers are known vectors (SigV4's, TSIG's, DNSSEC's): a fake would prove
// nothing there.
#pragma once

#include <cstdint>
#include <functional>
#include <mutex>
#include <span>
#include <utility>
#include <vector>

#include "dannan/crypto/algorithm.h"
#include "dannan/crypto/openssl/adapters.h"
#include "manannan/daemon/sealing.h"
#include "manannan/dns/tsig.h"
#include "manannan/dns/validator.h"

namespace manannan::test {

// An Entropy fake: each octet it gives is the next of a counter, so what a
// test is given is known, and two-octet draws repeat only after 128 of
// them. It counts the draws; it may be drawn on from any thread.
class CountingEntropy final : public dannan::crypto::Entropy {
 public:
  void fill(std::span<std::uint8_t> out) override {
    const std::lock_guard lock(_mutex);
    ++_calls;
    for (auto& octet : out) octet = _next++;
  }
  int calls() const {
    const std::lock_guard lock(_mutex);
    return _calls;
  }

 private:
  mutable std::mutex _mutex;
  std::uint8_t _next = 1;
  int _calls = 0;
};

// SHA-256, HMAC-SHA256, -SHA384 and -SHA512, and TSIG's MACs of them.
struct Sha256Ports {
  dannan::crypto::openssl::EvpHash sha256{dannan::crypto::algorithm::sha256};
  dannan::crypto::openssl::EvpHmac hmac_sha256{dannan::crypto::algorithm::sha256};
  dannan::crypto::openssl::EvpHmac hmac_sha384{dannan::crypto::algorithm::sha384};
  dannan::crypto::openssl::EvpHmac hmac_sha512{dannan::crypto::algorithm::sha512};
  manannan::dns::TsigMacs tsig{hmac_sha256, hmac_sha384, hmac_sha512};
};

// HMAC-SHA256 that calls `before` ahead of each tag it computes: what happens
// while a message is being checked or signed. A call made by `before` itself
// calls nothing.
class InterruptedMac final : public dannan::crypto::Mac {
 public:
  explicit InterruptedMac(std::function<void()> before) : _before(std::move(before)) {}
  dannan::crypto::AlgorithmId id() const noexcept override { return _mac.id(); }
  std::size_t size() const noexcept override { return _mac.size(); }
  dannan::crypto::Bytes compute(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) const override {
    if (!std::exchange(_running, true)) {
      _before();
      _running = false;
    }
    return _mac.compute(key, data);
  }
  bool verify(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data, std::span<const std::uint8_t> tag) const noexcept override {
    return _mac.verify(key, data, tag);
  }

 private:
  dannan::crypto::openssl::EvpHmac _mac{dannan::crypto::algorithm::sha256};
  std::function<void()> _before;
  mutable bool _running = false;
};

// Argon2id over the system's entropy, for the local administrator's password.
struct PasswordPorts {
  dannan::crypto::openssl::SystemEntropy entropy;
  dannan::crypto::openssl::Argon2id argon2id{entropy};
};

// DNSSEC signing's: an Ed25519 signer over the system's entropy, its
// verifier, SHA-256 for DS digests and SHA-1 for NSEC3. Neither copied nor
// moved: the signer holds the entropy.
struct DnssecAdapters {
  dannan::crypto::openssl::SystemEntropy entropy;
  dannan::crypto::openssl::EvpSigner ed25519_signer{dannan::crypto::algorithm::ed25519, entropy};
  dannan::crypto::openssl::EvpVerifier ed25519{dannan::crypto::algorithm::ed25519};
  dannan::crypto::openssl::EvpHash sha256{dannan::crypto::algorithm::sha256};
  dannan::crypto::openssl::EvpHash sha1{dannan::crypto::algorithm::sha1};
};

// The DNSSEC validator's adapters, and its ports over them.
struct ValidatorAdapters {
  dannan::crypto::openssl::EvpVerifier rsa_sha256{dannan::crypto::algorithm::rs256};
  dannan::crypto::openssl::EvpVerifier rsa_sha512{dannan::crypto::algorithm::rs512};
  dannan::crypto::openssl::EvpVerifier ecdsa_p256{dannan::crypto::algorithm::es256};
  dannan::crypto::openssl::EvpVerifier ecdsa_p384{dannan::crypto::algorithm::es384};
  dannan::crypto::openssl::EvpVerifier ed25519{dannan::crypto::algorithm::ed25519};
  dannan::crypto::openssl::EvpVerifier ed448{dannan::crypto::algorithm::ed448};
  dannan::crypto::openssl::EvpHash sha256{dannan::crypto::algorithm::sha256};
  dannan::crypto::openssl::EvpHash sha384{dannan::crypto::algorithm::sha384};
  dannan::crypto::openssl::EvpHash sha1{dannan::crypto::algorithm::sha1};

  // With NSEC3's SHA-1, each use asked of `nsec3_admit` when it is given.
  dns::ValidatorPorts ports(std::function<bool(const dns::Name&)> nsec3_admit = {}) const {
    return {rsa_sha256, rsa_sha512, ecdsa_p256, ecdsa_p384, ed25519, ed448, sha256, sha384, &sha1, std::move(nsec3_admit)};
  }
  // With NSEC3 refused (Decision 40).
  dns::ValidatorPorts ports_without_nsec3() const { return {rsa_sha256, rsa_sha512, ecdsa_p256, ecdsa_p384, ed25519, ed448, sha256, sha384, nullptr}; }
};

// Sealing's (Decision 44): X25519+ML-KEM-768 over the system's entropy,
// HKDF-SHA-384 and AES-256-GCM, and sealers made from a fill octet as each
// node's custody; and SHA-256, the threshold key's CDS digest. Neither
// copied nor moved: the KEM holds the entropy.
struct SealingAdapters {
  dannan::crypto::openssl::SystemEntropy entropy;
  dannan::crypto::openssl::EvpHash sha256{dannan::crypto::algorithm::sha256};
  dannan::crypto::openssl::EvpKem kem{dannan::crypto::algorithm::x25519_ml_kem_768, entropy};
  dannan::crypto::openssl::EvpHkdf hkdf_sha384{dannan::crypto::algorithm::sha384};
  dannan::crypto::openssl::EvpAead aead{dannan::crypto::algorithm::aes_256_gcm};

  // The hybrid sealer of a node whose custody secret is 32 octets of `fill`.
  daemon::HybridSealer hybrid(std::uint8_t fill) const {
    const std::vector<std::uint8_t> custody(32, fill);
    return daemon::HybridSealer(kem, hkdf_sha384, aead, dannan::identity::Secret(std::span<const std::uint8_t>(custody)));
  }
  // 0.5's box of a node whose seed is 32 octets of `fill`.
  static daemon::SodiumBoxSealer box(std::uint8_t fill) { return daemon::SodiumBoxSealer(daemon::BoxKeys::from_seed(std::vector<std::uint8_t>(32, fill))); }
};

}  // namespace manannan::test
