//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Dannan's real crypto adapters, as the root builds them, for the tests whose
// answers are known vectors (SigV4's, TSIG's, DNSSEC's): a fake would prove
// nothing there.
#pragma once

#include <functional>
#include <utility>

#include "dannan/crypto/algorithm.h"
#include "dannan/crypto/openssl/adapters.h"
#include "manannan/dns/validator.h"

namespace manannan::test {

// SHA-256 and HMAC-SHA256.
struct Sha256Ports {
  dannan::crypto::openssl::EvpHash sha256{dannan::crypto::algorithm::sha256};
  dannan::crypto::openssl::EvpHmac hmac_sha256{dannan::crypto::algorithm::sha256};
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

  // With NSEC3's SHA-1, each use told to `nsec3_used` when it is given.
  dns::ValidatorPorts ports(std::function<void(const dns::Name&)> nsec3_used = {}) const {
    return {rsa_sha256, rsa_sha512, ecdsa_p256, ecdsa_p384, ed25519, ed448, sha256, sha384, &sha1, std::move(nsec3_used)};
  }
  // With NSEC3 refused (Decision 40).
  dns::ValidatorPorts ports_without_nsec3() const { return {rsa_sha256, rsa_sha512, ecdsa_p256, ecdsa_p384, ed25519, ed448, sha256, sha384, nullptr}; }
};

}  // namespace manannan::test
