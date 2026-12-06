//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Dannan's real crypto adapters, as the root builds them, for the tests whose
// answers are known vectors (SigV4's): a fake would prove nothing there.
#pragma once

#include "dannan/crypto/algorithm.h"
#include "dannan/crypto/openssl/adapters.h"

namespace manannan::test {

// SHA-256 and HMAC-SHA256.
struct Sha256Ports {
  dannan::crypto::openssl::EvpHash sha256{dannan::crypto::algorithm::sha256};
  dannan::crypto::openssl::EvpHmac hmac_sha256{dannan::crypto::algorithm::sha256};
};

}  // namespace manannan::test
