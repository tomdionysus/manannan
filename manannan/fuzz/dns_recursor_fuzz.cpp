//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The recursor, a second reader of untrusted answers: every server it asks
// answers with these bytes, given the query's ID. Nothing may crash, read
// out of bounds or run past the limits, and a response must come back.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <vector>

#include "dannan/contract/time_source.h"
#include "dannan/crypto/algorithm.h"
#include "dannan/crypto/openssl/adapters.h"
#include "manannan/dns/recursor.h"
#include "manannan/dns/writer.h"

using namespace manannan::dns;

namespace {
namespace algorithm = dannan::crypto::algorithm;
using dannan::crypto::openssl::EvpHash;
using dannan::crypto::openssl::EvpVerifier;
// The root's adapters, made once for every input.
const EvpVerifier rsa_sha256{algorithm::rs256}, rsa_sha512{algorithm::rs512}, ecdsa_p256{algorithm::es256}, ecdsa_p384{algorithm::es384},
    ed25519{algorithm::ed25519}, ed448{algorithm::ed448};
const EvpHash sha256{algorithm::sha256}, sha384{algorithm::sha384}, sha1{algorithm::sha1};
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const std::vector<std::uint8_t> bytes(data, data + size);
  std::size_t asked = 0;
  dannan::crypto::openssl::SystemEntropy entropy;
  const dannan::contract::SteadyTimeSource time;
  const dannan::contract::SystemWallClock wall;
  Recursor recursor(
      {{192, 0, 2, 1}},
      [&](const ServerAddress&, std::span<const std::uint8_t> query) -> std::optional<std::vector<std::uint8_t>> {
        ++asked;
        if (bytes.size() < 2) return std::nullopt;
        auto response = bytes;
        response[0] = query[0];
        response[1] = query[1];
        return response;
      },
      ValidatorPorts{rsa_sha256, rsa_sha512, ecdsa_p256, ecdsa_p384, ed25519, ed448, sha256, sha384, &sha1}, entropy, time, wall,
      RecursorLimits{.queries = 16, .time = std::chrono::milliseconds(1000)});
  Writer writer;
  writer.header().id = 1;
  writer.add_question({*Name::from_text("www.example.test"), rr_type::a, rr_class::in});
  const auto response = recursor.resolve(writer.finish());
  if (response.empty() || asked > 16 * 5) std::abort();
  return 0;
}
