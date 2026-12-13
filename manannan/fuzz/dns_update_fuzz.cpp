//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Any bytes as a signed dynamic update: the TSIG check and, for a message
// that reads, the update applied to a small zone. Nothing may crash, read
// out of bounds or change a name outside the key's subtree.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "dannan/crypto/algorithm.h"
#include "dannan/crypto/openssl/adapters.h"
#include "manannan/dns/tsig.h"
#include "manannan/dns/update.h"

namespace {
using namespace manannan::dns;

// This harness's root: the real HMACs, built once and never changed.
const dannan::crypto::openssl::EvpHmac hmac_sha256{dannan::crypto::algorithm::sha256};
const dannan::crypto::openssl::EvpHmac hmac_sha384{dannan::crypto::algorithm::sha384};
const dannan::crypto::openssl::EvpHmac hmac_sha512{dannan::crypto::algorithm::sha512};
const TsigMacs macs{hmac_sha256, hmac_sha384, hmac_sha512};
const Name origin = *Name::from_text("f.test");
const Name subtree = *Name::from_text("hosts.f.test");
const TsigKey key{*Name::from_text("k.f.test"), std::vector<std::uint8_t>(32, 1)};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const std::span<const std::uint8_t> message(data, size);
  (void)check_tsig(message, [](const Name& name) -> const TsigKey* { return name.lowered() == key.name ? &key : nullptr; }, 1700000000, macs);
  Message parsed;
  if (parse_message(message, parsed, ParseLimits{.max_records = 256}) != ParseError::none) return 0;
  RecordSets sets;
  sets[{"a.hosts.f.test.", rr_type::a}] = RRset{*Name::from_text("a.hosts.f.test"), rr_type::a, rr_class::in, 60, {{192, 0, 2, 1}}};
  const UpdateResult result = apply_update(parsed, origin, sets, subtree);
  for (const auto& change : result.changes)
    if (!change.owner.is_subdomain_of(subtree)) std::abort();
  return 0;
}
