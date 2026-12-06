//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// TSIG (RFC 8945) with HMAC-SHA256, the only algorithm taken, computed by
// the Mac port the caller is handed (the root's EvpHmac): a signed
// request checked (the key, the MAC, the time, the truncation), and a
// response signed over the request's MAC. The reader walks untrusted octets
// and is bounded by the message itself.
#pragma once
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <vector>

#include "dannan/crypto/ports.h"
#include "manannan/dns/name.h"

namespace manannan::dns {

inline constexpr std::uint16_t rr_type_tsig = 250;
inline constexpr std::uint16_t rr_class_any = 255;
inline constexpr std::uint16_t rcode_notauth = 9;

namespace tsig_error {
inline constexpr std::uint16_t badsig = 16;
inline constexpr std::uint16_t badkey = 17;
inline constexpr std::uint16_t badtime = 18;
inline constexpr std::uint16_t badtrunc = 22;
}  // namespace tsig_error

// "hmac-sha256." (RFC 8945 6).
const Name& hmac_sha256();

struct TsigKey {
  Name name;
  std::vector<std::uint8_t> secret;
};

struct TsigRecord {
  Name key;
  Name algorithm;
  std::uint64_t time_signed = 0;  // 48 bits
  std::uint16_t fudge = 0;
  std::vector<std::uint8_t> mac;
  std::uint16_t original_id = 0;
  std::uint16_t error = 0;
  std::vector<std::uint8_t> other;
};

struct TsigCheck {
  enum class Outcome {
    unsigned_message,  // no TSIG: the message is not signed
    malformed,         // misplaced, repeated or unreadable: FORMERR (RFC 8945 5.2)
    refused,           // NOTAUTH with `error` (5.2.1 to 5.2.4)
    verified,
  };
  Outcome outcome = Outcome::unsigned_message;
  std::uint16_t error = 0;
  std::optional<TsigRecord> record;  // as received, when it could be read
  const TsigKey* key = nullptr;      // when known
  std::size_t length = 0;            // the message's octets before its TSIG
};

// Checks `message`'s TSIG at `now` (unix seconds) against the key `keys`
// finds by name; nullptr for a key it does not know. `mac` is HMAC-SHA256.
TsigCheck check_tsig(std::span<const std::uint8_t> message, const std::function<const TsigKey*(const Name&)>& keys, std::uint64_t now,
                     const dannan::crypto::Mac& mac);

// `message` with a TSIG appended (ARCOUNT counted), signed by `key` with
// `mac` (HMAC-SHA256): over `request_mac` too when it is a response (RFC
// 8945 5.3). The TSIG's original ID is the message's.
std::vector<std::uint8_t> append_tsig(std::span<const std::uint8_t> message, const TsigKey& key, const dannan::crypto::Mac& mac, std::uint64_t time_signed,
                                      std::uint16_t fudge, std::span<const std::uint8_t> request_mac, std::uint16_t error = 0,
                                      std::span<const std::uint8_t> other = {});
// `message` with an unsigned TSIG carrying `error` (RFC 8945 5.3.2): for a
// key not known or a MAC that does not verify.
std::vector<std::uint8_t> append_error_tsig(std::span<const std::uint8_t> message, const TsigRecord& request, std::uint16_t error);

}  // namespace manannan::dns
