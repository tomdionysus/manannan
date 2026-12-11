//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Response rate limiting per client prefix, so that a node answering the
// whole internet is no use as an amplifier (spec 5.3). Each prefix is
// counted in a bucket of a fixed table, chosen by a keyed hash, for the
// current second; past the limit, responses are dropped, and every slip-th
// is sent truncated instead so that a real client behind the prefix retries
// over TCP. The table is bounded and lock-free: prefixes that share a bucket
// share its count, which only makes the limit stricter for them, and the key
// keeps a sender from choosing which prefixes share. Queries over TCP, or
// carrying a valid server cookie, have proved their address and are not
// counted (the caller decides).
#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

#include "manannan/dns/cookie.h"

namespace manannan::dns {

struct RateLimitSettings {
  // Responses a client prefix may have in one second; 0 turns limiting off.
  std::uint32_t responses_per_second = 20;
  // Every slip-th response over the limit is sent truncated; 0 drops them all.
  std::uint32_t slip = 2;
  std::uint8_t ipv4_prefix = 24;
  std::uint8_t ipv6_prefix = 56;
  // Buckets in the table, rounded up to a power of two.
  std::size_t buckets = 65536;
};

enum class RateVerdict { answer, drop, slip };

// Counts one more response in `second` into a bucket (the second it counts in
// the high 32 bits, the count in the low) last seen as `seen`, and gives the
// count with it. Where another thread has counted since, it goes on from that.
std::uint32_t count_response(std::atomic<std::uint64_t>& bucket, std::uint32_t second, std::uint64_t seen);

class RateLimiter {
 public:
  RateLimiter(const RateLimitSettings& settings, const CookieSecret& key);

  // What to do with the next response to `address` (4 or 16 octets) in
  // `second`, a count of seconds from any fixed point. Safe to call from
  // any number of threads at once.
  RateVerdict decide(std::span<const std::uint8_t> address, std::uint64_t second);

 private:
  RateLimitSettings _settings;
  CookieSecret _key;
  std::size_t _mask;
  // Each holds the second it counts (high 32 bits) and the count (low 32).
  std::unique_ptr<std::atomic<std::uint64_t>[]> _buckets;
};

}  // namespace manannan::dns
