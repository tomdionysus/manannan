//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/dns/rate_limit.h"

#include <algorithm>
#include <array>
#include <bit>

namespace manannan::dns {

std::uint32_t count_response(std::atomic<std::uint64_t>& bucket, std::uint32_t second, std::uint64_t seen) {
  while (true) {
    const bool same_second = static_cast<std::uint32_t>(seen >> 32) == second;
    std::uint32_t count = same_second ? static_cast<std::uint32_t>(seen) : 0;
    if (count != UINT32_MAX) ++count;
    if (bucket.compare_exchange_weak(seen, (std::uint64_t{second} << 32) | count, std::memory_order_relaxed)) return count;
  }
}

RateLimiter::RateLimiter(const RateLimitSettings& settings, const CookieSecret& key)
    : _settings(settings),
      _key(key),
      _mask(std::bit_ceil(std::max<std::size_t>(settings.buckets, 1)) - 1),
      _buckets(std::make_unique<std::atomic<std::uint64_t>[]>(_mask + 1)) {
  _settings.ipv4_prefix = std::min<std::uint8_t>(_settings.ipv4_prefix, 32);
  _settings.ipv6_prefix = std::min<std::uint8_t>(_settings.ipv6_prefix, 128);
}

RateVerdict RateLimiter::decide(std::span<const std::uint8_t> address, std::uint64_t second) {
  if (_settings.responses_per_second == 0) return RateVerdict::answer;
  // The prefix, with its family and length, keyed so a sender cannot aim at a bucket.
  const std::uint8_t bits = address.size() == 4 ? _settings.ipv4_prefix : _settings.ipv6_prefix;
  std::array<std::uint8_t, 18> prefix{};
  prefix[0] = static_cast<std::uint8_t>(address.size());
  prefix[1] = bits;
  for (std::size_t i = 0; i < address.size() && i < 16; ++i) {
    const int keep = std::clamp(static_cast<int>(bits) - static_cast<int>(8 * i), 0, 8);
    prefix[2 + i] = static_cast<std::uint8_t>(address[i] & static_cast<std::uint8_t>(0xff00 >> keep));
  }
  const auto hash = siphash24(_key, prefix);
  std::uint64_t index = 0;
  for (const auto octet : hash) index = (index << 8) | octet;
  auto& bucket = _buckets[index & _mask];

  const std::uint32_t count = count_response(bucket, static_cast<std::uint32_t>(second), bucket.load(std::memory_order_relaxed));
  if (count <= _settings.responses_per_second) return RateVerdict::answer;
  if (_settings.slip != 0 && (count - _settings.responses_per_second) % _settings.slip == 0) return RateVerdict::slip;
  return RateVerdict::drop;
}

}  // namespace manannan::dns
