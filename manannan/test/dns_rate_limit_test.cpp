//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Response rate limiting per client prefix (spec 5.3).

#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <vector>

#include "manannan/dns/rate_limit.h"

namespace {
using manannan::dns::RateLimiter;
using manannan::dns::RateLimitSettings;
using manannan::dns::RateVerdict;

const manannan::dns::CookieSecret key{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

std::vector<RateVerdict> run(RateLimiter& limiter, std::span<const std::uint8_t> address, int count, std::uint64_t second) {
  std::vector<RateVerdict> verdicts;
  for (int i = 0; i < count; ++i) verdicts.push_back(limiter.decide(address, second));
  return verdicts;
}

TEST(DnsRateLimit, AnswersUpToTheLimitThenSlipsEverySecondOne) {
  RateLimiter limiter({.responses_per_second = 3, .slip = 2}, key);
  const std::array<std::uint8_t, 4> client{192, 0, 2, 1};
  EXPECT_EQ(run(limiter, client, 7, 100), (std::vector{RateVerdict::answer, RateVerdict::answer, RateVerdict::answer, RateVerdict::drop, RateVerdict::slip,
                                                       RateVerdict::drop, RateVerdict::slip}));
  // The next second starts again.
  EXPECT_EQ(limiter.decide(client, 101), RateVerdict::answer);
}

TEST(DnsRateLimit, CountsAPrefixAsOne) {
  RateLimiter limiter({.responses_per_second = 2, .slip = 0}, key);
  const std::array<std::uint8_t, 4> one{192, 0, 2, 1};
  const std::array<std::uint8_t, 4> neighbour{192, 0, 2, 200};
  EXPECT_EQ(limiter.decide(one, 5), RateVerdict::answer);
  EXPECT_EQ(limiter.decide(neighbour, 5), RateVerdict::answer);
  // Same /24: over the limit, and no slip.
  EXPECT_EQ(limiter.decide(one, 5), RateVerdict::drop);
  // A /56 for IPv6: a host elsewhere in the same /56 shares the count.
  std::array<std::uint8_t, 16> v6{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0x01};
  auto v6_neighbour = v6;
  v6_neighbour[7] = 0xff;  // the last octet of the /56 kept
  v6_neighbour[15] = 9;
  auto v6_elsewhere = v6;
  v6_elsewhere[6] = 1;
  EXPECT_EQ(limiter.decide(v6, 5), RateVerdict::answer);
  EXPECT_EQ(limiter.decide(v6_neighbour, 5), RateVerdict::answer);
  EXPECT_EQ(limiter.decide(v6, 5), RateVerdict::drop);
  EXPECT_EQ(limiter.decide(v6_elsewhere, 5), RateVerdict::answer);
}

TEST(DnsRateLimit, NoLimitAnswersEverything) {
  RateLimiter limiter({.responses_per_second = 0}, key);
  const std::array<std::uint8_t, 4> client{192, 0, 2, 1};
  for (const auto verdict : run(limiter, client, 1000, 1)) EXPECT_EQ(verdict, RateVerdict::answer);
}

TEST(DnsRateLimit, LosesNoCountToAnotherThreadsBetweenItsReadAndItsWrite) {
  const auto state = [](std::uint64_t second, std::uint64_t count) { return (second << 32) | count; };
  // Seen at three; another thread has made it five since.
  std::atomic<std::uint64_t> bucket{state(7, 5)};
  EXPECT_EQ(manannan::dns::count_response(bucket, 7, state(7, 3)), 6u);
  EXPECT_EQ(bucket.load(), state(7, 6));
  // Seen in the second before; another thread has begun this one since.
  EXPECT_EQ(manannan::dns::count_response(bucket, 7, state(6, 900)), 7u);
  EXPECT_EQ(bucket.load(), state(7, 7));
}

}  // namespace
