//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/dns/cookie.h"

#include <algorithm>
#include <bit>
#include <vector>

namespace manannan::dns {
namespace {

std::uint64_t load64(const std::uint8_t* in) {
  std::uint64_t value = 0;
  for (int i = 7; i >= 0; --i) value = (value << 8) | in[i];
  return value;
}

struct SipState {
  std::uint64_t v0, v1, v2, v3;

  void round() {
    v0 += v1;
    v1 = std::rotl(v1, 13);
    v1 ^= v0;
    v0 = std::rotl(v0, 32);
    v2 += v3;
    v3 = std::rotl(v3, 16);
    v3 ^= v2;
    v0 += v3;
    v3 = std::rotl(v3, 21);
    v3 ^= v0;
    v2 += v1;
    v1 = std::rotl(v1, 17);
    v1 ^= v2;
    v2 = std::rotl(v2, 32);
  }

  void absorb(std::uint64_t m) {
    v3 ^= m;
    round();
    round();
    v0 ^= m;
  }
};

std::uint32_t read32(std::span<const std::uint8_t> in) {
  return (std::uint32_t{in[0]} << 24) | (std::uint32_t{in[1]} << 16) | (std::uint32_t{in[2]} << 8) | std::uint32_t{in[3]};
}

// RFC 1982 serial arithmetic on 32 bits: how far `later` is past `earlier`,
// negative when it is before.
std::int64_t serial_distance(std::uint32_t earlier, std::uint32_t later) { return static_cast<std::int32_t>(later - earlier); }

constexpr std::int64_t valid_before = 3600;  // an hour in the past
constexpr std::int64_t valid_after = 300;    // five minutes in the future
constexpr std::int64_t renew_after = 1800;   // half an hour old

}  // namespace

std::array<std::uint8_t, 8> siphash24(const std::array<std::uint8_t, 16>& key, std::span<const std::uint8_t> data) {
  const std::uint64_t k0 = load64(key.data());
  const std::uint64_t k1 = load64(key.data() + 8);
  SipState s{k0 ^ 0x736f6d6570736575ULL, k1 ^ 0x646f72616e646f6dULL, k0 ^ 0x6c7967656e657261ULL, k1 ^ 0x7465646279746573ULL};
  const std::size_t whole = data.size() - data.size() % 8;
  for (std::size_t at = 0; at < whole; at += 8) s.absorb(load64(data.data() + at));
  std::uint64_t last = static_cast<std::uint64_t>(data.size() & 0xff) << 56;
  for (std::size_t i = whole; i < data.size(); ++i) last |= static_cast<std::uint64_t>(data[i]) << (8 * (i - whole));
  s.absorb(last);
  s.v2 ^= 0xff;
  for (int i = 0; i < 4; ++i) s.round();
  const std::uint64_t hash = s.v0 ^ s.v1 ^ s.v2 ^ s.v3;
  std::array<std::uint8_t, 8> out{};
  for (std::size_t i = 0; i < 8; ++i) out[i] = static_cast<std::uint8_t>(hash >> (8 * i));
  return out;
}

std::array<std::uint8_t, server_cookie_octets> server_cookie(std::span<const std::uint8_t, client_cookie_octets> client_cookie,
                                                             std::span<const std::uint8_t> address, std::uint32_t timestamp, const CookieSecret& secret,
                                                             std::array<std::uint8_t, 3> reserved) {
  std::array<std::uint8_t, server_cookie_octets> cookie{};
  cookie[0] = 1;
  std::copy(reserved.begin(), reserved.end(), cookie.begin() + 1);
  for (std::size_t i = 0; i < 4; ++i) cookie[4 + i] = static_cast<std::uint8_t>(timestamp >> (24 - 8 * i));
  // RFC 9018 4.4: Client Cookie | Version | Reserved | Timestamp | Client-IP.
  std::vector<std::uint8_t> input(client_cookie.begin(), client_cookie.end());
  input.insert(input.end(), cookie.begin(), cookie.begin() + 8);
  input.insert(input.end(), address.begin(), address.end());
  const auto hash = siphash24(secret, input);
  std::copy(hash.begin(), hash.end(), cookie.begin() + 8);
  return cookie;
}

CookieResult check_cookie(std::span<const std::uint8_t> option, std::span<const std::uint8_t> address, const Cookies& cookies) {
  CookieResult result;
  // RFC 7873 5.2.2: a client cookie alone, or with a server cookie of 8 to 32 octets.
  if (option.size() < client_cookie_octets || (option.size() > client_cookie_octets && option.size() < client_cookie_octets + 8) ||
      option.size() > client_cookie_octets + 32)
    return result;
  const auto client = option.first<client_cookie_octets>();
  std::copy(client.begin(), client.end(), result.reply.begin());
  const auto fresh = [&] {
    const auto cookie = server_cookie(client, address, cookies.now, cookies.secret);
    std::copy(cookie.begin(), cookie.end(), result.reply.begin() + client_cookie_octets);
  };
  result.check = CookieCheck::client_only;
  const auto server = option.subspan(client_cookie_octets);
  // RFC 9018 4: a version 1 cookie is sixteen octets, and its hash covers the reserved octets as received.
  if (server.size() == server_cookie_octets && server[0] == 1) {
    const std::uint32_t stamp = read32(server.subspan(4, 4));
    const std::int64_t age = serial_distance(stamp, cookies.now);
    const auto expected = server_cookie(client, address, stamp, cookies.secret, {server[1], server[2], server[3]});
    std::uint8_t differs = 0;  // compared in constant time
    for (std::size_t i = 0; i < server_cookie_octets; ++i) differs |= static_cast<std::uint8_t>(expected[i] ^ server[i]);
    if (age <= valid_before && age >= -valid_after && differs == 0) {
      result.check = CookieCheck::valid;
      if (age <= renew_after) {
        std::copy(server.begin(), server.end(), result.reply.begin() + client_cookie_octets);
        return result;
      }
    }
  }
  fresh();
  return result;
}

}  // namespace manannan::dns
