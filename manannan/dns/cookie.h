//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// DNS cookies (RFC 7873): the server's half, built as RFC 9018 has it, so
// that a client can tell a reply came from the server it asked and a server
// can tell a query came from the address it claims. A server cookie is a
// version (1), three reserved octets, a timestamp and SipHash-2-4 of the
// client cookie, those eight octets and the client's address, keyed by the
// server's secret.
#pragma once
#include <array>
#include <cstdint>
#include <optional>
#include <span>

namespace manannan::dns {

// SipHash-2-4 (Aumasson and Bernstein, 2012) of `data` under `key`: its
// 64-bit result as eight octets, least significant first, as the reference
// implementation writes it.
std::array<std::uint8_t, 8> siphash24(const std::array<std::uint8_t, 16>& key, std::span<const std::uint8_t> data);

inline constexpr std::uint16_t cookie_option = 10;  // EDNS option code, RFC 7873 4
inline constexpr std::size_t client_cookie_octets = 8;
inline constexpr std::size_t server_cookie_octets = 16;

using CookieSecret = std::array<std::uint8_t, 16>;

struct Cookies {
  CookieSecret secret{};
  // Seconds since 1970 in UTC, as RFC 9018 4.3 counts them.
  std::uint32_t now = 0;
};

// The server cookie for `client_cookie` from `address` (4 or 16 octets),
// stamped `timestamp`, with `reserved` as received (RFC 9018 4.2).
std::array<std::uint8_t, server_cookie_octets> server_cookie(std::span<const std::uint8_t, client_cookie_octets> client_cookie,
                                                             std::span<const std::uint8_t> address, std::uint32_t timestamp, const CookieSecret& secret,
                                                             std::array<std::uint8_t, 3> reserved = {});

// What a received COOKIE option holds, against this server's secret.
enum class CookieCheck {
  malformed,    // a length RFC 7873 5.2.2 refuses: FORMERR
  client_only,  // a client cookie alone, or a server cookie this server cannot vouch for
  valid,        // a server cookie this server made for this client, within its lifetime
};

struct CookieResult {
  CookieCheck check = CookieCheck::malformed;
  // The COOKIE option to answer with: the client cookie and a server cookie,
  // fresh unless the valid one received is under half an hour old (RFC 9018 4.3).
  std::array<std::uint8_t, client_cookie_octets + server_cookie_octets> reply{};
};

// Checks `option` (the COOKIE option's data) from `address`. A server cookie
// is valid from an hour before `now` to five minutes after it, in RFC 1982
// serial arithmetic (RFC 9018 4.3).
CookieResult check_cookie(std::span<const std::uint8_t> option, std::span<const std::uint8_t> address, const Cookies& cookies);

}  // namespace manannan::dns
