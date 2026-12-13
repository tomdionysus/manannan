//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The authoritative query engine: one query's octets in, the response's
// octets out, from a Catalog that is only read. It never waits, takes no
// locks and keeps no state between queries. No recursion: RD is copied and
// RA never set.
#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "manannan/dns/cookie.h"
#include "manannan/dns/message.h"
#include "manannan/dns/zone.h"

namespace manannan::dns {

enum class Transport { udp, tcp };

// What the server says of itself in class CH (RFC 4892): TXT at
// version.bind and version.server, hostname.bind and id.server, each at most
// 255 octets. An empty one is refused, as is every other query in CH.
struct ChaosAnswers {
  std::string version;
  std::string hostname;
  std::string server_id;
};

struct EngineSettings {
  // The UDP payload advertised, and the most sent over UDP whatever a client
  // advertises (RFC 6891 6.2.5); 1232 avoids fragmentation.
  std::uint16_t udp_payload = 1232;
  // CNAMEs followed for one query before the answer stops (RFC 1034 3.6.2).
  std::size_t max_cname_chain = 8;
  // A query holds a question and an OPT record, and little more.
  ParseLimits parse{.max_records = 16};
  ChaosAnswers chaos{};
};

// Where a query came from, for what depends on it.
struct Client {
  // The source address, 4 or 16 octets.
  std::span<const std::uint8_t> address;
  // The server's cookies (RFC 7873); without them a COOKIE option is ignored.
  const Cookies* cookies = nullptr;
};

struct Answer {
  // The response, or nothing when none should be sent: to fewer octets than
  // a header, or to a message that is itself a response.
  std::vector<std::uint8_t> octets;
  // Whether the query carried a server cookie this server made for its
  // address: the address is then proved, as over TCP.
  bool cookie_valid = false;
  // Whether it was refused because no zone in the catalog holds the name:
  // a resolver answers those itself.
  bool outside_catalog = false;
};

Answer answer(const Catalog& catalog, std::span<const std::uint8_t> query, Transport transport, const Client& client, const EngineSettings& settings = {});

// As answer(), for a client whose cookies are not answered.
std::vector<std::uint8_t> respond(const Catalog& catalog, std::span<const std::uint8_t> query, Transport transport, const EngineSettings& settings = {});

// `response` cut to its header and question with TC set and every other
// section empty: what rate limiting sends in place of a dropped answer, so
// that a real client retries over TCP. Empty when `response` is shorter than
// a header or its question cannot be read.
std::vector<std::uint8_t> truncated(std::span<const std::uint8_t> response);

}  // namespace manannan::dns
