//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Full recursion from the root servers (spec 8.4), for the internal
// resolver: referrals followed down from the roots, the name servers'
// addresses resolved where no glue is given, CNAMEs followed, answers and
// denials cached by their TTL in a bounded cache. A second reader of
// untrusted answers, so bounded everywhere: queries per resolution,
// referrals followed, the depth of the name servers' own resolution,
// CNAMEs followed and time; and a server's records are taken only within
// the zone it was asked about (its bailiwick).
//
// The exchange with a server is given, so the resolution is tested and
// fuzzed without a network. It waits on that exchange: run it off the io
// context.
#pragma once
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "dannan/contract/time_source.h"
#include "dannan/crypto/ports.h"
#include "manannan/dns/message.h"
#include "manannan/dns/validator.h"

namespace manannan::dns {

struct RecursorLimits {
  std::size_t queries = 64;  // per resolution
  std::size_t referrals = 16;
  std::size_t depth = 4;  // name servers' addresses resolved within a resolution
  std::size_t cnames = 8;
  std::chrono::milliseconds time{10000};
  std::uint32_t max_ttl = 86400;
  std::size_t cache_entries = 10000;
  // DNSSEC validation (RFC 4035 5): signatures asked for, the chain of
  // trust built from the trust anchors down, AD set on what is secure,
  // SERVFAIL for what is bogus, insecure delegations answered plainly.
  bool validate = false;
};

// A server's address: 4 or 16 octets.
using ServerAddress = std::vector<std::uint8_t>;

// Asks `query` of the server at `address`; the response, or nothing.
using Exchange = std::function<std::optional<std::vector<std::uint8_t>>(const ServerAddress& address, std::span<const std::uint8_t> query)>;

class Recursor {
 public:
  // `crypto`: the validator's ports, from the root; used only when `limits.validate`.
  // `entropy`: the root's, for each query's ID. `time` decides when a cached
  // answer or key expires and when a resolution's time is up; `wall` is the
  // date signatures are checked against.
  Recursor(std::vector<ServerAddress> roots, Exchange exchange, ValidatorPorts crypto, dannan::crypto::Entropy& entropy,
           const dannan::contract::TimeSource& time, const dannan::contract::WallClock& wall, RecursorLimits limits = {});

  // The response to a client's `query`: RA set, the answer and any CNAMEs
  // before it, or the denial with its SOA; SERVFAIL when it cannot be
  // resolved within the limits. Nothing when `query` cannot be read.
  std::vector<std::uint8_t> resolve(std::span<const std::uint8_t> query);

  // The IANA root servers' addresses.
  static std::vector<ServerAddress> root_hints();

  // The root's trust anchors as DS RDATA: IANA's by default.
  void trust(std::vector<std::vector<std::uint8_t>> anchors);

  struct Result;
  enum class Security { secure, insecure, bogus };

 private:
  struct Budget;
  Result resolve_name(Name name, std::uint16_t type, Budget& budget, std::size_t depth);
  // The wall clock's seconds since the epoch, as RRSIG validity has them.
  std::uint32_t unix_now() const;
  std::vector<ServerAddress> addresses_of(const Name& host, Budget& budget, std::size_t depth);

  struct Keys {
    Security security = Security::bogus;
    std::vector<std::vector<std::uint8_t>> dnskeys;
    bool cut = true;  // false: the parent proves that no zone begins here
  };
  Keys keys_for(const Name& zone, Budget& budget, std::size_t depth);
  // What `name`'s data is when it came without a signature, from a server of
  // `zone`: insecure below a delegation proven unsigned, else bogus.
  Security check_unsigned(const Name& name, const Name& zone, Budget& budget, std::size_t depth);
  // `zone` is the one whose server answered. That server may hold zones
  // below it too, so the RRSIGs' signer, at or below it, says whose keys decide.
  Security check_rrset(const std::vector<Record>& records, const std::vector<Record>& rrsigs, const Name& zone, Budget& budget, std::size_t depth);
  // With `wildcard_labels`, the proof for a wildcard expansion: only that
  // `name` does not exist, its next closer name (of that many labels and one)
  // covered. `delegated`, for a DS: whether the proof shows a cut there.
  Security check_denial(const Name& name, std::uint16_t type, std::uint16_t rcode, const std::vector<Record>& denial, const Name& zone, Budget& budget,
                        std::size_t depth, std::uint8_t wildcard_labels = 0, bool* delegated = nullptr);

  struct Cached {
    std::vector<Record> records;  // an RRset, or a denial's SOA
    std::uint16_t rcode = 0;      // NOERROR, or NXDOMAIN for a denial
    bool negative = false;
    std::vector<Record> rrsigs{};  // the RRSIGs over `records`
    std::vector<Record> denial{};  // a denial's NSEC or NSEC3 records and their RRSIGs
    Name zone{};                   // the zone that answered
    std::chrono::steady_clock::time_point expires{};
    std::list<std::string>::iterator order{};
  };
  std::optional<Cached> lookup(const Name& name, std::uint16_t type);
  void keep(const Name& name, std::uint16_t type, Cached entry, std::uint32_t ttl);

  std::vector<ServerAddress> _roots;
  Exchange _exchange;
  ValidatorPorts _crypto;
  dannan::crypto::Entropy& _entropy;
  const dannan::contract::TimeSource& _time;
  const dannan::contract::WallClock& _wall;
  RecursorLimits _limits;
  std::vector<std::vector<std::uint8_t>> _anchors;
  std::mutex _mutex;
  std::map<std::string, Cached> _cache;
  std::list<std::string> _order;
  std::map<std::string, std::pair<Keys, std::chrono::steady_clock::time_point>> _keys;
};

}  // namespace manannan::dns
