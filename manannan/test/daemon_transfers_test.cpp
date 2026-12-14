//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Zone transfers out under the zone's access list (Decision 108): a bad TSIG
// answered before the list (RFC 8945 5.2), the first rule that matches
// deciding, two secondaries each held to its own network and key, the NOTIFY
// targets let in by transfer_from_notify, and what is served: the zone from
// the catalog the client is answered from, every message signed under a
// signed request's key, NOTAUTH for a zone not served at its apex, IXFR as
// AXFR over TCP and as the SOA alone over UDP.

#include <gtest/gtest.h>

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "dagda/test/fixtures/cluster.h"
#include "dannan/test/fixtures/stepped_time.h"
#include "fixtures/clocks.h"
#include "fixtures/crypto.h"
#include "fixtures/dns_zone.h"
#include "manannan/daemon/sealing.h"
#include "manannan/daemon/transfers.h"
#include "manannan/daemon/updates.h"
#include "manannan/dns/message.h"
#include "manannan/dns/transfer.h"
#include "manannan/dns/tsig.h"
#include "manannan/dns/writer.h"

namespace {
using namespace manannan::daemon;
namespace dns = manannan::dns;
using manannan::test::dns_name;

struct Clock {
  dannan::test::SteppedWall wall{manannan::test::RealClocks{}.wall.unix_ms()};
  std::uint64_t now() const { return wall.unix_ms() / 1000; }
  dagda::test::ClusterNodeOptions node() const {
    dagda::test::ClusterNodeOptions options;
    options.wall = &wall;
    return options;
  }
};

const std::vector<std::uint8_t> a_net{192, 0, 2, 5};
const std::vector<std::uint8_t> a_next{192, 0, 2, 6};
const std::vector<std::uint8_t> b_net{198, 51, 100, 7};
const std::vector<std::uint8_t> elsewhere{203, 0, 113, 1};
const std::vector<std::uint8_t> notifier{203, 0, 113, 9};
const std::vector<std::uint8_t> notifier_v6{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09};

std::vector<std::uint8_t> query(const std::string& name, std::uint16_t type) {
  dns::Writer writer;
  writer.header().id = 0x4242;
  EXPECT_TRUE(writer.add_question({dns_name(name), type, dns::rr_class::in}));
  return writer.finish();
}

dns::Message read(const std::vector<std::uint8_t>& octets) {
  dns::Message m;
  EXPECT_EQ(dns::parse_message(octets, m, dns::ParseLimits{.max_records = 64}), dns::ParseError::none);
  return m;
}

std::uint16_t rcode_of(const std::vector<std::vector<std::uint8_t>>& messages) {
  EXPECT_EQ(messages.size(), 1u);
  return messages.empty() ? 0xffff : read(messages.front()).header.rcode;
}

// The first of a transfer's messages, read; an empty message when there is none.
dns::Message first_of(const std::vector<std::vector<std::uint8_t>>& messages) {
  EXPECT_FALSE(messages.empty());
  return messages.empty() ? dns::Message{} : read(messages.front());
}

// The TSIG's error, 0xffff for a message with none.
std::uint16_t tsig_error_of(const dns::Message& m) {
  if (m.additionals.empty() || m.additionals.back().type != dns::rr_type_tsig) return 0xffff;
  const auto& r = m.additionals.back().rdata;
  const std::size_t at = dns::hmac_sha256().wire().size() + 8;
  const std::size_t mac = std::size_t{r[at]} << 8 | r[at + 1];
  return static_cast<std::uint16_t>(r[at + 4 + mac] << 8 | r[at + 5 + mac]);
}

// Every answer record of a transfer's messages, in order.
std::vector<dns::Record> answers_of(const std::vector<std::vector<std::uint8_t>>& messages) {
  std::vector<dns::Record> out;
  for (const auto& octets : messages) {
    const auto m = read(octets);
    EXPECT_EQ(m.header.rcode, dns::rcode::noerror);
    out.insert(out.end(), m.answers.begin(), m.answers.end());
  }
  return out;
}

// A whole AXFR: the SOA first and last, and the zone's other records between.
bool whole_zone(const std::vector<std::vector<std::uint8_t>>& messages) {
  const auto records = answers_of(messages);
  return records.size() == 6 && records.front().type == dns::rr_type::soa && records.back().type == dns::rr_type::soa;
}

// One node's store with example.com (SOA, two NS, two A) served, and keys a
// and b of the zone sealed to the node, b for transfers only.
struct Served {
  const manannan::test::Sha256Ports ports;
  Clock clock;
  dagda::test::Cluster cluster;
  dagda::test::ClusterNode& a = cluster.add("a", clock.node());
  std::optional<Zones> zones;
  const std::string node = std::string(32, 'a');
  const manannan::test::SealingAdapters adapters;
  const HybridSealer sealer = adapters.hybrid(9);
  const dns::TsigKey key_a{dns_name("a.xfr.example.com"), std::vector<std::uint8_t>(32, 0x41)};
  const dns::TsigKey key_b{dns_name("b.xfr.example.com"), std::vector<std::uint8_t>(32, 0x42)};
  ZoneSettings settings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com.", "ns2.example.com."}};

  Served() {
    cluster.start_all();
    EXPECT_TRUE(cluster.converged());
    zones.emplace(a.api());
    zones->open();
    zones->put_zone("example.com", settings);
    zones->put_record_set("example.com", RecordSet{"www.example.com.", "A", 60, {"192.0.2.80", "192.0.2.81"}});
    for (const auto* k : {&key_a, &key_b}) {
      const std::string name = k->name.to_text();
      UpdateKey stored{
          name, "example.com.", "example.com.", 600, {{node, *seal_secret(sealer, k->secret, sealer.public_key(), update_key_context(name, node))}}};
      stored.update = k == &key_a;
      zones->put_value("tsig/" + name, encode_update_key(stored));
    }
  }
  void rules(std::vector<AclRule> acl, std::vector<NotifyTarget> notify = {}, bool from_notify = false) {
    settings.acl = std::move(acl);
    settings.notify = std::move(notify);
    settings.transfer_from_notify = from_notify;
    zones->put_zone("example.com", settings);
  }
  std::vector<std::vector<std::uint8_t>> ask(const std::vector<std::uint8_t>& message, const std::vector<std::uint8_t>& client, bool tcp = true) {
    Transfers transfers(*zones, node, sealer, ports.tsig);
    const auto snapshot = zones->load();
    return transfers.handle(message, client, tcp, *snapshot.catalog, clock.now());
  }
  std::vector<std::uint8_t> signed_by(const dns::TsigKey& key, std::vector<std::uint8_t> message, std::uint64_t at = 0) {
    return dns::append_tsig(message, key, ports.hmac_sha256, at ? at : clock.now(), 300, {});
  }
};

TEST(Transfers, AClientsAddressAndKeyMatchTheFirstRuleDecision108) {
  const AclRule both{"transfer", {"192.0.2.0/24", "2001:db8::/32"}, {"a.xfr.example.com."}, false};
  EXPECT_TRUE(acl_rule_matches(both, a_net, "a.xfr.example.com."));
  EXPECT_FALSE(acl_rule_matches(both, a_net, ""));
  EXPECT_FALSE(acl_rule_matches(both, a_net, "b.xfr.example.com."));
  EXPECT_FALSE(acl_rule_matches(both, b_net, "a.xfr.example.com."));
  EXPECT_TRUE(acl_rule_matches(both, notifier_v6, "a.xfr.example.com."));
  EXPECT_TRUE(acl_rule_matches(AclRule{"transfer", {}, {}, false}, elsewhere, ""));
  EXPECT_TRUE(acl_rule_matches(AclRule{"transfer", {}, {"a.xfr.example.com."}, true}, elsewhere, "a.xfr.example.com."));
  EXPECT_FALSE(acl_rule_matches(AclRule{"transfer", {"192.0.2.5/32"}, {}, false}, a_next, ""));
}

TEST(Transfers, FollowTheZonesAccessListDecision108) {
  Served s;
  const auto axfr = query("example.com", dns::rr_type_axfr);
  // No rule: every transfer refused, as before E3.
  EXPECT_EQ(rcode_of(s.ask(axfr, a_net)), dns::rcode::refused);
  // A network: the whole zone, unsigned, to it and nowhere else.
  s.rules({AclRule{"transfer", {"192.0.2.0/24"}, {}, false}});
  EXPECT_TRUE(whole_zone(s.ask(axfr, a_net)));
  EXPECT_EQ(rcode_of(s.ask(axfr, elsewhere)), dns::rcode::refused);
  // The first match decides: one address denied before its network allowed.
  s.rules({AclRule{"transfer", {"192.0.2.5/32"}, {}, true}, AclRule{"transfer", {"192.0.2.0/24"}, {}, false}});
  EXPECT_EQ(rcode_of(s.ask(axfr, a_net)), dns::rcode::refused);
  EXPECT_TRUE(whole_zone(s.ask(axfr, a_next)));

  // Two secondaries, each with its network and its key: A's key from B's
  // network is refused, under A's key; unsigned from A's network too.
  s.rules({AclRule{"transfer", {"192.0.2.0/24"}, {"a.xfr.example.com."}, false}, AclRule{"transfer", {"198.51.100.0/24"}, {"b.xfr.example.com."}, false}});
  const auto refused = s.ask(s.signed_by(s.key_a, axfr), b_net);
  EXPECT_EQ(rcode_of(refused), dns::rcode::refused);
  EXPECT_EQ(tsig_error_of(first_of(refused)), 0);
  EXPECT_EQ(rcode_of(s.ask(axfr, a_net)), dns::rcode::refused);
  // Each from its own: every message signed, B's key a key for transfers only.
  for (const auto& [key, client] : {std::pair{&s.key_a, &a_net}, std::pair{&s.key_b, &b_net}}) {
    const auto served = s.ask(s.signed_by(*key, axfr), *client);
    EXPECT_TRUE(whole_zone(served));
    for (const auto& message : served) EXPECT_EQ(tsig_error_of(read(message)), 0);
  }

  // The NOTIFY targets, by address alone and with their key, once
  // transfer_from_notify lets them in.
  const std::vector<NotifyTarget> targets{{"203.0.113.9:53", ""}, {"[2001:db8::9]:53", "a.xfr.example.com."}};
  s.rules({}, targets, false);
  EXPECT_EQ(rcode_of(s.ask(axfr, notifier)), dns::rcode::refused);
  s.rules({}, targets, true);
  EXPECT_TRUE(whole_zone(s.ask(axfr, notifier)));
  EXPECT_EQ(rcode_of(s.ask(axfr, notifier_v6)), dns::rcode::refused);
  EXPECT_TRUE(whole_zone(s.ask(s.signed_by(s.key_a, axfr), notifier_v6)));
  EXPECT_EQ(rcode_of(s.ask(axfr, elsewhere)), dns::rcode::refused);
  // A rule that matches first still decides.
  s.rules({AclRule{"transfer", {"203.0.113.0/24"}, {}, true}}, targets, true);
  EXPECT_EQ(rcode_of(s.ask(axfr, notifier)), dns::rcode::refused);
}

TEST(Transfers, AnswerABadTsigBeforeTheAccessListRfc8945Section52) {
  Served s;
  s.rules({AclRule{"transfer", {}, {}, false}});
  const auto axfr = query("example.com", dns::rr_type_axfr);
  // A key the zone does not have: NOTAUTH, BADKEY, unsigned.
  const dns::TsigKey stranger{dns_name("stranger.example.com"), std::vector<std::uint8_t>(32, 0x53)};
  auto m = first_of(s.ask(s.signed_by(stranger, axfr), a_net));
  EXPECT_EQ(m.header.rcode, dns::rcode::notauth);
  EXPECT_EQ(tsig_error_of(m), dns::tsig_error::badkey);
  // The wrong secret: BADSIG.
  const dns::TsigKey forged{s.key_a.name, std::vector<std::uint8_t>(32, 0x00)};
  m = first_of(s.ask(s.signed_by(forged, axfr), a_net));
  EXPECT_EQ(m.header.rcode, dns::rcode::notauth);
  EXPECT_EQ(tsig_error_of(m), dns::tsig_error::badsig);
  // Out of the fudge: BADTIME.
  m = first_of(s.ask(s.signed_by(s.key_a, axfr, s.clock.now() - 3600), a_net));
  EXPECT_EQ(m.header.rcode, dns::rcode::notauth);
  EXPECT_EQ(tsig_error_of(m), dns::tsig_error::badtime);
  // A message with a header and nothing readable after it: FORMERR; none
  // without a header.
  EXPECT_EQ(rcode_of(s.ask({0x42, 0x42, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x40}, a_net)), dns::rcode::formerr);
  EXPECT_TRUE(s.ask({0x42}, a_net).empty());
}

TEST(Transfers, ServeAZoneAtItsApexAndIxfrAsTheTransportAllowsRfc1995) {
  Served s;
  s.rules({AclRule{"transfer", {}, {}, false}});
  // Not a zone this node serves, or not its apex: NOTAUTH (RFC 5936 2.2.1).
  EXPECT_EQ(rcode_of(s.ask(query("example.net", dns::rr_type_axfr), a_net)), dns::rcode::notauth);
  EXPECT_EQ(rcode_of(s.ask(query("www.example.com", dns::rr_type_axfr), a_net)), dns::rcode::notauth);
  // IXFR over TCP: the whole zone; over UDP the SOA alone, for TCP to follow.
  const auto ixfr = query("example.com", dns::rr_type_ixfr);
  EXPECT_TRUE(whole_zone(s.ask(ixfr, a_net)));
  const auto udp = s.ask(ixfr, a_net, false);
  const auto records = answers_of(udp);
  ASSERT_EQ(records.size(), 1u);
  EXPECT_EQ(records.front().type, dns::rr_type::soa);
}

}  // namespace
