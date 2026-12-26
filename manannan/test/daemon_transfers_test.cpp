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
// AXFR over TCP and as the SOA alone over UDP, the OPT record answered and
// EXPIRE (RFC 7314) in authoritative answers.

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "dagda/test/fixtures/cluster.h"
#include "dannan/test/fixtures/stepped_time.h"
#include "fixtures/agreed_registers.h"
#include "fixtures/clocks.h"
#include "fixtures/crypto.h"
#include "fixtures/dns_zone.h"
#include "manannan/daemon/dagda_store.h"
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

std::vector<std::uint8_t> query(const std::string& name, std::uint16_t type, std::optional<dns::Edns> edns = std::nullopt) {
  dns::Writer writer;
  writer.header().id = 0x4242;
  EXPECT_TRUE(writer.add_question({dns_name(name), type, dns::rr_class::in}));
  if (edns) {
    EXPECT_TRUE(writer.add_edns(*edns));
  }
  return writer.finish();
}

// An IXFR for example.com from `serial`, the client's SOA in the authority
// section (RFC 1995 3).
std::vector<std::uint8_t> ixfr_from(std::uint32_t serial, std::optional<dns::Edns> edns = std::nullopt) {
  dns::Writer writer;
  writer.header().id = 0x4343;
  EXPECT_TRUE(writer.add_question({dns_name("example.com"), dns::rr_type_ixfr, dns::rr_class::in}));
  std::vector<std::uint8_t> rdata{0,
                                  0,
                                  static_cast<std::uint8_t>(serial >> 24),
                                  static_cast<std::uint8_t>(serial >> 16),
                                  static_cast<std::uint8_t>(serial >> 8),
                                  static_cast<std::uint8_t>(serial)};
  rdata.resize(rdata.size() + 16, 0);
  EXPECT_TRUE(writer.add_record(dns::Writer::Section::authority, dns::Record{dns_name("example.com"), dns::rr_type::soa, dns::rr_class::in, 0, rdata}));
  if (edns) {
    EXPECT_TRUE(writer.add_edns(*edns));
  }
  return writer.finish();
}

// A record as "<owner> <serial>" for an SOA, "<owner> <a.b.c.d>" for an A,
// "<owner> <type>" otherwise.
std::string text_of(const dns::Record& r) {
  const std::string owner = r.name.to_text();
  const auto& d = r.rdata;
  if (r.type == dns::rr_type::soa && d.size() >= 20) {
    const std::size_t at = d.size() - 20;
    return owner + " " + std::to_string(std::uint32_t{d[at]} << 24 | std::uint32_t{d[at + 1]} << 16 | std::uint32_t{d[at + 2]} << 8 | d[at + 3]);
  }
  if (r.type == dns::rr_type::a && d.size() == 4)
    return owner + " " + std::to_string(d[0]) + "." + std::to_string(d[1]) + "." + std::to_string(d[2]) + "." + std::to_string(d[3]);
  return owner + " " + std::to_string(r.type);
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

std::vector<std::string> texts_of(const std::vector<std::vector<std::uint8_t>>& messages) {
  std::vector<std::string> out;
  for (const auto& r : answers_of(messages)) out.push_back(text_of(r));
  return out;
}

// An AXFR's form: the SOA first, and a record that is not an SOA second (an
// IXFR's second record is always an SOA).
bool axfr_form(const std::vector<std::vector<std::uint8_t>>& messages) {
  const auto records = answers_of(messages);
  return records.size() > 2 && records[0].type == dns::rr_type::soa && records[1].type != dns::rr_type::soa;
}

// A whole AXFR: the SOA first and last, and the zone's other records between.
bool whole_zone(const std::vector<std::vector<std::uint8_t>>& messages) {
  const auto records = answers_of(messages);
  return records.size() == 6 && records.front().type == dns::rr_type::soa && records.back().type == dns::rr_type::soa;
}

// One node's store with example.com (SOA, two NS, two A) served, and keys a
// and b of the zone sealed to the node, b for transfers only; journalled, its
// changes are served from memory under serials 1 (the zone) and 2 (www).
struct Served {
  const manannan::test::Sha256Ports ports;
  Clock clock;
  manannan::test::FakeAgreedRegisters agreed;
  manannan::test::CountingEntropy ids;
  dagda::test::Cluster cluster;
  dagda::test::ClusterNode& a = cluster.add("a", clock.node());
  std::optional<manannan::daemon::DagdaStore> store;  // over a's context, once it is started
  std::optional<Zones> zones;
  std::optional<Transfers> transfers;
  std::vector<std::string> warnings;
  const std::string node = std::string(32, 'a');
  const manannan::test::SealingAdapters adapters;
  const HybridSealer sealer = adapters.hybrid(9);
  const dns::TsigKey key_a{dns_name("a.xfr.example.com"), std::vector<std::uint8_t>(32, 0x41)};
  const dns::TsigKey key_b{dns_name("b.xfr.example.com"), std::vector<std::uint8_t>(32, 0x42)};
  ZoneSettings settings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com.", "ns2.example.com."}};

  explicit Served(bool journalled = false) {
    cluster.start_all();
    EXPECT_TRUE(cluster.converged());
    Journal journal;
    if (journalled) journal = Journal{&agreed, &ports.sha256, [] { return true; }, &clock.wall};
    if (journalled) journal.entropy = &ids;
    store.emplace(a.api());
    zones.emplace(*store, std::chrono::seconds(30), std::function<void(const std::string&)>{}, std::function<bool()>{}, Zones::default_tries, journal);
    zones->open();
    transfers.emplace(*zones, node, sealer, ports.tsig, 1232, [this](const std::string& line) { warnings.push_back(line); });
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
  // Asked of the catalog a load with `bindings` serves: live state, as queries see it.
  std::vector<std::vector<std::uint8_t>> ask(const std::vector<std::uint8_t>& message, const std::vector<std::uint8_t>& client, bool tcp = true,
                                             const Bindings& bindings = {}) {
    const auto snapshot = zones->load(bindings);
    return transfers->handle(message, client, tcp, *snapshot.catalog, "", clock.now());
  }
  // Node b answering at 192.0.2.<last>, active, public, observed now.
  Bindings bound_to(int last) const {
    Bindings bindings;
    bindings.now_ns = static_cast<std::int64_t>(clock.wall.unix_ms()) * 1000000;
    bindings.nodes[std::string(32, 'b')] = NodeView{"192.0.2." + std::to_string(last), "", bindings.now_ns, true, true};
    return bindings;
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
  // A network stored before the admin API refused such: it matches no one.
  EXPECT_FALSE(acl_rule_matches(AclRule{"transfer", {"not a network"}, {}, false}, a_net, ""));
  EXPECT_TRUE(acl_rule_matches(AclRule{"transfer", {"not a network", "192.0.2.0/24"}, {}, false}, a_net, ""));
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
  // A target stored before the admin API refused such is no one's.
  s.rules({}, {{"not an address", ""}, {"203.0.113.9:53", ""}}, true);
  EXPECT_TRUE(whole_zone(s.ask(axfr, notifier)));
  s.rules({}, {{"not an address", ""}}, true);
  EXPECT_EQ(rcode_of(s.ask(axfr, notifier)), dns::rcode::refused);
}

// What is not a transfer request: a response is not answered; two questions
// are FORMERR.
TEST(Transfers, AnswerNoResponseAndRefuseTwoQuestions) {
  Served s;
  s.rules({AclRule{"transfer", {}, {}, false}});
  auto response = query("example.com", dns::rr_type_axfr);
  response[2] |= 0x80;  // QR
  EXPECT_TRUE(s.ask(response, a_net).empty());
  dns::Writer writer;
  writer.header().id = 0x4444;
  EXPECT_TRUE(writer.add_question({dns_name("example.com"), dns::rr_type_axfr, dns::rr_class::in}));
  EXPECT_TRUE(writer.add_question({dns_name("example.com"), dns::rr_type_axfr, dns::rr_class::in}));
  EXPECT_EQ(rcode_of(s.ask(writer.finish(), a_net)), dns::rcode::formerr);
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
  // IXFR of a zone not journalled, over TCP: the whole zone; over UDP the SOA
  // alone, for TCP to follow.
  const auto ixfr = ixfr_from(1);
  EXPECT_TRUE(whole_zone(s.ask(ixfr, a_net)));
  const auto udp = s.ask(ixfr, a_net, false);
  const auto records = answers_of(udp);
  ASSERT_EQ(records.size(), 1u);
  EXPECT_EQ(records.front().type, dns::rr_type::soa);
  // An IXFR without the client's SOA: FORMERR (RFC 1995 3).
  EXPECT_EQ(rcode_of(s.ask(query("example.com", dns::rr_type_ixfr), a_net)), dns::rcode::formerr);
}

// IXFR from the journal (Decision 109): one condensed step from the client's
// serial to the zone's, the records it lost then those it gained, over TCP
// and over UDP while one message holds it; the SOA alone to a client that is
// current or ahead; and AXFR (the SOA alone over UDP) where the serial does
// not name the content alone or the client's is not on the chain.
TEST(Transfers, AnswerIxfrWithTheChangesSinceTheClientsSerialRfc1995) {
  Served s(true);
  s.rules({AclRule{"transfer", {}, {}, false}});                                                    // 3
  s.zones->put_record_set("example.com", RecordSet{"mail.example.com.", "A", 60, {"192.0.2.25"}});  // 4
  s.zones->put_record_set("example.com", RecordSet{"www.example.com.", "A", 60, {"192.0.2.80"}});   // 5
  const std::vector<std::string> changes{"example.com. 5", "example.com. 3", "www.example.com. 192.0.2.81", "example.com. 5", "mail.example.com. 192.0.2.25",
                                         "example.com. 5"};
  EXPECT_EQ(texts_of(s.ask(ixfr_from(3), a_net)), changes);
  EXPECT_EQ(texts_of(s.ask(ixfr_from(3), a_net, false)), changes);
  // From 4: only www's loss.
  EXPECT_EQ(texts_of(s.ask(ixfr_from(4), a_net)),
            (std::vector<std::string>{"example.com. 5", "example.com. 4", "www.example.com. 192.0.2.81", "example.com. 5", "example.com. 5"}));
  // Current, or ahead: the SOA alone.
  EXPECT_EQ(texts_of(s.ask(ixfr_from(5), a_net)), std::vector<std::string>{"example.com. 5"});
  EXPECT_EQ(texts_of(s.ask(ixfr_from(6), a_net)), std::vector<std::string>{"example.com. 5"});
  // Behind, off the chain: AXFR, over UDP the SOA alone.
  EXPECT_TRUE(axfr_form(s.ask(ixfr_from(0xffffff00u), a_net)));
  EXPECT_EQ(texts_of(s.ask(ixfr_from(0xffffff00u), a_net, false)), std::vector<std::string>{"example.com. 5"});
  // provide_ixfr off: AXFR.
  s.settings.provide_ixfr = false;
  s.zones->put_zone("example.com", s.settings);  // 6
  EXPECT_TRUE(axfr_form(s.ask(ixfr_from(5), a_net)));
  s.settings.provide_ixfr = true;
  s.zones->put_zone("example.com", s.settings);  // 7
  EXPECT_FALSE(axfr_form(s.ask(ixfr_from(6), a_net)));
  // A set bound to a node: never resolved, so left out of transfers, and the
  // serial still names the content (Decision 121): one step, nothing in it.
  s.zones->put_record_set("example.com", RecordSet{"node.example.com.", "A", 60, {}, {std::string(32, 'b')}});  // 8
  EXPECT_EQ(texts_of(s.ask(ixfr_from(7), a_net)), (std::vector<std::string>{"example.com. 8", "example.com. 7", "example.com. 8", "example.com. 8"}));
}

// Decision 121: a transfer serves what the materialiser stored at the served
// serial, not live state; across a materialised change, IXFR is one exact
// step; a dynamic set never resolved is left out and counted.
TEST(Transfers, ServeTheMaterialisedValueAtTheServedSerialDecision121) {
  Served s(true);
  s.rules({AclRule{"transfer", {}, {}, false}});                                                                // 3
  s.zones->put_record_set("example.com", RecordSet{"node.example.com.", "A", 60, {}, {std::string(32, 'b')}});  // 4
  const auto axfr = query("example.com", dns::rr_type_axfr);
  const auto has = [](const std::vector<std::string>& texts, const std::string& text) { return std::find(texts.begin(), texts.end(), text) != texts.end(); };
  // Never resolved: queries answer it live; the transfer leaves it out, and counts it.
  auto texts = texts_of(s.ask(axfr, a_net, true, s.bound_to(7)));
  EXPECT_FALSE(has(texts, "node.example.com. 192.0.2.7"));
  EXPECT_EQ(s.transfers->unresolved_left_out(), 1u);
  dannan::test::SteppedTime time;
  constexpr std::chrono::seconds interval{60};
  s.zones->materialise(s.bound_to(7), time.now(), interval);
  s.zones->materialise(s.bound_to(7), time.now(), interval);  // 5
  // Live state at .8; the transfer serves the .7 stored at serial 5.
  texts = texts_of(s.ask(axfr, a_net, true, s.bound_to(8)));
  EXPECT_TRUE(has(texts, "node.example.com. 192.0.2.7"));
  EXPECT_FALSE(has(texts, "node.example.com. 192.0.2.8"));
  EXPECT_EQ(texts.front(), "example.com. 5");
  EXPECT_EQ(s.transfers->unresolved_left_out(), 1u);
  EXPECT_EQ(texts_of(s.ask(ixfr_from(4), a_net, true, s.bound_to(8))),
            (std::vector<std::string>{"example.com. 5", "example.com. 4", "example.com. 5", "node.example.com. 192.0.2.7", "example.com. 5"}));
  time.advance(interval);
  s.zones->materialise(s.bound_to(8), time.now(), interval);
  s.zones->materialise(s.bound_to(8), time.now(), interval);  // 6
  EXPECT_EQ(texts_of(s.ask(ixfr_from(5), a_net, true, s.bound_to(8))),
            (std::vector<std::string>{"example.com. 6", "example.com. 5", "node.example.com. 192.0.2.7", "example.com. 6", "node.example.com. 192.0.2.8",
                                      "example.com. 6"}));
}

// Decision 121: a lease that has run out stops answering at its expiry (RFC
// 2136), but stays in what a transfer serves until a pass removes it, in a
// counted change that moves the serial though nothing else changed.
TEST(Transfers, ServeAnExpiredSetUntilAPassRemovesItDecision121) {
  Served s(true);
  s.rules({AclRule{"transfer", {}, {}, false}});  // 3
  const RecordSet lease{"lease.example.com.", "A", 60, {"192.0.2.44"}};
  const std::string value = encode_record_set(lease);
  const std::int64_t expires = (static_cast<std::int64_t>(s.clock.wall.unix_ms()) + 1000) * 1000000;
  s.zones->change("example.com", "a lease", [&](const std::optional<StoredRegister>&, const Zones::Bound&) {
    return std::optional(ZoneChange{
        .ops = {dagda::heads::RegisterOp::put("rrset/example.com./lease.example.com./A", std::vector<std::uint8_t>(value.begin(), value.end()), {}, expires)}});
  });  // 4
  s.clock.wall.advance(std::chrono::seconds(2));
  const auto axfr = query("example.com", dns::rr_type_axfr);
  auto texts = texts_of(s.ask(axfr, a_net));
  EXPECT_EQ(texts.front(), "example.com. 4");
  EXPECT_NE(std::find(texts.begin(), texts.end(), "lease.example.com. 192.0.2.44"), texts.end());
  dannan::test::SteppedTime time;
  s.zones->materialise(Bindings{}, time.now(), std::chrono::seconds(60));  // 5
  texts = texts_of(s.ask(axfr, a_net));
  EXPECT_EQ(texts.front(), "example.com. 5");
  EXPECT_EQ(std::find(texts.begin(), texts.end(), "lease.example.com. 192.0.2.44"), texts.end());
  EXPECT_EQ(texts_of(s.ask(ixfr_from(4), a_net)),
            (std::vector<std::string>{"example.com. 5", "example.com. 4", "lease.example.com. 192.0.2.44", "example.com. 5", "example.com. 5"}));
}

// Decision 121: a transfer of an unsigned journalled zone whose stored build
// fails is answered SERVFAIL and counted, never with live state under the
// served serial (two nodes would then serve two contents at one serial).
// Forced by a view the stored build does not hold.
TEST(Transfers, AnswerServfailWhenTheStoredBuildFailsNeverLiveStateDecision121) {
  Served s(true);
  s.rules({AclRule{"transfer", {}, {}, false}});  // 3
  const auto snapshot = s.zones->load();
  const auto answer = s.transfers->handle(query("example.com", dns::rr_type_axfr), a_net, true, *snapshot.catalog, "no-such-view", s.clock.now());
  EXPECT_EQ(rcode_of(answer), dns::rcode::servfail);
  EXPECT_EQ(s.transfers->stored_build_failures(), 1u);
  ASSERT_EQ(s.warnings.size(), 1u);
  EXPECT_NE(s.warnings.front().find("cannot transfer example.com."), std::string::npos) << s.warnings.front();
}

// A signed zone's serial does not name its signatures: AXFR (Decision 109).
TEST(Transfers, AnswerIxfrOfASignedZoneWithTheWholeZoneDecision109) {
  Served s(true);
  s.settings.dnssec = true;
  s.rules({AclRule{"transfer", {}, {}, false}});                                                    // 3
  s.zones->put_record_set("example.com", RecordSet{"mail.example.com.", "A", 60, {"192.0.2.25"}});  // 4
  EXPECT_FALSE(axfr_form(s.ask(ixfr_from(4), a_net)));
  const auto answer = s.ask(ixfr_from(3), a_net);
  EXPECT_TRUE(axfr_form(answer));
  // A set the materialiser stored does not make a signed zone's serial name its signatures (Decision 121).
  s.zones->put_record_set("example.com", RecordSet{"node.example.com.", "A", 60, {}, {std::string(32, 'b')}});  // 5
  dannan::test::SteppedTime time;
  s.zones->materialise(s.bound_to(7), time.now(), std::chrono::seconds(60));
  s.zones->materialise(s.bound_to(7), time.now(), std::chrono::seconds(60));  // 6
  EXPECT_TRUE(axfr_form(s.ask(ixfr_from(5), a_net, true, s.bound_to(7))));
}

// RFC 6891 7: an answer carries an OPT record when its request does, and a
// version not spoken is BADVERS (6.1.3). RFC 7314 3.1: EXPIRE, asked for, is
// the zone's SOA EXPIRE in every message of an authoritative answer; 3.3:
// in no other. Over UDP an IXFR may fill the payload both ends allow.
TEST(Transfers, AnswerEdnsAndTheZonesExpireRfc7314) {
  Served s;
  s.settings.expire = 0x00012345;
  s.rules({AclRule{"transfer", {"192.0.2.0/24"}, {}, false}});
  const dns::Edns asks{.udp_payload_size = 4096, .options = {dns::EdnsOption{dns::expire_option, {}}}};
  const std::vector<dns::EdnsOption> expire{{dns::expire_option, {0x00, 0x01, 0x23, 0x45}}};
  // An AXFR, signed: the OPT record with EXPIRE before the TSIG.
  const auto served = s.ask(s.signed_by(s.key_a, query("example.com", dns::rr_type_axfr, asks)), a_net);
  EXPECT_TRUE(whole_zone(served));
  for (const auto& octets : served) {
    const auto m = read(octets);
    ASSERT_TRUE(m.edns);
    EXPECT_EQ(m.edns->options, expire);
    EXPECT_EQ(m.edns->udp_payload_size, 1232);
    EXPECT_EQ(tsig_error_of(m), 0);
  }
  // Not asked: the OPT record alone; no OPT asked, none.
  auto m = first_of(s.ask(query("example.com", dns::rr_type_axfr, dns::Edns{.udp_payload_size = 1232}), a_net));
  ASSERT_TRUE(m.edns);
  EXPECT_TRUE(m.edns->options.empty());
  EXPECT_FALSE(first_of(s.ask(query("example.com", dns::rr_type_axfr), a_net)).edns);
  // The SOA alone, to an IXFR over UDP, with EXPIRE.
  const auto udp = s.ask(ixfr_from(1, asks), a_net, false);
  EXPECT_EQ(answers_of(udp).size(), 1u);
  m = first_of(udp);
  ASSERT_TRUE(m.edns);
  EXPECT_EQ(m.edns->options, expire);
  // Refused, and NOTAUTH: the OPT record without EXPIRE.
  for (const auto& [answer, rcode] : {std::pair{s.ask(query("example.com", dns::rr_type_axfr, asks), elsewhere), dns::rcode::refused},
                                      std::pair{s.ask(query("www.example.com", dns::rr_type_axfr, asks), a_net), dns::rcode::notauth}}) {
    m = first_of(answer);
    EXPECT_EQ(m.header.rcode, rcode);
    ASSERT_TRUE(m.edns);
    EXPECT_TRUE(m.edns->options.empty());
  }
  // A version not spoken: BADVERS, in version 0.
  m = first_of(s.ask(query("example.com", dns::rr_type_axfr, dns::Edns{.udp_payload_size = 1232, .version = 1}), a_net));
  EXPECT_EQ(dns::full_rcode(m), dns::rcode::badvers);
  ASSERT_TRUE(m.edns);
  EXPECT_EQ(m.edns->version, 0);
  EXPECT_TRUE(m.answers.empty());

  // An IXFR step of forty addresses: over 512 octets, within 1232.
  Served j(true);
  j.rules({AclRule{"transfer", {}, {}, false}});  // 3
  std::vector<std::string> many;
  for (int i = 0; i < 40; ++i) many.push_back("192.0.2." + std::to_string(100 + i));
  j.zones->put_record_set("example.com", RecordSet{"big.example.com.", "A", 60, many});  // 4
  EXPECT_EQ(answers_of(j.ask(ixfr_from(3), a_net, false)).size(), 1u);
  EXPECT_EQ(answers_of(j.ask(ixfr_from(3, dns::Edns{.udp_payload_size = 4096}), a_net, false)).size(), 44u);
}

}  // namespace
