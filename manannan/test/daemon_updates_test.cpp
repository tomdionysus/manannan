//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Signed dynamic update into the store (spec 8.4) on a node on loopback: a
// key sealed to the node, an update signed with it written and served, its
// record set expiring after the key's lifetime; and what is refused: an
// unsigned update (REFUSED), an unknown key or a bad MAC (NOTAUTH with an
// unsigned TSIG), a time out of the fudge (NOTAUTH, signed), a name outside
// the key's subtree (REFUSED), another zone (NOTAUTH).

#include <gtest/gtest.h>

#include <chrono>
#include <string>
#include <vector>

#include "dagda/test/fixtures/cluster.h"
#include "fixtures/dns_zone.h"
#include "manannan/daemon/updates.h"
#include "manannan/dns/engine.h"
#include "manannan/dns/tsig.h"
#include "manannan/dns/writer.h"

namespace {
using namespace manannan::daemon;
namespace dns = manannan::dns;
using manannan::test::a_rdata;
using manannan::test::dns_name;

// The store expires registers by the wall clock, so the update's time is now.
const std::uint64_t now =
    static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
const std::vector<std::uint8_t> secret(32, 0x77);
const dns::TsigKey key{dns_name("host-key.example.com"), secret};

std::vector<std::uint8_t> update(const std::string& zone, std::vector<dns::Record> updates, std::vector<dns::Record> prerequisites = {}) {
  dns::Writer writer;
  writer.header().id = 0x1234;
  writer.header().opcode = dns::opcode_update;
  EXPECT_TRUE(writer.add_question({dns_name(zone), dns::rr_type::soa, dns::rr_class::in}));
  for (const auto& r : prerequisites) EXPECT_TRUE(writer.add_record(dns::Writer::Section::answer, r));
  for (const auto& r : updates) EXPECT_TRUE(writer.add_record(dns::Writer::Section::authority, r));
  return writer.finish();
}

dns::Message read(const std::vector<std::uint8_t>& octets) {
  dns::Message m;
  EXPECT_EQ(dns::parse_message(octets, m, dns::ParseLimits{.max_records = 64}), dns::ParseError::none);
  return m;
}

std::uint16_t tsig_error_of(const dns::Message& m) {
  if (m.additionals.empty() || m.additionals.back().type != dns::rr_type_tsig) return 0xffff;
  const auto& r = m.additionals.back().rdata;
  const std::size_t at = dns::hmac_sha256().wire().size() + 8;
  const std::size_t mac = std::size_t{r[at]} << 8 | r[at + 1];
  return static_cast<std::uint16_t>(r[at + 4 + mac] << 8 | r[at + 5 + mac]);
}

TEST(Updates, WritesASignedUpdateAndRefusesTheRest) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  Zones zones(a.api());
  zones.open();
  zones.put_zone("example.com", ZoneSettings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}});
  const std::string node(32, 'a');
  const BoxKeys box = BoxKeys::from_seed(std::vector<std::uint8_t>(32, 9));
  UpdateKey stored{key.name.to_text(), "example.com.", "hosts.example.com.", 600, {{node, seal_secret(secret, box.public_key)}}};
  EXPECT_EQ(decode_update_key(encode_update_key(stored)).sealed, stored.sealed);
  zones.put_value("tsig/" + key.name.to_text(), encode_update_key(stored));
  Updates updates(zones, node, box);

  // Signed, in the key's subtree: written, and the response signed.
  const auto add = update("example.com", {{dns_name("pc.hosts.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(9)}});
  dns::Message m = read(updates.handle(dns::append_tsig(add, key, now, 300, {}), now));
  EXPECT_EQ(m.header.rcode, dns::rcode::noerror);
  EXPECT_TRUE(m.header.qr);
  EXPECT_EQ(m.header.id, 0x1234);
  EXPECT_EQ(tsig_error_of(m), 0);
  const auto sets = zones.record_sets("example.com");
  ASSERT_EQ(sets.count({"pc.hosts.example.com.", dns::rr_type::a}), 1u);
  EXPECT_EQ(sets.at({"pc.hosts.example.com.", dns::rr_type::a}).rdatas.front(), a_rdata(9));
  // Served from the store like any record set.
  const auto snapshot = zones.load();
  dns::Writer q;
  EXPECT_TRUE(q.add_question({dns_name("pc.hosts.example.com"), dns::rr_type::a, dns::rr_class::in}));
  EXPECT_EQ(read(dns::respond(*snapshot.catalog, q.finish(), dns::Transport::tcp)).answers.size(), 1u);

  // Unsigned: REFUSED.
  EXPECT_EQ(read(updates.handle(add, now)).header.rcode, dns::rcode::refused);
  // A key not known, or the wrong secret: NOTAUTH, BADKEY or BADSIG, unsigned.
  const dns::TsigKey unknown{dns_name("other.example.com"), secret};
  m = read(updates.handle(dns::append_tsig(add, unknown, now, 300, {}), now));
  EXPECT_EQ(m.header.rcode, dns::rcode::notauth);
  EXPECT_EQ(tsig_error_of(m), dns::tsig_error::badkey);
  const dns::TsigKey wrong{key.name, std::vector<std::uint8_t>(32, 1)};
  EXPECT_EQ(tsig_error_of(read(updates.handle(dns::append_tsig(add, wrong, now, 300, {}), now))), dns::tsig_error::badsig);
  // Out of the fudge: NOTAUTH, BADTIME.
  m = read(updates.handle(dns::append_tsig(add, key, now - 1000, 300, {}), now));
  EXPECT_EQ(m.header.rcode, dns::rcode::notauth);
  EXPECT_EQ(tsig_error_of(m), dns::tsig_error::badtime);
  // Outside the key's subtree: REFUSED; another zone: NOTAUTH.
  const auto outside = update("example.com", {{dns_name("www.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(1)}});
  EXPECT_EQ(read(updates.handle(dns::append_tsig(outside, key, now, 300, {}), now)).header.rcode, dns::rcode::refused);
  const auto other_zone = update("example.org", {{dns_name("a.example.org"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(1)}});
  EXPECT_EQ(read(updates.handle(dns::append_tsig(other_zone, key, now, 300, {}), now)).header.rcode, dns::rcode::notauth);
  // A prerequisite that fails: its code, nothing written.
  const auto conditional = update("example.com", {{dns_name("pc2.hosts.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(3)}},
                                  {{dns_name("pc2.hosts.example.com"), dns::rr_type::any, dns::rr_class_any, 0, {}}});
  EXPECT_EQ(read(updates.handle(dns::append_tsig(conditional, key, now, 300, {}), now)).header.rcode, dns::rcode::nxdomain);
  // What is not an update, or cannot be read.
  EXPECT_TRUE(updates.handle(std::vector<std::uint8_t>(5, 0), now).empty());
  EXPECT_EQ(read(updates.handle(std::vector<std::uint8_t>{0, 1, 0x28, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7}, now)).header.rcode, dns::rcode::formerr);

  // A record set an update wrote expires after the key's lifetime.
  const auto old = update("example.com", {{dns_name("gone.hosts.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(4)}});
  const std::uint64_t then = 1000000;  // long ago: its lifetime has passed
  EXPECT_EQ(read(updates.handle(dns::append_tsig(old, key, then, 300, {}), then)).header.rcode, dns::rcode::noerror);
  EXPECT_EQ(zones.record_sets("example.com").count({"gone.hosts.example.com.", dns::rr_type::a}), 0u);
}

}  // namespace
