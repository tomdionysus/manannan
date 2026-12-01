//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Dynamic update as a pure step. Clauses proved:
// - RFC 2136 3.1: one zone, SOA, class IN, this zone, or FORMERR or NOTAUTH.
// - RFC 2136 3.2: each kind of prerequisite and the code its failure gives
//   (NXDOMAIN, YXDOMAIN, NXRRSET, YXRRSET, NOTZONE, FORMERR).
// - RFC 2136 3.3: a name outside the key's subtree, REFUSED.
// - RFC 2136 3.4.1: the prescan's FORMERRs.
// - RFC 2136 3.4.2: adds, deletes of a record, a record set and a name; a
//   CNAME beside other data ignored; the apex SOA and NS left to the zone.

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "fixtures/dns_zone.h"
#include "manannan/dns/update.h"

namespace {
using namespace manannan::dns;
using manannan::test::a_rdata;
using manannan::test::dns_name;
using manannan::test::name_rdata;

const Name origin = dns_name("example.com");

RecordSets zone_sets() {
  RecordSets sets;
  sets[{"example.com.", rr_type::ns}] = RRset{origin, rr_type::ns, rr_class::in, 3600, {name_rdata("ns1.example.com")}};
  sets[{"www.example.com.", rr_type::a}] = RRset{dns_name("www.example.com"), rr_type::a, rr_class::in, 60, {a_rdata(1)}};
  sets[{"alias.example.com.", rr_type::cname}] = RRset{dns_name("alias.example.com"), rr_type::cname, rr_class::in, 60, {name_rdata("www.example.com")}};
  return sets;
}

Message update(std::vector<Record> prerequisites, std::vector<Record> updates, const std::string& zone = "example.com") {
  Message m;
  m.header.opcode = 5;
  m.questions.push_back({dns_name(zone), rr_type::soa, rr_class::in});
  m.answers = std::move(prerequisites);
  m.authorities = std::move(updates);
  return m;
}

Record rr(const std::string& name, std::uint16_t type, std::uint16_t klass, std::uint32_t ttl, std::vector<std::uint8_t> rdata = {}) {
  return Record{dns_name(name), type, klass, ttl, std::move(rdata)};
}

std::uint16_t code(const Message& m, const Name& subtree = origin) { return apply_update(m, origin, zone_sets(), subtree).rcode; }

TEST(DnsUpdate, ChecksTheZoneSectionRfc2136Section3_1) {
  Message m = update({}, {});
  m.questions.clear();
  EXPECT_EQ(code(m), rcode::formerr);
  m = update({}, {});
  m.questions.front().type = rr_type::a;
  EXPECT_EQ(code(m), rcode::formerr);
  EXPECT_EQ(code(update({}, {}, "example.org")), rcode::notauth);
  EXPECT_EQ(code(update({}, {})), rcode::noerror);
}

TEST(DnsUpdate, ChecksPrerequisitesRfc2136Section3_2) {
  // Name in use (3.2.4), and not (3.2.5).
  EXPECT_EQ(code(update({rr("www.example.com", rr_type::any, rr_class_any, 0)}, {})), rcode::noerror);
  EXPECT_EQ(code(update({rr("nothing.example.com", rr_type::any, rr_class_any, 0)}, {})), rcode::nxdomain);
  EXPECT_EQ(code(update({rr("www.example.com", rr_type::any, rr_class_none, 0)}, {})), rcode::yxdomain);
  EXPECT_EQ(code(update({rr("nothing.example.com", rr_type::any, rr_class_none, 0)}, {})), rcode::noerror);
  // RRset exists (3.2.1, value independent), and does not (3.2.3).
  EXPECT_EQ(code(update({rr("www.example.com", rr_type::aaaa, rr_class_any, 0)}, {})), rcode::nxrrset);
  EXPECT_EQ(code(update({rr("www.example.com", rr_type::a, rr_class_none, 0)}, {})), rcode::yxrrset);
  // RRset exists, value dependent (3.2.2): the whole set, exactly.
  EXPECT_EQ(code(update({rr("www.example.com", rr_type::a, rr_class::in, 0, a_rdata(1))}, {})), rcode::noerror);
  EXPECT_EQ(code(update({rr("www.example.com", rr_type::a, rr_class::in, 0, a_rdata(2))}, {})), rcode::nxrrset);
  EXPECT_EQ(code(update({rr("www.example.com", rr_type::a, rr_class::in, 0, a_rdata(1)), rr("www.example.com", rr_type::a, rr_class::in, 0, a_rdata(2))}, {})),
            rcode::nxrrset);
  // A TTL, data where none may be, a name out of zone, a class not allowed.
  EXPECT_EQ(code(update({rr("www.example.com", rr_type::a, rr_class_any, 60)}, {})), rcode::formerr);
  EXPECT_EQ(code(update({rr("www.example.com", rr_type::a, rr_class_any, 0, a_rdata(1))}, {})), rcode::formerr);
  EXPECT_EQ(code(update({rr("www.example.org", rr_type::a, rr_class_any, 0)}, {})), rcode::notzone);
  EXPECT_EQ(code(update({rr("www.example.com", rr_type::a, 3, 0)}, {})), rcode::formerr);
}

TEST(DnsUpdate, KeepsAKeyToItsSubtreeRfc2136Section3_3) {
  const Name hosts = dns_name("hosts.example.com");
  EXPECT_EQ(code(update({}, {rr("a.hosts.example.com", rr_type::a, rr_class::in, 60, a_rdata(5))}), hosts), rcode::noerror);
  EXPECT_EQ(code(update({}, {rr("www.example.com", rr_type::a, rr_class::in, 60, a_rdata(5))}), hosts), rcode::refused);
  EXPECT_EQ(code(update({}, {rr("www.example.org", rr_type::a, rr_class::in, 60, a_rdata(5))})), rcode::notzone);
}

TEST(DnsUpdate, PrescansRfc2136Section3_4_1) {
  EXPECT_EQ(code(update({}, {rr("x.example.com", rr_type::any, rr_class::in, 60)})), rcode::formerr);
  EXPECT_EQ(code(update({}, {rr("x.example.com", 252, rr_class_any, 0)})), rcode::formerr);
  EXPECT_EQ(code(update({}, {rr("x.example.com", rr_type::a, rr_class_any, 60)})), rcode::formerr);
  EXPECT_EQ(code(update({}, {rr("x.example.com", rr_type::a, rr_class_none, 60, a_rdata(1))})), rcode::formerr);
  EXPECT_EQ(code(update({}, {rr("x.example.com", rr_type::a, 3, 0)})), rcode::formerr);
}

TEST(DnsUpdate, AppliesTheUpdatesRfc2136Section3_4_2) {
  // An add to a new name and to an existing set.
  auto result = apply_update(
      update({}, {rr("new.example.com", rr_type::a, rr_class::in, 30, a_rdata(7)), rr("www.example.com", rr_type::a, rr_class::in, 60, a_rdata(2))}), origin,
      zone_sets(), origin);
  ASSERT_EQ(result.rcode, rcode::noerror);
  ASSERT_EQ(result.changes.size(), 2u);
  for (const auto& change : result.changes) {
    ASSERT_TRUE(change.set);
    if (change.owner == dns_name("www.example.com")) {
      EXPECT_EQ(change.set->rdatas.size(), 2u);
    }
    if (change.owner == dns_name("new.example.com")) {
      EXPECT_EQ(change.set->ttl, 30u);
    }
  }
  // A record deleted, the set with it when it was the last.
  result = apply_update(update({}, {rr("www.example.com", rr_type::a, rr_class_none, 0, a_rdata(1))}), origin, zone_sets(), origin);
  ASSERT_EQ(result.changes.size(), 1u);
  EXPECT_FALSE(result.changes.front().set);
  // A whole set, and a whole name.
  result = apply_update(update({}, {rr("www.example.com", rr_type::a, rr_class_any, 0)}), origin, zone_sets(), origin);
  EXPECT_EQ(result.changes.size(), 1u);
  result = apply_update(update({}, {rr("alias.example.com", rr_type::any, rr_class_any, 0)}), origin, zone_sets(), origin);
  ASSERT_EQ(result.changes.size(), 1u);
  EXPECT_EQ(result.changes.front().type, rr_type::cname);
  // Data beside a CNAME, and a CNAME beside data: ignored.
  result = apply_update(update({}, {rr("alias.example.com", rr_type::a, rr_class::in, 60, a_rdata(3)),
                                    rr("www.example.com", rr_type::cname, rr_class::in, 60, name_rdata("x.example.com"))}),
                        origin, zone_sets(), origin);
  EXPECT_TRUE(result.changes.empty());
  // The apex SOA and NS are the zone's settings': adds and deletes of them change nothing.
  result = apply_update(update({}, {rr("example.com", rr_type::ns, rr_class::in, 60, name_rdata("ns9.example.org")),
                                    rr("example.com", rr_type::ns, rr_class_any, 0), rr("example.com", rr_type::any, rr_class_any, 0)}),
                        origin, zone_sets(), origin);
  EXPECT_TRUE(result.changes.empty());
  // A prerequisite that fails applies nothing.
  result = apply_update(update({rr("nothing.example.com", rr_type::any, rr_class_any, 0)}, {rr("new.example.com", rr_type::a, rr_class::in, 30, a_rdata(7))}),
                        origin, zone_sets(), origin);
  EXPECT_EQ(result.rcode, rcode::nxdomain);
  EXPECT_TRUE(result.changes.empty());
}

}  // namespace
