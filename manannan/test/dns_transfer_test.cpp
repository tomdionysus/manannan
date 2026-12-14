//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Zone transfers out, as messages. Clauses proved:
// - RFC 5936 2.2: an AXFR's records are the zone's SOA, every other record
//   of the zone once, and the SOA again.
// - RFC 1995 4: an IXFR's records are the current SOA, then for each step
//   the old SOA, the records it removed, the new SOA and the records it
//   added, then the current SOA.
// - RFC 5936 2.2: the records go out in order over as many messages as they
//   need, each within its size, each with the query's ID, QR and AA set, the
//   question in the first.
// - RFC 8945 5.3.1: with a key, every message is signed: the first over the
//   request's MAC and the full TSIG variables, each later one over the MAC
//   before it, the message and the timers alone; checked against HMACs
//   computed here from octets laid out by hand.
// - RFC 6891 7: every message answering a request with an OPT record carries
//   one, before the TSIG.
// - A record that fits in no message alone leaves no answer to send (the
//   caller answers SERVFAIL), not a transfer missing it.

#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <set>
#include <string>
#include <vector>

#include "fixtures/crypto.h"
#include "fixtures/dns_bytes.h"
#include "fixtures/dns_zone.h"
#include "manannan/dns/message.h"
#include "manannan/dns/transfer.h"
#include "manannan/dns/tsig.h"
#include "manannan/dns/zone.h"

namespace {
using namespace manannan::dns;
using manannan::test::a_rdata;
using manannan::test::dns_name;
using manannan::test::DnsBytes;
using manannan::test::name_rdata;
using manannan::test::soa_rdata;

Record soa_record(std::uint32_t serial) {
  auto rdata = soa_rdata("ns1.example.com", "hostmaster.example.com", 300);
  // SERIAL follows MNAME and RNAME.
  const std::size_t at = rdata.size() - 20;
  rdata[at] = static_cast<std::uint8_t>(serial >> 24);
  rdata[at + 1] = static_cast<std::uint8_t>(serial >> 16);
  rdata[at + 2] = static_cast<std::uint8_t>(serial >> 8);
  rdata[at + 3] = static_cast<std::uint8_t>(serial);
  return {dns_name("example.com"), rr_type::soa, rr_class::in, 3600, rdata};
}

Record a_record(const std::string& owner, std::uint8_t last) { return {dns_name(owner), rr_type::a, rr_class::in, 60, a_rdata(last)}; }

std::vector<Record> zone_records(std::size_t hosts) {
  std::vector<Record> records{soa_record(7), {dns_name("example.com"), rr_type::ns, rr_class::in, 3600, name_rdata("ns1.example.com")}};
  for (std::size_t i = 0; i < hosts; ++i) records.push_back(a_record("h" + std::to_string(i) + ".example.com", static_cast<std::uint8_t>(i)));
  return records;
}

Message axfr_query() {
  Message query;
  query.header.id = 0x5151;
  query.questions.push_back({dns_name("example.com"), rr_type_axfr, rr_class::in});
  return query;
}

// The records of each message's answer section, in order.
std::vector<Record> answers_of(const std::vector<std::vector<std::uint8_t>>& messages) {
  std::vector<Record> all;
  for (const auto& octets : messages) {
    Message m;
    EXPECT_EQ(parse_message(octets, m), ParseError::none);
    all.insert(all.end(), m.answers.begin(), m.answers.end());
  }
  return all;
}

TEST(DnsTransfer, AxfrIsTheSoaEveryRecordOnceAndTheSoaRfc5936Section2_2) {
  const auto records = zone_records(3);
  const Zone zone(dns_name("example.com"), records, nullptr);
  const auto out = axfr_records(zone);
  ASSERT_EQ(out.size(), records.size() + 1);
  EXPECT_EQ(out.front(), records.front());
  EXPECT_EQ(out.back(), records.front());
  std::multiset<std::vector<std::uint8_t>> middle;
  std::multiset<std::vector<std::uint8_t>> expected;
  for (std::size_t i = 1; i + 1 < out.size(); ++i) {
    EXPECT_NE(out[i].type, rr_type::soa);
    middle.insert(out[i].rdata);
  }
  for (std::size_t i = 1; i < records.size(); ++i) expected.insert(records[i].rdata);
  EXPECT_EQ(middle, expected);
}

TEST(DnsTransfer, IxfrIsEachStepBetweenTheCurrentSoaRfc1995Section4) {
  const IxfrStep first{soa_record(5), {a_record("a.example.com", 1)}, soa_record(6), {a_record("a.example.com", 2)}};
  const IxfrStep second{soa_record(6), {}, soa_record(7), {a_record("b.example.com", 3)}};
  const auto out = ixfr_records(soa_record(7), {first, second});
  const std::vector<Record> expected{soa_record(7), soa_record(5), a_record("a.example.com", 1), soa_record(6), a_record("a.example.com", 2),
                                     soa_record(6), soa_record(7), a_record("b.example.com", 3), soa_record(7)};
  EXPECT_EQ(out, expected);
}

TEST(DnsTransfer, RecordsGoOutInOrderOverMessagesWithinTheirSize) {
  const auto records = zone_records(200);
  const auto messages = transfer_messages(axfr_query(), records, 512, nullptr, nullptr);
  ASSERT_GT(messages.size(), 1u);
  for (std::size_t i = 0; i < messages.size(); ++i) {
    EXPECT_LE(messages[i].size(), 512u);
    Message m;
    ASSERT_EQ(parse_message(messages[i], m), ParseError::none);
    EXPECT_EQ(m.header.id, 0x5151);
    EXPECT_TRUE(m.header.qr);
    EXPECT_TRUE(m.header.aa);
    EXPECT_EQ(m.header.rcode, 0);
    EXPECT_EQ(m.questions.size(), i == 0 ? 1u : 0u);
  }
  EXPECT_EQ(answers_of(messages), records);
}

std::vector<std::uint8_t> hmac(const std::vector<std::uint8_t>& secret, const std::vector<std::uint8_t>& data) {
  std::vector<std::uint8_t> out(32);
  unsigned int length = 0;
  HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()), data.data(), data.size(), out.data(), &length);
  return out;
}

// A signed message split into the message before its TSIG (ARCOUNT less
// one) and the TSIG's MAC.
std::pair<std::vector<std::uint8_t>, std::vector<std::uint8_t>> split(const std::vector<std::uint8_t>& signed_message) {
  Message m;
  EXPECT_EQ(parse_message(signed_message, m), ParseError::none);
  const auto& tsig = m.additionals.back();
  EXPECT_EQ(tsig.type, rr_type_tsig);
  const std::size_t at = hmac_sha256().wire().size() + 8;
  const std::size_t size = std::size_t{tsig.rdata[at]} << 8 | tsig.rdata[at + 1];
  std::vector<std::uint8_t> mac(tsig.rdata.begin() + static_cast<std::ptrdiff_t>(at + 2), tsig.rdata.begin() + static_cast<std::ptrdiff_t>(at + 2 + size));
  // The TSIG RR: owner, type, class, TTL, RDLENGTH, RDATA.
  const std::size_t rr = tsig.name.wire().size() + 10 + tsig.rdata.size();
  std::vector<std::uint8_t> before(signed_message.begin(), signed_message.end() - static_cast<std::ptrdiff_t>(rr));
  const std::uint16_t count = static_cast<std::uint16_t>((before[10] << 8 | before[11]) - 1);
  before[10] = static_cast<std::uint8_t>(count >> 8);
  before[11] = static_cast<std::uint8_t>(count);
  return {before, mac};
}

// Each message's MAC: the first over the request's MAC and the full TSIG
// variables, each later one over the MAC before it and the timers alone.
void expect_signed_chain(const std::vector<std::vector<std::uint8_t>>& messages, const TsigKey& key, const std::vector<std::uint8_t>& request_mac) {
  std::vector<std::uint8_t> prior = request_mac;
  for (std::size_t i = 0; i < messages.size(); ++i) {
    EXPECT_LE(messages[i].size(), 512u);
    const auto [before, mac] = split(messages[i]);
    std::vector<std::uint8_t> data{static_cast<std::uint8_t>(prior.size() >> 8), static_cast<std::uint8_t>(prior.size())};
    data.insert(data.end(), prior.begin(), prior.end());
    data.insert(data.end(), before.begin(), before.end());
    DnsBytes v;
    if (i == 0)
      v.name("xfr.example.com").u16(255).u32(0).name("hmac-sha256").u16(0).u32(1700000000).u16(300).u16(0).u16(0);
    else
      v.u16(0).u32(1700000000).u16(300);  // the timers alone: time signed (48 bits), fudge
    data.insert(data.end(), v.bytes().begin(), v.bytes().end());
    EXPECT_EQ(mac, hmac(key.secret, data)) << "message " << i;
    prior = mac;
  }
}

TEST(DnsTransfer, EveryMessageIsSignedTheLaterOverTheMacBeforeRfc8945Section5_3_1) {
  manannan::test::Sha256Ports ports;
  const TsigKey key{dns_name("xfr.example.com"), std::vector<std::uint8_t>(32, 0x3c)};
  const std::vector<std::uint8_t> request_mac(32, 0x11);
  const TransferSigning signing{key, ports.hmac_sha256, request_mac, 1700000000, 300};
  const auto messages = transfer_messages(axfr_query(), zone_records(200), 512, nullptr, &signing);
  ASSERT_GT(messages.size(), 2u);
  expect_signed_chain(messages, key, request_mac);
  EXPECT_EQ(answers_of(messages), zone_records(200));
}

// RFC 6891 7: every message of the answer to a request with an OPT record
// carries one, before the TSIG, within the message's size.
TEST(DnsTransfer, EveryMessageCarriesTheOptRecordBeforeItsTsigRfc6891Section7) {
  manannan::test::Sha256Ports ports;
  const TsigKey key{dns_name("xfr.example.com"), std::vector<std::uint8_t>(32, 0x3c)};
  const std::vector<std::uint8_t> request_mac(32, 0x11);
  const TransferSigning signing{key, ports.hmac_sha256, request_mac, 1700000000, 300};
  const Edns edns{.udp_payload_size = 1232, .options = {EdnsOption{expire_option, {0x00, 0x12, 0x75, 0x00}}}};
  const auto messages = transfer_messages(axfr_query(), zone_records(200), 512, &edns, &signing);
  ASSERT_GT(messages.size(), 2u);
  for (std::size_t i = 0; i < messages.size(); ++i) {
    Message m;
    ASSERT_EQ(parse_message(messages[i], m), ParseError::none);
    ASSERT_TRUE(m.edns) << "message " << i;
    EXPECT_EQ(*m.edns, edns);
    ASSERT_EQ(m.additionals.size(), 1u);
    EXPECT_EQ(m.additionals.back().type, rr_type_tsig);
  }
  expect_signed_chain(messages, key, request_mac);
  EXPECT_EQ(answers_of(messages), zone_records(200));
  // Unsigned, each message too.
  for (const auto& octets : transfer_messages(axfr_query(), zone_records(200), 512, &edns, nullptr)) {
    EXPECT_LE(octets.size(), 512u);
    Message m;
    ASSERT_EQ(parse_message(octets, m), ParseError::none);
    EXPECT_TRUE(m.edns);
  }
}

TEST(DnsTransfer, ARecordThatFitsNoMessageAloneIsNoAnswer) {
  std::vector<Record> records = zone_records(1);
  records.push_back({dns_name("big.example.com"), rr_type::txt, rr_class::in, 60, std::vector<std::uint8_t>(600, 3)});
  EXPECT_TRUE(transfer_messages(axfr_query(), records, 512, nullptr, nullptr).empty());
}

}  // namespace
