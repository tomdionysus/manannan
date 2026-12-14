//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Zone files, read and written. Clauses proved:
// - RFC 1035 5.1: entries, the blank owner, @, relative names under the
//   origin, parentheses across lines, comments, quoted strings, \X and \DDD.
// - RFC 1035 5.1: $ORIGIN; $INCLUDE through a reader, refused without one.
// - RFC 2308 4: $TTL as the default TTL.
// - RFC 2181 8: TTLs up to 2^31 - 1.
// - RFC 1035 3.3 and 3.4, RFC 3596 2.4, RFC 2782, RFC 8659 4.1: the
//   presentation forms of A, AAAA, NS, CNAME, PTR, MX, SOA, TXT, SRV, CAA.
// - RFC 3597 5: TYPEnnn and the generic \# form, for any type.
// - The IANA RR type registry: every mnemonic it names, both ways, in any case.

#include <gtest/gtest.h>

#include <cctype>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "fixtures/dns_zone.h"
#include "manannan/dns/zone_file.h"

namespace {
using manannan::dns::IncludeReader;
using manannan::dns::parse_zone_file;
using manannan::dns::Record;
using manannan::dns::to_zone_text;
using manannan::dns::type_from_text;
using manannan::dns::type_mnemonics;
using manannan::dns::type_to_text;
using manannan::dns::ZoneFileLimits;
using manannan::test::a_rdata;
using manannan::test::aaaa_rdata;
using manannan::test::dns_name;
using manannan::test::mx_rdata;
using manannan::test::name_rdata;
using manannan::test::record;
using manannan::test::srv_rdata;
namespace rr_type = manannan::dns::rr_type;

std::vector<Record> parse(const std::string& text, const char* origin = "example.com") { return parse_zone_file(text, dns_name(origin)); }

void expect_refused(const std::string& text, const std::string& fragment, const ZoneFileLimits& limits = {}, const IncludeReader& include = {}) {
  try {
    (void)parse_zone_file(text, dns_name("example.com"), limits, include);
    ADD_FAILURE() << "read a zone file that should be refused: " << fragment;
  } catch (const std::invalid_argument& e) {
    EXPECT_NE(std::string(e.what()).find(fragment), std::string::npos) << e.what();
  }
}

const char* const sample = R"($TTL 1h
$ORIGIN example.com.
@   IN  SOA ns1 admin.example.com. (
            2026112401 ; serial
            2h         ; refresh
            15m        ; retry
            2w         ; expire
            300 )      ; minimum
    IN  NS  ns1
        NS  ns2.example.com.
    300 MX  10 mail
ns1     A     192.0.2.1
        AAAA  2001:db8::1
www 60 IN A 192.0.2.10
    IN 60 A 192.0.2.11
txt     TXT   "hello world" plain "with \"quotes\" and \\" "\000\255"
_sip._udp SRV 0 5 5060 sip
alias   CNAME www
1.2     PTR   www.example.com.
@       CAA   0 issue "ca.example.net"
$ORIGIN sub.example.com.
host    A     192.0.2.20
)";

TEST(DnsZoneFile, ReadsEntriesRfc1035Section5_1) {
  const std::vector<Record> records = parse(sample);
  std::vector<std::uint8_t> soa = name_rdata("ns1.example.com");
  const std::vector<std::uint8_t> admin = name_rdata("admin.example.com");
  soa.insert(soa.end(), admin.begin(), admin.end());
  for (const std::uint32_t value : {2026112401u, 7200u, 900u, 1209600u, 300u}) manannan::test::put32(soa, value);
  const std::vector<std::uint8_t> txt = [] {
    std::vector<std::uint8_t> out;
    for (const std::string& s : {std::string("hello world"), std::string("plain"), std::string("with \"quotes\" and \\"), std::string("\0\xff", 2)}) {
      out.push_back(static_cast<std::uint8_t>(s.size()));
      out.insert(out.end(), s.begin(), s.end());
    }
    return out;
  }();
  const std::vector<Record> expected{
      record("example.com", rr_type::soa, 3600, soa),
      record("example.com", rr_type::ns, 3600, name_rdata("ns1.example.com")),
      record("example.com", rr_type::ns, 3600, name_rdata("ns2.example.com")),
      record("example.com", rr_type::mx, 300, mx_rdata(10, "mail.example.com")),
      record("ns1.example.com", rr_type::a, 3600, a_rdata(1)),
      record("ns1.example.com", rr_type::aaaa, 3600, aaaa_rdata(1)),
      record("www.example.com", rr_type::a, 60, a_rdata(10)),
      record("www.example.com", rr_type::a, 60, a_rdata(11)),
      record("txt.example.com", rr_type::txt, 3600, txt),
      record("_sip._udp.example.com", rr_type::srv, 3600, srv_rdata(0, 5, 5060, "sip.example.com")),
      record("alias.example.com", rr_type::cname, 3600, name_rdata("www.example.com")),
      record("1.2.example.com", rr_type::ptr, 3600, name_rdata("www.example.com")),
      record("example.com", rr_type::caa, 3600, {0, 5, 'i', 's', 's', 'u', 'e', 'c', 'a', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'n', 'e', 't'}),
      record("host.sub.example.com", rr_type::a, 3600, a_rdata(20)),
  };
  ASSERT_EQ(records.size(), expected.size());
  for (std::size_t i = 0; i < records.size(); ++i) EXPECT_EQ(records[i], expected[i]) << i << ": " << to_zone_text(records[i]);
}

TEST(DnsZoneFile, TtlsRfc2308Section4) {
  // Without $TTL, a record takes the last TTL stated.
  std::vector<Record> records = parse("a 100 A 192.0.2.1\nb A 192.0.2.2\n");
  EXPECT_EQ(records[1].ttl, 100u);
  // $TTL wins over the last TTL stated.
  records = parse("a 100 A 192.0.2.1\n$TTL 50\nb A 192.0.2.2\n");
  EXPECT_EQ(records[1].ttl, 50u);
  records = parse("a 1w2d3h4m5s A 192.0.2.1\nb 1H30 A 192.0.2.1\nc 2147483647 A 192.0.2.1\n");
  EXPECT_EQ(records[0].ttl, 604800u + 2 * 86400u + 3 * 3600u + 4 * 60u + 5u);
  EXPECT_EQ(records[1].ttl, 3630u);
  EXPECT_EQ(records[2].ttl, 2147483647u);
  expect_refused("a A 192.0.2.1\n", "line 1: no TTL");
  expect_refused("a 2147483648 A 192.0.2.1\n", "TTL out of range");
  expect_refused("a 9999999999999 A 192.0.2.1\n", "TTL out of range");
  expect_refused("a 3000000w A 192.0.2.1\n", "TTL out of range");
  expect_refused("a 2147483647s1 A 192.0.2.1\n", "TTL out of range");
  expect_refused("a 5x A 192.0.2.1\n", "bad TTL");
  expect_refused("$TTL h\n", "bad TTL");
  expect_refused("a 1hh A 192.0.2.1\n", "bad TTL");
  expect_refused("$TTL \"5\"\n", "bad TTL");
}

TEST(DnsZoneFile, NamesRfc1035Section5_1) {
  std::vector<Record> records = parse("$TTL 1\n@ A 192.0.2.1\nWWW A 192.0.2.1\nabs.example.net. A 192.0.2.1\ndot\\. A 192.0.2.1\nback\\\\. A 192.0.2.1\n");
  EXPECT_EQ(records[0].name, dns_name("example.com"));
  EXPECT_EQ(records[1].name.to_text(), "WWW.example.com.");
  EXPECT_EQ(records[2].name, dns_name("abs.example.net"));
  EXPECT_EQ(records[3].name.to_text(), "dot\\..example.com.");  // an escaped dot is part of the label
  EXPECT_EQ(records[4].name.to_text(), "back\\\\.");            // an escaped backslash, then the final dot
  records = parse("$TTL 1\nwww A 192.0.2.1\n", ".");
  EXPECT_EQ(records[0].name, dns_name("www"));
  records = parse("$TTL 1\n$ORIGIN sub\nwww A 192.0.2.1\n");  // a relative $ORIGIN
  EXPECT_EQ(records[0].name, dns_name("www.sub.example.com"));
  expect_refused("$TTL 1\n\"quoted\" A 192.0.2.1\n", "line 2: a name cannot be quoted");
  expect_refused("$TTL 1\n" + std::string(64, 'a') + " A 192.0.2.1\n", "bad name");
  expect_refused("$TTL 1\n  A 192.0.2.1\n", "no owner to carry over");
}

TEST(DnsZoneFile, DirectivesRfc1035Section5_1) {
  expect_refused("$INCLUDE other.zone\n", "$INCLUDE is not supported");
  expect_refused("$include other.zone\n", "$INCLUDE is not supported");
  expect_refused("$TTL 1 2\n", "$TTL takes one value");
  expect_refused("$ORIGIN\n", "$ORIGIN takes one value");
  expect_refused("$GENERATE 1-2\n", "unknown directive $GENERATE");
}

// RFC 1035 5.1: $INCLUDE reads another file, under the origin it names or
// the current one, leaving the including file's origin, owner and $TTL as
// they were. Only through a reader: without one it is refused.
TEST(DnsZoneFile, IncludeRfc1035Section5_1) {
  const std::map<std::string, std::string> files{{"hosts.zone", "www A 192.0.2.1\n"},
                                                 {"sub.zone", "$TTL 5\n@ A 192.0.2.2\n"},
                                                 {"loop.zone", "$INCLUDE loop.zone\n"},
                                                 {"bad.zone", "www A 192.0.2.1\nwww A nonsense\n"},
                                                 {"long.zone", "www A 192.0.2.1 ; " + std::string(40, 'x') + "\n"}};
  std::vector<std::string> asked;
  const IncludeReader read = [&](const std::string& path) -> std::optional<std::string> {
    asked.push_back(path);
    const auto found = files.find(path);
    if (found == files.end()) return std::nullopt;
    return found->second;
  };
  auto records = parse_zone_file("$TTL 60\n$INCLUDE hosts.zone\n$INCLUDE sub.zone sub ; a comment\nmail A 192.0.2.3\n", dns_name("example.com"), {}, read);
  ASSERT_EQ(records.size(), 3u);
  EXPECT_EQ(records[0].name, dns_name("www.example.com"));
  EXPECT_EQ(records[0].ttl, 60u);
  EXPECT_EQ(records[1].name, dns_name("sub.example.com"));
  EXPECT_EQ(records[1].ttl, 5u);
  EXPECT_EQ(records[2].name, dns_name("mail.example.com"));  // the origin and $TTL as they were
  EXPECT_EQ(records[2].ttl, 60u);
  EXPECT_EQ(asked, (std::vector<std::string>{"hosts.zone", "sub.zone"}));
  records = parse_zone_file("$TTL 60\n$INCLUDE \"hosts.zone\"\n", dns_name("example.com"), {}, read);
  ASSERT_EQ(records.size(), 1u);
  expect_refused("$INCLUDE missing.zone\n", "line 1: $INCLUDE missing.zone cannot be read", {}, read);
  expect_refused("$INCLUDE loop.zone\n", "$INCLUDE nested more than 16 deep", {}, read);
  expect_refused("$TTL 1\n$INCLUDE bad.zone\n", "bad.zone line 2", {}, read);
  expect_refused("$INCLUDE\n", "$INCLUDE takes a file and an optional origin", {}, read);
  expect_refused("$INCLUDE a.zone b c\n", "$INCLUDE takes a file and an optional origin", {}, read);
  // The bounds hold over every file read, together.
  expect_refused("$TTL 1\n$INCLUDE long.zone\n", "longer than 50 octets", {.max_octets = 50}, read);
  expect_refused("$TTL 1\nmail A 192.0.2.3\n$INCLUDE hosts.zone\n", "more than 1 records", {.max_records = 1}, read);
  expect_refused("$INCLUDE hosts.zone\n", "$INCLUDE nested more than 0 deep", {.max_include_depth = 0}, read);
}

TEST(DnsZoneFile, LexicalFaults) {
  expect_refused("$TTL 1\na A (192.0.2.1\n", "line 3: unclosed parenthesis");
  expect_refused("$TTL 1\na A ((192.0.2.1))\n", "line 2: nested parenthesis");
  expect_refused("$TTL 1\na A 192.0.2.1)\n", "unmatched parenthesis");
  expect_refused("$TTL 1\na TXT \"open\n", "unclosed quote");
  expect_refused("$TTL 1\na TXT \"open", "unclosed quote");
  expect_refused("$TTL 1\na TXT end\\\n", "a backslash ends the line");
  expect_refused("$TTL 1\na TXT end\\", "a backslash ends the line");
  // Comments and blank lines are nothing; escaped specials are characters.
  const std::vector<Record> records = parse("; comment\n\n   ; indented comment\n$TTL 1\na TXT semi\\;colon paren\\( \"quote\\\"\"\n");
  ASSERT_EQ(records.size(), 1u);
  EXPECT_EQ(records[0].rdata, (std::vector<std::uint8_t>{10,  's', 'e', 'm', 'i', ';', 'c', 'o', 'l', 'o', 'n', 6,  'p',
                                                         'a', 'r', 'e', 'n', '(', 6,   'q', 'u', 'o', 't', 'e', '"'}));
}

TEST(DnsZoneFile, ClassAndType) {
  std::vector<Record> records = parse("$TTL 1\na in a 192.0.2.1\nb CLASS1 TYPE1 192.0.2.1\nc 5 in A 192.0.2.1\n");
  EXPECT_EQ(records.size(), 3u);
  EXPECT_EQ(records[1].type, rr_type::a);
  EXPECT_EQ(records[2].ttl, 5u);
  expect_refused("$TTL 1\na CH A 192.0.2.1\n", "unknown type or class CH");
  expect_refused("$TTL 1\na IN IN A 192.0.2.1\n", "unknown type or class IN");
  expect_refused("$TTL 1\na 5 5 A 192.0.2.1\n", "unknown type or class 5");
  expect_refused("$TTL 1\na 5 IN\n", "no type");
  expect_refused("$TTL 1\na \"A\" 192.0.2.1\n", "unknown type or class A");
  // A type named but not read in presentation form is read in the generic form alone, by either name.
  expect_refused("$TTL 1\na HINFO \"x\" \"y\"\n", "HINFO is read only in the generic form");
  expect_refused("$TTL 1\na TYPE13 \"x\" \"y\"\n", "HINFO is read only in the generic form");
}

// Every RR type mnemonic IANA registers (and Knot reads), with its number:
// the meta and query types, the obsolete and the experimental among them.
const std::vector<std::pair<std::uint16_t, std::string>> registered_types{
    {1, "A"},       {2, "NS"},     {3, "MD"},      {4, "MF"},      {5, "CNAME"},     {6, "SOA"},         {7, "MB"},         {8, "MG"},        {9, "MR"},
    {10, "NULL"},   {11, "WKS"},   {12, "PTR"},    {13, "HINFO"},  {14, "MINFO"},    {15, "MX"},         {16, "TXT"},       {17, "RP"},       {18, "AFSDB"},
    {19, "X25"},    {20, "ISDN"},  {21, "RT"},     {22, "NSAP"},   {23, "NSAP-PTR"}, {24, "SIG"},        {25, "KEY"},       {26, "PX"},       {27, "GPOS"},
    {28, "AAAA"},   {29, "LOC"},   {30, "NXT"},    {31, "EID"},    {32, "NIMLOC"},   {33, "SRV"},        {34, "ATMA"},      {35, "NAPTR"},    {36, "KX"},
    {37, "CERT"},   {38, "A6"},    {39, "DNAME"},  {40, "SINK"},   {41, "OPT"},      {42, "APL"},        {43, "DS"},        {44, "SSHFP"},    {45, "IPSECKEY"},
    {46, "RRSIG"},  {47, "NSEC"},  {48, "DNSKEY"}, {49, "DHCID"},  {50, "NSEC3"},    {51, "NSEC3PARAM"}, {52, "TLSA"},      {53, "SMIMEA"},   {55, "HIP"},
    {56, "NINFO"},  {57, "RKEY"},  {58, "TALINK"}, {59, "CDS"},    {60, "CDNSKEY"},  {61, "OPENPGPKEY"}, {62, "CSYNC"},     {63, "ZONEMD"},   {64, "SVCB"},
    {65, "HTTPS"},  {66, "DSYNC"}, {99, "SPF"},    {100, "UINFO"}, {101, "UID"},     {102, "GID"},       {103, "UNSPEC"},   {104, "NID"},     {105, "L32"},
    {106, "L64"},   {107, "LP"},   {108, "EUI48"}, {109, "EUI64"}, {249, "TKEY"},    {250, "TSIG"},      {251, "IXFR"},     {252, "AXFR"},    {253, "MAILB"},
    {254, "MAILA"}, {255, "ANY"},  {256, "URI"},   {257, "CAA"},   {258, "AVC"},     {259, "DOA"},       {260, "AMTRELAY"}, {261, "RESINFO"}, {262, "WALLET"},
    {32768, "TA"},  {32769, "DLV"}};

std::string lowered(std::string text) {
  for (char& c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return text;
}

TEST(DnsZoneFile, EveryRegisteredMnemonicNamesItsTypeBothWays) {
  for (const auto& [number, name] : registered_types) {
    EXPECT_EQ(type_to_text(number), name) << number;
    EXPECT_EQ(type_from_text(name), number) << name;
    EXPECT_EQ(type_from_text(lowered(name)), number) << name;
    // The generic form names the same type, and is written back as the mnemonic.
    EXPECT_EQ(type_from_text("TYPE" + std::to_string(number)), number) << name;
  }
  // The table is the one source: exactly these, each number and each name once,
  // and every entry read back from its own text.
  const auto table = type_mnemonics();
  ASSERT_EQ(table.size(), registered_types.size());
  std::set<std::uint16_t> numbers;
  std::set<std::string> names;
  for (const auto& [number, name] : table) {
    EXPECT_TRUE(numbers.insert(number).second) << number;
    EXPECT_TRUE(names.insert(std::string(name)).second) << name;
    EXPECT_EQ(type_from_text(type_to_text(number)), number) << name;
    EXPECT_EQ(type_to_text(*type_from_text(name)), name) << name;
  }
  // A number with no mnemonic stays TYPEnnn both ways, and an unregistered word names nothing.
  for (const std::uint16_t unregistered : {std::uint16_t{0}, std::uint16_t{54}, std::uint16_t{110}, std::uint16_t{248}, std::uint16_t{300},
                                           std::uint16_t{32770}, std::uint16_t{65280}, std::uint16_t{65535}}) {
    EXPECT_EQ(type_to_text(unregistered), "TYPE" + std::to_string(unregistered));
    EXPECT_EQ(type_from_text("TYPE" + std::to_string(unregistered)), unregistered);
  }
  for (const char* bad : {"NSAP_PTR", "NSAPPTR", "A 6", "HTTPS2", "TYPE65280X"}) EXPECT_FALSE(type_from_text(bad)) << bad;
}

// A type newly named keeps the RDATA rules its number had: read in the
// generic form alone, written in it, under its mnemonic, and read back.
TEST(DnsZoneFile, ANewlyNamedTypeIsReadAndWrittenInTheGenericForm) {
  const std::vector<Record> records = parse("$TTL 1\na SVCB \\# 1 00\nb https \\# 1 00\nc RRSIG \\# 1 00\nd TYPE52 \\# 1 00\ne tsig \\# 1 00\n");
  ASSERT_EQ(records.size(), 5u);
  EXPECT_EQ(records[0].type, 64);
  EXPECT_EQ(records[1].type, 65);
  EXPECT_EQ(records[2].type, rr_type::rrsig);
  EXPECT_EQ(records[3].type, 52);
  EXPECT_EQ(records[4].type, 250);
  EXPECT_EQ(to_zone_text(record("x.example.com", 64, 1, {0x00})), "x.example.com. 1 IN SVCB \\# 1 00");
  EXPECT_EQ(to_zone_text(record("x.example.com", 65, 1, {0x00})), "x.example.com. 1 IN HTTPS \\# 1 00");
  EXPECT_EQ(to_zone_text(record("x.example.com", rr_type::rrsig, 1, {0x00})), "x.example.com. 1 IN RRSIG \\# 1 00");
  EXPECT_EQ(to_zone_text(record("x.example.com", 52, 1, {0xab})), "x.example.com. 1 IN TLSA \\# 1 ab");
  for (const Record& written : records) {
    const std::vector<Record> back = parse(to_zone_text(written) + "\n");
    ASSERT_EQ(back.size(), 1u);
    EXPECT_EQ(back[0].type, written.type);
    EXPECT_EQ(back[0].rdata, written.rdata);
  }
  // Not widened: the presentation form of a newly named type is refused.
  expect_refused("$TTL 1\na SVCB 1 . alpn=h2\n", "SVCB is read only in the generic form");
  expect_refused("$TTL 1\na TLSA 3 1 1 abcd\n", "TLSA is read only in the generic form");
}

TEST(DnsZoneFile, TypeNamesRfc3597Section5) {
  EXPECT_EQ(type_from_text("mx"), rr_type::mx);
  EXPECT_EQ(type_from_text("Caa"), rr_type::caa);
  EXPECT_EQ(type_from_text("TYPE65535"), 65535);
  EXPECT_EQ(type_from_text("type0"), 0);
  for (const char* bad : {"TYPE", "TYPE65536", "TYPE123456", "TYPE1x", "TYPX1", "BOGUS", ""}) EXPECT_FALSE(type_from_text(bad)) << bad;
  EXPECT_EQ(type_to_text(rr_type::srv), "SRV");
  EXPECT_EQ(type_to_text(65280), "TYPE65280");
}

TEST(DnsZoneFile, GenericFormRfc3597Section5) {
  std::vector<Record> records = parse("$TTL 1\na TYPE65280 \\# 4 0102 0304\nb A \\# 4 C0000201\nc TYPE99 \\# 0\n");
  EXPECT_EQ(records[0].rdata, (std::vector<std::uint8_t>{1, 2, 3, 4}));
  EXPECT_EQ(records[1].rdata, a_rdata(1));
  EXPECT_TRUE(records[2].rdata.empty());
  expect_refused("$TTL 1\na TYPE99 \\#\n", "\\# needs a length");
  expect_refused("$TTL 1\na TYPE99 \\# 2 012\n", "bad hex: 012");
  expect_refused("$TTL 1\na TYPE99 \\# 1 zz\n", "bad hex: zz");
  expect_refused("$TTL 1\na TYPE99 \\# 1 \"01\"\n", "bad hex");
  expect_refused("$TTL 1\na TYPE99 \\# 1 0102 03\n", "length does not match");
  expect_refused("$TTL 1\na TYPE99 \\# 3 0102\n", "length does not match");
  expect_refused("$TTL 1\na TYPE99 \\# 65536 00\n", "length out of range");
  expect_refused("$TTL 1\na A \\# 3 010203\n", "RDATA malformed for A");
}

TEST(DnsZoneFile, RdataFaults) {
  expect_refused("$TTL 1\na A 192.0.2\n", "bad address: 192.0.2");
  expect_refused("$TTL 1\na A \"192.0.2.1\"\n", "bad address");
  expect_refused("$TTL 1\na AAAA 192.0.2.1\n", "bad address");
  expect_refused("$TTL 1\na A 192.0.2.1 192.0.2.2\n", "A takes 1 fields");
  expect_refused("$TTL 1\na NS\n", "NS takes 1 fields");
  expect_refused("$TTL 1\na MX mail\n", "MX takes 2 fields");
  expect_refused("$TTL 1\na MX 65536 mail\n", "preference out of range");
  expect_refused("$TTL 1\na MX ten mail\n", "bad preference: ten");
  expect_refused("$TTL 1\na SRV 0 0 99999 sip\n", "SRV field out of range");
  expect_refused("$TTL 1\na SOA ns admin 1 2 3 4\n", "SOA takes 7 fields");
  expect_refused("$TTL 1\na SOA ns admin 99999999999 2 3 4 5\n", "bad serial");
  expect_refused("$TTL 1\na SOA ns admin 1 2 3 4 5x\n", "bad SOA timer");
  expect_refused("$TTL 1\na TXT\n", "TXT needs a string");
  expect_refused("$TTL 1\na TXT " + std::string(256, 'x') + "\n", "longer than 255 octets");
  expect_refused("$TTL 1\na TXT \\25\n", "\\DDD needs three digits");
  expect_refused("$TTL 1\na TXT \\2a5\n", "\\DDD needs three digits");
  expect_refused("$TTL 1\na TXT \\256\n", "\\DDD above 255");
  expect_refused("$TTL 1\na CAA 0 issue\n", "CAA takes 3 fields");
  expect_refused("$TTL 1\na CAA 256 issue x\n", "CAA flags out of range");
  expect_refused("$TTL 1\na CAA 0 is-sue x\n", "bad CAA tag");
  expect_refused("$TTL 1\na CAA 0 \"issue\" x\n", "bad CAA tag");
  std::string many = "$TTL 1\na TXT";
  for (int i = 0; i < 300; ++i) many += " " + std::string(255, 'x');
  expect_refused(many + "\n", "RDATA longer than 65535 octets");
}

TEST(DnsZoneFile, Bounds) {
  expect_refused("$TTL 1\na A 192.0.2.1\nb A 192.0.2.1\n", "line 3: more than 1 records", ZoneFileLimits{.max_records = 1});
  expect_refused(std::string(101, ';'), "longer than 100 octets", ZoneFileLimits{.max_octets = 100});
  EXPECT_TRUE(parse("").empty());
  EXPECT_TRUE(parse("\n\n; nothing\n").empty());
}

TEST(DnsZoneFile, WritesPresentationForm) {
  EXPECT_EQ(to_zone_text(record("www.example.com", rr_type::a, 60, a_rdata(1))), "www.example.com. 60 IN A 192.0.2.1");
  EXPECT_EQ(to_zone_text(record("www.example.com", rr_type::aaaa, 60, aaaa_rdata(1))), "www.example.com. 60 IN AAAA 2001:db8::1");
  EXPECT_EQ(to_zone_text(record("example.com", rr_type::mx, 1, mx_rdata(10, "mail.example.com"))), "example.com. 1 IN MX 10 mail.example.com.");
  EXPECT_EQ(to_zone_text(record("s.example.com", rr_type::srv, 1, srv_rdata(1, 2, 3, "t.example.com"))), "s.example.com. 1 IN SRV 1 2 3 t.example.com.");
  EXPECT_EQ(to_zone_text(record("example.com", rr_type::soa, 1, manannan::test::soa_rdata("ns.example.com", "admin.example.com", 300))),
            "example.com. 1 IN SOA ns.example.com. admin.example.com. 1 7200 900 1209600 300");
  EXPECT_EQ(to_zone_text(record("t.example.com", rr_type::txt, 1, {2, 'a', '"', 0})), "t.example.com. 1 IN TXT \"a\\\"\" \"\"");
  EXPECT_EQ(to_zone_text(record("t.example.com", rr_type::txt, 1, {3, '\\', 0x07, 0xff})), "t.example.com. 1 IN TXT \"\\\\\\007\\255\"");
  EXPECT_EQ(to_zone_text(record("c.example.com", rr_type::caa, 1, {128, 3, 't', 'a', 'g', 'v'})), "c.example.com. 1 IN CAA 128 tag \"v\"");
  // The generic form: unknown types, and RDATA malformed for its type.
  EXPECT_EQ(to_zone_text(record("x.example.com", 65280, 1, {0xab, 0x01})), "x.example.com. 1 IN TYPE65280 \\# 2 ab01");
  EXPECT_EQ(to_zone_text(record("x.example.com", rr_type::a, 1, {1, 2, 3})), "x.example.com. 1 IN A \\# 3 010203");
  EXPECT_EQ(to_zone_text(record("x.example.com", rr_type::txt, 1, {})), "x.example.com. 1 IN TXT \\# 0");
  EXPECT_EQ(to_zone_text(record("x.example.com", rr_type::txt, 1, {5, 'a'})), "x.example.com. 1 IN TXT \\# 2 0561");
  for (const std::vector<std::uint8_t>& caa :
       {std::vector<std::uint8_t>{0}, std::vector<std::uint8_t>{0, 0}, std::vector<std::uint8_t>{0, 5, 'a'}, std::vector<std::uint8_t>{0, 1, '-'}}) {
    EXPECT_NE(to_zone_text(record("x.example.com", rr_type::caa, 1, caa)).find("\\# "), std::string::npos);
  }
}

TEST(DnsZoneFile, WrittenRecordsReadBack) {
  const std::vector<Record> records = parse(sample);
  std::string text;
  for (const Record& r : records) text += to_zone_text(r) + "\n";
  EXPECT_EQ(parse(text, "."), records);
  // Names that need escapes in presentation form.
  const std::vector<Record> odd{record("\\$x.\\@.\\(\\).\\;\\\".\\032\\\\.example", rr_type::txt, 1, {0}), record("a\\.b.example", 65280, 2, {})};
  text.clear();
  for (const Record& r : odd) text += to_zone_text(r) + "\n";
  EXPECT_EQ(parse(text, "."), odd);
}
}  // namespace
