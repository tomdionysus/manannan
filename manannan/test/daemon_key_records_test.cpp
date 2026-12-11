//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The records of the keys' space, read bounded (Decision 70). Each kind has a
// written definition (docs/running.md, "The key-signing key's records"); the
// tables below are drawn from it, not from the code: for each kind, the
// record as it is written, each field missing, each field of the wrong form,
// each bound passed by one, and each bound met exactly, which is accepted. A
// refusal says why and never throws. Then the integers, the records 0.5.4's
// own writer makes (every one read with no refusal: the upgrade gate), and the
// key's three states, absent, readable and unreadable, as the step, the
// admin API and the log see them.

#include <gtest/gtest.h>
#include <sodium.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "dagda/test/fixtures/cluster.h"
#include "manannan/admin/store_backend.h"
#include "manannan/daemon/key_records.h"
#include "manannan/daemon/threshold.h"
#include "manannan/dns/dnssec.h"
#include "manannan/frost/frost.h"

namespace {
using namespace manannan::daemon;

std::string hex_of(std::span<const std::uint8_t> octets) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string out;
  for (const auto o : octets) out += std::string{digits[o >> 4], digits[o & 0x0f]};
  return out;
}

const manannan::frost::Scalar one{1};
const std::string P = hex_of(manannan::frost::base_times(one));  // a point of the group
const std::string S = hex_of(one);                               // a canonical scalar
const std::string NP(64, '0');                                   // y = 0: of small order, no point of the group
const std::string NS(64, 'f');                                   // above the group's order: no canonical scalar
const std::string SEALED(2 * (32 + crypto_box_SEALBYTES), 'a');  // a share's sealed length
const std::string N1(32, 'a');
const std::string N2(32, 'b');
const std::string ID = "0123456789abcdef";  // a request's id: 8 random octets
const std::string ZSK = hex_of(manannan::dns::dnskey_rdata(256, 15, std::vector<std::uint8_t>(32, 7)));
const std::string RRSIG = std::string(2 * 83, '1');  // 18 fixed octets, a one-octet signer, a 64-octet signature

std::string names(std::size_t count, std::size_t length = 8) {
  std::string out;
  for (std::size_t i = 0; i < count; ++i) {
    std::string n = std::to_string(i);
    out += (i ? ", n" : "n") + std::string(length - 1 - n.size(), '0') + n;
  }
  return out;
}

// `record` padded with a YAML comment to `size` octets.
std::string padded(const std::string& record, std::size_t size) { return record + "\n#" + std::string(size - record.size() - 2, 'x'); }

struct Case {
  std::string name;
  std::string text;
  std::string why;  // "" : accepted
};

template <typename Read>
void check(const std::vector<Case>& cases, Read read) {
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    try {
      const auto got = read(c.text);
      if (c.why.empty()) {
        EXPECT_TRUE(got.value.has_value()) << "refused: " << got.why;
      } else {
        EXPECT_FALSE(got.value.has_value()) << "accepted";
        EXPECT_EQ(got.why, c.why);
      }
    } catch (const std::exception& e) {
      ADD_FAILURE() << "threw: " << e.what();
    }
  }
}

// What every kind refuses alike, before its fields.
std::vector<Case> any_kind(const std::string& good) {
  return {{"NotYaml", "{a: [", "not YAML"},
          {"NotAMap", "plain", "not a map"},
          {"AList", "[1, 2]", "not a map"},
          {"Empty", "", "not a map"},
          // Far under 1 MiB, far deeper than any record is written: refused, not followed down.
          {"NestedTooDeeply", "{a: " + std::string(3000, '[') + std::string(3000, ']') + "}", "nested too deeply"},
          {"OneOctetTooLarge", padded(good, (1u << 20) + 1), "too large"},
          {"ExactlyTheLargest", padded(good, 1u << 20), ""}};
}

std::vector<Case> with(std::vector<Case> a, const std::vector<Case>& b) {
  a.insert(a.end(), b.begin(), b.end());
  return a;
}

TEST(KeyRecords, Integers) {
  const std::vector<std::pair<std::string, std::optional<std::uint64_t>>> cases{
      {"0", 0},
      {"1", 1},
      {"18446744073709551615", 18446744073709551615ull},
      {"18446744073709551616", std::nullopt},
      {"99999999999999999999", std::nullopt},
      {"", std::nullopt},
      {"-1", std::nullopt},
      {"+1", std::nullopt},
      {" 1", std::nullopt},
      {"1 ", std::nullopt},
      {"01", std::nullopt},
      {"00", std::nullopt},
      {"1.0", std::nullopt},
      {"1e3", std::nullopt},
      {"0x1", std::nullopt},
      {"one", std::nullopt},
  };
  for (const auto& [text, value] : cases) EXPECT_EQ(read_u64(text), value) << "'" << text << "'";
}

const std::string ceremony = "{id: 2, epoch: 1, t: 1, members: [" + N1 + ", " + N2 + "], dealers: [" + N1 + "], from: 1}";

TEST(KeyRecords, Ceremony) {
  check(
      with(
          any_kind(ceremony),
          {
              {"AsWritten", ceremony, ""},
              {"ANewKey", "{id: 1, epoch: 0, t: 2, members: [" + N1 + ", " + N2 + "], dealers: [" + N1 + ", " + N2 + "], from: 0}", ""},
              {"TIsOne", "{id: 2, epoch: 1, t: 1, members: [" + N1 + "], dealers: [" + N1 + "], from: 1}", ""},
              {"TIsTheMembers", "{id: 2, epoch: 1, t: 2, members: [" + N1 + ", " + N2 + "], dealers: [" + N1 + ", " + N2 + "], from: 1}", ""},
              {"TheLargestNumbers",
               "{id: 18446744073709551614, epoch: 18446744073709551615, t: 4294967295, members: [" + names(1024) +
                   "], dealers: [n0000000], from: 18446744073709551613}",
               "t is 4294967295, above the 1024 members"},
              {"LargestIdAndEpoch", "{id: 18446744073709551614, epoch: 18446744073709551615, t: 1, members: [" + N1 + "], dealers: [" + N1 + "], from: 1}", ""},
              {"IdOutOfRange", "{id: 18446744073709551615, epoch: 1, t: 1, members: [" + N1 + "], dealers: [" + N1 + "], from: 1}", "id is out of range"},
              {"ExactlyTheMostNames", "{id: 2, epoch: 1, t: 1, members: [" + names(1024) + "], dealers: [n0000000], from: 1}", ""},
              {"OneNameTooMany", "{id: 2, epoch: 1, t: 1, members: [" + names(1025) + "], dealers: [n0000000], from: 1}", "members has more than 1024 names"},
              {"ExactlyTheLongestName", "{id: 2, epoch: 1, t: 1, members: [" + std::string(255, 'n') + "], dealers: [" + std::string(255, 'n') + "], from: 1}",
               ""},
              {"ANameOneOctetTooLong", "{id: 2, epoch: 1, t: 1, members: [" + std::string(256, 'n') + "], dealers: [" + N1 + "], from: 1}",
               "a name is longer than 255 octets"},
              {"AnEmptyName", "{id: 2, epoch: 1, t: 1, members: ['', " + N1 + "], dealers: [" + N1 + "], from: 1}", "a name is empty"},
              {"NoId", "{epoch: 1, t: 1, members: [" + N1 + "], dealers: [" + N1 + "], from: 1}", "no id"},
              {"NoEpoch", "{id: 2, t: 1, members: [" + N1 + "], dealers: [" + N1 + "], from: 1}", "no epoch"},
              {"NoT", "{id: 2, epoch: 1, members: [" + N1 + "], dealers: [" + N1 + "], from: 1}", "no t"},
              {"NoMembers", "{id: 2, epoch: 1, t: 1, dealers: [" + N1 + "], from: 1}", "no members"},
              {"NoDealers", "{id: 2, epoch: 1, t: 1, members: [" + N1 + "], from: 1}", "no dealers"},
              {"NoFrom", "{id: 2, epoch: 1, t: 1, members: [" + N1 + "], dealers: [" + N1 + "]}", "no from"},
              {"IdZero", "{id: 0, epoch: 1, t: 1, members: [" + N1 + "], dealers: [" + N1 + "], from: 0}", "id is 0"},
              {"IdAMap", "{id: {a: 1}, epoch: 1, t: 1, members: [" + N1 + "], dealers: [" + N1 + "], from: 1}", "id is not a number"},
              {"TNotANumber", "{id: 2, epoch: 1, t: x, members: [" + N1 + "], dealers: [" + N1 + "], from: 1}", "t is not a number"},
              {"TNegative", "{id: 2, epoch: 1, t: -1, members: [" + N1 + "], dealers: [" + N1 + "], from: 1}", "t is not a number"},
              {"TAboveU32", "{id: 2, epoch: 1, t: 4294967296, members: [" + N1 + "], dealers: [" + N1 + "], from: 1}", "t is not a number"},
              {"TZero", "{id: 2, epoch: 1, t: 0, members: [" + N1 + "], dealers: [" + N1 + "], from: 1}", "t is 0"},
              {"TAboveMembers", "{id: 2, epoch: 1, t: 2, members: [" + N1 + "], dealers: [" + N1 + "], from: 1}", "t is 2, above the 1 members"},
              {"MembersAMap", "{id: 2, epoch: 1, t: 1, members: {a: 1}, dealers: [" + N1 + "], from: 1}", "members is not a list of names"},
              {"MembersOfLists", "{id: 2, epoch: 1, t: 1, members: [[a]], dealers: [" + N1 + "], from: 1}", "members is not a list of names"},
              {"MembersEmpty", "{id: 2, epoch: 1, t: 1, members: [], dealers: [" + N1 + "], from: 1}", "members is empty"},
              {"AMemberTwice", "{id: 2, epoch: 1, t: 1, members: [" + N1 + ", " + N1 + "], dealers: [" + N1 + "], from: 1}", "members names " + N1 + " twice"},
              {"DealersEmpty", "{id: 2, epoch: 1, t: 1, members: [" + N1 + "], dealers: [], from: 1}", "dealers is empty"},
              {"ADealerTwice", "{id: 2, epoch: 1, t: 1, members: [" + N1 + "], dealers: [" + N1 + ", " + N1 + "], from: 1}", "dealers names " + N1 + " twice"},
              {"ADealerNoMember", "{id: 2, epoch: 1, t: 1, members: [" + N1 + "], dealers: [" + N2 + "], from: 1}", "dealer " + N2 + " is no member"},
              {"ANewKeyNotDealtByAll", "{id: 1, epoch: 0, t: 1, members: [" + N1 + ", " + N2 + "], dealers: [" + N1 + "], from: 0}",
               "a new key is dealt by every member"},
              {"FromNotBelowId", "{id: 2, epoch: 1, t: 1, members: [" + N1 + "], dealers: [" + N1 + "], from: 2}", "from is 2, not below the id 2"},
          }),
      [](const std::string& t) { return read_ceremony(t); });
}

const std::string key =
    "{generation: 3, group_key: " + P + ", t: 1, holders: [" + N1 + ", " + N2 + "], public: {" + N1 + ": " + P + ", " + N2 + ": " + P + "}}";

TEST(KeyRecords, Key) {
  check(
      with(
          any_kind(key),
          {
              {"AsWritten", key, ""},
              {"TIsTheHolders",
               "{generation: 3, group_key: " + P + ", t: 2, holders: [" + N1 + ", " + N2 + "], public: {" + N1 + ": " + P + ", " + N2 + ": " + P + "}}", ""},
              {"LargestGeneration", "{generation: 18446744073709551614, group_key: " + P + ", t: 1, holders: [" + N1 + "], public: {" + N1 + ": " + P + "}}",
               ""},
              {"GenerationOutOfRange", "{generation: 18446744073709551615, group_key: " + P + ", t: 1, holders: [" + N1 + "], public: {" + N1 + ": " + P + "}}",
               "generation is out of range"},
              {"NoGeneration", "{group_key: " + P + ", t: 1, holders: [" + N1 + "], public: {" + N1 + ": " + P + "}}", "no generation"},
              {"GenerationZero", "{generation: 0, group_key: " + P + ", t: 1, holders: [" + N1 + "], public: {" + N1 + ": " + P + "}}", "generation is 0"},
              {"NoGroupKey", "{generation: 3, t: 1, holders: [" + N1 + "], public: {" + N1 + ": " + P + "}}", "no group_key"},
              {"GroupKeyNoPoint", "{generation: 3, group_key: " + NP + ", t: 1, holders: [" + N1 + "], public: {" + N1 + ": " + P + "}}",
               "group_key is not a point"},
              {"GroupKeyShort", "{generation: 3, group_key: " + P.substr(2) + ", t: 1, holders: [" + N1 + "], public: {" + N1 + ": " + P + "}}",
               "group_key is not a point"},
              {"GroupKeyUpperCase", "{generation: 3, group_key: ABCD, t: 1, holders: [" + N1 + "], public: {" + N1 + ": " + P + "}}",
               "group_key is not a point"},
              {"TZero", "{generation: 3, group_key: " + P + ", t: 0, holders: [" + N1 + "], public: {" + N1 + ": " + P + "}}", "t is 0"},
              {"TAboveHolders", "{generation: 3, group_key: " + P + ", t: 2, holders: [" + N1 + "], public: {" + N1 + ": " + P + "}}",
               "t is 2, above the 1 holders"},
              {"HoldersEmpty", "{generation: 3, group_key: " + P + ", t: 1, holders: [], public: {}}", "holders is empty"},
              {"AHolderTwice", "{generation: 3, group_key: " + P + ", t: 1, holders: [" + N1 + ", " + N1 + "], public: {" + N1 + ": " + P + "}}",
               "holders names " + N1 + " twice"},
              {"OneNameTooMany", "{generation: 3, group_key: " + P + ", t: 1, holders: [" + names(1025) + "], public: {}}", "holders has more than 1024 names"},
              {"NoPublic", "{generation: 3, group_key: " + P + ", t: 1, holders: [" + N1 + "]}", "no public"},
              {"APublicShareMissing", "{generation: 3, group_key: " + P + ", t: 1, holders: [" + N1 + ", " + N2 + "], public: {" + N1 + ": " + P + "}}",
               "public has no share of " + N2},
              {"APublicShareOfAStranger",
               "{generation: 3, group_key: " + P + ", t: 1, holders: [" + N1 + "], public: {" + N1 + ": " + P + ", " + N2 + ": " + P + "}}",
               "public names " + N2 + ", who is no holder"},
              {"APublicShareNoPoint", "{generation: 3, group_key: " + P + ", t: 1, holders: [" + N1 + "], public: {" + N1 + ": " + NP + "}}",
               "the public share of " + N1 + " is not a point"},
              {"PublicAList", "{generation: 3, group_key: " + P + ", t: 1, holders: [" + N1 + "], public: [" + P + "]}", "public is not a map of names"},
          }),
      [](const std::string& t) { return read_key(t); });
}

const std::string dealing =
    "{dealer: 1, commitments: [" + P + ", " + P + "], r: " + P + ", z: " + S + ", shares: {" + N1 + ": " + SEALED + ", " + N2 + ": " + SEALED + "}}";

TEST(KeyRecords, Dealing) {
  check(with(any_kind(dealing),
             {
                 {"AsWritten", dealing, ""},
                 {"OneCommitment", "{dealer: 1, commitments: [" + P + "], r: " + P + ", z: " + S + ", shares: {" + N1 + ": " + SEALED + "}}", ""},
                 {"LargestDealer", "{dealer: 4294967295, commitments: [" + P + "], r: " + P + ", z: " + S + ", shares: {" + N1 + ": " + SEALED + "}}", ""},
                 {"NoDealer", "{commitments: [" + P + "], r: " + P + ", z: " + S + ", shares: {" + N1 + ": " + SEALED + "}}", "no dealer"},
                 {"DealerZero", "{dealer: 0, commitments: [" + P + "], r: " + P + ", z: " + S + ", shares: {" + N1 + ": " + SEALED + "}}", "dealer is 0"},
                 {"DealerAboveU32", "{dealer: 4294967296, commitments: [" + P + "], r: " + P + ", z: " + S + ", shares: {" + N1 + ": " + SEALED + "}}",
                  "dealer is not a number"},
                 {"NoCommitments", "{dealer: 1, r: " + P + ", z: " + S + ", shares: {" + N1 + ": " + SEALED + "}}", "no commitments"},
                 {"CommitmentsEmpty", "{dealer: 1, commitments: [], r: " + P + ", z: " + S + ", shares: {" + N1 + ": " + SEALED + "}}", "commitments is empty"},
                 {"ACommitmentNoPoint", "{dealer: 1, commitments: [" + P + ", " + NP + "], r: " + P + ", z: " + S + ", shares: {" + N1 + ": " + SEALED + "}}",
                  "commitment 2 is not a point"},
                 {"NoR", "{dealer: 1, commitments: [" + P + "], z: " + S + ", shares: {" + N1 + ": " + SEALED + "}}", "no r"},
                 {"RNoPoint", "{dealer: 1, commitments: [" + P + "], r: " + NP + ", z: " + S + ", shares: {" + N1 + ": " + SEALED + "}}", "r is not a point"},
                 {"NoZ", "{dealer: 1, commitments: [" + P + "], r: " + P + ", shares: {" + N1 + ": " + SEALED + "}}", "no z"},
                 {"ZNoScalar", "{dealer: 1, commitments: [" + P + "], r: " + P + ", z: " + NS + ", shares: {" + N1 + ": " + SEALED + "}}", "z is not a scalar"},
                 {"NoShares", "{dealer: 1, commitments: [" + P + "], r: " + P + ", z: " + S + "}", "no shares"},
                 {"ASealedShareShort", "{dealer: 1, commitments: [" + P + "], r: " + P + ", z: " + S + ", shares: {" + N1 + ": " + SEALED.substr(2) + "}}",
                  "the share sealed to " + N1 + " is not a sealed share"},
                 {"ASealedShareNotHex",
                  "{dealer: 1, commitments: [" + P + "], r: " + P + ", z: " + S + ", shares: {" + N1 + ": " + std::string(SEALED.size(), 'z') + "}}",
                  "the share sealed to " + N1 + " is not a sealed share"},
                 {"OneCommitmentTooMany", "many", "commitments has more than 1024 entries"},
             }),
        [](const std::string& t) {
          if (t != "many") return read_dealing(t);
          std::string many;
          for (int i = 0; i < 1025; ++i) many += (i ? ", " : "") + P;
          return read_dealing("{dealer: 1, commitments: [" + many + "], r: " + P + ", z: " + S + ", shares: {}}");
        });
}

const std::string share = "{generation: 3, public: " + P + ", sealed: " + SEALED + "}";

TEST(KeyRecords, HeldShare) {
  check(with(any_kind(share),
             {
                 {"AsWritten", share, ""},
                 {"WithItsPrevious", "{generation: 4, public: " + P + ", sealed: " + SEALED + ", previous: " + share + "}", ""},
                 {"NoGeneration", "{public: " + P + ", sealed: " + SEALED + "}", "no generation"},
                 {"GenerationZero", "{generation: 0, public: " + P + ", sealed: " + SEALED + "}", "generation is 0"},
                 {"LargestGeneration", "{generation: 18446744073709551614, public: " + P + ", sealed: " + SEALED + "}", ""},
                 {"GenerationOutOfRange", "{generation: 18446744073709551615, public: " + P + ", sealed: " + SEALED + "}", "generation is out of range"},
                 {"NoPublic", "{generation: 3, sealed: " + SEALED + "}", "no public"},
                 {"PublicNoPoint", "{generation: 3, public: " + NP + ", sealed: " + SEALED + "}", "public is not a point"},
                 {"NoSealed", "{generation: 3, public: " + P + "}", "no sealed"},
                 {"SealedShort", "{generation: 3, public: " + P + ", sealed: 00}", "sealed is not a sealed share"},
             }),
        [](const std::string& t) { return read_held(t); });
  // A previous that cannot be read costs only itself: the current share reads, and says why the previous does not.
  const auto read = read_held("{generation: 4, public: " + P + ", sealed: " + SEALED + ", previous: {generation: x}}");
  ASSERT_TRUE(read.value) << read.why;
  EXPECT_FALSE(read.value->previous);
  EXPECT_EQ(read.value->previous_why, "generation is not a number");
  const auto same =
      read_held("{generation: 4, public: " + P + ", sealed: " + SEALED + ", previous: {generation: 4, public: " + P + ", sealed: " + SEALED + "}}");
  ASSERT_TRUE(same.value) << same.why;
  EXPECT_EQ(same.value->previous_why, "previous is not of an earlier generation");
}

const std::string request =
    "{id: " + ID + ", epoch: 1, generation: 3, dnskeys: [" + ZSK + "], inception: 1000, expiration: 2000, ttl: 3600, set: [], asked: 1500}";

TEST(KeyRecords, Request) {
  check(
      with(
          any_kind(request),
          {
              {"AsWritten", request, ""},
              {"Chosen",
               "{id: " + ID + ", epoch: 1, generation: 3, dnskeys: [" + ZSK + "], inception: 1000, expiration: 2000, ttl: 3600, set: [" + N1 +
                   "], asked: 1500}",
               ""},
              {"AsAnOlderWriterWroteIt", "{id: " + ID + ", epoch: 1, generation: 3, dnskeys: [" + ZSK + "], inception: 1000, expiration: 2000, ttl: 3600}", ""},
              {"OneSecondLong",
               "{id: " + ID + ", epoch: 1, generation: 3, dnskeys: [" + ZSK + "], inception: 1000, expiration: 1001, ttl: 3600, set: [], asked: 0}", ""},
              {"TheLargestTimes",
               "{id: " + ID + ", epoch: 1, generation: 3, dnskeys: [" + ZSK +
                   "], inception: 4294967294, expiration: 4294967295, ttl: 4294967295, set: [], asked: 4294967295}",
               ""},
              {"NoId", "{epoch: 1, generation: 3, dnskeys: [" + ZSK + "], inception: 1000, expiration: 2000, ttl: 3600}", "no id"},
              {"IdNotHex", "{id: zz23456789abcdef, epoch: 1, generation: 3, dnskeys: [" + ZSK + "], inception: 1000, expiration: 2000, ttl: 3600}",
               "id is not 8 octets in hex"},
              {"IdShort", "{id: 0123, epoch: 1, generation: 3, dnskeys: [" + ZSK + "], inception: 1000, expiration: 2000, ttl: 3600}",
               "id is not 8 octets in hex"},
              {"NoEpoch", "{id: " + ID + ", generation: 3, dnskeys: [" + ZSK + "], inception: 1000, expiration: 2000, ttl: 3600}", "no epoch"},
              {"NoGeneration", "{id: " + ID + ", epoch: 1, dnskeys: [" + ZSK + "], inception: 1000, expiration: 2000, ttl: 3600}", "no generation"},
              {"NoDnskeys", "{id: " + ID + ", epoch: 1, generation: 3, inception: 1000, expiration: 2000, ttl: 3600}", "no dnskeys"},
              {"DnskeysEmpty", "{id: " + ID + ", epoch: 1, generation: 3, dnskeys: [], inception: 1000, expiration: 2000, ttl: 3600}", "dnskeys is empty"},
              {"ADnskeyNotHex", "{id: " + ID + ", epoch: 1, generation: 3, dnskeys: [0g], inception: 1000, expiration: 2000, ttl: 3600}",
               "dnskey 1 is not a DNSKEY"},
              {"ADnskeyShort", "{id: " + ID + ", epoch: 1, generation: 3, dnskeys: [010003], inception: 1000, expiration: 2000, ttl: 3600}",
               "dnskey 1 is not a DNSKEY"},
              {"NoInception", "{id: " + ID + ", epoch: 1, generation: 3, dnskeys: [" + ZSK + "], expiration: 2000, ttl: 3600}", "no inception"},
              {"InceptionAboveU32", "{id: " + ID + ", epoch: 1, generation: 3, dnskeys: [" + ZSK + "], inception: 4294967296, expiration: 2000, ttl: 3600}",
               "inception is not a number"},
              {"NoExpiration", "{id: " + ID + ", epoch: 1, generation: 3, dnskeys: [" + ZSK + "], inception: 1000, ttl: 3600}", "no expiration"},
              {"ExpirationAtInception", "{id: " + ID + ", epoch: 1, generation: 3, dnskeys: [" + ZSK + "], inception: 1000, expiration: 1000, ttl: 3600}",
               "expiration is not after inception"},
              {"NoTtl", "{id: " + ID + ", epoch: 1, generation: 3, dnskeys: [" + ZSK + "], inception: 1000, expiration: 2000}", "no ttl"},
              {"SetAMap", "{id: " + ID + ", epoch: 1, generation: 3, dnskeys: [" + ZSK + "], inception: 1000, expiration: 2000, ttl: 3600, set: {a: 1}}",
               "set is not a list of names"},
              {"ASignerTwice",
               "{id: " + ID + ", epoch: 1, generation: 3, dnskeys: [" + ZSK + "], inception: 1000, expiration: 2000, ttl: 3600, set: [" + N1 + ", " + N1 + "]}",
               "set names " + N1 + " twice"},
              {"AskedNegative", "{id: " + ID + ", epoch: 1, generation: 3, dnskeys: [" + ZSK + "], inception: 1000, expiration: 2000, ttl: 3600, asked: -5}",
               "asked is not a number"},
          }),
      [](const std::string& t) { return read_request(t); });
}

TEST(KeyRecords, CommitAndPart) {
  const std::string commit = "{request: " + ID + ", hiding: " + P + ", binding: " + P + "}";
  check(with(any_kind(commit),
             {
                 {"AsWritten", commit, ""},
                 {"NoRequest", "{hiding: " + P + ", binding: " + P + "}", "no request"},
                 {"RequestShort", "{request: 0123, hiding: " + P + ", binding: " + P + "}", "request is not 8 octets in hex"},
                 {"NoHiding", "{request: " + ID + ", binding: " + P + "}", "no hiding"},
                 {"HidingNoPoint", "{request: " + ID + ", hiding: " + NP + ", binding: " + P + "}", "hiding is not a point"},
                 {"NoBinding", "{request: " + ID + ", hiding: " + P + "}", "no binding"},
                 {"BindingNoPoint", "{request: " + ID + ", hiding: " + P + ", binding: 00}", "binding is not a point"},
             }),
        [](const std::string& t) { return read_commit(t); });
  const std::string part = "{request: " + ID + ", share: " + S + "}";
  check(with(any_kind(part),
             {
                 {"AsWritten", part, ""},
                 {"NoRequest", "{share: " + S + "}", "no request"},
                 {"NoShare", "{request: " + ID + "}", "no share"},
                 {"ShareNoScalar", "{request: " + ID + ", share: " + NS + "}", "share is not a scalar"},
                 {"ShareShort", "{request: " + ID + ", share: 01}", "share is not a scalar"},
             }),
        [](const std::string& t) { return read_part(t); });
}

TEST(KeyRecords, SignedSet) {
  const std::string signed_set = "{dnskeys: [" + ZSK + "], rrsig: " + RRSIG + ", expiration: 2000}";
  check(with(any_kind(signed_set),
             {
                 {"AsWritten", signed_set, ""},
                 {"LargestExpiration", "{dnskeys: [" + ZSK + "], rrsig: " + RRSIG + ", expiration: 4294967295}", ""},
                 {"NoDnskeys", "{rrsig: " + RRSIG + ", expiration: 2000}", "no dnskeys"},
                 {"DnskeysEmpty", "{dnskeys: [], rrsig: " + RRSIG + ", expiration: 2000}", "dnskeys is empty"},
                 {"ADnskeyShort", "{dnskeys: [00ff], rrsig: " + RRSIG + ", expiration: 2000}", "dnskey 1 is not a DNSKEY"},
                 {"NoRrsig", "{dnskeys: [" + ZSK + "], expiration: 2000}", "no rrsig"},
                 {"RrsigShort", "{dnskeys: [" + ZSK + "], rrsig: " + RRSIG.substr(2) + ", expiration: 2000}", "rrsig is not an RRSIG"},
                 {"RrsigOddHex", "{dnskeys: [" + ZSK + "], rrsig: " + RRSIG + "1, expiration: 2000}", "rrsig is not an RRSIG"},
                 {"NoExpiration", "{dnskeys: [" + ZSK + "], rrsig: " + RRSIG + "}", "no expiration"},
             }),
        [](const std::string& t) { return read_signed(t); });
}

TEST(KeyRecords, SealingKey) {
  check(std::vector<Case>{{"AsWritten", std::string(64, 'a'), ""},
                          {"Short", std::string(62, 'a'), "not 32 octets in hex"},
                          {"Long", std::string(66, 'a'), "not 32 octets in hex"},
                          {"OddHex", std::string(63, 'a'), "not 32 octets in hex"},
                          {"UpperCase", std::string(64, 'A'), "not 32 octets in hex"},
                          {"Empty", "", "not 32 octets in hex"}},
        [](const std::string& t) { return read_box(t); });
}

TEST(KeyRecords, CeremonyId) {
  check(std::vector<Case>{{"AsWritten", "7", ""},
                          {"Zero", "0", ""},
                          {"TheLargest", "18446744073709551614", ""},
                          {"OutOfRange", "18446744073709551615", "out of range"},
                          {"AboveU64", "18446744073709551616", "not a number"},
                          {"Empty", "", "not a number"},
                          {"YAML", "{id: 7}", "not a number"},
                          {"LeadingZero", "07", "not a number"},
                          {"Negative", "-1", "not a number"}},
        [](const std::string& t) { return read_id(t); });
}

const std::string gone = "{gone: [" + N1 + ", " + N2 + "]}";

TEST(KeyRecords, GoneReport) {
  check(with(any_kind(gone),
             {
                 {"AsWritten", gone, ""},
                 {"NoGone", "{went: [" + N1 + "]}", "no gone"},
                 {"GoneEmpty", "{gone: []}", "gone is empty"},
                 {"GoneAMap", "{gone: {a: 1}}", "gone is not a list of names"},
                 {"GoneOfLists", "{gone: [[a]]}", "gone is not a list of names"},
                 {"ANameTwice", "{gone: [" + N1 + ", " + N1 + "]}", "gone names " + N1 + " twice"},
                 {"AnEmptyName", "{gone: ['']}", "a name is empty"},
                 {"ANameOneOctetTooLong", "{gone: [" + std::string(256, 'n') + "]}", "a name is longer than 255 octets"},
                 {"ExactlyTheMostNames", "{gone: [" + names(1024) + "]}", ""},
                 {"OneNameTooMany", "{gone: [" + names(1025) + "]}", "gone has more than 1024 names"},
             }),
        [](const std::string& t) { return read_gone(t); });
}

const std::string retirement = "{epoch: 4}";

TEST(KeyRecords, Retirement) {
  check(with(any_kind(retirement),
             {
                 {"AsWritten", retirement, ""},
                 {"TheLargest", "{epoch: 18446744073709551615}", ""},
                 {"NoEpoch", "{era: 4}", "no epoch"},
                 {"AboveU64", "{epoch: 18446744073709551616}", "epoch is not a number"},
                 {"Negative", "{epoch: -1}", "epoch is not a number"},
                 {"AList", "{epoch: [4]}", "epoch is not a number"},
             }),
        [](const std::string& t) { return read_retired(t); });
}

// ---- On a cluster ----

BoxKeys box(std::uint8_t fill) { return BoxKeys::from_seed(std::vector<std::uint8_t>(32, fill)); }

class OnACluster : public ::testing::Test {
 protected:
  void start(std::size_t count) {
    for (std::size_t i = 0; i < count; ++i) nodes.push_back(&cluster.add(std::string(1, static_cast<char>('a' + i))));
    cluster.start_all();
    ASSERT_TRUE(cluster.converged());
    for (std::size_t i = 0; i < count; ++i) {
      members.push_back(std::make_unique<Threshold>(nodes[i]->api(), std::string(32, static_cast<char>('a' + i)), box(static_cast<std::uint8_t>(60 + i))));
      members.back()->open();
      members.back()->publish_sealing_key();
    }
    const auto acquired = nodes[0]->api().leases().acquire(Threshold::lease_scope, Threshold::lease_name, std::chrono::seconds(10));
    ASSERT_TRUE(acquired.lease);
    lease = *acquired.lease;
  }
  Threshold::Wanted wanted(std::size_t i) const {
    Threshold::Wanted w;
    for (std::size_t m = 0; m < members.size(); ++m) w.holders.push_back(std::string(32, static_cast<char>('a' + m)));
    w.majority = true;
    w.key_sets["example.net."] = {manannan::dns::dnskey_rdata(256, 15, std::vector<std::uint8_t>(32, 9))};
    w.window = {1000, 0x7fffffff};
    w.now = 2000;
    for (const auto m : away) {
      w.absent.insert(std::string(32, static_cast<char>('a' + m)));
      w.gone.insert(std::string(32, static_cast<char>('a' + m)));
    }
    if (i == 0) {
      w.coordinator_epoch = lease.epoch;
      w.lease = lease;
    }
    return w;
  }
  bool run_until(const std::function<bool()>& done, int rounds = 16) {
    for (int round = 0; round < rounds; ++round) {
      for (std::size_t i = 0; i < members.size(); ++i) members[i]->step(wanted(i));
      if (done()) return true;
    }
    return false;
  }
  std::map<std::string, std::string> registers() {
    const auto listed = nodes[0]->api().registers().list(nodes[0]->api().heads().id_of(Threshold::space), "", {}, 256, std::chrono::seconds(10));
    EXPECT_TRUE(listed.finished) << listed.why;
    std::map<std::string, std::string> out;
    for (const auto& [k, held] : listed.page.items)
      if (!held.tombstone) out[k] = std::string(held.value.begin(), held.value.end());
    return out;
  }
  void put(const std::string& k, const std::string& v) {
    std::vector<dagda::heads::RegisterOp> ops{dagda::heads::RegisterOp::put(k, dagda::store::Bytes(v.begin(), v.end()))};
    ASSERT_TRUE(
        nodes[0]->api().registers().commit(nodes[0]->api().heads().id_of(Threshold::space), std::move(ops), std::chrono::seconds(10)).mutation.finished);
  }

  dagda::test::Cluster cluster;
  std::vector<dagda::test::ClusterNode*> nodes;
  std::vector<std::unique_ptr<Threshold>> members;
  dagda::lease::Lease lease;
  std::set<std::size_t> away;  // members absent, and gone longer than the window, in every node's view
};

// The upgrade gate: every record the writer makes, through a key's life, is
// read with no refusal: a ceremony abandoned when a member is gone for good,
// the gone reports and the retirement, the key of the two left, its signing
// (request, commitments, parts, signed set), the one gone coming back and the
// key dealt again to three (shares with their previous), and the sealing
// keys. 0.5.5 changes no writer: this is what 0.5.4 writes, and "abandoned".
TEST_F(OnACluster, EveryRecordTheWriterMakesIsRead) {
  start(3);
  std::set<std::string> kinds;
  bool previous = false;
  const auto read_every = [&] {
    for (const auto& [k, v] : registers()) {
      const std::string kind = k.substr(0, k.find('/'));
      std::string why = "?";
      if (kind == "ceremony") why = read_ceremony(v).why;
      if (kind == "ksk") why = read_key(v).why;
      if (kind == "dkg") why = read_dealing(v).why;
      if (kind == "sign") why = read_request(v).why;
      if (kind == "commit") why = read_commit(v).why;
      if (kind == "part") why = read_part(v).why;
      if (kind == "rrsig") why = read_signed(v).why;
      if (kind == "box") why = read_box(v).why;
      if (kind == "gone") why = read_gone(v).why;
      if (kind == "retired") why = read_retired(v).why;
      if (kind == "abandoned") why = read_id(v).why;
      if (kind == "fence") why = "";  // Dagda's lease, encoded and read by Dagda
      if (kind == "held") {
        const auto held = read_held(v);
        why = held.value && !held.value->previous_why.empty() ? "previous: " + held.value->previous_why : held.why;
        if (held.value && held.value->previous) previous = true;
      }
      EXPECT_EQ(why, "") << k << " refused: " << v;
      kinds.insert(kind);
    }
  };
  // Stepped one node at a time, the registers read after every step: each kind is seen as it is written.
  const auto rounds = [&](int count) {
    for (int round = 0; round < count; ++round)
      for (std::size_t i = 0; i < members.size(); ++i) {
        if (away.count(i)) continue;
        members[i]->step(wanted(i));
        read_every();
      }
  };
  members[0]->step(wanted(0));  // ceremony 1 opened for a, b and c
  read_every();
  away = {2};  // c gone for good before it deals
  rounds(16);
  ASSERT_TRUE(registers().count("abandoned")) << "ceremony 1 was not abandoned";
  away.clear();  // c back
  rounds(16);
  EXPECT_EQ(kinds,
            (std::set<std::string>{"abandoned", "box", "ceremony", "commit", "dkg", "fence", "gone", "held", "ksk", "part", "retired", "rrsig", "sign"}));
  EXPECT_TRUE(previous) << "no share was read with its previous";
  const auto made = read_key(registers()["ksk"]);
  ASSERT_TRUE(made.value) << made.why;
  EXPECT_EQ(made.value->holders.size(), 3u) << "the key was not dealt again to the three";
}

// The key's three states, kept apart: none yet, one that reads, and one that does not, with why.
TEST_F(OnACluster, TheKeyIsAbsentReadableOrUnreadable) {
  start(1);
  EXPECT_EQ(members[0]->key_record().state, KeyRecord::State::absent);
  ASSERT_TRUE(run_until([&] { return members[0]->key_record().state == KeyRecord::State::readable; }));
  EXPECT_TRUE(members[0]->key_record().key);
  put("ksk", "plain");
  const auto record = members[0]->key_record();
  EXPECT_EQ(record.state, KeyRecord::State::unreadable);
  EXPECT_FALSE(record.key);
  EXPECT_EQ(record.why, "not a map");
  EXPECT_FALSE(members[0]->key()) << "key() is the readable key alone";
  EXPECT_FALSE(members[0]->holds_share());
  const auto lines = members[0]->step(wanted(0));
  EXPECT_EQ(std::count(lines.begin(), lines.end(), "the key-signing key cannot be read: not a map; it is kept as it is, and nothing is signed with it"), 1)
      << lines.size();
}

// The admin API shows the key's state beside the zone's DNSSEC.
TEST(KeyRecords, TheAdminApiShowsTheKeysState) {
  ZoneSettings settings;
  settings.dnssec = true;
  const auto none = manannan::admin::dnssec_state("example.com.", settings, {}, KeyRecord{KeyRecord::State::absent, std::nullopt, ""}, std::nullopt);
  EXPECT_EQ(none.key_state, "none");
  const auto bad =
      manannan::admin::dnssec_state("example.com.", settings, {}, KeyRecord{KeyRecord::State::unreadable, std::nullopt, "not a map"}, std::nullopt);
  EXPECT_EQ(bad.key_state, "unreadable: not a map");
  EXPECT_TRUE(bad.keys.empty());
  EXPECT_EQ(bad.threshold, 0u);
  EXPECT_EQ(manannan::admin::dnssec_json(bad).at("key_state"), "unreadable: not a map");
}

}  // namespace
