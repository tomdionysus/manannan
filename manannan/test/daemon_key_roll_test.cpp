//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The explicit roll of an update key (key_roll.h, Decision 74): staged only
// to serving nodes; both secrets sign while staged; committed only when every
// claimed ini holds the next secret; stopped, naming the node, by a failed or
// silent claimant; aborted back, by hand or past its lifetime; an unclaimed
// key rolled only as external, and committed only when told; no secret in
// any line, status or report. And the certbot ini: only its secret line
// changes, and a file that is not safely ours is refused.

#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "dagda/test/fixtures/cluster.h"
#include "dannan/encoding/base.h"
#include "fixtures/crypto.h"
#include "fixtures/dns_zone.h"
#include "manannan/daemon/dagda_store.h"
#include "manannan/daemon/key_roll.h"
#include "manannan/daemon/secret_files.h"
#include "manannan/daemon/updates.h"
#include "manannan/dns/tsig.h"
#include "manannan/dns/writer.h"

namespace {
using namespace manannan::daemon;
namespace dns = manannan::dns;
using manannan::test::a_rdata;
using manannan::test::dns_name;

const std::uint64_t now =
    static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
const std::string name = "acme.example.com.";
const std::vector<std::uint8_t> current(32, 0x55);
const RollSettings settings;

std::string ini_with(const std::vector<std::uint8_t>& secret) {
  return "# certbot's RFC 2136 credentials\ndns_rfc2136_server = 192.0.2.1\ndns_rfc2136_name = acme.example.com.\ndns_rfc2136_secret = " +
         dannan::encoding::base64(secret) + "\ndns_rfc2136_algorithm = HMAC-SHA256\n";
}

std::string hex(const std::vector<std::uint8_t>& octets) {
  static const char* digits = "0123456789abcdef";
  std::string out;
  for (const auto o : octets) out += {digits[o >> 4], digits[o & 15]};
  return out;
}

// Certbot inis in memory; one path's reads and writes refused, or its writes alone.
class FakeFiles final : public SecretFiles {
 public:
  std::map<std::filesystem::path, std::string> files;
  std::set<std::filesystem::path> refuse;
  std::set<std::filesystem::path> refuse_writes;
  std::string read(const std::filesystem::path& path) override {
    if (refuse.count(path)) throw SecretFileRefused("the file is writable by its group");
    return files.at(path);
  }
  void replace(const std::filesystem::path& path, const std::string& text) override {
    if (refuse.count(path)) throw SecretFileRefused("the file is writable by its group");
    if (refuse_writes.count(path)) throw SecretFileRefused("the disk is full");
    files[path] = text;
  }
};

// One zone on one store node, a key sealed to the serving nodes a and b, and
// c a member that serves nothing; each claims the key's ini at /<node>.ini.
class Roll : public ::testing::Test {
 protected:
  void SetUp() override {
    auto& store = cluster.add("a");
    cluster.start_all();
    ASSERT_TRUE(cluster.converged());
    port.emplace(store.api());
    zones.emplace(*port);
    zones->open();
    zones->put_zone("example.com", ZoneSettings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}});
    UpdateKey made{name, "example.com.", "example.com.", 600, {}, "00112233"};
    for (const auto& n : {a, b}) made.sealed[n] = *seal_secret(sealer(n), current, sealer(n).public_key(), update_key_context(name, n));
    create_update_key(*zones, made);
    for (const auto& n : {a, b, c}) files.files["/" + n.substr(0, 1) + ".ini"] = ini_with(current);
  }

  const Sealer& sealer(const std::string& node) { return node == a ? sealer_a : node == b ? sealer_b : sealer_c; }
  std::map<std::string, Sealer::Octets> serving() { return {{a, sealer_a.public_key()}, {b, sealer_b.public_key()}}; }
  std::map<std::string, std::filesystem::path> inis(const std::string& node) { return {{name, "/" + node.substr(0, 1) + ".ini"}}; }
  std::string ini(const std::string& node) { return files.files.at("/" + node.substr(0, 1) + ".ini"); }
  UpdateKey key() { return read_update_keys(*zones, Zones::Bound{}).at(name); }
  std::vector<std::uint8_t> next_secret() {
    const auto k = key();
    EXPECT_TRUE(k.next);
    if (!k.next || !k.next->sealed.count(a)) return {};
    const auto opened = open_secret(sealer_a, k.next->sealed.at(a), update_key_context(name, a));
    return opened ? std::vector<std::uint8_t>(opened->reveal().begin(), opened->reveal().end()) : std::vector<std::uint8_t>{};
  }
  std::vector<std::string> step(const std::string& node, std::uint64_t at = now, const std::set<std::string>& retired = {}) {
    return step_rolls(*zones, node, sealer(node), files, inis(node), retired, at, settings);
  }
  // The TSIG error of an update signed with `secret`, taken by node a.
  std::uint16_t signs(const std::vector<std::uint8_t>& secret) {
    const manannan::test::Sha256Ports ports;
    Updates updates(*zones, a, sealer_a, ports.tsig);
    dns::Writer writer;
    writer.header().id = 0x1234;
    writer.header().opcode = dns::opcode_update;
    EXPECT_TRUE(writer.add_question({dns_name("example.com"), dns::rr_type::soa, dns::rr_class::in}));
    EXPECT_TRUE(writer.add_record(dns::Writer::Section::authority, {dns_name("h.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(1)}));
    const dns::TsigKey tsig{dns_name(name), secret};
    const auto answer = updates.handle(dns::append_tsig(writer.finish(), tsig, ports.hmac_sha256, now, 300, {}), now);
    dns::Message m;
    EXPECT_EQ(dns::parse_message(answer, m, dns::ParseLimits{.max_records = 64}), dns::ParseError::none);
    if (m.header.rcode == dns::rcode::noerror) return 0;
    if (m.additionals.empty() || m.additionals.back().type != dns::rr_type_tsig) return 0xffff;
    const auto& r = m.additionals.back().rdata;
    const std::size_t at = dns::hmac_sha256().wire().size() + 8;
    const std::size_t mac = std::size_t{r[at]} << 8 | r[at + 1];
    return static_cast<std::uint16_t>(r[at + 4 + mac] << 8 | r[at + 5 + mac]);
  }

  const std::string a = std::string(32, 'a'), b = std::string(32, 'b'), c = std::string(32, 'c');
  const manannan::test::SealingAdapters adapters;
  const HybridSealer sealer_a = adapters.hybrid(1), sealer_b = adapters.hybrid(2), sealer_c = adapters.hybrid(3);
  manannan::test::CountingEntropy entropy;
  dagda::test::Cluster cluster;
  std::optional<manannan::daemon::DagdaStore> port;  // outlives the zones
  std::optional<Zones> zones;
  FakeFiles files;
};

TEST_F(Roll, ARollSealsTheNextSecretOnlyToServingNodes) {
  claim_ini(*zones, name, a);
  EXPECT_FALSE(stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false));
  const auto k = key();
  ASSERT_TRUE(k.next);
  EXPECT_EQ(k.next->sealed.size(), 2u);
  EXPECT_TRUE(k.next->sealed.count(a) && k.next->sealed.count(b));
  EXPECT_FALSE(k.next->sealed.count(c));
  EXPECT_FALSE(k.next->id.empty());
  EXPECT_NE(k.next->id, k.id);
  EXPECT_EQ(k.next->staged, now);
  EXPECT_EQ(decode_update_next(encode_update_next(*k.next)), *k.next);
  const auto next = next_secret();
  EXPECT_EQ(next.size(), 32u);
  EXPECT_NE(next, current);
  // One roll at a time.
  EXPECT_THROW(stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false), RollRefused);
}

TEST_F(Roll, ARollKeepsTheKeysAlgorithmAndAHashLongSecret) {
  const std::string wide = "wide.example.com.";
  UpdateKey made{wide, "example.com.", "example.com.", 600, {}, "44556677"};
  made.algorithm = "hmac-sha512";
  const std::vector<std::uint8_t> secret(64, 0x66);
  for (const auto& n : {a, b}) made.sealed[n] = *seal_secret(sealer(n), secret, sealer(n).public_key(), update_key_context(wide, n));
  create_update_key(*zones, made);
  const auto next = stage_roll(*zones, "example.com", wide, sealer_a, serving(), entropy, now, true);
  ASSERT_TRUE(next);
  EXPECT_EQ(next->size(), 64u);
  EXPECT_EQ(read_update_keys(*zones, Zones::Bound{}).at(wide).algorithm, "hmac-sha512");
}

TEST_F(Roll, BothSecretsSignWhileARollIsStaged) {
  claim_ini(*zones, name, a);
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false);
  ASSERT_TRUE(key().next);
  EXPECT_EQ(signs(current), 0);
  EXPECT_EQ(signs(next_secret()), 0);
  EXPECT_EQ(signs(std::vector<std::uint8_t>(32, 1)), dns::tsig_error::badsig);
}

TEST_F(Roll, ARollCommitsOnlyWhenEveryClaimedIniHoldsTheNextSecret) {
  claim_ini(*zones, name, a);
  claim_ini(*zones, name, b);
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false);
  ASSERT_TRUE(key().next);
  const auto next = next_secret();
  const auto next_id = key().next->id;
  step(a);
  EXPECT_EQ(ini(a), ini_with(next));
  EXPECT_EQ(zones->values(roll_status_prefix, Zones::Bound{}).at(std::string(roll_status_prefix) + name + "/" + a), next_id + ": done");
  ASSERT_TRUE(key().next);
  const auto waiting = roll_report(*zones, name, {}, now, settings);
  EXPECT_EQ(waiting.state, RollReport::State::waiting);
  EXPECT_EQ(waiting.outstanding.size(), 1u);
  EXPECT_TRUE(waiting.outstanding.count(b));
  step(b);
  step(a);
  const auto k = key();
  EXPECT_FALSE(k.next);
  EXPECT_EQ(k.id, next_id);
  EXPECT_EQ(ini(b), ini_with(next));
  EXPECT_EQ(roll_report(*zones, name, {}, now, settings).state, RollReport::State::none);
}

// A node that stops serving mid-roll loses its sealing of the next secret
// as well as the current, so the commit cannot hand it the key again.
TEST_F(Roll, ANodeThatStopsServingMidRollLosesTheNextToo) {
  claim_ini(*zones, name, a);
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false);
  ASSERT_TRUE(key().next);
  ASSERT_TRUE(key().next->sealed.count(b));
  reseal_update_keys(*zones, a, sealer_a, {{a, sealer_a.public_key()}});
  EXPECT_FALSE(key().sealed.count(b));
  ASSERT_TRUE(key().next);
  EXPECT_FALSE(key().next->sealed.count(b));
  EXPECT_TRUE(key().next->sealed.count(a));
}

TEST_F(Roll, AnIniThatCannotBeWrittenStopsTheRollAndNamesTheNode) {
  claim_ini(*zones, name, a);
  claim_ini(*zones, name, b);
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false);
  ASSERT_TRUE(key().next);
  files.refuse.insert("/b.ini");
  step(a);
  step(b);
  step(a);
  ASSERT_TRUE(key().next);
  const auto report = roll_report(*zones, name, {}, now, settings);
  EXPECT_EQ(report.state, RollReport::State::stopped);
  ASSERT_TRUE(report.outstanding.count(b));
  EXPECT_NE(report.outstanding.at(b).find("writable by its group"), std::string::npos);
  EXPECT_FALSE(report.outstanding.count(a));
  EXPECT_EQ(signs(current), 0);
  EXPECT_EQ(signs(next_secret()), 0);
}

TEST_F(Roll, AClaimantSilentPastTheWindowStopsTheRoll) {
  claim_ini(*zones, name, a);
  claim_ini(*zones, name, b);
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false);
  ASSERT_TRUE(key().next);
  step(a);
  EXPECT_EQ(roll_report(*zones, name, {}, now + 599, settings).state, RollReport::State::waiting);
  const auto report = roll_report(*zones, name, {}, now + 601, settings);
  EXPECT_EQ(report.state, RollReport::State::stopped);
  ASSERT_TRUE(report.outstanding.count(b));
  EXPECT_NE(report.outstanding.at(b).find("silent"), std::string::npos);
  step(a, now + 601);
  EXPECT_TRUE(key().next);
}

TEST_F(Roll, ARetiredNodesClaimIsNotWaitedFor) {
  claim_ini(*zones, name, a);
  claim_ini(*zones, name, b);
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false);
  ASSERT_TRUE(key().next);
  const auto next_id = key().next->id;
  step(a, now, {b});
  step(a, now, {b});
  EXPECT_FALSE(key().next);
  EXPECT_EQ(key().id, next_id);
}

TEST_F(Roll, AnAbortedRollPutsEveryIniBack) {
  claim_ini(*zones, name, a);
  claim_ini(*zones, name, b);
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false);
  ASSERT_TRUE(key().next);
  const auto old_id = key().id;
  step(a);
  abort_roll(*zones, "example.com", name);
  EXPECT_EQ(roll_report(*zones, name, {}, now, settings).state, RollReport::State::aborting);
  step(a);
  step(b);
  step(a);
  EXPECT_EQ(ini(a), ini_with(current));
  EXPECT_EQ(ini(b), ini_with(current));
  EXPECT_FALSE(key().next);
  EXPECT_EQ(key().id, old_id);
  EXPECT_THROW(abort_roll(*zones, "example.com", name), RollRefused);
}

TEST_F(Roll, ACommittedRollLeavesTheOldSecretSigningNothing) {
  claim_ini(*zones, name, a);
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false);
  ASSERT_TRUE(key().next);
  const auto next = next_secret();
  step(a);
  step(a);
  ASSERT_FALSE(key().next);
  EXPECT_EQ(signs(next), 0);
  EXPECT_EQ(signs(current), dns::tsig_error::badsig);
  // Only the serving nodes hold the committed key.
  const auto k = key();
  EXPECT_EQ(k.sealed.size(), 2u);
  EXPECT_FALSE(k.sealed.count(c));
}

// Two sides of a partition each made the key: both secrets sign, and a roll,
// committed, leaves the name one again (Decision 172).
TEST_F(Roll, ACommittedRollLeavesOneSecretOfTwo) {
  const std::vector<std::uint8_t> theirs(32, 0x66);
  UpdateKey other{name, "example.com.", "example.com.", 600, {}, "00aa"};
  for (const auto& n : {a, b}) other.sealed[n] = *seal_secret(sealer(n), theirs, sealer(n).public_key(), update_key_context(name, n));
  zones->put_value(std::string(update_making_prefix) + other.id, encode_update_key(other));
  ASSERT_EQ(read_makings(*zones, Zones::Bound{}).size(), 2u);
  ASSERT_EQ(signs(current), 0);
  ASSERT_EQ(signs(theirs), 0);
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, true);
  const auto next = next_secret();
  commit_roll(*zones, "example.com", name);
  EXPECT_EQ(read_makings(*zones, Zones::Bound{}).size(), 1u);
  EXPECT_EQ(signs(next), 0);
  EXPECT_EQ(signs(current), dns::tsig_error::badsig);
  EXPECT_EQ(signs(theirs), dns::tsig_error::badsig);
}

// A roll another side ended, its end arriving whole: this node's ini holds a
// secret that signs nothing, and is given the current one, said once.
TEST_F(Roll, AnIniLeftWithADeadSecretIsWrittenBack) {
  claim_ini(*zones, name, a);
  claim_ini(*zones, name, b);
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false);
  const auto next = next_secret();
  step(a);
  ASSERT_EQ(ini(a), ini_with(next));
  zones->write_values({{std::string(update_next_prefix) + key().id, std::nullopt}});
  ASSERT_FALSE(key().next);
  files.refuse_writes.insert("/a.ini");
  EXPECT_EQ(step(a).size(), 1u);
  EXPECT_TRUE(step(a).empty());  // the same failure is not said again
  EXPECT_EQ(ini(a), ini_with(next));
  files.refuse_writes.clear();
  EXPECT_EQ(step(a).size(), 1u);
  EXPECT_EQ(ini(a), ini_with(current));
  EXPECT_TRUE(step(a).empty());
}

TEST_F(Roll, AKeyNoNodeClaimsIsRolledOnlyAsExternal) {
  EXPECT_THROW(stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false), RollRefused);
  EXPECT_FALSE(key().next);
  const auto given = stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, true);
  ASSERT_TRUE(given);
  EXPECT_EQ(*given, next_secret());
  EXPECT_TRUE(key().next->external);
}

TEST_F(Roll, AnExternalRollCommitsOnlyWhenTold) {
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, true);
  ASSERT_TRUE(key().next);
  const auto next_id = key().next->id;
  step(a);
  step(b);
  EXPECT_TRUE(key().next);
  commit_roll(*zones, "example.com", name);
  EXPECT_FALSE(key().next);
  EXPECT_EQ(key().id, next_id);
  // Told to commit what is not external: refused.
  claim_ini(*zones, name, a);
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false);
  ASSERT_TRUE(key().next);
  EXPECT_THROW(commit_roll(*zones, "example.com", name), RollRefused);
}

TEST_F(Roll, AStagedRollPastItsLifetimeAborts) {
  claim_ini(*zones, name, a);
  claim_ini(*zones, name, b);
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false);
  ASSERT_TRUE(key().next);
  const auto old_id = key().id;
  step(a);
  step(a, now + 3599);
  EXPECT_FALSE(key().next->aborting);
  step(a, now + 3601);
  step(a, now + 3602);
  EXPECT_FALSE(key().next);
  EXPECT_EQ(key().id, old_id);
  EXPECT_EQ(ini(a), ini_with(current));
}

TEST_F(Roll, AnAbortWaitsForEveryIniThatTookTheNextSecret) {
  claim_ini(*zones, name, a);
  claim_ini(*zones, name, b);
  claim_ini(*zones, name, c);  // silent: the roll cannot commit
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false);
  ASSERT_TRUE(key().next);
  step(a);
  step(b);
  abort_roll(*zones, "example.com", name);
  step(a);
  const auto report = roll_report(*zones, name, {}, now, settings);
  EXPECT_EQ(report.state, RollReport::State::aborting);
  EXPECT_EQ(report.outstanding.size(), 1u);
  EXPECT_TRUE(report.outstanding.count(b));
  EXPECT_TRUE(key().next);
  step(b);
  step(a);
  EXPECT_FALSE(key().next);
  EXPECT_EQ(ini(b), ini_with(current));
}

// An ini that took the next secret and cannot be written back on an abort is
// said, keeps the abort waiting, and is put back once it can be written.
TEST_F(Roll, AnIniThatCannotBePutBackIsSaidAndTheAbortWaitsForIt) {
  claim_ini(*zones, name, a);
  claim_ini(*zones, name, b);
  claim_ini(*zones, name, c);  // silent: the roll cannot commit
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false);
  ASSERT_TRUE(key().next);
  const auto next = next_secret();
  step(a);
  step(b);
  ASSERT_EQ(ini(b), ini_with(next));
  abort_roll(*zones, "example.com", name);
  files.refuse_writes.insert("/b.ini");
  const auto lines = step(b);
  EXPECT_TRUE(std::any_of(lines.begin(), lines.end(), [](const std::string& line) {
    return line.find("cannot be put back: the disk is full") != std::string::npos;
  })) << testing::PrintToString(lines);
  EXPECT_EQ(ini(b), ini_with(next));
  step(a);
  step(a);
  EXPECT_TRUE(key().next);
  files.refuse_writes.clear();
  step(b);
  step(a);
  EXPECT_FALSE(key().next);
  EXPECT_EQ(ini(b), ini_with(current));
}

// A status is peer input: one carrying an earlier roll's id, an unknown
// state, or more than a status holds counts as absent, toward neither the
// commit nor the end of an abort, and nothing is thrown.
TEST_F(Roll, AStatusFromAnEarlierRollCountsForNothing) {
  claim_ini(*zones, name, a);
  claim_ini(*zones, name, b);
  claim_ini(*zones, name, c);  // silent: b taking the next does not commit it
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false);
  ASSERT_TRUE(key().next);
  const auto old_id = key().id, next_id = key().next->id;
  const auto status_b = std::string(roll_status_prefix) + name + "/" + b;
  step(a);
  for (const auto& said : {old_id + ": done", next_id + ": dancing", next_id + "0: done", next_id + ": done" + std::string(4096, ' '), std::string()}) {
    zones->put_value(status_b, said);
    EXPECT_NO_THROW(step(a)) << said.size();
    EXPECT_TRUE(key().next) << said.size();
    const auto report = roll_report(*zones, name, {}, now, settings);
    EXPECT_EQ(report.state, RollReport::State::waiting) << said.size();
    EXPECT_TRUE(report.outstanding.count(b)) << said.size();
  }
  step(b);
  abort_roll(*zones, "example.com", name);
  step(a);
  zones->put_value(status_b, old_id + ": restored");
  step(a);
  EXPECT_TRUE(key().next);
  EXPECT_EQ(roll_report(*zones, name, {}, now, settings).state, RollReport::State::aborting);
}

// Over a whole roll, stopped, aborted and rolled again to its commit, no
// secret, in base64 or hex, is in a line, a status or claim, or a report.
TEST_F(Roll, NoSecretIsInAnyLineStatusOrReport) {
  std::vector<std::string> said;
  const auto take = [&](std::vector<std::string> lines) { said.insert(said.end(), lines.begin(), lines.end()); };
  const auto report = [&] {
    for (const auto& [node, why] : roll_report(*zones, name, {}, now, settings).outstanding) said.push_back(why);
  };
  claim_ini(*zones, name, a);
  claim_ini(*zones, name, b);
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false);
  ASSERT_TRUE(key().next);
  const auto first = next_secret();
  files.refuse.insert("/b.ini");
  take(step(a));
  take(step(b));
  report();
  abort_roll(*zones, "example.com", name);
  take(step(a));
  report();
  files.refuse.clear();
  take(step(b));  // b puts its ini back too, and the abort ends
  stage_roll(*zones, "example.com", name, sealer_a, serving(), entropy, now, false);
  ASSERT_TRUE(key().next);
  const auto second = next_secret();
  take(step(a));
  report();
  take(step(b));
  take(step(a));
  ASSERT_FALSE(key().next);
  for (const auto& prefix : {roll_status_prefix, roll_claim_prefix})
    for (const auto& [k, v] : zones->values(prefix, Zones::Bound{})) said.push_back(k + "=" + v);
  ASSERT_FALSE(said.empty());
  for (const auto& secret : {current, first, second})
    for (const auto& line : said) {
      EXPECT_EQ(line.find(dannan::encoding::base64(secret)), std::string::npos) << line;
      EXPECT_EQ(line.find(hex(secret)), std::string::npos) << line;
    }
}

TEST(CertbotIni, ARewriteChangesOnlyTheSecretLine) {
  const std::string ini = "# certbot\n\ndns_rfc2136_server = 192.0.2.1\n; a comment\ndns_rfc2136_secret = b2xk\ndns_rfc2136_algorithm = HMAC-SHA256\n";
  EXPECT_EQ(rewrite_certbot_secret(ini, "bmV3"),
            "# certbot\n\ndns_rfc2136_server = 192.0.2.1\n; a comment\ndns_rfc2136_secret = bmV3\ndns_rfc2136_algorithm = HMAC-SHA256\n");
  // Spacing as certbot accepts it, and no final newline.
  EXPECT_EQ(rewrite_certbot_secret("dns_rfc2136_name=k\ndns_rfc2136_secret=b2xk", "bmV3"), "dns_rfc2136_name=k\ndns_rfc2136_secret = bmV3");
}

TEST(CertbotIni, AnIniWithoutASecretLineIsAFailure) {
  EXPECT_THROW(rewrite_certbot_secret("dns_rfc2136_name = k\n", "bmV3"), std::invalid_argument);
  EXPECT_THROW(rewrite_certbot_secret("# dns_rfc2136_secret = b2xk\n", "bmV3"), std::invalid_argument);
  EXPECT_THROW(rewrite_certbot_secret("dns_rfc2136_secret = a\ndns_rfc2136_secret = b\n", "bmV3"), std::invalid_argument);
}

// The real adapter: owned by the owner, writable by no one else, no symlink;
// a replacement is whole and 0600.
TEST(CertbotIni, AFileNotSafelyOursIsRefused) {
  namespace fs = std::filesystem;
  const auto dir = fs::temp_directory_path() / ("manannan-secret-files-" + std::to_string(::getpid()));
  fs::remove_all(dir);
  fs::create_directory(dir);
  fs::permissions(dir, fs::perms::owner_all);
  const auto path = dir / "acme.ini";
  std::ofstream(path) << "dns_rfc2136_secret = b2xk\n";
  fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write);
  PosixSecretFiles files(::getuid());

  EXPECT_EQ(files.read(path), "dns_rfc2136_secret = b2xk\n");
  files.replace(path, "dns_rfc2136_secret = bmV3\n");
  EXPECT_EQ(files.read(path), "dns_rfc2136_secret = bmV3\n");
  struct stat st{};
  ASSERT_EQ(::stat(path.c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0777, 0600u);
  EXPECT_EQ(std::distance(fs::directory_iterator(dir), fs::directory_iterator()), 1);

  // Another owner.
  PosixSecretFiles others(::getuid() + 1);
  EXPECT_THROW(others.read(path), SecretFileRefused);
  EXPECT_THROW(others.replace(path, "x"), SecretFileRefused);
  // Group-writable.
  fs::permissions(path, fs::perms::group_write, fs::perm_options::add);
  EXPECT_THROW(files.read(path), SecretFileRefused);
  EXPECT_THROW(files.replace(path, "x"), SecretFileRefused);
  fs::permissions(path, fs::perms::group_write, fs::perm_options::remove);
  // A symlink.
  const auto link = dir / "link.ini";
  fs::create_symlink(path, link);
  EXPECT_THROW(files.read(link), SecretFileRefused);
  EXPECT_THROW(files.replace(link, "x"), SecretFileRefused);
  // A directory others may write.
  fs::permissions(dir, fs::perms::others_write | fs::perms::others_exec, fs::perm_options::add);
  EXPECT_THROW(files.read(path), SecretFileRefused);
  EXPECT_THROW(files.replace(path, "x"), SecretFileRefused);
  fs::permissions(dir, fs::perms::owner_all);
  EXPECT_EQ(files.read(path), "dns_rfc2136_secret = bmV3\n");
  fs::remove_all(dir);
}

// A node keeps the claims of the inis it is configured with, and withdraws
// any other of its own, never another node's.
TEST_F(Roll, KeptClaimsAreThisNodesInisAloneAndNoOtherNodesAreTouched) {
  claim_ini(*zones, "old.example.com.", a);
  claim_ini(*zones, "old.example.com.", b);
  keep_claims(*zones, {name}, a);
  const auto claims = zones->values(roll_claim_prefix, Zones::Bound{});
  EXPECT_EQ(claims.count(roll_claim_prefix + name + "/" + a), 1u);
  EXPECT_EQ(claims.count(std::string(roll_claim_prefix) + "old.example.com./" + a), 0u);
  EXPECT_EQ(claims.count(std::string(roll_claim_prefix) + "old.example.com./" + b), 1u);
  const auto version = zones->held(roll_claim_prefix + name + "/" + a, Zones::Bound{})->version();
  keep_claims(*zones, {name}, a);
  EXPECT_EQ(zones->held(roll_claim_prefix + name + "/" + a, Zones::Bound{})->version(), version);
  keep_claims(*zones, {}, a);
  EXPECT_FALSE(zones->held(roll_claim_prefix + name + "/" + a, Zones::Bound{}));
}

// The configuration's update_keys block: names as the store keys them, an
// absolute path each, and every other form refused, naming what is wrong.
TEST(UpdateKeyInis, ReadsTheBlockAndRefusesEveryOtherForm) {
  EXPECT_TRUE(update_key_inis(YAML::Load("manannan: {}")).empty());
  EXPECT_TRUE(update_key_inis(YAML::Load("update_keys:")).empty());
  const auto inis = update_key_inis(YAML::Load("update_keys:\n  Acme.Example.COM: {certbot_ini: /var/lib/manannan/certbot/./acme.ini}\n"));
  ASSERT_EQ(inis.size(), 1u);
  EXPECT_EQ(inis.at("acme.example.com."), std::filesystem::path("/var/lib/manannan/certbot/acme.ini"));
  const auto refused = [](const std::string& text) {
    try {
      (void)update_key_inis(YAML::Load(text));
    } catch (const std::runtime_error& error) {
      return std::string(error.what());
    }
    return std::string();
  };
  EXPECT_NE(refused("update_keys: [a]").find("mapping"), std::string::npos);
  EXPECT_NE(refused("update_keys: {'bad..name': {certbot_ini: /a.ini}}").find("bad..name"), std::string::npos);
  EXPECT_NE(refused("update_keys: {a.: /a.ini}").find("update_keys.a. must be a mapping"), std::string::npos);
  EXPECT_NE(refused("update_keys: {a.: {certbot_ini: /a.ini, secret: x}}").find("'secret' is not a setting"), std::string::npos);
  EXPECT_NE(refused("update_keys: {a.: {certbot_ini: a.ini}}").find("absolute"), std::string::npos);
  EXPECT_NE(refused("update_keys: {a.: {}}").find("absolute"), std::string::npos);
  EXPECT_NE(refused("update_keys: {a.: {certbot_ini: /a.ini}, A: {certbot_ini: /b.ini}}").find("twice"), std::string::npos);
  EXPECT_NE(refused("update_keys: {a.: {certbot_ini: /x.ini}, b.: {certbot_ini: /x.ini}}").find("both a. and b."), std::string::npos);
}

}  // namespace
