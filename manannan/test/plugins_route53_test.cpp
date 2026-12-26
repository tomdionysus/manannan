//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The aws_route53 registry. Configuration: records across zones with
// normalised names, the credential cascade (base block, AWS_* environment,
// complete per-record blocks, ${NAME} expansion) and every refusal. Requests,
// on a fake Requester and a fixed wall clock: the signed GET that finds the
// record's A value among other sets, the UPSERT that sets it, error statuses,
// a failed exchange and an answer past its cap.

#include <gtest/gtest.h>

#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "aws_route53.h"
#include "fixtures/crypto.h"
#include "fixtures/requester.h"
#include "fixtures/support.h"
#include "fixtures/tls_server.h"
#include "fixtures/tls_tuning.h"
#include "manannan/version.h"
#include "route53_response.h"

namespace {
using manannan::aws::AwsRoute53;
using manannan::test::AnswerThread;
using manannan::test::contains;
using manannan::test::FakeRequester;
using manannan::test::HttpAnswer;
using manannan::test::RecordingLogger;
using manannan::test::respond;

const std::string base_credentials = "    credentials: {access_key_id: AKIDBASE, secret_access_key: base}\n";

using manannan::test::FakeEnvironment;

// 2015-08-30T12:36:00Z, always.
class FixedWall final : public dannan::contract::WallClock {
 public:
  uint64_t unix_ms() const noexcept override { return 1440938160000; }
};

std::string header(dannan::http::ClientRequest request, const char* name) { return std::string(request.headers[name]); }

class Route53 : public ::testing::Test {
 protected:
  manannan::aws::Settings settings_of(const std::string& settings) {
    return manannan::aws::read_settings(YAML::Load("registry:\n  aws_route53:\n" + settings)["registry"]["aws_route53"], environment);
  }

  std::unique_ptr<AwsRoute53> create(const std::string& settings) {
    return std::make_unique<AwsRoute53>(settings_of(settings), http, answers.executor(), wall, manannan::aws::Signing{ports.sha256, ports.hmac_sha256}, logger);
  }

  std::vector<std::string> records(const std::string& settings) { return create(settings)->records(); }

  std::string error(const std::string& settings) {
    try {
      (void)create(settings);
    } catch (const std::exception& failure) {
      return failure.what();
    }
    return {};
  }

  manannan::test::Sha256Ports ports;
  std::shared_ptr<RecordingLogger> logger = std::make_shared<RecordingLogger>();
  FakeEnvironment environment;
  FixedWall wall;
  AnswerThread answers;
  std::optional<HttpAnswer> answer;  // none: status and list_body
  int status = 200;
  std::string list_body;
  FakeRequester http{[this](const auto&) { return answer ? *answer : respond(static_cast<unsigned>(status), list_body); }};
};

TEST_F(Route53, ManagesRecordsAcrossZonesWithNormalisedNames) {
  EXPECT_EQ(records(base_credentials + "    records:\n"
                                       "      - {name: Host.Example.Net., hosted_zone_id: /hostedzone/Z111}\n"
                                       "      - {name: node.example.org, hosted_zone_id: Z222, ttl: 300}\n"),
            (std::vector<std::string>{"host.example.net", "node.example.org"}));
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "record host.example.net in zone Z111 with TTL 60"));
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "record node.example.org in zone Z222 with TTL 300"));
}

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedsNoBase) {
  EXPECT_EQ(records("    records:\n"
                    "      - name: node.example.org\n"
                    "        hosted_zone_id: Z222\n"
                    "        credentials: {access_key_id: AKIDOWN, secret_access_key: own}\n")
                .size(),
            1u);
}

TEST_F(Route53, BaseCredentialsFallBackToTheEnvironment) {
  const std::string settings = "    records:\n      - {name: a.example.com, hosted_zone_id: Z1}\n";
  const auto refused = error(settings);
  EXPECT_TRUE(contains(refused, "a.example.com") && contains(refused, "no credentials")) << refused;
  environment.variables = {{"AWS_ACCESS_KEY_ID", "AKIDENV"}, {"AWS_SECRET_ACCESS_KEY", "env"}};
  EXPECT_EQ(records(settings).size(), 1u);
  EXPECT_EQ(records("    credentials: {session_token: only}\n" + settings).size(), 1u);
}

TEST_F(Route53, PerRecordCredentialsNeverBorrowFromTheBase) {
  EXPECT_TRUE(contains(error(base_credentials + "    records:\n"
                                                "      - name: a.example.com\n"
                                                "        hosted_zone_id: Z1\n"
                                                "        credentials: {access_key_id: AKIDOWN}\n"),
                       "credentials need access_key_id and secret_access_key"));
}

TEST_F(Route53, ExpandsEnvironmentReferences) {
  const std::string settings =
      "    records:\n"
      "      - name: a.example.com\n"
      "        hosted_zone_id: Z1\n"
      "        credentials: {access_key_id: '${MANANNAN_TEST_KEY}', secret_access_key: '${MANANNAN_TEST_SECRET}'}\n";
  environment.variables = {{"MANANNAN_TEST_KEY", "AKIDVAR"}, {"MANANNAN_TEST_SECRET", "var"}};
  EXPECT_EQ(records(settings).size(), 1u);
  environment.variables.erase("MANANNAN_TEST_SECRET");
  EXPECT_TRUE(contains(error(settings), "credentials need"));
  // Only the whole value is a reference.
  EXPECT_EQ(records("    records:\n"
                    "      - name: a.example.com\n"
                    "        hosted_zone_id: Z1\n"
                    "        credentials: {access_key_id: 'x${MANANNAN_TEST_KEY}', secret_access_key: '${}'}\n")
                .size(),
            1u);
}

TEST_F(Route53, RefusesConfigurationMistakes) {
  const std::string one = "    records:\n      - {name: a.example.com, hosted_zone_id: Z1}\n";
  const std::vector<std::pair<std::string, std::string>> cases{
      {"    other: 1\n" + one, "unknown setting 'other'"},
      {"    hosted_zone_id: Z1\n    record_name: a.example.com\n", "set hosted_zone_id and name on each entry"},
      {"    endpoint: http://host/path\n" + one, "'endpoint' must be a host name"},
      {"    endpoint: 'http://'\n" + one, "'endpoint' must be a host name"},
      {"    endpoint: [a]\n" + one, "'endpoint' must be a single value"},
      {"    signing_region: ''\n" + one, "signing_region must be set"},
      {"    timeout_seconds: 0\n" + one, "timeout_seconds must be positive"},
      {"    ttl: soon\n" + one, "'ttl' must be a positive number"},
      {"    records: []\n", "'records' must list at least one record"},
      {"    records: a.example.com\n", "'records' must list at least one record"},
      {"    records: [a.example.com]\n", "records[0] must be a mapping"},
      {"    records:\n      - {name: a.example.com, hosted_zone: Z1}\n", "unknown setting 'hosted_zone'"},
      {"    records:\n      - {hosted_zone_id: Z1}\n", "'name' is required"},
      {"    records:\n      - {name: '.', hosted_zone_id: Z1}\n", "'name' is empty"},
      {"    records:\n      - {name: a.example.com, hosted_zone_id: /hostedzone/}\n", "'hosted_zone_id' is empty"},
      {"    records:\n      - {name: [a], hosted_zone_id: Z1}\n", "'name' must be a single value"},
      {"    records:\n      - {name: a.example.com, hosted_zone_id: Z1, ttl: 0}\n", "'ttl' must be a positive"},
      {"    records:\n      - {name: a.example.com, hosted_zone_id: Z1}\n      - {name: A.example.com., hosted_zone_id: Z2}\n",
       "record a.example.com is listed twice"},
  };
  for (const auto& [settings, expected] : cases) {
    const auto refused = error(base_credentials + settings);
    EXPECT_TRUE(contains(refused, expected)) << settings << "gave: " << refused;
  }
  EXPECT_TRUE(contains(error("    5\n"), "registry.aws_route53 must be a mapping"));
  EXPECT_TRUE(contains(error("    credentials: AKID\n" + one), "'credentials' must be a mapping"));
  EXPECT_TRUE(contains(error("    credentials: {key: x}\n" + one), "credentials: unknown setting 'key'"));
}

class Route53Requests : public Route53 {
 protected:
  AwsRoute53& registry(const std::string& extra = "", const std::string& credentials = base_credentials) {
    made = create("    endpoint: https://route53.test\n" + credentials + extra +
                  "    records:\n"
                  "      - {name: a.example.com, hosted_zone_id: /hostedzone/Z1, ttl: 300}\n"
                  "      - {name: '*.example.com', hosted_zone_id: Z1}\n");
    return *made;
  }

  std::unique_ptr<AwsRoute53> made;
};

std::string record_set(const std::string& name, const std::string& type, const std::string& value) {
  return "<ResourceRecordSet><Name>" + name + "</Name><Type>" + type + "</Type><TTL>60</TTL><ResourceRecords><ResourceRecord><Value>" + value +
         "</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>";
}

TEST_F(Route53Requests, ReadsTheARecordAmongOtherSets) {
  list_body = "<ListResourceRecordSetsResponse><ResourceRecordSets>" + record_set("a.example.co.", "A", "192.0.2.9") +
              record_set("a.example.com.", "TXT", "&quot;text&quot;") + record_set("A.Example.Com.", "A", "192.0.2.1&amp;lt;") +
              "</ResourceRecordSets></ListResourceRecordSetsResponse>";
  EXPECT_EQ(registry().get_value("a.example.com"), "192.0.2.1&lt;");

  const auto requests = http.requests();
  ASSERT_EQ(requests.size(), 1u);
  EXPECT_EQ(requests[0].method, dannan::http::Verb::get);
  EXPECT_EQ(requests[0].url, "https://route53.test/2013-04-01/hostedzone/Z1/rrset?maxitems=1&name=a.example.com.&type=A");
  EXPECT_EQ(header(requests[0], "x-amz-date"), "20150830T123600Z");  // the wall clock's
  EXPECT_TRUE(contains(header(requests[0], "Authorization"), "AWS4-HMAC-SHA256 Credential=AKIDBASE/20150830/us-east-1/route53/aws4_request"));
  EXPECT_EQ(header(requests[0], "x-amz-content-sha256"), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  EXPECT_EQ(header(requests[0], "x-amz-security-token"), "");
  EXPECT_EQ(header(requests[0], "User-Agent"), std::string("Manannan/") + manannan::version);
  EXPECT_EQ(http.deadlines()[0], std::chrono::seconds(10));
}

TEST_F(Route53Requests, DecodesEscapedNames) {
  list_body = record_set("\\052.example.com.", "A", "192.0.2.5");
  EXPECT_EQ(registry().get_value("*.example.com"), "192.0.2.5");
  EXPECT_TRUE(http.requests()[0].url.ends_with("?maxitems=1&name=%2A.example.com.&type=A"));
}

TEST_F(Route53Requests, AnAbsentRecordIsEmpty) {
  list_body = "<ListResourceRecordSetsResponse><ResourceRecordSets>" + record_set("b.example.com.", "A", "192.0.2.9") +
              "<ResourceRecordSet><Name>a.example.com.</Name><Type>A</Type><AliasTarget/></ResourceRecordSet>" +
              "<ResourceRecordSet><Type>A</Type></ResourceRecordSet>" + record_set("trailing\\05", "A", "1") +
              "</ResourceRecordSets></ListResourceRecordSetsResponse>";
  EXPECT_EQ(registry().get_value("a.example.com"), "");
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "a.example.com has no A record"));
}

TEST_F(Route53Requests, UpsertsTheRecordWithItsTtl) {
  registry("    signing_region: eu-west-1\n    timeout_seconds: 3\n").set_value("a.example.com", "<&>\"'");
  const auto requests = http.requests();
  ASSERT_EQ(requests.size(), 1u);
  EXPECT_EQ(requests[0].method, dannan::http::Verb::post);
  EXPECT_EQ(requests[0].url, "https://route53.test/2013-04-01/hostedzone/Z1/rrset/");
  EXPECT_EQ(header(requests[0], "Content-Type"), "application/xml");
  EXPECT_TRUE(contains(header(requests[0], "Authorization"), "/eu-west-1/route53/aws4_request"));
  EXPECT_EQ(http.deadlines()[0], std::chrono::seconds(3));
  EXPECT_EQ(requests[0].body,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
            "<ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\">"
            "<ChangeBatch><Changes><Change><Action>UPSERT</Action><ResourceRecordSet><Name>a.example.com.</Name>"
            "<Type>A</Type><TTL>300</TTL><ResourceRecords><ResourceRecord><Value>&lt;&amp;&gt;&quot;&apos;</Value>"
            "</ResourceRecord></ResourceRecords></ResourceRecordSet></Change></Changes></ChangeBatch>"
            "</ChangeResourceRecordSetsRequest>");
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "Route 53 accepted the update for a.example.com"));
}

TEST_F(Route53Requests, SendsTheSessionToken) {
  list_body = record_set("a.example.com.", "A", "192.0.2.1");
  EXPECT_EQ(registry("", "    credentials: {access_key_id: AKIDTMP, secret_access_key: tmp, session_token: TOKEN}\n").get_value("a.example.com"), "192.0.2.1");
  const auto request = http.requests().at(0);
  EXPECT_EQ(header(request, "x-amz-security-token"), "TOKEN");
  EXPECT_TRUE(contains(header(request, "Authorization"), "Credential=AKIDTMP/"));
  EXPECT_TRUE(contains(header(request, "Authorization"), "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token,"));
}

TEST_F(Route53Requests, NeverLogsTheSecrets) {
  list_body = record_set("a.example.com.", "A", "192.0.2.1");
  auto& plugin = registry("", "    credentials: {access_key_id: AKIDTMP, secret_access_key: S3CR3T-KEY, session_token: S3CR3T-TOKEN}\n");
  EXPECT_EQ(plugin.get_value("a.example.com"), "192.0.2.1");
  plugin.set_value("a.example.com", "192.0.2.2");
  ASSERT_EQ(http.requests().size(), 2u);
  for (const auto level : {manannan::loggers::DEBUG, manannan::loggers::INFO, manannan::loggers::WARN, manannan::loggers::ERROR})
    for (const auto& line : logger->at(level)) EXPECT_FALSE(contains(line, "S3CR3T")) << line;
  EXPECT_FALSE(logger->at(manannan::loggers::DEBUG).empty());
}

TEST_F(Route53Requests, ReportsErrorStatusesWithTheirBody) {
  status = 400;
  list_body = "<ErrorResponse>InvalidChangeBatch</ErrorResponse>";
  auto& plugin = registry();
  try {
    (void)plugin.get_value("a.example.com");
    FAIL();
  } catch (const std::runtime_error& failure) {
    EXPECT_STREQ(failure.what(), "Route 53 returned HTTP 400: <ErrorResponse>InvalidChangeBatch</ErrorResponse>");
  }
  status = 301;
  EXPECT_THROW(plugin.set_value("a.example.com", "192.0.2.1"), std::runtime_error);
}

TEST_F(Route53Requests, RefusesAnAnswerPastItsCap) {
  list_body = std::string(manannan::aws::max_response_bytes + 1, ' ');
  try {
    (void)registry().get_value("a.example.com");
    FAIL();
  } catch (const std::runtime_error& failure) {
    EXPECT_EQ(std::string(failure.what()), "Route 53 answer longer than " + std::to_string(manannan::aws::max_response_bytes) + " bytes");
  }
}

TEST_F(Route53Requests, ReportsAFailedExchange) {
  answer = HttpAnswer::failure(dannan::contract::Fault::unavailable, "nothing answered");
  try {
    (void)registry().get_value("a.example.com");
    FAIL();
  } catch (const std::runtime_error& failure) {
    EXPECT_STREQ(failure.what(), "Route 53 request failed: nothing answered");
  }
}

TEST_F(Route53Requests, AllowsRsaForThisConnectionAlone) {
  // Route 53 serves only RSA certificates: an external system that forces it,
  // taken under aws.route53 with the hybrid group still offered first.
  const auto roots = std::make_shared<const dannan::listen::ClientTrust>(
      manannan::test::write_file(manannan::test::work_directory("route53-roots") / "root.pem",
                                 manannan::test::TestChain(manannan::test::KeyKind::ecdsa, manannan::test::KeyKind::ecdsa).root_pem()));
  const auto options = manannan::aws::client_options(manannan::aws::Settings{}, manannan::test::suite_tuning(std::make_shared<manannan::test::RecordingSink>()),
                                                     manannan::test::relaxation(manannan::aws::relaxation_name, manannan::aws::relaxation_allows), roots);
  EXPECT_TRUE(options.tls.allow_rsa);
  EXPECT_EQ(options.tls.trust, roots);
  EXPECT_EQ(options.answer_limit, manannan::aws::max_response_bytes);
  EXPECT_EQ(options.tls.tuning.groups, "X25519MLKEM768:X25519");
  EXPECT_EQ(options.tls.tuning.signature_algorithms, "mldsa65:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pkcs1_sha256");
  ASSERT_TRUE(options.tls.tuning.classical.groups);
  ASSERT_TRUE(options.tls.tuning.classical.peer);
  EXPECT_EQ(options.tls.tuning.classical.peer->name, "aws.route53");
  EXPECT_FALSE(options.tls.tuning.classical.peer->refuse);
}

TEST(Route53Response, DecodesOnlyValidOctalEscapes) {
  using manannan::aws::decode_dns_name;
  EXPECT_EQ(decode_dns_name("\\052.Example.COM."), "*.example.com.");
  EXPECT_EQ(decode_dns_name("\\101"), "a");  // decoded, then lower case
  EXPECT_EQ(decode_dns_name("\\999.\\400.\\08x"), "\\999.\\400.\\08x");
  EXPECT_EQ(decode_dns_name("end\\05"), "end\\05");
}

TEST(Route53Response, UnescapesTheFivePredefinedEntitiesOnce) {
  EXPECT_EQ(manannan::aws::xml_unescape("&lt;&gt;&quot;&apos;&amp;lt;&unknown;"), "<>\"'&lt;&unknown;");
}

TEST(Route53Response, FindsTheFirstARecordSetWithTheName) {
  using manannan::aws::find_a_record;
  EXPECT_EQ(find_a_record("<ResourceRecordSet><Name>a.example.com.</Name><Type>A</Type><ResourceRecords><ResourceRecord>\n  <Value>192.0.2.1</Value>"
                          "</ResourceRecord></ResourceRecords></ResourceRecordSet>",
                          "a.example.com."),
            "192.0.2.1");
  // An empty name or value, a value not first in its record, and an unclosed set are not answers.
  EXPECT_EQ(find_a_record("<ResourceRecordSet><Name></Name><Name>a.example.com.</Name><Type>A</Type><ResourceRecord><Value></Value></ResourceRecord>"
                          "<ResourceRecord>x<Value>192.0.2.2</Value></ResourceRecord><ResourceRecord><Value>192.0.2.3</Value></ResourceRecord>"
                          "</ResourceRecordSet><ResourceRecordSet><Name>a.example.com.</Name>",
                          "a.example.com."),
            "192.0.2.3");
  EXPECT_EQ(find_a_record("", "a.example.com."), std::nullopt);
}

TEST_F(Route53Requests, RefusesUnknownRecords) {
  auto& plugin = registry();
  EXPECT_THROW((void)plugin.get_value("b.example.com"), std::runtime_error);
  EXPECT_THROW(plugin.set_value("b.example.com", "192.0.2.1"), std::runtime_error);
  EXPECT_TRUE(http.requests().empty());
}

TEST_F(Route53, AcceptsAnHttpsEndpointWithAPort) {
  EXPECT_EQ(
      records("    endpoint: https://route53.example.test:8443/\n" + base_credentials + "    records:\n      - {name: a.example.com, hosted_zone_id: Z1}\n")
          .size(),
      1u);
}
TEST_F(Route53Requests, KeepsTheFamiliesItIsGiven) {
  auto& plain = registry();
  EXPECT_EQ(plain.families("a.example.com"), (std::vector<manannan::AddressFamily>{manannan::AddressFamily::ipv4}));
  auto& both = registry("    families: [ipv4, ipv6]\n");
  EXPECT_EQ(both.families("a.example.com"), (std::vector<manannan::AddressFamily>{manannan::AddressFamily::ipv4, manannan::AddressFamily::ipv6}));
  EXPECT_THROW((void)both.families("nothing.example.com"), std::runtime_error);
}

TEST_F(Route53Requests, ReadsAndUpsertsAaaaRecords) {
  list_body = "<ListResourceRecordSetsResponse><ResourceRecordSets>" + record_set("a.example.com.", "A", "192.0.2.1") +
              record_set("a.example.com.", "AAAA", "2001:db8::1") + "</ResourceRecordSets></ListResourceRecordSetsResponse>";
  auto& plugin = registry("    families: [ipv6]\n");
  EXPECT_EQ(plugin.get_address("a.example.com", manannan::AddressFamily::ipv6), "2001:db8::1");
  EXPECT_EQ(plugin.get_address("a.example.com", manannan::AddressFamily::ipv4), "192.0.2.1");  // A is still readable
  plugin.set_address("a.example.com", manannan::AddressFamily::ipv6, "2001:db8::2");
  const auto requests = http.requests();
  ASSERT_EQ(requests.size(), 3u);
  EXPECT_TRUE(requests[0].url.ends_with("?maxitems=1&name=a.example.com.&type=AAAA"));
  EXPECT_TRUE(requests[1].url.ends_with("?maxitems=1&name=a.example.com.&type=A"));
  EXPECT_TRUE(contains(requests[2].body, "<Type>AAAA</Type><TTL>300</TTL><ResourceRecords><ResourceRecord><Value>2001:db8::2</Value>"));
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "a.example.com AAAA is registered as 2001:db8::1"));
  list_body = record_set("a.example.com.", "A", "192.0.2.1");
  EXPECT_EQ(plugin.get_address("a.example.com", manannan::AddressFamily::ipv6), "");
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "a.example.com has no AAAA record"));
}

TEST_F(Route53, RefusesFamiliesItDoesNotKnow) {
  const std::vector<std::pair<std::string, std::string>> cases{
      {"    records:\n      - {name: a.example.com, hosted_zone_id: Z1, families: [ipv5]}\n", "unknown family 'ipv5' (ipv4 or ipv6)"},
      {"    records:\n      - {name: a.example.com, hosted_zone_id: Z1, families: [ipv4, ipv4]}\n", "family 'ipv4' listed twice"},
      {"    records:\n      - {name: a.example.com, hosted_zone_id: Z1, families: []}\n", "'families' must list ipv4, ipv6 or both"},
      {"    families: ipv6\n    records:\n      - {name: a.example.com, hosted_zone_id: Z1}\n", "'families' must list ipv4, ipv6 or both"},
  };
  for (const auto& [settings, expected] : cases) {
    const auto refused = error(base_credentials + settings);
    EXPECT_TRUE(contains(refused, expected)) << settings << "gave: " << refused;
  }
}

TEST(Route53Response, FindsTheRecordSetOfTheType) {
  const std::string body = record_set("a.example.com.", "A", "192.0.2.1") + record_set("a.example.com.", "AAAA", "2001:db8::1");
  EXPECT_EQ(manannan::aws::find_record(body, "a.example.com.", "AAAA"), "2001:db8::1");
  EXPECT_EQ(manannan::aws::find_record(body, "a.example.com.", "A"), "192.0.2.1");
  EXPECT_FALSE(manannan::aws::find_record(body, "a.example.com.", "TXT"));
}

// A removed record deleted at Route 53 (F4): only a set that holds exactly
// what this node maintained, as Route 53 holds it (its TTL with it); a set
// not there, or a zone not there, is absent; another set is left alone.
std::string record_set_of(const std::string& name, const std::string& type, unsigned ttl, const std::vector<std::string>& values) {
  std::string out = "<ResourceRecordSet><Name>" + name + "</Name><Type>" + type + "</Type><TTL>" + std::to_string(ttl) + "</TTL><ResourceRecords>";
  for (const auto& value : values) out += "<ResourceRecord><Value>" + value + "</Value></ResourceRecord>";
  return out + "</ResourceRecords></ResourceRecordSet>";
}

TEST_F(Route53Requests, RemovesOnlyTheSetItMaintained) {
  using Outcome = manannan::Removal::Outcome;
  const std::map<manannan::AddressFamily, std::string> maintained{{manannan::AddressFamily::ipv4, "192.0.2.1"}};
  auto& plugin = registry();

  // The set as it was kept: deleted as Route 53 holds it, with its own TTL.
  list_body = record_set_of("a.example.com.", "A", 120, {"192.0.2.1"});
  const auto removed = plugin.remove("a.example.com", maintained);
  EXPECT_EQ(removed.outcome, Outcome::removed);
  auto requests = http.requests();
  ASSERT_EQ(requests.size(), 2u);
  EXPECT_TRUE(requests[0].url.ends_with("?maxitems=1&name=a.example.com.&type=A"));
  EXPECT_EQ(requests[1].method, dannan::http::Verb::post);
  EXPECT_EQ(requests[1].url, "https://route53.test/2013-04-01/hostedzone/Z1/rrset/");
  EXPECT_TRUE(contains(requests[1].body,
                       "<Action>DELETE</Action><ResourceRecordSet><Name>a.example.com.</Name><Type>A</Type><TTL>120</TTL>"
                       "<ResourceRecords><ResourceRecord><Value>192.0.2.1</Value></ResourceRecord></ResourceRecords>"))
      << requests[1].body;
  EXPECT_TRUE(contains(removed.answer, "192.0.2.1")) << removed.answer;

  // Another value, or more than the one kept, is someone else's: left alone and told.
  for (const auto& values : {std::vector<std::string>{"198.51.100.7"}, std::vector<std::string>{"192.0.2.1", "198.51.100.7"}}) {
    list_body = record_set_of("a.example.com.", "A", 60, values);
    const auto before = http.requests().size();
    const auto differs = plugin.remove("a.example.com", maintained);
    EXPECT_EQ(differs.outcome, Outcome::differs);
    EXPECT_TRUE(contains(differs.answer, "198.51.100.7")) << differs.answer;
    EXPECT_EQ(http.requests().size(), before + 1) << "a differing set must not be deleted";
  }
  // Nothing kept in that family matches nothing.
  list_body = record_set_of("a.example.com.", "A", 60, {"192.0.2.1"});
  EXPECT_EQ(plugin.remove("a.example.com", {}).outcome, Outcome::differs);

  // No such set: absent, nothing sent.
  list_body = record_set_of("b.example.com.", "A", 60, {"192.0.2.1"});
  auto before = http.requests().size();
  EXPECT_EQ(plugin.remove("a.example.com", maintained).outcome, Outcome::absent);
  EXPECT_EQ(http.requests().size(), before + 1);

  // No such zone: absent too, with Route 53's answer.
  status = 404;
  list_body =
      "<ErrorResponse><Error><Type>Sender</Type><Code>NoSuchHostedZone</Code><Message>No hosted zone found with ID: Z1</Message></Error></ErrorResponse>";
  const auto gone = plugin.remove("a.example.com", maintained);
  EXPECT_EQ(gone.outcome, Outcome::absent);
  EXPECT_TRUE(contains(gone.answer, "NoSuchHostedZone")) << gone.answer;

  // Anything else is a failure: the deletion is still owed.
  status = 500;
  list_body = "<ErrorResponse>InternalFailure</ErrorResponse>";
  EXPECT_THROW((void)plugin.remove("a.example.com", maintained), std::runtime_error);
  status = 200;
  EXPECT_THROW((void)plugin.remove("b.example.com", maintained), std::runtime_error);
}

TEST_F(Route53Requests, RemovesEachFamilyItKeeps) {
  using Outcome = manannan::Removal::Outcome;
  auto& plugin = registry("    families: [ipv4, ipv6]\n");
  list_body = record_set_of("a.example.com.", "A", 300, {"192.0.2.1"}) + record_set_of("a.example.com.", "AAAA", 300, {"2001:db8::1"});
  const auto removed = plugin.remove("a.example.com", {{manannan::AddressFamily::ipv4, "192.0.2.1"}, {manannan::AddressFamily::ipv6, "2001:db8::1"}});
  EXPECT_EQ(removed.outcome, Outcome::removed);
  const auto requests = http.requests();
  ASSERT_EQ(requests.size(), 4u);
  EXPECT_TRUE(contains(requests[1].body, "<Action>DELETE</Action>") && contains(requests[1].body, "<Type>A</Type>"));
  EXPECT_TRUE(contains(requests[3].body, "<Action>DELETE</Action>") && contains(requests[3].body, "<Type>AAAA</Type>"));
  // One family someone else's: that one is left, the other deleted, and the whole told as differing.
  list_body = record_set_of("a.example.com.", "A", 300, {"192.0.2.1"}) + record_set_of("a.example.com.", "AAAA", 300, {"2001:db8::9"});
  const auto mixed = plugin.remove("a.example.com", {{manannan::AddressFamily::ipv4, "192.0.2.1"}, {manannan::AddressFamily::ipv6, "2001:db8::1"}});
  EXPECT_EQ(mixed.outcome, Outcome::differs);
  EXPECT_TRUE(contains(mixed.answer, "2001:db8::9")) << mixed.answer;
  EXPECT_EQ(http.requests().size(), 7u);
}

// A registry that does not say how to delete cannot: the deletion stays owed.
TEST(Registry, ThatCannotDeleteSaysSo) {
  class Bare final : public manannan::RegistryPlugin {
   public:
    std::vector<std::string> records() const override { return {"r"}; }
    std::string get_value(const std::string&) override { return {}; }
    void set_value(const std::string&, const std::string&) override {}
  } bare;
  EXPECT_THROW((void)bare.remove("r", {}), std::logic_error);
}

// F5: a record added through the admin API is checked as an entry of
// 'records' is, without credentials (the store keeps none).
TEST(Route53Record, IsCheckedWithoutCredentials) {
  const auto check = [](const std::string& entry) -> std::string {
    try {
      manannan::aws::check_record(YAML::Load(entry));
    } catch (const std::runtime_error& failure) {
      return failure.what();
    }
    return {};
  };
  EXPECT_EQ(check("{name: dns3.example.com, hosted_zone_id: Z1}"), "");
  EXPECT_EQ(check("{name: dns3.example.com., hosted_zone_id: /hostedzone/Z1, ttl: 300, families: [ipv4, ipv6]}"), "");
  EXPECT_EQ(check("[x]"), "record must be a mapping");
  EXPECT_EQ(check("{hosted_zone_id: Z1}"), "record: 'name' is required");
  EXPECT_EQ(check("{name: '.', hosted_zone_id: Z1}"), "record: 'name' is empty");
  EXPECT_EQ(check("{name: a.example.com}"), "record: 'hosted_zone_id' is required");
  EXPECT_EQ(check("{name: a.example.com, hosted_zone_id: Z1, ttl: 0}"), "record: 'ttl' must be a positive number of seconds");
  EXPECT_EQ(check("{name: a.example.com, hosted_zone_id: Z1, families: [ipv5]}"), "record: unknown family 'ipv5' (ipv4 or ipv6)");
  EXPECT_EQ(check("{name: a.example.com, hosted_zone_id: Z1, colour: red}"), "record: unknown setting 'colour'");
  EXPECT_EQ(check("{name: a.example.com, hosted_zone_id: Z1, credentials: {access_key_id: k}}"),
            "record: credentials are set in each node's configuration, not through the store");
}

// Decision 148: the settings every node shares, set through the admin API,
// are checked as the block is, without credentials or records.
TEST(Route53Settings, AreCheckedWithoutCredentialsOrRecords) {
  const auto check = [](const std::string& block) -> std::string {
    try {
      manannan::aws::check_settings(YAML::Load(block));
    } catch (const std::runtime_error& failure) {
      return failure.what();
    }
    return {};
  };
  EXPECT_EQ(check("{}"), "");
  EXPECT_EQ(check("{endpoint: 'https://route53.example.com', signing_region: us-east-1, timeout_seconds: 5, ttl: 60, families: [ipv4, ipv6]}"), "");
  EXPECT_EQ(check("[x]"), "settings must be a mapping");
  EXPECT_EQ(check("{credentials: {access_key_id: k}}"), "settings: credentials are set in each node's configuration, not through the store");
  EXPECT_EQ(check("{records: []}"), "settings: records are added one by one, each bound to its node");
  EXPECT_EQ(check("{colour: red}"), "settings: unknown setting 'colour'");
  EXPECT_EQ(check("{timeout_seconds: soon}"), "settings: 'timeout_seconds' must be a positive number of seconds");
  EXPECT_EQ(check("{signing_region: [x]}"), "settings: 'signing_region' must be a single value");
  EXPECT_EQ(check("{endpoint: 'a/b'}"), "settings: 'endpoint' must be a host name, optionally with a scheme and port");
  EXPECT_EQ(check("{ttl: 0}"), "settings: 'ttl' must be a positive number of seconds");
  EXPECT_EQ(check("{families: [ipv5]}"), "settings: unknown family 'ipv5' (ipv4 or ipv6)");
}

}  // namespace
