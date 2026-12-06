//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The amazon_check_ip source, on a fake Requester: it returns the trimmed
// IPv4 address and refuses an error status, a body that is not an IPv4
// address, a failed exchange and a timeout that is not positive.

#include <gtest/gtest.h>

#include <memory>
#include <stdexcept>
#include <string>

#include "amazon_check_ip.h"
#include "fixtures/requester.h"
#include "fixtures/support.h"
#include "manannan/version.h"

namespace {
using manannan::check_ip::AmazonCheckIp;
using manannan::check_ip::read_settings;
using manannan::test::AnswerThread;
using manannan::test::contains;
using manannan::test::FakeRequester;
using manannan::test::HttpAnswer;
using manannan::test::RecordingLogger;
using manannan::test::respond;

class CheckIp : public ::testing::Test {
 protected:
  std::string value_from(FakeRequester& http, const std::string& settings = "{endpoint: 'https://checkip.test/ip', timeout_seconds: 5}") {
    AmazonCheckIp source(read_settings(YAML::Load(settings)), http, answers.executor(), logger);
    return source.get_value();
  }

  std::string error_from(HttpAnswer answer) {
    FakeRequester http([&](const auto&) { return answer; });
    try {
      (void)value_from(http);
    } catch (const std::exception& error) {
      return error.what();
    }
    return {};
  }

  std::shared_ptr<RecordingLogger> logger = std::make_shared<RecordingLogger>();
  AnswerThread answers;
};

TEST_F(CheckIp, ReturnsTheTrimmedAddress) {
  FakeRequester http([](const auto&) { return respond(200, " 198.51.100.7\r\n"); });
  EXPECT_EQ(value_from(http), "198.51.100.7");
  const auto requests = http.requests();
  ASSERT_EQ(requests.size(), 1u);
  EXPECT_EQ(requests[0].method, dannan::http::Verb::get);
  EXPECT_EQ(requests[0].url, "https://checkip.test/ip");
  EXPECT_EQ(std::string(requests[0].headers["User-Agent"]), std::string("Manannan/") + manannan::version);
  EXPECT_EQ(http.deadlines()[0], std::chrono::seconds(5));
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "external address is 198.51.100.7"));
}

TEST_F(CheckIp, RefusesAnErrorStatus) { EXPECT_EQ(error_from(respond(503, "198.51.100.7")), "check IP returned HTTP 503"); }

TEST_F(CheckIp, RefusesABodyThatIsNotAnIpv4Address) {
  for (const auto* body : {"", "   \n", "2001:db8::1", "198.51.100.300", "<html>"})
    EXPECT_EQ(error_from(respond(200, body)), "check IP returned invalid IPv4 value") << body;
}

TEST_F(CheckIp, ReportsAFailedExchange) {
  EXPECT_EQ(error_from(HttpAnswer::failure(dannan::contract::Fault::unavailable, "nothing answered")), "check IP request failed: nothing answered");
}

TEST_F(CheckIp, NeedsAPositiveTimeout) {
  for (const auto* settings : {"{timeout_seconds: 0}", "{timeout_seconds: -1}"}) {
    try {
      (void)read_settings(YAML::Load(settings));
      FAIL() << settings;
    } catch (const std::runtime_error& error) {
      EXPECT_TRUE(contains(error.what(), "timeout_seconds must be positive")) << settings;
    }
  }
}

TEST_F(CheckIp, DefaultsToAmazon) {
  const auto settings = read_settings(YAML::Node());
  EXPECT_EQ(settings.endpoint, "https://checkip.amazonaws.com/");
  EXPECT_EQ(settings.timeout, std::chrono::seconds(10));
  EXPECT_EQ(read_settings(YAML::Load("{}")).endpoint, "https://checkip.amazonaws.com/");
  FakeRequester http([](const auto&) { return respond(200, "198.51.100.7"); });
  AmazonCheckIp source(settings, http, answers.executor(), logger);
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "initialising Amazon Check IP source"));
  EXPECT_EQ(manannan::check_ip::schema().size(), 2u);
}
}  // namespace
