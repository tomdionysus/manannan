//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The cloudflare_trace source, through Dannan's client made with its
// client_options, against loopback HTTPS servers with chains made for each
// test: it reads the ip= address over an all-ECDSA chain, and refuses any
// chain with an RSA key or an RSA signature in it (the leaf, an intermediate
// or the root), an untrusted chain, an error status, a body past its cap, and
// a body that names no single address.

#include <gtest/gtest.h>

#include <boost/asio/ip/address.hpp>
#include <memory>
#include <stdexcept>
#include <string>

#include "amazon_check_ip.h"
#include "cloudflare_trace.h"
#include "dannan/crypto/openssl/adapters.h"
#include "dannan/dns/resolver.h"
#include "dannan/storage/file_system.h"
#include "fixtures/requester.h"
#include "fixtures/support.h"
#include "fixtures/tls_server.h"
#include "manannan/exchange.h"
#include "trace_body.h"

namespace {
using manannan::ClientRequester;
using manannan::test::AnswerThread;
using manannan::test::contains;
using manannan::test::KeyKind;
using manannan::test::RecordingLogger;
using manannan::test::TestChain;
using manannan::test::TlsServer;

const char* const trace_body = "fl=123f45\nh=one.one.one.one\nip=192.0.2.7\nts=1764534000.123\nvisit_scheme=https\ntls=TLSv1.3\n";

class Trace : public ::testing::Test {
 protected:
  manannan::trace::Settings settings(const std::string& block) { return manannan::trace::read_settings(YAML::Load(block)); }

  // The source's IPv4 (or IPv6) answer through a client made with `options`.
  std::string read(const manannan::trace::Settings& settings, const dannan::http::ClientOptions& options, bool ipv6 = false) {
    ClientRequester http(answers.executor(), names, options, time);
    manannan::trace::CloudflareTrace source(settings, http, answers.executor(), logger);
    return ipv6 ? source.get_ipv6_value() : source.get_value();
  }

  // The answer of a server with `chain`, trusting its root.
  std::string value_from(const TestChain& chain, int status = 200, const std::string& body = trace_body) {
    TlsServer server(chain, status, body);
    const auto ca = manannan::test::write_file(manannan::test::work_directory("trace") / "root.pem", chain.root_pem());
    const auto read_settings = settings("{endpoint: '" + server.url() + "', ca_file: '" + ca.string() + "', timeout_seconds: 5}");
    return read(read_settings, manannan::trace::client_options(read_settings));
  }

  std::string error_from(const TestChain& chain, int status = 200, const std::string& body = trace_body) {
    try {
      (void)value_from(chain, status, body);
    } catch (const std::exception& error) {
      return error.what();
    }
    return {};
  }

  std::shared_ptr<RecordingLogger> logger = std::make_shared<RecordingLogger>();
  dannan::contract::SteadyTimeSource time;
  dannan::crypto::openssl::SystemEntropy entropy;
  dannan::storage::PosixFileSystem files;
  AnswerThread answers;
  // No name is looked up: every endpoint here is an address.
  dannan::dns::Resolver names{answers.executor(), resolver_options(time, entropy, files)};

 private:
  static dannan::dns::ResolverOptions resolver_options(const dannan::contract::TimeSource& time, dannan::crypto::Entropy& entropy,
                                                       dannan::storage::FileSystem& files) {
    dannan::dns::ResolverOptions options;
    options.time = &time;
    options.entropy = &entropy;
    options.files = &files;
    options.servers = {{boost::asio::ip::make_address("127.0.0.1"), 53}};
    return options;
  }
};

TEST_F(Trace, ReadsTheAddressOverAnEcdsaChain) {
  EXPECT_EQ(value_from(TestChain(KeyKind::ecdsa, KeyKind::ecdsa)), "192.0.2.7");
  EXPECT_EQ(value_from(TestChain(KeyKind::ecdsa, KeyKind::ecdsa, KeyKind::ecdsa)), "192.0.2.7");
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "external address is 192.0.2.7"));
}

TEST_F(Trace, RefusesRsaAnywhereInTheChain) {
  for (const auto& chain :
       {TestChain(KeyKind::ecdsa, KeyKind::rsa), TestChain(KeyKind::rsa, KeyKind::ecdsa), TestChain(KeyKind::ecdsa, KeyKind::ecdsa, KeyKind::rsa)})
    EXPECT_TRUE(contains(error_from(chain), "trace request failed: ")) << error_from(chain);
}

TEST_F(Trace, RefusesRsaOnlyForWantOfAllowingIt) {
  // The same chain, through a client that allows RSA (checkip's): read. So the refusal above is the RSA rule's.
  const TestChain chain(KeyKind::rsa, KeyKind::rsa);
  TlsServer server(chain, 200, trace_body);
  const auto ca = manannan::test::write_file(manannan::test::work_directory("trace-rsa") / "root.pem", chain.root_pem());
  const auto read_settings = settings("{endpoint: '" + server.url() + "', timeout_seconds: 5}");
  auto options = manannan::trace::client_options(read_settings);
  options.tls = manannan::check_ip::client_options({}).tls;  // checkip's TLS alone: RSA allowed
  ASSERT_TRUE(options.tls.allow_rsa);
  options.tls.trust = std::make_shared<const dannan::listen::ClientTrust>(ca);
  EXPECT_EQ(read(read_settings, options), "192.0.2.7");
}

TEST_F(Trace, RefusesAnUntrustedChain) {
  const TestChain chain(KeyKind::ecdsa, KeyKind::ecdsa);
  TlsServer server(chain, 200, trace_body);
  const auto untrusted = settings("{endpoint: '" + server.url() + "', timeout_seconds: 5}");  // the system's roots only
  try {
    (void)read(untrusted, manannan::trace::client_options(untrusted));
    FAIL() << "an untrusted chain was read";
  } catch (const std::runtime_error& error) {
    EXPECT_TRUE(contains(error.what(), "trace request failed: ")) << error.what();
  }
}

TEST_F(Trace, RefusesAnErrorStatus) { EXPECT_EQ(error_from(TestChain(KeyKind::ecdsa, KeyKind::ecdsa), 503, "busy"), "trace endpoint returned HTTP 503"); }

TEST_F(Trace, RefusesAnAnswerWithoutOneAddress) {
  const TestChain chain(KeyKind::ecdsa, KeyKind::ecdsa);
  EXPECT_EQ(error_from(chain, 200, "h=x\nts=1\n"), "trace answer names no address");
  EXPECT_TRUE(contains(error_from(chain, 200, std::string(manannan::trace::max_body_bytes + 1, 'x')), "trace request failed: "));  // stopped at the cap
}

TEST_F(Trace, NeedsHttpsAndAPositiveTimeout) {
  for (const auto* block :
       {"{endpoint: 'http://127.0.0.1/cdn-cgi/trace'}", "{endpoint_ipv6: 'http://[::1]/cdn-cgi/trace'}", "{timeout_seconds: 0}", "{timeout_seconds: -1}"}) {
    try {
      (void)settings(block);
      FAIL() << block;
    } catch (const std::runtime_error& error) {
      EXPECT_TRUE(contains(error.what(), "must be")) << block << ": " << error.what();
    }
  }
  EXPECT_THROW((void)manannan::trace::client_options(settings("{ca_file: /nonexistent/roots.pem}")), std::runtime_error);
}

TEST_F(Trace, HasDefaults) {
  // By address, so that no resolver stands between.
  const auto defaults = manannan::trace::read_settings(YAML::Node());
  EXPECT_EQ(defaults.endpoint, "https://1.1.1.1/cdn-cgi/trace");
  EXPECT_EQ(settings("{}").endpoint_ipv6, "https://[2606:4700:4700::1111]/cdn-cgi/trace");
  const auto options = manannan::trace::client_options(defaults);
  EXPECT_FALSE(options.tls.allow_rsa);
  EXPECT_EQ(options.tls.trust, nullptr);
  EXPECT_EQ(options.answer_limit, manannan::trace::max_body_bytes);
  EXPECT_EQ(manannan::trace::schema().size(), 5u);
}

TEST_F(Trace, ReadsTheIpv6AddressWhenAsked) {
  const TestChain chain(KeyKind::ecdsa, KeyKind::ecdsa);
  TlsServer server(chain, 200, "h=x\nip=2001:db8::7\n", true);
  const auto ca = manannan::test::write_file(manannan::test::work_directory("trace-v6") / "root.pem", chain.root_pem());
  const auto asked = settings("{endpoint_ipv6: '" + server.url() + "', ipv6: true, ca_file: '" + ca.string() + "', timeout_seconds: 5}");
  EXPECT_EQ(read(asked, manannan::trace::client_options(asked), true), "2001:db8::7");
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "external IPv6 address is 2001:db8::7"));
  const auto not_asked = settings("{endpoint_ipv6: '" + server.url() + "', ca_file: '" + ca.string() + "'}");
  EXPECT_EQ(read(not_asked, manannan::trace::client_options(not_asked), true), "");
  // An IPv4 answer where IPv6 was asked for is refused.
  TlsServer wrong(chain, 200, trace_body, true);
  const auto mistaken = settings("{endpoint_ipv6: '" + wrong.url() + "', ipv6: true, ca_file: '" + ca.string() + "', timeout_seconds: 5}");
  try {
    (void)read(mistaken, manannan::trace::client_options(mistaken), true);
    ADD_FAILURE() << "an IPv4 answer was taken as IPv6";
  } catch (const std::runtime_error& error) {
    EXPECT_STREQ(error.what(), "trace answer's address is not IPv6");
  }
}

TEST(TraceBody, ReadsTheOneAddress) {
  using manannan::trace::parse_body;
  EXPECT_EQ(parse_body(trace_body), "192.0.2.7");
  EXPECT_EQ(parse_body("ip=198.51.100.1\r\nh=x\r\n"), "198.51.100.1");
  EXPECT_EQ(parse_body("ip=198.51.100.1"), "198.51.100.1");
  for (const auto& [body, error] : std::vector<std::pair<std::string, std::string>>{
           {"", "names no address"},
           {"h=x\nip =1.2.3.4\n", "names no address"},
           {"ip=1.2.3.4\nip=1.2.3.4\n", "more than one address"},
           {"ip=2001:db8::1\n", "not IPv4"},
           {"ip=1.2.3\n", "not IPv4"},
           {"ip= 1.2.3.4\n", "not IPv4"},
           {"ip=1.2.3.4\n" + std::string(manannan::trace::max_body_bytes, ' '), "longer than"},
       }) {
    try {
      (void)parse_body(body);
      ADD_FAILURE() << body;
    } catch (const std::runtime_error& e) {
      EXPECT_TRUE(contains(e.what(), error)) << body << ": " << e.what();
    }
  }
}

TEST(TraceBody, ReadsIpv6Addresses) {
  using manannan::trace::Family;
  using manannan::trace::parse_body;
  EXPECT_EQ(parse_body("ip=2606:4700:4700::1111\n", Family::ipv6), "2606:4700:4700::1111");
  EXPECT_THROW((void)parse_body("ip=192.0.2.1\n", Family::ipv6), std::runtime_error);
  EXPECT_THROW((void)parse_body("ip=2001:db8::1\n", Family::ipv4), std::runtime_error);
}

}  // namespace
