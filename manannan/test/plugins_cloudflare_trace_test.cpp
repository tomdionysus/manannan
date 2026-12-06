//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The cloudflare_trace source, against loopback HTTPS servers with chains
// made for each test: it reads the ip= address over an all-ECDSA chain, and
// refuses any chain with an RSA key or an RSA signature in it (the leaf, an
// intermediate or the root), an untrusted chain, an error status, plain
// HTTP, and a body that names no single IPv4 address.

#include <curl/curl.h>
#include <gtest/gtest.h>
#include <openssl/x509.h>

#include <memory>
#include <stdexcept>
#include <string>

#include "fixtures/support.h"
#include "fixtures/tls_server.h"
#include "manannan/daemon/plugin_loader.h"
#include "trace_body.h"

namespace {
using manannan::PluginType;
using manannan::daemon::LoadedPlugin;
using manannan::daemon::PluginLoader;
using manannan::test::contains;
using manannan::test::KeyKind;
using manannan::test::RecordingLogger;
using manannan::test::TestChain;
using manannan::test::TlsServer;

const char* const trace_body = "fl=123f45\nh=one.one.one.one\nip=192.0.2.7\nts=1764534000.123\nvisit_scheme=https\ntls=TLSv1.3\n";

bool curl_uses_openssl() {
  const curl_version_info_data* info = curl_version_info(CURLVERSION_NOW);
  return info->ssl_version != nullptr && contains(info->ssl_version, "OpenSSL");
}

class Trace : public ::testing::Test {
 protected:
  Trace() { loader.scan({manannan::test::trace_plugin_dir}); }

  void SetUp() override {
    if (!curl_uses_openssl()) GTEST_SKIP() << "the chain check needs libcurl built with OpenSSL";  // LCOV_EXCL_LINE
  }

  LoadedPlugin create(const std::string& settings) {
    return loader.create(PluginType::source, "cloudflare_trace", YAML::Load("source:\n  cloudflare_trace: " + settings));
  }

  // The answer of a server with `chain`, trusting its root.
  std::string value_from(const TestChain& chain, int status = 200, const std::string& body = trace_body) {
    TlsServer server(chain, status, body);
    const auto directory = manannan::test::work_directory("trace");
    const auto ca = manannan::test::write_file(directory / "root.pem", chain.root_pem());
    auto loaded = create("{endpoint: '" + server.url() + "', ca_file: '" + ca.string() + "', timeout_seconds: 5}");
    return static_cast<manannan::SourcePlugin&>(loaded.instance()).get_value();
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
  PluginLoader loader{logger};
};

TEST_F(Trace, ReadsTheAddressOverAnEcdsaChain) {
  EXPECT_EQ(value_from(TestChain(KeyKind::ecdsa, KeyKind::ecdsa)), "192.0.2.7");
  EXPECT_EQ(value_from(TestChain(KeyKind::ecdsa, KeyKind::ecdsa, KeyKind::ecdsa)), "192.0.2.7");
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "external address is 192.0.2.7"));
}

TEST_F(Trace, RefusesAnRsaLeaf) {
  // Refused at the handshake (the client offers no RSA signature), or by the chain check.
  const std::string error = error_from(TestChain(KeyKind::ecdsa, KeyKind::rsa));
  EXPECT_TRUE(contains(error, "trace request failed") || contains(error, "has an RSA key")) << error;
}

TEST_F(Trace, RefusesAnEcdsaLeafUnderAnRsaRoot) {
  EXPECT_TRUE(contains(error_from(TestChain(KeyKind::rsa, KeyKind::ecdsa)), "trace endpoint refused: certificate 0 in the chain is RSA-signed"));
}

TEST_F(Trace, RefusesAnRsaIntermediate) {
  EXPECT_TRUE(
      contains(error_from(TestChain(KeyKind::ecdsa, KeyKind::ecdsa, KeyKind::rsa)), "trace endpoint refused: certificate 0 in the chain is RSA-signed"));
}

TEST_F(Trace, RefusesAnUntrustedChain) {
  const TestChain chain(KeyKind::ecdsa, KeyKind::ecdsa);
  TlsServer server(chain, 200, trace_body);
  auto loaded = create("{endpoint: '" + server.url() + "', timeout_seconds: 5}");  // the system's roots only
  try {
    (void)static_cast<manannan::SourcePlugin&>(loaded.instance()).get_value();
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
  for (const auto* settings : {"{endpoint: 'http://127.0.0.1/cdn-cgi/trace'}", "{timeout_seconds: 0}", "{timeout_seconds: -1}"}) {
    try {
      (void)create(settings);
      FAIL() << settings;
    } catch (const std::runtime_error& error) {
      EXPECT_TRUE(contains(error.what(), "must be")) << settings << ": " << error.what();
    }
  }
}

TEST_F(Trace, HasDefaults) {
  EXPECT_NO_THROW((void)create("{}"));
  // By address, so that no resolver stands between.
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "initialising trace source for https://1.1.1.1/cdn-cgi/trace"));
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

TEST(TraceBody, ChainCheckAllowsOnlyEcdsaAndEddsa) {
  using manannan::trace::rsa_in_chain;
  EXPECT_EQ(rsa_in_chain(nullptr), "no verified certificate chain");
  STACK_OF(X509)* chain = sk_X509_new_null();
  EXPECT_EQ(rsa_in_chain(chain), "no verified certificate chain");

  // An Ed25519 root, self-signed, passes.
  manannan::test::Pkey ed25519(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"));
  manannan::test::Certificate root = manannan::test::make_certificate(ed25519.get(), "ed25519 root", nullptr, ed25519.get(), true);
  sk_X509_push(chain, root.get());
  EXPECT_EQ(rsa_in_chain(chain), std::nullopt);

  // A certificate for an X25519 key (not a signature key) is refused.
  manannan::test::Pkey x25519(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"));
  manannan::test::Certificate odd(X509_new());
  X509_set_version(odd.get(), 2);
  X509_set_pubkey(odd.get(), x25519.get());
  X509_set_issuer_name(odd.get(), X509_get_subject_name(root.get()));
  ASSERT_GT(X509_sign(odd.get(), ed25519.get(), nullptr), 0);
  sk_X509_unshift(chain, odd.get());
  EXPECT_EQ(rsa_in_chain(chain), "certificate 0 in the chain has a key that is neither ECDSA nor EdDSA");
  sk_X509_free(chain);
}
TEST_F(Trace, ReadsTheIpv6AddressWhenAsked) {
  const TestChain chain(KeyKind::ecdsa, KeyKind::ecdsa);
  TlsServer server(chain, 200, "h=x\nip=2001:db8::7\n", true);
  const auto directory = manannan::test::work_directory("trace-v6");
  const auto ca = manannan::test::write_file(directory / "root.pem", chain.root_pem());
  auto asked = create("{endpoint_ipv6: '" + server.url() + "', ipv6: true, ca_file: '" + ca.string() + "', timeout_seconds: 5}");
  EXPECT_EQ(static_cast<manannan::SourcePlugin&>(asked.instance()).get_ipv6_value(), "2001:db8::7");
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "external IPv6 address is 2001:db8::7"));
  auto not_asked = create("{endpoint_ipv6: '" + server.url() + "', ca_file: '" + ca.string() + "'}");
  EXPECT_EQ(static_cast<manannan::SourcePlugin&>(not_asked.instance()).get_ipv6_value(), "");
  // An IPv4 answer where IPv6 was asked for is refused.
  TlsServer wrong(chain, 200, trace_body, true);
  auto mistaken = create("{endpoint_ipv6: '" + wrong.url() + "', ipv6: true, ca_file: '" + ca.string() + "', timeout_seconds: 5}");
  try {
    (void)static_cast<manannan::SourcePlugin&>(mistaken.instance()).get_ipv6_value();
    ADD_FAILURE() << "an IPv4 answer was taken as IPv6";
  } catch (const std::runtime_error& error) {
    EXPECT_STREQ(error.what(), "trace answer's address is not IPv6");
  }
  EXPECT_THROW((void)create("{endpoint_ipv6: 'http://[::1]/cdn-cgi/trace'}"), std::runtime_error);
}

TEST(TraceBody, ReadsIpv6Addresses) {
  using manannan::trace::Family;
  using manannan::trace::parse_body;
  EXPECT_EQ(parse_body("ip=2606:4700:4700::1111\n", Family::ipv6), "2606:4700:4700::1111");
  EXPECT_THROW((void)parse_body("ip=192.0.2.1\n", Family::ipv6), std::runtime_error);
  EXPECT_THROW((void)parse_body("ip=2001:db8::1\n", Family::ipv4), std::runtime_error);
}

}  // namespace
