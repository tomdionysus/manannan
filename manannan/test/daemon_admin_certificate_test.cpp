//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The admin listener's own certificate (Decision 32): ECDSA P-256, self-signed,
// for the names given, kept and reused, made again near its end, for names it
// lacks, or over files that cannot be used.

#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>

#include "dannan/crypto/algorithm.h"
#include "dannan/crypto/openssl/adapters.h"
#include "fixtures/support.h"
#include "manannan/daemon/admin_certificate.h"

namespace {
namespace fs = std::filesystem;
namespace openssl = dannan::crypto::openssl;
namespace algorithm = dannan::crypto::algorithm;
using manannan::daemon::AdminCertificate;
using manannan::daemon::AdminCertificates;
using manannan::test::work_directory;
using manannan::test::write_file;

constexpr std::int64_t now = 1'800'000'000;  // 2027-01-15

// The root's wiring, on the real adapters: the checks below are OpenSSL's own, independent of them.
class AdminCertificateTest : public ::testing::Test {
 protected:
  AdminCertificate admin_certificate(const fs::path& directory, const std::vector<std::string>& names, std::int64_t at) const {
    return certificates.ensure(directory, names, at);
  }

  openssl::SystemEntropy entropy;
  openssl::EvpSigner es256{algorithm::es256, entropy};
  openssl::X509Certificates x509;
  openssl::EvpHash sha256{algorithm::sha256};
  AdminCertificates certificates{dannan::storage::posix_file_system(), entropy, es256, x509, sha256};
};

struct Loaded {
  std::unique_ptr<X509, decltype(&X509_free)> certificate{nullptr, X509_free};
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{nullptr, EVP_PKEY_free};
};

Loaded load(const fs::path& chain, const fs::path& key) {
  Loaded out;
  if (FILE* file = std::fopen(chain.c_str(), "r")) {
    out.certificate.reset(PEM_read_X509(file, nullptr, nullptr, nullptr));
    std::fclose(file);
  }
  if (FILE* file = std::fopen(key.c_str(), "r")) {
    out.key.reset(PEM_read_PrivateKey(file, nullptr, nullptr, nullptr));
    std::fclose(file);
  }
  return out;
}

TEST_F(AdminCertificateTest, MakesAP256CertificateForItsNamesAndKeepsIt) {
  const auto directory = work_directory("admin-certificate") / "admin";
  fs::remove_all(directory);
  const std::vector<std::string> names{"node-a", "localhost", "127.0.0.1", "::1"};
  const auto made = admin_certificate(directory, names, now);
  EXPECT_TRUE(made.made);
  EXPECT_EQ(made.fingerprint.size(), 32u * 3 - 1);
  EXPECT_EQ(fs::status(made.key).permissions() & fs::perms::all, fs::perms::owner_read | fs::perms::owner_write);

  const auto loaded = load(made.chain, made.key);
  ASSERT_TRUE(loaded.certificate && loaded.key);
  EXPECT_TRUE(EVP_PKEY_is_a(loaded.key.get(), "EC"));
  EXPECT_EQ(X509_check_private_key(loaded.certificate.get(), loaded.key.get()), 1);
  EXPECT_EQ(X509_check_host(loaded.certificate.get(), "node-a", 0, 0, nullptr), 1);
  EXPECT_EQ(X509_check_ip_asc(loaded.certificate.get(), "::1", 0), 1);
  EXPECT_EQ(X509_check_ip_asc(loaded.certificate.get(), "192.0.2.1", 0), 0);
  EXPECT_EQ(X509_check_purpose(loaded.certificate.get(), X509_PURPOSE_SSL_SERVER, 0), 1);
  EXPECT_EQ(X509_check_ca(loaded.certificate.get()), 0);
  EXPECT_EQ(X509_get_signature_nid(loaded.certificate.get()), NID_ecdsa_with_SHA256);

  // Kept while it is fit.
  auto again = admin_certificate(directory, names, now + 3600);
  EXPECT_FALSE(again.made);
  EXPECT_EQ(again.fingerprint, made.fingerprint);
  // Made again within thirty days of its end, for a name it lacks, and over files that cannot be used.
  const auto late = now + std::chrono::duration_cast<std::chrono::seconds>(std::chrono::hours(24 * 340)).count();
  again = admin_certificate(directory, names, late);
  EXPECT_TRUE(again.made);
  EXPECT_NE(again.fingerprint, made.fingerprint);
  again = admin_certificate(directory, {"node-b"}, late);
  EXPECT_TRUE(again.made);
  EXPECT_FALSE(admin_certificate(directory, {"node-b"}, late).made);
  write_file(directory / "admin.key", "not a key\n");
  EXPECT_TRUE(admin_certificate(directory, {"node-b"}, late).made);
  EXPECT_THROW(admin_certificate(directory, {}, now), std::invalid_argument);
}

TEST_F(AdminCertificateTest, MatchesNamesExactlyAndAddressesByValue) {
  const auto directory = work_directory("admin-certificate-names") / "admin";
  fs::remove_all(directory);
  const auto made = admin_certificate(directory, {"Node-A.example", "::1"}, now);
  ASSERT_TRUE(made.made);
  // A host name in another case, and an address written another way, are the same.
  EXPECT_FALSE(admin_certificate(directory, {"node-a.example", "0:0::1"}, now).made);
  // A name it lacks, or one only as long as a prefix, is not.
  EXPECT_TRUE(admin_certificate(directory, {"node-a.example", "::1", "node-a"}, now).made);
  EXPECT_TRUE(admin_certificate(directory, {"node-a.exampl"}, now).made);
  // An address is matched only against the address entries, a name only against the DNS ones.
  EXPECT_TRUE(admin_certificate(directory, {"127.0.0.1"}, now).made);
  EXPECT_FALSE(admin_certificate(directory, {"127.0.0.1"}, now).made);
  EXPECT_TRUE(admin_certificate(directory, {"127.0.0.2"}, now).made);
}

TEST_F(AdminCertificateTest, MakesItAgainOverAKeyThatIsNotItsOrNotES256) {
  const auto work = work_directory("admin-certificate-keys");
  const auto directory = work / "admin";
  fs::remove_all(directory);
  const auto first = admin_certificate(directory, {"node-a"}, now);
  // Another ES256 key: the certificate is not its.
  const fs::path other = work / "other";
  fs::remove_all(other);
  const auto second = admin_certificate(other, {"node-a"}, now);
  fs::copy_file(second.key, first.key, fs::copy_options::overwrite_existing);
  EXPECT_TRUE(admin_certificate(directory, {"node-a"}, now).made);
  // An Ed25519 key in the same PEM form: refused as not ES256's.
  openssl::EvpSigner ed25519(algorithm::ed25519, entropy);
  const auto key = ed25519.generate();
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> parsed(nullptr, EVP_PKEY_free);
  const unsigned char* der = key.reveal().data();
  parsed.reset(d2i_AutoPrivateKey(nullptr, &der, static_cast<long>(key.size())));
  ASSERT_TRUE(parsed);
  if (FILE* file = std::fopen(first.key.c_str(), "w")) {
    PEM_write_PrivateKey(file, parsed.get(), nullptr, nullptr, 0, nullptr, nullptr);
    std::fclose(file);
  }
  EXPECT_TRUE(admin_certificate(directory, {"node-a"}, now).made);
  // A PEM block with no end, and one whose body is not base64.
  write_file(first.key, "-----BEGIN PRIVATE KEY-----\nAAAA\n");
  EXPECT_TRUE(admin_certificate(directory, {"node-a"}, now).made);
  write_file(first.key, "-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n");
  EXPECT_TRUE(admin_certificate(directory, {"node-a"}, now).made);
  // A chain that is not a certificate.
  write_file(first.chain, "not a certificate\n");
  EXPECT_TRUE(admin_certificate(directory, {"node-a"}, now).made);
}

TEST_F(AdminCertificateTest, RefusesASignerThatIsNotES256) {
  openssl::EvpSigner ed25519(algorithm::ed25519, entropy);
  EXPECT_THROW(AdminCertificates(dannan::storage::posix_file_system(), entropy, ed25519, x509, sha256), std::invalid_argument);
}

TEST_F(AdminCertificateTest, RefusesAFingerprintThatIsNotSha256) {
  openssl::EvpHash sha384(algorithm::sha384);
  EXPECT_THROW(AdminCertificates(dannan::storage::posix_file_system(), entropy, es256, x509, sha384), std::invalid_argument);
}

}  // namespace
