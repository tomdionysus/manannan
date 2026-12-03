//
// Manannan - plugin-based dynamic DNS updater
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

#include "fixtures/support.h"
#include "manannan/daemon/admin_certificate.h"

namespace {
namespace fs = std::filesystem;
using manannan::daemon::admin_certificate;
using manannan::test::work_directory;
using manannan::test::write_file;

constexpr std::int64_t now = 1'800'000'000;  // 2027-01-15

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

TEST(AdminCertificate, MakesAP256CertificateForItsNamesAndKeepsIt) {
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

}  // namespace
