//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/admin_certificate.h"

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <boost/asio/ip/address.hpp>
#include <fstream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <system_error>

namespace manannan::daemon {
namespace {

namespace fs = std::filesystem;

template <typename T, void (*Free)(T*)>
struct Freer {
  void operator()(T* p) const { Free(p); }
};
using Key = std::unique_ptr<EVP_PKEY, Freer<EVP_PKEY, EVP_PKEY_free>>;
using Cert = std::unique_ptr<X509, Freer<X509, X509_free>>;
using Bio = std::unique_ptr<BIO, Freer<BIO, BIO_free_all>>;

std::string read_file(const fs::path& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return {};
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

Bio memory(const std::string& text) { return Bio(BIO_new_mem_buf(text.data(), static_cast<int>(text.size()))); }

std::string drain(BIO* bio) {
  char* data = nullptr;
  const long size = BIO_get_mem_data(bio, &data);
  return std::string(data, static_cast<std::size_t>(size));
}

bool is_ip(const std::string& name) {
  boost::system::error_code error;
  boost::asio::ip::make_address(name, error);
  return !error;
}

// Whether `key` is ECDSA over P-256.
bool p256(EVP_PKEY* key) {
  if (!EVP_PKEY_is_a(key, "EC")) return false;
  char group[64] = {};
  std::size_t length = 0;
  return EVP_PKEY_get_utf8_string_param(key, OSSL_PKEY_PARAM_GROUP_NAME, group, sizeof group, &length) == 1 && std::string(group) == "prime256v1";
}

std::string fingerprint_of(X509* certificate) {
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int size = 0;
  X509_digest(certificate, EVP_sha256(), digest, &size);
  static constexpr char digits[] = "0123456789ABCDEF";
  std::string out;
  for (unsigned int i = 0; i < size; ++i) {
    if (i) out += ':';
    out += digits[digest[i] >> 4];
    out += digits[digest[i] & 0x0f];
  }
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

// The certificate there, when it is still fit for `names` at `now_unix`.
bool usable(const fs::path& chain, const fs::path& key_path, const std::vector<std::string>& names, std::int64_t now_unix, std::string& fingerprint) {
  const std::string pem = read_file(chain);
  const std::string key_pem = read_file(key_path);
  if (pem.empty() || key_pem.empty()) return false;
  auto bio = memory(pem);
  Cert certificate(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
  auto key_bio = memory(key_pem);
  Key key(PEM_read_bio_PrivateKey(key_bio.get(), nullptr, nullptr, nullptr));
  if (!certificate || !key || !p256(key.get()) || X509_check_private_key(certificate.get(), key.get()) != 1) return false;
  time_t renew = static_cast<time_t>(now_unix + std::chrono::duration_cast<std::chrono::seconds>(admin_certificate_renewal).count());
  if (X509_cmp_time(X509_get0_notAfter(certificate.get()), &renew) <= 0) return false;
  for (const auto& name : names) {
    const int covered =
        is_ip(name) ? X509_check_ip_asc(certificate.get(), name.c_str(), 0) : X509_check_host(certificate.get(), name.c_str(), name.size(), 0, nullptr);
    if (covered != 1) return false;
  }
  fingerprint = fingerprint_of(certificate.get());
  return true;
}

void add_extension(X509* certificate, int nid, const std::string& value) {
  X509V3_CTX context;
  X509V3_set_ctx_nodb(&context);
  X509V3_set_ctx(&context, certificate, certificate, nullptr, nullptr, 0);
  std::unique_ptr<X509_EXTENSION, Freer<X509_EXTENSION, X509_EXTENSION_free>> extension(X509V3_EXT_conf_nid(nullptr, &context, nid, value.c_str()));
  if (!extension || X509_add_ext(certificate, extension.get(), -1) != 1)
    throw std::runtime_error("cannot add the admin certificate's extension " + value);  // LCOV_EXCL_LINE
}

// Writes `text` to `path` through a file beside it made 0600 first.
void write_private(const fs::path& path, const std::string& text) {
  const fs::path temporary = path.string() + ".new";
  {
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("cannot write " + temporary.string());
    fs::permissions(temporary, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);
    out << text;
    if (!out) throw std::runtime_error("cannot write " + temporary.string());  // LCOV_EXCL_LINE
  }
  fs::rename(temporary, path);
}

}  // namespace

AdminCertificate admin_certificate(const fs::path& directory, const std::vector<std::string>& names, std::int64_t now_unix) {
  if (names.empty()) throw std::invalid_argument("the admin certificate needs a name");
  AdminCertificate out{directory / "admin.crt", directory / "admin.key"};
  if (usable(out.chain, out.key, names, now_unix, out.fingerprint)) return out;

  Key key(EVP_EC_gen("P-256"));
  Cert certificate(X509_new());
  if (!key || !certificate) throw std::runtime_error("cannot make the admin certificate's key");  // LCOV_EXCL_LINE
  X509_set_version(certificate.get(), 2);
  unsigned char serial[8];
  RAND_bytes(serial, sizeof serial);
  serial[0] &= 0x7f;  // positive
  std::unique_ptr<BIGNUM, Freer<BIGNUM, BN_free>> number(BN_bin2bn(serial, sizeof serial, nullptr));
  BN_to_ASN1_INTEGER(number.get(), X509_get_serialNumber(certificate.get()));
  // From an hour back, for clocks a little behind.
  time_t start = static_cast<time_t>(now_unix);
  X509_time_adj_ex(X509_getm_notBefore(certificate.get()), 0, -3600, &start);
  X509_time_adj_ex(X509_getm_notAfter(certificate.get()), 0,
                   static_cast<long>(std::chrono::duration_cast<std::chrono::seconds>(admin_certificate_validity).count()), &start);
  X509_NAME* subject = X509_get_subject_name(certificate.get());
  const std::string common = "Manannan admin " + names.front();
  X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_UTF8, reinterpret_cast<const unsigned char*>(common.c_str()), -1, -1, 0);
  X509_set_issuer_name(certificate.get(), subject);
  X509_set_pubkey(certificate.get(), key.get());
  std::string alt;
  for (const auto& name : names) alt += (alt.empty() ? "" : ",") + std::string(is_ip(name) ? "IP:" : "DNS:") + name;
  add_extension(certificate.get(), NID_basic_constraints, "critical,CA:FALSE");
  add_extension(certificate.get(), NID_key_usage, "critical,digitalSignature");
  add_extension(certificate.get(), NID_ext_key_usage, "serverAuth");
  add_extension(certificate.get(), NID_subject_key_identifier, "hash");
  add_extension(certificate.get(), NID_subject_alt_name, alt);
  if (X509_sign(certificate.get(), key.get(), EVP_sha256()) <= 0) throw std::runtime_error("cannot sign the admin certificate");  // LCOV_EXCL_LINE

  Bio key_out(BIO_new(BIO_s_mem()));
  Bio chain_out(BIO_new(BIO_s_mem()));
  PEM_write_bio_PrivateKey(key_out.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr);
  PEM_write_bio_X509(chain_out.get(), certificate.get());
  fs::create_directories(directory);
  write_private(out.key, drain(key_out.get()));
  write_private(out.chain, drain(chain_out.get()));
  out.fingerprint = fingerprint_of(certificate.get());
  out.made = true;
  return out;
}

}  // namespace manannan::daemon
