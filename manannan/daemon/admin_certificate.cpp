//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/admin_certificate.h"

#include <algorithm>
#include <array>
#include <boost/asio/ip/address.hpp>
#include <cctype>
#include <optional>
#include <stdexcept>
#include <string_view>

#include "dannan/crypto/algorithm.h"
#include "dannan/encoding/base.h"
#include "dannan/identity/durable_file.h"
#include "dannan/identity/secure_memory.h"

namespace manannan::daemon {
namespace {

namespace fs = std::filesystem;
using dannan::crypto::AltName;
using dannan::identity::Certificate;
using dannan::identity::Secret;
using dannan::identity::SecureBuffer;

constexpr std::string_view key_begin = "-----BEGIN PRIVATE KEY-----\n";
constexpr std::string_view key_end = "-----END PRIVATE KEY-----\n";

// The whole file, into `out`; false when it is absent or cannot be read.
template <class Buffer>
bool read_file(dannan::storage::FileSystem& files, const fs::path& path, Buffer& out) {
  auto opened = files.open(path, dannan::storage::OpenMode::reading());
  if (!opened) return false;
  auto& file = *opened.value();
  const auto size = file.size();
  if (!size) return false;  // LCOV_EXCL_LINE: a file opened for reading that cannot be measured
  out.resize(static_cast<std::size_t>(size.value()));
  std::size_t done = 0;
  while (done < out.size()) {
    const auto read = file.read_at(done, std::span<uint8_t>(reinterpret_cast<uint8_t*>(out.data()) + done, out.size() - done));
    if (!read || read.value() == 0) return false;  // LCOV_EXCL_LINE: a read failing, or the file shrinking, under it
    done += read.value();
  }
  return true;
}

// The PKCS#8 key in a PEM "PRIVATE KEY" block (RFC 7468), or an empty Secret.
Secret key_from_pem(const SecureBuffer& text) {
  const std::string_view view(reinterpret_cast<const char*>(text.data()), text.size());
  const auto begin = view.find(key_begin.substr(0, key_begin.size() - 1));
  if (begin == std::string_view::npos) return {};
  const auto body = begin + key_begin.size() - 1;
  const auto end = view.find(key_end.substr(0, key_end.size() - 1), body);
  if (end == std::string_view::npos) return {};
  auto der = dannan::encoding::base64_decode<SecureBuffer>(view.substr(body, end - body));
  if (!der || der->empty()) return {};
  return Secret(std::move(*der));
}

// A PEM text that may hold a private key: wiped when it goes (best effort, as the key's own
// pages are; Decision 45).
struct WipedText {
  std::string text;
  WipedText() = default;
  WipedText(const WipedText&) = delete;
  WipedText& operator=(const WipedText&) = delete;
  ~WipedText() { std::fill(text.begin(), text.end(), '\0'); }
};

void key_to_pem(const Secret& key, WipedText& out) {
  WipedText body;
  body.text = dannan::encoding::base64(key.reveal());
  out.text.reserve(key_begin.size() + key_end.size() + body.text.size() + body.text.size() / 64 + 1);
  out.text.append(key_begin);
  for (std::size_t at = 0; at < body.text.size(); at += 64) {
    out.text.append(body.text, at, 64);
    out.text.push_back('\n');
  }
  out.text.append(key_end);
}

std::optional<boost::asio::ip::address> ip_of(const std::string& name) {
  boost::system::error_code error;
  const auto address = boost::asio::ip::make_address(name, error);
  if (error) return std::nullopt;
  return address;
}

bool same_host(std::string_view a, std::string_view b) {
  return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
           return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y));
         });
}

// Whether the certificate names `name` exactly: an address as an IP entry, any other name as a
// DNS entry (we write no wildcards, so none is matched).
bool covers(const std::vector<AltName>& alt_names, const std::string& name) {
  const auto ip = ip_of(name);
  return std::any_of(alt_names.begin(), alt_names.end(), [&](const AltName& alt) {
    if (ip) return alt.kind == AltName::Kind::ip && ip_of(alt.value) == ip;
    return alt.kind == AltName::Kind::dns && same_host(alt.value, name);
  });
}

std::string fingerprint_of(const Certificate& certificate, const dannan::crypto::Hash& sha256) {
  static constexpr char digits[] = "0123456789ABCDEF";
  std::string out;
  for (const uint8_t octet : sha256.digest(certificate.der())) {
    if (!out.empty()) out += ':';
    out += digits[octet >> 4];
    out += digits[octet & 0x0f];
  }
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

uint64_t unix_ms(std::int64_t unix_seconds) { return static_cast<uint64_t>(std::max<std::int64_t>(unix_seconds, 0)) * 1000; }

}  // namespace

AdminCertificates::AdminCertificates(dannan::storage::FileSystem& files, dannan::crypto::Entropy& entropy, const dannan::crypto::Signer& signer,
                                     const dannan::crypto::Certificates& certificates, const dannan::crypto::Hash& sha256)
    : _files(files), _entropy(entropy), _signer(signer), _certificates(certificates), _sha256(sha256) {
  if (_signer.id() != dannan::crypto::algorithm::es256) throw std::invalid_argument("the admin certificate is signed with ES256");
  if (_sha256.id() != dannan::crypto::algorithm::sha256) throw std::invalid_argument("the admin certificate's fingerprint is SHA-256");
}

AdminCertificate AdminCertificates::ensure(const fs::path& directory, const std::vector<std::string>& names, std::int64_t now_unix) const {
  if (names.empty()) throw std::invalid_argument("the admin certificate needs a name");
  AdminCertificate out{directory / "admin.crt", directory / "admin.key"};

  // The one there, while it is still fit: its key's, for every name, and not near its end.
  {
    std::string chain;
    SecureBuffer key_text;
    if (read_file(_files, out.chain, chain) && read_file(_files, out.key, key_text)) {
      try {
        const auto certificate = Certificate::from_pem(chain);
        const auto key = key_from_pem(key_text);
        const auto renew = unix_ms(now_unix) + static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(admin_certificate_renewal).count());
        const auto alt_names = certificate.alt_names();
        if (key.size() && _signer.public_key(key) == certificate.public_key() && certificate.not_after_unix_ms() > renew &&
            std::all_of(names.begin(), names.end(), [&](const std::string& name) { return covers(alt_names, name); })) {
          out.fingerprint = fingerprint_of(certificate, _sha256);
          return out;
        }
      } catch (const std::exception&) {
        // Not a certificate, or a key not ES256's: made again below.
      }
    }
  }

  const auto key = _signer.generate();
  std::vector<AltName> alt_names;
  for (const auto& name : names) alt_names.push_back({ip_of(name) ? AltName::Kind::ip : AltName::Kind::dns, name});
  uint64_t serial = 0;
  while (serial == 0) {
    std::array<uint8_t, 8> drawn{};
    _entropy.fill(drawn);
    for (const auto octet : drawn) serial = (serial << 8) | octet;
    serial &= 0x7fffffffffffffffULL;  // positive in X.509's DER
  }
  // From an hour back, for clocks a little behind; the end a year from now.
  constexpr std::chrono::hours grace{1};
  const dannan::crypto::Validity validity{unix_ms(now_unix) - std::chrono::duration_cast<std::chrono::milliseconds>(grace).count(),
                                          admin_certificate_validity + grace};
  const auto certificate = _certificates.self_signed(_signer, key, "Manannan admin " + names.front(), alt_names, serial, validity);

  WipedText key_pem;
  key_to_pem(key, key_pem);
  dannan::identity::durable_replace_file(out.key, key_pem.text, _files);
  dannan::identity::durable_replace_file(out.chain, certificate.pem(), _files);
  out.fingerprint = fingerprint_of(certificate, _sha256);
  out.made = true;
  return out;
}

}  // namespace manannan::daemon
