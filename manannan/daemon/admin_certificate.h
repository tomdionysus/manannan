//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The admin listener's certificate when the operator names none (Decision
// 32): an ECDSA P-256 key and a self-signed certificate for it, kept in the
// node's state directory and made again as it nears its end. Never RSA. Made
// through Dannan's ports: the key by an ES256 Signer, the certificate by the
// Certificates port, the files through the FileSystem port.
#pragma once
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "dannan/crypto/certificates.h"
#include "dannan/crypto/ports.h"
#include "dannan/storage/file_system.h"

namespace manannan::daemon {

// A year; made again when less than thirty days are left.
inline constexpr std::chrono::hours admin_certificate_validity{24 * 365};
inline constexpr std::chrono::hours admin_certificate_renewal{24 * 30};

struct AdminCertificate {
  std::filesystem::path chain;  // PEM
  std::filesystem::path key;    // PEM (PKCS#8), 0600
  std::string fingerprint{};    // SHA-256 of the DER, upper-case hex pairs joined by ':'
  bool made = false;            // whether this call made it
};

class AdminCertificates {
 public:
  // `signer` must be ES256 and `sha256` SHA-256, the fingerprint a browser
  // shows (std::invalid_argument otherwise); `entropy` draws the serial numbers.
  AdminCertificates(dannan::storage::FileSystem& files, dannan::crypto::Entropy& entropy, const dannan::crypto::Signer& signer,
                    const dannan::crypto::Certificates& certificates, const dannan::crypto::Hash& sha256);

  // The certificate in `directory` (admin.crt and admin.key), made when it is
  // missing, unreadable, not its key's, not ES256, lacking one of `names`, or
  // within the renewal period of its end at `now_unix`. `names` are its
  // subjectAltNames: each an IP address or a DNS name; the first is its common
  // name. Throws std::invalid_argument for no names, std::runtime_error else.
  AdminCertificate ensure(const std::filesystem::path& directory, const std::vector<std::string>& names, std::int64_t now_unix) const;

 private:
  dannan::storage::FileSystem& _files;
  dannan::crypto::Entropy& _entropy;
  const dannan::crypto::Signer& _signer;
  const dannan::crypto::Certificates& _certificates;
  const dannan::crypto::Hash& _sha256;
};

}  // namespace manannan::daemon
