//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The admin listener's certificate when the operator names none (Decision
// 32): an ECDSA P-256 key and a self-signed certificate for it, kept in the
// node's state directory and made again as it nears its end. Never RSA.
#pragma once
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace manannan::daemon {

// A year; made again when less than thirty days are left.
inline constexpr std::chrono::hours admin_certificate_validity{24 * 365};
inline constexpr std::chrono::hours admin_certificate_renewal{24 * 30};

struct AdminCertificate {
  std::filesystem::path chain;  // PEM
  std::filesystem::path key;    // PEM, 0600
  std::string fingerprint{};    // SHA-256 of the DER, upper-case hex pairs joined by ':'
  bool made = false;            // whether this call made it
};

// The certificate in `directory` (admin.crt and admin.key), made when it is
// missing, unreadable, not ECDSA P-256, or within the renewal period of its
// end at `now_unix`. `names` are its subjectAltNames: each an IP address or
// a DNS name; the first is its common name. Throws std::runtime_error.
AdminCertificate admin_certificate(const std::filesystem::path& directory, const std::vector<std::string>& names, std::int64_t now_unix);

}  // namespace manannan::daemon
