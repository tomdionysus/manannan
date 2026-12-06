//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "aws_sigv4.h"

#include <cctype>
#include <cstdint>
#include <ctime>
#include <iomanip>
#include <span>
#include <sstream>
#include <string_view>

#include "dannan/identity/crypto.h"
#include "dannan/identity/secure_memory.h"

namespace manannan::aws {
namespace {
using Key = dannan::identity::Secret;  // key material in secure memory (aws::Secret holds text)

std::span<const std::uint8_t> bytes_of(std::string_view value) { return {reinterpret_cast<const std::uint8_t*>(value.data()), value.size()}; }

std::string hex(std::span<const std::uint8_t> data) {
  std::ostringstream out;
  out << std::hex << std::setfill('0');
  for (const auto byte : data) out << std::setw(2) << static_cast<unsigned>(byte);
  return out.str();
}

std::string sha256(const dannan::crypto::Hash& hash, const std::string& value) { return hex(hash.digest(bytes_of(value))); }

// HMAC-SHA256(key, value), in secure memory: each step's result is the next
// step's key. The port's plain result is wiped once copied.
Key hmac(const dannan::crypto::Mac& mac, const Key& key, std::string_view value) {
  auto tag = mac.compute(key.reveal(), bytes_of(value));
  Key next{std::span<const std::uint8_t>(tag)};
  dannan::identity::cleanse(tag);
  return next;
}

std::string format_utc(std::chrono::system_clock::time_point time, const char* format) {
  const auto seconds = std::chrono::system_clock::to_time_t(time);
  std::tm utc{};
  gmtime_r(&seconds, &utc);
  std::ostringstream out;
  out << std::put_time(&utc, format);
  return out.str();
}
}  // namespace

std::string url_encode(const std::string& value) {
  std::ostringstream out;
  out << std::uppercase << std::hex << std::setfill('0');
  for (const unsigned char character : value) {
    if (std::isalnum(character) || character == '-' || character == '_' || character == '.' || character == '~')
      out << character;
    else
      out << '%' << std::setw(2) << static_cast<unsigned>(character);
  }
  return out.str();
}

SignedRequest sign_v4(const std::string& method, const std::string& host, const std::string& path, const std::string& query, const std::string& payload,
                      const Credentials& credentials, const std::string& region, const std::string& service, std::chrono::system_clock::time_point now,
                      const Signing& signing) {
  const auto date_time = format_utc(now, "%Y%m%dT%H%M%SZ");
  const auto date = format_utc(now, "%Y%m%d");
  const auto payload_hash = sha256(signing.sha256, payload);
  std::string headers = "host:" + host + "\nx-amz-content-sha256:" + payload_hash + "\nx-amz-date:" + date_time + "\n";
  std::string signed_headers = "host;x-amz-content-sha256;x-amz-date";
  if (!credentials.session_token.empty()) {
    headers += "x-amz-security-token:" + std::string(credentials.session_token.reveal()) + "\n";
    signed_headers += ";x-amz-security-token";
  }
  const auto canonical = method + "\n" + path + "\n" + query + "\n" + headers + "\n" + signed_headers + "\n" + payload_hash;
  const auto scope = date + "/" + region + "/" + service + "/aws4_request";
  const auto string_to_sign = "AWS4-HMAC-SHA256\n" + date_time + "\n" + scope + "\n" + sha256(signing.sha256, canonical);
  const std::string_view prefix = "AWS4";
  const auto prefix_bytes = bytes_of(prefix);
  const auto secret = bytes_of(credentials.secret_access_key.reveal());
  dannan::identity::SecureBuffer first;
  first.reserve(prefix.size() + secret.size());
  first.insert(first.end(), prefix_bytes.begin(), prefix_bytes.end());
  first.insert(first.end(), secret.begin(), secret.end());
  auto key = Key(std::move(first));
  for (const std::string_view part : {std::string_view(date), std::string_view(region), std::string_view(service), std::string_view("aws4_request")})
    key = hmac(signing.hmac_sha256, key, part);
  const auto signature = hmac(signing.hmac_sha256, key, string_to_sign);
  return {
      "AWS4-HMAC-SHA256 Credential=" + credentials.access_key_id + "/" + scope + ", SignedHeaders=" + signed_headers + ", Signature=" + hex(signature.reveal()),
      date_time, payload_hash};
}
}  // namespace manannan::aws
