//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/key_set.h"

#include <yaml-cpp/yaml.h>

#include <span>
#include <stdexcept>
#include <tuple>

#include "manannan/dns/dnssec.h"

namespace manannan::daemon {
namespace {

std::string to_hex(std::span<const std::uint8_t> octets) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string out;
  for (const auto o : octets) out += std::string{digits[o >> 4], digits[o & 0x0f]};
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

std::vector<std::uint8_t> from_hex(const std::string& hex) {
  const auto digit = [](char c) -> int { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
  if (hex.size() % 2 != 0) throw std::invalid_argument("not hex");
  std::vector<std::uint8_t> out;
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    const int high = digit(hex[i]);
    const int low = digit(hex[i + 1]);
    if (high < 0 || low < 0) throw std::invalid_argument("not hex");
    out.push_back(static_cast<std::uint8_t>(high << 4 | low));
  }
  return out;
}

}  // namespace

bool signed_after(const SignedKeySet& a, const SignedKeySet& b) {
  if (a.round != 0 && b.round != 0) return std::tie(a.epoch, a.round) > std::tie(b.epoch, b.round);
  if ((a.round != 0) != (b.round != 0)) return a.round != 0;
  return std::tie(a.inception, a.expiration) > std::tie(b.inception, b.expiration);
}

std::string encode_key_set(const SignedKeySet& s) {
  YAML::Node n;
  for (const auto& k : s.dnskeys) n["dnskeys"].push_back(to_hex(k));
  n["rrsig"] = to_hex(s.rrsig);
  n["expiration"] = s.expiration;
  n["inception"] = s.inception;
  n["ttl"] = s.ttl;
  n["cds_rrsig"] = to_hex(s.cds_rrsig);
  n["cdnskey_rrsig"] = to_hex(s.cdnskey_rrsig);
  n["epoch"] = s.epoch;
  n["round"] = s.round;
  YAML::Emitter out;
  out << YAML::Flow << n;
  return out.c_str();
}

std::optional<SignedKeySet> decode_key_set(const std::string& text) {
  try {
    const YAML::Node n = YAML::Load(text);
    if (!n.IsMap()) return std::nullopt;
    SignedKeySet s;
    for (const auto& k : n["dnskeys"]) s.dnskeys.push_back(from_hex(k.as<std::string>()));
    s.rrsig = from_hex(n["rrsig"].as<std::string>());
    s.expiration = n["expiration"].as<std::uint32_t>();
    s.inception = n["inception"].as<std::uint32_t>(0);
    s.ttl = n["ttl"].as<std::uint32_t>(0);
    s.cds_rrsig = from_hex(n["cds_rrsig"].as<std::string>(""));
    s.cdnskey_rrsig = from_hex(n["cdnskey_rrsig"].as<std::string>(""));
    s.epoch = n["epoch"].as<std::uint64_t>(0);
    s.round = n["round"].as<std::uint64_t>(0);
    return s;
  } catch (const YAML::Exception&) {
    return std::nullopt;
  } catch (const std::invalid_argument&) {
    return std::nullopt;
  }
}

KeySetRecords key_set_records(const dns::Name& origin, const std::vector<std::vector<std::uint8_t>>& dnskeys, const dannan::crypto::Hash& sha256) {
  KeySetRecords records{dnskeys, {}, {}};
  for (const auto& rdata : dnskeys) {
    if (rdata.size() < 4 || (rdata[1] & dns::dnskey_sep) == 0) continue;
    records.cdnskey.push_back(rdata);
    records.cds.push_back(dns::ds_rdata(origin, rdata, sha256));
  }
  return records;
}

}  // namespace manannan::daemon
