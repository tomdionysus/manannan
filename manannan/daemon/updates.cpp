//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/updates.h"

#include <sodium.h>
#include <yaml-cpp/yaml.h>

#include <stdexcept>

#include "manannan/dns/tsig.h"
#include "manannan/dns/update.h"
#include "manannan/dns/writer.h"

namespace manannan::daemon {
namespace {

constexpr const char* key_prefix = "tsig/";

std::string to_hex(std::span<const std::uint8_t> octets) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string out;
  for (const auto o : octets) out += std::string{digits[o >> 4], digits[o & 0x0f]};
  return out;
}

std::optional<std::vector<std::uint8_t>> from_hex(const std::string& hex) {
  const auto digit = [](char c) -> int { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
  if (hex.size() % 2 != 0) return std::nullopt;
  std::vector<std::uint8_t> out;
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    const int high = digit(hex[i]);
    const int low = digit(hex[i + 1]);
    if (high < 0 || low < 0) return std::nullopt;
    out.push_back(static_cast<std::uint8_t>(high << 4 | low));
  }
  return out;
}

// The response's header and zone section, with `rcode`.
std::vector<std::uint8_t> response(const dns::Message& request, std::uint16_t rcode) {
  dns::Writer writer;
  writer.header().id = request.header.id;
  writer.header().qr = true;
  writer.header().opcode = dns::opcode_update;
  writer.header().rcode = static_cast<std::uint8_t>(rcode & 0x0f);
  if (request.questions.size() == 1) writer.add_question(request.questions.front());
  return writer.finish();
}

}  // namespace

std::string encode_update_key(const UpdateKey& key) {
  YAML::Node n;
  n["zone"] = key.zone;
  n["subtree"] = key.subtree;
  n["lifetime"] = key.lifetime;
  for (const auto& [node, sealed] : key.sealed) n["sealed"][node] = sealed;
  YAML::Emitter out;
  out << YAML::Flow << n;
  return out.c_str();
}

UpdateKey decode_update_key(const std::string& text) {
  try {
    const YAML::Node n = YAML::Load(text);
    if (!n.IsMap()) throw std::runtime_error("an update key is a map");
    UpdateKey key;
    key.zone = n["zone"].as<std::string>();
    key.subtree = n["subtree"].as<std::string>();
    key.lifetime = n["lifetime"].as<std::uint32_t>();
    for (const auto& entry : n["sealed"]) key.sealed[entry.first.as<std::string>()] = entry.second.as<std::string>();
    return key;
  } catch (const YAML::Exception& error) {
    throw std::runtime_error(std::string("not an update key: ") + error.what());
  }
}

std::string seal_secret(std::span<const std::uint8_t> secret, const std::array<std::uint8_t, 32>& node_public_key) {
  if (sodium_init() < 0) throw std::runtime_error("libsodium could not start");  // LCOV_EXCL_LINE
  std::vector<std::uint8_t> sealed(secret.size() + crypto_box_SEALBYTES);
  crypto_box_seal(sealed.data(), secret.data(), secret.size(), node_public_key.data());
  return to_hex(sealed);
}

Updates::Updates(Zones& zones, std::string node, BoxKeys box) : _zones(zones), _node(std::move(node)), _box(box) {}

std::vector<std::uint8_t> Updates::handle(std::span<const std::uint8_t> message, std::uint64_t now) {
  dns::Message request;
  if (dns::parse_message(message, request, dns::ParseLimits{.max_records = 1024}) != dns::ParseError::none) {
    // FORMERR to what has a header to answer; nothing to what has not.
    if (message.size() < dns::header_octets) return {};
    request.questions.clear();
    return response(request, dns::rcode::formerr);
  }
  if (request.header.qr) return {};

  // The keys this node can open: each one's secret, sealed to this node.
  std::map<std::string, std::pair<UpdateKey, dns::TsigKey>> keys;
  for (const auto& [register_key, value] : _zones.values(key_prefix)) {
    try {
      UpdateKey key = decode_update_key(value);
      key.name = register_key.substr(std::char_traits<char>::length(key_prefix));
      const auto sealed = key.sealed.find(_node);
      const auto name = dns::Name::from_text(key.name);
      if (sealed == key.sealed.end() || !name) continue;
      const auto octets = from_hex(sealed->second);
      if (!octets || octets->size() <= crypto_box_SEALBYTES) continue;
      std::vector<std::uint8_t> secret(octets->size() - crypto_box_SEALBYTES);
      if (crypto_box_seal_open(secret.data(), octets->data(), octets->size(), _box.public_key.data(), _box.secret_key.data()) != 0) continue;
      keys[name->lowered().to_text()] = {key, dns::TsigKey{*name, std::move(secret)}};
    } catch (const std::exception&) {
      // A key that cannot be read signs nothing.
    }
  }
  const auto check = dns::check_tsig(
      message,
      [&](const dns::Name& name) -> const dns::TsigKey* {
        const auto found = keys.find(name.lowered().to_text());
        return found == keys.end() ? nullptr : &found->second.second;
      },
      now);
  switch (check.outcome) {
    case dns::TsigCheck::Outcome::unsigned_message:
      return response(request, dns::rcode::refused);  // an update must be signed
    case dns::TsigCheck::Outcome::malformed:
      return response(request, dns::rcode::formerr);
    case dns::TsigCheck::Outcome::refused:
      if (check.error == dns::tsig_error::badtime) {
        // RFC 8945 5.2.3: signed, the client's time, the server's in Other Data.
        std::vector<std::uint8_t> server_time;
        for (int shift = 40; shift >= 0; shift -= 8) server_time.push_back(static_cast<std::uint8_t>(now >> shift));
        return dns::append_tsig(response(request, dns::rcode::notauth), *check.key, check.record->time_signed, check.record->fudge, check.record->mac,
                                dns::tsig_error::badtime, server_time);
      }
      return dns::append_error_tsig(response(request, dns::rcode::notauth), *check.record, check.error);
    case dns::TsigCheck::Outcome::verified:
      break;
  }
  const auto& [key, tsig_key] = keys.at(check.key->name.lowered().to_text());
  const auto sign = [&](std::uint16_t rcode) { return dns::append_tsig(response(request, rcode), tsig_key, now, check.record->fudge, check.record->mac); };
  if (request.header.opcode != dns::opcode_update) return sign(dns::rcode::notimp);
  // The key's zone, and only it.
  const auto zone = dns::Name::from_text(key.zone);
  const auto subtree = dns::Name::from_text(key.subtree);
  if (!zone || !subtree || request.questions.size() != 1 || !(request.questions.front().name.lowered() == zone->lowered())) return sign(dns::rcode::notauth);
  // The TSIG is not the update's: it is the last additional record, and an update has no others it reads.
  request.additionals.clear();
  const dns::UpdateResult result = dns::apply_update(request, *zone, _zones.record_sets(key.zone), *subtree);
  if (result.rcode != dns::rcode::noerror) return sign(result.rcode);
  try {
    const auto expires = static_cast<std::int64_t>(now + key.lifetime) * 1000000000LL;
    _zones.apply_changes(key.zone, result.changes, expires);
  } catch (const std::exception&) {
    return sign(dns::rcode::servfail);
  }
  return sign(dns::rcode::noerror);
}

}  // namespace manannan::daemon
