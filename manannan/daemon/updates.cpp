//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/updates.h"

#include <yaml-cpp/yaml.h>

#include <stdexcept>

#include "manannan/dns/tsig.h"
#include "manannan/dns/update.h"
#include "manannan/dns/writer.h"

namespace manannan::daemon {
namespace {

// Whether `owner` is an ACME DNS-01 challenge's name: "_acme-challenge" first.
bool is_acme_challenge(const dns::Name& owner) {
  const dns::Name lowered = owner.lowered();
  const auto parent = lowered.parent();
  if (!parent) return false;
  const auto challenge = parent->prefixed("_acme-challenge");
  return challenge && *challenge == lowered;
}

std::string to_hex(std::span<const std::uint8_t> octets) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string out;
  for (const auto o : octets) out += std::string{digits[o >> 4], digits[o & 0x0f]};
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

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
  if (!key.id.empty()) n["id"] = key.id;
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
    key.id = n["id"].as<std::string>("");
    for (const auto& entry : n["sealed"]) key.sealed[entry.first.as<std::string>()] = entry.second.as<std::string>();
    return key;
  } catch (const YAML::Exception& error) {
    throw std::runtime_error(std::string("not an update key: ") + error.what());
  }
}

std::string update_key_context(const std::string& name, const std::string& node) { return "update-key/" + name + "/" + node; }

std::optional<std::string> seal_secret(const Sealer& sealer, std::span<const std::uint8_t> secret, std::span<const std::uint8_t> to,
                                       const std::string& context) {
  const auto sealed = sealer.seal(to, secret, context);
  if (!sealed) return std::nullopt;
  return to_hex(*sealed);
}

std::optional<Sealer::Secret> open_secret(const Sealer& sealer, const std::string& sealed, const std::string& context) {
  const auto octets = from_hex(sealed);
  if (!octets) return std::nullopt;
  return sealer.open(*octets, context);
}

namespace {

// Whether `sealed`, kept for `holder`, needs no sealing again: in the
// current form; and, kept for this node, opening under its current key.
bool settled(const Sealer& sealer, const std::string& sealed, bool own, std::string_view context) {
  const auto octets = from_hex(sealed);
  return octets && (own ? sealer.fresh(*octets, context) : sealer.current(*octets));
}

// What stands at a deleted key's name: it has no zone, so it is never read as a key.
constexpr const char* deleted_key = "{deleted: true}";

// What an added sealing's register holds in front of the sealing: the id of the key it was made for; nothing for a key with none.
std::string seal_mark(const UpdateKey& key) { return key.id.empty() ? "" : key.id + ":"; }

}  // namespace

std::map<std::string, UpdateKey> read_update_keys(Zones& zones) {
  const std::size_t prefix = std::char_traits<char>::length(update_key_prefix);
  std::map<std::string, UpdateKey> keys;
  for (const auto& [register_key, value] : zones.values(update_key_prefix)) {
    try {
      UpdateKey key = decode_update_key(value);
      key.name = register_key.substr(prefix);
      keys[key.name] = std::move(key);
    } catch (const std::exception&) {
      // A key that cannot be read signs nothing; nor does a deleted one.
    }
  }
  // "tsig-seal/<key name>/<node id>": node ids hold no '/'. One made for this
  // key was written after it, so it stands over the key's own sealing to that
  // node; one made for another key of the name is none.
  const std::size_t seal_prefix = std::char_traits<char>::length(update_seal_prefix);
  for (const auto& [register_key, sealed] : zones.values(update_seal_prefix)) {
    const auto slash = register_key.rfind('/');
    if (slash < seal_prefix) continue;  // LCOV_EXCL_LINE: the prefix ends in one
    const auto key = keys.find(register_key.substr(seal_prefix, slash - seal_prefix));
    if (key == keys.end()) continue;
    const auto mark = seal_mark(key->second);
    if (!sealed.starts_with(mark) || sealed.find(':', mark.size()) != std::string::npos) continue;
    key->second.sealed[register_key.substr(slash + 1)] = sealed.substr(mark.size());
  }
  return keys;
}

namespace {

// The registers of the sealings added to the key `name`, each to be removed.
std::map<std::string, std::optional<std::string>> added_sealings(Zones& zones, const std::string& name) {
  std::map<std::string, std::optional<std::string>> writes;
  for (const auto& [register_key, sealed] : zones.values(update_seal_prefix + name + "/")) writes[register_key] = std::nullopt;
  return writes;
}

}  // namespace

void put_update_key(Zones& zones, const UpdateKey& key) {
  auto writes = added_sealings(zones, key.name);
  writes[update_key_prefix + key.name] = encode_update_key(key);
  zones.write_values(writes);
}

void remove_update_key(Zones& zones, const std::string& name) {
  auto writes = added_sealings(zones, name);
  const std::string register_key = update_key_prefix + name;
  // Kept as deleted, not removed: a removal is forgotten in time, and a store older than it would bring the key back.
  if (zones.values(register_key).contains(register_key)) writes[register_key] = deleted_key;
  zones.write_values(writes);
}

std::size_t reseal_update_keys(Zones& zones, const std::string& node, const Sealer& sealer, const std::map<std::string, Sealer::Octets>& sealers) {
  std::map<std::string, std::optional<std::string>> writes;
  for (const auto& [name, key] : read_update_keys(zones)) {
    const auto mine = key.sealed.find(node);
    if (mine == key.sealed.end()) continue;
    std::optional<Sealer::Secret> secret;
    for (const auto& [other, public_key] : sealers) {
      const auto held = key.sealed.find(other);
      if (held != key.sealed.end() && settled(sealer, held->second, other == node, update_key_context(name, other))) continue;
      if (!secret) secret = open_secret(sealer, mine->second, update_key_context(name, node));
      if (!secret) break;  // sealed to this node under another key, or refused: it cannot help
      if (auto sealed = seal_secret(sealer, secret->reveal(), public_key, update_key_context(name, other)))
        writes[update_seal_prefix + name + "/" + other] = seal_mark(key) + *sealed;
    }
  }
  zones.write_values(writes);
  return writes.size();
}

Updates::Updates(Zones& zones, std::string node, const Sealer& sealer, const dannan::crypto::Mac& hmac_sha256)
    : _zones(zones), _node(std::move(node)), _sealer(sealer), _hmac_sha256(hmac_sha256) {}

std::size_t Updates::reseal(const std::map<std::string, Sealer::Octets>& sealers) { return reseal_update_keys(_zones, _node, _sealer, sealers); }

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
  for (auto& [register_name, key] : read_update_keys(_zones)) {
    const auto sealed = key.sealed.find(_node);
    const auto name = dns::Name::from_text(key.name);
    if (sealed == key.sealed.end() || !name) continue;
    const auto secret = open_secret(_sealer, sealed->second, update_key_context(key.name, _node));
    if (!secret) continue;
    keys[name->lowered().to_text()] = {std::move(key), dns::TsigKey{*name, std::vector<std::uint8_t>(secret->reveal().begin(), secret->reveal().end())}};
  }
  const auto check = dns::check_tsig(
      message,
      [&](const dns::Name& name) -> const dns::TsigKey* {
        const auto found = keys.find(name.lowered().to_text());
        return found == keys.end() ? nullptr : &found->second.second;
      },
      now, _hmac_sha256);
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
        return dns::append_tsig(response(request, dns::rcode::notauth), *check.key, _hmac_sha256, check.record->time_signed, check.record->fudge,
                                check.record->mac, dns::tsig_error::badtime, server_time);
      }
      return dns::append_error_tsig(response(request, dns::rcode::notauth), *check.record, check.error);
    case dns::TsigCheck::Outcome::verified:
      break;
  }
  const auto& [key, tsig_key] = keys.at(check.key->name.lowered().to_text());
  const auto sign = [&](std::uint16_t rcode) {
    return dns::append_tsig(response(request, rcode), tsig_key, _hmac_sha256, now, check.record->fudge, check.record->mac);
  };
  if (request.header.opcode != dns::opcode_update) return sign(dns::rcode::notimp);
  // The key's zone, and only it.
  const auto zone = dns::Name::from_text(key.zone);
  const auto subtree = dns::Name::from_text(key.subtree);
  if (!zone || !subtree || request.questions.size() != 1 || !(request.questions.front().name.lowered() == zone->lowered())) return sign(dns::rcode::notauth);
  // The TSIG is not the update's: it is the last additional record, and an update has no others it reads.
  request.additionals.clear();
  dns::UpdateResult result = dns::apply_update(request, *zone, _zones.record_sets(key.zone), *subtree);
  if (result.rcode != dns::rcode::noerror) return sign(result.rcode);
  for (auto& change : result.changes)
    if (change.set && is_acme_challenge(change.owner)) change.set->ttl = acme_challenge_ttl;
  try {
    const auto expires = static_cast<std::int64_t>(now + key.lifetime) * 1000000000LL;
    _zones.apply_changes(key.zone, result.changes, expires);
  } catch (const RecordSetTooLarge&) {
    return sign(dns::rcode::refused);  // a set the store cannot hold: the update's fault, not the server's
  } catch (const std::exception&) {
    return sign(dns::rcode::servfail);
  }
  return sign(dns::rcode::noerror);
}

}  // namespace manannan::daemon
