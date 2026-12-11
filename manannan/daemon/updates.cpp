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

using dagda::heads::RegisterExpect;
using dagda::heads::RegisterOp;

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

std::optional<std::vector<std::uint8_t>> open_secret(const std::string& sealed, const BoxKeys& box) {
  if (sodium_init() < 0) throw std::runtime_error("libsodium could not start");  // LCOV_EXCL_LINE
  const auto octets = from_hex(sealed);
  if (!octets || octets->size() <= crypto_box_SEALBYTES) return std::nullopt;
  std::vector<std::uint8_t> secret(octets->size() - crypto_box_SEALBYTES);
  if (crypto_box_seal_open(secret.data(), octets->data(), octets->size(), box.public_key.data(), box.secret_key.data()) != 0) return std::nullopt;
  return secret;
}

std::map<std::string, UpdateKey> read_update_keys(Zones& zones) {
  const std::size_t prefix = std::char_traits<char>::length(update_key_prefix);
  std::map<std::string, UpdateKey> keys;
  for (const auto& [register_key, value] : zones.values(update_key_prefix)) {
    try {
      UpdateKey key = decode_update_key(value);
      key.name = register_key.substr(prefix);
      keys[key.name] = std::move(key);
    } catch (const std::exception&) {
      // A key that cannot be read signs nothing.
    }
  }
  // "tsig-seal/<key name>/<node id>": node ids hold no '/'.
  const std::size_t seal_prefix = std::char_traits<char>::length(update_seal_prefix);
  for (const auto& [register_key, sealed] : zones.values(update_seal_prefix)) {
    const auto slash = register_key.rfind('/');
    if (slash < seal_prefix) continue;  // LCOV_EXCL_LINE: the prefix ends in one
    const auto key = keys.find(register_key.substr(seal_prefix, slash - seal_prefix));
    if (key != keys.end()) key->second.sealed.emplace(register_key.substr(slash + 1), sealed);
  }
  return keys;
}

namespace {

dagda::store::Bytes bytes(const std::string& text) { return dagda::store::Bytes(text.begin(), text.end()); }

// The removal of each sealing added to the key `name`.
std::vector<RegisterOp> added_sealing_removals(Zones& zones, const std::string& name) {
  std::vector<RegisterOp> ops;
  for (const auto& [register_key, sealed] : zones.values(update_seal_prefix + name + "/")) ops.push_back(RegisterOp::remove(register_key));
  return ops;
}

// The key a register holds: none when it is not there or cannot be read.
std::optional<UpdateKey> key_held(const std::optional<dagda::heads::Register>& held) {
  if (!held) return std::nullopt;
  try {
    return decode_update_key(std::string(held->value.begin(), held->value.end()));
  } catch (const std::exception&) {
    return std::nullopt;
  }
}

// What removes the key `name` and the sealings added to it.
std::vector<RegisterOp> key_removal(Zones& zones, const std::string& name) {
  auto ops = added_sealing_removals(zones, name);
  ops.push_back(RegisterOp::remove(update_key_prefix + name));
  return ops;
}

}  // namespace

Zones::Decide update_key_creation(Zones& zones, UpdateKey key) {
  return [&zones, key = std::move(key)](const std::optional<StoredRegister>& zone_now) {
    if (!zone_now) throw NoZone(key_name(key.zone));
    const std::string register_key = update_key_prefix + key.name;
    // On its own register too: a key of this name made meanwhile may be another zone's.
    const auto held = zones.held(register_key);
    if (key_held(held)) throw AlreadyExists("the update key " + key.name + " exists");
    auto ops = added_sealing_removals(zones, key.name);
    ops.push_back(RegisterOp::put(register_key, bytes(encode_update_key(key)), {}, {}, held ? RegisterExpect::at(held->version()) : RegisterExpect::absent()));
    return std::optional(ZoneChange{.ops = std::move(ops)});
  };
}

void create_update_key(Zones& zones, const UpdateKey& key) { zones.change(key.zone, "the update key " + key.name, update_key_creation(zones, key)); }

void remove_update_key(Zones& zones, const std::string& origin, const std::string& name) {
  const std::string zone = key_name(origin);
  zones.change(zone, "the removal of the update key " + name, [&](const std::optional<StoredRegister>& zone_now) -> std::optional<ZoneChange> {
    if (!zone_now) throw NoZone(zone);
    const auto key = key_held(zones.held(update_key_prefix + name));
    if (!key || key->zone != zone) return std::nullopt;
    return ZoneChange{.ops = key_removal(zones, name)};
  });
}

std::vector<RegisterOp> update_key_removals(Zones& zones, const std::string& origin) {
  const std::string zone = key_name(origin);
  std::vector<RegisterOp> ops;
  for (const auto& [name, key] : read_update_keys(zones)) {
    if (key.zone != zone) continue;
    for (auto& op : key_removal(zones, name)) ops.push_back(std::move(op));
  }
  return ops;
}

std::size_t reseal_update_keys(Zones& zones, const std::string& node, const BoxKeys& box, const std::map<std::string, std::array<std::uint8_t, 32>>& sealers) {
  std::map<std::string, std::optional<std::string>> writes;
  for (const auto& [name, key] : read_update_keys(zones)) {
    const auto mine = key.sealed.find(node);
    if (mine == key.sealed.end()) continue;
    std::optional<std::vector<std::uint8_t>> secret;
    for (const auto& [other, public_key] : sealers) {
      if (key.sealed.count(other)) continue;
      if (!secret) secret = open_secret(mine->second, box);
      if (!secret) break;  // sealed to this node under another key: it cannot help
      writes[update_seal_prefix + name + "/" + other] = seal_secret(*secret, public_key);
    }
  }
  zones.write_values(writes);
  return writes.size();
}

Updates::Updates(Zones& zones, std::string node, BoxKeys box, std::function<void()> judged)
    : _zones(zones), _node(std::move(node)), _box(box), _judged(std::move(judged)) {}

std::size_t Updates::reseal(const std::map<std::string, std::array<std::uint8_t, 32>>& sealers) { return reseal_update_keys(_zones, _node, _box, sealers); }

std::vector<std::uint8_t> Updates::handle(std::span<const std::uint8_t> message, std::uint64_t now) {
  dns::Message request;
  if (dns::parse_message(message, request, dns::ParseLimits{.max_records = 1024}) != dns::ParseError::none) {
    // FORMERR to what has a header to answer; nothing to what has not.
    if (message.size() < dns::header_octets) return {};
    request.questions.clear();
    return response(request, dns::rcode::formerr);
  }
  if (request.header.qr) return {};

  // The TSIG is not the update's: it is the last additional record, and an update has no others it reads.
  request.additionals.clear();

  // What a verified request's answer is signed with: its key, and what its TSIG carried.
  struct Signing {
    dns::TsigKey key;
    std::uint16_t fudge;
    std::vector<std::uint8_t> mac;
  };
  std::optional<Signing> signing;
  std::vector<std::uint8_t> answer;
  const auto sign = [&](std::uint16_t rcode) { return dns::append_tsig(response(request, rcode), signing->key, now, signing->fudge, signing->mac); };

  // The whole request judged from the zone as it is now, its key included:
  // sets `answer`, and gives what is to be written, if anything is.
  const auto decide = [&](const std::optional<StoredRegister>& zone_now) -> std::optional<ZoneChange> {
    signing.reset();
    // The keys this node can open: each one's secret, sealed to this node.
    std::map<std::string, std::pair<UpdateKey, dns::TsigKey>> keys;
    for (auto& [register_name, key] : read_update_keys(_zones)) {
      const auto sealed = key.sealed.find(_node);
      const auto name = dns::Name::from_text(key.name);
      if (sealed == key.sealed.end() || !name) continue;
      auto secret = open_secret(sealed->second, _box);
      if (!secret) continue;
      keys[name->lowered().to_text()] = {std::move(key), dns::TsigKey{*name, std::move(*secret)}};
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
        answer = response(request, dns::rcode::refused);  // an update must be signed
        return std::nullopt;
      case dns::TsigCheck::Outcome::malformed:
        answer = response(request, dns::rcode::formerr);
        return std::nullopt;
      case dns::TsigCheck::Outcome::refused:
        if (check.error == dns::tsig_error::badtime) {
          // RFC 8945 5.2.3: signed, the client's time, the server's in Other Data.
          std::vector<std::uint8_t> server_time;
          for (int shift = 40; shift >= 0; shift -= 8) server_time.push_back(static_cast<std::uint8_t>(now >> shift));
          answer = dns::append_tsig(response(request, dns::rcode::notauth), *check.key, check.record->time_signed, check.record->fudge, check.record->mac,
                                    dns::tsig_error::badtime, server_time);
        } else {
          answer = dns::append_error_tsig(response(request, dns::rcode::notauth), *check.record, check.error);
        }
        return std::nullopt;
      case dns::TsigCheck::Outcome::verified:
        break;
    }
    const auto& [key, tsig_key] = keys.at(check.key->name.lowered().to_text());
    signing = Signing{tsig_key, check.record->fudge, check.record->mac};
    const auto answered = [&](std::uint16_t rcode) {
      answer = sign(rcode);
      return std::nullopt;
    };
    if (request.header.opcode != dns::opcode_update) return answered(dns::rcode::notimp);
    // The key's zone, and only it, while there is one.
    const auto zone = dns::Name::from_text(key.zone);
    const auto subtree = dns::Name::from_text(key.subtree);
    if (!zone_now || !zone || !subtree || request.questions.size() != 1 || !(request.questions.front().name.lowered() == zone->lowered()))
      return answered(dns::rcode::notauth);
    dns::UpdateResult result = dns::apply_update(request, *zone, _zones.record_sets(key.zone), *subtree);
    if (result.rcode != dns::rcode::noerror) return answered(result.rcode);
    for (auto& change : result.changes)
      if (change.set && is_acme_challenge(change.owner)) change.set->ttl = acme_challenge_ttl;
    const auto expires = static_cast<std::int64_t>(now + key.lifetime) * 1000000000LL;
    auto ops = update_writes(key.zone, result.changes, expires);
    answer = sign(dns::rcode::noerror);
    if (ops.empty()) return std::nullopt;
    _judged();
    return ZoneChange{.ops = std::move(ops)};
  };

  // The zone an update names; none for a request that names none the store could hold.
  std::optional<std::string> origin;
  try {
    if (request.questions.size() == 1) origin = key_name(request.questions.front().name.to_text());
  } catch (const std::invalid_argument&) {
    // Judged as one for a zone that is not here.
  }
  try {
    if (origin)
      _zones.change(*origin, "an update to the zone " + *origin, decide);
    else
      decide(std::nullopt);
  } catch (const std::exception&) {
    if (!signing) throw;  // the store cannot be read, so there is no key to sign with
    return sign(dns::rcode::servfail);
  }
  return answer;
}

}  // namespace manannan::daemon
