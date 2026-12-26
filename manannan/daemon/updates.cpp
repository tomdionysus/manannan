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
  if (!key.id.empty()) n["id"] = key.id;
  if (!key.algorithm.empty()) n["algorithm"] = key.algorithm;
  if (!key.update) n["update"] = false;
  for (const auto& [node, sealed] : key.sealed) n["sealed"][node] = sealed;
  if (key.next) {
    YAML::Node next;
    next["id"] = key.next->id;
    next["staged"] = key.next->staged;
    if (key.next->external) next["external"] = true;
    if (key.next->aborting) next["aborting"] = true;
    for (const auto& [node, sealed] : key.next->sealed) next["sealed"][node] = sealed;
    for (const auto& node : key.next->restoring) next["restoring"].push_back(node);
    n["next"] = next;
  }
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
    key.update = n["update"].as<bool>(true);
    if (const auto algorithm = n["algorithm"]; algorithm) {
      const auto named = dns::tsig_algorithm(algorithm.as<std::string>());
      if (!named) throw std::runtime_error("an update key's algorithm is not taken");
      key.algorithm = stored_algorithm(*named);
    }
    for (const auto& entry : n["sealed"]) key.sealed[entry.first.as<std::string>()] = entry.second.as<std::string>();
    if (const auto next = n["next"]; next) {
      if (!next.IsMap()) throw std::runtime_error("an update key's next is a map");
      UpdateKeyNext staged;
      staged.id = next["id"].as<std::string>();
      if (staged.id.empty()) throw std::runtime_error("an update key's next has no id");
      staged.staged = next["staged"].as<std::uint64_t>();
      staged.external = next["external"].as<bool>(false);
      staged.aborting = next["aborting"].as<bool>(false);
      for (const auto& entry : next["sealed"]) staged.sealed[entry.first.as<std::string>()] = entry.second.as<std::string>();
      for (const auto& node : next["restoring"]) staged.restoring.insert(node.as<std::string>());
      key.next = std::move(staged);
    }
    return key;
  } catch (const YAML::Exception& error) {
    throw std::runtime_error(std::string("not an update key: ") + error.what());
  }
}

std::string stored_algorithm(const dns::Name& algorithm) {
  if (algorithm.lowered() == dns::hmac_sha256()) return "";
  const auto text = algorithm.lowered().to_text();
  return text.substr(0, text.size() - 1);
}

dns::Name update_key_algorithm(const UpdateKey& key) {
  const auto named = key.algorithm.empty() ? std::nullopt : dns::tsig_algorithm(key.algorithm);
  return named ? *named : dns::hmac_sha256();
}

std::size_t update_key_secret_size(const UpdateKey& key) {
  const auto algorithm = update_key_algorithm(key);
  return algorithm == dns::hmac_sha512() ? 64 : algorithm == dns::hmac_sha384() ? 48 : 32;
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

std::map<std::string, UpdateKey> read_update_keys(Zones& zones, const Zones::Bound& bound) {
  const std::size_t prefix = std::char_traits<char>::length(update_key_prefix);
  std::map<std::string, UpdateKey> keys;
  for (const auto& [register_key, value] : zones.values(update_key_prefix, bound)) {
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
  for (const auto& [register_key, sealed] : zones.values(update_seal_prefix, bound)) {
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

dagda::store::Bytes bytes(const std::string& text) { return dagda::store::Bytes(text.begin(), text.end()); }

// The removal of each sealing added to the key `name`.
std::vector<RegisterOp> added_sealing_removals(Zones& zones, const std::string& name, const Zones::Bound& bound) {
  std::vector<RegisterOp> ops;
  for (const auto& [register_key, sealed] : zones.values(update_seal_prefix + name + "/", bound)) ops.push_back(RegisterOp::remove(register_key));
  return ops;
}

// The key a register holds: none when it is not there, is a deleted key's, or cannot be read.
std::optional<UpdateKey> key_held(const std::optional<dagda::heads::Register>& held) {
  if (!held) return std::nullopt;
  try {
    return decode_update_key(std::string(held->value.begin(), held->value.end()));
  } catch (const std::exception&) {
    return std::nullopt;
  }
}

// What removes the key `name`. Its register is kept, as a deleted key's, and
// not removed: a removal is forgotten in time, and a store older than it would
// bring the key back.
std::vector<RegisterOp> key_removal(Zones& zones, const std::string& name, const Zones::Bound& bound) {
  auto ops = added_sealing_removals(zones, name, bound);
  ops.push_back(RegisterOp::put(update_key_prefix + name, bytes(deleted_key)));
  return ops;
}

}  // namespace

Zones::Decide update_key_creation(Zones& zones, UpdateKey key) {
  return [&zones, key = std::move(key)](const std::optional<StoredRegister>& zone_now, const Zones::Bound& bound) {
    if (!zone_now) throw NoZone(key_name(key.zone));
    const std::string register_key = update_key_prefix + key.name;
    // On its own register too: a key of this name made meanwhile may be another zone's.
    const auto held = zones.held(register_key, bound);
    if (key_held(held)) throw AlreadyExists("the update key " + key.name + " exists");
    auto ops = added_sealing_removals(zones, key.name, bound);
    ops.push_back(RegisterOp::put(register_key, bytes(encode_update_key(key)), {}, {}, held ? RegisterExpect::at(held->version()) : RegisterExpect::absent()));
    return std::optional(ZoneChange{.ops = std::move(ops), .counted = false});
  };
}

std::map<std::string, std::vector<std::string>> dangling_keys(Zones& zones) {
  const auto keys = read_update_keys(zones, Zones::Bound{});  // outside any change
  std::map<std::string, std::vector<std::string>> dangling;
  for (const auto& origin : zones.origins()) {
    const auto zone = zones.zone(origin);
    if (!zone) continue;  // LCOV_EXCL_LINE: removed between the two reads
    for (const auto& name : named_keys(zone->settings)) {
      const auto key = keys.find(name);
      if (key == keys.end() || key->second.zone != origin) dangling[origin].push_back(name);
    }
  }
  return dangling;
}

void create_update_key(Zones& zones, const UpdateKey& key) { zones.change(key.zone, "the update key " + key.name, update_key_creation(zones, key)); }

void remove_update_key(Zones& zones, const std::string& origin, const std::string& name) {
  const std::string zone = key_name(origin);
  zones.change(zone, "the removal of the update key " + name,
               [&](const std::optional<StoredRegister>& zone_now, const Zones::Bound& bound) -> std::optional<ZoneChange> {
                 if (!zone_now) throw NoZone(zone);
                 const auto key = key_held(zones.held(update_key_prefix + name, bound));
                 if (!key || key->zone != zone) return std::nullopt;
                 return ZoneChange{.ops = key_removal(zones, name, bound), .counted = false};
               });
}

std::vector<RegisterOp> update_key_removals(Zones& zones, const std::string& origin, const Zones::Bound& bound) {
  const std::string zone = key_name(origin);
  std::vector<RegisterOp> ops;
  for (const auto& [name, key] : read_update_keys(zones, bound)) {
    if (key.zone != zone) continue;
    for (auto& op : key_removal(zones, name, bound)) ops.push_back(std::move(op));
  }
  return ops;
}

void count_forms(Zones& zones, const std::string& node, const Sealing& sealing, OlderForms& counts) {
  const auto count = [&](const std::map<std::string, std::string>& sealed, const std::string& context) {
    const auto mine = sealed.find(node);
    if (mine == sealed.end()) return;
    if (const auto octets = from_hex(mine->second)) counts.add(sealing.form(*octets, context));
  };
  for (const auto& [name, key] : read_update_keys(zones, Zones::Bound{})) {  // outside any change
    count(key.sealed, update_key_context(name, node));
    if (key.next) count(key.next->sealed, update_key_context(name, node));
  }
}

std::size_t reseal_update_keys(Zones& zones, const std::string& node, const Sealer& sealer, const std::map<std::string, Sealer::Octets>& sealers,
                               std::optional<dannan::contract::TimePoint> deadline) {
  std::map<std::string, std::optional<std::string>> writes;
  std::size_t dropped_count = 0;
  // A drop refused for a reseed waited on past the deadline: the other keys go on, and it is thrown once they have.
  std::optional<ReseedPending> pending;
  for (const auto& [name, key] : read_update_keys(zones, Zones::Bound{})) {  // outside any change
    const auto mine = key.sealed.find(node);
    if (mine == key.sealed.end()) continue;
    std::optional<Sealer::Secret> secret;
    const auto opens = [&] {
      if (!secret) secret = open_secret(sealer, mine->second, update_key_context(name, node));
      return secret.has_value();
    };
    for (const auto& [other, public_key] : sealers) {
      const auto held = key.sealed.find(other);
      if (held != key.sealed.end() && settled(sealer, held->second, other == node, update_key_context(name, other))) continue;
      if (!opens()) break;  // sealed to this node under another key, or refused: it cannot help
      if (auto sealed = seal_secret(sealer, secret->reveal(), public_key, update_key_context(name, other)))
        writes[update_seal_prefix + name + "/" + other] = seal_mark(key) + *sealed;
    }
    // A node no longer among `sealers` (it stopped serving: Decision 74) has
    // its sealings dropped, its own register and the key's, by one among them
    // that opens the key: never this node's own, so the key always keeps one.
    if (!sealers.count(node)) continue;
    std::set<std::string> dropped;
    for (const auto& [other, sealed] : key.sealed)
      if (other != node && !sealers.count(other)) dropped.insert(other);
    if (key.next)
      for (const auto& [other, sealed] : key.next->sealed)
        if (other != node && !sealers.count(other)) dropped.insert(other);
    if (dropped.empty() || !opens()) continue;
    const std::string register_key = update_key_prefix + name;
    try {
      zones.change(
          key.zone, "the sealings of the update key " + name + " to nodes that no longer serve",
          [&zones, &dropped, &name, &register_key, id = key.id](const std::optional<StoredRegister>&, const Zones::Bound& bound) -> std::optional<ZoneChange> {
            const auto held = zones.held(register_key, bound);
            auto now = key_held(held);
            if (!now || now->id != id) return std::nullopt;  // removed or made again meanwhile: the next load reads it anew
            std::vector<RegisterOp> ops;
            for (const auto& [added, sealed] : zones.values(update_seal_prefix + name + "/", bound))
              if (dropped.count(added.substr(added.rfind('/') + 1))) ops.push_back(RegisterOp::remove(added));
            const auto gone = [&](const auto& entry) { return dropped.count(entry.first) > 0; };
            const bool next_dropped = now->next && std::erase_if(now->next->sealed, gone) > 0;
            if (std::erase_if(now->sealed, gone) > 0 || next_dropped) {
              now->name = name;
              ops.push_back(RegisterOp::put(register_key, bytes(encode_update_key(*now)), {}, {}, RegisterExpect::at(held->version())));
            }
            if (ops.empty()) return std::nullopt;  // LCOV_EXCL_LINE: what was read a moment before is gone
            return ZoneChange{.ops = std::move(ops), .counted = false};
          },
          deadline);
    } catch (const ReseedPending& refused) {
      if (!pending) pending.emplace(refused);
      continue;
    }
    dropped_count += dropped.size();
  }
  zones.write_values(writes);
  if (pending) throw *pending;
  return writes.size() + dropped_count;
}

CheckedRequest check_request(std::span<const std::uint8_t> message, Zones& zones, const std::string& node, const Sealer& sealer, std::uint64_t now,
                             const dns::TsigMacs& macs, const Zones::Bound& bound) {
  // The keys this node can open: each one's secret, sealed to this node.
  std::map<std::string, std::pair<UpdateKey, dns::TsigKey>> keys;
  // And while a roll is staged (key_roll.h), its next secret, when sealed to this node.
  std::map<std::string, dns::TsigKey> nexts;
  for (auto& [register_name, key] : read_update_keys(zones, bound)) {
    const auto sealed = key.sealed.find(node);
    const auto name = dns::Name::from_text(key.name);
    if (sealed == key.sealed.end() || !name) continue;
    const auto secret = open_secret(sealer, sealed->second, update_key_context(key.name, node));
    if (!secret) continue;
    const auto algorithm = update_key_algorithm(key);
    if (key.next) {
      const auto next_sealed = key.next->sealed.find(node);
      const auto next = next_sealed == key.next->sealed.end() ? std::nullopt : open_secret(sealer, next_sealed->second, update_key_context(key.name, node));
      if (next)
        nexts.emplace(name->lowered().to_text(), dns::TsigKey{*name, std::vector<std::uint8_t>(next->reveal().begin(), next->reveal().end()), algorithm});
    }
    keys[name->lowered().to_text()] = {std::move(key),
                                       dns::TsigKey{*name, std::vector<std::uint8_t>(secret->reveal().begin(), secret->reveal().end()), algorithm}};
  }
  auto check = dns::check_tsig(
      message,
      [&](const dns::Name& name) -> const dns::TsigKey* {
        const auto found = keys.find(name.lowered().to_text());
        return found == keys.end() ? nullptr : &found->second.second;
      },
      now, macs);
  if (check.outcome == dns::TsigCheck::Outcome::refused && check.error == dns::tsig_error::badsig && !nexts.empty()) {
    auto again = dns::check_tsig(
        message,
        [&](const dns::Name& name) -> const dns::TsigKey* {
          const auto found = nexts.find(name.lowered().to_text());
          return found == nexts.end() ? nullptr : &found->second;
        },
        now, macs);
    if (again.outcome == dns::TsigCheck::Outcome::verified) check = std::move(again);
  }
  CheckedRequest checked;
  if (check.key) checked.key = *check.key;
  if (check.outcome == dns::TsigCheck::Outcome::verified) checked.stored = keys.at(check.key->name.lowered().to_text()).first;
  check.key = nullptr;  // it points into `keys`
  checked.check = std::move(check);
  return checked;
}

std::vector<std::uint8_t> tsig_failure_answer(const CheckedRequest& checked, const std::function<std::vector<std::uint8_t>(std::uint16_t)>& response,
                                              std::uint64_t now, const dns::TsigMacs& macs) {
  if (checked.check.outcome == dns::TsigCheck::Outcome::malformed) return response(dns::rcode::formerr);
  if (checked.check.error == dns::tsig_error::badtime) {
    // RFC 8945 5.2.3: signed, the client's time, the server's in Other Data.
    std::vector<std::uint8_t> server_time;
    for (int shift = 40; shift >= 0; shift -= 8) server_time.push_back(static_cast<std::uint8_t>(now >> shift));
    return dns::append_tsig(response(dns::rcode::notauth), *checked.key, *macs.find(checked.key->algorithm), checked.check.record->time_signed,
                            checked.check.record->fudge, checked.check.record->mac, dns::tsig_error::badtime, server_time);
  }
  return dns::append_error_tsig(response(dns::rcode::notauth), *checked.check.record, checked.check.error);
}

Updates::Updates(Zones& zones, std::string node, const Sealer& sealer, const dns::TsigMacs& macs, std::size_t max_records)
    : _zones(zones), _node(std::move(node)), _sealer(sealer), _macs(macs), _max_records(max_records) {}

std::size_t Updates::reseal(const std::map<std::string, Sealer::Octets>& sealers, std::optional<dannan::contract::TimePoint> deadline) {
  return reseal_update_keys(_zones, _node, _sealer, sealers, deadline);
}

std::vector<std::uint8_t> Updates::handle(std::span<const std::uint8_t> message, std::uint64_t now, std::optional<dannan::contract::TimePoint> deadline) {
  dns::Message request;
  if (dns::parse_message(message, request, dns::ParseLimits{.max_records = _max_records}) != dns::ParseError::none) {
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
  const auto sign = [&](std::uint16_t rcode) {
    return dns::append_tsig(response(request, rcode), signing->key, *_macs.find(signing->key.algorithm), now, signing->fudge, signing->mac);
  };

  // Without a prerequisite it waits on nothing the cluster has to agree
  // (RFC 2136 2.4), so it is accepted, record by record (Decision 170).
  const bool plain = request.answers.empty();

  // The whole request judged from the zone as it is now, its key included:
  // sets `answer`, and gives what is to be written, if anything is.
  const auto decide = [&](const std::optional<StoredRegister>& zone_now, const Zones::Bound& bound) -> std::optional<ZoneChange> {
    signing.reset();
    const auto checked = check_request(message, _zones, _node, _sealer, now, _macs, bound);
    if (checked.check.outcome == dns::TsigCheck::Outcome::unsigned_message) {
      answer = response(request, dns::rcode::refused);  // an update must be signed
      return std::nullopt;
    }
    if (checked.check.outcome != dns::TsigCheck::Outcome::verified) {
      answer = tsig_failure_answer(checked, [&](std::uint16_t rcode) { return response(request, rcode); }, now, _macs);
      return std::nullopt;
    }
    const auto& key = *checked.stored;
    signing = Signing{*checked.key, checked.check.record->fudge, checked.check.record->mac};
    const auto answered = [&](std::uint16_t rcode) {
      answer = sign(rcode);
      return std::nullopt;
    };
    if (request.header.opcode != dns::opcode_update) return answered(dns::rcode::notimp);
    // The key's zone, and only it, while there is one; and a key for transfers only changes nothing.
    if (!key.update) return answered(dns::rcode::notauth);
    const auto zone = dns::Name::from_text(key.zone);
    const auto subtree = dns::Name::from_text(key.subtree);
    if (!zone_now || !zone || !subtree || request.questions.size() != 1 || !(request.questions.front().name.lowered() == zone->lowered()))
      return answered(dns::rcode::notauth);
    // In a zone with dnssec on, the server makes the DNSSEC types itself: an update naming one is refused.
    const bool server_signs = decode_zone(zone_now->value).dnssec;
    const dns::RecordSets sets = _zones.record_sets(key.zone, bound);
    dns::UpdateResult result = dns::apply_update(request, *zone, sets, *subtree, server_signs);
    if (result.rcode != dns::rcode::noerror) return answered(result.rcode);
    for (auto& change : result.changes)
      if (change.set && is_acme_challenge(change.owner)) change.set->ttl = acme_challenge_ttl;
    const auto expires = static_cast<std::int64_t>(now + key.lifetime) * 1000000000LL;
    auto ops = update_writes(key.zone, result.changes, expires, _zones.writes_wire());
    std::vector<RecordChange> items;
    if (plain) items = update_items(key.zone, sets, result.changes, request, expires);
    answer = sign(dns::rcode::noerror);
    if (ops.empty() && items.empty()) return std::nullopt;
    return ZoneChange{.ops = std::move(ops), .items = std::move(items)};
  };

  // The zone an update names; none for a request that names none the store could hold.
  std::optional<std::string> origin;
  try {
    if (request.questions.size() == 1) origin = key_name(request.questions.front().name.to_text());
  } catch (const std::invalid_argument&) {
    // Judged as one for a zone that is not here.
  }
  try {
    if (origin && plain)
      _zones.plain_change(*origin, "an update to the zone " + *origin, decide, deadline);
    else if (origin)
      _zones.change(*origin, "an update to the zone " + *origin, decide, deadline);
    else
      decide(std::nullopt, Zones::Bound{});  // no zone: nothing is read under a change
  } catch (const ReseedPending&) {
    // Its deadline passed while the zone's reseed was decided, before it was
    // judged: nothing is written. Answered as its TSIG allows, SERVFAIL when
    // it verifies; an unsigned update is refused, as ever.
    const auto checked = check_request(message, _zones, _node, _sealer, now, _macs, Zones::Bound{});  // outside any change
    if (checked.check.outcome == dns::TsigCheck::Outcome::unsigned_message) return response(request, dns::rcode::refused);
    if (checked.check.outcome != dns::TsigCheck::Outcome::verified)
      return tsig_failure_answer(checked, [&](std::uint16_t rcode) { return response(request, rcode); }, now, _macs);
    signing = Signing{*checked.key, checked.check.record->fudge, checked.check.record->mac};
    return sign(dns::rcode::servfail);
  } catch (const RecordSetTooLarge&) {
    // A set past the YAML's bound while not every member reads wire form (no
    // set one message carries passes the bound in wire form): the cluster's
    // to refuse, and nothing is written.
    return sign(dns::rcode::refused);
  } catch (const std::exception&) {
    if (!signing) throw;  // the store cannot be read, so there is no key to sign with
    return sign(dns::rcode::servfail);
  }
  return answer;
}

}  // namespace manannan::daemon
