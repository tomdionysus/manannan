//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/updates.h"

#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <iterator>
#include <stdexcept>
#include <string_view>
#include <utility>

#include "manannan/dns/tsig.h"
#include "manannan/dns/update.h"
#include "manannan/dns/writer.h"

namespace manannan::daemon {
namespace {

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
  if (!key.name.empty()) n["name"] = key.name;
  n["zone"] = key.zone;
  n["subtree"] = key.subtree;
  n["lifetime"] = key.lifetime;
  if (!key.id.empty()) n["id"] = key.id;
  if (!key.algorithm.empty()) n["algorithm"] = key.algorithm;
  if (!key.update) n["update"] = false;
  for (const auto& [node, sealed] : key.sealed) n["sealed"][node] = sealed;
  YAML::Emitter out;
  out << YAML::Flow << n;
  return out.c_str();
}

std::string encode_update_next(const UpdateKeyNext& next) {
  YAML::Node n;
  n["id"] = next.id;
  n["staged"] = next.staged;
  if (next.external) n["external"] = true;
  if (next.aborting) n["aborting"] = true;
  for (const auto& [node, sealed] : next.sealed) n["sealed"][node] = sealed;
  for (const auto& node : next.restoring) n["restoring"].push_back(node);
  YAML::Emitter out;
  out << YAML::Flow << n;
  return out.c_str();
}

UpdateKeyNext decode_update_next(const std::string& text) {
  try {
    const YAML::Node n = YAML::Load(text);
    if (!n.IsMap()) throw std::runtime_error("a key's next is a map");
    UpdateKeyNext next;
    next.id = n["id"].as<std::string>();
    if (next.id.empty()) throw std::runtime_error("a key's next has no id");
    next.staged = n["staged"].as<std::uint64_t>();
    next.external = n["external"].as<bool>(false);
    next.aborting = n["aborting"].as<bool>(false);
    for (const auto& entry : n["sealed"]) next.sealed[entry.first.as<std::string>()] = entry.second.as<std::string>();
    for (const auto& node : n["restoring"]) next.restoring.insert(node.as<std::string>());
    return next;
  } catch (const YAML::Exception& error) {
    throw std::runtime_error(std::string("not a key's next: ") + error.what());
  }
}

UpdateKey decode_update_key(const std::string& text) {
  try {
    const YAML::Node n = YAML::Load(text);
    if (!n.IsMap()) throw std::runtime_error("an update key is a map");
    UpdateKey key;
    key.name = n["name"].as<std::string>("");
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

// What an added sealing's register holds in front of the sealing for one of
// 0.5's keys: the id of the key it was made for; nothing for a key with none.
std::string seal_mark(const UpdateKey& key) { return !key.older || key.id.empty() ? "" : key.id + ":"; }

// Where the sealings added to a making are kept, a register for each node id.
std::string added_sealings(const UpdateKey& key) { return update_seal_prefix + (key.older ? key.name : key.id) + "/"; }

bool random_id(const std::string& id) { return !id.empty() && id.find_first_not_of("0123456789abcdef") == std::string::npos; }

dagda::store::Bytes bytes(const std::string& text) { return dagda::store::Bytes(text.begin(), text.end()); }

void require_zone(Zones& zones, const std::string& zone) {
  const auto origins = zones.origins();
  if (std::find(origins.begin(), origins.end(), zone) == origins.end()) throw NoZone(zone);
}

}  // namespace

std::string update_key_id(const UpdateKey& key) { return key.id.empty() ? key.name : key.id; }

std::string update_key_register(const UpdateKey& key) { return key.older ? update_key_prefix + key.name : update_making_prefix + key.id; }

std::vector<UpdateKey> read_makings(Zones& zones, const Zones::Bound& bound) {
  const auto gone = zones.values(update_gone_prefix, bound);
  std::vector<UpdateKey> makings;
  for (const char* prefix : {update_key_prefix, update_making_prefix}) {
    const bool older = prefix == update_key_prefix;
    for (const auto& [register_key, value] : zones.values(prefix, bound)) {
      UpdateKey key;
      try {
        key = decode_update_key(value);
      } catch (const std::exception&) {
        continue;  // one that cannot be read signs nothing; nor does one 0.5 deleted, which says only that
      }
      key.older = older;
      (older ? key.name : key.id) = register_key.substr(std::string_view(prefix).size());
      if (key.name.empty() || gone.count(update_gone_prefix + update_key_id(key))) continue;
      makings.push_back(std::move(key));
    }
  }
  const auto nexts = zones.values(update_next_prefix, bound);
  const auto seals = zones.values(update_seal_prefix, bound);
  for (auto& key : makings) {
    if (const auto next = nexts.find(update_next_prefix + update_key_id(key)); next != nexts.end()) try {
        key.next = decode_update_next(next->second);
      } catch (const std::exception&) {
        // One that cannot be read is no roll.
      }
    // Written after the making, so it stands over the making's own sealing to
    // that node; one made for another of 0.5's keys of the name is none.
    const auto within = added_sealings(key);
    const auto mark = seal_mark(key);
    for (auto at = seals.lower_bound(within); at != seals.end() && at->first.starts_with(within); ++at) {
      const auto& sealed = at->second;
      if (!sealed.starts_with(mark) || sealed.find(':', mark.size()) != std::string::npos) continue;
      key.sealed[at->first.substr(within.size())] = sealed.substr(mark.size());
    }
  }
  return makings;
}

std::map<std::string, UpdateKey> read_update_keys(Zones& zones, const Zones::Bound& bound) {
  std::map<std::string, UpdateKey> keys;
  for (auto& making : read_makings(zones, bound)) {
    const auto [at, first] = keys.try_emplace(making.name, making);
    if (first) continue;
    auto& key = at->second;
    if (making.next && !key.next) {
      making.others = std::move(key.others);
      key.others.clear();
      std::swap(key, making);
    }
    key.others.push_back(std::move(making));
  }
  return keys;
}

std::optional<UpdateKey> key_of_zone(const UpdateKey& key, const std::string& zone) {
  std::optional<UpdateKey> found;
  std::vector<UpdateKey> others;
  const auto take = [&](const UpdateKey& making) {
    if (making.zone != zone) return;
    UpdateKey one = making;
    one.others.clear();
    if (!found)
      found = std::move(one);
    else
      others.push_back(std::move(one));
  };
  take(key);
  for (const auto& other : key.others) take(other);
  if (found) found->others = std::move(others);
  return found;
}

void add_making_removal(Zones& zones, const UpdateKey& key, const Zones::Bound& bound, RegisterWrites& writes) {
  writes[update_gone_prefix + update_key_id(key)] = "1";
  writes[update_key_register(key)] = std::nullopt;
  if (key.next) writes[update_next_prefix + update_key_id(key)] = std::nullopt;
  for (const auto& [register_key, sealed] : zones.values(added_sealings(key), bound)) writes[register_key] = std::nullopt;
}

std::map<std::string, std::vector<std::string>> dangling_keys(Zones& zones) {
  std::set<std::pair<std::string, std::string>> keys;                                            // zone and name
  for (const auto& key : read_makings(zones, Zones::Bound{})) keys.emplace(key.zone, key.name);  // outside any change
  std::map<std::string, std::vector<std::string>> dangling;
  for (const auto& origin : zones.origins()) {
    const auto zone = zones.zone(origin);
    if (!zone) continue;  // LCOV_EXCL_LINE: removed between the two reads
    for (const auto& name : named_keys(zone->settings))
      if (!keys.count({origin, name})) dangling[origin].push_back(name);
  }
  return dangling;
}

void create_update_key(Zones& zones, const UpdateKey& key) {
  if (!random_id(key.id)) throw std::invalid_argument("an update key is made with a random id, in hex");
  require_zone(zones, key_name(key.zone));
  zones.change_values([&](const Zones::Bound& bound) {
    if (read_update_keys(zones, bound).count(key.name)) throw AlreadyExists("the update key " + key.name + " exists");
    UpdateKey made = key;
    made.older = false;
    return RegisterWrites{{update_key_register(made), encode_update_key(made)}};
  });
}

void remove_update_key(Zones& zones, const std::string& origin, const std::string& name) {
  const std::string zone = key_name(origin);
  require_zone(zones, zone);
  zones.change_values([&](const Zones::Bound& bound) {
    RegisterWrites writes;
    for (const auto& key : read_makings(zones, bound))
      if (key.name == name && key.zone == zone) add_making_removal(zones, key, bound, writes);
    return writes;
  });
}

std::vector<RegisterOp> update_key_removals(Zones& zones, const std::string& origin, const Zones::Bound& bound) {
  const std::string zone = key_name(origin);
  RegisterWrites writes;
  for (const auto& key : read_makings(zones, bound))
    if (key.zone == zone) add_making_removal(zones, key, bound, writes);
  std::vector<RegisterOp> ops;
  for (const auto& [register_key, value] : writes) ops.push_back(value ? RegisterOp::put(register_key, bytes(*value)) : RegisterOp::remove(register_key));
  return ops;
}

void count_forms(Zones& zones, const std::string& node, const Sealing& sealing, OlderForms& counts) {
  const auto count = [&](const std::map<std::string, std::string>& sealed, const std::string& context) {
    const auto mine = sealed.find(node);
    if (mine == sealed.end()) return;
    if (const auto octets = from_hex(mine->second)) counts.add(sealing.form(*octets, context));
  };
  for (const auto& key : read_makings(zones, Zones::Bound{})) {  // outside any change
    count(key.sealed, update_key_context(key.name, node));
    if (key.next) count(key.next->sealed, update_key_context(key.name, node));
  }
}

std::size_t reseal_update_keys(Zones& zones, const std::string& node, const Sealer& sealer, const std::map<std::string, Sealer::Octets>& sealers) {
  std::size_t count = 0;
  zones.change_values([&](const Zones::Bound& bound) {
    RegisterWrites writes;
    for (auto& key : read_makings(zones, bound)) {
      const auto mine = key.sealed.find(node);
      if (mine == key.sealed.end()) continue;
      std::optional<Sealer::Secret> secret;
      const auto opens = [&] {
        if (!secret) secret = open_secret(sealer, mine->second, update_key_context(key.name, node));
        return secret.has_value();
      };
      const auto within = added_sealings(key);
      for (const auto& [other, public_key] : sealers) {
        const auto held = key.sealed.find(other);
        if (held != key.sealed.end() && settled(sealer, held->second, other == node, update_key_context(key.name, other))) continue;
        if (!opens()) break;  // sealed to this node under another key, or refused: it cannot help
        if (auto sealed = seal_secret(sealer, secret->reveal(), public_key, update_key_context(key.name, other))) {
          writes[within + other] = seal_mark(key) + *sealed;
          ++count;
        }
      }
      // A node no longer among `sealers` (it stopped serving: Decision 74) has
      // its sealings dropped, its own register and the making's, by one among
      // them that opens the key: never this node's own, so the key always keeps
      // one. A making removed meanwhile elsewhere stays removed, whatever is
      // written here.
      if (!sealers.count(node)) continue;
      std::set<std::string> dropped;
      for (const auto& [other, sealed] : key.sealed)
        if (other != node && !sealers.count(other)) dropped.insert(other);
      if (key.next)
        for (const auto& [other, sealed] : key.next->sealed)
          if (other != node && !sealers.count(other)) dropped.insert(other);
      if (dropped.empty() || !opens()) continue;
      count += dropped.size();
      for (const auto& [added, sealed] : zones.values(within, bound))
        if (dropped.count(added.substr(within.size()))) writes[added] = std::nullopt;
      const auto gone = [&](const auto& entry) { return dropped.count(entry.first) > 0; };
      if (key.next && std::erase_if(key.next->sealed, gone) > 0) writes[update_next_prefix + update_key_id(key)] = encode_update_next(*key.next);
      if (std::erase_if(key.sealed, gone) > 0) writes[update_key_register(key)] = encode_update_key(key);
    }
    return writes;
  });
  return count;
}

CheckedRequest check_request(std::span<const std::uint8_t> message, Zones& zones, const std::string& node, const Sealer& sealer, std::uint64_t now,
                             const dns::TsigMacs& macs, const Zones::Bound& bound) {
  // The key it names, if it is signed and can be read so far.
  std::optional<dns::Name> asked;
  CheckedRequest checked;
  checked.check = dns::check_tsig(
      message,
      [&](const dns::Name& name) -> const dns::TsigKey* {
        asked = name.lowered();
        return nullptr;
      },
      now, macs);
  if (!asked) return checked;
  // Each secret of that name this node opens, those staged by a roll last, and the making it is of.
  std::vector<std::pair<dns::TsigKey, std::size_t>> current, nexts;
  bool unopened = false;
  const auto makings = read_makings(zones, bound);
  for (std::size_t i = 0; i < makings.size(); ++i) {
    const auto& key = makings[i];
    const auto name = dns::Name::from_text(key.name);
    if (!name || !(name->lowered() == *asked)) continue;
    const auto take = [&](const std::map<std::string, std::string>& sealed, std::vector<std::pair<dns::TsigKey, std::size_t>>& into) {
      const auto mine = sealed.find(node);
      const auto secret = mine == sealed.end() ? std::nullopt : open_secret(sealer, mine->second, update_key_context(key.name, node));
      if (secret)
        into.emplace_back(dns::TsigKey{*name, std::vector<std::uint8_t>(secret->reveal().begin(), secret->reveal().end()), update_key_algorithm(key)}, i);
      else
        unopened = true;
    };
    take(key.sealed, current);
    if (key.next) take(key.next->sealed, nexts);
  }
  std::move(nexts.begin(), nexts.end(), std::back_inserter(current));
  for (const auto& [secret, making] : current) {
    auto check = dns::check_tsig(message, [&](const dns::Name&) -> const dns::TsigKey* { return &secret; }, now, macs);
    check.key = nullptr;
    const bool refused = check.outcome == dns::TsigCheck::Outcome::refused;
    // Another algorithm than this one's: it may be another's, or the name's with a wrong secret.
    if (refused && check.error == dns::tsig_error::badkey) continue;
    const bool verified = check.outcome == dns::TsigCheck::Outcome::verified;
    checked.check = std::move(check);
    checked.key = secret;
    if (verified) checked.stored = makings[making];
    if (!refused || checked.check.error != dns::tsig_error::badsig) return checked;  // it is this secret's, good or not
  }
  checked.unopened = unopened && checked.check.outcome == dns::TsigCheck::Outcome::refused;
  return checked;
}

std::vector<std::uint8_t> tsig_failure_answer(const CheckedRequest& checked, const std::function<std::vector<std::uint8_t>(std::uint16_t)>& response,
                                              std::uint64_t now, const dns::TsigMacs& macs) {
  if (checked.check.outcome == dns::TsigCheck::Outcome::malformed) return response(dns::rcode::formerr);
  if (checked.unopened) return response(dns::rcode::servfail);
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

std::size_t Updates::reseal(const std::map<std::string, Sealer::Octets>& sealers) { return reseal_update_keys(_zones, _node, _sealer, sealers); }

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
