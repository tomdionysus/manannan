//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/key_roll.h"

#include <algorithm>
#include <string_view>

#include "dannan/encoding/base.h"
#include "dannan/identity/crypto.h"

namespace manannan::daemon {

namespace {

constexpr std::string_view certbot_secret = "dns_rfc2136_secret";

// Whether `line` sets certbot's secret: the name, then optional blanks, then
// '='; a comment (# or ;) never does.
bool sets_secret(std::string_view line) {
  const auto start = line.find_first_not_of(" \t");
  if (start == std::string_view::npos) return false;
  line.remove_prefix(start);
  if (!line.starts_with(certbot_secret)) return false;
  line.remove_prefix(certbot_secret.size());
  const auto after = line.find_first_not_of(" \t");
  return after != std::string_view::npos && line[after] == '=';
}

}  // namespace

std::map<std::string, std::filesystem::path> update_key_inis(const YAML::Node& document) {
  std::map<std::string, std::filesystem::path> inis;
  if (!document.IsMap()) return inis;
  const auto block = document["update_keys"];
  if (!block || block.IsNull()) return inis;
  if (!block.IsMap()) throw std::runtime_error("update_keys must be a mapping of update key names");
  std::map<std::filesystem::path, std::string> named;
  for (const auto& entry : block) {
    const auto asked = entry.first.IsScalar() ? entry.first.Scalar() : std::string();
    std::string name;
    try {
      name = key_name(asked);
    } catch (const std::invalid_argument&) {
      throw std::runtime_error("update_keys: '" + asked + "' is not an update key's name");
    }
    const std::string where = "update_keys." + asked;
    if (!entry.second.IsMap()) throw std::runtime_error(where + " must be a mapping");
    for (const auto& setting : entry.second)
      if (!setting.first.IsScalar() || setting.first.Scalar() != "certbot_ini")
        throw std::runtime_error(where + ": '" + (setting.first.IsScalar() ? setting.first.Scalar() : std::string()) + "' is not a setting (certbot_ini)");
    const auto ini = entry.second["certbot_ini"];
    if (!ini.IsDefined() || !ini.IsScalar() || ini.Scalar().empty() || !std::filesystem::path(ini.Scalar()).is_absolute())
      throw std::runtime_error(where + ".certbot_ini must be an absolute path");
    const std::filesystem::path path = std::filesystem::path(ini.Scalar()).lexically_normal();
    if (inis.count(name)) throw std::runtime_error("update_keys names the key " + name + " twice");
    if (const auto other = named.find(path); other != named.end())
      throw std::runtime_error("update_keys: " + path.string() + " is the certbot ini of both " + other->second + " and " + name);
    inis.emplace(name, path);
    named.emplace(path, name);
  }
  return inis;
}

std::string rewrite_certbot_secret(const std::string& ini, const std::string& secret) {
  std::string out;
  int found = 0;
  std::size_t at = 0;
  while (at <= ini.size()) {
    const auto end = ini.find('\n', at);
    const auto line = std::string_view(ini).substr(at, end == std::string::npos ? std::string::npos : end - at);
    if (sets_secret(line)) {
      ++found;
      out += std::string(certbot_secret) + " = " + secret;
    } else {
      out += line;
    }
    if (end == std::string::npos) break;
    out += '\n';
    at = end + 1;
  }
  if (found != 1) throw std::invalid_argument(found == 0 ? "the ini has no dns_rfc2136_secret line" : "the ini has more than one dns_rfc2136_secret line");
  return out;
}

std::optional<RollStatus> roll_status_of(std::string_view value, std::string_view id) {
  if (value.size() > most_status_octets || id.empty() || value.size() < id.size() + 2) return std::nullopt;
  if (value.substr(0, id.size()) != id || value.substr(id.size(), 2) != ": ") return std::nullopt;
  const auto said = value.substr(id.size() + 2);
  if (said == "done") return RollStatus{RollStatus::State::done, {}};
  if (said == "restored") return RollStatus{RollStatus::State::restored, {}};
  constexpr std::string_view failed = "failed: ";
  if (said.starts_with(failed)) return RollStatus{RollStatus::State::failed, std::string(said.substr(failed.size()))};
  return std::nullopt;
}

namespace {

constexpr std::size_t most_why_octets = 200;

std::string hex_of(std::span<const std::uint8_t> octets) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string out;
  for (const auto o : octets) {
    out += digits[o >> 4];
    out += digits[o & 15];
  }
  return out;
}

void wipe(std::string& text) {
  volatile char* p = text.data();
  for (std::size_t i = 0; i < text.size(); ++i) p[i] = 0;
  text.clear();
}

std::string bounded(std::string why) {
  if (why.size() > most_why_octets) why.resize(most_why_octets);
  return why;
}

std::string status_key(const std::string& name, const std::string& node) { return roll_status_prefix + name + "/" + node; }

// The nodes claiming the key's ini: a claim register's last part.
std::set<std::string> claimants(Zones& zones, const std::string& name, const Zones::Bound& bound) {
  const std::string prefix = roll_claim_prefix + name + "/";
  std::set<std::string> out;
  for (const auto& [register_key, value] : zones.values(prefix, bound)) {
    const auto node = register_key.substr(prefix.size());
    if (!node.empty() && node.find('/') == std::string::npos) out.insert(node);
  }
  return out;
}

// Each node's status of the roll `id`; a status not of it, or not read, is left out.
std::map<std::string, RollStatus> statuses(Zones& zones, const std::string& name, const std::string& id, const Zones::Bound& bound) {
  const std::string prefix = roll_status_prefix + name + "/";
  std::map<std::string, RollStatus> out;
  for (const auto& [register_key, value] : zones.values(prefix, bound))
    if (auto status = roll_status_of(value, id)) out[register_key.substr(prefix.size())] = std::move(*status);
  return out;
}

bool is(const std::map<std::string, RollStatus>& said, const std::string& node, RollStatus::State state) {
  const auto found = said.find(node);
  return found != said.end() && found->second.state == state;
}

// What a node last said of any roll of the key: which making or next, and what.
struct Said {
  std::string id;
  RollStatus status;
};
std::optional<Said> last_said(Zones& zones, const std::string& name, const std::string& node, const Zones::Bound& bound) {
  const auto held = zones.held(status_key(name, node), bound);
  if (!held) return std::nullopt;
  const std::string value(held->value.begin(), held->value.end());
  const auto id = value.substr(0, value.find(": "));
  auto status = roll_status_of(value, id);
  if (!status) return std::nullopt;
  return Said{id, std::move(*status)};
}

// The making of the key `name` of `zone` that a roll of it goes by: the one a
// roll is staged for, or else the first. Throws NoZone or std::out_of_range
// when there is none.
UpdateKey rolled(Zones& zones, const std::string& zone, const std::string& name, const Zones::Bound& bound) {
  std::optional<UpdateKey> found;
  for (auto& key : read_makings(zones, bound))
    if (key.name == name && key.zone == zone && (!found || (key.next && !found->next))) found = std::move(key);
  if (found) return std::move(*found);
  const auto origins = zones.origins();
  if (std::find(origins.begin(), origins.end(), zone) == origins.end()) throw NoZone(zone);
  throw std::out_of_range("there is no update key " + name + " in " + zone);
}

std::string next_register(const UpdateKey& key) { return update_next_prefix + update_key_id(key); }

// The next made the key: a making of its own, and every making of the name
// held here for that zone removed, so the name has one secret again. What each
// node said stays: it tells whether its ini holds a secret that still signs.
RegisterWrites commit_into(Zones& zones, const UpdateKey& key, const Zones::Bound& bound) {
  RegisterWrites writes;
  for (const auto& making : read_makings(zones, bound))
    if (making.name == key.name && making.zone == key.zone) add_making_removal(zones, making, bound, writes);
  UpdateKey made = key;
  made.id = key.next->id;
  made.sealed = key.next->sealed;
  made.next.reset();
  made.older = false;
  writes[update_key_register(made)] = encode_update_key(made);
  return writes;
}

// The abort begun: each node that took the next, or failed taking it, is to put its ini back.
RegisterWrites begin_abort(Zones& zones, const UpdateKey& key, const Zones::Bound& bound) {
  auto next = *key.next;
  next.aborting = true;
  for (const auto& [node, status] : statuses(zones, key.name, next.id, bound))
    if (status.state != RollStatus::State::restored) next.restoring.insert(node);
  return {{next_register(key), encode_update_next(next)}};
}

// The secret sealed to `node` in `sealed` written into the ini at `path`, and read back.
void write_secret(SecretFiles& files, const std::filesystem::path& path, const Sealer& sealer, const std::map<std::string, std::string>& sealed,
                  const std::string& node, const std::string& name) {
  const auto mine = sealed.find(node);
  if (mine == sealed.end()) throw std::runtime_error("this node holds no sealing of that secret");
  const auto secret = open_secret(sealer, mine->second, update_key_context(name, node));
  if (!secret) throw std::runtime_error("this node cannot open its sealing of that secret");
  auto encoded = dannan::encoding::base64(secret->reveal());
  auto before = files.read(path);
  std::string text;
  try {
    text = rewrite_certbot_secret(before, encoded);
    wipe(before);
    wipe(encoded);
    files.replace(path, text);
    auto back = files.read(path);
    const bool same = back == text;
    wipe(back);
    wipe(text);
    if (!same) throw std::runtime_error(path.string() + ": the ini read back does not hold what was written");
  } catch (...) {
    wipe(before);
    wipe(encoded);
    wipe(text);
    throw;
  }
}

std::string seconds(std::chrono::seconds s) { return std::to_string(s.count()) + " s"; }

}  // namespace

std::optional<std::vector<std::uint8_t>> stage_roll(Zones& zones, const std::string& origin, const std::string& name, const Sealer& sealer,
                                                    const std::map<std::string, Sealer::Octets>& serving, dannan::crypto::Entropy& entropy, std::uint64_t now,
                                                    bool external) {
  const std::string zone = key_name(origin);
  if (!external && claimants(zones, name, Zones::Bound{}).empty())
    throw RollRefused("no node claims a certbot ini for the update key " + name + ": it can be rolled only as external");
  // The next secret as long as the key's hash.
  std::vector<std::uint8_t> secret(update_key_secret_size(rolled(zones, zone, name, Zones::Bound{}))), id(16);
  entropy.fill(secret);
  entropy.fill(id);
  UpdateKeyNext next;
  next.id = hex_of(id);
  next.staged = now;
  next.external = external;
  try {
    for (const auto& [node, public_key] : serving)
      if (auto sealed = seal_secret(sealer, secret, public_key, update_key_context(name, node))) next.sealed[node] = std::move(*sealed);
    if (next.sealed.empty()) throw RollRefused("no serving node has a sealing key the next secret can be sealed to");
    zones.change_values([&](const Zones::Bound& bound) {
      // One roll of a name at a time, whatever zone each making is for: its inis and statuses are the name's.
      for (const auto& key : read_makings(zones, bound))
        if (key.name == name && key.next) throw RollRefused("a roll of the update key " + name + " is already staged");
      return RegisterWrites{{next_register(rolled(zones, zone, name, bound)), encode_update_next(next)}};
    });
  } catch (...) {
    dannan::identity::cleanse(secret);
    throw;
  }
  if (external) return secret;
  dannan::identity::cleanse(secret);
  return std::nullopt;
}

void claim_ini(Zones& zones, const std::string& name, const std::string& node) {
  const std::string register_key = roll_claim_prefix + name + "/" + node;
  const auto held = zones.held(register_key, Zones::Bound{});  // outside any change
  if (!held || std::string(held->value.begin(), held->value.end()) != "1") zones.put_value(register_key, "1");
}

void keep_claims(Zones& zones, const std::set<std::string>& names, const std::string& node) {
  std::map<std::string, std::optional<std::string>> writes;
  std::set<std::string> held;
  for (const auto& [register_key, value] : zones.values(roll_claim_prefix, Zones::Bound{})) {  // outside any change
    const auto slash = register_key.rfind('/');
    if (slash == std::string::npos || slash < std::string_view(roll_claim_prefix).size() || register_key.substr(slash + 1) != node) continue;
    const auto claimed = register_key.substr(std::string_view(roll_claim_prefix).size(), slash - std::string_view(roll_claim_prefix).size());
    if (!names.count(claimed)) {
      writes[register_key] = std::nullopt;
    } else if (value == "1") {
      held.insert(claimed);
    }
  }
  for (const auto& name : names)
    if (!held.count(name)) writes[roll_claim_prefix + name + "/" + node] = "1";
  if (!writes.empty()) zones.write_values(writes);
}

void commit_roll(Zones& zones, const std::string& origin, const std::string& name) {
  zones.change_values([&](const Zones::Bound& bound) {
    const auto key = rolled(zones, key_name(origin), name, bound);
    if (!key.next) throw RollRefused("no roll of the update key " + name + " is staged");
    if (key.next->aborting) throw RollRefused("the roll of the update key " + name + " is being aborted");
    if (!key.next->external) throw RollRefused("the roll of the update key " + name + " commits when every claimed ini holds the next secret, not when told");
    return commit_into(zones, key, bound);
  });
}

void abort_roll(Zones& zones, const std::string& origin, const std::string& name) {
  zones.change_values([&](const Zones::Bound& bound) {
    const auto key = rolled(zones, key_name(origin), name, bound);
    if (!key.next) throw RollRefused("no roll of the update key " + name + " is staged");
    if (key.next->aborting) throw RollRefused("the roll of the update key " + name + " is already being aborted");
    return begin_abort(zones, key, bound);
  });
}

RollReport roll_report(Zones& zones, const std::string& name, const std::set<std::string>& retired, std::uint64_t now, const RollSettings& settings) {
  const Zones::Bound bound;  // outside any change
  const auto keys = read_update_keys(zones, bound);
  const auto found = keys.find(name);
  if (found == keys.end() || !found->second.next) return {};
  const auto& next = *found->second.next;
  RollReport report;
  report.next_id = next.id;
  const auto said = statuses(zones, name, next.id, bound);
  const auto claims = claimants(zones, name, bound);
  if (next.aborting) {
    report.state = RollReport::State::aborting;
    auto waited = next.restoring;
    for (const auto& node : claims)
      if (is(said, node, RollStatus::State::done) || is(said, node, RollStatus::State::failed)) waited.insert(node);
    for (const auto& node : waited) {
      if (retired.count(node) || is(said, node, RollStatus::State::restored)) continue;
      const auto status = said.find(node);
      report.outstanding[node] = "has not put the current secret back" +
                                 (status != said.end() && status->second.state == RollStatus::State::failed ? ": " + status->second.why : std::string());
    }
    return report;
  }
  bool stopped = false;
  for (const auto& node : claims) {
    if (retired.count(node) || is(said, node, RollStatus::State::done)) continue;
    const auto status = said.find(node);
    if (status != said.end() && status->second.state == RollStatus::State::failed) {
      report.outstanding[node] = "failed: " + status->second.why;
      stopped = true;
    } else if (now >= next.staged + static_cast<std::uint64_t>(settings.claimant_window.count())) {
      report.outstanding[node] = "silent for " + std::to_string(now - next.staged) + " s since the roll was staged";
      stopped = true;
    } else {
      report.outstanding[node] = "has not yet taken the next secret";
    }
  }
  report.state = stopped ? RollReport::State::stopped : RollReport::State::waiting;
  return report;
}

std::vector<std::string> step_rolls(Zones& zones, const std::string& node, const Sealer& sealer, SecretFiles& files,
                                    const std::map<std::string, std::filesystem::path>& inis, const std::set<std::string>& retired, std::uint64_t now,
                                    const RollSettings& settings) {
  std::vector<std::string> lines;
  const Zones::Bound outside;  // the reads outside any change
  for (const auto& [name, key] : read_update_keys(zones, outside)) {
    try {
      if (!key.next) {
        // A roll another side committed, aborted or replaced, unseen by this
        // one, can leave this node's ini with a secret that signs nothing.
        const auto ini = inis.find(name);
        if (ini == inis.end() || retired.count(node)) continue;
        const auto said = last_said(zones, name, node, outside);
        if (!said) continue;
        const bool lives = update_key_id(key) == said->id ||
                           std::any_of(key.others.begin(), key.others.end(), [&](const auto& other) { return update_key_id(other) == said->id; });
        const bool holds_it = said->status.state == RollStatus::State::done;
        if (holds_it ? lives : said->status.state == RollStatus::State::restored && !lives) continue;
        const std::string where = "the update key " + name + "'s ini " + ini->second.string();
        const auto mine = update_key_id(key);
        try {
          write_secret(files, ini->second, sealer, key.sealed, node, name);
          zones.put_value(status_key(name, node), mine + ": done");
          lines.push_back(where + " held a secret that no longer signs, and holds the current one again (" + mine + ")");
        } catch (const std::exception& error) {
          const auto why = bounded(error.what());
          if (said->id == mine && said->status.why == why) continue;  // said already
          zones.put_value(status_key(name, node), mine + ": failed: " + why);
          lines.push_back(where + " may hold a secret that no longer signs, and cannot take the current one: " + why);
        }
        continue;
      }
      const auto& next = *key.next;
      const std::string& id = next.id;
      const auto same_roll = [&id](const UpdateKey& k) { return k.next && k.next->id == id; };
      // Past its lifetime: aborted, by whichever node sees it first.
      if (!next.aborting && now >= next.staged + static_cast<std::uint64_t>(settings.lifetime.count())) {
        bool began = false;
        zones.change_values([&](const Zones::Bound& bound) -> RegisterWrites {
          const auto k = rolled(zones, key.zone, name, bound);
          if (!same_roll(k) || k.next->aborting) return {};
          began = true;
          return begin_abort(zones, k, bound);
        });
        if (began) lines.push_back("the roll of the update key " + name + " outlived its " + seconds(settings.lifetime) + ": aborted");
        continue;
      }
      // This node's own ini.
      const auto ini = inis.find(name);
      if (ini != inis.end() && !retired.count(node)) {
        const auto said = statuses(zones, name, id, outside);
        const auto mine = said.find(node);
        const auto say = [&](const std::string& what, const std::string& line) {
          const auto now_said = roll_status_of(id + ": " + what, id);
          if (mine != said.end() && now_said && mine->second.state == now_said->state && mine->second.why == now_said->why) return;
          zones.put_value(status_key(name, node), id + ": " + what);
          lines.push_back(line);
        };
        const std::string where = "the update key " + name + "'s ini " + ini->second.string();
        if (next.aborting) {
          const bool took = next.restoring.count(node) > 0 || is(said, node, RollStatus::State::done) || is(said, node, RollStatus::State::failed);
          if (took && !is(said, node, RollStatus::State::restored)) try {
              write_secret(files, ini->second, sealer, key.sealed, node, name);
              say("restored", where + " holds the current secret again");
            } catch (const std::exception& error) {
              const auto why = bounded(error.what());
              say("failed: " + why, where + " cannot be put back: " + why);
            }
        } else if (!is(said, node, RollStatus::State::done)) {
          try {
            write_secret(files, ini->second, sealer, next.sealed, node, name);
            say("done", where + " holds the next secret (" + id + ")");
          } catch (const std::exception& error) {
            const auto why = bounded(error.what());
            say("failed: " + why, where + " cannot take the next secret, so the roll is stopped: " + why);
          }
        }
      }
      const auto said = statuses(zones, name, id, outside);
      std::set<std::string> claims;
      for (const auto& claimant : claimants(zones, name, outside))
        if (!retired.count(claimant)) claims.insert(claimant);
      if (!next.aborting) {
        // Committed once every claimant not retired holds the next.
        if (next.external || claims.empty()) continue;
        if (!std::all_of(claims.begin(), claims.end(), [&](const auto& n) { return is(said, n, RollStatus::State::done); })) continue;
        bool committed = false;
        zones.change_values([&](const Zones::Bound& bound) -> RegisterWrites {
          const auto k = rolled(zones, key.zone, name, bound);
          if (!same_roll(k) || k.next->aborting || k.next->external) return {};
          const auto again = statuses(zones, name, id, bound);
          for (const auto& claimant : claimants(zones, name, bound))
            if (!retired.count(claimant) && !is(again, claimant, RollStatus::State::done)) return {};
          committed = true;
          return commit_into(zones, k, bound);
        });
        if (committed) lines.push_back("the update key " + name + " is rolled: the next secret (" + id + ") alone signs");
        continue;
      }
      // An abort ends once every node that took the next has put it back.
      const auto settled = [&](const UpdateKey& k, const std::map<std::string, RollStatus>& now_said, const std::set<std::string>& now_claims) {
        for (const auto& n : k.next->restoring)
          if (!retired.count(n) && !is(now_said, n, RollStatus::State::restored)) return false;
        for (const auto& n : now_claims)
          if (is(now_said, n, RollStatus::State::done) || is(now_said, n, RollStatus::State::failed)) return false;
        return true;
      };
      if (!settled(key, said, claims)) continue;
      bool ended = false;
      zones.change_values([&](const Zones::Bound& bound) -> RegisterWrites {
        const auto k = rolled(zones, key.zone, name, bound);
        if (!same_roll(k) || !k.next->aborting) return {};
        std::set<std::string> now_claims;
        for (const auto& claimant : claimants(zones, name, bound))
          if (!retired.count(claimant)) now_claims.insert(claimant);
        if (!settled(k, statuses(zones, name, id, bound), now_claims)) return {};
        ended = true;
        return {{next_register(k), std::nullopt}};
      });
      if (ended) lines.push_back("the roll of the update key " + name + " is aborted: the current secret alone signs");
    } catch (const std::exception& error) {
      lines.push_back("the roll of the update key " + name + ": " + bounded(error.what()));
    }
  }
  return lines;
}

}  // namespace manannan::daemon
