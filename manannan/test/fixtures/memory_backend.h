//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The admin API's zones in memory, as the routes see them: no repair, no
// replication. One call at a time.
#pragma once
#include <algorithm>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "manannan/admin/routes.h"

namespace manannan::test {

class MemoryBackend : public admin::Backend {
 public:
  std::vector<std::string> origins() override {
    std::vector<std::string> out;
    for (const auto& [origin, zone] : zones) out.push_back(origin);
    return out;
  }
  std::optional<daemon::ZoneState> zone(const std::string& origin) override {
    if (unreachable) throw std::runtime_error("the store is not answering");
    const auto found = zones.find(origin);
    if (found == zones.end()) return std::nullopt;
    return found->second;
  }
  void put_zone(const std::string& origin, const daemon::ZoneSettings& settings) override {
    if (settings.ns.empty()) throw std::invalid_argument("a zone needs name servers");
    auto& zone = zones[origin];
    zone.settings = settings;
    zone.stamp = ++clock;
  }
  void remove_zone(const std::string& origin) override { zones.erase(origin); }
  void submit(const admin::Batch& batch, const admin::Resolved& resolved) override {
    auto& zone = zones.at(batch.zone);
    const auto same = [](const daemon::RecordSet& set, const std::string& owner, const std::string& type, const std::string& view) {
      return set.owner == owner && set.type == type && set.view == view;
    };
    for (const auto& key : resolved.removes)
      std::erase_if(zone.sets, [&](const daemon::ZoneState::Stored& s) { return same(s.set, key.owner, key.type, key.view); });
    for (const auto& set : resolved.puts) {
      std::erase_if(zone.sets, [&](const daemon::ZoneState::Stored& s) { return same(s.set, set.owner, set.type, set.view); });
      zone.sets.push_back({set, ++clock});
    }
    std::sort(zone.sets.begin(), zone.sets.end(), [](const auto& a, const auto& b) { return a.set.owner + a.set.type < b.set.owner + b.set.type; });
    zone.stamp = ++clock;
    batches[batch.id] = batch;
  }
  std::optional<admin::Batch> batch(const std::string& origin, const std::string& id) override {
    const auto found = batches.find(id);
    if (found == batches.end() || found->second.zone != origin) return std::nullopt;
    return found->second;
  }
  // The count first, so ids differ in their first digits (an audit id takes eight).
  std::string new_id() override {
    const std::string count = std::to_string(++ids);
    return count + std::string(32 - count.size(), '0');
  }
  std::vector<admin::NodeInfo> nodes() override { return roster; }
  admin::ClusterStatus status() override { return {"a", "0.5.0", roster, zones.size(), {"a repair"}}; }
  std::optional<admin::DnssecState> dnssec(const std::string& origin) override {
    const auto found = zones.find(origin);
    if (found == zones.end()) return std::nullopt;
    return admin::DnssecState{found->second.settings.dnssec, found->second.settings.nsec};
  }
  void record(const admin::AuditEntry& entry) noexcept override { log.push_back(entry); }
  std::vector<admin::AuditEntry> audit(const std::optional<std::string>& before, std::size_t limit) override {
    std::vector<admin::AuditEntry> out;
    for (auto entry = log.rbegin(); entry != log.rend() && out.size() < limit; ++entry)
      if (!before || entry->id < *before) out.push_back(*entry);
    return out;
  }

  std::map<std::string, daemon::UpdateKey> update_keys() override { return keys; }
  void put_update_key(const daemon::UpdateKey& key) override { keys[key.name] = key; }
  void remove_update_key(const std::string& name) override { keys.erase(name); }
  std::map<std::string, daemon::Sealer::Octets> sealing_keys() override { return sealers; }
  // A fake sealing that shows what it was given: "<to>/<context>/<secret>",
  // the octets in hex; none to an empty key.
  std::optional<std::string> seal(std::span<const std::uint8_t> secret, std::span<const std::uint8_t> to, const std::string& context) override {
    if (to.empty()) return std::nullopt;
    return hex(to) + "/" + context + "/" + hex(secret);
  }
  std::vector<std::uint8_t> random_octets(std::size_t size) override { return std::vector<std::uint8_t>(size, 0x5a); }

  static std::string hex(std::span<const std::uint8_t> octets) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (const auto o : octets) out += std::string{digits[o >> 4], digits[o & 0x0f]};
    return out;
  }

  std::map<std::string, daemon::UpdateKey> keys;
  std::map<std::string, daemon::Sealer::Octets> sealers;
  std::vector<admin::NodeInfo> roster;
  std::vector<admin::AuditEntry> log;
  std::map<std::string, daemon::ZoneState> zones;
  std::map<std::string, admin::Batch> batches;
  std::uint64_t clock = 0;
  int ids = 0;
  bool unreachable = false;
};

}  // namespace manannan::test
