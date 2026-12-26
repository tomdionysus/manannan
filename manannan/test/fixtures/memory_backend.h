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
#include <boost/json.hpp>
#include <functional>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "manannan/admin/routes.h"
#include "manannan/daemon/late_inbox.h"
#include "manannan/test/fixtures/late_port.h"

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
  void create_zone(const std::string& origin, const daemon::ZoneSettings& settings) override {
    meanwhile();
    if (zones.contains(origin)) throw daemon::AlreadyExists("the zone " + origin + " exists");
    store_zone(origin, settings);
  }
  void put_zone(const std::string& origin, const daemon::ZoneSettings& settings, std::uint64_t read) override {
    held_as_read(origin, read);
    store_zone(origin, settings);
  }
  void remove_zone(const std::string& origin, std::uint64_t read) override {
    held_as_read(origin, read);
    zones.erase(origin);
    std::erase_if(keys, [&](const auto& entry) { return entry.second.zone == origin; });
  }
  void submit(const admin::Batch& batch, const admin::Resolved& resolved, std::uint64_t read) override {
    auto& zone = held_as_read(batch.zone, read);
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
    // A zone with a reseed pending has no settings to tell.
    if (found->second.reseed_pending) throw daemon::ReseedPending(origin, *found->second.reseed_pending);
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
  void create_update_key(const daemon::UpdateKey& key) override {
    meanwhile();
    const auto zone = zones.find(key.zone);
    if (zone == zones.end()) throw daemon::NoZone(key.zone);
    if (!keys.emplace(key.name, key).second) throw daemon::AlreadyExists("the update key " + key.name + " exists");
    zone->second.stamp = ++clock;
  }
  void remove_update_key(const std::string& origin, const std::string& name) override {
    meanwhile();
    const auto zone = zones.find(origin);
    if (zone == zones.end()) throw daemon::NoZone(origin);
    const auto key = keys.find(name);
    if (key == keys.end() || key->second.zone != origin) return;
    keys.erase(key);
    zone->second.stamp = ++clock;
  }
  std::map<std::string, daemon::Sealer::Octets> sealing_keys() override { return sealers; }
  // A fake sealing that shows what it was given: "<to>/<context>/<secret>",
  // the octets in hex; none to an empty key.
  std::optional<std::string> seal(std::span<const std::uint8_t> secret, std::span<const std::uint8_t> to, const std::string& context) override {
    if (to.empty()) return std::nullopt;
    return hex(to) + "/" + context + "/" + hex(secret);
  }
  std::vector<std::uint8_t> random_octets(std::size_t size) override { return std::vector<std::uint8_t>(size, 0x5a); }
  // A roll as a record of what was asked: staged as "next-<name>", refused
  // with `roll_refusal` when set; the next secret 32 octets of 0x5b.
  std::optional<std::vector<std::uint8_t>> stage_roll(const std::string& origin, const std::string& name, bool external) override {
    if (roll_refusal) throw daemon::RollRefused(*roll_refusal);
    meanwhile();
    roll_calls.push_back("stage " + origin + " " + name + (external ? " external" : ""));
    rolls[name] = {daemon::RollReport::State::waiting, "next-" + name, {{"a", "silent"}}};
    if (!external) return std::nullopt;
    return std::vector<std::uint8_t>(32, 0x5b);
  }
  void commit_roll(const std::string& origin, const std::string& name) override {
    meanwhile();
    roll_calls.push_back("commit " + origin + " " + name);
    rolls.erase(name);
  }
  void abort_roll(const std::string& origin, const std::string& name) override {
    meanwhile();
    roll_calls.push_back("abort " + origin + " " + name);
    rolls.at(name).state = daemon::RollReport::State::aborting;
  }
  daemon::RollReport roll_report(const std::string& name, std::uint64_t now) override {
    reported_at = now;
    const auto found = rolls.find(name);
    return found == rolls.end() ? daemon::RollReport{} : found->second;
  }
  admin::Upstreams upstreams() override {
    if (unreachable) throw std::runtime_error("the store is not answering");
    return registry;
  }
  // A removed record leaves its removal owed.
  bool remove_upstream_record(const std::string& plugin, const std::string& digest) override {
    meanwhile();
    const auto found = std::find_if(registry.records.begin(), registry.records.end(), [&](const auto& r) { return r.plugin == plugin && r.digest == digest; });
    if (found == registry.records.end()) return false;
    registry.removed.push_back({found->plugin, found->digest, found->node, found->record, true, "", ""});
    registry.records.erase(found);
    return true;
  }

  // Settings holding credentials are refused as the kind's check would.
  admin::PutUpstream put_upstream(const std::string& plugin, const std::string& settings) override {
    if (unreachable) throw std::runtime_error("the store is not answering");
    if (settings.find("credentials") != std::string::npos)
      throw std::invalid_argument("settings: credentials are set in each node's configuration, not through the store");
    const auto wanted = boost::json::parse(settings).as_object();
    for (auto& held : registry.registries) {
      if (held.plugin != plugin) continue;
      if (held.settings == wanted) return admin::PutUpstream::kept;
      held.settings = wanted;
      return admin::PutUpstream::replaced;
    }
    registry.registries.push_back({plugin, wanted, {"credentials"}});
    return admin::PutUpstream::founded;
  }
  admin::RemovedUpstream remove_upstream(const std::string& plugin) override {
    if (unreachable) throw std::runtime_error("the store is not answering");
    for (const auto& record : registry.records)
      if (record.plugin == plugin) return admin::RemovedUpstream::has_records;
    const auto gone = std::erase_if(registry.registries, [&](const auto& held) { return held.plugin == plugin; });
    return gone ? admin::RemovedUpstream::removed : admin::RemovedUpstream::absent;
  }

  // A record in `registries` is added; one holding credentials is refused as
  // the node's check would; one removed is cleared.
  admin::AddedUpstream add_upstream_record(const std::string& plugin, const std::string& node, const std::string& record) override {
    if (unreachable) throw std::runtime_error("the store is not answering");
    if (record.find("credentials") != std::string::npos)
      throw std::invalid_argument("record: credentials are set in each node's configuration, not through the store");
    if (!registries.contains(plugin)) return {admin::AddedUpstream::Outcome::no_registry, "", "", false};
    const auto digest = std::string(64, record.size() % 2 ? 'e' : 'f');
    for (const auto& held : registry.records)
      if (held.plugin == plugin && held.record == record)
        return held.node == node ? admin::AddedUpstream{admin::AddedUpstream::Outcome::kept, held.digest, "", false}
                                 : admin::AddedUpstream{admin::AddedUpstream::Outcome::bound, held.digest, held.node, false};
    const auto before = registry.removed.size();
    std::erase_if(registry.removed, [&](const auto& r) { return r.plugin == plugin && r.record == record; });
    registry.records.push_back({plugin, digest, node, record});
    return {admin::AddedUpstream::Outcome::added, digest, "", registry.removed.size() != before};
  }

  // An ask is refused as `refuse_retire` says, when it says; otherwise it
  // stands, until now + 3600, with no answers.
  daemon::Threshold::RetireAsk ask_retire(const std::string& node, std::uint64_t now) override {
    if (!refuse_retire.empty()) throw daemon::Threshold::RetireRefused(refuse_retire, "refused: " + refuse_retire);
    daemon::Threshold::RetireAsk ask{node, "0123456789abcdef0123456789abcdef", static_cast<std::uint32_t>(now + 3600), {}, {"bb", "cc"}, 2};
    asks.push_back(ask);
    return ask;
  }
  // A member is forgotten unless `refuse_forget` names a RetireRefused code.
  bool forget_member(const std::string& node) override {
    if (!refuse_forget.empty()) throw daemon::Threshold::RetireRefused(refuse_forget, "refused: " + refuse_forget);
    forgotten.push_back(node);
    return true;
  }
  std::vector<daemon::Threshold::RetireAsk> retire_asks() override {
    if (unreachable) throw std::runtime_error("the store is not answering");
    return asks;
  }

  // Late writes: every one a node brings here is asked about.
  test::FakeLatePort late_port;
  daemon::LateInbox late{
      late_port,
      {"aa", [](const std::string&, const std::string&) { return daemon::LateVerdict::ask; }, [](const std::string&) { return daemon::LateVerdict::ask; }},
      [](const std::string&) {}};
  admin::LateData late_data() override { return {"aa", late.asked()}; }
  std::optional<daemon::LateWrite> read_late(const daemon::LateInbox::Item& item) override { return late.read(item); }
  daemon::LateInbox::Answered answer_late(const daemon::LateInbox::Item& item, bool keep) override { return late.answer(item, keep); }

  // Writes a zone's settings as they are given, with no condition.
  void store_zone(const std::string& origin, const daemon::ZoneSettings& settings) {
    if (settings.ns.empty()) throw std::invalid_argument("a zone needs name servers");
    auto& zone = zones[origin];
    zone.settings = settings;
    zone.stamp = ++clock;
  }

  static std::string hex(std::span<const std::uint8_t> octets) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (const auto o : octets) out += std::string{digits[o >> 4], digits[o & 0x0f]};
    return out;
  }

  std::map<std::string, daemon::UpdateKey> keys;
  admin::Upstreams registry;
  std::set<std::string> registries{"aws_route53"};
  std::map<std::string, daemon::RollReport> rolls;
  std::vector<daemon::Threshold::RetireAsk> asks;
  std::string refuse_retire;  // a RetireRefused code, when an ask is to be refused
  std::vector<std::string> forgotten;
  std::string refuse_forget;  // a RetireRefused code, when a forget is to be refused
  std::vector<std::string> roll_calls;
  std::optional<std::string> roll_refusal;
  std::uint64_t reported_at = 1;
  std::map<std::string, daemon::Sealer::Octets> sealers;
  std::vector<admin::NodeInfo> roster;
  std::vector<admin::AuditEntry> log;
  std::map<std::string, daemon::ZoneState> zones;
  std::map<std::string, admin::Batch> batches;
  std::uint64_t clock = 0;
  int ids = 0;
  bool unreachable = false;
  // What happens between a route's read and its write: run once, before the next write.
  std::function<void()> before_write;

 private:
  void meanwhile() {
    if (const auto run = std::exchange(before_write, nullptr)) run();
  }
  daemon::ZoneState& held_as_read(const std::string& origin, std::uint64_t read) {
    meanwhile();
    const auto found = zones.find(origin);
    if (found == zones.end() || found->second.stamp != read) throw daemon::ZoneChanged(origin);
    return found->second;
  }
};

}  // namespace manannan::test
