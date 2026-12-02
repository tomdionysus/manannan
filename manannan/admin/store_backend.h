//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The daemon's backend for the admin API: zones and record sets in the store
// (daemon::Zones), and each change batch's record written in the batch's own
// commit, so a batch and its record are applied whole or not at all.
//
// A batch's record holds its comment, who and when, what each change named,
// and what it wrote: each record set put, with a digest of its stored value,
// and each removed. Its status (spec 11.1):
// - SUPERSEDED once a set it wrote holds something else, or a set it removed
//   is back: a later change, or one that won a merge over it;
// - INSYNC once every live node serving the zones has acknowledged it, each
//   from the snapshot it serves (daemon::Zones::acknowledge);
// - PENDING until then, with the live serving nodes that lack it listed as
//   behind. A node that is down holds nothing at PENDING.
#pragma once
#include <functional>
#include <string>
#include <vector>

#include "manannan/admin/routes.h"

namespace manannan::admin {

// A batch's record, as stored, and read back. read_batch_record throws
// std::runtime_error for a value that is not one.
struct BatchWrite {
  daemon::SetKey key;
  std::string digest;  // of the stored value, 32 lowercase hex digits; "" for a removal
};
std::string encode_batch_record(const Batch& batch, const Resolved& resolved);
Batch read_batch_record(const std::string& origin, const std::string& id, const std::string& value, std::vector<BatchWrite>* writes);

// The longest record a batch may have: within the store's bound on a value.
constexpr std::size_t most_batch_record = 60000;

class StoreBackend : public Backend {
 public:
  // `serving` gives the live nodes that serve the zones: the active roster
  // records carrying daemon::serves_advert.
  StoreBackend(daemon::Zones& zones, std::function<std::vector<std::string>()> serving);

  std::vector<std::string> origins() override;
  std::optional<daemon::ZoneState> zone(const std::string& origin) override;
  void put_zone(const std::string& origin, const daemon::ZoneSettings& zone) override;
  void remove_zone(const std::string& origin) override;
  // Refuses a batch whose record would pass most_batch_record (400 "too_large").
  void submit(const Batch& batch, const Resolved& resolved) override;
  std::optional<Batch> batch(const std::string& origin, const std::string& id) override;
  std::string new_id() override;

 private:
  daemon::Zones& _zones;
  std::function<std::vector<std::string>()> _serving;
};

}  // namespace manannan::admin
