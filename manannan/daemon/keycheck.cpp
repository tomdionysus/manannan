//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "manannan/daemon/keycheck.h"

#include <algorithm>
#include <set>

#include "manannan/daemon/updates.h"
#include "manannan/daemon/zones.h"

namespace manannan::daemon {

namespace {

// The kinds of Threshold::space 0.6 reads; any other is 0.5's, left alone.
const std::set<std::string> read_by_0_6 = {"ceremony", "ksk", "deal", "held", "kem", "sign", "round1", "round2", "rrsig", "gone", "retired", "fence"};

std::string joined(const std::vector<std::string>& names) {
  std::string out;
  for (const auto& name : names) out += (out.empty() ? "" : ",") + name;
  return out.empty() ? "-" : out;
}

// Lists the key-signing key's space, a line per record.
bool list_keys(Store& store, const dagda::heads::SpaceId& space, std::ostream& out, std::ostream& err, std::chrono::milliseconds deadline) {
  int records = 0;
  int left = 0;
  dannan::sched::Cursor<std::string> from;
  while (true) {
    const auto listed = store.list(space, "", from, 256, deadline);
    if (!listed.finished) {
      err << "manannan-keycheck: cannot list " << Threshold::space << ": " << listed.why << "\n";
      return false;
    }
    for (const auto& [key, held] : listed.page.items) {
      if (held.tombstone) continue;
      ++records;
      const std::string kind = key.substr(0, key.find('/'));
      const bool read = read_by_0_6.count(kind) > 0;
      if (!read) ++left;
      out << "record\t" << kind << "\t" << key << "\t" << (read ? "a kind 0.6 reads" : "0.5's kind, left alone by 0.6") << "\n";
    }
    if (listed.page.complete()) break;
    from = listed.page.next;
  }
  out << "records\t" << records << " in " << Threshold::space << ", " << left << " of 0.5's kinds\n";
  return true;
}

}  // namespace

int keycheck(Store& store, const std::string& node, const Sealer& sealing, const ThresholdScheme& scheme, dannan::crypto::Entropy& entropy,
             const dannan::crypto::Hash& sha256, const std::vector<std::pair<Sealing::Form, std::string>>& admitted, std::ostream& out, std::ostream& err,
             std::chrono::milliseconds deadline) {
  int result = 0;
  Threshold threshold(store, node, sealing, scheme, entropy, sha256, deadline);
  threshold.open();
  if (!list_keys(store, threshold.space_id(), out, err, deadline)) return 1;
  const auto key = threshold.key();
  if (key) {
    out << "ksk\treadable: generation " << key->generation << ", " << key->t << " of " << key->holders.size() << ", holders " << joined(key->holders) << "\n";
    const bool holder = std::find(key->holders.begin(), key->holders.end(), node) != key->holders.end();
    const bool opens = threshold.holds_share();
    out << "share\t" << (holder ? "a holder" : "not a holder") << "; its share " << (opens ? "opens" : "does not open") << "\n";
    if (holder && !opens) result = 3;
  } else {
    out << "ksk\tnone 0.6 decodes\n";
  }
  out << "sealers\t" << joined(threshold.sealers()) << "\n";
  std::vector<std::string> signed_zones;
  for (const auto& [zone, set] : threshold.signed_sets()) signed_zones.push_back(zone);
  out << "signed\t" << joined(signed_zones) << "\n";
  const auto retired = threshold.retired();
  out << "retired\t" << joined(std::vector<std::string>(retired.begin(), retired.end())) << "\n";

  Zones zones(store, deadline, [&out](const std::string& line) { out << "zones-warning\t" << line << "\n"; });
  zones.open();
  const auto keys = read_makings(zones, Zones::Bound{});
  int opened = 0;
  for (const auto& update : keys) {
    const auto& name = update.name;
    const auto mine = update.sealed.find(node);
    std::string verdict;
    if (mine == update.sealed.end()) {
      verdict = "not sealed to this node";
    } else if (open_secret(sealing, mine->second, update_key_context(name, node))) {
      verdict = "opens";
      ++opened;
    } else {
      verdict = "does NOT open";
      result = 3;
    }
    std::vector<std::string> to;
    for (const auto& [sealed_to, sealed] : update.sealed) to.push_back(sealed_to);
    out << "update-key\t" << name << "\tzone " << update.zone << "\t" << (update.older ? "0.5's" : "0.6's") << "\tsealed to " << joined(to) << "\t" << verdict
        << "\n";
  }
  out << "update-keys\t" << keys.size() << ", " << opened << " open here\n";
  for (const auto& [form, relaxation] :
       {std::pair{Sealing::Form::box, "0.5's box (sealing.x25519)"}, std::pair{Sealing::Form::custody_v1, "custody version 1's key (sealing.custody_v1)"}}) {
    std::vector<std::string> named;
    for (const auto& [used, context] : admitted)
      if (used == form) named.push_back(context);
    out << "relaxed\t" << named.size() << " values opened with " << relaxation << ":";
    for (const auto& context : named) out << " " << context;
    out << "\n";
  }
  return result;
}

}  // namespace manannan::daemon
