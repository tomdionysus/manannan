//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Late data in memory.
#pragma once

#include <algorithm>
#include <cstdint>
#include <iterator>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "manannan/daemon/late_inbox.h"

namespace manannan::test {

class FakeLatePort final : public daemon::LatePort {
 public:
  std::map<std::uint64_t, std::map<std::string, daemon::LateWrite>> batches;  // each of one space, never empty
  std::vector<std::string> kept;
  std::vector<std::uint64_t> finished;
  std::set<std::string> superseded;  // the keys a later write stands at
  std::string refusal;               // when set, what each read and keep throws
  std::size_t page = 2;

  void bring(std::uint64_t token, const std::string& space, const std::string& key) {
    batches[token][key] = {space, key, daemon::LateStanding::below_frontier, false, false, std::nullopt, "brought"};
  }

  std::vector<Batch> pending() override {
    std::vector<Batch> out;
    for (const auto& [token, writes] : batches) out.push_back({token, writes.begin()->second.space});
    return out;
  }
  Page keys(std::uint64_t token, const std::string& after) override {
    const auto& writes = batches.at(token);
    Page out;
    for (auto at = writes.upper_bound(after); at != writes.end(); ++at) {
      out.keys.push_back(at->first);
      if (out.keys.size() == page) {
        if (std::next(at) != writes.end()) out.next = at->first;
        break;
      }
    }
    return out;
  }
  daemon::LateWrite read(const Batch& batch, const std::string& key) override {
    refuse();
    return batches.at(batch.token).at(key);
  }
  bool keep(std::uint64_t, const std::string& key) override {
    refuse();
    kept.push_back(key);
    return !superseded.contains(key);
  }
  void finish(std::uint64_t token) override {
    batches.erase(token);
    finished.push_back(token);
  }

 private:
  void refuse() const {
    if (!refusal.empty()) throw std::runtime_error(refusal);
  }
};

}  // namespace manannan::test
