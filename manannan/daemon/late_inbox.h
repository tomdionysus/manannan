//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The late data waiting on this node (late.h): each batch read through, what
// needs no asking kept or dropped, and the rest held for the operator. A batch
// goes from the store only when every write in it has its answer.
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "manannan/daemon/late.h"

namespace manannan::daemon {

// The port onto the store's late data. Each call throws when the store refuses it or does not answer.
class LatePort {
 public:
  struct Batch {
    std::uint64_t token = 0;
    std::string space;
  };
  struct Page {
    std::vector<std::string> keys;  // in order
    std::string next;               // the next page's `after`; empty at the end
  };
  virtual ~LatePort() = default;
  virtual std::vector<Batch> pending() = 0;
  // A batch's keys after `after`, from the first when it is empty.
  virtual Page keys(std::uint64_t token, const std::string& after) = 0;
  // What was brought at `key`, beside what the cluster holds there now.
  virtual LateWrite read(const Batch& batch, const std::string& key) = 0;
  // Merges what was brought at `key` as it was written, even where it cannot be told from a write removed and
  // forgotten. Whether it stands: false where a later write, or a removal the cluster saw, does.
  virtual bool keep(std::uint64_t token, const std::string& key) = 0;
  // The batch goes, with whatever was not kept.
  virtual void finish(std::uint64_t token) = 0;
};

// The store hands nothing over: a write it cannot merge is never brought to it.
class NoLateData final : public LatePort {
 public:
  std::vector<Batch> pending() override { return {}; }
  Page keys(std::uint64_t, const std::string&) override { return {}; }
  LateWrite read(const Batch&, const std::string&) override { return {}; }
  bool keep(std::uint64_t, const std::string&) override { return false; }
  void finish(std::uint64_t) override {}
};

class LateInbox {
 public:
  // A write the operator is asked about.
  struct Item {
    std::uint64_t token = 0;
    std::string space;
    std::string key;
    auto operator<=>(const Item&) const = default;
  };
  enum class Answered : std::uint8_t {
    kept,        // what was brought stands
    superseded,  // it was kept, and what the cluster holds is later and stands
    dropped,
    not_asked,  // nothing is asked of that write, or no longer
  };
  using Warn = std::function<void(const std::string&)>;

  // `facts` may throw for what this node cannot tell yet: the batch is then left as it is and read again.
  LateInbox(LatePort& port, LateFacts facts, Warn warn);

  // Reads each batch not read yet, and lets go of each with no question left. Never throws: a batch the store
  // refuses is tried again at the next step.
  void step();
  // What is asked, in order, after `after`, `limit` at most.
  std::vector<Item> asked(const std::optional<Item>& after, std::size_t limit) const;
  // An asked write with both its values; none when it is not asked. Throws as the port does.
  std::optional<LateWrite> read(const Item& item);
  // The operator's answer. Throws as the port does, and the write is then still asked. Answers are kept in
  // memory: a node started again before its batch is finished asks again for what was dropped.
  Answered answer(const Item& item, bool keep);

 private:
  using Asked = std::set<std::string>;
  Asked judge(const LatePort::Batch& batch);
  bool is_asked(const Item& item) const;

  LatePort& _port;
  LateFacts _facts;
  Warn _warn;
  std::mutex _acting;                                               // one step or answer at a time
  mutable std::mutex _mutex;                                        // of _batches, never held over a call of the port's
  std::map<std::uint64_t, std::pair<std::string, Asked>> _batches;  // those read: the space, and the keys still asked
  std::map<std::uint64_t, std::string> _failed;                     // the failure last told of each batch
};

}  // namespace manannan::daemon
