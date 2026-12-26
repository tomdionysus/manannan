//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/late_inbox.h"

#include <exception>

namespace manannan::daemon {

LateInbox::LateInbox(LatePort& port, LateFacts facts, Warn warn) : _port(port), _facts(std::move(facts)), _warn(std::move(warn)) {}

LateInbox::Asked LateInbox::judge(const LatePort::Batch& batch) {
  Asked asked;
  std::string after;
  do {
    const auto page = _port.keys(batch.token, after);
    for (const auto& key : page.keys) {
      const auto verdict = judge_late(_port.read(batch, key), _facts);
      if (verdict == LateVerdict::keep) _port.keep(batch.token, key);
      if (verdict == LateVerdict::ask) asked.insert(key);
    }
    after = page.next;
  } while (!after.empty());
  return asked;
}

void LateInbox::step() {
  const std::lock_guard acting(_acting);
  std::vector<LatePort::Batch> pending;
  try {
    pending = _port.pending();
  } catch (const std::exception& error) {
    _warn(std::string("the late data waiting on this node cannot be listed: ") + error.what());
    return;
  }
  std::set<std::uint64_t> waiting;
  for (const auto& batch : pending) {
    waiting.insert(batch.token);
    try {
      bool read = false;
      bool settled = false;
      {
        const std::lock_guard lock(_mutex);
        const auto found = _batches.find(batch.token);
        read = found != _batches.end();
        settled = read && found->second.second.empty();
      }
      if (!read) {
        auto asked = judge(batch);
        settled = asked.empty();
        if (!settled)
          _warn(std::to_string(asked.size()) + " late writes of " + batch.space + " wait for the operator to keep or drop them, and are not served meanwhile");
        const std::lock_guard lock(_mutex);
        _batches[batch.token] = {batch.space, std::move(asked)};
      }
      if (settled) _port.finish(batch.token);
      _failed.erase(batch.token);
    } catch (const std::exception& error) {
      if (_failed[batch.token] != error.what()) _warn("late data of " + batch.space + " waits, and is tried again: " + error.what());
      _failed[batch.token] = error.what();
    }
  }
  // Those gone from the store: finished, or ended there by an operator.
  std::erase_if(_failed, [&](const auto& failed) { return !waiting.contains(failed.first); });
  const std::lock_guard lock(_mutex);
  std::erase_if(_batches, [&](const auto& batch) { return !waiting.contains(batch.first); });
}

std::vector<LateInbox::Item> LateInbox::asked(const std::optional<Item>& after, std::size_t limit) const {
  const std::lock_guard lock(_mutex);
  std::vector<Item> items;
  for (auto batch = after ? _batches.lower_bound(after->token) : _batches.begin(); batch != _batches.end(); ++batch) {
    const auto& [space, keys] = batch->second;
    for (auto key = after && after->token == batch->first ? keys.upper_bound(after->key) : keys.begin(); key != keys.end(); ++key) {
      if (items.size() == limit) return items;
      items.push_back({batch->first, space, *key});
    }
  }
  return items;
}

bool LateInbox::is_asked(const Item& item) const {
  const std::lock_guard lock(_mutex);
  const auto batch = _batches.find(item.token);
  return batch != _batches.end() && batch->second.first == item.space && batch->second.second.contains(item.key);
}

std::optional<LateWrite> LateInbox::read(const Item& item) {
  if (!is_asked(item)) return std::nullopt;
  return _port.read({item.token, item.space}, item.key);
}

LateInbox::Answered LateInbox::answer(const Item& item, bool keep) {
  const std::lock_guard acting(_acting);
  if (!is_asked(item)) return Answered::not_asked;
  const auto answered = !keep ? Answered::dropped : _port.keep(item.token, item.key) ? Answered::kept : Answered::superseded;
  const std::lock_guard lock(_mutex);
  _batches.at(item.token).second.erase(item.key);
  return answered;
}

}  // namespace manannan::daemon
