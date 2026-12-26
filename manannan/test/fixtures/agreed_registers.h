//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The agreed registers in memory, with the outcomes a real agreement can
// give: a change not taken (a minority side), one ending unknown that took
// effect or that lands only later, a read refused, and every value lost (a
// whole-cluster restart while the acceptors keep their votes in memory).

#pragma once

#include <algorithm>
#include <chrono>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <utility>

#include "manannan/daemon/agreed_registers.h"

namespace manannan::test {

class FakeAgreedRegisters final : public daemon::AgreedRegisters {
 public:
  daemon::Agreed change(const std::string& name, const Fn& fn, std::chrono::milliseconds wait) override {
    waited(wait);
    if (cut_off) return refused("no majority");
    // What another proposer does first, outside the lock: it may change a name itself.
    if (auto first = std::exchange(before_change, nullptr)) first();
    if (std::exchange(rerun_next, false)) {
      // A proposer's first round, not taken as far as it knows: fn is run again on what is held after it.
      {
        std::lock_guard lock(_mutex);
        const auto first_round = fn(held(name));
        if (first_round && std::exchange(first_lands, false)) _values[name] = *first_round;
      }
      if (auto hook = std::exchange(between, nullptr)) hook();
    }
    std::lock_guard lock(_mutex);
    ++changes;
    if (std::exchange(fail_next, false)) return refused("no majority");
    const auto current = held(name);
    auto next = fn(current);
    if (!next) return declined(current);
    if (std::exchange(hold_next, false)) {
      _held = std::pair(name, *next);
      return unknown();
    }
    _values[name] = *next;
    if (std::exchange(unknown_next, false)) return unknown();
    return committed(next);
  }

  daemon::Agreed read(const std::string& name, std::chrono::milliseconds wait) override {
    waited(wait);
    {
      std::lock_guard lock(_mutex);
      _last_read = wait;
    }
    if (cut_off) return refused("no majority");
    // What happens before the read, outside the lock: it may change a name itself.
    if (auto first = std::exchange(before_read, nullptr)) first();
    std::lock_guard lock(_mutex);
    if (fail_reads > 0) {
      --fail_reads;
      return refused("no majority");
    }
    return committed(held(name));
  }

  // The change held by hold_next takes effect now.
  void land() {
    std::lock_guard lock(_mutex);
    if (_held) _values[_held->first] = _held->second;
    _held.reset();
  }
  // Every value gone.
  void lose() {
    std::lock_guard lock(_mutex);
    _values.clear();
  }
  std::optional<std::string> value(const std::string& name) {
    std::lock_guard lock(_mutex);
    return held(name);
  }

  std::function<void()> before_change;  // run once, at the start of the next change
  bool cut_off = false;                 // no majority in reach: every change and read is refused
  bool fail_next = false;               // the next change is not taken
  bool hold_next = false;               // the next change ends unknown, and lands at land()
  bool unknown_next = false;            // the next change takes effect and ends unknown
  bool rerun_next = false;              // the next change runs fn twice, as a retried round does
  bool first_lands = false;             // with rerun_next: the first round's value is written, unseen
  std::function<void()> between;        // with rerun_next: run between the rounds, outside the lock
  int fail_reads = 0;                   // so many reads are refused
  std::function<void()> before_read;    // run once, at the start of the next read
  int changes = 0;
  // The longest any change or read was let wait since it was last set to zero.
  std::chrono::milliseconds longest() {
    std::lock_guard lock(_mutex);
    return _longest;
  }
  // What the last read was let wait.
  std::chrono::milliseconds last_read_wait() {
    std::lock_guard lock(_mutex);
    return _last_read;
  }
  void forget_waits() {
    std::lock_guard lock(_mutex);
    _longest = std::chrono::milliseconds(0);
  }

 private:
  static daemon::Agreed refused(const std::string& why) {
    daemon::Agreed out;
    out.why = why;
    return out;
  }
  static daemon::Agreed declined(const std::optional<std::string>& value) {
    daemon::Agreed out;
    out.declined = true;
    out.value = value;
    return out;
  }
  static daemon::Agreed unknown() {
    daemon::Agreed out = refused("the deadline");
    out.unknown = true;
    return out;
  }
  static daemon::Agreed committed(const std::optional<std::string>& value) {
    daemon::Agreed out;
    out.committed = true;
    out.value = value;
    return out;
  }
  std::optional<std::string> held(const std::string& name) const {
    const auto found = _values.find(name);
    if (found == _values.end()) return std::nullopt;
    return found->second;
  }

  void waited(std::chrono::milliseconds wait) {
    std::lock_guard lock(_mutex);
    _longest = std::max(_longest, wait);
  }

  std::mutex _mutex;
  std::chrono::milliseconds _longest{0};
  std::chrono::milliseconds _last_read{0};
  std::map<std::string, std::string> _values;
  std::optional<std::pair<std::string, std::string>> _held;
};

}  // namespace manannan::test
