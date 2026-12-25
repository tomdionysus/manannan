//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// How a node comes to say it journals zone changes, while it runs (Decision
// 155): its acceptor store caught up, then the serials' space founded, each
// tried again until it is done. Every member must say it before any zone is
// journalled, so one that gave up at its start would hold the whole cluster.
#pragma once

#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <utility>

namespace manannan::daemon {

class JournalStart : public std::enable_shared_from_this<JournalStart> {
 public:
  // Given nothing when the step was done, else why it was not.
  using Done = std::function<void(const std::string& why)>;

  // None of them calls back on its caller's stack.
  struct Parts {
    std::function<bool()> ready;        // whether the store may vote
    std::function<void(Done)> recover;  // catches the store up from the other members
    std::function<bool()> unfounded;    // whether the store found that no member ever voted in the space; none: not known
    std::function<void(Done)> found;    // founds the space; none: another member does
    std::function<void()> advertise;    // says this node journals
    std::function<void(std::chrono::milliseconds delay, std::function<void()> task)> after;  // on the node's time
    std::function<void(const std::string& line)> info;
    std::function<void(const std::string& line)> warn;
  };
  // Between a step that failed and its next try.
  static constexpr std::chrono::milliseconds pause{5000};

  explicit JournalStart(Parts parts) : _parts(std::move(parts)) {}

  // Takes the steps; returns at once. Called once.
  void begin();
  // No part is called once this returns.
  void stop();
  // Why zone changes are not journalled; empty once this node says they are,
  // for as long as its store may vote (asked each time: it may stop).
  std::string off() const;
  // Whether it waits for the operator to found the space (Decision 157).
  bool waits_to_be_founded() const;

 private:
  // Each with _mutex held.
  void step();
  void failed(const std::string& why);

  // Takes a step's answer: `taken` with _mutex held, unless stopped.
  Done answer(void (JournalStart::*taken)(const std::string& why));
  void recovered(const std::string& why);
  void founded(const std::string& why);

  const Parts _parts;
  mutable std::mutex _mutex;
  std::string _off = "the zone serials' agreement is starting";
  bool _founded = false;
  bool _waits = false;
  bool _stopping = false;
};

}  // namespace manannan::daemon
