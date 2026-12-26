//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The store writes a starting node makes once. The store may refuse one (its
// clock will not stamp, a majority is away, a disk is full): that must not
// end the process, which can serve what it has, so the write stays owed and
// is tried again until the store takes it. While the node waits to be founded
// they are held: not tried, and nothing said. One thread at a time.
#pragma once
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace manannan::daemon {

class OwedWrites {
 public:
  // Told, in words, of each refusal.
  using Warn = std::function<void(const std::string&)>;
  // Whether the node may make its start's writes yet: asked at each make and retry.
  using May = std::function<bool()>;
  explicit OwedWrites(Warn warn, May may = [] { return true; }) : _warn(std::move(warn)), _may(std::move(may)) {}

  // Tries `write`, which throws when it is refused, and keeps it when it is.
  // `what` names it in the warning: "this node's sealing key cannot be published".
  void make(std::string what, std::function<void()> write);
  // Tries each one kept again, in the order they were made.
  void retry();
  bool empty() const { return _owed.empty(); }

 private:
  struct Owed {
    std::string what;
    std::function<void()> write;
  };
  bool taken(const Owed& owed) const;

  Warn _warn;
  May _may;
  std::vector<Owed> _owed;
};

}  // namespace manannan::daemon
