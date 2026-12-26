//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Where this node stands with its cluster's founding. The cluster is founded
// by one act of the operator on one node; until then a node waits. A new one
// holds nothing and reads nothing; one with stores from before the founding
// serves what they hold and takes plain changes, and nothing a majority must
// decide.
#pragma once

#include <cstdint>
#include <functional>
#include <string>

namespace manannan::daemon {

enum class Standing : std::uint8_t {
  not_founded,  // new, waiting: no store to read
  unfounded,    // waiting, with the stores of an earlier version
  member,       // of a founded cluster
};

// The port onto the cluster's own state of this.
class Founding {
 public:
  virtual ~Founding() = default;
  virtual Standing standing() const = 0;
  // Whether this node's own operator founded the cluster it is a member of,
  // rather than it having joined one.
  virtual bool founded_here() const = 0;
  // The command that founds it, for the operator.
  virtual std::string command() const = 0;
  // Calls `changed`, on a thread of the port's, at each change of standing, until unwatch(),
  // which returns once no call is running.
  virtual void watch(std::function<void()> changed) = 0;
  virtual void unwatch() = 0;
};

// What a node is while nothing says otherwise: a member of a founded cluster.
class FoundedAlready final : public Founding {
 public:
  Standing standing() const override { return Standing::member; }
  bool founded_here() const override { return true; }
  std::string command() const override { return {}; }
  void watch(std::function<void()>) override {}
  void unwatch() override {}
};

}  // namespace manannan::daemon
