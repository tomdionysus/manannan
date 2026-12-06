//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Time for the service loop, injected so its tests step time instead of
// sleeping. now() is monotonic. wait_until() returns at the deadline, or
// sooner when the loop's Wake holds a request: a stop (the node program's
// on_stop), a retry of everything (its on_reload, from SIGHUP), or a
// reconfigure (the upstream targets in the store have changed). A request
// made before the wait began still ends it.
#pragma once
#include <chrono>
#include <condition_variable>
#include <mutex>

namespace manannan::daemon {

// Requests to the service loop, from any thread.
class Wake {
 public:
  void stop();
  void retry();
  bool stopping() const;
  // Whether a retry was asked for since the last call; clears it.
  bool take_retry();
  // Ends the loop's run, as a stop does, so its owner can build it again from
  // new settings; unlike a stop, it is taken and cleared.
  void reconfigure();
  bool reconfiguring() const;
  // Whether a reconfigure was asked for since the last call; clears it.
  bool take_reconfigure();

 private:
  friend class SystemClock;
  mutable std::mutex _mutex;
  std::condition_variable _changed;
  bool _stop = false;
  bool _retry = false;
  bool _reconfigure = false;
};

class Clock {
 public:
  using time_point = std::chrono::steady_clock::time_point;
  virtual ~Clock() = default;
  virtual time_point now() = 0;
  virtual void wait_until(time_point deadline, Wake& wake) = 0;
};

// The steady clock, waiting on the Wake's condition.
class SystemClock final : public Clock {
 public:
  time_point now() override;
  void wait_until(time_point deadline, Wake& wake) override;
};

}  // namespace manannan::daemon
