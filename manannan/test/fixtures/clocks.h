//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Dannan's time ports for the tests: the real clocks, for tests that talk to
// a real socket or check signatures dated now, and a stepped steady time
// that a test advances instead of sleeping.
#pragma once

#include <atomic>
#include <chrono>

#include "dannan/contract/time_source.h"

namespace manannan::test {

// The process's steady time and wall clock, owned by the test.
struct RealClocks {
  dannan::contract::SteadyTimeSource time;
  dannan::contract::SystemWallClock wall;
};

// Steady time that moves only when the test says; read from any thread.
class SteppedTime final : public dannan::contract::TimeSource {
 public:
  dannan::contract::TimePoint now() const noexcept override {
    return dannan::contract::TimePoint(std::chrono::duration_cast<dannan::contract::Clock::duration>(std::chrono::nanoseconds(_elapsed.load())));
  }
  void advance(std::chrono::nanoseconds by) { _elapsed += by.count(); }

 private:
  std::atomic<std::chrono::nanoseconds::rep> _elapsed{std::chrono::hours(1) / std::chrono::nanoseconds(1)};
};

}  // namespace manannan::test
