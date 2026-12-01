//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/clock.h"

namespace manannan::daemon {

void Wake::stop() {
  {
    std::lock_guard lock(_mutex);
    _stop = true;
  }
  _changed.notify_all();
}

void Wake::retry() {
  {
    std::lock_guard lock(_mutex);
    _retry = true;
  }
  _changed.notify_all();
}

bool Wake::stopping() const {
  std::lock_guard lock(_mutex);
  return _stop;
}

bool Wake::take_retry() {
  std::lock_guard lock(_mutex);
  const bool asked = _retry;
  _retry = false;
  return asked;
}

void Wake::reconfigure() {
  {
    std::lock_guard lock(_mutex);
    _reconfigure = true;
  }
  _changed.notify_all();
}

bool Wake::reconfiguring() const {
  std::lock_guard lock(_mutex);
  return _reconfigure;
}

bool Wake::take_reconfigure() {
  std::lock_guard lock(_mutex);
  const bool asked = _reconfigure;
  _reconfigure = false;
  return asked;
}

SystemClock::time_point SystemClock::now() { return std::chrono::steady_clock::now(); }

void SystemClock::wait_until(time_point deadline, Wake& wake) {
  std::unique_lock lock(wake._mutex);
  wake._changed.wait_until(lock, deadline, [&] { return wake._stop || wake._retry || wake._reconfigure; });
}

}  // namespace manannan::daemon
