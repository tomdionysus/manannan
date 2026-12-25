//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/serials_founding.h"

namespace manannan::daemon {

void SerialsFounding::begin() {
  {
    const std::lock_guard lock(_mutex);
    if (_stopping) throw Refused("stopping", "this node is stopping");
    if (_state.running) throw Refused("founding", "a founding asked for on this node is still running");
    _state.running = true;
  }
  _parts.info("founding the zone serials' space, on the operator's word");
  // Not under the lock: the act may answer on this stack.
  try {
    _parts.act([weak = weak_from_this()](const Answer& answer) {
      if (const auto self = weak.lock()) self->finished(answer);
    });
  } catch (...) {
    const std::lock_guard lock(_mutex);
    _state.running = false;
    throw;
  }
}

SerialsFounding::State SerialsFounding::state() const {
  const std::lock_guard lock(_mutex);
  return _state;
}

void SerialsFounding::stop() {
  const std::lock_guard lock(_mutex);
  _stopping = true;
}

void SerialsFounding::finished(const Answer& answer) {
  const std::lock_guard lock(_mutex);
  if (_stopping) return;
  _state = {false, answer};
  if (answer.why.empty()) return _parts.info("the zone serials' space is founded");
  std::string line = "the zone serials' space is not founded: " + answer.why;
  for (const auto& member : answer.members)
    if (member.outcome == Member::Outcome::held) line += "; held by " + member.node + ": " + member.why;
  _parts.warn(line);
}

}  // namespace manannan::daemon
