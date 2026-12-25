//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/journal_start.h"

namespace manannan::daemon {

void JournalStart::begin() {
  const std::lock_guard lock(_mutex);
  step();
}

void JournalStart::stop() {
  const std::lock_guard lock(_mutex);
  _stopping = true;
}

std::string JournalStart::off() const {
  const std::lock_guard lock(_mutex);
  if (_off.empty() && !_stopping && !_parts.ready()) return "this node's store of the zone serials' agreement does not vote now; its log says why";
  return _off;
}

bool JournalStart::waits_to_be_founded() const {
  const std::lock_guard lock(_mutex);
  return _waits;
}

void JournalStart::step() {
  if (_stopping) return;
  if (!_parts.ready()) return _parts.recover(answer(&JournalStart::recovered));
  _waits = false;
  if (_parts.found && !_founded) return _parts.found(answer(&JournalStart::founded));
  _parts.advertise();
  _off.clear();
  _parts.info("zone changes are journalled under the serials the cluster agrees on");
}

JournalStart::Done JournalStart::answer(void (JournalStart::*taken)(const std::string& why)) {
  return [weak = weak_from_this(), taken](const std::string& why) {
    const auto self = weak.lock();
    if (!self) return;
    const std::lock_guard lock(self->_mutex);
    if (!self->_stopping) ((*self).*taken)(why);
  };
}

void JournalStart::recovered(const std::string& why) {
  _waits = !why.empty() && _parts.unfounded && _parts.unfounded();
  if (_waits)
    return failed(
        "the zone serials' space waits to be founded: no member that answered has ever voted in it. Once every node is upgraded, "
        "found it on any one of them (POST /api/v1/journal/found), or restore a backup");
  if (!why.empty()) return failed("this node's store of the zone serials' agreement has not caught up from the other members: " + why);
  if (!_parts.ready()) return failed("this node's store of the zone serials' agreement does not keep what it is given; its log says why");
  step();
}

void JournalStart::founded(const std::string& why) {
  if (!why.empty()) return failed("the zone serials' agreement is not founded: " + why);
  _founded = true;
  step();
}

void JournalStart::failed(const std::string& why) {
  if (why != _off) _parts.warn("zone changes are not journalled: " + why);
  _off = why;
  _parts.after(pause, [weak = weak_from_this()] {
    const auto self = weak.lock();
    if (!self) return;
    const std::lock_guard lock(self->_mutex);
    self->step();
  });
}

}  // namespace manannan::daemon
