//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/owed_writes.h"

#include <exception>

namespace manannan::daemon {

void OwedWrites::make(std::string what, std::function<void()> write) {
  Owed owed{std::move(what), std::move(write)};
  if (!_may() || !taken(owed)) _owed.push_back(std::move(owed));
}

void OwedWrites::retry() {
  if (_may()) std::erase_if(_owed, [this](const Owed& owed) { return taken(owed); });
}

bool OwedWrites::taken(const Owed& owed) const {
  try {
    owed.write();
    return true;
  } catch (const std::exception& error) {
    _warn(owed.what + ", and will be tried again: " + error.what());
    return false;
  }
}

}  // namespace manannan::daemon
