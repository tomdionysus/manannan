//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The SecretFiles adapter (key_roll.h) over the host's file system: a file is
// read or replaced only when it, and its directory, are owned by `owner`, are
// writable by no group or other user, and it is no symlink. Made by the
// composition root with the service's own uid: the packaged unit runs as the
// manannan user, so the inis live in a directory it owns (docs/running.md).
#pragma once
#include <sys/types.h>

#include "manannan/daemon/key_roll.h"

namespace manannan::daemon {

class PosixSecretFiles final : public SecretFiles {
 public:
  explicit PosixSecretFiles(uid_t owner) : _owner(owner) {}
  std::string read(const std::filesystem::path& path) override;
  void replace(const std::filesystem::path& path, const std::string& text) override;

 private:
  uid_t _owner;
};

}  // namespace manannan::daemon
