//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Signatures only: the roll's red tests run against these.
#include "manannan/daemon/secret_files.h"

namespace manannan::daemon {

std::string PosixSecretFiles::read(const std::filesystem::path&) { return {}; }
void PosixSecretFiles::replace(const std::filesystem::path&, const std::string&) {}

}  // namespace manannan::daemon
