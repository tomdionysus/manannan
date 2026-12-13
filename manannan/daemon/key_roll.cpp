//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Signatures only: the roll's red tests run against these.
#include "manannan/daemon/key_roll.h"

namespace manannan::daemon {

std::string rewrite_certbot_secret(const std::string& ini, const std::string&) { return ini; }

std::optional<std::vector<std::uint8_t>> stage_roll(Zones&, const std::string&, const std::string&, const Sealer&, const std::map<std::string, Sealer::Octets>&,
                                                    dannan::crypto::Entropy&, std::uint64_t, bool) {
  return std::nullopt;
}

void claim_ini(Zones&, const std::string&, const std::string&) {}
void commit_roll(Zones&, const std::string&, const std::string&) {}
void abort_roll(Zones&, const std::string&, const std::string&) {}

RollReport roll_report(Zones&, const std::string&, const std::set<std::string>&, std::uint64_t, const RollSettings&) { return {}; }

std::vector<std::string> step_rolls(Zones&, const std::string&, const Sealer&, SecretFiles&, const std::map<std::string, std::filesystem::path>&,
                                    const std::set<std::string>&, std::uint64_t, const RollSettings&) {
  return {};
}

}  // namespace manannan::daemon
