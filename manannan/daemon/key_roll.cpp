//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/key_roll.h"

#include <string_view>

namespace manannan::daemon {

namespace {

constexpr std::string_view certbot_secret = "dns_rfc2136_secret";

// Whether `line` sets certbot's secret: the name, then optional blanks, then
// '='; a comment (# or ;) never does.
bool sets_secret(std::string_view line) {
  const auto start = line.find_first_not_of(" \t");
  if (start == std::string_view::npos) return false;
  line.remove_prefix(start);
  if (!line.starts_with(certbot_secret)) return false;
  line.remove_prefix(certbot_secret.size());
  const auto after = line.find_first_not_of(" \t");
  return after != std::string_view::npos && line[after] == '=';
}

}  // namespace

std::string rewrite_certbot_secret(const std::string& ini, const std::string& secret) {
  std::string out;
  int found = 0;
  std::size_t at = 0;
  while (at <= ini.size()) {
    const auto end = ini.find('\n', at);
    const auto line = std::string_view(ini).substr(at, end == std::string::npos ? std::string::npos : end - at);
    if (sets_secret(line)) {
      ++found;
      out += std::string(certbot_secret) + " = " + secret;
    } else {
      out += line;
    }
    if (end == std::string::npos) break;
    out += '\n';
    at = end + 1;
  }
  if (found != 1) throw std::invalid_argument(found == 0 ? "the ini has no dns_rfc2136_secret line" : "the ini has more than one dns_rfc2136_secret line");
  return out;
}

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
