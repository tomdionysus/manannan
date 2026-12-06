//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "trace_body.h"

#include <arpa/inet.h>

#include <optional>
#include <sstream>
#include <stdexcept>

namespace manannan::trace {

std::string parse_body(const std::string& body, Family family) {
  if (body.size() > max_body_bytes) throw std::runtime_error("trace answer longer than " + std::to_string(max_body_bytes) + " bytes");
  std::optional<std::string> address;
  std::istringstream lines(body);
  std::string line;
  while (std::getline(lines, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.rfind("ip=", 0) != 0) continue;
    if (address) throw std::runtime_error("trace answer names more than one address");
    address = line.substr(3);
  }
  if (!address) throw std::runtime_error("trace answer names no address");
  in6_addr parsed{};  // room for either
  const bool v6 = family == Family::ipv6;
  if (inet_pton(v6 ? AF_INET6 : AF_INET, address->c_str(), &parsed) != 1)
    throw std::runtime_error(std::string("trace answer's address is not ") + (v6 ? "IPv6" : "IPv4"));
  return *address;
}

}  // namespace manannan::trace
