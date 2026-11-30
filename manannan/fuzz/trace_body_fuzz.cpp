//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Any bytes as the trace endpoint's body: the reader returns an IPv4
// address or refuses with std::runtime_error, and does nothing else.
#include <arpa/inet.h>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <stdexcept>
#include <string>

#include "trace_body.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size > manannan::trace::max_body_bytes) return 0;
  try {
    const std::string address = manannan::trace::parse_body(std::string(reinterpret_cast<const char*>(data), size));
    in_addr parsed{};
    if (inet_pton(AF_INET, address.c_str(), &parsed) != 1) std::abort();
  } catch (const std::runtime_error&) {
  }
  return 0;
}
