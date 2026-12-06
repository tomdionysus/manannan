//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The reader of the trace endpoint's body, which comes from outside the
// process: lines of key=value with exactly one ip= naming an address. The
// client caps the body at max_body_bytes; Dannan's client refuses RSA in the
// certificate chain. A fuzz target drives the reader
// (manannan/fuzz/trace_body_fuzz.cpp).
#pragma once
#include <cstddef>
#include <string>

namespace manannan::trace {

// The service answers with about a dozen short lines.
inline constexpr std::size_t max_body_bytes = 2048;

enum class Family { ipv4, ipv6 };

// The ip= address; throws std::runtime_error unless there is exactly one,
// and it is an address of `family` (dotted IPv4, or IPv6 text).
std::string parse_body(const std::string& body, Family family = Family::ipv4);

}  // namespace manannan::trace
