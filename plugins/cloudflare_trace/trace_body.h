//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The readers of what the trace endpoint sends, which comes from outside
// the process: its body, lines of key=value with exactly one ip= naming an
// IPv4 address; and its certificate chain, which must hold no RSA key and
// no RSA signature. The plugin caps the body at max_body_bytes. A fuzz
// target drives the body reader (manannan/fuzz/trace_body_fuzz.cpp).
#pragma once
#include <openssl/x509.h>

#include <cstddef>
#include <optional>
#include <string>

namespace manannan::trace {

// The service answers with about a dozen short lines.
inline constexpr std::size_t max_body_bytes = 2048;

enum class Family { ipv4, ipv6 };

// The ip= address; throws std::runtime_error unless there is exactly one,
// and it is an address of `family` (dotted IPv4, or IPv6 text).
std::string parse_body(const std::string& body, Family family = Family::ipv4);

// Why `chain` (leaf first, as verified) is refused, or nothing when every
// certificate in it has a non-RSA key and a non-RSA signature.
std::optional<std::string> rsa_in_chain(const STACK_OF(X509) * chain);

}  // namespace manannan::trace
