//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The reader of Route 53's ListResourceRecordSets response, which is bytes
// from outside the process: it scans for record sets without recursion or
// backtracking, takes no more than the response it is given (the plugin caps
// that at max_response_bytes), and never throws on what it does not
// understand. A fuzz target drives it (manannan/fuzz/route53_response_fuzz.cpp).
#pragma once
#include <cstddef>
#include <optional>
#include <string>
#include <vector>

namespace manannan::aws {

// The most of a Route 53 response the plugin reads: a page of one record set
// is well under a kilobyte.
inline constexpr std::size_t max_response_bytes = 1 << 20;

// The value of the first record set of `type` ("A", "AAAA") named fqdn
// (lower case, with its trailing dot), or nothing when there is none.
std::optional<std::string> find_record(const std::string& response, const std::string& fqdn, const std::string& type);
// The first record set of `type` named fqdn whole: its TTL (none when it
// carries no TTL that reads as one, as an alias set does) and every value in
// order; nothing when there is no such set.
struct RecordSet {
  std::optional<unsigned> ttl;
  std::vector<std::string> values;
};
std::optional<RecordSet> find_record_set(const std::string& response, const std::string& fqdn, const std::string& type);
// find_record for type A.
std::optional<std::string> find_a_record(const std::string& response, const std::string& fqdn);

// XML's five predefined entities decoded, everything else left as it is.
std::string xml_unescape(std::string value);

// Route 53's names: lower case, with bytes outside [a-z0-9-_.] written as
// three-digit octal escapes ("*" is "\052"). Anything that is not a valid
// escape is kept as it is.
std::string decode_dns_name(const std::string& value);

}  // namespace manannan::aws
