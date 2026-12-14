//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Zone files (RFC 1035 5), read and written. The reader takes untrusted
// text: bounded in size and record count, it reads $ORIGIN, $TTL (RFC
// 2308 4) and $INCLUDE through a reader it is given, and reads A, AAAA, NS, CNAME, PTR, MX, SOA,
// TXT, SRV and CAA in presentation form, and every type in RFC 3597's
// generic form (\# length hex), the type named by its registered mnemonic
// or as TYPEnnn. Every fault is a
// std::invalid_argument naming its line. What the writer writes, the reader
// reads back to the same records.
#pragma once
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "manannan/dns/message.h"
#include "manannan/dns/name.h"

namespace manannan::dns {

// The octets and records over the text and every file it includes, and how
// deep $INCLUDE may nest.
struct ZoneFileLimits {
  std::size_t max_octets = 16 * 1024 * 1024;
  std::size_t max_records = 1000000;
  std::size_t max_include_depth = 16;
};

// Reads the file a $INCLUDE names, as the line gives it: its text, or none
// when it may not or cannot be read.
using IncludeReader = std::function<std::optional<std::string>(const std::string& path)>;

// The records in `text`, in class IN. Relative names are taken under
// `origin` until a $ORIGIN changes it. A $INCLUDE (RFC 1035 5.1) reads its
// file through `include` under the origin it names or the current one,
// starting with no owner and the current $TTL, and leaves the including
// text's origin, owner and $TTL as they were; with no reader it is refused.
std::vector<Record> parse_zone_file(std::string_view text, const Name& origin, const ZoneFileLimits& limits = {}, const IncludeReader& include = {});

// One line of presentation form for `record`: an absolute owner, the TTL,
// IN, the type and the RDATA, in generic form where the RDATA is not well
// formed for its type.
std::string to_zone_text(const Record& record);

// A type's text and back: its mnemonic in the IANA RR type registry, read in
// any case and written in upper case ("A", "NSAP-PTR", "HTTPS"), or RFC 3597's
// TYPEnnn, read for any type and written for one with no mnemonic
// ("TYPE65280").
std::optional<std::uint16_t> type_from_text(std::string_view text);
std::string type_to_text(std::uint16_t type);
// A type's mnemonic, or none for a type the registry does not name.
std::optional<std::string_view> type_mnemonic(std::uint16_t type);
// Every type with a mnemonic, and its mnemonic: the one table the three above read.
std::span<const std::pair<std::uint16_t, std::string_view>> type_mnemonics();

}  // namespace manannan::dns
