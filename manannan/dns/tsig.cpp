//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/dns/tsig.h"

#include <algorithm>

#include "dannan/identity/crypto.h"
#include "manannan/dns/message.h"

namespace manannan::dns {
namespace {

std::uint16_t get16(std::span<const std::uint8_t> d, std::size_t at) { return static_cast<std::uint16_t>(d[at] << 8 | d[at + 1]); }

void put16(std::vector<std::uint8_t>& out, std::uint16_t v) {
  out.push_back(static_cast<std::uint8_t>(v >> 8));
  out.push_back(static_cast<std::uint8_t>(v));
}

void put48(std::vector<std::uint8_t>& out, std::uint64_t v) {
  for (int shift = 40; shift >= 0; shift -= 8) out.push_back(static_cast<std::uint8_t>(v >> shift));
}

// Past a name on the wire, compressed or not; nothing when it runs off the end.
std::optional<std::size_t> skip_name(std::span<const std::uint8_t> d, std::size_t at) {
  while (at < d.size()) {
    const std::uint8_t length = d[at];
    if (length == 0) return at + 1;
    if ((length & 0xc0) == 0xc0) return at + 2 <= d.size() ? std::optional(at + 2) : std::nullopt;
    if ((length & 0xc0) != 0) return std::nullopt;
    at += 1 + length;
  }
  return std::nullopt;
}

// Where each record of the message starts, and its type; nothing when the
// message cannot be walked.
std::optional<std::vector<std::pair<std::size_t, std::uint16_t>>> records(std::span<const std::uint8_t> d) {
  if (d.size() < header_octets) return std::nullopt;
  std::size_t at = header_octets;
  for (std::uint16_t q = 0; q < get16(d, 4); ++q) {
    const auto end = skip_name(d, at);
    if (!end || *end + 4 > d.size()) return std::nullopt;
    at = *end + 4;
  }
  std::vector<std::pair<std::size_t, std::uint16_t>> out;
  const std::size_t total = std::size_t{get16(d, 6)} + get16(d, 8) + get16(d, 10);
  for (std::size_t r = 0; r < total; ++r) {
    const auto end = skip_name(d, at);
    if (!end || *end + 10 > d.size()) return std::nullopt;
    const std::size_t rdlength = get16(d, *end + 8);
    if (*end + 10 + rdlength > d.size()) return std::nullopt;
    out.emplace_back(at, get16(d, *end));
    at = *end + 10 + rdlength;
  }
  if (at != d.size()) return std::nullopt;
  return out;
}

// RFC 8945 4.3.3: the TSIG variables.
void variables(std::vector<std::uint8_t>& out, const Name& key, const Name& algorithm, std::uint64_t time_signed, std::uint16_t fudge, std::uint16_t error,
               std::span<const std::uint8_t> other) {
  const auto key_wire = key.lowered().wire();
  const auto algorithm_wire = algorithm.lowered().wire();
  out.insert(out.end(), key_wire.begin(), key_wire.end());
  put16(out, rr_class_any);
  put16(out, 0);
  put16(out, 0);  // TTL 0, 32 bits
  out.insert(out.end(), algorithm_wire.begin(), algorithm_wire.end());
  put48(out, time_signed);
  put16(out, fudge);
  put16(out, error);
  put16(out, static_cast<std::uint16_t>(other.size()));
  out.insert(out.end(), other.begin(), other.end());
}

// The TSIG RR itself.
std::vector<std::uint8_t> tsig_rr(const Name& key, const Name& algorithm, std::uint64_t time_signed, std::uint16_t fudge, std::span<const std::uint8_t> mac,
                                  std::uint16_t original_id, std::uint16_t error, std::span<const std::uint8_t> other) {
  std::vector<std::uint8_t> rdata(algorithm.lowered().wire());
  put48(rdata, time_signed);
  put16(rdata, fudge);
  put16(rdata, static_cast<std::uint16_t>(mac.size()));
  rdata.insert(rdata.end(), mac.begin(), mac.end());
  put16(rdata, original_id);
  put16(rdata, error);
  put16(rdata, static_cast<std::uint16_t>(other.size()));
  rdata.insert(rdata.end(), other.begin(), other.end());
  std::vector<std::uint8_t> rr(key.lowered().wire());
  put16(rr, rr_type_tsig);
  put16(rr, rr_class_any);
  put16(rr, 0);
  put16(rr, 0);
  put16(rr, static_cast<std::uint16_t>(rdata.size()));
  rr.insert(rr.end(), rdata.begin(), rdata.end());
  return rr;
}

std::vector<std::uint8_t> with_rr(std::span<const std::uint8_t> message, const std::vector<std::uint8_t>& rr) {
  std::vector<std::uint8_t> out(message.begin(), message.end());
  const std::uint16_t count = static_cast<std::uint16_t>(get16(out, 10) + 1);
  out[10] = static_cast<std::uint8_t>(count >> 8);
  out[11] = static_cast<std::uint8_t>(count);
  out.insert(out.end(), rr.begin(), rr.end());
  return out;
}  // LCOV_EXCL_LINE

std::optional<TsigRecord> read_tsig(std::span<const std::uint8_t> d, std::size_t at) {
  // The owner may be compressed: read it whole from the parsed message.
  Message message;
  if (parse_message(d, message, ParseLimits{.max_records = 65535}) != ParseError::none || message.additionals.empty()) return std::nullopt;
  const Record& rr = message.additionals.back();
  if (rr.type != rr_type_tsig || rr.klass != rr_class_any || rr.ttl != 0) return std::nullopt;
  (void)at;
  const auto& r = rr.rdata;
  const auto algorithm_end = skip_name(r, 0);
  if (!algorithm_end || r[*algorithm_end - 1] != 0) return std::nullopt;  // uncompressed only
  TsigRecord out;
  out.key = rr.name;
  const auto algorithm = Name::from_wire(std::span(r).first(*algorithm_end));
  if (!algorithm) return std::nullopt;
  out.algorithm = *algorithm;
  std::size_t p = *algorithm_end;
  if (p + 10 > r.size()) return std::nullopt;
  for (int i = 0; i < 6; ++i) out.time_signed = (out.time_signed << 8) | r[p + static_cast<std::size_t>(i)];
  out.fudge = get16(r, p + 6);
  const std::size_t mac_size = get16(r, p + 8);
  p += 10;
  if (p + mac_size + 6 > r.size()) return std::nullopt;
  out.mac.assign(r.begin() + static_cast<std::ptrdiff_t>(p), r.begin() + static_cast<std::ptrdiff_t>(p + mac_size));
  p += mac_size;
  out.original_id = get16(r, p);
  out.error = get16(r, p + 2);
  const std::size_t other = get16(r, p + 4);
  p += 6;
  if (p + other != r.size()) return std::nullopt;
  out.other.assign(r.begin() + static_cast<std::ptrdiff_t>(p), r.end());
  return out;
}

}  // namespace

const Name& hmac_sha256() {
  static const Name name = *Name::from_text("hmac-sha256.");
  return name;
}

const Name& hmac_sha384() {
  static const Name name = *Name::from_text("hmac-sha384.");
  return name;
}

const Name& hmac_sha512() {
  static const Name name = *Name::from_text("hmac-sha512.");
  return name;
}

std::optional<Name> tsig_algorithm(std::string_view text) {
  const auto name = Name::from_text(text);
  if (!name) return std::nullopt;
  const Name lowered = name->lowered();
  for (const Name* taken : {&hmac_sha256(), &hmac_sha384(), &hmac_sha512()})
    if (lowered == *taken) return lowered;
  return std::nullopt;
}

const dannan::crypto::Mac* TsigMacs::find(const Name& algorithm) const {
  const Name lowered = algorithm.lowered();
  if (lowered == hmac_sha256()) return &sha256;
  if (lowered == hmac_sha384()) return &sha384;
  if (lowered == hmac_sha512()) return &sha512;
  return nullptr;
}

TsigCheck check_tsig(std::span<const std::uint8_t> message, const std::function<const TsigKey*(const Name&)>& keys, std::uint64_t now, const TsigMacs& macs) {
  TsigCheck out;
  const auto walked = records(message);
  if (!walked) {
    out.outcome = TsigCheck::Outcome::malformed;
    return out;
  }
  const auto tsigs = std::count_if(walked->begin(), walked->end(), [](const auto& r) { return r.second == rr_type_tsig; });
  if (tsigs == 0) return out;
  const std::size_t additional_start = walked->size() - get16(message, 10);
  // Exactly one, the last record of the additional section (RFC 8945 5.2).
  if (tsigs > 1 || walked->back().second != rr_type_tsig || walked->size() - 1 < additional_start) {
    out.outcome = TsigCheck::Outcome::malformed;
    return out;
  }
  out.length = walked->back().first;
  out.record = read_tsig(message, out.length);
  if (!out.record) {
    out.outcome = TsigCheck::Outcome::malformed;
    return out;
  }
  const TsigRecord& t = *out.record;
  // 5.2.1: an algorithm not taken is a key not known.
  const dannan::crypto::Mac* found = macs.find(t.algorithm);
  if (found == nullptr) {
    out.outcome = TsigCheck::Outcome::refused;
    out.error = tsig_error::badkey;
    return out;
  }
  const dannan::crypto::Mac& mac = *found;
  // 5.2.2.1: longer than the hash, or shorter than half of it: FORMERR.
  if (t.mac.size() > mac.size() || t.mac.size() < mac.size() / 2) {
    out.outcome = TsigCheck::Outcome::malformed;
    return out;
  }
  out.key = keys(t.key);
  if (out.key == nullptr || !(t.algorithm.lowered() == out.key->algorithm.lowered())) {
    out.outcome = TsigCheck::Outcome::refused;
    out.error = tsig_error::badkey;
    out.key = nullptr;
    return out;
  }
  // 4.3.2: the message without the TSIG, ARCOUNT less one, the original ID.
  std::vector<std::uint8_t> data(message.begin(), message.begin() + static_cast<std::ptrdiff_t>(out.length));
  const std::uint16_t count = static_cast<std::uint16_t>(get16(data, 10) - 1);
  data[10] = static_cast<std::uint8_t>(count >> 8);
  data[11] = static_cast<std::uint8_t>(count);
  data[0] = static_cast<std::uint8_t>(t.original_id >> 8);
  data[1] = static_cast<std::uint8_t>(t.original_id);
  variables(data, t.key, t.algorithm, t.time_signed, t.fudge, t.error, t.other);
  // Compared over the octets received: a truncated MAC is its prefix (5.2.2.1).
  const auto expected = mac.compute(out.key->secret, data);
  if (!dannan::identity::constant_time_equal(std::span(expected).first(t.mac.size()), t.mac)) {
    out.outcome = TsigCheck::Outcome::refused;
    out.error = tsig_error::badsig;
    return out;
  }
  // 5.2.3: within the fudge of the time signed.
  if (now + t.fudge < t.time_signed || t.time_signed + t.fudge < now) {
    out.outcome = TsigCheck::Outcome::refused;
    out.error = tsig_error::badtime;
    return out;
  }
  out.outcome = TsigCheck::Outcome::verified;
  return out;
}

std::vector<std::uint8_t> append_tsig(std::span<const std::uint8_t> message, const TsigKey& key, const dannan::crypto::Mac& mac, std::uint64_t time_signed,
                                      std::uint16_t fudge, std::span<const std::uint8_t> request_mac, std::uint16_t error,
                                      std::span<const std::uint8_t> other) {
  std::vector<std::uint8_t> data;
  if (!request_mac.empty()) {
    put16(data, static_cast<std::uint16_t>(request_mac.size()));
    data.insert(data.end(), request_mac.begin(), request_mac.end());
  }
  data.insert(data.end(), message.begin(), message.end());
  variables(data, key.name, key.algorithm, time_signed, fudge, error, other);
  return with_rr(message, tsig_rr(key.name, key.algorithm, time_signed, fudge, mac.compute(key.secret, data), get16(message, 0), error, other));
}

std::vector<std::uint8_t> append_tsig_continued(std::span<const std::uint8_t> message, const TsigKey& key, const dannan::crypto::Mac& mac,
                                                std::uint64_t time_signed, std::uint16_t fudge, std::span<const std::uint8_t> prior_mac) {
  std::vector<std::uint8_t> data;
  put16(data, static_cast<std::uint16_t>(prior_mac.size()));
  data.insert(data.end(), prior_mac.begin(), prior_mac.end());
  data.insert(data.end(), message.begin(), message.end());
  put48(data, time_signed);
  put16(data, fudge);
  return with_rr(message, tsig_rr(key.name, key.algorithm, time_signed, fudge, mac.compute(key.secret, data), get16(message, 0), 0, {}));
}

std::size_t tsig_octets(const TsigKey& key, const dannan::crypto::Mac& mac) {
  // Owner, type, class, TTL, RDLENGTH; then algorithm, time, fudge, MAC size, MAC, ID, error, other length.
  return key.name.lowered().wire().size() + 10 + key.algorithm.lowered().wire().size() + 6 + 2 + 2 + mac.size() + 2 + 2 + 2;
}

std::vector<std::uint8_t> append_error_tsig(std::span<const std::uint8_t> message, const TsigRecord& request, std::uint16_t error) {
  return with_rr(message, tsig_rr(request.key, request.algorithm, request.time_signed, request.fudge, {}, request.original_id, error, {}));
}

}  // namespace manannan::dns
