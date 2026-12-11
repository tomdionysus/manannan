//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/key_records.h"

#include <sodium.h>
#include <yaml-cpp/depthguard.h>
#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <limits>
#include <set>
#include <stdexcept>

namespace manannan::daemon {
namespace {

// A refusal inside a reader, caught by the reader itself: none leaves this file.
struct Refusal {
  std::string why;
};

[[noreturn]] void refuse(std::string why) { throw Refusal{std::move(why)}; }

constexpr std::size_t sealed_octets = 32 + crypto_box_SEALBYTES;
constexpr std::size_t request_id_octets = 8;
// A DNSKEY's RDATA: flags (2), protocol (1, always 3), algorithm (1), and a key of at least one octet.
constexpr std::size_t dnskey_least = 5;
// An RRSIG's RDATA: 18 fixed octets, a signer of at least one octet (the root), and a 64-octet signature.
constexpr std::size_t rrsig_least = 83;

bool lower_hex(std::string_view text) { return text.size() % 2 == 0 && text.find_first_not_of("0123456789abcdef") == std::string_view::npos; }

// Lowercase hex, already checked, to octets.
std::vector<std::uint8_t> octets_of(std::string_view hex) {
  const auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
  std::vector<std::uint8_t> out;
  out.reserve(hex.size() / 2);
  for (std::size_t i = 0; i < hex.size(); i += 2) out.push_back(static_cast<std::uint8_t>(digit(hex[i]) << 4 | digit(hex[i + 1])));
  return out;
}

YAML::Node parse(std::string_view text) {
  if (text.size() > record_limit) refuse("too large");
  YAML::Node node;
  try {
    node = YAML::Load(std::string(text));
  } catch (const YAML::DeepRecursion&) {
    refuse("nested too deeply");
  } catch (const YAML::Exception&) {
    refuse("not YAML");
  }
  if (!node.IsMap()) refuse("not a map");
  return node;
}

YAML::Node field(const YAML::Node& record, const std::string& name) {
  const YAML::Node found = record[name];
  if (!found) refuse("no " + name);
  return found;
}

std::uint64_t number(const YAML::Node& value, const std::string& name, std::uint64_t largest) {
  const auto read = value.IsScalar() ? read_u64(value.Scalar()) : std::nullopt;
  if (!read || *read > largest) refuse(name + " is not a number");
  return *read;
}

std::uint64_t u64(const YAML::Node& record, const std::string& name) { return number(field(record, name), name, std::numeric_limits<std::uint64_t>::max()); }

// A ceremony id or key generation: one more than it is always an integer too.
std::uint64_t id(const YAML::Node& record, const std::string& name) {
  const auto read = u64(record, name);
  if (read == std::numeric_limits<std::uint64_t>::max()) refuse(name + " is out of range");
  return read;
}

std::uint32_t u32(const YAML::Node& record, const std::string& name) {
  return static_cast<std::uint32_t>(number(field(record, name), name, std::numeric_limits<std::uint32_t>::max()));
}

// A point or a scalar: 32 octets in lowercase hex that the group accepts; none otherwise.
std::optional<frost::Element> point_of(const YAML::Node& value) {
  if (!value.IsScalar() || value.Scalar().size() != 64 || !lower_hex(value.Scalar())) return std::nullopt;
  try {
    return frost::read_element(octets_of(value.Scalar()));
  } catch (const std::invalid_argument&) {
    return std::nullopt;
  }
}

std::optional<frost::Scalar> scalar_of(const YAML::Node& value) {
  if (!value.IsScalar() || value.Scalar().size() != 64 || !lower_hex(value.Scalar())) return std::nullopt;
  try {
    return frost::read_scalar(octets_of(value.Scalar()));
  } catch (const std::invalid_argument&) {
    return std::nullopt;
  }
}

frost::Element point(const YAML::Node& record, const std::string& name) {
  const auto read = point_of(field(record, name));
  if (!read) refuse(name + " is not a point");
  return *read;
}

frost::Scalar scalar(const YAML::Node& record, const std::string& name) {
  const auto read = scalar_of(field(record, name));
  if (!read) refuse(name + " is not a scalar");
  return *read;
}

// Lowercase hex of exactly `octets`, as text, or none.
std::optional<std::string> hex_text(const YAML::Node& value, std::size_t octets) {
  if (!value.IsScalar() || value.Scalar().size() != 2 * octets || !lower_hex(value.Scalar())) return std::nullopt;
  return value.Scalar();
}

std::string request_id(const YAML::Node& record, const std::string& name) {
  const auto read = hex_text(field(record, name), request_id_octets);
  if (!read) refuse(name + " is not 8 octets in hex");
  return *read;
}

std::vector<std::uint8_t> sealed_share(const YAML::Node& value, const std::string& why) {
  const auto read = hex_text(value, sealed_octets);
  if (!read) refuse(why);
  return octets_of(*read);
}

void check_name(const std::string& name) {
  if (name.empty()) refuse("a name is empty");
  if (name.size() > name_limit) refuse("a name is longer than 255 octets");
}

// A list of names: a sequence of 1 (0 when `may_be_empty`) to 1024 scalars, each a name, none twice.
std::vector<std::string> names(const YAML::Node& record, const std::string& name, bool may_be_empty = false) {
  const YAML::Node list = field(record, name);
  if (!list.IsSequence()) refuse(name + " is not a list of names");
  if (list.size() == 0 && !may_be_empty) refuse(name + " is empty");
  if (list.size() > names_limit) refuse(name + " has more than 1024 names");
  std::vector<std::string> out;
  std::set<std::string> seen;
  for (const auto& entry : list) {
    if (!entry.IsScalar()) refuse(name + " is not a list of names");
    check_name(entry.Scalar());
    if (!seen.insert(entry.Scalar()).second) refuse(name + " names " + entry.Scalar() + " twice");
    out.push_back(entry.Scalar());
  }
  return out;
}

// A list of DNSKEY RDATA: 1 or more, each in lowercase hex, of a DNSKEY's least length or more, of protocol 3.
std::vector<std::vector<std::uint8_t>> dnskeys(const YAML::Node& record) {
  const YAML::Node list = field(record, "dnskeys");
  if (!list.IsSequence()) refuse("dnskeys is not a list of DNSKEYs");
  if (list.size() == 0) refuse("dnskeys is empty");
  std::vector<std::vector<std::uint8_t>> out;
  std::size_t place = 0;
  for (const auto& entry : list) {
    ++place;
    const bool readable = entry.IsScalar() && lower_hex(entry.Scalar()) && entry.Scalar().size() >= 2 * dnskey_least;
    if (!readable) refuse("dnskey " + std::to_string(place) + " is not a DNSKEY");
    auto octets = octets_of(entry.Scalar());
    if (octets[2] != 3) refuse("dnskey " + std::to_string(place) + " is not a DNSKEY");
    out.push_back(std::move(octets));
  }
  return out;
}

bool among(const std::vector<std::string>& list, const std::string& name) { return std::find(list.begin(), list.end(), name) != list.end(); }

Share share_from(const YAML::Node& record) {
  if (!record.IsMap()) refuse("not a map");
  Share share;
  share.generation = id(record, "generation");
  if (share.generation == 0) refuse("generation is 0");
  share.public_share = point(record, "public");
  share.sealed = sealed_share(field(record, "sealed"), "sealed is not a sealed share");
  return share;
}

// Runs `body`, a reader's body: its value, or why it cannot be used.
template <typename T, typename Body>
Read<T> reading(Body body) {
  try {
    return {body(), {}};
  } catch (const Refusal& refusal) {
    return {std::nullopt, refusal.why};
  } catch (const YAML::Exception&) {
    return {std::nullopt, "not YAML"};
  }
}

}  // namespace

std::optional<std::uint64_t> read_u64(std::string_view text) {
  if (text.empty() || text.size() > 20 || text.find_first_not_of("0123456789") != std::string_view::npos) return std::nullopt;
  if (text.size() > 1 && text.front() == '0') return std::nullopt;
  std::uint64_t value = 0;
  for (const char c : text) {
    const auto digit = static_cast<std::uint64_t>(c - '0');
    if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 10) return std::nullopt;
    value = value * 10 + digit;
  }
  return value;
}

Read<Ceremony> read_ceremony(std::string_view text) {
  return reading<Ceremony>([&] {
    const YAML::Node n = parse(text);
    Ceremony c;
    c.id = id(n, "id");
    if (c.id == 0) refuse("id is 0");
    c.epoch = u64(n, "epoch");
    c.t = u32(n, "t");
    if (c.t == 0) refuse("t is 0");
    c.members = names(n, "members");
    c.dealers = names(n, "dealers");
    c.from_generation = u64(n, "from");
    if (c.t > c.members.size()) refuse("t is " + std::to_string(c.t) + ", above the " + std::to_string(c.members.size()) + " members");
    for (const auto& d : c.dealers)
      if (!among(c.members, d)) refuse("dealer " + d + " is no member");
    if (c.from_generation == 0 && c.dealers.size() != c.members.size()) refuse("a new key is dealt by every member");
    if (c.from_generation >= c.id) refuse("from is " + std::to_string(c.from_generation) + ", not below the id " + std::to_string(c.id));
    return c;
  });
}

Read<ThresholdKey> read_key(std::string_view text) {
  return reading<ThresholdKey>([&] {
    const YAML::Node n = parse(text);
    ThresholdKey k;
    k.generation = id(n, "generation");
    if (k.generation == 0) refuse("generation is 0");
    k.group_key = point(n, "group_key");
    k.t = u32(n, "t");
    if (k.t == 0) refuse("t is 0");
    k.holders = names(n, "holders");
    if (k.t > k.holders.size()) refuse("t is " + std::to_string(k.t) + ", above the " + std::to_string(k.holders.size()) + " holders");
    const YAML::Node shares = field(n, "public");
    if (!shares.IsMap()) refuse("public is not a map of names");
    for (const auto& entry : shares) {
      if (!entry.first.IsScalar()) refuse("public is not a map of names");
      const std::string holder = entry.first.Scalar();
      check_name(holder);
      if (!among(k.holders, holder)) refuse("public names " + holder + ", who is no holder");
      const auto share = point_of(entry.second);
      if (!share) refuse("the public share of " + holder + " is not a point");
      k.public_shares[holder] = *share;
    }
    for (const auto& holder : k.holders)
      if (!k.public_shares.count(holder)) refuse("public has no share of " + holder);
    return k;
  });
}

Read<DealingRecord> read_dealing(std::string_view text, std::optional<std::uint32_t> t) {
  return reading<DealingRecord>([&] {
    const YAML::Node n = parse(text);
    DealingRecord d;
    d.dealer = u32(n, "dealer");
    if (d.dealer == 0) refuse("dealer is 0");
    const YAML::Node commitments = field(n, "commitments");
    if (!commitments.IsSequence()) refuse("commitments is not a list of points");
    if (t && commitments.size() != *t) refuse(std::to_string(commitments.size()) + " commitments, not " + std::to_string(*t));
    if (commitments.size() == 0) refuse("commitments is empty");
    if (commitments.size() > names_limit) refuse("commitments has more than 1024 entries");
    for (const auto& entry : commitments) {
      const auto c = point_of(entry);
      if (!c) refuse("commitment " + std::to_string(d.commitments.size() + 1) + " is not a point");
      d.commitments.push_back(*c);
    }
    d.r = point(n, "r");
    d.z = scalar(n, "z");
    const YAML::Node shares = field(n, "shares");
    if (!shares.IsMap()) refuse("shares is not a map of names");
    if (shares.size() > names_limit) refuse("shares has more than 1024 names");
    for (const auto& entry : shares) {
      if (!entry.first.IsScalar()) refuse("shares is not a map of names");
      const std::string member = entry.first.Scalar();
      check_name(member);
      d.shares[member] = sealed_share(entry.second, "the share sealed to " + member + " is not a sealed share");
    }
    return d;
  });
}

Read<HeldShares> read_held(std::string_view text) {
  return reading<HeldShares>([&] {
    const YAML::Node n = parse(text);
    HeldShares held{share_from(n), std::nullopt, {}};
    if (const YAML::Node previous = n["previous"]) {
      try {
        held.previous = share_from(previous);
        if (held.previous->generation >= held.generation) {
          held.previous.reset();
          held.previous_why = "previous is not of an earlier generation";
        }
      } catch (const Refusal& refusal) {
        held.previous_why = refusal.why;
      }
    }
    return held;
  });
}

Read<Request> read_request(std::string_view text) {
  return reading<Request>([&] {
    const YAML::Node n = parse(text);
    Request r;
    r.id = request_id(n, "id");
    r.epoch = u64(n, "epoch");
    r.generation = u64(n, "generation");
    r.dnskeys = dnskeys(n);
    r.inception = u32(n, "inception");
    r.expiration = u32(n, "expiration");
    if (r.expiration <= r.inception) refuse("expiration is not after inception");
    r.ttl = u32(n, "ttl");
    // An older writer wrote neither.
    if (n["set"]) r.set = names(n, "set", true);
    if (n["asked"]) r.asked = u32(n, "asked");
    return r;
  });
}

Read<CommitRecord> read_commit(std::string_view text) {
  return reading<CommitRecord>([&] {
    const YAML::Node n = parse(text);
    CommitRecord c;
    c.request = request_id(n, "request");
    c.hiding = point(n, "hiding");
    c.binding = point(n, "binding");
    return c;
  });
}

Read<PartRecord> read_part(std::string_view text) {
  return reading<PartRecord>([&] {
    const YAML::Node n = parse(text);
    PartRecord p;
    p.request = request_id(n, "request");
    p.share = scalar(n, "share");
    return p;
  });
}

Read<SignedKeySet> read_signed(std::string_view text) {
  return reading<SignedKeySet>([&] {
    const YAML::Node n = parse(text);
    SignedKeySet s;
    s.dnskeys = dnskeys(n);
    const YAML::Node rrsig = field(n, "rrsig");
    if (!rrsig.IsScalar() || !lower_hex(rrsig.Scalar()) || rrsig.Scalar().size() < 2 * rrsig_least) refuse("rrsig is not an RRSIG");
    s.rrsig = octets_of(rrsig.Scalar());
    s.expiration = u32(n, "expiration");
    return s;
  });
}

Read<std::array<std::uint8_t, 32>> read_box(std::string_view text) {
  if (text.size() != 64 || !lower_hex(text)) return {std::nullopt, "not 32 octets in hex"};
  std::array<std::uint8_t, 32> key{};
  const auto octets = octets_of(text);
  std::copy(octets.begin(), octets.end(), key.begin());
  return {key, {}};
}

Read<std::uint64_t> read_id(std::string_view text) {
  return reading<std::uint64_t>([&] {
    const auto read = read_u64(text);
    if (!read) refuse("not a number");
    if (*read == std::numeric_limits<std::uint64_t>::max()) refuse("out of range");
    return *read;
  });
}

Read<std::vector<std::string>> read_gone(std::string_view text) {
  return reading<std::vector<std::string>>([&] { return names(parse(text), "gone"); });
}

Read<std::uint64_t> read_retired(std::string_view text) {
  return reading<std::uint64_t>([&] { return u64(parse(text), "epoch"); });
}

}  // namespace manannan::daemon
