//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/threshold.h"

#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <set>
#include <stdexcept>
#include <string_view>
#include <tuple>
#include <utility>

#include "dagda/lease/fence.h"
#include "dannan/identity/node_id.h"
#include "dannan/net/codec.h"
#include "manannan/daemon/zones.h"

namespace manannan::daemon {
namespace {

constexpr std::size_t page_operations = 256;
constexpr std::chrono::milliseconds converge_deadline{5000};

dagda::store::Bytes bytes(const std::string& text) { return dagda::store::Bytes(text.begin(), text.end()); }
std::string text(const dagda::store::Bytes& b) { return std::string(b.begin(), b.end()); }

std::string to_hex(std::span<const std::uint8_t> octets) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string out;
  for (const auto o : octets) out += std::string{digits[o >> 4], digits[o & 0x0f]};
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

std::vector<std::uint8_t> from_hex(const std::string& hex) {
  const auto digit = [](char c) -> int { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
  if (hex.size() % 2 != 0) throw std::invalid_argument("not hex");
  std::vector<std::uint8_t> out;
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    const int high = digit(hex[i]);
    const int low = digit(hex[i + 1]);
    if (high < 0 || low < 0) throw std::invalid_argument("not hex");
    out.push_back(static_cast<std::uint8_t>(high << 4 | low));
  }
  return out;
}

std::string emit(const YAML::Node& node) {
  YAML::Emitter out;
  out << YAML::Flow << node;
  return out.c_str();
}

YAML::Node load(const std::string& value) {
  const YAML::Node node = YAML::Load(value);
  if (!node.IsMap()) throw std::invalid_argument("not a map");
  return node;
}

// What `read` makes of a register any writer can put; none when it does not decode.
template <typename Read>
auto readable(Read read) -> std::optional<decltype(read())> {
  try {
    return read();
  } catch (const YAML::Exception&) {
    return std::nullopt;
  } catch (const std::invalid_argument&) {
    return std::nullopt;
  }
}

// A field of the register `value` names, read as text; none when it cannot be.
std::optional<std::string> text_field(const std::string* value, const char* field) {
  if (value == nullptr) return std::nullopt;
  return readable([&] { return load(*value)[field].as<std::string>(); });
}

// How many RRsets one request signs: the DNSKEY, CDS and CDNSKEY sets.
constexpr std::size_t signed_sets_per_request = 3;

// The hex list `field` of a round's register, one for each RRset signed, when it answers `request`; none when
// it is another's, cannot be read, or holds another number.
std::optional<std::vector<std::vector<std::uint8_t>>> answer_for(const std::string* value, const std::string& request, const char* field) {
  if (value == nullptr) return std::nullopt;
  return readable([&] {
    const YAML::Node n = load(*value);
    if (n["request"].as<std::string>() != request) throw std::invalid_argument("another request's");
    std::vector<std::vector<std::uint8_t>> each;
    for (const auto& one : n[field]) each.push_back(from_hex(one.as<std::string>()));
    if (each.size() != signed_sets_per_request) throw std::invalid_argument("not one for each set");
    return each;
  });
}
std::optional<std::vector<std::vector<std::uint8_t>>> commitment_for(const std::string* value, const std::string& request) {
  return answer_for(value, request, "commitments");
}
std::optional<std::vector<std::vector<std::uint8_t>>> part_for(const std::string* value, const std::string& request) {
  return answer_for(value, request, "parts");
}

using Secret = ThresholdScheme::Secret;
using Octets = ThresholdScheme::Octets;

// The contexts sealings are bound to: where each is kept.
std::string deal_context(const std::string& ceremony, const std::string& member) { return "deal/" + ceremony + "/" + member; }
std::string held_context(const std::string& node) { return "held/" + node; }

struct Ceremony {
  std::uint64_t id = 0;
  std::uint64_t epoch = 0;
  std::uint32_t t = 0;
  std::vector<std::string> members;
  std::vector<std::string> dealers;
  std::uint64_t from_generation = 0;  // a re-sharing's old key; 0 for a generation
};

std::string encode(const Ceremony& c) {
  YAML::Node n;
  n["id"] = c.id;
  n["epoch"] = c.epoch;
  n["t"] = c.t;
  n["members"] = c.members;
  n["dealers"] = c.dealers;
  n["from"] = c.from_generation;
  return emit(n);
}

// A ceremony; none when it does not decode, or is none the coordinator writes: its threshold from 1 to its
// members, each named once, a generation's dealers its members and a re-sharing's some of them.
std::optional<Ceremony> decode_ceremony(const std::string& value) {
  const auto c = readable([&] {
    const YAML::Node n = load(value);
    return Ceremony{n["id"].as<std::uint64_t>(),
                    n["epoch"].as<std::uint64_t>(),
                    n["t"].as<std::uint32_t>(),
                    n["members"].as<std::vector<std::string>>(),
                    n["dealers"].as<std::vector<std::string>>(),
                    n["from"].as<std::uint64_t>()};
  });
  if (!c) return std::nullopt;
  const std::set<std::string> members(c->members.begin(), c->members.end());
  const std::set<std::string> dealers(c->dealers.begin(), c->dealers.end());
  if (c->t == 0 || c->t > c->members.size() || members.size() != c->members.size() || dealers.size() != c->dealers.size() || dealers.empty())
    return std::nullopt;
  if (c->from_generation == 0 ? c->dealers != c->members : !std::includes(members.begin(), members.end(), dealers.begin(), dealers.end())) return std::nullopt;
  return c;
}

std::string encode(const ThresholdKey& k) {
  YAML::Node n;
  n["generation"] = k.generation;
  n["group_key"] = to_hex(k.group_key);
  n["t"] = k.t;
  n["holders"] = k.holders;
  for (const auto& [node, share] : k.public_shares) n["public"][node] = to_hex(share);
  return emit(n);
}

struct Request {
  std::string id;
  std::uint64_t epoch = 0;
  std::uint64_t generation = 0;
  std::vector<std::vector<std::uint8_t>> dnskeys;
  std::uint32_t inception = 0;
  std::uint32_t expiration = 0;
  std::uint32_t ttl = 0;
  std::vector<std::string> set;  // the signers chosen, once chosen
  std::uint32_t asked = 0;       // unix seconds
};

// How long the chosen signers have to answer before a request is asked again.
constexpr std::uint32_t answer_within = 600;

// Whether a chosen set can sign under a key of `t` held by `holders`: exactly t distinct holders.
bool sound_set(const std::vector<std::string>& set, std::uint32_t t, const std::vector<std::string>& holders) {
  const std::set<std::string> distinct(set.begin(), set.end());
  return set.size() == t && distinct.size() == set.size() &&
         std::all_of(set.begin(), set.end(), [&](const std::string& s) { return std::find(holders.begin(), holders.end(), s) != holders.end(); });
}

std::string encode(const Request& r) {
  YAML::Node n;
  n["id"] = r.id;
  n["epoch"] = r.epoch;
  n["generation"] = r.generation;
  for (const auto& k : r.dnskeys) n["dnskeys"].push_back(to_hex(k));
  n["inception"] = r.inception;
  n["expiration"] = r.expiration;
  n["ttl"] = r.ttl;
  n["set"] = r.set;
  n["asked"] = r.asked;
  return emit(n);
}

Request decode_request_fields(const std::string& value) {
  const YAML::Node n = load(value);
  Request r;
  r.id = n["id"].as<std::string>();
  r.epoch = n["epoch"].as<std::uint64_t>();
  r.generation = n["generation"].as<std::uint64_t>();
  for (const auto& k : n["dnskeys"]) r.dnskeys.push_back(from_hex(k.as<std::string>()));
  r.inception = n["inception"].as<std::uint32_t>();
  r.expiration = n["expiration"].as<std::uint32_t>();
  r.ttl = n["ttl"].as<std::uint32_t>();
  r.set = n["set"].as<std::vector<std::string>>(std::vector<std::string>{});
  r.asked = n["asked"].as<std::uint32_t>(0);
  return r;
}

// A signing request; none when it does not decode.
std::optional<Request> decode_request(const std::string& value) {
  return readable([&] { return decode_request_fields(value); });
}

// The scheme's identifier of `node` among `nodes`: its place, from 1.
std::optional<std::uint32_t> member_id(const std::vector<std::string>& nodes, const std::string& node) {
  const auto at = std::find(nodes.begin(), nodes.end(), node);
  if (at == nodes.end()) return std::nullopt;
  return static_cast<std::uint32_t>(at - nodes.begin() + 1);
}

std::string ceremony_context(std::uint64_t id) { return "manannan ceremony " + std::to_string(id); }

// The RRSIG over a zone's RRset of `type` (DNSKEY, CDS or CDNSKEY), without its signature, and what it signs.
dns::Rrsig rrsig_fields(const dns::Name& origin, const Request& request, const ThresholdKey& key, std::uint16_t type) {
  return dns::Rrsig{type, key.algorithm, dns::rrsig_labels(origin), request.ttl, request.expiration, request.inception, dns::key_tag(key.dnskey()), origin, {}};
}

// The types one request signs, in the order of its commitments and parts.
constexpr std::array<std::uint16_t, signed_sets_per_request> signed_types{dns::rr_type::dnskey, dns::rr_type::cds, dns::rr_type::cdnskey};

// What a request signs: for each of signed_types, the data its RRSIG covers.
std::vector<std::vector<std::uint8_t>> to_sign(const dns::Name& origin, const Request& request, const ThresholdKey& key, const dannan::crypto::Hash& sha256) {
  const auto records = key_set_records(origin, request.dnskeys, sha256);
  const std::array<const std::vector<std::vector<std::uint8_t>>*, signed_sets_per_request> sets{&records.dnskey, &records.cds, &records.cdnskey};
  std::vector<std::vector<std::uint8_t>> messages;
  for (std::size_t i = 0; i < signed_sets_per_request; ++i)
    messages.push_back(dns::signed_data(rrsig_fields(origin, request, key, signed_types[i]), origin, dns::rr_class::in, *sets[i]));
  return messages;
}

std::string random_id(dannan::crypto::Entropy& entropy) {
  std::array<std::uint8_t, 8> octets{};
  entropy.fill(octets);
  return to_hex(octets);
}

}  // namespace

std::vector<std::uint8_t> ThresholdKey::dnskey() const { return dns::dnskey_rdata(dns::dnskey_zone_key | dns::dnskey_sep, algorithm, group_key); }

std::uint32_t threshold_for(std::size_t nodes) { return nodes < 3 ? (nodes == 0 ? 0 : 1) : static_cast<std::uint32_t>(nodes / 2 + 1); }

Threshold::Wanted wanted_from(const RosterView& view) {
  Threshold::Wanted wanted;
  const std::set<std::string> sealers(view.sealers.begin(), view.sealers.end());
  const std::set<std::string> active(view.active.begin(), view.active.end());
  const std::set<std::string> serving(view.serving.begin(), view.serving.end());
  // Who may hold: on the roster, with a sealing key, neither refusing to sign nor retired; in node-id order.
  std::set<std::string> eligible;
  for (const auto& m : view.members)
    if (sealers.count(m) && !view.refusing.count(m) && !view.retired.count(m)) eligible.insert(m);
  // Every serving one, then the others in order until there are holders_wanted.
  std::set<std::string> holders;
  for (const auto& m : eligible)
    if (serving.count(m)) holders.insert(m);
  for (auto m = eligible.begin(); m != eligible.end() && holders.size() < holders_wanted; ++m) holders.insert(*m);
  wanted.holders.assign(holders.begin(), holders.end());
  wanted.agreed_members = view.members.size();
  for (const auto& h : holders) {
    if (active.count(h)) continue;
    wanted.absent.insert(h);
    const auto gone_for = view.absent_for.find(h);
    if (gone_for != view.absent_for.end() && gone_for->second > view.retire_after) wanted.gone.insert(h);
  }
  return wanted;
}

Said said_of(const std::map<std::string, std::map<std::string, std::string>>& adverts) {
  Said said;
  const auto take = [&](const std::string& node, const std::map<std::string, std::string>& of, const char* key, std::set<std::string>& into) {
    const auto found = of.find(key);
    if (found == of.end()) return;
    if (found->second == "1") {
      into.insert(node);
      return;
    }
    said.lines.push_back("node " + node + "'s advert " + key + " holds " + std::to_string(found->second.size()) + " octets, not \"1\": counted as absent");
  };
  for (const auto& [node, of] : adverts) {
    take(node, of, serves_advert, said.serving);
    take(node, of, refuses_signing_advert, said.refusing);
  }
  return said;
}

bool KeySetFollowUp::after(const KeySets& now) {
  const bool changed = _last != now;
  if (changed && _run >= most_follow_ups && !_warned) {
    _warned = true;
    std::set<std::string> zones;
    for (const auto& [zone, set] : now)
      if (const auto was = _last.find(zone); was == _last.end() || was->second != set) zones.insert(zone);
    for (const auto& [zone, set] : _last)
      if (!now.count(zone)) zones.insert(zone);
    _unsettled.assign(zones.begin(), zones.end());
  }
  _last = now;
  if (!changed) {
    _run = 0;
    _warned = false;
    return false;
  }
  if (_run >= most_follow_ups) return false;
  ++_run;
  return true;
}

std::vector<std::string> KeySetFollowUp::unsettled() { return std::exchange(_unsettled, {}); }

Threshold::Threshold(Store& store, std::string node, const Sealer& sealer, const ThresholdScheme& scheme, dannan::crypto::Entropy& entropy,
                     const dannan::crypto::Hash& sha256, AgreedRegisters* agreed, std::chrono::milliseconds deadline)
    : _store(store), _node(std::move(node)), _sealer(sealer), _scheme(scheme), _entropy(entropy), _sha256(sha256), _agreed(agreed), _deadline(deadline) {}

std::optional<ThresholdKey> Threshold::decode_key(const std::string& value) const {
  const auto k = readable([&] {
    const YAML::Node n = load(value);
    ThresholdKey read;
    read.generation = n["generation"].as<std::uint64_t>();
    read.group_key = from_hex(n["group_key"].as<std::string>());
    read.t = n["t"].as<std::uint32_t>();
    read.holders = n["holders"].as<std::vector<std::string>>();
    for (const auto& entry : n["public"]) read.public_shares[entry.first.as<std::string>()] = from_hex(entry.second.as<std::string>());
    read.algorithm = _scheme.dnskey_algorithm();
    return read;
  });
  if (!k) return std::nullopt;
  // A threshold from 1 to its holders, each named once and each with its public share.
  const std::set<std::string> holders(k->holders.begin(), k->holders.end());
  if (k->t == 0 || k->t > k->holders.size() || holders.size() != k->holders.size()) return std::nullopt;
  for (const auto& h : k->holders)
    if (!k->public_shares.count(h)) return std::nullopt;
  return k;
}

void Threshold::open() {
  const auto opened = _store.open(spaces::keys, _deadline);
  if (!opened.opened) throw std::runtime_error(std::string("cannot open ") + space + ": " + opened.why);
  _space = opened.space;
  (void)_store.read_head(_space, dagda::HeadRead::local, _deadline);
}

void Threshold::publish_sealing_key() {
  const auto all = read_all();
  const std::string mine = to_hex(_sealer.public_key());
  const auto held = all.find("kem/" + _node);
  if (held == all.end() || held->second.value != mine) write({dagda::heads::RegisterOp::put("kem/" + _node, bytes(mine))}, "this node's sealing key");
}

std::map<std::string, Threshold::Stored> Threshold::read_all() {
  (void)_store.read_head(_space, dagda::HeadRead::converged, std::min(_deadline, converge_deadline));
  std::map<std::string, Stored> found;
  dannan::sched::Cursor<std::string> from;
  while (true) {
    const auto listed = _store.list(_space, "", from, page_operations, _deadline);
    if (!listed.finished) throw std::runtime_error("cannot read the keys: " + listed.why);
    for (const auto& [key, held] : listed.page.items) found[key] = Stored{text(held.value), held.version()};
    if (listed.page.complete()) return found;
    from = listed.page.next;
  }
}

void Threshold::write(std::vector<dagda::heads::RegisterOp> ops, const std::string& what) {
  const auto written = _store.commit(_space, std::move(ops), _deadline);
  if (!written.mutation.finished) throw OutcomeUnknown("cannot write " + what + ": " + written.mutation.why);
}

namespace {

// The shares a node's register holds: the one it took last and, until the ceremony that gave it closes, the one before.
std::vector<YAML::Node> shares_in(const YAML::Node& held) {
  std::vector<YAML::Node> shares{held};
  if (held["previous"]) shares.push_back(held["previous"]);
  return shares;
}

// The share of `generation` among them.
std::optional<YAML::Node> share_of(const std::string& held, std::uint64_t generation) {
  const auto n = readable([&] { return load(held); });
  if (!n) return std::nullopt;
  for (const auto& share : shares_in(*n))
    if (share["generation"].as<std::uint64_t>(0) == generation) return share;
  return std::nullopt;
}

// The generation a node's share register says it took last; none when it cannot be read.
std::optional<std::uint64_t> held_generation(const std::string* held) {
  if (held == nullptr) return std::nullopt;
  return readable([&] { return load(*held)["generation"].as<std::uint64_t>(); });
}

// One share as it is written, without what is kept beside it.
YAML::Node alone(const YAML::Node& share) {
  YAML::Node n;
  for (const char* field : {"generation", "public", "sealed"})
    if (share[field]) n[field] = share[field].as<std::string>();
  return n;
}

// An id for a ceremony that none before it had, closed or abandoned, as far as the registers tell: the key's
// generation, the shares held and the dealings left are all below it.
template <typename Stored>
std::uint64_t next_ceremony(const std::map<std::string, Stored>& all, std::uint64_t generation) {
  std::uint64_t last = generation;
  for (const auto& [register_key, stored] : all) {
    if (register_key.starts_with("held/")) {
      last = std::max(last, held_generation(&stored.value).value_or(0));
    } else if (register_key.starts_with("deal/")) {
      std::uint64_t id = 0;
      std::from_chars(register_key.data() + 5, register_key.data() + register_key.size(), id);
      last = std::max(last, id);
    }
  }
  return last + 1;
}

// What ends a ceremony: its register and every dealing made in it.
template <typename Stored>
std::vector<dagda::heads::RegisterOp> ending(const std::map<std::string, Stored>& all, std::uint64_t id) {
  std::vector<dagda::heads::RegisterOp> ops{dagda::heads::RegisterOp::remove("ceremony")};
  const std::string dealings = "deal/" + std::to_string(id) + "/";
  for (const auto& [register_key, stored] : all)
    if (register_key.starts_with(dealings)) ops.push_back(dagda::heads::RegisterOp::remove(register_key));
  return ops;
}

}  // namespace

std::optional<Secret> Threshold::my_share(const std::map<std::string, Stored>& all, std::uint64_t generation) {
  const auto held = all.find("held/" + _node);
  if (held == all.end()) return std::nullopt;
  try {
    const auto n = share_of(held->second.value, generation);
    if (!n) return std::nullopt;
    auto share = _sealer.open(from_hex((*n)["sealed"].as<std::string>()), held_context(_node));
    // Opened, but to something that is not a share: none.
    if (!share || !_scheme.public_share(*share)) return std::nullopt;
    return share;
  } catch (const std::exception&) {
    return std::nullopt;
  }
}

void Threshold::count_forms(const Sealing& sealing, OlderForms& counts) {
  const auto all = read_all();
  const auto held = all.find("held/" + _node);
  if (held == all.end()) return;
  try {
    for (const auto& kept : shares_in(load(held->second.value))) counts.add(sealing.form(from_hex(kept["sealed"].as<std::string>()), held_context(_node)));
  } catch (const std::exception&) {
    // What cannot be read is in no form: left uncounted.
  }
}

bool Threshold::reseal_held(const std::map<std::string, Stored>& all) {
  const auto held = all.find("held/" + _node);
  if (held == all.end()) return false;
  try {
    const YAML::Node n = load(held->second.value);
    bool changed = false;
    for (YAML::Node kept : shares_in(n)) {  // a node refers to what it was read from: `n` changes with it
      const auto sealed = from_hex(kept["sealed"].as<std::string>());
      if (_sealer.fresh(sealed, held_context(_node))) continue;
      const auto share = _sealer.open(sealed, held_context(_node));
      if (!share || !_scheme.public_share(*share)) continue;
      const auto again = _sealer.seal(_sealer.public_key(), share->reveal(), held_context(_node));
      if (!again) continue;  // LCOV_EXCL_LINE: this node's own key is one
      kept["sealed"] = to_hex(*again);
      changed = true;
    }
    if (!changed) return false;
    write({dagda::heads::RegisterOp::put("held/" + _node, bytes(emit(n)))}, "this node's share");
    return true;
  } catch (const YAML::Exception&) {
    return false;
  } catch (const std::invalid_argument&) {
    return false;
  }
}

std::optional<ThresholdKey> Threshold::key() {
  const auto all = read_all();
  const auto found = all.find("ksk");
  if (found == all.end()) return std::nullopt;
  return decode_key(found->second.value);
}

std::optional<SignedKeySet> Threshold::signed_set(const std::string& zone) {
  const auto all = read_all();
  const auto found = all.find("rrsig/" + zone);
  if (found == all.end()) return std::nullopt;
  return decode_key_set(found->second.value);
}

Threshold::~Threshold() { unwatch(); }

void Threshold::watch(boost::asio::any_io_executor executor, std::function<void()> moved) {
  unwatch();
  const auto watching = _store.watch(_space, std::move(executor), [moved = std::move(moved)](dagda::heads::HeadMoved) { moved(); });
  if (!watching.watching) throw std::runtime_error("cannot follow the keys: " + watching.why);
  _watch = watching.token;
}

void Threshold::unwatch() {
  if (_watch) _store.unwatch(_space, *_watch);
  _watch.reset();
}

std::vector<std::string> Threshold::sealers() {
  std::vector<std::string> nodes;
  for (const auto& [key, stored] : read_all())
    if (key.starts_with("kem/")) nodes.push_back(key.substr(4));
  return nodes;
}

std::map<std::string, Sealer::Octets> Threshold::sealing_keys() {
  std::map<std::string, Sealer::Octets> keys;
  for (const auto& [key, stored] : read_all()) {
    if (!key.starts_with("kem/")) continue;
    // Each node writes its own as open() does, in hex; whether it is a key is the sealer's to say.
    if (stored.value.empty() || stored.value.find_first_not_of("0123456789abcdef") != std::string::npos || stored.value.size() % 2 != 0) continue;
    keys[key.substr(4)] = from_hex(stored.value);
  }
  return keys;
}

std::map<std::string, SignedKeySet> Threshold::signed_sets() {
  std::map<std::string, SignedKeySet> sets;
  for (const auto& [key, stored] : read_all()) {
    if (!key.starts_with("rrsig/")) continue;
    // One that cannot be read is no signature.
    if (auto s = decode_key_set(stored.value)) sets[key.substr(6)] = std::move(*s);
  }
  return sets;
}

bool Threshold::holds_share() {
  const auto all = read_all();
  const auto found = all.find("ksk");
  if (found == all.end()) return false;
  const auto key = decode_key(found->second.value);
  return key && my_share(all, key->generation).has_value();
}

namespace {

// How long a step or a reader waits for the agreement on the retirements.
constexpr std::chrono::seconds agreed_wait{5};

std::string encode_retirements(const Threshold::Retirements& retirements) {
  YAML::Node n;
  n["epoch"] = retirements.epoch;
  n["nodes"] = retirements.nodes;
  return emit(n);
}

// One that cannot be read holds no epoch and retires nobody.
Threshold::Retirements decode_retirements(const std::optional<std::string>& value) {
  if (!value) return {};
  try {
    const auto n = load(*value);
    return {n["epoch"].as<std::uint64_t>(), n["nodes"].as<std::map<std::string, std::uint64_t>>()};
  } catch (const std::exception&) {
    return {};
  }
}

// The operator's asks to retire a holder, and each node's answer to one.
constexpr std::string_view ask_prefix = "retire-asked/";
constexpr std::string_view answer_prefix = "retire-answer/";

struct Asked {
  std::string id;
  std::uint32_t expires = 0;
  std::uint64_t generation = 0;      // the key's generation when asked
  std::vector<std::string> holders;  // its holders then: the set the answers count against
};
// An ask as stored; none when it cannot be read.
std::optional<Asked> decode_ask(const std::string& value) {
  try {
    const auto n = load(value);
    Asked asked{n["id"].as<std::string>(), n["expires"].as<std::uint32_t>(), n["generation"].as<std::uint64_t>(), n["holders"].as<std::vector<std::string>>()};
    if (asked.id.empty() || asked.id.find('/') != std::string::npos) return std::nullopt;
    return asked;
  } catch (const std::exception&) {
    return std::nullopt;
  }
}

std::string answer_key(const std::string& id, const std::string& node) { return std::string(answer_prefix) + id + "/" + node; }

}  // namespace

Threshold::RetireAsk Threshold::ask_state(const std::map<std::string, Stored>& all, const std::string& node, const std::string& id, std::uint32_t expires,
                                          const std::vector<std::string>& holders) const {
  RetireAsk state{node, id, expires, {}, {}, holders.size() / 2 + 1};
  for (const auto& holder : holders) {
    if (holder == node) continue;
    // Counted only when written by the node it names: an answer is that node's own.
    const auto found = all.find(answer_key(id, holder));
    const bool yes = found != all.end() && found->second.value == "yes" && dannan::identity::to_string(found->second.version.node) == holder;
    (yes ? state.answered : state.waiting).push_back(holder);
  }
  return state;
}

Threshold::RetireAsk Threshold::ask_retire(const std::string& node, std::uint32_t expires) {
  const auto all = read_all();
  const auto stored_key = all.find("ksk");
  const auto key = stored_key == all.end() ? std::nullopt : decode_key(stored_key->second.value);
  if (!key) throw RetireRefused("no_key", "there is no key-signing key, so no holder to retire");
  if (node == _node) throw RetireRefused("this_node", "a node is never asked to retire itself: ask on another node");
  if (!member_id(key->holders, node)) throw RetireRefused("not_a_holder", node + " holds no share of the key");
  if (const auto standing = all.find(std::string(ask_prefix) + node); standing != all.end() && decode_ask(standing->second.value))
    throw RetireRefused("asked", "an ask to retire " + node + " stands already");
  // 128 bits: an ask's answers are never taken for another's.
  std::array<std::uint8_t, 16> octets{};
  _entropy.fill(octets);
  const std::string id = to_hex(octets);
  YAML::Node n;
  n["id"] = id;
  n["expires"] = expires;
  n["generation"] = key->generation;
  for (const auto& holder : key->holders) n["holders"].push_back(holder);
  write({dagda::heads::RegisterOp::put(std::string(ask_prefix) + node, bytes(emit(n)))}, "the ask to retire " + node);
  return ask_state(all, node, id, expires, key->holders);
}

std::vector<Threshold::RetireAsk> Threshold::retire_asks() {
  const auto all = read_all();
  const auto stored_key = all.find("ksk");
  const auto key = stored_key == all.end() ? std::nullopt : decode_key(stored_key->second.value);
  std::vector<RetireAsk> asks;
  for (const auto& [register_key, stored] : all) {
    if (!register_key.starts_with(ask_prefix)) continue;
    if (const auto asked = decode_ask(stored.value))
      asks.push_back(ask_state(all, register_key.substr(ask_prefix.size()), asked->id, asked->expires, asked->holders));
  }
  return asks;
}

void Threshold::forgettable(const std::string& node, const RosterView& view) {
  if (node == _node) throw RetireRefused("this_node", "a node never forgets itself: ask on another node");
  if (std::find(view.members.begin(), view.members.end(), node) == view.members.end())
    throw RetireRefused("not_a_member", node + " is not in the agreed roster");
  const auto absent = view.absent_for.find(node);
  if (absent == view.absent_for.end() || absent->second <= view.retire_after)
    throw RetireRefused("heard", node + " has been heard within dnssec.retire_after: it is not gone");
  const auto all = read_all();
  const auto stored_key = all.find("ksk");
  const auto key = stored_key == all.end() ? std::nullopt : decode_key(stored_key->second.value);
  // No key, or no share of it: no ask can name the node, so none can pass.
  if (!key || !member_id(key->holders, node)) return;
  // An ask passes on yes answers from more than half the holders it records;
  // the node asked about never answers, nor does a holder not heard.
  std::size_t can_answer = 0;
  for (const auto& holder : key->holders)
    if (holder != node && std::find(view.active.begin(), view.active.end(), holder) != view.active.end()) ++can_answer;
  if (can_answer * 2 > key->holders.size())
    throw RetireRefused("can_pass", "an ask to retire " + node + " can pass: ask for it with POST /nodes/{node}/retire, which is fenced");
}

bool Threshold::retire(const dagda::lease::Lease& mine, const std::vector<std::string>& nodes) {
  if (nodes.empty()) return false;
  if (!_store.standing(lease_scope, lease_name, mine).holds) return false;
  return change_retirements(mine.epoch, [&](Retirements& retirements) {
    for (const auto& node : nodes) retirements.nodes[node] = mine.epoch;
  });
}

bool Threshold::change_retirements(std::uint64_t epoch, const std::function<void(Retirements&)>& edit) {
  if (_agreed == nullptr) return false;
  // The fence and the retirements are one value, so a later coordinator's is never written over.
  const auto agreed = _agreed->change(
      retired_name,
      [&](const std::optional<std::string>& current) -> std::optional<std::string> {
        auto next = decode_retirements(current);
        if (next.epoch > epoch) return std::nullopt;
        next.epoch = epoch;
        edit(next);
        return encode_retirements(next);
      },
      std::min<std::chrono::milliseconds>(_deadline, agreed_wait));
  if (!agreed.committed) return false;
  const std::lock_guard lock(_retirements_mutex);
  _retirements = decode_retirements(agreed.value);
  return true;
}

Threshold::Retirements Threshold::read_retirements() {
  if (_agreed == nullptr) return {};
  const auto agreed = _agreed->read(retired_name, std::min<std::chrono::milliseconds>(_deadline, agreed_wait));
  const std::lock_guard lock(_retirements_mutex);
  if (agreed.committed) _retirements = decode_retirements(agreed.value);
  return _retirements;
}

std::set<std::string> Threshold::retired() {
  const auto lease = _store.read_lease(lease_scope, lease_name);
  std::set<std::string> nodes;
  for (const auto& [node, epoch] : read_retirements().nodes)
    if (dagda::lease::fence(lease, epoch).admitted) nodes.insert(node);
  return nodes;
}

LateVerdict Threshold::late_share(const std::string& register_key, const std::string& value) {
  const auto caught_up = _store.read_head(_space, dagda::HeadRead::converged, _deadline);
  if (!caught_up.finished) throw std::runtime_error("cannot read the keys: " + caught_up.why);
  // Who is retired is asked of the cluster, never taken from what was last read.
  if (_agreed != nullptr) {
    const auto agreed = _agreed->read(retired_name, std::min<std::chrono::milliseconds>(_deadline, agreed_wait));
    if (!agreed.committed) throw std::runtime_error("cannot read who is retired: " + agreed.why);
  }
  const std::string node = register_key.substr(std::string_view("held/").size());
  if (retired().contains(node)) return LateVerdict::drop;
  const auto current = key();
  const auto generation = held_generation(&value);
  if (!current || !generation || *generation > current->generation) return LateVerdict::ask;
  if (std::ranges::find(current->holders, node) == current->holders.end()) return LateVerdict::drop;
  return share_of(value, current->generation) ? LateVerdict::keep : LateVerdict::drop;
}

std::vector<std::string> Threshold::step(const Wanted& wanted) {
  std::vector<std::string> lines;
  auto all = read_all();
  if (reseal_held(all)) {
    lines.push_back("this node's share, sealed in an older form, is sealed again in the current one");
    all = read_all();
  }
  // Nothing is acted on under an epoch lower than the coordinator lease's.
  const auto lease = _store.read_lease(lease_scope, lease_name);
  const std::uint64_t floor = lease ? lease->epoch : 0;
  const auto value = [&](const std::string& key) -> const std::string* {
    const auto found = all.find(key);
    return found == all.end() ? nullptr : &found->second.value;
  };
  std::optional<ThresholdKey> key;
  if (const auto* k = value("ksk")) {
    key = decode_key(*k);
    // Nothing is signed, dealt or re-shared under a key that cannot be read, and no other is made in its place.
    if (!key) {
      lines.push_back("the key-signing key cannot be read: nothing is signed until it is written again");
      return lines;
    }
  }
  // A ceremony the key is already past was closed before, and an old store brought it back: none.
  const auto past = [&](const Ceremony& c) { return key && (c.id <= key->generation || c.from_generation < key->generation); };
  // A re-sharing whose dealers are not t holders of the key it re-shares, or a new key while there is one: none the coordinator writes.
  const auto unsound_ceremony = [&](const Ceremony& c) {
    if (c.from_generation == 0) return key.has_value();
    return !key || c.from_generation != key->generation || c.dealers.size() != key->t ||
           std::any_of(c.dealers.begin(), c.dealers.end(), [&](const std::string& d) { return !member_id(key->holders, d); });
  };
  std::optional<Ceremony> ceremony;
  std::optional<Ceremony> closed_before;
  bool unreadable_ceremony = false;
  const auto read_ceremony = [&] {
    ceremony.reset();
    unreadable_ceremony = false;
    const auto* c = value("ceremony");
    if (c == nullptr) return;
    ceremony = decode_ceremony(*c);
    if (ceremony && past(*ceremony)) std::swap(ceremony, closed_before);
    if (ceremony && unsound_ceremony(*ceremony)) ceremony.reset();
    unreadable_ceremony = !ceremony && !closed_before;
  };
  read_ceremony();
  // This node's report of the holders gone for longer than the window, when it changes.
  {
    const auto* reported = value("gone/" + _node);
    std::vector<std::string> mine(wanted.gone.begin(), wanted.gone.end());
    std::optional<std::vector<std::string>> before;
    if (reported != nullptr) try {
        before = load(*reported)["gone"].as<std::vector<std::string>>();
      } catch (const std::exception&) {
        before = std::vector<std::string>{"?"};
      }
    if (mine.empty() && reported != nullptr) {
      write({dagda::heads::RegisterOp::remove("gone/" + _node)}, "this node's report");
      all = read_all();
    } else if (!mine.empty() && before != mine) {
      YAML::Node n;
      n["gone"] = mine;
      write({dagda::heads::RegisterOp::put("gone/" + _node, bytes(emit(n)))}, "this node's report");
      all = read_all();
    }
  }
  // This node's answers to the operator's asks (Decision 132): yes to each
  // whose holder it has not heard from for the window, never for itself.
  {
    std::vector<dagda::heads::RegisterOp> answers;
    for (const auto& [register_key, stored] : all) {
      if (!register_key.starts_with(ask_prefix)) continue;
      const std::string target = register_key.substr(ask_prefix.size());
      const auto asked = decode_ask(stored.value);
      if (!asked || target == _node || !wanted.gone.count(target) || all.count(answer_key(asked->id, _node))) continue;
      answers.push_back(dagda::heads::RegisterOp::put(answer_key(asked->id, _node), bytes("yes")));
      lines.push_back("answers yes to the ask to retire " + target + ": not heard from for the window");
    }
    if (!answers.empty()) {
      write(std::move(answers), "this node's answers to the asks to retire");
      all = read_all();
    }
  }
  std::vector<std::string> wanted_holders = wanted.holders;
  std::sort(wanted_holders.begin(), wanted_holders.end());
  wanted_holders.erase(std::unique(wanted_holders.begin(), wanted_holders.end()), wanted_holders.end());
  const auto present = [&](const std::string& node) { return !wanted.absent.count(node); };

  // The coordinator writes only on the majority side (Decision 139): a lease
  // held across a split would let both sides write, and the heal keeps one.
  const bool coordinating = wanted.coordinator_epoch && wanted.majority;
  if (wanted.coordinator_epoch && !wanted.majority)
    lines.push_back("this node holds the coordinator's lease but is not on the majority side of the cluster: it coordinates nothing until it is");

  // No node retires a holder by itself (Decision 132): the reports above are
  // shown, never acted on. Retirements written under an older lease are
  // weighed again, as new.
  if (coordinating && wanted.lease) {
    std::set<std::string> standing;
    std::map<std::string, std::uint64_t> lifted;
    for (const auto& [node, epoch] : read_retirements().nodes) {
      const bool back = std::binary_search(wanted_holders.begin(), wanted_holders.end(), node) && present(node);
      if (epoch >= wanted.lease->epoch && !back)
        standing.insert(node);
      else
        lifted.emplace(node, epoch);
    }
    // Only as they were read: one retired again meanwhile stays.
    if (!lifted.empty() && change_retirements(wanted.lease->epoch, [&](Retirements& retirements) {
          for (const auto& [node, epoch] : lifted)
            if (const auto at = retirements.nodes.find(node); at != retirements.nodes.end() && at->second == epoch) retirements.nodes.erase(at);
        }))
      lines.push_back("retirements lifted: a node retired is back, or its retirement is weighed again under this lease");
    // The operator's asks (Decisions 132, 134): lifted past their time, once
    // the holder is heard here, or once it is retired; retired on yes answers
    // to the ask's id from more than half of the key's holders, each written
    // by the node it names. Neither the majority view nor who is present here
    // counts: a side of a split holds at most half of the holders.
    std::set<std::string> open_ids;
    std::vector<dagda::heads::RegisterOp> cleared;
    for (const auto& [register_key, stored] : all) {
      if (!register_key.starts_with(ask_prefix)) continue;
      const std::string target = register_key.substr(ask_prefix.size());
      const auto lift = [&](const std::string& why) {
        cleared.push_back(dagda::heads::RegisterOp::remove(register_key));
        lines.push_back("the ask to retire " + target + " is lifted: " + why);
      };
      const auto asked = decode_ask(stored.value);
      if (!asked) {
        lift("it cannot be read");
        continue;
      }
      // Counted against the holders recorded with the ask, never a later set.
      const auto state = ask_state(all, target, asked->id, asked->expires, asked->holders);
      const std::string count = std::to_string(state.answered.size()) + " of the " + std::to_string(state.needed) + " yes answers it needs";
      if (standing.count(target)) {
        lift("it is retired");
      } else if (wanted.now != 0 && wanted.now > asked->expires) {
        lift("it expired with " + count);
      } else if (!wanted.absent.count(target)) {
        lift("it is heard again");
      } else if (!key || key->generation != asked->generation) {
        lift("the key moved to a new generation since it was asked: ask again");
      } else if (state.answered.size() < state.needed) {
        open_ids.insert(asked->id);
        lines.push_back("the ask to retire " + target + " waits, with " + count);
      } else if (retire(*wanted.lease, {target})) {
        lift("it is retired for good, answered yes by more than half of the key's holders");
      } else {
        open_ids.insert(asked->id);
        lines.push_back("not retired, the lease no longer standing or no majority agreeing: " + target);
      }
    }
    // Answers to no ask standing count for nothing, and go.
    for (const auto& [register_key, stored] : all) {
      if (!register_key.starts_with(answer_prefix)) continue;
      const auto rest = std::string_view(register_key).substr(answer_prefix.size());
      if (!open_ids.count(std::string(rest.substr(0, rest.find('/'))))) cleared.push_back(dagda::heads::RegisterOp::remove(register_key));
    }
    if (!cleared.empty()) write(std::move(cleared), "the asks to retire lifted, and their answers");
    all = read_all();
  }
  std::set<std::string> retired_now;
  for (const auto& [node, epoch] : read_retirements().nodes)
    if (epoch >= floor) retired_now.insert(node);
  std::vector<std::string> holders;
  for (const auto& h : wanted_holders)
    if (!retired_now.count(h)) holders.push_back(h);
  // A node's published sealing key; whether the sealer takes it is the sealer's to say.
  const auto kem_of = [&](const std::string& node) -> std::optional<Sealer::Octets> {
    const auto* k = value("kem/" + node);
    if (k == nullptr) return std::nullopt;
    try {
      return from_hex(*k);
    } catch (const std::invalid_argument&) {
      return std::nullopt;
    }
  };

  // The coordinator: opens and closes ceremonies, and asks for signatures.
  if (coordinating) {
    const std::uint64_t epoch = *wanted.coordinator_epoch;
    if (closed_before) {
      write(ending(all, closed_before->id), "a closed ceremony's removal");
      lines.push_back("ceremony " + std::to_string(closed_before->id) + " removed: the key is past it, at generation " + std::to_string(key->generation));
    } else if (unreadable_ceremony) {
      // Its id unknown, every dealing goes with it: there is one ceremony at a time.
      std::vector<dagda::heads::RegisterOp> ops{dagda::heads::RegisterOp::remove("ceremony")};
      for (const auto& [register_key, stored] : all)
        if (register_key.starts_with("deal/")) ops.push_back(dagda::heads::RegisterOp::remove(register_key));
      write(std::move(ops), "the ceremony's end");
      lines.push_back("a ceremony that cannot be read, or that no coordinator would open, is ended");
      unreadable_ceremony = false;
      all = read_all();
    }
    if (ceremony && std::any_of(ceremony->members.begin(), ceremony->members.end(),
                                [&](const std::string& m) { return std::find(holders.begin(), holders.end(), m) == holders.end(); })) {
      write(ending(all, ceremony->id), "the ceremony's end");
      lines.push_back("ceremony " + std::to_string(ceremony->id) + " abandoned: a member is no longer here");
      ceremony.reset();
    } else if (!ceremony && !holders.empty() && (!key || key->holders != holders || key->t != threshold_for(holders.size()))) {
      Ceremony fresh{next_ceremony(all, key ? key->generation : 0), epoch, threshold_for(holders.size()), holders, holders, 0};
      bool open = true;
      std::string away;
      for (const auto& h : holders)
        if (!present(h)) away += (away.empty() ? "" : ", ") + h;
      if (!away.empty()) {
        // Every member takes its share before the key is closed: none is opened while one is away.
        lines.push_back((key ? "the key's holders are to change, and that waits for " : "the key waits for ") + away + " to be here");
        open = false;
      } else if (key) {
        // A re-sharing: t of the old holders deal what they hold, so the key stays.
        std::vector<std::string> dealers;
        for (const auto& h : key->holders)
          if (std::find(holders.begin(), holders.end(), h) != holders.end()) dealers.push_back(h);
        if (dealers.size() < key->t) {
          lines.push_back("the key's holders are to change, and that waits for " + std::to_string(key->t) + " of them; " + std::to_string(dealers.size()) +
                          " are here");
          open = false;
        } else {
          dealers.resize(key->t);
          fresh.dealers = dealers;
          fresh.from_generation = key->generation;
        }
      }
      if (open) {
        write({dagda::heads::RegisterOp::put("ceremony", bytes(encode(fresh)))}, "a ceremony");
        lines.push_back("ceremony " + std::to_string(fresh.id) + " opened: " + std::to_string(fresh.t) + " of " + std::to_string(fresh.members.size()) +
                        (fresh.from_generation ? ", re-sharing generation " + std::to_string(fresh.from_generation) : ", a new key"));
        ceremony = fresh;
      }
    } else if (ceremony) {
      // Closed once every dealing is there and every member's share checks.
      std::vector<Octets> published;
      std::vector<std::string> missing;
      for (const auto& dealer : ceremony->dealers) {
        const auto published_hex = text_field(value("deal/" + std::to_string(ceremony->id) + "/" + dealer), "published");
        const auto dealt = published_hex ? readable([&] { return from_hex(*published_hex); }) : std::nullopt;
        if (!dealt) {
          missing.push_back("a dealing from " + dealer + " that can be read");
          continue;
        }
        published.push_back(*dealt);
      }
      ThresholdKey made{ceremony->id, {}, ceremony->t, ceremony->members, {}, _scheme.dnskey_algorithm()};
      for (const auto& member : ceremony->members) {
        const auto* h = value("held/" + member);
        const auto public_hex = held_generation(h) == ceremony->id ? text_field(h, "public") : std::nullopt;
        const auto public_share = public_hex ? readable([&] { return from_hex(*public_hex); }) : std::nullopt;
        if (!public_share) {
          missing.push_back("the share of " + member);
          continue;
        }
        made.public_shares[member] = *public_share;
      }
      if (!missing.empty()) {
        std::string list;
        for (const auto& m : missing) list += (list.empty() ? "" : ", ") + m;
        lines.push_back("ceremony " + std::to_string(ceremony->id) + " waits for " + list);
      } else {
        std::vector<std::uint32_t> ids;
        for (std::size_t i = 0; i < ceremony->members.size(); ++i) ids.push_back(static_cast<std::uint32_t>(i + 1));
        const auto closed = _scheme.close(published, ceremony->t, ids);
        bool sound = closed.has_value();
        if (closed) {
          made.group_key = closed->group_key;
          sound = !key || ceremony->from_generation == 0 || made.group_key == key->group_key;
          for (const auto& member : ceremony->members) {
            const auto made_by_dealings = closed->public_shares.find(*member_id(ceremony->members, member));
            sound = sound && made_by_dealings != closed->public_shares.end() && made_by_dealings->second == made.public_shares[member];
          }
        }
        auto ops = ending(all, ceremony->id);
        if (sound) {
          ops.push_back(dagda::heads::RegisterOp::put("ksk", bytes(encode(made))));
          // No share of a past generation is left with a node that is not a
          // holder now (Decision 67), save one absent at the close: no share
          // is erased by the cluster about a node that cannot answer; it
          // removes its own when it is heard, a holder no more, and a share
          // of a past generation never counts (Decision 133).
          for (const auto& [register_key, stored] : all) {
            const bool held = register_key.starts_with("held/");
            if (!held && !register_key.starts_with("gone/")) continue;
            const std::string node = register_key.substr(5);
            if (held && wanted.absent.count(node)) continue;
            if (std::find(made.holders.begin(), made.holders.end(), node) == made.holders.end()) ops.push_back(dagda::heads::RegisterOp::remove(register_key));
          }
        }
        write(std::move(ops), "the ceremony's close");
        lines.push_back(sound ? "ceremony " + std::to_string(ceremony->id) + " closed: the key-signing key, generation " + std::to_string(made.generation) +
                                    ", " + std::to_string(made.t) + " of " + std::to_string(made.holders.size())
                              : "ceremony " + std::to_string(ceremony->id) + " refused: its shares do not make one key");
        if (sound) key = made;
        ceremony.reset();
        all = read_all();
      }
    }

    // A signature for each zone whose DNSKEY set has none, another, or one near expiry.
    if (key) {
      for (const auto& [zone, zone_keys] : wanted.key_sets) {
        const auto origin = dns::Name::from_text(zone);
        if (!origin) continue;
        // In a fixed order, every node's alike: by their hex.
        std::set<std::string> ordered;
        for (const auto& k : zone_keys) ordered.insert(to_hex(k));
        ordered.insert(to_hex(key->dnskey()));
        std::vector<std::vector<std::uint8_t>> desired;
        for (const auto& k : ordered) desired.push_back(from_hex(k));
        const auto ttl_of = wanted.ttls.find(zone);
        const std::uint32_t ttl = ttl_of == wanted.ttls.end() ? wanted.ttl : ttl_of->second;
        const auto* s = value("rrsig/" + zone);
        const std::optional<SignedKeySet> current = s ? decode_key_set(*s) : std::nullopt;
        // Asked again at half its window (zones.h, key_set_signature_lasts): a load warns of it from then (Decision 118).
        const auto lasts = [&](std::uint32_t expiration) { return key_set_signature_lasts(wanted.window, expiration); };
        // A set signed before rounds has no CDS or CDNSKEY signature: signed again.
        const bool needed = !current || current->dnskeys != desired || current->ttl != ttl || current->round == 0 || !lasts(current->expiration);
        const auto* r = value("sign/" + zone);
        std::optional<Request> request = r ? decode_request(*r) : std::nullopt;
        // A request whose chosen signers have not all answered in time is asked again, so one gone silent holds nothing up.
        const bool stalled =
            request && !request->set.empty() && wanted.now != 0 && request->asked != 0 && wanted.now > std::uint64_t{request->asked} + answer_within;
        // A set no t distinct holders make, written by no coordinator of this key: asked again.
        const bool unsound = request && !request->set.empty() && !sound_set(request->set, key->t, key->holders);
        if (needed && (!request || request->dnskeys != desired || request->ttl != ttl || request->generation != key->generation ||
                       !lasts(request->expiration) || stalled || unsound)) {
          request = Request{random_id(_entropy), epoch, key->generation, desired, wanted.window.inception, wanted.window.expiration, ttl, {}, wanted.now};
          write({dagda::heads::RegisterOp::put("sign/" + zone, bytes(encode(*request)))}, "a signing request");
          lines.push_back(stalled   ? "asked again for the DNSKEY set of " + zone + ": a chosen holder did not answer in time"
                          : unsound ? "asked again for the DNSKEY set of " + zone + ": its chosen signers are not t of the key's holders"
                                    : "asked the key's holders to sign the DNSKEY set of " + zone);
          continue;
        }
        if (!request) continue;
        // One nothing needs, brought back by an old store: answered, it would put an older signature over a good one.
        if (!needed) {
          write({dagda::heads::RegisterOp::remove("sign/" + zone)}, "a signing request's removal");
          continue;
        }
        // Round one's commitments, by identifier, one for each set; the first t chosen.
        std::map<std::uint32_t, std::vector<Octets>> commitments;
        for (const auto& holder : key->holders) {
          if (const auto commitment = commitment_for(value("round1/" + zone + "/" + holder), request->id))
            commitments[*member_id(key->holders, holder)] = *commitment;
        }
        if (request->set.empty()) {
          if (commitments.size() < key->t) {
            lines.push_back("the DNSKEY set of " + zone + " waits for " + std::to_string(key->t) + " holders; " + std::to_string(commitments.size()) +
                            " have answered");
            continue;
          }
          for (auto c = commitments.begin(); request->set.size() < key->t; ++c) request->set.push_back(key->holders[c->first - 1]);
          write({dagda::heads::RegisterOp::put("sign/" + zone, bytes(encode(*request)))}, "the signers chosen");
          continue;
        }
        // Round two: every chosen signer's parts, checked, then the aggregate of each set.
        std::map<std::uint32_t, std::vector<Octets>> chosen;
        std::map<std::uint32_t, std::vector<Octets>> parts;
        const auto messages = to_sign(*origin, *request, *key, _sha256);
        bool complete = true;
        for (const auto& signer : request->set) {
          const auto id = *member_id(key->holders, signer);
          const auto c = commitments.find(id);
          const auto part = part_for(value("round2/" + zone + "/" + signer), request->id);
          if (c == commitments.end() || !part) {
            complete = false;
            continue;
          }
          chosen[id] = c->second;
          parts[id] = *part;
        }
        if (!complete) continue;
        // Set `i`'s commitments, or parts, by identifier.
        const auto of_set = [](const std::map<std::uint32_t, std::vector<Octets>>& each, std::size_t i) {
          std::map<std::uint32_t, Octets> one;
          for (const auto& [id, all_sets] : each) one[id] = all_sets[i];
          return one;
        };
        bool sound = true;
        for (std::size_t i = 0; i < signed_sets_per_request; ++i) {
          const auto chosen_i = of_set(chosen, i);
          for (const auto& [id, part] : of_set(parts, i))
            sound = sound && _scheme.check_part(id, key->public_shares.at(key->holders[id - 1]), part, messages[i], chosen_i, key->group_key);
        }
        std::vector<dagda::heads::RegisterOp> ops{dagda::heads::RegisterOp::remove("sign/" + zone)};
        for (const auto& holder : key->holders) {
          ops.push_back(dagda::heads::RegisterOp::remove("round1/" + zone + "/" + holder));
          ops.push_back(dagda::heads::RegisterOp::remove("round2/" + zone + "/" + holder));
        }
        if (sound) {
          std::vector<std::vector<std::uint8_t>> rrsigs;
          for (std::size_t i = 0; i < signed_sets_per_request && sound; ++i) {
            const auto chosen_i = of_set(chosen, i);
            const auto signature = _scheme.aggregate(messages[i], chosen_i, of_set(parts, i), key->group_key);
            sound = signature && _scheme.verify(key->group_key, messages[i], *signature);
            if (!sound) break;
            dns::Rrsig rrsig = rrsig_fields(*origin, *request, *key, signed_types[i]);
            rrsig.signature = *signature;
            rrsigs.push_back(dns::rrsig_rdata(rrsig));
          }
          if (sound) {
            // The round goes on from the one stored, whoever coordinated it: a new coordinator never starts again.
            const SignedKeySet made{request->dnskeys,   rrsigs[0],      request->expiration,
                                    request->inception, request->ttl,   rrsigs[1],
                                    rrsigs[2],          request->epoch, (current ? current->round : 0) + 1};
            ops.push_back(dagda::heads::RegisterOp::put("rrsig/" + zone, bytes(encode_key_set(made))));
          }
        }
        write(std::move(ops), "the signed DNSKEY set");
        lines.push_back(sound ? "the DNSKEY set of " + zone + " is signed by the key-signing key"
                              : "the signature of the DNSKEY set of " + zone + " did not hold: asked again");
      }
    }
    all = read_all();
    read_ceremony();
  }

  // A member: deals, takes its share, and signs what it is asked to.
  if (ceremony && ceremony->epoch >= floor) {
    const std::string id = std::to_string(ceremony->id);
    const bool is_dealer = std::find(ceremony->dealers.begin(), ceremony->dealers.end(), _node) != ceremony->dealers.end();
    if (is_dealer && value("deal/" + id + "/" + _node) == nullptr) {
      std::optional<Secret> old;
      std::vector<std::uint32_t> old_ids;
      std::uint32_t dealer_id = *member_id(ceremony->dealers, _node);
      bool can_deal = true;
      if (ceremony->from_generation != 0) {
        old = my_share(all, ceremony->from_generation);
        if (!key || !old) {
          can_deal = false;
          lines.push_back("ceremony " + id + ": this node cannot deal, holding no share of generation " + std::to_string(ceremony->from_generation));
        } else {
          // A re-sharing: t of the old holders deal what they hold, by their old identifiers.
          for (const auto& d : ceremony->dealers) old_ids.push_back(*member_id(key->holders, d));
          dealer_id = *member_id(key->holders, _node);
        }
      }
      std::vector<std::uint32_t> recipients;
      for (std::size_t i = 0; i < ceremony->members.size(); ++i) recipients.push_back(static_cast<std::uint32_t>(i + 1));
      for (const auto& member : ceremony->members)
        if (!kem_of(member)) can_deal = false;
      if (can_deal) {
        const auto context = ceremony_context(ceremony->id);
        const auto dealing =
            old ? _scheme.reshare(dealer_id, old_ids, *old, ceremony->t, recipients, context) : _scheme.deal(dealer_id, ceremony->t, recipients, context);
        YAML::Node n;
        n["published"] = to_hex(dealing.published);
        std::optional<std::string> unsealable;
        for (const auto& [recipient, secret] : dealing.secrets) {
          const auto& member = ceremony->members[recipient - 1];
          const auto sealed = _sealer.seal(*kem_of(member), secret.reveal(), deal_context(id, member));
          if (!sealed) {
            unsealable = member;
            break;
          }
          n["shares"][member] = to_hex(*sealed);
        }
        if (unsealable) {
          lines.push_back("ceremony " + id + ": this node cannot seal to the key " + *unsealable + " published, and dealt nothing");
        } else {
          write({dagda::heads::RegisterOp::put("deal/" + id + "/" + _node, bytes(emit(n)))}, "this node's dealing");
          lines.push_back("ceremony " + id + ": this node dealt");
          all = read_all();
        }
      }
    }
    const auto my_id = member_id(ceremony->members, _node);
    const auto* held = value("held/" + _node);
    const bool have = held_generation(held) == ceremony->id;
    if (my_id && !have) {
      std::vector<Secret> received;
      bool complete = true;
      bool sound = true;
      for (const auto& dealer : ceremony->dealers) {
        const auto* d = value("deal/" + id + "/" + dealer);
        if (d == nullptr) {
          complete = false;
          break;
        }
        // The sealed secret dealt to this node and what the dealer published; none of either when they cannot be read.
        const auto read = readable([&] {
          const YAML::Node n = load(*d);
          return std::pair{from_hex(n["shares"][_node].as<std::string>()), from_hex(n["published"].as<std::string>())};
        });
        auto secret = read ? _sealer.open(read->first, deal_context(id, _node)) : std::nullopt;
        if (!secret || !_scheme.check_dealing(*my_id, *secret, read->second, ceremony->t, static_cast<std::uint32_t>(ceremony->members.size()),
                                              ceremony_context(ceremony->id))) {
          sound = false;
          lines.push_back("ceremony " + id + ": the dealing of " + dealer + " does not hold");
          continue;
        }
        received.push_back(std::move(*secret));
      }
      const auto share = complete && sound ? _scheme.combine(received) : std::nullopt;
      const auto public_share = share ? _scheme.public_share(*share) : std::nullopt;
      if (public_share) {
        YAML::Node n;
        n["generation"] = ceremony->id;
        n["public"] = to_hex(*public_share);
        const auto sealed = _sealer.seal(_sealer.public_key(), share->reveal(), held_context(_node));
        if (!sealed) throw std::logic_error("this node cannot seal to its own key");  // LCOV_EXCL_LINE
        n["sealed"] = to_hex(*sealed);
        // The share of the key in use stays beside it: should the ceremony be abandoned, that one still signs and re-shares.
        if (key && held != nullptr)
          if (const auto in_use = share_of(*held, key->generation)) n["previous"] = alone(*in_use);
        write({dagda::heads::RegisterOp::put("held/" + _node, bytes(emit(n)))}, "this node's share");
        lines.push_back("ceremony " + id + ": this node holds its share");
      }
    }
  }

  // A node that holds no part of the key and is no member of a ceremony keeps no share: a retired node come back holds none.
  if (const auto* held = value("held/" + _node);
      held != nullptr && !(key && member_id(key->holders, _node)) && !(ceremony && member_id(ceremony->members, _node))) {
    write({dagda::heads::RegisterOp::remove("held/" + _node)}, "this node's past share");
    lines.push_back("this node is no holder of the key, and its past share is removed");
    all = read_all();
  }

  if (key) {
    // The ceremony closed: the share before it goes, once a read a majority of
    // the agreed members answered shows the key at this generation naming this
    // node (Decision 139). Until then both are kept: a side of a split never
    // drops the share a heal may still need, and a past share never signs.
    if (const auto* held = value("held/" + _node)) {
      const auto n = readable([&] { return load(*held); });
      if (n && (*n)["previous"] && held_generation(held) == key->generation) {
        const auto up = _store.caught_up(_space, _deadline);
        std::optional<ThresholdKey> agreed;
        // Dagda's holders leave out a member where the space is not open, so
        // its answer counts as a majority only when more than half the agreed
        // members answered, this node counted.
        if (up.finished && up.caught_up && wanted.agreed_members > 0 && (up.peers_compared + 1) * 2 > wanted.agreed_members) {
          const auto read = _store.get(_space, "ksk", _deadline);
          if (read.finished && read.value) agreed = decode_key(text(read.value->value));
        }
        if (agreed && agreed->generation == key->generation && member_id(agreed->holders, _node)) {
          if (const auto kept = readable([&] { return alone(*n); }))
            write({dagda::heads::RegisterOp::put("held/" + _node, bytes(emit(*kept)))}, "this node's share");
        } else {
          lines.push_back("this node keeps its share of the generation before " + std::to_string(key->generation) +
                          ": no read a majority of the members answered shows it yet" + (up.why.empty() ? "" : " (" + up.why + ")"));
        }
      }
    }
    const auto my_id = member_id(key->holders, _node);
    const auto share = my_id ? my_share(all, key->generation) : std::nullopt;
    for (const auto& [register_key, stored] : all) {
      if (!share || !register_key.starts_with("sign/")) continue;
      const std::string zone = register_key.substr(5);
      const auto decoded = decode_request(stored.value);
      if (!decoded) continue;  // one that cannot be read is asked again by the coordinator
      const Request& request = *decoded;
      if (request.epoch < floor || request.generation != key->generation) continue;
      // Committed to this request already, from this process: its nonces are here, or spent.
      const bool committed = commitment_for(value("round1/" + zone + "/" + _node), request.id) && _nonces.count(zone) && _nonces.at(zone).first == request.id;
      if (!committed) {
        // A commitment, and its nonces, for each set: a nonce signs once.
        std::vector<ThresholdScheme::Secret> nonces;
        YAML::Node n;
        n["request"] = request.id;
        for (std::size_t i = 0; i < signed_sets_per_request; ++i) {
          auto round = _scheme.commit(*my_id, *share);
          nonces.push_back(std::move(round.nonces));
          n["commitments"].push_back(to_hex(round.commitment));
        }
        _nonces[zone] = {request.id, std::move(nonces)};
        write({dagda::heads::RegisterOp::put("round1/" + zone + "/" + _node, bytes(emit(n)))}, "this node's commitment");
        continue;
      }
      if (std::find(request.set.begin(), request.set.end(), _node) == request.set.end()) continue;
      // Fewer than t parts, or a part for a set some non-holder is in, signs nothing (and spends no nonce).
      if (!sound_set(request.set, key->t, key->holders)) continue;
      if (part_for(value("round2/" + zone + "/" + _node), request.id)) continue;
      std::vector<std::map<std::uint32_t, Octets>> chosen(signed_sets_per_request);
      bool all_committed = true;
      for (const auto& signer : request.set) {
        const auto commitment = commitment_for(value("round1/" + zone + "/" + signer), request.id);
        if (!commitment) {
          all_committed = false;
          break;
        }
        for (std::size_t i = 0; i < signed_sets_per_request; ++i) chosen[i][*member_id(key->holders, signer)] = (*commitment)[i];
      }
      const auto origin = dns::Name::from_text(zone);
      auto& nonces = _nonces.at(zone).second;
      if (!all_committed || !origin || !nonces) continue;
      const auto messages = to_sign(*origin, request, *key, _sha256);
      YAML::Node n;
      n["request"] = request.id;
      bool signed_each = true;
      for (std::size_t i = 0; i < signed_sets_per_request && signed_each; ++i) {
        const auto part = _scheme.sign(*my_id, *share, (*nonces)[i], messages[i], chosen[i], key->group_key);
        signed_each = part.has_value();
        if (part) n["parts"].push_back(to_hex(*part));
      }
      nonces.reset();  // a nonce signs once
      if (!signed_each) continue;
      write({dagda::heads::RegisterOp::put("round2/" + zone + "/" + _node, bytes(emit(n)))}, "this node's signature share");
      lines.push_back("signed its part of the DNSKEY set of " + zone);
    }
  }
  return lines;
}

}  // namespace manannan::daemon
