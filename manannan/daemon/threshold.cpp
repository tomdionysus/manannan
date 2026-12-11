//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/threshold.h"

#include <sodium.h>
#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <charconv>
#include <set>
#include <stdexcept>
#include <utility>

#include "dagda/lease/fence.h"
#include "dannan/net/codec.h"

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

frost::Scalar scalar_of(const std::string& hex) { return frost::read_scalar(from_hex(hex)); }
frost::Element element_of(const std::string& hex) { return frost::read_element(from_hex(hex)); }

// A share sealed to a node's box key, and opened.
std::vector<std::uint8_t> seal(std::span<const std::uint8_t> message, const std::array<std::uint8_t, 32>& to) {
  std::vector<std::uint8_t> out(message.size() + crypto_box_SEALBYTES);
  if (crypto_box_seal(out.data(), message.data(), message.size(), to.data()) != 0) throw std::runtime_error("cannot seal");  // LCOV_EXCL_LINE
  return out;
}  // LCOV_EXCL_LINE: unwound only when sealing fails, which it cannot

std::optional<frost::Scalar> unseal(std::span<const std::uint8_t> sealed, const BoxKeys& keys) {
  if (sealed.size() != 32 + crypto_box_SEALBYTES) return std::nullopt;
  std::array<std::uint8_t, 32> plain{};
  if (crypto_box_seal_open(plain.data(), sealed.data(), sealed.size(), keys.public_key.data(), keys.secret_key.data()) != 0) return std::nullopt;
  try {
    return frost::read_scalar(plain);
  } catch (const std::invalid_argument&) {
    return std::nullopt;
  }
}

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

Ceremony decode_ceremony(const std::string& value) {
  const YAML::Node n = load(value);
  return {n["id"].as<std::uint64_t>(),
          n["epoch"].as<std::uint64_t>(),
          n["t"].as<std::uint32_t>(),
          n["members"].as<std::vector<std::string>>(),
          n["dealers"].as<std::vector<std::string>>(),
          n["from"].as<std::uint64_t>()};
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

ThresholdKey decode_key(const std::string& value) {
  const YAML::Node n = load(value);
  ThresholdKey k;
  k.generation = n["generation"].as<std::uint64_t>();
  k.group_key = element_of(n["group_key"].as<std::string>());
  k.t = n["t"].as<std::uint32_t>();
  k.holders = n["holders"].as<std::vector<std::string>>();
  for (const auto& entry : n["public"]) k.public_shares[entry.first.as<std::string>()] = element_of(entry.second.as<std::string>());
  return k;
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

Request decode_request(const std::string& value) {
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

std::string encode(const SignedKeySet& s) {
  YAML::Node n;
  for (const auto& k : s.dnskeys) n["dnskeys"].push_back(to_hex(k));
  n["rrsig"] = to_hex(s.rrsig);
  n["expiration"] = s.expiration;
  return emit(n);
}

SignedKeySet decode_signed(const std::string& value) {
  const YAML::Node n = load(value);
  SignedKeySet s;
  for (const auto& k : n["dnskeys"]) s.dnskeys.push_back(from_hex(k.as<std::string>()));
  s.rrsig = from_hex(n["rrsig"].as<std::string>());
  s.expiration = n["expiration"].as<std::uint32_t>();
  return s;
}

// The FROST identifier of `node` among `nodes`: its place, from 1.
std::optional<std::uint32_t> frost_id(const std::vector<std::string>& nodes, const std::string& node) {
  const auto at = std::find(nodes.begin(), nodes.end(), node);
  if (at == nodes.end()) return std::nullopt;
  return static_cast<std::uint32_t>(at - nodes.begin() + 1);
}

std::string ceremony_context(std::uint64_t id) { return "manannan ceremony " + std::to_string(id); }

// The RRSIG over a zone's DNSKEY set, without its signature, and what it signs.
dns::Rrsig rrsig_fields(const dns::Name& origin, const Request& request, const std::vector<std::uint8_t>& ksk) {
  return dns::Rrsig{dns::rr_type::dnskey,
                    dns::algorithm_ed25519,
                    dns::rrsig_labels(origin),
                    request.ttl,
                    request.expiration,
                    request.inception,
                    dns::key_tag(ksk),
                    origin,
                    {}};
}

std::vector<std::uint8_t> to_sign(const dns::Name& origin, const Request& request, const std::vector<std::uint8_t>& ksk) {
  return dns::signed_data(rrsig_fields(origin, request, ksk), origin, dns::rr_class::in, request.dnskeys);
}

std::string random_id() {
  std::array<std::uint8_t, 8> octets{};
  randombytes_buf(octets.data(), octets.size());
  return to_hex(octets);
}

}  // namespace

BoxKeys BoxKeys::from_seed(std::span<const std::uint8_t> seed) {
  if (sodium_init() < 0) throw std::runtime_error("libsodium could not start");  // LCOV_EXCL_LINE
  if (seed.size() != crypto_box_SEEDBYTES) throw std::invalid_argument("a box seed is 32 octets");
  BoxKeys keys;
  crypto_box_seed_keypair(keys.public_key.data(), keys.secret_key.data(), seed.data());
  return keys;
}

std::vector<std::uint8_t> ThresholdKey::dnskey() const { return dns::dnskey_rdata(dns::dnskey_zone_key | dns::dnskey_sep, dns::algorithm_ed25519, group_key); }

std::uint32_t threshold_for(std::size_t nodes) { return nodes < 3 ? (nodes == 0 ? 0 : 1) : static_cast<std::uint32_t>(nodes / 2 + 1); }

Threshold::Threshold(dagda::Context& store, std::string node, BoxKeys box, std::chrono::milliseconds deadline)
    : _store(store), _node(std::move(node)), _box(box), _deadline(deadline) {}

void Threshold::open() {
  const auto opened = _store.registers().open(space, dagda::Context::Registers::defaults(), _deadline);
  if (!opened.opened) throw std::runtime_error(std::string("cannot open ") + space + ": " + opened.why);
  _space = opened.space;
  (void)_store.heads().read(_space, dagda::HeadRead::local, _deadline);
}

void Threshold::publish_sealing_key() {
  const auto all = read_all();
  const std::string mine = to_hex(_box.public_key);
  const auto held = all.find("box/" + _node);
  if (held == all.end() || held->second.value != mine) write({dagda::heads::RegisterOp::put("box/" + _node, bytes(mine))}, "this node's sealing key");
}

std::map<std::string, Threshold::Stored> Threshold::read_all() {
  (void)_store.heads().read(_space, dagda::HeadRead::converged, std::min(_deadline, converge_deadline));
  std::map<std::string, Stored> found;
  dannan::sched::Cursor<std::string> from;
  while (true) {
    const auto listed = _store.registers().list(_space, "", from, page_operations, _deadline);
    if (!listed.finished) throw std::runtime_error("cannot read the keys: " + listed.why);
    for (const auto& [key, held] : listed.page.items) found[key] = Stored{text(held.value), held.version()};
    if (listed.page.complete()) return found;
    from = listed.page.next;
  }
}

void Threshold::write(std::vector<dagda::heads::RegisterOp> ops, const std::string& what) {
  const auto written = _store.registers().commit(_space, std::move(ops), _deadline);
  if (!written.mutation.finished) throw std::runtime_error("cannot write " + what + ": " + written.mutation.why);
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
  for (const auto& share : shares_in(load(held)))
    if (share["generation"].as<std::uint64_t>() == generation) return share;
  return std::nullopt;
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
      const YAML::Node n = load(stored.value);
      if (n.IsMap()) last = std::max(last, n["generation"].as<std::uint64_t>(0));
    } else if (register_key.starts_with("dkg/")) {
      std::uint64_t id = 0;
      std::from_chars(register_key.data() + 4, register_key.data() + register_key.size(), id);
      last = std::max(last, id);
    }
  }
  return last + 1;
}

// What ends a ceremony: its register and every dealing made in it.
template <typename Stored>
std::vector<dagda::heads::RegisterOp> ending(const std::map<std::string, Stored>& all, std::uint64_t id) {
  std::vector<dagda::heads::RegisterOp> ops{dagda::heads::RegisterOp::remove("ceremony")};
  const std::string dealings = "dkg/" + std::to_string(id) + "/";
  for (const auto& [register_key, stored] : all)
    if (register_key.starts_with(dealings)) ops.push_back(dagda::heads::RegisterOp::remove(register_key));
  return ops;
}

}  // namespace

std::optional<frost::Scalar> Threshold::my_share(const std::map<std::string, Stored>& all, std::uint64_t generation) {
  const auto held = all.find("held/" + _node);
  if (held == all.end()) return std::nullopt;
  try {
    const auto n = share_of(held->second.value, generation);
    if (!n) return std::nullopt;
    return unseal(from_hex((*n)["sealed"].as<std::string>()), _box);
  } catch (const std::exception&) {
    return std::nullopt;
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
  return decode_signed(found->second.value);
}

Threshold::~Threshold() { unwatch(); }

void Threshold::watch(boost::asio::any_io_executor executor, std::function<void()> moved) {
  unwatch();
  const auto watching = _store.heads().watch(_space, std::move(executor), [moved = std::move(moved)](dagda::heads::HeadMoved) { moved(); });
  if (!watching.watching) throw std::runtime_error("cannot follow the keys: " + watching.why);
  _watch = watching.token;
}

void Threshold::unwatch() {
  if (_watch) _store.heads().unwatch(_space, *_watch);
  _watch.reset();
}

std::vector<std::string> Threshold::sealers() {
  std::vector<std::string> nodes;
  for (const auto& [key, stored] : read_all())
    if (key.starts_with("box/")) nodes.push_back(key.substr(4));
  return nodes;
}

std::map<std::string, std::array<std::uint8_t, 32>> Threshold::sealing_keys() {
  std::map<std::string, std::array<std::uint8_t, 32>> keys;
  for (const auto& [key, stored] : read_all()) {
    if (!key.starts_with("box/")) continue;
    // Each node writes its own as publish_sealing_key() does: 64 hex digits.
    const auto octets = stored.value.size() == 64 && stored.value.find_first_not_of("0123456789abcdef") == std::string::npos ? from_hex(stored.value)
                                                                                                                             : std::vector<std::uint8_t>{};
    if (octets.size() != 32) continue;
    std::copy(octets.begin(), octets.end(), keys[key.substr(4)].begin());
  }
  return keys;
}

std::map<std::string, SignedKeySet> Threshold::signed_sets() {
  std::map<std::string, SignedKeySet> sets;
  for (const auto& [key, stored] : read_all()) {
    if (!key.starts_with("rrsig/")) continue;
    try {
      sets[key.substr(6)] = decode_signed(stored.value);
    } catch (const std::exception&) {
      // One that cannot be read is no signature.
    }
  }
  return sets;
}

bool Threshold::holds_share() {
  const auto all = read_all();
  const auto found = all.find("ksk");
  return found != all.end() && my_share(all, decode_key(found->second.value).generation).has_value();
}

namespace {

constexpr const char* fence_key = "fence/retire";

dagda::store::Bytes encode_lease(const dagda::lease::Lease& lease) {
  dannan::net::Writer out;
  dagda::lease::encode(out, lease);
  return out.take();
}

std::optional<dagda::lease::Lease> fence_lease(const std::optional<dagda::heads::Register>& fence) {
  if (!fence || fence->tombstone) return std::nullopt;
  try {
    dannan::net::Reader in(fence->value);
    auto lease = dagda::lease::decode_lease(in);
    in.finish();
    return lease;
  } catch (const std::exception&) {
    return std::nullopt;
  }
}

// The epoch a retirement was written under; none when it cannot be read.
std::optional<std::uint64_t> retired_epoch(const std::string& value) {
  try {
    return load(value)["epoch"].as<std::uint64_t>();
  } catch (const std::exception&) {
    return std::nullopt;
  }
}

}  // namespace

bool Threshold::retire(const dagda::lease::Lease& mine, const std::vector<std::string>& nodes) {
  if (nodes.empty()) return false;
  // Dagda's fenced write: the lease still stands, the fence holds no later epoch, and the fence and the retirements go in one commit.
  if (!_store.leases().standing(lease_scope, lease_name, mine).holds) return false;
  const auto read = _store.registers().get_register(_space, fence_key, _deadline);
  if (!read.finished) return false;
  if (!dagda::lease::fence(fence_lease(read.value), mine.epoch).admitted) return false;
  const auto expect = read.value ? dagda::heads::RegisterExpect::at(read.value->version()) : dagda::heads::RegisterExpect::absent();
  std::vector<dagda::heads::RegisterOp> ops{dagda::heads::RegisterOp::put(fence_key, encode_lease(mine), {}, {}, expect)};
  for (const auto& node : nodes) {
    YAML::Node n;
    n["epoch"] = mine.epoch;
    ops.push_back(dagda::heads::RegisterOp::put("retired/" + node, bytes(emit(n))));
  }
  return _store.registers().commit(_space, std::move(ops), _deadline).mutation.finished;
}

std::set<std::string> Threshold::retired() {
  const auto lease = _store.leases().read(lease_scope, lease_name);
  std::set<std::string> nodes;
  for (const auto& [key, stored] : read_all()) {
    if (!key.starts_with("retired/")) continue;
    const auto epoch = retired_epoch(stored.value);
    if (epoch && dagda::lease::fence(lease, *epoch).admitted) nodes.insert(key.substr(8));
  }
  return nodes;
}

std::vector<std::string> Threshold::step(const Wanted& wanted) {
  std::vector<std::string> lines;
  auto all = read_all();
  // Nothing is acted on under an epoch lower than the coordinator lease's.
  const auto lease = _store.leases().read(lease_scope, lease_name);
  const std::uint64_t floor = lease ? lease->epoch : 0;
  const auto value = [&](const std::string& key) -> const std::string* {
    const auto found = all.find(key);
    return found == all.end() ? nullptr : &found->second.value;
  };
  std::optional<ThresholdKey> key;
  if (const auto* k = value("ksk")) key = decode_key(*k);
  // A ceremony the key is already past was closed before, and an old store brought it back: none.
  const auto past = [&](const Ceremony& c) { return key && (c.id <= key->generation || c.from_generation < key->generation); };
  std::optional<Ceremony> ceremony;
  std::optional<Ceremony> closed_before;
  if (const auto* c = value("ceremony")) {
    ceremony = decode_ceremony(*c);
    if (past(*ceremony)) std::swap(ceremony, closed_before);
  }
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
  std::vector<std::string> wanted_holders = wanted.holders;
  std::sort(wanted_holders.begin(), wanted_holders.end());
  wanted_holders.erase(std::unique(wanted_holders.begin(), wanted_holders.end()), wanted_holders.end());
  const auto present = [&](const std::string& node) { return !wanted.absent.count(node); };

  // The coordinator retires a holder gone for good, on the majority's view
  // (Decision 67): this node on the majority side, the holder absent here,
  // and more than half the holders, each present, reporting it gone.
  // Retirements written under an older lease are weighed again, as new.
  if (wanted.coordinator_epoch && wanted.lease) {
    std::map<std::string, std::size_t> reports;
    for (const auto& reporter : wanted_holders) {
      const auto* r = value("gone/" + reporter);
      if (r == nullptr || !present(reporter)) continue;
      try {
        for (const auto& g : load(*r)["gone"].as<std::vector<std::string>>()) ++reports[g];
      } catch (const std::exception&) {
        // A report that cannot be read counts for nothing.
      }
    }
    std::set<std::string> standing;
    std::vector<dagda::heads::RegisterOp> lifted;
    for (const auto& [register_key, stored] : all) {
      if (!register_key.starts_with("retired/")) continue;
      const std::string node = register_key.substr(8);
      const auto epoch = retired_epoch(stored.value);
      const bool admitted = epoch && *epoch >= wanted.lease->epoch;
      const bool back = std::binary_search(wanted_holders.begin(), wanted_holders.end(), node) && present(node);
      if (admitted && !back)
        standing.insert(node);
      else
        lifted.push_back(dagda::heads::RegisterOp::remove(register_key));
    }
    if (!lifted.empty()) {
      write(std::move(lifted), "a retirement's end");
      lines.push_back("retirements lifted: a node retired is back, or its retirement is weighed again under this lease");
    }
    std::vector<std::string> retiring;
    // Retired only on Dannan's majority view and when more than half of the holders, the roster's
    // sealers, present or not, have reports naming it, counting reports from present holders alone.
    if (wanted.majority)
      for (const auto& node : wanted_holders)
        if (!present(node) && !standing.count(node) && reports[node] * 2 > wanted_holders.size()) retiring.push_back(node);
    if (!retiring.empty()) {
      std::string list;
      for (const auto& r : retiring) list += (list.empty() ? "" : ", ") + r;
      lines.push_back(retire(*wanted.lease, retiring) ? "retired for good, on the majority's view: " + list
                                                      : "not retired, the lease no longer standing: " + list);
    }
    all = read_all();
  }
  std::set<std::string> retired_now;
  for (const auto& [register_key, stored] : all) {
    if (!register_key.starts_with("retired/")) continue;
    const auto epoch = retired_epoch(stored.value);
    if (epoch && *epoch >= floor) retired_now.insert(register_key.substr(8));
  }
  std::vector<std::string> holders;
  for (const auto& h : wanted_holders)
    if (!retired_now.count(h)) holders.push_back(h);
  const auto box_of = [&](const std::string& node) -> std::optional<std::array<std::uint8_t, 32>> {
    const auto* b = value("box/" + node);
    if (b == nullptr) return std::nullopt;
    const auto octets = from_hex(*b);
    if (octets.size() != 32) return std::nullopt;
    std::array<std::uint8_t, 32> out{};
    std::copy(octets.begin(), octets.end(), out.begin());
    return out;
  };

  // The coordinator: opens and closes ceremonies, and asks for signatures.
  if (wanted.coordinator_epoch) {
    const std::uint64_t epoch = *wanted.coordinator_epoch;
    // A key of the holders wanted whose t is not the one for their number is re-shared to it only when
    // the operator allows it (dnssec.resize_key): installing this version does not re-size a live key.
    const bool resized = key && key->t != threshold_for(holders.size());
    if (closed_before) {
      write(ending(all, closed_before->id), "a closed ceremony's removal");
      lines.push_back("ceremony " + std::to_string(closed_before->id) + " removed: the key is past it, at generation " + std::to_string(key->generation));
    }
    if (ceremony && std::any_of(ceremony->members.begin(), ceremony->members.end(),
                                [&](const std::string& m) { return std::find(holders.begin(), holders.end(), m) == holders.end(); })) {
      write(ending(all, ceremony->id), "the ceremony's end");
      lines.push_back("ceremony " + std::to_string(ceremony->id) + " abandoned: a member is no longer here");
      ceremony.reset();
    } else if (!ceremony && !holders.empty() && (!key || key->holders != holders || (resized && wanted.resize_key))) {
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
    } else if (!ceremony && resized) {
      lines.push_back("the key is " + std::to_string(key->t) + " of " + std::to_string(key->holders.size()) + ", not " +
                      std::to_string(threshold_for(holders.size())) + ": it is re-shared once dnssec.resize_key allows it");
    } else if (ceremony) {
      // Closed once every dealing is there and every member's share checks.
      std::vector<std::vector<frost::Element>> commitments;
      std::vector<std::string> missing;
      for (const auto& dealer : ceremony->dealers) {
        const auto* d = value("dkg/" + std::to_string(ceremony->id) + "/" + dealer);
        if (d == nullptr) {
          missing.push_back("a dealing from " + dealer);
          continue;
        }
        std::vector<frost::Element> c;
        for (const auto& e : load(*d)["commitments"]) c.push_back(element_of(e.as<std::string>()));
        commitments.push_back(std::move(c));
      }
      ThresholdKey made{ceremony->id, {}, ceremony->t, ceremony->members, {}};
      for (const auto& member : ceremony->members) {
        const auto* h = value("held/" + member);
        if (h == nullptr || load(*h)["generation"].as<std::uint64_t>() != ceremony->id) {
          missing.push_back("the share of " + member);
          continue;
        }
        made.public_shares[member] = element_of(load(*h)["public"].as<std::string>());
      }
      if (!missing.empty()) {
        std::string list;
        for (const auto& m : missing) list += (list.empty() ? "" : ", ") + m;
        lines.push_back("ceremony " + std::to_string(ceremony->id) + " waits for " + list);
      } else {
        std::vector<frost::Element> constants;
        for (const auto& c : commitments) constants.push_back(c.front());
        made.group_key = frost::add_elements(constants);
        bool sound = !key || ceremony->from_generation == 0 || made.group_key == key->group_key;
        for (const auto& member : ceremony->members)
          sound = sound && frost::public_share(*frost_id(ceremony->members, member), commitments) == made.public_shares[member];
        auto ops = ending(all, ceremony->id);
        if (sound) {
          ops.push_back(dagda::heads::RegisterOp::put("ksk", bytes(encode(made))));
          // No share of a past generation is left with a node that is not a holder now (Decision 67).
          for (const auto& [register_key, stored] : all) {
            const bool held = register_key.starts_with("held/");
            if (!held && !register_key.starts_with("gone/")) continue;
            const std::string node = register_key.substr(5);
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
        const auto* s = value("rrsig/" + zone);
        const std::optional<SignedKeySet> current = s ? std::optional(decode_signed(*s)) : std::nullopt;
        const std::uint32_t half = (wanted.window.expiration - wanted.window.inception) / 2;
        const auto lasts = [&](std::uint32_t expiration) { return expiration >= wanted.window.inception + half; };
        const bool needed = !current || current->dnskeys != desired || !lasts(current->expiration);
        const auto* r = value("sign/" + zone);
        std::optional<Request> request = r ? std::optional(decode_request(*r)) : std::nullopt;
        // A request whose chosen signers have not all answered in time is asked again, so one gone silent holds nothing up.
        const bool stalled = request && !request->set.empty() && wanted.now != 0 && request->asked != 0 && wanted.now > request->asked + answer_within;
        if (needed && (!request || request->dnskeys != desired || request->generation != key->generation || !lasts(request->expiration) || stalled)) {
          request = Request{random_id(), epoch, key->generation, desired, wanted.window.inception, wanted.window.expiration, wanted.ttl, {}, wanted.now};
          write({dagda::heads::RegisterOp::put("sign/" + zone, bytes(encode(*request)))}, "a signing request");
          lines.push_back(stalled ? "asked again for the DNSKEY set of " + zone + ": a chosen holder did not answer in time"
                                  : "asked the key's holders to sign the DNSKEY set of " + zone);
          continue;
        }
        if (!request) continue;
        // One nothing needs, brought back by an old store: answered, it would put an older signature over a good one.
        if (!needed) {
          write({dagda::heads::RegisterOp::remove("sign/" + zone)}, "a signing request's removal");
          continue;
        }
        // Round one's commitments; the first t chosen.
        std::vector<frost::Commitment> commitments;
        for (const auto& holder : key->holders) {
          const auto* c = value("commit/" + zone + "/" + holder);
          if (c == nullptr) continue;
          const YAML::Node n = load(*c);
          if (n["request"].as<std::string>() != request->id) continue;
          commitments.push_back({*frost_id(key->holders, holder), element_of(n["hiding"].as<std::string>()), element_of(n["binding"].as<std::string>())});
        }
        if (request->set.empty()) {
          if (commitments.size() < key->t) {
            lines.push_back("the DNSKEY set of " + zone + " waits for " + std::to_string(key->t) + " holders; " + std::to_string(commitments.size()) +
                            " have answered");
            continue;
          }
          std::sort(commitments.begin(), commitments.end(), [](const auto& a, const auto& b) { return a.id < b.id; });
          for (std::size_t i = 0; i < key->t; ++i) request->set.push_back(key->holders[commitments[i].id - 1]);
          write({dagda::heads::RegisterOp::put("sign/" + zone, bytes(encode(*request)))}, "the signers chosen");
          continue;
        }
        // Round two: every chosen signer's share, checked, then the aggregate.
        std::vector<frost::Commitment> chosen;
        std::map<std::uint32_t, frost::Scalar> parts;
        const auto message = to_sign(*origin, *request, key->dnskey());
        bool complete = true;
        for (const auto& signer : request->set) {
          const auto id = *frost_id(key->holders, signer);
          const auto c = std::find_if(commitments.begin(), commitments.end(), [id](const auto& x) { return x.id == id; });
          const auto* p = value("part/" + zone + "/" + signer);
          if (c == commitments.end() || p == nullptr || load(*p)["request"].as<std::string>() != request->id) {
            complete = false;
            continue;
          }
          chosen.push_back(*c);
          parts[id] = scalar_of(load(*p)["share"].as<std::string>());
        }
        if (!complete) continue;
        bool sound = true;
        for (const auto& [id, part] : parts)
          sound = sound && frost::verify_share(id, key->public_shares.at(key->holders[id - 1]), part, message, chosen, key->group_key);
        std::vector<dagda::heads::RegisterOp> ops{dagda::heads::RegisterOp::remove("sign/" + zone)};
        for (const auto& holder : key->holders) {
          ops.push_back(dagda::heads::RegisterOp::remove("commit/" + zone + "/" + holder));
          ops.push_back(dagda::heads::RegisterOp::remove("part/" + zone + "/" + holder));
        }
        if (sound) {
          const auto signature = frost::aggregate(chosen, message, key->group_key, parts);
          sound = frost::verify(key->group_key, message, signature);
          dns::Rrsig rrsig = rrsig_fields(*origin, *request, key->dnskey());
          rrsig.signature.assign(signature.begin(), signature.end());
          if (sound)
            ops.push_back(
                dagda::heads::RegisterOp::put("rrsig/" + zone, bytes(encode(SignedKeySet{request->dnskeys, dns::rrsig_rdata(rrsig), request->expiration}))));
        }
        write(std::move(ops), "the signed DNSKEY set");
        lines.push_back(sound ? "the DNSKEY set of " + zone + " is signed by the key-signing key"
                              : "the signature of the DNSKEY set of " + zone + " did not hold: asked again");
      }
    }
    all = read_all();
    if (const auto* c = value("ceremony")) {
      ceremony = decode_ceremony(*c);
      if (past(*ceremony)) ceremony.reset();
    }
  }

  // A member: deals, takes its share, and signs what it is asked to.
  if (ceremony && ceremony->epoch >= floor) {
    const std::string id = std::to_string(ceremony->id);
    const bool is_dealer = std::find(ceremony->dealers.begin(), ceremony->dealers.end(), _node) != ceremony->dealers.end();
    if (is_dealer && value("dkg/" + id + "/" + _node) == nullptr) {
      std::optional<frost::Scalar> constant;
      std::uint32_t dealer_id = *frost_id(ceremony->dealers, _node);
      bool can_deal = true;
      if (ceremony->from_generation != 0) {
        const auto old = my_share(all, ceremony->from_generation);
        if (!key || !old) {
          can_deal = false;
          lines.push_back("ceremony " + id + ": this node cannot deal, holding no share of generation " + std::to_string(ceremony->from_generation));
        } else {
          // A re-sharing: t of the old holders deal what they hold, by their old identifiers.
          std::vector<std::uint32_t> old_ids;
          for (const auto& d : ceremony->dealers) old_ids.push_back(*frost_id(key->holders, d));
          dealer_id = *frost_id(key->holders, _node);
          constant = frost::multiply(frost::interpolating_value(old_ids, dealer_id), *old);
        }
      }
      std::vector<std::uint32_t> recipients;
      for (std::size_t i = 0; i < ceremony->members.size(); ++i) recipients.push_back(static_cast<std::uint32_t>(i + 1));
      for (const auto& member : ceremony->members)
        if (!box_of(member)) can_deal = false;
      if (can_deal) {
        const frost::Dealing dealing = frost::deal(dealer_id, ceremony->t, recipients, ceremony_context(ceremony->id), constant);
        YAML::Node n;
        n["dealer"] = dealing.dealer;
        for (const auto& c : dealing.commitments) n["commitments"].push_back(to_hex(c));
        n["r"] = to_hex(dealing.proof_r);
        n["z"] = to_hex(dealing.proof_z);
        for (const auto& [recipient, share] : dealing.shares) {
          const auto& member = ceremony->members[recipient - 1];
          n["shares"][member] = to_hex(seal(share, *box_of(member)));
        }
        write({dagda::heads::RegisterOp::put("dkg/" + id + "/" + _node, bytes(emit(n)))}, "this node's dealing");
        lines.push_back("ceremony " + id + ": this node dealt");
        all = read_all();
      }
    }
    const auto my_id = frost_id(ceremony->members, _node);
    const auto* held = value("held/" + _node);
    const bool have = held != nullptr && load(*held)["generation"].as<std::uint64_t>() == ceremony->id;
    if (my_id && !have) {
      std::vector<frost::Scalar> received;
      bool complete = true;
      bool sound = true;
      for (const auto& dealer : ceremony->dealers) {
        const auto* d = value("dkg/" + id + "/" + dealer);
        if (d == nullptr) {
          complete = false;
          break;
        }
        const YAML::Node n = load(*d);
        frost::Dealing dealing;
        dealing.dealer = n["dealer"].as<std::uint32_t>();
        for (const auto& c : n["commitments"]) dealing.commitments.push_back(element_of(c.as<std::string>()));
        dealing.proof_r = element_of(n["r"].as<std::string>());
        dealing.proof_z = scalar_of(n["z"].as<std::string>());
        const auto share = n["shares"][_node] ? unseal(from_hex(n["shares"][_node].as<std::string>()), _box) : std::nullopt;
        if (!share || !frost::check_proof(dealing, ceremony_context(ceremony->id)) || !frost::check_share(*my_id, *share, dealing.commitments)) {
          sound = false;
          lines.push_back("ceremony " + id + ": the dealing of " + dealer + " does not hold");
          continue;
        }
        received.push_back(*share);
      }
      if (complete && sound) {
        const frost::Scalar share = frost::add_scalars(received);
        YAML::Node n;
        n["generation"] = ceremony->id;
        n["public"] = to_hex(frost::base_times(share));
        n["sealed"] = to_hex(seal(share, _box.public_key));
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
      held != nullptr && !(key && frost_id(key->holders, _node)) && !(ceremony && frost_id(ceremony->members, _node))) {
    write({dagda::heads::RegisterOp::remove("held/" + _node)}, "this node's past share");
    lines.push_back("this node is no holder of the key, and its past share is removed");
    all = read_all();
  }

  if (key) {
    // The ceremony closed: the share before it goes.
    if (const auto* held = value("held/" + _node)) {
      const YAML::Node n = load(*held);
      if (n.IsMap() && n["previous"] && n["generation"].as<std::uint64_t>(0) == key->generation)
        write({dagda::heads::RegisterOp::put("held/" + _node, bytes(emit(alone(n))))}, "this node's share");
    }
    const auto my_id = frost_id(key->holders, _node);
    const auto share = my_id ? my_share(all, key->generation) : std::nullopt;
    for (const auto& [register_key, stored] : all) {
      if (!share || !register_key.starts_with("sign/")) continue;
      const std::string zone = register_key.substr(5);
      const Request request = decode_request(stored.value);
      if (request.epoch < floor || request.generation != key->generation) continue;
      const auto* c = value("commit/" + zone + "/" + _node);
      // Committed to this request already, from this process: its nonces are here, or spent.
      const bool committed = c != nullptr && load(*c)["request"].as<std::string>() == request.id && _nonces.count(zone) && _nonces.at(zone).first == request.id;
      if (!committed) {
        const frost::RoundOne round = frost::commit(*my_id, *share);
        _nonces[zone] = {request.id, round.nonces};
        YAML::Node n;
        n["request"] = request.id;
        n["hiding"] = to_hex(round.commitment.hiding);
        n["binding"] = to_hex(round.commitment.binding);
        write({dagda::heads::RegisterOp::put("commit/" + zone + "/" + _node, bytes(emit(n)))}, "this node's commitment");
        continue;
      }
      if (std::find(request.set.begin(), request.set.end(), _node) == request.set.end()) continue;
      const auto* p = value("part/" + zone + "/" + _node);
      if (p != nullptr && load(*p)["request"].as<std::string>() == request.id) continue;
      std::vector<frost::Commitment> chosen;
      for (const auto& signer : request.set) {
        const auto* sc = value("commit/" + zone + "/" + signer);
        if (sc == nullptr) break;
        const YAML::Node n = load(*sc);
        chosen.push_back({*frost_id(key->holders, signer), element_of(n["hiding"].as<std::string>()), element_of(n["binding"].as<std::string>())});
      }
      const auto origin = dns::Name::from_text(zone);
      auto& nonces = _nonces.at(zone).second;
      if (chosen.size() != request.set.size() || !origin || !nonces) continue;
      const auto part = frost::sign(*my_id, *share, *nonces, to_sign(*origin, request, key->dnskey()), chosen, key->group_key);
      nonces.reset();  // a nonce signs once
      YAML::Node n;
      n["request"] = request.id;
      n["share"] = to_hex(part);
      write({dagda::heads::RegisterOp::put("part/" + zone + "/" + _node, bytes(emit(n)))}, "this node's signature share");
      lines.push_back("signed its part of the DNSKEY set of " + zone);
    }
  }
  return lines;
}

Threshold::Wanted wanted_from(const RosterView& view) {
  Threshold::Wanted wanted;
  const std::set<std::string> sealers(view.sealers.begin(), view.sealers.end());
  const std::set<std::string> active(view.active.begin(), view.active.end());
  std::set<std::string> holders;
  for (const auto& m : view.members)
    if (sealers.count(m)) holders.insert(m);
  wanted.holders.assign(holders.begin(), holders.end());
  for (const auto& h : holders) {
    if (active.count(h)) continue;
    wanted.absent.insert(h);
    const auto gone_for = view.absent_for.find(h);
    if (gone_for != view.absent_for.end() && gone_for->second > view.retire_after) wanted.gone.insert(h);
  }
  return wanted;
}

}  // namespace manannan::daemon
