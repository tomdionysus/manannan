//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The zone's key-signing key as a threshold key (spec section 6): any t of
// its n holders sign together, and no node ever holds the key.
//
// The ceremony runs through the register space manannan/keys, one step at a
// time on every node, with no node waiting on another:
// - box/<node>: each node's X25519 public key, derived from its custody,
//   that shares are sealed to.
// - ceremony: a key generation, or a re-sharing when the holders change,
//   opened by the coordinator: its id, the coordinator's lease epoch, the
//   members (FROST identifiers 1..n in node id order), t and the dealers.
// - dkg/<ceremony>/<node>: a dealer's commitments and proof, and each
//   member's share sealed to that member.
// - held/<node>: a member's share, sealed to itself, and its public share.
// - ksk: the key once every member's share checks: its generation, group
//   key, t, and each holder's public share.
// - sign/<zone>: the coordinator's request to sign a DNSKEY set, with the
//   RRSIG's fields; commit/<zone>/<node> and part/<zone>/<node>: round one
//   and two of the holders the coordinator chose; rrsig/<zone>: the DNSKEY
//   set and its aggregate RRSIG, which every node serves.
//
// The coordinator is whichever node holds the Dagda lease "coordinator" in
// scope "manannan/dnssec"; everything it writes carries its epoch, and a
// member acts on nothing written under an epoch lower than the lease's.
// Nonces live in memory only: a restarted member answers the next request.
#pragma once
#include <dagda/context.h>
#include <dagda/lease/lease.h>

#include <array>
#include <boost/asio/any_io_executor.hpp>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "manannan/dns/dnssec.h"
#include "manannan/frost/frost.h"

namespace manannan::daemon {

// A node's sealing key pair (crypto_box), from a 32-octet seed.
struct BoxKeys {
  std::array<std::uint8_t, 32> public_key{};
  std::array<std::uint8_t, 32> secret_key{};

  static BoxKeys from_seed(std::span<const std::uint8_t> seed);
};

// The key-signing key, as the store holds it once made.
struct ThresholdKey {
  std::uint64_t generation = 0;
  frost::Element group_key{};
  std::uint32_t t = 0;
  std::vector<std::string> holders;                     // node ids; FROST identifier = index + 1
  std::map<std::string, frost::Element> public_shares;  // by node id

  // The DNSKEY RDATA of the group key (SEP).
  std::vector<std::uint8_t> dnskey() const;
};

// The key-signing key's record: none yet, one that reads, or one that does
// not, with why. An unreadable key is kept as it is: nothing is signed with
// it and no ceremony replaces it.
struct KeyRecord {
  enum class State { absent, readable, unreadable };
  State state = State::absent;
  std::optional<ThresholdKey> key;  // when readable
  std::string why;                  // when unreadable
};

// A DNSKEY set signed by the threshold key.
struct SignedKeySet {
  std::vector<std::vector<std::uint8_t>> dnskeys;
  std::vector<std::uint8_t> rrsig;  // RRSIG RDATA
  std::uint32_t expiration = 0;
};

// How large the key is (Decision 67): one holder on one or two nodes, so a
// holder lost for good never strands the key; a majority from three, so
// neither a lost holder nor a single compromised one is the key.
std::uint32_t threshold_for(std::size_t nodes);

class Threshold {
 public:
  static constexpr const char* space = "manannan/keys";
  static constexpr const char* lease_scope = "manannan/dnssec";
  static constexpr const char* lease_name = "coordinator";

  Threshold(dagda::Context& store, std::string node, BoxKeys box, std::chrono::milliseconds deadline = std::chrono::seconds(30));

  // Opens the space; it writes nothing.
  void open();
  // Publishes this node's sealing key, unless the store holds it already.
  void publish_sealing_key();

  // What one step should know: whether this node coordinates and under
  // which epoch, the nodes that should hold the key (the agreed roster's,
  // with a sealing key published, present or not), and the DNSKEY set each
  // signed zone should have, with the RRSIG window wanted.
  struct Wanted {
    std::optional<std::uint64_t> coordinator_epoch;
    // The coordinator's lease itself, for a retirement's fenced write; none: nothing is retired.
    std::optional<dagda::lease::Lease> lease;
    std::vector<std::string> holders;
    // The holders not reachable now: a ceremony waits for them, and none of them deals.
    std::set<std::string> absent;
    // The holders this node has not heard from for longer than the retirement window: its report.
    std::set<std::string> gone;
    // Whether this node is on the majority side of the agreed roster.
    bool majority = false;
    // Whether a key whose t is not the one for its holders' number is re-shared to it
    // (dnssec.resize_key, the coordinator's own setting): off, a live key keeps its size.
    bool resize_key = false;
    std::map<std::string, std::vector<std::vector<std::uint8_t>>> key_sets;  // zone origin -> zone-signing DNSKEYs
    dns::SignatureWindow window;
    std::uint32_t ttl = 3600;
    // Unix seconds now; a request whose chosen signers have not all answered
    // ten minutes after it was asked is asked again. None: never.
    std::uint32_t now = 0;
  };

  // One step of this node's part, as coordinator and as member. Returns
  // what it did and what it waits for, a line each, for the log.
  std::vector<std::string> step(const Wanted& wanted);

  // Retires `nodes` under the coordinator's lease `mine`: written only if
  // the lease still stands and the fence holds no later epoch. Whether it was.
  bool retire(const dagda::lease::Lease& mine, const std::vector<std::string>& nodes);
  // The nodes retired under an epoch the lease record admits.
  std::set<std::string> retired();

  // The key's record, in its three states.
  KeyRecord key_record();
  // The key, when its record is there and reads.
  std::optional<ThresholdKey> key();
  // The signed DNSKEY set of `zone`, when there is one that reads.
  std::optional<SignedKeySet> signed_set(const std::string& zone);
  // Whether this node holds a share of the current key, which reads.
  bool holds_share();
  // The nodes that have published a sealing key.
  std::vector<std::string> sealers();
  // Their sealing public keys, by node id; one that cannot be read is left out.
  std::map<std::string, std::array<std::uint8_t, 32>> sealing_keys();
  // Every signed DNSKEY set, by zone.
  std::map<std::string, SignedKeySet> signed_sets();
  // Calls `moved` on `executor` each time the space's head moves here.
  void watch(boost::asio::any_io_executor executor, std::function<void()> moved);
  void unwatch();
  ~Threshold();

 private:
  struct Stored {
    std::string value;
    dagda::heads::RegisterVersion version;
  };
  std::map<std::string, Stored> read_all();
  void write(std::vector<dagda::heads::RegisterOp> ops, const std::string& what);
  std::optional<frost::Scalar> my_share(const std::map<std::string, Stored>& all, std::uint64_t generation);

  dagda::Context& _store;
  std::string _node;
  BoxKeys _box;
  std::chrono::milliseconds _deadline;
  dagda::heads::SpaceId _space{};
  // Round one's nonces, by zone and request id: in memory only, and none
  // once they have signed.
  std::map<std::string, std::pair<std::string, std::optional<frost::Nonces>>> _nonces;
  std::optional<std::uint64_t> _watch;
};

// What a node sees of the cluster, for the holders a step wants: the agreed
// roster, who is reachable, who has published a sealing key, and how long
// each member not reachable has been gone.
struct RosterView {
  std::vector<std::string> members;
  std::vector<std::string> active;
  std::vector<std::string> sealers;
  std::map<std::string, std::chrono::milliseconds> absent_for;
  std::chrono::milliseconds retire_after{std::chrono::hours(24)};
};

// The holders are the roster's members with a sealing key, present or not
// (Decision 67); the absent are those not reachable, and gone those absent
// for longer than retire_after.
Threshold::Wanted wanted_from(const RosterView& view);

}  // namespace manannan::daemon
