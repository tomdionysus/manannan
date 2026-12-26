//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The zone's key-signing key as a threshold key (spec section 6): any t of
// its n holders sign together, and no node ever holds the key.
//
// The ceremony runs through the register space manannan/keys, one step at a
// time on every node, with no node waiting on another:
// - kem/<node>: each node's sealing public key (sealing.h), derived from
//   its custody, that shares are sealed to. 0.5's box/<node>, its X25519
//   key, is left where it is and no longer read.
// - ceremony: a key generation, or a re-sharing when the holders change,
//   opened by the coordinator: its id, the coordinator's lease epoch, the
//   members (the scheme's identifiers 1..n in node id order), t and the
//   dealers. No id is used twice. One the key is already past came back from
//   an old store: no member takes it up, and the coordinator removes it.
// - deal/<ceremony>/<node>: a dealer's published part, and what it sends
//   each member, sealed to that member.
// - held/<node>: a member's share, sealed to itself, and its public share;
//   one sealed in an older form is sealed again in the current one at the
//   member's next step. Until the ceremony that gave it closes, the share of
//   the key in use is kept beside it ("previous"): an abandoned ceremony
//   costs no holder its share.
// - ksk: the key once every member's share checks: its generation, group
//   key, t, and each holder's public share. At its close, the shares of
//   every node that is not a holder go, so no past generation's share is
//   left to rebuild the key with.
// - gone/<node>: the holders a node has not heard from for longer than the
//   retirement window, its own report.
// The holders retired for good are not in this space, which takes a write on
// any side of a split: they are one register the cluster agrees on
// (retired_name), each with the coordinator's epoch, and the latest epoch any
// was written under, so a coordinator another has followed retires nobody. A
// node retired that comes back is a holder again, by a re-sharing, as a new one.
// - sign/<zone>: the coordinator's request to sign a DNSKEY set, with the
//   RRSIG's fields; round1/<zone>/<node> and round2/<zone>/<node>: the
//   commitments and signature parts of the holders the coordinator chose,
//   one for each RRset signed: the DNSKEY set, and the CDS and CDNSKEY sets
//   derived from its key-signing keys (RFC 7344 section 4.1: these are
//   signed by a key in both the DNSKEY and the DS set). Each holder derives
//   the CDS and CDNSKEY sets itself, so a request signs nothing else;
//   rrsig/<zone>: the DNSKEY set and the three aggregate RRSIGs, with the
//   coordinator's epoch and a round, one more than the round stored there
//   (a new coordinator goes on from it), which orders signed sets.
//
// The scheme is the ThresholdScheme port (threshold_scheme.h): every value
// of its is opaque octets here. The round registers were commit/, part/
// and dkg/ in 0.5.0, in FROST's own fields; the new names keep a 0.5.0 node
// and this one from reading each other's rounds.
//
// The coordinator is whichever node holds the Dagda lease "coordinator" in
// scope "manannan/dnssec"; everything it writes carries its epoch, and a
// member acts on nothing written under an epoch lower than the lease's.
// Nonces live in memory only: a restarted member answers the next request.
#pragma once
#include <dagda/context.h>

#include <array>
#include <boost/asio/any_io_executor.hpp>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "dagda/lease/lease.h"
#include "dannan/crypto/ports.h"
#include "manannan/daemon/agreed_registers.h"
#include "manannan/daemon/key_set.h"
#include "manannan/daemon/late.h"
#include "manannan/daemon/sealing.h"
#include "manannan/daemon/store.h"
#include "manannan/daemon/threshold_scheme.h"
#include "manannan/dns/dnssec.h"

namespace manannan::daemon {

// The key-signing key, as the store holds it once made.
struct ThresholdKey {
  std::uint64_t generation = 0;
  std::vector<std::uint8_t> group_key;
  std::uint32_t t = 0;
  std::vector<std::string> holders;                                // node ids; the scheme's identifier = index + 1
  std::map<std::string, std::vector<std::uint8_t>> public_shares;  // by node id
  // The scheme's DNSKEY algorithm: not stored, filled in from the scheme.
  std::uint8_t algorithm = 0;

  // The DNSKEY RDATA of the group key (SEP).
  std::vector<std::uint8_t> dnskey() const;
};

// How large the key is (Decision 67): one holder on one or two nodes, so a
// holder lost for good never strands the key; a majority from three, so
// neither a lost holder nor a single compromised one is the key.
std::uint32_t threshold_for(std::size_t nodes);

struct RosterView;

class Threshold {
 public:
  static constexpr const char* space = spaces::keys.name;
  static constexpr const char* lease_scope = "manannan/dnssec";
  static constexpr const char* lease_name = "coordinator";
  static constexpr const char* retired_name = "dnssec/retired";

  // `sealer`: this node's, that seals the shares. `scheme`: the threshold
  // signature scheme the key is made and signed with. `entropy`: the
  // root's, for each signing request's ID. `sha256`: the CDS digest.
  // `agreed`: where the retirements are agreed on; none (manannan-keycheck,
  // which has only a store): nobody is retired. All outlive this.
  Threshold(Store& store, std::string node, const Sealer& sealer, const ThresholdScheme& scheme, dannan::crypto::Entropy& entropy,
            const dannan::crypto::Hash& sha256, AgreedRegisters* agreed, std::chrono::milliseconds deadline = std::chrono::seconds(30));

  // Opens the space; it writes nothing.
  void open();
  // The space open() opened, for a reader of the same store (manannan-keycheck).
  const dagda::heads::SpaceId& space_id() const { return _space; }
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
    // Whether this node is on the majority side of the agreed roster: off it,
    // a coordinator_epoch writes nothing (Decision 139).
    bool majority = false;
    // How many members the agreed roster has: every majority is of them. None
    // known, none counted, so no read is a majority's.
    std::size_t agreed_members = 0;
    std::map<std::string, std::vector<std::vector<std::uint8_t>>> key_sets;  // zone origin -> zone-signing DNSKEYs
    dns::SignatureWindow window;
    // Each zone's TTL, which its DNSKEY, CDS and CDNSKEY sets are served and
    // signed at; `ttl` for a zone not named.
    std::map<std::string, std::uint32_t> ttls;
    std::uint32_t ttl = 3600;
    // Unix seconds now; a request whose chosen signers have not all answered
    // ten minutes after it was asked is asked again. None: never.
    std::uint32_t now = 0;
  };

  // One step of this node's part, as coordinator and as member. Returns
  // what it did and what it waits for, a line each, for the log.
  std::vector<std::string> step(const Wanted& wanted);

  // The holders retired, each with the epoch it was retired under, and the
  // latest epoch any change to them was made under.
  struct Retirements {
    std::uint64_t epoch = 0;
    std::map<std::string, std::uint64_t> nodes;
  };
  // Retires `nodes` under the coordinator's lease `mine`: agreed only if the
  // lease still stands and none was retired under a later epoch. Whether it was.
  bool retire(const dagda::lease::Lease& mine, const std::vector<std::string>& nodes);
  // The nodes retired under an epoch the lease record admits; where no
  // majority is reached, as this node last read them.
  std::set<std::string> retired();

  // What becomes of a held/ register brought back late (late.h). Kept: a
  // holder's share of the key in use. Dropped: one of an earlier generation,
  // or of a node retired or no holder, since enough of those rebuild the key.
  // Asked: one of a key this node cannot read, or later than it. Throws while
  // the space, or who is retired, cannot be read as the cluster has it.
  LateVerdict late_share(const std::string& register_key, const std::string& value);

  // An operator's ask to retire a holder (Decisions 132, 134): the
  // coordinator retires it only on yes answers to this ask's id from more
  // than half of the key's holders, each written by the node it names.
  struct RetireAsk {
    std::string node;
    std::string id;
    std::uint32_t expires = 0;          // Unix seconds; lifted past it
    std::vector<std::string> answered;  // the holders that said yes
    std::vector<std::string> waiting;   // the holders that have not, the node itself left out
    std::size_t needed = 0;             // yes answers it takes
  };
  // Why an ask is refused: "no_key", "not_a_holder", "this_node" or "asked".
  struct RetireRefused : std::runtime_error {
    RetireRefused(std::string code_of, const std::string& why) : std::runtime_error(why), code(std::move(code_of)) {}
    std::string code;
  };
  // Asks for `node` to be retired, until `expires`; throws RetireRefused.
  RetireAsk ask_retire(const std::string& node, std::uint32_t expires);
  // The asks standing, by node.
  std::vector<RetireAsk> retire_asks();
  // Whether the operator may forget `node` from the agreed roster, unfenced
  // (Decision 138): only when it has been unheard for longer than
  // view.retire_after and no ask to retire it can pass, as with two holders.
  // Throws RetireRefused: "this_node", "not_a_member", "heard" or "can_pass".
  void forgettable(const std::string& node, const RosterView& view);

  // The key, when there is one that can be read.
  std::optional<ThresholdKey> key();
  // The signed DNSKEY set of `zone`, when there is one that can be read.
  std::optional<SignedKeySet> signed_set(const std::string& zone);
  // Whether this node holds a share of the current key.
  bool holds_share();
  // The nodes that have published a sealing key.
  std::vector<std::string> sealers();
  // Their sealing public keys, by node id; one that cannot be read is left out.
  std::map<std::string, Sealer::Octets> sealing_keys();
  // Every signed DNSKEY set, by zone.
  std::map<std::string, SignedKeySet> signed_sets();
  // Adds to `counts` the form of each share this node holds, as `sealing` opens it.
  void count_forms(const Sealing& sealing, OlderForms& counts);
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
  std::optional<ThresholdScheme::Secret> my_share(const std::map<std::string, Stored>& all, std::uint64_t generation);
  // Seals this node's held share again when it is in an older form; whether it did.
  bool reseal_held(const std::map<std::string, Stored>& all);
  // The key; none when it does not decode, or its threshold is not from 1 to its holders, a holder is named
  // twice or one has no public share.
  std::optional<ThresholdKey> decode_key(const std::string& value) const;
  // An ask's answers as `all` holds them, counted against `holders`.
  RetireAsk ask_state(const std::map<std::string, Stored>& all, const std::string& node, const std::string& id, std::uint32_t expires,
                      const std::vector<std::string>& holders) const;

  // Changes the retirements under `epoch`, unless a later one has changed them. Whether it did.
  bool change_retirements(std::uint64_t epoch, const std::function<void(Retirements&)>& edit);
  // The retirements a majority holds; none reached, those last read here.
  Retirements read_retirements();

  Store& _store;
  std::string _node;
  const Sealer& _sealer;
  const ThresholdScheme& _scheme;
  dannan::crypto::Entropy& _entropy;
  const dannan::crypto::Hash& _sha256;
  AgreedRegisters* _agreed;
  std::chrono::milliseconds _deadline;
  std::mutex _retirements_mutex;  // steps and the admin API's readers
  Retirements _retirements;       // as last read or changed here
  dagda::heads::SpaceId _space{};
  // Round one's nonces, by zone and request id, one for each RRset signed:
  // in memory only, and none once they have signed.
  std::map<std::string, std::pair<std::string, std::optional<std::vector<ThresholdScheme::Secret>>>> _nonces;
  std::optional<std::uint64_t> _watch;
};

// What a node sees of the cluster, for the holders a step wants: the agreed
// roster, who is reachable, who has published a sealing key, and how long
// each member not reachable has been gone.
struct RosterView {
  std::vector<std::string> members;
  std::vector<std::string> active;
  std::vector<std::string> sealers;
  // The members that serve DNS, those that refuse DNSSEC signing, and those
  // retired for good.
  std::vector<std::string> serving;
  std::set<std::string> refusing;
  std::set<std::string> retired;
  std::map<std::string, std::chrono::milliseconds> absent_for;
  std::chrono::milliseconds retire_after{std::chrono::hours(24)};
};

// The advert a node refusing "dnssec.sign" carries in its roster record: no
// coordinator chooses it to hold a share.
inline constexpr const char* refuses_signing_advert = "manannan/refuses-signing";

// The fewest holders that both resist the theft of one share and survive the loss of one holder.
inline constexpr std::size_t holders_wanted = 3;

// The holders (Decisions 67, 73), by membership, present or not: the roster's
// serving members with a sealing key, topped up to holders_wanted by its
// other members with one in node-id order; never one refusing DNSSEC signing
// or retired. The absent are holders not reachable, and gone those absent for
// longer than retire_after.
Threshold::Wanted wanted_from(const RosterView& view);

// What the members say in their roster records (peer input): who serves the
// zones and who refuses DNSSEC signing. An advert counts only when its value
// is exactly "1"; any other value counts as absent and is named in `lines`.
struct Said {
  std::set<std::string> serving;
  std::set<std::string> refusing;
  std::vector<std::string> lines;
};
// `adverts` is each member's adverts, by node id, as its roster record holds them.
Said said_of(const std::map<std::string, std::map<std::string, std::string>>& adverts);

// Whether a zone load whose key sets were `now` asks for one more, so the
// step that went by the sets before sees these: only when they changed, and
// at most most_follow_ups times in a row; a load whose sets match the last
// ends the run. Stopped at the bound while the sets still change, it names
// the zones whose sets changed, once a run, through unsettled().
class KeySetFollowUp {
 public:
  using KeySets = std::map<std::string, std::vector<std::vector<std::uint8_t>>>;
  static constexpr int most_follow_ups = 4;
  bool after(const KeySets& now);
  // The zones to warn of, once: empty but for the load that first met the bound.
  std::vector<std::string> unsettled();

 private:
  KeySets _last;  // none before the first load
  int _run = 0;
  bool _warned = false;
  std::vector<std::string> _unsettled;
};

}  // namespace manannan::daemon
