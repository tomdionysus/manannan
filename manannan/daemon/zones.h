//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The zones the cluster serves, in Dagda (spec 9.1 and 9.2).
//
// manannan/zones is a register space. "zone/<origin>" holds a zone's
// settings: its SOA's fields but the serial, and its apex NS names; and
// "rrset/<origin>/<owner>/<TYPE>" holds one record set: its TTL and its
// records' RDATA in presentation form. Names are lowercase and absolute;
// <TYPE> is the mnemonic for A, NS, CNAME, SOA, PTR, MX, TXT, AAAA, SRV and
// CAA, and TYPEnnn for every other type, named or not.
// The record set is the unit of change: the later write of a key wins, by
// HLC stamp, so two administrators editing different record sets never
// conflict. Every write of a record set writes its zone's register again,
// so the zone's newest stamp moves with each change, removals included; and,
// in the same commit, "serial/<origin>", the count its SOA serial comes from.
// "keystate/<origin>" holds a signed zone's key records as the threshold key
// signed them (key_set.h, Decision 127): any node writes the later of what it
// holds and what the threshold has signed (Zones::put_key_state), a counted
// change, so the serial moves with the key records; it goes in the same
// change as the zone, or as the zone's DNSSEC turned off.
// What is written to a zone is decided from what was read of it, so its
// register is written only on the version that was read (Zones::change): a
// change made meanwhile on this node is never lost under an older one. Two
// nodes writing at the same moment are not held apart by it: the later stamp
// wins.
//
// Two valid edits can merge into an invalid zone, so the catalog is built
// with a fixed, deterministic repair that every node applies alike, and
// what it dropped is reported:
// - a record set that cannot be read, or that a zone could not hold on its
//   own, is dropped;
// - the apex SOA and NS come only from the zone's register, so they can
//   never be removed: a record set for either at the apex is dropped;
// - a CNAME loses to other data at its name unless it is the later change,
//   when the other data loses to it.
// The SOA serial is the larger of the zone's count and its newest stamp in
// Unix seconds (zone_serial): each change written to the zone raises it, two
// in one second too, and it is never edited by hand (spec 5.4).
//
// A node serves from its own replica: reading never waits for the cluster,
// so a restarted node serves its saved zones at once (spec 5.4).
//
// Journalled (design (f) C, once every member says it keeps the journal):
// one serial names one content on every node. A counted change is written
// first as an entry of "journal/<origin>/", keyed by its serial and the
// SHA-256 of its text, naming the entry before it; its serial is agreed
// second, through the agreed register "zone-serial/<origin>", which then
// names the entry; and it is applied third, by any node, with
// "applied/<origin>" naming the entry applied. A node serves the applied
// serial exactly, never a stamp's seconds, so no serial names content that
// is not there and none is used again for other content. An entry whose
// serial was never agreed is swept once the agreed serial passes it.
#pragma once
#include <dagda/context.h>
#include <dannan/contract/time_source.h>
#include <dannan/crypto/ports.h>

#include <atomic>
#include <boost/asio/any_io_executor.hpp>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "manannan/daemon/agreed_registers.h"
#include "manannan/daemon/key_set.h"
#include "manannan/daemon/late.h"
#include "manannan/daemon/store.h"
#include "manannan/dns/dnssec.h"
#include "manannan/dns/update.h"
#include "manannan/dns/zone.h"

namespace manannan::daemon {

// A rule of a zone's access list (Decision 108, Knot's acl): what it is for
// ("transfer"; notify and update may join), the networks (ADDRESS/PREFIX)
// and the zone's keys (TSIG key names) it matches, each list only when set,
// and whether a match is refused. The first rule that matches decides.
struct AclRule {
  std::string action = "transfer";
  std::vector<std::string> networks;
  std::vector<std::string> keys;
  bool deny = false;

  bool operator==(const AclRule&) const = default;
};

// Where a zone's NOTIFY goes: ADDRESS:PORT ([ADDRESS]:PORT for IPv6), and
// the zone key it is signed with, if any.
struct NotifyTarget {
  std::string address;
  std::string key;

  bool operator==(const NotifyTarget&) const = default;
};

// A zone's settings: the SOA's fields but its serial, and the apex NS names.
struct ZoneSettings;
// The zone keys a zone's acl rules and notify targets name, each once, in order.
std::vector<std::string> named_keys(const ZoneSettings& zone);

struct ZoneSettings {
  std::string primary;  // the SOA's MNAME
  std::string contact;  // the SOA's RNAME, as a name (hostmaster.example.com.)
  std::uint32_t refresh = 3600;
  std::uint32_t retry = 600;
  std::uint32_t expire = 1209600;
  std::uint32_t minimum = 300;  // the negative TTL (RFC 2308 4)
  std::uint32_t ttl = 3600;     // the SOA's and the apex NS's
  std::vector<std::string> ns;
  bool dnssec = false;  // signed, where this node holds the keys
  bool nsec = false;    // denial by NSEC rather than NSEC3
  // Zone transfers out and NOTIFY (Decision 108): no rule that matches, no
  // transfer. A NOTIFY target may transfer, as a rule after the list, only
  // with transfer_from_notify (Knot's automatic-acl). IXFR is answered from
  // the journal unless provide_ixfr is off (every IXFR then answered as AXFR).
  std::vector<AclRule> acl{};
  bool transfer_from_notify = false;
  std::vector<NotifyTarget> notify{};
  bool notify_ns = false;  // NOTIFY to the apex NS hosts too
  bool provide_ixfr = true;

  bool operator==(const ZoneSettings&) const = default;
};

// Whether a DNSKEY set's signature expiring at `expiration` lasts half of
// `window`, the one the coordinator would ask the set to be signed for now:
// the coordinator asks for it to be signed again when it does not, and a
// load says so until it is (Decision 118).
bool key_set_signature_lasts(const dns::SignatureWindow& window, std::uint32_t expiration);

// What this node signs with (spec section 6): its own zone-signing key. The
// key-signing key's signatures come from the zone itself, its keystate
// register (Decision 127), the one path for them (Decision 128): a cluster
// of one or two signs through the ceremony at t=1.
struct SigningKeys {
  std::shared_ptr<const dns::Ed25519Key> zone_signing;
  // SHA-256, for the CDS records' digests (RFC 4509); set with zone_signing.
  const dannan::crypto::Hash* sha256 = nullptr;
  // SHA-1, for NSEC3 (RFC 5155): the relaxation "dnssec.nsec3" (Decision
  // 40). nullptr where it is refused: zones are signed with NSEC whatever
  // their settings ask, and none is served with NSEC3.
  const dannan::crypto::Hash* nsec3_sha1 = nullptr;
  dns::SignatureWindow window;
  // The window the coordinator would ask a DNSKEY set to be signed for now
  // (Threshold::Wanted::window): a signature that does not last half of it
  // is due to be made again (key_set_signature_lasts, Decision 118).
  dns::SignatureWindow key_set_window{};
  // The stored signatures ("sig/..." and "denial/..." keys) a refresh (S4)
  // signs again whatever they hold: the build signs their sets here.
  std::set<std::string> resign{};
};

// A signature a journalled signed zone's entry stores (S3), the value of
// "sig/<origin>/<view>/<owner>/<TYPE>": the RRSIG RDATA the deciding node's
// zone-signing key made, that key's tag, and the SHA-256 of the RRset it
// covers in canonical form (rrset_digest), lowercase hex. The build serves it
// while the digest is the served RRset's, the tag is in the DNSKEY set and it
// lasts past a quarter of the window; otherwise it signs the set itself.
// "denial/<origin>/<view>/<owner>" holds an owner's NSEC or NSEC3 record's
// signature the same way, its digest standing for the record.
struct StoredSignature {
  std::uint16_t key_tag = 0;
  std::string digest;
  std::vector<std::uint8_t> rrsig;

  bool operator==(const StoredSignature&) const = default;
};
std::string signature_key(const std::string& origin, const std::string& view, const std::string& owner, const std::string& type);
// The most stored signatures one refresh change signs again (S4).
constexpr std::size_t refresh_batch = 512;
// How long after a stored signature falls due `node` proposes its refresh,
// in seconds: a hash of the node and the zone, below `interval`, so the
// nodes' refreshes of one zone do not race (any one suffices).
std::uint32_t refresh_stagger(const std::string& node, const std::string& zone, std::chrono::milliseconds interval);
std::string encode_stored_signature(const StoredSignature& signature);
// Throws std::runtime_error for a value that is not one.
StoredSignature decode_stored_signature(const std::string& text);
std::string rrset_digest(const dns::RRset& rrset, const dannan::crypto::Hash& sha256);

// The DNSKEY RDATA a node's zone-signing key publishes, and the
// key-signing key's.
std::vector<std::uint8_t> zone_signing_dnskey(const dns::Ed25519Key& key);
std::vector<std::uint8_t> key_signing_dnskey(const dns::Ed25519Key& key);

// One record set: its owner, type and TTL, and each record's RDATA in
// presentation form ("192.0.2.1", "10 mail.example.com.").
//
// An A or AAAA record set may instead be bound to nodes (spec 8.2): it holds
// no records, and answers with the addresses its nodes last observed. An
// internal record set is answered only to the networks the node names
// internal, and is absent to everyone else (spec 8.4).
// A service record set's members (spec 8.4): the nodes whose roster record
// carries `advert`, following their health advert unless told not to.
struct ServiceBinding {
  std::string advert;
  bool follow_health = true;
  std::uint16_t port = 0;  // SRV's port; 0: the advert's value, a decimal port
  std::uint16_t priority = 0;
  std::uint16_t weight = 0;

  bool operator==(const ServiceBinding&) const = default;
};

struct RecordSet {
  std::string owner;
  std::string type;  // "A", "MX", "TYPE65280"
  std::uint32_t ttl = 300;
  std::vector<std::string> records;
  std::vector<std::string> nodes{};  // node ids, 32 lowercase hex digits
  bool internal = false;
  // An A, AAAA or SRV record set of the nodes offering a service. SRV names
  // each member by its own host name, <first 12 hex digits of its id>.<owner>,
  // whose A and AAAA the zone carries beside it.
  std::optional<ServiceBinding> service{};
  // The view it answers in (spec 8.4), "view/<name>" in the space; none: the
  // default, which a view's own set at the same owner and type replaces.
  std::string view{};
  // What a set bound to nodes or a service resolved to when the materialiser
  // last stored it (Decision 121), as record text: none, never resolved; empty,
  // resolved to nothing. A service SRV set's member hosts beside it, each
  // "<name> <A|AAAA> <rdata>".
  std::optional<std::vector<std::string>> resolved{};
  std::vector<std::string> hosts{};

  bool operator==(const RecordSet&) const = default;
};

// What the build knows of a node, for the record sets bound to it.
struct NodeView {
  std::string ipv4;
  std::string ipv6;
  std::int64_t observed_ns = 0;  // when it observed them, wall nanoseconds
  bool active = false;           // heard of lately, as Dannan's roster says
  bool public_path = false;      // reachable from outside, as Dannan's reachability says
  // Its roster adverts, as text, and its health as Dannan's health advert
  // says: 0 ready, 1 degraded, 2 draining, 3 not ready.
  std::map<std::string, std::string> adverts{};
  std::uint8_t health = 0;
};

// The nodes, by id, and the moment the build is made for.
struct Bindings {
  std::map<std::string, NodeView> nodes;
  std::int64_t now_ns = 0;
  // An address observed longer ago than this is stale.
  std::chrono::nanoseconds stale_after = std::chrono::minutes(30);
  // Build for a transfer (Decision 121): a set bound to nodes or a service
  // answers with what the materialiser stored for it, not live state; one
  // never resolved is left out, and named in Snapshot::unresolved.
  bool from_store = false;
};

// The register values, and back; decode throws std::runtime_error for a
// value that is not one.
std::string encode_zone(const ZoneSettings& zone);
ZoneSettings decode_zone(const std::string& text);
std::string encode_record_set(const RecordSet& set);
// `text` is either form a set is stored in: the YAML of encode_record_set or
// the wire form of encode_record_set_wire. `type` as its key gives it
// (TYPEnnn for a type named since), the set's own the type's mnemonic.
RecordSet decode_record_set(const std::string& owner, const std::string& type, const std::string& text);
// A record set's wire form, its RDATA as DNS carries it, read from its text
// in the zone `origin`: "\0W" and version 1, then the TTL, the flags, the
// view, the nodes, the service and the RDATA, lengths before what they count.
// Throws std::invalid_argument for a set whose records cannot be read.
std::string encode_record_set_wire(const std::string& origin, const RecordSet& set);
// What a record set is stored as in `origin`: its YAML whenever that fits the
// store's bound on a value, which every 0.5 and later node reads; past it, its
// wire form, which holds any set one DNS message carries, when `wire` (every
// member reads it: every_member_reads_wire). Throws RecordSetTooLarge when
// the YAML passes the bound and `wire` is false, or even the wire form does.
std::string stored_value(const std::string& origin, const RecordSet& set, bool wire);

// A zone's serial, from the newest stamp of its registers and the value of its
// "serial/" register (none: one 0.5 wrote, or never changed). In 64 bits, so
// it only grows; the SOA holds its low 32, which RFC 1982 section 3.2 orders
// across the wrap. Throws std::runtime_error for a value that is not a count.
std::uint64_t zone_serial(std::uint64_t newest_stamp, const std::optional<std::string>& counted);

// A register as read from the space.
struct StoredRegister {
  std::string key;
  std::string value;
  std::uint64_t stamp = 0;  // the HLC stamp of its write
  std::string node;         // the writer, to order equal stamps
};

// The catalogs of every zone, and what the repair dropped, each as one line.
struct Snapshot {
  std::shared_ptr<const dns::Catalog> catalog;   // without the internal record sets
  std::shared_ptr<const dns::Catalog> internal;  // with them
  std::vector<std::string> origins;              // the zones served, in order
  std::vector<std::string> repairs;
  // The zones signed with NSEC3, so with SHA-1: each a use of "dnssec.nsec3".
  std::vector<std::string> nsec3_zones{};
  // The zones signed, each with Ed25519: a use of "dnssec.sign" apiece.
  std::vector<std::string> signed_zones{};
  // The RRsets of journalled signed zones signed at the build rather than
  // served from a stored signature (S3), by reason: "none stored", "digest"
  // (the set is not the one signed), "key" (its key is not in the DNSKEY set)
  // and "expiring" (within a quarter of the window of its expiration).
  std::map<std::string, std::uint64_t> signed_at_build{};
  // Each zone that asks for DNSSEC, and every published zone-signing key:
  // the DNSKEY set the key-signing key is to sign.
  std::map<std::string, std::vector<std::vector<std::uint8_t>>> key_sets;
  // The TTL of each of those zones: what its DNSKEY, CDS and CDNSKEY sets are
  // served at, so what the key-signing key signs them for.
  std::map<std::string, std::uint32_t> key_set_ttls;
  // Each view's catalogs, and the networks it answers.
  struct View {
    std::shared_ptr<const dns::Catalog> catalog;
    std::shared_ptr<const dns::Catalog> internal;
    std::vector<std::string> networks;
  };
  std::map<std::string, View> views;
  // The keys of the change batches' records and acknowledgements the build
  // read (batch_key), so a node acknowledges only what it serves.
  std::vector<std::string> batches{};
  // Each zone served with the threshold key's signature over its DNSKEY set
  // (Decision 118): when that runs out, whether the coordinator would sign
  // the set again now and has not (due), and whether it has run out
  // (expired). The zone is served with it either way.
  struct KeySetSignature {
    std::uint32_t expiration = 0;
    bool due = false;
    bool expired = false;

    bool operator==(const KeySetSignature&) const = default;
  };
  std::map<std::string, KeySetSignature> key_set_signatures{};
  // A line for each zone whose key-set signature is due, said at WARN, and
  // for each whose signature has run out, said at ERROR, every load.
  std::vector<std::string> key_set_warnings{};
  std::vector<std::string> key_set_errors{};
  // Built from_store: each dynamic set left out for never having been
  // resolved, as "<owner> <type>".
  std::vector<std::string> unresolved{};
  // Each zone that asks for DNSSEC and holds a key state that reads: the
  // DNSKEY set and the signatures the threshold key made over it (Decision
  // 127), what the zone serves and a zone-signing key roll looks for its next key in.
  std::map<std::string, SignedKeySet> key_states{};
};

// Builds the catalogs from the space's registers, in any order: the same
// registers and bindings give the same catalogs and the same repairs on
// every node. A bound record set answers with the addresses of its nodes
// that are active, reachable from outside and observed within the
// staleness bound; when none is, with every address its nodes last
// observed (law 4: the last known values rather than an empty answer). A
// binding to a node with no address of the family is dropped, and a record
// set left with none is dropped.
//
// A zone whose settings ask for DNSSEC is signed when it holds a key state
// and `keys` has this node's zone-signing key: the DNSKEY, CDS and CDNSKEY
// sets as the key state holds them, with the key-signing key's RRSIGs over
// them, and everything else signed by this node's zone-signing key. Without
// them it is served unsigned, and the repair says why. Its DNSKEY set to be
// signed (Snapshot::key_sets) is every "dnskey/<node>" register's key.
//
// A signed zone's public RRsets are served with their stored signatures
// (StoredSignature) where those hold, and signed here otherwise, counted in
// Snapshot::signed_at_build. With `signatures`, each public set's key is
// entered: with the signature made here, or none for one served as stored.
Snapshot build_snapshot(std::vector<StoredRegister> registers, const Bindings& bindings = {}, const SigningKeys& keys = {},
                        std::map<std::string, std::optional<std::string>>* signatures = nullptr);

// A record set as a removal names it: its owner, type and view.
struct SetKey {
  std::string owner;
  std::string type;
  std::string view{};

  bool operator==(const SetKey&) const = default;
};

// A zone as the API reads it (spec 11.2): its settings and record sets, each
// with the HLC stamp of its register, from which the ETags come. Every change
// to the zone writes its register again, so the zone's stamp moves with each.
struct ZoneState {
  struct Stored {
    RecordSet set;
    std::uint64_t stamp = 0;
  };
  ZoneSettings settings;
  std::uint64_t stamp = 0;
  std::vector<Stored> sets;  // in key order; one that cannot be read is left out
  // While a reseed of the zone is pending here (Decision 114), the serial it
  // proposes, and nothing else: the settings are the defaults, the stamp 0 and
  // the record sets none, since what the reseed is decided from is unproven.
  std::optional<std::uint64_t> reseed_pending{};
};

// The register a record set is stored as in `origin`: its key and value,
// the value as stored_value gives it. Throws std::invalid_argument for a set
// the zone cannot hold on its own.
StoredRegister stored_record_set(const std::string& origin, const RecordSet& set, bool wire);
// The same register with its value always the YAML, however long: what a set
// is, whichever form it is stored in (a change batch's digest is taken over it).
StoredRegister canonical_record_set(const std::string& origin, const RecordSet& set);

// The record set an update's change puts (`change.set` is given): its RDATA
// in presentation form, the zone-file line after owner, TTL, class and type.
RecordSet update_record_set(const dns::UpdateChange& change);

// A record set too long to store. Dagda bounds a register's value at
// RegisterMap::value_max_bytes and refuses a longer one; RDATA in
// presentation form can pass that while its wire form is well within DNS's
// own limit (a TXT string of octets that are escaped, say).
class RecordSetTooLarge : public std::length_error {
 public:
  using std::length_error::length_error;
};

// The zone a write is for is not there.
class NoZone : public std::invalid_argument {
 public:
  explicit NoZone(const std::string& zone) : std::invalid_argument("no zone " + zone) {}
};

// The zone has changed since its caller read it: nothing was written.
class ZoneChanged : public std::runtime_error {
 public:
  explicit ZoneChanged(const std::string& zone) : std::runtime_error("the zone " + zone + " has changed since it was read") {}
};

// What was to be made is there already: nothing was written.
class AlreadyExists : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// The zone has a reseed pending at `serial` (Decision 114): another caller
// is deciding the serial the zone goes on from, and no create, change or
// removal of it is taken until that is decided. Nothing was written.
class ReseedPending : public std::runtime_error {
 public:
  ReseedPending(const std::string& zone, std::uint64_t serial)
      : std::runtime_error("the zone " + zone + " has a reseed pending at serial " + std::to_string(serial)) {}
};

// A change's outcome is not known: its serial was put to the cluster, and
// whether it took effect cannot be read here (the agreement ended unknown,
// or a round may have taken it before the agreed serial moved on or was
// lost, and the chain to it cannot be read). It may have landed, or land
// later. Thrown by Zones::change, which never decides it again.
class MayYetBeAgreed : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// A change took effect, on the agreed chain, but what follows it on this
// node failed: bringing the zone to it here, or what it writes outside the
// zone. Thrown by Zones::change, which never decides it again.
class Landed : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Whether a change was this call's (Zones::change): not, it was, or it took
// effect, on the agreed chain, and whose it is cannot be told (another
// node's identical change may have landed in its place, or this call's own
// landed unseen). A change that took effect is never decided again.
enum class Made { no, yes, unknown };

// One record added to a record set, or removed from it (Decision 170): what a
// plain update is kept as, so that two made apart are both kept.
struct RecordChange {
  std::string key;  // the set's register
  bool add = false;
  std::uint32_t ttl = 0;              // the set's from then on, for an add
  std::int64_t expires_ns = 0;        // when the set's lease runs out, unless it has a later one
  std::vector<std::uint8_t> rdata{};  // in wire form: records are the same when their octets are
  bool held = false;                  // an add of a record the set has: only a node cut off keeps it

  bool operator==(const RecordChange&) const = default;
};

// What one change writes, with its zone's register, in one commit.
struct ZoneChange {
  std::vector<dagda::heads::RegisterOp> ops{};
  std::optional<ZoneSettings> settings{};  // none: those the zone has, as they are
  bool remove = false;                     // the zone's register is removed
  bool counted = true;                     // what the zone answers changes, so its serial is raised
  // The puts (by key) that keep the stamp and node their register holds,
  // only its value and expiry changing (Decision 122): a materialise write,
  // so the conflict order between sets is what it was. Journalled zones only.
  std::set<std::string> keep_stamp{};
  // The stored signatures this change signs again (S4's refresh): a change
  // with these and no ops is journalled, its serial raised, all the same.
  std::set<std::string> resign{};
  // Of changes accepted already, each held to the entry bound then: this
  // entry, with their marks and signatures, is not refused by it.
  bool accepted = false;
  // The same change record by record: what is kept of it, in place of `ops`,
  // when it is accepted rather than decided (Zones::plain_change).
  std::vector<RecordChange> items{};
};

// The journal's text forms (Decision 100). A snapshot is a zone's whole
// content at a serial: its registers in key order, each with its expiry and
// stamp, so the same registers give the same text; its first line names the
// entry it is the state after, or "seed" for one a seeded change chains to.
// An entry is what was applied before it and what it writes. Each parse
// throws std::runtime_error naming what cannot be read.
struct SnapshotBody {
  std::optional<std::string> after;
  std::map<std::string, dagda::heads::Register> registers;
};
std::string snapshot_body(const std::map<std::string, dagda::heads::Register>& registers, const std::optional<std::string>& after);
SnapshotBody parse_snapshot(const std::string& body);

struct JournalEntry {
  std::optional<std::string> prev;  // the entry before it; none: seeded
  enum class Zone { keep, remove, put } zone = Zone::keep;
  std::string settings;  // for put: the zone's register
  std::vector<dagda::heads::RegisterOp> ops;
  std::set<std::string> keep;  // the puts that keep the stamp their register holds (Decision 122)
};
// Throws std::invalid_argument for an op with objects or a condition: a journalled change names neither.
std::string entry_body(const std::optional<std::string>& prev, const ZoneChange& change);
JournalEntry parse_entry(const std::string& body);

// The registers an update's changes write in the zone `origin`: each record
// set put to expire at `expires_ns` (wall nanoseconds), or removed. Throws
// RecordSetTooLarge when any set put would pass the store's bound (stored_value, with `wire`).
std::vector<dagda::heads::RegisterOp> update_writes(const std::string& origin, const std::vector<dns::UpdateChange>& changes, std::int64_t expires_ns,
                                                    bool wire);
// The same changes record by record, from the sets `before` them: the records
// each set loses, then those it gains; for one whose records stay, an add of
// each, its TTL and lease being what changes. Last, an add marked `held` of
// each record `update` adds that its set has already.
std::vector<RecordChange> update_items(const std::string& origin, const dns::RecordSets& before, const std::vector<dns::UpdateChange>& changes,
                                       const dns::Message& update, std::int64_t expires_ns);

// What a batch would cost (spec 9.1 and 11.1): the repairs `origin` would need
// with `puts` written and `removes` removed, later than every register, that
// it does not need now, the sets bound to nodes or a service built with
// `bindings`, the nodes as this node knows them. An empty answer: the batch
// keeps the zone whole.
std::vector<std::string> batch_repairs(std::vector<StoredRegister> registers, const std::string& origin, const std::vector<RecordSet>& puts,
                                       const std::vector<SetKey>& removes, const Bindings& bindings);

// A change batch's record (spec 11.1) is the register "batch/<origin>/<id>",
// written in the batch's own commit and kept for `batch_retention`; what it
// holds is the API's (admin/store_backend.h). Each node that serves the zones
// advertises `serves_advert` in its roster record, and acknowledges each
// batch record its served snapshot was built from as
// "batch/<origin>/<id>/ack/<node>": a batch is in sync when every live
// serving node has acknowledged it (spec 11.1).
constexpr const char* serves_advert = "manannan/serves";
// Every node from 0.6 advertises `reads_wire_advert` ("1") in its roster
// record: it reads a record set stored in wire form. A node before 0.6 reads
// only YAML and would answer as if such a set were not there, so wire form is
// written only when every member of the cluster, live or not, says it reads it.
constexpr const char* reads_wire_advert = "manannan/rrset-wire";
bool every_member_reads_wire(const std::map<std::string, std::map<std::string, std::string>>& adverts);
// Every node from 0.6 advertises `journal_advert` ("1"): it keeps the zones'
// journal and serves the applied serial. Changes are journalled only while
// every member, live or not, says it.
constexpr const char* journal_advert = "manannan/journal";
// Every node from 0.6 advertises `stored_sigs_advert` ("1"): it reads the
// signatures a journalled signed zone's entries store (S3). They are written
// only while every member, live or not, says it.
constexpr const char* stored_sigs_advert = "manannan/stored-sigs";
// The bound on one journal entry's text, in octets: the store takes one commit
// of at most 256 MiB, and an entry's registers are written in hex.
constexpr std::uint64_t journal_entry_max = 128ull << 20;
// A change whose journal entry would pass Journal::entry_octets: refused, with
// nothing written, and counted (Zones::entries_refused_too_large). A seed past
// it is not refused: it is written in parts, as a staged version.
class EntryTooLarge : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};
// Whether every member's roster record holds `advert` as "1"; false for none.
bool every_member_advertises(const std::map<std::string, std::map<std::string, std::string>>& adverts, const char* advert);

// What a node journals its changes with: the agreed registers, SHA-256 for
// the entries' digests, whether every member keeps the journal now, and the
// wall clock a journalled zone's sets expire by (it is served from memory,
// not from the store, which expires its own). Without all four, nothing is
// journalled.
struct Journal {
  AgreedRegisters* agreed = nullptr;
  const dannan::crypto::Hash* sha256 = nullptr;
  std::function<bool()> every_member{};
  const dannan::contract::WallClock* wall = nullptr;
  // A snapshot of a zone is written after each entry whose serial is a
  // multiple of this ("dns.snapshot_entries"), so a node builds from it and a
  // damaged one is passed over for the one before.
  std::uint64_t snapshot_entries = 1000;
  // Or once the entries applied since the last snapshot reach this many
  // octets ("dns.snapshot_octets"), 0 for none.
  std::uint64_t snapshot_octets = 16u << 20;
  // IXFR answers from the versions whose changes, down from the newest
  // snapshot, come to no more octets than this ("dns.journal_octets", Knot's
  // journal-max-usage) and no more changes than this ("dns.journal_depth",
  // Knot's journal-max-depth). An entry holds what it writes, not what it
  // replaced, so the oldest is built from a snapshot at or below it: below
  // the newest such, entries, snapshots, their index and marks are removed.
  std::uint64_t journal_octets = 100u << 20;
  std::uint64_t journal_depth = 20;
  // The steady time a change's deadline is in, and where its wait for a
  // reseed is woken at that deadline. Without both, a change waits for a
  // reseed as long as it is decided.
  const dannan::contract::TimeSource* time = nullptr;
  boost::asio::any_io_executor executor{};
  // The keys this node signs with now, and whether every member reads stored
  // signatures (stored_sigs_advert). With both, a signed zone's change is
  // signed as it is decided, in its own entry (S3): the SOA, the sets put and
  // the denial records it changes. Without them, the build signs everything.
  std::function<SigningKeys()> signing{};
  std::function<bool()> stored_sigs{};
  // The bound on one entry (journal_entry_max by default).
  std::uint64_t entry_octets = journal_entry_max;
  // Names each accepted change (Decision 168). Without it a plain change is
  // decided like any other, so a node cut off refuses it.
  dannan::crypto::Entropy* entropy = nullptr;
  // Whether an agreement can be had now, so that nothing waits out a deadline
  // to number a change where none can be; none: it is always tried.
  std::function<bool()> may_decide{};
};
// A version of a zone, for IXFR (Decision 109): its registers as they stood
// at one serial (zone/, rrset/, keystate/, sig/ and denial/ of the zone,
// serial/ and applied/), and whether that serial names its content alone:
// the zone not signed, or signed as its last change was decided (S3, its
// SOA's signature stored); no set bound to nodes or a service and none that
// expires, whose answers follow live state. `head` is the serial the zone is served at, and `head_fixed`
// the same of it.
struct ZoneVersion {
  std::vector<StoredRegister> registers;
  bool fixed = true;
  std::uint64_t head = 0;
  bool head_fixed = true;
};
constexpr std::chrono::hours batch_retention{24 * 30};
std::string batch_key(const std::string& origin, const std::string& id);
// What a batch commits beside its changes: its id (32 lowercase hex digits)
// and its record.
struct BatchRecord {
  std::string id;
  std::string value;
};
// The acknowledgements `node` owes: each batch record among `keys` (a
// snapshot's batches) that `node` has not acknowledged there, as its
// acknowledgement's key.
std::vector<std::string> owed_acknowledgements(const std::vector<std::string>& keys, const std::string& node);

// The space, through Dagda's registers. Every call waits on the store and
// must not run on an io thread; each throws std::runtime_error with the
// store's reason when it cannot be done, and std::invalid_argument for a
// name, type or zone it cannot use.
// Registers to be written together: each with its value, or none for its removal.
using RegisterWrites = std::map<std::string, std::optional<std::string>>;

class Zones {
 public:
  static constexpr const char* space = spaces::zones.name;

  // How often a change is decided before it is given up, unless the
  // constructor is told otherwise (dns.change_tries).
  static constexpr int default_tries = 8;
  // What follows an agreed change here (settling to it, what it writes
  // outside the zone, the read-back of an outcome not known) has this share
  // of the change's span to itself, from the end of the change's deadline:
  // its tries and its agreement end before it.
  static constexpr int landing_share = 4;
  // What every store and agreement call a change makes goes by, handed down
  // to each, and to `decide`, by value: never found from the calling thread,
  // so a call made on any thread keeps it. `deadline`: what the change's
  // tries and agreement end by (none outside a change: the constructor's
  // `deadline` alone); each call waits no later than it. `landing`: the end
  // of the window what follows an agreed change runs in (landing_share).
  // `deciding`: the zone whose reseed this change decides, whose unproven
  // chain its reads see and no other caller's do (Decision 112).
  struct Bound {
    std::optional<dannan::contract::TimePoint> deadline;
    std::string deciding;
    std::optional<dannan::contract::TimePoint> landing;
    // Reads the agreed zone alone, no accepted change laid over it: what a
    // journalled change is decided from.
    bool agreed = false;
  };
  // Decides a change from the zone's register as it is now, none when there is
  // no such zone; none: nothing is to be written. What else it goes by it reads
  // itself, after that register, each time it is called.
  // It reads through `bound`, the change's (held, values, record_sets).
  using Decide = std::function<std::optional<ZoneChange>(const std::optional<StoredRegister>& zone, const Bound& bound)>;

  // `warn` is told, as one line, of a change given up. `every_member_reads_wire`
  // is asked at each write whether a set past the YAML's bound may be stored
  // in wire form; none: it never is. `tries` is how often a change is
  // decided before it is given up, at least 1.
  // `journal`: what the changes are journalled with (none: they never are).
  // `deadline` (dns.change_deadline) bounds each store call, and a change's
  // wait from when it is asked (deadline_from).
  explicit Zones(Store& store, std::chrono::milliseconds deadline = std::chrono::seconds(30), std::function<void(const std::string&)> warn = {},
                 std::function<bool()> every_member_reads_wire = {}, int tries = default_tries, Journal journal = {});
  ~Zones();
  Zones(const Zones&) = delete;
  Zones& operator=(const Zones&) = delete;

  // Opens or joins the space and reads this node's own head; it does not
  // wait for the cluster.
  void open();
  // Brings this node's replica to the cluster's newest head when that takes
  // no more than a few seconds; otherwise leaves it as it is.
  void converge();
  void converge(const Bound& bound);
  // What becomes of a journal/ register brought back late (late.h). Kept: a
  // part of the entry the agreed serial names. Dropped: one below the oldest
  // entry held, which a snapshot has by now. Asked: any other, a change nobody
  // numbered. Throws while the journal or the agreed serial cannot be read as
  // the cluster has it.
  LateVerdict late_entry(const std::string& register_key);
  // The catalogs from this node's replica, converged first.
  Snapshot load(const Bindings& bindings = {}, const SigningKeys& keys = {});
  // Publishes `node`'s zone-signing keys (their DNSKEY RDATA: the current,
  // the next pre-published, and one retiring) for every zone's DNSKEY set,
  // replacing those it published before, but for one a stored signature
  // (S3) still names: that stays published beside them until none does.
  void publish_keys(const std::string& node, const std::vector<std::vector<std::uint8_t>>& dnskeys);
  // A zone's record sets that hold records of their own (not those bound
  // to nodes or a service), as an update reads them.
  dns::RecordSets record_sets(const std::string& origin, const Bound& bound);
  // Every change to a zone, its record sets or its update keys goes through
  // this. What `decide` gives is committed with the zone's register, on that
  // register being the one `decide` was given; when it is another by then,
  // nothing is written, and the whole is decided again from a new read, with
  // this node's other changes held off. `decide` writes nothing itself. What
  // `decide` throws is thrown on, with nothing written. Throws
  // std::runtime_error, naming `what`, with nothing written, when as many
  // tries as the constructor was given have each been overtaken. While
  // another caller decides a reseed of the zone, it waits for the decision
  // and is then decided from the agreed content (Decision 114), but no later
  // than its own `deadline`, in the journal's time: past it, while the reseed
  // is still pending, it throws ReseedPending, with nothing written, and is
  // warned of and counted (reseed_waits_refused). None: it waits as long as
  // the reseed is decided. Made::yes when this call's change was written:
  // the agreement it committed turned the entry it was decided at into its
  // own. Made::no when `decide` wrote nothing, or when another node had
  // already made the same change, entry for entry, so the agreed serial
  // already named it. Made::unknown when it took effect and whose it was
  // cannot be told: an earlier round of the agreement may have landed unseen,
  // or its outcome was not known and was read after; it is on the agreed
  // chain, and the caller has nothing to apply again. Throws MayYetBeAgreed
  // when whether it took effect cannot be read, and Landed when it took
  // effect and what follows it here failed. `deadline` also bounds every
  // store and agreement call the change makes, each waiting no later than
  // it, and no try begins past it (std::runtime_error, naming `what`).
  Made change(const std::string& origin, const std::string& what, const Decide& decide, std::optional<dannan::contract::TimePoint> deadline = std::nullopt);
  // A plain change, one that waits on nothing the cluster has to agree:
  // accepted at once where it can be (Decision 168), as its `items` when it
  // has them (Decision 170), else decided as change() does, throwing as it does.
  void plain_change(const std::string& origin, const std::string& what, const Decide& decide,
                    std::optional<dannan::contract::TimePoint> deadline = std::nullopt);
  // The deadline of a change asked at `asked`, for change's `deadline`: `asked`
  // and the constructor's `deadline` (dns.change_deadline).
  dannan::contract::TimePoint deadline_from(dannan::contract::TimePoint asked) const;
  // How many accepted changes wait here to be numbered, by zone: none for a
  // zone with none.
  std::map<std::string, std::size_t> waiting_changes();
  // How many changes were refused for waiting past their deadline on a reseed.
  std::uint64_t reseed_waits_refused() const { return _reseed_waits_refused.load(); }
  // The materialiser's pass (Decision 121), for each journalled zone this
  // node serves: stores what its dynamic sets resolve to under `bindings`,
  // each once two passes agree and its stored value is at least `interval`
  // old by `now`, and removes the sets whose lease has run out, in one
  // counted change per zone.
  void materialise(const Bindings& bindings, dannan::contract::TimePoint now, std::chrono::milliseconds interval);
  // S4's refresh, for each signed journalled zone this node serves: the
  // stored signatures due by the wall are signed again, at most `batch` in
  // one counted change per zone that moves its serial. Due: one whose key
  // tag is no published key's current (a zone-signing key on its way out of
  // the DNSKEY set), first; then one with half its window or less left, from
  // `node`'s stagger (refresh_stagger) on, soonest expiry first. A change
  // whose entry would pass the bound is tried again with half as many.
  // Returns how many it signed again.
  std::size_t refresh(const std::string& node, dannan::contract::TimePoint now, std::chrono::milliseconds interval, std::size_t batch = refresh_batch);
  // How many refresh changes this node made, and the signatures they signed again.
  std::uint64_t refreshed_entries() const { return _refreshed_entries.load(); }
  std::uint64_t refreshed_signatures() const { return _refreshed_signatures.load(); }
  // Writes `set` as the zone's key state (Decision 127) when the zone asks
  // for DNSSEC and `set` was signed after the key state it holds
  // (signed_after), in one counted change; a node that loses the write to
  // another reads again and compares. Made::no when the zone holds that set
  // or a later one, asks for no DNSSEC, or is not there. Throws as change does.
  Made put_key_state(const std::string& origin, const SignedKeySet& set);
  // The sets the pass wrote; of them, those written back to the value they
  // held before; and the expired sets it removed.
  std::uint64_t materialised_writes() const { return _materialised_writes.load(); }
  std::uint64_t materialised_restores() const { return _materialised_restores.load(); }
  std::uint64_t expired_removed() const { return _expired_removed.load(); }
  // The pass's changes whose outcome is not known here: one that may have
  // landed, or landed identical to another node's (counted by neither as a
  // write); the sets due whose register was gone by the decision, not
  // written (Decision 122); and the sets whose resolution failed otherwise
  // than by having nothing to answer with, left as stored.
  std::uint64_t materialised_unknown() const { return _materialised_unknown.load(); }
  std::uint64_t materialised_absent() const { return _materialised_absent.load(); }
  std::uint64_t materialise_failures() const { return _materialise_failures.load(); }
  // The stamp-keeping puts (Decision 122) applied where their register was
  // gone, so passed over: each time an entry holding one is applied here.
  std::uint64_t keeps_absent() const { return _keeps_absent.load(); }
  // The changes refused because their journal entry would pass the bound
  // (Journal::entry_octets), each once (EntryTooLarge).
  std::uint64_t entries_refused_too_large() const { return _entries_refused_too_large.load(); }
  // The versions of a signed journalled zone asked for IXFR that could not be
  // built from stored signatures, so answered with AXFR.
  std::uint64_t signed_ixfr_fallbacks() const { return _signed_ixfr_fallbacks.load(); }
  // How many times a snapshot served held a zone's key-set signature due, and
  // how many held one run out: once per zone per load served (Decision 118).
  std::uint64_t key_set_signatures_due() const { return _key_set_signatures_due.load(); }
  std::uint64_t key_set_signatures_expired() const { return _key_set_signatures_expired.load(); }
  // Counts the key-set signatures due and run out in `served`, a snapshot the
  // caller serves, once per zone (Decision 118). A load counts nothing by
  // itself: the caller decides, so a node that serves no zone counts none.
  void count_key_set_signatures(const Snapshot& served);
  // The serial the zone's reseed proposes while another caller is deciding
  // one (Decision 114); none to the caller deciding it, and for every other
  // zone; a change's decide reads the chain through its Bound instead. The
  // admin API's create, change and removal of a zone ask it first.
  std::optional<std::uint64_t> reseed_pending(const std::string& origin) const;
  // The register `key` as it is now: its value and its version.
  std::optional<dagda::heads::Register> held(const std::string& key, const Bound& bound);
  // The journalled zones not served here because their agreed serial does not
  // build, each with why (Decision 100); the status API names them.
  std::map<std::string, std::string> unbuilt() const;
  // The entries and snapshots of each journalled zone found damaged (their
  // parts do not hash to their name), by key prefix; never served. A damaged
  // snapshot rebuilt from the chain leaves the list.
  std::map<std::string, std::set<std::string>> damaged() const;
  // Every register under `prefix`, key to value; and one written. Not for a
  // zone's own, which change() writes.
  std::map<std::string, std::string> values(const std::string& prefix, const Bound& bound);
  void put_value(const std::string& key, const std::string& value);
  // Registers written and removed (a value of none) in one commit.
  void write_values(const RegisterWrites& writes);
  // What `make` reads and gives, written the same way: one such change at a
  // time on this node, so none is made from what another is about to replace.
  // Another node's, made at the same time, is merged register by register.
  void change_values(const std::function<RegisterWrites(const Bound& bound)>& make);
  // A node's rollover state as it last saved it, and saving it.
  std::optional<std::string> rollover(const std::string& node);
  void save_rollover(const std::string& node, const std::string& state);
  // Makes a zone; throws AlreadyExists when there is one of its name.
  void create_zone(const std::string& origin, const ZoneSettings& zone);
  // In the three below, `read` is the stamp of the zone the caller decided
  // from (ZoneState::stamp): ZoneChanged is thrown when it has another by now,
  // or is gone. Without one, the change goes on the zone as it is.
  //
  // A plain change of a journalled zone (its settings, its record sets, a
  // batch) is accepted at once (Decisions 168 and 169): kept as a register of
  // its own, pending/<zone>/<id>, and answered from, then numbered in the
  // journal by any node that can have an agreement. `read` is then judged on
  // the zone as this node holds it, the changes that wait included. Making a
  // zone and removing one are decided.
  //
  // Writes a zone's settings, creating it when it is new and `read` is none.
  void put_zone(const std::string& origin, const ZoneSettings& zone, std::optional<std::uint64_t> read = std::nullopt);
  // Removes a zone, every record set and change batch it holds, and what
  // `also` gives, read with them. Its serial is kept, so the zone made again
  // goes on from it. With no such zone and no `read`, does nothing.
  void remove_zone(const std::string& origin, std::optional<std::uint64_t> read = std::nullopt,
                   const std::function<std::vector<dagda::heads::RegisterOp>(const Bound& bound)>& also = {});
  // Whether a set past the YAML's bound may be stored in wire form now.
  bool writes_wire() const { return _every_member_reads_wire && _every_member_reads_wire(); }
  // Writes a record set of an existing zone, replacing one of its owner and type.
  void put_record_set(const std::string& origin, const RecordSet& set);
  void remove_record_set(const std::string& origin, const std::string& owner, const std::string& type, const std::string& view = "");
  // Every zone's origin, in key order, a zone with a reseed pending among them.
  std::vector<std::string> origins();
  // A zone as this node's replica holds it; none when there is no such zone.
  // To any caller but the one deciding it, a zone with a reseed pending holds
  // only the serial the reseed proposes (ZoneState::reseed_pending).
  std::optional<ZoneState> zone(const std::string& origin);
  // A zone's settings alone, without its record sets; none when there is no such zone.
  std::optional<ZoneSettings> settings(const std::string& origin);
  // The zone as it stood at `serial`, built from the journal: none unless this
  // node serves it from memory and `serial` is the applied entry's or on the
  // chain below it within dns.journal_depth and dns.journal_octets, every part
  // held and sound; with the view/ registers as they are now.
  std::optional<ZoneVersion> version(const std::string& origin, std::uint64_t serial);
  // The serial a journalled zone is served at here; none for any other zone.
  std::optional<std::uint64_t> served_serial(const std::string& origin) const;
  // Whether that serial names the zone's content alone (ZoneVersion::fixed);
  // false for a zone not journalled.
  bool served_fixed(const std::string& origin) const;
  // What this node signs a journalled zone's changes with; nothing where it
  // signs none.
  SigningKeys signing_keys() const { return _journal.signing ? _journal.signing() : SigningKeys{}; }
  // A change batch written whole, in one commit with the zone's register and
  // the batch's record when there is one (expiring `batch_retention` after
  // `now_ns`), or refused whole: std::invalid_argument when a set cannot be
  // stored or the zone would need a repair it does not need now
  // (batch_repairs, with `bindings`, the nodes as this node knows them).
  void apply_batch(const std::string& origin, const std::vector<RecordSet>& puts, const std::vector<SetKey>& removes, const Bindings& bindings,
                   const std::optional<BatchRecord>& record = std::nullopt, std::int64_t now_ns = 0, std::optional<std::uint64_t> read = std::nullopt);
  // A batch's record and its acknowledgements, by key; empty when there is no
  // such batch (or it has expired).
  std::map<std::string, std::string> batch(const std::string& origin, const std::string& id);
  // Writes `node`'s acknowledgements of the batches among `keys` (a served
  // snapshot's batches), in one commit, expiring with the batches; returns
  // how many. Writes nothing when none is owed.
  std::size_t acknowledge(const std::string& node, const std::vector<std::string>& keys, std::int64_t now_ns);
  // Brings a journalled zone to its agreed serial: each entry the agreed
  // serial's chain names past the one applied is applied, in order, and the
  // entries at or below the agreed serial that it does not name are swept.
  // Then numbers the changes that wait. Without an agreed serial it does that
  // alone. Throws std::runtime_error when the agreed serial cannot be read or
  // an entry it names is not here.
  void settle(const std::string& origin);
  // settle() for each zone whose journal holds an entry past the one applied,
  // or which has changes waiting while an agreement can be had
  // (Journal::may_decide): a look at this node's replica, the agreement read only then.
  // Returns a line for each zone it could not settle.
  std::vector<std::string> settle_pending();
  // Calls `moved` on `executor` each time the space's head moves here. One
  // watch at a time; unwatch() withdraws it, and the destructor too.
  void watch(boost::asio::any_io_executor executor, std::function<void()> moved);
  void unwatch();

 private:
  // Every register under `prefix`, a journalled zone's from this node's
  // served state, not the store's; to the change deciding it
  // (`bound.deciding`), a zone a reseed is being decided on from the state it
  // is decided from (never for what is served). To any other caller that
  // zone holds nothing.
  // `sign`: the zones' accepted changes are signed as they are laid over.
  std::vector<StoredRegister> list(const Bound& bound, const std::string& prefix, bool sign = false);
  // The store's registers under `prefix`, as held.
  std::map<std::string, dagda::heads::Register> store_list(const Bound& bound, const std::string& prefix);
  // Whether this node has what journalling takes (a zone journalled once
  // stays journalled, whatever the members say).
  bool journal_ports() const { return _journal.agreed && _journal.sha256 && _journal.wall; }
  // The register of the zone keyed `zone`, if there is one.
  std::optional<StoredRegister> zone_register(const Bound& bound, const std::string& zone);
  // The zone's serial as a load would serve it now; 0 for one never written.
  std::uint64_t serial_now(const Bound& bound, const std::string& zone);
  // Commits `change` with the zone's register, on that being `read` still;
  // false, with nothing written, when a condition does not hold. Called with
  // _serial_mutex held.
  bool commit_zone(const Bound& bound, const std::string& zone, const std::optional<dagda::heads::Register>& read, ZoneChange change, const std::string& what);
  struct Served;
  // An accepted change that waits for its number.
  struct Waiting {
    std::string key;  // pending/<zone>/<id>
    std::string id;
    std::uint64_t made = 0;  // wall milliseconds, past those of every change its node held then
    JournalEntry entry;
    std::vector<RecordChange> items{};
    std::size_t octets = 0;
  };
  // Waiting changes made one: `change` what they write, a later one's write of
  // a register standing over an earlier's, and those already numbered left out.
  // The records they add and remove are put on what the register holds by then,
  // so `change` writes whole sets only.
  struct Folded {
    ZoneChange change;
    std::map<std::string, std::string> marks;  // to put, by key: each change folded, its time, and the registers and records it wrote
    std::vector<std::string> done;             // the records (keys) of those numbered already
    std::vector<std::string> passed_over;      // registers a change numbered already wrote later
    bool whole = true;                         // none left out for want of room
  };
  // The changes that wait for `zone`, in the order made; one that cannot be read is left out.
  std::vector<Waiting> waiting(const Bound& bound, const std::string& zone);
  // `registers`: the zone's as agreed, its numbered/ marks among them. `most`: the octets taken, but always one change.
  Folded fold(const std::string& zone, const std::vector<Waiting>& waiting, const std::map<std::string, dagda::heads::Register>& registers,
              std::uint64_t most) const;
  // Lays the changes over `state`, whose serial and applied entry stay as they
  // are. With `sign`, a zone whose signatures are stored is signed with them,
  // or left as agreed when this node cannot sign it.
  void lay_over(const Bound& bound, const std::string& zone, const std::vector<Waiting>& waiting, bool sign, Served& state);
  // The stamp of the zone, `stamp` its register's: with changes waiting, one that no agreed serial is.
  std::uint64_t held_stamp(const std::string& zone, std::uint64_t stamp, const std::vector<Waiting>& waiting) const;
  // Whether a plain change of `zone` is accepted now, rather than decided.
  bool accepts(const Bound& bound, const std::string& zone);
  // Numbers the changes that wait for `zone`, if any, in as few entries as the bound allows.
  void number_waiting(const std::string& zone, const std::optional<dannan::contract::TimePoint>& deadline);
  // change(), once what waits is numbered.
  Made decide_change(const std::string& zone, const std::string& what, const Decide& decide, const std::optional<dannan::contract::TimePoint>& deadline);
  // Commits `ops` as a change to a zone that is there.
  void commit_with_zone(const std::string& zone, const std::vector<dagda::heads::RegisterOp>& ops, const std::string& what);
  // Whether a change is journalled now.
  bool journalled() const;
  // One try of a change while journalled: decided from this node's replica
  // at the entry applied; a counted change's entry written, its serial
  // agreed on that entry being the agreed serial still, and applied. True
  // when done (or nothing was to be written); false when overtaken. Called
  // with _serial_mutex held.
  // `reseed`: the agreed serial was found absent, so this try seeds it past
  // the journal (in), and the next must (out). `made` (out): whether the
  // change done was this call's own, as change() answers it.
  bool journal_change(Bound bound, const std::string& zone, const Decide& decide, const std::string& what, bool& reseed, Made& made);
  // The serial a change seeded on a state at `at` takes: past every serial
  // the zone's journal and its snapshots hold, and past `at`.
  std::uint64_t past_journal(const Bound& bound, const std::string& zone, std::uint64_t at);
  // Brings the zone to `head` (the agreed register's value), sweeping, and on
  // while the agreed serial moves; with _serial_mutex held.
  void settle_to(const Bound& bound, const std::string& zone, std::string head);
  // Whether the entry `mine` is on the chain down from `head`: each entry's
  // predecessor followed, through every snapshot, to `mine`'s serial. Throws
  // when an entry on the way is not held here, even after converging, or
  // cannot be read.
  bool on_chain(const Bound& bound, const std::string& zone, const std::string& head, const std::string& mine);
  // An entry's text by its name; none when this node does not hold it.
  std::optional<std::string> entry_text(const Bound& bound, const std::string& zone, const std::string& name);
  // A snapshot's text by its name, "<serial> <digest>", checked; none when not held.
  std::optional<std::string> snapshot_text(const Bound& bound, const std::string& zone, const std::string& name);
  // Writes the snapshot of `registers` at `serial`, the state after the entry
  // `after` (none: one a seeded change chains to), unless it is there; one
  // there and damaged is written again. Returns its name.
  std::string write_snapshot(const Bound& bound, const std::string& zone, std::uint64_t serial, const std::map<std::string, dagda::heads::Register>& registers,
                             const std::optional<std::string>& after);
  // The state a snapshot written after the entry `at` holds, checked; a
  // damaged one is recorded, `passed_over` set, and passed over. None when none is held.
  std::optional<std::string> snapshot_after(const Bound& bound, const std::string& zone, const std::string& at, bool* passed_over);
  void record_damage(const std::string& zone, const std::string& key);
  // A journalled zone as this node serves it (Decision 100): its applied entry
  // and its registers (the zone's own and its record sets), built in memory
  // from a snapshot and the chain above it, never written back to the store.
  struct Served {
    std::string applied;  // "<serial> <digest>"
    std::uint64_t serial = 0;
    std::map<std::string, dagda::heads::Register> registers;
    std::uint64_t octets = 0;  // of the entries applied since the snapshot it was built from
    // Whether this is a state the zone was agreed at; not so for the newest
    // chain the journal builds, which may hold an entry never agreed.
    bool proven = true;
  };
  // Removes what lies below the oldest snapshot on the chain under `after`
  // (the entry the newest snapshot follows) within the journal floor.
  void trim(const Bound& bound, const std::string& zone, const std::string& after);
  // The state the chain from `head` back to a snapshot (or to `base`, when
  // the chain reaches its applied entry) gives; throws when part of it is not
  // held here or fails its digest. `kept`, if given, gains every entry on it,
  // and `started` the serial the build started from. With `write` (the build
  // settle_to serves), a damaged snapshot the chain passes is written again
  // once the chain proves it, and a kept set passed over is counted
  // (keeps_absent): once, where the entry is applied to what is served.
  Served build(const Bound& bound, const std::string& zone, const std::string& head, const std::optional<Served>& base, std::set<std::string>* kept,
               std::uint64_t* started = nullptr, bool write = false);
  // Applies one entry, named "<serial> <digest>", to `state`: the ops on the
  // zone's own keys, stamped with its serial; nothing is written. Returns
  // how many stamp-keeping puts found their register gone, passed over.
  static std::size_t apply_in_memory(const std::string& zone, Served& state, const std::string& name, const std::string& body);
  // S3: with Journal::signing and every member reading stored signatures, a
  // signed zone's change, applied to `start` at `serial`, is signed as every
  // node builds it: the signatures made go into `change` as puts, and those of
  // sets it no longer has as removes. Unsigned here, nothing is added.
  // A seed's first part written as `written`: the entries under the zone's
  // journal written wholly by the node that wrote it, other than `ours` and
  // without their part 0, are removed. They are its earlier seeds, lost before
  // their last commit, which can never be read.
  void sweep_own_seeds(const Bound& bound, const std::string& zone, const std::string& written, const std::string& ours);
  void sign_change(const Bound& bound, const std::string& zone, std::uint64_t serial, const std::map<std::string, dagda::heads::Register>& start,
                   const std::optional<std::string>& prev, ZoneChange& change);
  // The registers this node serves for `zone`, with serial/<z> and
  // applied/<z>, expired sets left out; none when it has not built the zone.
  // To the change deciding it (`bound.deciding`), a zone not served whose
  // reseed is being decided gives the state it is decided from. The changes
  // that wait are laid over it, but not for a change being decided (`bound.agreed`).
  std::optional<std::map<std::string, dagda::heads::Register>> served_view(const Bound& bound, const std::string& zone, bool sign = false);
  // The newest state any chain in the journal builds, not proven; none when none does.
  std::optional<Served> build_newest(const Bound& bound, const std::string& zone);
  // This node's served state of `zone`, if it has built one.
  std::optional<Served> served(const std::string& zone) const;
  // The zone a register of a zone served from memory belongs to: zone/<z>,
  // serial/<z>, applied/<z>, keystate/<z>, rrset/<z>/..., sig/<z>/...,
  // denial/<z>/... and numbered/<z>/...; none for any other key.
  static std::optional<std::string> zone_of_key(const std::string& key);
  // The registers under journal/<zone>/ after `after` (none: from the
  // start), in key order, while `more` says so of each key.
  std::vector<StoredRegister> journal_from(const Bound& bound, const std::string& zone, const std::optional<std::string>& after,
                                           const std::function<bool(const std::string&)>& more);

  Store& _store;
  std::chrono::milliseconds _deadline;
  std::function<void(const std::string&)> _warn;
  int _tries;
  std::function<bool()> _every_member_reads_wire;
  Journal _journal;
  dagda::heads::SpaceId _space{};
  std::optional<std::uint64_t> _watch;
  // Held while a change is accepted: its guard, its time and its commit.
  std::mutex _values_mutex;  // one change_values at a time
  std::mutex _accept_mutex;
  std::uint64_t _last_made = 0;
  // The serial mutex: a mutex that says when it is let go, so a change waiting
  // for it while a reseed is decided can also be woken by the reseed's
  // decision or by its own deadline, and never blocks where neither reaches
  // it. Every lock(), unlock(), wake() and wait_past() takes `_mutex` alone,
  // for a moment; try_lock() never fails but when the mutex is held. Shared
  // with the deadline's wait, which may run after the Zones is gone.
  class SerialMutex {
   public:
    void lock();
    bool try_lock();
    void unlock();
    // Something a waiter looks again for has happened.
    void wake();
    // How many times it has been let go or woken, for wait_past().
    std::uint64_t events();
    // Waits until it has been let go or woken since events() gave `seen`.
    void wait_past(std::uint64_t seen);

   private:
    std::mutex _mutex;
    std::condition_variable _woken;
    bool _held = false;
    std::uint64_t _events = 0;
  };
  // Takes the serial mutex into `lock` for a change of `zone` (`what`). While
  // another caller decides a reseed of the zone, waits for the decision no
  // later than `deadline`, in the journal's time: past it, counts and warns of
  // the change, and throws ReseedPending. Without a deadline, or the journal's
  // time and executor, waits as long as the mutex is held.
  void take_serial(std::unique_lock<SerialMutex>& lock, const std::string& zone, const std::string& what,
                   const std::optional<dannan::contract::TimePoint>& deadline);
  // Held from reading a zone's serial to committing the next, and by a change
  // that was overtaken from its next read to its commit.
  std::shared_ptr<SerialMutex> _serial_mutex = std::make_shared<SerialMutex>();
  // The journalled zones as this node serves them; each replaced whole.
  std::map<std::string, Served> _served;
  // Zones with an agreed serial this node could not build: served from
  // neither memory nor the store until they build.
  std::map<std::string, std::string> _unbuilt;  // zone to why
  // While a reseed is decided on the newest chain this node builds, that
  // chain: what the decision reads, never served (Decision 112). Only the
  // caller deciding reads it; to every other (DNS, the admin API) the zone
  // holds nothing until the reseed commits, as one unbuilt, and the admin
  // API names it only as pending at the serial the reseed proposes, which
  // `_reseeds` holds from the moment the zone is in `_deciding` (Decision 114).
  std::map<std::string, Served> _deciding;
  std::map<std::string, std::uint64_t> _reseeds;
  std::map<std::string, std::set<std::string>> _damaged;
  mutable std::mutex _served_mutex;
  // What a dynamic set resolves to, as the materialiser stores it
  // (RecordSet::resolved and hosts).
  struct Resolution {
    std::optional<std::vector<std::string>> records;
    std::vector<std::string> hosts;

    bool operator==(const Resolution&) const = default;
  };
  // The pass's memory of each dynamic set, by key (Decision 121): what this
  // node last saw stored, since when, what was stored before that, and what
  // the last pass resolved it to.
  struct Tracked {
    Resolution stored;
    dannan::contract::TimePoint since;
    std::optional<Resolution> before{};
    std::optional<Resolution> candidate{};
  };
  std::map<std::string, Tracked> _tracked;
  std::mutex _materialise_mutex;  // one pass at a time
  std::atomic<std::uint64_t> _materialised_writes{0};
  std::atomic<std::uint64_t> _materialised_restores{0};
  std::atomic<std::uint64_t> _expired_removed{0};
  std::atomic<std::uint64_t> _materialised_unknown{0};
  std::atomic<std::uint64_t> _materialised_absent{0};
  std::atomic<std::uint64_t> _materialise_failures{0};
  std::atomic<std::uint64_t> _refreshed_entries{0};
  std::atomic<std::uint64_t> _refreshed_signatures{0};
  std::atomic<std::uint64_t> _keeps_absent{0};
  std::atomic<std::uint64_t> _entries_refused_too_large{0};
  std::atomic<std::uint64_t> _signed_ixfr_fallbacks{0};
  // How long a store or agreement call waits: the constructor's deadline,
  // and no later than `bound`'s, in the journal's time; at least a millisecond.
  std::chrono::milliseconds wait(const Bound& bound) const;
  // Throws when the bound's try deadline has passed: a change that took the
  // zone in its landing window ends there, before it writes anything.
  void in_time(const Bound& bound, const std::string& what) const;
  std::atomic<std::uint64_t> _reseed_waits_refused{0};
  std::atomic<std::uint64_t> _key_set_signatures_due{0};
  std::atomic<std::uint64_t> _key_set_signatures_expired{0};
};

// A name as the space keys it: lowercase, absolute. Throws
// std::invalid_argument for text that is not a name.
std::string key_name(const std::string& text);

}  // namespace manannan::daemon
