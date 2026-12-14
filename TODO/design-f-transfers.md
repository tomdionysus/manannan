# (f) Zone transfers, NOTIFY, secondary zones, import: design note

For the coordinator, before any code. Reference: BIND 9 and Knot (the
capability principle). The Tir laws hold throughout: any node may serve a
transfer, take a NOTIFY or refresh a secondary zone; none is required.

## What a transfer must guarantee

A secondary may take a zone from any node, and from different nodes over
time. So, for each zone:

1. One serial names one content, on every node (RFC 1995's IXFR and RFC
   1996's SOA checks both assume it).
2. The serial rises whenever the transferred content changes.

Today neither holds (docs/running.md, "Three limits"):

- Answers change with no write: record sets bound to nodes, service
  members, a self-registered record that expires, renewed signatures.
- Two nodes changing one zone at the same moment may give both changes the
  same serial.

## Proposal

### A. The transferred content is what the store holds

The zone as written, with every dynamic set taken from the store too:

- A materialiser runs on every node, with no special role. When its own
  view of a bound or service set's addresses, or of an expiry, differs from
  what the store holds, it writes the resolved set to the store through
  Zones::change. That write is conditional on what was read, so of two
  nodes the first to write wins and the other finds nothing to do.
- The write raises the serial through the existing path.
- Queries still answer from each node's live view, within the minute they
  do now. A transfer may lag that view by one materialiser pass.
- Hysteresis (a set must hold its new value for one pass) keeps a flapping
  node from moving the serial every few seconds.

### B. DNSSEC signatures

Each node signs with its own zone-signing key, so two nodes' signatures
over one serial differ. That breaks rule 1 for signed zones.

Sizes. DNSSEC here is Ed25519 (algorithm 15) only: each node's
zone-signing key, and the key-signing key as a FROST threshold key. No
post-quantum DNSSEC algorithm has an IANA number yet. One RRSIG costs 107
octets for a zone such as example.com.: 12 for the RR header with a
compressed owner, 18 of fixed RDATA, 13 for the signer, 64 for the
signature. Signature octets per answer:

| Answer | Signed sets | 1 signer | 4 signers |
| --- | --- | --- | --- |
| positive A | 1 | 107 | 428 |
| positive, NS in authority | 2 | 214 | 856 |
| NXDOMAIN (SOA, two NSEC) | 3 | 321 | 1284 |
| wildcard denial | 4 | 428 | 1712 |

Against the usual 1232-octet EDNS size, four signers' RRSIGs push every
denial past it, before any records, so those answers go to TCP.

Answers to queries from our nodes carry only the answering node's RRSIG, as
they do now: one valid signature is enough. Transfers are the problem: a
secondary serves whatever RRSIGs it was given, so storing every node's
RRSIGs (the earlier B(i)) would make the secondaries' denials truncate.
Options:

- (i) Every node's RRSIGs in the store and in transfers. Rejected for the
  sizes above.
- (ii) Each node transfers its own signatures. Breaks rule 1. Rejected.
- (iii) Recommended. One stored RRSIG per signed set: whichever node signs
  a set, or re-signs it near expiry, first writes its signature,
  conditional on what it read; the others find a current one and write
  nothing. Every node transfers that one, so the content at a serial is the
  same from any node and a secondary's answers are as large as ours. A
  re-sign is a write and moves the serial. No node is special: any node
  that serves DNS signs. A signer gone for good leaves signatures that stay
  valid until they expire, because its zone-signing key stays in the
  DNSKEY set until then (the rollover rule we already keep), and the next
  re-sign is done by another node.

Answering queries under B(iii) (the coordinator accepted it): our nodes
answer from the stored signatures too, so one signature model holds
everywhere and nothing is signed per query. Today each node signs the whole
zone with its own key when it builds its catalog: NSEC or NSEC3 chain and
every set. Under B(iii) a node signs only the sets whose stored signature
is missing or due, and writes those. For signed zones, a dynamic set
(bound to nodes, a service, an expiry) answers with its stored value, the
one its signature covers; its live view reaches answers through the
materialiser, one pass later, and that lag is the price of signed answers
matching the transfers. running.md says so in the commit that brings it
(A+B), as the docs follow the code. Signed online, and kept to these:
- the internal view: record sets answered only to dns.internal_networks
  change the names and types at a name, so that view's denials and sets
  are signed by the answering node's key, as now. Internal sets are never
  transferred: a transfer carries the outside view.
Nothing else is signed online. The signing stays behind a port
(dns::Ed25519Key today, behind the signer the root hands in), so a
post-quantum DNSSEC algorithm is added the day IANA assigns one. Ed25519 is
used only because none is assigned: an external constraint, under the P0
crypto order.

### C. A serial unique across the cluster

Today's Zones::commit_zone writes through Dagda's register commit, whose
condition holds on this node's view only; across nodes the later stamp
wins. Dannan answered (through the coordinator): 0.15.0 has the cross-node
conditional write. agree::Registers::change (one name, since 0.13.0) and
agree::Registers::transact (several names, 0.15.0, with a TxnClock) lock
the names, read them at the majority-agreed state, run a pure fn once over
them and write all or none; done is posted once, never inline; the outcome
is committed, declined, or not committed with a reason (unknown: read
again). No stopgap, then:

- "zone-serial/<origin>" becomes an agreed register holding the serial and
  the digest of the change that made it.
- The serial lives in a Dannan register and the content in Dagda's, so a
  change is two commits, never one act. The order is data before metadata,
  so a serial never names content that is not there:
  1. Data. The change's diff (removed and added RRs) is written to Dagda as
     "journal/<origin>/<serial>/<digest>", keyed by the proposed serial
     (the one read + 1) and the diff's digest. Nothing reads it yet.
  2. Metadata. One transact over "zone-serial/<origin>": fn declines unless
     the serial is the one the change was decided from, and answers the
     proposed serial with the digest. Committed, the journal entry is
     named. Declined, it stays unnamed, and the change is decided again
     (dns.change_tries).
  3. Apply. The named diff is applied to the "rrset/" registers that
     queries answer from, and the zone register records the serial applied
     through. Applying is idempotent, and any node does it for any named
     entry it finds unapplied (roll forward), so no node is needed to
     finish another's change.
- A node lost between the steps:
  - after 1, before 2: an unnamed entry; no serial moved; every reader sees
    the old zone. The entry is swept, but never by age alone: a transact
    can end "unknown" at its deadline and still turn out committed. Each
    entry records the serial and digest of the one before it, so the named
    entries are a chain back from the agreed head. Before sweeping, a node
    reads zone-serial/<origin> at the agreed state, then sweeps only
    entries whose serial is at or below the agreed one and that are not on
    the chain from it. An entry above the agreed serial is never swept: its
    transact may still land, and the next agreed change at that serial
    leaves it off the chain.
  - after 2, before 3: the serial names an entry that exists, because 1
    came first. Readers at that serial take the applied registers plus the
    named entries above them, so they get the whole zone at that serial;
    queries answer the old content until a node rolls it forward.
  - A serial with no entry cannot happen. A reader that ever met one would
    answer the whole zone at the applied serial, never a gap.
- Where it lives (Dagda's answer): the root builds dannan::agree::Registers
  "manannan.serials" once over the node's own Agreement, time and HLC from
  the dannan::Context it holds, and passes it to Zones by reference,
  behind a port with a fake.
- A whole-cluster restart while the acceptors keep votes in Dannan's
  MemoryStore (until Dagda 0.9.0's DurableStore) loses zone-serial/<origin>:
  after it the register reads absent. Left there, the next change would
  start again at a low serial and could reuse one already served for other
  content. Recovery from what Dagda holds durably:
  - Every serial ever served names a journal entry written before it
    (data first), so the highest entry serial in Dagda bounds every serial
    ever agreed, named or not.
  - On an absent register, the proposer reads the zone's journal from
    Dagda at a majority-caught-up view, and proposes a reseed: serial =
    highest entry serial + 1, its entry a whole-zone snapshot (no diff
    chain across the restart, so an IXFR from before it gets the whole
    zone). The transact's fn accepts a reseed only on an absent register.
  - The serial then exceeds every serial served before the restart, so
    none is reused.
  - Two things this rests on, for Dagda to confirm: (1) a Dagda register
    commit returns only once a majority holds it durably, so a journal
    entry named before the restart survives a whole-cluster restart; and
    (2) a read at a majority-caught-up view covers every such commit.
    Without both, a reseeding node could miss the top entry and reuse its
    serial, and C+D waits for DurableStore.
  - Dagda's answer: on 0.9 as built, a commit's finished means fsynced on
    the committing node only, so the bound fails. Fixed in Dagda 0.9.0 by a
    majority field in RegisterOptions: a commit finishes only once a
    majority of the active nodes hold it fsynced. Journal entries and the
    applying commit (which writes applied/<origin>) are both written with
    it, so an acknowledged change survives any one disk. C+D builds now
    without the field and adds it when 0.9.0's headers have it; its release
    waits for Dagda 0.9.0 (DurableStore or majority writes, both there).
  - The reseed's predecessor is the zone's applied/<origin> as read at the
    fresh caught-up view (the last change applied there), not a break in
    the chain: entries above it were never applied, so never served, and
    the reseed serial passes them. An IXFR from the applied serial gets the
    diff; one from a skipped serial gets the whole zone.
  - Forced test (e): the agreed register lost (a fresh fake), journal
    entries up to S in the store: the next change takes S + 1 with a
    snapshot, and an IXFR from below S gets the whole zone. Also (the
    coordinator): two proposers reseeding at once, exactly one wins and
    the other's change is decided again; a restart of a minority of nodes
    triggers no reseed, the register surviving through recover().
- Forced tests, red first: (a) the loss after 1: the agreed serial is
  unchanged, the entry unnamed and swept, and a transfer and a query see
  the old zone; (b) the loss after 2: another node rolls forward, and a
  transfer at the new serial before roll-forward gets the whole new zone
  while queries answer the old one; (c) two nodes proposing one serial:
  one commits, the other is declined and decides again under a new serial.
  (d) the transact ends unknown, the sweep runs, the transact is found
  committed, and the entry is still there and served.
- Until Dannan 0.16.0, an accept over 16 MiB never commits, so the agreed
  value stays small (serial, digest, the journal entry's key), and the
  zone's content stays in Dagda's registers in pieces, named by the serial.
- Open question for Dagda (through you): Manannan runs as a Dagda-hosted
  system and reaches the store through dagda::Context, which exposes
  Registers (HLC, this node's view) but not agree::Registers. Does Dagda
  0.9.0 hand a hosted system the node's agree::Registers (or a TxnClock),
  or does the root build one over the node's transport? It is wired in
  node.cpp either way, behind a port with a fake for the tests.

### D. IXFR journal

- The journal is C's step 1: "journal/<origin>/<serial>/<digest>", named
  by the agreed serial. IXFR answers from named entries only.
- It is bounded by octets per zone, with the oldest entries dropped.
- The default must be no lower than the references'. Knot's journal-max-usage
  is 100 MiB; BIND's max-journal-size I check before the default is set
  (rule 3).
- A request whose serial the journal no longer covers gets the whole zone
  (RFC 1995 4).
- IXFR over UDP follows RFC 1995: answer if it fits, else the SOA alone so
  the client retries over TCP.

### E. Outbound transfers

- AXFR over TCP (RFC 5936) and IXFR, multi-message, with TSIG on every
  message (RFC 8945 5.3.1).
- Access is per zone: transfer_keys (TSIG key names) and transfer_networks.
  The default is refused, as Knot does with no ACL.
- Bounds: concurrent outbound transfers (BIND's transfers-out default 10;
  ours no lower) and the existing TCP bounds.
- EDNS EXPIRE (RFC 7314), as both references offer it.

E's limits, against Knot 3.6 (coordinator: listed before code; revised on
its ruling). Knot values are from the 3.6 reference manual, by option
name. "Not stated" means the manual says nothing.

| Limit | Ours | Setting | Knot |
| --- | --- | --- | --- |
| Transfer access with no rule | refused; until E3's rules exist the node sets no transfer handler, so every transfer is refused (Decision 107) | `transfer_keys`, `transfer_networks` per zone | refused: XFR "require authorization" (configuration, Access control); `acl` `action: transfer`, first match, `deny` |
| Transfer to NOTIFY targets | allowed only with `transfer_from_notify: true` | per zone, default off | `automatic-acl`, default `off` |
| Concurrent outbound transfers | none of its own; under `dns.tcp_connections` (256) and `dns.tcp_per_client` | existing | none stated; `tcp-max-clients` "one half of the file descriptor limit" |
| Transfers one secondary pulls at once | `dns.tcp_per_client` raised from 8 to 16; past it a new connection is closed and the secondary retries at its next refresh | `dns.tcp_per_client` | Knot as a secondary: concurrency not stated; refresh runs as a background operation, `background-workers` "at most 10" by default. BIND: `transfers-per-ns` 2. 16 is above both |
| Write or read of one transfer message | 500 ms | new `dns.transfer_timeout`; `dns.tcp_timeout` stays for queries | `tcp-io-timeout` `500` ms, which covers "outgoing zone transfers" |
| Idle TCP connection | `dns.tcp_timeout` 10 s (was 30 s, BIND's; upgrade note) | existing | `tcp-idle-timeout` `10` s |
| Journal size | 100 MiB | `dns.journal_octets` | `journal-max-usage` `100M` |
| Journal depth | 20 changes below the newest snapshot, from 2 | new `dns.journal_depth` | `journal-max-depth` `20`, minimum `2`; "Zone-in-journal changeset isn't counted" |
| IXFR below the journal | answered as AXFR (RFC 1995 4) | none | not stated; `provide-ixfr: off` forces AXFR |
| IXFR over UDP | the whole answer if it fits, else the SOA alone (RFC 1995 2) | none | not stated |
| Transfer message size | 65535 octets | none | not stated |
| TSIG on a multi-message transfer | every message signed (RFC 8945 5.3.1) | none | per `acl` and `remote` `key`; each message not stated |
| EDNS EXPIRE (RFC 7314) | answered on transfers and SOA queries | none | used as a secondary (`no-edns` turns it off); serving not stated |
| Provide IXFR | on | `provide_ixfr` per zone | `provide-ixfr` `on` |
| NOTIFY targets and delay | the zone's notify list; apex NS hosts only with `notify_ns: true`; no delay | per zone | `notify` remotes only; `notify-delay` `0` |

### F. NOTIFY out and in (RFC 1996)

- Out: every DNS-serving node that sees a zone's serial rise sends NOTIFY,
  jittered, to the zone's notify list (Knot: `notify`, configured remotes
  only, `notify-delay` 0; BIND also notifies the apex NS hosts: ours adds
  them with `notify_ns: true`, default off, as Knot).
  Duplicate NOTIFYs are harmless (RFC 1996 3.7). Retries are bounded as in
  BIND.
- In: opcode 4 stops being NOTIMP. For a secondary zone, a NOTIFY from a
  listed primary, under TSIG where configured, starts a refresh. For any
  other zone the answer is NOTAUTH or REFUSED, as BIND gives.

### G. Secondary zones

- A zone may be marked secondary, with a list of primaries and a TSIG key.
- Every node runs the SOA refresh, retry and expire timers, jittered; there
  is no special role.
- A node that finds a newer serial fetches it (IXFR first, AXFR fallback)
  and writes it to the store, conditional on the serial it read. Others then
  see the new serial and skip.
- Past expire with no successful refresh, the zone answers SERVFAIL (RFC
  1035).
- UPDATE to a secondary zone gets NOTAUTH. BIND's allow-update-forwarding is
  off by default there, and I propose it as a follow-up item, not in (f).
- A secondary zone's records are not edited through the admin API.

### H. Import route

- An admin API route takes an RFC 1035 zone file (body), or "fetch by AXFR
  from <primary> with <key>", for a new zone or to replace one.
- $INCLUDE reads only files under the configured include directories: the
  allow-list adapter (canonical path under a listed directory, a relative
  path under the first), wired with the zone-file bound settings (Decision
  90). Depth 16 is checked against the references first.
- Size against one transaction (0.6 is on Dannan 0.15):
  - A new zone splits into batches written in place, with its zone register
    written last, so nothing answers until it is complete.
  - Replacing an existing zone past one transaction's inline limit waits for
    Dannan 0.16's transactions of any size. That is a lower-layer limit,
    named, not ours.

### Also in the references, not yet in our list

Both are reported here before anything is done:

- Catalog zones (RFC 9432).
- Zone transfer over TLS (RFC 9103).

Both BIND and Knot have them, so under the principle they are gaps. The
coordinator ruled them (g), in 0.6, after (f).

## Order, red first each

1. Journal and unique serial (C, D).
2. Outbound AXFR and IXFR with TSIG and the ACL (E).
3. Materialiser (A) and signatures in the store (B).
4. NOTIFY out and in (F).
5. Secondary zones (G).
6. Import route with $INCLUDE (H).

The first commit also makes ask_udp fail on a query ID other than 0x1234.
Each step is built and run once on a claimed Pi.

## Questions for you

1. C: how a Dagda-hosted system reaches agree::Registers (for Dagda).
