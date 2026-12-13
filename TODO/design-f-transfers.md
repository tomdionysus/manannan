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

### C. A serial unique across the cluster

Two concurrent changes must not share a serial. Zones::change already
writes the zone register only on the version it read, but only on one
node. A cluster-wide compare-and-set on "serial/<origin>" is needed.

- Question for you: does Dannan 0.15 / Dagda 0.9 offer a conditional write
  that holds across nodes (a transaction with a read set)? If yes, the
  serial write uses it and the second-limit goes away.
- If not, it is a lower-layer gap, named and sent on.
- The safe stopgap: IXFR answers only from a journal chain the node can
  verify, so a serial that names two contents falls back to a full AXFR
  answer rather than a wrong diff.

### D. IXFR journal

- "journal/<origin>/<serial>" holds the diff (removed and added RRs),
  written in the same commit as the change.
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

### F. NOTIFY out and in (RFC 1996)

- Out: every DNS-serving node that sees a zone's serial rise sends NOTIFY,
  jittered, to the zone's notify list and the apex NS hosts (not itself).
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

Both BIND and Knot have them, so under the principle they are gaps. I
propose them as (g) after (f), unless you rule otherwise.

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

1. C: is there a cross-node conditional write on 0.15 / 0.9?
2. B(iii): one stored RRSIG per set, written by whichever node signs it first?
3. Catalog zones and XoT: (g), or inside (f)?
