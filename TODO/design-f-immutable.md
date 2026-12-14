# Design (f), immutable zone state (Decision 100)

Replaces C's apply step: settle_to's in-place writes of rrset/, zone/,
serial/ and applied/. C's journal and agreed serial stay. D follows from it.

## Why

Dagda checks a register expectation on the committing node's view only, and
will not check it cluster-wide (Decision 99). So any state that many nodes
change in place can be lost to a late write. A node that stalled while
applying entry k can land its writes after another node applied k+1, win by
stamp, and leave a mix that was never a zone. A fence in Agreement does not
close this, because the stalled writer has already passed the fence. Only
removing in-place mutation does.

## The model

Shared store, space "manannan" (counted state only):

- `journal/<zone>/<serial:20>/<digest>/<part:6>`: entries, as in C. They are
  immutable, and the name is the SHA-256 of the entry's text.
- `snapshot/<zone>/<serial:20>/<digest>/<part:6>`: the zone's whole content
  at that serial, as one text in parts of at most 60000 octets: its settings
  and every record set, in key order. Immutable, named by the SHA-256 of the
  text. The content at a serial is deterministic, so two nodes that write the
  same snapshot write the same bytes, and a second write changes nothing.
- `zone-serial/<zone>` in Agreement (space "manannan.serials"): "<serial>
  <digest>", the head, as in C.

Each node, in memory and in its own state:

- The zone it serves is built from the newest snapshot at or below the head,
  then the head's chain of entries above it, applied in order. A reader only
  ever sees a state that existed at some serial.
- `applied` is the node's own: the entry its served zone is at. It is never
  shared and never written to the store.
- A node that builds serial s, where s is a snapshot point, writes the
  snapshot if it is missing. Any node may do this, and none must.

A change:

1. Decided from the node's served zone at its applied entry.
2. Its entry is written (majority, once Dagda 0.9.0 lands).
3. Its serial is agreed: the agreement's change function returns ours when
   the current value is ours or the applied entry, and declines otherwise.
4. On commit, the node applies the entry in memory. Every other node does
   the same on its next settle, triggered by the agreed head moving.

Nothing in step 4 writes to the shared store, so there is nothing to lose to
a stamp.

## Condition 1: signing state (direction (a))

The signed zone, as a secondary transfers it, is part of the serial's
content. The data plus every RRSIG and the NSEC or NSEC3 chain are stored in
the entries and snapshots, so every node serves and transfers the same bytes
at a serial.

- A change signs as it is decided. The node making it signs the changed sets
  and the changed denial records with its zone-signing key, and the entry
  carries them. The agreement picks one entry per serial, so there is one
  stored RRSIG per set. This is B(iii) (Decision 93), implemented, not
  reversed: "first signer, conditional write" becomes "the signer whose
  entry is agreed".
- Re-signing is a counted change. When a set's RRSIG enters the refresh
  window (`dnssec.refresh`, default a quarter of the validity, as BIND's
  sig-validity-interval refresh does), any node makes a refresh change
  carrying the new RRSIGs. The serial moves, as Knot and BIND move it on
  every re-sign. Two nodes refreshing at once: one entry is agreed, and the
  other is declined, decided again, and finds nothing left to refresh.
- Key state goes into the serial too. The DNSKEY set, its threshold RRSIG
  (rrsig/<zone>), CDS and CDNSKEY are folded into the zone by a counted
  change when rrsig/<zone> changes. A zone-signing key roll is a counted
  change that re-signs. The served DNSKEY set is therefore the one in the
  content, and so are the RRSIGs.
- No mixed signed state: everything a reader or a secondary sees is the
  content at one serial, and that content was checked when its entry was
  made. The deciding node refuses a change whose RRSIGs are not all made by
  a key in the content's DNSKEY set.
- Per-node signing at query time is gone for the public view: nothing is
  signed per query or per build. The internal view alone is still signed
  online (Decision 93).
- An AXFR from node A and an IXFR from node B fit, because both carry the
  same stored RRSIGs at each serial.

The cost: an entry carries its RRSIGs and denial changes. A refresh is a
series of counted changes, each over at most `dnssec.refresh_batch` sets
(default 1000) that fall due, spread by jitter across the window as Knot
spreads re-signing across the validity. So no refresh is one entry the size
of the signed zone, the IXFR a secondary sees is proportional to what was
re-signed, and a large zone's refresh never meets the journal floor in one
entry.

Limits added: `dnssec.refresh`, default a quarter of the signature validity
(BIND re-signs a quarter before expiry; Knot's rrsig-refresh defaults to
about a tenth of the lifetime). Neither bounds any use.

Red tests:

- Immutable.ASecondarySeesARefreshAsANewSerial: a signed zone at serial s;
  the clock reaches the refresh window; a refresh is agreed at s+1; an IXFR
  from s carries the new RRSIGs, and validates at the old signatures' expiry.
- Immutable.ARefreshLargerThanABatchMovesTheSerialOncePerBatch: a zone of
  more than one batch of due sets; the refresh moves the serial once per
  batch, and the zone validates at every step.
- Immutable.AnAxfrFromOneNodeAndAnIxfrFromAnotherFit: AXFR at s from node A,
  a change, then IXFR s to s+1 from node B; the result validates.
- Immutable.EveryServedRrsigIsByAKeyInTheServedDnskeySet: across a
  zone-signing key roll, at every serial.
- Existing Zones.ServesTheDnskeySetTheThresholdKeySigned is rewritten for
  the stored model.

## Condition 2: digest checks

Every read of an entry or snapshot hashes its parts, joined, and compares the
result with its name. A mismatch, or a missing or extra part, is damage:

- refused, never served;
- logged at ERROR with the key;
- counted (status `damaged`, per zone);
- rebuilt from the chain. A damaged snapshot is passed over for the next
  older one plus the entries above it. A damaged entry on the head's chain
  stops the build at the entry below it, the node serves that, and asks
  again on the next settle. A damaged snapshot rebuilt this way is written
  again under its name once the chain proves its content.

New red tests:

- Immutable.ADamagedSnapshotIsPassedOverAndRebuilt
- Immutable.ADamagedEntryIsNeverServed

## Condition 3: durability and the reseed

- Entries and snapshots are written with Dagda 0.9.0's majority option once
  the headers have it, the same as the journal (Decision 96).
- The reseed, when the agreed register is absent:
  - It converges first, then takes the node's served zone as the predecessor
    if the node's applied entry is still in the store and verifies. Otherwise
    it takes the newest verified snapshot or entry chain it can build.
  - The serial is max(served, the highest journal or snapshot serial) + 1.
  - prev names that predecessor only when it is the content the node served
    at that serial; otherwise prev is "none".
  - The entry for a "none" predecessor carries the whole zone, so IXFR across
    it answers AXFR.
- Test (e)'s cases are kept and gain IXFR and AXFR checks:
  - ReseedsPastTheJournalWhenTheAgreedSerialIsLost
  - OneOfTwoReseedsWins
  - ARestartThatKeepsTheAgreedSerialDoesNotReseed
  - AReseedElsewhereSeedsPastWhatIsApplied
  - Each checks the serials on the chain, and that the zone at every serial
    is one that existed.

## Condition 4: limits

| Limit | Default | Setting | Reference |
| --- | --- | --- | --- |
| Snapshot interval, entries | 1000 | `dns.snapshot_entries` | none: Knot and BIND keep no snapshot; this bounds start-up replay only and limits no use |
| Snapshot interval, octets | 16 MiB of entries | `dns.snapshot_octets` | as above |
| Journal floor, octets kept below the newest snapshot, for IXFR | 100 MiB | `dns.journal_octets` | Knot `journal-max-usage` (100 MiB); BIND `max-journal-size` (default: twice the zone) |
| Journal entries kept | unlimited | none | Knot `journal-max-depth` (2^64) |
| Entry or snapshot part | 60000 octets | none | the store's value bound; an entry has any number of parts, so no zone or change is limited |
| In-memory zone | none | none | Knot `zone-max-size` (2^64) |
| Re-sign batch, sets per refresh change | 1000 | `dnssec.refresh_batch` | Knot spreads re-signing over the validity; none bounds a zone |
| Change tries | 8 | `dns.change_tries` (exists) | none: a protective bound on retries under contention |

Journal trimming removes entries below the oldest snapshot that is still
inside the floor. It never removes an entry above the newest snapshot, and
never one on the head's chain that no snapshot covers.

## Migration from 0.5 and C

The first change on a zone with no snapshot reads the 0.5 keys (zone/,
rrset/) as its predecessor and writes snapshot s0 from them. From then on the
old keys are read only to build that snapshot. They are removed by a later
release once every node has resealed (the descope rule).

## Red tests, in order

1. Immutable.TheServedZoneIsBuiltFromTheSnapshotAndTheChain
2. Immutable.AStalledApplyCannotMixStates (the zombie: a node applying k
   after another applied k+1 changes nothing shared)
3. Immutable.ADamagedSnapshotIsPassedOverAndRebuilt
4. Immutable.ADamagedEntryIsNeverServed
5. Immutable.ASecondarySeesARefreshAsANewSerial,
   Immutable.ARefreshLargerThanABatchMovesTheSerialOncePerBatch,
   Immutable.AnAxfrFromOneNodeAndAnIxfrFromAnotherFit,
   Immutable.EveryServedRrsigIsByAKeyInTheServedDnskeySet
6. Immutable.TheFirstChangeSnapshotsTheOldKeys
7. Test (e)'s four, rewritten, with their IXFR and AXFR checks
8. Immutable.TheSnapshotIntervalAndJournalFloorAreSettings
