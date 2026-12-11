# Manannan: the plan

The current state only. Finished work is in TODO/COMPLETED.md; older plan
text is in git history.

## Resume here

LATEST (supersedes the port-state lines below where they differ):
- 0.5.4 is committed on feature/tir-laws-0.5 (pushed; a582c19 owed writes,
  35e1892 zone writes from 3d3d74a, c80594f the 9e09b77 join, 80d81ac the
  Tir laws with node.cpp, de7d5c4 docs and changelog, e04e9c7 version) and
  tagged 0.5.4 locally (not pushed: tags are Tom's).
- Gates on corvus-saturn, from a fresh clone, system Dannan 0.14.2 and Dagda
  0.8.2: release 412/412, -fsigned-char 412/412, each once. Package built
  from the tag (nocheck: the suite had run on that commit), lintian clean,
  Depends libdannan0.14 (>= 0.14.2). Staged in the apt tree's
  incoming/manannan/0.5.4/. sha256: manannan 3e968457...af3b, dbgsym
  9cfb02d5...2cf, -dev 2867ca48...ea0d.
- Red checks: each threshold guard removed one at a time, its named test
  red. A new test, Laws.AnAbsentHoldersReportCountsForNothing, covers the
  absent-reporter guard (red without, green with); the 0.6 line needs it
  too. Found by reading: a dealing with no commitments on a live ceremony
  crashes the closing coordinator (c.front() on empty, threshold.cpp:658):
  outside 0.5.4's scope, for the coordinator and the 0.6 line.
- Install (Tom's go, 2026-12-11, both nodes, one at a time): inverbeg done.
  Backup /root/manannan-backup-pre-0.5.4-20261211T215139.tgz (mode 600).
  libdannan0.14 and dannan-tools moved to 0.14.2 with it. Only manannan
  restarted (other PIDs unchanged). Read-back matches the baseline on both
  nodes: 4 zones, SOAs, git.tomcully.com's three A records, the macha.network
  names; ldd clean for macha, mimir-node, manannan, and ilmarinend (its own
  /opt lib). Key stays 2 of 2, generation 2: "re-shared once
  dnssec.resize_key allows it".
- macnessa installed too (backup /root/manannan-backup-pre-0.5.4-20261211T215311.tgz),
  same read-back, all alike. Reported; the coordinator accepted 0.5.4, checked
  the sha256s and outside answers, and asks Tom to sign. A live TSIG write
  test (TXT under _acme-challenge.tomcully.com from macnessa) waits on Tom's
  approval in this session.
- 0.5.4 is signed and on the apt repo (Tom, 2026-12-11); nodes run those debs.
  Live TSIG write test still awaits Tom's approval.
- IN PROGRESS: 0.5.5 bounded reads, branch feature/bounded-reads-0.5 (worktree
  /Users/tom/devroot/manannan-0.5.4, from e04e9c7). Coordinator's scope
  (Decision 70): one bounded reader per record kind (dealing, held share,
  part, commit, request, ceremony, key, sign/rrsig), refusing with a reason and
  never throwing; a bad record costs only itself, logged once, the step goes
  on and still signs. Crashes: C1 threshold.cpp:658 c.front() on a dealing of
  no commitments (also via a ceremony of t 0); C2 :743 and member :909
  *frost_id on a request set naming a non-holder (request dropped / not
  signed); C3 :799-800 a re-sharing naming a dealer with no old share
  (ceremony abandoned / cannot deal). Count: a dealing of other than t
  commitments refused on both sides (the threshold-raising case).
  Tests written first, red on 0.5.4 in one run, then the mend, green in one:
  Threshold.AClosingCoordinatorRefusesADealingWithNoCommitments,
  ACeremonyOfNoThresholdIsAbandoned, ARequestNamingANonHolderIsRefused,
  AResharingNamingANonHolderAsDealerIsAbandoned,
  AShareThatCannotBeReadIsWaitedFor; Laws.ADealingOfAnotherCountIsRefused,
  ARecordThatCannotBeReadCostsOnlyItself (with a bad ksk: no key, none made
  over it). A ksk that cannot be read stops signing and opens no ceremony
  (never a new key over it): reported to the coordinator as a judgement.
- 0.5.5 PROCESS (coordinator, Tom: "Check its work, as it does it, allow no
  release unless it's solid"): four steps, each sent to the coordinator and
  its answer awaited: (1) definitions + test list [ACCEPTED with changes];
  (2) tests committed alone + red run on 0.5.4 (failing tests and messages);
  (3) mend, one commit per record kind/reader, pushed; (4) suite once and
  -fsigned-char once, counts, plus a re-read list of unchecked input. No tag,
  package or apt until the coordinator writes "solid", then Tom's go.
- Step 1 rulings: bounds 1 MiB/value, 1024 names, 255 octets/name. ksk hold
  accepted, but absent and unreadable are distinct states in the type (not
  both nullopt); every caller of key()/holds_share() checked (only admin
  dnssec_state via node.cpp:681 sources.key, plus tests); S5 covers dnssec
  configured and no ceremony open; the state shown in the admin API status
  and the log. Never destroy key material: an unreadable held/<node> (or ksk)
  is moved to quarantine/held/<node>/<n> in the same commit, never
  overwritten in place; a malformed `previous` alone is set aside, current
  kept; a node retakes its share only from the open ceremony's dealings, else
  says it holds no readable share (never invents one). Tests
  QuarantinesAnUnreadableShareInsteadOfOverwritingIt,
  AMalformedPreviousKeepsTheCurrentShare. Each table also has valid edges that
  must be ACCEPTED (t=1, t=|members|, 1024 names, 255-octet name, exactly
  1 MiB, u64 max, expiration=inception+1). Upgrade gate: 0.5.4-written records
  read with zero refusals (0.5.3/0.5.4 write lowercase even hex, plain
  decimal); before any install a read-only run of 0.5.5's readers over live
  manannan/keys ON each node printing kind, key, accepted/refused+reason only;
  notes say no write format changes, so a mixed pair works. A persistently bad
  dealer abandons every ceremony: known limit in the notes, line once; test
  that the next ceremony opens. Nonces: a fresh commitment discards the old
  nonce; a part made from old nonces is never counted (verify_share binds it);
  test that. Integers also refuse "+", whitespace, leading zeros.
- Test design (step 2): behavioural tests appended to
  daemon_threshold_test.cpp (compile on 0.5.4, steps caught so a throw is a
  failure with its message; each new test run once in its own process for the
  red run, as a crash would end the binary); reader-unit and key-state tests
  in a new daemon_key_records_test.cpp against a new header
  manannan/daemon/key_records.h (red on 0.5.4 = does not compile; added to
  CMake in the mend). Existing tests that plant records now invalid
  (PassesOverWhatItCannotUse: ksk with public {}, held without public, rrsig
  of 2 octets) are corrected and reported.
- Step 2 tests committed b530395 on feature/bounded-reads-0.5 (worktree
  ~/devroot/manannan-0.5.4), pushed. Fixture `Records` (Laws subclass) in
  daemon_threshold_test.cpp: scenarios (C1, C2 both sides, C3 with 4 nodes,
  higher-degree dealer, unreadable ksk kept, quarantine, malformed previous,
  share waited for, part from replaced nonces removed, next ceremony after
  abandon, one bad record of each kind) and the OneBadRecord/ByKind table.
  New file daemon_key_records_test.cpp (NOT yet in test CMake; added in the
  mend) defines the API: key_records.h with read_u64, read_ceremony,
  read_key, read_dealing, read_held (previous, previous_why), read_request,
  read_commit, read_part, read_signed, read_box returning {value, why};
  Threshold::key_record() -> KeyRecord{State absent|readable|unreadable, key,
  why}; admin dnssec_state takes KeyRecord, DnssecState.key_state ("none",
  "readable", "unreadable: <why>") in dnssec_json. Line texts the mend must
  say are the test strings.
- Next steps, in order:
  1. Red run DONE at 4f744c6 (saturn, Release, -Werror): 48 run, the 47 new
     red (2 SIGSEGV = C1; 26 throw; 13 no line; 6 scenario counts),
     PassesOverWhatItCannotUse green. Coordinator ACCEPTED step 2 and ruled:
     (a) add a box step test, red on 0.5.4, own test commit before the mend:
         Records.AnUnreadableSealingKeyIsWrittenAgainByItsOwner (written,
         uncommitted; start(2), box/B "zz"; lines "ceremony 1: the sealing
         key of B cannot be used: not 32 octets in hex" from a's member part,
         no dkg/1/A; b's own pass says "this node's sealing key cannot be
         read, and is written again: not 32 octets in hex" and rewrites box/B
         = hex of box(41); then signs()). Build + run it alone on a Pi (red),
         commit, push.
     (b) final report: table step-1 case -> test holding it (reader row or
         step test); say the reader tables and the upgrade gate cannot be red
         first (readers absent); gate is green by design: list the kinds it
         saw (box ceremony commit dkg held ksk part rrsig sign).
     (c) the gate must prove 0.5.4's writer never writes "public: {}" or a
         short rrsig (read_key needs a public share per holder, read_signed
         an RRSIG of 83+ octets: the gate holds it; say so).
     (d) labels: ADealerOfAHigherDegree... is the COUNT fault (commitments
         count != t), not C2. C2 = *frost_id on a set naming a non-holder
         (:743 coordinator, :909 member). C1 = c.front() :658. C3 = :799.
  2. Step 3, the mend, one commit per reader/kind, pushed: key_records.h/.cpp
     (read_u64, Read<T>, readers, Ceremony/Request moved out of threshold.cpp's
     anonymous namespace, KeyRecord), step() using them with the exact line
     texts in the tests, the admin key_state, the CMake entries (key_records.cpp
     in the daemon lib, daemon_key_records_test.cpp in test/CMakeLists.txt).
     Step also republishes its own box if unreadable. Then step 4: suite once
     + -fsigned-char once with counts, the re-read list, the coverage table.
  3. Then: version 0.5.5, docs (running.md records section, CHANGELOG), wait for "solid" and Tom's go.
  2. The same on the 0.6 line (feature/tir-laws), tests red first there too,
     plus AnAbsentHoldersReportCountsForNothing and running.md's retirement
     wording.
  3. Owed writes: guard checks, one deliberate edit and one run each.
  4. amd64 0.5.4: the hand-started workflow once Tom pushes the tag.
  5. 0.5.5 and the 0.6 mend go nowhere without Tom's go.
- Waiting on Tom: the go to install on inverbeg, then macnessa (asked);
  step (j) separately.

IN PROGRESS: 0.5.4, the Tir-laws key fix on the released Dannan 0.14.2 and
Dagda 0.8.2 (the maintainer's choice, relayed by the coordinator, Decision
68). Branch feature/tir-laws-0.5, worktree ~/devroot/manannan-0.5.4, off the
0.5.3 tag. Nothing of fef4d9a or 8f429dd is ever packaged; build only against
the installed apt -dev packages (MANANNAN_SYSTEM_DEPENDENCIES=ON; pin 0.14.1
moves to 0.14.2; the Pis hold libdannan-dev 0.14.1, so 0.14.2 is installed
on the build Pi first). API read: everything (a) to (j) uses exists in
0.14.2/0.8.2; 0.8.2's registers().open was read as joining, but it refuses a second open, so 9e09b77 IS carried (ruling A).
Port by hand into 0.5.3's threshold.cpp, keeping its store format (box/,
dkg/, commit/, part/; fields only added): the cherry-picks conflict and the
live nodes hold 0.5.2-format registers. Carry, without the crypto ports:
5a2b3c0 (unique ceremony ids, ending() removes dkg/<id>/, a request not
needed removed, !lasts), cb0653f ("previous" share until close), 0641371
(keep serving when a write at start is refused), then 0315b27 and 85eff0a.
Sealing stays 0.5.3's crypto_box to the X25519 box key; the 0.5.4 notes
say so and that nothing weakens 0.5.3. Every 0.6-line threshold test is
carried under its own name (a test that cannot be carried is reported to
the coordinator, not dropped), with the same mutant red checks.
3d3d74a (zone writes on the version read) IS carried (coordinator,
2026-12-11): the fault is present and reachable in 0.5.3 (commit_with_zone
rewrites the zone register with no RegisterExpect; certbot's updates run
it). Its OvertakenChange tests are seen red on 0.5.3's zones.cpp before the
port, green after; anything 0.6-only it leans on is reported before working
round it. 9e09b77 is carried (ruling A; test-only reach). No other fix goes into 0.5.4. 3d3d74a
leans on 0.6-only work; the coordinator ruled: (1) no serial counter on 0.5
(f0d6ef4 stays out; ZoneChange.counted goes; AKeysWrite... drops its counter
check); CountsBothChangesInTheSerial asserts 0.5.3's promise and forces both
changes on one stepped-clock instant: if 0.5.3's stamp then gives both one
serial, that is a 0.5.3 limit, reported to the coordinator and stated in the
notes (from reading: only Manannan's replication carries zones, no AXFR
secondaries), not mended. (2) The OvertakenUpdate tests' interruption
(InterruptedMac, a 0.6 crypto port) becomes a function handed to Updates'
constructor, called after the zone is read and before the commit, the
identity wired in node.cpp's root: no static, no global, no default
argument naming it. Same names, red on 0.5.3. (3) RecordSetTooLarge
(1976429) stays out.
Port state (uncommitted in the worktree): threshold.cpp and threshold.h are
ported. They keep 0.5.3's crypto (crypto_box, direct frost::) and its register
names; step() is 0.6's logic line for line, except for the crypto and the
resize_key gate; retire/retired/fence/wanted_from/RosterView match 0.6;
box_of and next_ceremony are left as 0.5.3/0.6 had them (no extra fix).
node.cpp is ported too (uncommitted): KeySettings{retire_after,
resize_key} with dnssec.retire_after and dnssec.resize_key, passed into
Serving; step_threshold as 0.6's on the contract clock; 0641371's owed writes
whole. daemon_owed_writes_test.cpp adapted to BoxKeys. The threshold tests
are carried by name (all twenty: 0.5.3's five, TakesUpNothingAlreadyClosed,
KeepsTheKeyWhenAResharingIsAbandoned, HoldersFollowTheRosterNotLiveness, the
Laws fixture's eleven, and the new ATwoOfTwoKeyStaysUntilTheResizeIsAllowed),
on a member() helper with BoxKeys. Not carried, to report to the coordinator:
cb0653f's two "sealed again" assertions in PassesOverWhatItCannotUse (0.5
has no resealing; the reading of the share in use beside a later one is
carried). VERSION 0.5.4, pin 0.14.2, debian/control libdannan-dev >= 0.14.2.
corvus-saturn has libdannan0.14 and -dev 0.14.2 installed from the apt
tree's incoming (sha256 checked); the worktree is synced to saturn
/root/m054 and the first compile runs there (log /root/m054-build.log).
3d3d74a: being resolved by hand in the scratch worktree $S/w3d (43dd112 with
the patch applied --3way, crypto.h excluded): zones.h is resolved (no
counter, no RecordSetTooLarge, _change_mutex in place of _serial_mutex; it
needs #include <mutex>); left: zones.cpp (5), updates.{h,cpp} (5),
routes.cpp, store_backend.{h,cpp}, memory_backend.h, daemon_updates_test.cpp
(5), CHANGELOG; the Updates seam (a function in the constructor, identity
wired in node.cpp). Then copy into the 0.5.4 worktree, see the OvertakenChange
and OvertakenUpdate tests red with the version check taken out, then green.
Then the CHANGELOG, configuration.md and running.md.
Step (j): on 0.5.4 the t-mismatch re-share is gated by dnssec.resize_key,
off by default (accepted). Red check: guard out, the new test
ATwoOfTwoKeyStaysUntilTheResizeIsAllowed fails. Notes say whose setting
counts (the coordinator's own config at that step) and that it is turned on,
on both nodes, only at the maintainer's go.
Then: suite once plus one -fsigned-char run on a claimed Pi; tag 0.5.4;
build-deb from a fresh clone; debs and sha256s to the coordinator (not the
apt tree until the maintainer signs); install inverbeg then macnessa only on
the maintainer's own go in this session, one at a time, with backups and
read-backs, reporting at each node.

feature/tir-laws 85eff0a (the 0.6 line): review closed by the coordinator,
438/438. It waits on Dannan 0.15.0 for 0.6.0; merge into feature/pq-crypto
then.

The design (requirements (a) to (j); every test red before its code, forced, no
loops):
- threshold_for(n): 1 for n of 1 or 2, n/2+1 from 3 up (a, f). Test
  SizesTheKey, rewritten.
- Wanted gains absent (holders not active now), gone (holders this node has
  not heard from for longer than dnssec.retire_after, default 24h), majority
  (nodes().partition().majority), lease (the coordinator Lease). node.cpp
  sets holders to nodes().members() intersected with sealers, not active()
  (b).
- Every node writes its report gone/<self> (sorted, only when it changes).
  The coordinator retires X only when wanted.majority holds and more than
  half of the holders, counting only those present, report X gone (c, e, h).
  The write is fenced (Dagda docs/guide/leases.md, examples/fenced_write.cpp):
  standing() checked, a fence register fence/retire holding the Lease, put
  on RegisterExpect of the version read, and retired/<X> carrying {epoch} in
  the same commit (i). A reader admits retired/<X> only if
  dagda::lease::fence(the lease record, epoch) admits it. node.cpp calls
  nodes().retire(id) for each admitted retired node that is not active. The
  coordinator removes retired/<X> once X is a holder and present again.
  Public Threshold::retire(lease, nodes) for the lost-lease test.
- Holders are wanted.holders minus the retired. A ceremony opens only when
  every member is present (otherwise "waits for X to be here"). Its dealers
  are t old holders that are present. It is abandoned only when a member
  leaves the holders.
- Re-share also when key->t != threshold_for(holders): the named upgrade step
  from the live 2 of 2 to 1 of 2 (j), run on the nodes only at the
  maintainer's go. Test: a raw ceremony with t 2 makes 2 of 2, then re-shared
  to 1 of 2 with the group key kept.
- Old shares (g): at a ceremony's close the coordinator removes held/<x> and
  gone/<x> of every node that is not a new holder; a member that is not a
  holder removes its own held/; "previous" goes once the key closes (already
  so). Docs: a backup holds its generation's share and is as sensitive as the
  key. macnessa's pre-join backup (1 of 1) stays, root only, until 0.6.0 is
  live; then the maintainer decides.
- Tests: SizesTheKey; HoldersFollowTheRosterNotLiveness;
  ACeremonyWaitsForAnAbsentMember; AGoneHolderIsRetiredAndTheKeyStillSigns
  (3 nodes, then t=1 of 2); EvenSplitRetiresNobody (2|2); MajoritySideRetiresOnlyTheOther
  (2|1); OneNodesViewRetiresNobody (the coordinator alone cannot hear X);
  ALostLeaseRetiresNobody; ARetiredNodeRejoinsAsNewHoldingNoOldShare;
  NoNodeHoldsAPastGenerationsShare; ATwoOfTwoKeyIsResharedToOneOfTwo.
- Docs: configuration.md (dnssec.retire_after), running.md and the spec: t
  per size and why (two nodes: either one is the whole key; add a third
  back after a loss), the two-node limit (one of two gone: no lease, nothing
  signs or retires, RRSIGs lapse within 30 days), no founder (each
  bootstrap list names every other node), backups' sensitivity.
Next: write the tests and code, then the docs, then the suite on a claimed
Pi (nice 19, CI_JOBS = cores claimed). Then the coordinator's 0.5.4 points
and the maintainer's 0.5.4 question, still unasked. Live: macnessa and
inverbeg are one cluster with key generation 2, 2 of 2; nobody turns DNSSEC
on and no third node joins until 0.6.0 is live.

Done on the maintainer's go (2026-12-11): cv.tomcully.com A records and its
_acme-challenge zone with three update keys; inverbeg joined as dns2
(31.108.8.20, cluster port 7449 forwarded at both sites, each node's
bootstrap naming the other); every tomcully.com delegation names dns1 and
dns2. A failover test, each node stopped alone, passed both ways. Each
node's certbot pre-hook (renewal-hooks/pre/rfc2136-server.sh, candidates in
/etc/letsencrypt/rfc2136-servers) points its rfc2136 files at the first DNS
node answering on TCP 53, itself first where it is one; old files in
/root/ini-bak-20261211. Backups of the join are on both nodes (pre-join, and
inverbeg's joined generation 2).

State (2026-12-11). The maintainer, through the coordinator: "Continue with
everything". 0.5.3 is released: on apt for arm64, main and the tag
on both servers. The three nodes run 0.5.2, each a cluster of one, and go to
0.6.0 (Decision 60). 0.6.0 is the post-quantum work (Decision 37) with the
plugins built in (Decision 38), on Dannan 0.15.0 and Dagda 0.9.0; its focus
and what is paused are under "Scope of 0.6.0".

Branches, all on origin (the forge is behind: see HOLD):

| Branch | Holds | State |
| --- | --- | --- |
| develop (98f8b86) and main (7229d39) | 0.5.3 and the hosted CI mend | hosted CI and CodeQL on, passing on both ; develop also pins libdannan0.14 in ci.yml, without which apt takes 0.14.2 and the install fails: main has it at its next move, and its CI would fail if run before |
| feature/pq-crypto | the 0.6 line with 216, 220, 224 to 231, faults A and B, the serial, the root tests, LLMS.yaml and 0.5.3, on Dannan fef4d9a and Dagda wrap2 8f429dd | develop 98f8b86 merged; suite 415/415 at 5e33f2e; the commits since, to 3d3d74a, are not built |
| feature/dannan-0.15-tip | this plan; the code for Dannan crypto-ports' tip (a8cc628, 0d549e6) | cannot compile until Dagda's pair |
| feature/link-siblings, udp-arrival-address, update-value-limit, llms-yaml | in feature/pq-crypto | delete on both servers once it is in develop, after a content check |

Written, and neither built nor run: the conditional zone write (the fault
below), 3d3d74a on feature/pq-crypto, with its forced tests, docs, CHANGELOG and
LLMS.yaml. It is the first thing built in the 0.6.0 gate, red then green. The
rest waits on Dannan 0.15.0 and Dagda 0.9.0. The
signed `char` check is answered and closed by the coordinator (2026-12-11):
Dannan 0.9.0 to 0.14.2, built where `char` is signed (x86-64, macOS), loses
names holding a byte of 0x80 or more when a slot moves between replica sets;
neither Manannan nor Dagda uses the agreement it is in, and by reading our own
code has no such comparison. Dannan 0.15.0 is held for the mend.

On feature/pq-crypto and NOT YET BUILT OR RUN: the two tests rewritten to force
their case (DnsServer.SwapsTheCatalogWhileAnswering, which steps the io context
itself, and the reversed order in Zones.RepairsWhatAMergeLeftInvalidAlikeOnEveryNode;
the first is still to be shown red with the refresh broken); the unsigned cast in
admin/mount.cpp with its test case; and `tools/ci.sh signed-char`, the suite
with -fsigned-char, siblings included. Every gate has that step from now on;
its first run is in the 0.6.0 gate, not before (the coordinator's order: the
pins change first).

A test runs once (see Principles): the search is done and answered. Owed in
the 0.6.0 gate, each once (the coordinator: no cores earlier):

- Built and green, and seen red: DnsServer.SwapsTheCatalogWhileAnswering with
  refreshing() taken out of the listener's refresh;
  Zones.RepairsWhatAMergeLeftInvalidAlikeOnEveryNode with build_snapshot's
  sort by key taken out, and its CNAME between two sets with the last set
  compared deciding;
  DnsRateLimit.LosesNoCountToAnotherThreadsBetweenItsReadAndItsWrite with a
  store in place of count_response's exchange.
- The four writers of the Zones serial test stay as they are; they force
  nothing and may pass with _serial_mutex lost. Two seams were read for and
  set aside: Dagda's Interpose (a register commit waits on no peer:
  Space::commit_path accepts here and owes the peers), and a commit handed in
  to Zones, which names dagda::Context directly (seven commits, five gets, and
  every construction in the tests), and whose green run could only wait a
  set time for a second writer that never comes. The seam to use is the
  condition in the fault below.

FAULT, found by reading 2026-12-11; in 0.5.3 and on the nodes too. A zone write
reads the zone's settings, then writes them back with the change, and nothing
covers the two together: _serial_mutex is taken only after the read. DNS
updates run on their own thread and the admin API on its workers, so a settings
change between the two is lost without a word, and a zone removed between them
is made again. The mend goes into 0.6.0 (Decision 66), and is the first thing
built in its gate, red then green.

Read in Dagda at the pin, and to be read again at 0.9.0: Space::commit_path
holds one lock from picking the commit's parent to accepting the commit, and
RegisterMutation::edit compares every register of the commit with that parent
before any is written; one that fails writes none. A version is a stamp and a
node, and a stamp is always above every one the space has carried, so a zone
removed and made again has another version. Two nodes committing at the same
moment can both pass; the later then wins at the merge. That stays with 219, and
the 0.6.0 notes say so.

The paths that read a zone and write it back, all to go through one
conditional write in Zones, which reads, decides, commits on the version read,
and on a conflict reads and decides the whole request again, up to a set number
of tries; then nothing is written, a line is logged and the caller told:

- zones.cpp: commit_with_zone, under put_record_set, remove_record_set and
  apply_changes (record sets, the serial); put_zone (create, on absent; settings);
  remove_zone (also the sets found by its list: one added meanwhile is orphaned);
  apply_batch.
- updates.cpp: Updates::handle (prerequisites, limits and checks decided on
  each new read; tries used up is SERVFAIL); put_update_key and
  remove_update_key, which write nothing of the zone today and are to write its
  register, so that one condition covers every change to a zone.
- admin: create_zone, patch_zone_route, delete_zone, submit_changes,
  create_update_key, delete_update_key. A change carries If-Match, so the
  commit is made on that version and a conflict is 412, with no retry; a
  create that finds the zone there is 409. A PATCH sets only the fields sent.
- Not of this kind, left alone: reseal_update_keys (a seal carries its key's
  id), write_values, save_rollover, publish_keys, acknowledge, the threshold
  space. The zone-signing keys are not kept in the zone's register.

The rules of it (the coordinator, 2026-12-11):

- A write of a key writes its zone's register in the same commit and on the
  version read. A key has one zone, so one commit always holds it. It does not
  raise the zone's count, since nothing the zone answers changed; the serial served can
  still move, because it is the larger of the count and the newest stamp's
  seconds (Decision 64). There are no transfers, so nothing fetches for it.
- A zone's change or removal through the API with no If-Match is refused, 428.
  A create is made on there being no zone, 409. A key's create or delete takes
  no If-Match: it is made on the version read and tried again on a conflict;
  tries used up is 503 and nothing written. No zone write is without a condition.
- What else decides an update and is in no register: the node's own
  configuration (its relaxations) and the clock. Read once for a request, not
  in the condition, and named here as not covered.

Tests, each forced, and seen red once in the gate with its condition out:

- OvertakenChange (daemon_zones_test.cpp), a second Zones over the same store
  writing from inside the decision: a settings change beside a record set; a
  removed zone that must not come back; a zone made again told from the one
  read; the serial; tries used up.
- OvertakenUpdate (daemon_updates_test.cpp), a MAC that has something happen
  while it is computed: a settings change during an update; an update whose key
  changed between its check and its commit, decided again (red with the zone
  write taken out of the key's removal); tries used up, SERVFAIL; a settings
  change between the read and the commit of a key's write.
- AdminRoutes.AChangeDecidedFromAnOlderZoneIsRefused: 412 and 409.
- The serial's red needs two things out together: the condition, and the count
  read under _serial_mutex after the decision (read before it instead). With
  the condition in, that order alone is harmless: nothing lies between the
  count's read and the commit for a test to step into.

Until 0.6.0 is on the nodes: after a settings change or a removal on a live
zone, read it back.

HOLD: no pushes to the forge (git.tomcully.com) until the coordinator releases
it (2026-12-11; its nodes are being measured). Push to origin only. On release,
bring the forge level: feature/pq-crypto and feature/dannan-0.15-tip, and any
other branch pushed to origin since.

Next, in order:

1. Done on feature/pq-crypto: faults A and B, the serial and the root tests
   (see COMPLETED); nothing in hand there. Left of it:
   - Both root tests run again after the repin to Dannan 0.15.0, which changes
     what a failed write of the counters does: that result is the one that
     counts. They run under ASan and TSan in the full gate; a skip, if one is
     needed, is named in the record.
   - Found by them: a restart's first load knows no key sets, so roll() sets
     next_in_set back and the two-TTL wait begins again: a rollover comes at
     least two hours after a restart. Harmless; not changed.
   The rest of 0.6.0 waits on Dagda and Dannan. ci.yml names libdannan-dev and libdannan0.15 0.15.0 (check the runtime
   package's name at the repin) and libdagda-dev 0.9.0, so hosted CI can pass only once both are published. deb-amd64.yml
   takes Dagda by debian/control's range, tried with stubbed apt and not yet
   run on GitHub; an Intel job always names its libdagda-dev version.
   At the repin, check that Dagda 0.9.0 carries 0.8.5's repair fix: it matters
   to Manannan only once nodes share a cluster (Decision 25). Manannan keeps
   Dagda's default extent (16 MiB) and sets no repair limit; its objects are
   register tree nodes, at most 128 values of 64 KiB, in practice far smaller.
2. At the repin, let codeql.yml analyse with a build: Decision 58's
   condition, an amd64 libdagda-dev of the pinned version, is met for 0.8.2.
   It passes without one, so develop gets no push for this alone.
3. feature/pq-crypto's LLMS.yaml still needs, at the repin: how the links
   between nodes are protected and whether that is post-quantum, from the tagged Dannan 0.15.0's code (the
   coordinator clears the file for 0.6.0 once that is in), the
   dependencies' manifest and provided_by once Dannan and Dagda have files on
   their main branches, and version (format 0.8.0) and checked_against at
   the release. CHANGELOG.md has its 0.6.0 section: check it again at the
   release.
4. Dannan's feature/crypto-ports is pushed at dfa19eb and calls itself
   0.15.0, so at the repin sibling-version.cmake's Dannan half goes. It is
   not a release (no full suite yet): build and test against it, never tag
   on it. Dannan's history was rewritten on 2026-12-11 and every id in this
   plan and in tools/siblings.sh is the new one; a clone from before it is
   fetched again with `--force --tags`, never merged or pushed. The repin
   itself waits for step 5's Dagda commit.
5. When Dagda sends its pair (asked 2026-12-10: Dannan crypto-ports a729bb1
   or later, with a wrap2 commit holding 0.8.3's fix; it sends the hash, the
   Dannan commit tested and its suite count): move the pins in
   tools/siblings.sh, bring pq-crypto into the tip branch, fix what the compile
   finds, and run the suite on a claimed Pi. Not started there: it comes
   after Dagda 0.8.4 and DurableStore's release, the coordinator's order.
   Its commit installing the fixture crypto.h comes then too; until the pin
   has it, tools/siblings.sh installs that header. At this repin, write in LLMS.yaml, from the code, how
   node-to-node links are protected: its TLS entry covers only the admin API
   and outgoing requests. Dannan 0.14.1 has X25519 alone; the coordinator
   says 0.15.0's new wire protocol uses X25519MLKEM768 (to be checked).
6. The 0.6.0 gate, once Dannan 0.15.0 and Dagda 0.9.0 are tagged: pins to
   the tags, the full matrix once, squash onto develop, release. Before it,
   check that 0.15.0's changelog names both of Dannan's HTTP server fixes (it says
   both are in).

Who waits on what: steps 4 and 5 on Dagda; step 6 on both tags;
the coordinator is told when a gate passes and when packages are staged. No
question is open with the owner.

Cautions:
- If the admin API on a node answers 503, tell the coordinator before
  restarting anything (2026-12-11).
- Commits from before the rewrite (2026-12-10) must not come back: never
  merge or push a branch made from an old id. Names in a new commit follow
  Decision 55.
- Mimir holds tomcully.com's only live data in memory on the three nodes
  until Mimir 0.3.0 (the owner leaves it so): never restart two nodes, or
  two Mimir services, at once. Nothing that restarts Mimir on a node (a
  reboot, package work) until Mimir's own fix is in (the coordinator,
  2026-12-10). Manannan may be restarted on the owner's go: 0.5.2 does not
  reach Dannan's agreement layer, directly or through Dagda 0.8.2.
- Node installs: pin every package not meant to move and simulate with
  apt-get -s first (the 0.5.2 install moved dannan-tools 0.12.4 to 0.14.1;
  Macha checks that against its custody files, no rollback without the
  coordinator's word).
- When the owner says EC2 is stopped: delete ssh.tomcully.com's A record and
  the ACM validation CNAME from Route 53, keeping a copy first (his go is
  given).

## Scope of 0.6.0

The maintainer's order (2026-12-07): the single focus is adopting the
latest Dannan and Dagda post-quantum work: the repin, the Suite, the custody
upgrade, the derivation move, the TimeSource, the TLS relaxations and what
the repin breaks. Dannan's design is TODO/2026-12-06-crypto-ports.md there;
Manannan's are TODO/2026-12-06-sealing.md and
TODO/2026-12-06-threshold-port.md.

Done on feature/pq-crypto: Steps A to C.6; the Suite wiring; the re-seal
(Decision 51); the rollover's derivation boundary; `manannan
upgrade-custody`, run by postinst with the node stopped; the injected
clocks; the browser fingerprint through an injected Hash.

Done on feature/dannan-0.15-tip, not compiled: one PosixFileSystem made by
the root; the four TLS relaxations (aws.checkip, aws.route53,
cloudflare.trace, admin.browser) with tls.relaxations.<name>.refuse.

Facts the adoption rests on:
- Dannan's clocks are required from 05d2a0f: options clocks left null throw
  std::invalid_argument; Membership is (self, dead_after, time, wall,
  known, ...); Readiness takes wall first. Dagda's wrap2 headers still
  default to steady_time_source(), which is why the tip waits on its pair.
- TlsTuning's groups and signature_algorithms are required, from suite.tls.
  Classical use goes under TlsTuning::classical; allow_rsa needs
  classical.peer, and AWS's ClientTls adds the three rsa_* algorithms.
- Dannan's OpenSSL floor is 3.5. Its packages and Dagda's match any patch of
  one minor: CMake asks 0.15.0 and 0.9.0, debian/control the same ranges.
- Dagda 0.9.0 keeps its node-local ledgers under derive_local_v1 and the v1
  storage key, so Decision 46's bridge stays through 0.9.0. The store's
  WrapSuite verifier (node.cpp, Ed25519 now) comes from the Suite.
- Sanitized -dev debs come with Dannan 0.16.0 and Dagda's first release on
  it, so 0.6.0's matrix builds the sanitized siblings from source.

Paused by the order, then in 0.6.0 or after it as the owner says: the
authentication plugin and dashboard, the routes the KSK roll needs, the
rest of Dannan 0.13 (named_slots, true_time, watch_revocations,
Setting::Kind::node, external_ip per family).

After 0.6.0:
- Step D, once Dagda 0.10.0 is tagged: its layout v20 and contract 9
  (dagda-migrate --to-v20), retiring the storage-key bridge. Manannan does
  not move to Dannan 0.16, where derive_local_v1 goes, before that.
- After Dagda 0.11.0, when Dagda names the releases: the registrar plugins
  (its lease-bound secret) and the version-checked write (219).
- CORS on the admin API (the owner, 2026-12-11: "Every API needs to do
  CORS"): from Dannan's HTTP core in 0.16.0, never our own, so after Step D;
  each API needs its own scope in the token.
- The dashboard, when it is taken up: built from the start as a plugin of
  the group's shared admin shell that also runs standalone (the owner's
  order, 2026-12-11). Manannan has no admin UI today.
- After every node is on 0.6: remove the box/ registers and box sealings
  (sealing.x25519).

Pi set-up: the Pis have no GitHub. Dannan and Dagda are there as bundles or
bare repositories, named by MANANNAN_DANNAN_REPOSITORY and
MANANNAN_DAGDA_REPOSITORY: build-1 and build-4 /root/mapi/pqdeps, build-3
/root/m220-deps, build-4 also /root/manannan-216/deps. TSan runs only on the
clang 19 Pi (CLAUDE.local.md). Tests that write raw registers into a space
the code under test holds reach it with heads().id_of(name): a second open
throws.

## Open items

| Item | Owner | Waits on |
| --- | --- | --- |
| Site B as dns2 (on 0.5.2 now): dns.listen <site B's LAN address>:53 (confirm on the node; one address); firewall UDP and TCP 53; apex NS naming dns2; then the router's forward | the owner, then Manannan | the crypto focus lifted (the owner, 2026-12-08), then his go at each node step |
| Delete the two old RSA certificates in ACM (build/rsa-audit-2026-11-30.md step 6) | the owner, by hand | nothing |
| Old stores: every register space takes Dagda's default window of 30 days for removals (the same in 0.5.2), and a node restored from a backup in a cluster can reuse its commit numbers and lose writes. docs/running.md, "Old stores and backups", has the limit, the author-chain-broken step (proven by Dagda on 0.5.0, 0.7.0, 0.8.2 and 0.8.5's code, the coordinator, 2026-12-11) and that a node that lost its store joins empty (0b5be38). Dagda (2026-12-11): the author-chain fault needs a store first written by 0.5.0; ours began on 0.6.1, so are not exposed, and the order in which spaces are opened need not change. No live node is restored from a backup, and no store emptied, without asking the coordinator (2026-12-11) | Manannan | at the repin, what 0.9.0 changes |
| Before the first join: the Dagda in use has 0.8.6's two fixes (an empty node refilled with every object, and no writes lost after a restore; the coordinator says 0.9.0 must carry them), and a join to an empty node is tried in a test comparing every zone, key and share, a node leaving in the middle of its join included, and a node that lost its store joining empty with its old custody, as docs/running.md says (not tried here yet). Manannan keeps nothing outside register spaces: no objects of its own, no refs on a register; besides them it uses only leases | Manannan | Dagda 0.9.0 |
| Rollover: the sealed counter moves before the state is saved, in 0.5.0 to 0.5.3 too. A lost save withdraws the old key at once and rolls a second time early. Fixed in 0.6.0; no 0.5.4 unless 0.6.0 is late. No rollover state is older than the code (f413fbe, 2026-12-01 19:06Z), so none is due before 2027-03-01. A second 0.5.x case (read in the code, not tried): the counter's own write fails. The log then says once, at that moment, `the key-signing key's ceremony could not take its step:` and the disk's reason; after it that node's signed answers fail validation while the other nodes' pass, since it signs with the old key but no longer publishes it, until it rolls again early. The cure as read, not tried: free the disk, then restart that node, which goes back to the old key from its counter. Not before 2027-03-01 19:06Z, as the first; a 0.5.4, if made, covers both. | Manannan | 0.6.0 on the nodes; by mid February without it, raise a 0.5.4 with the coordinator |
| Condition for 0.6.0 on a live node (the coordinator's): on each node, before the first is touched, the stored stamps and the kept clock ceiling are read and neither is ahead of the clock | Manannan | Dannan 0.15.0's docs for how to read them, then the owner's go |
| 219: Version-checked RRset write, before two nodes take challenges for one name | Manannan | Dagda's G3, a version the cluster decides, after its 0.11.0: RegisterExpect checks one node's view only. Not in 0.6.0; until then one node takes a name's challenges |
| Aonbharr's M1 first (the owner, 2026-12-07: Aonbharr waits on it): routing policies and health checks, spec section 10; design document first | Manannan | paused by the maintainer's order (2026-12-07), then 0.6.0 |
| Aonbharr's M3 (ACME for many tenant names: a key limited to TXT at exactly its name; sealed keys scaling per node; the version-checked write; proved on a delegated test zone) | Manannan | paused by the maintainer's order (2026-12-07), then M1; the owner's go for the test zone |
| Aonbharr's M2 (ECS steering) | Manannan | paused by the maintainer's order (2026-12-07), then M3 |
| The production nodes become one cluster (Decision 25), by docs/running.md's "Making a cluster": every node on 0.6 first, the node holding the zones founds, the others join one at a time. Needs TCP 7437 reachable at each site (or the relay), so a port forward or a check of each router | Owner, each step | 0.6.0 installed on every node |

git.tomcully.com on site A's packaged service (since 2026-12-08, moved
from manannan-dev on the owner's go): SOA and NS dns1.tomcully.com, the
three sites' A records, TTL 60, delegated from Route 53 (NS
dns1.tomcully.com, TTL 60). TSIG keys
{a,b,c}.acme.git.tomcully.com, limited to
_acme-challenge.git.tomcully.com, were made again there (new secrets in
each node's certbot ini; each proved by a signed add and delete). All
three certbots send to this one node, so no cross-node race arises today.
tomcully.com (since 2026-12-08, the owner's order to move the site onto the
nodes): `_acme-challenge.tomcully.com.` and `_acme-challenge.www.tomcully.com.`
are zones on the same service, delegated from Route 53 (NS dns1.tomcully.com,
TTL 60), with TSIG keys {a,b,c}.acme.tomcully.com and
.acme.www.tomcully.com; the same one-node rule holds.
The admin API listens on 127.0.0.1:8445 (8443 is another service's).

## Principles

- Every 0.4 function keeps working through every change (the spec's R1 to
  R7).
- No special nodes; one node is a cluster of one.
- Answering never waits: queries are served from an in-memory snapshot.
- No network in tests; time is injected; signatures are checked against
  independent vectors.
- Every reader of outside bytes is bounded and fuzzed. Every retry has
  back-off, a budget, a visible parked state and an operator action.
- A published version is never rebuilt.
- Build-cluster rules are CLAUDE.md's and the coordinator's: claimed Pis
  only, nice 19, -j at most the cores claimed, one step at a time, release
  at once, wait in the background, never poll. Tir ML keeps 1 core on
  every Pi (the maintainer, 2026-12-07); the priority order is Dannan,
  Ilmarinen, Dagda, Manannan. The full matrix runs once per minor
  release; a branch or patch gets the release build and suite. Hosted CI is
  never a gate. A minor or patch
  release is tagged as soon as its gate passes, reported to the
  coordinator and staged in incoming/.
  A test that fails at random is a finding, never a rerun. A test runs
  once (the owner, 2026-12-11: "bullshit brute force 1000 run testing is
  poor engineering and will not be tolerated"): a race or fault is found by
  reading and shown by a test that forces it, red without the mend and green
  with it; if it cannot be forced, the missing seam is the work. No loops
  over seeds, no --gtest_repeat, no soak to gain confidence. The
  timed fuzz step stays: it looks for new inputs, once per minor release
  (the coordinator, 2026-12-11). Pins move only
  at a minor release or for a fix.

## Standing orders

- No mutant sweeps, rebuild loops or reruns to diagnose (the maintainer, 2026-12-11). A guard is read, the test that must fail without it named, and shown with one deliberate edit and one run each way.
- LLMS.yaml (the owner, 2026-12-10): every project carries an `LLMS.yaml` in
  its root, following the LLMS.yaml project's specification, committed with
  its next release (0.6.0 here) and changed in the same commit as anything
  it describes. It refers, it does not contain (the owner, the same day;
  at most 1 MB, the owner, so nothing more is cut for size): one interface entry per contract someone builds
  against, pointing to the document that lists its members; a conformance
  note is a sentence; major components only. A document it should point to
  and cannot is a gap for this plan, never written out in the file. As a
  core project's it covers every route, interface, outside standard
  (cryptographic ones included, and whether TLS is post-quantum yet),
  package and dependency, each claim taken from the code. No commands,
  instructions, secrets, private addresses or host names. Checked against
  the schema by hand, never in CMake, the suite or the scripts; not
  installed by the package. Anything the schema could usefully carry goes to
  the LLMS.yaml session as a suggestion (what, a real example, who would use
  it); a field of our own begins `x-` until the owner has reviewed it.
  The full text: lir-develop-cluster/build/llms-yaml-order.md.

- Before any release, patch releases included, LLMS.yaml is updated and
  rationalised; no tag until it is (the owner, 2026-12-10: "Before any
  release, LLMS.yaml MUST be updated and rationalised"). Steps:
  lir-develop-cluster/build/llms-yaml-order.md, "Before every release".
- LLMS.yaml's format 0.7.0 (the coordinator, 2026-12-10): taken up with
  0.6.0's file, at the repin and before the tag; 0.5.3 stays as tagged. New:
  project.manifest, manifest on dependencies, provided_by, identifier on
  standards, project.checked_against, and a checker. A project is named or
  linked only if its repository is public on GitHub. The seven points end
  lir-develop-cluster/build/llms-yaml-order.md; the format is section 5.6 of
  the LLMS.yaml project's docs/specification.md.
- Every commit on GitHub is also on the forge, and branches completely
  merged are deleted from both (the owner, 2026-12-10). The old commits in
  GitHub's pull request refs are not copied back. A squash-merged branch
  goes once its work is proved by content to be in develop (the owner:
  "Delete all ten", 2026-12-10, for the first ten); Manannan asks him before
  each list. Steps: lir-develop-cluster/build/branches-order.md.

## Decisions

Numbers are kept; gaps are decisions finished or superseded (git history).

1. Packages for Debian trixie, arm64 and x86-64.
2. Configuration is YAML through yaml-cpp; secrets never in the main file.
3. The service ships disabled; the packaged configuration is an example.
5. README is install-and-set-up only; everything else is in docs/.
6. The stack dialect (Google, 160 columns), checked in CI.
7. Every build and test runs on a claimed build-cluster Pi, never the Mac.
8. Minor and patch releases are cut without asking once their tasks are
   done (tag, build, stage in incoming/). A major bump, pushes and the apt
   upload are the owner's.
10. Git flow: develop, feature branches squashed onto it, main only at a
    release; bare `x.y.z` tags.
11. Layout: manannan/include, manannan/<subsystem>, manannan/test,
    manannan/fuzz, tools/; `_name` private members.
12. config.yaml and secrets.yaml (0600), `--a-b` and `MANANNAN_A_B`
    overrides, /usr/bin, a manannan system user. From 0.5.0 zones and
    configuration live in Dagda (Decision 17).
13. An injected clock; a Secret type for credentials; `-Wthread-safety`
    under clang.
14. The full group CI set and project files.
16. No GitHub Support request about pull-request refs holding pre-rewrite
    commits. Not to be raised again.
17. 0.5.0 is the design in TODO/2026-11-23-clustered-dns-spec.md (its
    section 15 is the owner's answers): Manannan owns its DNS server;
    configuration and zones live in Dagda; the production nodes join one
    cluster.
18. No browser or account-acting tool unless the owner asks in that
    message; authenticated CLIs stay within the named repository and task.
20. No RSA in anything Manannan runs or serves; its DNSSEC refuses RSA
    in its zones. Accepted only where outside systems force it (the
    registry API's certificates, ACM's cross-signature, the mail provider's
    DKIM, the archives' keys). Reason: a possible break of RSA-2048.
21. The packaged address source serves an all-ECDSA chain;
    amazon_check_ip stays, documented as RSA-bound. Reason: a forged answer
    would be published.
22. Manannan is to replace the hosted registry for the owner's zones,
    later.
23. The registry key's scope is left as it is (the owner).
24. Key custody on upgrade comes from postinst: `manannan --init-custody`
    into `systemd-creds encrypt`, loaded with LoadCredentialEncrypted.
25. The three production nodes become one cluster: one founds from its 0.4
    files, the others join; cross-site cluster settings are planned before
    the upgrade.
26. A node's 0.4 registries move into the store by a one-time automatic
    import, its records bound to itself; config.yaml is never rewritten.
27. Zones enter the store only through the API.
28. DNS serving is off until dns.listen names addresses.
29. FROST's group operations come from libsodium, a dependency taken on
    purpose.
30. Rollover: each node's ZSK every 90 days by pre-publication; the
    threshold KSK on demand only, by double signature, its DS through CDS
    and CDNSKEY. A lost node is handled by re-sharing.
31. The internal resolver verifies others' RSA signatures (the root signs
    with RSA), in that validator only.
32. The admin listener is off until admin.listen names addresses, internal
    unless admin.public. Always HTTPS: the operator's certificate, else a
    self-signed ECDSA P-256 one the node makes, its fingerprint logged.
33. Dashboard sessions live in the store, holding only token hashes.
34. The break-glass administrator's Argon2id hash lives in the store, one
    password for every node.
35. git.tomcully.com is a zone delegated to Manannan: an A set node-bound
    to the three sites, no AAAA; apex NS names dns1 (and dns2 later)
    explicitly, never site C (its router cannot forward 53). ECDSA
    certificates by certbot dns-rfc2136 with a TSIG key per Ilmarinen node
    limited to _acme-challenge.git.tomcully.com, chain ISRG Root X2. Health
    checks, when they land, probe Ilmarinen's GET /health through HAProxy.
    The NS is changed only on the owner's go.
37. P0: all cryptography moves behind Dannan 0.15.0's dannan::crypto
    ports, adapters chosen in the root, never hand-rolled. FROST is
    Manannan's own port. Validation stays verify-only. HTTP goes through
    Dannan's http::Requester. Post-quantum is never weakened for brevity or
    compatibility.
38. The plugins are C++20 classes built in the root with their ports; no C
    ABI, loader or manannan-dev package. Released with 37 as 0.6.0.
    Reason: the IoC rule forbids factories.
39. Every relaxation of external security logs WARN and has a refuse
    setting: aws.checkip, aws.route53, cloudflare.trace, admin.browser,
    dnssec.validate, dnssec.sign, dnssec.nsec3, sealing.x25519, idp.verify.
    Accepted by default. TLS is checked by Dannan; classical verifiers are
    wrapped in RelaxedVerifier; Ed25519 signing gives the same WARN. TSIG
    and SigV4 are symmetric and need none. Reason: compatibility never
    hides a weakening.
40. NSEC3's SHA-1 goes through Dannan's Hash port as relaxation
    dnssec.nsec3; refusing it means NSEC only. Reason: RFC 5155 has no
    other hash.
41. Manannan is a distributed DNS backend, not a plugin-based dynamic DNS
    updater (the owner).
42. Records an update writes at an _acme-challenge name are kept with TTL
    0. Reason: several nodes renew one name, and a cached challenge fails
    the others.
43. The admin's write-batch digest is SHA-256 through the Hash port.
    Reason: BLAKE2b-128 would need a hand-rolled primitive.
44. Sealing's details (HKDF-SHA-384 seed and keys, zero nonce, AAD binding
    context and recipient, wire form 01; the kept box opens under
    sealing.x25519): TODO/2026-12-06-sealing.md. Reason: post-quantum is
    never weakened for compatibility.
45. The IoC check covers manannan/ and plugins/, not tests or fuzz
    targets; loggers/util.cpp is the console sink's adapter; network code
    sits in its own adapter files; aws::Secret is Dannan's Secret. Reason:
    each port keeps its one real adapter, and secrets are handled in one
    place.
46. Until layout v20 re-keys the store, Dagda's storage key is derived
    from the cluster key loaded as v1 (HKDF-SHA256), while Dannan takes it
    as v2 (SHA-384). Not a relaxation, no WARN: a 256-bit key keeps 128
    bits against Grover, and the wrap is wrap/2. Reason: wrap2 refuses
    wrap/1 data.
47. Node-local keys move to SHA-384 at Dannan 0.15.0 (the maintainer:
    "SHA-384, consumers re-seal"). Sealed data is opened under the old
    HKDF-SHA256 key and sealed again; DNSSEC zone-signing keys change only
    through a pre-published roll (generations already published keep the
    old derivation). Reason: re-deriving a published signing key in place
    would break validation, and the roll is what Decision 30 already
    provides.
48. Dagda runs the only collector (the owner, 2026-12-07, relayed by
    Dagda): Manannan never collects, sweeps or deletes Dagda's objects;
    it keeps everything as register values and removes only its own keys
    with register ops. Reason: Dagda's collector frees what no register,
    claim or provider names; a second collector would race it.
49. Dependencies are linked, never built from their sources (the owner,
    2026-12-07): find_package against installed packages, or a sibling's
    install prefix during development. Reason: the stack ships -dev
    packages; copies in a build drift from what the nodes run.
    Sanitizer builds link the sanitized -dev debs (the owner: "Sanitized
    debs only"), building from source only until those are on apt.
50. Aonbharr's work runs M1, then M3, then M2 (the owner, 2026-12-07).
    Reason: Aonbharr is blocked on M1's routing policies and health checks.
51. The hybrid sealing keeps one wire form across the derivation move: no
    form octet per derivation. A node knows a value needs sealing again by
    Sealer::fresh (it opens under the node's current key), and Sealing
    opens with the previous HybridSealer (HKDF-SHA256) when the current one
    fails, with no relaxation, since that key is post-quantum too. Reason:
    a form octet records the sender's derivation, not the recipient's, so a
    value a 0.6 node sealed to a 0.5 node's old key would look current once
    that node upgraded.
52. An update holding a set past the store's value bound is REFUSED, not
    SERVFAIL. Reason: the fault is the update's, and a client would retry a
    SERVFAIL.
53. Only a wildcard UDP bind reads each datagram's arrival address; a
    socket on one address receives as before. Reason: it already answers
    from that address.
54. Until the pins are tags, tools/siblings.sh installs each pinned commit
    under the release it leads to, the versions CMakeLists.txt asks for.
    Reason: Dannan's unreleased commits still say 0.14.1 while Dagda and
    Manannan ask find_package for 0.15.0; building the sources inside the
    build hid that. At a tag it changes nothing.
55. The live sites, their addresses and the build machines are named in no
    commit: sites A, B and C and build-1 to build-4, as Ilmarinen has them,
    the key in a local file; history rewritten to match on both remotes
    (the owner, 2026-12-10: "Push to both", "Replace them too"). The already
    public text and branches on 227 stay public ("Leave them public").
56. 227's fixes ship first as 0.5.3, from 0.5.2, on Dannan 0.14.1 (the
    coordinator, 2026-12-10). Reason: the gap is already public and 0.6.0
    waits on two other releases.
57. Work that needs an unpublished Dannan or Dagda stays off develop. Reason:
    hosted CI builds develop against the published packages (the
    coordinator's CI order, 2026-12-10).
58. CodeQL analyses without a build until x86-64 has the libdagda-dev that
    develop pins. Reason: it has no arm64 Linux analyser, and the x86-64
    list's newest is 0.8.0.
59. Intel packages are built on GitHub's x86-64 runners by a workflow
    started by hand for one version (the owner, 2026-12-10). Reason: no Pi
    can build them and the Mac must not.
60. The production nodes skip 0.5.3 and go from 0.5.2 to 0.6.0 (the owner,
    2026-12-11). Reason: 0.5.3 changes only a node whose resolver recurses,
    and none does. If a node is to recurse before 0.6.0, 0.5.3 goes on it
    first.
61. Items 229 and 230 (done) and the tried join come before any production
    nodes are joined, and do not hold 0.6.0 (the coordinator, 2026-12-11). Reason:
    each live node is a cluster of one, so no peer can merge an old removal
    back; joining makes that possible.
62. A deleted update key's register stays for good, saying deleted, and each
    making of a key has a random id that its added sealings carry. A key with
    no id, 0.5's, takes only sealings with none. Reason: removals are
    forgotten after Dagda's window, live values are not.
63. A member keeps the share of the key in use beside its new one until the
    re-sharing closes, and no ceremony's id is used twice. Reason: 231, the
    key lost when a joining node left in the middle. The old share goes at
    the first step after the close, so it is not kept longer than needed.
64. A zone's serial is kept in a register of its own, `serial/<origin>`,
   written in the same commit as every change to the zone: one more than the
   serial served before it. Served is the larger of that and the newest
   stamp's seconds, so it stays near the time. It is counted in 64 bits and
   served as the low 32, which RFC 1982 orders across the wrap. A written
   change never goes out under an unchanged serial, every node gives the same
   one, and a zone removed and made again goes on from its last. Its own
   register, not the zone's: the settings are then never rewritten by a node
   that may not know every field. Not counted, and said so in the document:
   answers that change with no write to the zone (node-bound addresses,
   service records, renewed signatures, expired records), since there are no
   zone transfers to compare serials; transfers, if ever added, settle that
   first. Two nodes changing one zone at the same moment may pick the same
   serial, or after a burst one a little lower than the other's, until 219
   closes it. Reason: the stamp alone stands still for two changes in one
   second, or while a stamp is far ahead. A count per node was refused: nodes
   would show different serials.
65. A zone-signing key's switch is saved in the store before the sealed
    counter moves, and either half alone is gone on from: a state one ahead
    of the counter is a switch to finish, with the old key kept the retire
    time from when it stops signing; any other difference keeps the old key
    for the whole retire time from now. A write the store refuses while a
    node starts is warned of and tried again, and never ends the process; a
    configuration that cannot be read still does. Reason: a lost half must
    not withdraw a key whose signatures are cached, and a node that can serve
    its replica must.
66. Every write of a zone is made on condition that the zone is the one read,
    and goes into 0.6.0, with no 0.5.4 (the coordinator, 2026-12-11). Reason: a
    write lost without a word; a lock could not cover the request's own
    decision. A write of an update key writes its zone's register too, so one
    condition covers every change; the zone's ETag then moves with its keys, its
    count does not. The API does not retry: If-Match already names the version. A commit
    handed in to Zones as a test seam was refused: its green run would only
    wait a set time. _serial_mutex stays.
67. The key-signing key obeys the Tir laws (the maintainer, 2026-12-11: no
   special nodes, no special roles; nodes may drop in and out at any time
   and may never come back). Its holders follow the agreed roster, not
   liveness. t is 1 on one or two nodes and a majority from three, so a lost
   holder never strands the key and, from three nodes, a single compromised
   one is not the key. A holder gone for good is retired only on a majority's
   view and with a lease-fenced write, so a split cannot give one key two
   holder sets. Shares of past generations are removed. Why: the laws are
   requirements, and 0.5's 2 of 2 on holders-by-liveness would strand the
   key on one permanent loss. Agreed with the coordinator, (a) to (j) under
   "Resume here".
68. The Tir-laws key fix ships as 0.5.4 on the released Dannan 0.14.2 and
    Dagda 0.8.2, not on unreleased trees (the maintainer, 2026-12-11, through
    the coordinator, replacing "ship on current versions"): fef4d9a and
    8f429dd are never packaged. Sealing on 0.5 stays crypto_box to the X25519
    box key, as in 0.5.3. The 0.6 line keeps the same fix for when Dannan
    0.15.0 is out. The t-mismatch re-share (step (j)) is gated by a setting
    on 0.5.4, so installing it does not re-size the live key.
69. 0.5.4 carries 9e09b77 (a refused second open of a head space is joined
    when this node's head reads) and its test ASecondOpenOutlivesTheFirst
    (the coordinator, 2026-12-11). Why: Dagda 0.8.2 refuses a second open
    though its header says it joins, and 3d3d74a's tests hold two Zones on
    one node. It is reached only by tests on 0.5.4, since node.cpp keeps one
    Zones per node. Taking out each guard stands in for "red on 0.5.3"
    (accepted), and the notes say so. Two zone changes in one second share
    one serial on 0.5; a test pins it and the notes state it (ruling 1).
70. Every record the key-signing key's space holds is read by a bounded
    reader that refuses with a reason and never throws or dereferences what
    it has not checked; a record that cannot be read costs only itself and
    the step goes on, signing included; a dealing of other than t
    commitments is refused by members and coordinator (the coordinator,
    2026-12-11). Why: a crash (C1-C3) or a stall that stops DNSKEY signing
    breaks the bounded-reader rule, and a dealing of more commitments than t
    raises the key's real threshold. Mended as 0.5.5 and on the 0.6 line;
    released only at Tom's go.
