# Manannan: the plan

The current state only. Finished work is in TODO/COMPLETED.md; older plan
text is in git history.

## Resume here

State (2026-12-13). All three nodes run 0.5.5 in ONE cluster (full mesh):
macnessa and inverbeg serve DNS (dns1, dns2) and hold the key-signing key
2 of 2 (generation 2, key tag 53484, zones unsigned); dunfaire joined
2026-12-12 17:51Z as a member without DNS (its Virgin hub cannot forward
53), so it holds no share on 0.5.5. dunfaire is in both peers' bootstrap
lists (restarted one at a time 2026-12-13). 7449 forwards open (Tom); no
host firewall. Step (j) withdrawn. Backups stay until 0.6 is live:
/root/manannan-backup-pre-0.5.5-*, -pre-dunfaire-join-*, configs
*.bak-pre-join-20261212, *.bak-pre-bootstrap-20261213, dunfaire's old store
/var/lib/manannan/store.alone. The join read-back and macnessa's
author-chain check passed (coordinator accepted). Tom declined running
keycheck on the live nodes; he approved it on copies.

IN PROGRESS (2026-12-14): feature/tir-laws. C gate 518/518 at e7771f5.
Pushed c44d449, suite 520/520 once on venus: d2a7b4b (cluster.genesis,
Decision 98) and c44d449 (Decision 102: NodePorts{serials_store} through
run_node into Serving; with a store, serve(space, space, store),
advertise(space, {}), found; without, journal off, said in the log and in
status `journal` {journalled, why}; test binary manannan_serials_daemon
hands a MemoryStore; Daemon.FoundsTheSerialsAgreementFromTheStoreItIsHanded;
the Updates tests on a SteppedWall, expiry by stepping past 600 s). When Dagda 0.9.0 lands,
main.cpp hands DurableStore (options.fresh only from our own record).
NOW: the immutable model, TODO/design-f-immutable.md (Decisions 100-102).
Code: manannan/daemon/zones.{h,cpp} (Served, build, settle_to,
journal_change, snapshot_after, write_snapshot, unbuilt(), damaged()).
Done and pushed (feature/tir-laws):
- 33629f9 + 914e548: served from memory, built from snapshot + chain;
  red tests 1-2 (test 2 seen red on c44d449; coordinator accepted).
  AReseedElsewhere is 3: the old 4 was a declined try, no change lost.
- d39c81e: a hidden zone says which and why: Zones::unbuilt(), status
  "unbuilt", WARN "the zone Z is not served here: ...". 522/522 once.
Building now (venus claimed, task bdtt6ugqg): 983cc05, tests 3-4:
- Snapshot first line "manannan-snapshot 1 after <entry>|seed".
  Journal.snapshot_entries (1000): settle_to writes a snapshot after an
  entry whose serial is a multiple (any node that reaches it, same bytes).
  build() at such an entry tries snapshot_after (verified, after == entry);
  a damaged one is passed over and written again once the forward apply
  proves it (write=true from settle_to only). Sweep starts at the serial
  the build started from (chain under a snapshot kept).
- Damage (Damaged exception from entry_text/snapshot_text): recorded in
  Zones::damaged() zone->keys, status "damaged", node logs each key once at
  ERROR. A damaged entry: the node keeps the state it built below it; one
  that built nothing hides the zone. Not "build the newest chain below the
  damaged entry": its prev is in its damaged body, so the entry below is
  not known, and a lower unagreed entry must not be served. Tell the
  coordinator this departure from the design note.
- Uncommitted after 983cc05: docs/running.md (in-memory serving, snapshots,
  damage, unbuilt) and openapi.json status "unbuilt"/"damaged".
Done since: 983cc05 (tests 3-4, 524/524), recovery b47a5ab (red seen) +
1607854 (525/525 once), Decision 103.
Order now (coordinator agreed, Decision 104): test 6, test 8, E (outbound
AXFR/IXFR, judged against Knot: IXFR falls back to AXFR below the floor,
ACL/TSIG as Knot, NOTIFY to configured secondaries; every limit E sets is
listed with Knot's equivalent BEFORE code), then 5 and 7 (they assert on
IXFR/AXFR).
- Test 6 DONE (f0585d0, red on c44d449). Test 8 DONE: 5dbf9a8, 01cd7e9,
  fix a3bc784 (the chain start), whole suite 527/527 once on venus.
- Journal depth (Decision 105) DONE: red at c57ec2e
  (daemon_zones_test.cpp:1457/1458 {1,2,3,4} vs {2,3,4}), code 11eccdf,
  whole suite 527/527 once; pushed; coordinator accepted.
- E1 (local): b1d85db test + stubs, 49c86e8 code (dns/transfer.{h,cpp},
  append_tsig_continued, tsig_octets, Zone::rrsets).
- E2 (local): 148af67 test + stubs, 4b4a1d8 code. on_transfer in the
  server (AXFR/IXFR TCP, IXFR UDP), each message written within
  dns.transfer_timeout 500 ms; tcp_per_client 16, tcp_timeout 10 s (upgrade
  note); status dns.tcp_refused and a WARN per client per cycle. The node
  sets NO handler (Decision 107): every transfer REFUSED until E3;
  DnsServer.RefusesEveryTransferWithoutAHandler, its red by a throwaway
  forcing build without engine.cpp:383's AXFR/IXFR refusal.
- E1 and E2 reds seen at their test commits (E1: 4 DnsTransfer failures;
  E2: 5 failures, 49 passed); the coordinator accepted (tcp_refused needs no
  separate red: the field did not exist before E2).
- E2 whole suite at 4b4a1d8: 535/535 (sent to the coordinator).
- E3a (local): 33e26a5 test + stubs, 8a3e2c8 code (rebuilt from d93d66d/
  46e2d5a: the test file lacked using-declarations for AclRule,
  NotifyTarget, named_keys; the red build failed to compile). Key "update"
  flag (NOTAUTH), zone acl/transfer_from_notify/notify/notify_ns/
  provide_ixfr, admin validation and unknown_key, status dangling + WARN
  once, docs/openapi/CHANGELOG/LLMS.yaml (they say no transfer is served yet).
- E3a red at 33e26a5: 5 tests failed as meant (AdminModel.ZonesAndRecordSets
  AsJson, AdminRoutes.TheClusterItsDnssecAndTheChangeLog, AdminRoutes.Update
  KeysAreMadeOnceListedAndRemoved, Updates.AKeyForTransfersOnly..., Zones.
  KeepsAZones...). Suite at 8a3e2c8: 536 passed, 1 failed: the test read
  zone_json (which carries "name") with read_zone(..., false); fixed in the
  test, f2df106. RUNNING on venus (task ba0krccbn): whole suite once at
  f2df106. Then: release venus, push feature/tir-laws, send the coordinator
  the red lines and the count.
- E3b IN PROGRESS (uncommitted in the repo working tree): red stage written:
  daemon/transfers.{h,cpp} (Transfers class + acl_rule_matches, stubs return
  {} / false), test/daemon_transfers_test.cpp (4 tests: acl_rule_matches;
  access list incl. two-secondaries and transfer_from_notify; RFC 8945 5.2
  BADKEY/BADSIG/BADTIME/FORMERR; NOTAUTH off-apex, IXFR TCP=AXFR, UDP=SOA
  alone), CMake entries, TransferHandler gains shared_ptr<const Catalog>
  (dns_server.cpp passes nullptr in the red; the E2 HandsTransfers test
  expects its view's catalog). Still to add to the red: a Daemon test in
  daemon_node_test.cpp (near AnswersDnsOnlyWhereItIsToldTo, line 557) that
  the node transfers a zone with an acl rule for 127.0.0.0/8 over TCP.
  Code stage: factor key opening + check_tsig + 5.2 answers out of
  Updates::handle into updates.h functions shared by Transfers; settings
  read by zones.values("zone/"+origin) exact key; catalog_for returns the
  shared_ptr; node.cpp sets on_transfer always (amends Decision 107: the
  handler refuses without a rule exactly as the engine did, and on_transfer
  is before start(), before any zone's rules are read), on a queue and
  thread of its own (UpdateQueue templated on the job), Transfers made
  beside Updates (node.cpp:965).
- E3b NEXT: the node's transfer handler (RFC 8945 5.2 before the ACL, first
  match, signed AXFR via transfer_messages), set only for zones with rules;
  two-secondaries cross test (A's key from B's network REFUSED); the docs'
  "no transfer is served" lines change.
  E3b design notes (read so far):
  - Updates::handle (updates.cpp:350-440) opens each key sealed to this node
    (read_update_keys, open_secret, a staged roll's next secret), checks with
    dns::check_tsig, then retries with the next secrets on BADSIG, and answers
    RFC 8945 5.2: unsigned, malformed (FORMERR), refused (NOTAUTH plus an
    error TSIG; BADTIME signed with the server time). Factor that into a
    shared function rather than copying it.
  - A Transfers class beside Updates (Zones&, node, Sealer, TsigMacs), with
    handle(query, client, tcp, catalog, now) returning messages: parse, an
    unsigned query passes on to the ACL with no key, first acl match (networks
    by parse_network/contains, keys by name), then transfer_from_notify;
    REFUSED otherwise; AXFR via dns::axfr_records plus transfer_messages
    (65535 over TCP), signed with TransferSigning when verified. IXFR for E4
    (until then answered as AXFR, which RFC 1995 allows).
  - It reads the store (keys), so it must not run on the io thread: queue it
    like updates (node.cpp:659, UpdateQueue), on a thread of its own.
  - Views: the zone served is the client's view's catalog. The TransferHandler
    (dns_server.h:132) has to be given the catalog the engine would answer
    this client from (a signature change; E2's tests' lambdas follow).
  - Set on_transfer in node.cpp start() (node.cpp:656-664).
- E NEXT (Decision 106 rules the limits), in pieces, red first each:
  E1 dns/transfer.{h,cpp}: axfr_records (SOA first and last; needs a
     Zone::rrsets() accessor), ixfr_records (steps old SOA, removed, new
     SOA, added), transfer_messages packing into 65535-octet messages, TSIG
     on each (first over the request MAC, later ones RFC 8945 5.3.1: prior
     MAC + message + timers; a continuation signer in tsig.cpp).
  E2 dns_server: a TransferHandler (AXFR/IXFR, opcode 0) before the
     engine, replying a list of messages written each under
     dns.transfer_timeout; dns.tcp_per_client 16; refused connections
     counted (status) and logged once per client per interval;
     dns.tcp_timeout 10 s + upgrade note.
  E3 zone settings transfer_keys, transfer_networks, transfer_from_notify,
     provide_ixfr (admin API, openapi, docs); node handler: TSIG keys, ACL,
     AXFR from the served zone.
  E4 Zones IXFR: from serial s, build state at s from the newest indexed
     snapshot <= s plus the chain, then per entry diff the rrset registers
     (old vs new) into removed/added; below the floor AXFR; over UDP whole
     or SOA alone.
  E5 EDNS EXPIRE (RFC 7314) on SOA, AXFR and IXFR answers.
  Then tests 5 (with dnssec.refresh_batch) and 7.
Then D. Waiting: the adapter test on a real Agreement (dagda-ee's
ClusterNodeOptions::agreement_genesis and Cluster::found_agreement() are
on Dagda develop 6751acbd; installed with 0.9.0's fixtures); Dagda 0.9.0 majority; Dannan 0.16.0 founding for
production. draft/dannan-0.15.0 (local, unbuilt) waits for Dagda 0.9.0.
NEXT, the 0.6 capability work (Decision 85), red first, one item at a time,
each built and run once on a claimed Pi; gates are whole-suite numbers
(coordinator). Limits go into LLMS.yaml's interfaces as each item lands.
  a. DONE (TSIG hmac-sha384/512), b. DONE (update and queue bounds): one
     gate, 501/501 at d4f6896 on venus (TODO/COMPLETED.md).
  c, d, e. DONE: see TODO/COMPLETED.md (503, 505, 508 of the full suite).
     Neptune tree: /root/mn-tir2, prefix /root/mn-tir-prefix.
  f. First commit with (f)'s first build (coordinator's suggestion): ask_udp
     fails the test with a clear message when a query's ID is not 0x1234,
     instead of returning -1.
     Zone transfers: outbound AXFR and IXFR with TSIG, NOTIFY, a SOA serial
     that moves with every answer change (bound/service/expiry/re-sign),
     secondary zones. Design note in the repo, TODO/design-f-transfers.md
     (feature/tir-laws). Coordinator: order C+D, E, A+B, F, G, H agreed;
     catalog zones and XoT are (g) in 0.6 after (f). B(iii) accepted (one
     stored RRSIG per set, answered by our nodes too; online signing only
     for the internal view; signing behind a port). C: Dannan 0.15 has
     agree::Registers::change/transact, so serials are exact, no stopgap.
     Dagda answered: the root builds dannan::agree::Registers
     "manannan.serials" over dannan::Context's agreement, time and HLC
     (node.cpp near 339, 390), once, passed to Zones by reference behind a
     port. C+D's RELEASE waits for Dagda 0.9.0 (coordinator: on 0.9 as
     built a commit is fsynced on the committing node only; 0.9.0 adds a
     majority field in RegisterOptions, and DurableStore). Journal entries
     and the applying commit use majority once the headers have it.
     C RED: b7863e6 (feature/tir-laws), tests only, in
     test/daemon_zones_test.cpp (Journalled fixture, 9 tests: journals each
     change, exact serial in build_snapshot, gating, (a) to (e)) and
     test/fixtures/agreed_registers.h (FakeAgreedRegisters: fail_next,
     hold_next+land, unknown_next, fail_reads, lose, before_change). GREEN: feature/tir-laws b02b56d + e7771f5 (zones.cpp journal mode,
     daemon/agreed_registers.{h,cpp} over dannan::agree::Registers space
     "manannan.serials", node.cpp wiring, settle_pending in load_zones,
     running.md paragraph, test fix 3->4). Suite once at b02b56d on venus:
     511 passed, 7 failed: six Daemon tests (the node has no agreement
     genesis set, so the agreed register refuses: "a replica set has at
     least one node") and (d) (b never converged to see a's entry). Fixed in
     e7771f5: the journal (advert, registers, Journal) is built only where
     agreement().table().genesis is not empty; (d) converges b on each poll.
     GATE: e7771f5, whole suite once on venus, 518 passed, 0 failed; pushed;
     sent to the coordinator with both OPEN questions. CHANGELOG 51b205b.
     The real-Agreement adapter test waits on OPEN (2) too (Dagda's
     ClusterNode sets no genesis; Dannan's sim is single-threaded and the
     adapter blocks), reported; Dagda is adding ClusterNodeOptions::
     agreement_genesis and Cluster::found_agreement() (dagda-ee, building).
     cb9e3ff (local): a reseed reads applied at a caught-up view, test
     AReseedElsewhereSeedsPastWhatIsApplied; suite running on venus.
     Then (local, not pushed): 2d test fix (the reseed elsewhere passes its
     own declined entry: 4, not 3; the run before had 518 OK + that one) and
     "cluster.genesis" (Decision 98, docs/configuration.md, running.md).
     Build + suite once RUNNING on venus (3 cores claimed, log
     /root/mn-c4-suite.log, task br5s99tca). Then push and release venus.
     NOW: Decision 100, the immutable model. Write TODO/design-f-immutable.md
     (note) with the coordinator's four conditions, then red tests. Shared
     store keys today (zones.cpp 27-36): zone/, rrset/, dnskey/, view/,
     batch/, serial/, .../ack/, journal/, applied/, zone-serial/ (agreed).
     Condition 1 needs: which non-counted registers feed answers (dnskey/,
     the stored RRSIGs of B(iii), key rolls, CDS/CDNSKEY) and proof or a
     test that no reader sees a mixed signed state. A declined try does NOT
     delete its own entry (an identical change commits the same name); the
     sweep alone removes it.
     Then: an adapter test against a real Agreement (ClusterNode
     context().agreement()), CHANGELOG, LLMS.yaml.
     GREEN REFINED while tracing the tests (supersedes the
     "change()" and "settle" bullets below where they differ):
     - No head read before a change: propose on this node's applied/<zone>
       (expected = applied name; applied absent -> reseed at once). Decline
       -> its value is the head: delete our entry (a declined attempt never
       lands), settle_to(value), retry; value absent -> reseed. Tests (b),
       (d) need this (their one refused read is the post-unknown read).
     - Fn: current == ours -> ours; current == expected -> ours; else
       decline. Adapter sets Changed::repeatable = true.
     - Unknown -> read: fails -> throw; == ours -> settle_to(ours); ==
       expected -> throw (may yet land; no double apply); serial >= ours ->
       settle_to(v), our entry still there -> done (on chain), else retry;
       absent/lower -> retry. Not decided, not unknown -> throw, entry kept.
     - settle_to(head): walk head back to applied (missing -> converge
       once, then throw); apply oldest first (each: ops, zone register
       put|rewrite current value for keep|remove, serial=s, applied=name,
       conditional on applied's version; conflict -> re-read, skip if
       applied >= s); sweep entries with serial in [applied, head] off the
       walk (never above head); then read head again and go on while it
       moved (bounded by tries). Window listing via Cursor{after}, so a
       change costs O(window), not O(journal).
     - Non-counted changes keep the old commit_zone path (conditional on
       the zone register, which every apply rewrites).
     - serial_now = applied serial when it equals the count, else the 0.5
       formula. Reseed prev = applied only when applied's serial is the one
       served, else none.
     - Test fix: OneOfTwoReseedsWins expects 4, not 3 (the second's reseed
       must pass the first's unnamed entry 2; the first then takes 4).
     - Adapter test against a real Agreement: dagda::test ClusterNode
       context().agreement().
     - settle_pending() in load_zones before load (zones with an entry past
       applied), lines logged.
     OPEN (2), for the coordinator with the gate: Manannan sets no
     agreement_genesis, so on a real node nothing can be agreed and the
     journal stays off (Decision 97). The genesis set is in the slot table
     fingerprint checked at every handshake, so it must be the same on every
     node for the cluster's life, and a live cluster cannot gain one without
     every node changing at once. How should a Manannan cluster (formed
     without one) get its agreement under the Tir laws (no special nodes)?
     Ask Dannan, through the coordinator, before writing anything.
     OPEN (1), for the coordinator with the gate: Dagda's RegisterExpect holds
     on the committing node's view only, so a lagging node can apply entry k
     after another applied k+1 and win by stamp; the settle loop (re-read
     head, apply on) heals it within one apply, but a reader can catch the
     mixed state for that window. Ask whether Dagda 0.9.0 gives a cluster-
     wide condition, or accept with the window documented.
     RED
     BUILT on corvus-venus (/root/mn-red, same Dagda/Dannan headers as
     neptune): fails only on the missing daemon/agreed_registers.h. NOW:
     the green (agreed_registers.h written, uncommitted), then its build
     and the suite once.
     GREEN, decided (write it to this):
     - daemon/agreed_registers.h: struct Agreed{committed, declined,
       unknown, optional<string> value, why}; class AgreedRegisters{using
       Fn = function<optional<string>(const optional<string>&)> (nullopt
       declines); virtual change(name, fn, deadline), read(name, deadline)}.
       Adapter over dannan::agree::Registers (blocks on a promise; done
       posted to an executor that is not the caller's); node.cpp builds
       Registers(agreement, "manannan.serials", &time) once.
     - zones.h: struct Journal{AgreedRegisters* agreed; const
       dannan::crypto::Hash* sha256; function<bool()> every_member (none:
       never)}; Zones ctor 6th arg `Journal journal = {}`; public
       settle(origin); journal_advert = "manannan/journal";
       every_member_advertises(adverts, advert) (every_member_reads_wire
       stays). node.cpp advertises journal_advert and passes it.
     - Registers: journal/<zone>/<serial 20 digits>/<sha256 hex>/<part 6
       digits> (parts of at most 60000 octets, one commit); applied/<zone>
       = "<serial> <digest>"; serial/<zone> = count, as now. Agreed name
       zone-serial/<zone> = "<serial> <digest>".
     - Entry text: "manannan-journal 1", "prev <s> <d>"|"prev none", "zone
       keep|remove|put <hex>", then "put <hexkey> <expires|-> <hexvalue>" |
       "remove <hexkey>". Digest = SHA-256 of the text. A counted op with a
       condition is refused (none carries one today).
     - change(), journal on (agreed && every_member()): lock; head =
       settle-to-head (strict read; absent -> reseed); decide from the
       replica; not counted -> commit its ops conditional on applied/<zone>
       at its version (no zone register write), retry on conflict; counted
       -> next = head+1, or reseed max(highest journal serial, applied,
       serial_now)+1 with prev = applied; write the entry; agreed.change
       (fn: current == head value (absent for reseed) ? "next digest" :
       decline). Declined -> retry. Not taken (no unknown) -> throw. Unknown
       -> read: fails -> throw; serial == next and digest ours -> applied;
       above next -> ours if on the chain; else retry. Apply = one commit:
       the ops, zone register (put settings or remove, untouched for keep),
       serial/<zone> = next, applied/<zone> conditional at version read;
       a conflict re-reads applied.
     - settle(origin): strict read of the head; absent -> nothing; roll
       forward the chain from applied to head (entry missing locally ->
       converge once, then throw); sweep entries <= head not on the chain
       from head (each names its prev); never above the head.
     - build_snapshot: applied/<zone> whose serial equals the count ->
       serve that exactly (not max with stamps); otherwise as now.
     - The cycle calls settle for each zone whose journal holds an entry
       above applied (a local check; reads the agreement only then).
     - Docs with the green: running.md (serials agreed, the journal, the
       Dagda 0.9.0 gate), configuration.md if a setting, CHANGELOG,
       LLMS.yaml.
  Waiting on lower layers (named, not ours): record sets above Dagda's
  64 KiB value cap (sent to Dagda as a defect); batches beyond one
  transaction's inline limit (Dannan 0.16.0 carries transactions of any
  size: 0.6 is on 0.15.0, so a batch splits or waits; say which at design).
Pins, settled by the coordinator (2026-12-13, correcting its earlier line):
NO repin to Dagda 0.8.5, which has wrap/1 only; going back would weaken
post-quantum (P0). 0.6 stays on Dagda 0.9.0 (wrap/2 and the storage_key_v1
bridge, Dagda feature/wrap2) and Dannan 0.15.0; 0.6.0 waits for both tags.
Held for Dannan 0.16, with the Tir Admin entry: 409 roll_refused
becomes manannan.roll_refused. After the repin, the release gate once more: full suite, ASan/UBSan
once, hybrid v3 wire in use, whether v3 needs node certificates; then the
mend diff to the coordinator.
Tom's go (2026-12-13, AskUserQuestion): run the live read-only check on
COPIES of each node's state; the certbot ini move (Decision 78) is part of
the 0.6 deploy, one node at a time with a certbot dry run each.
The live check: DONE 2026-12-13 on copies, accepted by the coordinator.
Built against Dagda 8f429dd39585 (feature/wrap2) and Dannan fef4d9a3c76d
(venus /root/mn-red-prefix); tool tools/keycheck at beb36db, runner
tools/keycheck/run-on-copy.sh (74640e6). macnessa and inverbeg: upgrade-custody
to v2 with node ids unchanged; 5 records (box x2 left alone; held x2, ksk);
ksk generation 2, 2 of 2; own share opens; 12 update keys, 12 open; 13
values opened under sealing.x25519; exit 0. dunfaire: 0 records, 0 update
keys: 0.5.5 opens the zones and keys spaces only with dns.listen; 0.6 opens
them on every member (node.cpp:619), and Dagda's every_node policy then puts
both spaces on it. Copies shredded; services untouched. At the Dagda 0.9.0
tag: diff dagda/domain/wrap.*, storage_key.* and the store-open path from
8f429dd; any format or bridge change means running it again on the shipped
binary.

Post-quantum (the maintainer's direction via the coordinator, 2026-12-13:
everything both ends ours post-quantum in the next minor, fallbacks named,
retired). Rulings for 0.6, all accepted:
- No wire fallback: Dannan 0.15.0 refuses v2. The deploy stops all three
  and starts all three on 0.6 (a named DNS outage, with rollback, on Tom's
  go). At the repin: a test that v3 refuses v2; whether v3 needs node
  certificates.
- Write in 0.6: Relaxation "sealing.custody_v1" for the previous
  HybridSealer (custody v1 derivation): WARN, relaxations.sealing.custody_v1
  .refuse, and the box-sealed and custody-v1 counts in the admin status.
  Test: with each refuse setting on, a box-sealed and a custody-v1 value
  are each refused, the line naming the relaxation.
- Deploy runbook order: stop all; start all on 0.6; reseal_held and
  reseal_update_keys run; check dunfaire holds manannan/keys (5 records, 12
  update keys); v19 to v20 by hand (dagda-migrate --to-v20), one node at a
  time, rehearsed first on copies with the keycheck, each only once the one
  before reads clean and serves, rollback named per node, never in a
  postinst; once every count is zero, set both sealing refuse settings true
  on each node. Then the time-sync wait service and the ini move (Decision
  78) as below. Held until every node has resealed under 0.6: refusal by default and
  removing the code (descoped, the maintainer).
- External, kept classical, listed: DNSSEC signing (Ed25519, FROST KSK) and
  validation; NSEC3 SHA-1 (RFC 5155, iterations 0, no salt, no retirement
  step); the admin certificate ES256 for browsers (an ML-DSA second
  certificate comes with Dannan 0.16.0's kit, taken at 0.7); outgoing HTTPS
  (Route 53, check-ip, trace); systemd credentials. TSIG HMAC-SHA256 is
  symmetric, both ends ours, unchanged.
Next, in order:
1. DONE (feature/tir-laws a273c3b, pushed; venus, one run, 497/497,
   build clean): sealing.custody_v1 (b891c83: Admit names the fallback,
   admit_under, OlderForms counts, sealed_older in status), the Decision 80
   test (e142a0b, Daemon.AMemberWithoutDnsKeepsTheZonesAndTheKeys), and
   a273c3b (ask_https passes Cache-Control on: 5201f88's assertion now
   sees the server's no-store).
2. The repin to Dannan 0.15.0 (wire v3 hybrid GATES 0.6.0) and Dagda 0.9.0
   when tagged; the wrap diff; the release gate (above); the v2-refused
   test.
3. The deploy runbook ACCEPTED by the coordinator: docs/running.md "From
   0.5 to 0.6: the whole cluster at once" (feature/tir-laws bf4dcaf; step 2 opens the custody through its
   credential with systemd-run and removes only its own directory), twelve
   steps, each with its read and way back: no unit mask (step 7 reads the
   first node waiting without error, then the two forming a quorum); the ini
   move is step 11; layout v20 is its own section, run later on its own go
   (Dagda 0.9.0 does not carry it). Steps 2 and 5 are read-only checks on
   the live nodes, run only on the coordinator's word, results to it. It
   goes to Tom with the gate once 0.6 is built on Dannan 0.15.0 and Dagda
   0.9.0.
4. VERSION HOLD (the coordinator, at Tom's word): no tag, bump, package
   build, staging or announcement without the coordinator's fresh yes,
   asked when the work is done, with what it carries and why it cannot be
   folded into a later one. No 0.5.x patch; 0.6.0 only on that yes. Everything planned is in 0.6, the
   one minor planned ahead; leaving anything out is a descope proposed to
   the coordinator with its reason (the maintainer). Descoped by the maintainer
   ("if they need functionality that isn't there, they hold"): the Tir
   Admin integration with roll_refused and the ML-DSA admin certificate
   (need Dannan 0.16.0, and 0.6 ships on 0.15.0 so DNSSEC goes live
   sooner); the sealing refusal default and removing the fallback code
   (nodes reseal through the fallbacks during the 0.6 deploy itself).
   A release only for new functionality or something that needs it (the
   maintainer), or one patch batching bug fixes to a version in use, never
   one patch per bug. 0.6.0 qualifies (post-quantum transport
   and sealing, signed zones, every member keeping the keys; the live
   nodes take it).
4. HELD for Dannan 0.16 (descoped from 0.6, the maintainer; Decision 76): auth through Dannan's auth port (the admin password
   and BearerCheck become adapters; Lugh is a plugin), screens as a Tir Admin
   plugin on tir-admin-ui at its newest tag (lock file commit = tag). The
   common shape: ~/devroot/lir-develop-cluster/TODO/2026-12-13-admin-plugins.md.
   409 roll_refused becomes manannan.roll_refused. Ping Tir Admin when the
   plugin builds.

Waiting on Tom: the live TSIG write test; pushing the 0.5.4/0.5.5 tags,
main and develop; EC2/CloudFront, inverbeg port 80, RSA ACM certs; old
backups; DNS record deletions; the order of the failover design (below);
every production step of the 0.6 deploy.
Then: the amd64 workflow once tags are pushed; owed-writes guard checks;
remove $S/w3d and the dannan-0.14.2 worktree
(git -C ~/devroot/dannan worktree remove).

### 0.6 deploy steps owed (besides the upgrade itself)

   - Dannan 0.15.0 (read from its tag 71bc650 and docs/upgrading.md; agreed
     with the coordinator 2026-12-13): wire v3 alone, so all three stop and
     start together; Manannan proves by the cluster key (HMAC-SHA384), no
     certificates; the cluster id changes (Manannan keys nothing by it).
     Before the outage: 0.15.0's "dannan-custody ceiling --state" on each
     node (read-only; on the coordinator's word, at the rehearsal); OpenSSL
     3.5 or later; clocks synchronised (the time-sync step). While all are
     stopped: "manannan upgrade-custody" once per node (node.cpp:480; it
     runs KeyCustody::upgrade and keeps a 0.5 revocation set aside; a node
     not upgraded refuses to start). The ceiling read uses dannan-custody
     unpacked from the signed, served dannan-tools 0.15.0 deb (apt-get
     download, checked against the index; never a local build); no
     Depends on dannan-tools. Expect a member that
     lost its state to take at least 11 s to recover. Packaging:
     The repin is one step, to Dannan 0.15.0 and Dagda 0.9.0 together
     (Dagda's first on 0.15; wrap/2 ships in it; no branch before). The repin waits for a Dagda built on 0.15 (one process cannot
     link two libdannans); Dannan 0.15.0 is signed but not yet served.
     Until then the root's Ports/Suite changes are drafted locally, unbuilt.
     Draft: local branch draft/dannan-0.15.0 (worktree $S/draft015,
     unpushed): DANNAN_PIN 71bc650f; the admin listener takes the Suite's
     groups (X25519MLKEM768 only) and sigalgs plus ecdsa_secp256r1_sha256
     under the new relaxation admin.certificate (refusable, WARNs per
     handshake). Its retirement (agreed): refuse by default and the ECDSA
     sigalg dropped once browsers negotiate an ML-DSA certificate, read
     from a per-certificate handshake count in status; that count needs
     Dannan 0.16.0's two-certificate listener, into which admin.certificate
     folds (0.15.0 has no per-handshake hook).

   - Clock (Dagda via the coordinator, 2026-12-13): the unit now has
     Wants/After=time-sync.target. At 0.6's deploy, on each of macnessa,
     inverbeg and dunfaire, see which time daemon runs and enable its wait
     service (chrony-wait.service or systemd-time-wait-sync.service), on
     Tom's go, one node at a time. Nothing on the live nodes before then.

### The explicit update-key roll (agreed with the coordinator, Decision 74)

   - Routes, administrator only: POST /zones/{zone}/keys/{name}/roll,
     POST .../roll/commit (external keys), POST .../roll/abort,
     GET .../roll; POST /keys/roll rolls every key.
   - 1 Stage: a new secret and id sealed only to the serving, non-retired
     nodes as the key's "next". While it stands Updates accepts both secrets.
   - 2 Rewrite: config `update_keys: {<key name>: {certbot_ini: <path>}}`;
     at start a node writes the claim "tsig-ini/<key>/<node>". Seeing a next
     for a key it claims, it opens the next secret and rewrites the ini's
     dns_rfc2136_secret line only, through a new SecretFiles port (real
     adapter from node.cpp's replace_file: staged beside it, 0600 before the
     text, rename; fake in tests), reads back, compares sha256, and writes
     "tsig-roll/<key>/<node> = <next id>: done" or "<next id>: failed: <why>".
   - 3 Commit: once every non-retired claimant said done for this id, the
     coordinator makes the next the only secret and removes the old
     sealings. A failure, or a claimant silent 10 minutes (injected clock):
     no commit; the roll call and GET .../roll answer 409 naming each node
     and why; both secrets still sign.
   - 4 Abort: claimants rewrite their inis back and say so; the next is
     dropped only once every claimant that wrote it has written the current
     back (GET names who is outstanding). A key no node claims is refused
     with 409 unless the call says external: true; the next secret is then
     returned once and both sign until POST .../roll/commit or the lifetime.
   - A staged roll has a lifetime (config, default 1 h, injected clock) and
     aborts by itself past it. SecretFiles refuses a symlink, a file or
     directory not owned by the service's user (Decision 78), or one
     group/other-writable: a roll
     failure. No secret in any log line, status key or 409 body.
   - Known limit (0.6 notes): while staged the old secret still signs; a
     node that stopped serving knows the old secret until the next roll.
   - Admin routes, DONE (a0b6929; with the Tir Admin work, the scopes manannan:keys.write for
     stage/abort/every-key, manannan:keys.commit with step-up for commit):
     POST /zones/{zone}/keys/{name}/roll {external?} -> 202, the next secret
     only when external (once); GET .../roll -> the report (state, outstanding
     node -> why) with an ETag; POST .../roll/commit (external only) and
     POST .../roll/abort need If-Match with that ETag (428/412); RollRefused
     -> 409, including a key no node claims and not external; retired from
     the threshold; no secret in any body but the external stage's.

### Notes

   Transport: Dannan 0.14.2 v1 sessions are AES-256-GCM under keys from an
   ephemeral X25519, HKDF-salted with the cluster key's secret; recorded
   traffic rests on that secret. Dannan 0.15.0 (feature/crypto-ports
   2159426e, gate closed, not yet tagged) has wire v3: X25519MLKEM768 and
   ML-DSA-65. fef4d9a has the adapters (ebd0223b) but not the v3 docs
   commits. Tom, 2026-12-13: hybrid transport GATES 0.6.0, i.e. 0.6.0 ships
   only pinned to Dannan 0.15.0 with v3 in use; check at the repin whether v3
   needs certificates or works with the cluster key alone.
   Failover design from the tomcully.com session (Tom agreed, 2026-12-12):
   four core nameserver domains at four providers (blackraven .co.nz,
   .co.uk, .org, .es), each node keeping its own address there by
   reconcile; every other domain fully on Manannan; site health checks per
   node acting on their own results, all addresses when all fail; a Spain
   node. Needs three new registry plugins and site checks. To scope after
   0.6.0, order Tom's.

### The 0.6 line

Background from 2026-12-11; for the nodes' state today see "Resume here"
(0.5.5, one cluster). The nodes go to 0.6.0 (Decision 60). 0.6.0 is the post-quantum work (Decision 37) with the
plugins built in (Decision 38), on Dannan 0.15.0 and Dagda 0.9.0; its focus
and what is paused are under "Scope of 0.6.0".

Branches, on origin and the forge:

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

- The "abandoned" register (0.5.5): holds the highest ceremony id
  abandoned; the next ceremony opens above it, and no ceremony opens in
  the step that refused one. Reason: an abandoned first ceremony left no
  key or ended id to count from, so the next reused its id and re-read the
  refused dealings. An addition a 0.5.4 node ignores, not a format change.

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
71. 0.5.5 is done in four checked steps (definitions, tests red alone,
    the mend one commit per reader, the suite and a re-read), and its
    rulings are those under "Resume here": bounds, quarantine of key
    material, the ksk kept when unreadable, absent and unreadable distinct
    in the type and shown in the admin API (the coordinator, 2026-12-11,
    Tom: "allow no release unless it's solid"). Why: a bad DNS server cannot
    stay live, so it has to be right first time; no key material is ever
    destroyed by a reader's refusal.
75. The unit starts after time-sync.target and wants it, never requires it
    (Dagda via the coordinator, 2026-12-13). Reason: a node whose clock
    jumped writes future stamps that Dannan 0.8.6's refusal would lock out;
    if sync never comes the node still starts and Dannan's clock-offset
    refusal guards it. The wait service is enabled per node at 0.6's deploy.
74. Update keys (0.6): change on retire. A node that stops serving loses
    its sealed copy and nothing rolls; the keys roll in one explicit,
    two-phase step (staged next secret sealed to serving nodes, each claimed
    certbot ini rewritten and acknowledged, commit only when all have, else
    stop naming the node; lifetime 1 h, then abort; abort waits for the inis
    to be put back) on a node's retirement or suspicion. The 0.6 notes name
    the gap. Tom, 2026-12-13, "Change on retire", through the coordinator.
    Reason: an automatic roll would break certbot's writes; the dropped node
    held the plaintext, so the roll is for retirement or suspicion.
73. Key-signing key holders (0.6): the serving nodes, topped up to three
    with non-serving members in a fixed order (node id); a non-serving
    holder steps down when a third serving node is there. Non-serving nodes
    get no zone-signing or update keys. Tom, 2026-12-13, "dunfaire holds a
    share". Reason: with two holders t-of-n cannot both resist one node's
    theft (t >= 2) and survive one node's loss (n >= t + 1); three can. The
    law as Tom restated it: no special role the cluster REQUIRES; a node
    not serving DNS is no special role, but no surface on a node that cannot
    use it. dunfaire stays without DNS (its router cannot forward 53).
72. dunfaire joins the 0.5.5 cluster now (Tom, 2026-12-12, "Join now on
    0.5.5"; asked when, with "at 0.6.0" recommended). Supersedes "no third
    DNS node until 0.6.0" for dunfaire. Reason: Tom's: one cluster, Tir law.

76. Tir Admin integration, held for Dannan 0.16 (descoped from 0.6 by
    the maintainer) (Tom, 2026-12-13): a
    Manannan admin plugin (one ES module on tir-admin-ui 0.1.6, manifest at
    /.well-known/tir-admin.json {contract: 1, version, entry}), Lugh bearer
    tokens with a scope per route (manannan:read, :records.write,
    :keys.write, ...), RFC 9470 step-up (acr urn:lugh:acr:phr) on a roll
    commit and DNSSEC, CORS per ../tir-admin/docs/plugins.md, one origin per
    cluster answering for all nodes. Reason: 0.6.0 (the zone-write fix) is
    not held for Dannan 0.16. The 0.6 roll routes keep the admin password
    but take the carry-over shape: JSON, ETag/If-Match on commit and abort.
77. The admin API may be public for the console through each node's HAProxy
    with an ECDSA certificate and X25519MLKEM768 key exchange, Lugh scopes on
    every route (Tom, 2026-12-13); deployed on Tom's go, one node at a time.
    Reason: browsers take no ML-DSA certificate; the hybrid key exchange
    keeps the session post-quantum.
    Tir Admin's notes for that work: take tir-admin-ui at its newest tag then and
    check the lock file's commit equals the tag's; manannan:read responses
    carry no TSIG secret or private key material at all.
78. The certbot inis a roll rewrites live in a directory the service's own
    user owns (e.g. /var/lib/manannan/certbot), checked against geteuid(),
    not root's /root (2026-12-13, mine, under Decision 74). Reason: the unit
    runs as manannan with ProtectHome/ProtectSystem=strict; loosening it to
    write /root would widen every node for one file. Moving each node's ini
    there, and pointing certbot at it, is part of the 0.6 deploy, one node at a time with a certbot dry run each:
    accepted by the coordinator and approved by Tom (2026-12-13).
79. Post-quantum in 0.6 (the maintainer's direction, through the
    coordinator, 2026-12-13): all crypto with both ends ours is post-quantum
    in 0.6, with no wire fallback (Dannan 0.15.0 refuses v2, so the deploy
    stops and starts all three together, a named DNS outage on Tom's go).
    Each remaining fallback is a named Relaxation with WARN, a refuse
    setting, a count and a retirement step: sealing.x25519 (0.5's box) and
    the new sealing.custody_v1 (the previous HybridSealer) are resealed
    and then refused in the 0.6 deploy itself; refusal by default and then
    removing the code wait until every node has resealed (descoped). Kept classical, because an external
    system forces it: DNSSEC signing and validation, NSEC3 SHA-1 (RFC 5155,
    iterations 0, no salt), the admin certificate ES256 for browsers (ML-DSA
    alongside needs Dannan 0.16.0's kit: held for it), outgoing HTTPS,
    systemd credentials. Reason: P0 plus the maintainer's "PQE ASAP with
    minimal fallbacks, then retire the fallbacks".
80. Every member opens the zones and keys spaces (0.6, node.cpp:619), so
    Dagda's every_node placement keeps them on the whole roster; a forced
    test shows a member without dns.listen opens and replicates both
    (coordinator, 2026-12-13). Reason: on 0.5.5 dunfaire holds neither,
    and losing a serving node would leave one copy. Before any node leaves
    after the deploy, dunfaire is seen to hold the 5 keys records and 12
    update keys. The store's v19 to v20 migration is a hand step after the
    start and the reseal, rehearsed on copies, never in a postinst. (Since folded: v20 is its own runbook section.)
81. Dannan 0.15.0 at the 0.6 deploy (coordinator, 2026-12-13): one repin,
    to Dannan 0.15.0 and Dagda 0.9.0 together (0.9.0 is Dagda's first on
    0.15 and carries wrap/2). Manannan proves by the cluster key, so no
    certificates. Custody moves with "manannan upgrade-custody" on each node
    while all are stopped; the clock-ceiling read uses dannan-custody
    unpacked from the served dannan-tools 0.15.0 deb, with no Depends.
    Reason: one process links one libdannan; the package carries no tool it
    never runs.
82. admin.certificate (coordinator, 2026-12-13): the admin listener offers
    X25519MLKEM768 only and accepts its ES256 browser certificate under a
    refusable relaxation that WARNs per handshake. Retirement: refuse by
    default and the ECDSA sigalg dropped once browsers negotiate an ML-DSA
    certificate, read from a per-certificate handshake count, which comes
    with Dannan 0.16.0's two-certificate listener (it folds into Dannan's
    there). Nothing counted before then. Reason: with one certificate the
    count is the total; no log-line counting.
102. The serials' acceptor store is a port (2026-12-14, the coordinator):
    the root hands Serving a dannan::agree::AcceptorStore; Dagda 0.9.0's
    DurableStore is the only production store (Mimir's too); none until
    then, so no serve, no founding, journal off, said in Status. Never
    MemoryStore in a daemon (an acceptor that forgets its promises breaks
    safety). A whole-daemon test founds and agrees through serve() with a
    fake behind the port, so a gap below a fake Agreement cannot hide again.
103. Damage in the journal (2026-12-14, the coordinator's ruling): a
    damaged entry is never served, and the entry below it cannot be named
    (its name is in the damaged body). A node keeps serving the base it
    built; a fresh node hides the zone, reports it and retries. Recovery:
    the finder marks damage/<zone>/<serial>; every node built at or above
    it writes a snapshot after the entry it applied (the same bytes on each
    node, outside the schedule); builds find snapshots by
    snapshot-index/<zone>/<serial>. If no node built through it, the zone
    stays hidden and reported. Dagda (dagda-ee): at-rest damage fails its
    sealed records' authentication and head repair re-fetches from a peer
    by itself; a whole write with wrong bytes replicates as written, so the
    digest check is the only guard there. Reason: the law of no special
    node holds (any builder writes it), and nothing unagreed is served.
108. Transfer access (2026-12-14, my proposal, the coordinator's ruling):
     a zone key gains "update" (default true); update:false keys get NOTAUTH
     on UPDATE and serve transfers only, same sealing and roll, no second
     store. Zone settings: an ordered "acl" list of rules {action:
     "transfer" (notify and update can join later), networks, keys, deny},
     each rule matching when every list it sets matches; first match
     decides, deny or no match REFUSED; transfer_from_notify (default off)
     the automatic rule after the list; notify [{address, key}], notify_ns
     off, provide_ixfr on. TSIG failures answered per RFC 8945 5.2 before
     the ACL. A rule key no longer in the zone matches nothing, shows in
     status as dangling, WARN once. Test: two secondaries, A's key from B's
     network REFUSED. The setting is named "acl" with the action inside each
     rule, not "transfer_acl" (the coordinator agreed), so notify and update
     rules join without a format change. Reason: Knot's acl list
     (capability principle); one rule could not keep two secondaries apart.
107. No transfer before E3's rules (2026-12-14, the coordinator): until
     zone transfer ACLs exist the node hands the server no transfer handler,
     so every AXFR and IXFR is REFUSED (rule 1: refused when no rule
     matches); E2's tests reach on_transfer through their own handler, and
     a test asserts the default refuses. Reason: no commit in between may
     serve a zone to anyone.
106. E's limits against Knot 3.6 (2026-12-14, the coordinator's ruling on
    my table in TODO/design-f-transfers.md): default refused, ACL by key and
    network per zone, transfer_from_notify off (Knot automatic-acl off); no
    outbound transfer cap of our own; dns.tcp_per_client default 8 -> 16
    (above Knot's at-most-10 background workers and BIND transfers-per-ns 2),
    a connection closed past it counted in status and logged once per
    client per interval; new dns.transfer_timeout 500 ms (Knot
    tcp-io-timeout, covers outgoing transfers); dns.tcp_timeout default 30 s
    -> 10 s (Knot tcp-idle-timeout; upgrade note); IXFR below the journal is
    AXFR; IXFR over UDP whole or SOA alone; TSIG on every message;
    EDNS EXPIRE answered; provide_ixfr on; NOTIFY to the configured list,
    notify_ns off, no delay (Knot notify-delay 0). Reason: the capability
    principle, Knot as the reference, every value cited by option name.
105. The journal floor (2026-12-14, mine, coordinator accepted): IXFR's
    oldest version is set by dns.journal_octets (100 MiB, Knot
    journal-max-usage) and dns.journal_depth (20, from 2, Knot
    journal-max-depth), counted down from the newest snapshot; the floor is
    the newest snapshot at or below it; journal/, snapshot/,
    snapshot-index/ and damage/ keys below are removed after each periodic
    snapshot. Reason: an entry holds what it writes, not what it replaced,
    so a version is built forward from a snapshot; flooring at the oldest
    snapshot within the bounds would leave no IXFR history after each
    snapshot, below Knot.
104. Immutable test order (2026-12-14, the coordinator): 6, 8, E, then 5
    and 7. Reason: 5 and 7 assert on IXFR/AXFR, which E brings; the
    transfers note's agreed order already puts E before B(iii). Trimming
    walks the agreed chain (prev lines) from the newest snapshot, so a
    declined reseed's seed snapshot never sets the floor.
    Tests take time from an injected stepped clock, never the wall.
101. The signed zone is in the serial, direction (a) (2026-12-14, mine,
    asked for by the coordinator): every RRSIG and the denial chain are
    stored in the entries and snapshots, made by the node whose change is
    agreed; re-signing (dnssec.refresh, default a quarter of the validity)
    and key-state changes are counted changes that move the serial, as Knot
    and BIND do. Reason: a secondary sees change only through the serial,
    so a re-sign that does not move it leaves secondaries serving signatures
    until they expire; per-node signatures make an AXFR from one node and an
    IXFR from another disagree. This implements B(iii) (Decision 93, one
    stored RRSIG per set), not a reversal: the note's first draft described
    the current code, which still signs at build time, and that is what is
    replaced; stored RRSIGs serve queries and transfers alike.
100. Immutable zone state (the coordinator, 2026-12-14, accepting my
    proposal): the shared store holds only immutable, digest-named journal
    entries and snapshots (snapshot/<zone>/<serial>/<digest>) and the agreed
    register; each node builds the zone it serves in memory from the newest
    snapshot at or below the agreed head plus the chain's entries; applied/
    becomes the node's own. Replaces C's apply (settle_to's in-place writes);
    D follows (IXFR = entries between serials; trimming below the oldest
    snapshot kept). Conditions: (1) signing state: show the non-counted
    registers that feed answers and that no reader sees a mixed signed state
    (an RRSIG whose DNSKEY is not served): fold signing into the serial's
    content, or show B(iii)'s stored RRSIGs stay consistent, with a test;
    (2) every read checks the digest: a mismatch is damage, refused, ERROR
    logged, counted, rebuilt from the chain, never served; (3) majority
    writes for snapshots and entries once Dagda 0.9.0 lands; the reseed
    rewritten (its predecessor is no longer applied/), test (e)'s IXFR and
    AXFR cases kept; (4) the snapshot interval (N entries, M octets) and the
    journal floor (default Knot's 100 MiB) are settings; every other limit
    listed with Knot's or BIND's equivalent; no in-memory zone cap beyond
    Knot's. Release gating unchanged: Dagda 0.9.0, Dannan 0.16.0.
    Reason: gating applied/ in Agreement leaves a zombie writer's late
    in-place write winning by stamp; only removing in-place mutation closes
    it.
99. No cluster-wide RegisterExpect (dagda-ee, 2026-12-14): Dagda's
    expectation is checked on the committing node's view only, in 0.9.0 and
    after (a ballot would copy Dannan's Agreement into Dagda, stack rule 3).
    Compare-and-set keys live in Dannan's Agreement; bulk data is named from
    the agreed value. So the apply's mixed-state window (a lagging node
    applying k after k+1, winning by stamp) is not documented away (the
    coordinator: a DNS answer that never existed as a zone is a correctness
    gap); it is closed in Manannan's own design, proposal owed.
98. Genesis (the maintainer, through the coordinator, 2026-12-14): new
    clusters set cluster.genesis (the same node ids on every node, the first
    node alone enough; a cluster of one is its own); a genesis member founds
    "manannan.serials" at start (repeatable, no init command); the journal
    advert only once founded. Production stays on Decision 97's journal-off
    path until the repin to Dannan 0.16.0, which brings founding without a
    founder (live founding and adoption from the roster, no split, no
    two-node restart); then the live-founding path is added as the
    production migration and tested against a running cluster.
97. The journal only where the agreement can agree (2026-12-13, mine, to be
    reported): a node whose agreement table has no genesis set neither
    advertises manannan/journal nor builds the agreed registers, so it
    keeps the 0.5 serial. Reason: without a genesis set every agreed change
    is refused, and a node advertising the journal would refuse every
    counted change; today Manannan sets none, so C is inert until OPEN (2)
    is answered.
96. C+D's release waits for Dagda 0.9.0 (the coordinator, from dagda-ee,
    2026-12-13): journal entries and the applying commit are written with
    0.9.0's majority option; the reseed (absent agreed register) takes
    max(journal, applied, counted) + 1 with prev = applied. Reason: on 0.9
    as built a commit is durable on one node only, so after a whole-cluster
    power loss the journal bound could miss a served serial; majority
    writes make it sound, and the reseed keeps the IXFR chain.
95. Catalog zones (RFC 9432) and zone transfer over TLS (RFC 9103) are
    capability gaps, so defects, in 0.6 as (g) after (f) (the coordinator,
    2026-12-13). Reason: BIND and Knot both have them.
94. Agreed serial, data first (the coordinator and Dannan, 2026-12-13):
    serials come from agree::Registers::transact on zone-serial/<origin>
    (Dannan 0.15), no stopgap. The diff is written to Dagda first, keyed by
    the proposed serial and digest; the transact names it; any node applies
    a named diff (roll forward). Reason: a serial must never name content
    that is not there, and no node is needed to finish another's change.
    Unnamed entries are swept only after reading the agreed serial: at or
    below it and off the chain of named entries (each names its
    predecessor), never by age (an unknown transact may still commit).
93. One stored RRSIG per signed set, answered everywhere (the coordinator,
    2026-12-13, B(iii)): the first node to sign or re-sign a set writes its
    signature conditionally; queries and transfers carry it; only the
    internal view is signed online; the signer stays behind a port.
    Reason: four Ed25519 signers' RRSIGs push denials past 1232 octets at
    secondaries; one model everywhere, nothing signed per query. Dynamic
    sets in signed zones lag one materialiser pass.
92. ask_udp fails the test on a query ID other than 0x1234 (the
    coordinator's suggestion, 2026-12-13), with (f)'s first build. Reason:
    a contract breach must not read as a missing answer.
91. Zone change tries default 8 (2026-12-13, mine under (e)): the count
    0.5 used, now dns.change_tries (1 to 1048576). BIND and Knot have one
    writer and no such bound, so no reference default applies; 8 has not
    been met in use, and an operator with heavy concurrent writes raises it.
90. $INCLUDE split across (e) and (f) (2026-12-13, mine, to be reported
    with (e)): the parser reads $INCLUDE through a reader port in (e); the
    allow-list adapter and the settings (include directories, zone file
    bounds) land with (f)'s import route, the first whole-file reader, so
    no setting exists with nothing that reads it. Include depth 16 is a
    protective default to check against BIND's and Knot's own nesting
    limits (rule 3) before it becomes a setting in (f).
89. CHAOS identity answers unset by default (2026-12-13): dns.version,
    dns.hostname and dns.server_id each answer only when set; unset is
    REFUSED. Reason: Knot's default, the reference's own; BIND answers its
    version by default, but naming the software and version is the
    operator's choice, and refusing changes nothing for a 0.5 client.
    Each is one TXT string (255 octets), DNS's own bound on one string.
88. Wire form gated on every member reading it (the coordinator, 2026-12-13,
    correcting 87's "no gate needed"): a 0.5 node skips a set it cannot
    read, so it would answer NXDOMAIN/NODATA for a set that exists during a
    rolling upgrade. Every 0.6 node advertises reads_wire_advert; wire form
    is written only while every roster member (live or not) carries it,
    and until then such a set is refused as too large, as in 0.5. A member
    gone for good holds the gate shut until it leaves the membership: that
    is a refusal, never a wrong answer. A 0.5 node joining after wire form
    is written is a downgrade and is not supported. The batch digest is
    taken over the YAML always, so the gate never changes a batch's status.
87. Record sets in wire form only past the text form's bound (2026-12-13,
    mine under (d)): YAML stays the form written whenever it fits, so a 0.5
    node mid-upgrade never meets a value it cannot read; only a set 0.5
    could not store at all (REFUSED before) is written in wire form. No
    cluster-wide gate is needed, which keeps to the Tir laws (no node's
    version required). Wire form holds any set a 65535-octet message can
    carry within the 64 KiB value bound.
86. DNS TCP bounds configurable inside (c) (the coordinator, 2026-12-13):
    defaults none below BIND's (rule 3): 256 connections (BIND's tcp-clients
    150), idle wait 30 s (BIND's tcp-idle-timeout; 10 s cut off clients BIND
    serves), 8 per client kept only because it is configurable, recorded in
    LLMS.yaml as Manannan's own protective bound (BIND has none).
85. Capability (the maintainer's principle, through the coordinator,
    2026-12-13; CLAUDE.md, local, on Tom's yes): Manannan's reference is an
    RFC-complete authoritative server (BIND 9, Knot) plus RFC 2136. The
    audit's gaps closable now are all in 0.6 (coordinator): wire-form record
    sets, a configurable admin body bound, zone transfers in full (AXFR,
    IXFR, TSIG, NOTIFY, moving serial, secondary zones), configurable UPDATE
    bounds, TSIG SHA-384/512, CHAOS, $INCLUDE allow-list, configurable retry
    bound. Reason: "We don't limit functionality to make things easier for
    ourselves or because of some arbitary underlying limit."
84. Dagda 0.9.0's larger scope (Dagda, the maintainer's "Keep both",
    2026-12-13): wrap/2 with the storage_key_v1 bridge, DurableStore v2, the
    v20 layout prepare (every member reads v20; the cut that writes it is a
    later Dagda) and the remaining post-quantum work, pinned exactly to
    Dannan 0.15.0. The prepare brings register_migration_consumer(name) and
    migration_done(name) for a hosted system with its own data in a space:
    what Manannan must call (its zones, keys and update-key spaces) comes
    with the prepare's design, before it lands. The 0.6 repin takes all of
    it; the runbook's v20 section stays a later step on its own go.
83. Release on Dannan 0.15.0 (the maintainer, through the coordinator,
    2026-12-13, overruling the coordinator's own "repin once onto 0.16.0"):
    0.6 ships on Dannan 0.15.0 and Dagda 0.9.0 as soon as it is ready.
    Decisions 81 and 82 stand as written. No 0.16-only feature is needed:
    admin.certificate works on 0.15's ClassicalTls; its per-certificate
    count and the ML-DSA admin certificate come with Dannan 0.16.0 when a
    later release takes it (a rebuild, as each minor's SONAME differs).
    Reason: "They should release on 0.15 now because it exists. They wait
    for 0.16 if they need 0.16 features."
