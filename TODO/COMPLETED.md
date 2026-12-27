# Manannan: the record

- nightcap.tomcully.com's DNS (Tom's yes to us, 2026-12-27, asked by the Nightcap
  session): A to the three web sites, TTL 300, as cv; the zone
  _acme-challenge.nightcap.tomcully.com; keys <node>.acme.nightcap.tomcully.com
  for macnessa, inverbeg and dunfaire, each only in its node's
  /root/nightcap.tomcully.com-rfc2136.ini (0600). Each key wrote and removed a
  test TXT from its own node, seen at all three name servers. tomcully.com went
  from 15 record sets to 16, nothing else changed. Undo and the state before:
  /root/nightcap-dns-20261227 on macnessa. The web server, HAProxy and certbot
  are the tomcully.com session's.
- dns1, dns2 and dns3.tomcully.com retired (Tom's "yes do it", 2026-12-27). Read
  first: no zone of ours, and none of the registries' delegations for
  tomcully.com, athenasip.com and athenasip.org, named them. The three A records
  went in one change under If-Match (18 record sets to 15, nothing else
  changed; serial 1798337574); all three name servers answer NXDOMAIN and the
  apex, git and mail as before. The four updater lines went from config.yaml on
  inverbeg (Manannan restarted, DNS back in about a second), macnessa and
  ramaroja (no restart). That did NOT stop the updater: with the store open
  0.5.5 reads its records from the store, and the file only lends secrets. Of
  the four, three are in the store and stay until the registries API is in
  production; ramaroja's dns3 never was one. Undo: /root/retire-dns-20261227 on
  macnessa; config.yaml.bak-20261227 on each node.
- One record for each administrator under a random identity (Decision 167),
  14e6814 on feature/cluster-model (2026-12-26), saturn, each run once: red as
  expected, 6 of 12 failed; green 12 of 12; whole suite 720 passed, 0 failed, 1
  disabled. Pushed. Each command leaves a file of its own, admin-password.<ms>,
  so none replaces another's; the waiting ones are admin-password.waiting.<ms>.
- Registry writes are not refused by a partition (Decision 166), 4d0aa17 on
  feature/cluster-model (2026-12-26), saturn: green 1 of 1; whole suite 717
  passed, 0 failed, 1 disabled. Pushed. Test:
  Upstream.WritesAllTheSameWhenItsPeerIsGone.
- The admin API takes If-Held, never If-Match, on zones and record changes
  (Decision 165), 411c049 on feature/cluster-model (2026-12-26), jupiter, each run
  once: red as expected; green 4 of 4; whole suite 717 passed, 0 failed, 1
  disabled. Pushed. Tests: AdminRoutes.AZoneTakesNoDecidedCondition,
  .AnUnguardedChangeIsMadeAgainFromWhatOvertookIt,
  .AChangeHeldToAnOlderZoneIsRefused, AdminMount.AnswersTheRoutesWithTheirHeaders.
- The daemon's outgoing HTTPS trusts the system's roots, f0630d6 with the
  test's order in ffff44d on feature/lugh-verifier (2026-12-26), jupiter: red 1
  of 1 failed; green 1 of 1; whole suite 712 passed, 0 failed, 1 disabled.
  Pushed. The roots are made in the composition root; the 4 IoC checks pass.
  The test runs a whole daemon whose trace source is a loopback HTTPS server,
  its CA known only through SSL_CERT_FILE. An earlier suite run failed
  Immutable.ADamagedEntryIsNeverServed by the test's own order: B could build
  the entry before the damage reached it. It now waits, with converge(), until
  B holds the damage.
- The daemon waits when its cluster is not founded, f12c4d6 on
  feature/cluster-model (2026-12-26), jupiter, each run once: red 4 of 4 failed;
  green 4 of 4; whole suite 715 passed, 0 failed, 1 disabled. Pushed. An
  unfounded node serves DNS and plain changes from its stores and holds its own
  start-up writes; the admin password is taken in at a founding, never at a
  join. Tests: OwedWrites.HoldsEachUntriedWhileTheNodeWaitsToBeFounded,
  Daemon.HoldsItsOwnWritesUntilItsClusterIsFounded,
  Daemon.CarriesNoPasswordIntoAClusterItJoins,
  Daemon.ServesNothingUntilItsClusterIsFoundedWhereItIsNew.
  DESIGN (2026-12-26):
  - A port, daemon/founding.h: the standing (not_founded, unfounded,
    member), whether this node made the founding, the command that founds
    it, and a watch. It goes in NodePorts (node.h) as serials_store does;
    until Dannan's D1 the root's own says "member", which is today's
    behaviour. A test main beside fixtures/daemon_serials_main.cpp reads
    the standing from a file, so whole-daemon tests drive it.
  - OwedWrites takes a "may write" function: while it says no, make()
    keeps the write untried and unwarned, retry() leaves it. It holds the
    registries' import (_start_writes) and the password.
  - The password file: a file found while waiting is renamed
    admin-password.waiting. Once a member, that one is taken only where
    this node made the founding; elsewhere it is left and logged (a crash
    between the two changes nothing). admin-password found by a member is
    a deliberate act, taken as now.
  - load_zones() on an unfounded node loads and serves, and keeps the
    addresses; it leaves out the steps that need a decided call (key
    ceremony, reseals, rolls, pending serials, key states, materialiser,
    signature refresh). On a not_founded node nothing is read: queries
    are REFUSED, build() keeps no registry, and both run on founding.
  - The admin status shows the standing and the command.
  - A process that has seen itself waiting treats a plain admin-password
    as given while waiting, once, at the change to member: without this, a
    password given and not reloaded before a join would cross the join.
  - A not_founded node takes up its zone-signing key at the founding, not
    at the start: the rollover's state cannot be read before.
  - Turning the journal on at the founding is left to G, which removes
    the serials' own founding.
- Cluster model A, one table of our spaces with a kind and merge rule each
  (Decision 164), e7c8d9c on feature/cluster-model (2026-12-26), jupiter,
  0160c pair. Its two tests failed on the red copy and passed on the code;
  whole suite once: 711 passed, 0 failed, 1 disabled.

- The Tir Admin trial ended (2026-12-26; Tom's word through LDC, confirmed by
  Tir Admin). Removed: the eight A record sets under trial.tomcully.com (26
  record sets before, 18 after, none other changed), the key
  saturn.acme.trial.tomcully.com and the zone _acme-challenge.trial.tomcully.com,
  and on saturn the trial node, its tree, its ini and its claim. The three
  servers answer NXDOMAIN for the names tried and agree on tomcully.com.

- Lugh's sign-on on the admin API (2026-12-25), cfeb7ba on
  feature/lugh-verifier, from the kit 224f970: `admin.issuers` and
  `admin.issuer_ca` (Decisions 159 and 161), Lugh's RelyingParty and
  AdminVerifier third in FirstOf. One daemon test against a loopback issuer
  with an ML-DSA-65 certificate: scope kept, another service's scope 403,
  another audience and garbage 401, an issuer whose keys never came 503, the
  local session still taken; red without the code, then green. Found on the
  way: Lugh's https_target leaves the port unchecked until the fetch, so our
  setting checks it. Whole suite on the trial set: 711 passed, 0 failed, 1
  disabled. The trial node then fetched the real trial issuer's keys.

- The Tir Admin trial's DNS (2026-12-25, Tom's yes): twelve A addresses in
  eight names under trial.tomcully.com, 18 record sets kept and none lost,
  right on the three DNS servers at serial 1798222746; zone
  _acme-challenge.trial.tomcully.com with key saturn.acme.trial.tomcully.com,
  its ini on saturn only (mode 600). A signed TXT add and remove read right
  on the three; an update to tomcully.com was refused, NOTAUTH. Route 53 was
  not touched. Temporary; removed on
  2026-12-26, below.

- The serials founding's route, runner and status line, 362e4d7 on
  feature/serials-founding (2026-12-25), jupiter, 0160b pair. Six new or
  changed tests red once against faulty copies, each for its own fault. The
  first whole run failed AdminRouteTable.NamesEachRouteOnce, whose count of
  32 routes had not been raised for the two new ones; with 34, the whole
  suite once: 722 passed, 0 failed, 1 disabled.

- mail.tomcully.com CNAME mail.athenasip.org, TTL 300 (2026-12-25, Tom's
  direct word), our zone only, serial 1798220713: our three DNS servers and
  three public resolvers right. Tom chose to leave Route 53's copy without
  it. Undo: /root/mail-cname-20261225 on macnessa (ours-back.json with
  change.sh and a fresh recordsets read as BEFORE).

- _acme-challenge.mail.tomcully.com and its key
  macnessa.acme.mail.tomcully.com (2026-12-25, Tom's yes), the ini on
  macnessa only (mode 600). A signed TXT add and remove read right on the
  three DNS servers; an update outside the zone was refused, NOTAUTH.

- The live nodes' firewall (LDC's, 2026-12-25), reviewed by us: UDP 53
  untracked, 53 and 7449 on IPv4. After it, each node linked to the other
  three, and DNS answered over UDP and TCP on all three DNS nodes.

- forestquest.tomcully.com's DNS (Decision 153, 2026-12-24): A
  78.149.248.154, TTL 60, in our zone and Route 53's copy (accepted
  21:24:52Z); zone _acme-challenge.forestquest.tomcully.com with key
  macnessa.acme.forestquest.tomcully.com, its ini on macnessa (mode 600).
  The A read right on our three DNS nodes and Route 53's four servers. The
  key issued the certificate (ECDSA, to ISRG Root X2). Forest Quest's
  HAProxy change, reviewed by us, went in by a reload the same day; backup
  /etc/haproxy/haproxy.cfg.bak-20261224-212820-forestquest. DNS undo:
  /root/forestquest-dns-20261224.

- tomcully.com's mail, step 1 and the MX (Decision 152, 2026-12-24), in
  both copies on Tom's direct yes to each. Step 1, our serial 1798140899:
  mx A (static, F3), macnessa's two DKIM keys, _smtp._tls, SPF with
  a:mx.tomcully.com, DMARC reports to mail@; Gmail passed SPF, DMARC and
  the RSA DKIM key, dkimpy verified both keys. MX, our serial 1798142147:
  MX 10 mx.tomcully.com, TTL 300; seven servers and three public resolvers
  right; the five addresses accepted, a made-up one refused; mail from
  Gmail arrived. DKIM reads neutral inbound because Anghammarad does not
  verify RSA signatures until its Dannan pin moves. Undo:
  /root/mail-step1-20261224 and /root/mail-mx-20261224 on macnessa
  (change.sh needs a fresh recordsets read as BEFORE).

- The registries screen (d), on feature/tir-admin-kit (2026-12-24): 7f774c1
  merges feature/updater-store (696c640), with GET /api/v1/registries as a
  list of its own (Decision 151), the contract's scopes and error codes;
  224f970 is the Upstreams screen: registries set and removed, a record
  added for a node, removed records' deletions shown. Red once each: the
  registries list answering empty, and the five browser tests. Whole suite
  on jupiter, the 0160b pair, one run: 710 passed, 0 failed, 1 disabled.
  Neptune: typecheck, plugin build, browser tests 22 of 22, before one
  error code in the stand-in server gained its prefix (nothing reads it).

- The updater's records in the store, by API alone (Decision 148,
  2026-12-24): 696c640 on feature/updater-store. Only the bound node writes
  or deletes a record upstream, gone or not; the configuration founds a
  registry but puts no record; GET/PUT/DELETE /api/v1/upstreams/{plugin} for
  the shared settings; docs, CHANGELOG and an upgrade note. Red once each
  with the rule broken: OnlyTheBoundNodeSettlesEvenOnceItIsGone,
  FoundsARegistryAndPutsNoRecordInTheStore,
  PutsSettingsAndRemovesAnEmptyRegistry. Whole suite on jupiter, 0.6.0's
  pins, release, one run: 700 passed, 0 failed, 1 disabled.

- Readiness forced (LDC, under the forcing rule): 8effcf9 on
  feature/tir-admin-kit. manannan.admin is set not ready before the first
  admin listener binds; preload/node_faults.cpp holds one port's bind until
  a file appears (MANANNAN_TEST_HOLD_BIND); Daemon.SaysTheAdminApiIsReady
  OnlyOnceEveryListenerServes makes a zone through the first listener while
  the second is held. Red on 696e83f's node.cpp on all three counts (one
  run), green on the fix (one run). Whole suite on neptune, the 0160b pair,
  one run: 707 passed, 0 failed, 1 disabled. CHANGELOG: sessions end at the
  upgrade.

- (iii) PasswordSignOn on feature/tir-admin-kit (2026-12-24): 696e83f signs
  the local administrator on through Dannan's PasswordSignOn (Decision 148):
  Sessions, SessionVerifier, mount_sessions and the Attempts limiter gone;
  LocalAdministrator is the UserStore; POST /session 200 with a dss_ token,
  401 when refused or admin.local is off; sessions per node. 9672e4a: the
  "admin API is ready" line and manannan.admin readiness wait for every admin
  listener to serve (check_admin could run before the bind; the first full
  run caught it: 705 passed, 1 failed). Gate on the 0160b pair (Dannan
  23b3ca39, Dagda 48b105b7c), jupiter, one run: 706 passed, 0 failed, 1
  disabled; the four new tests seen red against three faults first.

- (iv)(c) The admin API's lists on the Tir contract (Decision 145), da25cd9
  on feature/tir-admin-kit: {items, next} with sort, filter[f], filter[f][op]
  and q through Dannan's ListSchema/list_query for zones, record sets, update
  keys, nodes, the change log and the registry records (one list with a
  state); record sets' filter[name]/filter[type] normalised; the kit's
  OpenAPI names each list's parameters (red seen with the schema dropped);
  static openapi.json, docs/running.md and the changelog updated. Gate on
  mars against the shared pair: 700 passed, 0 failed, 1 disabled.

Newest first. Each entry: what landed, the commit, and its gate counts (tests
run and passed, sanitizers run). Each session leaves a handoff here.

History note: on 2026-12-14 every commit and tag was rewritten to Tom Cully <mail@tomcully.com>; trees are identical. Commit ids in this file before that date are the old ones: build/before-author-fix.bundle (in the main checkout) keeps them, and build/author-rewrite-commit-map.txt maps old to new.




## G4, a node-bound set at a zone's apex, 2026-12-25 (feature/updater-store 469d936)

One test, unsigned and signed: the live answer beside the SOA and NS, its
signature and the apex NSEC3 bitmap, a node leaving, and the stored versions
AXFR and IXFR serve. It passed as built, so no code changed; seen red once with
bound sets refused at the apex. Jupiter, one run: 701 passed, 0 failed, 1
disabled.

## Domains moved to our nodes (2026-12-24, production, on Tom's go)

No build or test: production changes through the admin API on 0.5.5, no
restarts, nothing changed in Route 53. Tom changed the registrars.

- athenasip.org: primary and ns PATCHed from dns1-3.tomcully.com to the
  macha.network names; 19 sets unchanged; the registry lists the three.
- tomcully.com: zone created with 14 sets from Route 53's copy (change
  32e3092290bc...). Against a Route 53 server, 13 names, a missing name and
  an apex CNAME query: 0 mismatches on all three nodes. After the registrar
  move three registry servers list the three names; no DS.
- niki.tomcully.com (change 480e8de5e507...) and the ACM validation CNAME
  deleted: NXDOMAIN on all three; the zone holds 12 sets.
- git.tomcully.com, the three _acme-challenge zones and athenasip.com
  PATCHed to the same primary and ns; checked on all three nodes, and git
  and the apex ACME zone at 8.8.8.8 and 9.9.9.9.

## Tir admin kit (iv)(a): Dannan's routes (5ba5748)

DannanRoutes mounted at manannan:read (members, peers, partition,
clock), with the clock offset bound from NodeConfig. The new daemon test
was red with the mount left out (both routes 404). Gate on a claimed Pi:
build 0 warnings, 700 passed, 0 failed, 1 disabled (pre-existing).

## 4b (ii): the admin API on Dannan's admin kit (449761a, feature/tir-admin-kit)

Routes at four scopes with admin.limits; contract error codes; bearer
sessions before admin.tokens; admin.cors_origins, step_up, step_up_acr;
plugin auth interface removed; openapi.json on scopes. Gate on mars:
0 warnings, 699 passed, 0 failed, 1 disabled; five guards seen red.

## 0.6.0 (4): manannan-keycheck built and tested by every gate (512fa9a)

Decision 141. The report moved to manannan/daemon/keycheck.{h,cpp}
(manannan::daemon::keycheck over the Store port, ostreams in);
tools/keycheck/keycheck.cpp is its root over DagdaStore. ci.sh release, tidy
and coverage set MANANNAN_BUILD_KEYCHECK; release and coverage build the
target. RefusedCommits gained `unlisted`. Forcing test
Keycheck.SaysWhatANodesStoreHoldsAndWhatOpensThere, on a test-cluster node
restarted per report: red once on a break (exit forced 0, one page only),
then green. Docs: building.md, CHANGELOG.
Also 192749b: seven daemon node tests waited on "ceremony 1 closed", logged
just before the admin listener, so a first admin call could be refused
(seen once, Daemon.RollsAnUpdateKeyThroughTheAdminApi); each now waits for
"serving the admin API over HTTPS" too. Suite 697/697, 0 warnings, saturn.

## 0.6.0 (3): an admin write of unknown outcome answers 503 timed_out (2818206)

Decision 140. daemon::OutcomeUnknown (store.h) is thrown at every unfinished,
non-conflict commit: threshold 1, zones 10, upstream 7, admin_log 3. Dagda's
MutationEvidence cannot tell a refusal from a passed deadline, so all count
as unknown. dispatch answers it 503 timed_out; roll_every_key turns a failure
after a staged key into one, and rethrows as is before any. RefusedCommits
moved to test/fixtures/refused_commits.h. Forcing tests:
Upstream.SaysAnUnfinishedWriteMayYetLand (eight writes),
Updates.AnUnfinishedKeyWriteMayYetLand, and checks in the AdminRoutes roll
test. Red once on a break of the throws (plain runtime_error), then the
direct timed_out body on a second break (dispatch's catch removed). Suite
696/696, 0 warnings, saturn. Docs: running.md, CHANGELOG. Also d7bcf05:
openapi's Error schema describes no_majority's evidence.

## 0.6.0 gate 4a (iii): the partition-majority gate on cluster-kept writes (8ea4c98)

Decision 139, LDC's point (iii). daemon/majority.h: Majority {ok,
reachable, needed = voting/2+1, members} from the Dannan partition,
NoMajority, require_majority. Gated: Upstream put, remove, import (with
ops), remove_record, add_record, settle (before the registry is asked);
StoreBackend create/remove_update_key, stage/commit/abort_roll (so the
roll-every-key route too); Threshold coordinates only with
coordinator_epoch AND wanted.majority (the field LDC flagged as unread is
now read), and logs that it holds the lease but is off the majority side.
Upstream::record (the node's own addresses) and zone deletes are not
gated. The admin API answers 409 no_majority with evidence {reachable,
needed, members}. Forcing tests: UpstreamPair.WritesNothingOffTheMajoritySide,
Laws.ACoordinatorOffTheMajoritySideWritesNothing, and checks added to
AdminStore.UpdateKeysInTheStore and AdminRoutes'
AnUpdateKeysRollIsStagedReportedCommittedAndAborted; all four red once on
one break (require_majority a no-op, coordinating ignoring majority,
dispatch rethrowing), green after. Suite 695/695, 0 warnings, saturn.
Docs: running.md (admin API, coordinator), CHANGELOG.

## 0.6.0 gate 4a (i): the previous share kept until a majority read (f9432d9)

Decision 139 amended (LDC): a member drops the share before a re-share
only when Dagda's fresh caught-up answers, (peers_compared + 1) * 2 >
agreed_members (the strict count: Dagda's holders leave out members where
the space is not open; peers_compared counts peers only), and the ksk read
then shows this generation naming the node; else it keeps both and logs
why. Store::caught_up is new on the store port; Wanted.agreed_members is
set from the roster. Tests: AMemberCutOffFromTheMajorityKeepsItsPreviousShare
UntilAMajorityRead and AReadCaughtUpAmongTheOpenMembersAloneKeepsThePrevious
Share, red once on the old rule (mars), green; suite 687/687 (mars,
release). Docs: running.md and the changelog state the bound (one sealed
share in the node's own register). Reported to LDC.

## 0.6.0 coverage mend (3fb2a1b, 58a80d3)

Coverage on b5d2c46 was 97.6% of lines. The mend added 18 tests: 7, then 4
(3fb2a1b), then 8 (58a80d3). Each one comes from the specified outcome of
its path and was seen red once by its own fault (mars reds.log, reds4.log,
reds5.log). Two were wrong on their first run (the tests, not the code),
and no code path was wrong. Decision 142: the gate judges lcov's
`--filter brace` figure (g++ 14 puts the unwind landing pad on a function's
closing brace), at the same pass mark; tools/ci.sh writes both tracefiles
and docs/building.md records both figures. The journal codecs are now
declared in zones.h (Entry renamed JournalEntry). Gates (run 3, mars):
685/685; lines 98.4% (12947/13152) unfiltered and 99.0% (12594/12721)
filtered; functions 98.8% (1605/1624). The filter dropped 431 lines, all
bare braces (78 missed). Of the 89 braces counted before the filter, 78 are
still missed, 5 are hit and 6 are kept by the filter, each itemised to LDC.
LCOV_EXCL is unchanged at 150. LDC accepted.

## 0.6.0 matrix finding: the validator's algorithm identifiers (b5d2c46)

Fuzz on 1084ba7 (jupiter, clang 19): dnssec_rrsig_fuzz aborted at start-up
with "not an Ed25519 key". validator.cpp's five algorithm OIDs were
dynamically initialized `const Octets` vectors, and the harness builds an
Ed25519 key as a global, so its order across translation units decided
whether the OID was still empty (a static initialization order fault).
Not reachable in the daemon, whose keys are made after main starts; live
0.5.5 is unaffected. Fixed: the OIDs are constexpr byte arrays (constant
initialization), spki and ec_spki take a span. Gates: fuzz 10/10 targets,
60 s each, clean (mars); release plus the whole suite 670/670, 0 compiler
warnings (saturn). Red was the fuzz abort itself.

## 0.6.0 F4: registry records removed for good, deleted at the registry (e275861)

On feature/bound-set-repairs, not yet in develop. Gate: 636 of 636, one
run, corvus-jupiter, release build, no warnings. Red first: all 11 F4 tests
red against stubs (271 passed and 5 failed before a stub crash; the rest
run once: 354 passed, 3 failed; the three UpstreamPair tests crashed).
Test-only defects fixed on the way: the pair fixture reached api() before
start_all; a range-for over a temporary's [0] (one gdb backtrace); the
audit count ignored the fixture's zone; a restart faked by a second open.
The working notes, as they stood:

F3 IN PROGRESS on ~/devroot/manannan feature/bound-set-repairs (from
feature/key-state 9f6ccc1). Cause read: batch_repairs (zones.cpp 1247)
calls build_snapshot(registers) with default Bindings, so a new bound set
drops ("binding ... dropped: no address of its family", zones.cpp 1013) and
a new service set drops ("no node offers the service", service_answer 254).
Fix per the 12-16 ruling: Zones::apply_batch takes the node's Bindings and
batch_repairs builds both snapshots with them (callers: admin/
store_backend.cpp 243; Bindings made in node.cpp 1317). Tests, red first:
bound A and AAAA, address known (accepted); node lacking the family
(refused, naming the binding); dangling after the change (refused); service
A set with an active advertising member (accepted); service set with no
member (refused, as the zone would drop it). Staging: definitions and tests
to the coordinator, red run on a claimed Pi, mend, gate.
F3 DONE on feature/bound-set-repairs 401248f (pushed origin and forge), not
yet in develop. Red (neptune, one run): 625 passed, 2 failed, exactly
Zones.BatchRepairsCheckBoundAndServiceSetsAgainstTheNodes and
AdminStore.ABatchIsPendingUntilEveryServingNodeHoldsItThenInSync; separately
AdminStore.UpdateKeysInTheStore alone on the stubbed tree, red ("throws
nothing": StoreBackend without a bindings source). The inactive-member service
case is a guard, not red-first (today refuses every service set); coordinator
accepted it as such. Green: 627 of 627, one run, release build: 626 before
F3, 627 after (one new test). Coordinator accepted F3 on that gate. The new
wiring check caught a third construction, only in the test
Zones.TheAdminsWritesToAZoneWithAReseedPendingAreRefusedAtOnce (no bound or
service sets), given an empty source; the one production construction
(node.cpp's root) has the real Node::bindings(). Input read: a store failure in bindings() is 503, a refusal
400 with the repair named. NEXT: F4, staged the same way.
F4 DESIGN v2 (coordinator accepted v1 with one change, 2026-12-20: removal
must delete at the registry too, or the stale public answer lives on).
Spec check: the F4 entry and Tom's order say nothing of the registry side.
Facts: records are "record/<plugin>/<sha256>" registers bound to a node;
import() runs once per node id, so a restart re-adds nothing but a new node
id re-adds a listed record (the fresh-join hole). RegistryPlugin has no
delete. athenasip.com's hosted zone is gone (NoSuchHostedZone for ever).
1. RegistryPlugin::remove(record) -> removed | absent, with the registry's
   answer; throws when the deletion stays owed. aws_route53: read the set,
   ChangeResourceRecordSets DELETE; absent = no such set or NoSuchHostedZone.
2. Upstream::remove_record(plugin, digest): one commit removes the record and
   puts tombstone "removed/<plugin>/<digest>" {node, record w/o secrets,
   owed=true, evidence}. NotFound if unknown. Tombstones never expire.
3. Settling, each upstream cycle, per owed tombstone: the bound node, or if
   it is not active in the roster any node holding the plugin's credentials,
   calls remove; removed/absent -> owed=false with the answer (conditional
   write); failure -> stays owed, last error as evidence, retried next cycle.
   Credentials scoped to the bound node's records may leave it owed.
4. import() skips tombstoned records, reported as removed; targets() ignores
   tombstones; F5's add clears one. A changed record = new digest = new record.
5. GET /upstreams (records and tombstones with owed/evidence, no secrets);
   DELETE /upstreams/<plugin>/records/<digest> (CSRF, audit, 404). Through
   NodeSources functions wired in node.cpp's root.
Tests red first: fake registry no longer holds it; failure owed then retried
to success; bound node lost -> another completes; absent settles; restart and
fresh join keep it gone; aws_route53 remove vs fake responses (delete, no set,
no zone, failure); routes (list, delete, 404, CSRF).
Coordinator (2026-12-20): absent settles (a delete is idempotent; evidence
kept). Guard: delete only when the registry holds what the tombstone says we
maintained (name, type, values); a different set there is left untouched and
the debt settles as "differs" with the registry's set as evidence, shown in
GET /upstreams. Test: a differing set at the fake registry is untouched and
reported. So remove() returns removed | absent | differs.
F4 INTERFACES (chosen 2026-12-20, tests being written on feature/bound-set-repairs,
uncommitted):
- plugin.h: struct Removal {enum class Outcome:uint8_t{removed,absent,differs};
  Outcome outcome; std::string answer;}; RegistryPlugin::remove(record,
  const std::map<AddressFamily,std::string>& maintained) default throws
  std::logic_error. aws_route53 per family: GET list; zone 404
  NoSuchHostedZone or no set -> absent; set == exactly {maintained} -> POST
  DELETE with the set's own TTL; else differs (answer names the set). Any
  family differs -> differs; else removed if any removed; else absent.
  Needs find_record_set (ttl + all values) in route53_response (+ fuzz).
- upstream.h: ListedRecord{plugin,digest,BoundRecord bound}; Tombstone{plugin,
  digest,node,YAML record,bool owed=true,outcome ("", removed, absent,
  differs, failed),evidence}; encode/decode_tombstone; Upstream::records(),
  removals(), bool remove_record(plugin,digest) (invalid_argument for a bad
  plugin [a-z0-9_]+ or digest 64 lc hex; false when none), Remover =
  function<Removal(const Target& one /*bound to the settling node*/, const
  NodeAddresses& maintained)>; size_t settle(node, const std::set<string>&
  active, const Remover&): acts when tomb.node==node or tomb.node not in
  active; success -> owed=false; failure -> owed, outcome failed, evidence
  what(), rewritten only if the evidence changed. Imported gains removed
  (flow text). Key "removed/<plugin>/<digest>".
- routes: GET /api/v1/upstreams (read_only cluster) {records:[{plugin,digest,
  node,record}], removed:[{plugin,digest,node,record,owed,outcome,evidence}]};
  DELETE /api/v1/upstreams/{plugin}/records/{digest} (administrator cluster),
  bad name 400 invalid_record, unknown 404 no_record, 204, audit
  "upstreams.remove". Route count 22 -> 24; openapi.json gains both. CSRF is
  the mount's for every change (no per-route code). Backend: Upstreams
  upstreams(); bool remove_upstream_record(plugin,digest); admin structs
  UpstreamRecord, UpstreamRemoval, Upstreams in routes.h. StoreBackend via
  NodeSources functions (listing, remove_record) wired in node.cpp.
- node.cpp: settle in the service's on_cycle (after a rebuild the bound node
  no longer upserts the record); active from roster.active; remover builds
  make_registry(plugin, document_for(one, _node_id, _config.document)) and
  calls remove(records()[0], maintained by families).
DONE: F4 committed e275861 on feature/bound-set-repairs (pushed origin
and forge, not merged). Red: all 11 F4 tests red against stubs. Gate:
636 of 636, one run, corvus-jupiter, no warnings. Test-only defects found
on the way: the pair fixture reached api() before start_all; a range-for
over a temporary's [0]; the audit count ignored the fixture's zone; a
restart faked by a second open. NEXT: F5 (an add route that clears a
tombstone), then bind dns3 to ramaroja.

## Decision 127 S2, steps 5 and 6: tests and docs (9f6ccc1)

A key state overtaken by DNSSEC turned off or the zone removed writes
nothing (forced through a store wrapper on the keystate read); a later
signing moves the serial; a second node building later holds the same
state at one serial. CHANGELOG (RFC 7344 4.1, the TTL fix), running.md,
LLMS.yaml. Gate: 626 passed, 1 disabled, one run on neptune; red in one
run (re-read skipped: lines 1365, 1367 and a NoZone; uncounted: 996, 1008).

## Decision 127 S2, steps 3 and 4: the key state in the zone (272523a)

keystate/<zone> holds a zone's key records as the threshold key signed
them: journalled, written by any node through a counted change, in signing
order, removed with the zone and with its DNSSEC. The build serves the
DNSKEY, CDNSKEY and CDS sets with the KSK's RRSIGs (RFC 7344 4.1) from it;
the not-in-set check, Decision 118's due and expired and next_in_sets read
it. SignedKeySet moved to key_set.h. Gate: 625 passed, 1 disabled, one run
on neptune; red in two runs (six breaks, each failure at its own break).
The first run's OvertakenUpdate failure was put_zone reading keystate on
every try; it now reads it only when DNSSEC is turned off.

## Decision 127 S2, steps 1 and 2, and admin readiness, 2026-12-15 (feature/key-state)

All gates on saturn (jupiter down), one whole-suite run each; every new or
moved test seen red. All were accepted by the coordinator.
- e01027f, step 1: threshold rounds (round = stored + 1, ordering by
  (epoch, round), then inception, then expiration). The KSK signs DNSKEY,
  CDS and CDNSKEY at the zone's TTL. FINDING fixed: threshold RRSIGs always
  carried an original TTL of 3600 (RFC 4034 3.1.4, RFC 4035 2.2), so a
  zone TTL change now re-signs. 624 passed + 1 disabled (617 + 7 new);
  red per test.
- a7e1374, e458895: check_admin logs "the admin API is ready: its store can
  be read" and sets readiness manannan.admin; the lag is documented. 624 + 1
  disabled. A head-watch trigger was tried and dropped: a node's first head
  comes only by reading.
- 944f625, step 2 (Decision 128): SigningKeys.key_signing and sign_records
  are removed; the threshold is the one signing path (t=1 for one or two
  nodes). Zones.SignsAZone... and Zones.TurningDnssecOn... were moved to
  t=1, red 6 and 3. 624 + 1 disabled. One green was discarded as a stale
  object, which led to rsync -rlc --no-times.

## Decision 117 S1, the materialiser, 2026-12-13 to 2026-12-15 (feature/materialise, fast-forwarded onto feature/tir-laws at 3cebb9a)

Four coordinator reviews; last gate 616/616 with 1 disabled at 3cebb9a
(jupiter, one run; red seen for every forcing test). The plan's working
notes at landing, kept as they were:

feature/tir-laws, then feature/materialise. Pushed through 58b12df, whole
suite 583/583 with 1 disabled (jupiter): Decision 119 (726d77a test, 56a3b86
mend; red seen) and Decision 120 (475cc42 test, red 8/8; 58b12df mend).
The whole-daemon key-set tests do not read the admin status: signing in is
a store write, and the scheduled re-sign (a set made 31 days back) lands on
the first step writes are let through (coordinator accepted). Pushed above it: 263d6f9 (the no-DNS daemon test's comment: a guard that
cannot fail today, its forcing test). Then 773ca79: Dannan 0.15.0 at its published tag's
commit 01acfe94 (same tree as the old pin), Dagda c600382 kept (0.8.6 would
drop wrap/2 and the genesis); the later-member test stays disabled until
Dannan 0.16.0's register forwarding and a Dagda on Dannan 0.16 (the cut
after 0.9.0). Prefix rebuilt from the pins (jupiter /root/mn-r-prefix,
build-r): whole suite 583/583, 1 disabled. Coordinator ruled; later-member
writes are not a 0.6 must-have (refused cleanly).
NEXT, in order:
1. Decision 117 S1 (Decisions 121, 122): branch feature/materialise,
   pushed, 773ca79..cef0b2f. The coordinator's review is answered: red
   7fb7caf (7 forcing tests red for their reasons, 2 guards green: 594
   passed, 7 failed, 1 disabled), mend cef0b2f, whole suite 601/601 with 1
   disabled (jupiter, one run). Done: the keep op (stamp kept, absent
   counted, never minted), unknown op refused by name, transfer SERVFAIL on
   a failed stored build (warned, stored_build_failures), the every-member
   gate, the deadline min(change deadline, interval) (no forcing test: a
   reseed is pending only on a zone not served, and the pass visits served
   zones only), Made {no, yes, unknown} and MayYetBeAgreed, the narrowed
   catch (materialise_failures), node.cpp's own failure line, the status
   counters (materialise: unknown, absent, failures,
   stored_build_failures), running.md. Second review of cef0b2f: 2, 4, 6
   and SERVFAIL accepted; merge held for (1) a landed write read as "no"
   when a peer agrees the serial before the retry (unknown, and admin
   callers read back, never re-apply; say whether 0.5.5 has it), (2) count
   absent and a landed write as unknown when change throws, (3) a keep
   skipped at apply for an absent register counted, (4) the pass's bound
   on every store and agreement call of the change, (5) fn's shared state
   by value (shared_ptr), plus the whole-zone seed copying keep_stamp, and
   running.md: a pre-"keep" 0.6 dev node refuses these entries. Answered:
   red 98b02d1 + 29c620d (stub fix; red 601 passed, 7 failed, the new
   tests, each for its reason), mend 8069d68, whole suite 608/608 with 1
   disabled (jupiter, one clean run; an earlier run deadlocked on a
   wait() self-call, fixed, and the next was poisoned by the killed run's
   live daemon child). 0.5.5 not affected (accepted). Coordinator's third
   ruling, IN PROGRESS, uncommitted in ~/devroot/manannan:
   (a) red-first pair: in the unknown-outcome branch a lost serial and a
   settle_to failure at a later head become MayYetBeAgreed. Written: the
   fake's before_read hook and Materialise.AnOutcomeNotKnownWhoseReading
   IsLostOrUnreadableIsNeverDecidedAgain. Next: commit red, run, mend
   (journal_change after the read: !now.value -> MayYetBeAgreed; settle_to
   at a later head wrapped -> MayYetBeAgreed), green.
   (b) RULED (coordinator): pass the bound explicitly. Remove _bounds,
   _bounds_mutex and wait(); a small Bound value (deadline + time, or
   the ms wait) is handed down to every store and agreement call of
   change(), with NO default argument, so a call that forgets it does
   not compile. A forcing test, red against the map: a store/agreement
   call made off the change() thread still honours the pass's bound
   (e.g. the fake runs the call on another std::thread and records the
   wait). Also report on _decider (zones.cpp ~1948, keyed by
   this_thread::get_id): what it carries, whether any reader can run
   on another thread; if one can, make it explicit too, else say why
   with code evidence. Found: _decider (zones.h:875) is the identity of
   the caller deciding a reseed (Decision 112); deciding_here() is read
   by list(prefix, deciding) (zones.cpp:1347), served_view(zone,
   deciding) (:1466), both of which already take an explicit `deciding`
   bool, and by reseed_pending (:1532). A reader off the deciding thread
   fails safe (sees the zone unbuilt/pending, never unproven data), but
   it is the same ambient identity: make it explicit too - the Bound
   value carries "this call decides zone Z", handed to
   the decide path; reseed_pending/list/served_view take it instead of
   asking the thread. Red test: a read made on another thread on behalf
   of the decision (e.g. the decide callback reading through a
   std::thread) sees the decided chain / the bound.
   Red: 9f6ad9b (the unknown-outcome pair; DiesWithTheTestThatStartedIt
   with its run-<pid> check) and 2697e9d (a decide reading on a
   std::async thread sees what its own thread sees). For the coordinator:
   every change() call and Decide runs on the caller's thread today, so
   the deadline map was not wrong in practice; Bound makes it structural
   (a call without one does not compile). held/values/record_sets and
   converge(bound) take a Bound; other public reads (zone, origins,
   settings, version, batch, rollover, served_serial) are entry points
   with their own unbounded Bound, not for use inside a decide.
   PROGRESS (uncommitted, ~/devroot/manannan working tree, on 9f6ad9b):
   - (a) mended in journal_change's unknown branch (lost -> MayYetBeAgreed,
     later-head settle_to failure -> MayYetBeAgreed).
   - zones.h/.cpp converted: public struct Zones::Bound {optional deadline;
     string deciding}; Decide(zone, const Bound&); private helpers take
     `const Bound& bound` FIRST (no default); journal_change takes Bound by
     value and sets bound.deciding = zone at a reseed; wait(bound);
     _bounds, _bounds_mutex, _decider, deciding_here removed;
     held/values/record_sets(x, const Bound&); public converge() =
     converge(Bound{}); entry points declare `const Bound bound;  // outside
     any change`; remove_zone's `also` takes the Bound; reseed_pending no
     longer asks the thread.
   - Callers converted (updates.cpp/h, key_roll.cpp: KeyEdit takes the
     Bound, transfers.cpp, admin/store_backend.cpp, the tests). Forcing test
     AChangesReadsOnAnotherThreadAreTheChanges committed red (2697e9d).
   - (c) done uncommitted: run_daemon forks with PR_SET_PDEATHSIG on Linux
     (posix_spawn kept under #else); work_directory under run-<pid>, dead
     runs swept.
   - Red run at 2697e9d on neptune (/root/mn-115, build-d, Release, Werror):
     611 tests, 608 passed, 3 failed (exactly the three new: DiesWith...,
     AChangesReadsOnAnotherThread..., AnOutcomeNotKnown...), 1 disabled.
   - Fix 9eadaa2, pushed; green 611/611. Coordinator's third review (held):
     A. a change landed below the newest snapshot was decided again (the
        chain check used build's visited set): fix, a walk of prev links to
        our serial (on_chain).
     B. a refused read-back after an unknown outcome: MayYetBeAgreed.
     C. the work after agreement gets its own window: the change's span is
        split, Zones::landing_share (a quarter) at its end is the landing
        window (Bound.landing); the agreement and tries end before it. The
        materialiser's whole change stays within now+interval.
     D. keeps_absent counted only in settle_to's build (write=true).
     E. pidfd wait in DiesWithTheTestThatStartedIt, skipped off Linux;
        support.h notes the sweep needs the death signal. A store-wait check
        cannot be made: Dagda's Context is concrete, no store port. Asked.
     Answered: red 06ac858 (614 tests, 610 passed, 4 failed: exactly the
     four new or extended, each for its fault; 1 disabled), fix 1381962,
     green 614/614 with 1 disabled (jupiter, one run each); pushed to
     origin and forge, sent cef0b2f..1381962 with the counts. Store-wait
     check: the structural argument accepted for S1 (coordinator). Fourth
     review (A: a seed or snapshot read as passed by; C: a zone taken in the
     landing window) answered: red 86e2496 (616: 614 passed, the 2 new
     failed), fix 5b60018, test corrected 3cebb9a (unknown is thrown as
     MayYetBeAgreed), green 616/616, 1 disabled (jupiter). ACCEPTED and
     LANDED: feature/tir-laws fast-forwarded to 3cebb9a (origin, forge);
     develop untouched until the 0.6.0 gate (Decision 57, confirmed).

## Decision 118 part 2, 2026-12-14 (feature/tir-laws 2cab2ba..496078b)

The threshold key-set signature's expiration is kept. From the coordinator's
refresh point a load logs a WARN naming the zone and expiration; past expiry
an ERROR naming how long ago, a per-zone flag, and the zone still served.
Admin status: dnssec.key_set_signatures_due, dnssec.key_set_signatures_expired,
dnssec.zones.<zone>.key_set_signature_{expiration,due,expired}. Red at 2cab2ba
(4 tests); 572/572 at 496078b on jupiter, one run, 1 disabled, no warnings.

## Decision 118 part 1 and dns.change_deadline, 2026-12-14 (feature/tir-laws 963c4e8..5a79e6a)

In a zone with dnssec on, the admin API refuses DNSKEY, RRSIG, NSEC, NSEC3,
NSEC3PARAM, CDS and CDNSKEY sets (400 signed_type; DELETE allowed), an
UPDATE naming them is REFUSED (prerequisites too, a gap until S3), and
stored ones are left out at build with a repair line. dns.change_deadline
(default 30s) replaces node.cpp's fixed zone_deadline. Red at 963c4e8 (4
tests) and 7fc70f3 (2); 566/566 at b763626, 568/568 at 5a79e6a on jupiter,
one run each, 1 disabled, no warnings.

## Decision 116, each reseed waiter's own deadline, 2026-12-14 (feature/tir-laws 5d5125b, d9f574f)

An UPDATE (arrival plus 30 s), a roll step and a sealing drop (load time
plus 30 s) waiting on a zone with a reseed pending give up at their own
deadline through the injected clock and timer: SERVFAIL, or retried at the
next load, each with a WARN and journal.reseed_waits_refused. Red at
5d5125b: the three PastItsDeadline tests failed. 562/562 at d9f574f on
neptune, one run, 1 disabled, no warnings.

## Decision 115, reseed pending in the admin API, 2026-12-14 (feature/tir-laws 74b4d42, 5a9fbb5)

- Red at 74b4d42 on neptune: AdminRoutes.AZoneWithAReseedPendingShowsItsSerialAndNothingElse
  (385, 386, 397), AdminRoutes.RollingEveryKeySkipsAZoneWithAReseedPendingAndNamesIt
  (446, 448), Zones.AReseedBeingDecidedShowsTheAdminNothingUnproven (1371),
  Zones.TheAdminsWritesToAZoneWithAReseedPendingAreRefusedAtOnce (1422, after 20 s).
- Zones.AnUpdateDuringAReseedWaitsForItAndIsTakenAfter passed at 74b4d42 (an
  UPDATE always waited); forced red once with a refusal in Zones::change
  in a throwaway tree, never committed: 1474, 1478, 1480 (ReseedPending).
- Gate: 559/559 at 5a9fbb5 (1 disabled), one whole-suite run on neptune.

## Decision 114 and the guards forced red, 2026-12-14 (feature/tir-laws 5ad04c8, 9f73e2c)

- AgreedRegisters guards forced red once each in a throwaway tree, never
  committed: the decline of a stale compare-and-set (agreed_registers.cpp:48)
  fails test lines 101, 103; the reason dropped (:23) fails 128, 131.
- Zones.AReseedBeingDecidedShowsTheAdminNothingUnproven red at 5ad04c8
  (1361, 1362: the admin read saw the zone); green at 9f73e2c.
- Gate: 555/555 at 9f73e2c, one whole-suite run on venus. Coordinator told.

## D, the 112 serve fault and the Dannan 0.15.0 port, 2026-12-14 (feature/tir-laws f81716d..61ba068)

- Pins (development only, nothing packaged; Decision 113): Dannan 0.15.0
  71bc650f, Dagda develop 300a148b. The port: the root makes the file
  system, environment, store files and wall clock and hands them on;
  resolvers take entropy and files; every TLS context takes the Suite's
  lists, external chains under their own refusable relaxations
  (Decision 39, tls.relaxations.<name>.refuse).
- D: two AgreedRegisters guards passed first time, never seen to fail.
  DISABLED_ANodeThatJoinsAfterTheFoundingChangesAZone seen red (change
  refused); stays disabled until Dannan 0.16.0's register forwarding.
- 112: Zones.AReseedNotAgreedServesNothingUnproven red at 9b5e909, green
  from 7edb1f0. Gap kept: an admin API read during the decide window can
  see the unproven chain; DNS never can.
- Gate: 554/554 at 61ba068, one whole-suite run on venus, 1 disabled, no
  warnings. Coordinator told.

## 0.6 capability (c), (d), (e), 2026-12-13 (feature/tir-laws)

- (c) e954e90: admin.body_limit (64 KiB), admin.batch_limit (1 MiB),
  dns.tcp_connections (256), dns.tcp_per_client (8), dns.tcp_timeout (30 s)
  (Decision 86). Suite 503/503 on venus.
- (d) a9a1355, gate fix 1b92190: record sets in wire form v1 past the YAML
  bound (Decision 87), written only while every roster member advertises
  manannan/rrset-wire (Decision 88). Suites 504/504 and 505/505 on neptune.
- (e) b1242f0: CHAOS identity answers (red de70567, fix c2a3a3e; Decision
  89), dns.change_tries (red 6a980e4, fix 76c9c59; Decision 91), $INCLUDE
  through a reader port (red 9ac5cf5, fix b1242f0; Decision 90, the
  allow-list and settings with (f)). Every red failed to compile. The first
  green did not compile (its 505 was a stale binary); the next gave 507 of
  508 (the test's CH queries used IDs ask_udp drops; mended). Suite 508/508
  once on neptune. e23a3be states ask_udp's contract; 13183b5 running.md
  names dns.change_tries.

## 0.6 capability (a) and (b): TSIG SHA-2 and the update bounds, 2026-12-13 (feature/tir-laws a869b04, d4f6896)

- (a) TSIG hmac-sha384 and hmac-sha512 beside hmac-sha256 (no SHA-1, no
  MD5): each update key has its own algorithm (absent reads as SHA-256), a
  generated secret the hash's length, a roll keeps it; an algorithm not the
  key's own is BADKEY. LLMS.yaml brought current (password sign-in only, no
  pasted token; algorithms; rolls; the key check; fuzzing kind).
- (b) An update read up to what a 64 KiB message holds (13104 records,
  `dns.update_records` sets fewer; was 1024 fixed); `dns.update_queue` (64)
  and `resolver.queue` (256) settings. LLMS.yaml limits added.
- Gate, for both (the coordinator's ruling: whole-suite numbers only):
  full suite 501/501 at d4f6896 on venus, exit 0. The earlier 499 of 500 at
  d356669 does not count.

## The 0.6 live read-only check on copies, 2026-12-13 (feature/tir-laws beb36db, 74640e6)

- tools/keycheck (its own root, MANANNAN_BUILD_KEYCHECK, not installed) and
  tools/keycheck/run-on-copy.sh. Built against Dagda 8f429dd39585 and Dannan
  fef4d9a3c76d. Run once per node on a copy (upgrade-custody, then the
  keycheck, under PrivateNetwork=yes): macnessa and inverbeg exit 0 (ksk
  gen 2, 2 of 2, share opens, 12 of 12 update keys open, 13 values via
  sealing.x25519); dunfaire 0 records (0.5.5 opens the spaces only with
  dns.listen). One defect found on the first run and fixed: a second open of
  manannan/keys (Threshold::space_id() added). Accepted by the coordinator.
- Before it: the roll's OpenAPI and docs (6c41e35, e3420b3), gate 495/495
  at e3420b3 on venus; the no-store assertion (5201f88) not yet run.

## 0.5.4, the Tir laws on the released Dannan 0.14.2 and Dagda 0.8.2, 2026-12-11 (e04e9c7, feature/tir-laws-0.5; tag 0.5.4)

- No special node, no special role, any node may go for good: threshold_for,
  holders from the roster, gone reports, fenced retirement, re-sharing on a
  t mismatch gated by dnssec.resize_key (off). Also carried: 3d3d74a (zone
  writes on the version read), 9e09b77, 0641371's owed writes. Sealing stays
  crypto_box.
- Gates on corvus-saturn from a fresh clone: release 412/412,
  -fsigned-char 412/412, each once. Each threshold guard taken out alone,
  its named test red. Package lintian clean; signed and on apt (Tom).
- Installed on both nodes on Tom's go, one at a time, backups
  /root/manannan-backup-pre-0.5.4-*.tgz; read-backs match the baseline; key
  stays generation 2, 2 of 2.
- The 0.6 line's version (feature/tir-laws, 85eff0a): review closed by the
  coordinator, 438/438; waits on Dannan 0.15.0.
- Also on Tom's go: cv.tomcully.com and its _acme-challenge zone; inverbeg
  joined macnessa as dns2; a failover test passed both ways; certbot
  pre-hooks pick the first DNS node answering.

## The SOA serial, and a node over a store that refuses its writes, 2026-12-11 (f0d6ef4 and 5c49e57, feature/pq-crypto)

- The serial (f0d6ef4, Decision 64): every change written to a zone raises it,
  from a register of its own, `serial/<origin>`. Its limits are in
  docs/running.md.
- The root tests (5c49e57): the daemon as its root builds it, with
  test/preload/node_faults.cpp preloaded into it alone, over a store that
  refuses the writes of a first start, and of a due rollover. The refusals are
  counted and asserted. The process stays up and answers, each write lands
  once accepted, and the node serves with no restart.
- Green: the two and the zones tests 19/19; whole suite, release build on a
  claimed Pi, 415/415; `check` clean.
- Red, one fault at a time, the new tests failing for the reason named: the
  serial as 0.5 gave it (2 zones tests); `_start_writes.retry()` and
  `_zone_writes.retry()` out together (the start test); the zone writes' retry
  alone out (the start test: no ceremony closes, no zone is made); the catch
  round the roll out (both root tests: the process exits 1). The registries'
  retry was not taken out alone.
- `cmake --install` puts six files in place, none of them the library.
- Sanitizers: a small program with the library preloaded was refused its
  rename and saw the clock set back under ASan+UBSan and TSan, with g++ and
  with clang 19. The root tests themselves have not run under one: that is
  the 0.6.0 gate's, and no skip is expected.

## Faults A and B: a refused write at the start, and at a rollover, 2026-12-11 (0641371 and 87c417a, feature/pq-crypto)

- A (0641371): a start write the store refuses no longer ends the process.
  OwedWrites keeps each and tries it again: the zone-signing and sealing keys
  at each load of the zones, the registries' import and the administrator's
  password after each cycle of the service.
- B (87c417a): a rollover's state is saved before its counter moves, and a
  start takes up a switch left half made, one written by 0.5 too, with no
  second early roll (Decision 65).
- Red, the new tests against 0.5's behaviour: 37 run, 31 passed, 6 failed,
  each for its own reason. Green: 37/37. Whole suite, release build on a
  claimed Pi: 411/411; `check` clean. The rollover's commit alone was
  compiled, not run. No sanitizer run: that is the 0.6.0 gate's.
- The wiring in node.cpp is tested by the root tests, above (5c49e57).

## 229, 230, 231: what an old store or a lost node can do to keys, 2026-12-11 (6e81641, feature/pq-crypto)

- 229: a ceremony the key is already past is ignored by members and removed
  by the coordinator with its dealings; a signing request nothing needs is
  removed, not answered.
- 230: a deleted update key is kept as deleted; a sealing carries the id of
  the key it was made for (Decision 62).
- 231, found while doing 229: a re-sharing abandoned after the holders had
  taken their new shares lost the key-signing key, since each new share
  replaced the old one. 0.5 has the same fault; it needs a second node, and
  every production node is a cluster of one. Decision 63.
- Each test failed first, for the reason named. Release build and suite on a
  claimed Pi: 400/400 (three tests new). No sanitizer run: that is the 0.6.0
  gate's.

## 228: the admin server's own 503s are logged, 2026-12-11 (50dfb6b, feature/pq-crypto)

- admin::error_responses, through Dannan's error_body hook: a WARN when the
  server is full, once a minute at most, with the count held back. The
  server also has the node's logger, for requests dropped unanswered; that
  is wired in node.cpp and has no test of its own here. Nothing is asked of
  Dannan.
- Release build and suite on a claimed Pi: 397/397.
- Before it, develop's CI mend merged (9b65a92): 396/396 with the pinned
  siblings and 396/396 through the installed-packages path, the package step
  both ways.

## Hosted CI works, 2026-12-11 (7229d39, develop and main)

- CI run 48683268451: check, release, package, coverage and deb pass,
  383/383 tests, 99.6% of lines. CodeQL run 48683268533 passes. On main, CI
  48685046152 and CodeQL 48685046104 pass. Both workflows
  are enabled, for pushes to develop and main alone.

## Intel packages of 0.5.2 and 0.5.3 published, 2026-12-11

- On apt for amd64 beside arm64: the coordinator reports the files match the
  staged sha256s and download.
- deb-amd64 runs 48683267524 (372/372) and 48683271276 (383/383), lintian
  clean, on Dannan 0.14.1 and Dagda 0.8.2; sha256s match the runs' own.
  0.3.0 to 0.5.1 are on apt.

## 0.5.3 released, 2026-12-11

- On apt for arm64: the index matches InRelease and the three packages match
  the staged files by sha256. main (c3f8b48), develop (7229d39) and the tag
  (43dd112) pushed to GitHub and the forge.
- The 0.6 line pushed as feature/pq-crypto 07f5966. feature/cluster-guide
  and feature/validation-proofs deleted on both servers (the owner's word):
  the second is in it patch for patch, the first's probe became the whole
  test in 8f14e91.

## LLMS.yaml live on main, 2026-12-11 (022e75c, pushed)

- One commit on the published main, with the owner's word, on GitHub and the
  forge: the manifest for 0.5.2 and its README link. It passes the 0.7.0
  checker, every path exists, and its raw URL answers 200.
- Joined locally, text only and so no new gate: main c3f8b48, the CI mend
  7229d39, the 0.6 line 07f5966.

## 0.5.3 merged into the 0.6 line, 2026-12-10 (feature/merge-0.5.3 a906c2e, local)

- Brings 227, docs/standards.md (226), LLMS.yaml for 0.6.0, the TTL 0 at
  _acme-challenge (0.5.1's) and the Intel workflow, and CHANGELOG.md's 0.6.0 section.
  Every conflict took the 0.6 side.
- The first build failed on the merge: 0.5.3's new test called append_tsig
  without 0.6's Mac port, and the workflow's header had the old description.
  Both mended in a906c2e.
- Gate on build-1: release suite 396/396, no warnings; check passed, with
  clang-format-19 put on the path as clang-format (that machine has only the
  versioned name).

## 225: the cluster guide, 2026-12-10 (feature/pq-crypto 8f14e91, pushed)

- docs/running.md, "Making a cluster": the node holding the zones founds,
  naming the key it made alone; each other node sets its own store aside and
  joins with a copy of that key. The settings are in docs/configuration.md.
- TEST(Daemon, FoundsAClusterWithTheKeyItMadeAlone) proves it on one host: a
  store opens under its own key and no other, the refusal leaves it as it
  was, and a node whose store is set aside imports its records again. Not
  tried between real sites.
- Gate on build-4: release suite 385/385, check passed.

## 227 on the 0.6 line, 2026-12-10 (feature/validation-0.6 cf04a65, rebased since to b4692b7, local)

- The recursor's DNSSEC validation, as in 0.5.3: the RRSIG's signer, or the
  SOA's owner for a denial, names the zone whose keys decide; an unsigned
  answer is insecure only below a cut proved by NS without DS; the engine
  gives a DS from the parent.
- Gate on build-4: on the tests alone (0e41d91) 386 pass and 9 fail, each
  one of 227's eleven, as on 0.5.2's code; on the tip the release suite passes
  395/395 and check passes. Not yet on feature/pq-crypto.

## 0.5.3 tagged and staged for arm64, 2026-12-10 (43dd112, tag 0.5.3, local)

- 227's fixes on 0.5.2's code. Gate on build-4, at 49e9566: check passed;
  release suite 383/383; on the unfixed code nine of 227's eleven tests fail;
  300 s each of the recursor (2,066,574 runs), signature (24,396,724) and
  engine (1,827,961) fuzz targets, no finding.
- LLMS.yaml for the release (0aea390, 7511642), cleared by the coordinator.
- Packages from a fresh clone of the tag: 383/383, lintian clean, against
  Dannan 0.14.1 and Dagda 0.8.2. The sha256s went to the coordinator.

## Intel packages of the older versions staged, 2026-12-10

- Built by the deb-amd64 workflow on main (ac760fb) from each tag, tests in
  the build, lintian clean: 0.5.1 (run 48635067894) and 0.5.0 (48636198265),
  372 tests each; 0.4.2 (48637291623) and 0.4.1 (48637830128), 100 each;
  0.4.0 (48638326584), 89; 0.3.0 (48638724415), 59. Nothing failed on x86-64.

## Branches cleaned out (2026-12-10)

- GitHub and the forge held the same 20 branches and 10 tags, at the same
  commits; nothing was missing.
- Deleted on both servers with the owner's word, each proved by content to be
  in develop (branch, tip, squash commit): dannan-0.14.1 1bef8da 305511e; api
  c18228f f529989; update-keys 1f779e5 acd0c4c; dns-listeners 2584819 dd7d8f5;
  zones-in-dagda f09520a 151a587; node-bound-records 0a65293 d50bd13; packages
  0eb2926 2ddca30, with its ancestors on-dannan 4739c43, upstream-in-dagda
  ef8f5f3 and migrate-0.4 3831109.
- Deleted locally, ancestors of develop and on neither server: cds-and-retries
  cfe69bb, dnssec-answers 5a0e8b4, dynamic-update 840b15f, internal-resolver
  9555412, recursion a51b6c3, service-record-sets 9df63b7, threshold-ksk
  15ed2df, zone-signing-keys e365260, zsk-rollover f413fbe.

## 216, 220 and 224 together, 2026-12-10 (feature/pq-crypto be9b0f3, pushed)

- One commit each on the 0.6.0 branch. On build-4: check passed; release
  suite 384/384, no warnings; by name the base's 382 and the one new test of
  220 and of 224.

## 216: Dannan and Dagda linked as installed, 2026-12-10 (feature/link-siblings, f3b0240, pushed)

- CMakeLists.txt finds the installed libraries only and never compiles their
  sources (Decision 49); tools/siblings.sh installs both at their pins into a
  prefix until their releases are on apt (Decision 54). With only Dannan
  0.14.1 installed, configure refuses.
- On build-4: check passed; release suite 382/382, by name its base's 382;
  package passed on its second run. The first failed because the installed
  daemon had no path to the prefix's libraries: tools/ci.sh now names it.
  The sanitizer, fuzz and coverage steps have not run with the prefix yet;
  they run in the 0.6.0 matrix.
- When both are on apt, the -dev packages replace the prefix; sanitizer
  builds take the sanitized debs once those exist.

## The history rewritten, 2026-12-10 (the owner: "Push to both")

- Decision 55's names are out of every commit: 322 commits, 233 changed, 116
  cited ids updated. Proof: 322 compared with the old ones and 0 wrong; 1912
  objects searched, 0 names found, the same search finding 1671 in the old
  history.
- 15 branches and the tags 0.5.0, 0.5.1 and 0.5.2 force-pushed to both
  remotes, all or none, and checked there: 26 refs each, 0 wrong. The two
  workflows were off and nothing ran. Old tips: main 0ef23e1, develop
  af6c846. No source changed, so the published packages stand.
- Left on GitHub, which a push cannot change: its four pull request refs hold
  two old names, and it serves old commits by id, until its support removes
  them. The owner knows.
- The scripts, the key and bundles of the old history are kept outside the
  repository.

## 0.6.0 items that need no pair, 2026-12-10 (branches off pq-crypto, pushed)

- 220, feature/update-value-limit (eef3ea0): an update holding a set past
  the store's value bound is REFUSED. Release build and suite 383/383 on
  build-3.
- 224, feature/udp-arrival-address (6fa0aac): a wildcard UDP bind answers
  from the address the query came to, on all three reply paths. The test
  first failed without the fix on each path (382 passed, 1 failed); with it
  383/383 on build-3, no warnings. Each branch adds one test to
  pq-crypto's 382, so the two together should count 384.

## The nodes on 0.5.2, site A's DNS, 2026-12-08 (the owner's go)

- site A's node renamed (hostname and /etc/hosts).
- All three nodes upgraded to 0.5.2 from apt, a backup each
  (manannan-backup-pre-0.5.2-*.tgz): "Manannan 0.5.2 started", records
  managed, no WARN or ERROR.
- site A: git.tomcully.com moved from manannan-dev to the packaged
  service through the admin API (zone, its A set, three TSIG keys made
  again and written to each node's certbot ini); manannan-dev stopped and
  disabled; dns.listen on the four addresses. Answers on all four and via
  a public resolver; each key's signed add and delete works.
- certbot's git.tomcully.com renewal dry run passes on all three nodes
  with the new keys; the retired secrets' .ini backups are deleted, and
  manannan-dev's files and unit are removed (the owner's go).
- Found on the way: a key can be made only once the node serves zones (no
  sealing key before), and a change needs If-Match with the zone's ETag.

## 0.5.2, the stack repin, 2026-12-08 (develop bb26a65, pushed; tag 0.5.2 on main 19a952d, pushed)

- 1bef8da on feature/dannan-0.14.1, squashed onto develop as 305511e: the
  pins move to Dannan 0.14.1 and Dagda 0.8.2, debian/control to
  libdannan-dev (>= 0.14.1, << 0.15~) and libdagda-dev (= 0.8.2). No code
  change. Gate 372/372 on build-3 (Release, -Werror).
- bb26a65: version 0.5.2 and its CHANGELOG entry; merged to main as
  19a952d, tagged 0.5.2 (annotated).
- Debs from a fresh clone of the tag on build-4 against /usr
  (libdannan-dev 0.14.1, libdagda-dev 0.8.2, as the .buildinfo records,
  which closes 0.5.1's caveat): suite 372/372 in the build, lintian clean.
  Staged in incoming/manannan/0.5.2/. Depends libdannan0.14 (>= 0.14.1),
  libdagda0.8.2 (>= 0.8.2).

## 0.5.1, the source and registry settings, 2026-12-07 (develop 8d5dbe5; tag 0.5.1 on main 28d37ef, pushed)

- add_settings declares source and registry as Dannan node settings, so a
  start no longer warns "unknown key source/registry, not read"; the test
  RefusesARegistryWithNoRecords checks no "unknown key" is logged. On
  pq-crypto as 7c7f9ff, on develop as b63a2cc.
- 0.5.1 carries it and the _acme-challenge TTL 0 fix. Gates: develop 372/372
  (Release, -Werror) on build-2; pq-crypto 377/377 on build-4.
- CLAUDE.md (untracked, local): arm64 only, no hosted CI.
- Signed and published by the maintainer. The three nodes upgraded to 0.5.1
  on 2026-12-08 on his go: a backup each (manannan-backup-pre-0.5.1-*.tgz),
  apt install, "Manannan 0.5.1 started" with its records managed and no
  WARN or ERROR in the first minute; manannan-dev on site A untouched
  and active.

## 0.6.0 step C.5, the admin certificate, 2026-12-07 (feature/pq-crypto, not pushed)

- 2670495: the trial repin to Dannan f99624c and Dagda 04a817e (the
  cluster key v2 and wrap/2; the storage key stays v1-derived until layout
  v20, Decision 46). 374/374 on build-1.
- ab2fb7e: repinned to Dannan 677c156, which adds
  identity::Certificate::alt_names at Manannan's request.
- e797a96: admin_certificate is the class AdminCertificates on the
  FileSystem, Entropy, ES256 Signer and Certificates ports, with no OpenSSL
  of its own. It leaves the IoC check's adapter list; the check also names
  posix_file_system; manannan_core and manannan_dns no longer link
  OpenSSL. The admin directory is now created owner-only. 377/377 on
  build-1 (Release, the release build and suite only).

## The description, 2026-12-06 (feature/pq-crypto, not pushed)

- c1c1c23, Manannan described as a distributed DNS backend (Decision 41):
  file headers, debian/control, the man page, the unit, the system user
  and the README. Text alone; no build.

## The _acme-challenge TTL cap, 2026-12-06 (develop 427f96a, not pushed)

- Records a signed update writes at an _acme-challenge name are stored and
  served with TTL 0 (Decision 42; Ilmarinen's request). Release build and
  suite 372/372 on build-3.

## 0.6.0 step C, in part, 2026-12-06 (feature/pq-crypto, not pushed)

- 81fa746 to 6e5f179, the IoC check (step C.6):
  - 81fa746: MANANNAN_* settings are read through Dannan's
    config::Environment port.
  - d743531: migrate() returns the two files' text. The root's
    replace_file writes them at 0644 and 0600.
  - 0c880c4: network_exchange moved into its own adapter file,
    daemon/forwarder_network.cpp.
  - 6ef9d61: aws::Secret is held in Dannan's identity::Secret.
  - 686432c: upstream record keys go through the SHA-256 Hash port.
  - 6e5f179: manannan/test/ioc_check_test.cpp, after Lugh's, with four
    tests.
  - Allowed: the composition root, node.cpp, and the listed adapters:
    clock.*, forwarder_network.cpp, sealing.*, frost.cpp,
    frost_ed25519.*, exchange.h, logger_dannan.h, logger_stdio.*,
    util.cpp, and admin_certificate.cpp (only until step C.5).
  - Release build and suite: 374/374 on build-1, with no
    warnings.
  - Only the final tree was built; the intermediate commits were not
    built one by one.
- 2d401df, sealing to peers (step C.3b, Decision 44): update keys'
  secrets and threshold shares sealed by HybridSealer (EvpKem
  x25519_ml_kem_768, EvpHkdf SHA-384, EvpAead AES-256-GCM; key pair from
  the custody label manannan/sealing/1; the context, the ciphertext and
  the recipient's key in the AAD) behind the Sealer port; 0.5's box kept
  as SodiumBoxSealer, opened only under relaxation sealing.x25519 (refuse
  setting relaxations.sealing.x25519.refuse); kem/<node> registers; held
  shares resealed at a node's first step, update keys at its zone load;
  the admin API seals through Backend::seal and answers 503
  no_sealing_key when it can seal to no node. Release build and suite
  370/370 on build-1 (Dannan 8007e84 and Dagda 0.7.0 from bundles
  in /root/mapi/pqdeps).
- 42423bb, SigV4 signed through Dannan's Hash and Mac ports (EvpHash and
  EvpHmac SHA-256 in the root, for the Route 53 connection only; Dannan
  pinned at ebd0223): release build and suite 358/358 on build-4.
- c4e84f1, TSIG signed and checked through Dannan's Mac port (the root's
  EvpHmac SHA-256 handed to Updates; a truncated MAC compared over its
  prefix in constant time): release build and suite 359/359 on
  build-4.
- 773f0e3, DNSSEC validated and signed through Dannan's ports (the
  validator's EvpVerifiers and SHA-256/384 through the Recursor, DNSKEYs as
  SPKI; the Ed25519 key as PKCS#8 behind the root's EvpSigner; ds_rdata on
  the root's SHA-256): release build and suite 360/360 on build-4.
  The fuzz targets build at the 0.6.0 matrix.
- 13fbe59, NSEC3 hashed through Dannan's SHA-1 as the relaxation
  dnssec.nsec3 (Decision 40; Dannan pinned at 54be95c): the root's
  EvpHash(sha1) unless relaxations.dnssec.nsec3.refuse, with a WARN for each
  zone signed with NSEC3 and each NSEC3 denial checked; refused, NSEC
  alone is signed and accepted. Release build and suite 362/362 on
  build-2 (its trees given Dagda 0.7.0 and Dannan 54be95c by
  bundle).
- 639f065, randomness on Dannan's Entropy port: the recursor's, forwarder's
  and threshold signer's IDs and the DNS server's cookie secret and
  rate-limiter key drawn from the root's one SystemEntropy, handed to each
  constructor; the tests on a counting fake (fixtures/crypto.h), one
  proving the recursor's query IDs come from it. Release build and suite
  363/363 on build-2.
- 57198c1, the admin off libsodium: the CSRF and username compares on
  identity::constant_time_equal, base64 on dannan::encoding::base64, the
  TSIG secret wiped by identity::cleanse; Sessions and StoreBackend take
  the root's Entropy and SHA-256 Hash (session keys unchanged); the write
  batch digest is SHA-256, 64 hex digits, where it was BLAKE2b-128
  (Decision 43); no sodium_init left. Release build and suite 363/363 on
  build-4.
- 7b7b0db, time from Dannan's ports: the recursor and DNS server take a
  contract::TimeSource and WallClock, the forwarder a TimeSource, from the
  root, which dates its own work (updates, admin, bindings, signatures,
  acknowledgements) from its one SystemWallClock; the recursor's and
  forwarder's expiry tests step a fake time (fixtures/clocks.h) instead of
  sleeping. Release build and suite 363/363 on build-2.
- 48b4a6e, the local administrator's password on Dannan's PasswordHash port:
  sign-in verifies through the root's openssl::Argon2id, against a decoy
  PHC string at local_administrator_cost (64 MiB, t=3, p=4) when no record
  is held; admin-password hashes through the same adapter (its record
  checked by hand on build-2: m=65536,t=3,p=4). Release build and
  suite 363/363 on build-2.
- 5eaddeb, Dannan repinned to 8007e84; dnssec.nsec3 is its
  crypto::Relaxation, built in the root from the refuse setting. The
  validator asks nsec3_admit before each NSEC3 proof, and a proof whose
  WARN cannot be written is bogus (tested). Release build and suite
  363/363 on build-4.
- 50758f2, the relaxation dnssec.validate: the recursor's six classical
  verifiers (RSA/SHA-256 and SHA-512, ECDSA P-256 and P-384, Ed25519,
  Ed448) each in Dannan's RelaxedVerifier in the root, one WARN per
  signature verified; relaxations.dnssec.validate.refuse refuses them
  (docs/configuration.md). Release build and suite 363/363 on build-4.
- 65a8884, the relaxation dnssec.sign: the zone-signing key is taken up
  only when it admits it (WARN), and each zone newly signed logs another
  (the snapshot's signed_zones, tested in daemon_zones_test). Refused,
  no zone-signing key, no part in the threshold ceremony, zones served
  unsigned (docs/configuration.md: set it alike on every node). The
  refused branch in the root has no whole-daemon test yet; coverage is
  checked at the 0.6.0 matrix. Release build and suite 363/363 on
  build-4.
- 31c81e9, FROST's randomness from the Entropy port: deal's
  coefficients and proof nonce and commit's nonces come from the
  Entropy passed in (frost_test counts a dealing's three draws), and
  sodium_init is no longer cached in a function-local static. Release
  build and suite 363/363 on build-3, which now holds Dannan
  8007e84 and Dagda 0.7.0 (bundled from here).
- b93e3da, FROST behind Manannan's own ThresholdScheme port (Decision
  37; TODO/2026-12-06-threshold-port.md steps 2 and 3): threshold.cpp
  holds the scheme's values as octets and Secrets, the DNSKEY algorithm
  from the scheme; FrostEd25519 (frost/frost_ed25519.h) is the adapter,
  built in node.cpp's root on SystemEntropy; the registers dkg/, commit/
  and part/ are now deal/, round1/ and round2/ (ksk and held/ unchanged,
  so the key carries over; docs/running.md says to upgrade every node
  together). frost_ed25519_test: a key made, signed with two of three,
  re-shared to four with the group key kept, and every malformed input
  refused. Release build and suite 365/365 on build-3.

## 0.6.0 steps A and B, 2026-12-06 (feature/pq-crypto, not pushed)

- 050dce1, the repin to Dagda 0.7.0 and Dannan 9b0e0bf (Boost 1.92 from
  /opt/dannan/boost-1.92.0, chosen by Dannan's package itself; a fresh
  configure names no /usr/include/boost): release build and suite 372/372
  on build-1.
- 6cdad82, the plugins built in as C++20 classes (check_ip::AmazonCheckIp,
  trace::CloudflareTrace, aws::AwsRoute53) on Dannan's http::Requester:
  no libcurl, C ABI, PluginLoader, plugin_dir or manannan-dev; tests on a
  fake Requester and loopback TLS (RSA refused anywhere in the trace
  chain, accepted only with allow_rsa); every doc and the package step.
  358/358 on build-2.
- Checked for 0.5.0 (asked by Lir): its dbgsym and buildinfo name only
  Debian's Boost 1.83, as Dannan 0.13 did: no rebuild.

## The name work for 0.5.0, 2026-12-03 (develop f529989 to the 0.5.0 tag)

- f529989, feature/api squashed onto develop; 8618fab, TSIG update keys
  made, listed and removed through the admin API (feature/update-keys,
  341 of 341 on build-2).
- The nsupdate (bind9-dnsutils 9.20) and certbot 4.0 dns-rfc2136 interop
  check against a loopback node passed: add, deletes, REFUSED outside the
  subtree, BADSIG for a wrong secret, certbot's zone discovery.
- git.tomcully.com served live from a develop build on site A beside
  0.4.2 (ACTIVE.md item 0), delegated by NS in Route 53, three TSIG keys
  for Ilmarinen's certbot.
- 6af781f, version 0.5.0 on Dagda 0.6.0 and Dannan 0.13: release
  341/341, ASan+UBSan 341/341, check, the package consumer and clang
  passed there; coverage did not (96.5% of lines).
- 8757c5a, tests for the uncovered lines and LCOV_EXCL_LINE on those no
  test can reach (a terminal, recursion from the real roots, bad_alloc):
  coverage 99.6% (8199 of 8232 lines), 372/372, on build-2.
- 150995e, an update the full queue refuses is answered from a copy of
  the reply, not a moved-from one (clang-tidy bugprone-use-after-move).
  Tidy passed on build-2; TSan (clang 19) 372/372 on
  build-1; fuzz passed on build-3 (its targets unchanged
  since 6af781f).
- Dagda 0.6.0 withdrawn by the maintainer; repinned to Dagda 0.6.1:
  release build and suite 372/372 on build-2.
- Tag 0.5.0 on main (947bab0). Debs built on build-4 from a fresh
  clone of the tag (372/372, lintian clean) and staged in
  incoming/manannan/0.5.0/.

## Step 6 of 0.5.0, the admin API so far, 2026-12-02 (feature/api 40f0ea3 to 54868b6)

- 40f0ea3, groundwork without a server: manannan/admin (reader, roles,
  model, routes: nine zone routes), Zones::origins, zone and apply_batch
  with batch_repairs, admin_body_fuzz. 322 of 322 on build-1.
- 7b69ca2, StoreBackend over the store: batch records beside the changes,
  acknowledgements by serving nodes, PENDING, INSYNC, SUPERSEDED. 325 of
  325 on build-2. 191ce33 moved the Dannan pin to 0.13.0.
- d0b3399, admin/mount on Dannan's HTTP server. 328 of 328 on build-2.
- 53f43f9, the dnssec, nodes, status and audit routes (AdminLog, register
  space manannan/admin, NodeSources); fb3be34, openapi.json with its
  route-table test. 332 of 332 on build-2.
- 181cd6d, the node serves the API over HTTPS (Decision 32). 334 of 334 on
  build-1.
- 754980f, sessions in the store and the local administrator (Decisions 33
  and 34). 338 of 338 on build-2.
- 54868b6: a walkthrough with curl on a loopback node found that a node
  with both dns.listen and admin.listen stopped at start (the zones space
  opened twice); the API now shares the DNS server's Zones, and the daemon
  test runs both. 338 of 338 on build-2. The walkthrough then passed end to
  end: sign-in, CSRF refusal, zone create, a change batch PENDING then
  INSYNC, record sets, DNSSEC keys and DS, nodes, status, the change log,
  sign-out.

## The siblings' earlier answers, 2026-11-23 to 2026-11-30 (superseded in ACTIVE.md)

- Coordinator (2026-11-24): Dagda 0.5.0 was the group's top priority;
  Dannan 0.13.0 built the register layer first, then the HTTP core.
- Dannan 0.12.3 (2026-11-30) dropped RSA and was the pin for step 1:
  identity::free_of_rsa, refuse_rsa, verify_without_rsa; 0.13.0 added
  ClientTls::allow_rsa for one outside system that forces RSA.
- Dannan 0.12.0 (2026-11-24): reachability (path_class, Nodes::watch),
  Context::agreement, adverts and health, the password credential.
- Dagda before 0.5.0: register maps (D6), leases with the epoch fence
  (D5), heads().open with a supplied merge, heads().watch and
  registers().changed, node-sealed spaces; the registrar credential had no
  home until the lease-bound secret (Decision 19).
- Dannan (2026-12-01): the 0.13.0 asks (named_slots, true_time,
  external_ip per family, watch_revocations) and the native config reader,
  all taken at the tag.

## Step 1 of 0.5.0, branch 1: plugin ABI 3, 2026-12-01 (develop 11dded0)

- ABI 3: AAAA (a source's IPv6 address; a registry's families, get and
  set per family; the service reconciles A and AAAA apart), the registrar
  and authentication plugin kinds, a settings schema per plugin. Existing
  plugins build unchanged. aws_route53 writes both families;
  cloudflare_trace reads IPv6 when asked.
- Gates, run on branch 2 above it on claimed Pis: clang, ASan+UBSan and
  TSan (clang 19) 210 of 210, tidy clean, coverage 99.2%, fuzz clean.
- Branch 2 (feature/on-dannan) passed the same gates and waits for
  branches 3 to 5 (TODO/2026-11-30-on-the-stack.md).

## 0.4.2 and the DNSSEC core, 2026-11-30 (main 291c28d, tag 0.4.2)

- Pushed and published on the owner's word; all three nodes upgraded in
  turn (/etc/manannan backed up to /root/manannan-pre042-<stamp>), each
  starting on https://1.1.1.1/cdn-cgi/trace and reading its records back
  as current at debug, then back to info; no credential in any journal.

- 0.4.2: cloudflare_trace's default endpoint is https://1.1.1.1/cdn-cgi/trace,
  named by the address its certificate covers, so a resolver that answers
  for one.one.one.one itself cannot stop the source; the source logs its
  endpoint at start. Gates on a claimed Pi: clang, ASan+UBSan and TSan
  (clang 19) 100 of 100, tidy and check clean, package consumer OK,
  coverage 99.4% (the plugin 100%), fuzz clean. Packages from a fresh
  clone of the tag: 100 of 100, lintian clean, staged in
  incoming/manannan/0.4.2.
- The DNSSEC core squashed onto develop (378a957): canonical form, Ed25519
  RRSIGs, NSEC and NSEC3 signing, RSA refused in zones and in DS making.
  Gates: clang, ASan+UBSan and TSan 200 of 200, tidy and check clean,
  coverage 99.4% (the misses gcov's closing-brace artefacts), seven fuzz
  targets clean.
- The CloudFront certificates the audit found were moved to ECDSA by the
  owner and checked from outside.

## 0.4.1 on all three nodes, 2026-11-30

- The owner uploaded 0.4.1 (with tomcully-apt/release.sh, written for him
  this day: publish, ask, upload pool first, check the live index and
  signature). Each node in turn: /etc/manannan backed up to
  /root/manannan-pre041-<stamp>, apt upgrade (configuration kept), the
  source switched to cloudflare_trace, one cycle at debug, back to info.
  Every record read back as current from the new source; no credential in
  any journal.
- The third production node (on Manannan since 2026-11-24) was not in this
  project's notes; it is now. Its site's resolver hijacks one.one.one.one,
  so the source refused there until its endpoint was set to
  https://1.1.1.1/cdn-cgi/trace, which works.

## 0.4.1, a security release, 2026-11-30 (main c84700d, tag 0.4.1)

- The owner's RSA audit (a possible break of RSA-2048): Manannan's code,
  the apt signing key and both nodes' SSH were clean; the address source's
  endpoint served only RSA. Rulings are Decisions 20 to 23.
- cloudflare_trace: the address from a trace endpoint over HTTPS with no
  RSA anywhere (ECDSA and EdDSA signatures only at the handshake, and the
  verified chain checked before any of the answer is read). Packaged
  default; amazon_check_ip kept, documented as RSA-bound.
- Gates on claimed Pis: release, clang, ASan+UBSan and TSan (clang 19)
  100 of 100; tidy and check clean; package consumer OK; coverage 99.4% of
  lines, the new plugin 100%; fuzz 120 s per target, all clean. A live
  read of the real endpoint on a build Pi gave the nodes' address.
- Packages from a fresh clone of the tag on trixie arm64: the package
  build's tests 100 of 100, lintian clean, staged in
  incoming/manannan/0.4.1.

## Zone files, 2026-11-24

- manannan/dns/zone_file: parse_zone_file (RFC 1035 5, $ORIGIN, $TTL,
  $INCLUDE refused, ten types in presentation form and any in RFC 3597's
  generic form, bounded, every fault naming its line) and to_zone_text,
  whose output reads back to the same records.
- Gates on a claimed Pi: release, clang and ASan+UBSan 171 of 171; check
  clean; coverage 99.6% of lines overall, zone_file.cpp 99.7% (one closing
  brace, gcov's unwind path); fuzz 120 s per target, dns_zone_file a
  million inputs round-tripped with no fault, and the other four clean.

## The query engine, 2026-11-24 (develop 1011c28)

- manannan/dns: Zone and Catalog (an immutable snapshot, checked as it is
  built) and respond() (query octets in, response octets out): answers,
  CNAME chains, referrals with glue, wildcards, NXDOMAIN and NODATA,
  minimal ANY, EDNS with BADVERS, truncation by whole RRsets. Not yet:
  DNS cookies, rate limiting, listeners, DNSSEC.
- Gates on a claimed Pi (one core): release, clang and ASan+UBSan 159 of
  159; check clean; coverage 99.6% of lines overall, every manannan/dns
  file 100% but engine.cpp at 99.3% (one closing brace, gcov's unwind
  path); fuzz 120 s per target, dns_engine 1.86 million queries and
  dns_message 2.23 million round trips with no fault. CI on develop was
  green for the wire format.

## The DNS wire format, 2026-11-24 (develop f738fc3)

- manannan/dns: Name, the message parser and the writer, as
  manannan_dns, ahead of section 13's order on the owner's go. Bounded
  in size, record count, name length and label type; compression
  pointers only strictly backwards; RDATA names decompressed for the RFC
  3597 types; OPT lifted into Edns. The writer compresses owner and
  question names and refuses what does not fit, unchanged.
- Gates on a claimed Pi: release 128 of 128 tests, clang 128 of 128,
  ASan+UBSan 128 of 128, check clean; coverage 99.6% of lines overall,
  100% of manannan/dns; fuzz 120 s per target, dns_message 2.76 million
  round trips with no fault. TSan not run: nothing here is threaded.

## 0.4.0 on both nodes, and the sibling requests sent, 2026-11-23

- On the owner's go, both production nodes upgraded from 0.3.0 to 0.4.0
  through apt, one at a time, each with /etc/manannan backed up first under
  /root/manannan-pre040-<stamp>. On each: the manannan user created,
  config.yaml and secrets.yaml (0600, owned by manannan) written by the
  migration, the old files gone, the service running as manannan from
  /usr/bin. One cycle at debug level on each: every record read back as
  current, no error, and no credential in the journal. No rollback needed.
- On the owner's go, the spec's section 14 requests sent through the
  coordinating session. Replies from the network, storage and directory
  projects are summarised in TODO/ACTIVE.md, "What the siblings answered".
- develop was already in step with origin; nothing to push.

## Second history rewrite, 2026-11-23

- A record entry written this day (first committed as 861a244) named a
  production node, a record and the node's public address. On the owner's
  word the entry was rewritten forward and then removed from history with
  git filter-repo (six literal replacements), and main, develop and the
  0.4.0 tag were force-pushed with leases on their old tips.
- Old to new: 861a244 to 36d778a, 3d7c225 to 05798b8 (main, and the 0.4.0
  tag's commit), 55b82a9 to 3a08abd, af4a3de to c61681c, f24b34b to
  d30206d, 9ea2693 to 4e96da4 (the spec), 85cb935 to 417aeaf. Every commit
  before 861a244 is unchanged, and so are the tags before 0.4.0. The map and
  a bundle of every ref before the rewrite are in build/history-rewrite-2/
  (untracked).
- The 0.4.0 tag's tree differs from the one the staged packages were built
  from only in TODO/COMPLETED.md, which is not packaged, so the packages in
  incoming/manannan/0.4.0 stand.
- GitHub still serves the old commits by hash until it collects them.

## Handoff, 2026-11-23: 0.4.0 pushed, the 0.5.0 design settled

- On the owner's "push": main, develop and the 0.4.0 tag pushed,
  both fast-forwards. CI (all jobs) and CodeQL green on main.
- The 0.5.0 design written and settled with the owner question by question:
  TODO/2026-11-23-clustered-dns-spec.md (committed 4e96da4). Manannan
  becomes a clustered authoritative DNS server on Dannan and Dagda, keeping
  every 0.4 function. 32 answers recorded in its section 15; nothing open.
- The design went through a critique before the owner's later rounds. What
  it changed: each node publishes only its own address (no shared publisher
  to split-brain); a restarted node serves its saved zones at once; merges
  end in a deterministic repair rule; DNSSEC keys are per node with a FROST
  threshold key-signing key no node holds, so a stolen node exposes no zone
  key; credentials are per node with least privilege.
- Corrections taken on the way: Dannan depends on Manannan in nothing, and
  reachability is Dannan's (no test of Manannan's own); the DNS needs five
  sibling projects sent in on a coordinator's wrong steer were withdrawn the
  same day, so the spec names no consumer.
- A Chrome attempt to file a GitHub Support request was stopped by the
  owner; the request was then dropped for good (Decision 16) and the owner's
  global rule now forbids browser use unasked (Decision 18).
- PLUGINS.md now describes the 0.4.0 back-off. No code changed.

## 0.4.0 built and staged, 2026-11-23 (main 05798b8, tag 0.4.0)

- On the owner's word: main and the tags 0.2.0, 0.3.0, v0.2.0 and v0.3.0
  force-pushed onto the rewritten history (main with a lease on the old
  tip), develop pushed, the stale dependabot branch deleted; the repository's
  description and topics set. Hosted CI on develop: all 15 jobs green.
- develop merged to main and tagged 0.4.0, locally. Packages built from a
  fresh clone of the tag on a claimed trixie arm64 Pi: 89 tests run, 89
  passed in the build; lintian clean. Staged in the apt tree's
  incoming/manannan/0.4.0/ (sha256 of manannan_0.4.0_arm64.deb begins
  97dd59ad002b).
- The GitHub Support request for the pull-request refs was not filed: a
  browser attempt was stopped and browser use is now the owner's to ask
  for. It is listed under "Waiting on the owner".

## Handoff, 2026-11-23: 0.4.0 gated locally, waiting on the push

- Version 0.4.0 on develop (99e4957). Release gates, each once, on claimed
  Pis: tools/ci.sh check, release (89 run, 89 passed), clang 19 (89/89),
  tidy, asan with UBSan (89/89), package (consumer OK at 0.4.0, plugin ABI
  2), coverage 99.4% of lines (988 of 994) and 97.7% of functions (127 of
  130), fuzz (both targets 60 s, clean); TSan on the clang 19 Pi (89/89)
  after a fix to one test (4ad76ce): under TSan a signal's handler runs at
  the next intercepted call, not inside pselect, so the test read its flag
  too soon (failing under TSan, passing with the check moved; the other
  gates ran before this test-only change).
- Not done: hosted CI, merge to main, tag, package build and staging. They
  wait on the push (ACTIVE.md).
- On the owner's go, one production node's 0.3.0 configuration gained a
  record in a second zone (asked by the SIP server project's session; the
  node, record and backup are in CLAUDE.local.md). After a restart, the
  journal showed the record set to the node's address, and it resolved at
  the zone's name server and publicly. That is also the first
  real record write under the hardened unit, which the plan was waiting to
  observe.

## Alignment steps 7 to 12, 2026-11-23 (develop a416ce6 to 265d11e)

- Injected clock (a416ce6): `Clock` with now() and a signal-aware
  wait_until(); `SystemClock` waits in pselect; the service tests step a fake
  clock and sleep for none of it. A failed wait restores the signal state
  (tested). The cadence test was seen red with the deadline taken before the
  cycle.
- Secret type (0c8a445): AWS secret key and session token in an mmap'd,
  mlock'd, MADV_DONTDUMP page cleansed on release; not printable or
  convertible; SigV4 derives keys in cleansed buffers; a test finds neither
  secret in any log line of a full read and update.
- Configuration (8a994bd): config.yaml plus secrets.yaml (owner-only, merged
  over it), MANANNAN_<KEY> and --<key> overrides, log.level and log.format
  (json lines), --config/--secrets, `manannan migrate`; /usr/bin, a
  manannan system user (sysusers), preinst/postinst migration, rm_conffile.
  Proven on a build machine: the published 0.3.0 package with a 0.3 config
  and environment, upgraded to the new build, migrated (config.yaml,
  secrets.yaml 0600 manannan:manannan, user created), and the hardened unit
  started and loaded its keys; systemd-analyze security 1.1 OK; lintian
  clean; then purged. A yaml-cpp merge by Node assignment lost the manannan
  root under test; the merge is made in place instead.
- Fuzz targets (39cf3df): route53_response and checkip_body under
  manannan/fuzz; the response reader is find-based instead of std::regex;
  an escape such as \999 no longer throws (fixed, tested); responses capped
  at 1 MiB, check IP bodies at 64 bytes (tested). Both targets 60 s clean
  under ASan and UBSan (the response reader: 2,190,414 runs).
- Back-off (65abd37): doubling from one cadence to 64, parked at 8 failures
  in a row (said once), still retried every 64 cadences, at once on a new
  source value, and on SIGHUP (`systemctl reload`). The SIGHUP test was seen
  red without the reset.
- Project files (265d11e): CONTRIBUTING.md, CODE_OF_CONDUCT.md, CHANGELOG.md,
  docs/licensing.md.
- Gates per step on a claimed Pi, tests run and passed: 63, 68 (g++ and
  clang, tidy, ASan), 79 (and the package build's tests), 84, 89.

## Alignment steps 2 to 6, 2026-11-23 (develop 922269a to dd825c0)

- develop created from main. Each step a feature branch squashed onto it.
- Layout (922269a): the plugin interface under manannan/include (all that
  manannan-dev now installs: plugin.h, loggers/logger.h, version.h), the
  daemon in manannan/daemon (namespace manannan::daemon), the loggers in
  manannan/loggers, the tests in manannan/test named by subsystem;
  executables at the top of the build tree.
- Private members `_name` (b44540a), test fixtures included.
- Header block on every source, CMake file, script and YAML file; CMake
  3.24 (Ubuntu 22.04 leaves the source-build list); -Wthread-safety under
  clang (49130f0).
- tools/ci.sh with the group's steps and a fuzz step; the template
  workflow with concurrency and paths-ignore, x86-64 and arm64 jobs, deb on
  both; CodeQL on main and weekly; codecov.yml ignores; release badge; bare
  tags in tools/build-deb.sh; a package consumer (manannan/test/package)
  that builds a plugin against the installed headers (dd825c0).
- Gates on a claimed Pi: release (g++) and clang-19 builds with -Werror, 59
  tests run, 59 passed, each step; tools/ci.sh check (seen red on a missing
  header first), release, clang, tidy, asan (59 passed), package (consumer
  OK), coverage 99.2% of lines (636 of 641), 97.7% of functions (85 of 87).
  The fuzz step waits on step 10; tsan runs at the release gate.

## Alignment step 1: identifying data out of the tree and history, 2026-11-23

- The Route 53 tests used real record names; they now use example names.
  History was rewritten with git filter-repo (replace-text, four literal
  rules) so no commit carries them. The fix commit itself became empty in the
  rewrite and was dropped: the example names now appear from 0.2.0 on.
- Old to new hashes for every commit after 5017703: bdd0ef7 to 4e5730c
  (0.2.0), a22f943 to 9bb4a00, 5ace290 to 6de3749, ec54047 to 874bba2,
  7e19c9b to 9c7ae6d, 4ba2bc0 to 8d041e7 (the published 0.3.0 packages),
  f0e0af2 to 258e6b8 (0.3.0), 25893bc to c86a41c, 8c73c4d to d19ffa3,
  31b1817 to 86ce71c, 8e78138 to 14492e1, dfc5518 to 65ad724, 2cf037f to
  fe11517. The full map and a bundle of every ref before the rewrite are in
  build/history-rewrite/ (untracked).
- Tags v0.2.0 and v0.3.0 follow the rewritten commits; bare 0.2.0 and 0.3.0
  added beside them. The stale dependabot branch deleted locally.
- Not yet pushed: main and all tags need a force-push on the owner's word.
  GitHub keeps refs/pull/1-4/head and their objects; only GitHub support can
  purge them.
- Gates: release build with -Werror on a claimed Pi, 59 tests run, 59 passed.

## Handoff, 2026-11-23: plan brought to the group template

- TODO/ACTIVE.md and this file rewritten to the group templates: dated
  numbered decisions, questions to the owner with recommendations, ordered
  work with the test that proves each step and what it waits on, and the
  build-cluster rules relayed by the coordinating session. No code changed.
- Asked the coordinating session for anything Manannan's plan should carry:
  nothing specific, only the standing cluster rules now in the plan.

## Docs, format and CI, 2026-11-12 (d19ffa3 to 14492e1, plan 65ad724)

- clang-format (stack dialect, Google 160) applied to the tree (c86a41c) and
  checked in CI (d19ffa3). Fixed a race in the test HTTP server that CI's
  coverage build hit (86ce71c).
- README cut down to install and set-up; configuration, running, building and
  packaging split into docs/ (258e6b8, 14492e1). Plan, record and release
  steps added (65ad724).
- Gates: CI green on main (format, linux with -Werror, ASan+UBSan and
  coverage, clang, arm64 package with lintian, macOS); 59 tests passing.

## 0.3.0: tests, CI, packaging, hardening, 2026-11-12 to 2026-11-13 (tags 0.3.0 and v0.3.0, packages from 8d041e7, 4ba2bc0 before the history rewrite)

- Fixed a use after dlclose in duplicate plugin detection (9bb4a00).
- Hardened the systemd unit: no capabilities, private users, devices and IPC,
  hidden /proc, syscall filter @system-service minus @privileged and
  @resources, W^X. systemd-analyze security 7.0 MEDIUM to 1.1 OK (6de3749).
- GoogleTest suite over a manannan_core library: config, duration, loggers,
  the plugin loader against purpose-built bad plugins, the service loop with
  real signals, the application entry point and the daemon binary, checkip
  and Route 53 against a loopback HTTP server, SigV4 against vectors computed
  independently. `--version`, a generated version header,
  `Manannan/<version>` user agent, a manannan(8) page, http:// or https:// on
  the Route 53 endpoint (874bba2).
- GitHub CI, Codecov, CodeQL, Dependabot (9c7ae6d); all four initial
  Dependabot bumps merged.
- Debian packaging (manannan, manannan-dev, manannan-dbgsym) built by
  scripts/build-deb.sh with the version from git describe; postinst creates a
  root-only environment file; purge removes /etc/manannan (8d041e7).
- Published 0.3.0 in the apt repository, built from the tag on a trixie arm64
  Pi. Both production nodes moved from /usr/local source installs to the
  package, with a full cycle checked at debug on each.
- Repository renamed on GitHub from "mannanan" to "manannan"; URLs updated.
- Gates: 59 tests run, 59 passed, in the package build and in CI; ASan+UBSan
  clean in CI; line coverage above 99%; lintian clean.

## 0.2.0: multiple records, 2026-11-01 (4e5730c, tags 0.2.0 and v0.2.0)

- Registries manage any number of records (plugin ABI 2); each record is
  reconciled independently. aws_route53 takes a records list with per-record
  zone, TTL and credentials; credentials cascade to the AWS_* environment.
- Fixes: tests compiled out under Release (assert), missing-root detection,
  credentials fallback, exceptions rethrown after unload, dynamic_cast across
  RTLD_LOCAL, case-insensitive and octal-escaped record names, xml_unescape
  order, duration overflow, empty LOG_LEVEL, duplicate plugin directories,
  curl global cleanup.
- Install paths generated from the CMake install directories; an existing
  configuration is never overwritten; yaml-cpp 0.6 to 0.8.
- Keys moved from the configuration to the environment file. Installed on two
  nodes.
- Gates: not recorded (before the test suite).

## 0.1.0: initial version, 2026-09-11 (b57e755)

- The daemon, the plugin loader, amazon_check_ip and aws_route53 with SigV4,
  a systemd unit, macOS build support (5443283), logging with LOG_LEVEL
  (5017703), docs/NAME.md.
- Gates: not recorded.

## The three nodes on 0.5.0, 2026-12-07

On the owner's go, one node at a time: site C, then site B,
then site A, each by `apt-get install --only-upgrade manannan` (with
libdannan0.13 0.13.1 and libdagda0.6.1 0.6.1), after a backup of
/etc/manannan. Each postinst made the node's custody; each node opened its
store, put its records there bound to itself (1, 2 and 3), and a debug cycle
found every record current. manannan-dev on site A was untouched and
still answers git.tomcully.com. Found: every start warns "unknown key source"
and "unknown key registry", blocks it then reads (an open item).


## 0.5.5 and dunfaire's join (2026-12-12/13), the plan text as it stood

## Resume here

IN PROGRESS: 0.5.5, bounded reads of the key records (Decision 70). Branch
feature/bounded-reads-0.5, worktree ~/devroot/manannan-0.5.4, from the 0.5.4
tag e04e9c7. Nodes run 0.5.4 (signed and on apt; both nodes installed on
Tom's go). The coordinator checks every step; no tag, package or apt staging
until it writes "solid", then Tom's go.

The faults (keep the labels straight in commits): C1 c.front() on a dealing
of no commitments (threshold.cpp:658, also via a ceremony of t 0); C2
*frost_id on a request set naming a non-holder (:743 coordinator, :909
member); C3 *frost_id on a re-sharing dealer list naming a non-holder
(:799); the count fault, a dealing whose commitments count is not the
ceremony's t (ADealerOfAHigherDegreeCannotRaiseTheThreshold); a u32
overflow at :703; and every decoder throws on a bad value (box_of's from_hex
included), ending the step.

Step 1 rulings (accepted with changes): bounds 1 MiB per value, 1024 names
or entries per list, 255 octets per name; valid edges accepted (t=1,
t=|members|, 1024 names, a 255-octet name, exactly 1 MiB, u64 max,
expiration = inception + 1). Integers refuse "+", whitespace, leading zeros.
A ksk that cannot be read is kept: nothing signed, no ceremony; absent and
unreadable are distinct states (KeyRecord), shown in the admin API
(key_state) and the log. Never destroy key material: an unreadable
held/<node> moves to quarantine/held/<node>/<n> in the same commit; a
malformed previous alone is set aside; a share is retaken only from the open
ceremony's dealings. Unreadable commit: made again, its old part removed in
the same write; part: signed again; box: written again by its owner; sign:
asked again; rrsig: treated as absent; ceremony: removed by the coordinator.
Before any install, a read-only run of the readers over each node's live
manannan/keys (kind, key, accepted or refused and why). Notes: no write
format change, so a mixed 0.5.4/0.5.5 pair works; a persistently bad dealer
abandons every ceremony (a known limit; the next ceremony still opens).

Done:
- Step 2: tests b530395 and 4f744c6 (test-only fixes), red run on 0.5.4 at
  4f744c6 (48 run: 2 SIGSEGV for C1, 26 throws, 13 no line, 6 scenario
  counts; PassesOverWhatItCannotUse green, its plants corrected). ACCEPTED.
- Ruling (a): the box step test,
  Records.AnUnreadableSealingKeyIsWrittenAgainByItsOwner, red on 0.5.4 (both
  steps threw "not hex"), committed 014466e, pushed.

Next, in order:
1. Step 3, the mend, one commit per reader/kind, pushed: key_records.h/.cpp
   (read_u64, Read<T>, the readers, Ceremony and Request out of threshold.cpp's
   anonymous namespace, KeyRecord), step() on them with the test's exact line
   texts, step republishes its own unreadable box, the admin key_state and
   dnssec_state(KeyRecord), node.cpp's sources.key, the CMake entries
   (key_records.cpp in the library, daemon_key_records_test.cpp in the tests).
   Built on corvus-saturn (the Pi with Dannan 0.14.2 and Dagda 0.8.2; build dir
   /root/build/mn055).
   State: step 3 accepted; the coordinator's follow-ups done (4538939 gone/
   retired readers, deep nesting refused with a reason, u64 check kept;
   b734b5f zones test wall at a second's start, reasoned not forced;
   a3-gate commit: the upgrade gate now runs a member gone for good before it
   deals, then back, and sees 13 kinds incl. abandoned, gone, retired, fence
   and a share with its previous). Step 4 accepted: coordinator wrote
   "solid" at 073d87e. Tom's go (in this session, AskUserQuestion) for tag +
   package and for the read-only key run (option A: an offline tool on a
   COPY of each node's store, prints kind/name/accepted-or-refused only).
   Done: e260827 version/CHANGELOG/running.md; 70737fe LLMS.yaml; tag 0.5.5
   (annotated, local, at 70737fe; pushing it is Tom's). Package from a fresh
   clone of the tag on saturn: build-deb exit 0, lintian clean, staged in
   tomcully-apt incoming/manannan/0.5.5 (deb sha256 1002de0c...), the
   coordinator verified the five sha256s. Key-check tool: b186873
   (tools/keycheck, MANANNAN_BUILD_KEYCHECK, not installed), run on a copy
   under systemd-run PrivateNetwork=yes with the unit's credential:
   inverbeg and macnessa each 5 records (box x2, held x2, ksk), 0 refused,
   no ceremony; copies shredded, paths gone, services untouched.
   Installed on Tom's go after his upload: inverbeg then macnessa,
   0.5.5 active on both; backups /root/manannan-backup-pre-0.5.5-*.tgz;
   key 2 of 2, key_state readable, zones answer aa, peers reconnected.
   dunfaire (2026-12-12, Tom's go): 0.5.2 -> 0.5.5 (key check 0 records,
   0 refused; backup /root/manannan-backup-pre-0.5.5-20261212T172911Z.tgz;
   libdannan 0.14.2 came with it; dunfaire.macha.network still 80.5.51.143).
   IN PROGRESS: Tom's answer "Join now on 0.5.5": dunfaire joins macnessa
   and inverbeg as one cluster, overriding "no third node until 0.6.0"
   (Decision 72). Steps: read the join procedure in 0.5.5 docs; back up all
   three; dunfaire's config gets the cluster key and peers; restart only
   dunfaire (one node at a time, Mimir rule); watch the key re-share; read
   back all three. Anything that empties dunfaire's store is asked first.
   DONE 17:51:22Z (Tom's forward in, re-tested from both peers): dunfaire
   joined (key copy sha-equal, store -> store.alone, config backup
   config.yaml.bak-pre-join-20261212, cluster block name/domain dunfaire,
   listen 192.168.0.50:7449, advertise 80.5.51.143, bootstrap both). Backups
   /root/manannan-backup-pre-dunfaire-join-20261212T1750{51,54,55}Z.tgz on
   all three. Node ids: macnessa bb3eaf558f8e, inverbeg 252ebaca2127,
   dunfaire 6eeacbf8053a. Both peers logged dunfaire inbound.
   READ-BACK DONE, accepted by the coordinator: no ceremony, by design.
   0.5.5 builds Threshold and publishes a sealing key only on a node with
   dns.listen (node.cpp:457 serve_zones under _dns; :638-643), and holders
   are members with a sealing key (wanted_from, threshold.cpp:992). dunfaire
   has no dns.listen, so it is a member, not a holder: key generation 2,
   2 of 2 (macnessa, inverbeg), unchanged; key_state readable. All three
   connected (both peers logged dunfaire inbound; /nodes lists 3 active).
   Records: macnessa API and inverbeg DNS equal for all four zones (SOA,
   NS, A, TXT); registry records bound as before (macnessa 3, inverbeg 2,
   dunfaire 1), public answers right. No macnessa write in the minute before
   the 17:51:24Z author-chain WARN (audit, journal); the coordinator records
   the WARN for Dagda. dunfaire's record sets cannot be read (no API, no DNS;
   keycheck reads only manannan/keys).
   DECIDED (Decision 73): dunfaire stays a member without DNS; in 0.6 the
   holders are the serving nodes topped up to three (dunfaire now), and
   non-serving nodes get no zone-signing or update keys; red tests first.
   Tom declined the keycheck run on the nodes; dropped.
   2026-12-13 (Tom): step (j) WITHDRAWN (key stays 2 of 2 until 0.6
   re-shares 2 of 3); 7449 forwards stay open (Dannan's pre-auth gate is
   the only filter); dunfaire added to inverbeg's and macnessa's bootstrap
   and each restarted alone (09:43:52Z, 09:44:44Z; backups
   config.yaml.bak-pre-bootstrap-20261213); both back, all connected. The
   cluster is a full mesh (inverbeg-dunfaire live).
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
   RESUME after that: the 0.6 line (item 4 below). The coordinator (accepted 0.5.5
   live): same staged way, definitions and test list to it FIRST, then red
   run, mend, gate, live read-only check; 0.5.5 backups stay until 0.6 is
   live. Definitions drafted from feature/tir-laws 85eff0a threshold.cpp
   (sent or to send; not yet accepted):
   - 0.6 kinds: ceremony, ksk (no algorithm field; the scheme's), deal/<id>/
     <dealer> {published hex, shares{member: sealed hex}}, held/<node>
     {generation, public, sealed, previous{same}}, kem/<node> (hex, the
     sealer's key), sign/<zone>, round1/<zone>/<holder> {request,
     commitment}, round2/<zone>/<holder> {request, part}, rrsig/<zone>,
     gone/<node> {gone: [names]}, retired/<node> {epoch}, fence/retire.
     No abandoned and no quarantine register on 0.6 yet (0.5.5 has both):
     port them with the readers.
   - Faults on 0.6 (line numbers at 85eff0a): every decode throws and ends
     the step (:508 ksk, :514 ceremony, :661/:666/:670 deal and held,
     :720 rrsig, :725/:917 sign, :747/:770/:775 round1/2, :859/:870-872,
     :908-909, :921, :933, :938; next_ceremony's load of a non-map held);
     C2 *member_id over a request set naming a non-holder (:767 coordinator,
     :938 member); C3 *member_id over dealers not holders (:824, :825);
     .at() on a public share the close lacks (:685); u32 overflow of
     asked + answer_within (:727); ceremony/key t of 0 or above the members;
     the count fault: whether ThresholdScheme::check_dealing
     (threshold_scheme.h:71) and close refuse a published of other than t
     coefficients: read the scheme before writing the test.
   - AGREED with the coordinator (2026-12-13), H and C4 plus its four
     changes: H1 holders = serving nodes with sealing keys, topped up to
     three by non-serving ones in node-id order, by membership not presence;
     H2 a non-serving node runs Threshold (kem key, ceremony, signing), no
     zone-signing key, no zone serving; a node refusing dnssec.sign takes
     no part; H3 update keys sealed only to serving nodes; a node seen to
     stop serving deletes what was sealed to it and the update keys roll at
     once. C4 check_dealing and close take t, refuse other than t
     commitments, t = 0 and t > n; fewer than t parts sign nothing.
     Red tests: FrostEd25519.ADealingOfOtherThanTCommitmentsFailsItsCheck,
     .CloseRefusesADealingOfOtherThanTCommitments,
     .ADealingWithTZeroOrAboveNFailsItsCheck;
     Threshold.ADealerRaisingTheThresholdIsRefused, .FewerThanTPartsSignNothing;
     Holders.ThreeServingNodesHoldAlone,
     .TwoServingNodesAreToppedUpByTheLowestNonServingId,
     .AnAbsentHolderStaysAHolder, .ANonServingHolderStepsDownWhenAThirdNodeServes,
     .ANodeWithoutASealingKeyNeverHolds,
     .AGoneOrRetiredHolderIsReplacedAtTheNextReshare;
     Node.ANonServingNodePublishesItsSealingKeyAndNoZoneSigningKey,
     .ANonServingHolderSignsItsPart, .ANodeRefusingDnssecSignNeverHolds;
     Updates.UpdateKeysAreSealedOnlyToServingNodes,
     .ANodeThatStopsServingDropsItsUpdateKeysAndTheyRoll;
     Laws.AnAbsentHoldersReportCountsForNothing; one per decode fault.
     Red run once on a claimed Pi from Dannan fef4d9a / Dagda 8f429dd (tests
     only, no package); each test's red line to the coordinator.
   - Readers as 0.5.5 (key_records.h): same bounds and rulings, with kem/,
     deal/, round1/, round2/ shapes; the sealer still judges a kem key. Step design, from the tests: read_dealing takes the
   ceremony's t, so a count fault reads "N commitments, not t" before
   "commitments is empty" (C1's line); key-relative checks in step on both
   sides (from is the key's generation, dealers count is the key's t,
   dealers are holders, the dealer field is its FROST id, shares name exactly
   the members; a request's set names holders only); with an unreadable ksk
   the step does nothing but its own box and held, and says so once; own
   held quarantined at the top of the step, then retaken from the open
   ceremony; the coordinator says nothing of its own unreadable part or
   commit (the member does), so each line is said once a pass.
2. 0.5.5 is done: tagged, uploaded by Tom, installed on both nodes.
4. The 0.6 line (feature/tir-laws, 85eff0a) the same way, tests red first,
   plus Laws.AnAbsentHoldersReportCountsForNothing and running.md's
   retirement wording.
5. Owed writes: guard checks, one deliberate edit and one run each.
6. amd64 0.5.4: the hand-started workflow once Tom pushes the tag.

Waiting on Tom: the live TSIG write test (TXT under
_acme-challenge.tomcully.com from macnessa); pushing the 0.5.4 tag and
branches; No DNSSEC on these zones until 0.6.0 is live; macnessa's pre-join backup
and the 0.5.5 backups stay until 0.6 is live.

## 0.6 line: the Tir laws mend (feature/tir-laws, 2026-12-13)

Red tests written (e8876d3) and run red once on venus for the right reason;
fixes da7e3d8, efca56d. Mend, one commit per fault: 0f4c038 H1 wanted_from;
25dfcff FROST t checks; 46a42cd sound_set (set size and C2); b60bf41 the u32
window; ff24d31 decode guards (decoders return optional; unreadable keys and
ceremonies said, step returns, coordinator ends a bad ceremony); f09ef6a
reader fixtures. e6a0093: a node that stops serving has its update-key
sealings dropped (added and embedded) by a serving opener, never its own.
d5cf41d: a member without DNS loads zones and holds its share, nothing else;
RosterView serving/refusing/retired; advert manannan/refuses-signing; update
keys sealed only to serving nodes; a load whose key sets changed asks one
more. a7464ab docs; 47e914c unit after time-sync.target (Dagda via the
coordinator). Gate: venus once, targeted 53/53, full suite 469/469. The
coordinator accepted all of it.

The agreed definitions it was built to (moved from the plan):


   - 0.6 kinds: ceremony, ksk (no algorithm field; the scheme's), deal/<id>/
     <dealer> {published hex, shares{member: sealed hex}}, held/<node>
     {generation, public, sealed, previous{same}}, kem/<node> (hex, the
     sealer's key), sign/<zone>, round1/<zone>/<holder> {request,
     commitment}, round2/<zone>/<holder> {request, part}, rrsig/<zone>,
     gone/<node> {gone: [names]}, retired/<node> {epoch}, fence/retire.
     No abandoned and no quarantine register on 0.6 yet (0.5.5 has both):
     port them with the readers.
   - Faults on 0.6 (line numbers at 85eff0a): every decode throws and ends
     the step (:508 ksk, :514 ceremony, :661/:666/:670 deal and held,
     :720 rrsig, :725/:917 sign, :747/:770/:775 round1/2, :859/:870-872,
     :908-909, :921, :933, :938; next_ceremony's load of a non-map held);
     C2 *member_id over a request set naming a non-holder (:767 coordinator,
     :938 member); C3 *member_id over dealers not holders (:824, :825);
     .at() on a public share the close lacks (:685); u32 overflow of
     asked + answer_within (:727); ceremony/key t of 0 or above the members;
     the count fault: whether ThresholdScheme::check_dealing
     (threshold_scheme.h:71) and close refuse a published of other than t
     coefficients: read the scheme before writing the test.
   - AGREED with the coordinator (2026-12-13), H and C4 plus its four
     changes: H1 holders = serving nodes with sealing keys, topped up to
     three by non-serving ones in node-id order, by membership not presence;
     H2 a non-serving node runs Threshold (kem key, ceremony, signing), no
     zone-signing key, no zone serving; a node refusing dnssec.sign takes
     no part; H3 update keys sealed only to serving nodes; a node seen to
     stop serving deletes what was sealed to it and the update keys roll at
     once. C4 check_dealing and close take t, refuse other than t
     commitments, t = 0 and t > n; fewer than t parts sign nothing.
     Red tests: FrostEd25519.ADealingOfOtherThanTCommitmentsFailsItsCheck,
     .CloseRefusesADealingOfOtherThanTCommitments,
     .ADealingWithTZeroOrAboveNFailsItsCheck;
     Threshold.ADealerRaisingTheThresholdIsRefused, .FewerThanTPartsSignNothing;
     Holders.ThreeServingNodesHoldAlone,
     .TwoServingNodesAreToppedUpByTheLowestNonServingId,
     .AnAbsentHolderStaysAHolder, .ANonServingHolderStepsDownWhenAThirdNodeServes,
     .ANodeWithoutASealingKeyNeverHolds,
     .AGoneOrRetiredHolderIsReplacedAtTheNextReshare;
     Node.ANonServingNodePublishesItsSealingKeyAndNoZoneSigningKey,
     .ANonServingHolderSignsItsPart, .ANodeRefusingDnssecSignNeverHolds;
     Updates.UpdateKeysAreSealedOnlyToServingNodes,
     .ANodeThatStopsServingDropsItsUpdateKeysAndTheyRoll;
     Laws.AnAbsentHoldersReportCountsForNothing; one per decode fault.
     Red run once on a claimed Pi from Dannan fef4d9a / Dagda 8f429dd (tests
     only, no package); each test's red line to the coordinator.
   - Readers as 0.5.5 (key_records.h): same bounds and rulings, with kem/,
     deal/, round1/, round2/ shapes; the sealer still judges a kem key. Step design, from the tests: read_dealing takes the
   ceremony's t, so a count fault reads "N commitments, not t" before
   "commitments is empty" (C1's line); key-relative checks in step on both
   sides (from is the key's generation, dealers count is the key's t,
   dealers are holders, the dealer field is its FROST id, shares name exactly
   the members; a request's set names holders only); with an unreadable ksk
   the step does nothing but its own box and held, and says so once; own
   held quarantined at the top of the step, then retaken from the open
   ceremony; the coordinator says nothing of its own unreadable part or
   commit (the member does), so each line is said once a pass.


The cluster row from Open items: the production nodes became one cluster on
0.5.5 (dunfaire joined 2026-12-12 17:51Z), ahead of 0.6 (Decision 72).

The explicit update-key roll, without its admin routes (feature/tir-laws,
2026-12-13; Decision 74):
- Signatures stubbed and 16 red tests (dab85bc, f31bd71, 5c68435). Venus once:
  473 passed, the 16 Roll.*/CertbotIni.* red and nothing else.
- The mend, one commit per fault: rewrite_certbot_secret; PosixSecretFiles
  (O_NOFOLLOW + fstat: owner, mode, directory); the next encoded with the
  abort's restoring set; the next secret signs (check_tsig again on BADSIG);
  a node that stops serving loses its next sealing (found reading,
  Roll.ANodeThatStopsServingMidRollLosesTheNextToo); roll_status_of (peer
  input, bound 512, exact id); the roll in key_roll.cpp; f8ae6e6 using
  declarations; ceb46a5 secret_files.cpp on the IoC adapter list. Venus once
  at f8ae6e6: targeted 28/28; full 490 passed, IocCheck failed (fixed,
  IocCheck 4/4).
- Node wiring: 059a7d6 update_key_inis and keep_claims; e90a847 node.cpp
  (inis read before the zone thread, checked at start, claims kept and
  step_rolls on every load, PosixSecretFiles(geteuid())); 6835f85 docs
  (configuration.md update_keys); 6839004 an entry without certbot_ini
  refused by the parser rather than yaml-cpp. Venus once: 24/24.

- The update-key roll's admin routes (a0b6929, ebbb7f9), OpenAPI (6c41e35),
  docs and CHANGELOG (e3420b3). Gate at e3420b3 on venus: full suite 495/495.

## feature/tir-laws through E4 (moved from Resume here, 2026-12-14)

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
  KeepsAZones...). Suite at 8a3e2c8: 536 passed, 1 failed (a test bug: it read
  zone_json, which carries "name", with read_zone(..., false); fixed in
  f2df106). Whole suite at f2df106: 537/537. Pushed; sent to the coordinator
  with the proposed Decision 107 amendment (below).
- E3b red: bccc816 (pushed), tests with stubs. The first red run (d7ec83f)
  crashed in AnswerABadTsig (.front() on the stub's empty answer), a test
  defect; amended with a first_of() helper. Seen red: DnsServer.Hands
  Transfers... (698), Daemon.TransfersAZoneItsAccessListAllows, and all four
  Transfers tests (AClients..., FollowTheZonesAccessList..., AnswerABadTsig
  ..., ServeAZoneAtItsApex...).
- E3b code: 934113c, whole suite 542/542 once, pushed, sent to the coordinator: updates.{h,cpp} check_request +
  tsig_failure_answer shared by Updates and Transfers; Transfers::handle
  and acl_rule_matches; Zones::settings(origin) (settings without the
  sets, so a refused client never lists a zone); catalog_for returns the
  shared_ptr, both transfer call sites pass it; node.cpp JobQueue<Job>
  (UpdateQueue, TransferQueue), on_transfer when _store and custody, a
  transfer thread, Transfers beside Updates; docs/running.md, configuration
  .md (update_queue bounds transfers too), CHANGELOG, LLMS.yaml.
  Owed with the next red: forcing tests for a request with QR set, two
  questions, and an unparsable stored network or notify target; and
  LCOV_EXCL_LINE on the two unreachable lines (no settings for a catalog
  zone; transfer_messages empty).
  The owed coverage went in with E4.
- E4: red cfc9344 (5 tests seen to fail), code 4182313, whole suite
  546/546 once on corvus-venus, pushed, sent to the coordinator with
  Decision 109 and the E3b internal-view leak it fixes. Design:
- Zones::version(origin, serial) -> optional<ZoneVersion{registers (zone/,
  rrset/<z>/, serial/, applied/), bool fixed}>: walk prev from the served
  applied entry to `serial` within journal_depth/journal_octets counted
  from the head (a subset of what trim keeps), build(zone, name, nullopt,
  nullptr); none when not served from memory, above applied, not reached,
  missing or Damaged. fixed = no set with nodes or service, no register
  with expires_ns.
- Transfers::handle(..., catalog, view, now): IXFR needs the client's SOA
  in authority (else FORMERR, as Knot/BIND). Client serial >= current by
  RFC 1982 (catalog SOA): the SOA alone. Map 32 -> 64 bits from the served
  serial: client64 = N64 - ((c - client32) mod 2^32). Diff only when
  provide_ixfr, !settings.dnssec, version(client64) and version(N64) both
  fixed, and the old build's SOA serial == client32: old zone =
  build_snapshot(version registers + list("view/")) picked by view name
  (outside catalog), one condensed IxfrStep vs the catalog zone (removed =
  old - new, added = new - old, SOA excluded; RFC 1995 allows condensing).
  Else AXFR over TCP, SOA alone over UDP. UDP: the IXFR if one 512-octet
  message holds it, else the SOA alone.
- DnsServer: ViewCatalogs and Views::View gain `name`; TransferHandler
  gains `std::string view`; a transfer gets the view's OUTSIDE catalog,
  never the internal one (design B: internal sets are never transferred;
  E3b gave an internal client the inside catalog: a leak, fixed here).
  node.cpp: TransferJob.view, ViewCatalogs name from snapshot.views.
- Tests: DnsServer.HandsTransfers... (internal_networks 127.0.0.0/8, view
  "lab" inside != outside: gets outside and "lab"); Zones.BuildsAVersion
  OfAZoneFromItsJournalForIxfr (Journalled: 1 zone, 2 www, 3 mail, 4 www
  removed; versions 2 and 4; 5 and 0 none; depth bound; a bound set ->
  fixed false); Transfers.AnswerIxfrWithTheChangesSinceTheClientsSerial
  Rfc1995 (Served(journalled) with FakeAgreedRegisters: from 3 after mail
  added and www cut to .80: SOA5 SOA3 www.81 SOA5 mail SOA5; from 5 and 6
  SOA alone; UDP the same six; provide_ixfr off, dnssec, a bound set, a
  serial off the chain -> AXFR; no SOA -> FORMERR). Existing IXFR tests
  (Transfers apex test, Daemon.TransfersAZoneItsAccessListAllows at
  daemon_node_test.cpp:1375) gain an authority SOA.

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


## feature/tir-laws E5: EDNS EXPIRE and EDNS on transfers (2026-12-14)

Red f304401 (three tests seen failing on corvus-venus), green 18557df:
whole suite 550/550 in one run on corvus-venus, pushed (origin, forge).
Decision 110. EXPIRE (RFC 7314) asked for is answered with the zone's SOA
EXPIRE on authoritative answers (engine aa answers, transfers, the
SOA-alone IXFR), never on others. Gap fixed: transfer answers now carry
the request's OPT record in every message (RFC 6891 7), BADVERS for a
version other than 0; an IXFR over UDP fills the payload both ends allow.
Tests: DnsEngine.ExpireRfc7314Section3, DnsTransfer.EveryMessageCarries
TheOptRecordBeforeItsTsigRfc6891Section7, Transfers.AnswerEdnsAndTheZones
ExpireRfc7314, DnsMessage.ExpireAnswerRfc7314Section3 (the short-SOA guard,
forced directly: a Zone refuses a short SOA). Docs: running.md, CHANGELOG,
LLMS.yaml. Coordinator told, with the gap and Decision 110.

## feature/tir-laws test 7: reseeds with IXFR checks (2026-12-14)

Red 8be63b3 (OneOfTwoReseedsWins and AReseedElsewhereSeedsPastWhatIsApplied
failed at IXFR-from-2; the checks added to ReseedsPastTheJournal... and
ARestartThatKeeps... guard what was right and passed at red), green b9e7d92:
whole suite 550/550 in one run on corvus-venus, pushed. Decision 111: a
reseed on a chain the node never served names no predecessor and carries
the whole zone, so IXFR across it answers AXFR. Docs: running.md, CHANGELOG.
Coordinator told, with the open gap (the unproven chain served before the
reseed commits) and test 5 moved to B.

## The store port (Decision 125), 2026-12-15

feature/store-port from 3cebb9a, fast-forwarded into feature/tir-laws at
1644d11. 550abdd the port: manannan::daemon::Store (store.h) over every
store call (registers open/get/get_register/list/commit, heads read/watch/
unwatch, leases acquire/read/standing), each wait handed in by its caller;
DagdaStore (dagda_store.h) its one adapter, built in node.cpp's root; the
IoC rule "Dagda store". ba20c5a the test
(Zones.EveryStoreCallOfAChangeWaitsAtMostWhatIsLeftOfItsBound, a
RecordingStore over the real adapter). ae45279 docs. 9f3348c and 1644d11:
two test misses the first builds found. Red (the journal entry's commit
handed _deadline, on the Pi only): 616 passed, 1 failed (the new test,
30000ms against 3000ms), 1 disabled. Green at 1644d11: 617/617, 1
disabled. jupiter, build-d, one run each. Reported to the coordinator.

## F5: records added later reach the store (0.6.0, 2026-12-20)

cc1ac58 on feature/bound-set-repairs. Each start imports what a node's
configured registries list and the store lacks (tombstoned records skipped
and logged, clashes logged, a start that adds nothing is quiet); POST
/api/v1/upstreams/{plugin}/records {node, record} adds a record bound to a
member node, checked by the plugin, secrets refused, a tombstone cleared.
Red once on jupiter: 632 passed, 7 failed (the F5 tests). First green: 637
passed, 2 failed (the restart logged "put 0 records"; mended). Second: 638
passed, 1 failed, Materialise.ASetGoneByTheDecisionIsNotWrittenAndIsCountedDecision122,
a replication race in that test (mended in 195acff: a reader on b waits for
a's removal). Gate: 639 of 639, 0 warnings, one run on corvus-jupiter.

## athenasip.org mail records (2026-12-20 to 2026-12-22)

athenasip.org mail records: Tom's go GIVEN directly
(2026-12-20) for one admin-API batch on macnessa: A for mx., mail.,
admin.mail., mta-sts., <id12>.mx to macnessa; SPF, DMARC p=none, TLS-RPT,
DKIM <id12>-e/-r. WRITTEN 2026-12-21 (coordinator-reviewed, batch
4f06fe31492bf1f01bfd68f49cd8f2e1): A mx, d0fb940a6284.mx, mail; DKIM
d0fb940a6284-e/-r; SPF at the apex and the mx host; DMARC; TLS-RPT; TTL 300;
verified on dns1-3. MX 10 mx WRITTEN 2026-12-21 (batch e7749b36...,
Tom confirmed 25 open to me directly; LAN timeout is hairpin), verified on
dns1-3. admin.mail and mta-sts A not asked for yet; MTA-STS on Anghammarad's word. MX last,
only once macnessa answers on 25 and the web works through HAProxy.
MTA-STS only on Anghammarad's word. The zone is served by dns1-3 (us).
ACME TSIG for athenasip.org: Tom's go GIVEN (2026-12-20), scoped keys,
inis on macnessa /root/athenasip.org-rfc2136-<label>.ini 0600. MADE
2026-12-20: keys macnessa.acme.{mail,admin.mail,mta-sts}.athenasip.org,
each on its _acme-challenge subtree, lifetime 3600, sealed to 3; checked
with nsupdate (add/delete ok, outside REFUSED). The mx key MADE
2026-12-21: id12 d0fb940a6284, key macnessa.acme.d0fb940a6284.mx.athenasip.org,
ini /root/athenasip.org-rfc2136-d0fb940a6284.mx.ini; tested the same way. A roll must rewrite these
inis (not claimed through update_keys). DEFECT (capability principle): a key cannot hold several grants
(subtree + types) as BIND's update-policy can; fix in 0.6.x.
admin.mail.athenasip.org A SERVED 2026-12-21 (batch e1a2c001, INSYNC).
MTA-STS, Tom's go GIVEN directly 2026-12-21, both waiting on Anghammarad's
word: (a) a separate ACME key per node on _acme-challenge.mx.athenasip.org
(macnessa first; fold into one key per node at the multi-grant fix);
MADE 2026-12-21 on macnessa: macnessa.acme.mx.athenasip.org, ini
/root/athenasip.org-rfc2136-mx.ini; tested (two values, delete by value,
outside REFUSED). Hook reviewed (two changes taken); certificate for
d0fb940a6284.mx + mx.athenasip.org issued 2026-12-22 and served on port 25,
verified; renewal by the same hooks. MTA-STS DONE 2026-12-22: mta-sts A
78.149.248.154 (batch a2b1bec6), then _mta-sts TXT "v=STSv1; id=5ed530e4027b6123b611e00c5ebff7fb"
(batch 4f2059eb), both aa on dns1-3; a new policy body needs a new id.
(b) mta-sts A 78.149.248.154 once the route is live, then _mta-sts TXT
"v=STSv1; id=<theirs>" last, after checking the policy over HTTPS.

- S3 (stored signatures, bounded entries, seeds in parts): feature/bound-set-repairs
  9312e12, c1e7f31, 45f1a5c. Gate: one whole-suite run on neptune, 653 of 653.

## R1 parts A to D (2026-12-22, feature/bound-set-repairs)

No automatic retirement (Decision 132); the operator's retire ask,
answered by the holders and counted against the holders recorded with it
(Decisions 134, 136); a ceremony's close keeps an absent node's share
(Decision 133). 87ba34f, 4114fab, df11c10. Gate: the whole suite once on
neptune, 662 of 662, 0 warnings; each new test seen red once (old code or a
guard break).

## S4: stored signatures refreshed in counted journal changes (Decision 137)

Manannan e93f53d on feature/bound-set-repairs. Zones::refresh, run after
each materialise pass: due once half the window is left (stagger added),
a leaving ZSK (published after a node's first, no node's first) first,
at most 512 per entry (halved on EntryTooLarge), decided again at each
decision; a refresh this node cannot sign writes nothing. Status
refresh.entries/signatures; docs/running.md. Six tests, each seen red by
a guard break; identical refreshes at one instant coincide (made once).
7ef74e6: two R1 test races (holders in id order; c stepped until it reads
the ceremony). Whole suite 668/668, 0 warnings, neptune build-574.

## Forget a member, and the kept-share test wait (2026-12-23)

- b3c56f4: AKeptPastShareNeitherSignsNorDeals steps c only once its node
  holds the signing request, after a converged head read. Red seen under a
  break letting the signing loop open the share last taken.
- 1084ba7 (Decision 138): POST /api/v1/nodes/{node}/forget, Threshold::
  forgettable (this_node, not_a_member, heard, can_pass), node.cpp's
  roster_now shared with step_threshold, openapi, docs/running.md. Tests
  Laws.AMemberIsForgottenOnlyWhenNoAskCanPassAndItIsLongUnheard and
  AdminRoutes.AMemberIsForgottenUnfencedWithTheSplitWarning, each red under
  a guard break. The route-table count went from 27 to 28. Whole suite
  670/670, 0 warnings, neptune build-574.

## Dependency refresh (Tom's order via LDC, 2026-12-23)

Nothing to change: no FetchContent or vendored code. yaml-cpp, GTest,
Boost and OpenSSL are Debian trixie packages (OS updates: LDC on the Pis,
Tom on the nodes). The workflow actions are on their latest majors
(checkout v7.0.1, upload-artifact v7.0.2, codecov v7.1.1, codeql v4.39.7
through floating tags); the image is debian:trixie. There is no audit tool
for C++ with no package manager; no fixed CVE is reachable through the tree.
LDC accepted this.

## 0.6.0 gates (2) to (5) and the 4b probe (2026-12-24)

RESUME (2026-12-24): branch feature/bound-set-repairs at 58a80d3, pushed
to origin and forge. R1, S4, Decision 138 and the coverage mend are done
(COMPLETED). The 0.6.0 matrix so far: release 670/670 with 0 warnings
(saturn, b5d2c46); fuzz 10/10 (mars); asan and tsan 670/670 on 1084ba7
(jupiter, clang 19); coverage 685/685, 99.0% filtered (58a80d3). Trees in
/root/mn-060 on neptune, jupiter, mars and saturn. No tag, bump or deploy
without Tom; the 0.9.0 one-way stop (Decision 135) is planned with him.
ORDER for 0.6.0 from here:
 (2) IN PROGRESS: gate 4a (Decision 139, item 4a below), with coordinator
     writes. The previous-share note went to LDC and was ACCEPTED (stranding
     cannot be built today: open needs every holder present, retirement a
     majority of the key's holders, dealing t old holders, close every
     share). LDC's three points, in order:
     (i) DONE f9432d9: the drop rule with the strict count (COMPLETED).
     (ii) DONE bf859f4 (suite 693/693 on saturn, reported to LDC): the
         four-rules guard test.
         Laws/Splits.AReshareSplitAtAnyPointKeepsTheKey/0..5: a and b make
         the key (t 1); c, no old holder, opens the re-share to all four;
         the shares are taken dealer first (the dealer is the first of the
         key's holders in its own order, random by node id); split at
         0 before open, 1 opened, k+1 after k shares: c and d stopped
         (stop_member/start_member end and rebuild a member so its space
         reopens), a coordinates with c, d absent; checked: a and b hold a
         share each round, no ceremony opens at 0, a close only at 5; healed:
         completes to four holders, group key kept, every member holds, the
         key signs. Green 6/6 on saturn; the break (no present() check at
         open, scratch copy, not kept) red once at point 0 only. Its comment
         says it guards the four rules and is no stranding red.
     (iii) DONE 8ea4c98 (suite 695/695, 0 warnings, saturn; reported to
         LDC).
 (3) DONE 2818206 (suite 696/696, 0 warnings, saturn; reported to LDC);
     d7bcf05 the openapi evidence.
 (4) DONE 512fa9a keycheck, 192749b the admin-listener race (suite
     697/697, 0 warnings, saturn; reported to LDC). NEXT: (5).
 (5) DONE at 512fa9a on saturn: coverage 99.0% filtered (12730/12858;
     98.4% unfiltered), 697/697, keycheck built; package and installed-tree
     check green. NEXT: 0.6.0 is Tom's to tag (CMakeLists still says 0.5.3:
     the bump is release step 1). Meanwhile (6).
 (6) the Tir Admin plugin (4b, the port onto Dannan develop's kit: its How),
     then DurableStore (5b). 4b prefix (Dagda, 2026-12-24): the shared
     /root/dagda-0160/{prefix,dagda-prefix} on every Pi holds Dannan
     develop 5ad4c7ea + Dagda feature/dannan-0160 c32134309 (the coordinator
     holds that pair; Hearth, Mimir, Aonbharr, Epona build on it). It has
     the kit but not PasswordSignOn (Dannan c9ec9fd3, past it): (i) and (ii)
     go on the shared prefix; (iii) needs the coordinator to move the pair.
     Our 574fbe1 probe on e48f8793 failed (41 errors) as Dagda's port
     expects: never patch the pin. (i) DONE 2026-12-24 on jupiter: 512fa9a
     unchanged but for the two version asks (0.16.0, 0.8.6) builds with
     warnings as errors, 0 warnings, suite 697/697 (/root/mn-4b: src, build,
     logs; CMAKE_PREFIX_PATH the two prefixes' usr). NEXT: (ii) on a branch
     feature/tir-admin-kit off feature/bound-set-repairs, to Decision 143.
     LDC (2026-12-24): (i), (ii), (iv) on the current pair; (iii) on a new
     pair Dagda builds at a new path past c9ec9fd3, when Dagda names it.
     Release check for 0.6.0 done: 32d9eef fixed CHANGELOG (operator-asked
     retirement; TCP bounds against 0.5.5) and LLMS.yaml. Louhi's TLS group
     check: nothing served joins the hybrid and X25519 (admin listener is
     the Suite's X25519MLKEM768 alone; Route 53's client join only).
     0.6.0 CUT BLOCKED (2026-12-24): Tom said yes via LDC, but Dagda 0.9.0
     is not tagged (Dagda's newest tag is 0.8.6; our pin 574fbe1 is past
     it, on Dannan 0.15) and not in the apt tree, so a package would depend
     on an unpublished libdagda (plan step 6: both tags first). Told LDC.
     5b note: DurableStore (Dagda 991539310) is past our Dagda pin.

- 4b (iv)(b) Common, 2026-12-24: 9abd738 "Serve the kit's fixed routes and
  the admin screens" and 2b9403d "Install Node.js and npm for the package
  builds" on feature/tir-admin-kit (pushed origin and forge). /health,
  /ready, the Tir Admin manifest and the screens' module (admin.plugin,
  share/manannan/admin), whoami, node, cluster (id: the cluster key's or
  the CA's). Five new tests seen red (node.cpp without Common, functions
  stubbed), then green. Gate on neptune, shared pair (Dannan 5ad4c7ea):
  705 passed, 0 failed, 1 disabled, one run.
