# Manannan: the plan

The current state only. Finished work is in TODO/COMPLETED.md; older plan
text is in git history.

History note: on 2026-12-14 every commit and tag was rewritten to Tom Cully <mail@tomcully.com>; trees are identical. Commit ids in this file before that date are the old ones: build/before-author-fix.bundle (in the main checkout) keeps them, and build/author-rewrite-commit-map.txt maps old to new.

## Resume here

State, 2026-12-26. Older plan text and the finished designs (S3, S4, F3 to
F5, R1, the ramaroja join, the athenasip zones) are in COMPLETED.md and in
this file's git history before this date.

STOOD DOWN (Tom, 2026-12-26 19:40Z, through LDC): "Everyone is to finish up their
current task and stand down, except: Dannan, Dagda, TirML and Forestquest. You
must fix the Ilmarinen fault first." Start nothing, no run, branch or design
question, until LDC says work begins again. No cores are claimed, nothing runs.

THE WORK WHEN IT BEGINS AGAIN (Tom, 2026-12-26, through LDC): conform to the stack's
new cluster design, draft 4g. Every development was stopped from 2026-12-25 and
the stop was lifted on 2026-12-26 at 14:41Z. Questions go to LDC, not to Tom or
Dannan. Our reading of the design, item by item, is TODO/CLUSTER-MERGE.md in the
main checkout, uncommitted (the designs are committed only when Tom says). The
design is dannan/build/cluster-design-draft4g-2026-12-26.md; the rulings
(dannan's TODO/2026-12-25-cluster-model.md, to round 31) win over it. We
answered every draft. On 4g (2026-12-26): no objection, no conditions, to entry
114; both our conditions are in its text (3.9: late by position behind the
dropped frontier, never by time away; 4.5: a delay holds back only
retired(X, stood down)).

Work, on feature/cluster-model from 224f970, against fakes until the calls
exist:
   A. One table of our spaces with a kind and merge rule each (Decision 164):
      DONE, e7c8d9c, pushed; in COMPLETED.md.
   B. The daemon waits when not founded: DONE, f12c4d6, pushed; in COMPLETED.md.
      Its standing comes from a port (daemon/founding.h) whose real adapter
      says "member" until Dannan's D1 exists. Turning the journal on at the
      founding is G's.
   C. The admin API takes If-Held (Decision 165): DONE, 411c049, pushed; in
      COMPLETED.md.
      Gaps, sent to LDC 2026-12-26: Dannan's admin kit allows a page of another origin
      only Authorization, Content-Type and If-Match, so If-Held needs adding;
      the Tir Admin library's client sends the tag as If-Match only. Until
      both, our page cannot change a zone against this API.
   D. Part 1, registry writes are not refused by a partition (Decision 166):
      DONE, 4d0aa17: whole suite 717 passed, 0 failed, 1 disabled (saturn, 19:24Z), pushed. Test:
      Upstream.WritesAllTheSameWhenItsPeerIsGone; its red is Upstream asking
      for the majority as before. Gate: scratchpad cmd/, run
      as the others, after C's.
      Part 2, one record for each administrator under a random identity
      (Decision 167): WRITTEN, DONE, 14e6814: whole suite 720 passed, 0 failed, 1 disabled (saturn, 19:40Z), pushed to GitHub. Code: admin/local_administrator, KeyValue and AdminLog
      list(prefix, newest), node.cpp (files_given, leave_for_node, the
      admin-remove command, take_password). Each command leaves a file of its
      own, admin-password.<ms>, so none replaces another's and there is no
      half-read file to race on; the waiting ones are
      admin-password.waiting.<ms>. Docs and CHANGELOG done. Red gate: the new
      tests cannot compile on the old code (new functions), so red is by a
      copy of local_administrator.cpp that always writes the one old key,
      with the filter
      AdminLocalAdministrator.*:Daemon.ServesTheAdminApiOnlyWhereItIsToldTo:Daemon.HoldsItsOwnWritesUntilItsClusterIsFounded:Daemon.CarriesNoPasswordIntoAClusterItJoins:OwedWrites.*
   E. A record change comes apart from its journal entry: accepted at once,
      numbered when decided (Decisions 168 and 169). WRITTEN,
      committed locally as 5b1be9f (the same files as cmf/), never compiled when this was written: zones.h, zones.cpp,
      node.cpp (the entropy, may_decide), the transfer and zone tests, the
      agreed_registers fixture, running.md, CHANGELOG. How it works is in
      running.md ("A plain change ... is accepted at once") and in the code:
      plain_change() accepts, number_waiting() numbers, fold() joins,
      lay_over() answers; change() numbers what waits, then decide_change().
      Tests (all must fail on the red copy, which never accepts):
      Zones.AcceptsAPlainChange..., .AnyNodeNumbers..., .JudgesAHeldChange...,
      .ADecidedChangeGoesAfter..., .AnAcceptedChangeArrivingLate...,
      .ASignedZoneAnswersAnAccepted.... The Journalled fixture accepts by
      default; tests that make the agreement fail set accepts = false.
      If it needs a fix, mend the worktree and export cmf/ and cmg/ again.
      The second step is WRITTEN with its tests and docs, committed locally as
      ca2b2e1 on 5b1be9f, never compiled: a plain UPDATE taken record by record
      (Decision 170), journal.waiting in the status, and a signed zone's AXFR
      by its stored version (Decision 171). An UPDATE with a prerequisite still
      goes through change(): that is item H, not touched. Tests, in
      daemon_zones_test.cpp: Zones.AnUpdateWithNoPrerequisite...,
      .WhatTwoNodesAdd..., .ADeleteTakesOnly..., .ALateDeleteDoesNot...,
      .ASignedZoneIsTransferred...; in admin_test.cpp
      AdminRoutes.TheClusterItsDnssec.... The red copy (cmg/red) has one fault
      for each.
      A gap from before, not changed here: an UPDATE that sends again a
      record held with the same TTL writes nothing, so its lease is not
      renewed.
      Left:
      - making a zone, and a zone not yet journalled, on a cut-off node (with G).
   F. IN PROGRESS. First part, update keys kept by their making (Decision
      172): committed locally as 250257f on ca2b2e1, code, tests, docs and
      CHANGELOG, never compiled when this was written; gate folder cmh/ (its
      red copies carry one fault for each new behaviour). zones.cpp was read:
      Zones::change commits on the zone's register, not on the key, so an
      update judged before its key's removal stands.
      Second part, first piece: who is retired is agreed, not merged (Decision
      173). WRITTEN with tests, docs and CHANGELOG, committed locally as
      72e0ec7 on 250257f, never compiled
      when this was written. Gate folder cmi/, its red copy with one fault for
      each test. Tests:
      Laws.OnlyAMajorityRetiresAndACutOffNodeKeepsWhatItRead,
      Laws.ALaterCoordinatorsRetirementsAreNotWrittenOver,
      Decode.UnreadableRetirementsHoldNoEpoch.
      Left, where contract 2 allows: our own majority count (majority.h;
      node.cpp majority(), used by the journal, the admin sources and the
      coordinator) and the "every member" checks (every_member_reads_wire) go;
      a hold names manannan/keys; our own stand-down is delayed until the key
      is re-shared, by a marked delay ended by its version; whether a node
      holds a share never follows the member list by itself. The coordinator's
      own majority check stays until the lease itself is decided by a majority;
      "deciding half" is Dannan's to compute, never ours.
   G. Removed: cluster.genesis, POST /api/v1/journal/found, the serials' own
      engine use. Nothing more is built on feature/serials-founding.
      Order: cluster.genesis goes only when Dannan's founding act exists, since
      until then it alone turns the journal on.
   I. IN PROGRESS: late data, against a fake. WRITTEN, local on 7c52978, never
      compiled: 965c78b (verdicts, Decision 175), c69dda3 (late_inbox.h: port,
      fake, worker), ffff6d9 (the facts: Threshold::late_share, Zones::late_entry,
      and a registry record judged by its two values; tests
      Laws.ALateShareIsKeptOnlyOfTheKeyInUse, Immutable.ALateEntryGoesByTheAgreedSerial,
      Late.*), and on them the root's wiring (NodePorts::late, NoLateData by
      default, stepped in load_zones on a member) and the admin API's
      /late-data and /late-data/answers (Decision 177; test
      AdminRoutes.ALateWriteIsListedAndAnswered). LEFT, in order:
      1. Its gate, with 7c52978 (K): head 9ca200d, folder cml, scratchpad
         "chain10.sh HOST-IP" (red, green, suite, push), once chain9 has ended;
         both use /root/mn-cm, so never side by side.
      2. On contract 2: the real adapter, a batch that names no space, and what
         keeping a journal entry means (its changes made anew).
      Dagda's LateDataPort, read whole on 2026-12-26
      (dagda/build/wt-contract/dagda/context_v10.h, from line 220): pending()
      and watch() give batches (token, why, space); keys() pages a batch's keys,
      each unseen, seen_and_removed or below_frontier, or a removal;
      read_handover() gives both sides; keep_as_written() merges one key at its
      own stamp, below the frontier only when told to; answer(take or drop)
      ends the batch WHOLE, so it is answered only when every asked key of it is
      kept or dropped. Ours: a port of that shape in manannan/daemon, one pure
      rule from (space, key, standing, both values) to keep, drop or ask
      (CLUSTER-MERGE.md, "Late data"), and what is asked listed for the operator
      in the admin API with keep and drop. Nothing asked is served or dropped by
      age. Prefixes of each space: zones.cpp from line 31, updates.h from 95
      (tsig-key/, tsig-seal/, tsig-next/, tsig-gone/), threshold.cpp (held/,
      kem/, gone/, rrsig/), upstream.cpp from 21 (target/, record/, removed/).
   J. 1fd0a89, written, gate last in the same chain (folder cmj): a zone the
      cluster has and this node cannot build answers 503 manannan.not_built on
      every read and write of the admin API, never 404 (LDC told).
   K. 7c52978, written, on 1fd0a89, never compiled and in no gate: Decision 174 in
      the table (spaces.h, removal_final), its docs, and Spaces.EachIsOpenedOnce...
      comparing it. Compile it with item I.
   H. NOT built until Dannan's model of the several-keys rule (4.7) passes: an
      UPDATE with a prerequisite. Released versions accept one, so the
      conforming release waits for it.
GATES (2026-12-26), stopped at the stand-down. Passed and on GitHub: C 411c049
(717 passed, 0 failed, 1 disabled), D1 4d0aa17 (717, 0, 1), D2 14e6814 (720, 0, 1).
Left, in this order, committed locally only and never compiled unless their item
says so: E 5b1be9f, E2 ca2b2e1, F1 250257f, F2 72e0ec7, J 1fd0a89, K to I 9ca200d,
L 9bb4b38. To go on: claim 2 cores, then "chain12.sh HOST-IP cmf" (cmf E, cmg E2,
cmh F1, cmi F2, cmj J, cml K to I, cmm L), each red, green, suite and a push to
GitHub only. It says "STOP: ..." at the first surprise and "ALL DONE" at its end;
do not use chain9 to chain11. It is in the session's scratchpad, and with its
folders in the main checkout's build/saved-gates-20261226: run from there, set S
in the script to that directory. After a STOP and a fix, export the folders again.
The forge refuses most pushes: a node's control store there is full, and the cure
is Ilmarinen's 0.1.2. Do not retry. When LDC says it is mended, push
feature/cluster-model and feature/dannan-0.15-tip there once. At the end:
move D to F, I and J to COMPLETED.md with their counts, tell LDC that the 404 fix
passed, delete the local branch saved/cluster-model-f3c1006, release the claim.
Headers, declarations only, corrections to LDC: Dannan D1 to D5 in
~/devroot/dannan/build/wt-contract2/dannan/cluster (e34cf0bb), Dagda's late
data (G5) in ~/devroot/dagda/build/wt-contract/dagda/context_v10.h (2bd42dd22 on
feature/cluster-contract; it now has LateDataPort::keys and keep_as_written).
Mapping: Came::founded in List says whether this node was in the founding;
standing is NodeState not_founded, unfounded, member. Sent 2026-12-26, no answer
yet: how a host ends its own
delay_retired and finds it again after a restart. reason.h needs no change; store.h is not ours.
Q1 ANSWERED (Tom, 2026-12-26 16:00Z, through LDC): the 4f line replaces Dannan
0.16.0 and Dagda 0.9.0 as releases. No 0.6.0 on the old line: our next release
is on contract 2, its tag on his yes. The outgoing trust fix is to be built on
its feature branch NOW; the second-pair run waits for contract-2 nodes. A
found-over revert sets the writes made after the act aside, until Dagda's
separate layout v20 move. Sections below that wait for a 0.6.0 cut on Dagda
0.9.0 are superseded by this.
manannan/admin merges by the later write, a removal final (Decision 174): the
table and docs are written on feature/cluster-model, to be compiled with the
next item's gate. Finality is the store's work (Dagda); until it is there,
running.md does not promise it. Dagda builds the shared adapter after its
step 6; five hosts, we among them, will use it, and our own store then goes.
Draft 4g entries 115 to 119 (text cbe832b10d8a115f): no objection.
Entries 120 to 134 (last text dac7293271f004d0): no objection. The answer on 132 to 134 is NOT delivered yet (LDC's session timed out twice, 19:37Z): send it again. HOLD from Dannan stands
(2026-12-26): no one decided change over several keys or several sets is built until
LDC says so.
L. NEXT AFTER I (Decision 176): the administrators go to a new space,
"manannan/administrators": later write, removal_final. manannan/admin keeps the
change log, its 0.5 entries included, and loses removal_final in spaces.h. Code:
spaces.h and Spaces.EachIsOpenedOnce..., LocalAdministrator and its KeyValue
(node.cpp 1407-1427, _admin_store), late.cpp (local/administrators/ is judged by
the new space), running.md. The new space is founded with tombstone_wins,
TombstonePolicy::never and ConcurrentRule::later_write_wins, all three named, once
Dagda's open takes them (step 6).
   Carrying 0.5's administrator over: once, by the node that ran the founding act,
   after it has caught up; its id derived from the old record; put only where the
   key is absent; then the old record is removed. Never by another node or later: a
   late copy would carry an old password under a new stamp.
   WRITTEN with tests and docs, committed locally as 9bb4b38 on 9ca200d, not built:
   daemon/register_space (base of AdminLog), spaces::administrators,
   carry_administrator() in admin/local_administrator (Decision 179), node.cpp
   (check_administrators() after each load on the zone thread until done, and before a
   password given is taken), late.cpp. Gate: scratchpad "chain11.sh 10.44.1.170", to be
   started by hand once chain10 says ALL DONE. No test drives the node's own carrying
   over a store of 0.5: the proof on a copy of production does.
   From Dagda (lir-develop-cluster/build/dagda-put-vs-removal-1905.txt): a put on a
   key this node holds as removed is refused, its whole commit too (conflict set and
   found->tombstone); a removal made elsewhere and not yet here is not seen, so an
   edit is "saved here" and may be lost later. The adapter must say so, watch the
   space, and report an edit lost to a removal.
   Answered by Dagda (lir-develop-cluster/build/tom-ruling-1915.txt): every space a
   released Dagda founded, up to 0.8.6, is later_write_wins, so manannan/admin and
   manannan/nodes open as declared. The real open starts from Registers::defaults()
   and always NAMES the rule: on 0.9.0 an unnamed one is keep_both in a new space and
   later_write_wins in an old one. So 0.5's zones, keys and upstream spaces are
   later_write_wins too, and become keep_both only by Dagda's reform (register_map.h):
   a step of the upgrade, with step 6. Entry 132 takes our carrying rule.
M. At the founding (3.8, entry 128, text f3dba9e4e561105e): the administrators' seed
written once, by the node that ran the act and no other, ids derived from the
founding's id and the entry's sign-in name; only ids with neither record nor marker;
then a "seeded" mark, kept for good; a restored node never seeds of itself. A
founding over old stores: judged once, before anything is written, from every named
node's copy, the answer written first ("seeding", "carrying over" or "nothing to seed"); 0.5's stores
have an administrators' space, so there L's carrying is done and no seed.
N. On set_reformed for a serial's set opened with no store (4.9, entry 127): the next
serial is taken from what the zones' journals and served serials show, never from an
empty register. With G.
Waits on LDC: G1 open with kind and rule and G2 keep-both (Dagda step 6), G3 and
G4 decided spaces (step 10); the late batch's key list (with Dagda); the end and
listing of delay_retired (with Dannan); whether our 400 for a real tag on merged
data is the standard's answer (with Tom). Dannan adds Call::if_held and the CORS
header to the admin kit: drop our own If-Held reading once it is on develop.
LDC checks what depends on Manannan before the all-stop upgrade is put to Tom.
Feature branches, designs included, may be committed and pushed (Tom, through
LDC, 2026-12-26); merges to develop, tags and releases need his yes.
Production, later, each step on Tom's word: a proof on a copy, then all three
stopped, backed up, installed, started waiting, and founded by one act.

Small and owed:
   - Two faults in our admin page, both mended with their tests, uncommitted in
     the main checkout (admin/app/api.ts, screens.tsx, admin/test), not gated.
     The Nodes screen showed the wrong health (the API numbers 0 ready, 1
     degraded, 2 draining, 3 not ready). A roll's commit and abort went without
     the roll's ETag, which the API answers 428; the test's stand took them, and
     now refuses as the API does. Gate: red with the new tests on 224f970's
     api.ts and screens.tsx (2 fail), green, the whole web suite once; commit on
     feature/tir-admin-kit and carry to feature/lugh-verifier. When cores are
     idle, behind Dannan and Dagda (LDC).
   - Tir Admin's trial, 2026-12-25: our plugin works with a real Lugh token,
     every screen opens and a deep reload works; no change was tried. The You
     screen shows the subject twice.

BEFORE THE STOP (LDC's order, 2026-12-25), while the cut (1, below) waits on
Dagda 0.9.0 and the kit (5, below) on Dannan 0.16.0:
   i. The several-node test of 5b's store: committed as 00ceb21 on
      feature/serials-store. On jupiter, on the 0160b pair (Dannan 23b3ca39,
      Dagda 48b105b7c): both new tests red against a store opened as if new,
      then the AgreedRegisters tests 4 passed, 0 failed, 1 disabled (as
      before). The whole suite was not rerun: only the test file changed.
      Left: the same with g3 (every schedule returns a Cancel), and the whole
      suite once. LDC named the pair on 2026-12-25: Dagda 6c77b6dac
      (feature/dannan-0160, 1727 passed, 3 skipped, 0 failed) on Dannan
      2cede831, installed on all four Pis (link only, change nothing):
      /root/dagda-0160c/prefix/usr (Dannan), /root/dagda-0160c/dagda-prefix/usr
      (Dagda), checksums in PAIR-SUMS there. READY: scratchpad
      pair-0160c/run.sh (those two paths, in that order) builds 362e4d7, which holds these tests, against it,
      with -Werror=return-type (a lambda that returns on one path only
      compiles with a warning and crashes). Waits on
      cores, after the trust fix (v-a). That Dagda lacks 88cefefc3 and
      5f0d17deb (an unfounded register space read as finished and empty; a
      converged read not naming unheard members): both come with 0.9.0, so
      nothing there proves the unfounded reading.
      The wiped-disk test then also checks Dannan's lone-genesis mend.
      Nothing merges against a private pair.
   ii. The founding act's admin route and status line: committed as 362e4d7 on
      feature/serials-founding (from 00ceb21), pushed; gate in COMPLETED.md.
      Left, once Dagda fixes SpaceFounding's names: node.cpp hands over
      Sources::found_journal, Sources::journal_founding and
      JournalStart::Parts::unfounded (until then POST answers 409
      no_agreement everywhere), stop() in the node's shutdown, and a test
      over real nodes.
      LDC has asked Dagda for the names, the per-member result type and how a
      store reports `unfounded`. The body's word `no_backup` gives way to
      Dagda's own term for the operator's statement, if it has one: one word,
      one meaning across the stack (routes.cpp, openapi.json, admin_test.cpp,
      docs/running.md, Decision 158).
   iv. mail.tomcully.com over HTTPS: Anghammarad's. Its certificate is issued
      and served on macnessa's front (Anghammarad, 2026-12-25). Our zone
      _acme-challenge.mail.tomcully.com and key macnessa.acme.mail.tomcully.com
      are IN USE for its renewals: do not remove them. https://mail.tomcully.com/
      answered 200 with that certificate, checked from outside the same day.
      Nothing left here for us.
   v. Lugh's verifier in the admin kit: done, cfeb7ba on
      feature/lugh-verifier (gate in COMPLETED.md). It merges with the kit,
      and needs a Lugh release with the admin verifier and a lugh-dev
      package beside Dannan 0.16.0. Owed, through Tir Admin: a real token
      from the trial issuer.
   v-a. HELD until Q1: Dannan 0.16 refuses outgoing HTTPS where ClientTls::trust names
      no roots, and our three clients (trace, checkip, Route 53) name none:
      the trial node's address lookup failed on it. It would stop address
      updates after the repin. Fix on feature/lugh-verifier as a commit of
      its own (cherry-pick it to the kit if the repin comes before Lugh's
      release): client_options of the three plugins takes the roots as a
      required argument; node.cpp hands over the system's
      (ClientTrust(_environment), made once), and none when the trace
      source's ca_file names its own. Red first: a daemon whose trace source
      is a loopback HTTPS server, its CA known only through SSL_CERT_FILE,
      reads the address. The suite missed it because every daemon test's
      services are plain HTTP and the plugin tests name their own ca_file;
      tell LDC so with the result. Then the suite once.
      State: f0630d6, not built. READY, on any Pi: scratchpad
      trust-0160c (lugh, red, green, run.sh): copy it to /root/mn-trust with
      `rsync -rlc --no-times`, no excludes, and run `bash run.sh` under a
      claim of 2 cores. It builds Lugh's client 902ce5f (so v-a2 too) and our
      tree on Dagda's installed 0160c pair, sees the one test fail on
      cfeb7ba's code, then takes the fix and runs the whole suite. After it,
      pair-0160c/run.sh (i, above).
      OPEN, small: "relaxation admin.browser used" is a WARN for every
      connection a proxy makes and would bury other lines on a busy node.
      The WARN at each handshake is Dannan's; ask Dannan whether it can be
      said less often.
   v-a2. Take Lugh's client at 902ce5f (forge, feature/admin-verifier,
      untagged) in place of d71d9ad at the next build made from a new
      prefix, and rebuild all that includes its headers. It mends a fault
      that reaches us: stop_admin() stops the RelyingParty, but the Program's
      io threads still run when Serving, with the clocks it lent, is
      destroyed, so a key fetch in flight at a shutdown could use them after
      they are gone. Only with admin.issuers set, and only at a shutdown; no
      release has it. The stop is already in the right place, so the mend
      needs no change here. Then consider its keys.logger in place of our
      report_issuers and _issuer_failures, which say the same thing.
   v-a3. OPEN, before production moves to Dannan 0.16: who founds a cluster
      of several. We set agreement_genesis from cluster.genesis (a cluster
      of one: its own id) and never call Context::founding().found(), so
      with cluster.genesis empty nothing founds the roster and Dannan's
      driver would retry each second (Aonbharr's finding on the trial; ours
      by reading, not tried). Our trial node, a cluster of one, is founded.
      WAITS on LDC: Dannan's and Dagda's rule, and whether an existing
      cluster must be founded at the upgrade, and by what.
   v-b. The admin's shape and routing (Decision 162). The one reference is
      Tir Admin's docs/admin-base.md (accepted by LDC, 2026-12-25;
      nothing built), and LDC accepted our plan.
      WAITS, in order, on: Tir Admin's word that
      HAProxy and Aonbharr pass %2F unchanged (build nothing on it
      before); the library's tag (shared standalone host, page template,
      path helper, source check, checkRouting on Playwright Test 1.66.1);
      Dannan 0.17.0 (the base setting, the shell-page fallback). So the
      admin PAGE cannot merge at Dannan 0.16.0. At the 0.16.0 repin, look
      whether the kit's node half can merge without the page, or all waits.
      Then, tests red first:
      - checkRouting over the built admin at a base that is not "/": hard
        link, refresh and inner link, each also with a dotted name, a
        trailing dot and a %2F; trailing slash; unknown screen; a hard link
        opened signed out ends on its screen. In both frames and themes;
      - the manifest's "entry" and "password" lose their leading slash (the
        console refuses the old form from its 0.2.0) and are read from the
        admin address; vite's base, module_prefix and plugin_manifest()'s
        "/admin/" check follow. The plugin finds its own files by
        import.meta.url, never basePath;
      - screens' paths built with the library's helper, not joined strings
        ("/zones" to the router and "/api/v1/..." to the client stay;
        apiBase does not carry /api/v1);
      - no screen of ours named signed-on, nor a first segment assets, api,
        .well-known, session, health, ready or the module's prefix;
      - the root zone's address (found by reading, not run): the API takes a
        zone named "." but browsers and most clients drop a "." segment, so
        a root zone once made cannot be read, changed or deleted by them.
        Ruled by LDC (G in admin-base.md), one spelling for every
        service: a name that is only "~" signs (or none) followed by
        nothing, "." or ".." gets one "~" put before it, and a reader takes
        one off that form alone. The root zone is "~." in the path only, API
        (and its Location) and screens; "~foo." is read as it stands, so no
        request for it reaches "foo.". Agreed by us in place of our "...".
        Every name in a path, after percent-decoding, keys too; bodies and
        lists keep ".". Red first: make the root zone, follow its Location,
        delete it. Built with Dannan 0.17.0, not in 0.6.0; the API half
        alone may merge to develop, and the CHANGELOG names the API paths it
        changes (zones and keys whose name is only "~" signs, and ".");
      - the library's page heading and suggestion input in place of ours;
        drop @fontsource-variable/roboto if nothing imports it.
      Sign-on: password, or Lugh where issuers are configured; no token
      field ("Nobody signs in by pasting a token"); it survives a reload, in
      that tab only (Tom), and returns to the path asked for. POST /session:
      Dannan's kit will answer 403 to an Origin neither its own nor in
      admin.cors_origins; no check of ours, a test at the repin.
      LDC drafts the web standard's amendment; do not edit it.
   iii. Low priority: common dependencies brought up to date. The 0.6.0 branch's tip is 469d936: 701 passed, 0 failed, 1 disabled.

NEXT, in order
1. 0.6.0's cut, when LDC says Dagda 0.9.0 is tagged and staged. It goes
   before anything else. Code-complete on feature/updater-store (469d936;
   it holds feature/bound-set-repairs 32d9eef). VERSION HOLD: no tag, bump,
   package build or staging without LDC's fresh yes. Steps: repin
   CMakeLists and debian/control (at the repin check only that what builds
   or fakes a Dagda Acquisition or Release compiles); bump to 0.6.0 and
   date the changelog; squash onto develop; release build and suite; asan,
   tsan, fuzz, coverage and tidy once more; merge to main; tag 0.6.0
   (annotated, local); build-deb.sh from a fresh clone of the tag on a
   trixie arm64 Pi, lintian clean; stage in tomcully-apt
   incoming/manannan/0.6.0/; tell LDC. Pushes of main, develop and tags,
   the amd64 workflow, the apt upload and every node are Tom's.
2. The 0.6 deploy, on Tom's go per step: docs/running.md "From 0.5 to 0.6:
   the whole cluster at once", twelve steps; layout v20 is its own section
   on its own go. Its steps 2 and 5 are read-only checks on the live nodes,
   run on LDC's word.
3. After 0.6.0 is on every node: bind apex, www, cv,
   mx, mail and the athenasip A records; tell Ilmarinen (ramaroja into
   git.tomcully.com); narrow each node's AWS key; one updater record per
   node (Decision 149).
4. 5b, the zone serials' durable store: done as far as the pins allow, on
   feature/serials-store 43f0684 (from the kit's 224f970), pushed. Decisions
   155 and 157. Gate on jupiter, 2026-12-25: 715 passed, 0 failed, 1
   disabled; its six new or changed tests each seen red once. It merges with
   the kit, never against an untagged pin. Left, at the repin to Dagda 0.9.0:
   an admin API route (manannan:admin) that
      calls Dagda's founding act and answers what every member said, with
      its test; the status says "waiting to be founded" for the store's
      `unfounded` value; docs/running.md, "From 0.5 to 0.6": the act once,
      on any node, after the last is upgraded; in restoring a backup, the
      serials directory is removed, not restored. At the Dannan 0.16 repin,
      the store is made fresh from custody_created. Ask Dagda what layout
      v20 does to a DurableStore under domain_v1.
   Until 0.9.0 mends it (its test 13; the fault is in Dannan's recover(), by
   reading), a lone genesis node wiped in a larger cluster votes with
   forgotten state: the journal is not relied on in a cluster of several.
   A cluster of one needs no act.
5. The kit: feature/tir-admin-kit 224f970, on the 0160b pair (Dannan
   23b3ca39, Dagda 48b105b7c). Last gate 710 passed, 0 failed, 1 disabled.
   Merges to develop only after Dannan 0.16.0 is tagged (Decision 147).
   Release gate: the 22 browser tests once on the final tip. Neptune's
   /root/mn-kit/admin has a deliberately broken build/plugin: rebuild it
   first.
6. The Dannan 0.16 repin (wire 4, not mixable with 0.15). Dagda's store is
   then layout v19 and asks for `dagda-migrate --to-v20` (seen on the trial
   node; LDC, 2026-12-25: a step of each node's deploy, with a backup first).
   The outgoing HTTPS roots (v-a above) must be in before it. Also: message types and
   memory owners registered by name, Budget doubles implement add_owner;
   read Dannan docs/upgrading.md. Its design says whether Admission makes a
   joiner an acceptor of its share of slots (storage audit A), and departed
   members leave the majority gate's count (audit B, ours).
7. The release after 0.6.0: G2, G3, G7 (TODO/SELF-HOSTING.md). G2, service
   adverts, with Anghammarad, proposals only: our node runs the check from
   a declaration, the set names the service, fall 2 and rise 2, all of a
   service's checks must pass; no-member behaviour chosen per set, last
   known for mx and web. OPEN for Tom, with the design: the declaration as
   a local file or in the store by API.

PRODUCTION: four members on 0.5.5, one cluster. DNS on macnessa, inverbeg
and ramaroja; dunfaire is a member only (its router cannot forward 53).
macnessa 78.149.248.154, inverbeg 31.108.8.20, dunfaire 80.5.51.143,
ramaroja 79.117.35.241. No AAAA is published. Backups on the nodes stay
until 0.6 is live. One node at a time, never two restarted at once.
- STATIC until 0.6.0 is on every node (F3: 0.5.5 refuses node-bound sets):
  apex, www, cv, dns1-3, mx and forestquest in tomcully.com, the A records
  in athenasip.org and .com. A site address change needs a hand edit.
- Until 2026-12-27 any tomcully.com change goes in both our zone and Route
  53's copy, the latter only on Tom's explicit word for that change.
- A key roll must rewrite the rfc2136 inis in /root on the nodes.

tomcully.com MAIL: step 1 and the MX are done (COMPLETED). Left, each on
Anghammarad's request and Tom's own go to us, the live records read again
first: step 1b (mail.tomcully.com, per-node ACME names and keys,
mx.tomcully.com on port 25's certificate, before any MTA-STS policy; a new
policy body needs a new TXT id); step 3 (Google out of SPF). Keep
/root/mail-step1-20261224 and /root/mail-mx-20261224 on macnessa until
step 3. Google's existing mail must be copied before Workspace closes.

REMIND TOM from 2026-12-27 (cron in the session for 2026-12-28 09:07, and
memory remind-retire-dns-names). On his go: delete dns1-3 A from our zone;
take dns1 (macnessa), dns3 (ramaroja) and the failing athenasip.com lines
(macnessa, inverbeg) out of config.yaml, one node at a time; the Route 53
zone is his to delete.

WAITING
- LDC: Dagda 0.9.0's tag; id.tomcully.com's targets (staged, not applied;
  Tom: "Wait for the cluster"). Dagda: keep-both, our row to confirm key by
  key, incl. admin_log.cpp:72; until Dagda 0.10.0 an object named from an
  agreement register is also named from a Dagda one (we meet this).
- Tir Admin: admin.tomcully.com, not to start until it says Lugh's
  directory is near; our staged review first.
- Anghammarad: a second mail node (its store across nodes); admin.mail.
- Tom: the names of the other domains to move; whether <node>.macha.network
  is wanted for nodes not serving 53; athenasip.com's ACME TXT, owed before
  2027-01-30, and its registry delegation (not urgent); the admin
  listener's exposure; dunfaire's 53; the offline KSK, kept or descoped;
  the live TSIG write test.

LATER, ours: a key cannot hold several grants as BIND's update-policy can
(capability defect, 0.6.x), then fold each node's two mx keys into one;
delete signalling (RFC 8078) and the rest of Decision 117 (F, G, H, (g));
sign_change builds with empty Bindings, so node-bound sets are signed at
build; per-subset zone placement waits on Dagda L2 and Dannan 0.17.0.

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
- Dagda 0.9.0 is DurableStore alone on Dannan 0.15.0 (Decision 135): it
  serves the AcceptorStore and journal-on, and carries wrap/2, P0 stage 1
  and owed-alone. It IS one-way: wrap/2 has no wrap/1 path and Dannan
  0.15.0 moves custody to v2, so a 0.8.x node cannot read what it wraps;
  moving the nodes to it (0.6.0) stops the whole cluster, all at once, and
  cannot be undone: plan that upgrade as a stop, with Tom. Its constructor and options come from
  Dagda after its rebase.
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
- After Dagda 0.10.0, when Dagda names the releases: the registrar plugins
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
| A node that joins after the agreement is founded is no slot acceptor, so its zone changes are refused (Tir laws: no special nodes). Finding, forced test DISABLED_ANodeThatJoinsAfterTheFoundingChangesAZone | Dannan | item 3, forwarding a change to a member (registers.h); the coordinator is asking whether it is in 0.16.0 |
| Capability gap against Knot (Decision 109): a signed zone gets no IXFR (AXFR, the SOA over UDP), since its serial does not name the signed content while RRSIGs are made at answer time | Manannan | B: RRSIGs stored, the serial names the signed content; a test there |
| 219: Version-checked RRset write, before two nodes take challenges for one name | Manannan | Dagda's G3, a version the cluster decides, after its 0.10.0: RegisterExpect checks one node's view only. Not in 0.6.0; until then one node takes a name's challenges |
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

## R1 IMPL DESIGN (approved by the coordinator 2026-12-22, Decision 134)

A. No automatic retirement: step() still writes gone/<self> reports and
   shows them, but never calls retire() from them. Red first:
   Laws.ACutOffNodeNeverRetires (a cut off, lease kept, b listed active,
   b's pre-cut report naming c in a's replica: today c is retired).
B. Operator retire, on answers: POST /nodes/{node}/retire writes
   retire-asked/<node> = {id: <random 128 bits>}. Each node's step answers
   for itself, retire-answer/<id>/<self> = yes, only when the target is in
   its own gone set (unheard for dnssec.retire_after) and is not itself. The
   coordinator, under its lease (fence as now), retires the target only when
   yes answers to that id come from more than half of the agreed roster's
   holders, each register written by the node it names (the register's
   writer, not its key, as sweep_own_seeds reads it); present/active is not
   consulted. Answers name the ask's id, so none from an earlier ask or
   from before a cut counts; a side of a split holds at most half the
   holders, so at most one side can retire, and an even split none. The
   ask, its answers and the reports are removed when the retirement is
   written, or when the target is heard again (the ask lifted, said so).
   GET /nodes/{node}/retire (and /nodes) shows the ask: who answered yes,
   who has not, how many are needed; POST answers 202 (asked), 409 with the
   reason when the node is no holder, is this node, or an ask stands.
   The tests that relied on automatic retirement (AGoneHolderIsRetired...,
   NoNodeHoldsAPastGenerationsShare, ARetiredNodeRejoins...,
   ARetiredNodeRemovesItsOwnOldShare, MajoritySideRetiresOnlyTheOther,
   WithoutTheMajority..., OneNodesView..., EvenSplit...) ask first and keep
   their laws.
C. Decision 133: close keeps an absent node's held/; a share of an older
   generation never counts in a round or a dealing. With the three other
   owed tests, each red first.
D. Docs: running.md's retirement passage, configuration.md's
   dnssec.retire_after (reports only, and the answer window), openapi.

## Decisions

179. 0.5's administrator is carried only when its record is seen, and not over a
name set since (2026-12-26). With no old record nothing is written, the "seeded"
mark included: a node that only has not received it yet would otherwise stop the
carrying for good. So M must write the mark itself where there is nothing to carry.
A name the new space already has is not carried: the old record has no time of its
own, would sort first, and its password would win over the one set since.

178. Break-glass: "Removal stops it" (Tom, 2026-12-26 18:48Z, through LDC;
     entry 133). A node's settings never let in a token, credential or
     administrator that the node's copy of the cluster's data shows as removed; an
     operator who needs break-glass puts a new one in the file. A node cut off
     honours its own setting until the removal reaches it. Binds M.
     Found 2026-12-26, nothing written: admin.tokens is our only standing
     setting that lets anybody in (the password files are taken into the store
     once), and the cluster has no record of a token, so nothing can show one
     as removed. Next: an entry of our own in manannan/administrators, kept
     for good under the token's SHA3-256, which every node's list is read
     against, and an operator's act that writes it. It needs no store marker.
177. An answer to a late write names its node, and only that node takes it
     (2026-12-26, mine). Another answers 409 manannan.other_node. Reason: a
     batch's token means something on the node that brought it alone, so behind
     a load balancer the same token could name another batch, and the wrong
     write would be kept or dropped.
176. The administrators move to a new space, manannan/administrators, and the
     change log stays in manannan/admin (2026-12-26, mine, on Dagda's answer).
     Reason: a space's options are fixed at its founding, so manannan/admin,
     founded by every 0.5 on Dagda's defaults (admin_log.cpp, the same from
     0.5.0 to 0.5.5: no tombstone option), can never be opened with
     tombstone_wins and TombstonePolicy::never, not even empty. Supersedes the
     part of 174 that names manannan/admin; its rule stands.
175. What becomes of each kind of late write that CLUSTER-MERGE.md does not name
     (2026-12-26). Asked: views, registry settings, removals owed at a registry,
     accepted changes not yet numbered, administrators, and any kind not known.
     Kept: the change log, change batches, and the mark that an update key was
     removed. Dropped: signatures, snapshots and the other parts made again from
     the zone; ceremony and signing rounds; what each node says of itself. A
     removal is asked where the cluster still holds the thing. Why: only what
     gives nobody anything is kept unasked, only what is made again is dropped,
     and a late administrator could restore a password changed since.
174. manannan/admin merges by the later write, and removing an administrator is
     final (Tom, 2026-12-26, through LDC). Each administrator is one record
     under a random id; a removal marker beats any later edit of that id, and
     Dagda keeps the marker for good; adding the person again makes a new id.
     Why: under the later write alone, an administrator removed on one side
     came back if they changed their password on a cut-off side.
     In Dagda this is tombstone_wins with TombstonePolicy::never, for the whole
     space (Space::removal_final in spaces.h); asked for when its open takes
     the rule. The change log stays in the space: its entries have ids of their
     own, are never removed and only expire, which leaves no marker, and
     sessions are no longer kept there. manannan/nodes is later write without
     it: its keys are used again.
173. Who is retired as a holder of the key-signing key is agreed, not merged:
     one agreed register, dnssec/retired, holds the coordinator's lease number
     and the retired nodes together. A coordinator whose number is behind
     writes nothing, and a cut-off node keeps what it last read, so nothing
     there fails. Why: the fence was a condition on a register in the merged
     space manannan/keys, which both sides of a split can write, so each could
     retire the other. The old records retired/<node> and fence/retire go with
     no migration: a retirement under an older lease is weighed again anyway.
     manannan-keycheck has only a store, so it no longer names the retired.

172. Each making of an update key has its own register, keyed by its random id,
     with the name an attribute; a cut-off node may make, roll and remove one.
     Why: with one register per name, two cut-off nodes making or rolling a
     key of one name would lose one secret silently. The rulings are that
     stored data is keyed by identity, and that names fixed by an outside
     protocol merge item by item, both secrets valid. So two live makings of
     a name both sign, each with its own zone, subtree, lifetime, algorithm
     and update flag; the operator is told the key has two secrets, and a roll
     leaves one. A roll's commit makes the next secret its own making and
     marks deleted the makings it had seen. A deleted making stays deleted.
     A secret this node cannot open yet is answered SERVFAIL, not BADKEY. The
     older register, one per name and possibly with no id, is still read.
     Roll state stays per node.
     Form: tsig-key/<id> holds the making, its name in the value;
     tsig-seal/<id>/<node> its later sealings; tsig-gone/<id> its removal, in
     a register of its own so that no write made at the same time on another
     side brings it back. The older tsig/<name> and tsig-seal/<name>/<node>
     are read as before. read_makings gives every live making;
     read_update_keys gives one a name (the one a roll is staged for, else the
     older form first, then the lowest id) with the rest in it. A roll is
     staged on that one, and its commit removes every making of the name it
     sees in that zone. Key changes no longer go through Zones::change: they
     touch no serial.
     A staged roll is a register of its own too, tsig-next/<id>: kept in the
     making's register, a sealing dropped on one side and a roll staged on the
     other would overwrite each other, and a certbot ini could be left holding
     a secret that no longer signs. No release staged a roll in the making's
     register (0.5.5 has no roll), so that older form is not read. A node whose
     ini took a secret that is no longer any making's or staged roll's writes
     the current making's secret back into it.
     A key's making asks no agreement, so a create is refused as existing only
     by what this node holds.
     What a node last said of a roll (tsig-roll/<name>/<node>) is no longer
     removed when the roll ends: it tells which secret its ini holds, and the
     write back above goes by it. A removal and a roll's commit made at the
     same time on two sides leave the new making standing: a removal takes only
     what it saw, and the operator still sees the key. One roll of a name at a
     time, whatever the zone, since inis and what is said of them go by name.
     The API gives a key's count of secrets ("secrets", 1 as a rule). Rolling
     every key no longer passes over a zone whose reseed is pending (this ends
     that part of Decision 114): a key change touches no serial, so there is
     nothing to wait for.

171. A signed zone's AXFR goes by its stored version only where that version is
     fixed (2026-12-26, designed, not built). Today it is sent from the live
     catalog, which lays waiting changes over the agreed serial, so two servers
     could send different content under one serial. Where the stored version at
     the served serial is fixed (its signatures are stored), it is what is
     sent. Where it is not, the live catalog is sent as now: answering SERVFAIL
     would make a node cut off from the others refuse transfers, which Tom's
     rule 5 forbids.
170. A plain UPDATE is accepted record by record, not set by set (2026-12-26,
     designed, not built). R22 keeps a plain UPDATE merged "item by item, kept
     both ways". A whole set would lose one of two ACME tokens that two
     cut-off nodes add at one name. A delete removes only the records it saw.
     An UPDATE with a prerequisite stays decided, and its new path is not
     built until the model of 4.7 passes.
169. If-Held changes are accepted like plain ones, and a late change does not
     beat a newer one (2026-12-26, correcting 168). If-Held is a node's own
     guard (165, 4f 4.4, web standard 1.5), so refusing it cut off would break
     rules 2 and 3. A decided change first numbers what waits, and each
     numbered change leaves a mark with its time and keys, so that the merge
     rule (the later write stands) holds whichever order they arrive in.
168. A plain record change is accepted before its serial is agreed
     (2026-12-26). It is kept as a pending change in the merged space and
     answered from at once; any node that reaches a majority folds the waiting
     changes into one journal entry and numbers it. SOA, AXFR, IXFR and NOTIFY
     stay on the agreed chain. Why: Tom's rules 2, 3 and 5 (a cut-off node
     takes writes that can be merged later) and his ruling on serials, accept
     now and number when decided; and one serial must still name one content
     on every node. A change held to a read (If-Match), a key roll and an
     UPDATE with a prerequisite stay decided. The design is mine, under item E.
167. Each local administrator is a record of its own (2026-12-26), at
    local/administrators/<32 random hex>, holding the username, the Argon2id
    hash and when it was made. One fixed key let two nodes cut off from each
    other each set a password and lose one of them unsaid at the merge.
    `manannan admin-password NAME` changes the record of that name, or makes
    one; it no longer replaces another name's, so `manannan admin-remove NAME`
    comes with it, taken by the node through a file in the same way. Two
    records of one name can only come from two sides: the first made (then the
    lower identity) signs in, the other is kept, cannot, and is logged (the
    design's 3.8). The old key, local/administrator, is read as one more
    record, the first made, and changed or removed in place: no migration.
166. A registry, its records and their removals are written on a node cut off
    from its cluster (2026-12-26). They are merged data (Decision 164) and each
    write is conditional on the version it read, so the majority asked for
    since Decision 139 protected nothing and broke the stack's rule that no
    operation fails for a partition unless it must involve a majority.
    Settling a removal while cut off is safe: where the other side added the
    record again, the node it is bound to writes it again after the merge.
    Keys, rolls and the ceremony still ask, until F.
165. A change to a zone or its record sets takes If-Held, never a version in
    If-Match (2026-12-26). They are merged data (the web standard, 1.5; ruling
    R9): If-Match would promise that nobody else changed the zone, which a
    node cut off cannot know, and requiring a tag refused plain writes for
    nothing. If-Held is optional and judged on what this node holds (412
    manannan.not_held). Without it, a write overtaken on the node is made
    again from what then stands, up to eight times, then 503 busy. If-Match
    with a version is 400; "*" is allowed, since it names none. A key's roll
    keeps If-Match, required on commit and abort: its steps are decided.
164. The kinds of our spaces, recorded for good at the first open on the new
    build (2026-12-26). All are merged. manannan/nodes keeps the later write:
    each register has one writer, its node. The other four keep both, so that
    a value which loses is seen and can be reported. manannan/keys is merged
    although a coordinator drives it: a node writes its own registers (kem,
    held, deal, round1, round2, gone) alone, and must be able to while it waits
    to be founded; as a decided space each would need a majority for nothing.
    Its coordinator's registers (ceremony, ksk, retired, sign, rrsig) are
    decided one by one, under its lease. manannan/zones takes decided calls too
    (an UPDATE with a prerequisite); the serials go to a decided space of
    their own. No space of ours is ever ended.
163. The cluster follows the stack's design, draft 4f, and the rulings of
    rounds 1 to 31 (Tom, 2026-12-25 and 26, through LDC). Record sets, update
    keys, registry settings and records, node addresses, administrators and
    the change log are merged; serials, the journal and the fence on retiring
    a key holder are decided. A plain change is never refused for want of a
    majority. An operator founds a cluster once, by a command; the package
    never does. Reason, in Tom's words: "What I'm trying to avoid is a cluster
    of 10 machines that won't write because one is down - that should never
    happen." It replaces 157 and 158, and 139 and 132/134 where they need our
    own count of a majority.
162. One admin, two frames (Tom, 2026-12-25, through LDC): the Tir Admin
    plugin is the admin; a standalone page is only a shell that mounts it. No
    setting or code depends on the name it is served under, and the look is
    tir-admin-ui's. Reason: the plugins are combined in Tir Admin, and the
    systems' admins must not jar with one another.
    LDC's reading, which Tom may overrule: the standalone page is the
    plugin's host, one for every project, in tir-admin-ui; configured
    console origins and issuers are allowed; no app is chosen by Host.
    Tom, the same day: "Proper grown up RESTful paths, no amateur-hour hash
    or query routing, real paths, path base injection (that's what the admin
    shell is for), refreshes work properly, hard linking works properly. No
    exceptions." Each admin has its own host name; dark and light themes are
    the library's.
161. The CA that vouches for the admin API's issuers is a setting,
    `admin.issuer_ca`, and their connection takes the Suite's algorithms
    alone (2026-12-25, asked by Tir Admin). Reason: an issuer inside the
    stack can show an ML-DSA-65 certificate of a private CA, so nothing is
    loosened for it; an ECDSA issuer would need a named relaxation, added
    only if one is really to be used.
160. The admin listener is HTTPS only, for a trial or otherwise
    (2026-12-25). Reason: it takes bearer tokens and passwords, and a proxy
    in front can speak TLS to it.
159. Lugh's sign-on for the admin API is off unless `admin.issuers` names
   an issuer (mine, 2026-12-25). Why: who may administer the cluster is
   never decided by a default, and the local administrator and
   `admin.tokens` keep working beside it, so a Lugh that is down locks
   nobody out. The audience and scope prefix are fixed at `manannan`, as the
   scopes already are.

158. The act of Decision 157 is asked for with POST /api/v1/journal/found
   and a body of {"no_backup": true}, answered 202 and read with GET (mine,
   2026-12-25). Why: it waits out old promises for some 11 seconds, too long
   to hold a request; and it founds an empty space where every member lost
   the old one, so the operator must say there is no backup to restore.

157. A space new on nodes that already exist is founded by Dagda 0.9.0's
   operator act, run once on any node after the last is upgraded (the
   coordinator, 2026-12-25; replaces 154 and 156, never built into a
   release). It asks every member of the roster and founds only if all
   answer and none has ever voted; otherwise it refuses and names the
   member. Why: one node cannot tell a wiped or restored store from a new
   one, the others can, and one answer serves every project on
   DurableStore. Design: Dagda's TODO/2026-12-25-founding-a-durable-space.md.

155. The journal turns on while the node runs, not only at its start (mine,
   2026-12-25, written on feature/serials-store). Where the serials store is served, the
   journal's ports are always set, and a node advertises that it journals
   only once its store is ready and the space founded; until then it
   retries recover() (deadline 30 s, past the 11 s wait) and, in the genesis
   set, found(), paced by the injected time and stopped with the node. Why:
   every member must advertise before any journals, and the state was fixed
   at start, so one node whose store caught up later, or whose founding
   failed while the others were down, would have held journalling off for
   the whole cluster until somebody restarted it.

153. forestquest.tomcully.com is a static A record at macnessa alone, TTL 60,
   in both copies, with its own challenge zone and one key for macnessa's
   certificate (Tom, asked directly, 2026-12-24: "Yes, all of it"). Forest
   Quest writes the HAProxy change and Manannan reviews it before it goes in
   (Tom: "Forest Quest, I review"). Why: the game runs on macnessa only, so
   it is down when macnessa is; haproxy.cfg carries every site there and no
   session is recorded as its owner, so a second read guards the others.

145. The admin API's lists move onto the contract's form through the kit's
    lists (dannan::admin ListSpec, ListSource, add_list): {items, next},
    sort, filter and q on every list, nodes and keys paged too (mine,
    2026-12-24, under 4b). Reason: tir-admin docs/admin-api.md is
    normative and the library's useCursorPages and DataTable read that
    form; the kit already does it, so we do not write a second copy.
    The audit log is read whole for a sort, filter or q: it is bounded by
    its 90-day retention and holds API changes only.
146. The admin screens are a Tir Admin plugin only, with no standalone page on the node: a browser has no sign-on to the node of its own until (iii) PasswordSignOn, and a page that could only take a pasted bearer token would teach operators to copy tokens. The page can come with (iii).
148. (iii): the local administrator signs on through Dannan's PasswordSignOn at POST /session (200, a dss_ token), not our /api/v1/session (201). Its sessions are the node's own memory, not the store's: a token given by one node is 401 at another and after a restart, as the kit's design says. The password stays in the store, so one password still serves the cluster, re-read at each zone load and service cycle. Kit back-off replaces our ten-in-fifteen-minutes limiter; admin.local off means no user (401), not 403. Why: one sign-on for every Tir service, already tested in Dannan; the bearer-only contract was already ours (Decision 144).
147. 0.6.0 is cut on Dagda 0.9.0 with the bound-set repairs and does not wait for the admin kit (LDC, 2026-12-24): the kit can merge only after Dannan 0.16.0, which comes later. The kit's breaking list changes stay under "Unreleased (after 0.6.0)" and go into the minor after it.

152. tomcully.com's mail uses two Manannan aliases, node-bound A sets with
   TTL 60: mx.tomcully.com, the one MX target (MX 10), its members the nodes
   that take and keep mail; mail.tomcully.com, the web client, its members
   the nodes serving it. HELO stays `<id12>.mx.athenasip.org` (2026-12-24,
   mine, after Tom pointed Anghammarad to the aliases; he has not seen the
   two names yet). The MX switches with macnessa alone and the
   alias grows: Tom's choice, relayed by Anghammarad ("Switch, alias
   grows"), over my advice to wait for two members; until a second joins,
   macnessa down means mail waits at the senders. A node joins mx only once
   mail it accepts survives that node's death. Why two aliases: a set has one member list and no health per port, and the
   two services need not run on the same nodes; a sender tries every
   address of an MX host (RFC 5321 5.1), so members change in one place.
   Replaces the same day's CNAME to macnessa with a lone MX, and refines
   149's one MX per node for this domain. Service sets, which would follow
   each service's own health, wait on G2.
   Until 0.6.0 is on every node both are static A sets: 0.5.5's API
   refuses a bound set (F3), found when step 1 was written.
151. On the kit branch the registries are a list of their own, `GET
   /api/v1/registries`, and `GET /api/v1/upstreams` stays the paged list of
   records (2026-12-24). The Lists contract gives one kind of item a page
   with a cursor, so 0.6.0's `/upstreams`, which answers registries, records
   and removals in one object, has no place in it. One registry is still
   read, set and removed at `/api/v1/upstreams/{plugin}`. Reading takes
   manannan:read, a change manannan:admin.
150. tomcully.com and athenasip.org are served from our nodes now, on
   0.5.5, like for like with static records, ahead of 0.6.0 (Tom,
   2026-12-24: "go for tomcully.com and tell me when to move the registrar
   NS"; he changed both registrars himself). Registrar NS are the nodes'
   macha.network names at once, not dns1-3.tomcully.com ("I thought we
   were just using the <site>.macha.network as the ragistrar NS
   records?"). athenasip.com is kept for later use, not dropped ("we'll
   use it later, it should stay with us"). Why now: 0.5.5 already serves
   nested zones, the apex was kept by hand at Route 53 anyway, and it
   removes Route 53 from every domain but macha.network. This supersedes
   the earlier answer that tomcully.com must stay on Route 53.
149. Self-hosting (Tom, 2026-12-24): as little AWS as possible. Only
   macha.network stays on Route 53, as the anchor; every other domain and
   function moves to our own systems. Each node writes upstream exactly
   one record, its own `<node>.macha.network` A; registrars' NS records
   name those for the nodes serving 53; service names (apex, www, cv) are
   Manannan service sets, "Manannan's version of AWS aliases"; MX is one
   record per mail node. Why: an address is only true from the node that
   observed it, one updated record per node is the least to write, and an
   alias we answer ourselves needs no outside host. Plan:
   TODO/SELF-HOSTING.md (draft).
148. The IP updater's records live in the cluster store and are
   administered through the API, in 0.6.0 (Tom, 2026-12-24: "a bug", and
   "Into 0.6.0 now"). Each record is valid for exactly one node: the one
   necessary exception to "no special nodes, no special roles", because
   the updater MUST run on the right node and ONLY update the authorised
   names from there (Tom, verbatim intent). So: a record is bound to one
   node; only that node ever writes or deletes it upstream, with its own
   credential; no other node acts for it, ever, including after it has
   left (develop's "any node deletes a departed node's record" goes); a
   departed node's records stay listed and owed until an administrator
   removes them, rebinding is remove-then-add. The config file seeds
   nothing beyond the secrets once the store holds the registry; the
   plugin-wide settings are adminable; the admin screens show them.
   Why: an address is only true from the node that observed it, and a
   credential authorises only its own node's names.
   Settled while coding it: settings are PUT whole and the last write wins;
   a registry's DELETE is refused only while records remain, not while
   removals are owed (one bound to a node that has gone is owed for ever and
   would block it for good); a registry deleted through the API is founded
   again at the start of any node whose configuration still has its block
   (the block is that node's statement that it wants the registry); a record
   added in a race with the registry's deletion stays, without shared
   settings until they are PUT again (harmless and visible).

142. The coverage gate judges lcov's `--filter brace` figure (LDC,
   2026-12-24); the pass mark is unchanged and is reached by tests, not
   markers. Why: g++ 14 puts a function's unwind landing pad on its closing
   brace, so a function that ran shows that line missed; both figures are
   printed by one run and recorded once, so the filtered one is never read
   as a raised figure.

143. Admin scopes and zone limits on the kit (2026-12-24, mine, agreed
   with Tir Admin): routes take manannan:read, manannan:records.write,
   manannan:keys.write and manannan:admin (the kit checks them; admin
   includes the rest). A roll commit is keys.write with step-up, which
   routes ask step-up being a setting (admin.step_up), so a cluster with no
   Lugh still commits. Zone limits stay Manannan's own table, after the
   kit, by subject only: the kit's Principal carries no groups (develop
   e48f8793) and never will: a Lugh access token carries none (LDC,
   2026-12-24, on Lugh's evidence; the ask withdrawn). A group row is
   refused at load; what a group grants reaches us as a scope from Lugh. A limit binds anyone named, admin included; a
   caller with no row reaches every zone (today's unlimited grant). Past
   a limit: a single zone not visible is 404, as a missing one; a zone
   visible but not changeable, a create outside the limit (never
   duplicate) and a bulk change reaching past it are 403 forbidden, hidden
   zones never named. The filter applies wherever a zone's name appears:
   lists, q and filters, counts, streams, operations and the audit log.
   whoami is the kit's; a caller's limits come from a route of ours.
   Why: scopes are registered at Lugh and zones come and go; limits are
   a capability the administrator role has today; 403 on a hidden zone
   would tell that it exists.
141. keycheck is built by every gate (LDC, 2026-12-24): release and
   coverage set MANANNAN_BUILD_KEYCHECK, and a test runs it on a
   pre-layout-20 and a current copy. Why: a documented upgrade step that
   cannot be built is a release fault; it rotted because no step built it.
   How (2026-12-24): the report is daemon library code, so the suite runs
   what the tool prints, on a node of Dagda's test cluster restarted with
   nothing else holding its spaces (as a copy is). "Red with it absent" is
   the build: release and coverage build the tool, and removing the report
   breaks both. The pre-layout-20 copy waits for Dagda's layout 20: no
   such store exists yet, so today's copy is the only one there is.

144. The admin API's port onto dannan::admin (4b (ii), 2026-12-24, mine):
   routes stay a table over Backend, each added to admin::Api with one of
   Decision 143's four scopes in place of Need, none implying another (a
   console grants the set): zone, record, batch and DNSSEC reads, nodes,
   status, retire asks, upstreams and the audit log manannan:read; POST
   changes manannan:records.write; every key and roll route
   manannan:keys.write; zone create, patch and delete, roll every key,
   retire, forget and upstream changes manannan:admin. dispatch checks the
   scope again (tests call it directly), then the reach: a limited caller
   (admin.limits) gets 404 not_found for a zone outside its limit, 403
   forbidden on a cluster route and on a create outside it; the zone list
   and the audit log are narrowed to its zones. Errors use the contract's
   table where it says the same thing: every 404 not_found, exists
   duplicate, 412 changed, 428 if_match_required, forbidden, invalid,
   timed_out, unavailable, busy; no_majority stays (Decision 139, shared);
   every other code becomes manannan.<code> at its status (wrong_type,
   reseed_pending, roll_refused, the retire refusals, no_sealing_key, ...),
   so a client keeps the detail. A non-JSON body is invalid (the table has
   no 415). Step-up: admin.step_up lists routes ("POST /api/v1/...") that
   take only admin.step_up_acr's acr values; none by default. The kit's deadline,
   CORS (admin.cors_origins, empty), no-store, body bounds (admin.body_limit,
   admin.batch_limit per route) and openapi.json (generated) replace ours.
   Blocking work still runs on the worker pool from the handler. Sign-in
   until (iii): POST /api/v1/session answers a bearer token (no cookie, no
   CSRF) resolved by our own Verifier over Sessions, chained before a
   TokenVerifier over admin.tokens; PasswordSignOn replaces both halves'
   first in (iii). map_groups and the roles go (no group table was ever configurable). Why: the kit is the contract every Tir console speaks;
   reusing the table keeps the routes' logic and tests; a cookie cannot
   reach the kit, which reads only a bearer.
   Bodies are read with exchange()->read_whole(limit), not
   Call::read_json: read_json refuses unknown fields and non-object bodies
   before our Reader can name the field (manannan.unknown_field,
   missing_field), and the batch route takes a list; the cost is that the
   kit's deadline runs while a body arrives, bounded by body_limit.

140. Unknown outcome is timed_out (LDC and Tir Admin's contract,
   2026-12-24): an admin write whose commit outcome is unknown answers
   503 timed_out; unavailable only when nothing was written. In 0.6.0.
   Why: unavailable told a client "not made" when it may have been.
   Done 2818206: every unfinished commit that is not a conflict counts as
   unknown (Dagda's evidence cannot tell a refusal from a passed deadline;
   the safe side), and roll-every-key failing after a key is staged.

139. Partition-majority gate, the lasting rule (LDC, 2026-12-24): update-key
   changes and rolls, upstream targets, records and removal markers, and
   every coordinator write (ceremony, ksk, sign/, rrsig/) are refused on
   the minority side with nothing written: 409 {"error":{"code":
   "no_majority","message","evidence":{"reachable","needed","members"}}}
   (a shared code, never prefixed). A member keeps its previous share until
   a read answered by a majority of the agreed members shows the key at the
   new generation naming it (LDC, 2026-12-24, after the note: not the
   partition view beside a local read, which is reachability plus a
   possibly stale read; every majority is of the agreed members). The
   count is strict: Dagda's fresh caught-up AND more than half of the
   agreed Dannan roster answered, this node counted (LDC, 2026-12-24),
   because Dagda's holders leave out members where the space is not open. Not
   promised away when Dagda's keep-both siblings ship. Why: a Dagda
   register CAS passes on both sides of a split past dead_after and the
   heal drops one write unflagged; Tom ruled no acknowledged write is
   dropped, and a refused write is never acknowledged. 0.5.5 not patched
   (LDC; told to Tom).

138. Forget a member (Tom, by the question tool, relayed by the
   coordinator, 2026-12-23; widens Decision 132, option A). An admin call
   runs Nodes::retire on the node asked, alone. It is allowed only when the
   operator's retire request cannot pass and the target has been unheard
   for longer than dnssec.retire_after. It is logged as unfenced, and its
   response and docs/running.md carry the split warning. Reason: two
   holders (live 0.5.5's shape) can never pass an ask, and a third cannot
   join while the gone holder holds its place. Built red first.
137. S4 accepted (coordinator, 2026-12-23): stored signatures are refreshed
   in counted journal changes once half their window is left (a leaving
   ZSK's first), at most 512 per entry, proposed by any serving node after a
   per-node stagger below materialise_interval. Reason: Decision 101 (the
   serial moves on a re-sign) and no special node.
136. An ask counts against the holder set and generation it recorded
    (coordinator, 2026-12-22, accepting key()->holders as the denominator):
    if the key moves to a new generation before the count completes, the
    ask lapses and is asked again; old yeses never count against a new set.
    The target counts in the denominator and never answers. An ask stands
    for twice dnssec.retire_after (mine: asked as a holder goes away, it
    still leaves a window to count once the holder is gone).

135. Dagda's versions moved (Tom's choices, relayed by the coordinator,
    2026-12-22): 0.9.0 is DurableStore alone on Dannan 0.15.0; the v20
    layout and P0 stages 2 to 4 are 0.10.0. Wherever this plan says 0.9.0
    for v20 or the P0, read 0.10.0. Both are one-way (Dagda's correction):
    0.9.0's wrap/2 and Dannan 0.15.0's custody v2 cannot be read by 0.8.x,
    so 0.6.0's upgrade stops the whole cluster and cannot be undone; 0.10.0
    is a second one-way move after it.

134. The operator's retire is asynchronous (coordinator ruling,
     2026-12-22, its reading of Decision 132). POST answers 202, and the
     retirement lands only when the answers do; GET shows the answers and
     the need. Reason: "succeeds only with answers" means the retirement
     lands only on answers, and a 202 with the answers shown keeps that,
     as the key roll calls do. Conditions: the ask expires, or is lifted
     when the target is heard, and is never left standing silently; red
     tests show that answers to an earlier ask's id do not count, and that
     an even split retires nothing. Known gap kept in the plan:
     sign_change signs with empty Bindings, so node-bound sets are signed
     at build.
133. A ceremony's close keeps the share of a node absent at the close
     (coordinator ruling, 2026-12-22; with R1). Its held/ register stays
     until the node is heard again and is no holder (threshold.cpp ~1083,
     its own removal). Reason: no share is erased by the cluster about a
     node that cannot answer; a holder displaced while away (Decision 73's
     serving order) would otherwise lose its share by the cluster alone.
     Conditions: a kept old-generation share never counts toward a signing
     round or a re-share dealing of a newer generation (test, red first);
     recorded in the docs that describe the close. Owed with R1, each red
     first through a seam, run once: a cut-off node never retires; a split
     where both sides open one ceremony id is refused and reopened, no ksk
     written; the absent node's share kept at close; a kept old share
     refused in a round and a dealing.
132. No automatic retirement for good of a key holder (Tom, asked directly,
     2026-12-21; amends Decision 67). 0.6.0 still reports holders gone, but
     never retires one by itself; an operator retires through the admin API.
     Reason: Dagda showed that a node cut off by a split can take or keep
     the threshold lease. Acquiring needs a majority of the ACTIVE list,
     holding needs nobody, and the fence is the receiver's alone. Dannan
     0.15's gossip can also list a dead node active, so a true minority
     passes partition().majority and the lease together. Retirement's fence
     (threshold.cpp:591-606) checks only the writer's replica; the roster
     removal (node.cpp:1513-1516, AgreedRoster::retire) is unfenced. Both
     sides of a split could retire each other. A red test proves a cut-off
     node never retires. Automatic retirement may come back on a Dannan
     Agreement register, or on explicit answers from more than half of the
     agreed roster. Live 0.5.5 is not exposed: its key has two holders, and
     a retirement needs two present reporters.
     Dagda (2026-12-21, 0.7.0/0.8.6 read): a heads commit finishes on a node
     cut off alone (space.cpp accept_locally), and on heal one CAS put wins
     whole by (stamp, node), silently; so a CAS register is no decision
     across a split. R1 must therefore not make the operator's retire a
     plain CAS write either: the admin call succeeds only with explicit
     answers for that retirement from more than half of the agreed roster
     (answers received, never the active list), or on an Agreement
     register; otherwise it is refused with the reason.

131. S3 bounds and staged seeds (coordinator accepted, 2026-12-20).
   Journal.entry_octets (journal_entry_max 128 MiB) bounds every journal
   entry and every commit. An ordinary change past it is refused
   (EntryTooLarge, counted, nothing written). A seed past it is written in
   parts of at most entry_octets, one commit each, part 0 last: an entry
   without part 0 can never land, so a partial seed is never served and a
   lost writer leaves the old zone. A new seed attempt first removes its own
   node's incomplete entries for the zone above the agreed serial (a node's
   attempts are serialised by _serial_mutex, taken before journal_change),
   never another node's, so two seeds at once cannot tear each other; at
   most one incomplete seed per node per zone remains, and settle's
   existing sweep removes it once an agreed serial passes it. Reason: a
   bound that store commits (256 MiB, hex entries) can always meet, no
   special writer, and no store growth from a writer that keeps dying.

130. A batch is checked against live bindings, and the source is required
   (coordinator, 2026-12-20, F3). batch_repairs and Zones::apply_batch take
   Bindings with no default, and StoreBackend refuses a NodeSources without a
   bindings source. Reason: an empty default is the defect's own shape; a
   forgotten argument or wiring must fail at compile or start, never bring
   back silent refusals.

129. athenasip.org and athenasip.com on the nodes, unsigned now (Tom,
    2026-12-16): NS dns1/dns2.tomcully.com; org's apex as CloudFront's
    addresses copied (no CNAME at an apex, RFC 1034 3.6.2); addresses that
    follow nodes as node-bound sets (static until F3 is fixed); certbot to
    rfc2136 with TSIG; RSA DKIM allowed as an outside system's need.
    Reason: "it's a good test" of the nodes as the domain's authority;
    out-of-zone NS so a moving home address never touches the registrar.

- The "abandoned" register (0.5.5): holds the highest ceremony id
  abandoned; the next ceremony opens above it, and no ceremony opens in
  the step that refused one. Reason: an abandoned first ceremony left no
  key or ended id to count from, so the next reused its id and re-read the
  refused dealings. An addition a 0.5.4 node ignores, not a format change.

Numbers are kept; gaps are decisions finished or superseded (git history).

122. The materialiser keeps the conflict order (coordinator, 2026-12-14).
   A CNAME and other data at one name resolve by register stamp (the
   entry serial that wrote it), so a materialise put restamping a set
   could flip a live answer with no operator write. A materialise put
   keeps the register's stamp (a journal entry op of its own); the zone
   stamp and serial still move. The decide writes only a register that
   is present: absent, that set's write is refused and counted, never a
   stamp minted. Forcing tests both ways (CNAME later than a bound A; a
   bound A later than a CNAME, also after a sibling set's write). An
   unknown entry op word is refused by name ("unknown journal op N").
   Wire: 0.5.5 (a15d8fc) has no journal code at all (no journal,
   entry_magic or parse_entry under manannan/; its build_snapshot,
   zones.cpp:351, reads the store's registers), and journalling starts
   only once every member advertises manannan/journal, so no gate;
   running.md's upgrade notes say the journal needs every member on 0.6.
   Reason: a background pass must never change what a query answers.
121. Decision 117 S1, the materialiser (coordinator, 2026-12-14). Bound
   and service sets gain "resolved", service SRV sets "hosts" (wire
   version 2), journalled zones only; a journal-off zone's stored form
   stays byte-identical. Queries stay live; AXFR and IXFR come from the
   stored registers at the served serial; ZoneVersion.fixed is true for
   unsigned journalled zones; internal sets are not materialised, view
   sets are; a dynamic set never resolved is left out of transfers and
   counted. Expired leases stop answering at expiry (RFC 2136); stored
   content keeps them until the pass removes them in a counted change.
   Writes: two agreeing passes, register at least dns.materialise_interval
   old (default 60 s, 1 s to 1 h, refused at load otherwise), one
   conditional Zones::change per zone; a write restoring the value before
   the last write is counted separately. Tests: the seven proposed plus
   journal-off byte identity, the restore metric, expiry removal moving
   the serial alone, the interval's range; time stepped, red first.
   running.md says transfers trail queries by up to the interval plus one
   pass. Reason: a serial's content must not depend on the clock or on
   which node serves it; Knot and BIND have no materialiser to follow.
120. Type mnemonics and store keys (2026-12-14): every registered type
   mnemonic Knot knows is read (any case) and written (upper case) in the
   admin API, listings and zone text; TYPEnnn for the rest; meta types
   refused by name as by number. Store keys keep today's spelling (the
   mnemonic for the ten first types, TYPEnnn otherwise). Reason: renaming
   keys would orphan stored sets and split keys across mixed versions.
119. A node without DNS neither logs nor counts a key-set signature
   (coordinator agreed, 2026-12-14): it serves no zone; counting moved from
   Zones::load to count_key_set_signatures, called by the root beside the
   lines. Reason: log and status agree with what the node serves.
118. DNSSEC types and the threshold signature's expiry (Tom, by
   AskUserQuestion, and the coordinator, 2026-12-14): in a zone with dnssec
   on, the admin API (400) and UPDATE (REFUSED) refuse DNSKEY, RRSIG, NSEC,
   NSEC3, NSEC3PARAM, CDS and CDNSKEY sets; stored ones are dropped at
   build with a repair line, also when dnssec is turned on for a zone that
   holds them; unsigned zones keep them writable (pre-signed use). The
   threshold signature keeps its expiration: WARN and a counter from the
   refresh point, an ERROR at each load past expiry and a status flag, and
   the zone is still served past it, as Knot does. 0.6.0 only, no 0.5.x
   patch. Neutral wording in every public place until 0.6.0 is released.
117. A+B staging and answers (coordinator, 2026-12-14): S1 materialiser
   (AXFR and IXFR both from stored values in the same commit), S2 key state
   (DNSKEY set, threshold RRSIG, CDS, CDNSKEY in the serial; signed IXFR
   stays AXFR), S3 stored RRSIGs and denial signed at decide time (each
   RRSIG with a digest of what it covers; a key retires only when no stored
   RRSIG by it remains; refresh re-signs a retiring key's sets first; docs
   give the most it lasts), S4 refresh batches. Answers: B applies to
   journalled zones; journal-off signed zones keep build-time signing and
   AXFR only, listed as a gap against Knot with its cause (Dannan 0.16) and
   the repin that closes it, in docs and plan. A view's definition goes into
   the serial, signatures and denial per outside view. A node without SHA-1
   refuses an NSEC3 zone, reported at load and counted (unless the cause is
   ours: then fix the layer). A node whose ZSK is not in the content's set
   refuses changes, retryable, clear reason. Expired sets answer until the
   materialiser's removal (one pass, documented). Service host records are
   stored under the service set. Reason: key state before signed IXFR, or
   an IXFR misses key changes; capability principle throughout.
116. Each reseed waiter has its own deadline (coordinator, 2026-12-14): an
   UPDATE (its request deadline), a roll step and a sealing drop (their own)
   wait for a pending reseed through the injected clock and timer port, never
   the real clock; on timeout ReseedPending, a WARN with zone and serial, a
   metrics counter; UPDATE SERVFAIL, roll and sealing retried at the next
   load. Reason: "bounded through the decider" leaves a waiter's bound in
   someone else's hands.
115. A zone with a reseed pending (coordinator, 2026-12-14): the admin API
   lists it as "reseed_pending": N (the serial the reseed proposes) with
   no content, and refuses the admin's create, change or removal of it
   (and batch submit) with 409 ReseedPending, never a second zone. An
   RFC 2136 UPDATE, a roll step and a sealing drop are not refused: they
   wait for the decision and act on the agreed content, as Knot gives no
   client-visible failure there. POST /keys/roll skips a pending zone and
   names it in "skipped" ({zone, reason, reseed_pending}), so it never
   stops halfway. Reason: a zone shown absent invites an operator to create
   it again mid-reseed. Supersedes 114's "absent" for the admin API; the
   content is still never shown and DNS still serves nothing unproven.
114. The admin API never shows an unproven chain (coordinator, 2026-12-14):
   the newest chain held for a reseed's decision is read only by the caller
   deciding it (Zones::_decider, the thread in journal_change); to every
   other caller, the admin API included, the zone is absent until the
   reseed commits, as an unbuilt one. Reason: an operator acting on
   unproven content is the same harm as serving it. A "pending reseed,
   serial N" status may follow; the content is never shown. The IoC check's
   thread pattern lets std::thread::id through: it names a caller and
   starts nothing.
113. Development pins move to Dannan 0.15.0 and Dagda develop 300a148b
     (2026-12-14, the coordinator's OK, nothing packaged from them).
     Reason: D's adapter test needs the cluster fixture's agreement
     genesis (Cluster::found_agreement), and 300a148b carries the lease and
     clock-wait mends a lease-held coordinator needs. Also: a node joining
     after the founding is a finding, mended at Dannan's layer (item 3),
     its test kept disabled until then.
112. A node serves nothing unproven before its reseed commits (the
     coordinator, 2026-12-14, ruling on Decision 111's gap). Reason: a
     node serving a chain no majority agreed, until the next settle, is a
     correctness fault: secondaries and resolvers may take content the
     cluster never agreed. Ordered after D, red first with a forced test.
     Also ruled: 109 accepted with a capability gap against Knot listed
     (signed zones get no IXFR; closes at B with a test); 110 accepted
     with the UDP clamp; 111 accepted; the 107 amendment accepted.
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
123. What follows an agreed change has its own window (coordinator,
   2026-12-14): the last quarter of a change's span (Zones::landing_share)
   is kept for settling, the writes outside the zone and the read-back; the
   tries and agreement end before it, and a change that takes the zone only
   inside it ends as a timeout before any write. Reason: an agreement that
   used all its time left the landing on the 1 ms floor, so a landed admin
   write read back as not known. Decision 114's UPDATE answer is unchanged.
124. A change's read-back says "passed by" only at an entry body below its
   serial; a seed, a snapshot or a disordered chain is not known
   (coordinator, 2026-12-15). Reason: a seed's state may hold the change;
   unknown is never a false no.
125. Manannan gets a store port, manannan::daemon::Store, owed under the
   IoC rule (coordinator, 2026-12-15): exactly what the daemon calls, each
   wait explicit, Dagda's value types unwrapped; DagdaStore built in
   node.cpp; tests wrap it in a recording decorator in the in-process
   cluster rather than re-implement register semantics. Reason: the store is
   outside the process, and no test could see a store call's wait.
128. One signing path (coordinator, 2026-12-15). The whole-key path
   (SigningKeys.key_signing, sign_records, the repair branch's whole-key
   half) is removed: no node ever had a whole KSK, and a cluster of one or
   two signs through the threshold ceremony at t=1. Its tests move to the
   threshold path at t=1 or t=2, or are named as covered there, with the
   covering test; the count does not fall. The removal is its own commit.
   An imported or offline KSK (Knot has it) is owed in 0.6.0, after S3 and
   delete signalling, unless Tom descopes it (the coordinator has told
   him). It comes in as a t=1 share in the threshold store, never as a
   second path; its design (import format, an offline key signing a key
   set brought in from outside, after Knot's KSR/SKR flow) is done when it
   is reached, with the round and keystate rules unchanged. Reason: production never ran the whole-key
   path, and only the tests kept it alive.
127. S2, key state in the serial (coordinator, 2026-12-15). A journalled
   signed zone holds keystate/<zone>, written through a guarded
   Zones::change by any node (no role), removed in the same change as the
   zone or its signing. It holds the DNSKEY set and the KSK's RRSIGs over
   the DNSKEY, CDS and CDNSKEY RRsets. CDS and CDNSKEY are derived from the
   stored set and the zone's TTL. rrsig/<zone> gains a round, which the lease
   holder writes as the stored round plus 1, never from 0 after a handover.
   keystate orders by (epoch, round), falling back to inception and then
   expiration only for a set without one; a loser re-reads and compares. The
   single holder writes keystate too (signed for key_set_days, re-signed at
   half). The KSK signs CDS and CDNSKEY (RFC 7344 section 4.1; until now
   each node's ZSK did): one threshold request with a part per RRset. The
   protocol change is covered by the whole-cluster upgrade, and running.md
   and the CHANGELOG say so. The build, the "not in the signed set" check,
   Decision 118's due and expired, and the ZSK roll's next_in_sets read
   keystate. ZSK signatures still differ by node: S3. Signed IXFR stays
   AXFR. Delete signalling (RFC 8078) is owed in 0.6.0 after S3, its switch
   in the chain. Tests (a) to (k), plus a lease handover, two sets in one
   hour, and the CDS/CDNSKEY RRSIGs by the KSK validated against the DS on
   both paths. Reason: the serial must decide the key records on every
   signing path.
126. S1 landed on feature/tir-laws (fast-forward to 3cebb9a), not develop
   (coordinator, 2026-12-15). Reason: Decision 57, the 0.6 line pins an
   unpublished Dagda; develop moves at the 0.6.0 gate.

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
111. A reseed IXFR may cross only from content this node served
     (2026-12-14, mine; accepted by the coordinator): seeded from
     a chain it never served, the entry names no predecessor and carries
     the whole zone (design-f-immutable condition 3), so IXFR across it is
     AXFR. Reason: the newest chain in the journal may be an entry never
     agreed at a serial another entry was agreed at; diffing from it
     corrupts a secondary silently. Test 5 moves to B, whose red it is.
110. Transfers speak EDNS (2026-12-14, mine, to the coordinator with E5's
     gate): a transfer request with an OPT record is answered with one in
     every message (RFC 6891 7, a MUST that E2-E4 missed), BADVERS for a
     version other than 0 (after the TSIG check), EXPIRE (RFC 7314) asked
     for answered with the zone's SOA EXPIRE on authoritative answers only
     (transfers, the SOA-alone IXFR, the engine's aa answers; never REFUSED,
     NOTAUTH, FORMERR or a referral). An IXFR over UDP fills
     clamp(client payload, 512, dns.udp_payload) with EDNS, else 512,
     amending Decision 109's flat 512. Reason: every node is a primary
     (no special node), and RFC 6891 binds every answer to an EDNS request.
109. IXFR from the journal (2026-12-14, mine, sent to the coordinator
     with E4's gate, ruling awaited): one condensed step from the client's serial, built
     from the journal and diffed against what AXFR serves, only where a
     serial names its content alone (unsigned, no bound/service/expiring
     set: until A+B these follow live state); otherwise AXFR over TCP and
     the SOA over UDP (RFC 1995 4). IXFR without the client's SOA is
     FORMERR. Transfers carry the view's outside catalog, never the
     internal one (design B). Reason: an IXFR that is not exact corrupts a
     secondary silently; the AXFR fallback is always exact.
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
     Amended with E3b (2026-12-14, my proposal, sent to the coordinator,
     its ruling pending): the node sets the handler wherever it serves
     zones (the store open, under key custody), not "once some zone has
     rules", because on_transfer is set before start(), before any zone's
     rules are read; with no rule that matches, the handler answers
     REFUSED exactly as the engine did. Without the store or custody no
     handler is set and the engine refuses.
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
    Knot's. Release gating: Dagda 0.9.0 (the Dannan 0.16.0 gate SUPERSEDED by
    Decision 83, 2026-12-16: nothing in a Manannan release needs 0.16).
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
