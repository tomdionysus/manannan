# Manannan: the plan

The current state only. Finished work is in TODO/COMPLETED.md; older plan
text is in git history.

## Resume here

Build cluster back and the pause lifted (2026-12-10, the coordinator
relaying the maintainer: "Continue with everything"). The pair is asked of
Dagda exactly (2026-12-10; Dagda takes it third: after its 0.8.3 and DurableStore): Dannan
crypto-ports 5a52e08 (holds ba71d8a, b4f9240, b0be855) with a Dagda commit
at or after wrap2 8f429dd plus 0.8.3's fix, its seven headers off
steady_time_source(); Dagda to send back the hash, the Dannan commit tested
and its suite count. Dannan's vote-counting partition reading (237b3f2)
changes nothing here: Manannan never calls Nodes::partition() (answered to
the coordinator). Meanwhile: the 0.6.0 items that need no pair (Open items),
each on its own branch off pq-crypto, built against the current pins.
A build Pi without sibling checkouts takes them from
MANANNAN_DANNAN_REPOSITORY and MANANNAN_DAGDA_REPOSITORY (copies of the
local .git stores; build-3 holds them in /root/m220-deps). Done, to squash
onto develop with the rest: 220 (eef3ea0) and 224 (6fa0aac), both pushed,
both recorded in COMPLETED.
LLMS.yaml is done on feature/llms-yaml (78890ba, pushed; 23 kB, valid
against the v1 schema; path and answers sent): to squash with the rest, and
to cut again when its size limit has a figure. Change it in the same commit
as anything it describes (216 changes its build route).
In progress: 216 on feature/link-siblings off pq-crypto, surveyed, nothing
written. The shape: CMakeLists.txt loses FetchContent,
MANANNAN_SYSTEM_DEPENDENCIES, the repository variables and the refs, and
keeps two find_package calls (dannan, and dagda EXACT). The pins and the
build of the siblings move to tools/ (a script that clones each at its pin
from MANANNAN_DANNAN_REPOSITORY and MANANNAN_DAGDA_REPOSITORY, by default
../dannan and ../dagda, and installs it into a prefix under build-ci/,
again only when a pin or the flags change); tools/ci.sh runs it first and
passes CMAKE_PREFIX_PATH. The asan, tsan and fuzz steps each need a prefix
built with their own flags; tsan takes Dannan's suppressions from the
clone. Check first: the version each pin's project() gives against what
find_package asks (0.15.0 and 0.9.0), and that both install their CMake
packages; then debian/rules, tools/build-deb.sh, .github/workflows,
docs/building.md (its package row too), docs/packaging.md, CLAUDE.md where
they name the old way, and LLMS.yaml. Gate: release build and suite on a
claimed Pi.
Next: 225, 226. 219 waits on Dagda (Open items).
Caution (the coordinator): Mimir holds tomcully.com's only live data in
memory on the three nodes until Mimir 0.3.0; never restart two nodes, or
two Mimir services, at once.

Earlier (2026-12-08, the maintainer: "No, you can continue, I forgot"): prepare
the 0.15.0 adoption ungated on a branch off pq-crypto against Dannan
crypto-ports' tip (the required clocks of b4f9240, the Ports commit
b0be855, the TLS Relaxations ba71d8a); repin to Dagda's next pair (0.8.3's
post-heal fix in wrap2) when it lands. The branch is
feature/dannan-0.15-tip (off pq-crypto 06f66f1). Done there: the root
makes Dannan's PosixFileSystem once and hands it to every file reader
(a8cc628); item 1, the TLS relaxations (0d549e6: plugins'
client_options take the root's tuning and their relaxation, the root
builds dannan::http::Client, the admin listener's ECDSA certificate under
admin.browser, tls.relaxations.<name>.refuse documented; ClientRequester
gone). The tip's other changes need nothing more in node.cpp:
run_node_program keeps its signature and builds the Node and its Ports,
and the resolver, HTTP server and listeners already take the root's
clock. The branch is written in full; what is left on it is the compile
and gate, when Dagda sends a pair on the tip (then the fixes the compile
finds, and item 2's repin).
It cannot be compiled yet: Dagda wrap2's headers default to
`contract::steady_time_source()`, which b4f9240 removes (Dagda's plan:
register_map.h, replica.h, collector.h, retention_ledger.h, data_work.h,
durability_domain.h, local_store.h), and Dagda ports onto the tip only in
its 0.9.0. So the branch is written against the tip's headers and
compile-checked when Dagda sends a pair on the tip. Node installs: pin every package
not meant to move and simulate with apt-get -s first (the 0.5.2 install
moved dannan-tools 0.12.4 to 0.14.1 on all three nodes; reported to the
coordinator, no rollback without its word).

On feature/pq-crypto (from develop at 36714a8; pushed to origin and the
forge). 0.5.2 (main 19a952d, tag 0.5.2, develop bb26a65, all pushed),
the stack repin to Dannan 0.14.1 and Dagda 0.8.2, is on apt and the three
nodes run it, each a cluster of one (upgraded 2026-12-08 on the owner's
go). site A's node (renamed the same day) answers DNS
on its four addresses and serves git.tomcully.com, moved from
manannan-dev, which is removed; site B and site C answer
no DNS. The
dependency audit against Dannan crypto-ports and Dagda wrap2 is done and
the plan below corrected by it.

The maintainer's order (2026-12-07, via the coordinator): the single focus
is adopting the latest Dannan and Dagda PQ work. 0.6.0 goes only as far as
Dannan 0.15.0 and Dagda's PQ releases: the repin, Suite wiring, the custody
upgrade, the derive move, the TimeSource, the TLS Relaxations, and what
the repin breaks. Paused: Aonbharr M1/M3/M2, the registrar plugins, the
authentication plugin and dashboard, the KSK-roll routes, and the other
Dannan 0.13 features (item 4). Until Dannan 0.15.0 is on apt, work
against its branch with no gate runs.

In progress: 0.6.0, the P0 post-quantum work (Decision 37) with the C++20
plugins built in (Decision 38). Pins: Dannan's feature/crypto-ports
at ea4a465 and Dagda's feature/wrap2 at 8f429dd, Dagda's tested pair, committed:
release build and suite 382/382 on build-4 (a check, not a gate). The earlier repin to wrap2 3049ffb is 814e192, one
commit, built clean on build-1 (release,
Ninja, deps at ea4a465 and 3049ffb), suite 382/382. It holds: the
pins; the Suite wiring (StandardSuite in run_node, Serving seals through its
KEM, KDF and AEAD); the sealing re-seal (Decision 51); RolloverState::
sha384_from and derived_key choosing the derivation by it; the root opening
the custody with KeyCustody::open and derive_v1 (HKDF-SHA256); `manannan
upgrade-custody`, postinst running it with the node stopped, its tests
(fixture test/fixtures/custody_v1.h) and running.md; AdminCertificates
taking an injected SHA-256 Hash for the browser fingerprint (Dannan's
Certificate::fingerprint now takes a Hash).
Dannan's design:
TODO/2026-12-06-crypto-ports.md in Dannan; Manannan's: TODO/2026-12-06-sealing.md
and TODO/2026-12-06-threshold-port.md. Steps A, B and C.1 to C.6 are done
(COMPLETED.md; last gate 377/377 on build-1).

Next, in order:

1. The TLS relaxations aws.checkip, aws.route53, cloudflare.trace and
   admin.browser (Decision 39). Dannan's step 3 landed on crypto-ports at
   ba71d8a, after the ea4a465 the tested pair uses, so this is prepared
   only (written on feature/dannan-0.15-tip, 0d549e6): it lands when wrap2 moves past ea4a465 (Dagda 0.9.0 work, Dagda
   2026-12-08). Crypto-ports' tip is now b0be855 (the Ports commit: Node's
   constructor changes and posix_file_system() goes; node.cpp and the
   admin-certificate code use it). TlsTuning's groups and signature_algorithms are required (from
   suite.tls; empty is refused); classical uses go under
   TlsTuning::classical (logger, Relaxations groups, certificate, peer);
   allow_rsa needs classical.peer, and AWS's ClientTls must add
   ":rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pkcs1_sha256" to its
   signature_algorithms; supervise::add_relaxation_setting and
   relaxation_setting give tls.relaxations.<name>.refuse;
   Stream::group() names the group (X25519 lower case).
   Sanitized -dev debs (libdannan-asan-dev, libdannan-tsan-dev,
   libsha1dc-dev) come in Dannan 0.16.0, and Dagda's (prefixes
   /opt/dagda/{asan,tsan}) in its first release on Dannan 0.16.0, so not
   for 0.6.0: its matrix builds the sanitized siblings from source. Dannan's
   OpenSSL floor is 3.5 from crypto-ports 5f3ee35 (breaking; trixie
   carries 3.5). Today Dannan has only crypto::Relaxation and RelaxedVerifier;
   Dannan confirms step 3 covers both ends: TlsTuning (carried by
   ClientTls) gains `ClassicalTls classical { optional<ScopedLogger>
   logger; optional<Relaxation> groups, certificate, peer; }`, and its
   groups and signature_algorithms become required strings the root
   passes from the Suite. A classical group needs classical.groups; a
   server's classical (WebPKI ECDSA or RSA) leaf needs classical.peer;
   allow_rsa without classical.peer is refused at build. Each use WARNs
   naming the peer; an unwritable WARN refuses the connection. So
   aws.checkip, aws.route53 and cloudflare.trace each get a named peer
   Relaxation (and a groups one where the service offers no hybrid), with
   the logger set; admin.browser a groups/certificate one on the listener.
2. Dannan 0.15.0 and Dagda 0.9.0 adoption (Decision 47). Prepared,
   without gate runs, against Dannan ea4a465 (crypto-ports) and Dagda
   3049ffb (wrap2), read from exports. Dagda's tested pair is wrap2
   8f429dd (0.8.1 and 0.8.2 merged in, the collector's classes exported)
   with Dannan ea4a465 by commit, gated by Dagda on build-1; the pin takes
   it. A post-heal convergence fix comes as Dagda 0.8.3, then into wrap2,
   and Dagda sends the next pair. Manannan's own gate on it waits on the
   coordinator lifting "ungated". Dagda 0.8.2 (0.8.1 with a test
   fix; 0.8.1 was never packaged) is staged in incoming/dagda/0.8.2/;
   the package waits on the 0.15.0 and 0.9.0 tags on apt. Dagda's
   constructor, Node(context, WrapSuite, storage key, options), is
   unchanged from 04a817e. Dagda 0.9.0 is the prepare phase: it keeps its
   node-local ledgers under derive_local_v1 (WARN at startup) and the v1
   storage key, so Manannan keeps its storage_key_v1 bridge (Decision 46)
   through 0.9.0. The store's WrapSuite verifier (node.cpp, Ed25519 now)
   comes from the Suite.
   Step D, Dagda's layout v20 and contract 9 (rebuild, retire the
   bridge), is not in 0.9.0: it is Dagda 0.10.0, whose dagda-migrate
   --to-v20 reseals the ledgers. derive_local_v1 goes in Dannan 0.16, so
   Manannan does not move to Dannan 0.16 before Dagda's cut. Manannan
   keeps no Dagda ids; the Dannan node ids it keeps (dnskey/<node>, bound
   records, FROST holder lists) do not change at 0.15.0.
   - The root builds the default `crypto::openssl::StandardSuite()` once
     (ML-DSA-65: Dannan's handshake v3 landed on crypto-ports, c69a8bc and
     a5c38b2, so there is no ES256 interim) and passes `suite()` to
     run_node_program. Dannan confirms the rest of 0.15.0 as planned: the
     TLS Relaxations (step 3), KeyCustody::upgrade with CustodyV1,
     derive(kdf, label, size), and NSEC3 through the Hash port with
     RelaxedVerifier.
   - Custody v2 (DNNKEY02, ML-DSA-65 node key): a 0.15 node refuses v1, so
     the 0.6.0 upgrade upgrades custody in postinst, node stopped, with a
     `manannan --upgrade-custody` on the library call
     `identity::KeyCustody::upgrade(state, source, suite,
     identity::CustodyV1{kdf HKDF-SHA256, seal AES-256-GCM})`. It keeps
     the seal root, makes the new node key, and is safe to rerun after a
     crash before the rewrite; after it, upgrade throws "is version 2
     already", so --upgrade-custody checks the version first and treats v2
     as done. It also moves a DNNREV01 identity/revocations aside (as
     Dannan's dannan-custody tool does), or a 0.15 node refuses to start.
   - derive_local becomes SHA-384. The old derivation is
     `KeyCustody::derive(kdf, label, size)` with an HKDF-SHA256 Kdf,
     called from the root, which opens the custody itself with
     KeyCustody::open(state, source, suite) (Program and Context do not
     expose it; a passphrase source is asked twice, documented); it stays
     after 0.15.x (derive_local_v1 does not, so it is not used). The
     derived_key calls in node.cpp move to SHA-384 silently with the pin,
     so this lands in the same commit as the repin. The hybrid sealing key
     moves to SHA-384; the old key, re-derived that way, opens what was
     sealed to it and the value is sealed again (Decision 51). The 0.5 box key keeps the
     HKDF-SHA256 derivation until the box is removed.
   - Zone-signing keys: generations already current or published keep the
     HKDF-SHA256 derivation; from the generation after the published next
     one, SHA-384. The boundary is kept in the rollover state, so the move
     is an ordinary pre-published roll and no DNSKEY set changes under a
     signature.
   - Dannan b4f9240 (crypto-ports, step 4, unreleased; recorded only,
     under the pause): contract::steady_time_source(), system_wall_clock()
     and every default falling back to them are gone. A constructor clock
     is required, after the last required parameter; options clocks
     (ServerOptions, SessionOptions, SupervisorOptions, ResolverOptions,
     the HTTP server's, fanout Hooks) default to nullptr and throw
     std::invalid_argument when left so. Membership is (self, dead_after,
     time, wall, known, ...); Readiness takes wall first. The root builds
     SteadyTimeSource and SystemWallClock and hands them in everywhere.
   - Before Dannan's step 4 removes the steady_time_source fallbacks,
     the root passes its TimeSource explicitly to http::Server options,
     StreamListener, ResolverOptions and the requester's http::Client
     (ClientRequester takes it). Done: 377/377 on build-4 on the
     current pin; the clocks are declared first in Node so every holder
     of them is destroyed before them.
3. Before the package build: the pins move to the tags Dannan 0.15.0 and
   Dagda 0.9.0 (MANANNAN_*_REF, MANANNAN_*_VERSION), with bundles
   carrying them on the Pis. Dagda's package is SameMinorVersion, so
   find_package(dagda) drops EXACT and debian/control takes
   libdagda-dev (>= 0.9.0), (<< 0.10~). Waits on those tags.
   Dagda 0.8.0 (e79e4b5, on Dannan 0.14) is published but is not a pin
   for 0.6.0: the wrap2 pin already holds all of it but its version commit.
   0.5.2 is on libdagda-dev (= 0.8.2) and libdannan-dev 0.14.x.
4. Paused by the order above. 0.6.0's remaining scope: the authentication plugin and dashboard, the
   routes the KSK roll needs, the rest of Dannan 0.13 (named_slots,
   true_time, watch_revocations, Setting::Kind::node, external_ip per
   family). Then the full matrix once and the release. The registrar
   plugins are not in 0.6.0: they wait on Dagda's lease-bound secret,
   which comes after Dagda 0.11.0 (Dagda is held to 0.8.1 to 0.11.0: the
   collector, the v20 prepare, the v20 cut, the durable AcceptorStore),
   behind node retirement, with no release number yet (the coordinator,
   2026-12-07: plan them after Dagda 0.11.0).
5. Step D (item 2) once Dagda 0.10.0 is tagged. After Dagda 0.11.0, when
   Dagda names releases for them: the registrar plugins (lease-bound
   secret) and the version-checked RRset write (G3). The version-checked
   RRset write and Aonbharr M3 need Dagda's G3 (a cluster-decided
   version): RegisterExpect checks only one node's view. G3 comes after
   Dagda 0.11.0, its options go to the maintainer first; Dagda records
   both users and will say when it has a release.
6. After every node is on 0.6: remove the box/ registers and box sealings
   (sealing.x25519).

Pi set-up: build-1's and build-4's /root/mapi/pqdeps holds Dannan and Dagda as bundles
(branches pin-<commit>; the Pis have no GitHub); configure with
MANANNAN_DANNAN_REPOSITORY and MANANNAN_DAGDA_REPOSITORY pointing there;
build tree /root/mapi/pq-build/trial. TSan runs only on the clang 19 Pi
(CLAUDE.local.md). Tests that write raw registers into a space the code
under test holds reach it with heads().id_of(name): a second open throws.

## Open items

| Item | Owner | Waits on |
| --- | --- | --- |
| 216: Link Dannan and Dagda, never build their sources (the owner's order, 2026-12-07): drop FetchContent and MANANNAN_SYSTEM_DEPENDENCIES from CMakeLists.txt, use find_package only; tools/ci.sh installs the pinned siblings into a prefix first; the apt -dev packages once Dannan 0.15.0 and Dagda 0.9.0 are tagged. Sanitizer builds use the sanitized -dev debs Dannan and Dagda will ship on apt; until then they keep building the siblings from source (or a sanitized prefix). Installing stack -dev packages on a build Pi: claim 1 core and post a note | Manannan | nothing; part of 0.6.0 |
| Site B as dns2 (on 0.5.0 now): dns.listen <site B's LAN address>:53 (confirm on the node; one address); firewall UDP and TCP 53; apex NS naming dns2; then the router's forward | the owner, then Manannan | the crypto focus lifted (the owner, 2026-12-08), then his go at each node step |
| Delete the two old RSA certificates in ACM (build/rsa-audit-2026-11-30.md step 6) | the owner, by hand | nothing |
| 219: Version-checked RRset write, before two nodes take challenges for one name | Manannan | Dagda's G3, a version the cluster decides, after its 0.11.0 (Next, step 5): RegisterExpect checks one node's view only. Not in 0.6.0; until then one node takes a name's challenges |
| Aonbharr's M1 first (the owner, 2026-12-07: Aonbharr waits on it): routing policies and health checks, spec section 10; design document first | Manannan | paused by the maintainer's order (2026-12-07), then 0.6.0 |
| Aonbharr's M3 (ACME for many tenant names: a key limited to TXT at exactly its name; sealed keys scaling per node; the version-checked write; proved on a delegated test zone) | Manannan | paused by the maintainer's order (2026-12-07), then M1; the owner's go for the test zone |
| Aonbharr's M2 (ECS steering) | Manannan | paused by the maintainer's order (2026-12-07), then M3 |
| 225: Cluster settings for three sites (Decision 25) and an upgrade runbook | Manannan | 0.6.0 |
| 226: docs/standards.md, the DNS and cryptographic standards Manannan follows with what is and is not covered of each, for LLMS.yaml to point to; no document lists them today | Manannan | 0.6.0 |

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
  release; a branch or patch gets the release build and suite, with no
  hosted CI and arm64 only (the maintainer, 2026-12-07). A minor or patch
  release is tagged as soon as its gate passes, reported to the
  coordinator and staged in incoming/.
  A test that fails at random is a finding, never a rerun. Pins move only
  at a minor release or for a fix.

## Standing orders

- LLMS.yaml (the owner, 2026-12-10): every project carries an `LLMS.yaml` in
  its root, following the LLMS.yaml project's specification, committed with
  its next release (0.6.0 here) and changed in the same commit as anything
  it describes. It refers, it does not contain (the owner, the same day;
  a size limit is coming): one interface entry per contract someone builds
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
