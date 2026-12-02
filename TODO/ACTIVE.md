# Manannan: the plan

## Resume here

Paused 2026-12-01 by the owner's order on token cost: start fresh, and
before the context passes about 200k tokens write this handoff and ask for
a /clear.

- State: develop at the commit holding this note, pushed to origin up to
  296d0db (the owner's yes of 2026-12-01); everything is on develop. Release
  build and suite 311 of 311 on corvus-neptune. No claims held, no jobs
  running. feature/validation is merged by cherry-pick and can be deleted.
- Next, the owner's choice of 2026-12-01: step 6 groundwork, the API's
  parts that need no HTTP server (request and response model, validation,
  Lugh roles to permissions, handlers as pure functions with tests), ready
  to plug into Dannan 0.13.0's HTTP core. Shape and Dannan's answers in
  TODO/2026-12-01-api.md. On branch feature/api, committed (2026-12-02):
  manannan/admin (reader, roles, model, routes: nine zone routes),
  Zones::origins/zone/apply_batch with batch_repairs, admin_body_fuzz;
  release build and suite 322 of 322 on corvus-jupiter (tree at
  /root/mapi with dannan and dagda beside it: the build clones ../dannan
  and ../dagda; chown the copy to root, or git refuses it). Then the
  daemon's Backend, admin/store_backend: batch records beside the
  changes, acknowledgements by serving nodes (TODO/2026-12-01-api.md);
  release build and suite 325 of 325 on corvus-saturn (tree at
  /root/mapi), committed a500b05; Dannan pin 0.13.0, 4cdef4c. Then
  admin/mount (mount() on Dannan's HTTP server), 328 of 328 on saturn.
  Then the dnssec, nodes, status and audit routes (96e92d7: AdminLog, the
  register space manannan/admin, NodeSources) and openapi.json with its
  route-table test (4358753), 332 of 332 on saturn. Then the admin
  listener in the node (9c7f686, 334 of 334 on jupiter) and sessions with
  the local administrator (338 of 338 on saturn). Next: the authentication
  plugin (Lugh's) behind BearerCheck and SSO sign-in routes.
- Dannan 0.13.0 is tagged (relayed 2026-12-02: main cfb3995, develop
  3d75399; package libdannan0.13; ABI changes, so the pin moves from 0.12.x
  in one step; read "Adopting 0.13.0" in its CHANGELOG first: decoding is
  lenient by default). The pin is moved in the working tree (CMakeLists,
  uncommitted): Dagda 0.5.0 builds from source on it, 325 of 325 on
  saturn. The package build (system dependencies) still needs a Dagda
  package built on libdannan0.13 before debian/control moves. Dagda
  (2026-12-02): that is Dagda 0.5.1, no date yet, gating now
  (feature/audit-bugs b4758ac: DAGDA_DANNAN_MINIMUM 0.13.0, libdannan-dev
  >= 0.13.0 << 0.14~). Tag is its maintainer's call; debs follow on the
  owner's timing. libdagda0.5.1 is its own SONAME, so Manannan rebuilds
  against it: MANANNAN_DAGDA_REF 0.5.1 and debian/control libdagda-dev
  (= 0.5.1), libdannan-dev (>= 0.13.0), (<< 0.14~). API: 0.5.0's plus
  contract 4's two owner reads. Dagda says when it is tagged and when the
  debs are up. Then: slots (named_slots), true_time
  signing bounds, revocation (watch_revocations), plugin_config onto
  Settings::document/node, external_ip per family. When Dagda's
  lease-bound secret lands: step 4, the registrar plugins.
- Owed to nobody. The owner: deleting the old RSA ACM certificates (below).
- Rules added 2026-12-01 (from the coordinator): sanitizers and fuzz only
  once per release, rerun only to fix what that run found or to hunt a
  bug; no test repeated more than 10 times, so flakes are made
  deterministic by reading the code.

0.4.2 is released and runs on all three production nodes: the address
comes from Cloudflare's trace endpoint by address, with no RSA in the path
(Decisions 20 and 21). The 0.4.x line takes fixes only until 0.5.0.

0.5.0 is the design in TODO/2026-11-23-clustered-dns-spec.md (section 13
the build order, section 15 the owner's answers). On develop already, ahead
of the order because they need nothing from the stack: the DNS wire format,
the query engine, zone files and the DNSSEC core (manannan/dns).

Step 1 (on the stack) is on develop (1cc6a31, branches 2 to 5 squashed
after the owner published Dannan 0.12.4 and Dagda 0.5.0); TSan passed over
it (with step 2's first branch, 247 of 247). Step 2 (the
DNS server) is on develop (bc06c04, a8e487a, cdbd3f9: listeners, cookies
and rate limiting; zones in Dagda with the repair; node-bound records and
internal record sets), all but slots, which wait for Dannan 0.13.0's
placement; its record and the owner's answers are in
TODO/2026-12-01-dns-server.md. Step 3, DNSSEC:
TODO/2026-12-01-dnssec.md; on develop but revocation and clock bounds,
which wait for Dannan 0.13.0. Step 4 waits for Dagda's lease-bound secret
and step 6 for Dannan 0.13.0's tag. Step 5 (the optional features) is on
develop, complete: TODO/2026-12-01-optional-features.md. **The
0.5.0 release needs Dannan 0.13.0** (about 2026-12-05: the HTTP server
core, the DNS client and the four smaller asks) and Dagda's lease-bound
secret (Decision 19), which comes after Dagda 0.5.0 in its plan.

## Principles

- Every 0.4 function keeps working through every change: discovery of the
  public address, records kept upstream, the plugin interface, the retry
  discipline, secrets never logged (the spec's R1 to R7).
- No special nodes. One node is a cluster of one; any node can do any job.
- Answering never waits: queries are served from an in-memory snapshot,
  never from the store or the signer.
- No network in tests: outside services are loopback servers, time is
  injected and stepped, signatures are checked against independent vectors.
- Every reader of outside bytes is bounded and has a fuzz target. Every
  retry has back-off, a budget, a visible parked state and an operator
  action (the self-healing disciplines).
- A published version is never rebuilt; the next change is a new version.

## Build cluster (the owner's standing rules, via the coordinating session)

- All builds and tests run on a claimed build-cluster Pi, fuzzing included
  (Decision 7).
- Any claimed Pi will do; there is no fixed release machine. Check its OS
  release before a package build. Claim only the cores `-j` uses, nice 19,
  one step at a time, release the moment a step ends. When none are free,
  `claim-board wait` in the background naming several machines, never poll.
- Gates (the owner's rule of 2026-12-01, in CLAUDE-STYLE-2026.md): the full
  local matrix (ASan, UBSan, TSan, fuzz, coverage, tidy, package) runs only
  for a minor release, x.y.0, and once; a finding it makes is fixed and
  checked with the one configuration that found it, never by rerunning the
  matrix. A patch release or a branch gets a release build and the test
  suite on the cluster, and its sanitizers on hosted CI, read when the run
  ends and never watched. Sanitizers otherwise run locally only to hunt a
  bug that cannot be pinned another way.
- Pins: move to a new Dannan or Dagda only at a minor release, or for a fix
  it carries; a dependency's patch release never sets off a re-gate here.
- Long jobs run in the background with one wake-up when they end: no
  tailing logs, no polling, no watching CI. `tools/ci.sh` takes its
  parallelism from CI_JOBS (set it to the cores claimed). The claim is
  released the moment its step ends, and never held while thinking.
- ASan and UBSan run on any Pi. TSan works on one Pi only (clang 19,
  Makefiles; which one is in CLAUDE.local.md).
- Test once: a test that fails at random is a finding, never a rerun.
- A missing -dev package is installed on a Pi with one claimed core, nice 19,
  and a board note naming the package and the machine. A note goes on the
  board before anything disruptive.
- A Pi that drops out is normal: release, rerun once elsewhere.
- No preferred nodes (2026-11-23): take whichever Pi has the cores free
  now, rsync the tree there and build from scratch. Never queue for a Pi
  because it holds a warm tree. Install a missing tool or -dev package
  yourself (one core, nice 19, a board note). Wait only when no machine has
  the cores, naming every machine. The one exception is a job that must run
  on one machine (TSan on the clang 19 Pi); the claim's job text says so.

## Decisions

1. 2026-11-12: packages only for Debian trixie arm64. From 0.5.0 arm64 and
   x86-64 (Decision 17).
2. 2026-11-01: the configuration is YAML through yaml-cpp; secrets never in
   the main configuration file. (The environment file is superseded by
   Decision 12.)
3. 2026-11-12: the service ships disabled; the packaged configuration is an
   example.
4. Superseded by Decision 10: tags were `v`-prefixed up to v0.3.0.
5. 2026-11-12: README is install-and-set-up only; everything else lives in
   docs/.
6. 2026-11-12: the source tree uses the stack dialect (Google, 160 columns),
   checked in CI.
7. 2026-11-23: "Build on the cluster. Use the coordinator rules." Every build
   and test runs on a claimed build-cluster Pi, never the Mac, under the
   rules in "Build cluster" below.
8. 2026-11-23: by the same ruling, minor and patch releases are cut without
   asking once their tasks are done: tag, build, stage in the apt tree's
   incoming/. A major bump is the owner's. Pushing and the apt upload remain
   the owner's.
9. 2026-11-23: identifying data (the real record names used as test data) is
   removed from the tree and from history by a rewrite, then force-pushed.
10. 2026-11-23: the group git flow: develop, feature branches squashed onto
    it, main only at a release. Bare `x.y.z` tags from 0.4.0; bare 0.2.0 and
    0.3.0 added on the rewritten commits beside the v tags.
11. 2026-11-23: the library layout (manannan/include, manannan/<subsystem>,
    manannan/test, manannan/fuzz, tools/) and `_name` private members.
12. 2026-11-23: the group configuration and packaging: config.yaml and
    secrets.yaml (0600), `--a-b` and `MANANNAN_A_B` overrides, `log.level` and
    `log.format`, /usr/bin, a manannan system user; postinst migrates the old
    files. A breaking change, taken without backward compatibility.
13. 2026-11-23: an injected clock and wait in the service loop; a Secret type
    for credentials; `-Wthread-safety` under clang.
14. 2026-11-23: the full group CI set and project files (CONTRIBUTING,
    CODE_OF_CONDUCT, CHANGELOG, docs/licensing.md, header block everywhere,
    CMake 3.24, MANANNAN_BUILD_FUZZING).
15. 2026-11-23: the alignment, fuzz targets and back-off are 0.4.0. (AAAA,
    once planned alone for 0.5.0, is part of the 0.5.0 design.)
16. 2026-11-23: no GitHub Support request about the pull-request refs that
    still hold pre-rewrite commits ("Do NOT do 3"). Not to be raised again.
17. 2026-11-23: 0.5.0 is the design in TODO/2026-11-23-clustered-dns-spec.md.
    Its section 15 lists the owner's answers, each a decision of this plan.
    Among them: Manannan owns its DNS server, Dannan depends on Manannan in
    nothing and no project relies on it for resolution; configuration and
    zones live in Dagda (superseding Decision 12's files for 0.5.0); one
    release, no stepped versions; the two production nodes join one cluster.
18. 2026-11-23: never use the browser or any tool acting with the owner's
    signed-in accounts unless he asks for browser use in that message (his
    global rule). Authenticated CLIs stay within the named repository and
    task.
19. 2026-11-24: the registrar credential stays as the spec has it, opened
    only by the holder of the domain's writer lease. 0.5.0's registrar
    plugins and the release wait for Dagda's key wrapping (after Dagda
    0.5.0), with no interim per-node registrar credential.
20. 2026-11-30: no RSA in anything Manannan runs or serves (the owner's
    global rule, after a possible break of RSA-2048). Manannan's DNSSEC
    refuses RSA keys and signatures in any zone. Accepted because outside
    systems force them: the registry API's RSA certificates (writes are
    SigV4-authenticated); the cross-signature that ACM adds to ECDSA
    chains; RSA-1024 DKIM from the mail provider (a 2048-bit key is not
    accepted); the distribution archives' own keys.
21. 2026-11-30: 0.4.1 is a security release. A source plugin for an
    address service served with an all-ECDSA chain, its TLS limited to
    ECDSA and Ed25519 signatures, becomes the packaged default, because the
    present source serves only RSA and a forged answer would be published.
    amazon_check_ip stays, documented as RSA-bound. The nodes switch on the
    owner's go.
22. 2026-11-30: Manannan (0.5.0's authoritative DNS) is to replace the
    hosted registry for the owner's zones, later.
23. 2026-11-30: the registry key's scope (wider than its records) is left
    as it is, by the owner's ruling.
24. 2026-12-01: key custody on upgrade to 0.5.0 comes from the package's
    postinst: `manannan --init-custody` piped into `systemd-creds encrypt`
    (host-bound), loaded by the unit with LoadCredentialEncrypted. No
    operator step, nothing in clear on disk.
25. 2026-12-01: the three production nodes become one cluster at 0.5.0, as
    the spec's rollout says: one founds from its 0.4 files, the other two
    join with `manannan migrate --into-cluster`. They sit at three sites,
    so the release needs them reachable to each other (cluster listen and
    bootstrap settings), planned before the upgrade.
26. 2026-12-01: a node's 0.4 registries move into the store by an import
    made once per node, automatically, founding or joining: its records
    bound to itself, a record already bound to another node reported and
    left out, the import marked in the store. config.yaml is never
    rewritten (the daemon cannot write /etc/manannan) and there is no
    `migrate --into-cluster` command; after the import the configuration's
    registries only lend their secrets, which the log says. This replaces
    the spec's section 12 wording.
27. 2026-12-01: zones enter the store only through the API (step 6). Step
    2 serves zones its tests write; no zone-file import or command before
    the API.
28. 2026-12-01: DNS serving is off until configured: a node listens only
    on the addresses in dns.listen, empty by default, so an upgrade changes
    nothing on the network (in place of spec 5.1's every public node).
29. 2026-12-01: FROST's Edwards25519 group operations come from libsodium
    (libsodium-dev), not hand-written code: a dependency taken on purpose,
    recorded in the README and docs/licensing.md.

30. 2026-12-01: rollover cadence: each node's zone-signing key every 90
    days by pre-publication; the threshold key-signing key on demand only
    (or on suspected compromise), by double signature, its DS through
    CDS and CDNSKEY. A lost node is handled by re-sharing, not a KSK roll.
31. 2026-12-01: the internal resolver verifies RSA signatures of other
    people's zones (the root signs with RSA, so no alternative), in that one
    validator only, documented there; Manannan never makes, serves or
    accepts RSA in its own zones (Decision 20 stands).
32. 2026-12-02: the admin listener is off until admin.listen names
    addresses, each internal unless admin.public is true. Always HTTPS:
    the operator's admin.certificate and admin.key, or else a self-signed
    ECDSA P-256 certificate the node makes in its state directory at first
    start, its SHA-256 fingerprint logged for pinning.
33. 2026-12-02: dashboard sessions live in the store (a register space,
    holding only a hash of each token), so a session works on any node and
    survives restarts.
34. 2026-12-02: the break-glass administrator's password hash (Argon2id,
    Dannan's helper) lives in the store, one password for every node, set
    by a `manannan` command.

## Waiting on the owner

1. Deleting the two old RSA certificates in ACM, once the new ECDSA ones
   have served for a day (step 6 of build/rsa-audit-2026-11-30.md).

## What the siblings answered (2026-11-23)

- Dannan (2026-12-01): for 0.13.0, on its develop: placement::named_slots
  (ns1 to ns4, keep `previous` in a register, recompute on Nodes::watch),
  context.time().true_time() for RRSIG windows (nothing while the clock is
  out of bounds), external_ip per family (ExternalIpLookup takes timeout and
  family), identity().watch_revocations. Taken at the 0.13.0 tag.
- Dagda (2026-12-01): the lease-bound secret (Decision 19) is designed on
  its develop as TODO/2026-12-01-lease-secret.md, with Manannan's answers:
  any member may put, only the holder opens, Dagda rotates on a
  custodian's revocation. Built after its caught-up signal.
- Dannan (2026-12-01): 0.13.0's config reader gives Settings::document()
  (config.yaml with secrets.yaml merged over it, as a YAML::Node),
  Settings::node(dotted key) for a whole block, and Setting::Kind::node,
  so "source" and "registry" can be declared and stop the unread-key
  warnings. libdannan-dev will depend on libyaml-cpp-dev. Design note
  TODO/2026-12-01-config-native.md on Dannan's develop. When it lands,
  plugin_config moves onto it and Manannan's own reader goes.

- Coordinator (2026-11-24): Dagda 0.5.0 is the group's top priority.
  Dannan 0.13.0 builds the register layer first, then the HTTP core;
  everything Manannan asked of it still lands in 0.13.0. Pin Dannan 0.12.1 (now 0.12.3, below).
- Dannan (2026-11-30): 0.12.3 drops RSA (the owner's rule), same ABI as
  0.12.2; it is the pin for step 1. Its TLS refuses RSA at both ends, chain
  included. Helpers: identity::free_of_rsa(X509*), refuse_rsa(SSL_CTX*),
  verify_without_rsa (a verify callback); 0.13.0 adds ClientTls::allow_rsa
  for one connection to an outside system that forces RSA (the registry
  API). On the stack, the trace source's own chain check gives way to
  these (no duplication).
- Dannan: reachability (NodeRecord path_class, Nodes::watch), agreement
  (Context::agreement) and adverts and health (NodeRecord::adverts,
  watch_advert, status::health_of from 0.12.0) exist. 0.12.0 is tagged
  (2026-11-24) with the password credential; 0.13.0 (about 12-05) the HTTP
  server core, the DNS client, named-slot placement (a pure function,
  recomputed on Nodes::watch), a true-time interval for signing, a watch
  on revocations, and the external address per family. JSON exists. Each
  new shape comes to Manannan before code. FROST is built in Manannan:
  it moves to Dannan only if a second project needs it.
- Dagda: register maps (D6, context.registers()) are on its develop; leases
  in head spaces with the epoch fence (D5) come with Dagda 0.5.0, in days.
  The registrar's write is a register commit carrying the lease epoch. A
  merge Manannan supplies exists today (heads().open with its own codec and
  merge); watch exists (heads().watch, registers().changed). A node-sealed
  space covers per-node credentials now. Not covered before Dagda 0.5.0: a
  registrar credential only the lease holder can open (key wrapping to the
  holder on takeover); it goes into Dagda's plan after 0.5.0 with Manannan
  waiting, and its shape comes to Manannan first. Until then the spec's
  section 7.3 registrar credential has no home; registrar plugins (step 4)
  and the release wait on it (Decision 19).
- Lugh: everything is at 0.6.0, and Manannan is in its dependants. App
  roles are in the ID token and userinfo, not in access tokens: map roles
  at sign-in, and for an API call with only an access token read the
  user's groups. lugh_client 0.6.0 builds on Dannan 0.11.x. No group-change
  push yet: a role change lands at the next sign-in or groups read.

## The work, in order

1. Done: 0.4.1 (Decision 21), released and running on all three nodes;
   0.4.2 (the trace source's default endpoint by address, the owner's yes
   of 2026-11-30) released and running on all three.
2. Done: the DNS wire format, the query engine and zone files
   (TODO/COMPLETED.md). Once the stack is there: listeners, rate
   limiting, DNS cookies (RFC 7873).
3. 0.5.0, in the order of the spec's section 13: on the stack (in
   progress; its branches and open questions in
   TODO/2026-11-30-on-the-stack.md); the DNS server; DNSSEC;
   registrar plugins; the operator's optional features; the API and
   dashboard. Each is a feature branch squashed onto develop, keeping R1 to
   R7 working. The release cannot ship before Dannan 0.13.0 (the HTTP
   server core, the DNS client, named slots, true time, the revocation
   watch, addresses per family), Dagda 0.5.0 (register maps and leases),
   and Dagda's lease-bound secret (shape confirmed by the owner 2026-11-30:
   AES-GCM, X25519 wrap to the holder, Shamir k-of-n custodians; in Dagda's
   plan after its 0.5.0).

TODO/2026-11-23-alignment.md is the record of the 0.4.0 alignment, all done.
