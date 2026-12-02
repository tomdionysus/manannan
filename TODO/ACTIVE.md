# Manannan: the plan

## Resume here

Handoff of 2026-12-02, written for a /clear. Keep sessions lean: before the
context passes about 200k tokens, write this handoff and ask for a /clear.

- Branch feature/api, nine commits ahead of develop (0155053 to 960275a),
  none pushed; develop is one ahead of origin (481af34, the last handoff).
  Release build and suite 338 of 338 on corvus-saturn at 960275a. No
  claims held, no jobs running.
- Next: the authentication plugin behind the admin API (the last part of
  step 6 before the dashboard): sign-in start and finish routes (Lugh's
  OIDC, through the plugin), bearer tokens checked by the plugin through
  `BearerCheck` in admin/mount, Lugh groups mapped to grants by
  `map_groups` (a table in the API's settings), admin.local defaulting to
  off once a plugin is configured. State and design in
  TODO/2026-12-01-api.md.
- Build tree on the Pis: /root/mapi with manannan, dannan and dagda side
  by side (saturn's is current). `rsync -a --checksum`, then
  `chown -R root:root`, then `CI_JOBS=n nohup nice -n 19 tools/ci.sh
  release` in the background.
- A walkthrough of the admin API with curl against a throwaway loopback
  node: /root/mapi/demo/run.sh on corvus-saturn (its own state directory,
  ports 8443 and 5399; it stops the node itself). Run it under a one-core
  claim.

## Where 0.5.0 stands

0.4.2 is released and runs on all three production nodes (the address from
Cloudflare's trace endpoint by address, no RSA in the path; Decisions 20
and 21). The 0.4.x line takes fixes only until 0.5.0.

0.5.0 is the design in TODO/2026-11-23-clustered-dns-spec.md (section 13
the build order, section 15 the owner's answers). Steps, each with its
notes:

1. On the stack: on develop (TODO/2026-11-30-on-the-stack.md).
2. The DNS server: on develop but slots (TODO/2026-12-01-dns-server.md).
3. DNSSEC: on develop but revocation and clock bounds, and the KSK roll
   on demand, which comes with the API (TODO/2026-12-01-dnssec.md).
4. Registrar plugins: waiting for Dagda's lease-bound secret (Decision 19).
5. The optional features: on develop, complete
   (TODO/2026-12-01-optional-features.md).
6. The API and dashboard: in progress on feature/api
   (TODO/2026-12-01-api.md).

## What is left for 0.5.0, in order

1. Step 6: the authentication plugin (above); then the dashboard; then the
   routes that step 4 and the KSK roll need (upstreams, registrars,
   plugins, a roll on demand). Squash feature/api onto develop when the
   owner says.
2. Dannan 0.13.0 (tagged, pinned in 4cdef4c): named_slots for slots
   (step 2), true_time bounds for signing and watch_revocations for a lost
   node (step 3), plugin_config onto Settings::document()/node() (so
   "source" and "registry" stop warning as unknown keys, and Manannan's
   own reader goes), external_ip per family.
3. Dagda 0.5.1 when Dagda says it is tagged and its debs are up:
   MANANNAN_DAGDA_REF 0.5.1, debian/control libdagda-dev (= 0.5.1),
   libdannan-dev (>= 0.13.0), (<< 0.14~). libdagda0.5.1 is its own SONAME.
4. Step 4, the registrar plugins, once Dagda's lease-bound secret lands.
5. The release (a minor: the full matrix once), then the three nodes into
   one cluster (Decision 25), on the owner's go.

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
2. Pushes: develop (481af34) and, when squashed, feature/api.

## The siblings, as they stand

- Dannan 0.13.0 is tagged (main cfb3995, develop 3d75399; package
  libdannan0.13; ABI kept across 0.13.x). Read "Adopting 0.13.0" in its
  CHANGELOG before using a new part: decoding is lenient by default.
  Settings::document() and Settings::node() and Setting::Kind::node take
  plugin_config over. libdannan-dev depends on libyaml-cpp-dev.
- Dagda 0.5.1: no date yet (feature/audit-bugs b4758ac gates it on Dannan
  0.13.0). Its API is 0.5.0's plus contract 4's two owner reads. The tag
  is its maintainer's call; the debs follow on the owner's timing. Dagda
  says when both are done.
- Dagda's lease-bound secret (Decision 19): designed on its develop as
  TODO/2026-12-01-lease-secret.md with Manannan's answers (any member may
  put, only the holder opens, Dagda rotates on a custodian's revocation;
  AES-GCM, X25519 wrap to the holder, Shamir k-of-n custodians). Built
  after Dagda's caught-up signal.
- Lugh 0.6.0: app roles are in the ID token and userinfo, not in access
  tokens, so roles map at sign-in, and an API call with only an access
  token reads the user's groups. lugh_client 0.6.0 builds on Dannan
  0.11.x (check it against 0.13.0 before taking it). No group-change push:
  a role change lands at the next sign-in or groups read.
- FROST is Manannan's (libsodium's group operations, Decision 29); it
  moves to Dannan only if a second project needs it.
- Rule from the coordinator (2026-12-01): sanitizers and fuzz only once
  per release, rerun only to fix what that run found or to hunt a bug; no
  test repeated more than ten times, so flakes are made deterministic by
  reading the code.

TODO/2026-11-23-alignment.md is the record of the 0.4.0 alignment, all
done. TODO/COMPLETED.md is the record of everything landed.
