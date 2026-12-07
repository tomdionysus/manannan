# Manannan: the plan

## Resume here

State at 2026-12-06, on feature/pq-crypto (from develop at 36714a8).

- 0.5.0 is tagged (947bab0 on main) and published (seen in the
  repository's Packages from site A, InRelease 2026-12-06
  15:43Z), as are Dagda 0.7.1 and Dannan 0.14.0. The nodes stay on 0.4.2
  until the owner's go. COMPLETED.md has the counts.
- In progress: the P0 post-quantum work (Decision 37) and the C++20
  plugins (Decision 38), released together as 0.6.0, pinned to Dannan's
  feature/crypto-ports at fa4c75f.
  The design: dannan/build/wt-crypto/TODO/2026-12-06-crypto-ports.md.
  HTTP goes through Dannan's port, dannan/http/requester.h, with
  http::Client wrapped by manannan::ClientRequester (exchange.h).
- Steps A (repin, 050dce1) and B (the plugins built in, 6cdad82) are
  done: COMPLETED.md. Next steps, in order:
  C. Crypto onto Dannan's ports (dannan/crypto/openssl/adapters.h:
     SystemEntropy, EvpHash, EvpHmac, EvpHkdf, EvpAead, EvpKem, EvpSigner,
     EvpVerifier, Argon2id; use the named algorithm constants, never the
     numbers). Done: SigV4 (42423bb), TSIG (c4e84f1), DNSSEC validation
     and signing (773f0e3, 360/360 on build-4), NSEC3 on SHA-1 as the
     relaxation dnssec.nsec3 (13fbe59, 362/362 on build-2), randomness on the
     Entropy port (639f065, 363/363 on build-2). Remaining, in order:
     3. Done (the admin's libsodium sites, the clock ports, sign-in on
        PasswordHash: COMPLETED.md). The clock reads left are adapters
        (SystemClock, network_exchange's poll deadlines, the loggers'
        timestamps), for step 6's IoC check to allow. The fuzz target's
        change builds only at the 0.6.0 matrix.
     3b. Done (2d401df): sealing to peers on X25519+ML-KEM-768 behind
        the Sealer port (Decision 37's first item, Decision 44; design
        TODO/2026-12-06-sealing.md), 0.5's box kept under the relaxation
        sealing.x25519. 370/370 on build-1. Later, once every
        node is on 0.6: remove the box/
        registers and box sealings.
     4. Repinned to fa4c75f with dnssec.nsec3 on Dannan's
        crypto::Relaxation (5eaddeb), dnssec.validate (50758f2) and
        dnssec.sign (65a8884), FROST's randomness on Entropy (31c81e9)
        and FROST behind Manannan's own ThresholdScheme port (b93e3da,
        365/365): see COMPLETED.md. The TLS cases (aws.checkip, aws.route53,
        cloudflare.trace, admin.browser) wait on Dannan's TLS, which has
        no relaxation at fa4c75f. build-2, build-4 and build-3 hold fa4c75f;
        build-1 has it, and Dagda 0.7.0, cloned from bundles in
        /root/mapi/pqdeps (configure with MANANNAN_DANNAN_REPOSITORY and
        MANANNAN_DAGDA_REPOSITORY pointing there).
     5. Next. admin_certificate onto Dannan's Certificates port.
        - Dannan's adapter, crypto::openssl::X509Certificates, landed in
          867d095 on feature/crypto-ports (tip 82cca47).
        - It sits after Dannan's cluster key v2 (438e817).
          load_cluster_key now takes a FileSystem, a Hash, a Kdf and
          labels, and a store's v1 data has to be migrated.
        - Dagda's side is on its feature/wrap2 branch (6d73852 and
          04a817e). That branch is to become Dagda 0.9.0 on Dannan
          0.15.0.
        - So this step is a trial repin of this branch to Dannan 82cca47
          and Dagda 04a817e: the same move step D makes, done earlier.
          The step-4 Pi setup carries the bundles (build-1's
          /root/mapi/pqdeps, branches pin-82cca47 and pin-04a817e; build
          tree /root/mapi/pq-build/trial).
        - The repin is done (2670495, 374/374 on build-1). The
          root loads the cluster key as v2 for Dannan and as v1 for
          Dagda's storage key (Decision 46), and builds Dagda's WrapSuite
          at its own scope.
        - In progress, uncommitted (it needs Dannan's next commit):
          admin_certificate.cpp is now the class AdminCertificates on the
          FileSystem, Entropy, ES256 Signer and Certificates ports. Names
          are matched against identity::Certificate::alt_names(), which
          Dannan is adding on feature/crypto-ports at Manannan's request
          (approved by the maintainer). It is off the IoC check's list;
          OpenSSL::Crypto is off manannan_core and manannan_dns; the
          check now also names posix_file_system; the docs are updated.
          Next: repin to Dannan's commit when it is sent, build, run the
          suite, then commit the repin and the move separately.
        - Then admin_certificate.cpp goes onto X509Certificates and
          EvpSigner (ES256 on P-256, the admin listener's), it leaves
          the IoC check's adapter list, and OpenSSL::Crypto leaves
          manannan_core.
     6. Done (81fa746 to 6e5f179, 374/374 on build-1):
        - The IoC check is manannan/test/ioc_check_test.cpp, described in
          docs/building.md.
        - The steps that made it pass are in COMPLETED.md.
        - admin_certificate.cpp stays on its adapter list until step 5.
          Step 5 then drops it from the list and drops OpenSSL::Crypto
          from manannan_core.
     Before 0.6.0's package build: the pins move to the tags, Dannan
     0.15.0 and Dagda 0.9.0 (feature/wrap2's release), in
     MANANNAN_*_REF, MANANNAN_*_VERSION and debian/control's
     libdagda-dev (=), with bundles carrying the tags on the Pis.
  D. Dagda's storage layout v20 (dagda TODO/2026-12-06-layout-v20.md,
     f4d7b31): migrated in place (the owner's ruling), cut at Dannan
     0.15.0's restart-together. Manannan keeps no Dagda id in its data
     (its five register spaces open by name), so its part is a rebuild
     against contract 9 (v20 moved from 8 to 9, Dagda 2026-12-06: 8 is
     CONTROL's owed copies and copy count in Dagda 0.8.0, additions that
     change nothing here). It does keep Dannan node ids (dnskey/<node>,
     the bound records' node, FROST holder lists). Dannan answered
     (2026-12-06): identity::to_string(node) does not change at 0.15.0
     (a NodeId is 16 random bytes, kept; nodes are re-keyed in place), so
     nothing is rewritten: the part is the rebuild alone.
  The Suite's TLS is X25519MLKEM768 and ML-DSA-65 only, with no classical
  fallback (the maintainer, via Dannan). Every external system forcing
  classical crypto gets its own configuration in the root for that
  connection alone. The list, in Dannan's design's table of external
  systems: checkip and Route 53 (hybrid group offered first, RSA and
  classical key exchange accepted there alone), Cloudflare's trace (ECDSA
  chain, key exchange X25519MLKEM768 only, RSA refused), DNSSEC
  validation (verify-only 8/10/13/14/15/16), DNSSEC signing (Ed25519 and
  FROST, behind Manannan's port), the browser-facing admin listener (ECDSA
  P-256 certificate, key exchange X25519MLKEM768 only), TSIG (HMAC), and
  future IdP JWT verification (verify-only).
- Beside it, on feature/acme-ttl from develop (Ilmarinen's request,
  Decision 42): records an update writes at an _acme-challenge name are
  kept with TTL 0. On develop as 427f96a (release build and suite
  372/372 on build-3; Ilmarinen told). It reaches git.tomcully.com
  only when manannan-dev is rebuilt from develop, on the owner's go. Ilmarinen confirmed
  all three certbots send to the one process on site A, so the
  cross-node race (two nodes rewriting one RRset) does not arise today; a
  version-checked write goes in before that zone moves to the cluster.
- Waits on the owner: the pushes of develop, main and the 0.5.0 tag;
  the go to rebuild manannan-dev from develop for the TTL cap; later,
  site A's manannan-dev.service to the package.
- Site B as the second name server (agreed with Lir, 2026-12-06), in
  order, nothing on the node before the owner's go: 0.5.0 published (done); his
  go to upgrade; dns.listen <site B's LAN address>:53 (Ilmarinen's figure, confirmed
  on the node at that go; one address, not 0.0.0.0); its firewall for UDP
  and TCP 53; the apex NS naming dns2; only then the router's forward.
  Site A stays as it is (forward to <a private address>).
- Pi trees: /root/mapi/{dannan,dagda,m050} with tags carried as git
  bundles (the Pis have no GitHub); /root/mapi/gate.sh runs the gate
  steps in order (nice 19, CI_JOBS=4) into gate-<step>.log and
  gate.summary. Fuzz needs CC=clang; TSan CC=clang-19 CXX=clang++-19 on
  build-1. Tests that write raw registers into a space the code under
  test holds reach it with heads().id_of(name): a second open throws.

## Live outside the packages

manannan-dev.service on site A (since 2026-12-03, on the owner's go): a
develop build beside production, from /opt/manannan-dev, config
/etc/manannan-dev, state /var/lib/manannan-dev, custody passphrase in
/etc/manannan-dev/custody.env, local admin password in
/root/manannan-dev-admin, DNS on <site A's LAN addresses> port 53, admin API
on 127.0.0.1:8444. Zone git.tomcully.com: SOA and NS dns1.tomcully.com, A
set <site A's address>, <site B's address>, <site C's address> (TTL 60, fixed). Route 53 NS
git.tomcully.com -> dns1.tomcully.com TTL 60 (change
<a change id>). TSIG keys {a,b,c}.acme.git.tomcully.com,
subtree _acme-challenge.git.tomcully.com, certbot files
/root/git.tomcully.com-rfc2136.ini on each node. On the owner's go: move
the zone and keys to the packaged service and remove manannan-dev. Left
for later: the cluster settings for three sites (Decision 25), the
upgrade and zone set-up as a runbook.

## 0.6.0

The post-quantum ports and the C++20 plugins (above), on Dannan 0.14 and
Dagda 0.7.0. Also: the authentication plugin and dashboard, the routes
step 4 and the KSK roll need, the rest of Dannan 0.13 (named_slots,
true_time, watch_revocations, plugin_config, external_ip per family), and
the registrar plugins on Dagda's lease-bound secret (Decision 19).

## Aonbharr's requests (after P0 and Ilmarinen's mission, the owner's ranking)

From Aonbharr's TODO/2026-12-06-requests.md, "Manannan". None starts
before 0.6.0 ships. Aonbharr has been told where each sits.

- M3, ACME DNS-01 for many tenant names: mostly in place. A key made
  for one zone with subtree `_acme-challenge.<name>` (POST
  /api/v1/zones/<zone>/keys) can change nothing outside that subtree,
  and certbot's dns-rfc2136 already uses it; records there are kept at
  TTL 0 (Decision 42, on develop, released in the next version). Left:
  a key option limiting it to TXT at exactly that name (not below it);
  keys sealed per node scale with the tenants, which step C.3b's sealing
  must hold (one sealed value per key per node); the version-checked
  RRset write, before two nodes take challenges for one name. Done when a
  certificate is issued for a new name with such a key, which needs a
  publicly delegated test zone and the owner's go. First after 0.6.0.
- M1, routing policies (spec section 10): a policy field on RecordSet
  (simple, multivalue, weighted, failover), health checks as objects of
  their own (HTTP, HTTPS, TCP; interval, threshold, expected result)
  probed by several nodes with a quorum, results in Dagda; an unhealthy
  set answers all values (law 4); policy sets signed at answer time and
  cached. Aonbharr's readiness is one such check. Done when a node
  failing readiness leaves the answers within the record's TTL, and
  weighted answers fall within a stated tolerance. Its design is settled
  first, as its own document, after 0.6.0; the service record sets of
  0.5.0 serve Aonbharr's first sites meanwhile.
- M2, steering by location or latency with EDNS Client Subnet: a plan
  item after M1, for Aonbharr's phase 6.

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
19. (Lifted on 2026-12-03, Decision 36.) 2026-11-24: the registrar credential stays as the spec has it, opened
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

35. 2026-12-03: git.tomcully.com (Ilmarinen, one git node per site) is a
    zone delegated to Manannan. In Route 53's tomcully.com, dns1 to dns3
    each carry one site's address, kept by that node through the 0.4
    updater, and git.tomcully.com is an NS set naming them (TTL 60).
    Manannan 0.5.0 is authoritative for the zone: git.tomcully.com is an A
    set node-bound to the three nodes (a down or stale node leaves it), no
    AAAA (the sites have no public IPv6). A dead Ilmarinen behind a live
    HAProxy is covered by each site's HAProxy falling back to the other
    sites' Ilmarinen (:8443); when spec section 10's health checks land, the
    set probes Ilmarinen's GET /health (200 {"health":"ready"}) through
    HAProxy by SNI git.tomcully.com. Certificates are ECDSA, by certbot dns-rfc2136 with a TSIG
    key limited to _acme-challenge.git.tomcully.com, issued on each
    Ilmarinen node, preferred chain ISRG Root X2. Each site forwards port 53
    (UDP and TCP) to its node. Waits for 0.5.0 and the cluster; whether
    anything runs before then is the owner's call.
    Port 53 as tested 2026-12-03: site A forwarded, to <a private address> (one of
    the node's four addresses; dns.listen must name it, a wildcard UDP bind
    answers from .5 and the router drops it); site C's router cannot
    forward 53 (it is in the A set, never an NS); site B not yet. The
    owner: delegating to site A alone is fine, site B added when it
    serves. Site A is public by its forwarding, and Dannan needs only one
    reachable node. Site C forwards other ports (only 53 is
    impossible), so it is public to Dannan and stays in the node-bound set;
    it leaves dns.listen empty. The zone's apex NS must name dns1 (and dns2
    later) explicitly, not the slot-bound default, which could pick
    site C. No registrar change: the delegation is inside Route 53's
    tomcully.com (dns1 in the parent zone is its own glue). The owner: the
    hosted zone ID and the node key allowed to write it; then dns1 in
    site A's 0.4 config on his go; at go-live, NS git.tomcully.com ->
    dns1.tomcully.com. (TTL 60). Proposed to Ilmarinen: TSIG key per
    Ilmarinen node (ilmarinen-acme-<site>), only
    _acme-challenge.git.tomcully.com, lifetime 3600; certbot dns-rfc2136 to
    <site A's address>:53. Coordination (2026-12-03): Dagda sends the commit of
    the lease-bound secret on a branch; registrar plugins built against it
    before its tag; aim for a tag one day after Dagda's 0.6.0
    (2026-12-11). Dagda: the secret's interface (header only) on a branch
    by 2026-12-05, its implementation on the same branch by 2026-12-10,
    each commit sent here. Agreed with Ilmarinen: site A's certbot sends
    to <a private address>; certbot is proved first on a throwaway delegated
    acme-test.tomcully.com (NS dns1, the owner adds it) against LE
    staging, removed after; Ilmarinen's deploy hook installs the pair and
    checks the chain for RSA. 2026-12-03: dns1.tomcully.com is in
    site A's 0.4 config (set to <site A's address> at 14:48:33Z). The owner's
    go: delegate acme-test.tomcully.com with the node key and serve it from
    a develop build that leaves the production Manannan on site A
    untouched (else a board note and an armed revert); remove it after
    go-live. git.tomcully.com's NS is written only on his explicit go,
    after 0.5.0 serves it and it is checked from outside; the "ready" goes
    to the coordinator. Robustness item: answer a wildcard UDP
    bind from the arrival address (IP_PKTINFO).
36. 2026-12-03: Decision 19 is lifted (the maintainer, via the
    coordinator): 0.5.0 no longer waits for Dagda's lease-bound secret. It
    is the name work alone (zone serving, TSIG update keys through the
    admin API, the nsupdate and certbot check, the cross-site settings),
    on Dagda 0.6.0 (it was tagged first). The authentication plugin, the dashboard,
    the Dannan 0.13 pieces and the registrar plugins move to the next
    release.
37. 2026-12-06: post-quantum cryptography (the owner's P0, confirmed by
    the owner directly). All cryptography moves behind Dannan 0.15.0's
    dannan::crypto ports (design: dannan TODO/2026-12-06-crypto-ports.md,
    8e2cece), with adapters chosen in the root. The work starts now,
    against Dannan's feature/crypto-ports and not waiting for its tag.
    Order: sealing to peers (X25519+ML-KEM-768), TSIG HMAC-SHA-512 for
    new keys, DS digest type 4, the session-token hash, then DNSSEC
    Ed25519 and FROST as classical adapters behind the signature port.
    FROST is Manannan's own port. Validation stays verify-only. BLAKE2b
    store keys are kept, through Dannan's adapter. HTTP goes through
    Dannan's http::Requester port, not libcurl (Dannan's answer): one
    TLS policy and one resolver for the whole process, and a fake in the
    tests instead of the loopback curl paths.
38. 2026-12-06: the plugins are rewritten in C++20 (the owner, via the
    coordinator: "Rewrite them in C++20"). Each is a class implementing a
    C++ interface, built in the root with its ports. The C ABI, dlopen,
    PluginLoader, plugin_abi_version, plugin_dir and the manannan-dev
    package go. This is done in the same step as the crypto work, and the
    release is 0.6.0. Reason: the IoC rule forbids factories, and the
    plugins are rewritten for the crypto work anyway.
39. 2026-12-06: every relaxation of external security logs WARN and can be
    refused by configuration (the maintainer, via Dannan: "Each time
    external security is relaxed for compatibility, it shall be logged
    WARN, and there shall be config to reject it"). Each case in the list
    under step D's note becomes a named crypto::Relaxation in the root
    ("aws.checkip", "aws.route53", "cloudflare.trace", "admin.browser",
    "dnssec.validate", "dnssec.sign", "idp.verify"). It is accepted by
    default, with a refuse setting per name.
    - TLS: Dannan checks after the handshake and logs or refuses itself.
    - Classical verifiers: wrapped in crypto::RelaxedVerifier in the root.
    - Ed25519 zone signing: Manannan's own signing adapter gives the same
      WARN line and refuse setting.
    - TSIG and SigV4 are symmetric and need none.
    The design is in Dannan at 206db4c. Reason: compatibility never hides
    a weakening, and an operator can close it.
40. 2026-12-06: NSEC3's SHA-1 goes through Dannan's Hash port
    (algorithm::sha1, at 0d02a8b; HMAC-SHA1 too, never HKDF) as a
    relaxation of Manannan's own, "dnssec.nsec3", under Decision 39:
    WARN-logged, and refusing it means serving and accepting NSEC only
    (the maintainer, via Dannan). Reason: RFC 5155 defines no other hash,
    and the local EVP_sha1 call was hand-wired crypto outside the ports.
41. 2026-12-06: Manannan is a distributed DNS backend, no longer a
    plugin-based dynamic DNS updater (the owner). The headers, package,
    man page, unit, system user and README say so (c1c1c23); keeping
    outside records on the host's address is what each node also does.
    Reason: the cluster serving the zones from its store is what it now is.
42. 2026-12-06: records a dynamic update writes at an "_acme-challenge"
    name are stored and served with TTL 0, whatever TTL the client sent
    (Ilmarinen's request, from Lir's review). Reason: three nodes renew
    certificates for one name, and a CA resolver caching one node's 120 s
    challenge TXT fails another's validation; TTL 0 asks resolvers not to
    cache. Adds merge and NONE-class deletes remove only their own rdata,
    so concurrent renewals on one serving node are safe.
43. 2026-12-06: the admin's write-batch digest is SHA-256 (64 hex digits)
    through the Hash port, where it was libsodium's BLAKE2b with a 16-octet
    output. Reason: Dannan's EvpHash has no output length, and BLAKE2b-128
    is not truncated BLAKE2b-512, so keeping the values would have meant a
    hand-rolled primitive; a batch pending across the upgrade reads as
    superseded, and the administrator submits it again.

44. 2026-12-06: sealing's details (step C.3b). The hybrid key pair's
    seed is HKDF-SHA-384 of the custody secret "manannan/sealing/1", info
    "manannan sealing seed 1"; each AEAD key is HKDF-SHA-384 of the KEM's
    shared secret, info "manannan sealing 1"; the nonce is zero (each key
    seals once). The AAD is a two-octet length, the context, the KEM
    ciphertext and the recipient's public key, binding place and recipient
    without HKDF's info-length limits. The wire form is 01, the KEM
    ciphertext, the AEAD output. A value not in that form opens with the
    kept box, and the relaxation sealing.x25519 is asked only once it has
    opened (as RelaxedVerifier does). tsig-seal/ sealings stand over the
    key's own (putting a key clears them), and a node whose sealing is not
    current is resealed to. Each node reseals its own held share, checked
    with public_share; no reshare. A dealing that cannot seal to a member
    is not written. Reason: the design's choices, fixed where it left
    them open; post-quantum is never weakened for compatibility.
45. 2026-12-06: the IoC check's boundaries (step C.6).
    - The check covers manannan/ and plugins/, but not the tests or the
      fuzz targets.
    - loggers/util.cpp counts as the console sink's adapter, because its
      timestamp is that sink's clock.
    - Network code is split into its own adapter files, as
      forwarder_network.cpp was. Asio is not forbidden.
    - aws::Secret uses Dannan's identity::Secret, so locking its memory
      is now best effort.
    - Reason: each port stays with its one real adapter (no new
      interfaces for the domain), and secrets are handled in one place,
      Dannan's.
46. 2026-12-06: the cluster key at the trial repin (step C.5).
    - Dannan takes the cluster key file loaded as v2 (SHA-384,
      HKDF-SHA384); the root loads it, not node_config.
    - Dagda's storage key is still derived from the file loaded as v1
      (HKDF-SHA256, storage_key_label_v1), as Dagda's own wiring does,
      until layout v20 re-keys the store at step D.
    - It is not a relaxation and gets no WARN: a 256-bit key from
      HKDF-SHA256 keeps 128 bits against Grover, and the store's wrap
      itself is wrap/2 (X25519MLKEM768, HKDF-SHA384, AES-256-GCM).
    - Reason: wrap2 refuses wrap/1 data, so existing stores must open
      under the key they were sealed with until Dagda moves them.

## Waiting on the owner

1. Deleting the two old RSA certificates in ACM, once the new ECDSA ones
   have served for a day (step 6 of build/rsa-audit-2026-11-30.md).
2. Pushes: develop (427f96a), main (947bab0) and the tag 0.5.0. Every push, once Tom gives it, also
   goes to git.tomcully.com (all branches and tags; the maintainer's
   order via Lir, 2026-12-06; the remote and authentication come from
   Ilmarinen).

## The siblings, as they stand

- Dannan 0.13.0 is 0.5.0's pin (package libdannan0.13; ABI kept across
  0.13.x). Dannan 0.14.0 moves to Boost 1.92; its feature/crypto-ports
  (cca2988) holds the crypto port headers 0.6.0 builds on. Read "Adopting 0.13.0" in its
  CHANGELOG before using a new part: decoding is lenient by default.
  Settings::document() and Settings::node() and Setting::Kind::node take
  plugin_config over. libdannan-dev depends on libyaml-cpp-dev.
- Dagda 0.6.1 is 0.5.0's pin (0.6.0 was never published). Dagda 0.7.0
  is 0.6.1's code on Dannan 0.14, and Manannan 0.6.0's pin. Its storage layout
  v20 (SHA-384) comes with a migration plan.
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
