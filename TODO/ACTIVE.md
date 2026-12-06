# Manannan: the plan

## Resume here

State at 2026-12-06, on feature/pq-crypto (from develop at 36714a8).

- 0.5.0 is tagged (947bab0 on main) and staged in
  tomcully-apt/incoming/manannan/0.5.0/; develop, main and the tag wait on
  the owner's push and upload. COMPLETED.md has the counts.
- In progress: the P0 post-quantum work (Decision 37) and the C++20
  plugins (Decision 38), released together as 0.6.0. Dannan's port
  headers are on its feature/crypto-ports at cca2988 (headers only; the
  OpenSSL adapters follow, and Dannan says when they are on develop).
  The design: dannan/build/wt-crypto/TODO/2026-12-06-crypto-ports.md.
  HTTP goes through Dannan's port, dannan/http/requester.h
  (Requester::send(request, deadline, executor, done)), not curl;
  http::Client is its real adapter (until Client derives from it, a thin
  adapter in the root forwards to it), built on a dns::Resolver.
- Next steps, in order:
  A. Repin to Dagda 0.7.0 and Dannan cca2988 (Boost 1.92 from
     /opt/dannan/boost-1.92.0, on every Pi); debian/control to match;
     bundles to the Pis; release build and suite on a claimed Pi.
  B. The plugins as C++20 classes built in node.cpp's root by kind from
     the configuration: settings struct, http::Requester&, executor,
     logger, environment (AWS credentials). A blocking bridge over the
     Requester for the Service thread. Clients: one with
     ClientTls.allow_rsa for Route 53 and checkip.amazonaws.com (both
     serve only RSA: external, forced), the default no-RSA one for
     Cloudflare's trace. Remove libcurl, plugin.h's descriptor and ABI,
     PluginLoader, plugin_dir, manannan-dev (install rules,
     debian/control, docs/PLUGINS.md). Tests on a fake Requester. SigV4
     stays on OpenSSL until C. Done so far (uncommitted): plugin.h
     without the C ABI (SettingsSchema = span<const SettingSchema>),
     manannan/exchange.h (the blocking bridge), the three kinds as
     classes (check_ip::AmazonCheckIp, trace::CloudflareTrace,
     aws::AwsRoute53, each with read_settings and schema(), STATIC
     libraries without curl), config.cpp without plugin_directories (the
     key is still accepted, unused), node.cpp's root building the kinds
     by name with a ClientRequester adapter over http::Client per
     connection, upstream's secret_keys(SettingsSchema). Every configured
     registry now goes into the store (the no-schema path is gone).
     Also done: plugin_loader and its test and test plugin removed; the
     ClientRequester adapter lives once in exchange.h (root and tests);
     tests rewritten: node (loopback checkip and Route 53), check_ip
     (FakeRequester), cloudflare_trace (real Client over loopback TLS,
     RSA refused anywhere in the chain, accepted only with allow_rsa);
     test CMake and support.h without curl or plugin dirs.
     Also done: route53 tests on FakeRequester (fake Environment, fixed
     WallClock); config tests without plugin_dir (an old config's key
     still loads); the package consumer and manannan-dev removed (ci.sh's
     package step checks the installed tree, with no headers); libcurl
     out of debian/control, CI and CodeQL; config.yaml.in, the man page,
     the unit's comment and every doc (PLUGINS.md rewritten for built-in
     kinds); daemon_node_test's free_port picks a random port below the
     ephemeral range that binds TCP and UDP (the port race in step A's
     run, 371/372). Step B is done: 6cdad82, 358/358 on build-2; the repin
     alone (050dce1) 372/372.
     Before 0.6.0's package build: Dagda 0.7.0 has no packages (0.7.1,
     the same library code, has them, staged 2026-12-06), so the pin moves
     to 0.7.1 (MANANNAN_DAGDA_REF and debian/control's libdagda-dev (=)),
     with a bundle carrying the tag on the Pis.
  C. Dannan's first OpenSSL adapters are on feature/crypto-ports at
     158dd92 (dannan/crypto/openssl/adapters.h: SystemEntropy, EvpHash,
     EvpHmac, EvpHkdf, EvpAead); KEM, signer, verifier and Argon2id
     follow. Hash ids moved 0xFE2x to 0xF02x: use the named constants,
     never the numbers. When the adapters land: each crypto site onto the ports in the
     accepted order, the IoC breaches in those files with them, FROST
     behind Manannan's own port, then the IoC check test and the docs.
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
- Waits on the owner: the pushes of develop, main and the 0.5.0 tag, and
  the upload; later, site A's manannan-dev.service to the package.
- Site B as the second name server (agreed with Lir, 2026-12-06), in
  order, nothing on the node before the owner's go: 0.5.0 published; his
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

## Waiting on the owner

1. Deleting the two old RSA certificates in ACM, once the new ECDSA ones
   have served for a day (step 6 of build/rsa-audit-2026-11-30.md).
2. Pushes: develop (36714a8), main (947bab0) and the tag 0.5.0; the
   0.5.0 debs signed and uploaded.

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
