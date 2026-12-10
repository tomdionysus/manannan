# Manannan: the plan

The current state only. Finished work is in TODO/COMPLETED.md; older plan
text is in git history.

## Resume here

State (2026-12-10). The maintainer, through the coordinator: "Continue with
everything". 0.5.2 (tag 0.5.2, on apt) runs on the three nodes, each a
cluster of one. 0.6.0 is the post-quantum work (Decision 37) with the
plugins built in (Decision 38), on Dannan 0.15.0 and Dagda 0.9.0; its focus
and what is paused are under "Scope of 0.6.0".

Branches, on origin and the forge unless the state says local:

| Branch | Holds | State |
| --- | --- | --- |
| feature/pq-crypto (8f14e91) | 0.6.0 so far, with 216, 220, 224 and 225, on Dannan ea4a465 and Dagda wrap2 8f429dd | suite 385/385 |
| feature/dannan-0.15-tip | this plan; the code for Dannan crypto-ports' tip (a8cc628, 0d549e6) | cannot compile until Dagda's pair |
| feature/llms-yaml (78890ba) | 0.6.0's LLMS.yaml | in feature/merge-0.5.3 by content; delete once that is in develop |
| feature/cluster-guide (887c908) | 225's first probe, public; in 8f14e91 by content | to delete on both servers, with feature/validation-proofs, once the 0.6 work is pushed and their content is compared with it (the owner's word, 2026-12-10) |
| feature/validation-0.6 (b4692b7, on 8f14e91; gated as cf04a65) | item 227: the five commits of feature/validation-proofs (50eefd0, public), tests first, the same content | gate passed (COMPLETED.md); local until 0.5.3 is out |
| feature/merge-0.5.3 (worktree merge053; on feature/standards-doc 96e3d23, itself on feature/validation-0.6) | 227, 226, LLMS.yaml and 0.5.3 (43dd112) merged into the 0.6 line | gate passed at a906c2e (COMPLETED.md), docs since; local until 0.5.3 is out |
| feature/hosted-ci-053 (0e9b2c7, on 43dd112) | step 2, the hosted CI mend (feature/hosted-ci's f6d4ec8, moved onto 0.5.3) | local; ready for develop; its commands passed on build-4 as f6d4ec8, on 0.5.2's code |
| feature/standards-doc (off feature/pq-crypto) | item 226, docs/standards.md | local until 0.5.3 is out |
| feature/llms-yaml-live (worktree live, one commit on origin/main ac760fb) | LLMS.yaml for 0.5.2 and its README link, for GitHub's main now | local; its push asked of the owner |
| release/0.5.3 (7511642, off tag 0.5.2) | 227 ported to 0.5.2's code, version 0.5.3 | local; tagged and staged |

Next, in order:

0. LLMS.yaml live on main (the owner's order through the coordinator,
   2026-12-10; steps in lir-develop-cluster/build/llms-yaml-push-order.md):
   push feature/llms-yaml-live as main, by name, to origin and the forge,
   once he confirms it here. Then local main, 43dd112, takes it by a merge
   commit that keeps 0.5.3's text with the new manifest, version and
   checked_against fields; tag 0.5.3 stays on 43dd112, an ancestor, and the
   later push is a fast-forward. Tell the coordinator this way of joining
   first, and report the push to it and to the LLMS.yaml session. develop
   and feature/hosted-ci-053 follow the new main; so does the 0.6 line.
1. 0.5.3 is tagged locally (43dd112 on main, not pushed) and staged for
   arm64; the gate is in COMPLETED.md. It waits for the owner's signature and
   upload. Once 0.5.3 is seen on apt (his word, 2026-12-10: "After your apt
   upload"): push main, develop and the tag to origin and the forge, by
   name. Until then main, the tag, release/0.5.3, this branch and new commits
   on 227 (feature/validation-0.6) stay local. Then install
   0.5.3 on the three nodes (his go, 2026-12-10, was given on a wrong
   reason: TTL 0 came with 0.5.1, and 0.5.3 changes only nodes that recurse,
   which none does; asked again): simulate first, pin
   everything else, one node at a time, each seen answering before the next;
   only Manannan restarts, never Mimir. If a simulation shows anything else
   moving or restarting, stop and ask.
2. Hosted CI (the owner, 2026-12-10: "There absolutely should be Github CI.
   But it should work properly."), in ordinary develop commits after 0.5.3.
   Written on feature/hosted-ci: check, release, package, coverage and the
   deb job on the arm64 runner against the published packages, CodeQL
   without a build (Decision 58), pushes to develop and main alone; the
   causes of the old failures are in its commit message. Its
   commands passed on build-4, 2026-12-10: check, release and package,
   coverage 99.6% of lines, the deb job and lintian, 372/372 tests each
   time. Left: after 0.5.3 fast-forward develop to
   feature/hosted-ci-053, enable both workflows, push, watch the first runs (CodeQL's is
   its only test) and report to the coordinator. The order is
   lir-develop-cluster/build/github-ci-order.md.
   With it, Intel packages (the owner, 2026-12-10: "all the versions of all
   the packages"; the order is
   lir-develop-cluster/build/intel-packages-order.md): one workflow,
   deb-amd64.yml on feature/hosted-ci, started by hand for a version, which
   builds its tag. On main since ac760fb (the owner's word, 2026-12-10).
   0.3.0 to 0.5.1 are staged (COMPLETED.md) and wait for the owner's
   signature. Left: 0.5.2 and 0.5.3, once Dagda 0.8.2 amd64 is on apt (the
   coordinator says when) and 0.5.3's tag is on GitHub. Stage only the
   *_amd64.deb files and send the coordinator the run and the sha256s.
   The branches order is done (COMPLETED.md). link-siblings,
   udp-arrival-address and update-value-limit go once feature/pq-crypto
   is in develop; from now on each merge backs up and cleans out.
3. feature/merge-0.5.3 holds the 0.6 line with 227, 226, LLMS.yaml and
   0.5.3 merged, and has passed the release suite and check. Once 0.5.3 is
   out, fast-forward feature/pq-crypto to it and push. Its LLMS.yaml
   still needs, at the repin: how the links between nodes are protected and
   whether that is post-quantum, from the tagged Dannan 0.15.0's code (the
   coordinator clears the file for 0.6.0 once that is in), the
   dependencies' manifest and provided_by once Dannan and Dagda have files on
   their main branches, and checked_against at the release. CHANGELOG.md
   has its 0.6.0 section (560a97d): check it again at the release.
4. Dannan's feature/crypto-ports is pushed at e2af69d and calls itself
   0.15.0, so at the repin sibling-version.cmake's Dannan half goes. It is
   not a release (no full suite yet): build and test against it, never tag
   on it. Dannan's history rewrite will change its commit ids; the
   coordinator sends the new ones. The repin itself waits for step 5's
   Dagda commit.
5. When Dagda sends its pair (asked 2026-12-10: Dannan crypto-ports 5a52e08
   or later, with a wrap2 commit holding 0.8.3's fix; it sends the hash, the
   Dannan commit tested and its suite count): move the pins in
   tools/siblings.sh, bring pq-crypto (8f14e91) into the tip branch, fix what the compile
   finds, and run the suite on a claimed Pi. Not started there: it comes
   after Dagda 0.8.4 and DurableStore's release, the coordinator's order.
   Its commit installing the fixture crypto.h comes then too; until the pin
   has it, tools/siblings.sh installs that header. At this repin, write in LLMS.yaml, from the code, how
   node-to-node links are protected: its TLS entry covers only the admin API
   and outgoing requests. Dannan 0.14.1 has X25519 alone; the coordinator
   says 0.15.0's new wire protocol uses X25519MLKEM768 (to be checked).
6. The 0.6.0 gate, once Dannan 0.15.0 and Dagda 0.9.0 are tagged: pins to
   the tags, the full matrix once, squash onto develop, release.

Who waits on what: steps 4 and 5 on Dagda; step 6 on both tags;
the coordinator is told when a gate passes and when packages are staged. No question is open with the owner.

Cautions:
- Commits from before the rewrite (2026-12-10) must not come back: never
  merge or push a branch made from an old id. Names in a new commit follow
  Decision 55. CI and CodeQL stay disabled until step 2.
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
- Dannan's clocks are required from b4f9240: options clocks left null throw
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
| Site B as dns2 (on 0.5.0 now): dns.listen <site B's LAN address>:53 (confirm on the node; one address); firewall UDP and TCP 53; apex NS naming dns2; then the router's forward | the owner, then Manannan | the crypto focus lifted (the owner, 2026-12-08), then his go at each node step |
| Delete the two old RSA certificates in ACM (build/rsa-audit-2026-11-30.md step 6) | the owner, by hand | nothing |
| 219: Version-checked RRset write, before two nodes take challenges for one name | Manannan | Dagda's G3, a version the cluster decides, after its 0.11.0: RegisterExpect checks one node's view only. Not in 0.6.0; until then one node takes a name's challenges |
| Aonbharr's M1 first (the owner, 2026-12-07: Aonbharr waits on it): routing policies and health checks, spec section 10; design document first | Manannan | paused by the maintainer's order (2026-12-07), then 0.6.0 |
| Aonbharr's M3 (ACME for many tenant names: a key limited to TXT at exactly its name; sealed keys scaling per node; the version-checked write; proved on a delegated test zone) | Manannan | paused by the maintainer's order (2026-12-07), then M1; the owner's go for the test zone |
| Aonbharr's M2 (ECS steering) | Manannan | paused by the maintainer's order (2026-12-07), then M3 |
| Intel (amd64) packages, 0.3.0 to 0.5.3 (Next, step 2). | Manannan | Dagda 0.8.2 amd64 for 0.5.2 and 0.5.3 (waits for the owner's signature) |
| The production nodes become one cluster (Decision 25), by docs/running.md's "Making a cluster": every node on 0.6 first, the node holding the zones founds, the others join one at a time. Needs TCP 7437 reachable at each site (or the relay), so a port forward or a check of each router | Owner, each step | 0.6.0 installed on every node |
| 226: docs/standards.md, with LLMS.yaml pointing to it, in feature/merge-0.5.3 (local) | Manannan | 227 on feature/pq-crypto |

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
  A test that fails at random is a finding, never a rerun. Pins move only
  at a minor release or for a fix.

## Standing orders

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
