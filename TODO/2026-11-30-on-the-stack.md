# Step 1 of 0.5.0: on the stack

The spec's section 13, step 1: composed on Dannan, upstream settings in
Dagda, the 0.4 migration, plugin ABI 3, AAAA, packages for arm64 and x86-64.
Every 0.4 function keeps working throughout (R1 to R7).

## What it builds on (read at the tags, 2026-11-30)

- Dannan 0.12.3 (the pin; no RSA anywhere) and Dagda 0.5.0 (built on
  Dannan 0.12.2; SameMinorVersion lets 0.12.3 satisfy it, as Lugh does).
  Dagda 0.5.1 is untagged: move to it when tagged (contract version 4, and
  register list and changed under simulated time).
- The pin form is Lugh's: plain variables MANANNAN_DANNAN_REF and
  MANANNAN_DAGDA_REF in the top-level CMakeLists.txt; FetchContent from the
  sibling checkouts by default (Dannan with OVERRIDE_FIND_PACKAGE so
  Dagda finds it), MANANNAN_SYSTEM_DEPENDENCIES for the installed
  libdannan-dev and libdagda-dev; sanitizer builds always build from
  source. find_package(dannan 0.12.3 CONFIG), find_package(dagda 0.5.0
  EXACT CONFIG); link dagda::dagda, which brings dannan::dannan.
- The main is dannan::supervise::run_node_program, prefix MANANNAN.
  Manannan's settings join Dannan's reader (cluster.*, log.*, node.*), so
  config.yaml, secrets.yaml, MANANNAN_A_B and --a-b keep working as in 0.4.
  prepare builds dagda::Node with OpenLater (Dagda registers its message
  types before the node starts); host opens the store and the spaces and
  starts the service. Manannan's own message types, when it has any, are
  numbered from 1000, clear of Dagda's.
- Dagda needs Dannan key custody: a node without custody is refused. The
  0.4 migration therefore sets custody up (open question 1).
- Logging is Dannan's ScopedLogger; the plugin Logger interface stays and
  is adapted onto it (R4: the plugin interface is kept).
- Tests on the stack use dagda::test::Cluster (real nodes on loopback, real
  time): Dagda 0.5.0's register list and changed misbehave under the
  simulated clock.
- The plugins keep libcurl: Dannan's ClientTls refuses RSA servers, and the
  registry API is RSA (Decision 20). On the stack, the trace source's chain
  check gives way to identity::free_of_rsa and verify_without_rsa.

## The branches, in order

1. feature/plugin-abi-3 (needs nothing from the stack). ABI 3 keeps the
   present interface (answer 31): existing source and registry plugins
   build unchanged.
   - AAAA: a source may also report an IPv6 address; a registry says which
     families it writes and gets and sets per family; the service keeps A
     and AAAA alike. aws_route53 writes both; cloudflare_trace reads IPv6
     from the IPv6 endpoint (2606:4700:4700::1111) when asked.
   - The registrar kind: domains, their delegation (name servers, glue,
     DS), read and set.
   - The authentication kind: start a sign-in, finish it, an identity with
     roles (answer 9, section 11.4).
   - A settings schema per plugin, for the dashboard's forms.
2. feature/on-dannan: the build pins, run_node_program as the main, the
   settings on Dannan's reader, the logger adapted, Dagda opened. With no
   cluster settings a node runs as a cluster of one (R6). The service loop
   unchanged.
3. feature/upstream-in-dagda: manannan/upstream (a head of targets and
   their settings, Manannan's merge), manannan/nodes (a register map of
   each node's addresses), credentials in a node-local space. The service
   reads its targets from the store; each node publishes only its own
   address (section 7.3).
4. feature/migrate-0.4: the first start of an upgraded node founds a
   cluster of one from its 0.4 files (section 12); manannan migrate
   --into-cluster imports a joining node's records, each bound to it.
5. Packages for arm64 and x86-64 (x86-64 from CI; the cluster is arm64).

## Progress

- Branch 1 squashed onto develop (11dded0) after the gates of branch 2,
  which ran over both.
- Branch 2 complete on feature/on-dannan, pins Dannan 0.12.4 and Dagda
  0.5.0: clang, ASan+UBSan and TSan (clang 19) 210 of 210, tidy clean,
  coverage 99.2%, every fuzz target 60 s clean. It stays a branch:
  branches 2 to 5 stack and land on develop together after branch 5, since
  develop's package job builds against the stack's packages in the apt
  repo, which the owner publishes.

- Branch 3 on feature/upstream-in-dagda (stacked on branch 2): the
  targets in manannan/upstream as a register space (one register per
  plugin; the register map's last-writer-wins by HLC is the merge the spec
  asks for, per target), the nodes' addresses in manannan/nodes, the loop
  built again on every change. The founding of a cluster of one from the
  0.4 registries moved here from branch 4, since the store path is dead
  without it: each record bound to the founding node, the settings the
  plugin's schema marks secret left in the node's files and lent back to
  their records. clang and ASan+UBSan 220 of 220, tidy clean, coverage
  98.9%: what is left uncovered is a node with no record bound to it and a
  rebuild that fails, both reached only with a second node, so branch 4's
  two-node test covers them. TSan waits for the clang 19 Pi.
- Branch 4 on feature/migrate-0.4 (stacked on branch 3), as Decision 26
  has it: each node imports its configuration's registries once, founding
  or joining, marked in the store; a record another node keeps is
  reported and left out; config.yaml is not rewritten. The founding of
  branch 3 became this import. Each record is now its own register
  (record/<plugin>/<sha256 of its content>), so two nodes importing at once
  both keep theirs and a record both add goes to the later write; branch
  3's whole-target register would have lost one import. A node with the
  store open may keep no registry of its own. A test runs two daemons in
  one cluster on loopback (8 of 8 runs passed). Branches 3 and 4 together:
  clang, ASan+UBSan and TSan (clang 19) 223 of 223, tidy clean, coverage
  99.0% (left: a rebuild that fails while running).
- Branch 5 on feature/packages (stacked on branch 4): the postinst makes
  custody once (Decision 24) and seals its root with systemd-creds into
  /etc/credstore.encrypted/manannan-custody; the unit imports it with
  ImportCredential= (optional, not LoadCredentialEncrypted=, so a node
  without it still starts with its store closed); a node with no custody
  named uses it; purge removes the state and the credential; the package
  builds against the installed Dannan and Dagda. clang and ASan+UBSan 224
  of 224. On corvus-venus, with the staged Dannan 0.12.4 and Dagda 0.5.0
  debs installed (the owner's choice; all removed after): the package built
  with its 224 tests, lintian clean; install, reinstall, a stale
  credential, purge, install after purge, and the upgrade from the
  published 0.4.2 each made or kept custody as they should and the service
  opened its store. x86-64 packages come from CI.
- To land: branches 2 to 5 squash onto develop together once Dagda 0.5.0
  (and Dannan 0.12.4) are published, since develop's deb job installs them
  from the apt repo. TSan for branch 5's one code change (the packaged
  credential) runs with the landing gate.

## The owner's answers (2026-12-01)

1. Custody: the postinst makes a host-bound systemd credential (Decision
   24), so branch 5's package does it and branch 4 needs no operator step.
2. The three nodes join one cluster at 0.5.0 (Decision 25): one founds,
   two join with `migrate --into-cluster`; their reachability across three
   sites is planned before the upgrade.

## Landed (2026-12-01)

The owner published Dannan 0.12.4 and Dagda 0.5.0 (the published arm64
debs are byte for byte the staged ones the package test used). Branches 2
to 5 squashed onto develop as 1cc6a31, with the CI deb job now installing
the stack from the apt repository. TSan for the packaged credential runs on
the clang 19 Pi when it is free.
