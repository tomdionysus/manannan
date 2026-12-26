# Changelog

Newest first.

## Unreleased (after 0.6.0)

The admin API speaks the Tir admin contract, through Dannan's admin kit
(needs Dannan 0.16). Clients change:

- Every credential is a bearer token. The local administrator signs in
  through the kit's password sign-on, `POST /session` (in place of
  `/api/v1/session`), answering 200 with `{"token", "token_type", "subject",
  "name", "scopes", "expires_unix_ms"}`; `DELETE /session` signs out. A
  session is held by the node that made it. A refused sign-in is 401,
  `admin.local` off included (was 403). The session cookie and the CSRF
  token are gone. Sessions are not kept across the upgrade: every
  administrator signs on again.
- The admin API reads as not ready in `/ready` (the check `manannan.admin`)
  until every `admin.listen` address serves and its store can be read, and
  logs that it is ready only then.
- Roles give way to four scopes, none implying another: `manannan:read`,
  `manannan:records.write`, `manannan:keys.write` and `manannan:admin`.
  `admin.limits` holds a subject to some zones: another zone reads as 404
  `not_found`, the cluster's routes and a create outside them as 403.
- Errors carry the contract's codes (`not_found`, `duplicate`, `changed`,
  `if_match_required`, `unauthorized`, `rate_limited`, ...) and Manannan's
  own as `manannan.CODE`. A body that is not JSON is 400 `invalid`, not 415.
- A change to a zone takes `If-Held` in place of `If-Match`, and only if the
  caller wants the guard: 412 `manannan.not_held` when the node holds another
  version. A version in `If-Match` on a zone is 400 `invalid`. The commit and
  abort of a key's roll keep `If-Match`.
- A node whose cluster is not yet founded waits: with a store from before it
  serves its zones and takes plain changes, without one it serves nothing,
  and its log, `/ready` and `founding` in `GET /api/v1/status` say so and
  name the founding command. A local administrator's password given meanwhile
  is taken at the founding, and never carried into a cluster by joining it.
- A change to a zone's settings or record sets, and an UPDATE with no
  prerequisite, is accepted by a node cut off from the others, and answered
  from at once; the zone's serial rises when a majority can be reached, and
  `journal.waiting` in `GET /api/v1/status` counts what waits. Two nodes'
  updates to one record set both stand. Making or removing a zone, and an
  UPDATE with a prerequisite, still need a majority.
- An update key is made, removed and rolled with no majority, and no longer
  moves its zone's ETag or serial. When two nodes cut off from each other each
  make or roll a key of one name, both secrets sign, `secrets` in the key's
  entry counts them, and a roll leaves one. A signed request whose key's
  secret the node cannot open yet is answered SERVFAIL (was BADKEY).
  `POST /api/v1/keys/roll` rolls the keys of every zone, a pending reseed or
  not, and its answer has no `skipped`. A certbot file left with a secret that
  no longer signs is given the current one.
- Writes a node brings back too late to merge unasked are listed by that node
  at `GET /api/v1/late-data`, and an administrator keeps or drops each with
  `POST /api/v1/late-data/answers`.
- A signed zone whose signatures are stored is transferred as its serial names
  it, without changes that wait to be numbered.
- There may be several local administrators, each with a password of its own.
  `manannan admin-password NAME` changes that name's or adds it, and no longer
  replaces another's; `manannan admin-remove NAME` removes one. The one set
  before is carried over once, by the node the cluster is founded from. Of two of one name set on nodes cut off from each other, the
  first made signs in and the other is logged.
- New settings: `admin.tokens` (configured bearer tokens, by SHA3-256),
  `admin.limits`, `admin.cors_origins`, `admin.step_up` and
  `admin.step_up_acr`. `GET /api/v1/openapi.json` describes the API.
- The unused authentication plugin interface is removed.
- Dannan's own view of the node, at `manannan:read`:
  `GET /api/v1/dannan/members`, `/peers`, `/partition` and `/clock`.
- Every list is the contract's `{"items", "next"}`, with `sort`,
  `filter[field]` and `q` (docs/running.md, The admin API). The registry
  records are one list, each with its `state` (`kept` or `removed`), in
  place of `records` and `removed`, and the registries another
  (`GET /api/v1/registries`); a record set's `name` and `type`
  parameters are now `filter[name]` and `filter[type]`; update keys and
  nodes are paged too.
- The kit's fixed routes: `GET /health` and `/ready` (open),
  `GET /api/v1/whoami`, `/node` and `/cluster` (at `manannan:read`).
- The admin screens, a Tir Admin plugin (the `admin/` tree, packaged in
  `/usr/share/manannan/admin`): the node serves their manifest at
  `/.well-known/tir-admin.json` and their module under `/admin/`. New
  setting `admin.plugin`. Building the packages needs Node.js and npm.
  Its Upstreams screen sets and removes registries, adds a record for a
  node, and shows how each removed record's deletion stands.

## 0.6.0

Not yet released. Upgrade every node of a cluster together: a 0.5 node and a
0.6 node take no part in each other's key signing (docs/running.md,
Upgrading). A holder of the key-signing key that goes and does not return
is no longer retired by itself: an operator asks for it (docs/running.md).

- `manannan-keycheck`, the upgrade steps' check of a copy of a node's
  state, builds again against 0.6's store, and every gate builds it; its
  report is tested with the suite.
- On a node with key custody, registry records are added and removed through
  the admin API alone. The configuration no longer puts them in the store; a
  record it lists that the store does not bind to the node is not published,
  and each start warns of it. Records a 0.5 cluster keeps in its store carry
  over (docs/running.md, Upgrading).
- A registry's shared settings are read, set and removed through the admin
  API (`/api/v1/upstreams/{plugin}`); secrets stay in each node's
  configuration.
- Only the node a registry record is bound to ever deletes it at the
  registry. Before, any node did once that node had left the cluster; now the
  deletion stays owed and listed.
- A node cut off from the majority of the cluster writes nothing the
  cluster keeps as one: update keys and their rolls, and, for the lease
  holder, the key's ceremony and signing. Registries, their records and
  removals are written on such a node all the same and merged when the sides
  meet. The admin API answers 409 `no_majority` with the node's
  `reachable`, `needed` and `members`; the node's own writes wait, logged,
  until it is back. Before, a write made on each side of a split could be
  dropped unflagged when the cluster healed.
- An admin API change whose write the store did not finish in time answers
  503 `timed_out`, as may have been made, where it answered `unavailable`,
  which says nothing was written; so does rolling every key when it fails
  after a key is staged.
- Each zone keeps who may transfer it, as an ordered access list of
  networks and keys (first match decides), its NOTIFY targets, and whether
  IXFR is offered, through the admin API. A zone key made with
  `"update": false` serves transfers only: an UPDATE signed with it is
  NOTAUTH. A key a rule names that is removed matches nothing, is listed in
  the status (`dangling`) and is logged once. Zone transfers (AXFR and
  IXFR) are served as the list allows, from the client's view without its
  internal record sets, after the request's TSIG is checked (RFC 8945 5.2),
  every message signed under its key. IXFR sends the changes since the
  secondary's serial, from the journal, where the serial names the zone's
  content alone (unsigned, no set bound to nodes or a service, none that
  expires); otherwise the whole zone over TCP and the SOA over UDP.
- EDNS EXPIRE (RFC 7314): asked for, an authoritative answer or a zone
  transfer carries the zone's SOA EXPIRE. Transfers answer the request's
  OPT record in every message, BADVERS for a version not spoken, and an
  IXFR over UDP fills the payload both ends allow.
- What is sealed to a node (update keys' secrets, shares of the key-signing
  key) is sealed with X25519 and ML-KEM-768 together, and a node's own key is
  ML-DSA-65. What 0.5 sealed is still read, and sealed again in the new form.
- Each use of classical or weak cryptography that a standard forces logs a
  warning and has a setting that refuses it, under `relaxations`: Ed25519
  zone signatures, the resolver's classical DNSSEC checks, NSEC3's SHA-1,
  values sealed by 0.5 in X25519 alone (`sealing.x25519`), and values sealed
  to a node's key as custody version 1 derived it (`sealing.custody_v1`).
  The admin API's status counts what is left sealed in each of the last two
  forms (`sealed_older`), so both can be refused once every count is zero.
- The plugins are built into the daemon. Nothing is loaded at run time,
  `plugin_directories` is accepted and unused, and `manannan-dev` is gone.
- A UDP listener on a wildcard address answers from the address that was
  asked.
- A dynamic update that would make a record set too large for the store is
  refused whole.
- A re-sharing of the key-signing key that is abandoned, because a node left
  in the middle of it, no longer costs the other nodes the key.
- The key-signing key no longer needs every node. Its holders are the
  cluster's members that serve DNS, topped up to three by those that do not,
  in node-id order, up or not; a node refusing `dnssec.sign` never holds. Any
  t of them sign, t always
  fewer than the holders (1 of 2, 2 of 3, 3 of 5), so losing one node never
  stops signing. No node retires a holder by itself: an operator asks any
  node to (`POST /api/v1/nodes/<node>/retire`), and the coordinator retires
  it, from the key and the cluster's roster, only once more
  than half of the holders answer that they have not heard from it for
  `dnssec.retire_after` (24 hours) and the cluster's majority agrees the
  record of it; neither side of an even split retires
  the other, and one that returns joins as new. A live 2 of 2 key is
  re-shared to 1 of 2. Shares of a past generation are
  deleted from every node. A node keeps the share before a re-share beside
  its new one until a read answered by more than half of the cluster's
  members shows the new key naming it: a node cut off from that majority
  keeps both, one sealed share more at most, and logs why.
- A node without DNS holds its share of the key-signing key and signs its
  part, and nothing else: no zone-signing key, no update key, no batch
  acknowledgements. If every node with DNS is gone, the others keep the key.
- Update keys are sealed only to the nodes that serve DNS. A node that stops
  serving has its copies dropped by the others.
- Fixed: an update key made through the admin API was sealed to non-serving
  nodes.
- An update key can be rolled through the admin API, as when a node is
  retired: a new secret sealed to the serving nodes, the certbot credentials
  files the nodes name under `update_keys` rewritten, and the roll committed
  once each has; both secrets sign meanwhile. A key no node keeps a file for
  rolls as external, its new secret given once. Every key can be rolled at
  once (docs/running.md).
- What a node says of itself in the cluster's roster (that it serves, or
  refuses DNSSEC signing) counts only when well formed; anything else counts
  as absent and is logged.
- The systemd unit starts the daemon once the clock is synchronised, when the
  time daemon's wait service is enabled (docs/packaging.md).
- A deleted update key, or a key ceremony already closed, is not brought back
  by a node that rejoins with an old store.
- A node whose store refuses a write while it starts (a clock that will not
  stamp, a full disk) no longer ends: it serves what it has, warns, and tries
  the write again.
- A rollover of a node's zone-signing key that is interrupted, or whose state
  cannot be saved, no longer withdraws the old key early, nor rolls a second
  time early.
- A zone's SOA serial rises with every change written to the zone, two in one
  second too; it was the time of the latest change alone.
- A cluster whose agreement can agree, and whose every member keeps the zone
  journal, journals each change that moves a zone's serial: written first,
  its serial agreed by the cluster second, and applied by any node third, so
  one serial names one content on every node and none is reused. Entries a
  failed try left are swept; a lost agreed serial is founded again past
  every serial served, and IXFR crosses it only from a state the founding
  node served; a node that never served the zone serves nothing of it until
  that founding is agreed. Until then, a node keeps the serial above.
- A change of a zone's settings is no longer lost to a change of its records
  made at the same time on the same node, nor is a removed zone brought back
  by one: each change is written only on the zone it was decided from, and
  decided again where that has changed. Two nodes writing at the same moment
  are not covered, and a change made on one node takes effect on another once
  it has arrived there.
- Making or removing an update key moves its zone's ETag in the admin API. A
  key is made only for a zone that is stored, and a zone or key that exists
  is answered 409 to whoever makes it second.
- The package is built for arm64 and amd64, and needs Dannan 0.15 and Dagda
  0.9.
- The admin API's server logs a warning when it answers 503 because it is
  full, and when it drops a request unanswered.
- docs/running.md says how to make several nodes one cluster, and
  docs/standards.md which standards are followed, and how far.
- An update key may use HMAC-SHA384 or HMAC-SHA512 as well as HMAC-SHA256
  (the admin API's `algorithm`), with a secret as long as its hash. SHA-1
  and MD5 are not taken.
- An update is read whatever its number of records, up to what a 64 KiB
  message holds, where 1024 was the most; `dns.update_records` sets fewer.
  The updates waiting for their thread (`dns.update_queue`, 64) and the
  queries waiting for recursion (`resolver.queue`, 256) are settings.
- DNS over TCP's bounds are settings: `dns.tcp_connections` (256),
  `dns.tcp_per_client` (16, where 8 was fixed, so a secondary is never
  refused below Knot's or BIND's own transfer limits) and `dns.tcp_timeout`
  (10 s, Knot's tcp-idle-timeout, as before).
- How often a change to a zone that another change overtakes is tried
  again before it is given up is a setting, `dns.change_tries` (8).
- How long a change to a zone may take, an UPDATE's from its arrival and
  its wait for a zone with a reseed pending included, is a setting,
  `dns.change_deadline` (30 s).
- The server says what it is in class CH (RFC 4892) where it is set:
  `dns.version` (version.bind, version.server), `dns.hostname`
  (hostname.bind) and `dns.server_id` (id.server). Each is refused when
  not set, as every query in class CH was before.
- A record set whose presentation form passes the store's 64 KiB bound on a
  value (escaped TXT, say) is stored in wire form, where it was refused: an
  update holding it was REFUSED. Every set one DNS message carries is
  stored. Sets that fit are written as before, so a 0.5 node reads them,
  and wire form is written only once every member of the cluster
  advertises that it reads it; until then such a set is refused as before.
- The admin API's bounds on a request's body are settings:
  `admin.body_limit` (64 KiB) and, for a change batch, `admin.batch_limit`
  (1 MiB).
- The key-signing key signs the CDS and CDNSKEY sets as well as the DNSKEY
  set (RFC 7344 section 4.1); each node's zone-signing key signed them
  before. The three sets and their signatures are held in the zone
  (`keystate/<zone>`), journalled with it, so every node serves the same
  key records at one serial. A newer signing raises the serial, and the
  key state goes with the zone and with its DNSSEC. Every node of a
  cluster takes this together (docs/running.md, Upgrading).
- Fixed: the key-set signatures carried an original TTL of 3600 whatever
  the zone's TTL, so they did not validate at any other (RFC 4034 section
  3.1.4, RFC 4035 section 2.2). They now carry the zone's TTL and are
  signed again when it changes.
- Owed in 0.6.0: delete signalling (RFC 8078) and a key-signing key kept
  offline.
- A threshold-signed zone's DNSKEY set signature that is due to be signed
  again (half its thirty days left) is logged at WARN on each load, and one
  past its expiration at ERROR, saying how long ago; the zone is still served
  with it. The admin status counts both (`dnssec.key_set_signatures_due`,
  `dnssec.key_set_signatures_expired`) and shows each zone's expiration and
  flags under `dnssec.zones`. A node without DNS serves no zone, and so
  logs and counts none.
- A record type is named by any mnemonic of the IANA RR type registry that
  Knot knows (SVCB, HTTPS, TLSA, RRSIG and the rest), in any case, as well as
  by `TYPEnnn`, in the admin API, its listing filter and zone files, and is
  given back as the upper-case mnemonic. Types beyond the ten read in their
  own syntax still take RFC 3597's generic form, and the meta types (OPT,
  TSIG, AXFR and the rest) are refused by name as by number. Sets of a type
  named since are still keyed `TYPEnnn` in the store.

## 0.5.3

A security release for nodes whose internal resolver recurses (`resolver.listen`
set, with no `forwarders`). Other nodes are not affected.

- The resolver no longer accepts a denial, or an unsigned delegation, whose
  DNSSEC proof does not show it: an NXDOMAIN without proof that no wildcard
  matches, a denial from the parent's side of a zone cut, a missing DS proved
  by a record that names no delegation, and an NSEC expanded from a wildcard.
  Any of them could let a forged answer pass, or a signed name be taken for
  an unsigned one.
- It no longer answers SERVFAIL for valid answers: no data at an empty
  non-terminal or from a wildcard, and zones served by their parent's servers.
- A client that sets CD is given what fails validation, as it asked. An
  answer proved only by an opt-out span no longer carries AD.
- A node holding both a zone and its parent answers the child's DS from the
  parent.

## 0.5.2

- Built on Dannan 0.14.1 and Dagda 0.8.2 (the stack's Boost 1.92.0; bulk
  transfers no longer starve a node's control lane). The package depends on
  libdannan0.14 and libdagda0.8.2. Nothing else changes.

## 0.5.1

- Records a dynamic update writes at an `_acme-challenge` name are kept
  with TTL 0, whatever TTL the client sent, so a CA validating one
  certificate never reads another's challenge from its cache.
- The `source` and `registry` blocks no longer draw "unknown key ... not
  read" warnings at every start: they were always read.

## 0.5.0

- Plugin ABI 3, keeping ABI 2's interface (a plugin built for 2 builds
  unchanged, but must be rebuilt): AAAA records beside A, a source's IPv6
  address, the registrar and authentication plugin kinds, and a settings
  schema per plugin.
- Manannan is a node on Dannan, the group's network layer, with Dagda's
  store beside it once the node has key custody. With no cluster named it is
  a cluster of one on loopback and keeps its records as before; its state is
  in `/var/lib/manannan`. Its log is Dannan's; `manannan --help` lists every
  setting; a reload (SIGHUP) still retries every record at once.
- With the store open, the registries live in it, shared by the cluster:
  once, at its first start, each node (founding or joining) puts its own
  there, each record bound to it, and each node keeps only the records
  bound to it. Credentials stay in each node's `secrets.yaml`. Each node
  records the addresses it observes.
- The package makes the node's key custody on install or upgrade, sealed
  with `systemd-creds` into an encrypted credential bound to the machine,
  and the unit imports it; without it the node runs as before. The
  package is built against the installed Dannan and Dagda, and ships
  running.md and configuration.md.
- A DNS server, off unless `dns.listen` names addresses: UDP and TCP on
  each, DNS cookies (RFC 7873, server cookies as RFC 9018), response rate
  limiting per client prefix (`dns.rate_limit`) with truncated answers to
  some of what it drops, and TCP connections bounded and timed out. The unit
  grants `CAP_NET_BIND_SERVICE` and no longer sets `PrivateUsers=`.
- The zones live in the store, shared by the cluster, a record set at a
  time, so edits to different record sets never conflict. Each node serves
  them from its own copy at once after a restart, repairs what merged edits
  left invalid in the same way as every other node, and derives the SOA
  serial from the zone's latest change.
- A and AAAA record sets can be bound to nodes, answering with the
  addresses of those that are up, reachable from outside and recently
  observed, or the last known when none is; and a record set can be
  internal, answered only to `dns.internal_networks`.
- DNSSEC answers for a signed zone when a query sets DO: each RRset with
  its RRSIGs, DS at a cut answered by the parent, and authenticated denial
  by NSEC3 or NSEC, wildcards included.
- A zone can ask to be signed (Ed25519): each node signs it with its own
  zone-signing key, derived from its key custody and never stored, and
  publishes the key's public half for the zone's DNSKEY set.
- The key-signing key is a threshold key (FROST, RFC 9591): the nodes make
  it together, any 3 of 5 sign the DNSKEY set (all of them when there are
  fewer than three), no node ever holds it, and it is re-shared when the
  nodes change, its public key kept. A node serves a signed zone only once
  its own key is in the DNSKEY set the threshold key signed.
- Service record sets: an A, AAAA or SRV record set can answer with the
  nodes whose roster advert marks them as offering a service, following
  their health, each SRV member under its own host name.
- A resolver for internal clients, off unless `resolver.listen` names
  internal addresses (never a public one): the cluster's zones answered
  from them, every other name forwarded to `resolver.forwarders` over the
  client's transport, cached by TTL and bounded, SERVFAIL when none answers.
  Without forwarders it recurses from the root servers itself: referrals,
  CNAMEs and glueless name servers followed, answers and denials cached,
  nothing believed outside the zone a server was asked about, and every
  resolution bounded in queries, referrals, depth and time. Recursion
  validates DNSSEC from the root's trust anchors (`resolver.validate`, on
  by default): AD on what verifies, SERVFAIL on what does not, unsigned
  zones answered plainly. RSA signatures are verified there, other
  people's only; nothing of Manannan's own uses RSA.
- Views: one name answering differently per network. A view names the
  networks it answers; a record set in a view replaces the default one at
  the same owner and type for clients there.
- Signed dynamic update (RFC 2136 with TSIG, HMAC-SHA256): a key per zone
  or subtree, its secret sealed to each node; what an update writes expires
  after the key's lifetime unless renewed. Updates are taken off the query
  path, queued and bounded.
- `cloudflare_trace` reads the IPv6 address too with `ipv6: true`;
  `aws_route53` keeps AAAA records with `families: [ipv4, ipv6]`, for the
  plugin or per record.

## 0.4.2

- `cloudflare_trace` reaches its default endpoint by address,
  `https://1.1.1.1/cdn-cgi/trace`, whose certificate covers it, so no
  resolver stands between. A resolver that answered for one.one.one.one
  itself made the source refuse every cycle. An `endpoint` set in the
  configuration is unchanged.

## 0.4.1

Security: the address source can now be trusted without RSA.

- A new source, `cloudflare_trace`, reads the public IPv4 address over
  HTTPS with no RSA anywhere: the handshake offers only ECDSA and EdDSA
  signatures, and the answer is refused unless every certificate in the
  verified chain has an ECDSA or EdDSA key and signature. It is the packaged
  default for new installs.
- `amazon_check_ip` is unchanged, but its endpoint serves only RSA
  certificates, so a forged answer under a broken RSA key would be
  published. Existing installs keep their configuration: switch the source
  as `docs/running.md` describes.

## 0.4.0

Breaking: the configuration and the package layout change. An upgrade of
the package migrates a 0.3 installation (see `docs/running.md`).

- The configuration is `/etc/manannan/config.yaml`, and keys go in
  `/etc/manannan/secrets.yaml`, merged over it and readable by the service
  alone. The environment file is gone.
- Any setting can be overridden by `MANANNAN_<KEY>` in the environment or
  `--<key>` on the command line; `--config` and `--secrets` name the files.
- `log.level` (`all`, `debug`, `info`, `warn`, `error`) replaces
  `manannan.log_level` and `LOG_LEVEL`; `log.format: json` writes one JSON
  object per line.
- `manannan migrate` converts a 0.3 installation's files.
- The daemon is `/usr/bin/manannan` and runs as the `manannan` system user.
- A failing record, or the source, backs off (doubling from one cadence to
  64) and is parked after 8 failures in a row; it is still retried every 64
  cadences and at once when the address changes. `systemctl reload manannan`
  retries everything now.
- AWS keys are held in locked memory that is wiped on release, and are never
  logged.
- Route 53 responses are capped at 1 MiB and check IP bodies at 64 bytes.
  Record names with an escape that is not an octal byte no longer fail the
  lookup.
- `manannan-dev` installs only the plugin interface.

## 0.3.0

- Debian packages for trixie arm64, a hardened systemd unit, a manual page and
  `--version`.
- A use after `dlclose` in duplicate plugin detection fixed.

## 0.2.0

- Registries manage any number of records, each reconciled on its own;
  Route 53 records across zones and accounts, with per-record credentials and
  `${NAME}` references to the environment (plugin ABI 2).
- Keys moved from the configuration to an environment file.

## 0.1.0

- The daemon, the plugin loader, the amazon_check_ip source and the
  aws_route53 registry with SigV4.
