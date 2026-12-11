# Changelog

Newest first.

## 0.5.5

- The key-signing key's records in the store are read with bounds: a value
  of at most 1 MiB, YAML of bounded depth, a map of the expected fields,
  names of 1 to 255 octets, at most 1024 in a list and none twice, and
  integers in their range. A record that fails is refused with its reason
  in the log, and the ceremony's step goes on: a record of one node could
  end the step on every node, so that no DNSKEY set was signed.
- A record that cannot be read is never destroyed. A key that cannot be
  read is kept and signs nothing, and no new key is made over it; the
  admin API's DNSSEC state shows `key_state` (none, readable, or
  unreadable and why). A share that cannot be read is set aside under
  `quarantine/`, and the node takes its share again from the open
  ceremony. A sealing key, commitment or part that cannot be read is made
  again by its owner; a signing request is asked again; a signed set is
  signed again.
- A ceremony that cannot go on is recorded as abandoned, so the next one
  opens with a new number and no node takes up the old one.
- Mixed versions: 0.5.4 and 0.5.5 write the same records. Upgrade one node
  at a time, while no ceremony is open.

## 0.5.4

- The threshold key-signing key has no special node, and any node may go
  for good. Its holders are the cluster's agreed members that can take
  part, present or not, and t is always fewer than the holders (1 of 1 and
  of 2, then n/2+1), so losing one never stops signing. A ceremony waits
  until every member is present. A holder unheard for `dnssec.retire_after`
  (24 hours by default) is retired from the key and from the cluster's
  roster, but only while the coordinator sees a majority of the roster and
  more than half of the holders report it gone, and only in a write fenced
  by the coordinator's lease. A retired node that returns joins as a new
  member. Shares of a past generation are deleted from every node. A
  backup of a node's store holds its generation's share and is as
  sensitive as the key. See docs/running.md.
- A key already made on two nodes is 2 of 2, and it stays so: installing
  0.5.4 does not re-size a live key. `dnssec.resize_key` (off by default)
  re-shares it to 1 of 2, with its public key kept. It counts on the node
  that coordinates at the time, so set it on every node, and only when
  that step is wanted.
- A member keeps the share of the key in use until a re-sharing closes, so
  a re-sharing abandoned partway keeps the key. No ceremony reuses an
  earlier one's number, and a ceremony or a signing request brought back
  by an old store is removed, not taken up.
- A node whose store refuses a write at start (its zone-signing key, its
  sealing key, its registries' import or the first administrator password)
  keeps serving and tries the write again, warning with the store's reason,
  instead of ending.
- A change to a zone's settings could be lost when two changes to the
  zone met. Each change is now written on the zone it was decided from,
  and decided again when it has been overtaken. The admin API answers 409
  or 412 when a change sent with an ETag finds the zone changed.
- Limit: a zone's SOA serial is the second of its latest change, so two
  changes in the same second share one serial. Only Manannan's own
  replication carries zones (there are no AXFR secondaries), so nothing
  relies on the serial to see the second change.
- Sealing is unchanged from 0.5.3: shares and update keys are sealed with
  crypto_box to each node's X25519 sealing key. Nothing here weakens 0.5.3.
- Built on Dannan 0.14.2 and Dagda 0.8.2.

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
