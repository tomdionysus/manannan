# Configuration

Manannan reads `/etc/manannan/config.yaml` and the secrets in
`/etc/manannan/secrets.yaml` beside it (`/usr/local/etc/manannan` for a source
install). Restart the service after changing either.

## The configuration file

```yaml
manannan:
  cadence: 5m
  source: cloudflare_trace
  registries:
    - aws_route53

log:
  level: info
  format: text

source:
  cloudflare_trace:
    timeout_seconds: 10

registry:
  aws_route53:
    ttl: 60
    records:
      - name: home.example.com
        hosted_zone_id: Z0123456789ABCDEFGHIJ
      - name: example.org
        hosted_zone_id: Z9876543210KLMNOPQRST
        ttl: 300
```

The `manannan` block selects plugins, and each plugin reads its own block, at
`source.<name>` or `registry.<name>`. A value written as `${NAME}` is taken
from the environment.

Usually only `records` needs editing in the packaged file. On a node with key
custody, records are added through the admin API instead, and one listed here
is not published ([running.md](running.md), "The registries in the store"). It is a conffile, so upgrades keep your
changes. It holds no secrets and is readable by everyone.

## Secrets

Keys go in `/etc/manannan/secrets.yaml`, which the package creates owned by
the `manannan` user that the service runs as, and readable by it alone.
Manannan refuses to start if anyone else can read it.

```sh
sudoedit /etc/manannan/secrets.yaml
```

```yaml
registry:
  aws_route53:
    credentials:
      access_key_id: AKIA...
      secret_access_key: ...
```

The secrets file is merged over the configuration: mappings merge key by
key, and anything else, a list included, replaces what the configuration
has. So a record with credentials of its own is written in secrets.yaml by
repeating the whole `records` list there.

The daemon keeps the secret key and session token in memory that is locked
out of swap, left out of core dumps and wiped when it is released, and never
writes them to the log.

## Overriding a setting

Any setting the two files give a single value to, and `log.level` and
`log.format` always, can be overridden without editing them:

| Setting | Environment | Flag |
| --- | --- | --- |
| `log.level` | `MANANNAN_LOG_LEVEL` | `--log-level` |
| `manannan.cadence` | `MANANNAN_MANANNAN_CADENCE` | `--manannan-cadence` |
| `registry.aws_route53.ttl` | `MANANNAN_REGISTRY_AWS_ROUTE53_TTL` | `--registry-aws-route53-ttl` |

The environment variable is `MANANNAN_` and the path in capitals with `.`
as `_`; the flag is the path with `.` and `_` as `-`. A flag overrides the
environment, which overrides the files. An empty variable is ignored; an
unknown flag stops startup. `--config` and `--secrets` name the two files.

## Route 53 credentials

Credentials cascade. The plugin-level `credentials` block applies to every
record, and any field it leaves empty falls back to `AWS_ACCESS_KEY_ID`,
`AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` in the environment. A
record's own `credentials` block replaces the base identity entirely and has
no environment fallback, so it must be complete.

Each identity needs only the following, scoped to the hosted zones it serves:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["route53:ListResourceRecordSets", "route53:ChangeResourceRecordSets"],
    "Resource": ["arn:aws:route53:::hostedzone/Z0123456789ABCDEFGHIJ"]
  }]
}
```

Attach it to a dedicated IAM user and issue that user an access key.

## Settings

### `manannan`

| Setting | Default | |
| --- | --- | --- |
| `cadence` | required | Interval: integer plus `ms`, `s`, `m` or `h` |
| `source` | required | Source plugin name |
| `registries` | required | Registry plugin names |
| `plugin_directories` | | Read before 0.6.0, when plugins were loaded from it; accepted and unused |

### `log`

| Setting | Default | |
| --- | --- | --- |
| `level` | `info` | `all`, `debug`, `info`, `warn` or `error` |
| `format` | `text` | `text`, or `json` for one JSON object per line |

### `cluster`

The node's settings, read by Dannan's configuration reader; `manannan --help`
lists them all. The ones an operator sets:

| Setting | Default | |
| --- | --- | --- |
| `cluster.state` | `/var/lib/manannan` | The node's state directory |
| `cluster.key` | a cluster of one | The cluster key file every node of the cluster holds |
| `cluster.bootstrap` | none | Peers to join, `HOST:PORT` |
| `cluster.listen.address`, `.port` | loopback, any port, as a cluster of one | Where the node listens for its peers; `7437` once a cluster is named |
| `cluster.listen.advertise` | none | The host the other nodes dial |
| `cluster.name`, `cluster.domain` | none | A name for people; the node's failure domain, one per site |
| `cluster.genesis` | a cluster of one's own node, otherwise none | The node ids that found the cluster's agreement, the same on every node for the cluster's life |
| `cluster.custody.credential` | none | The systemd credential holding the key custody's root (see [running.md](running.md)) |

With neither `cluster.key` nor `cluster.bootstrap` the node is a cluster of
one, as 0.4 was a single process. Making several nodes one cluster is in
[running.md](running.md).

`cluster.genesis` names the nodes, by node id (the file `node-id` in the
state directory), that found the cluster's agreement, which the zone journal
needs (running.md). It is set once, when the cluster is formed, to the same
value on every node, and never changed: a node with another value is refused
by its peers. The first node alone is enough; the agreement moves onto the
nodes that join. A node of the set founds the agreement when it starts.
Without it a node agrees nothing and keeps the serial without the journal.
The agreement's acceptors must also keep their promises on disk; until this
release's store does (it comes with Dagda 0.9.0), no node serves or founds
it, and the journal stays off whatever `cluster.genesis` says.

### `dns`

| Setting | Default | |
| --- | --- | --- |
| `listen` | none | Addresses to answer DNS on, UDP and TCP: `ADDRESS:PORT`, or `[ADDRESS]:PORT` for IPv6 |
| `rate_limit` | `20` | Responses a second over UDP to one client prefix (a /24, or a /56 for IPv6); `0` for no limit |
| `internal_networks` | none | Networks, `ADDRESS/PREFIX`, whose queries are also answered the internal record sets |
| `update_records` | `13104` | The most records a dynamic update may carry, every section's together, from 1; the default is the most a 64 KiB message holds, and more is FORMERR |
| `update_queue` | `64` | Updates waiting for the node's update thread, and zone transfers for its transfer thread, each up to this many, from 1 to 1048576; past it more go unanswered, and the client retries |
| `tcp_connections` | `256` | DNS connections over TCP held at once, from 1 to 1048576; past it a new one is closed |
| `tcp_per_client` | `16` | DNS connections over TCP one address may hold, from 1 to 1048576. One past it (or past `tcp_connections`) is closed at once, counted in the admin API's status (`dns.tcp_refused`) and logged once a cycle for each client |
| `tcp_timeout` | `10s` | How long a connection over TCP waits for its next query, or to read or write one (Knot's tcp-idle-timeout): a number with `ms`, `s`, `m` or `h` |
| `transfer_timeout` | `500ms` | How long each message of a zone transfer out may take to write (Knot's tcp-io-timeout): a number with `ms`, `s`, `m` or `h` |
| `change_tries` | `8` | How often a change to a zone (an update, or an admin API write) that another node's change overtakes is decided again before it is given up, from 1 to 1048576 |
| `materialise_interval` | `60s` | How long a record set bound to nodes or a service, in a journalled zone, keeps the value the materialiser stored before a pass may store another; transfers serve the stored value (running.md, "Zone transfers out"). A number with `ms`, `s`, `m` or `h`, from `1s` to `1h` |
| `change_deadline` | `30s` | How long a change to a zone may take: an update from its arrival, its time waiting for the update thread included, and each agreement and store call a change makes. The last quarter of a change's time is kept for what follows its agreement on the node (applying it, its writes outside the zone, reading back an outcome not known): its tries and agreement end before it, and a change that gets the zone only within that quarter, after waiting for it, ends there as a timeout with nothing written. It is also how long an update, a step of an update key's roll or the drop of a sealing waits for a zone with a reseed pending (running.md); past it the update is answered SERVFAIL, and a roll step or drop is tried again at the next load. A number with `ms`, `s`, `m` or `h`, more than nothing |
| `snapshot_entries` | `1000` | A journalled zone is snapshotted every this many serials, from 1 to 4294967296; a node builds a zone from its newest snapshot and the changes above it |
| `snapshot_octets` | `16777216` | Or once this many octets of changes are applied since the last snapshot, up to 1099511627776; `0` for none |
| `journal_octets` | `104857600` | The octets of changes kept below a zone's newest snapshot (with those back to the snapshot the oldest version is built from), for IXFR, up to 1099511627776 (Knot's `journal-max-usage`) |
| `journal_depth` | `20` | The changes kept below a zone's newest snapshot, for IXFR, from 2 to 4294967296 (Knot's `journal-max-depth`) |
| `version` | none | The TXT answered in class CH at `version.bind` and `version.server`, at most 255 octets |
| `hostname` | none | The TXT answered in class CH at `hostname.bind`, at most 255 octets |
| `server_id` | none | The TXT answered in class CH at `id.server` (RFC 4892), at most 255 octets |

With no `listen` the node answers no DNS. Over the rate limit, responses are
dropped, and every second one is sent truncated so that a real client
retries over TCP; TCP, and queries carrying a valid DNS cookie, are not
limited. A query in class CH is refused unless it asks for one of
`version`, `hostname` or `server_id` that is set. See [running.md](running.md).

### `resolver`

| Setting | Default | |
| --- | --- | --- |
| `listen` | none | Internal addresses to resolve for clients on, `ADDRESS:PORT`: loopback, private, link-local or unique local only |
| `forwarders` | none | The resolvers names outside the cluster's zones are forwarded to, `ADDRESS:PORT` |
| `validate` | true | Whether recursion validates DNSSEC |
| `queue` | `256` | Queries waiting for recursion, from 1 to 1048576; past it more go unanswered, and the client retries |

With no `listen` there is no resolver. It answers the cluster's zones
itself, and every other name by forwarding to `forwarders`, or, with none
named, by recursion from the root servers; either way answers are cached
by their TTL.

Recursion validates DNSSEC from the root's published trust anchors: a
signed answer that verifies carries the AD flag (to clients that ask with
DO or AD), one that does not is SERVFAIL, and a name in an unsigned zone is
answered plainly. A client that sets CD (checking disabled) validates for
itself: it is given what was found, unvalidated and without AD. The validator
checks RSA signatures, since the root and most zones sign with RSA; it never
makes, serves or accepts an RSA key of its own. Forwarded answers are passed on as the forwarder gave them.

### `admin`

| Setting | Default | |
| --- | --- | --- |
| `listen` | none | Addresses to serve the admin API on, over HTTPS: `ADDRESS:PORT`, or `[ADDRESS]:PORT` for IPv6 |
| `public` | false | Whether `listen` may name public addresses (or `0.0.0.0`); without it, only loopback, private, link-local or unique local ones |
| `certificate` | none | The HTTPS certificate chain, PEM, leaf first; with `key` |
| `key` | none | Its private key, PEM |
| `local` | true | Whether the local administrator may sign in |
| `body_limit` | `65536` | The most body a request may carry, in octets, from 1024 to 1073741824; past it, 413 |
| `batch_limit` | `1048576` | The most body a change batch may carry, in octets, from 1024 to 1073741824 |
| `tokens` | none | Bearer tokens for automation: a list of `{subject, name, sha3_256, scopes}`, `name` optional |
| `limits` | none | Callers held to some zones: a list of `{subject, zones}` |
| `cors_origins` | none | The origins a browser may call the API from, such as a console's |
| `issuers` | none | The Lugh issuers whose access tokens the API takes: https URLs, each exactly as its tokens name it (`iss`) |
| `issuer_ca` | the system's | A PEM file of the CA certificates that vouch for the issuers' HTTPS certificates; only with `issuers` |
| `step_up` | none | Routes, `METHOD pattern` as in the API's description, that take only a credential signed on with one of `step_up_acr` |
| `step_up_acr` | none | The sign-on assurance (OIDC `acr`) values `step_up`'s routes take; needed with `step_up` |
| `plugin` | the packaged screens (`/usr/share/manannan/admin`) | The directory holding the admin screens, a Tir Admin plugin, with its `tir-admin.json`; with none there, no screens are served |

With no `listen` there is no admin API, and it needs the store (key
custody), as the zones do. The local administrator is one username and
password for the whole cluster, kept in the store as an Argon2id hash and
set with `manannan admin-password` (see [running.md](running.md)); turn
`local` off on nodes where it should not be used. It is private by default: open it to the
internet only on purpose, and prefer a VPN or an SSH tunnel.

Every route needs one scope, and no scope implies another:
`manannan:read` (zones, records, change batches, DNSSEC, nodes, status,
upstreams, the change log), `manannan:records.write` (submitting changes),
`manannan:keys.write` (update keys and rolls) and `manannan:admin` (creating,
changing and deleting zones, rolling every key, retiring and forgetting
nodes, changing upstreams). The local administrator holds all four. A token
in `tokens` is kept by the SHA3-256 of its text, in hex
(`printf %s "$TOKEN" | openssl dgst -sha3-256`), never by the text, with
the scopes it holds:

```yaml
admin:
  tokens:
    - {subject: "ci", name: "Deploys", sha3_256: "9f86...", scopes: ["manannan:read", "manannan:records.write"]}
  limits:
    - {subject: "ci", zones: ["example.com"]}
```

A subject `limits` names reaches only the zones listed: another zone reads
as not there (404 `not_found`), creating one outside them and every route
of the cluster as a whole are refused (403 `forbidden`), and the zone list
and the change log hold its zones alone. A subject it does not name reaches
every zone. A change to either list takes a restart.

`issuers` turns on Lugh's sign-on, beside the local administrator and
`tokens`. The API then takes an access token of a Lugh named there, made for
the audience `manannan`, at the `manannan:` scopes it carries; another
service's scopes count for nothing here. The issuers' keys are fetched at
the start and kept fresh, over HTTPS with the node's own post-quantum TLS
algorithms alone: an issuer whose certificate is ECDSA or RSA is refused.
`issuer_ca` names the CA when it is not one of the system's. Tokens are
checked on the node, so an issuer that is down stops no token already
issued; until an issuer's keys first come its tokens answer 503
(`unavailable`), and the reason is logged. A change to either takes a
restart.

```yaml
admin:
  issuers: ["https://id.example.com"]
  issuer_ca: /etc/manannan/issuer-ca.pem
```

The admin screens are a Tir Admin plugin, not a page of their own: a Tir
Admin console loads them from the node, which serves their manifest at
`/.well-known/tir-admin.json` and their module under `/admin/`, open, as
static files. The console's origin goes in `cors_origins`. A `plugin`
directory whose `tir-admin.json` cannot be read means no screens (logged at
the start); one that is not of contract 1, or names its module outside
`/admin/`, stops the node with the reason.

Without `certificate` and `key` the node makes its own: an ECDSA P-256 key
and a self-signed certificate for the host's name, `localhost` and the
addresses listened on, kept in the state directory's `admin` directory (its
owner's alone) and made again within thirty days of its end, or when the
names listened on change. Its SHA-256 fingerprint is logged
at each start, so a browser's warning can be checked against it. An RSA
certificate is refused.

### `dnssec`

| Setting | Default | |
| --- | --- | --- |
| `dnssec.retire_after` | 24h | How long a holder of the threshold key-signing key may go unheard before a node reports it gone, and answers yes to an operator's ask to retire it: a number with `ms`, `s`, `m` or `h` |

No node retires a holder by itself. A holder is retired, from the key and
from the cluster's roster, only on an operator's ask through the admin API,
once more than half of the key's holders have answered yes, each having
not heard it for this long; the ask stands for twice this long (see
docs/running.md). Set it alike on every node.

### `update_keys`

| Setting | Default | |
| --- | --- | --- |
| `update_keys.<key>.certbot_ini` | none | The certbot RFC 2136 credentials file this node keeps for the update key `<key>` through the key's rolls: an absolute path |

```yaml
update_keys:
  acme.example.com.:
    certbot_ini: /var/lib/manannan/certbot/acme.example.com.ini
```

A node that serves DNS and names an ini here claims it. Each roll of that
key then waits for this node to write the next secret into the ini's
`dns_rfc2136_secret` line before the roll commits. No other line of the
file changes (docs/running.md, "Rolling an update key"). Key names are matched
case-insensitively, with or without the final dot. Two keys cannot name one
ini.

The service runs as the `manannan` user and cannot reach `/root` or most of
`/etc`, so the ini goes in a directory that user owns, such as
`/var/lib/manannan/certbot`. The ini and its directory must be owned by
that user and must not be writable by its group or by anyone else. The ini
must not be a symlink. A file that fails these checks, or has no
`dns_rfc2136_secret` line or more than one, is named in a warning at start
and not kept. certbot runs as root, so it still reads the file.

A node without DNS holds no update keys, so it keeps no ini. Remove an entry
and restart: the node withdraws its claim, and later rolls stop waiting for
it.

### `relaxations`

Where a standard leaves no post-quantum or modern choice, Manannan relaxes
its security for that use alone, logs a warning each time it does, and
offers a setting to refuse it.

| Setting | Default | |
| --- | --- | --- |
| `dnssec.nsec3.refuse` | false | Whether to refuse NSEC3, whose hash is SHA-1 (RFC 5155 defines no other) |
| `dnssec.sign.refuse` | false | Whether this node refuses to sign its zones with Ed25519, a classical signature: DNSSEC has no post-quantum algorithm |
| `dnssec.validate.refuse` | false | Whether the resolver refuses classical DNSSEC signatures (RSA, ECDSA, EdDSA), the only kind DNSSEC has |
| `sealing.x25519.refuse` | false | Whether to refuse opening what 0.5 sealed with X25519 alone (update keys' secrets, threshold key shares) |
| `sealing.custody_v1.refuse` | false | Whether to refuse opening what was sealed to the node's key as custody version 1 derived it |

With NSEC3 allowed, a warning is logged for each zone signed with NSEC3 and
for each NSEC3 denial the resolver checks, as `relaxation dnssec.nsec3 used:
accepted ...`; a denial whose warning cannot be written is not accepted.
Refused, every signed zone is served with NSEC whatever its own setting
asks, and the resolver accepts no NSEC3 proof: a denial from a zone that
proves it only by NSEC3 is answered SERVFAIL, while NSEC proofs are checked
as before.

With signing allowed, a warning is logged when the node takes up its
zone-signing key and for each zone it comes to sign. Refused, the node
derives no zone-signing key, takes no part in the threshold key-signing
key, and serves every zone unsigned, saying so among the zone repairs.
Set it alike on every node: a zone signed by some nodes and not others
fails validation where a parent publishes its DS.

When the resolver validates (`resolver.validate`), each signature it
verifies is a use of `dnssec.validate` and logs one warning. Refused, no
signature verifies, so every signed zone fails validation and is answered
SERVFAIL; to resolve without validating, set `resolver.validate: false`
instead.

Everything 0.6 seals is sealed with X25519 and ML-KEM-768 together. A
value 0.5 sealed with X25519 alone is opened under `sealing.x25519`, one
warning for each, and sealed again in the new form, so the warnings stop
once every node has run 0.6 for a zone load. Refused, such a value is not
read: an update key sealed only that way signs nothing on this node until
another node seals it again, and a threshold share sealed that way is lost
to this node, so the key-signing key must be made again if too few remain.

A value sealed to the node's key as custody version 1 derived it (0.5's
derivation, before `manannan upgrade-custody`) is opened under
`sealing.custody_v1` in the same way, a warning for each, and sealed again
to the current key; refused, it is not read, with the same consequences.

The admin API's status (`GET /api/v1/status`) counts what is left sealed to
the answering node in each of these forms, as `sealed_older.custody_v1` and
`sealed_older.box`, as of its last zone load; a line is logged each time
the counts change. Once both are zero on every node, set both refuse
settings to true: nothing is opened that way again.

### `tls.relaxations`

Every TLS connection offers the hybrid key exchange X25519MLKEM768 and
ML-DSA-65 certificates, and nothing classical. Where an external system
serves no post-quantum certificate, or a browser takes none, the connection
takes the classical one under its own relaxation: a warning at each
handshake that uses it, as `relaxation <name> used: accepted ...`, and a
setting that refuses it. Refused, that connection fails its handshake.

| Setting | Default | |
| --- | --- | --- |
| `tls.relaxations.aws.checkip.refuse` | false | Whether to refuse checkip.amazonaws.com's RSA certificate chain, and X25519 where it offers no hybrid group (`source.amazon_check_ip`) |
| `tls.relaxations.aws.route53.refuse` | false | Whether to refuse Route 53's RSA certificate chain, and X25519 where it offers no hybrid group (`registry.aws_route53`) |
| `tls.relaxations.cloudflare.trace.refuse` | false | Whether to refuse the trace endpoint's ECDSA certificate chain (`source.cloudflare_trace`); its key exchange stays hybrid |
| `tls.relaxations.admin.browser.refuse` | false | Whether the admin listener refuses to present its ECDSA certificate, which browsers need; its key exchange stays hybrid |

RSA is accepted only on the two AWS connections, which serve nothing else,
and never in what Manannan serves.

### `source.cloudflare_trace`

The packaged source. It reads the public IPv4 address from a trace endpoint
over HTTPS with no RSA anywhere: the handshake offers only ECDSA and EdDSA
signatures, and the answer is refused unless every certificate in the
verified chain has an ECDSA or EdDSA key and signature. The address becomes
the published record, so an answer that cannot be trusted that far is never
used. The default endpoint is named by its address, which its certificate
covers: some resolvers answer for Cloudflare's names themselves, and a
source reached through one of them is refused.

| Setting | Default | |
| --- | --- | --- |
| `endpoint` | `https://1.1.1.1/cdn-cgi/trace` | An `https://` URL answering `key=value` lines with one `ip=` |
| `ipv6` | `false` | Also read the IPv6 address, for AAAA records |
| `endpoint_ipv6` | `https://[2606:4700:4700::1111]/cdn-cgi/trace` | The same, reached over IPv6 |
| `ca_file` | the system's roots | PEM file of the roots to trust instead |
| `timeout_seconds` | `10` | |

### `source.amazon_check_ip`

Kept for existing set-ups. Its endpoint serves only RSA certificates, so it
is the weaker choice: prefer `cloudflare_trace`.

| Setting | Default | |
| --- | --- | --- |
| `endpoint` | `https://checkip.amazonaws.com/` | Must return a bare IPv4 address |
| `timeout_seconds` | `10` | |

### `registry.aws_route53`

| Setting | Default | |
| --- | --- | --- |
| `records` | required | List of records, below |
| `ttl` | `60` | Default TTL in seconds |
| `families` | `[ipv4]` | Record types kept by default: `ipv4` (A), `ipv6` (AAAA), or both |
| `credentials` | `AWS_*` environment | `access_key_id`, `secret_access_key`, `session_token` |
| `timeout_seconds` | `10` | |
| `endpoint` | `route53.amazonaws.com` | Host name, optionally with a port and an `http://` or `https://` scheme (default `https`) |
| `signing_region` | `us-east-1` | SigV4 signing region |

Each record:

| Setting | Default | |
| --- | --- | --- |
| `name` | required | Record name; case and trailing dot are ignored |
| `hosted_zone_id` | required | With or without the `/hostedzone/` prefix |
| `ttl` | plugin `ttl` | |
| `families` | plugin `families` | `ipv4`, `ipv6` or both: keep an AAAA record from the source's IPv6 address |
| `credentials` | plugin credentials | Complete replacement, no environment fallback |
