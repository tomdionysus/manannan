# Running

## The service

```sh
sudo systemctl enable --now manannan   # start now and at every boot
sudo systemctl restart manannan        # after changing the configuration or secrets
journalctl -u manannan -f              # follow the log
```

The service starts at boot once the network is online. It runs as the
`manannan` system user with no capabilities, a read-only view of the system
but its state directory, `/var/lib/manannan`, and a restricted set of system
calls.

## The node

Manannan is part of the Tir stack, the projects built on Dannan (the network
layer) and Dagda (the store), and runs as a node of a cluster. With no
cluster named (no `cluster.key` and no `cluster.bootstrap`), a node is a
cluster of one: at its first start it makes its own cluster key in its state
directory, readable by it alone, and it listens only on loopback, so it opens
no port to the network. It then keeps its records exactly as 0.4 did.

The store opens when the node has key custody: the root its private keys are
sealed under, kept as an encrypted systemd credential and never on disk in
clear. The package makes it once, when it is installed or upgraded: the
postinst makes the node's custody and seals its root at once with
`systemd-creds` into `/etc/credstore.encrypted/manannan-custody`, bound to
this machine, and the unit imports it at each start. Without it the node
runs as above and says, once at start:

```
no key custody: the store is not opened (make it with manannan --init-custody; see docs/running.md)
```

If the postinst could not make it (it says so), make it by hand, with the
service stopped:

```sh
sudo systemctl stop manannan
sudo -u manannan manannan --cluster-state /var/lib/manannan --init-custody \
    --cluster-custody-credential manannan-custody \
  | sudo systemd-creds encrypt --name=manannan-custody - /etc/credstore.encrypted/manannan-custody
sudo systemctl start manannan
```

`--init-custody` prints the new root once, straight into `systemd-creds`,
which encrypts it to this machine. A node never replaces its custody: to
start again, remove both `/var/lib/manannan` and the credential.

### While its cluster is not founded

A cluster is founded once, by one act of an operator on one node. Until then
a node waits, says so in its log with the command that founds the cluster,
and never reads as whole: `GET /api/v1/status` gives `founding`, with its
`standing` and the `command`, and `/ready` names the check
`manannan.founding`.

- `unfounded`, a node with a store from before: it serves the zones it holds,
  signed with the keys it has, and takes plain changes, which stay on that
  node until the founding. It holds back what the cluster decides together:
  key ceremonies and rolls, the renewal of signatures, and putting its
  configuration's registries in the store. It is `degraded`.
- `not_founded`, a new node: it serves nothing, answers every query
  `REFUSED`, and is `not_ready`.

At the founding it does what it held back, without a restart.

## Making a cluster

Nodes that ran alone become one cluster in two steps: one founds it, with the
key it made for itself, and the others join it with a copy of that key. The
store is sealed under the cluster key, so the founder keeps everything in its
store and a joining node starts with a new one. Found the cluster on the node
that holds the zones: zones, update keys and the local administrator in a
joining node's old store are left behind.

Upgrade every node to the same version first, each still a cluster of one,
and check that each has key custody (`the store is open` in its log).

On the founder, name its key and where it listens for the others in
`/etc/manannan/config.yaml`, then restart it:

```yaml
cluster:
  key: /var/lib/manannan/cluster.key
  name: a
  domain: site-a
  listen:
    address: 0.0.0.0
    port: 7437
    advertise: a.example.net
```

`advertise` is the host the other nodes dial. Between sites it is the name or
address the internet reaches, with the port (TCP) let through the firewall
and forwarded by the router. `domain` is the node's failure domain: one per
site. The nodes' clocks must agree: keep NTP running on each.

On each joining node, one at a time:

1. Stop it: `sudo systemctl stop manannan`.
2. Copy the founder's `/var/lib/manannan/cluster.key` to
   `/etc/manannan/cluster.key` over ssh, owned by `manannan` with mode 0600.
   Whoever holds the key is a member of the cluster.
3. Set its own store aside, and nothing else: its custody stays.
   `sudo mv /var/lib/manannan/store /var/lib/manannan/store.alone`
4. Give it the same `cluster` block with its own `name`, `domain` and
   `advertise`, `key: /etc/manannan/cluster.key`, and the nodes already in the
   cluster: `bootstrap: ["a.example.net:7437"]`.
5. Start it: `sudo systemctl start manannan`.

At that start it puts its configuration's registries in the cluster's store,
bound to itself, as any node does (below). Check that its log says `the store
is open` and that the admin API's node list (`GET /api/v1/nodes`) shows every
node before going on to the next. Dannan's own view of the same node, its
members, peers, partition and clock, is at `GET /api/v1/dannan/members`,
`/peers`, `/partition` and `/clock`, under `manannan:read`. Once all have joined, name the other nodes in each one's
`bootstrap`, the founder's included, so that any of them can restart while
another is down.

A node started with the new key and its old store does not start (`cannot open
manannan/upstream`, `authentication failed`) and leaves the store as it was:
set the store aside, as in step 3. To take a node back out before anything depends on it, stop it, put
its old store back, remove the `cluster` block and start it.

Afterwards upgrade and restart one node at a time, the next once the last is
back in the node list, except where a version's notes say otherwise (below,
0.5 to 0.6).

## Old stores and backups

Do not start a node on a store older than 30 days, whether restored from a
backup or left on a node that was off so long. The other nodes forget a
removal after 30 days, so a write that only the old store holds, or that the
node makes before it has heard from the others, can bring removed entries
back on every node. Nothing in the log says so.

A cluster of one has no other node to learn from: started on a backup of any
age, it has the state of that backup, entries removed since included.

In a cluster, a node restored from a backup or a disk snapshot of any age can
also lose writes on every node, the others' copies included: it numbers its
changes on from the copy's count, so two different changes can carry one
number, and only one of them is kept. The one lost may be from before the
restore or since. A restart on the node's own store does not do this. Before
the restored node first starts, with the service stopped, mark each space so
that the node writes under a new id, which prevents it:

```sh
for space in /var/lib/manannan/store/heads/*/; do
  sudo -u manannan touch "${space}author-chain-broken"
done
```

A node of a cluster that has lost its store needs no backup: it joins empty.
With the other nodes running, and its custody, cluster key and configuration
as they were, start it with no `/var/lib/manannan/store`, as a joining node
starts (above); it takes the cluster's state from the others. A cluster of
one has no others, so there a lost store comes back only from a backup.

After starting a node on an old store or a backup, compare what it holds with
what you expect and remove again what should not be there:

- Update keys first (`GET /api/v1/zones/<zone>/keys`): a deleted key that is
  back can sign updates again. Delete it, and check the records in its subtree
  too. A key deleted on 0.6 stays deleted in a cluster, whatever an old store
  holds; one deleted on 0.5 can return. A key made on 0.5 that replaced
  another of the same name can be given the old one's sealings, and its secret
  is then refused: delete it and make it again.
- Zones and record sets: a removed one is served again.
- The local administrator's password, on a cluster of one: it is the
  backup's. Set it again.

The change log (kept 90 days) names the zones and keys removed; on a restored
cluster of one it is the backup's too. The records that updates write keep
their own expiry and do not outlive it; admin sessions are not in the store. Do not empty a store
that is still there to avoid any of this.

## The registries in the store

With the store open, the registries and their records are kept in it, shared
by every node of the cluster and administered through the admin API. Each
record is bound to exactly one node: that node alone writes its address
upstream, and that node alone deletes it there, because an address is only
true from the node that observed it.

At each start with custody, a registry the configuration lists and the store
lacks is put in the store with its settings, without its records. A record is
published only once it has been added through the admin API (below). One that
is in the configuration, and that the store does not bind to this node, is not
published, and each start says so:

```
record {name: home.example.com, hosted_zone_id: Z0123456789ABCDEFGHIJ} of aws_route53 is in the configuration but not in the store for this node, so it is not published: add it with POST /api/v1/upstreams/aws_route53/records, or remove it from the configuration
```

Once a registry is in the store, the configuration's block for it only lends
the node its secrets (`secrets.yaml` and any per-record credentials); its
other settings are not read, and may be removed. Whenever the registries in
the store change, every node loads them again at once.

`GET /api/v1/upstreams/{plugin}` gives a registry's shared settings and the
names of the secrets each node sets for itself. `PUT` on the same path, with
the body `{"settings": {...}}`, sets them whole: a setting left out goes back
to its default, the records stay, and of two changes the last stands. The
settings are checked as the configuration's are and refused if they are not
right (400 `manannan.invalid_settings`), as are a secret or records among
them. The answer is 201 when the registry is new to the store, otherwise 200.
`DELETE` takes a registry out of the store, and is refused (409
`manannan.has_records`) while it has records; a removed record whose deletion
is still owed does not hold it. A node whose configuration still has the
registry's block puts it back at its next start, so remove the block as well.

Credentials never go into the store. Each plugin's settings schema says
which of its settings are secret (for `aws_route53`, `credentials`, for
the plugin or for a record); they stay in each node's `secrets.yaml`, so
each node has its own credential, which may change only that node's
records. A registry whose plugin describes no settings is not put in the
store, since nothing says which of its settings are secret: it stays in the
node's configuration, as before.

Each node also records in the store the addresses it last observed, and
when.

`GET /api/v1/registries` lists the registries, each as `GET
/api/v1/upstreams/{plugin}` gives it. `GET /api/v1/upstreams` lists the
records in the store, each with its plugin, its digest (the name it is kept
under), the node it is bound to and its `state`, `kept` or `removed`. `DELETE
/api/v1/upstreams/{plugin}/records/{digest}` removes one for good: the store
keeps a tombstone in its place, and the deletion at the registry is owed. The
node it was bound to deletes it there at its next cycle, once its service no
longer keeps it. No other node does it instead: if that node has left the
cluster, the deletion stays owed and listed, and the record is yours to delete
at the registry. The registry's record is deleted only while it still holds
the addresses the node last observed; one holding anything else is left as it
is. The listing shows each tombstone as `removed`, with `owed` and its
`outcome`: `removed`, `absent` (nothing was there), `differs` (left as it was)
or `failed`, with the registry's answer as `evidence`; a failed deletion is
tried again each cycle.

`POST /api/v1/upstreams/{plugin}/records`, with the body `{"node": "<node
id>", "record": {...}}`, adds a record to a registry already in the store,
bound to that node, which must be a member. The record is an entry as the
registry's `records` takes it, without secrets: the node keeps it with its own
credential. It is checked as the configuration's entries are and refused (400
`manannan.invalid_record`) if it is not one. The answer is 201 with its
`digest`, and `cleared` true when it had been removed for good: adding it
again clears its tombstone. A record the node already keeps answers 200; one
bound to another node 409 `manannan.record_bound`, naming that node; a
registry not in the store 404 `not_found`. Moving a record to another node is
a removal then an addition.

`manannan --help` lists every setting: Manannan's own (`manannan.*`) and the
node's (`cluster.*`, `log.*`, `node.*`).

## Answering DNS

A node answers DNS only on the addresses `dns.listen` names, and none by
default, so an upgrade changes nothing on the network. For each address it
listens on UDP and TCP and logs `answering DNS over UDP on ADDRESS port
PORT`, then the same for TCP. On `0.0.0.0` or `[::]` every answer leaves from
the address the query came to, so a node with several addresses can listen on
all of them at once. The unit grants the service `CAP_NET_BIND_SERVICE` for
port 53.

With the store open, the node serves the zones the cluster keeps there,
from its own copy: after a restart it answers at once, whether or not it
can reach the other nodes, and takes newer changes as they arrive. It logs
`serving N zones` and their names whenever the set changes. A query for a
name in no zone served is answered REFUSED, and so is every query while the
store holds no zone (zones are written through the admin API, below).

Each node applies the same repair to what the cluster's merged edits left:
a record set that cannot be read or held is dropped, the apex SOA and NS
come only from the zone's own settings, and a CNAME loses to other data at
its name unless it is the later change. Each drop is logged as a warning
beginning `zone repair:`.

The SOA serial is the time of the zone's latest change, in Unix seconds, or
one more than the serial before it where that is larger: every change written
to a zone raises it, two in one second too, and every node gives the same
one. A zone removed and made again goes on from its last serial. Past 2^32 it
wraps, as RFC 1982 orders serials. Three limits:

- Answers that change with no write to the zone do not raise it: the
  addresses of record sets bound to nodes, a service's members, renewed
  signatures, and a self-registered record that expires. In a journalled
  zone the materialiser stores the first three of those it can (below), so
  a transfer at a serial always carries the same content.
- Two nodes changing one zone at the same moment, before either has the
  other's change, may give both changes the same serial.
- After more changes than seconds, two such changes may leave the serial a
  little lower than one of those nodes had already served.

Once every member keeps the zone journal (each says so in its advert,
`manannan/journal`, and a node does once its agreement is founded:
`cluster.genesis` in configuration.md), the last two
limits go: each change to
what a zone answers is written first to the zone's journal, then given the
zone's next serial by the cluster's agreement (a majority of the nodes that
vote), naming that entry. Each node then builds the zone it serves, in
memory, from the newest snapshot below the agreed serial and the entries
above it, and serves the new serial only once it is built whole; nothing is
written back to the store's copy of the zone. So a serial names one
content on every node, and no serial is used again for other content. The
first journalled change snapshots the zone as it was served and chains to
that snapshot; its serial is one more than the one served. Later snapshots
are written every `dns.snapshot_entries` serials, or once
`dns.snapshot_octets` of changes have been applied since the last, by
whichever nodes reach it (they write the same one). Below the newest
snapshot, the newest changes are kept for IXFR, within `dns.journal_octets`
and `dns.journal_depth`. A change holds what it writes, not what it
replaced, so the oldest version answered from is built from a snapshot at or
below it: when the next snapshot is written, changes, snapshots and damage
marks below the newest such snapshot are removed.

A plain change (a zone's settings, its record sets, a batch, an UPDATE with
no prerequisite) is accepted at once by any node, cut off or not: it is kept
in the store as
`pending/ZONE/ID`, and every node that has it answers with it, signed where
the zone is and the node can sign, while the SOA serial, and what a transfer
sends, stay the agreed ones. A signed zone whose signatures are not stored yet
is the exception: it is transferred as it is answered, waiting changes
included. It is numbered straight away where a majority can be
reached, and otherwise by the first node that can, together with the others
that wait, oldest first. Of two changes to one record set the later made
stands, whichever is numbered first; one left out for that is logged. An
UPDATE is kept record by record instead: what two nodes add to one record set
both stands, and a delete removes only the records the node that took it held.
The status counts what waits on the node asked, by zone (`journal.waiting`). A
change that waits for a zone since removed is kept, and logged at each check.
`If-Held` on such a change is judged by what the node asked holds, the waiting
changes included.

Making or removing a zone, an UPDATE with a prerequisite, a key's state and the daemon's own
writes to a zone are decided: on a node cut off from the majority they are
refused, and nothing they wrote is served. A decided change is made after the
accepted ones its node holds. Entries no serial
names are swept once a later serial passes them. One change's entry is
bounded at 128 MiB: a change past it is refused, nothing written, and
counted. A seed, which holds the whole zone, is written in parts of at most
that, one commit each and its first part last, so it is read only once
whole; a seed a node lost part-way is never served, is left alone by every
other node, and is cleared by that node's next seed or once the journal is
trimmed below it. Should the agreement lose
every serial (the whole cluster restarted at once), the next change takes a
serial past every entry the journal holds, on a snapshot of the zone as
the node served it. A node that had not served it seeds on the newest
chain it can build, which may hold a change never agreed, so that change
carries the whole zone and names nothing before it: a secondary asking
for an IXFR from a serial below it gets the whole zone. That chain is not
served until the reseed's serial is agreed: if it is not, the node goes on
serving nothing for the zone. Nor does the admin API show it: while the
reseed is decided, the admin API on that node lists the zone as reseed
pending, with the serial the reseed proposes (`"reseed_pending": N`) and
none of its content, and refuses a create, change or removal of it, or a
read of its record sets, DNSSEC or keys, with 409 `reseed_pending` until
the reseed is decided. A change that does not come through the admin API
(an RFC 2136 UPDATE that is decided, a key roll's step, the dropping of a sealing to a node
that stopped serving) waits for the decision instead, and is then made on
the agreed content. Each waits no longer than its own deadline,
`dns.change_deadline` (30 seconds unless set): an UPDATE's from its arrival,
a roll step's or a sealing drop's from the cycle that makes it. A change still waiting at its deadline writes
nothing: it is logged as a warning naming the zone and the serial the
reseed proposes, and counted in the admin API's status
(`journal.reseed_waits_refused`). The UPDATE is answered SERVFAIL (signed
when its TSIG verifies), and its client may send it again; the roll step or
sealing drop is made at the next cycle. A node that
starts builds every journalled zone
before it serves it. A change that does not alter what is
answered (an update key's, a key roll's) is not journalled and keeps the
serial.

A node whose journal is off says why: at start in its log ("zone changes
are not journalled: ..."), and in the admin API's status, `journal`
(`journalled`, and `why` while it is off). The journal is off without a
genesis set, until the agreement is founded, and while the node has no
durable store for the agreement's acceptors (until Dagda 0.9.0).

Every entry and snapshot is named by the SHA-256 of its text, and checked
against it on every read. One that fails (damage) is never served: a damaged
snapshot is passed over for the one before it and the entries above, and is
written again under its name once the chain proves its content; a damaged
entry leaves the node serving the state it built below it. Each damaged key
is logged once at ERROR ("the zone Z's journal holds damage, not served:
...") and listed in the status's `damaged` (zone to keys). A journalled zone
a node cannot build at all (an entry damaged or missing, and nothing built
before) is not served by that node, rather than served from older keys: its
log says so at WARN ("the zone Z is not served here: its agreed serial does
not build: ..."), and the status's `unbuilt` names it with why. The admin API
there answers every read and write of the zone with 503
`manannan.not_built`, never 404: the zone exists, and this node is not ready
to tell of it. Another node that has built it goes on serving it.

A node that finds a damaged entry marks it in the store. Every node that has
built through that entry then writes a snapshot of its state after the entry
it applied, outside the usual snapshot schedule. Each such node writes the
same snapshot, so no node is special. A node building afresh starts from that
snapshot and never reads the damaged entry, which stays listed in
`damaged`. If no node built through the entry, the zone stays unbuilt and
reported. Damage at rest in one node's copy (bit rot, a torn write) is found
by the store itself and mended from another holder; a whole register written
with wrong bytes replicates as written, and only the digest check catches it.

A change to a zone is written only on the zone it was decided from. Where
the zone, or the key that signed an update, changed in between, the change is
decided again from what the store holds then, so a change of settings and a
change of records on one node both stand, and a removed zone is not brought
back. After the tries `dns.change_tries` gives (eight by default) nothing is written: the log says so, an update is
answered SERVFAIL and the admin API 503. This holds on one node. A change
made on one node takes effect on another once it has arrived there, and of
two nodes writing the same settings or record set at the same moment the
later stands.

An A or AAAA record set may be bound to nodes instead of holding addresses:
it answers with the addresses those nodes last recorded. A node leaves the
answer while the cluster sees it as down, while it is behind NAT (not
reachable from outside), or once its address is more than thirty minutes
old; if every bound node has left, the last known addresses are served
rather than nothing. The answers follow each change within a minute.

A record set may be internal: it is answered only to queries from the
networks in `dns.internal_networks`, and is absent to everyone else.

A record set may answer for a service instead: it names the roster advert
that marks the nodes offering it. A and AAAA answer with those nodes'
addresses; SRV with each one's port (fixed, or its advert's value) and its
own host name, the first twelve hex digits of its id under the record
set's name, whose addresses the zone carries too. Membership follows the
nodes' health: ready and degraded nodes are in, draining and not-ready ones
out, and the not-ready answer only when nothing healthy is left. Nothing
appears unless a zone holds such a record set.

A change through the admin API that writes a set bound to nodes or to a
service is checked against the nodes as the node answering it knows them:
it is refused, naming what would be dropped, while a bound node has no
address of the set's family or no active node offers the service.

## Views

A view answers one name differently to a network: it names the networks
it serves, and a record set may belong to it. A client from a view's
networks gets the view's own record set where there is one at that owner
and type, and the default one elsewhere; everyone else gets the defaults.
The first view whose networks hold the client is the one it gets. Views
combine with internal record sets.

## Self-registration

A zone, or a subtree of it, can be opened to signed dynamic updates
(RFC 2136 with TSIG, HMAC-SHA256, HMAC-SHA384 or HMAC-SHA512) by a key the cluster holds, its
secret sealed to each node so that any node takes an update. An update must
be signed by a key for its zone and may change only names in the key's
subtree; what it writes lives for the key's lifetime and is gone unless the
client renews it, so a registrant that dies leaves nothing behind. Updates
are answered off the query path, at most 64 waiting (`dns.update_queue`).
A record set is stored in presentation form while that fits the store's
64 KiB bound on a value, which every node reads; one whose text passes it
(escaped TXT octets are four times their length as text) is stored in wire
form, which holds any set one DNS message carries. A node older than 0.6
cannot read wire form, so it is written only while every member of the
cluster, running or not, says in its roster record that it reads it; until
then such a set is refused (an update REFUSED, the admin API 400
`too_large`), as before 0.6. A member that has gone for good keeps it
refused until it leaves the membership. Do not add a node older than 0.6
to a cluster that holds such a set.

Records an update writes at an `_acme-challenge` name are kept with TTL 0,
whatever TTL the client sent, so a CA's resolver never answers one
certificate's DNS-01 check from a cached copy of another's. Two clients
proving names under the same challenge name each add their own TXT value
beside the other's, and each delete removes only its own, whichever nodes
take them. An update with a prerequisite is decided by a majority: a node cut
off from it answers SERVFAIL.

Making, removing or rolling a key needs no majority, and changes neither its
zone's ETag nor its SOA serial. Two nodes cut off from each other may
each make or roll a key of one name: both secrets then sign, each with the
zone, subtree and lifetime it was made with, and `secrets` in the key's entry
says how many there are. Rolling the key leaves one; removing it removes all
the node holds. An update signed with a key whose secret this node cannot
open yet is answered SERVFAIL, so that the client tries again.

An administrator makes a key through the admin API, for a zone and
optionally a subtree of it, with the lifetime its records get (an hour by
default, from a minute to a week) and its algorithm (`hmac-sha256` by
default, `hmac-sha384` or `hmac-sha512`; HMAC-SHA1 and HMAC-MD5 are not
taken):

```
POST /api/v1/zones/example.com/keys
{"name": "acme.example.com", "subtree": "_acme-challenge.www.example.com", "lifetime": 3600}
```

The answer gives the secret, base64, once, as long as the algorithm's hash: it is sealed to each node that
serves the zones and held in clear nowhere. Give it to the client, such as
`nsupdate -y hmac-sha256:acme.example.com:SECRET` (the key's algorithm) or certbot's
`dns-rfc2136` plugin, with any node that answers DNS as the server.
`GET /api/v1/zones/example.com/keys` lists the zone's keys and the nodes
each is sealed to; `DELETE /api/v1/zones/example.com/keys/acme.example.com`
removes one, and removing the zone removes its keys. A node that starts
serving later is sealed to by the others once it publishes its own sealing
key, and a node that stops serving has its sealings dropped by the others
(the log says `sealed the update keys to the serving nodes`). A node
without DNS is never sealed to. A dropped node, or one removed from the
cluster, may still know a secret it once opened: to shut it out, roll the
key.

### Rolling an update key

Nothing rolls by itself. When a node is retired, or suspected, an
administrator rolls the keys it may know; the clients keep working through
the roll.

Each node that keeps a certbot credentials file for a key names it in its
configuration (`update_keys`, docs/configuration.md). The file lives in a
directory the `manannan` user owns, such as `/var/lib/manannan/certbot`,
owned by that user and writable by no one else: the service cannot reach
`/root`. Point certbot's renewal configuration (`dns_rfc2136_credentials`)
at it; certbot runs as root and still reads it. A node with such a file
claims the key in the store, and a roll waits for every node that claims it.

```
POST /api/v1/zones/example.com/keys/acme.example.com/roll
GET  /api/v1/zones/example.com/keys/acme.example.com/roll
```

Staging makes a new secret, sealed only to the serving nodes that are not
retired; while it stands, both secrets sign. Each claiming node opens the
new secret, rewrites the `dns_rfc2136_secret` line of its file and nothing
else, reads it back, and says so in the store. Once every claiming node
that is not retired has, the roll commits by itself: the new secret is the
only one, and the old signs nothing. The report says `waiting`, with the
nodes not yet heard from.

A node whose rewrite fails, or that is silent for ten minutes, stops the
roll: the report says `stopped` and names each node and why, and both
secrets still sign. Mend it and the roll goes on, or abort:

```
POST /api/v1/zones/example.com/keys/acme.example.com/roll/abort
If-Match: <the ETag of the roll's report>
```

The nodes that took the new secret write the old one back, and the roll is
dropped once they all have (`aborting`, with the nodes outstanding). A
staged roll aborts by itself after an hour.

A key no node keeps a file for is refused (409 `roll_refused`) unless the
roll is external: `{"external": true}` gives the new secret in the answer,
once. Put it in the client, then commit with the report's ETag:

```
POST /api/v1/zones/example.com/keys/acme.example.com/roll/commit
If-Match: <the ETag of the roll's report>
```

`POST /api/v1/keys/roll` stages a roll of every key, as after a node is
retired; it is never external, and names each key it refused, and why.

A roll made final or dropped while a node was cut off can leave that node's
file with a secret that no longer signs. Once it sees what happened it writes
the current secret into the file, and logs it.

While a roll is staged the old secret still signs, and a node that stopped
serving before the roll may still know the old secret until it commits.

Secrets are sealed with X25519 and ML-KEM-768 together, so that breaking
either alone opens nothing. 0.5 sealed them with X25519 alone: a 0.6 node
opens such a sealing under the relaxation `sealing.x25519` (see
docs/configuration.md), logging a warning, and the keys are sealed again
in the new form to every 0.6 node at its next zone load.

### Zone transfers out

Who may transfer a zone is the zone's own setting, through the admin API
(`PATCH /api/v1/zones/<zone>`), never a node's: every node holds the same
rules and answers alike.

```json
{
  "acl": [
    {"action": "transfer", "networks": ["192.0.2.0/24"], "keys": ["xfr-a.example.com."]},
    {"action": "transfer", "networks": ["198.51.100.7/32"], "deny": true}
  ],
  "notify": [{"address": "192.0.2.10", "key": "xfr-a.example.com."}],
  "transfer_from_notify": false,
  "notify_ns": false,
  "provide_ixfr": true
}
```

The `acl` rules are read in order and the first that matches decides. A
rule matches when the client's address is in one of its `networks`, if it
sets any, and the request is signed with one of its `keys`, if it sets any.
A rule with `deny` refuses, and so does no rule matching. With
`transfer_from_notify`, each `notify` target may transfer after the rules
(Knot's automatic ACL). `notify_ns` sends NOTIFY to the apex NS hosts too.
With `provide_ixfr` off, every IXFR is answered with the whole zone.

The keys are the zone's own. A key made with `"update": false`
(`POST /api/v1/zones/<zone>/keys`) serves only transfers and NOTIFY: an
UPDATE signed with it is answered NOTAUTH, so a secondary's key cannot
change the zone. Removing a key that a rule names leaves the rule matching
nothing: the status lists it under `dangling` and the node warns once.

A signed request is checked before the rules (RFC 8945 5.2): a key the
zone does not hold, a signature that does not verify, or a time outside
the fudge is answered NOTAUTH, an unreadable TSIG FORMERR, and a key whose
secret this node cannot open yet SERVFAIL. A request
the rules let in gets the zone as the client's view serves it outside its
internal networks, SOA first and last, over as many messages as it needs,
each signed when the request was. Internal record sets are never
transferred: a secondary would serve them to anyone. A name that is not the
apex of a zone the node serves is answered NOTAUTH; one the rules do not
let in, REFUSED.

An IXFR carries the secondary's SOA (without it, FORMERR). A secondary at
the zone's serial, or past it, gets the SOA alone. One behind gets the
changes since its serial as one step (RFC 1995), built from the journal,
when the zone is unsigned: only then does a serial name the zone's content
alone. Otherwise, or when its serial is
older than `dns.journal_depth` changes or `dns.journal_octets`, or not
one this zone had, it gets the whole zone over TCP, which RFC 1995 allows,
and the SOA alone over UDP, so it asks again over TCP. Over UDP the
changes go only when one message holds them: 512 octets, or with EDNS the
smaller of the secondary's payload and `dns.udp_payload`. A request with
an OPT record gets one in every message; one asking for EXPIRE (RFC 7314)
gets the zone's SOA EXPIRE, as every answer from the zone's own data does,
since every node serves as a primary. Transfers wait for a thread of their own under the bound
`dns.update_queue`, as updates do; past it they go unanswered.

In a journalled zone that is not signed, a transfer serves the zone as its
registers hold it at the serial served, not as queries answer now. Queries
follow live state: a record set bound to nodes answers with its nodes'
addresses as they are, a service's with its members as they are, and an
UPDATE's record stops answering when its lease runs out (RFC 2136). The
materialiser, a pass each DNS node makes after it loads the zones, about a
minute apart, stores what those sets resolve to in the zone, in one change
that raises the serial: a set once two passes in a row agree on its value
and its stored value has stood for `dns.materialise_interval` (60 seconds
unless set), and every expired set removed. Two nodes that see a set
differently therefore write it at most once an interval each. Until a set
is first stored, transfers leave it out; internal sets are never stored.
So a transfer can trail what queries answer by up to
`dns.materialise_interval` and one pass. A stored resolution keeps its
set's place in the zone's order of changes, so where a CNAME and other data
meet at one name the later change still wins; but each write moves the
zone's own register (its `stamp`), so a change read before it and sent with
that stamp as its precondition is refused and must be read again. The
materialiser writes nothing while any member does not keep the journal:
every node must run 0.6 or later before bound and service sets are stored.
A pass's change is bounded by `dns.materialise_interval`: every store and
agreement call it makes waits no longer than what is left of it, and no
try begins once it has passed, so one pass never holds up the next. A
change that may have taken effect is never made a second time: where a
round put it and the zone's agreed serial has moved on, it is read back,
and counted as made only where it is found on the chain to the agreed
serial. Admin API calls follow the same rule: one answered with an error
saying the write may yet be agreed, or was agreed, is read back, never sent
again blind.
Where a zone does not build as stored at its served serial, a transfer is
answered SERVFAIL and logged ("cannot transfer Z at serial N: ..."), never
with what queries answer now under that serial.

The status (`GET /api/v1/status`) counts, under `materialise`: `writes`,
the sets this node stored (two nodes making the same change at once make it
once, and only the node whose own agreement made it counts it); `restores`,
those stored back to their value before; `expired_removed`;
`unresolved_left_out`, the sets transfers left out unstored; `unknown`, the
materialiser's changes whose outcome this node could not tell (one that may
land later, one that landed and may have been another node's, or one agreed
whose applying here then failed; none is made again); `absent`, the
sets due whose record set was removed before the change was decided, not
written; `keeps_absent`, the stored resolutions passed over as a journal
entry was applied to what the node serves because their record set was by
then gone (the set stays removed; counted once per node, not again by a
transfer's build of an older version); `failures`, the sets whose resolution failed and were left as
stored; and `stored_build_failures`, the transfers answered SERVFAIL as
above. A signed zone is transferred whole, with its stored signatures.

## DNSSEC

A zone whose settings ask for DNSSEC is signed with Ed25519 by each node
with its own zone-signing key, derived from the node's key custody and
never stored or sent; its public half is published for the zone's DNSKEY
set. The key-signing key, the one the parent's DS names, is a threshold
key: the nodes make it together, any t of its holders sign the DNSKEY set
with it, and no node ever holds it. One node at a time coordinates (a
Dagda lease); every node logs its part, each line beginning
`key-signing key:`, including what a step waits for.

In a zone with DNSSEC on, the server signs the zone and makes its DNSSEC
records itself: DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM, CDS and CDNSKEY
(the last two name the key-signing key for the parent, RFC 7344). They are
not written from outside: the admin API answers a change creating or
replacing a record set of one of those types with 400 `signed_type`, naming
the type (a DELETE of one is taken, to clear a set stored earlier), and a
dynamic update that adds, deletes or has a prerequisite on one is REFUSED,
nothing written. A record set of those types the zone already holds, as when
DNSSEC is turned on for a zone that was signed elsewhere, is left out of
what is served and signed, and one line among the zone repairs names the
zone and the types. In a zone with DNSSEC off they are written and served
as stored, so a zone signed elsewhere can be served as it is.

A gap against BIND, to close in 0.6: BIND tests an update's prerequisite on
one of those types against the signed zone. Here such a prerequisite is
refused for now, because the zone's signatures and denial are still made at
each node's build rather than kept with the zone's content; once they are
kept with it, the prerequisite is tested against the sets the zone serves.

In a journalled signed zone, once every member reads them, each change's
signatures and denial records are made as the change is decided and kept
in its journal entry, so every node serves the same signatures at one
serial, and IXFR carries them. A stored signature lasts its window, 14 days.
Once half of it is left, any node serving the zone signs the due sets
again in a change of their own that raises the serial, at most 512
signatures a change, oldest first; a signature by a zone-signing key on its
way out of the DNSKEY set goes first, so the key can leave. Each node waits
a stagger of its own, under `dns.materialise_interval`, after the point a
signature falls due, so one node's refresh usually lands before the others
look; any one node is enough. The admin status counts them as
`refresh.entries` and `refresh.signatures`. A set whose stored signature
is missing, no longer matches, names a key not in the DNSKEY set, or has a
quarter of its window or less left is signed by the node at build instead,
counted by reason, so answers stay valid; a journal-off zone and the
internal networks' view are always signed that way.

No node is special. The key's holders are the cluster's agreed members
that serve DNS, topped up to three by the members that do not, in node-id
order, whether or not each is up at the moment; a member without a sealing
key, or refusing the relaxation `dnssec.sign`, never holds. A holder that
does not serve DNS steps down once a third member serves. A member without
DNS holds its share and signs its part, and holds no zone-signing key and
no update key. If every node with DNS is gone, the members without it keep
their shares and their part in the key's ceremonies, so the key survives;
they serve nothing, take no update key and acknowledge no batch, and the
zones go unanswered until a node with DNS is back. t is always less than the number of holders, so a holder
can be lost and the key still signs:

| Holders | t |
| --- | --- |
| 1 | 1 |
| 2 | 1 |
| 3 | 2 |
| 4 | 3 |
| 5 | 3 |
| n, from 3 | n/2 + 1, rounded down |

When the members change, the key is re-shared among them with its public
key kept: this needs t of the old holders present, and waits until every
member is present, so that no share is dealt to a node that cannot take
it. Each node reports the holders it has not heard from for
`dnssec.retire_after` (default 24 hours), and the reports are shown in its
log, but no node retires a holder by itself: a holder that goes and does
not return is retired only when an operator asks for it, on any other node
that signs, through the admin API:

    POST /api/v1/nodes/<node>/retire      (administrator)
    GET  /api/v1/nodes/<node>/retire      (who has answered, and how many it needs)

The call answers 202 and retires nothing. The ask records the key's
holders and generation as they are. Each node then answers yes for itself,
if it has not heard from the holder for `dnssec.retire_after`, and the
coordinator retires the holder only once more than half of the holders the
ask recorded have answered yes. The holder asked about counts among them
and never answers, so with three holders both others must answer, and
neither side of an even split retires the other. An answer counts only
when it was written by the node it names, and only for the ask it answers:
answers to an earlier ask count for nothing. An ask is lifted, and its
answers removed, when the holder is heard again, when the key moves to a
new generation before the count is complete (ask again), and after twice
`dnssec.retire_after`; each is said in the log. The call is refused (409)
with `no_key` when there is no key, `not_a_holder` for a node that holds
no share, `this_node` for the node answering the call, and `asked` while
an ask for that holder stands.

Who is retired is agreed by the cluster, in one register that also holds
the coordinator's lease number: a retirement needs a majority to agree it,
and a coordinator that lost its lease cannot retire anyone, nor write over
what a later one retired. A node cut off from the majority keeps what it
last read. A retired node leaves the key and
the cluster's roster; if it comes back, it joins as a new member and is
dealt a new share, never its old one.

An ask cannot pass when no more than half of the key's holders, the gone
one aside, are heard: with two holders it never can, and a third node
cannot take the gone holder's place while it stands. For that case alone
an operator can make one node forget the member:

    POST /api/v1/nodes/<node>/forget      (administrator)

The node answering removes the member from its own copy of the agreed
roster at once. Nothing is counted and nothing is fenced: it is logged as
unfenced, and its answer carries this warning. In a split, a node on the
other side can forget this one in the same way, and each side then counts
a majority of its own. Forget only a node known to be gone for good, such
as one whose machine is destroyed, and make the call on one node only. It
is refused (409) with `this_node` for the node answering, `not_a_member`
for a node not in the roster, `heard` for one heard within
`dnssec.retire_after`, and `can_pass` while an ask to retire it could pass
(use the ask). A forgotten node that comes back joins as a new member.

With two holders and t of 1, either node signs alone. A cluster of two that
loses one has no majority, so it neither coordinates nor retires: the node
left keeps serving the DNSKEY sets already signed, whose signatures last
thirty days, and new ones are signed once the other node is back or a
third has joined. Give each node a bootstrap list that names every other
node, so that any one of them can bring the cluster back. Whichever node
holds the coordinator's lease coordinates only on the majority side: cut
off, it writes nothing for the key and logs that it is not on the majority
side.

Once the key is re-shared, the shares of the previous generation are
deleted from every node, save the share of a node away at the time: the
cluster erases nothing about a node that cannot answer. That node deletes
its own share when it is heard again and is no holder; a share of a past
generation never counts toward signing or re-sharing the key. A node that
takes its new share keeps the one before beside it until a read that more
than half of the cluster's members answered shows the new key naming it;
cut off from that majority, it keeps both and says so in its log. The kept
share is bounded: one sealed share of the generation before, in the node's
own register, never more. A backup of a node's store holds the share of its
own generation: keep it as carefully as the key itself, and destroy it once
the key has moved on.

A node serves a signed zone only once its own key is in the DNSKEY set the
threshold key has signed; until then it leaves that zone to the others.

The coordinator asks for a DNSKEY set to be signed again once less than half
of its thirty days is left. Until it is, each node logs a WARN on every
load of the zone, naming the zone and when the signature expires, and counts
it in the admin status as `dnssec.key_set_signatures_due`. A signature past
its expiration is logged at ERROR on every load, saying how long ago it
expired, counted as `dnssec.key_set_signatures_expired`, and flagged for its
zone (`dnssec.zones.<zone>.key_set_signature_expired`). The zone is still
served with that signature, as Knot does, but validators refuse its DNSKEY
set, and so the zone, until the set is signed again. Either line means that
fewer than t of the key's holders are answering: bring enough of them back
(or ask for the ones gone for good to be retired, as above), and
the next signing round clears it.

A node without `dns.listen` serves no zone, so it logs neither line and
counts nothing: its status shows both counters at 0 and no zones under
`dnssec.zones`.

Upgrading from 0.5 to 0.6, upgrade every node together. The key and every
node's share carry over, but a 0.5 node and a 0.6 node take no part in each
other's signing rounds or re-sharing: the signed DNSKEY sets already made
are served throughout, and new ones are signed once the holders the
coordinator chooses all run 0.6. From 0.6 a signing covers the CDS and
CDNSKEY sets too, and the signed sets are held in the zone itself, so every
node serves the same key records at one serial; until the first signing on
0.6, a zone's CDS and CDNSKEY sets are signed by each node's zone-signing
key, as 0.5 signed them. Each node seals its own share again in
the new form at its first step, under the same relaxation; with
`sealing.x25519` refused, a share 0.5 sealed is not read, and the key
must be made again. The zone journal, and with it the materialiser, starts
only once every member runs 0.6: a 0.5 node reads neither a journal entry
nor a stored resolution, so until the last node is upgraded changes are
written as 0.5 writes them. A development build of 0.6 from before stored
resolutions kept their place in the order of changes refuses the journal
entries that carry them, by name; clusters running such builds upgrade
every node together as well.

A node answering the whole internet must not amplify an attack: responses
over UDP are limited per client prefix (`dns.rate_limit`), with every
second one over the limit sent truncated instead, so a real client retries
over TCP. TCP connections are bounded in total and per client address, and
one idle for 10 seconds is closed (`dns.tcp_connections`, `dns.tcp_per_client`
and `dns.tcp_timeout`); a connection closed past the bounds is counted in the
status (`dns.tcp_refused`) and its client logged once a cycle. Each message
of a zone transfer out must be taken within `dns.transfer_timeout`, or the
connection is closed. DNS cookies are answered, and a query
whose cookie this node issued is not rate limited.

Queries in class CH are refused, unless they ask for something set to be
answered: `version.bind` and `version.server` (`dns.version`),
`hostname.bind` (`dns.hostname`) and `id.server` (`dns.server_id`). Each
is answered with one TXT record and a TTL of 0. A node in a cluster behind
one address can name itself with `dns.server_id`, so a query shows which
node answered.

## The admin API

With `admin.listen` set (see [configuration.md](configuration.md)), the
node serves the admin API over HTTPS under `/api/v1/`, described by
`/usr/share/manannan/openapi.json`. Every node serves it, and a change made
on one reaches the others through the store.

The API listens before the node can read its store. Until it can, the
local administrator cannot sign in (401 `unauthorized`). The node logs "the admin API is ready: its store
can be read" once it can and every `admin.listen` address serves. In the
node's readiness, the check `manannan.admin` reads `not_ready` from before
the first address listens until then, and `ready` after. A script
waits for that line or that check before signing in. The node tries a read
at each zone load (at least once a minute) and after each service cycle. A
read is what brings a node's first head of the space, so the line comes at the
first read that succeeds, at most about a minute after the store can serve
one.

Beside the API, without a credential, the node answers `GET /health` (200
while it runs), `GET /ready` (200 while its readiness is `ready` or
`degraded`, 503 otherwise, naming the checks that hold it), and the admin
screens' manifest and module (`admin.plugin`). At `manannan:read`,
`GET /api/v1/whoami` names the caller, `GET /api/v1/node` this node (its id,
version, start and checks) and `GET /api/v1/cluster` the cluster's id and
its members, each `up`, `down` or `leaving`.

To set a local administrator, on any node:

```sh
sudo manannan admin-password admin
sudo systemctl reload manannan
```

The command asks for the password twice (at least 12 characters), or reads
one line from standard input, and leaves its Argon2id hash in the state
directory, in a file of its own; the node takes it into the store at its
next start or reload, logs `the local administrator admin is set, for every
node`, and removes the file. The same name again changes that
administrator's password; another name adds an administrator, up to as many
as are wanted. `manannan admin-remove NAME` and a reload remove one. Of two
changes to one administrator, made on nodes cut off from each other, the later
stands.

Two nodes cut off from each other can each be given an administrator of one
name. Once they meet, the first made signs in; the other is kept, signs
nobody in, and each node's log names it. Set the name's password again to
keep one record. A record a node cannot read is left out and logged, and the
other administrators still sign in.

The administrator set under 0.5 is carried over once, by the node the cluster
is founded from, which logs `the local administrator is carried from the store
of before`; a name set again before that keeps its new password. Afterwards an
old copy of that record, brought by a node that was away, signs nobody in, even
if it is kept as late data: set the password again.

A password given while the node waits for its cluster's founding is kept
beside it as `admin-password.waiting.TIME`. The node the cluster is founded from
takes it then. A node that joins instead leaves it and says so in its log:
the cluster has its own administrators, so remove the file.

Sign in with `POST /session` (outside `/api/v1/`) and `{"username",
"password"}`: the answer, 200, gives `{"token", "token_type", "subject",
"name", "scopes", "expires_unix_ms"}`, and the token (`dss_...`) is sent as
`Authorization: Bearer TOKEN` on every request, as a configured token is
(see `admin.tokens` in [configuration.md](configuration.md)). There is no
cookie. `DELETE /session` with the token ends it. A wrong name or password
is 401 `unauthorized`, as is any sign-in while `admin.local` is off. A
session ends after 30 minutes idle or 12 hours in all, and is held by the
node that made it alone: sign in again at another node, or after a restart.
An administrator set at any node signs in at every node once that
node next reads its store (at least once a minute). Failed sign-ins back
off, doubling from one second, up to five minutes for an address and 30
seconds for a username (429 `rate_limited` with `Retry-After`), and each is
logged. The admin screens' manifest names `/session` as the place to sign
in.

The API follows the Tir admin contract: errors are `{"error": {"code",
"message"}}`, with the contract's codes (`invalid`, `unauthorized`,
`step_up_required`, `forbidden`, `not_found`, `duplicate`, `changed`,
`if_match_required`, `rate_limited`, `busy`, `unavailable`, `timed_out`)
and Manannan's own as `manannan.CODE`, such as `manannan.invalid_record`;
`no_majority` keeps its name. `GET /api/v1/openapi.json` describes every
route.

Zones and their record sets are merged between the nodes: a node cut off
from the others takes a change, and the sides are merged item by item when
they meet again. A change to a zone may carry `If-Held` with the ETag it was
made from. The node refuses it (412 `manannan.not_held`) when it holds
another version; it promises that this node held what the caller saw, never
that nobody changed the zone elsewhere. Without it, the change is made to
the zone as the node holds it. A version in `If-Match` is refused on a zone
(400 `invalid`), because it would promise a decision. The commit and the
abort of a key's roll are decided by the cluster and need `If-Match`.

Every list (zones, record sets, update keys, nodes, the change log and the
registry records) is the contract's: `{"items", "next"}`, `next` the cursor
of the next page, `null` on the last. `limit` sets the page (1 to 1000,
default 100), `cursor` takes a `next` made with the same query, `sort` names
fields, comma-separated, `-name` descending (the change log is newest first
unless sorted), `filter[field]=a,b` keeps the items whose field is one of
them, `filter[field][gt|gte|lt|lte]` bounds a number, and `q` keeps those
whose text fields contain it, case ignored. Each route's fields are in
`GET /api/v1/openapi.json`; a field or a parameter it does not name answers
400 (`invalid`, or `manannan.unknown_parameter`). A record set's
`filter[name]` and `filter[type]` take any form the API reads, so `mx`
finds `MX`.

A record set's type is named by any mnemonic of the IANA RR type registry,
in any case (`A`, `caa`, `SVCB`, `HTTPS`, `TLSA`, `RRSIG`, `NSAP-PTR`), or as
RFC 3597's `TYPEnnn` for any number; both name the same set, and the API
gives back the upper-case mnemonic, or `TYPEnnn` for a number with none.
Records of A, AAAA, NS, CNAME, PTR, MX, SOA, TXT, SRV and CAA are taken in
their own syntax, those of every other type in RFC 3597's (`\# length hex`).
The meta and query types (OPT, TKEY, TSIG, IXFR, AXFR, MAILB, MAILA, ANY)
cannot be held in a zone, by name or by number: a change writing one is
answered 400. In the store, a type that had no mnemonic before 0.6 is keyed
as `TYPEnnn` still, so sets written earlier are found under their name.

Each change through the API is recorded, with who made it, in the change
log (`GET /api/v1/audit`), kept 90 days.

A zone whose reseed is being decided on the node (see "Answering DNS")
reads as `{"name", "reseed_pending"}` alone, with no ETag; every other route
of the zone, and creating it again, answers 409 `reseed_pending`, naming
the serial, until the reseed is decided. Try again once it is.

On a node cut off from the majority of the cluster's members, the changes
the cluster keeps as one are refused with nothing written: making or
removing an update key, and staging, committing or aborting a roll (one key or
every key). The answer is 409
`no_majority`, its `evidence` giving how many voting members the node
reaches (`reachable`), how many it needs (`needed`, more than half of those
that vote) and how many members the cluster has (`members`). Make the change
on a node on the majority side, or once the cluster is whole. The node goes
on serving. Everything else is written on a cut-off node as on any other, the
registries and their records included, and the sides are merged when they
meet. A registry record removed on one side and added again on the other is
written at its registry again by the node it is bound to.

A node that was away for long can bring back writes the cluster will not
merge unasked. Those the node can judge by what the cluster holds, it settles
itself; it asks an administrator about the rest. `GET /api/v1/late-data`
lists the ones the answering node asks about, and no other node's, so ask
each node that was away. Each gives its `space` and `key`, the value it
`brought` and the one `held` now; `values_shown` is false where a value is a
secret's, or not plain text. Answer each on the node that lists it, with
`POST /api/v1/late-data/answers` and
`{"node", "token", "space", "key", "answer"}`, the first four as listed and
the answer `keep` or `drop`. The `outcome` is `kept`, `dropped`, or
`superseded`: kept, but a later write stands. Another node answers 409
`manannan.other_node`. Each answer goes in the change log.

A change whose write the store did not finish in time answers 503
`timed_out`: it may have been made, and may yet land on the other nodes.
Read what it changed before trying again (a fresh ETag tells), rather than
sending it blind. Rolling every key at once answers `timed_out` too when it
fails after a key is staged. A 503 `unavailable` says nothing was written.

Past 256 requests at once the server answers 503 with `Retry-After: 1`, and
the node logs `admin API: answered 503: the server is busy`, once a minute
at most, with how many more there were since the last such line. A request
dropped with no answer, or before its answer ended, is logged as a warning
with its method and path.

## Changing the source

An upgrade keeps the configuration, and with it the source in use. To move
to `cloudflare_trace`, the packaged default from 0.4.1, edit
`/etc/manannan/config.yaml`: set `manannan.source` to `cloudflare_trace`,
rename the `source.amazon_check_ip` block to `source.cloudflare_trace` (drop
its `endpoint` if it has one), and restart the service. The first cycle
logs `loaded plugin cloudflare_trace`, and at `debug` the address it read.

## Logs

At `info`, Manannan logs plugin loads, the records it manages and each change
it makes. Records that are already current are logged only at `debug`:

```
loaded plugin cloudflare_trace
loaded plugin aws_route53
managing aws_route53:home.example.com
Manannan 0.5.0 started
set aws_route53:home.example.com to 203.0.113.7
```

Each line also carries its time, level and the part of the node that wrote it
(`manannan` for these). With `log.format: json` each line is a JSON object.

Configuration errors stop startup with a message naming the offending setting:
unknown keys, duplicate records, missing zones and incomplete credentials are
all rejected.

Runtime failures, such as a provider returning an error or a network timeout,
are logged against the record (or the source) with when it will be tried
again. Each failure in a row doubles the wait, from one cadence up to 64. After
8 failures in a row the record is parked, which the log says once:

```
aws_route53:home.example.com: Route 53 returned HTTP 403: ...; parked after 8 failures: retrying every 5h20m, when the value changes, or at once on reload (SIGHUP)
```

A parked record is still tried every 64 cadences, and at once when the
address changes, so it recovers on its own. To try every waiting record now,
after fixing the cause:

```sh
sudo systemctl reload manannan
```

A record that succeeds again logs that it recovered.

When the store refuses a write (a full disk, or a clock too far from the
other nodes'), the node goes on serving what it holds and tries again; it
does not stop. Each refused try is a warning that ends with the store's
reason:

```
this node's zone-signing keys cannot be published, and will be tried again: ...
```

The node's sealing key, the putting of its configured registries in the store and the
administrator's first password are tried again in the same way. Free the disk
or put the clock right, and nothing else is needed. Until the zone-signing
keys are taken, a key due to roll goes on signing.

For a full trace without editing the configuration:

```sh
sudo systemctl set-environment MANANNAN_LOG_LEVEL=debug
sudo systemctl restart manannan
# ... read the log, then
sudo systemctl unset-environment MANANNAN_LOG_LEVEL
sudo systemctl restart manannan
```

## Upgrading

```sh
sudo apt update && sudo apt upgrade
```

An upgrade restarts the service if it is running, and keeps the configuration
and secrets.

An upgrade from 0.3 moves `manannan.yaml` to `config.yaml` (with `log_level`
becoming `log.level`) and the keys from `/etc/manannan/environment` to
`secrets.yaml`, then removes the old files. Comments in the old file are not
carried over. If the environment file sets anything other than the `AWS_*`
keys and `LOG_LEVEL`, the upgrade leaves both old files in place and says
what to move by hand; then run the migration again:

```sh
sudo manannan migrate /etc/manannan/manannan.yaml.pre-0.4.0 /etc/manannan/environment \
  /etc/manannan/config.yaml /etc/manannan/secrets.yaml
sudo chown manannan:manannan /etc/manannan/secrets.yaml
```

From 0.6 the configuration no longer puts registry records in the store. The
records a 0.5 cluster keeps there carry over, each bound to its node, and
nothing needs adding again. After the upgrade, look in each node's log for
`is in the configuration but not in the store for this node`, and add any
record it names that you want published ("The registries in the store").

An upgrade from 0.5 upgrades the node's key custody to the form 0.6 opens,
once, with the service stopped: its seal root is kept, so every key derived
from it carries over, and its node key is made again (ML-DSA-65). A 0.5
revocation set is kept aside as `identity/revocations.v1`. If the upgrade
says the custody was not upgraded, the node will not start; upgrade it by
hand:

```sh
sudo systemctl stop manannan
sudo systemd-run --wait --pipe --collect -p User=manannan \
    -p LoadCredentialEncrypted=manannan-custody:/etc/credstore.encrypted/manannan-custody \
    /usr/bin/manannan upgrade-custody --cluster-state /var/lib/manannan \
    --cluster-custody-credential manannan-custody
sudo systemctl start manannan
```

A node whose custody is under a passphrase names it as at start
(`--cluster-custody-passphrase-env`). Run again, the command says the
custody is upgraded already.

Keys derived from the custody move to SHA-384 in 0.6. What a node sealed
under its 0.5 sealing key is opened with that key and sealed again under
the new one, with no relaxation (both are post-quantum). Its zone-signing
keys already published keep their derivation; the move comes with the next
rollover, so no signed DNSKEY set changes under a signature.

### From 0.5 to 0.6: the whole cluster at once

0.6 is built on Dannan 0.15, whose nodes speak wire version 3 alone, and 0.5
does not speak it. A 0.6 node and a 0.5 node refuse each other, so every node
of the cluster stops, and none starts again until all have 0.6. DNS is down
from the first stop until the first serving node is back: plan for it, and
lower the TTLs beforehand if a long outage would hurt. The nodes keep their
ids, their stores and the cluster key file; the cluster id, derived from the
key, changes, and nothing in Manannan is keyed by it.

Each step says what is read to show it worked and the way back. Until a node
has started on 0.6 the way back is to reinstall 0.5 and start it; once one
has, there is none but the backups taken in steps 4 and 6, as 0.5 cannot open what
0.6 writes (its custody, its store's seals). Restoring a backup loses what
was written since (dynamic updates, new update keys), and is the operator's
decision, never a step taken on the way.

Rehearse the whole of it first on copies of every node's state
(`/etc/manannan` and `/var/lib/manannan`), on machines that are not
serving, with the same packages.

**Before the outage** (nodes running 0.5):

1. **OpenSSL 3.5 or later** on every node (`openssl version`; Debian 13 has
   it). Way back: none needed, nothing changed.
2. **The clock ceiling** of every node (a read-only check on the running
   node), read with Dannan 0.15's
   `dannan-custody`, taken from the signed `dannan-tools` package of the
   repository and unpacked aside, never installed and never a local build:

   ```sh
   d=$(mktemp -d /var/tmp/dannan-custody.XXXXXX) && chmod 755 "$d"
   (cd "$d" && apt-get download dannan-tools=0.15.0)
   dpkg-deb -x "$d"/dannan-tools_0.15.0_*.deb "$d/tools"
   sudo systemd-run --wait --pipe --collect -p User=manannan \
       -p LoadCredentialEncrypted=manannan-custody:/etc/credstore.encrypted/manannan-custody \
       "$d/tools/usr/bin/dannan-custody" ceiling --state /var/lib/manannan \
       --credential manannan-custody
   case "$d" in /var/tmp/dannan-custody.?*) rm -rf -- "$d" ;; esac
   ```

   Nothing secret is printed or left on disk: the read prints the node's id
   and clock values only, and systemd decrypts the credential into the
   transient unit's own credentials directory, in memory, removed when the
   unit ends (`--collect`). The last line removes the unpacked package,
   and only the directory the first line made.

   `apt-get download` checks the file against the signed index. The command
   only reads: it takes no lock and writes nothing, so it runs beside the
   running node. It prints the node's `ahead_ms` against its
   `max_ahead_ms`; it exits 1 when it cannot tell (a custody it cannot
   open). A node whose custody is under a passphrase passes
   `--passphrase-env VAR` in place of the credential. Exit 0 is well; 3
   is a node that would refuse to stamp, and the upgrade waits until its clock has caught up (Dannan's guide to clocks,
   "How far ahead a node already is"). Way back: none needed.
3. **Clocks kept right**: each node runs a time daemon, and its wait service
   is enabled, so that the service starts only once the clock is set (the
   unit wants `time-sync.target`):

   ```sh
   systemctl is-active chrony && sudo systemctl enable chrony-wait.service
   systemctl is-active systemd-timesyncd && sudo systemctl enable systemd-time-wait-sync.service
   ```

   Read: `systemctl is-enabled` names the one enabled. Way back:
   `systemctl disable` it.
4. **A backup of each node's configuration** (the store is copied with
   the node stopped, in step 6):
   `sudo tar -C / -czf /root/manannan-pre-0.6-config.tgz etc/manannan`.
5. **Where the keys are kept** (a read-only check on the running node and
   a copy of its state): on a node without `dns.listen`, the admin
   API's `GET /api/v1/zones` lists every zone the serving nodes have, which
   shows that the member keeps the zones space. A copy of its state checked
   with `manannan-keycheck` (built from the source with
   `-DMANANNAN_BUILD_KEYCHECK=ON`, never installed; run on the copy, never on
   the node) reports its key-signing key share and the update keys it can
   open; the counts match the serving nodes'. A member that
   does not show them is not relied on to hold the keys after the upgrade.

**The outage**:

6. **Stop every node**, then copy each node's store:

   ```sh
   sudo systemctl stop manannan
   sudo tar -C / -czf /root/manannan-pre-0.6-state.tgz var/lib/manannan
   ```

   Read: `systemctl is-active manannan` says inactive on every node before
   any is upgraded. Way back: `systemctl start manannan` (still 0.5).
7. **Install 0.6 on each node**, one after another:
   `sudo apt update && sudo apt install manannan`. The package upgrades the
   node's key custody to version 2 once (above), then starts the service, as
   it is enabled. Read on each: the install prints "the node's key custody
   is upgraded to version 2", and `sudo head -c 8
   /var/lib/manannan/identity/custody` prints `DNNKEY02`. If it says the
   custody was not upgraded, run `manannan upgrade-custody` by hand (above)
   before going on.

   The first node installed waits for a majority. Read on it, before the
   second is installed: `journalctl -u manannan -p err` shows nothing since
   the start, and `GET /api/v1/nodes` lists it alone as active. Read once
   the second has started: `GET /api/v1/nodes` on either lists both as
   active, and a serving node's journal says "serving N zones". A member
   that lost its state takes at least 11 seconds to recover it from the
   others before it votes. Then the remaining nodes.

   Way back, before any node has started on 0.6: `apt install
   manannan=0.5.5` and step 6's copy restored; after: only the backups, as
   above.
8. **Every node up**: the admin API's `GET /api/v1/nodes` on any node lists
   every node as active, a serving node's journal says "serving N zones" and
   "answering DNS"; a query to each serving address answers each zone's SOA
   (`dig @ADDRESS ZONE SOA`). Way back: as in step 7.
9. **The re-seal**: each node seals again, on its first start, what it can
   open in an older form, and logs "values sealed to this node in an older
   form: ..." while any is left. The admin API's `GET /api/v1/status` shows
   `sealed_older`, with `custody_v1` and `box`; both reach 0 on every node
   once each node has loaded its zones again. Way back: none needed; what
   was sealed again is still opened by every node.
10. **The keys on the member without DNS**, read again as in step 5: the
    same zones listed, its share held ("this node holds its share" in its
    journal), its update keys opened. No node leaves the cluster, for any
    reason, until this reads right.
11. **The certbot credentials where the service can write them**, on each
    node that keeps an ini for an update key (`update_keys`, in
    docs/configuration.md), one node at a time. Move the ini into a
    directory the service's user owns, keeping the old file:

    ```sh
    sudo install -d -o manannan -g manannan -m 0700 /var/lib/manannan/certbot
    sudo install -o manannan -g manannan -m 0600 OLD.ini /var/lib/manannan/certbot/NAME.ini
    ```

    set `update_keys.<key>.certbot_ini` to the new path, point certbot's
    renewal configuration for the certificate (`dns_rfc2136_credentials` in
    `/etc/letsencrypt/renewal/CERT.conf`) at it, and restart the node, the
    next only once this one serves. Read: no warning naming the ini in the
    journal since the start, and `sudo certbot renew --dry-run --cert-name
    CERT` succeeds. Then remove the old file: after the key's next roll it
    holds a secret that no longer works. Way back, before the old file is
    removed: the setting and the renewal configuration put back as they
    were, and the node restarted.
12. **The fallbacks refused**, once `sealed_older` is 0 on every node: set,
    in each node's configuration,

    ```yaml
    relaxations:
      sealing:
        x25519: {refuse: true}
        custody_v1: {refuse: true}
    ```

    and restart the nodes one at a time, each once the one before serves.
    Read: no "sealing.x25519" or "sealing.custody_v1" WARN in the journal
    since, and `sealed_older` still 0. Way back: remove the settings and
    restart.

### Layout v20, when Dagda ships its migration

A later Dagda moves the store from layout 19 to 20, with its own migration
(`dagda-migrate`). It runs by hand, never from the package, on its own
occasion after the upgrade above, one node at a time:

1. Rehearse it on copies of every node's state, on machines that are not
   serving, with the same packages, and check each copy with
   `manannan-keycheck`. Read: the migration's own report and the keycheck's
   counts, the same as before it.
2. On one node: stop the service, copy the store
   (`sudo tar -C / -czf /root/manannan-pre-v20.tgz var/lib/manannan`), run
   the migration, start the service. Read: the migration's report, then the
   node's reads of step 8 above. Way back: the copy put back with the node
   stopped, and the node started on the same package.
3. The next node only once the one before reads right.

## Uninstalling

```sh
sudo apt remove manannan   # keeps /etc/manannan
sudo apt purge manannan    # also deletes /etc/manannan, secrets included
```
