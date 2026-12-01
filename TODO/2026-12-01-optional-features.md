# Step 5 of 0.5.0: the operator's optional features

The spec's section 8.4 and section 13, step 5. Each is off until an
operator configures it, and nothing appears merely because the roster
exists (answer 25). Like the zones (Decision 27), their settings are
written through the API (step 6); until then the tests write them.

## The branches, in order

1. feature/service-record-sets: a record set that answers with the nodes
   offering a service, from Dannan's roster adverts (Nodes::watch_advert,
   in 0.12): the advert that marks a member and gives its host and port,
   whether membership follows the health advert (ready and degraded in,
   draining and not-ready out, the not-ready answered when nothing is
   healthy); A and AAAA for the hosts, SRV for the ports.
2. feature/dynamic-update: signed dynamic update (RFC 2136) with TSIG
   (RFC 8945, HMAC-SHA256), a key per zone or subtree, its secret sealed
   to each node's sealing key (as the threshold shares are); records
   registered this way carry a lifetime and expire unless renewed (Dagda
   register expiry). A parser of untrusted updates with its fuzz target.
3. feature/views: views of a zone selected by the client's network,
   generalising the internal networks of step 2.
4. feature/internal-resolver: a listener on an internal address that
   answers the cluster's zones and resolves every other name, by
   forwarding to named resolvers or by full recursion from the roots,
   with a cache bounded in size and by TTL and DNSSEC validation; never on
   a public address. Its own bounds (referral depth, queries per
   resolution, time) and fuzz target.

## Progress
- Branch 1 on develop: service record sets from roster adverts and health,
  SRV members under their own host names. Release build and suite 280 of 280.
- Branch 2 on develop: signed dynamic update (RFC 2136, TSIG HMAC-SHA256),
  keys sealed per node, records expiring by Dagda register expiry, updates
  off the query path. Release build and suite 291 of 291. An interop check
  with nsupdate against a node is for the cluster gate (by hand).
- Branch 3 on develop: views (view/<name> with networks; record sets tagged,
  keyed @<view>), combined with internal sets. Release build and suite 293
  of 293.
- Branch 4, first part, on develop: the internal resolver forwarding, with
  a bounded TTL cache, TCP after a truncated UDP answer, SERVFAIL when no
  resolver answers. Release build and suite 295 of 295. Left: full
  recursion from the roots, and DNSSEC validation of what it resolves.
- Branch 4, second part, on develop: full recursion from the roots, bounded,
  bailiwick-checked, cached, its own fuzz target. Release build and suite
  301 of 301. Left: DNSSEC validation (Decision 31: RSA verified there,
  for other people's zones only).
