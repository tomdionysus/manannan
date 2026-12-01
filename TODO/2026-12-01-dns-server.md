# Step 2 of 0.5.0: the DNS server

The spec's section 13, step 2: wire format, listeners, query engine, zones
in Dagda with the merge and repair rule, node-bound records and slots,
visibility per record set, rate limiting. The wire format, the query
engine, zone files and the DNSSEC core are on develop already
(manannan/dns). Every 0.4 function keeps working throughout (R1 to R7).

## What it builds on

- Step 1 on develop: the daemon on Dannan 0.12.4 and Dagda 0.5.0, the
  register spaces manannan/upstream and manannan/nodes.
- Dannan's io context runs on several threads (node.io_threads, the cores
  by default). Each listener and each TCP connection runs on its own
  strand; a newer snapshot of the zones is posted to each, so the query
  path holds a plain pointer and takes no locks (spec 5.1).
- Slots (spec 8.2) need Dannan 0.13.0's named-slot placement, and are left
  for when it lands; bindings to named nodes come first.

## The owner's answers (2026-12-01)

1. Zones enter the store only through the API (step 6). Until then step 2
   serves zones written by its tests; nothing real is served before step 6.
2. DNS serving is off until configured: a node listens only on the
   addresses in dns.listen, empty by default, so an upgraded node changes
   nothing on the network. The unit grants CAP_NET_BIND_SERVICE.

## The branches, in order

1. feature/dns-listeners: UDP and TCP listeners on the io context (several
   UDP sockets per address with SO_REUSEPORT), deadlines on every
   connection and request, TCP connections bounded in total and per client;
   DNS cookies (RFC 7873, server cookies as RFC 9018, SipHash-2-4);
   response rate limiting per client prefix, lock-free and bounded, with a
   slip of truncated answers, a valid server cookie or TCP exempt; the
   snapshot swap. Settings dns.listen and dns.rate_limit. The daemon serves
   an empty catalog (REFUSED) until branch 2.
2. feature/zones-in-dagda: manannan/zones as a register space, a register
   per zone and per record set (the record set is the unit of change, last
   writer by HLC; deletions remove the register); the deterministic repair
   when the snapshot is built (a CNAME loses to other data at its name, apex
   NS and SOA never removed, a dangling binding dropped), what it dropped
   logged; the SOA serial from the zone's newest stamp in RFC 1982
   arithmetic, never backwards; a restarted node serves its local replica
   at once.
3. feature/node-bound-records: A and AAAA record sets bound to named nodes,
   from manannan/nodes; a node unknown, stale or down leaves the set, and
   the last known values are served when all have left; nodes behind NAT
   are never in an answer (Dannan's reachability class). Visibility per
   record set: an internal set answered only to the networks named
   internal.

## Progress
- Branch 1 on feature/dns-listeners (5eb9f1e): UDP and TCP listeners,
  cookies (RFC 9018 vectors A.1 to A.4), rate limiting with a slip, TCP
  bounds and timeouts, the catalog refreshed per strand with at most one
  refresh pending. clang, ASan+UBSan and TSan 247 of 247 (its TSan run
  also closed step 1's landing gate). Tidy, coverage and fuzz were dropped
  under the owner's gate rule of 2026-12-01: branches get the release
  build and the suite, sanitizers on hosted CI.
- Branch 2 on feature/zones-in-dagda (aa38b68, stacked on branch 1): the
  zones space, the repair, the serial from the newest stamp, served from
  the node's own head at once and from the converged head within seconds
  after each change. Release build and suite 254 of 254 on the cluster.
  A daemon serving zones another node wrote is left to the API (step 6),
  since nothing but the API and the tests writes zones (answer 1).
- Next: branch 3, node-bound records and visibility.
- Branch 3 on feature/node-bound-records (stacked on branch 2): A and AAAA
  record sets bound to named nodes, answered from those active, on a
  public path and observed within thirty minutes, else the last known;
  internal record sets in a second catalog for dns.internal_networks.
  Release build and suite 258 of 258 on the cluster. Slots wait for
  Dannan 0.13.0's named-slot placement.
- The three branches land on develop together; sanitizers for them on
  hosted CI once pushed.
