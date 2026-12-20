# Mail DNS for athenasip.org (written out, not published)

Tom (2026-12-20, through the coordinator): every node serves mail, sends and
receives, serves the web client at mail.athenasip.org and the admin interface
at admin.mail.athenasip.org; no special nodes or roles; nodes join and leave
freely. Anghammarad is the server. Nothing here goes into the live zone
without Tom's yes.

Agreed with Anghammarad (2026-12-20): the single MX on a service set; adverts
anghammarad.smtp (25), anghammarad.web and anghammarad.admin (443), health
ready/degraded while taking mail, draining once it stops; DKIM `<id12>-e` and
`<id12>-r` per node (a rotated key gets a suffix, `<id12>-e2`), p= values
printed by the node and published by us for now, RFC 2136 from the node
later; SPF `mx -all` (gains a relay if sending needs one); reports to
dmarc@ and tlsrpt@athenasip.org; DMARC p=none first; MTA-STS in testing mode
before DANE, mta-sts.athenasip.org on the anghammarad.web set; TLSA 3 1 1
with each node keeping its SMTP key. Ports now: 25 and 443 (465, 587, 993
not yet). OPEN, Tom's: the per-node host name, `<id12>`.mx.athenasip.org
or his earlier "mail<x>.athenasip.org"; the HELO, certificate and TLSA
follow it.

## The principle

Membership is followed by the zone itself, not by writes from the nodes:
Manannan's service record sets answer with the addresses of the nodes whose
roster advert says they offer a service, healthy ones only (ready and
degraded in, draining and not-ready out), within a minute. A node that joins
and advertises is in; one that is lost or drains is out. No node holds a key
to do this, and no record is left behind by a node that never comes back.
Only what is truly per node and static (its DKIM public key, its own host
name) is written once per node.

## Records

Node short names below are the first twelve hex digits of the node id, as
the service sets name hosts (macnessa bb3eaf558f8e, inverbeg 252ebaca2127,
dunfaire 6eeacbf8053a, ramaroja d53ef7b63d5d).

| Owner | Type | Value | Kind |
| --- | --- | --- | --- |
| athenasip.org. | MX | 10 mx.athenasip.org. | static, written once |
| mx.athenasip.org. | A (and AAAA) | every healthy node advertising `anghammarad.smtp` | service set |
| `<id12>`.mx.athenasip.org. | A (and AAAA) | that node's own address | node-bound set, one per node, written at its setup |
| mail.athenasip.org. | A (and AAAA) | every healthy node advertising `anghammarad.web` | service set |
| admin.mail.athenasip.org. | A (and AAAA) | every healthy node advertising `anghammarad.admin` | service set |
| athenasip.org. | TXT | "v=spf1 mx -all" | static |
| `<id12>`-e._domainkey.athenasip.org. | TXT | "v=DKIM1; k=ed25519; p=..." | per node, written once |
| `<id12>`-r._domainkey.athenasip.org. | TXT | "v=DKIM1; k=rsa; p=..." | per node, written once (RSA: Decision 129, an outside system's need) |
| _dmarc.athenasip.org. | TXT | "v=DMARC1; p=none; rua=mailto:dmarc@athenasip.org; adkim=s; aspf=s" | static; p=quarantine once reports show every node passing |
| _smtp._tls.athenasip.org. | TXT | "v=TLSRPTv1; rua=mailto:tlsrpt@athenasip.org" | static |
| _mta-sts.athenasip.org. | TXT | "v=STSv1; id=`<policy id>`" | static; id changes only with the policy |
| mta-sts.athenasip.org. | A (and AAAA) | every healthy node advertising anghammarad.web | service set; policy in testing mode |
| _25._tcp.`<id12>`.mx.athenasip.org. | TLSA | 3 1 1 `<sha256 of the node's SMTP key>` | per node, only once the zone is signed (0.6.0) |

Why one MX target and not one MX per node: a sender tries every address of
an MX host in turn (RFC 5321 5.1), so a single target whose addresses are
every live node is equal preference across the nodes, and it follows
membership with no write at all. One MX per node would need each node to add
and remove its own MX by RFC 2136 with a lease, which means a key on every
node and a record that lingers for the lease after a node is lost. If
Anghammarad needs per-node MX for a reason this misses, that is the fallback
(each node's TSIG key scoped to nothing but its own records, its updates
leased and renewed).

Each node says HELO/EHLO as `<id12>`.mx.athenasip.org, and its certificate
names that and mx.athenasip.org, mail.athenasip.org and
admin.mail.athenasip.org. SPF's `mx` covers every node through the service
set, so SPF never needs an edit when nodes change.

DKIM: each node keeps its own private keys and never shares them. Two
selectors per node: Ed25519 (RFC 8463), and RSA-2048 because the large
receivers do not all verify Ed25519 yet; each message signed with both.
The public halves are written once per node: through the admin API at the
node's setup, or by Anghammarad over RFC 2136 with a key whose subtree is
only `<id12>-e._domainkey` and `<id12>-r._domainkey` (one key per node,
scoped to its own selectors). Left in place after a node is lost, so mail it
signed still verifies; removed by hand when the node is retired.

## What this rests on in 0.6.0

- Service sets (A/AAAA by roster advert): in 0.6, materialised once every
  member runs 0.6. F3's fault (apply_batch's repair snapshot built with
  empty Bindings) refuses node-bound sets through the admin API; the same
  snapshot feeds service sets, so F3's fix and its red-first test must cover
  a service set as well as a bound set.
- The per-node host names (`<id12>`.mx) are node-bound sets: F3.
- F5 (registry records added after a node's import never reach the store)
  and F4 (no removal route) concern only the records kept in Route 53
  (tomcully.com, macha.network). athenasip.org is served by the nodes
  themselves, so mail does not rest on F5 or F4. Confirmed: F3, F4, F5 in
  0.6.0 in that order, red first; mail needs F3 and 0.6.0 live.
- RFC 2136 keys scoped to a subtree, with lifetimes: in 0.5.5 already.

## DANE (TLSA on port 25)

DANE needs the zone signed and a DS at the .org registry. 0.6.0 signs a zone
with Ed25519 (algorithm 15) under the threshold key; production zones stay
unsigned until 0.6.0 is live. Then: turn DNSSEC on for athenasip.org, give
Tom the DS for the registrar, and once it validates publish a TLSA per node
host: `_25._tcp.<id12>.mx.athenasip.org. TLSA 3 1 1` over the SHA-256 of the
node's SMTP public key (DANE-EE: no CA, survives certificate renewals while
the key is kept). Each node keeps its SMTP key across renewals (certbot
--reuse-key, ECDSA P-256 or Ed25519, no RSA) and publishes the next key's
TLSA before rolling to it. The DS and the TLSA per node are the only new
writes; a lost node's TLSA lingers harmlessly with its unused name.

## Outside DNS, for Tom

- Inbound 25 and 443 forwarded at each site (465/587 once submission is wired).
- Home lines: many ISPs block outbound 25 and their addresses sit on
  residential blocklists (Spamhaus PBL), and the reverse DNS (PTR) of each
  address is the ISP's. Large receivers reject mail from an address without
  matching forward and reverse DNS. Each site's line needs: outbound 25 open,
  a PTR naming `<id12>`.mx.athenasip.org (or a name that resolves back), and
  not listed. Where a line cannot, that node receives and serves the web
  client but should relay its outbound mail through a node that can, which
  Anghammarad would choose by health, not by role.
- ramaroja's address changes: the service and bound sets follow it, but a
  PTR cannot, so ramaroja is the likeliest to need outbound relay.
