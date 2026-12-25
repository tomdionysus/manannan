# Self-hosting: every domain and function on our own systems, except macha.network

Status: DRAFT for Tom, in progress. athenasip.org and tomcully.com are
served from our nodes since 2026-12-24 (Decision 150), with static records.
Every step that touches a node, Route 53, a registrar or another AWS
service is Tom's go, one step at a time. The inventory below is as it was
gathered, before that move.

## The ruling (Tom, in discussion)

- As little AWS as possible. One domain, macha.network, stays on Route 53
  as the anchor. Everything else is hosted by us where it can be.
- Each node keeps exactly one upstream record current: its own
  `<node>.macha.network` A record. That is the IP updater's only job
  (Decision 149, with Decision 148's one-node rule).
- A registrar's NS records for our other domains name the
  `<node>.macha.network` of the nodes that serve port 53.
- Service names are Manannan sets, "Manannan's version of AWS aliases": a
  name such as the apex of tomcully.com answers with the addresses of the
  nodes that can serve it now.
- Mail has more than one exchange, every mail node behind one MX, so another
  takes over when one is down.

## The target

| Thing | Where it lives | Who writes it |
| --- | --- | --- |
| `<node>.macha.network` A | Route 53, zone macha.network | its own node, and only that node |
| NS of every other domain | the registrar | Tom, once per domain |
| every other zone | Manannan's cluster store | administrators, through the API |
| apex, www, cv and other service names | Manannan service sets | nobody: they follow the nodes |
| MX | one record at an alias, a node-bound set of the mail nodes (Decision 152) | administrators, when a mail node is added or retired |
| ACME challenge names | in our zones, by TSIG update | each node's certbot, as now |

Why macha.network cannot move too: a zone's name servers must be found
somewhere outside it. Glue at a registrar is static, and our addresses are
not, so one zone has to stay with a host whose own addresses never change.

## Inventory

Asked of the coordinator (LDC): each service, its nodes, its names, what it
needs outside our machines, and its owning project; and each domain with
its registrar and DNS host. LDC holds no authoritative inventory: Ilmarinen
keeps the infrastructure record and has been asked to send its list. That
list completes this section.

From the coordinator, to cross-check Ilmarinen's list:

| Service | Nodes | Names | Outside our machines | Owner |
| --- | --- | --- | --- | --- |
| Build cluster: the claim board, its scheduler and dashboard, Mimir | the four build machines, lab network only | none public | none | LDC (board), Lir, Mimir |
| Web front end | macnessa, inverbeg, dunfaire | tomcully.com apex, www, cv | Route 53 holds the names; whether CloudFront, S3 or EC2 sits behind them is unknown | unknown (Ilmarinen to say) |
| Authoritative DNS | macnessa, inverbeg, ramaroja | dns1-3 | Route 53 for dns1-3 and the delegations | Manannan |
| The forge | the live nodes | git.tomcully.com, delegated to dns1-3 | Route 53 for the delegation | Ilmarinen |
| Mail for athenasip.org | macnessa only | mail.athenasip.org (web), mx.athenasip.org (port 25); the zone is served by Manannan already | none known | Anghammarad; Lugh is its identity provider |
| Mail for tomcully.com | Anghammarad on macnessa, since 2026-12-24 | MX 10 mx.tomcully.com, in our zone | none for incoming mail; Google stays in SPF until step 3 | a second mail node; the web client's name (Decision 152) |

Domains named by the coordinator: tomcully.com, athenasip.org,
macha.network, "and any others". Registrars: not held by the coordinator.
Nobody uses an AWS or registrar account to find out without Tom's go.

From Ilmarinen (read from the four live nodes, public DNS and whois; no
AWS or registrar account used):

| Domain | Registrar | DNS host today | State |
| --- | --- | --- | --- |
| tomcully.com | Amazon Registrar | Route 53; git and the ACME names delegated to Manannan | works |
| athenasip.com | Amazon Registrar | the registry names two Route 53 servers, which refuse it; Manannan holds the zone and answers it on all three DNS nodes | FAULT: does not resolve publicly (confirmed by Manannan, 2026-12-24: public resolvers answer SERVFAIL). The mend is the registrar's NS records, Tom's. |
| athenasip.org | Amazon Registrar | Manannan (the registrar names dns1-3) | works; its apex answers four addresses in an outside range, owner to confirm what serves it |
| macha.network | GoDaddy | Route 53 | the anchor; all four node names are in it |
| others | unknown | unknown | Tom to say |

| Service | Nodes | Names | Outside our machines | Owner |
| --- | --- | --- | --- | --- |
| Ilmarinen, the git server | all four live nodes, behind each node's HAProxy | git.tomcully.com (answers three sites; ramaroja serves git too but is not in the set) | Route 53 as the parent only; Let's Encrypt by DNS-01 through our zones; GitHub for a public copy and hosted CI, not needed to run | Ilmarinen |
| tomcully.com, www, cv | a local backend behind HAProxy on macnessa, inverbeg, dunfaire | as named | unknown | unknown (Ilmarinen's reading: not its own) |
| athenasip.com | AthenaSIP on macnessa | athenasip.com | none known | AthenaSIP |
| mail, admin.mail, mta-sts .athenasip.org | Anghammarad on macnessa | as named, and an mx.athenasip.org certificate name | none known | Anghammarad |
| Macha | one on each of the four nodes | `<node>.macha.network` | Route 53 | Macha |
| Certificates | certbot on every node | | Let's Encrypt. No hook names AWS; some certificates use manual hooks whose DNS publishing is not traced | each service |

Still unknown to everyone asked: anything on EC2, CloudFront, S3 or ACM,
and the full contents of the Route 53 zones other than tomcully.com.
Under this plan a zone's name servers are named in macha.network, so no
glue is needed at a registrar.

Known from Manannan's side:

- Domains seen: tomcully.com, athenasip.com, macha.network (all three on
  Route 53 today). Registrars: unknown. Other domains: unknown.
- Nodes: macnessa (DNS, web), inverbeg (DNS, web), dunfaire (web; its
  router cannot forward 53), ramaroja (DNS).
- tomcully.com as Route 53 holds it (read once, on Tom's go):
  - apex, www, cv: the three web sites' addresses, kept by hand.
  - MX, SPF, DMARC, a DKIM key, a verification CNAME: Google mail.
  - a certificate-validation CNAME (ACM) and `niki`, an alias to
    CloudFront.
  - `ssh`, a fixed address.
  - dns1, dns2, dns3, and NS delegations to them for git and the three
    ACME challenge names, which Manannan serves already.
- Mail, from Anghammarad: only macnessa takes mail today. A second
  exchange cannot deliver into the account's store until that store runs
  across nodes (it waits on Dagda 0.9.0), and a queue-and-forward exchange
  is not built. So the MX list is macnessa alone until then, and grows as
  each node really takes mail. The port-25 certificate names
  mx.athenasip.org names today; it needs each exchange's MX name before
  MTA-STS is published. athenasip.org is therefore a fourth domain seen
  (TODO/mail-athenasip-org.md).
- Outside services in use, as far as Manannan can see: Route 53 and Google
  mail. The apt repository is hosted by us (Tom, 2026-12-24). Owners and replacements: from the coordinator.

## What must be true first

1. Manannan 0.6.0 released and running on every node (sets bound to nodes
   and service sets are stored only once every node runs 0.6). 0.6.0
   carries Decision 148.
2. The checks and gaps below closed.

## Checks and gaps in Manannan

Each is checked in the code and on a test cluster first; a gap is a defect
fixed in Manannan (or the layer that causes it), with its own forcing test.

Read in the 0.6.0 branch and Dannan 0.15.0, and on the live nodes,
2026-12-24.

| # | Question | Finding | What follows |
| --- | --- | --- | --- |
| G1 | Do home nodes behind a router's port forwards count as reachable? | CLOSED. Dannan calls a node public when its advertised cluster address can be dialled, so a forwarded 7449 is enough. All four live nodes report active and public. | Only node-bound sets use this test; service sets do not. "Public" speaks for the cluster port, never for 53, 80 or 443. |
| G2 | What puts a service advert ("web", "mx") on a node's roster record? | GAP. Manannan advertises only its own names, and no setting adds one for another service. | A way for a node to say it offers a service, tied to a local check that the service answers. Until then use node-bound sets, which themselves need 0.6.0 on every node (F3). |
| G3 | Is the order of a set's addresses varied between answers? | GAP. A dynamic set's addresses are sorted, and nothing in the DNS code shuffles or limits them. | Vary the order in each answer; above a set size, answer a selection. |
| G4 | Does a dynamic set work at a zone's apex, signed and unsigned, and through a transfer? | YES (2026-12-25, 469d936): Zones.ASetBoundToNodesAtTheApexIsAnsweredSignedAndTransferred; no fix was needed. | None. |
| G5 | Is ramaroja a full member? | CLOSED. Active, serving, and it answers every zone. | None. |
| G6 | MX from a service set. | Service sets answer A, AAAA and SRV. | Not needed: a static MX may name an alias (Decision 152). |
| G7 | What does a set answer when no node qualifies? | A node-bound set falls back to its nodes' last known addresses. A service set is dropped, so the name has no address. Service sets also do not test an address's age. | For an apex, node-bound is the safer kind today. Decide the service set's behaviour with G2. |

So the web names can follow the nodes on 0.6.0 without waiting for G2, as
sets bound to macnessa, inverbeg and dunfaire: a node that leaves, or whose
address goes stale, drops out. What that does not catch is a node that is
up while its web server is down; that is G2.

## The updater after the move (Decisions 148, 149)

- Records: one per node, `<node>.macha.network`, bound to that node, in the
  store, through the API.
- Removed from the updater as their names move to Manannan: dns1-3 in
  tomcully.com, and the athenasip.com records two nodes write today.
- The AWS credential: today the nodes share one key that can write whole
  zones. Target: one key per node, allowed to change only that node's own
  record name in macha.network (Route 53's IAM condition on record names).
  Then the one-node rule holds at AWS too, and a stolen key moves one name.

## Moving a domain

Done for athenasip.org and tomcully.com. The steps stay for any further
domain, one at a time.

1. Read the zone at its present host (read only, Tom's go).
2. Build it in Manannan beside the live one: plain records as they are; an
   alias to our own nodes becomes a service set; an alias to an outside
   name becomes a CNAME, or is dropped with the service it served. The
   zones Manannan already serves under it (git, the ACME names) stay
   separate zones, delegated from the new parent, their TSIG keys untouched.
3. Compare, record for record: each DNS node asked directly against the
   present host. Certbot dry runs on every node. A written difference list;
   Tom reads it.
4. NS in the new zone: the DNS nodes' `<node>.macha.network` names.
5. Tom changes the registrar's NS records to those names.
6. The old zone stays complete and in step by hand for the trial: a
   registry's delegation is cached for up to two days, so during that time
   both hosts are asked and both must answer rightly. The same is true of a
   way back.
7. After the trial, on Tom's word: the old zone is deleted, and the
   updater's records in it removed.
8. DNSSEC, if wanted: only after the move is settled. The DS record at the
   registrar is Tom's.

## Moving the functions

| Function | Today | Target | Owner |
| --- | --- | --- | --- |
| Authoritative DNS | Manannan, except macha.network | as now | Manannan |
| Web (apex, www, cv) | hand-kept addresses | a set bound to the web nodes on 0.6.0; a service set once G2 is closed | Manannan (the set), the front end's owner (the advert, G2) |
| Mail | Google | Anghammarad: one MX at an alias of the mail nodes, SPF, DKIM, DMARC, MTA-STS in our zone | Anghammarad; Manannan writes the records |
| Certificates | ACME through our zones | as now | each service |
| `niki` (CloudFront) | removed from our zone 2026-12-24, with its validation CNAME | gone | done |
| Anything else the coordinator lists | | | |

## Risks

- Three name servers on three uplinks become the only way to resolve these
  domains; today Route 53 answers even with every node down. dunfaire
  cannot be a fourth until its 53 is forwarded.
- A node's address change leaves its NS name stale until its next update
  pass and the record's TTL. Two changing at once leave one server.
- A way back takes up to two days to reach every resolver (step 6).
- A service set is only as true as its advert (G2) and its reachability
  test (G1).
- Never two nodes restarted at once; one node at a time, on Tom's go.

## Order

1. After 2026-12-27, on Tom's go: retire dns1-3, clean the nodes' updater
   configs, then delete Route 53's tomcully.com zone (Tom's).
2. 0.6.0 out and on every node.
3. G4 is answered; apex, www and cv become sets bound to the web nodes.
4. Per-node AWS keys narrowed to each node's own record.
5. G2, G3 and G7 in the release after.
6. Mail to Anghammarad, in step with its own plan.
7. The further domains, one at a time.

## Open questions for Tom

1. Which other domains are to move? There are others (Tom, 2026-12-24);
   their names are still to come.
2. Are `<node>.macha.network` records wanted for nodes that do not serve
   53? dunfaire has one now.
