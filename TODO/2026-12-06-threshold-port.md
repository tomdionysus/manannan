# The threshold signer behind Manannan's own port (step C.4)

Decision 37: "FROST is Manannan's own port." The P0 directive keeps the
classical code and puts it behind an interface, so that the daemon does
not know which scheme signs and a post-quantum one can take its place.
Today threshold.cpp calls manannan::frost directly: group elements,
scalars, Lagrange coefficients, dealing structures and FROST's two rounds
are all visible to it.

## What threshold.cpp needs

Reading the ceremony and signing passes, the daemon does five things
with the scheme, and nothing below them:

1. Deal: a dealer's public part (commitments, proof) and one secret value
   per recipient; to re-share, the constant comes from the dealer's old
   share and the old dealers' identifiers.
2. Take a share: check each dealing's public part and the value sent to
   this node, then combine them into its share and its public share.
3. Close a ceremony: from every dealing's public part, the group key and
   each member's expected public share; compare them with what members
   published.
4. Sign: round one (secret nonces kept in the process, a commitment
   published), round two (a signature share), then check each share,
   aggregate and verify.
5. Name the key: the DNSKEY algorithm and the public key's octets.

## The port

`manannan::daemon::ThresholdScheme` (manannan/daemon/threshold_scheme.h),
an interface over opaque octet strings. The daemon stores them as hex and
never looks inside.

- `dnskey_algorithm()`; the group key's octets are the DNSKEY's public
  key field as they stand.
- `deal(dealer, t, recipients, context) -> Dealing{published, secrets:
  map<id, Secret>}`, and `reshare(dealer, dealers, share, t, recipients,
  context)`, where `dealers` are the old holders' identifiers; the
  Lagrange coefficient times the share stays inside the adapter.
- `check_dealing(recipient, secret, published, context) -> bool`: the
  proof, and the value sent to this recipient against the commitments.
- `combine(secrets) -> optional<Held{share: Secret, public_share}>`.
- `close(publics, members) -> optional<Closed{group_key,
  public_shares}>`: nullopt when the public parts do not make one key.
- `commit(id, share) -> RoundOne{nonces: Secret, commitment}`.
- `sign(id, share, nonces, message, commitments: map<id, octets>,
  group_key) -> octets`.
- `check_part(id, public_share, part, message, commitments, group_key)`.
- `aggregate(message, commitments, parts, group_key) -> octets`, and
  `verify(group_key, message, signature)`.

Every input from the store is octets the adapter parses and checks
(RFC 9591 6.1 for FROST); a value that does not parse is a dealing or
part that does not hold, never an exception into the pass.

Secrets (shares, nonces, values dealt) are Dannan's `Secret`
(dannan/identity/secure_memory.h, zeroised and locked), the type the Sealer (TODO/2026-12-06-sealing.md) takes, so
a share goes from `combine` to `Sealer::seal` without a plain copy.

## The adapter

`FrostEd25519` (manannan/frost), built on the present manannan::frost
functions unchanged, with Dannan's `Entropy` in its constructor (already
done: the functions take it, 2026-12-06). The root constructs it beside
the Sealer and hands a reference to `Threshold`. Decision 29 stands: its
group operations are libsodium's.

No fake: the adapter is pure computation once its Entropy is given, and
the tests drive it with the counting Entropy (fixtures/crypto.h), as
frost_test does. An interface made only to have a fake is what the IoC
rules forbid; this one exists for the second scheme Decision 37 asks
room for.

## Post-quantum

There is no standard post-quantum threshold signature, and DNSSEC has no
post-quantum algorithm to sign with. FROST(Ed25519) therefore runs under
the relaxation dnssec.sign (65a8884): refused, the node derives no
zone-signing key and step_threshold does nothing, so no FROST signing
runs either. No second relaxation is needed. When a post-quantum DNSSEC
algorithm and a threshold scheme for it exist, they become a second
adapter chosen in the root; nothing in threshold.cpp changes.

## The stored form, and 0.5.0 nodes in the same cluster

- Durable registers keep their bytes: `ksk` (group key, public shares),
  `held/<node>` (public share, sealed share) and `rrsig/<zone>`. The
  group key, public shares and signatures are the same octets FROST makes
  today.
- The transient round registers carry one opaque value where they carry
  FROST's fields today (a commitment is one string, not hiding and
  binding). They take new names, `round1/<zone>/<node>`,
  `round2/<zone>/<node>` and `deal/<id>/<dealer>`, so a 0.5.0 node never
  reads a 0.6.0 value it would fail to parse, and the reverse. `sign/`
  and `ceremony` keep their form, and the coordinator clears both
  prefixes on close.
- While the cluster is mixed, a signing round may not reach t; the
  request is asked again each pass (answer_within) and the DNSKEY set's
  signature is renewed at half its window, so an upgrade that takes less
  than half the window loses nothing. A ceremony open at the upgrade
  fails and is opened again, as with a lost dealer.

## Steps

1. Done (31c81e9): FROST's randomness from the Entropy port; no
   function-static sodium_init.
2. The port and the adapter; threshold.cpp onto it, the round registers
   renamed. daemon_threshold_test passes unchanged apart from the
   register names; frost_test stays as the adapter's vectors.
3. Docs: docs/running.md's description of the threshold registers.
