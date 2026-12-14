# Standards

What Manannan follows of each standard, and what it leaves out on purpose.
The code names the section it follows beside each rule.

## Serving zones

| Standard | Covered | Not covered |
| --- | --- | --- |
| RFC 1034, 1035 (DNS) | Resolution within the zones held (1034 4.3.2), the message format, name compression, UDP and TCP, zone file syntax | Zone transfers: AXFR and IXFR are REFUSED, since the cluster's store carries zones between nodes. Classes other than IN are REFUSED, but for the server's identity in CH where it is configured (RFC 4892). Opcodes other than QUERY and UPDATE are NOTIMP, NOTIFY among them. A message has exactly one question. `$INCLUDE` in a zone file is read only where the reader is given a way to read files, and refused elsewhere |
| RFC 2181 | Record set TTLs, CNAME exclusivity, truncation only when a needed set does not fit | |
| RFC 2308 | Negative answers carry the SOA with the negative TTL | |
| RFC 3597 | Unknown types, stored and served in the generic form | |
| RFC 4343 | Names keep the case they are given and are compared without it | |
| RFC 4592, 8020 | Wildcards and empty non-terminals | |
| RFC 6604 | The response code is that of a CNAME chain's end | A chain is followed for 8 steps at most |
| RFC 6891 (EDNS(0)) | Payload size, DO, extended response codes, BADVERS | Version 0 only. Over UDP no more than 1232 octets are sent, whatever the client offers. The cookie is the only option answered |
| RFC 7766 (TCP) | Many queries on one connection, with bounds on connections in all and for each client | They are answered in the order they came |
| RFC 7873, 9018 (cookies) | The server's half, with SipHash-2-4 | Cookies are not required of a client. The resolver sends none of its own |
| RFC 8482 | ANY over the one name is answered with one record set | |
| RFC 9471 | Glue that does not fit sets TC | |

Zone files and the API name a type by any mnemonic of the IANA RR type
registry, in any case, or as `TYPEnnn` (RFC 3597), and write the mnemonic
back, or `TYPEnnn` for a number with none. They take A, AAAA, NS, CNAME, PTR,
MX, SOA, TXT, SRV and CAA in their own syntax, and other types in RFC 3597's.

## Signing zones

| Standard | Covered | Not covered |
| --- | --- | --- |
| RFC 4034, 4035 (DNSSEC) | Signing, canonical form, NSEC, the proofs an authoritative server owes | |
| RFC 8080, 8032 (Ed25519) | The only signing algorithm | RSA and ECDSA: records of an RSA algorithm are refused in a zone |
| RFC 5155, 9276 (NSEC3) | NSEC3 with no salt and no extra iterations | It can be refused: `dnssec.nsec3` in [configuration.md](configuration.md) |
| RFC 4509 | DS and CDS digests in SHA-256 | Other digests |
| RFC 7344, 8078 (CDS, CDNSKEY) | Published for each key-signing key | The delete form |
| RFC 7583 | Zone-signing keys roll by pre-publication | |
| RFC 9591 (FROST) | FROST(Ed25519, SHA-512) for the key-signing key, so that no node holds it | |

DNSSEC defines no post-quantum algorithm. Signing with Ed25519 is therefore
the relaxation `dnssec.sign`.

## Dynamic updates

| Standard | Covered | Not covered |
| --- | --- | --- |
| RFC 2136 | Prerequisites, the prescan and the updates, answered by any node | An update must be signed. A key changes only names in its own subtree. Changes to the apex SOA and NS are ignored. Records last for the key's record lifetime, not for ever |
| RFC 8945 (TSIG) | HMAC-SHA256, HMAC-SHA384 and HMAC-SHA512, each key with its own, with truncated MACs down to half the hash | HMAC-MD5 and HMAC-SHA1 are BADKEY, as is a MAC under an algorithm not the key's |

## Resolving

| Standard | Covered | Not covered |
| --- | --- | --- |
| RFC 1034 5.3.3 | Recursion from the root servers, or forwarding | It listens on internal addresses only. The whole name is sent to each server (no RFC 9156 minimisation) |
| RFC 2308 | Negative answers cached | Expired answers are never served (RFC 8767), and no answer is made from a cached NSEC (RFC 8198) |
| RFC 4035, 5155, 6840 | Validation of answers, delegations and denials in recursion | A forwarder's answers are passed on unvalidated |
| RFC 8624 | RSA/SHA-256, RSA/SHA-512, ECDSA P-256 and P-384, Ed25519, Ed448; DS digests SHA-256 and SHA-384 | A zone signed only with another algorithm or digest is treated as unsigned. RSA keys outside 1024 to 4096 bits are not used |
| RFC 9276 | | A denial with more than 150 NSEC3 iterations is treated as insecure |
| RFC 5011 | | The root's trust anchors are built in, and change with a release |

The resolver verifies RSA signatures because the root and most zones use
them; nothing in Manannan makes or serves one.

DNS over TLS, HTTPS and QUIC are neither served nor used.

## Other cryptography

| Standard | Use |
| --- | --- |
| FIPS 203 (ML-KEM-768), with X25519 | Sealing secrets to nodes, both together |
| FIPS 204 (ML-DSA-65) | Each node's own key |
| RFC 9106 (Argon2id) | The local administrator's password |
| RFC 5280, 7468 | The admin API's certificates; one with an RSA key is refused |

What is allowed only because a standard leaves no better choice is listed
under `relaxations` in [configuration.md](configuration.md).
