# Licensing

Manannan is GPL-3.0-only (`LICENSE`). Every source file carries the project's
header block.

It links these libraries, none of which is copied into the tree:

| Library | Used for | Licence |
| --- | --- | --- |
| yaml-cpp | reading the configuration | MIT |
| OpenSSL 3 (libcrypto) | every hash, MAC, signature, key exchange and certificate, through Dannan's crypto ports | Apache-2.0 |
| libsodium | the Edwards25519 group operations of the threshold DNSSEC key (FROST), and the older sealing kept under `sealing.x25519` | ISC |
| Boost (Asio, header-only) | the DNS listeners' networking | BSL-1.0 |
| Dannan, Dagda | the node and its store | GPL-3.0-only |
| GoogleTest | the tests only, not shipped | BSD-3-Clause |

The Debian packages depend on the distribution's builds of the libraries
the binary links, and on Dannan's and Dagda's packages.
`debian/copyright` states the package's own licence.
