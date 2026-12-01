# Licensing

Manannan is GPL-3.0-only (`LICENSE`). Every source file carries the project's
header block.

It links these libraries, none of which is copied into the tree:

| Library | Used for | Licence |
| --- | --- | --- |
| yaml-cpp | reading the configuration | MIT |
| libcurl | HTTPS to the check IP service and Route 53 | curl (MIT-style) |
| OpenSSL 3 (libcrypto) | SHA-256 and HMAC for SigV4, Ed25519 for DNSSEC, cleansing secrets | Apache-2.0 |
| libsodium | the Edwards25519 group operations of the threshold DNSSEC key (FROST) | ISC |
| Boost (Asio, header-only) | the DNS listeners' networking | BSL-1.0 |
| Dannan, Dagda | the node and its store | GPL-3.0-only |
| GoogleTest | the tests only, not shipped | BSD-3-Clause |

The Debian packages depend on the distribution's builds of the libraries
the binary links, and on Dannan's and Dagda's packages.
`debian/copyright` states the package's own licence.
