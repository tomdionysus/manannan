//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/dns/validator.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/sha.h>

#include <memory>
#include <string>

#include "manannan/dns/dnssec.h"

namespace manannan::dns {
namespace {

struct PkeyFree {
  void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); }
};
struct CtxFree {
  void operator()(EVP_PKEY_CTX* c) const { EVP_PKEY_CTX_free(c); }
};
struct MdFree {
  void operator()(EVP_MD_CTX* c) const { EVP_MD_CTX_free(c); }
};
struct BldFree {
  void operator()(OSSL_PARAM_BLD* b) const { OSSL_PARAM_BLD_free(b); }
};
struct ParamFree {
  void operator()(OSSL_PARAM* p) const { OSSL_PARAM_free(p); }
};
struct BnFree {
  void operator()(BIGNUM* b) const { BN_free(b); }
};
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;

Pkey from_params(const char* type, OSSL_PARAM_BLD* bld) {
  std::unique_ptr<OSSL_PARAM, ParamFree> params(OSSL_PARAM_BLD_to_param(bld));
  std::unique_ptr<EVP_PKEY_CTX, CtxFree> ctx(EVP_PKEY_CTX_new_from_name(nullptr, type, nullptr));
  EVP_PKEY* key = nullptr;
  if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 || EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_PUBLIC_KEY, params.get()) != 1) return nullptr;
  return Pkey(key);
}

// RFC 3110 2: an exponent length (one octet, or zero and two), the exponent, the modulus.
Pkey rsa_key(std::span<const std::uint8_t> key) {
  if (key.empty()) return nullptr;
  std::size_t at = 1;
  std::size_t exponent_length = key[0];
  if (exponent_length == 0) {
    if (key.size() < 3) return nullptr;
    exponent_length = std::size_t{key[1]} << 8 | key[2];
    at = 3;
  }
  if (exponent_length == 0 || at + exponent_length >= key.size()) return nullptr;
  const auto modulus = key.subspan(at + exponent_length);
  if (modulus.size() * 8 < 1024 || modulus.size() * 8 > 4096) return nullptr;  // RFC 8624 3.1: too weak, or too costly
  std::unique_ptr<BIGNUM, BnFree> e(BN_bin2bn(key.data() + at, static_cast<int>(exponent_length), nullptr));
  std::unique_ptr<BIGNUM, BnFree> n(BN_bin2bn(modulus.data(), static_cast<int>(modulus.size()), nullptr));
  std::unique_ptr<OSSL_PARAM_BLD, BldFree> bld(OSSL_PARAM_BLD_new());
  if (!e || !n || !bld || OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, n.get()) != 1 ||
      OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, e.get()) != 1)
    return nullptr;  // LCOV_EXCL_LINE
  return from_params("RSA", bld.get());
}

// RFC 6605 4: the point's x and y, uncompressed.
Pkey ec_key(std::span<const std::uint8_t> key, const char* group, std::size_t size) {
  if (key.size() != 2 * size) return nullptr;
  std::vector<std::uint8_t> point{0x04};
  point.insert(point.end(), key.begin(), key.end());
  std::unique_ptr<OSSL_PARAM_BLD, BldFree> bld(OSSL_PARAM_BLD_new());
  if (!bld || OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, group, 0) != 1 ||
      OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size()) != 1)
    return nullptr;  // LCOV_EXCL_LINE
  return from_params("EC", bld.get());
}

bool digest_verify(EVP_PKEY* key, const EVP_MD* md, std::span<const std::uint8_t> data, std::span<const std::uint8_t> signature) {
  std::unique_ptr<EVP_MD_CTX, MdFree> ctx(EVP_MD_CTX_new());
  return ctx && EVP_DigestVerifyInit(ctx.get(), nullptr, md, nullptr, key) == 1 &&
         EVP_DigestVerify(ctx.get(), signature.data(), signature.size(), data.data(), data.size()) == 1;
}

// RFC 6605 4: r and s side by side, as the DER that OpenSSL reads.
std::vector<std::uint8_t> der_signature(std::span<const std::uint8_t> rs) {
  ECDSA_SIG* sig = ECDSA_SIG_new();
  const std::size_t half = rs.size() / 2;
  BIGNUM* r = BN_bin2bn(rs.data(), static_cast<int>(half), nullptr);
  BIGNUM* s = BN_bin2bn(rs.data() + half, static_cast<int>(half), nullptr);
  std::vector<std::uint8_t> out;
  if (sig && r && s && ECDSA_SIG_set0(sig, r, s) == 1) {
    r = s = nullptr;  // the signature owns them now
    const int length = i2d_ECDSA_SIG(sig, nullptr);
    if (length > 0) {
      out.resize(static_cast<std::size_t>(length));
      unsigned char* at = out.data();
      i2d_ECDSA_SIG(sig, &at);
    }
  }
  BN_free(r);
  BN_free(s);
  ECDSA_SIG_free(sig);
  return out;
}  // LCOV_EXCL_LINE

bool serial_le(std::uint32_t a, std::uint32_t b) { return static_cast<std::int32_t>(b - a) >= 0; }

}  // namespace

bool validator_supports(std::uint8_t algorithm) {
  return algorithm == 8 || algorithm == 10 || algorithm == 13 || algorithm == 14 || algorithm == 15 || algorithm == 16;
}

bool validator_supports_digest(std::uint8_t digest) { return digest == 2 || digest == 4; }

bool verify_signature(std::span<const std::uint8_t> dnskey, std::span<const std::uint8_t> data, std::span<const std::uint8_t> signature) {
  if (dnskey.size() < 5 || dnskey[2] != 3) return false;  // protocol 3 (RFC 4034 2.1.2)
  const std::uint8_t algorithm = dnskey[3];
  const auto key = dnskey.subspan(4);
  switch (algorithm) {
    case 8:
    case 10: {
      const auto rsa = rsa_key(key);
      return rsa && digest_verify(rsa.get(), algorithm == 8 ? EVP_sha256() : EVP_sha512(), data, signature);
    }
    case 13:
    case 14: {
      const std::size_t size = algorithm == 13 ? 32 : 48;
      if (signature.size() != 2 * size) return false;
      const auto ec = ec_key(key, algorithm == 13 ? "P-256" : "P-384", size);
      const auto der = der_signature(signature);
      return ec && !der.empty() && digest_verify(ec.get(), algorithm == 13 ? EVP_sha256() : EVP_sha384(), data, der);
    }
    case 15:
      return key.size() == 32 && ed25519_verify(key, data, signature);
    case 16: {
      if (key.size() != 57) return false;
      const Pkey ed448(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED448, nullptr, key.data(), key.size()));
      return ed448 && digest_verify(ed448.get(), nullptr, data, signature);
    }
    default:
      return false;
  }
}

bool ds_matches(const Name& owner, std::span<const std::uint8_t> dnskey, std::span<const std::uint8_t> ds) {
  if (ds.size() < 4 || dnskey.size() < 4) return false;
  if ((std::uint16_t{ds[0]} << 8 | ds[1]) != key_tag(dnskey) || ds[2] != dnskey[3]) return false;
  std::vector<std::uint8_t> input = owner.lowered().wire();
  input.insert(input.end(), dnskey.begin(), dnskey.end());
  std::vector<std::uint8_t> digest;
  if (ds[3] == 2) {
    digest.resize(SHA256_DIGEST_LENGTH);
    SHA256(input.data(), input.size(), digest.data());
  } else if (ds[3] == 4) {
    digest.resize(SHA384_DIGEST_LENGTH);
    SHA384(input.data(), input.size(), digest.data());
  } else {
    return false;
  }
  return ds.size() == 4 + digest.size() && std::equal(digest.begin(), digest.end(), ds.begin() + 4);
}

bool rrset_verifies(const std::vector<Record>& rrset, const std::vector<Record>& rrsigs, const std::vector<std::vector<std::uint8_t>>& dnskeys,
                    const Name& signer, std::uint32_t now) {
  if (rrset.empty()) return false;
  RRset set{rrset.front().name, rrset.front().type, rrset.front().klass, rrset.front().ttl, {}};
  for (const auto& r : rrset) set.rdatas.push_back(r.rdata);
  for (const auto& r : rrsigs) {
    if (r.type != rr_type::rrsig || !(r.name.lowered() == set.owner.lowered())) continue;
    const auto rrsig = parse_rrsig(r.rdata);
    if (!rrsig || rrsig->type_covered != set.type || !(rrsig->signer.lowered() == signer.lowered())) continue;
    if (!serial_le(rrsig->inception, now) || !serial_le(now, rrsig->expiration)) continue;
    if (rrsig->labels > rrsig_labels(set.owner)) continue;
    const auto data = signed_data(*rrsig, set.owner, set.klass, set.rdatas);
    for (const auto& key : dnskeys) {
      if (key.size() < 4 || (key[0] & 0x01) == 0 || key[3] != rrsig->algorithm || key_tag(key) != rrsig->key_tag) continue;  // a zone key (RFC 4034 2.1.1)
      if (verify_signature(key, data, rrsig->signature)) return true;
    }
  }
  return false;
}

std::vector<std::vector<std::uint8_t>> root_trust_anchors() {
  // https://data.iana.org/root-anchors/root-anchors.xml
  const auto ds = [](std::uint16_t tag, const char* hex) {
    std::vector<std::uint8_t> out{static_cast<std::uint8_t>(tag >> 8), static_cast<std::uint8_t>(tag), 8, 2};
    for (std::size_t i = 0; hex[i] && hex[i + 1]; i += 2) out.push_back(static_cast<std::uint8_t>(std::stoi(std::string(hex + i, 2), nullptr, 16)));
    return out;
  };  // LCOV_EXCL_LINE
  return {ds(20326, "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"),
          ds(38696, "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16")};
}

}  // namespace manannan::dns
