//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/dns/dnssec.h"

#include <openssl/evp.h>

#include <algorithm>
#include <map>
#include <set>
#include <stdexcept>
#include <utility>

namespace manannan::dns {
namespace {

constexpr std::uint8_t nsec3_sha1 = 1;

std::uint8_t lower(std::uint8_t c) { return (c >= 'A' && c <= 'Z') ? static_cast<std::uint8_t>(c + ('a' - 'A')) : c; }

void put16(std::vector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>(value >> 8));
  out.push_back(static_cast<std::uint8_t>(value));
}

void put32(std::vector<std::uint8_t>& out, std::uint32_t value) {
  put16(out, value >> 16);
  put16(out, value & 0xffff);
}

std::uint32_t get32(std::span<const std::uint8_t> data, std::size_t pos) {
  return static_cast<std::uint32_t>(data[pos]) << 24 | static_cast<std::uint32_t>(data[pos + 1]) << 16 | static_cast<std::uint32_t>(data[pos + 2]) << 8 |
         data[pos + 3];
}

std::uint16_t get16(std::span<const std::uint8_t> data, std::size_t pos) { return static_cast<std::uint16_t>(data[pos] << 8 | data[pos + 1]); }

// Lowers the labels of the uncompressed name at `pos` in place.
void lower_name_at(std::vector<std::uint8_t>& data, std::size_t pos) {
  while (pos < data.size() && data[pos] != 0) {
    const std::size_t end = pos + 1 + data[pos];
    for (std::size_t i = pos + 1; i < end && i < data.size(); ++i) data[i] = lower(data[i]);
    pos = end;
  }
}

template <std::size_t N>
std::array<std::uint8_t, N> digest(const EVP_MD* md, std::span<const std::uint8_t> data) {
  std::array<std::uint8_t, N> out{};
  unsigned int length = 0;
  if (EVP_Digest(data.data(), data.size(), out.data(), &length, md, nullptr) != 1 || length != N) throw std::runtime_error("digest failed");  // LCOV_EXCL_LINE
  return out;
}

// The labels of a name, left to right, as (offset, length) in its wire form.
std::vector<std::pair<std::size_t, std::size_t>> labels_of(const Name& name) {
  std::vector<std::pair<std::size_t, std::size_t>> labels;
  const std::vector<std::uint8_t>& wire = name.wire();
  for (std::size_t pos = 0; wire[pos] != 0; pos += 1 + wire[pos]) labels.emplace_back(pos + 1, wire[pos]);
  return labels;
}  // LCOV_EXCL_LINE

std::string owner_key(const Name& name) {
  const Name lowered = name.lowered();
  return std::string(lowered.wire().begin(), lowered.wire().end());
}

}  // namespace

std::vector<std::uint8_t> canonical_rdata(std::uint16_t type, std::span<const std::uint8_t> rdata) {
  std::vector<std::uint8_t> out(rdata.begin(), rdata.end());
  if (type == rr_type::rrsig) {
    if (out.size() > 18) lower_name_at(out, 18);  // the signer
    return out;
  }
  if (!rdata_well_formed(type, rdata)) return out;
  for (const std::size_t at : rdata_name_offsets(type, rdata)) lower_name_at(out, at);
  return out;
}  // LCOV_EXCL_LINE

bool canonical_less(const Name& a, const Name& b) {
  const auto la = labels_of(a);
  const auto lb = labels_of(b);
  const std::vector<std::uint8_t>& wa = a.wire();
  const std::vector<std::uint8_t>& wb = b.wire();
  for (std::size_t i = 1; i <= std::min(la.size(), lb.size()); ++i) {
    const auto [pa, na] = la[la.size() - i];
    const auto [pb, nb] = lb[lb.size() - i];
    for (std::size_t j = 0; j < std::min(na, nb); ++j) {
      const std::uint8_t ca = lower(wa[pa + j]);
      const std::uint8_t cb = lower(wb[pb + j]);
      if (ca != cb) return ca < cb;
    }
    if (na != nb) return na < nb;
  }
  return la.size() < lb.size();
}

bool is_rsa_algorithm(std::uint8_t algorithm) { return algorithm == 1 || algorithm == 5 || algorithm == 7 || algorithm == 8 || algorithm == 10; }

std::uint16_t key_tag(std::span<const std::uint8_t> dnskey_rdata) {
  std::uint32_t accumulator = 0;
  for (std::size_t i = 0; i < dnskey_rdata.size(); ++i) accumulator += (i & 1) != 0 ? dnskey_rdata[i] : static_cast<std::uint32_t>(dnskey_rdata[i]) << 8;
  accumulator += (accumulator >> 16) & 0xffff;
  return static_cast<std::uint16_t>(accumulator & 0xffff);
}

std::vector<std::uint8_t> dnskey_rdata(std::uint16_t flags, std::uint8_t algorithm, std::span<const std::uint8_t> public_key) {
  std::vector<std::uint8_t> out;
  put16(out, flags);
  out.push_back(3);  // protocol, RFC 4034 2.1.2
  out.push_back(algorithm);
  out.insert(out.end(), public_key.begin(), public_key.end());
  return out;
}  // LCOV_EXCL_LINE

std::vector<std::uint8_t> ds_rdata(const Name& owner, std::span<const std::uint8_t> dnskey) {
  if (dnskey.size() < 4) throw std::invalid_argument("DNSKEY RDATA too short");
  if (is_rsa_algorithm(dnskey[3])) throw std::invalid_argument("RSA keys are refused (algorithm " + std::to_string(dnskey[3]) + ")");
  std::vector<std::uint8_t> data = owner.lowered().wire();
  data.insert(data.end(), dnskey.begin(), dnskey.end());
  const auto hash = digest<32>(EVP_sha256(), data);
  std::vector<std::uint8_t> out;
  put16(out, key_tag(dnskey));
  out.push_back(dnskey[3]);
  out.push_back(digest_sha256);
  out.insert(out.end(), hash.begin(), hash.end());
  return out;
}

// Ed25519 through OpenSSL's EVP interface.

void Ed25519Key::Free::operator()(evp_pkey_st* key) const { EVP_PKEY_free(key); }

Ed25519Key Ed25519Key::generate() {
  EVP_PKEY* key = nullptr;
  EVP_PKEY_CTX* context = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
  const bool made = context != nullptr && EVP_PKEY_keygen_init(context) == 1 && EVP_PKEY_keygen(context, &key) == 1;
  EVP_PKEY_CTX_free(context);
  if (!made) throw std::runtime_error("Ed25519 key generation failed");  // LCOV_EXCL_LINE
  return Ed25519Key(key);
}

Ed25519Key Ed25519Key::from_seed(std::span<const std::uint8_t> seed) {
  if (seed.size() != 32) throw std::invalid_argument("an Ed25519 seed is 32 octets");
  EVP_PKEY* key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size());
  if (key == nullptr) throw std::runtime_error("Ed25519 key import failed");  // LCOV_EXCL_LINE
  return Ed25519Key(key);
}

std::array<std::uint8_t, 32> Ed25519Key::public_key() const {
  std::array<std::uint8_t, 32> out{};
  std::size_t length = out.size();
  if (EVP_PKEY_get_raw_public_key(_key.get(), out.data(), &length) != 1 || length != out.size())
    throw std::runtime_error("Ed25519 key export failed");  // LCOV_EXCL_LINE
  return out;
}

std::array<std::uint8_t, 32> Ed25519Key::seed() const {
  std::array<std::uint8_t, 32> out{};
  std::size_t length = out.size();
  if (EVP_PKEY_get_raw_private_key(_key.get(), out.data(), &length) != 1 || length != out.size())
    throw std::runtime_error("Ed25519 key export failed");  // LCOV_EXCL_LINE
  return out;
}

std::array<std::uint8_t, 64> Ed25519Key::sign(std::span<const std::uint8_t> message) const {
  std::array<std::uint8_t, 64> out{};
  std::size_t length = out.size();
  EVP_MD_CTX* context = EVP_MD_CTX_new();
  const bool signed_ok = context != nullptr && EVP_DigestSignInit(context, nullptr, nullptr, nullptr, _key.get()) == 1 &&
                         EVP_DigestSign(context, out.data(), &length, message.data(), message.size()) == 1 && length == out.size();
  EVP_MD_CTX_free(context);
  if (!signed_ok) throw std::runtime_error("Ed25519 signing failed");  // LCOV_EXCL_LINE
  return out;
}

bool ed25519_verify(std::span<const std::uint8_t> public_key, std::span<const std::uint8_t> message, std::span<const std::uint8_t> signature) {
  if (public_key.size() != 32 || signature.size() != 64) return false;
  EVP_PKEY* key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, public_key.data(), public_key.size());
  if (key == nullptr) return false;  // LCOV_EXCL_LINE
  EVP_MD_CTX* context = EVP_MD_CTX_new();
  const bool valid = context != nullptr && EVP_DigestVerifyInit(context, nullptr, nullptr, nullptr, key) == 1 &&
                     EVP_DigestVerify(context, signature.data(), signature.size(), message.data(), message.size()) == 1;
  EVP_MD_CTX_free(context);
  EVP_PKEY_free(key);
  return valid;
}

// RRSIGs.

std::optional<Rrsig> parse_rrsig(std::span<const std::uint8_t> rdata) {
  if (rdata.size() < 19) return std::nullopt;
  Rrsig out;
  out.type_covered = get16(rdata, 0);
  out.algorithm = rdata[2];
  out.labels = rdata[3];
  out.original_ttl = get32(rdata, 4);
  out.expiration = get32(rdata, 8);
  out.inception = get32(rdata, 12);
  out.key_tag = get16(rdata, 16);
  // The signer is uncompressed (RFC 4034 3.1.7): find its root octet.
  std::size_t pos = 18;
  while (pos < rdata.size() && rdata[pos] != 0 && rdata[pos] <= max_label_octets) pos += 1 + rdata[pos];
  if (pos >= rdata.size() || rdata[pos] != 0) return std::nullopt;
  const std::optional<Name> signer = Name::from_wire(rdata.subspan(18, pos + 1 - 18));
  if (!signer) return std::nullopt;
  out.signer = *signer;
  out.signature.assign(rdata.begin() + static_cast<std::ptrdiff_t>(pos + 1), rdata.end());
  return out;
}

std::vector<std::uint8_t> rrsig_rdata(const Rrsig& rrsig) {
  std::vector<std::uint8_t> out;
  put16(out, rrsig.type_covered);
  out.push_back(rrsig.algorithm);
  out.push_back(rrsig.labels);
  put32(out, rrsig.original_ttl);
  put32(out, rrsig.expiration);
  put32(out, rrsig.inception);
  put16(out, rrsig.key_tag);
  out.insert(out.end(), rrsig.signer.wire().begin(), rrsig.signer.wire().end());
  out.insert(out.end(), rrsig.signature.begin(), rrsig.signature.end());
  return out;
}  // LCOV_EXCL_LINE

std::uint8_t rrsig_labels(const Name& owner) {
  const std::size_t count = owner.label_count();
  const bool wildcard = count > 0 && owner.wire()[0] == 1 && owner.wire()[1] == '*';
  return static_cast<std::uint8_t>(wildcard ? count - 1 : count);
}

std::vector<std::uint8_t> signed_data(const Rrsig& rrsig, const Name& owner, std::uint16_t klass, const std::vector<std::vector<std::uint8_t>>& rdatas) {
  Rrsig fields = rrsig;
  fields.signer = rrsig.signer.lowered();
  fields.signature.clear();
  std::vector<std::uint8_t> out = rrsig_rdata(fields);

  // RFC 4035 5.3.2: an owner with more labels than the RRSIG names is a
  // wildcard expansion, signed as "*." and the RRSIG's count of labels.
  Name signed_owner = owner.lowered();
  if (signed_owner.label_count() > rrsig.labels) {
    while (signed_owner.label_count() > rrsig.labels) signed_owner = *signed_owner.parent();
    signed_owner = *signed_owner.prefixed("*");
  }

  std::set<std::vector<std::uint8_t>> canonical;  // RFC 4034 6.3: sorted, each once
  for (const auto& rdata : rdatas) canonical.insert(canonical_rdata(rrsig.type_covered, rdata));
  for (const auto& rdata : canonical) {
    out.insert(out.end(), signed_owner.wire().begin(), signed_owner.wire().end());
    put16(out, rrsig.type_covered);
    put16(out, klass);
    put32(out, rrsig.original_ttl);
    put16(out, static_cast<std::uint32_t>(rdata.size()));
    out.insert(out.end(), rdata.begin(), rdata.end());
  }
  return out;
}

std::vector<std::uint8_t> sign_rrset(const RRset& rrset, const Ed25519Key& key, std::uint16_t tag, const Name& signer, SignatureWindow window) {
  Rrsig rrsig{rrset.type, algorithm_ed25519, rrsig_labels(rrset.owner), rrset.ttl, window.expiration, window.inception, tag, signer.lowered()};
  const auto signature = key.sign(signed_data(rrsig, rrset.owner, rrset.klass, rrset.rdatas));
  rrsig.signature.assign(signature.begin(), signature.end());
  return rrsig_rdata(rrsig);
}

bool verify_rrsig(const RRset& rrset, std::span<const std::uint8_t> rdata, std::span<const std::uint8_t> dnskey) {
  const std::optional<Rrsig> rrsig = parse_rrsig(rdata);
  if (!rrsig || dnskey.size() != 36 || dnskey[2] != 3 || dnskey[3] != algorithm_ed25519) return false;
  if (rrsig->algorithm != algorithm_ed25519 || rrsig->type_covered != rrset.type || rrsig->key_tag != key_tag(dnskey)) return false;
  if (rrsig->labels > rrsig_labels(rrset.owner) || !rrset.owner.is_subdomain_of(rrsig->signer)) return false;
  return ed25519_verify(dnskey.subspan(4), signed_data(*rrsig, rrset.owner, rrset.klass, rrset.rdatas), rrsig->signature);
}

std::vector<std::uint8_t> type_bitmap(std::vector<std::uint16_t> types) {
  std::sort(types.begin(), types.end());
  types.erase(std::unique(types.begin(), types.end()), types.end());
  std::vector<std::uint8_t> out;
  for (std::size_t i = 0; i < types.size();) {
    const auto window = static_cast<std::uint8_t>(types[i] >> 8);
    std::array<std::uint8_t, 32> bits{};
    std::size_t length = 0;
    for (; i < types.size() && (types[i] >> 8) == window; ++i) {
      const std::size_t low = types[i] & 0xff;
      bits[low / 8] = static_cast<std::uint8_t>(bits[low / 8] | (0x80 >> (low % 8)));
      length = low / 8 + 1;
    }
    out.push_back(window);
    out.push_back(static_cast<std::uint8_t>(length));
    out.insert(out.end(), bits.begin(), bits.begin() + static_cast<std::ptrdiff_t>(length));
  }
  return out;
}  // LCOV_EXCL_LINE

std::array<std::uint8_t, 20> nsec3_hash(const Name& name, std::span<const std::uint8_t> salt, std::uint16_t iterations) {
  std::vector<std::uint8_t> data = name.lowered().wire();
  data.insert(data.end(), salt.begin(), salt.end());
  std::array<std::uint8_t, 20> hash = digest<20>(EVP_sha1(), data);
  for (std::uint16_t i = 0; i < iterations; ++i) {
    data.assign(hash.begin(), hash.end());
    data.insert(data.end(), salt.begin(), salt.end());
    hash = digest<20>(EVP_sha1(), data);
  }
  return hash;
}

std::string base32hex(std::span<const std::uint8_t> data) {
  static constexpr char alphabet[] = "0123456789abcdefghijklmnopqrstuv";
  std::string out;
  std::uint32_t buffer = 0;
  int bits = 0;
  for (const std::uint8_t octet : data) {
    buffer = buffer << 8 | octet;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(buffer >> (bits - 5)) & 0x1f];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(buffer << (5 - bits)) & 0x1f];
  return out;
}  // LCOV_EXCL_LINE

// Zone signing.

namespace {

struct Owner {
  Name name;
  std::map<std::uint16_t, RRset> rrsets;
};

bool covered(const std::set<std::pair<std::string, std::uint16_t>>& signed_sets, const Name& owner, std::uint16_t type) {
  return signed_sets.count({owner_key(owner), type}) != 0;
}

}  // namespace

std::vector<Record> sign_zone(const Name& origin, const std::vector<Record>& records, const Ed25519Key& key, std::uint16_t tag, const ZoneSigning& signing) {
  // RRsets by owner, each record once at the RRset's lowest TTL; RRSIGs given are kept as they are.
  std::map<std::string, Owner> owners;
  std::vector<Record> given_rrsigs;
  std::set<std::pair<std::string, std::uint16_t>> signed_sets;
  for (const Record& record : records) {
    if (record.type == rr_type::rrsig) {
      given_rrsigs.push_back(record);
      if (const auto rrsig = parse_rrsig(record.rdata)) signed_sets.insert({owner_key(record.name), rrsig->type_covered});
      continue;
    }
    Owner& owner = owners.try_emplace(owner_key(record.name), Owner{record.name, {}}).first->second;
    auto at = owner.rrsets.try_emplace(record.type, RRset{record.name, record.type, record.klass, record.ttl, {}}).first;
    at->second.ttl = std::min(at->second.ttl, record.ttl);
    if (std::find(at->second.rdatas.begin(), at->second.rdatas.end(), record.rdata) == at->second.rdatas.end()) at->second.rdatas.push_back(record.rdata);
  }

  const auto apex = owners.find(owner_key(origin));
  if (apex == owners.end() || apex->second.rrsets.count(rr_type::soa) == 0) throw std::invalid_argument(origin.to_text() + ": no SOA at the apex to sign");
  const RRset& soa = apex->second.rrsets.at(rr_type::soa);
  const std::vector<std::uint8_t>& soa_rdata = soa.rdatas.front();
  const std::uint32_t negative_ttl = std::min(soa.ttl, get32(soa_rdata, soa_rdata.size() - 4));
  if (signing.denial == Denial::nsec3) {
    apex->second.rrsets.try_emplace(rr_type::nsec3param, RRset{origin, rr_type::nsec3param, rr_class::in, soa.ttl, {{nsec3_sha1, 0, 0, 0, 0}}});
  }

  // Zone cuts, and which owners are authoritative (RFC 4035 2.2).
  auto is_cut = [&](const Name& name) {
    const auto found = owners.find(owner_key(name));
    return !(name == origin) && found != owners.end() && found->second.rrsets.count(rr_type::ns) != 0;
  };
  auto below_cut = [&](const Name& name) {
    for (std::optional<Name> above = name.parent(); above && above->is_subdomain_of(origin) && !(*above == origin); above = above->parent()) {
      if (is_cut(*above)) return true;
    }
    return false;
  };
  std::vector<Name> authoritative;
  for (const auto& [k, owner] : owners) {
    if (owner.name.is_subdomain_of(origin) && !below_cut(owner.name)) authoritative.push_back(owner.name);
  }
  std::sort(authoritative.begin(), authoritative.end(), canonical_less);

  std::vector<Record> out;
  auto emit = [&](const RRset& rrset) {
    for (const auto& rdata : rrset.rdatas) out.push_back(Record{rrset.owner, rrset.type, rrset.klass, rrset.ttl, rdata});
  };
  auto sign = [&](const RRset& rrset) {
    if (covered(signed_sets, rrset.owner, rrset.type)) return;
    out.push_back(Record{rrset.owner, rr_type::rrsig, rrset.klass, rrset.ttl, sign_rrset(rrset, key, tag, origin, signing.window)});
  };
  // Whether an owner carries RRSIGs once signed, for its bitmap.
  auto signs_at = [&](const Name& name) {
    if (!is_cut(name)) return true;
    return owners.at(owner_key(name)).rrsets.count(rr_type::ds) != 0;
  };

  for (const auto& [k, owner] : owners) {
    const bool authority = owner.name.is_subdomain_of(origin) && !below_cut(owner.name);
    const bool cut = is_cut(owner.name);
    for (const auto& [type, rrset] : owner.rrsets) {
      emit(rrset);
      if (!authority || (cut && type != rr_type::ds)) continue;
      if (type == rr_type::dnskey && !signing.sign_dnskey) continue;
      sign(rrset);
    }
  }
  out.insert(out.end(), given_rrsigs.begin(), given_rrsigs.end());

  auto types_at = [&](const Name& name) {
    std::vector<std::uint16_t> types;
    const auto found = owners.find(owner_key(name));
    if (found == owners.end()) return types;
    for (const auto& [type, rrset] : found->second.rrsets) types.push_back(type);
    if (signs_at(name)) types.push_back(rr_type::rrsig);
    return types;
  };  // LCOV_EXCL_LINE

  if (signing.denial == Denial::nsec) {
    // RFC 4035 2.3: each authoritative name points to the next in canonical order, the last to the apex.
    for (std::size_t i = 0; i < authoritative.size(); ++i) {
      const Name& name = authoritative[i];
      std::vector<std::uint8_t> rdata = authoritative[(i + 1) % authoritative.size()].lowered().wire();
      std::vector<std::uint16_t> types = types_at(name);
      types.push_back(rr_type::nsec);
      types.push_back(rr_type::rrsig);
      const std::vector<std::uint8_t> bitmap = type_bitmap(types);
      rdata.insert(rdata.end(), bitmap.begin(), bitmap.end());
      const RRset nsec{name, rr_type::nsec, rr_class::in, negative_ttl, {rdata}};
      emit(nsec);
      sign(nsec);
    }
    return out;
  }

  // RFC 5155 7.1: every authoritative name and every empty non-terminal
  // above one, hashed, in hash order, each pointing to the next.
  std::map<std::string, Name> names;
  for (const Name& name : authoritative) {
    for (std::optional<Name> at = name; at && at->is_subdomain_of(origin); at = at->parent()) names.try_emplace(owner_key(*at), *at);
  }
  std::vector<std::pair<std::array<std::uint8_t, 20>, Name>> hashed;
  for (const auto& [k, name] : names) hashed.emplace_back(nsec3_hash(name, {}, 0), name);
  std::sort(hashed.begin(), hashed.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
  for (std::size_t i = 0; i < hashed.size(); ++i) {
    const auto& [hash, name] = hashed[i];
    const auto& next = hashed[(i + 1) % hashed.size()].first;
    std::vector<std::uint8_t> rdata{nsec3_sha1, 0, 0, 0, 0, 20};  // SHA-1, no opt-out, no extra iterations, no salt
    rdata.insert(rdata.end(), next.begin(), next.end());
    const std::vector<std::uint8_t> bitmap = type_bitmap(types_at(name));
    rdata.insert(rdata.end(), bitmap.begin(), bitmap.end());
    const std::optional<Name> owner = origin.prefixed(base32hex(hash));
    if (!owner) throw std::invalid_argument(origin.to_text() + ": too long for NSEC3 owner names");
    const RRset nsec3{*owner, rr_type::nsec3, rr_class::in, negative_ttl, {rdata}};
    emit(nsec3);
    sign(nsec3);
  }
  return out;
}

}  // namespace manannan::dns
