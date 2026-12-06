//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/frost/frost.h"

#include <sodium.h>

#include <algorithm>
#include <set>
#include <stdexcept>
#include <string>

namespace manannan::frost {
namespace {

constexpr std::string_view context_string = "FROST-ED25519-SHA512-v1";

// libsodium started; sodium_init is idempotent and thread-safe, so no state
// of ours records it.
void ready() {
  if (sodium_init() < 0) throw std::runtime_error("libsodium could not start");  // LCOV_EXCL_LINE
}

std::array<std::uint8_t, 64> sha512(std::initializer_list<std::span<const std::uint8_t>> parts) {
  crypto_hash_sha512_state state;
  crypto_hash_sha512_init(&state);
  for (const auto part : parts) crypto_hash_sha512_update(&state, part.data(), part.size());
  std::array<std::uint8_t, 64> out{};
  crypto_hash_sha512_final(&state, out.data());
  return out;
}

std::span<const std::uint8_t> text(std::string_view s) { return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()}; }

Scalar reduce(const std::array<std::uint8_t, 64>& wide) {
  Scalar out{};
  crypto_core_ed25519_scalar_reduce(out.data(), wide.data());
  return out;
}

Scalar scalar_add(const Scalar& a, const Scalar& b) {
  Scalar out{};
  crypto_core_ed25519_scalar_add(out.data(), a.data(), b.data());
  return out;
}

Scalar scalar_sub(const Scalar& a, const Scalar& b) {
  Scalar out{};
  crypto_core_ed25519_scalar_sub(out.data(), a.data(), b.data());
  return out;
}

Scalar scalar_invert(const Scalar& a) {
  Scalar out{};
  if (crypto_core_ed25519_scalar_invert(out.data(), a.data()) != 0) throw std::invalid_argument("no inverse of zero");
  return out;
}

Element element_add(const Element& a, const Element& b) {
  Element out{};
  if (crypto_core_ed25519_add(out.data(), a.data(), b.data()) != 0) throw std::invalid_argument("not a group element");
  return out;
}

Element times(const Element& p, const Scalar& s) {
  Element out{};
  if (crypto_scalarmult_ed25519_noclamp(out.data(), s.data(), p.data()) != 0) throw std::invalid_argument("a product that is not a group element");
  return out;
}

// A uniform non-zero scalar: 64 octets from the Entropy port, reduced mod L.
Scalar random_scalar(dannan::crypto::Entropy& entropy) {
  Scalar out{};
  while (sodium_is_zero(out.data(), out.size())) {
    std::array<std::uint8_t, 64> wide{};
    entropy.fill(wide);
    crypto_core_ed25519_scalar_reduce(out.data(), wide.data());
    sodium_memzero(wide.data(), wide.size());
  }
  return out;
}

// The commitments sorted by identifier, each identifier once.
std::vector<Commitment> sorted(std::span<const Commitment> commitments) {
  std::vector<Commitment> out(commitments.begin(), commitments.end());
  std::sort(out.begin(), out.end(), [](const Commitment& a, const Commitment& b) { return a.id < b.id; });
  for (std::size_t i = 1; i < out.size(); ++i)
    if (out[i].id == out[i - 1].id) throw std::invalid_argument("a signer's commitment twice");
  return out;
}

std::vector<std::uint32_t> ids_of(std::span<const Commitment> commitments) {
  std::vector<std::uint32_t> ids;
  for (const auto& c : commitments) ids.push_back(c.id);
  return ids;
}  // LCOV_EXCL_LINE

// RFC 9591 4.3.
std::vector<std::uint8_t> encode_commitments(std::span<const Commitment> commitments) {
  std::vector<std::uint8_t> out;
  for (const auto& c : commitments) {
    const Scalar id = identifier(c.id);
    out.insert(out.end(), id.begin(), id.end());
    out.insert(out.end(), c.hiding.begin(), c.hiding.end());
    out.insert(out.end(), c.binding.begin(), c.binding.end());
  }
  return out;
}  // LCOV_EXCL_LINE

// RFC 9591 4.5: the group commitment R, and each signer's binding factor.
struct Binding {
  Element group_commitment;
  std::map<std::uint32_t, Scalar> factors;
};

Binding bind(const Element& group_key, const std::vector<Commitment>& commitments, std::span<const std::uint8_t> message) {
  Binding out;
  bool first = true;
  for (const auto& c : commitments) {
    const Scalar rho = binding_factor(group_key, commitments, message, c.id);
    out.factors[c.id] = rho;
    const Element share = element_add(c.hiding, times(c.binding, rho));
    out.group_commitment = first ? share : element_add(out.group_commitment, share);
    first = false;
  }
  return out;
}  // LCOV_EXCL_LINE

// RFC 9591 4.6.
Scalar challenge(const Element& group_commitment, const Element& group_key, std::span<const std::uint8_t> message) {
  return reduce(sha512({group_commitment, group_key, message}));
}

// The polynomial with these coefficients at `x`.
Scalar evaluate(std::span<const Scalar> coefficients, const Scalar& x) {
  Scalar value{};
  for (auto at = coefficients.rbegin(); at != coefficients.rend(); ++at) value = scalar_add(multiply(value, x), *at);
  return value;
}

// The proof-of-knowledge challenge, bound to the ceremony and the dealer.
Scalar proof_challenge(std::string_view context, std::uint32_t dealer, const Element& constant, const Element& r) {
  const Scalar id = identifier(dealer);
  return reduce(sha512({text(context_string), text("dkg"), text(context), id, constant, r}));
}

}  // namespace

Scalar identifier(std::uint32_t id) {
  Scalar out{};
  for (std::size_t i = 0; i < 4; ++i) out[i] = static_cast<std::uint8_t>(id >> (8 * i));
  return out;
}

Scalar read_scalar(std::span<const std::uint8_t> octets) {
  if (octets.size() != 32) throw std::invalid_argument("a scalar is 32 octets");
  std::array<std::uint8_t, 64> wide{};
  std::copy(octets.begin(), octets.end(), wide.begin());
  const Scalar reduced = reduce(wide);
  if (!std::equal(reduced.begin(), reduced.end(), octets.begin())) throw std::invalid_argument("not a canonical scalar");
  return reduced;
}

Element read_element(std::span<const std::uint8_t> octets) {
  ready();
  if (octets.size() != 32) throw std::invalid_argument("an element is 32 octets");
  Element out{};
  std::copy(octets.begin(), octets.end(), out.begin());
  if (crypto_core_ed25519_is_valid_point(out.data()) != 1) throw std::invalid_argument("not an element of the group");
  return out;
}

Element base_times(const Scalar& s) {
  ready();
  Element out{};
  if (crypto_scalarmult_ed25519_base_noclamp(out.data(), s.data()) != 0) throw std::invalid_argument("the identity: a zero scalar");
  return out;
}

Scalar h1(std::span<const std::uint8_t> m) { return reduce(sha512({text(context_string), text("rho"), m})); }
Scalar h2(std::span<const std::uint8_t> m) { return reduce(sha512({m})); }
Scalar h3(std::span<const std::uint8_t> m) { return reduce(sha512({text(context_string), text("nonce"), m})); }
std::array<std::uint8_t, 64> h4(std::span<const std::uint8_t> m) { return sha512({text(context_string), text("msg"), m}); }
std::array<std::uint8_t, 64> h5(std::span<const std::uint8_t> m) { return sha512({text(context_string), text("com"), m}); }

Scalar nonce_generate(const Scalar& secret, std::span<const std::uint8_t, 32> random) {
  std::vector<std::uint8_t> input(random.begin(), random.end());
  input.insert(input.end(), secret.begin(), secret.end());
  return h3(input);
}

RoundOne commit(std::uint32_t id, const Scalar& secret, std::span<const std::uint8_t, 32> hiding_random, std::span<const std::uint8_t, 32> binding_random) {
  ready();
  RoundOne out;
  out.nonces = {nonce_generate(secret, hiding_random), nonce_generate(secret, binding_random)};
  out.commitment = {id, base_times(out.nonces.hiding), base_times(out.nonces.binding)};
  return out;
}

RoundOne commit(std::uint32_t id, const Scalar& secret, dannan::crypto::Entropy& entropy) {
  ready();
  std::array<std::uint8_t, 32> hiding{};
  std::array<std::uint8_t, 32> binding{};
  entropy.fill(hiding);
  entropy.fill(binding);
  return commit(id, secret, hiding, binding);
}

std::vector<std::uint8_t> binding_factor_input(const Element& group_key, std::span<const Commitment> commitments, std::span<const std::uint8_t> message,
                                               std::uint32_t id) {
  const auto ordered = sorted(commitments);
  const auto message_hash = h4(message);
  const auto commitment_hash = h5(encode_commitments(ordered));
  std::vector<std::uint8_t> input(group_key.begin(), group_key.end());
  input.insert(input.end(), message_hash.begin(), message_hash.end());
  input.insert(input.end(), commitment_hash.begin(), commitment_hash.end());
  const Scalar encoded = identifier(id);
  input.insert(input.end(), encoded.begin(), encoded.end());
  return input;
}

Scalar binding_factor(const Element& group_key, std::span<const Commitment> commitments, std::span<const std::uint8_t> message, std::uint32_t id) {
  return h1(binding_factor_input(group_key, commitments, message, id));
}

Scalar interpolating_value(std::span<const std::uint32_t> ids, std::uint32_t id) {
  ready();
  if (std::set<std::uint32_t>(ids.begin(), ids.end()).size() != ids.size()) throw std::invalid_argument("a participant twice");
  if (std::find(ids.begin(), ids.end(), id) == ids.end()) throw std::invalid_argument("not among the participants");
  Scalar numerator = identifier(1);
  Scalar denominator = identifier(1);
  const Scalar x = identifier(id);
  for (const auto other : ids) {
    if (other == id) continue;
    const Scalar x_j = identifier(other);
    numerator = multiply(numerator, x_j);
    denominator = multiply(denominator, scalar_sub(x_j, x));
  }
  return multiply(numerator, scalar_invert(denominator));
}

Scalar sign(std::uint32_t id, const Scalar& secret, const Nonces& nonces, std::span<const std::uint8_t> message, std::span<const Commitment> commitments,
            const Element& group_key) {
  ready();
  const auto ordered = sorted(commitments);
  const auto ids = ids_of(ordered);
  const Binding binding = bind(group_key, ordered, message);
  const auto factor = binding.factors.find(id);
  if (factor == binding.factors.end()) throw std::invalid_argument("this signer has no commitment");
  const Scalar lambda = interpolating_value(ids, id);
  const Scalar c = challenge(binding.group_commitment, group_key, message);
  return scalar_add(scalar_add(nonces.hiding, multiply(nonces.binding, factor->second)), multiply(multiply(lambda, secret), c));
}

bool verify_share(std::uint32_t id, const Element& public_share, const Scalar& share, std::span<const std::uint8_t> message,
                  std::span<const Commitment> commitments, const Element& group_key) {
  try {
    ready();
    const auto ordered = sorted(commitments);
    const Binding binding = bind(group_key, ordered, message);
    const auto mine = std::find_if(ordered.begin(), ordered.end(), [id](const Commitment& c) { return c.id == id; });
    if (mine == ordered.end()) return false;
    const Element commitment_share = element_add(mine->hiding, times(mine->binding, binding.factors.at(id)));
    const Scalar c = challenge(binding.group_commitment, group_key, message);
    const Scalar lambda = interpolating_value(ids_of(ordered), id);
    const Element expected = element_add(commitment_share, times(public_share, multiply(c, lambda)));
    return base_times(share) == expected;
  } catch (const std::invalid_argument&) {
    return false;
  }
}

Signature aggregate(std::span<const Commitment> commitments, std::span<const std::uint8_t> message, const Element& group_key,
                    const std::map<std::uint32_t, Scalar>& shares) {
  ready();
  const auto ordered = sorted(commitments);
  if (shares.size() != ordered.size()) throw std::invalid_argument("a share for each signer and no other");
  const Binding binding = bind(group_key, ordered, message);
  Scalar z{};
  for (const auto& c : ordered) {
    const auto share = shares.find(c.id);
    if (share == shares.end()) throw std::invalid_argument("no share from a signer");
    z = scalar_add(z, share->second);
  }
  Signature out{};
  std::copy(binding.group_commitment.begin(), binding.group_commitment.end(), out.begin());
  std::copy(z.begin(), z.end(), out.begin() + 32);
  return out;
}

Dealing deal(std::uint32_t dealer, std::uint32_t t, std::span<const std::uint32_t> recipients, std::string_view context, dannan::crypto::Entropy& entropy,
             const std::optional<Scalar>& constant) {
  ready();
  if (t == 0 || t > recipients.size()) throw std::invalid_argument("a threshold from 1 to the number of participants");
  if (dealer == 0 || std::find(recipients.begin(), recipients.end(), 0u) != recipients.end()) throw std::invalid_argument("identifiers start at 1");
  std::vector<Scalar> coefficients{constant ? *constant : random_scalar(entropy)};
  for (std::uint32_t k = 1; k < t; ++k) coefficients.push_back(random_scalar(entropy));
  Dealing out;
  out.dealer = dealer;
  for (const auto& a : coefficients) out.commitments.push_back(base_times(a));
  // Schnorr's proof that the dealer knows a_0.
  const Scalar k = random_scalar(entropy);
  out.proof_r = base_times(k);
  out.proof_z = scalar_add(k, multiply(coefficients.front(), proof_challenge(context, dealer, out.commitments.front(), out.proof_r)));
  for (const auto recipient : recipients) out.shares[recipient] = evaluate(coefficients, identifier(recipient));
  return out;
}

bool check_proof(const Dealing& dealing, std::string_view context) {
  try {
    ready();
    if (dealing.commitments.empty()) return false;
    for (const auto& c : dealing.commitments) read_element(c);
    const Scalar c = proof_challenge(context, dealing.dealer, dealing.commitments.front(), read_element(dealing.proof_r));
    return base_times(dealing.proof_z) == element_add(dealing.proof_r, times(dealing.commitments.front(), c));
  } catch (const std::invalid_argument&) {
    return false;
  }
}

bool check_share(std::uint32_t recipient, const Scalar& share, std::span<const Element> commitments) {
  try {
    return !commitments.empty() && base_times(share) == public_share(recipient, std::vector<std::vector<Element>>{{commitments.begin(), commitments.end()}});
  } catch (const std::invalid_argument&) {
    return false;
  }
}

Scalar add_scalars(std::span<const Scalar> scalars) {
  Scalar sum{};
  for (const auto& s : scalars) sum = scalar_add(sum, s);
  return sum;
}

Element add_elements(std::span<const Element> elements) {
  if (elements.empty()) throw std::invalid_argument("no elements to add");
  Element sum = elements.front();
  for (std::size_t i = 1; i < elements.size(); ++i) sum = element_add(sum, elements[i]);
  return sum;
}

Scalar multiply(const Scalar& a, const Scalar& b) {
  Scalar out{};
  crypto_core_ed25519_scalar_mul(out.data(), a.data(), b.data());
  return out;
}

Element public_share(std::uint32_t id, std::span<const std::vector<Element>> commitments) {
  ready();
  const Scalar x = identifier(id);
  std::vector<Element> terms;
  for (const auto& dealer : commitments) {
    Scalar power = identifier(1);
    for (const auto& c : dealer) {
      terms.push_back(times(c, power));
      power = multiply(power, x);
    }
  }
  return add_elements(terms);
}

bool verify(const Element& key, std::span<const std::uint8_t> message, const Signature& signature) {
  ready();
  return crypto_sign_verify_detached(signature.data(), message.data(), message.size(), key.data()) == 0;
}

}  // namespace manannan::frost
