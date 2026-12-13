//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/frost/frost_ed25519.h"

#include <sodium.h>

#include <algorithm>
#include <stdexcept>

#include "manannan/frost/frost.h"

namespace manannan::frost {
namespace {

using Octets = daemon::ThresholdScheme::Octets;
using Secret = daemon::ThresholdScheme::Secret;

constexpr std::size_t width = 32;

// A scalar held only as long as it is used, then wiped.
struct Wiped {
  Scalar value{};
  Wiped() = default;
  Wiped(const Wiped&) = delete;
  Wiped& operator=(const Wiped&) = delete;
  ~Wiped() { sodium_memzero(value.data(), value.size()); }
};

// `octets` read as a scalar into `out`; false when they are not one.
bool read_into(std::span<const std::uint8_t> octets, Scalar& out) {
  try {
    out = read_scalar(octets);
    return true;
  } catch (const std::invalid_argument&) {
    return false;
  }
}

std::optional<Element> element(std::span<const std::uint8_t> octets) {
  try {
    return read_element(octets);
  } catch (const std::invalid_argument&) {
    return std::nullopt;
  }
}

Octets octets(std::span<const std::uint8_t> value) { return Octets(value.begin(), value.end()); }

// A dealing's published part: dealer, R, z, the commitments.
Octets publish(const frost::Dealing& dealing) {
  Octets out{static_cast<std::uint8_t>(dealing.dealer >> 24), static_cast<std::uint8_t>(dealing.dealer >> 16), static_cast<std::uint8_t>(dealing.dealer >> 8),
             static_cast<std::uint8_t>(dealing.dealer)};
  out.insert(out.end(), dealing.proof_r.begin(), dealing.proof_r.end());
  out.insert(out.end(), dealing.proof_z.begin(), dealing.proof_z.end());
  for (const auto& c : dealing.commitments) out.insert(out.end(), c.begin(), c.end());
  return out;
}

std::optional<frost::Dealing> parse_dealing(std::span<const std::uint8_t> published) {
  constexpr std::size_t head = 4 + 2 * width;
  if (published.size() < head + width || (published.size() - head) % width != 0) return std::nullopt;
  frost::Dealing dealing;
  dealing.dealer = static_cast<std::uint32_t>(published[0]) << 24 | static_cast<std::uint32_t>(published[1]) << 16 |
                   static_cast<std::uint32_t>(published[2]) << 8 | published[3];
  const auto r = element(published.subspan(4, width));
  if (!r || !read_into(published.subspan(4 + width, width), dealing.proof_z)) return std::nullopt;
  dealing.proof_r = *r;
  for (std::size_t at = head; at < published.size(); at += width) {
    const auto c = element(published.subspan(at, width));
    if (!c) return std::nullopt;
    dealing.commitments.push_back(*c);
  }
  return dealing;
}

// What the dealer sends each recipient, as Secrets; the plain values wiped.
daemon::ThresholdScheme::Dealing hand_out(frost::Dealing& dealing) {
  daemon::ThresholdScheme::Dealing out{publish(dealing), {}};
  for (auto& [recipient, share] : dealing.shares) {
    out.secrets.emplace(recipient, Secret(std::span<const std::uint8_t>(share)));
    sodium_memzero(share.data(), share.size());
  }
  return out;
}

// Every chosen signer's commitment, hiding then binding.
std::optional<std::vector<Commitment>> commitments_of(const std::map<std::uint32_t, Octets>& published) {
  std::vector<Commitment> out;
  for (const auto& [id, c] : published) {
    if (c.size() != 2 * width) return std::nullopt;
    const auto hiding = element(std::span(c).first(width));
    const auto binding = element(std::span(c).subspan(width));
    if (!hiding || !binding) return std::nullopt;
    out.push_back({id, *hiding, *binding});
  }
  return out;
}

}  // namespace

daemon::ThresholdScheme::Dealing FrostEd25519::deal(std::uint32_t dealer, std::uint32_t t, std::span<const std::uint32_t> recipients,
                                                    std::string_view context) const {
  auto dealing = frost::deal(dealer, t, recipients, context, _entropy);
  return hand_out(dealing);
}

daemon::ThresholdScheme::Dealing FrostEd25519::reshare(std::uint32_t dealer, std::span<const std::uint32_t> dealers, const Secret& share, std::uint32_t t,
                                                       std::span<const std::uint32_t> recipients, std::string_view context) const {
  Wiped old;
  if (!read_into(share.reveal(), old.value)) throw std::invalid_argument("not a share");
  std::optional<Scalar> constant = multiply(interpolating_value(dealers, dealer), old.value);
  auto dealing = frost::deal(dealer, t, recipients, context, _entropy, constant);
  sodium_memzero(constant->data(), constant->size());
  return hand_out(dealing);
}

bool FrostEd25519::check_dealing(std::uint32_t recipient, const Secret& secret, std::span<const std::uint8_t> published, std::uint32_t t, std::uint32_t n,
                                 std::string_view context) const {
  if (t == 0 || t > n) return false;
  const auto dealing = parse_dealing(published);
  Wiped value;
  // A polynomial of degree t - 1 has t coefficients: a dealer publishing more would raise the threshold.
  return dealing && dealing->commitments.size() == t && read_into(secret.reveal(), value.value) && check_proof(*dealing, context) &&
         check_share(recipient, value.value, dealing->commitments);
}

std::optional<Secret> FrostEd25519::combine(std::span<const Secret> secrets) const {
  if (secrets.empty()) return std::nullopt;
  std::vector<Scalar> values(secrets.size());
  bool read = true;
  for (std::size_t i = 0; i < secrets.size(); ++i) read = read && read_into(secrets[i].reveal(), values[i]);
  Wiped sum;
  if (read) sum.value = add_scalars(values);
  sodium_memzero(values.data(), values.size() * width);
  if (!read) return std::nullopt;
  return Secret(std::span<const std::uint8_t>(sum.value));
}

std::optional<Octets> FrostEd25519::public_share(const Secret& share) const {
  Wiped value;
  if (!read_into(share.reveal(), value.value)) return std::nullopt;
  return octets(base_times(value.value));
}

std::optional<daemon::ThresholdScheme::Closed> FrostEd25519::close(std::span<const Octets> published, std::uint32_t t,
                                                                   std::span<const std::uint32_t> members) const {
  if (published.empty() || t == 0 || t > members.size()) return std::nullopt;
  std::vector<std::vector<Element>> commitments;
  std::vector<Element> constants;
  for (const auto& p : published) {
    const auto dealing = parse_dealing(p);
    if (!dealing || dealing->commitments.size() != t) return std::nullopt;
    constants.push_back(dealing->commitments.front());
    commitments.push_back(dealing->commitments);
  }
  Closed closed{octets(add_elements(constants)), {}};
  for (const auto id : members) closed.public_shares[id] = octets(frost::public_share(id, commitments));
  return closed;
}

daemon::ThresholdScheme::RoundOne FrostEd25519::commit(std::uint32_t id, const Secret& share) const {
  Wiped value;
  if (!read_into(share.reveal(), value.value)) throw std::invalid_argument("not a share");
  auto round = frost::commit(id, value.value, _entropy);
  std::array<std::uint8_t, 2 * width> nonces{};
  std::copy(round.nonces.hiding.begin(), round.nonces.hiding.end(), nonces.begin());
  std::copy(round.nonces.binding.begin(), round.nonces.binding.end(), nonces.begin() + width);
  RoundOne out{Secret(std::span<const std::uint8_t>(nonces)), octets(round.commitment.hiding)};
  out.commitment.insert(out.commitment.end(), round.commitment.binding.begin(), round.commitment.binding.end());
  sodium_memzero(nonces.data(), nonces.size());
  sodium_memzero(&round.nonces, sizeof(round.nonces));
  return out;
}

std::optional<Octets> FrostEd25519::sign(std::uint32_t id, const Secret& share, const Secret& nonces, std::span<const std::uint8_t> message,
                                         const std::map<std::uint32_t, Octets>& commitments, std::span<const std::uint8_t> group_key) const {
  Wiped value;
  Wiped hiding;
  Wiped binding;
  const auto chosen = commitments_of(commitments);
  const auto key = element(group_key);
  if (!chosen || !key || nonces.size() != 2 * width || !read_into(share.reveal(), value.value) || !read_into(nonces.reveal().first(width), hiding.value) ||
      !read_into(nonces.reveal().subspan(width), binding.value))
    return std::nullopt;
  try {
    return octets(frost::sign(id, value.value, Nonces{hiding.value, binding.value}, message, *chosen, *key));
  } catch (const std::invalid_argument&) {
    return std::nullopt;
  }
}

bool FrostEd25519::check_part(std::uint32_t id, std::span<const std::uint8_t> public_share, std::span<const std::uint8_t> part,
                              std::span<const std::uint8_t> message, const std::map<std::uint32_t, Octets>& commitments,
                              std::span<const std::uint8_t> group_key) const {
  const auto chosen = commitments_of(commitments);
  const auto key = element(group_key);
  const auto mine = element(public_share);
  Scalar value{};
  return chosen && key && mine && read_into(part, value) && verify_share(id, *mine, value, message, *chosen, *key);
}

std::optional<Octets> FrostEd25519::aggregate(std::span<const std::uint8_t> message, const std::map<std::uint32_t, Octets>& commitments,
                                              const std::map<std::uint32_t, Octets>& parts, std::span<const std::uint8_t> group_key) const {
  const auto chosen = commitments_of(commitments);
  const auto key = element(group_key);
  if (!chosen || !key) return std::nullopt;
  std::map<std::uint32_t, Scalar> values;
  for (const auto& [id, part] : parts)
    if (!read_into(part, values[id])) return std::nullopt;
  return octets(frost::aggregate(*chosen, message, *key, values));
}

bool FrostEd25519::verify(std::span<const std::uint8_t> group_key, std::span<const std::uint8_t> message, std::span<const std::uint8_t> signature) const {
  const auto key = element(group_key);
  if (!key || signature.size() != std::tuple_size_v<Signature>) return false;
  Signature s{};
  std::copy(signature.begin(), signature.end(), s.begin());
  return frost::verify(*key, message, s);
}

}  // namespace manannan::frost
