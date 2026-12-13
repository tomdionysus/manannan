//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The threshold port's FROST(Ed25519, SHA-512) adapter. Clauses proved:
// - a key made by three dealers, checked, combined and closed; two of three
//   sign through the port's rounds, each part checked, and the aggregate
//   verifies; re-sharing to four keeps the group key;
// - every value from outside that does not parse is refused: a dealing, a
//   share, nonces, a commitment, a part, a group key, a signature.

#include "manannan/frost/frost_ed25519.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <functional>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "fixtures/crypto.h"

namespace {
using manannan::daemon::ThresholdScheme;
using manannan::frost::FrostEd25519;
using Octets = ThresholdScheme::Octets;
using Secret = ThresholdScheme::Secret;

const std::vector<std::uint8_t> message{'t', 'e', 's', 't'};
constexpr const char* context = "ceremony 1";

Secret secret(const Octets& octets) { return Secret(std::span<const std::uint8_t>(octets)); }
Octets copy(const Secret& s) { return Octets(s.reveal().begin(), s.reveal().end()); }

// Not a scalar (above L), and not an element (the identity).
const Octets not_scalar(32, 0xff);
const Octets not_element = [] {
  Octets out(32, 0);
  out[0] = 1;
  return out;
}();

// A key made by every member dealing to every member, and each member's share.
struct Made {
  std::vector<Octets> published;
  std::map<std::uint32_t, Secret> shares;
  ThresholdScheme::Closed closed;
};

Made make(const ThresholdScheme& scheme, const std::vector<std::uint32_t>& members, std::uint32_t t, std::string_view ctx,
          const std::function<ThresholdScheme::Dealing(std::uint32_t)>& deal) {
  Made made;
  std::map<std::uint32_t, std::vector<Secret>> received;
  const auto n = static_cast<std::uint32_t>(members.size());
  for (const auto dealer : members) {
    auto dealing = deal(dealer);
    for (auto& [recipient, s] : dealing.secrets) {
      EXPECT_TRUE(scheme.check_dealing(recipient, s, dealing.published, t, n, ctx)) << dealer << " to " << recipient;
      received[recipient].push_back(std::move(s));
    }
    made.published.push_back(dealing.published);
  }
  for (auto& [id, values] : received) {
    auto share = scheme.combine(values);
    EXPECT_TRUE(share);
    if (share) made.shares.emplace(id, std::move(*share));
  }
  const auto closed = scheme.close(made.published, t, members);
  EXPECT_TRUE(closed);
  if (!closed) return made;
  made.closed = *closed;
  for (const auto& [id, share] : made.shares) EXPECT_EQ(scheme.public_share(share), made.closed.public_shares.at(id)) << id;
  return made;
}

// Signs `message` with the signers chosen; their parts each checked.
std::optional<Octets> sign_with(const ThresholdScheme& scheme, const Made& made, const std::vector<std::uint32_t>& signers) {
  std::map<std::uint32_t, Secret> nonces;
  std::map<std::uint32_t, Octets> commitments;
  for (const auto id : signers) {
    auto round = scheme.commit(id, made.shares.at(id));
    nonces.emplace(id, std::move(round.nonces));
    commitments[id] = round.commitment;
  }
  std::map<std::uint32_t, Octets> parts;
  for (const auto id : signers) {
    const auto part = scheme.sign(id, made.shares.at(id), nonces.at(id), message, commitments, made.closed.group_key);
    EXPECT_TRUE(part);
    EXPECT_TRUE(scheme.check_part(id, made.closed.public_shares.at(id), *part, message, commitments, made.closed.group_key));
    parts[id] = *part;
  }
  return scheme.aggregate(message, commitments, parts, made.closed.group_key);
}

TEST(FrostEd25519, MakesSignsWithAndResharesAKey) {
  manannan::test::CountingEntropy entropy;
  const FrostEd25519 scheme(entropy);
  EXPECT_EQ(scheme.dnskey_algorithm(), 15);
  const std::vector<std::uint32_t> members{1, 2, 3};
  const Made made = make(scheme, members, 2, context, [&](std::uint32_t dealer) { return scheme.deal(dealer, 2, members, context); });
  ASSERT_EQ(made.closed.group_key.size(), 32u);

  const auto signature = sign_with(scheme, made, {1, 3});
  ASSERT_TRUE(signature);
  EXPECT_TRUE(scheme.verify(made.closed.group_key, message, *signature));
  auto tampered = *signature;
  tampered[40] ^= 1;
  EXPECT_FALSE(scheme.verify(made.closed.group_key, message, tampered));

  // Two of the old holders re-share to four; the group key stays.
  const std::vector<std::uint32_t> dealers{1, 2};
  const std::vector<std::uint32_t> next{1, 2, 3, 4};
  std::vector<Octets> published;
  std::map<std::uint32_t, std::vector<Secret>> received;
  for (const auto dealer : dealers) {
    auto dealing = scheme.reshare(dealer, dealers, made.shares.at(dealer), 2, next, "ceremony 2");
    for (auto& [recipient, s] : dealing.secrets) {
      EXPECT_TRUE(scheme.check_dealing(recipient, s, dealing.published, 2, 4, "ceremony 2"));
      received[recipient].push_back(std::move(s));
    }
    published.push_back(dealing.published);
  }
  const auto closed = scheme.close(published, 2, next);
  ASSERT_TRUE(closed);
  EXPECT_EQ(closed->group_key, made.closed.group_key);
  Made reshared{published, {}, *closed};
  for (auto& [id, values] : received) reshared.shares.emplace(id, std::move(*scheme.combine(values)));
  const auto again = sign_with(scheme, reshared, {2, 4});
  ASSERT_TRUE(again);
  EXPECT_TRUE(scheme.verify(made.closed.group_key, message, *again));
}

TEST(FrostEd25519, RefusesWhatDoesNotParse) {
  manannan::test::CountingEntropy entropy;
  const FrostEd25519 scheme(entropy);
  const std::vector<std::uint32_t> members{1, 2};
  auto dealing = scheme.deal(1, 2, members, context);
  const Octets good = dealing.published;
  const Secret& mine = dealing.secrets.at(1);

  // A dealing: too short, a ragged tail, R, z or a commitment that is not one.
  EXPECT_FALSE(scheme.check_dealing(1, mine, Octets(good.begin(), good.begin() + 4 + 64), 2, 2, context));
  EXPECT_FALSE(scheme.check_dealing(1, mine, Octets(good.begin(), good.end() - 1), 2, 2, context));
  auto bad_r = good;
  std::copy(not_element.begin(), not_element.end(), bad_r.begin() + 4);
  EXPECT_FALSE(scheme.check_dealing(1, mine, bad_r, 2, 2, context));
  auto bad_z = good;
  std::copy(not_scalar.begin(), not_scalar.end(), bad_z.begin() + 36);
  EXPECT_FALSE(scheme.check_dealing(1, mine, bad_z, 2, 2, context));
  auto bad_commitment = good;
  std::copy(not_element.begin(), not_element.end(), bad_commitment.end() - 32);
  EXPECT_FALSE(scheme.check_dealing(1, mine, bad_commitment, 2, 2, context));
  // A value that is not a scalar, another ceremony's, another recipient's.
  EXPECT_FALSE(scheme.check_dealing(1, secret(not_scalar), good, 2, 2, context));
  EXPECT_FALSE(scheme.check_dealing(1, mine, good, 2, 2, "ceremony 2"));
  EXPECT_FALSE(scheme.check_dealing(2, mine, good, 2, 2, context));
  EXPECT_TRUE(scheme.check_dealing(1, mine, good, 2, 2, context));

  // Combining nothing, or what is not a scalar; a public share of one.
  EXPECT_FALSE(scheme.combine({}));
  std::vector<Secret> values;
  values.push_back(secret(copy(mine)));
  values.push_back(secret(not_scalar));
  EXPECT_FALSE(scheme.combine(values));
  EXPECT_FALSE(scheme.public_share(secret(not_scalar)));

  // Closing nothing, or a dealing that does not parse.
  EXPECT_FALSE(scheme.close({}, 2, members));
  const std::vector<Octets> broken{good, bad_r};
  EXPECT_FALSE(scheme.close(broken, 2, members));

  // A share that is not a scalar cannot deal or commit.
  EXPECT_THROW((void)scheme.reshare(1, members, secret(not_scalar), 2, members, context), std::invalid_argument);
  EXPECT_THROW((void)scheme.commit(1, secret(not_scalar)), std::invalid_argument);

  // Signing: a key, two members' shares, one round's commitments.
  const Made made = make(scheme, members, 2, context, [&](std::uint32_t dealer) { return scheme.deal(dealer, 2, members, context); });
  auto one = scheme.commit(1, made.shares.at(1));
  auto two = scheme.commit(2, made.shares.at(2));
  const std::map<std::uint32_t, Octets> commitments{{1, one.commitment}, {2, two.commitment}};
  const Octets& key = made.closed.group_key;
  const Secret& share = made.shares.at(1);
  auto short_commitment = commitments;
  short_commitment[2].pop_back();
  auto bad_hiding = commitments;
  std::copy(not_element.begin(), not_element.end(), bad_hiding[2].begin());
  auto bad_binding = commitments;
  std::copy(not_element.begin(), not_element.end(), bad_binding[2].begin() + 32);
  Octets nonce_octets = copy(one.nonces);
  auto bad_hiding_nonce = nonce_octets;
  std::copy(not_scalar.begin(), not_scalar.end(), bad_hiding_nonce.begin());
  auto bad_binding_nonce = nonce_octets;
  std::copy(not_scalar.begin(), not_scalar.end(), bad_binding_nonce.begin() + 32);
  const std::map<std::uint32_t, Octets> without_me{{2, two.commitment}};

  EXPECT_FALSE(scheme.sign(1, share, one.nonces, message, short_commitment, key));
  EXPECT_FALSE(scheme.sign(1, share, one.nonces, message, bad_hiding, key));
  EXPECT_FALSE(scheme.sign(1, share, one.nonces, message, bad_binding, key));
  EXPECT_FALSE(scheme.sign(1, share, one.nonces, message, commitments, not_element));
  EXPECT_FALSE(scheme.sign(1, share, secret(Octets(63, 1)), message, commitments, key));
  EXPECT_FALSE(scheme.sign(1, secret(not_scalar), one.nonces, message, commitments, key));
  EXPECT_FALSE(scheme.sign(1, share, secret(bad_hiding_nonce), message, commitments, key));
  EXPECT_FALSE(scheme.sign(1, share, secret(bad_binding_nonce), message, commitments, key));
  EXPECT_FALSE(scheme.sign(1, share, one.nonces, message, without_me, key));

  const auto part = scheme.sign(1, share, one.nonces, message, commitments, key);
  ASSERT_TRUE(part);
  const Octets& mine_public = made.closed.public_shares.at(1);
  EXPECT_TRUE(scheme.check_part(1, mine_public, *part, message, commitments, key));
  EXPECT_FALSE(scheme.check_part(1, mine_public, *part, message, short_commitment, key));
  EXPECT_FALSE(scheme.check_part(1, mine_public, *part, message, commitments, not_element));
  EXPECT_FALSE(scheme.check_part(1, not_element, *part, message, commitments, key));
  EXPECT_FALSE(scheme.check_part(1, mine_public, not_scalar, message, commitments, key));
  EXPECT_FALSE(scheme.check_part(1, made.closed.public_shares.at(2), *part, message, commitments, key));

  const auto other = scheme.sign(2, made.shares.at(2), two.nonces, message, commitments, key);
  ASSERT_TRUE(other);
  const std::map<std::uint32_t, Octets> parts{{1, *part}, {2, *other}};
  EXPECT_FALSE(scheme.aggregate(message, short_commitment, parts, key));
  EXPECT_FALSE(scheme.aggregate(message, commitments, parts, not_element));
  EXPECT_FALSE(scheme.aggregate(message, commitments, {{1, *part}, {2, not_scalar}}, key));
  const auto signature = scheme.aggregate(message, commitments, parts, key);
  ASSERT_TRUE(signature);
  EXPECT_TRUE(scheme.verify(key, message, *signature));

  // Verifying under a key that is not one, or a signature of the wrong size.
  EXPECT_FALSE(scheme.verify(not_element, message, *signature));
  EXPECT_FALSE(scheme.verify(key, message, Octets(signature->begin(), signature->end() - 1)));
}

// A dealer that publishes more coefficients than the threshold raises the
// signers the key needs; fewer lowers its degree. Either is refused.
TEST(FrostEd25519, ADealingOfOtherThanTCommitmentsFailsItsCheck) {
  manannan::test::CountingEntropy entropy;
  const FrostEd25519 scheme(entropy);
  const std::vector<std::uint32_t> members{1, 2, 3};
  const auto right = scheme.deal(1, 2, members, context);
  const auto higher = scheme.deal(1, 3, members, context);
  const auto lower = scheme.deal(1, 1, members, context);
  EXPECT_TRUE(scheme.check_dealing(2, right.secrets.at(2), right.published, 2, 3, context));
  EXPECT_FALSE(scheme.check_dealing(2, higher.secrets.at(2), higher.published, 2, 3, context));
  EXPECT_FALSE(scheme.check_dealing(2, lower.secrets.at(2), lower.published, 2, 3, context));
}

TEST(FrostEd25519, CloseRefusesADealingOfOtherThanTCommitments) {
  manannan::test::CountingEntropy entropy;
  const FrostEd25519 scheme(entropy);
  const std::vector<std::uint32_t> members{1, 2, 3};
  const std::vector<Octets> right{scheme.deal(1, 2, members, context).published, scheme.deal(2, 2, members, context).published,
                                  scheme.deal(3, 2, members, context).published};
  EXPECT_TRUE(scheme.close(right, 2, members));
  auto raised = right;
  raised[2] = scheme.deal(3, 3, members, context).published;
  EXPECT_FALSE(scheme.close(raised, 2, members));
  auto lowered = right;
  lowered[2] = scheme.deal(3, 1, members, context).published;
  EXPECT_FALSE(scheme.close(lowered, 2, members));
}

TEST(FrostEd25519, ADealingWithTZeroOrAboveNFailsItsCheck) {
  manannan::test::CountingEntropy entropy;
  const FrostEd25519 scheme(entropy);
  const std::vector<std::uint32_t> members{1, 2};
  const auto dealing = scheme.deal(1, 2, members, context);
  EXPECT_TRUE(scheme.check_dealing(1, dealing.secrets.at(1), dealing.published, 2, 2, context));
  EXPECT_FALSE(scheme.check_dealing(1, dealing.secrets.at(1), dealing.published, 0, 2, context));
  EXPECT_FALSE(scheme.check_dealing(1, dealing.secrets.at(1), dealing.published, 2, 1, context));
  const std::vector<Octets> published{dealing.published};
  EXPECT_FALSE(scheme.close(published, 0, members));
  EXPECT_FALSE(scheme.close(published, 3, members));
}

}  // namespace
