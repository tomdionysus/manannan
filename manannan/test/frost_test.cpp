//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// FROST(Ed25519, SHA-512). Clauses proved:
// - RFC 9591 Appendix E.1: every value of the vector, from the shares and
//   the nonces' randomness to the aggregate signature; the signature also
//   verifies as Ed25519 (RFC 8032) under the group key.
// - RFC 9591 4.2: Lagrange coefficients over the signers chosen.
// - RFC 9591 5.4: a share that is not the signer's is refused.
// - RFC 9591 6.1: elements and scalars read from outside are checked.
// - Key generation (the FROST paper's KeyGen): proofs and shares checked,
//   any t of n sign, fewer than t cannot; re-sharing among new nodes keeps
//   the group key.

#include "manannan/frost/frost.h"

#include <gtest/gtest.h>

#include <map>
#include <string>
#include <vector>

#include "fixtures/crypto.h"
#include "fixtures/dns_bytes.h"

namespace {
using namespace manannan::frost;
using manannan::test::hex;
using manannan::test::unhex;

Scalar scalar(const char* text) { return read_scalar(unhex(text)); }
Element element(const char* text) { return read_element(unhex(text)); }
std::array<std::uint8_t, 32> random32(const char* text) {
  std::array<std::uint8_t, 32> out{};
  const auto octets = unhex(text);
  std::copy(octets.begin(), octets.end(), out.begin());
  return out;
}

const std::vector<std::uint8_t> message{'t', 'e', 's', 't'};

TEST(Frost, MatchesRfc9591AppendixE1) {
  const Element group_key = element("15d21ccd7ee42959562fc8aa63224c8851fb3ec85a3faf66040d380fb9738673");
  // The trusted dealer's polynomial: the group key, and the shares on it.
  const Scalar group_secret = scalar("7b1c33d3f5291d85de664833beb1ad469f7fb6025a0ec78b3a790c6e13a98304");
  EXPECT_EQ(base_times(group_secret), group_key);
  const Scalar a1 = scalar("178199860edd8c62f5212ee91eff1295d0d670ab4ed4506866bae57e7030b204");
  const std::map<std::uint32_t, Scalar> shares{{1, scalar("929dcc590407aae7d388761cddb0c0db6f5627aea8e217f4a033f2ec83d93509")},
                                               {2, scalar("a91e66e012e4364ac9aaa405fcafd370402d9859f7b6685c07eed76bf409e80d")},
                                               {3, scalar("d3cb090a075eb154e82fdb4b3cb507f110040905468bb9c46da8bdea643a9a02")}};
  for (const auto& [id, share] : shares) {
    const std::array<Scalar, 2> terms{group_secret, multiply(a1, identifier(id))};
    EXPECT_EQ(add_scalars(terms), share) << id;
  }

  // Round one, P1 and P3.
  const RoundOne p1 = commit(1, shares.at(1), random32("0fd2e39e111cdc266f6c0f4d0fd45c947761f1f5d3cb583dfcb9bbaf8d4c9fec"),
                             random32("69cd85f631d5f7f2721ed5e40519b1366f340a87c2f6856363dbdcda348a7501"));
  EXPECT_EQ(hex(p1.nonces.hiding), "812d6104142944d5a55924de6d49940956206909f2acaeedecda2b726e630407");
  EXPECT_EQ(hex(p1.nonces.binding), "b1110165fc2334149750b28dd813a39244f315cff14d4e89e6142f262ed83301");
  EXPECT_EQ(hex(p1.commitment.hiding), "b5aa8ab305882a6fc69cbee9327e5a45e54c08af61ae77cb8207be3d2ce13de3");
  EXPECT_EQ(hex(p1.commitment.binding), "67e98ab55aa310c3120418e5050c9cf76cf387cb20ac9e4b6fdb6f82a469f932");
  const RoundOne p3 = commit(3, shares.at(3), random32("86d64a260059e495d0fb4fcc17ea3da7452391baa494d4b00321098ed2a0062f"),
                             random32("13e6b25afb2eba51716a9a7d44130c0dbae0004a9ef8d7b5550c8a0e07c61775"));
  EXPECT_EQ(hex(p3.nonces.hiding), "c256de65476204095ebdc01bd11dc10e57b36bc96284595b8215222374f99c0e");
  EXPECT_EQ(hex(p3.nonces.binding), "243d71944d929063bc51205714ae3c2218bd3451d0214dfb5aeec2a90c35180d");
  EXPECT_EQ(hex(p3.commitment.hiding), "cfbdb165bd8aad6eb79deb8d287bcc0ab6658ae57fdcc98ed12c0669e90aec91");
  EXPECT_EQ(hex(p3.commitment.binding), "7487bc41a6e712eea2f2af24681b58b1cf1da278ea11fe4e8b78398965f13552");

  // Binding factors, from commitments given in either order.
  const std::vector<Commitment> commitments{p3.commitment, p1.commitment};
  EXPECT_EQ(hex(binding_factor_input(group_key, commitments, message, 1)),
            "15d21ccd7ee42959562fc8aa63224c8851fb3ec85a3faf66040d380fb9738673504df914fa965023fb75c25ded4bb260f417de6d32e5c442c6ba313791cc9a4948d6273e8d3511f"
            "93348ea7a708a9b862bc73ba2a79cfdfe07729a193751cbc973af46d8ac3440e518d4ce440a0e7d4ad5f62ca8940f32de6d8dc00fc12c660b817d587d82f856d277ce6473cae6"
            "d2f5763f7da2e8b4d799a3f3e725d4522ec70100000000000000000000000000000000000000000000000000000000000000");
  EXPECT_EQ(hex(binding_factor(group_key, commitments, message, 1)), "f2cb9d7dd9beff688da6fcc83fa89046b3479417f47f55600b106760eb3b5603");
  EXPECT_EQ(hex(binding_factor(group_key, commitments, message, 3)), "b087686bf35a13f3dc78e780a34b0fe8a77fef1b9938c563f5573d71d8d7890f");

  // Round two, the checks of each share, and the signature.
  const Scalar s1 = sign(1, shares.at(1), p1.nonces, message, commitments, group_key);
  const Scalar s3 = sign(3, shares.at(3), p3.nonces, message, commitments, group_key);
  EXPECT_EQ(hex(s1), "001719ab5a53ee1a12095cd088fd149702c0720ce5fd2f29dbecf24b7281b603");
  EXPECT_EQ(hex(s3), "bd86125de990acc5e1f13781d8e32c03a9bbd4c53539bbc106058bfd14326007");
  EXPECT_TRUE(verify_share(1, base_times(shares.at(1)), s1, message, commitments, group_key));
  EXPECT_TRUE(verify_share(3, base_times(shares.at(3)), s3, message, commitments, group_key));
  const Signature signature = aggregate(commitments, message, group_key, {{1, s1}, {3, s3}});
  EXPECT_EQ(hex(signature), "36282629c383bb820a88b71cae937d41f2f2adfcc3d02e55507e2fb9e2dd3cbebd9d2b0844e49ae0f3fa935161e1419aab7b47d21a37ebeae1f17d4987b3160b");
  EXPECT_TRUE(verify(group_key, message, signature));
  EXPECT_FALSE(verify(group_key, std::vector<std::uint8_t>{'t', 'e', 's', 'T'}, signature));

  // A share that is not the signer's, or a signer not among the commitments, is refused.
  EXPECT_FALSE(verify_share(1, base_times(shares.at(1)), s3, message, commitments, group_key));
  EXPECT_FALSE(verify_share(2, base_times(shares.at(2)), s1, message, commitments, group_key));
  EXPECT_THROW(sign(2, shares.at(2), p1.nonces, message, commitments, group_key), std::invalid_argument);
  EXPECT_THROW(aggregate(commitments, message, group_key, {{1, s1}}), std::invalid_argument);
  EXPECT_THROW(aggregate(commitments, message, group_key, {{1, s1}, {2, s3}}), std::invalid_argument);
  const std::vector<Commitment> twice{p1.commitment, p1.commitment};
  EXPECT_THROW(sign(1, shares.at(1), p1.nonces, message, twice, group_key), std::invalid_argument);
  // A signer's commitment twice is refused by the share check too, not thrown.
  EXPECT_FALSE(verify_share(1, base_times(shares.at(1)), s1, message, twice, group_key));
}

TEST(Frost, H2IsSha512ReducedWithoutAContextRfc9591Section6_1) {
  // SHA-512("test") as a little-endian integer, reduced mod L.
  EXPECT_EQ(hex(h2(message)), "359783a3ffa16cbe2daa08468982a0db01c93737965a00d03724d5def8ca7f08");
  // H1 carries the context string and "rho"; H2 does not.
  EXPECT_EQ(hex(h1(message)), "edc944fb8d293913ac9d23c891da2eae46e4488bf27b267517474c692552240d");
}

TEST(Frost, InterpolatesOverTheSignersChosen) {
  // Over {1, 3}: lambda_1 = 3 / 2, lambda_3 = -1 / 2; their sum is 1.
  const std::vector<std::uint32_t> ids{1, 3};
  const std::array<Scalar, 2> both{interpolating_value(ids, 1), interpolating_value(ids, 3)};
  EXPECT_EQ(add_scalars(both), identifier(1));
  EXPECT_EQ(multiply(interpolating_value(ids, 1), identifier(2)), identifier(3));
  EXPECT_THROW(interpolating_value(ids, 2), std::invalid_argument);
  EXPECT_THROW(interpolating_value(std::vector<std::uint32_t>{1, 1}, 1), std::invalid_argument);
}

TEST(Frost, ChecksWhatItReads) {
  EXPECT_THROW(read_scalar(std::vector<std::uint8_t>(31, 0)), std::invalid_argument);
  // L itself is not canonical.
  EXPECT_THROW(read_scalar(unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")), std::invalid_argument);
  EXPECT_NO_THROW(read_scalar(unhex("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")));
  // The identity and a point off the curve are not elements.
  EXPECT_THROW(read_element(unhex("0100000000000000000000000000000000000000000000000000000000000000")), std::invalid_argument);
  EXPECT_THROW(read_element(std::vector<std::uint8_t>(32, 0xff)), std::invalid_argument);
  EXPECT_THROW(read_element(std::vector<std::uint8_t>(31, 1)), std::invalid_argument);
  EXPECT_THROW(base_times(Scalar{}), std::invalid_argument);
}

// Runs key generation among `ids` with threshold `t`; returns each one's share and the group key.
std::pair<std::map<std::uint32_t, Scalar>, Element> generate(const std::vector<std::uint32_t>& ids, std::uint32_t t, const char* context) {
  dannan::crypto::openssl::SystemEntropy entropy;
  std::vector<Dealing> dealings;
  for (const auto dealer : ids) dealings.push_back(deal(dealer, t, ids, context, entropy));
  std::vector<std::vector<Element>> commitments;
  std::vector<Element> constants;
  for (const auto& d : dealings) {
    EXPECT_TRUE(check_proof(d, context));
    commitments.push_back(d.commitments);
    constants.push_back(d.commitments.front());
  }
  std::map<std::uint32_t, Scalar> shares;
  for (const auto id : ids) {
    std::vector<Scalar> received;
    for (const auto& d : dealings) {
      EXPECT_TRUE(check_share(id, d.shares.at(id), d.commitments));
      received.push_back(d.shares.at(id));
    }
    shares[id] = add_scalars(received);
    EXPECT_EQ(base_times(shares[id]), public_share(id, commitments));
  }
  return {shares, add_elements(constants)};
}

Signature threshold_sign(const std::map<std::uint32_t, Scalar>& shares, const std::vector<std::uint32_t>& signers, const Element& group_key) {
  dannan::crypto::openssl::SystemEntropy entropy;
  std::vector<RoundOne> rounds;
  std::vector<Commitment> commitments;
  for (const auto id : signers) {
    rounds.push_back(commit(id, shares.at(id), entropy));
    commitments.push_back(rounds.back().commitment);
  }
  std::map<std::uint32_t, Scalar> sig_shares;
  for (std::size_t i = 0; i < signers.size(); ++i) {
    sig_shares[signers[i]] = sign(signers[i], shares.at(signers[i]), rounds[i].nonces, message, commitments, group_key);
    EXPECT_TRUE(verify_share(signers[i], base_times(shares.at(signers[i])), sig_shares[signers[i]], message, commitments, group_key));
  }
  return aggregate(commitments, message, group_key, sig_shares);
}

TEST(Frost, GeneratesAKeyAnyThreeOfFiveCanSignWith) {
  const std::vector<std::uint32_t> ids{1, 2, 3, 4, 5};
  const auto [shares, group_key] = generate(ids, 3, "test ceremony");
  EXPECT_TRUE(verify(group_key, message, threshold_sign(shares, {1, 2, 3}, group_key)));
  EXPECT_TRUE(verify(group_key, message, threshold_sign(shares, {2, 4, 5}, group_key)));
  EXPECT_TRUE(verify(group_key, message, threshold_sign(shares, {1, 2, 3, 4, 5}, group_key)));
  // Two of five interpolate a different secret: the signature does not verify.
  EXPECT_FALSE(verify(group_key, message, threshold_sign(shares, {1, 5}, group_key)));
}

TEST(Frost, RefusesAProofOrShareThatDoesNotHold) {
  const std::vector<std::uint32_t> ids{1, 2, 3};
  manannan::test::CountingEntropy entropy;
  Dealing dealing = deal(1, 2, ids, "ceremony one", entropy);
  EXPECT_EQ(entropy.calls(), 3);  // two coefficients and the proof's nonce, from the port
  EXPECT_TRUE(check_proof(dealing, "ceremony one"));
  // Bound to its ceremony and its dealer.
  EXPECT_FALSE(check_proof(dealing, "ceremony two"));
  Dealing other_dealer = dealing;
  other_dealer.dealer = 2;
  EXPECT_FALSE(check_proof(other_dealer, "ceremony one"));
  Dealing bad_z = dealing;
  bad_z.proof_z[0] ^= 1;
  EXPECT_FALSE(check_proof(bad_z, "ceremony one"));
  Dealing no_commitments = dealing;
  no_commitments.commitments.clear();
  EXPECT_FALSE(check_proof(no_commitments, "ceremony one"));
  Dealing bad_r = dealing;
  bad_r.proof_r.fill(0xff);
  EXPECT_FALSE(check_proof(bad_r, "ceremony one"));
  // A share for someone else, or altered, does not lie on the polynomial.
  EXPECT_FALSE(check_share(2, dealing.shares.at(1), dealing.commitments));
  EXPECT_FALSE(check_share(1, Scalar{}, dealing.commitments));
  EXPECT_FALSE(check_share(1, dealing.shares.at(1), {}));
  EXPECT_THROW(deal(1, 0, ids, "c", entropy), std::invalid_argument);
  EXPECT_THROW(deal(1, 4, ids, "c", entropy), std::invalid_argument);
  EXPECT_THROW(deal(0, 2, ids, "c", entropy), std::invalid_argument);
  EXPECT_THROW(add_elements(std::vector<Element>{}), std::invalid_argument);
}

TEST(Frost, ResharesAmongNewNodesKeepingTheGroupKey) {
  // Three nodes hold a 2 of 3 key; nodes 1 and 3 re-share it to nodes 2, 4, 5 and 6 at 3 of 4.
  dannan::crypto::openssl::SystemEntropy entropy;
  const auto [old_shares, group_key] = generate({1, 2, 3}, 2, "first");
  const std::vector<std::uint32_t> dealers{1, 3};
  const std::vector<std::uint32_t> next{2, 4, 5, 6};
  std::vector<Dealing> dealings;
  std::vector<Element> constants;
  for (const auto dealer : dealers) {
    const Scalar constant = multiply(interpolating_value(dealers, dealer), old_shares.at(dealer));
    dealings.push_back(deal(dealer, 3, next, "reshare", entropy, constant));
    EXPECT_TRUE(check_proof(dealings.back(), "reshare"));
    // Each dealer's constant is its old public share times its coefficient.
    EXPECT_EQ(dealings.back().commitments.front(), base_times(constant));
    constants.push_back(dealings.back().commitments.front());
  }
  EXPECT_EQ(add_elements(constants), group_key);
  std::map<std::uint32_t, Scalar> shares;
  for (const auto id : next) {
    std::vector<Scalar> received;
    for (const auto& d : dealings) {
      EXPECT_TRUE(check_share(id, d.shares.at(id), d.commitments));
      received.push_back(d.shares.at(id));
    }
    shares[id] = add_scalars(received);
  }
  EXPECT_TRUE(verify(group_key, message, threshold_sign(shares, {2, 5, 6}, group_key)));
  EXPECT_TRUE(verify(group_key, message, threshold_sign(shares, {4, 5, 6}, group_key)));
}

}  // namespace
