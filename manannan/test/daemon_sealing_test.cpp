//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Sealing (Decision 44): the hybrid sealer over Dannan's real adapters, 0.5's
// box, and Sealing, which opens each fallback only under its relaxation.
#include <dannan/status/log.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "fixtures/crypto.h"
#include "manannan/daemon/sealing.h"

namespace {

using manannan::daemon::BoxKeys;
using manannan::daemon::HybridSealer;
using manannan::daemon::OlderForms;
using manannan::daemon::Sealing;
using manannan::daemon::SodiumBoxSealer;
using Octets = std::vector<std::uint8_t>;

Octets plain(std::size_t size) {
  Octets out(size);
  for (std::size_t i = 0; i < size; ++i) out[i] = static_cast<std::uint8_t>(i * 7 + 3);
  return out;
}

// Each line written, for the relaxations' WARN and INFO lines.
class RecordingSink final : public dannan::status::LogSink {
 public:
  struct Line {
    dannan::status::LogLevel level;
    std::string message;
  };
  bool enabled(dannan::status::LogLevel) const noexcept override { return true; }
  void write(dannan::status::LogLevel level, std::string_view, std::string_view message) override { lines.push_back(Line{level, std::string(message)}); }
  std::vector<Line> lines;
};

Octets revealed(const manannan::daemon::Sealer::Secret& secret) { return {secret.reveal().begin(), secret.reveal().end()}; }

// The KEM's sizes for X25519+ML-KEM-768: what the wire form is built on.
constexpr std::size_t public_key_size = 1216;
constexpr std::size_t ciphertext_size = 1120;
constexpr std::size_t tag_size = 16;

TEST(HybridSealer, SealsToAnotherNodeAndOnlyItOpensUnderTheSameContext) {
  const manannan::test::SealingAdapters adapters;
  const auto a = adapters.hybrid(1);
  const auto b = adapters.hybrid(2);
  ASSERT_EQ(a.public_key().size(), public_key_size);
  EXPECT_NE(a.public_key(), b.public_key());
  // The key pair is the custody's: the same custody, the same key.
  EXPECT_EQ(adapters.hybrid(1).public_key(), a.public_key());

  const auto secret = plain(32);
  const auto sealed = a.seal(b.public_key(), secret, "held/b");
  ASSERT_TRUE(sealed);
  ASSERT_EQ(sealed->size(), 1 + ciphertext_size + secret.size() + tag_size);
  EXPECT_EQ(sealed->front(), HybridSealer::version);
  EXPECT_TRUE(a.current(*sealed));
  EXPECT_TRUE(b.current(*sealed));
  const auto opened = b.open(*sealed, "held/b");
  ASSERT_TRUE(opened);
  EXPECT_EQ(revealed(*opened), secret);

  // Each sealing is a fresh encapsulation.
  EXPECT_NE(*a.seal(b.public_key(), secret, "held/b"), *sealed);
  // An empty secret seals too.
  const auto empty = a.seal(b.public_key(), {}, "x");
  ASSERT_TRUE(empty);
  EXPECT_TRUE(b.open(*empty, "x"));
  EXPECT_TRUE(b.open(*empty, "x")->reveal().empty());
}

TEST(HybridSealer, OpensNothingMovedAlteredOrNotItsOwn) {
  const manannan::test::SealingAdapters adapters;
  const auto a = adapters.hybrid(1);
  const auto b = adapters.hybrid(2);
  const auto sealed = *a.seal(b.public_key(), plain(32), "update-key/k./b");

  // Another place, or another recipient.
  EXPECT_FALSE(b.open(sealed, "update-key/k./a"));
  EXPECT_FALSE(b.open(sealed, ""));
  EXPECT_FALSE(a.open(sealed, "update-key/k./b"));
  // Any octet changed: the version, the KEM ciphertext, the AEAD's output and its tag.
  for (const std::size_t at : {std::size_t{0}, std::size_t{1}, ciphertext_size, ciphertext_size + 1, sealed.size() - 1}) {
    auto altered = sealed;
    altered[at] ^= 0x01;
    EXPECT_FALSE(b.open(altered, "update-key/k./b")) << at;
  }
  // Too short to be one: not in the current form.
  const Octets truncated(sealed.begin(), sealed.begin() + 1 + ciphertext_size + tag_size - 1);
  EXPECT_FALSE(b.current(truncated));
  EXPECT_FALSE(b.open(truncated, "update-key/k./b"));
  EXPECT_FALSE(b.current(Octets{}));
  // Nothing seals to what is not a key.
  EXPECT_FALSE(a.seal(Octets{}, plain(32), "x"));
  EXPECT_FALSE(a.seal(Octets(32, 9), plain(32), "x"));
  // A context is at most 65535 octets, its length in two.
  EXPECT_TRUE(b.open(*a.seal(b.public_key(), plain(1), std::string(0xffff, 'c')), std::string(0xffff, 'c')));
  EXPECT_THROW(a.seal(b.public_key(), plain(1), std::string(0x10000, 'c')), std::invalid_argument);
}

TEST(HybridSealer, IsFreshOnlyWhatItsOwnKeyOpens) {
  const manannan::test::SealingAdapters adapters;
  const auto a = adapters.hybrid(1);
  const auto b = adapters.hybrid(2);
  const auto to_a = *b.seal(a.public_key(), plain(32), "held/a");
  EXPECT_TRUE(a.fresh(to_a, "held/a"));
  EXPECT_FALSE(a.fresh(to_a, "held/b"));
  // In the current form, but to another key.
  EXPECT_TRUE(b.current(to_a));
  EXPECT_FALSE(b.fresh(to_a, "held/a"));
  EXPECT_FALSE(a.fresh(Octets{}, "held/a"));
}

TEST(SodiumBoxSealer, OpensWhatZeroFiveSealed) {
  const auto a = manannan::test::SealingAdapters::box(1);
  const auto b = manannan::test::SealingAdapters::box(2);
  ASSERT_EQ(b.public_key().size(), 32u);
  const auto secret = plain(32);
  const auto sealed = a.seal(b.public_key(), secret, "ignored");
  ASSERT_TRUE(sealed);
  EXPECT_TRUE(b.current(*sealed));
  // It binds no context.
  EXPECT_EQ(revealed(*b.open(*sealed, "anything")), secret);
  EXPECT_FALSE(a.open(*sealed, "anything"));
  EXPECT_FALSE(a.seal(Octets(31, 1), secret, ""));
  EXPECT_FALSE(b.open(Octets(48, 0), ""));
  EXPECT_FALSE(b.current(Octets(48, 0)));
  EXPECT_THROW(BoxKeys::from_seed(Octets(31, 1)), std::invalid_argument);
}

TEST(Sealing, SealsHybridAndOpensTheBoxOnlyWhenAdmitted) {
  const manannan::test::SealingAdapters adapters;
  const auto hybrid = adapters.hybrid(1);
  const auto previous = adapters.hybrid(9);
  const auto box = manannan::test::SealingAdapters::box(1);
  std::vector<std::string> asked;
  std::vector<Sealing::Form> forms;
  bool admit = true;
  const Sealing sealing(hybrid, previous, box, [&](Sealing::Form fallback, std::string_view context) {
    asked.emplace_back(context);
    forms.push_back(fallback);
    return admit;
  });
  EXPECT_EQ(sealing.public_key(), hybrid.public_key());

  // What it seals is the hybrid's, and opens without the relaxation.
  const auto sealed = sealing.seal(sealing.public_key(), plain(32), "held/a");
  ASSERT_TRUE(sealed);
  EXPECT_TRUE(sealing.current(*sealed));
  EXPECT_EQ(revealed(*sealing.open(*sealed, "held/a")), plain(32));
  // A hybrid sealing that does not open is not tried as a box.
  EXPECT_FALSE(sealing.open(*sealed, "held/b"));
  EXPECT_TRUE(asked.empty());

  EXPECT_TRUE(sealing.fresh(*sealed, "held/a"));
  EXPECT_EQ(sealing.form(*sealed, "held/a"), Sealing::Form::current);
  EXPECT_EQ(sealing.form(*sealed, "held/b"), Sealing::Form::none);

  // Sealed to the previous hybrid key: opened with it, in the current form
  // but not fresh (so it is sealed again), under the relaxation
  // "sealing.custody_v1", naming the place (Decision 79).
  const auto before = *hybrid.seal(previous.public_key(), plain(32), "held/a");
  EXPECT_TRUE(sealing.current(before));
  EXPECT_FALSE(sealing.fresh(before, "held/a"));
  EXPECT_EQ(revealed(*sealing.open(before, "held/a")), plain(32));
  EXPECT_EQ(asked, std::vector<std::string>{"held/a"});
  EXPECT_EQ(forms, std::vector<Sealing::Form>{Sealing::Form::custody_v1});
  // One that does not open is no use of it.
  EXPECT_FALSE(sealing.open(before, "held/b"));
  EXPECT_EQ(asked.size(), 1u);
  EXPECT_EQ(sealing.form(before, "held/a"), Sealing::Form::custody_v1);
  EXPECT_EQ(sealing.form(before, "held/b"), Sealing::Form::none);
  // Refused, it is not read.
  admit = false;
  EXPECT_FALSE(sealing.open(before, "held/a"));
  EXPECT_EQ(asked.size(), 2u);
  admit = true;
  asked.clear();
  forms.clear();

  // 0.5's box: opened, and the relaxation "sealing.x25519" asked, naming the place.
  const auto old = *box.seal(box.public_key(), plain(32), "");
  EXPECT_FALSE(sealing.current(old));
  EXPECT_EQ(revealed(*sealing.open(old, "held/a")), plain(32));
  EXPECT_EQ(asked, std::vector<std::string>{"held/a"});
  EXPECT_EQ(forms, std::vector<Sealing::Form>{Sealing::Form::box});
  EXPECT_EQ(sealing.form(old, "held/a"), Sealing::Form::box);
  // Refused, it is not read.
  admit = false;
  EXPECT_FALSE(sealing.open(old, "held/a"));
  EXPECT_EQ(asked.size(), 2u);
  // A box that does not open is no use of the relaxation.
  admit = true;
  const auto other = *box.seal(manannan::test::SealingAdapters::box(2).public_key(), plain(32), "");
  EXPECT_FALSE(sealing.open(other, "held/a"));
  EXPECT_EQ(asked.size(), 2u);
  EXPECT_EQ(sealing.form(other, "held/a"), Sealing::Form::none);
  // Asking counts nothing, and counts only the fallbacks.
  OlderForms counts;
  for (const auto& value : {*sealed, before, before, old, other}) counts.add(sealing.form(value, "held/a"));
  EXPECT_EQ(counts, (OlderForms{.custody_v1 = 2, .box = 1}));
  EXPECT_EQ(asked.size(), 2u);
}

// The root's Admit (Decision 79): each fallback under its own relaxation,
// a use WARNed naming it and the place; refused, one INFO line and unread.
TEST(Sealing, EachFallbackIsAdmittedOrRefusedUnderItsOwnRelaxation) {
  const manannan::test::SealingAdapters adapters;
  const auto hybrid = adapters.hybrid(1);
  const auto previous = adapters.hybrid(9);
  const auto box = manannan::test::SealingAdapters::box(1);
  const auto before = *hybrid.seal(previous.public_key(), plain(32), "held/a");
  const auto old = *box.seal(box.public_key(), plain(32), "");
  const auto line_with = [](const RecordingSink& sink, dannan::status::LogLevel level, const std::string& text) {
    return std::any_of(sink.lines.begin(), sink.lines.end(),
                       [&](const auto& line) { return line.level == level && line.message.find(text) != std::string::npos; });
  };
  for (const bool refuse_custody : {false, true}) {
    for (const bool refuse_box : {false, true}) {
      auto sink = std::make_shared<RecordingSink>();
      const dannan::crypto::Relaxation custody_v1{"sealing.custody_v1", "custody version 1's key", refuse_custody};
      const dannan::crypto::Relaxation x25519{"sealing.x25519", "X25519 alone", refuse_box};
      const Sealing sealing(hybrid, previous, box, manannan::daemon::admit_under(custody_v1, x25519, dannan::status::ScopedLogger(sink, "manannan")));
      EXPECT_EQ(sealing.open(before, "held/a").has_value(), !refuse_custody) << refuse_custody << refuse_box;
      EXPECT_EQ(sealing.open(old, "held/a").has_value(), !refuse_box) << refuse_custody << refuse_box;
      const auto custody_level = refuse_custody ? dannan::status::LogLevel::info : dannan::status::LogLevel::warn;
      const auto box_level = refuse_box ? dannan::status::LogLevel::info : dannan::status::LogLevel::warn;
      EXPECT_TRUE(line_with(*sink, custody_level, "sealing.custody_v1")) << refuse_custody << refuse_box;
      EXPECT_TRUE(line_with(*sink, box_level, "sealing.x25519")) << refuse_custody << refuse_box;
      EXPECT_EQ(sink->lines.size(), 2u);
    }
  }
}

}  // namespace
