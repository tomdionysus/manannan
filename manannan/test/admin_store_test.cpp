//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The admin API's backend over the store (spec 11.1): a change batch and its
// record written in one commit, its status PENDING until each live serving
// node has acknowledged it from the snapshot it serves, INSYNC after, and
// SUPERSEDED once a set it wrote holds something else; on a two-node cluster
// on loopback.

#include <gtest/gtest.h>

#include <chrono>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "dagda/test/fixtures/cluster.h"
#include "manannan/admin/store_backend.h"
#include "manannan/daemon/zones.h"

namespace {
using namespace manannan::admin;
using manannan::daemon::owed_acknowledgements;
using manannan::daemon::RecordSet;
using manannan::daemon::SetKey;
using manannan::daemon::Zones;
using manannan::daemon::ZoneSettings;

const ZoneSettings example{"ns1.example.com.", "hostmaster.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com.", "ns2.example.net."}};
const std::string node_a(32, 'a');
const std::string node_b(32, 'b');

std::int64_t now_ns() { return std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }

// A batch as the route makes it, its changes keyed.
Batch batch_of(Backend& backend, std::vector<Change> changes, std::string comment = "web") {
  for (auto& change : changes) change.set = keyed(change.set);
  return {backend.new_id(), "example.com.", std::move(comment), std::move(changes), "lugh:e", now_ns()};
}

TEST(AdminStore, AcknowledgementsOwedAreThoseOfRecordsNotYetAcknowledged) {
  const std::string one = "batch/example.com./" + std::string(32, '1');
  const std::string two = "batch/example.com./" + std::string(32, '2');
  const std::vector<std::string> keys{one, one + "/ack/" + node_a, two, two + "/ack/" + node_b};
  EXPECT_EQ(owed_acknowledgements(keys, node_a), std::vector<std::string>{two + "/ack/" + node_a});
  EXPECT_EQ(owed_acknowledgements(keys, node_b), std::vector<std::string>{one + "/ack/" + node_b});
  // An acknowledgement alone is not a record, and a key that is not a batch's is passed over.
  EXPECT_TRUE(owed_acknowledgements({one + "/ack/" + node_b, "batch/nothing"}, node_a).empty());
  EXPECT_THROW(manannan::daemon::batch_key("example.com", "nope"), std::invalid_argument);
  EXPECT_EQ(manannan::daemon::batch_key("Example.COM", std::string(32, 'f')), "batch/example.com./" + std::string(32, 'f'));
}

TEST(AdminStore, ABatchRecordReadsBackAndRefusesWhatIsNotOne) {
  Batch batch{std::string(32, 'c'), "example.com.", "", {{Action::create, {"www.example.com.", "A", 60, {"192.0.2.1"}}}}, "lugh:e", 7};
  batch.changes.push_back({Action::remove, {"old.example.com.", "A", 60, {"192.0.2.9"}, {}, false, std::nullopt, "office"}});
  batch.changes.push_back({Action::upsert, {"mx.example.com.", "MX", 60, {"10 mx.example.net."}}});
  const Resolved resolved{{batch.changes[0].set}, {SetKey{"old.example.com.", "A", "office"}}};
  std::vector<BatchWrite> writes;
  const auto read = read_batch_record("example.com.", batch.id, encode_batch_record(batch, resolved), &writes);
  EXPECT_EQ(read.submitted_by, "lugh:e");
  EXPECT_EQ(read.submitted_ns, 7);
  EXPECT_TRUE(read.comment.empty());
  ASSERT_EQ(read.changes.size(), 3u);
  EXPECT_EQ(read.changes[1].action, Action::remove);
  EXPECT_EQ(read.changes[1].set.view, "office");
  EXPECT_EQ(read.changes[2].action, Action::upsert);
  ASSERT_EQ(writes.size(), 2u);
  EXPECT_EQ(writes[0].digest.size(), 32u);
  EXPECT_EQ(writes[1].key, (SetKey{"old.example.com.", "A", "office"}));
  EXPECT_TRUE(writes[1].digest.empty());
  // Without a place for the writes, the batch alone.
  EXPECT_EQ(read_batch_record("example.com.", batch.id, encode_batch_record(batch, resolved), nullptr).changes.size(), 3u);

  for (const auto* bad :
       {"not json", R"({"submitted_by":"x","submitted_ns":"1","changes":[],"writes":[]})", R"({"submitted_by":"x","submitted_ns":1,"changes":{},"writes":[]})",
        R"({"submitted_by":"x","submitted_ns":1,"changes":[{"name":"a.","type":"A","action":"RENAME"}],"writes":[]})",
        R"({"submitted_by":"x","submitted_ns":1,"changes":[],"writes":[],"extra":1})"})
    EXPECT_THROW(read_batch_record("example.com.", batch.id, bad, nullptr), std::runtime_error) << bad;
}

TEST(AdminStore, ABatchIsPendingUntilEveryServingNodeHoldsItThenInSync) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  auto& b = cluster.add("b");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  Zones on_a(a.api());
  Zones on_b(b.api());
  on_a.open();
  on_b.open();
  std::vector<std::string> serving{node_a, node_b};
  StoreBackend backend(on_a, [&] { return serving; });

  backend.put_zone("example.com", example);
  EXPECT_EQ(backend.origins(), std::vector<std::string>{"example.com."});
  ASSERT_TRUE(backend.zone("example.com"));
  const auto id = backend.new_id();
  EXPECT_EQ(id.size(), 32u);
  EXPECT_NE(id, backend.new_id());

  const RecordSet www{"www.example.com.", "A", 60, {"192.0.2.1"}};
  auto batch = batch_of(backend, {{Action::create, www}});
  backend.submit(batch, {{www}, {}});
  auto held = backend.batch("example.com", batch.id);
  ASSERT_TRUE(held);
  EXPECT_EQ(held->status, BatchStatus::pending);
  EXPECT_EQ(held->behind, (std::vector<std::string>{node_a, node_b}));
  EXPECT_EQ(held->comment, "web");
  EXPECT_EQ(backend.zone("example.com")->sets.size(), 1u);

  // a serves it and acknowledges it once; b, once its replica holds it.
  EXPECT_EQ(on_a.acknowledge(node_a, on_a.load().batches, now_ns()), 1u);
  EXPECT_EQ(on_a.acknowledge(node_a, on_a.load().batches, now_ns()), 0u);
  EXPECT_EQ(backend.batch("example.com", batch.id)->behind, std::vector<std::string>{node_b});
  EXPECT_TRUE(dagda::test::wait_until([&] { return on_b.acknowledge(node_b, on_b.load().batches, now_ns()) == 1; })) << "b never held the batch";
  EXPECT_TRUE(dagda::test::wait_until([&] { return backend.batch("example.com", batch.id)->status == BatchStatus::insync; }))
      << "a never saw b's acknowledgement";
  // A node that is down, or no longer serves, holds nothing back.
  serving = {node_a};
  EXPECT_EQ(backend.batch("example.com", batch.id)->status, BatchStatus::insync);

  // A later change to the set it wrote supersedes it; so does a set it removed coming back.
  on_a.put_record_set("example.com", {"www.example.com", "A", 60, {"192.0.2.2"}});
  EXPECT_EQ(backend.batch("example.com", batch.id)->status, BatchStatus::superseded);
  const RecordSet moved{"www.example.com.", "A", 60, {"192.0.2.2"}};
  auto removal = batch_of(backend, {{Action::remove, moved}});
  backend.submit(removal, {{}, {SetKey{"www.example.com.", "A"}}});
  EXPECT_EQ(backend.batch("example.com", removal.id)->status, BatchStatus::pending);
  on_a.put_record_set("example.com", moved);
  EXPECT_EQ(backend.batch("example.com", removal.id)->status, BatchStatus::superseded);
  // A set it wrote, removed since.
  auto mail = batch_of(backend, {{Action::create, {"mail.example.com.", "A", 60, {"192.0.2.25"}}}});
  backend.submit(mail, {{{"mail.example.com.", "A", 60, {"192.0.2.25"}}}, {}});
  on_a.remove_record_set("example.com", "mail.example.com", "A");
  EXPECT_EQ(backend.batch("example.com", mail.id)->status, BatchStatus::superseded);

  // A record past the store's bound is refused before anything is written.
  auto large = batch_of(backend, {{Action::create, {"big.example.com.", "A", 60, {"192.0.2.3"}}}}, std::string(most_batch_record, 'x'));
  try {
    backend.submit(large, {{{"big.example.com.", "A", 60, {"192.0.2.3"}}}, {}});
    ADD_FAILURE() << "a batch past the bound was taken";
  } catch (const ApiError& error) {
    EXPECT_EQ(error.code(), "too_large");
  }
  EXPECT_FALSE(backend.batch("example.com", large.id));

  // No such batch, an id this API never gives, and a zone removed with its batches.
  EXPECT_FALSE(backend.batch("example.com", std::string(32, '0')));
  EXPECT_FALSE(backend.batch("example.com", "nope"));
  backend.remove_zone("example.com");
  EXPECT_FALSE(backend.zone("example.com"));
  EXPECT_TRUE(on_a.batch("example.com", batch.id).empty());
  EXPECT_FALSE(backend.batch("example.com", batch.id));
}

}  // namespace
