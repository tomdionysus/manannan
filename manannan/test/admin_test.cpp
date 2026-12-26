//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The admin API without a server (spec 11.2 and 11.4): strict reading of
// bodies, the roles and their scope, the resources as JSON, change batches
// resolved Route 53's way, and every route against an in-memory backend.

#include <gtest/gtest.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>

#include "fixtures/memory_backend.h"
#include "manannan/admin/model.h"
#include "manannan/admin/reader.h"
#include "manannan/admin/roles.h"
#include "manannan/admin/routes.h"
#include "manannan/daemon/majority.h"
#include "manannan/daemon/store.h"

namespace {
using namespace manannan::admin;
using manannan::daemon::RecordSet;
using manannan::daemon::SetKey;
using manannan::daemon::ZoneSettings;
using manannan::daemon::ZoneState;

json::value parse(const std::string& text) { return *json::parse(text); }

// The code of the ApiError `run` throws, or "" when it throws none.
template <typename F>
std::string code_of(F run) {
  try {
    run();
  } catch (const ApiError& error) {
    return error.code();
  }
  return "";
}

TEST(AdminReader, ReadsFieldsByTypeAndRefusesTheUnread) {
  const auto value = parse(R"({"s":"x","n":7,"b":true,"a":["p","q"],"o":{},"big":4294967296,"neg":-1,"short":70000,"bad":[1]})");
  Reader reader(value, "it");
  EXPECT_EQ(reader.string("s"), "x");
  EXPECT_EQ(reader.uint32("n"), 7u);
  EXPECT_EQ(*reader.optional_boolean("b"), true);
  EXPECT_EQ(*reader.optional_strings("a"), (std::vector<std::string>{"p", "q"}));
  EXPECT_TRUE(reader.value("o").is_object());
  EXPECT_FALSE(reader.optional_value("none"));
  EXPECT_FALSE(reader.optional_string("none"));
  EXPECT_FALSE(reader.optional_uint32("none"));
  EXPECT_FALSE(reader.optional_uint16("none"));
  EXPECT_FALSE(reader.optional_boolean("none"));
  EXPECT_FALSE(reader.optional_strings("none"));
  EXPECT_EQ(code_of([&] { reader.string("none"); }), "missing_field");
  EXPECT_EQ(code_of([&] { reader.uint32("none"); }), "missing_field");
  EXPECT_EQ(code_of([&] { reader.string("n"); }), "wrong_type");
  EXPECT_EQ(code_of([&] { reader.optional_string("n"); }), "wrong_type");
  EXPECT_EQ(code_of([&] { reader.uint32("big"); }), "wrong_type");
  EXPECT_EQ(code_of([&] { reader.uint32("neg"); }), "wrong_type");
  EXPECT_EQ(code_of([&] { reader.uint32("s"); }), "wrong_type");
  EXPECT_EQ(code_of([&] { reader.optional_uint16("short"); }), "wrong_type");
  EXPECT_EQ(code_of([&] { reader.optional_boolean("s"); }), "wrong_type");
  EXPECT_EQ(code_of([&] { reader.optional_strings("s"); }), "wrong_type");
  EXPECT_EQ(code_of([&] { reader.optional_strings("bad"); }), "wrong_type");
  EXPECT_EQ(code_of([&] { reader.done(); }), "");
  // A large unsigned value that fits.
  const auto large = parse(R"({"n":4294967295,"m":65535})");
  Reader fits(large, "it");
  EXPECT_EQ(fits.uint32("n"), 4294967295u);
  EXPECT_EQ(*fits.optional_uint16("m"), 65535);

  const auto extra = parse(R"({"s":"x","extra":1})");
  Reader partly(extra, "it");
  partly.string("s");
  EXPECT_EQ(code_of([&] { partly.done(); }), "unknown_field");
  const auto array = parse("[1]");
  EXPECT_EQ(code_of([&] { Reader(array, "it"); }), "not_an_object");
  EXPECT_EQ(boost::json::serialize(error_body("c", "m")), R"({"error":{"code":"c","message":"m"}})");
}

// Scopes are held exactly, none implying another; a limit names the zones a
// subject reaches, case and the final dot ignored, and a subject no row names
// reaches every zone and the cluster (Decisions 143 and 144).
TEST(AdminScopes, IdentitiesHoldScopesAndReachTheirZones) {
  const std::vector<Limit> limits{{"e", {"Example.COM."}}, {"e", {"example.net"}}, {"n", {}}};
  const auto editor = identity_from({"e", std::nullopt, {scopes::read, scopes::records_write}, std::nullopt, std::nullopt}, limits);
  EXPECT_EQ(editor.name, "e");
  ASSERT_TRUE(editor.zones);
  EXPECT_EQ(*editor.zones, (std::vector<std::string>{"Example.COM.", "example.net"}));
  EXPECT_TRUE(holds(editor, scopes::records_write));
  EXPECT_FALSE(holds(editor, scopes::admin));
  EXPECT_FALSE(holds(editor, scopes::keys_write));
  EXPECT_TRUE(may_reach(editor, "example.com"));
  EXPECT_TRUE(may_reach(editor, "EXAMPLE.net."));
  EXPECT_FALSE(may_reach(editor, "example.org"));
  EXPECT_FALSE(reaches_cluster(editor));

  const auto everywhere = identity_from({"r", std::string("R"), {scopes::admin}, std::nullopt, std::nullopt}, limits);
  EXPECT_EQ(everywhere.name, "R");
  EXPECT_FALSE(everywhere.zones);
  EXPECT_TRUE(may_reach(everywhere, "example.org"));
  EXPECT_TRUE(reaches_cluster(everywhere));
  EXPECT_FALSE(holds(everywhere, scopes::read));

  const auto nowhere = identity_from({"n", std::nullopt, {scopes::read}, std::nullopt, std::nullopt}, limits);
  ASSERT_TRUE(nowhere.zones);
  EXPECT_FALSE(may_reach(nowhere, "example.com"));
  EXPECT_FALSE(reaches_cluster(nowhere));
}

TEST(AdminModel, ZonesAndRecordSetsAsJson) {
  const ZoneSettings zone{"ns1.example.com.", "h.example.com.", 1, 2, 3, 4, 5, {"ns1.example.com."}, true, true};
  const auto out = zone_json("example.com.", zone);
  EXPECT_EQ(out.at("name"), "example.com.");
  std::string name;
  json::value back = out;
  EXPECT_EQ(read_zone(back, true, &name), zone);
  EXPECT_EQ(name, "example.com.");
  back.as_object().erase("name");
  EXPECT_EQ(read_zone(back, false), zone);
  // Defaults, and the name servers required.
  const auto least = read_zone(parse(R"({"primary":"p.","contact":"c.","ns":["n."]})"), false);
  EXPECT_EQ(least.ttl, 3600u);
  EXPECT_FALSE(least.dnssec);
  EXPECT_EQ(code_of([] { read_zone(parse(R"({"primary":"p.","contact":"c."})"), false); }), "missing_field");
  EXPECT_EQ(code_of([] { read_zone(parse(R"({"name":"a..b","primary":"p.","contact":"c.","ns":["n."]})"), true); }), "invalid_name");
  EXPECT_EQ(code_of([] { read_zone(parse(R"({"primary":"p.","contact":"c.","ns":["n."],"colour":1})"), false); }), "unknown_field");
  // A patch changes only what it names.
  const auto patched = patch_zone(parse(R"({"ttl":60,"ns":["a.","b."],"primary":"q.","contact":"d.","dnssec":false,"nsec":false})"), zone);
  EXPECT_EQ(patched.ttl, 60u);
  EXPECT_EQ(patched.refresh, 1u);
  EXPECT_EQ(patched.ns.size(), 2u);
  EXPECT_EQ(patch_zone(parse("{}"), zone), zone);

  // Transfer rules and NOTIFY targets (Decision 108): shown at their
  // defaults, read in order, a notify address given its port, and refused
  // when an action, a network, an address or a key name is not one.
  EXPECT_EQ(out.at("acl"), json::array{});
  EXPECT_EQ(out.at("notify"), json::array{});
  EXPECT_EQ(out.at("transfer_from_notify"), false);
  EXPECT_EQ(out.at("notify_ns"), false);
  EXPECT_EQ(out.at("provide_ixfr"), true);
  const auto rules = patch_zone(parse(R"({"acl":[{"action":"transfer","networks":["192.0.2.0/24"],"keys":["B.Key"],"deny":true},{"action":"transfer"}],
      "transfer_from_notify":true,"notify":[{"address":"192.0.2.1"},{"address":"2001:db8::1","key":"a.key"},{"address":"[2001:db8::2]:5353"},
      {"address":"198.51.100.9:5300"}],"notify_ns":true,"provide_ixfr":false})"),
                                zone);
  ZoneSettings wanted = zone;
  wanted.acl = {manannan::daemon::AclRule{"transfer", {"192.0.2.0/24"}, {"b.key."}, true}, manannan::daemon::AclRule{"transfer", {}, {}, false}};
  wanted.transfer_from_notify = true;
  wanted.notify = {{"192.0.2.1:53", ""}, {"[2001:db8::1]:53", "a.key."}, {"[2001:db8::2]:5353", ""}, {"198.51.100.9:5300", ""}};
  wanted.notify_ns = true;
  wanted.provide_ixfr = false;
  EXPECT_EQ(rules, wanted);
  EXPECT_EQ(read_zone(zone_json("example.com.", rules), true), rules);
  EXPECT_EQ(code_of([&] { patch_zone(parse(R"({"acl":{}})"), zone); }), "wrong_type");
  EXPECT_EQ(code_of([&] { patch_zone(parse(R"({"acl":[{"action":"update"}]})"), zone); }), "invalid_action");
  EXPECT_EQ(code_of([&] { patch_zone(parse(R"({"acl":[{"action":"transfer","networks":["192.0.2.1"]}]})"), zone); }), "invalid_network");
  EXPECT_EQ(code_of([&] { patch_zone(parse(R"({"acl":[{"action":"transfer","keys":["a..b"]}]})"), zone); }), "invalid_name");
  EXPECT_EQ(code_of([&] { patch_zone(parse(R"({"acl":[{"action":"transfer","colour":1}]})"), zone); }), "unknown_field");
  EXPECT_EQ(code_of([&] { patch_zone(parse(R"({"notify":{}})"), zone); }), "wrong_type");
  EXPECT_EQ(code_of([&] { patch_zone(parse(R"({"notify":[{"address":"ns1.example.com"}]})"), zone); }), "invalid_address");
  EXPECT_EQ(code_of([&] { patch_zone(parse(R"({"notify":[{"address":"192.0.2.1:99999"}]})"), zone); }), "invalid_address");
  EXPECT_EQ(code_of([&] { patch_zone(parse(R"({"notify":[{"address":"192.0.2.1:0"}]})"), zone); }), "invalid_address");
  EXPECT_EQ(code_of([&] { patch_zone(parse(R"({"notify":[{"address":"192.0.2.1","key":"a..b"}]})"), zone); }), "invalid_name");

  RecordSet bound{"ns.example.com.", "AAAA", 60, {}, {std::string(32, 'c')}, true};
  bound.view = "office";
  EXPECT_EQ(read_record_set(record_set_json(bound)), bound);
  RecordSet service{"_sip._udp.example.com.", "SRV", 60, {}};
  service.service = manannan::daemon::ServiceBinding{"sip", false, 5060, 1, 2};
  EXPECT_EQ(read_record_set(record_set_json(service)), service);
  const RecordSet plain{"www.example.com.", "A", 300, {"192.0.2.1"}};
  EXPECT_EQ(read_record_set(record_set_json(plain)), plain);
  // An empty plain set still says it has no records.
  EXPECT_TRUE(record_set_json(RecordSet{"x.", "A", 1, {}}).contains("records"));
  EXPECT_EQ(read_record_set(parse(R"({"name":"x.","type":"A","service":{"advert":"a"}})")).service->follow_health, true);
  EXPECT_EQ(code_of([] { read_record_set(parse(R"({"name":"x.","type":"A","service":{"advert":"a","colour":1}})")); }), "unknown_field");
}

TEST(AdminModel, ChangeRequestsAndBatches) {
  const auto request = read_change_request(parse(R"({"comment":"move","changes":[
      {"action":"CREATE","record_set":{"name":"a.example.com.","type":"A","records":["192.0.2.1"]}},
      {"action":"UPSERT","record_set":{"name":"b.example.com.","type":"A","records":["192.0.2.2"]}},
      {"action":"DELETE","record_set":{"name":"c.example.com.","type":"A","records":["192.0.2.3"]}}]})"));
  EXPECT_EQ(request.comment, "move");
  ASSERT_EQ(request.changes.size(), 3u);
  EXPECT_EQ(request.changes[2].action, Action::remove);
  EXPECT_EQ(code_of([] { read_change_request(parse(R"({"changes":{}})")); }), "wrong_type");
  EXPECT_EQ(code_of([] { read_change_request(parse(R"({"changes":[]})")); }), "no_changes");
  EXPECT_EQ(code_of([] { read_change_request(parse(R"({"changes":[{"action":"RENAME","record_set":{}}]})")); }), "invalid_action");
  EXPECT_EQ(code_of([] { read_change_request(parse(R"({"changes":[{"action":"UPSERT","record_set":{"name":"a.","type":"A"},"why":1}]})")); }), "unknown_field");
  EXPECT_EQ(code_of([] {
              read_change_request(parse(R"({"changes":[{"action":"UPSERT","record_set":{"name":"a.","type":"A"}},
                                                                  {"action":"UPSERT","record_set":{"name":"b.","type":"A"}}]})"),
                                  1);
            }),
            "too_many_changes");

  Batch batch{std::string(32, 'f'), "example.com.", "move", request.changes, "lugh:u1", 5, BatchStatus::insync};
  const auto out = batch_json(batch);
  EXPECT_EQ(out.at("status"), "INSYNC");
  EXPECT_EQ(out.at("comment"), "move");
  EXPECT_EQ(out.at("changes").as_array()[2].at("action"), "DELETE");
  EXPECT_EQ(out.at("changes").as_array()[2].at("name"), "c.example.com.");
  EXPECT_FALSE(out.at("changes").as_array()[2].as_object().contains("records"));
  EXPECT_FALSE(out.contains("behind"));
  batch.comment.clear();
  batch.changes[0].set.view = "office";
  batch.status = BatchStatus::pending;
  batch.behind = {std::string(32, 'b')};
  const auto pending = batch_json(batch);
  EXPECT_FALSE(pending.contains("comment"));
  EXPECT_EQ(pending.at("changes").as_array()[0].at("view"), "office");
  EXPECT_EQ(pending.at("behind").as_array().size(), 1u);
  EXPECT_STREQ(status_name(BatchStatus::pending), "PENDING");
  EXPECT_STREQ(status_name(BatchStatus::superseded), "SUPERSEDED");
  EXPECT_STREQ(action_name(Action::create), "CREATE");
  EXPECT_STREQ(action_name(Action::upsert), "UPSERT");
  EXPECT_EQ(etag(0xabc), "\"0000000000000abc\"");
}

TEST(AdminModel, ResolvesChangesInOrderAgainstTheZone) {
  const RecordSet www{"www.example.com.", "A", 60, {"192.0.2.1"}};
  const std::vector<ZoneState::Stored> sets{{www, 1}};
  // A DELETE and a CREATE of one set: an UPSERT, as Route 53 allows.
  RecordSet moved = www;
  moved.records = {"192.0.2.9"};
  auto resolved = resolve(sets, {{Action::remove, www}, {Action::create, {"WWW.example.com", "a", 60, {"192.0.2.9"}}}});
  EXPECT_EQ(resolved.puts, std::vector<RecordSet>{moved});
  EXPECT_TRUE(resolved.removes.empty());
  // An UPSERT that changes nothing writes nothing.
  resolved = resolve(sets, {{Action::upsert, www}});
  EXPECT_TRUE(resolved.puts.empty());
  resolved = resolve(sets, {{Action::remove, www}});
  EXPECT_EQ(resolved.removes, (std::vector<SetKey>{SetKey{"www.example.com.", "A"}}));
  // A set made and removed in one batch leaves nothing.
  resolved = resolve({}, {{Action::create, www}, {Action::remove, www}});
  EXPECT_TRUE(resolved.puts.empty() && resolved.removes.empty());

  EXPECT_EQ(code_of([&] { resolve(sets, {{Action::create, www}}); }), "conflict");
  EXPECT_EQ(code_of([&] { resolve({}, {{Action::remove, www}}); }), "conflict");
  EXPECT_EQ(code_of([&] { resolve(sets, {{Action::remove, moved}}); }), "conflict");
  RecordSet viewed = www;
  viewed.view = "office";
  EXPECT_EQ(code_of([&] { resolve(sets, {{Action::remove, viewed}}); }), "conflict");
  EXPECT_EQ(code_of([&] { resolve(sets, {{Action::upsert, {"a..b", "A", 60, {"192.0.2.1"}}}}); }), "invalid_name");
  EXPECT_EQ(code_of([&] { resolve(sets, {{Action::upsert, {"a.example.com", "NOPE", 60, {"x"}}}}); }), "invalid_type");
}

using manannan::test::MemoryBackend;

const Identity admin{"local:admin", "Admin", {scopes::read, scopes::records_write, scopes::keys_write, scopes::admin}, std::nullopt};

class AdminRoutes : public ::testing::Test {
 protected:
  // Calls the route `method` `pattern` with `parameters`.
  Reply call(const std::string& method, const std::string& pattern, std::map<std::string, std::string> parameters = {},
             std::optional<std::string> body = std::nullopt, std::optional<std::string> sent = std::nullopt, const Identity& who = admin,
             std::multimap<std::string, std::string> query = {}) {
    for (const auto& route : routes())
      if (route.method == method && route.pattern == (pattern.starts_with("/api/") ? pattern : "/api/v1/zones" + pattern)) {
        // A key's roll is decided and takes its tag in If-Match; a zone is merged and takes it in If-Held.
        const bool decided = pattern.find("/roll") != std::string::npos;
        Call c;
        c.method = method;
        c.parameters = std::move(parameters);
        c.query = std::move(query);
        (decided ? c.if_match : c.if_held) = std::move(sent);
        if (match) c.if_match = match;
        if (body) c.body = parse(*body);
        c.identity = who;
        c.now_ns = 42;
        return dispatch(route, c, backend);
      }
    ADD_FAILURE() << "no route " << method << " " << pattern;
    return {};
  }
  static std::string code(const Reply& reply) { return std::string(reply.body.at("error").at("code").as_string()); }

  void SetUp() override {
    const auto made = call("POST", "", {}, R"({"name":"Example.com","primary":"ns1.example.com.","contact":"h.example.com.","ns":["ns1.example.com."]})");
    ASSERT_EQ(made.status, 201);
    tag = made.etag;
  }

  MemoryBackend backend;
  std::string tag;
  std::optional<std::string> match;  // an If-Match sent beside the tag
};

TEST_F(AdminRoutes, ZonesAreMadeReadChangedAndRemoved) {
  EXPECT_EQ(backend.zones.count("example.com."), 1u);
  EXPECT_EQ(call("POST", "", {}, R"({"name":"example.com.","primary":"p.","contact":"c.","ns":["n."]})").status, 409);
  EXPECT_EQ(call("POST", "", {}).status, 400);

  const auto got = call("GET", "/{zone}", {{"zone", "EXAMPLE.com"}});
  EXPECT_EQ(got.status, 200);
  EXPECT_EQ(got.etag, tag);
  EXPECT_EQ(got.body.at("record_sets").to_number<int>(), 0);
  EXPECT_EQ(code(call("GET", "/{zone}", {{"zone", "example.org"}})), "not_found");
  EXPECT_EQ(code(call("GET", "/{zone}", {{"zone", "a..b"}})), "not_found");

  // A change made from another zone than this node holds is refused, where the caller says which it saw.
  const auto stale = call("PATCH", "/{zone}", {{"zone", "example.com"}}, R"({"ttl":60})", "\"0\"");
  EXPECT_EQ(stale.status, 412);
  EXPECT_EQ(code(stale), "manannan.not_held");
  const auto patched = call("PATCH", "/{zone}", {{"zone", "example.com"}}, R"({"ttl":60})", tag);
  EXPECT_EQ(patched.status, 200);
  EXPECT_EQ(patched.body.at("ttl").to_number<int>(), 60);
  EXPECT_NE(patched.etag, tag);
  // The backend's refusal is a 400.
  EXPECT_EQ(code(call("PATCH", "/{zone}", {{"zone", "example.com"}}, R"({"ns":[]})", patched.etag)), "invalid");

  EXPECT_EQ(call("DELETE", "/{zone}", {{"zone", "example.com"}}, std::nullopt, tag).status, 412);
  EXPECT_EQ(call("DELETE", "/{zone}", {{"zone", "example.com"}}, std::nullopt, patched.etag).status, 204);
  EXPECT_TRUE(backend.zones.empty());
}

// A zone is merged data (the web standard, 1.5): no change needs a tag, and a tag in If-Match, which promises a
// decision, is refused. "*" names no version.
TEST_F(AdminRoutes, AZoneTakesNoDecidedCondition) {
  const std::map<std::string, std::string> zone{{"zone", "example.com"}};
  match = tag;
  const auto refused = call("PATCH", "/{zone}", zone, R"({"ttl":60})");
  EXPECT_EQ(refused.status, 400);
  EXPECT_EQ(code(refused), "invalid");
  EXPECT_EQ(call("DELETE", "/{zone}", zone).status, 400);
  match = "*";
  EXPECT_EQ(call("PATCH", "/{zone}", zone, R"({"ttl":60})").status, 200);
  match.reset();
  const auto* batch = R"({"changes":[{"action":"CREATE","record_set":{"name":"www.example.com.","type":"A","ttl":60,"records":["192.0.2.1"]}}]})";
  EXPECT_EQ(call("POST", "/{zone}/changes", zone, batch).status, 201);
  EXPECT_EQ(call("DELETE", "/{zone}", zone).status, 204);
}

// Without If-Held, a write another overtook on this node is made again from what then stands, so neither is lost.
TEST_F(AdminRoutes, AnUnguardedChangeIsMadeAgainFromWhatOvertookIt) {
  const std::map<std::string, std::string> zone{{"zone", "example.com"}};
  ZoneSettings changed = backend.zones.at("example.com.").settings;
  changed.ttl = 77;
  backend.before_write = [&] { backend.store_zone("example.com.", changed); };
  EXPECT_EQ(call("PATCH", "/{zone}", zone, R"({"minimum":60})").status, 200);
  EXPECT_EQ(backend.zones.at("example.com.").settings.ttl, 77u);
  EXPECT_EQ(backend.zones.at("example.com.").settings.minimum, 60u);
}

// What is written between a request's read and its write: a request that
// said what it saw is refused, and what was written stands.
TEST_F(AdminRoutes, AChangeHeldToAnOlderZoneIsRefused) {
  const std::map<std::string, std::string> zone{{"zone", "example.com"}};
  ZoneSettings changed = backend.zones.at("example.com.").settings;
  changed.ttl = 77;
  const auto overtake = [&] { backend.before_write = [&] { backend.store_zone("example.com.", changed); }; };
  const auto tag_now = [&] { return call("GET", "/{zone}", zone).etag; };

  overtake();
  auto refused = call("PATCH", "/{zone}", zone, R"({"minimum":60})", tag_now());
  EXPECT_EQ(refused.status, 412);
  EXPECT_EQ(code(refused), "manannan.not_held");
  overtake();
  EXPECT_EQ(call("DELETE", "/{zone}", zone, std::nullopt, tag_now()).status, 412);
  overtake();
  const auto* batch = R"({"changes":[{"action":"CREATE","record_set":{"name":"www.example.com.","type":"A","ttl":60,"records":["192.0.2.1"]}}]})";
  EXPECT_EQ(call("POST", "/{zone}/changes", zone, batch, tag_now()).status, 412);
  EXPECT_EQ(backend.zones.at("example.com.").settings, changed);
  EXPECT_TRUE(backend.zones.at("example.com.").sets.empty());

  // Two that make the same zone, or the same key: the second is told it is there.
  backend.before_write = [&] { backend.store_zone("example.org.", changed); };
  refused = call("POST", "", {}, R"({"name":"example.org","primary":"p.","contact":"c.","ns":["n."]})");
  EXPECT_EQ(refused.status, 409);
  EXPECT_EQ(code(refused), "duplicate");
  EXPECT_EQ(backend.zones.at("example.org.").settings, changed);
  backend.sealers = {{"a", {0x0a}}};
  backend.before_write = [&] { backend.keys["k.example.com."] = {"k.example.com.", "example.com.", "example.com.", 77, {}}; };
  refused = call("POST", "/{zone}/keys", zone, R"({"name":"k.example.com"})");
  EXPECT_EQ(refused.status, 409);
  EXPECT_EQ(backend.keys.at("k.example.com.").lifetime, 77u);
  // A zone gone by the write of its key is no zone.
  backend.before_write = [&] { backend.zones.erase("example.com."); };
  EXPECT_EQ(code(call("POST", "/{zone}/keys", zone, R"({"name":"l.example.com"})")), "not_found");
}

TEST_F(AdminRoutes, ListsArePagedAndNarrowedToTheCallersZones) {
  for (const auto* name : {"b.example", "c.example", "d.example"})
    ASSERT_EQ(call("POST", "", {}, std::string(R"({"name":")") + name + R"(","primary":"p.","contact":"c.","ns":["n."]})").status, 201);
  // The contract's form (Decision 145): {items, next}, next null on the last page.
  auto page = call("GET", "", {}, std::nullopt, std::nullopt, admin, {{"limit", "2"}});
  ASSERT_EQ(page.body.at("items").as_array().size(), 2u);
  const std::string cursor(page.body.at("next").as_string());
  page = call("GET", "", {}, std::nullopt, std::nullopt, admin, {{"limit", "2"}, {"cursor", cursor}});
  EXPECT_EQ(page.body.at("items").as_array().size(), 2u);
  EXPECT_TRUE(page.body.at("next").is_null());
  // Sorted, filtered and searched by name; a cursor holds to the sort it was made with.
  page = call("GET", "", {}, std::nullopt, std::nullopt, admin, {{"sort", "-name"}, {"limit", "1"}});
  EXPECT_EQ(page.body.at("items").as_array()[0].at("name"), "example.com.");
  const std::string sorted(page.body.at("next").as_string());
  EXPECT_EQ(code(call("GET", "", {}, std::nullopt, std::nullopt, admin, {{"cursor", sorted}})), "invalid");
  page = call("GET", "", {}, std::nullopt, std::nullopt, admin, {{"sort", "-name"}, {"limit", "1"}, {"cursor", sorted}});
  EXPECT_EQ(page.body.at("items").as_array()[0].at("name"), "d.example.");
  page = call("GET", "", {}, std::nullopt, std::nullopt, admin, {{"filter[name]", "c.example."}});
  ASSERT_EQ(page.body.at("items").as_array().size(), 1u);
  EXPECT_EQ(page.body.at("items").as_array()[0].at("name"), "c.example.");
  page = call("GET", "", {}, std::nullopt, std::nullopt, admin, {{"q", "D.EX"}});
  ASSERT_EQ(page.body.at("items").as_array().size(), 1u);
  EXPECT_EQ(page.body.at("items").as_array()[0].at("name"), "d.example.");
  EXPECT_EQ(code(call("GET", "", {}, std::nullopt, std::nullopt, admin, {{"sort", "colour"}})), "invalid");

  const Identity one{"u", "U", {scopes::read}, std::vector<std::string>{"c.example"}};
  page = call("GET", "", {}, std::nullopt, std::nullopt, one);
  ASSERT_EQ(page.body.at("items").as_array().size(), 1u);
  EXPECT_EQ(page.body.at("items").as_array()[0].at("name"), "c.example.");
  // A zone outside the limit is hidden, not refused; a create outside it is refused.
  EXPECT_EQ(code(call("GET", "/{zone}", {{"zone", "b.example"}}, std::nullopt, std::nullopt, one)), "not_found");
  EXPECT_EQ(code(call("POST", "", {}, R"({})", std::nullopt, one)), "forbidden");
  const Identity limited_admin{"u", "U", {scopes::admin}, std::vector<std::string>{"c.example"}};
  EXPECT_EQ(code(call("POST", "", {}, R"({"name":"d.example","primary":"p.","contact":"c.","ns":["n."]})", std::nullopt, limited_admin)), "forbidden");

  // A limit is a whole number from 1, and one above the ceiling is cut to it.
  for (const auto* limit : {"0", "x", ""}) EXPECT_EQ(code(call("GET", "", {}, std::nullopt, std::nullopt, admin, {{"limit", limit}})), "invalid") << limit;
  EXPECT_EQ(call("GET", "", {}, std::nullopt, std::nullopt, admin, {{"limit", "12345"}}).body.at("items").as_array().size(), 4u);
  EXPECT_EQ(code(call("GET", "", {}, std::nullopt, std::nullopt, admin, {{"limit", "1"}, {"limit", "2"}})), "invalid");
  EXPECT_EQ(code(call("GET", "", {}, std::nullopt, std::nullopt, admin, {{"colour", "1"}})), "manannan.unknown_parameter");
  EXPECT_EQ(code(call("GET", "", {}, "{}")), "manannan.unexpected_body");
  // A store that does not answer is a 503.
  backend.unreachable = true;
  EXPECT_EQ(call("GET", "/{zone}", {{"zone", "b.example"}}).status, 503);
}

// A zone with a reseed pending (Decision 114) is listed and read as that,
// with the serial pending and nothing of its content; every route that would
// read its content or write it answers 409 reseed_pending, as does a write
// the backend refuses for it.
TEST_F(AdminRoutes, AZoneWithAReseedPendingShowsItsSerialAndNothingElse) {
  const std::map<std::string, std::string> zone{{"zone", "example.com"}};
  backend.before_write = [] { throw manannan::daemon::ReseedPending("example.com.", 4); };
  const auto overtaken = call("PATCH", "/{zone}", zone, R"({"ttl":60})", tag);
  EXPECT_EQ(overtaken.status, 409);
  EXPECT_EQ(code(overtaken), "manannan.reseed_pending");
  EXPECT_EQ(overtaken.body.at("error").at("message"), "the zone example.com. has a reseed pending at serial 4");

  ZoneState pending;
  pending.reseed_pending = 3;
  backend.zones.at("example.com.") = pending;
  const auto listed = call("GET", "");
  ASSERT_EQ(listed.status, 200);
  ASSERT_EQ(listed.body.at("items").as_array().size(), 1u);
  const auto& one = listed.body.at("items").as_array()[0].as_object();
  EXPECT_EQ(one.at("name"), "example.com.");
  ASSERT_TRUE(one.contains("reseed_pending"));
  EXPECT_EQ(one.at("reseed_pending").to_number<int>(), 3);
  EXPECT_EQ(one.size(), 2u);
  const auto got = call("GET", "/{zone}", zone);
  ASSERT_EQ(got.status, 200);
  ASSERT_TRUE(got.body.as_object().contains("reseed_pending"));
  EXPECT_EQ(got.body.at("reseed_pending").to_number<int>(), 3);
  EXPECT_EQ(got.body.as_object().size(), 2u);
  EXPECT_TRUE(got.etag.empty());

  const auto* batch = R"({"changes":[{"action":"CREATE","record_set":{"name":"www.example.com.","type":"A","ttl":60,"records":["192.0.2.1"]}}]})";
  const std::vector<Reply> refused{
      call("POST", "", {}, R"({"name":"example.com","primary":"p.","contact":"c.","ns":["n."]})"),
      call("PATCH", "/{zone}", zone, R"({"ttl":60})", tag),
      call("DELETE", "/{zone}", zone, std::nullopt, tag),
      call("GET", "/{zone}/recordsets", zone),
      call("GET", "/{zone}/recordsets/{name}/{type}", {{"zone", "example.com"}, {"name", "www.example.com"}, {"type", "A"}}),
      call("POST", "/{zone}/changes", zone, batch, tag),
      call("GET", "/{zone}/dnssec", zone),
      call("GET", "/{zone}/keys", zone),
      call("POST", "/{zone}/keys", zone, R"({"name":"k.example.com"})"),
  };
  for (const auto& reply : refused) {
    if (reply.status != 409 || !reply.body.as_object().contains("error")) {
      ADD_FAILURE() << "answered " << reply.status << ", not 409";
      continue;
    }
    EXPECT_EQ(code(reply), "manannan.reseed_pending");
    EXPECT_EQ(reply.body.at("error").at("message"), "the zone example.com. has a reseed pending at serial 3");
  }
  // Nothing was written: still pending, and no key made.
  EXPECT_EQ(backend.zones.at("example.com.").reseed_pending, std::optional<std::uint64_t>(3));
  EXPECT_TRUE(backend.keys.empty());
}

// A key change touches no serial, so a zone whose reseed waits for a majority
// has its keys rolled with the rest (Decision 172).
TEST_F(AdminRoutes, RollingEveryKeyRollsThoseOfAZoneWithAReseedPendingToo) {
  backend.store_zone("example.org.", backend.zones.at("example.com.").settings);
  backend.keys["acme.example.com."] = {"acme.example.com.", "example.com.", "example.com.", 600, {}};
  backend.keys["acme.example.org."] = {"acme.example.org.", "example.org.", "example.org.", 600, {}};
  ZoneState pending;
  pending.reseed_pending = 3;
  backend.zones.at("example.com.") = pending;

  const auto every = call("POST", "/api/v1/keys/roll");
  ASSERT_EQ(every.status, 200);
  EXPECT_EQ(backend.roll_calls, (std::vector<std::string>{"stage example.com. acme.example.com.", "stage example.org. acme.example.org."}));
  const auto& keys = every.body.at("keys").as_array();
  ASSERT_EQ(keys.size(), 2u);
  EXPECT_EQ(keys[0].at("outcome"), "staged");
  EXPECT_EQ(keys[1].at("outcome"), "staged");
  EXPECT_EQ(every.body.as_object().size(), 1u);
}

// Two nodes each made the key: one entry, saying it has two secrets. A making
// for another zone is not this zone's.
TEST_F(AdminRoutes, AKeyWithTwoSecretsSaysSo) {
  manannan::daemon::UpdateKey key{"acme.example.com.", "example.com.", "example.com.", 600, {}};
  manannan::daemon::UpdateKey elsewhere{"acme.example.com.", "example.org.", "example.org.", 600, {}};
  auto second = key;
  second.id = "ab";
  key.others = {elsewhere, second};
  backend.keys["acme.example.com."] = key;
  const auto got = call("GET", "/{zone}/keys/{name}", {{"zone", "example.com"}, {"name", "acme.example.com"}});
  ASSERT_EQ(got.status, 200);
  EXPECT_EQ(got.body.at("secrets").to_number<int>(), 2);
  EXPECT_EQ(call("GET", "/{zone}/keys", {{"zone", "example.com"}}).body.at("items").as_array().size(), 1u);
}

TEST_F(AdminRoutes, TheClusterItsDnssecAndTheChangeLog) {
  NodeInfo a{std::string(32, 'a'), "192.0.2.1"};
  a.active = a.serves = true;
  backend.roster = {a, NodeInfo{std::string(32, 'b')}};
  const Identity zone_reader{"u", "U", {scopes::read}, std::vector<std::string>{"example.com"}};
  const Identity cluster_reader{"r", "R", {scopes::read}, std::nullopt};

  const auto nodes = call("GET", "/api/v1/nodes", {}, std::nullopt, std::nullopt, cluster_reader);
  ASSERT_EQ(nodes.status, 200);
  ASSERT_EQ(nodes.body.at("items").as_array().size(), 2u);
  EXPECT_EQ(nodes.body.at("items").as_array()[0].at("ipv4"), "192.0.2.1");
  EXPECT_TRUE(nodes.body.at("next").is_null());
  // Paged, sorted and filtered as every list (Decision 145); a node with no address passes no filter on it.
  const auto serving = call("GET", "/api/v1/nodes", {}, std::nullopt, std::nullopt, cluster_reader, {{"filter[serves]", "true"}});
  ASSERT_EQ(serving.body.at("items").as_array().size(), 1u);
  EXPECT_EQ(serving.body.at("items").as_array()[0].at("id").as_string(), std::string(32, 'a'));
  EXPECT_EQ(call("GET", "/api/v1/nodes", {}, std::nullopt, std::nullopt, cluster_reader, {{"q", "192.0.2"}}).body.at("items").as_array().size(), 1u);
  const auto last = call("GET", "/api/v1/nodes", {}, std::nullopt, std::nullopt, cluster_reader, {{"sort", "-id"}, {"limit", "1"}});
  EXPECT_EQ(last.body.at("items").as_array()[0].at("id").as_string(), std::string(32, 'b'));
  EXPECT_FALSE(last.body.at("next").is_null());
  EXPECT_EQ(code(call("GET", "/api/v1/nodes", {}, std::nullopt, std::nullopt, zone_reader)), "forbidden");
  EXPECT_EQ(code(call("GET", "/api/v1/nodes", {}, std::nullopt, std::nullopt, admin, {{"x", "1"}})), "manannan.unknown_parameter");

  const auto status = call("GET", "/api/v1/status");
  EXPECT_EQ(status.body.at("nodes").at("known").to_number<int>(), 2);
  EXPECT_EQ(status.body.at("nodes").at("serving").to_number<int>(), 1);
  EXPECT_EQ(status.body.at("zones").to_number<int>(), 1);
  EXPECT_EQ(status.body.at("sealed_older").at("custody_v1").to_number<int>(), 0);
  // The accepted changes that wait to be numbered, by zone.
  EXPECT_TRUE(status.body.at("journal").at("waiting").as_object().empty());
  ClusterStatus cut_off;
  cut_off.waiting["example.com."] = 2;
  EXPECT_EQ(status_json(cut_off).at("journal").at("waiting").at("example.com.").to_number<int>(), 2);
  // What is left sealed in a retired form, each counted (Decision 79).
  ClusterStatus older;
  older.sealed_custody_v1 = 3;
  older.sealed_box = 2;
  const auto older_json = status_json(older);
  EXPECT_EQ(older_json.at("sealed_older").at("custody_v1").to_number<int>(), 3);
  EXPECT_EQ(older_json.at("sealed_older").at("box").to_number<int>(), 2);
  // How the node stands with the founding, and while it waits, what founds it.
  EXPECT_EQ(older_json.at("founding").at("standing"), "member");
  EXPECT_FALSE(older_json.at("founding").as_object().contains("command"));
  older.standing = "unfounded";
  older.found_command = "found it";
  EXPECT_EQ(status_json(older).at("founding").at("standing"), "unfounded");
  EXPECT_EQ(status_json(older).at("founding").at("command"), "found it");
  // Whether zone changes are journalled, and why not.
  EXPECT_EQ(older_json.at("journal").at("journalled"), true);
  older.journal_off = "no acceptor store";
  EXPECT_EQ(status_json(older).at("journal").at("journalled"), false);
  EXPECT_EQ(status_json(older).at("journal").at("why"), "no acceptor store");
  // A journalled zone not served here, and why (Decision 100).
  EXPECT_TRUE(older_json.at("unbuilt").as_object().empty());
  older.unbuilt["example.com."] = "an entry is missing";
  EXPECT_EQ(status_json(older).at("unbuilt").at("example.com."), "an entry is missing");
  EXPECT_TRUE(older_json.at("damaged").as_object().empty());
  older.damaged["example.com."] = {"journal/example.com./00000000000000000004/ab/"};
  EXPECT_EQ(status_json(older).at("damaged").at("example.com.").as_array().size(), 1u);
  // DNS connections over TCP closed past the bounds (Decision 106).
  EXPECT_EQ(older_json.at("dns").at("tcp_refused").to_number<int>(), 0);
  older.tcp_refused = 5;
  EXPECT_EQ(status_json(older).at("dns").at("tcp_refused").to_number<int>(), 5);
  // Changes refused when their deadline passed while their zone's reseed was decided.
  EXPECT_EQ(older_json.at("journal").at("reseed_waits_refused").to_number<int>(), 0);
  older.reseed_waits_refused = 2;
  EXPECT_EQ(status_json(older).at("journal").at("reseed_waits_refused").to_number<int>(), 2);
  // Keys a zone's rules name that are no key of the zone (Decision 108).
  EXPECT_TRUE(older_json.at("dangling").as_object().empty());
  older.dangling["example.com."] = {"gone.example.com."};
  EXPECT_EQ(status_json(older).at("dangling").at("example.com.").as_array().at(0), "gone.example.com.");

  const auto dnssec = call("GET", "/{zone}/dnssec", {{"zone", "example.com"}}, std::nullopt, std::nullopt, zone_reader);
  ASSERT_EQ(dnssec.status, 200);
  EXPECT_EQ(dnssec.body.at("signing"), false);
  EXPECT_EQ(code(call("GET", "/{zone}/dnssec", {{"zone", "example.org"}})), "not_found");

  // Every change is recorded with who made it; the log reads newest first, in pages.
  const auto patched = call("PATCH", "/{zone}", {{"zone", "example.com"}}, R"({"ttl":60})", tag);
  ASSERT_EQ(patched.status, 200);
  auto log = call("GET", "/api/v1/audit", {}, std::nullopt, std::nullopt, cluster_reader, {{"limit", "1"}});
  ASSERT_EQ(log.body.at("items").as_array().size(), 1u);
  EXPECT_EQ(log.body.at("items").as_array()[0].at("action"), "zone.update");
  EXPECT_EQ(log.body.at("items").as_array()[0].at("who"), "local:admin");
  const std::string cursor(log.body.at("next").as_string());
  log = call("GET", "/api/v1/audit", {}, std::nullopt, std::nullopt, admin, {{"cursor", cursor}});
  ASSERT_EQ(log.body.at("items").as_array().size(), 1u);
  EXPECT_EQ(log.body.at("items").as_array()[0].at("action"), "zone.create");
  EXPECT_TRUE(log.body.at("next").is_null());

  // A caller limited to some zones reads its zones' entries alone, a page
  // filled past another zone's newer entry (Decision 143).
  ASSERT_EQ(call("POST", "", {}, R"({"name":"example.net","primary":"p.","contact":"c.","ns":["n."]})").status, 201);
  log = call("GET", "/api/v1/audit", {}, std::nullopt, std::nullopt, zone_reader, {{"limit", "1"}});
  ASSERT_EQ(log.status, 200);
  ASSERT_EQ(log.body.at("items").as_array().size(), 1u);
  EXPECT_EQ(log.body.at("items").as_array()[0].at("action"), "zone.update");
  ASSERT_FALSE(log.body.at("next").is_null());
  log = call("GET", "/api/v1/audit", {}, std::nullopt, std::nullopt, zone_reader, {{"cursor", std::string(log.body.at("next").as_string())}});
  ASSERT_EQ(log.body.at("items").as_array().size(), 1u);
  EXPECT_EQ(log.body.at("items").as_array()[0].at("action"), "zone.create");
  EXPECT_EQ(log.body.at("items").as_array()[0].at("target"), "example.com.");
  EXPECT_TRUE(log.body.at("next").is_null());
  EXPECT_EQ(call("GET", "/api/v1/audit", {}, std::nullopt, std::nullopt, admin, {{"limit", "1"}}).body.at("items").as_array()[0].at("target"), "example.net.");
  // Sorted and filtered as every list (Decision 145): oldest first, or one action alone.
  log = call("GET", "/api/v1/audit", {}, std::nullopt, std::nullopt, admin, {{"sort", "id"}, {"limit", "1"}});
  EXPECT_EQ(log.body.at("items").as_array()[0].at("target"), "example.com.");
  EXPECT_EQ(log.body.at("items").as_array()[0].at("action"), "zone.create");
  log = call("GET", "/api/v1/audit", {}, std::nullopt, std::nullopt, admin, {{"filter[action]", "zone.update"}});
  ASSERT_EQ(log.body.at("items").as_array().size(), 1u);
  EXPECT_EQ(log.body.at("items").as_array()[0].at("who"), "local:admin");
}

TEST(AdminModel, NodesStatusDnssecAndTheChangeLogAsJson) {
  NodeInfo node{std::string(32, 'a')};
  auto out = node_json(node);
  EXPECT_FALSE(out.contains("ipv4") || out.contains("ipv6") || out.contains("observed_ns"));
  node.ipv6 = "2001:db8::1";
  node.observed_ns = 9;
  out = node_json(node);
  EXPECT_EQ(out.at("ipv6"), "2001:db8::1");
  EXPECT_EQ(out.at("observed_ns").to_number<int>(), 9);

  DnssecState state{true, false, {{"KSK", 1, 15, "", "257 3 15 AAAA"}, {"ZSK", 2, 15, "n", "256 3 15 BBBB"}}, {"1 15 2 ABCD"}, 100, 2, {"n", "m"}};
  out = dnssec_json(state);
  EXPECT_FALSE(out.at("keys").as_array()[0].as_object().contains("node"));
  EXPECT_EQ(out.at("keys").as_array()[1].at("node"), "n");
  EXPECT_EQ(out.at("threshold").at("t").to_number<int>(), 2);
  EXPECT_EQ(out.at("signed_until").to_number<int>(), 100);
  out = dnssec_json(DnssecState{});
  EXPECT_FALSE(out.contains("threshold") || out.contains("signed_until"));

  AuditEntry entry{"id", 1, "who", "changes.submit", "example.com.", "batch"};
  EXPECT_EQ(audit_json(entry).at("detail"), "batch");
  entry.detail.clear();
  EXPECT_FALSE(audit_json(entry).contains("detail"));
}

// The status shows the threshold key's signatures over the DNSKEY sets
// (Decision 118): the loads that found one due and not made again, those that
// found one run out, and each zone's, its expiration and both flags.
TEST(AdminModel, TheStatusShowsTheKeySetSignaturesDueAndExpiredDecision118) {
  ClusterStatus status;
  auto out = status_json(status);
  ASSERT_TRUE(out.contains("dnssec"));
  EXPECT_EQ(out.at("dnssec").at("key_set_signatures_due").to_number<int>(), 0);
  EXPECT_EQ(out.at("dnssec").at("key_set_signatures_expired").to_number<int>(), 0);
  EXPECT_TRUE(out.at("dnssec").at("zones").as_object().empty());

  status.key_set_signatures_due = 4;
  status.key_set_signatures_expired = 3;
  status.key_set_signatures["example.com."] = {1800000000, false, true};
  status.key_set_signatures["example.org."] = {1800864000, true, false};
  out = status_json(status);
  ASSERT_TRUE(out.contains("dnssec"));
  const auto& dnssec = out.at("dnssec");
  EXPECT_EQ(dnssec.at("key_set_signatures_due").to_number<int>(), 4);
  EXPECT_EQ(dnssec.at("key_set_signatures_expired").to_number<int>(), 3);
  const auto& expired = dnssec.at("zones").at("example.com.");
  EXPECT_EQ(expired.at("key_set_signature_expiration").to_number<std::uint32_t>(), 1800000000u);
  EXPECT_EQ(expired.at("key_set_signature_due"), false);
  EXPECT_EQ(expired.at("key_set_signature_expired"), true);
  const auto& due = dnssec.at("zones").at("example.org.");
  EXPECT_EQ(due.at("key_set_signature_expiration").to_number<std::uint32_t>(), 1800864000u);
  EXPECT_EQ(due.at("key_set_signature_due"), true);
  EXPECT_EQ(due.at("key_set_signature_expired"), false);
}

TEST_F(AdminRoutes, ChangeBatchesAreAppliedWholeAndRead) {
  const Identity editor{"lugh:e", "E", {scopes::read, scopes::records_write}, std::vector<std::string>{"example.com"}};
  const std::string batch = R"({"comment":"web","changes":[
      {"action":"CREATE","record_set":{"name":"www.example.com.","type":"A","ttl":60,"records":["192.0.2.1"]}},
      {"action":"CREATE","record_set":{"name":"mail.example.com.","type":"MX","records":["10 mx.example.net."]}}]})";
  const std::map<std::string, std::string> zone{{"zone", "example.com"}};
  EXPECT_EQ(code(call("POST", "/{zone}/changes", zone, std::nullopt, tag, editor)), "manannan.missing_body");
  const auto made = call("POST", "/{zone}/changes", zone, batch, tag, editor);
  ASSERT_EQ(made.status, 201);
  const std::string id(made.body.at("id").as_string());
  EXPECT_EQ(made.location, "/api/v1/zones/example.com./changes/" + id);
  EXPECT_EQ(made.body.at("submitted_by"), "lugh:e");
  EXPECT_EQ(made.body.at("status"), "PENDING");
  EXPECT_EQ(backend.zones.at("example.com.").sets.size(), 2u);

  // The same batch again: CREATE of what exists, refused whole.
  EXPECT_EQ(code(call("POST", "/{zone}/changes", zone, batch, made.etag, editor)), "manannan.conflict");
  EXPECT_EQ(backend.zones.at("example.com.").sets.size(), 2u);

  const auto read = call("GET", "/{zone}/changes/{id}", {{"zone", "example.com"}, {"id", id}});
  EXPECT_EQ(read.body.at("comment"), "web");
  EXPECT_EQ(code(call("GET", "/{zone}/changes/{id}", {{"zone", "example.com"}, {"id", "nope"}})), "not_found");

  // Record sets: listed in pages, filtered, and read one by one.
  auto sets = call("GET", "/{zone}/recordsets", zone, std::nullopt, std::nullopt, editor, {{"limit", "1"}});
  ASSERT_EQ(sets.body.at("items").as_array().size(), 1u);
  const std::string cursor(sets.body.at("next").as_string());
  sets = call("GET", "/{zone}/recordsets", zone, std::nullopt, std::nullopt, editor, {{"cursor", cursor}});
  ASSERT_EQ(sets.body.at("items").as_array().size(), 1u);
  EXPECT_EQ(sets.body.at("items").as_array()[0].at("type"), "A");
  EXPECT_TRUE(sets.body.at("next").is_null());
  // filter[name] and filter[type] read as the store keys them.
  sets = call("GET", "/{zone}/recordsets", zone, std::nullopt, std::nullopt, editor, {{"filter[type]", "mx"}, {"filter[name]", "MAIL.example.com"}});
  EXPECT_EQ(sets.body.at("items").as_array().size(), 1u);
  sets = call("GET", "/{zone}/recordsets", zone, std::nullopt, std::nullopt, editor, {{"filter[type]", "a,mx"}, {"sort", "-type"}});
  ASSERT_EQ(sets.body.at("items").as_array().size(), 2u);
  EXPECT_EQ(sets.body.at("items").as_array()[0].at("type"), "MX");
  EXPECT_EQ(code(call("GET", "/{zone}/recordsets", zone, std::nullopt, std::nullopt, editor, {{"filter[type]", "NOPE"}})), "invalid");
  EXPECT_EQ(code(call("GET", "/{zone}/recordsets", zone, std::nullopt, std::nullopt, editor, {{"filter[name]", "a..b"}})), "invalid");
  EXPECT_EQ(code(call("GET", "/{zone}/recordsets", zone, std::nullopt, std::nullopt, editor, {{"type", "MX"}})), "manannan.unknown_parameter");
  for (const auto* bad : {"zz", "abc"})
    EXPECT_EQ(code(call("GET", "/{zone}/recordsets", zone, std::nullopt, std::nullopt, editor, {{"cursor", bad}})), "invalid");

  const auto one = call("GET", "/{zone}/recordsets/{name}/{type}", {{"zone", "example.com"}, {"name", "www.example.com"}, {"type", "a"}});
  EXPECT_EQ(one.status, 200);
  EXPECT_EQ(one.body.at("records").as_array()[0], "192.0.2.1");
  EXPECT_FALSE(one.etag.empty());
  EXPECT_EQ(code(call("GET", "/{zone}/recordsets/{name}/{type}", {{"zone", "example.com"}, {"name", "www.example.com"}, {"type", "AAAA"}})), "not_found");
  EXPECT_EQ(code(call("GET", "/{zone}/recordsets/{name}/{type}", {{"zone", "example.com"}, {"name", "a..b"}, {"type", "A"}})), "not_found");
  EXPECT_EQ(code(call("GET", "/{zone}/recordsets/{name}/{type}", {{"zone", "example.com"}, {"name", "www.example.com"}, {"type", "A"}}, std::nullopt,
                      std::nullopt, admin, {{"view", "office"}})),
            "not_found");

  // An editor of the zone cannot change its settings.
  EXPECT_EQ(code(call("PATCH", "/{zone}", zone, "{}", made.etag, editor)), "forbidden");
}

// In a zone with dnssec on, the server makes the DNSSEC types itself: a
// change writing a DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM, CDS or CDNSKEY set
// is refused with 400, naming the type, and nothing is written. In a zone with
// dnssec off they are written as given (a zone signed elsewhere).
TEST_F(AdminRoutes, AChangeToASignedZoneWritesNoDnssecTypes) {
  ASSERT_EQ(call("POST", "", {}, R"({"name":"signed.example","primary":"p.","contact":"c.","ns":["n."],"dnssec":true})").status, 201);
  const std::map<std::string, std::string> zone{{"zone", "signed.example"}};
  const std::string rrsig = R"({"changes":[{"action":"UPSERT","record_set":{"name":"www.signed.example.","type":"TYPE46","ttl":60,"records":["\\# 1 00"]}}]})";
  const auto refused = call("POST", "/{zone}/changes", zone, rrsig, call("GET", "/{zone}", zone).etag);
  ASSERT_EQ(refused.status, 400);
  EXPECT_EQ(code(refused), "manannan.signed_type");
  const std::string message(refused.body.at("error").at("message").as_string());
  EXPECT_NE(message.find("RRSIG"), std::string::npos) << message;
  EXPECT_NE(message.find("signs the zone"), std::string::npos) << message;
  const std::string dnskey = R"({"changes":[{"action":"CREATE","record_set":{"name":"signed.example.","type":"TYPE48","records":["\\# 1 00"]}}]})";
  const auto dnskey_refused = call("POST", "/{zone}/changes", zone, dnskey, call("GET", "/{zone}", zone).etag);
  ASSERT_EQ(dnskey_refused.status, 400);
  EXPECT_EQ(code(dnskey_refused), "manannan.signed_type");
  EXPECT_TRUE(backend.zones.at("signed.example.").sets.empty());
  EXPECT_TRUE(backend.batches.empty());

  // The same sets in a zone with dnssec off: written.
  const std::map<std::string, std::string> unsigned_zone{{"zone", "example.com"}};
  const std::string presigned = R"({"changes":[
      {"action":"CREATE","record_set":{"name":"www.example.com.","type":"TYPE46","ttl":60,"records":["\\# 1 00"]}},
      {"action":"CREATE","record_set":{"name":"example.com.","type":"TYPE48","records":["\\# 1 00"]}}]})";
  EXPECT_EQ(call("POST", "/{zone}/changes", unsigned_zone, presigned, tag).status, 201);
  EXPECT_EQ(backend.zones.at("example.com.").sets.size(), 2u);
}

// A record type is named by its registered mnemonic, in any case, as by its
// TYPEnnn form (RFC 3597 5): the set is written, listed, filtered and read
// back under the canonical mnemonic whichever form named it.
TEST_F(AdminRoutes, ARecordTypeIsNamedByItsMnemonicAsByItsNumber) {
  const std::map<std::string, std::string> zone{{"zone", "example.com"}};
  struct Named {
    std::string name;
    std::string number;
    std::string canonical;
    std::string rdata;
  };
  const std::vector<Named> types{{"RRSIG", "TYPE46", "RRSIG", R"(\\# 1 00)"},
                                 {"caa", "TYPE257", "CAA", R"(\\# 9 000569737375656361)"},
                                 {"SVCB", "TYPE64", "SVCB", R"(\\# 1 00)"},
                                 {"HTTPS", "TYPE65", "HTTPS", R"(\\# 1 00)"}};
  const auto create = [&](const std::string& owner, const std::string& type, const std::string& rdata) {
    const std::string body =
        R"({"changes":[{"action":"CREATE","record_set":{"name":")" + owner + R"(","type":")" + type + R"(","ttl":60,"records":[")" + rdata + R"("]}}]})";
    return call("POST", "/{zone}/changes", zone, body, call("GET", "/{zone}", zone).etag);
  };
  const auto held_type = [&](const std::string& owner) -> std::string {
    for (const auto& stored : backend.zones.at("example.com.").sets)
      if (stored.set.owner == owner) return stored.set.type;
    return "(none)";
  };
  const auto lowered = [](std::string text) {
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return text;
  };
  for (const Named& type : types) {
    const std::string by_name = "name-" + lowered(type.number) + ".example.com.";
    const std::string by_number = "number-" + lowered(type.number) + ".example.com.";
    EXPECT_EQ(create(by_name, type.name, type.rdata).status, 201) << type.name;
    EXPECT_EQ(create(by_number, type.number, type.rdata).status, 201) << type.number;
    EXPECT_EQ(held_type(by_name), type.canonical);
    EXPECT_EQ(held_type(by_number), type.canonical);

    // Listed and filtered under the mnemonic, the filter in either form and any case.
    for (const std::string& filter : {type.name, lowered(type.number), lowered(type.canonical)}) {
      const auto listed = call("GET", "/{zone}/recordsets", zone, std::nullopt, std::nullopt, admin, {{"filter[type]", filter}});
      ASSERT_EQ(listed.status, 200) << filter;
      const auto& sets = listed.body.at("items").as_array();
      ASSERT_EQ(sets.size(), 2u) << filter;
      for (const auto& set : sets) EXPECT_EQ(std::string(set.at("type").as_string()), type.canonical) << filter;
    }
    // Read one by one under either form.
    for (const std::string& asked : {type.name, type.number}) {
      const auto one = call("GET", "/{zone}/recordsets/{name}/{type}", {{"zone", "example.com"}, {"name", by_name}, {"type", asked}});
      ASSERT_EQ(one.status, 200) << asked;
      EXPECT_EQ(std::string(one.body.at("type").as_string()), type.canonical) << asked;
    }
  }

  // A number with no mnemonic stays TYPEnnn, written, listed and read.
  EXPECT_EQ(create("private.example.com.", "type65280", R"(\\# 1 00)").status, 201);
  EXPECT_EQ(held_type("private.example.com."), "TYPE65280");
  const auto listed = call("GET", "/{zone}/recordsets", zone, std::nullopt, std::nullopt, admin, {{"filter[type]", "TYPE65280"}});
  ASSERT_EQ(listed.body.at("items").as_array().size(), 1u);
  EXPECT_EQ(std::string(listed.body.at("items").as_array()[0].at("type").as_string()), "TYPE65280");
  EXPECT_EQ(call("GET", "/{zone}/recordsets/{name}/{type}", {{"zone", "example.com"}, {"name", "private.example.com."}, {"type", "TYPE65280"}}).status, 200);
  // A word that names no type is still refused.
  EXPECT_EQ(code(create("bogus.example.com.", "BOGUS", R"(\\# 1 00)")), "manannan.invalid_type");
}

// In a zone with dnssec on, a DNSSEC type named by its mnemonic, in any case,
// is refused as its number is (Decision 118).
TEST_F(AdminRoutes, ASignedTypeByItsMnemonicIsRefusedInASignedZone) {
  ASSERT_EQ(call("POST", "", {}, R"({"name":"signed.example","primary":"p.","contact":"c.","ns":["n."],"dnssec":true})").status, 201);
  const std::map<std::string, std::string> zone{{"zone", "signed.example"}};
  for (const std::string type : {"RRSIG", "rrsig", "DNSKEY", "Nsec3Param", "CDS"}) {
    const std::string body =
        R"({"changes":[{"action":"UPSERT","record_set":{"name":"www.signed.example.","type":")" + type + R"(","ttl":60,"records":["\\# 1 00"]}}]})";
    const auto refused = call("POST", "/{zone}/changes", zone, body, call("GET", "/{zone}", zone).etag);
    ASSERT_EQ(refused.status, 400) << type;
    EXPECT_EQ(code(refused), "manannan.signed_type") << type;
  }
  EXPECT_TRUE(backend.zones.at("signed.example.").sets.empty());
  EXPECT_TRUE(backend.batches.empty());
}

// An update key's roll: staged and reported with an ETag of its own, the
// next secret given only to an external roll and only once; a commit or an
// abort only with that ETag; a refusal a 409; every key staged at once, never
// external; an administrator's alone.
TEST_F(AdminRoutes, AnUpdateKeysRollIsStagedReportedCommittedAndAborted) {
  backend.sealers = {{"a", {0x0a}}};
  ASSERT_EQ(call("POST", "/{zone}/keys", {{"zone", "example.com"}}, R"({"name":"acme.example.com"})").status, 201);
  ASSERT_EQ(call("POST", "/{zone}/keys", {{"zone", "example.com"}}, R"({"name":"host.example.com"})").status, 201);
  const std::map<std::string, std::string> key{{"zone", "example.com"}, {"name", "ACME.example.com"}};

  // No roll: the report says so, with no ETag.
  const auto none = call("GET", "/{zone}/keys/{name}/roll", key);
  ASSERT_EQ(none.status, 200);
  EXPECT_EQ(none.body.at("state"), "none");
  EXPECT_FALSE(none.body.as_object().contains("next_id"));
  EXPECT_EQ(none.etag, "");
  EXPECT_EQ(backend.reported_at, 0u);  // the call's time, in seconds

  // Staged: no secret for a key the nodes rewrite.
  const auto staged = call("POST", "/{zone}/keys/{name}/roll", key);
  ASSERT_EQ(staged.status, 202);
  EXPECT_EQ(backend.roll_calls.back(), "stage example.com. acme.example.com.");
  EXPECT_EQ(staged.body.at("key"), "acme.example.com.");
  EXPECT_EQ(staged.body.at("zone"), "example.com.");
  EXPECT_EQ(staged.body.at("state"), "waiting");
  EXPECT_EQ(staged.body.at("next_id"), "next-acme.example.com.");
  EXPECT_EQ(staged.body.at("outstanding").at("a"), "silent");
  EXPECT_FALSE(staged.body.as_object().contains("secret"));
  EXPECT_EQ(staged.etag, "\"roll-next-acme.example.com.\"");
  EXPECT_EQ(backend.log.back().action, "key.roll");
  EXPECT_EQ(backend.log.back().detail, "acme.example.com.");
  EXPECT_EQ(call("GET", "/{zone}/keys/{name}/roll", key).etag, staged.etag);

  // A commit or an abort: 428 without the ETag, 412 with another, and no
  // body.
  EXPECT_EQ(code(call("POST", "/{zone}/keys/{name}/roll/commit", key)), "if_match_required");
  EXPECT_EQ(code(call("POST", "/{zone}/keys/{name}/roll/abort", key, std::nullopt, "\"roll-other\"")), "changed");
  EXPECT_EQ(code(call("POST", "/{zone}/keys/{name}/roll/abort", key, "{}", staged.etag)), "manannan.unexpected_body");
  EXPECT_EQ(backend.roll_calls.size(), 1u);

  // Aborted with it: 202, the report as it then stands.
  const auto aborted = call("POST", "/{zone}/keys/{name}/roll/abort", key, std::nullopt, staged.etag);
  ASSERT_EQ(aborted.status, 202);
  EXPECT_EQ(backend.roll_calls.back(), "abort example.com. acme.example.com.");
  EXPECT_EQ(aborted.body.at("state"), "aborting");
  EXPECT_EQ(backend.log.back().action, "key.roll.abort");

  // External: the next secret given here once (32 octets of 0x5b), never by
  // the report; committed with the ETag.
  backend.rolls.clear();
  const auto external = call("POST", "/{zone}/keys/{name}/roll", key, R"({"external":true})");
  ASSERT_EQ(external.status, 202);
  EXPECT_EQ(backend.roll_calls.back(), "stage example.com. acme.example.com. external");
  EXPECT_EQ(external.body.at("secret"), "W1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1s=");
  EXPECT_EQ(backend.log.back().detail, "acme.example.com. (external)");
  EXPECT_FALSE(call("GET", "/{zone}/keys/{name}/roll", key).body.as_object().contains("secret"));
  const auto committed = call("POST", "/{zone}/keys/{name}/roll/commit", key, std::nullopt, external.etag);
  ASSERT_EQ(committed.status, 200);
  EXPECT_EQ(backend.roll_calls.back(), "commit example.com. acme.example.com.");
  EXPECT_EQ(committed.body.at("state"), "none");
  EXPECT_EQ(backend.log.back().action, "key.roll.commit");
  // No roll left: any ETag is stale.
  EXPECT_EQ(code(call("POST", "/{zone}/keys/{name}/roll/commit", key, std::nullopt, external.etag)), "changed");

  // Refused: a field unknown, external not a boolean, a key not the zone's,
  // and what the roll refuses, as a 409 naming why.
  EXPECT_EQ(code(call("POST", "/{zone}/keys/{name}/roll", key, R"({"secret":"x"})")), "manannan.unknown_field");
  EXPECT_EQ(code(call("POST", "/{zone}/keys/{name}/roll", key, R"({"external":"yes"})")), "manannan.wrong_type");
  EXPECT_EQ(code(call("GET", "/{zone}/keys/{name}/roll", {{"zone", "example.com"}, {"name", "other.example.com"}})), "not_found");
  backend.roll_refusal = "no node keeps an ini for acme.example.com.";
  const auto refused = call("POST", "/{zone}/keys/{name}/roll", key);
  EXPECT_EQ(refused.status, 409);
  EXPECT_EQ(code(refused), "manannan.roll_refused");
  EXPECT_EQ(std::string(refused.body.at("error").at("message").as_string()), *backend.roll_refusal);

  // Off the majority side (Decision 139): 409 no_majority, the side's
  // evidence in the body, nothing written.
  backend.roll_refusal.reset();
  const auto rolls_before = backend.roll_calls.size();
  backend.before_write = [] { throw manannan::daemon::NoMajority("the roll of acme.example.com.", {false, 1, 2, 3}); };
  const auto split = call("POST", "/{zone}/keys/{name}/roll", key);
  EXPECT_EQ(split.status, 409);
  EXPECT_EQ(code(split), "no_majority");
  const auto& evidence = split.body.at("error").at("evidence");
  EXPECT_EQ(evidence.at("reachable").to_number<std::size_t>(), 1u);
  EXPECT_EQ(evidence.at("needed").to_number<std::size_t>(), 2u);
  EXPECT_EQ(evidence.at("members").to_number<std::size_t>(), 3u);
  EXPECT_EQ(backend.roll_calls.size(), rolls_before);

  // A write whose outcome is unknown (Decision 140): 503 timed_out, never
  // unavailable, which says nothing was written.
  backend.before_write = [] { throw manannan::daemon::OutcomeUnknown("cannot write the update key: the deadline passed"); };
  const auto unknown = call("POST", "/{zone}/keys/{name}/roll", key);
  EXPECT_EQ(unknown.status, 503);
  EXPECT_EQ(code(unknown), "timed_out");

  // Every key at once: the refused named with why, the others staged, no
  // secret.
  backend.roll_refusal.reset();
  backend.rolls.clear();
  backend.roll_calls.clear();
  backend.before_write = [this] { backend.roll_refusal = "a roll of host.example.com. is staged"; };
  const auto every = call("POST", "/api/v1/keys/roll");
  ASSERT_EQ(every.status, 200);
  const auto& keys = every.body.at("keys").as_array();
  ASSERT_EQ(keys.size(), 2u);
  EXPECT_EQ(keys[0].at("key"), "acme.example.com.");
  EXPECT_EQ(keys[0].at("outcome"), "staged");
  EXPECT_EQ(keys[1].at("key"), "host.example.com.");
  EXPECT_EQ(keys[1].at("outcome"), "refused");
  EXPECT_EQ(keys[1].at("why"), "a roll of host.example.com. is staged");
  EXPECT_EQ(backend.roll_calls, std::vector<std::string>{"stage example.com. acme.example.com."});
  EXPECT_EQ(code(call("POST", "/api/v1/keys/roll", {}, "{}")), "manannan.unexpected_body");

  // A failure before any key is staged says what it is; after one is
  // staged, something was written: timed_out (Decision 140).
  backend.rolls.clear();
  backend.roll_refusal.reset();
  backend.before_write = [] { throw std::runtime_error("the store is not answering"); };
  EXPECT_EQ(code(call("POST", "/api/v1/keys/roll")), "unavailable");
  backend.before_write = [] { throw manannan::daemon::NoMajority("the roll of acme.example.com.", {false, 1, 2, 3}); };
  EXPECT_EQ(code(call("POST", "/api/v1/keys/roll")), "no_majority");
  backend.before_write = [this] { backend.before_write = [] { throw std::runtime_error("the store is not answering"); }; };
  const auto halfway = call("POST", "/api/v1/keys/roll");
  EXPECT_EQ(halfway.status, 503);
  EXPECT_EQ(code(halfway), "timed_out");
  EXPECT_EQ(std::string(halfway.body.at("error").at("message").as_string()), "the roll of every key stopped with 1 staged: the store is not answering");

  // Not a records editor's.
  const Identity editor{"e", "E", {scopes::read, scopes::records_write}, std::vector<std::string>{"example.com"}};
  EXPECT_EQ(code(call("POST", "/api/v1/keys/roll", {}, std::nullopt, std::nullopt, editor)), "forbidden");
  EXPECT_EQ(code(call("GET", "/{zone}/keys/{name}/roll", key, std::nullopt, std::nullopt, editor)), "forbidden");
}

// Keys for signed dynamic updates: made with the secret given once and
// sealed to every node with a sealing key, listed and read without it,
// removed, and gone with their zone.
TEST_F(AdminRoutes, UpdateKeysAreMadeOnceListedAndRemoved) {
  const std::map<std::string, std::string> zone{{"zone", "example.com"}};

  // None until a node has published a sealing key this node can seal to.
  EXPECT_EQ(code(call("POST", "/{zone}/keys", zone, R"({"name":"acme.example.com"})")), "manannan.no_sealing_key");
  backend.sealers = {{"c", {}}};
  EXPECT_EQ(code(call("POST", "/{zone}/keys", zone, R"({"name":"acme.example.com"})")), "manannan.no_sealing_key");
  EXPECT_TRUE(backend.keys.empty());
  // A key it cannot seal to is passed over: another node seals to it later.
  backend.sealers = {{"a", {0x0a}}, {"b", {0x0b}}, {"c", {}}};

  const auto made = call("POST", "/{zone}/keys", zone, R"({"name":"ACME.example.com","subtree":"_acme-challenge.git.example.com","lifetime":600})");
  ASSERT_EQ(made.status, 201);
  EXPECT_EQ(made.location, "/api/v1/zones/example.com./keys/acme.example.com.");
  EXPECT_EQ(made.body.at("name"), "acme.example.com.");
  EXPECT_EQ(made.body.at("zone"), "example.com.");
  EXPECT_EQ(made.body.at("subtree"), "_acme-challenge.git.example.com.");
  EXPECT_EQ(made.body.at("lifetime").to_number<int>(), 600);
  EXPECT_EQ(made.body.at("algorithm"), "hmac-sha256");
  EXPECT_EQ(made.body.at("nodes").as_array().size(), 2u);
  // The secret, base64 as nsupdate and certbot take it: 32 octets of 0x5a.
  EXPECT_EQ(made.body.at("secret"), "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo=");
  const auto& stored = backend.keys.at("acme.example.com.");
  // Each sealed under its place, so a sealing cannot be moved to another.
  std::string expected_secret;
  for (int i = 0; i < 32; ++i) expected_secret += "5a";
  EXPECT_EQ(stored.sealed.size(), 2u);
  EXPECT_EQ(stored.sealed.at("a"), "0a/update-key/acme.example.com./a/" + expected_secret);
  EXPECT_EQ(stored.sealed.at("b"), "0b/update-key/acme.example.com./b/" + expected_secret);
  EXPECT_EQ(backend.log.back().action, "key.create");
  EXPECT_EQ(backend.log.back().detail, "acme.example.com.");

  // The subtree defaults to the zone, the lifetime to an hour.
  const auto plain = call("POST", "/{zone}/keys", zone, R"({"name":"host.example.com"})");
  ASSERT_EQ(plain.status, 201);
  EXPECT_EQ(plain.body.at("subtree"), "example.com.");
  EXPECT_EQ(plain.body.at("lifetime").to_number<int>(), 3600);
  // The algorithm as asked, any case: the secret as long as its hash (RFC 8945 6); HMAC-SHA1 and MD5 are not taken.
  const auto wide = call("POST", "/{zone}/keys", zone, R"({"name":"wide.example.com","algorithm":"HMAC-SHA384"})");
  ASSERT_EQ(wide.status, 201);
  EXPECT_EQ(wide.body.at("algorithm"), "hmac-sha384");
  std::string wide_secret;
  for (int i = 0; i < 16; ++i) wide_secret += "Wlpa";  // 48 octets of 0x5a
  EXPECT_EQ(wide.body.at("secret").as_string(), wide_secret);
  EXPECT_EQ(backend.keys.at("wide.example.com.").algorithm, "hmac-sha384");
  EXPECT_EQ(call("POST", "/{zone}/keys", zone, R"({"name":"widest.example.com","algorithm":"hmac-sha512."})").body.at("algorithm"), "hmac-sha512");
  EXPECT_EQ(call("POST", "/{zone}/keys", zone, R"({"name":"plain256.example.com","algorithm":"hmac-sha256"})").body.at("algorithm"), "hmac-sha256");
  EXPECT_EQ(backend.keys.at("plain256.example.com.").algorithm, "");
  EXPECT_EQ(code(call("POST", "/{zone}/keys", zone, R"({"name":"k.","algorithm":"hmac-sha1"})")), "manannan.invalid_algorithm");
  EXPECT_EQ(code(call("POST", "/{zone}/keys", zone, R"({"name":"k.","algorithm":"hmac-md5.sig-alg.reg.int"})")), "manannan.invalid_algorithm");

  // Refused: a name taken, a subtree outside the zone, a lifetime out of bounds, a field unknown, no zone.
  EXPECT_EQ(code(call("POST", "/{zone}/keys", zone, R"({"name":"acme.example.com."})")), "duplicate");
  EXPECT_EQ(code(call("POST", "/{zone}/keys", zone, R"({"name":"k.","subtree":"example.org"})")), "manannan.invalid_subtree");
  EXPECT_EQ(code(call("POST", "/{zone}/keys", zone, R"({"name":"k.","subtree":"xexample.com"})")), "manannan.invalid_subtree");
  EXPECT_EQ(code(call("POST", "/{zone}/keys", zone, R"({"name":"k.","lifetime":59})")), "manannan.invalid_lifetime");
  EXPECT_EQ(code(call("POST", "/{zone}/keys", zone, R"({"name":"k.","lifetime":604801})")), "manannan.invalid_lifetime");
  EXPECT_EQ(code(call("POST", "/{zone}/keys", zone, R"({"name":"a..b"})")), "manannan.invalid_name");
  EXPECT_EQ(code(call("POST", "/{zone}/keys", zone, R"({"name":"k.","secret":"x"})")), "manannan.unknown_field");
  EXPECT_EQ(code(call("POST", "/{zone}/keys", {{"zone", "example.org"}}, R"({"name":"k."})")), "not_found");
  // Not a records editor's.
  const Identity editor{"e", "E", {scopes::read, scopes::records_write}, std::vector<std::string>{"example.com"}};
  EXPECT_EQ(code(call("GET", "/{zone}/keys", zone, std::nullopt, std::nullopt, editor)), "forbidden");

  // Listed and read, never with the secret; another zone's key is not this one's.
  ASSERT_EQ(call("POST", "", {}, R"({"name":"example.org","primary":"p.","contact":"c.","ns":["n."]})").status, 201);
  ASSERT_EQ(call("POST", "/{zone}/keys", {{"zone", "example.org"}}, R"({"name":"other.example.org"})").status, 201);
  const auto listed = call("GET", "/{zone}/keys", zone);
  ASSERT_EQ(listed.status, 200);
  ASSERT_EQ(listed.body.at("items").as_array().size(), 5u);  // acme, host, and the three of each algorithm
  std::set<std::string> algorithms;
  for (const auto& listed_key : listed.body.at("items").as_array()) algorithms.insert(std::string(listed_key.at("algorithm").as_string()));
  EXPECT_EQ(algorithms, (std::set<std::string>{"hmac-sha256", "hmac-sha384", "hmac-sha512"}));
  EXPECT_FALSE(listed.body.at("items").as_array()[0].as_object().contains("secret"));
  // Paged and filtered as every list (Decision 145).
  const auto paged = call("GET", "/{zone}/keys", zone, std::nullopt, std::nullopt, admin, {{"limit", "2"}, {"filter[algorithm]", "hmac-sha256,hmac-sha384"}});
  ASSERT_EQ(paged.body.at("items").as_array().size(), 2u);
  EXPECT_FALSE(paged.body.at("next").is_null());
  const auto got = call("GET", "/{zone}/keys/{name}", {{"zone", "example.com"}, {"name", "Acme.Example.com"}});
  ASSERT_EQ(got.status, 200);
  EXPECT_FALSE(got.body.as_object().contains("secret"));
  EXPECT_EQ(got.body.at("subtree"), "_acme-challenge.git.example.com.");
  EXPECT_EQ(code(call("GET", "/{zone}/keys/{name}", {{"zone", "example.com"}, {"name", "other.example.org"}})), "not_found");
  EXPECT_EQ(code(call("GET", "/{zone}/keys/{name}", {{"zone", "example.com"}, {"name", "a..b"}})), "not_found");

  // A key for zone transfers only (Decision 108), and every key says which it is.
  EXPECT_EQ(got.body.at("update"), true);
  const auto transfer = call("POST", "/{zone}/keys", zone, R"({"name":"xfr.example.com","update":false})");
  ASSERT_EQ(transfer.status, 201);
  EXPECT_EQ(transfer.body.at("update"), false);
  EXPECT_FALSE(backend.keys.at("xfr.example.com.").update);
  EXPECT_TRUE(backend.keys.at("acme.example.com.").update);
  EXPECT_EQ(code(call("POST", "/{zone}/keys", zone, R"({"name":"k.","update":"no"})")), "manannan.wrong_type");
  // A zone's rules and notify targets name only its own keys: not another
  // zone's, not one there is not; and a new zone, which has none, names none.
  const auto rules = [&](const std::string& body) { return call("PATCH", "/{zone}", zone, body, call("GET", "/{zone}", zone).etag); };
  EXPECT_EQ(rules(R"({"acl":[{"action":"transfer","keys":["XFR.example.com"]}],"notify":[{"address":"192.0.2.1","key":"xfr.example.com"}]})").status, 200);
  EXPECT_EQ(backend.zones.at("example.com.").settings.acl.front().keys, std::vector<std::string>{"xfr.example.com."});
  EXPECT_EQ(code(rules(R"({"acl":[{"action":"transfer","keys":["other.example.org"]}]})")), "manannan.unknown_key");
  EXPECT_EQ(code(rules(R"({"notify":[{"address":"192.0.2.1","key":"none.example.com"}]})")), "manannan.unknown_key");
  EXPECT_EQ(backend.zones.at("example.com.").settings.notify.front().key, "xfr.example.com.");
  EXPECT_EQ(code(call("POST", "", {},
                      R"({"name":"example.net","primary":"p.","contact":"c.","ns":["n."],"acl":[{"action":"transfer","keys":["xfr.example.com"]}]})")),
            "manannan.unknown_key");
  EXPECT_FALSE(backend.zones.contains("example.net."));

  // Removed.
  EXPECT_EQ(call("DELETE", "/{zone}/keys/{name}", {{"zone", "example.com"}, {"name", "host.example.com"}}).status, 204);
  EXPECT_EQ(backend.log.back().action, "key.delete");
  EXPECT_EQ(code(call("DELETE", "/{zone}/keys/{name}", {{"zone", "example.com"}, {"name", "host.example.com"}})), "not_found");
  // A zone removed takes its keys, and no other's.
  const auto zone_now = call("GET", "/{zone}", zone);
  ASSERT_EQ(call("DELETE", "/{zone}", zone, std::nullopt, zone_now.etag).status, 204);
  ASSERT_EQ(backend.keys.size(), 1u);
  EXPECT_EQ(backend.keys.begin()->first, "other.example.org.");
}

// The OpenAPI document names exactly the route table's paths and methods,
// each with the role the route needs (spec 11.2).
// F4: the registry records in the store, listed without secrets with the
// removals and where each stands at the registry; one removed by an
// administrator, recorded; a name that is not one refused; one not there 404.
TEST_F(AdminRoutes, UpstreamRecordsAreListedAndRemoved) {
  const std::string one(64, 'a');
  const std::string old(64, 'b');
  const std::string node(32, 'c');
  backend.registry.records.push_back({"aws_route53", one, node, "{name: one.example.com, hosted_zone_id: Z1}"});
  backend.registry.removed.push_back({"aws_route53", old, node, "{name: old.example.com, hosted_zone_id: Z1}", true, "failed", "Throttling"});

  const Identity reader{"local:reader", "Reader", {scopes::read}, std::nullopt};
  const auto listed = call("GET", "/api/v1/upstreams", {}, std::nullopt, std::nullopt, reader);
  ASSERT_EQ(listed.status, 200);
  // One list (Decision 145), kept and removed told apart by state.
  const auto& items = listed.body.at("items").as_array();
  ASSERT_EQ(items.size(), 2u);
  EXPECT_EQ(items[0].at("plugin").as_string(), "aws_route53");
  EXPECT_EQ(items[0].at("digest").as_string(), one);
  EXPECT_EQ(items[0].at("node").as_string(), node);
  EXPECT_EQ(items[0].at("record").as_string(), "{name: one.example.com, hosted_zone_id: Z1}");
  EXPECT_EQ(items[0].at("state").as_string(), "kept");
  EXPECT_FALSE(items[0].as_object().contains("owed"));
  EXPECT_EQ(items[1].at("digest").as_string(), old);
  EXPECT_EQ(items[1].at("state").as_string(), "removed");
  EXPECT_EQ(items[1].at("owed").as_bool(), true);
  EXPECT_EQ(items[1].at("outcome").as_string(), "failed");
  EXPECT_EQ(items[1].at("evidence").as_string(), "Throttling");
  const auto removed = call("GET", "/api/v1/upstreams", {}, std::nullopt, std::nullopt, reader, {{"filter[state]", "removed"}});
  ASSERT_EQ(removed.body.at("items").as_array().size(), 1u);
  EXPECT_EQ(removed.body.at("items").as_array()[0].at("digest").as_string(), old);
  EXPECT_EQ(call("GET", "/api/v1/upstreams", {}, std::nullopt, std::nullopt, reader, {{"filter[owed]", "true"}}).body.at("items").as_array().size(), 1u);
  EXPECT_EQ(call("GET", "/api/v1/upstreams", {}, std::nullopt, std::nullopt, admin, {{"x", "1"}}).status, 400);

  const std::string pattern = "/api/v1/upstreams/{plugin}/records/{digest}";
  const auto logged = backend.log.size();  // the fixture's zone
  EXPECT_EQ(call("DELETE", pattern, {{"plugin", "aws_route53"}, {"digest", one}}, std::nullopt, std::nullopt, reader).status, 403);
  EXPECT_EQ(code(call("DELETE", pattern, {{"plugin", "aws_route53"}, {"digest", "nothex"}})), "manannan.invalid_record");
  EXPECT_EQ(code(call("DELETE", pattern, {{"plugin", "Bad/One"}, {"digest", one}})), "manannan.invalid_record");
  EXPECT_EQ(code(call("DELETE", pattern, {{"plugin", "aws_route53"}, {"digest", std::string(64, '0')}})), "not_found");
  EXPECT_EQ(backend.log.size(), logged);

  const auto gone = call("DELETE", pattern, {{"plugin", "aws_route53"}, {"digest", one}});
  EXPECT_EQ(gone.status, 204);
  EXPECT_TRUE(backend.registry.records.empty());
  ASSERT_EQ(backend.registry.removed.size(), 2u);
  EXPECT_TRUE(backend.registry.removed[1].owed);
  ASSERT_EQ(backend.log.size(), logged + 1);
  EXPECT_EQ(backend.log.back().action, "upstreams.remove");
  EXPECT_EQ(backend.log.back().target, "aws_route53/" + one);
  EXPECT_EQ(backend.log.back().detail, "{name: one.example.com, hosted_zone_id: Z1}");

  backend.unreachable = true;
  EXPECT_EQ(call("GET", "/api/v1/upstreams").status, 503);
}

// The late writes a node asks about: listed with their values but a secret's,
// and answered by an administrator on that node alone, each answer in the log.
TEST_F(AdminRoutes, ALateWriteIsListedAndAnswered) {
  const std::string www = "rrset/example.com./www.example.com./A";
  const std::string list = "/api/v1/late-data";
  const std::string answers = "/api/v1/late-data/answers";
  const Identity reader{"local:reader", "Reader", {scopes::read}, std::nullopt};
  const auto answer = [&](const std::string& node, const std::string& key, const std::string& wanted) {
    return call("POST", answers, {},
                R"({"node": ")" + node + R"(", "token": "7", "space": "manannan/zones", "key": ")" + key + R"(", "answer": ")" + wanted + R"("})");
  };
  backend.late_port.bring(7, "manannan/zones", www);
  backend.late_port.bring(7, "manannan/zones", "tsig-key/home");
  backend.late.step();

  const auto page = call("GET", list, {}, std::nullopt, std::nullopt, reader);
  ASSERT_EQ(page.status, 200);
  const auto& items = page.body.at("items").as_array();
  ASSERT_EQ(items.size(), 2u);
  EXPECT_EQ(items[0].at("key").as_string(), www);
  EXPECT_EQ(items[0].at("token").as_string(), "7");
  EXPECT_EQ(items[0].at("brought").as_string(), "brought");
  EXPECT_TRUE(items[0].at("held").is_null());
  EXPECT_FALSE(items[1].at("values_shown").as_bool());
  EXPECT_TRUE(items[1].at("brought").is_null());

  EXPECT_EQ(call("POST", answers, {}, "{}", std::nullopt, reader).status, 403);
  EXPECT_EQ(code(call("POST", answers, {}, "{}")), "invalid");
  EXPECT_EQ(code(answer("aa", www, "perhaps")), "invalid");
  EXPECT_EQ(code(answer("bb", www, "keep")), "manannan.other_node");
  EXPECT_TRUE(backend.late_port.kept.empty());
  const auto logged = backend.log.size();

  backend.late_port.superseded.insert(www);
  EXPECT_EQ(answer("aa", www, "keep").body.at("outcome").as_string(), "superseded");
  EXPECT_EQ(answer("aa", "tsig-key/home", "drop").body.at("outcome").as_string(), "dropped");
  EXPECT_EQ(answer("aa", www, "keep").status, 404);
  ASSERT_EQ(backend.log.size(), logged + 2);
  EXPECT_EQ(backend.log[logged].action, "late.answer");
  EXPECT_EQ(backend.log[logged].target, "manannan/zones/" + www);
  EXPECT_EQ(backend.log[logged].detail, "superseded");
}

// The operator's ask to retire a key holder (Decisions 132, 134): asked by
// an administrator, 202, recorded; read back with its answers; a refusal is
// 409 with its reason; no ask is 404.
TEST_F(AdminRoutes, AHoldersRetirementIsAskedAndRead) {
  const std::string pattern = "/api/v1/nodes/{node}/retire";
  const std::string node(32, 'c');
  const Identity reader{"local:reader", "Reader", {scopes::read}, std::nullopt};
  EXPECT_EQ(call("POST", pattern, {{"node", node}}, std::nullopt, std::nullopt, reader).status, 403);
  EXPECT_EQ(code(call("GET", pattern, {{"node", node}}, std::nullopt, std::nullopt, reader)), "not_found");
  EXPECT_EQ(code(call("POST", pattern, {{"node", node}}, "{}")), "manannan.unexpected_body");
  const auto logged = backend.log.size();

  const auto asked = call("POST", pattern, {{"node", node}});
  ASSERT_EQ(asked.status, 202);
  EXPECT_EQ(asked.body.at("node").as_string(), node);
  EXPECT_EQ(asked.body.at("id").as_string(), "0123456789abcdef0123456789abcdef");
  EXPECT_EQ(asked.body.at("expires").as_int64(), 3600);
  EXPECT_TRUE(asked.body.at("answered").as_array().empty());
  EXPECT_EQ(asked.body.at("waiting").as_array().size(), 2u);
  EXPECT_EQ(asked.body.at("needed").as_int64(), 2);
  ASSERT_EQ(backend.log.size(), logged + 1);
  EXPECT_EQ(backend.log.back().action, "node.retire");
  EXPECT_EQ(backend.log.back().target, node);

  backend.asks.front().answered = {"bb"};
  const auto read = call("GET", pattern, {{"node", node}}, std::nullopt, std::nullopt, reader);
  ASSERT_EQ(read.status, 200);
  ASSERT_EQ(read.body.at("answered").as_array().size(), 1u);
  EXPECT_EQ(read.body.at("answered").as_array()[0].as_string(), "bb");
  EXPECT_EQ(code(call("GET", pattern, {{"node", std::string(32, 'd')}})), "not_found");

  backend.refuse_retire = "asked";
  const auto refused = call("POST", pattern, {{"node", node}});
  EXPECT_EQ(refused.status, 409);
  EXPECT_EQ(code(refused), "manannan.asked");
  EXPECT_EQ(backend.log.size(), logged + 1);
  backend.unreachable = true;
  EXPECT_EQ(call("GET", pattern, {{"node", node}}).status, 503);
}

// Decision 138: a member forgotten on the operator's word, unfenced: the
// answer carries the split warning and the log says unfenced; a refusal is
// told by its code and logs nothing.
TEST_F(AdminRoutes, AMemberIsForgottenUnfencedWithTheSplitWarning) {
  const std::string pattern = "/api/v1/nodes/{node}/forget";
  const std::string node(32, 'c');
  const Identity reader{"local:reader", "Reader", {scopes::read}, std::nullopt};
  EXPECT_EQ(call("POST", pattern, {{"node", node}}, std::nullopt, std::nullopt, reader).status, 403);
  EXPECT_EQ(code(call("POST", pattern, {{"node", node}}, "{}")), "manannan.unexpected_body");
  EXPECT_TRUE(backend.forgotten.empty());
  const auto logged = backend.log.size();

  const auto forgot = call("POST", pattern, {{"node", node}});
  ASSERT_EQ(forgot.status, 200);
  EXPECT_EQ(forgot.body.at("node").as_string(), node);
  EXPECT_TRUE(forgot.body.at("forgotten").as_bool());
  EXPECT_NE(std::string(forgot.body.at("warning").as_string()).find("split"), std::string::npos);
  EXPECT_EQ(backend.forgotten, std::vector<std::string>{node});
  ASSERT_EQ(backend.log.size(), logged + 1);
  EXPECT_EQ(backend.log.back().action, "node.forget");
  EXPECT_EQ(backend.log.back().target, node);
  EXPECT_EQ(backend.log.back().detail, "unfenced");

  backend.refuse_forget = "can_pass";
  const auto refused = call("POST", pattern, {{"node", node}});
  EXPECT_EQ(refused.status, 409);
  EXPECT_EQ(code(refused), "manannan.can_pass");
  EXPECT_EQ(backend.log.size(), logged + 1);
}

// Decision 148: a registry's shared settings are read, set whole and removed
// through the API: a secret is refused, a change is recorded and the same
// again is not, and a registry with records is not removed.
TEST_F(AdminRoutes, ARegistrysSettingsAreSetAndRemoved) {
  const std::string pattern = "/api/v1/upstreams/{plugin}";
  const std::map<std::string, std::string> route53{{"plugin", "aws_route53"}};
  const Identity reader{"local:reader", "Reader", {scopes::read}, std::nullopt};
  const auto logged = backend.log.size();

  EXPECT_EQ(code(call("GET", pattern, route53, std::nullopt, std::nullopt, reader)), "not_found");
  EXPECT_EQ(call("PUT", pattern, route53, R"({"settings":{"ttl":60}})", std::nullopt, reader).status, 403);
  EXPECT_EQ(call("DELETE", pattern, route53, std::nullopt, std::nullopt, reader).status, 403);
  EXPECT_EQ(code(call("PUT", pattern, {{"plugin", "Bad/One"}}, R"({"settings":{}})")), "manannan.invalid_registry");
  for (const char* body : {"[]", "{}", R"({"settings":[]})", R"({"settings":{},"x":1})"})
    EXPECT_EQ(code(call("PUT", pattern, route53, body)), "manannan.invalid_settings") << body;
  const auto refused = call("PUT", pattern, route53, R"({"settings":{"credentials":{}}})");
  EXPECT_EQ(code(refused), "manannan.invalid_settings");
  EXPECT_EQ(refused.body.at("error").at("message").as_string(), "settings: credentials are set in each node's configuration, not through the store");
  EXPECT_EQ(code(call("DELETE", pattern, route53)), "not_found");
  EXPECT_EQ(backend.log.size(), logged);

  EXPECT_EQ(call("PUT", pattern, route53, R"({"settings":{"ttl":60}})").status, 201);
  EXPECT_EQ(call("PUT", pattern, route53, R"({"settings":{"ttl":60}})").status, 200);
  ASSERT_EQ(backend.log.size(), logged + 1);
  EXPECT_EQ(backend.log.back().action, "upstreams.settings");
  EXPECT_EQ(backend.log.back().target, "aws_route53");
  EXPECT_EQ(backend.log.back().detail, R"({"ttl":60})");
  EXPECT_EQ(call("PUT", pattern, route53, R"({"settings":{"ttl":120}})").status, 200);
  EXPECT_EQ(backend.log.size(), logged + 2);

  const auto shown = call("GET", pattern, route53, std::nullopt, std::nullopt, reader);
  ASSERT_EQ(shown.status, 200);
  EXPECT_EQ(shown.body, boost::json::parse(R"({"plugin":"aws_route53","settings":{"ttl":120},"secrets":["credentials"]})"));
  EXPECT_EQ(call("GET", "/api/v1/registries", {}, std::nullopt, std::nullopt, reader).body.at("items").as_array().at(0), shown.body);

  backend.registry.records.push_back({"aws_route53", std::string(64, 'a'), std::string(32, 'c'), "{name: one}"});
  EXPECT_EQ(code(call("DELETE", pattern, route53)), "manannan.has_records");
  EXPECT_EQ(backend.log.size(), logged + 2);
  backend.registry.records.clear();
  EXPECT_EQ(call("DELETE", pattern, route53).status, 204);
  EXPECT_EQ(backend.log.back().action, "upstreams.forget");
  EXPECT_EQ(call("GET", pattern, route53).status, 404);

  backend.unreachable = true;
  EXPECT_EQ(call("PUT", pattern, route53, R"({"settings":{}})").status, 503);
}

// F5: a record added to a registry in the store by an administrator, bound to
// a node, recorded; added again it is kept; one bound to another node, a
// registry not in the store and a record the node refuses are told apart.
TEST_F(AdminRoutes, UpstreamRecordsAreAdded) {
  const std::string pattern = "/api/v1/upstreams/{plugin}/records";
  const std::string node(32, 'c');
  const std::string other(32, 'd');
  const std::string record = R"({"name":"dns3.example.com","hosted_zone_id":"Z1"})";
  const auto body = [&](const std::string& to, const std::string& what) { return R"({"node":")" + to + R"(","record":)" + what + "}"; };
  const Identity reader{"local:reader", "Reader", {scopes::read}, std::nullopt};
  const auto logged = backend.log.size();  // the fixture's zone

  EXPECT_EQ(call("POST", pattern, {{"plugin", "aws_route53"}}, body(node, record), std::nullopt, reader).status, 403);
  EXPECT_EQ(code(call("POST", pattern, {{"plugin", "Bad/One"}}, body(node, record))), "manannan.invalid_record");
  EXPECT_EQ(code(call("POST", pattern, {{"plugin", "aws_route53"}}, body("nothex", record))), "manannan.invalid_record");
  EXPECT_EQ(code(call("POST", pattern, {{"plugin", "aws_route53"}}, body(node, "[1]"))), "manannan.invalid_record");
  EXPECT_EQ(code(call("POST", pattern, {{"plugin", "aws_route53"}}, R"({"node":")" + node + R"("})")), "manannan.invalid_record");
  EXPECT_EQ(code(call("POST", pattern, {{"plugin", "aws_route53"}}, body(node, record).substr(0, body(node, record).size() - 1) + R"(,"x":1})")),
            "manannan.invalid_record");
  // The node's check refuses it (here: credentials), naming why.
  const auto refused = call("POST", pattern, {{"plugin", "aws_route53"}}, body(node, R"({"name":"a.example.com","credentials":{}})"));
  EXPECT_EQ(code(refused), "manannan.invalid_record");
  EXPECT_EQ(refused.body.at("error").at("message").as_string(), "record: credentials are set in each node's configuration, not through the store");
  EXPECT_EQ(code(call("POST", pattern, {{"plugin", "cloudflare_dns"}}, body(node, record))), "not_found");
  EXPECT_EQ(backend.log.size(), logged);

  const auto added = call("POST", pattern, {{"plugin", "aws_route53"}}, body(node, record));
  ASSERT_EQ(added.status, 201);
  const auto digest = std::string(added.body.at("digest").as_string());
  EXPECT_EQ(digest.size(), 64u);
  EXPECT_EQ(added.body.at("cleared").as_bool(), false);
  ASSERT_EQ(backend.registry.records.size(), 1u);
  EXPECT_EQ(backend.registry.records[0].node, node);
  ASSERT_EQ(backend.log.size(), logged + 1);
  EXPECT_EQ(backend.log.back().action, "upstreams.add");
  EXPECT_EQ(backend.log.back().target, "aws_route53/" + digest);
  EXPECT_EQ(backend.log.back().detail, record);

  // Again, to the same node: kept, nothing recorded.
  const auto kept = call("POST", pattern, {{"plugin", "aws_route53"}}, body(node, record));
  EXPECT_EQ(kept.status, 200);
  EXPECT_EQ(kept.body.at("digest").as_string(), digest);
  EXPECT_EQ(backend.log.size(), logged + 1);
  // To another node: refused, naming the node that keeps it.
  const auto bound = call("POST", pattern, {{"plugin", "aws_route53"}}, body(other, record));
  EXPECT_EQ(code(bound), "manannan.record_bound");
  EXPECT_EQ(bound.body.at("error").at("message").as_string(), "the record is bound to the node " + node);

  // Removed, then added again: its removal is cleared.
  ASSERT_EQ(call("DELETE", "/api/v1/upstreams/{plugin}/records/{digest}", {{"plugin", "aws_route53"}, {"digest", digest}}).status, 204);
  const auto back = call("POST", pattern, {{"plugin", "aws_route53"}}, body(other, record));
  ASSERT_EQ(back.status, 201);
  EXPECT_EQ(back.body.at("cleared").as_bool(), true);
  EXPECT_TRUE(backend.registry.removed.empty());
  ASSERT_EQ(backend.registry.records.size(), 1u);
  EXPECT_EQ(backend.registry.records[0].node, other);

  backend.unreachable = true;
  EXPECT_EQ(call("POST", pattern, {{"plugin", "aws_route53"}}, body(node, record)).status, 503);
}

TEST(AdminOpenApi, DescribesExactlyTheRouteTable) {
  std::ifstream in(MANANNAN_TEST_OPENAPI);
  ASSERT_TRUE(in) << MANANNAN_TEST_OPENAPI;
  std::stringstream text;
  text << in.rdbuf();
  const auto document = json::parse(text.str());
  ASSERT_TRUE(document && document->is_object());
  std::set<std::tuple<std::string, std::string, std::string>> documented;
  for (const auto& path : document->at("paths").as_object())
    for (const auto& operation : path.value().as_object()) {
      if (operation.key() == "parameters") continue;
      std::string method(operation.key());
      std::transform(method.begin(), method.end(), method.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
      documented.insert({method, "/api/v1" + std::string(path.key()), std::string(operation.value().at("x-scope").as_string())});
    }
  std::set<std::tuple<std::string, std::string, std::string>> routed;
  for (const auto& route : routes()) routed.insert({route.method, route.pattern, route.need.scope});
  EXPECT_EQ(documented, routed);
}

TEST(AdminRouteTable, NamesEachRouteOnce) {
  std::set<std::pair<std::string, std::string>> seen;
  for (const auto& route : routes()) {
    EXPECT_TRUE(route.pattern.starts_with("/api/v1/"));
    EXPECT_TRUE(seen.insert({route.method, route.pattern}).second) << route.method << " " << route.pattern;
  }
  EXPECT_EQ(seen.size(), 32u);
}

}  // namespace
