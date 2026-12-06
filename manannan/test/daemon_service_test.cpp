//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The service: each record of each registry is reconciled independently,
// unchanged records are not written, an empty source value is never
// published, and the loop runs at once and then every cadence on the injected
// clock until its Wake is stopped; a retry on the Wake tries everything at
// once. The system clock waits until its deadline or until a request.

#include <gtest/gtest.h>

#include <chrono>
#include <map>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "fixtures/clock.h"
#include "fixtures/support.h"
#include "manannan/daemon/clock.h"
#include "manannan/daemon/service.h"

namespace {
using namespace std::chrono_literals;
using manannan::daemon::Service;
using manannan::daemon::SystemClock;
using manannan::daemon::Wake;
using manannan::test::contains;
using manannan::test::FakeClock;
using manannan::test::RecordingLogger;

class FakeSource final : public manannan::SourcePlugin {
 public:
  std::string get_value() override {
    ++calls;
    if (calls == stop_after && wake) wake->stop();
    if (calls == fail_on) throw std::runtime_error("source failed");
    return value;
  }
  std::string value = "192.0.2.10";
  int calls = 0;
  int fail_on = -1;
  int stop_after = -1;
  Wake* wake = nullptr;
};

class FakeRegistry final : public manannan::RegistryPlugin {
 public:
  std::vector<std::string> records() const override {
    std::vector<std::string> names;
    for (const auto& [name, value] : values) names.push_back(name);
    return names;
  }
  std::string get_value(const std::string& record) override {
    if (record == failing) throw std::runtime_error("lookup failed");
    return values.at(record);
  }
  void set_value(const std::string& record, const std::string& value) override {
    values.at(record) = value;
    ++writes;
  }
  std::map<std::string, std::string> values;
  std::string failing;
  int writes = 0;
};

TEST(Service, ReconcilesEveryRecordIndependently) {
  auto logger = std::make_shared<RecordingLogger>();
  FakeSource source;
  FakeRegistry dns;
  dns.values = {{"a.example.com", "192.0.2.10"}, {"b.example.org", "192.0.2.1"}, {"c.example.net", ""}};
  FakeRegistry other;
  other.values = {{"d.example.com", "192.0.2.1"}};
  FakeClock clock;
  Service service(source, {{"dns", &dns}, {"other", &other}}, 5min, clock, logger);

  EXPECT_EQ(service.reconcile(), 0u);
  EXPECT_EQ(dns.values["b.example.org"], "192.0.2.10");
  EXPECT_EQ(dns.values["c.example.net"], "192.0.2.10");
  EXPECT_EQ(other.values["d.example.com"], "192.0.2.10");
  EXPECT_EQ(dns.writes, 2);
  EXPECT_EQ(other.writes, 1);
  EXPECT_TRUE(logger->logged(manannan::loggers::INFO, "set dns:b.example.org to 192.0.2.10"));

  EXPECT_EQ(service.reconcile(), 0u);
  EXPECT_EQ(dns.writes, 2);
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "dns:a.example.com is current"));

  source.value = "192.0.2.20";
  dns.failing = "b.example.org";
  EXPECT_EQ(service.reconcile(), 1u);
  EXPECT_EQ(dns.values["a.example.com"], "192.0.2.20");
  EXPECT_EQ(dns.values["b.example.org"], "192.0.2.10");
  EXPECT_EQ(dns.values["c.example.net"], "192.0.2.20");
  EXPECT_EQ(other.values["d.example.com"], "192.0.2.20");
  const auto errors = logger->at(manannan::loggers::ERROR);
  ASSERT_EQ(errors.size(), 1u);
  EXPECT_TRUE(contains(errors[0], "dns:b.example.org: lookup failed"));
}

TEST(Service, NeverPublishesAnEmptyValue) {
  auto logger = std::make_shared<RecordingLogger>();
  FakeSource source;
  source.value = "";
  FakeRegistry dns;
  dns.values = {{"a.example.com", "192.0.2.1"}};
  FakeClock clock;
  Service service(source, {{"dns", &dns}}, 5min, clock, logger);
  EXPECT_THROW((void)service.reconcile(), std::runtime_error);
  EXPECT_EQ(dns.values["a.example.com"], "192.0.2.1");
}

TEST(Service, RunsOnItsCadenceUntilStopped) {
  auto logger = std::make_shared<RecordingLogger>();
  Wake wake;
  FakeSource source;
  source.fail_on = 2;  // a failed cycle is logged and the loop carries on
  source.stop_after = 4;
  source.wake = &wake;
  FakeRegistry dns;
  dns.values = {{"a.example.com", ""}};
  FakeClock clock;
  const auto start = clock.now();
  Service service(source, {{"dns", &dns}}, 5min, clock, logger);

  EXPECT_EQ(service.run(wake), 0);
  // Once at start, then at each cadence; the stop asked for in the fourth
  // cycle ends the loop before it waits again.
  EXPECT_EQ(source.calls, 4);
  EXPECT_EQ(clock.deadlines, (std::vector<FakeClock::time_point>{start + 5min, start + 10min, start + 15min}));
  EXPECT_EQ(dns.values["a.example.com"], "192.0.2.10");
  EXPECT_TRUE(logger->logged(manannan::loggers::ERROR, "source failed"));
  EXPECT_TRUE(logger->logged(manannan::loggers::INFO, "shutting down"));
}

TEST(Service, CadenceRunsFromTheEndOfACycle) {
  auto logger = std::make_shared<RecordingLogger>();
  Wake wake;
  FakeSource source;
  source.stop_after = 2;
  source.wake = &wake;
  FakeClock clock;
  const auto start = clock.now();
  // A slow first cycle: the next is a cadence after it ends, not after it began.
  class SlowRegistry final : public manannan::RegistryPlugin {
   public:
    explicit SlowRegistry(FakeClock& clock) : _clock(clock) {}
    std::vector<std::string> records() const override { return {"slow.example.com"}; }
    std::string get_value(const std::string&) override {
      _clock.advance(2min);
      return "192.0.2.10";
    }
    void set_value(const std::string&, const std::string&) override {}

   private:
    FakeClock& _clock;
  } slow(clock);
  Service service(source, {{"slow", &slow}}, 5min, clock, logger);
  EXPECT_EQ(service.run(wake), 0);
  ASSERT_FALSE(clock.deadlines.empty());
  EXPECT_EQ(clock.deadlines.front(), start + 7min);
}

TEST(Service, AFailedWaitPropagates) {
  auto logger = std::make_shared<RecordingLogger>();
  Wake wake;
  FakeSource source;
  FakeRegistry dns;
  dns.values = {{"a.example.com", ""}};
  FakeClock clock;
  clock.fail_on_wait = 1;
  Service service(source, {{"dns", &dns}}, 5min, clock, logger);
  EXPECT_THROW((void)service.run(wake), std::runtime_error);
}

TEST(Service, DescribesDurationsForTheLog) {
  using manannan::daemon::describe;
  EXPECT_EQ(describe(5min), "5m");
  EXPECT_EQ(describe(320min), "5h20m");
  EXPECT_EQ(describe(90s), "1m30s");
  EXPECT_EQ(describe(1500ms), "1s500ms");
  EXPECT_EQ(describe(0ms), "0ms");
}

TEST(Service, BacksOffDoublingUpTo64Cadences) {
  auto logger = std::make_shared<RecordingLogger>();
  FakeSource source;
  FakeRegistry dns;
  FakeClock clock;
  Service service(source, {{"dns", &dns}}, 5min, clock, logger);
  EXPECT_EQ(service.backoff(1), 5min);
  EXPECT_EQ(service.backoff(2), 10min);
  EXPECT_EQ(service.backoff(7), 320min);
  EXPECT_EQ(service.backoff(8), 320min);
  EXPECT_EQ(service.backoff(100), 320min);
  Service huge(source, {}, std::chrono::milliseconds::max() / 2, clock, logger);
  EXPECT_EQ(huge.backoff(5), std::chrono::milliseconds::max() / 2);  // never stretched past what time can hold
}

// A registry whose one record fails until told otherwise, counting lookups.
class FlakyRegistry final : public manannan::RegistryPlugin {
 public:
  std::vector<std::string> records() const override { return {"a.example.com"}; }
  std::string get_value(const std::string&) override {
    ++lookups;
    if (failing) throw std::runtime_error("refused");
    return value;
  }
  void set_value(const std::string&, const std::string& to) override { value = to; }
  bool failing = true;
  int lookups = 0;
  std::string value;
};

TEST(Service, AFailingRecordWaitsLongerEachTimeAndParksAtTheBudget) {
  auto logger = std::make_shared<RecordingLogger>();
  FakeSource source;
  FlakyRegistry dns;
  FakeClock clock;
  Service service(source, {{"dns", &dns}}, 5min, clock, logger);

  // Each failure n is retried backoff(n) later, and not before.
  for (unsigned failure = 1; failure <= Service::retry_budget; ++failure) {
    EXPECT_EQ(service.reconcile(), 1u);
    EXPECT_EQ(dns.lookups, static_cast<int>(failure));
    clock.advance(service.backoff(failure) - 1min);
    EXPECT_EQ(service.reconcile(), 0u);  // still waiting
    EXPECT_EQ(dns.lookups, static_cast<int>(failure));
    clock.advance(1min);
  }
  const auto errors = logger->at(manannan::loggers::ERROR);
  ASSERT_EQ(errors.size(), Service::retry_budget);
  EXPECT_TRUE(contains(errors[0], "dns:a.example.com: refused; retrying in 5m")) << errors[0];
  EXPECT_TRUE(contains(errors[1], "retrying in 10m")) << errors[1];
  EXPECT_TRUE(contains(errors.back(), "parked after 8 failures: retrying every 5h20m, when the value changes, or at once on reload (SIGHUP)")) << errors.back();
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "dns:a.example.com waits for its retry"));

  // Parked, it is still tried every 64 cadences; a new value tries it at once.
  EXPECT_EQ(service.reconcile(), 1u);
  EXPECT_EQ(dns.lookups, 9);
  EXPECT_TRUE(contains(logger->at(manannan::loggers::ERROR).back(), "retrying in 5h20m"));
  clock.advance(5min);
  EXPECT_EQ(service.reconcile(), 0u);
  EXPECT_EQ(dns.lookups, 9);
  source.value = "192.0.2.99";
  dns.failing = false;
  EXPECT_EQ(service.reconcile(), 0u);
  EXPECT_EQ(dns.lookups, 10);
  EXPECT_EQ(dns.value, "192.0.2.99");
  EXPECT_TRUE(logger->logged(manannan::loggers::INFO, "dns:a.example.com recovered after 9 failures"));

  // Recovered, it is tried every cycle again.
  EXPECT_EQ(service.reconcile(), 0u);
  EXPECT_EQ(dns.lookups, 11);
}

TEST(Service, AFailingSourceBacksOffTheWholeCycle) {
  auto logger = std::make_shared<RecordingLogger>();
  // Fails on calls 2, 3 and 4, recovers on 5, and the stop asked on 6 ends the run.
  Wake wake;
  class FailingSource final : public manannan::SourcePlugin {
   public:
    explicit FailingSource(Wake& wake) : _wake(wake) {}
    std::string get_value() override {
      ++calls;
      if (calls == 6) _wake.stop();
      if (calls >= 2 && calls <= 4) throw std::runtime_error("source down");
      return "192.0.2.10";
    }
    int calls = 0;

   private:
    Wake& _wake;
  } source(wake);
  FakeRegistry dns;
  dns.values = {{"a.example.com", ""}};
  FakeClock clock;
  const auto start = clock.now();
  Service service(source, {{"dns", &dns}}, 5min, clock, logger);
  EXPECT_EQ(service.run(wake), 0);
  EXPECT_EQ(clock.deadlines, (std::vector<FakeClock::time_point>{start + 5min, start + 10min, start + 20min, start + 40min, start + 45min}));
  EXPECT_TRUE(logger->logged(manannan::loggers::ERROR, "source down; retrying in 10m"));
  EXPECT_TRUE(logger->logged(manannan::loggers::INFO, "the source recovered after 3 failures"));
}

TEST(Service, AReloadRetriesEverythingAtOnce) {
  auto logger = std::make_shared<RecordingLogger>();
  Wake wake;
  // The second cycle asks for a retry (the reload, from SIGHUP); the third asks to stop.
  class AskingSource final : public manannan::SourcePlugin {
   public:
    explicit AskingSource(Wake& wake) : _wake(wake) {}
    std::string get_value() override {
      ++calls;
      if (calls == 2) _wake.retry();
      if (calls == 3) _wake.stop();
      return "192.0.2.10";
    }
    int calls = 0;

   private:
    Wake& _wake;
  } source(wake);
  FlakyRegistry dns;
  FakeClock clock;
  const auto start = clock.now();
  Service service(source, {{"dns", &dns}}, 5min, clock, logger);
  EXPECT_EQ(service.run(wake), 0);
  // Cycles 1 (at 0) and 2 (at 5m) fail the record, which would then wait until
  // 15m; the retry asked for in cycle 2 makes cycle 3 try it at once.
  EXPECT_EQ(source.calls, 3);
  EXPECT_EQ(dns.lookups, 3);
  EXPECT_TRUE(logger->logged(manannan::loggers::INFO, "reload: retrying every record now"));
  EXPECT_EQ(clock.deadlines, (std::vector<FakeClock::time_point>{start + 5min}));
}

TEST(SystemClock, ReturnsAtOnceForADeadlineThatHasPassed) {
  SystemClock clock;
  Wake wake;
  const auto start = clock.now();
  clock.wait_until(start - 1s, wake);
  EXPECT_GE(clock.now(), start);
  EXPECT_LT(clock.now() - start, 1s);
}

TEST(SystemClock, ARequestEndsTheWait) {
  SystemClock clock;
  for (const bool stop : {true, false}) {
    Wake wake;
    const auto start = clock.now();
    std::thread asker([&] {
      std::this_thread::sleep_for(50ms);
      if (stop) {
        wake.stop();
      } else {
        wake.retry();
      }
    });
    clock.wait_until(start + 30s, wake);
    asker.join();
    EXPECT_LT(clock.now() - start, 10s);
    EXPECT_EQ(wake.stopping(), stop);
    EXPECT_EQ(wake.take_retry(), !stop);
    EXPECT_FALSE(wake.take_retry());  // taken once
  }
  // A request made before the wait still ends it.
  Wake early;
  early.stop();
  const auto start = clock.now();
  clock.wait_until(start + 30s, early);
  EXPECT_LT(clock.now() - start, 10s);
}

// A source with an IPv6 address too, and a registry keeping A and AAAA (ABI 3).
class DualSource final : public manannan::SourcePlugin {
 public:
  std::string get_value() override { return ipv4; }
  std::string get_ipv6_value() override {
    ++ipv6_calls;
    if (!ipv6_failure.empty()) throw std::runtime_error(ipv6_failure);
    return ipv6;
  }
  std::string ipv4 = "192.0.2.10";
  std::string ipv6 = "2001:db8::10";
  std::string ipv6_failure;
  int ipv6_calls = 0;
};

class DualRegistry final : public manannan::RegistryPlugin {
 public:
  std::vector<std::string> records() const override { return {"a.example.com", "v4only.example.com"}; }
  std::string get_value(const std::string& record) override { return a.at(record); }
  void set_value(const std::string& record, const std::string& value) override { a.at(record) = value; }
  std::vector<manannan::AddressFamily> families(const std::string& record) const override {
    if (record == "v4only.example.com") return {manannan::AddressFamily::ipv4};
    return {manannan::AddressFamily::ipv4, manannan::AddressFamily::ipv6};
  }
  std::string get_address(const std::string& record, manannan::AddressFamily family) override {
    return family == manannan::AddressFamily::ipv6 ? aaaa.at(record) : get_value(record);
  }
  void set_address(const std::string& record, manannan::AddressFamily family, const std::string& value) override {
    if (family == manannan::AddressFamily::ipv6) {
      aaaa.at(record) = value;
    } else {
      set_value(record, value);
    }
  }
  std::map<std::string, std::string> a{{"a.example.com", ""}, {"v4only.example.com", ""}};
  std::map<std::string, std::string> aaaa{{"a.example.com", ""}};
};

TEST(Service, KeepsAAndAaaaRecords) {
  auto logger = std::make_shared<RecordingLogger>();
  DualSource source;
  DualRegistry dns;
  FakeClock clock;
  Service service(source, {{"dns", &dns}}, 5min, clock, logger);
  EXPECT_EQ(service.reconcile(), 0u);
  EXPECT_EQ(dns.a["a.example.com"], "192.0.2.10");
  EXPECT_EQ(dns.a["v4only.example.com"], "192.0.2.10");
  EXPECT_EQ(dns.aaaa["a.example.com"], "2001:db8::10");
  EXPECT_TRUE(logger->logged(manannan::loggers::INFO, "set dns:a.example.com AAAA to 2001:db8::10"));
  EXPECT_TRUE(logger->logged(manannan::loggers::INFO, "set dns:a.example.com to 192.0.2.10"));
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "source IPv6 value is 2001:db8::10"));
  EXPECT_EQ(service.reconcile(), 0u);
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "dns:a.example.com AAAA is current: 2001:db8::10"));
}

TEST(Service, AaaaWaitsWithoutAnIpv6AddressAndFailsAlone) {
  auto logger = std::make_shared<RecordingLogger>();
  DualSource source;
  source.ipv6 = "";
  DualRegistry dns;
  dns.aaaa["a.example.com"] = "2001:db8::1";
  FakeClock clock;
  Service service(source, {{"dns", &dns}}, 5min, clock, logger);
  // No IPv6 address: the AAAA record is left as it is, and nothing fails.
  EXPECT_EQ(service.reconcile(), 0u);
  EXPECT_EQ(dns.aaaa["a.example.com"], "2001:db8::1");
  EXPECT_EQ(dns.a["a.example.com"], "192.0.2.10");
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "the source has no IPv6 address"));
  // The IPv6 lookup fails: only the AAAA record fails, and backs off.
  source.ipv6_failure = "no route";
  source.ipv4 = "192.0.2.20";
  EXPECT_EQ(service.reconcile(), 1u);
  EXPECT_EQ(dns.a["a.example.com"], "192.0.2.20");
  EXPECT_TRUE(logger->logged(manannan::loggers::ERROR, "dns:a.example.com AAAA: the source's IPv6 address: no route; retrying in 5m"));
  EXPECT_EQ(service.reconcile(), 0u);  // waiting for its retry
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "dns:a.example.com AAAA waits for its retry"));
  // A new address wakes it, and it recovers.
  source.ipv6_failure.clear();
  source.ipv6 = "2001:db8::20";
  EXPECT_EQ(service.reconcile(), 0u);
  EXPECT_EQ(dns.aaaa["a.example.com"], "2001:db8::20");
  EXPECT_TRUE(logger->logged(manannan::loggers::INFO, "dns:a.example.com AAAA recovered after 1 failures"));
}

TEST(Service, AsksForIpv6OnlyWhenARecordKeepsIt) {
  auto logger = std::make_shared<RecordingLogger>();
  DualSource source;
  FakeRegistry dns;  // ABI 2's interface: IPv4 alone
  dns.values = {{"a.example.com", ""}};
  FakeClock clock;
  Service service(source, {{"dns", &dns}}, 5min, clock, logger);
  EXPECT_EQ(service.reconcile(), 0u);
  EXPECT_EQ(source.ipv6_calls, 0);
  EXPECT_EQ(dns.values["a.example.com"], "192.0.2.10");
}

TEST(PluginInterface, Abi2RegistriesKeepIpv4Only) {
  FakeRegistry dns;
  dns.values = {{"a.example.com", "192.0.2.1"}};
  manannan::RegistryPlugin& plugin = dns;
  EXPECT_EQ(plugin.families("a.example.com"), (std::vector<manannan::AddressFamily>{manannan::AddressFamily::ipv4}));
  EXPECT_EQ(plugin.get_address("a.example.com", manannan::AddressFamily::ipv4), "192.0.2.1");
  plugin.set_address("a.example.com", manannan::AddressFamily::ipv4, "192.0.2.2");
  EXPECT_EQ(dns.values["a.example.com"], "192.0.2.2");
  EXPECT_THROW((void)plugin.get_address("a.example.com", manannan::AddressFamily::ipv6), std::logic_error);
  EXPECT_THROW(plugin.set_address("a.example.com", manannan::AddressFamily::ipv6, "2001:db8::1"), std::logic_error);
  FakeSource source;
  EXPECT_EQ(static_cast<manannan::SourcePlugin&>(source).get_ipv6_value(), "");
}

TEST(Service, ReportsWhatTheNodeObserves) {
  auto logger = std::make_shared<RecordingLogger>();
  DualSource source;
  FakeRegistry dns;  // keeps IPv4 alone: the observer asks for IPv6 all the same
  dns.values = {{"a.example.com", ""}};
  FakeClock clock;
  Service service(source, {{"dns", &dns}}, 5min, clock, logger);
  std::vector<std::pair<std::string, std::string>> observed;
  service.on_observed([&](const std::string& ipv4, const std::string& ipv6) { observed.emplace_back(ipv4, ipv6); });
  EXPECT_EQ(service.reconcile(), 0u);
  EXPECT_EQ(observed, (std::vector<std::pair<std::string, std::string>>{{"192.0.2.10", "2001:db8::10"}}));
  // An observer that fails is told of, and the records are kept all the same.
  service.on_observed([](const std::string&, const std::string&) { throw std::runtime_error("store refused"); });
  source.ipv4 = "192.0.2.20";
  EXPECT_EQ(service.reconcile(), 0u);
  EXPECT_EQ(dns.values["a.example.com"], "192.0.2.20");
  EXPECT_TRUE(logger->logged(manannan::loggers::WARN, "recording this node's address: store refused"));
}

TEST(Service, AReconfigureEndsTheRunWithoutAStop) {
  auto logger = std::make_shared<RecordingLogger>();
  Wake wake;
  FakeSource source;
  FakeRegistry dns;
  dns.values = {{"a.example.com", ""}};
  FakeClock clock;
  Service service(source, {{"dns", &dns}}, 5min, clock, logger);
  service.on_cycle([&] { wake.reconfigure(); });
  EXPECT_EQ(service.run(wake), 0);
  EXPECT_EQ(source.calls, 1);
  EXPECT_FALSE(logger->logged(manannan::loggers::INFO, "shutting down"));
  EXPECT_TRUE(wake.reconfiguring());
  EXPECT_TRUE(wake.take_reconfigure());
  EXPECT_FALSE(wake.take_reconfigure());  // taken once
  EXPECT_FALSE(wake.stopping());
  // The system clock's wait ends on one too.
  SystemClock system;
  wake.reconfigure();
  const auto start = system.now();
  system.wait_until(start + 30s, wake);
  EXPECT_LT(system.now() - start, 10s);
}

}  // namespace
