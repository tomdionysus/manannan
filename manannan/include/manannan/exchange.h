//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// One HTTP exchange through Dannan's Requester port, waited for. The service
// calls its sources and registries on its own thread, which may wait; the
// exchange itself runs on the executor's threads, which never do. And
// Dannan's http::Client as that port, until Client derives from it.
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <utility>

#include "dannan/dns/resolver.h"
#include "dannan/http/client.h"
#include "dannan/http/requester.h"

namespace manannan {

using HttpOutcome = dannan::contract::Outcome<dannan::http::ClientResponse>;

// Sends `request` and waits for its outcome. Must not be called on one of
// the executor's threads: it would wait on itself.
inline HttpOutcome exchange(dannan::http::Requester& http, const boost::asio::any_io_executor& executor, dannan::http::ClientRequest request,
                            std::chrono::milliseconds deadline) {
  auto promise = std::make_shared<std::promise<HttpOutcome>>();
  auto outcome = promise->get_future();
  http.send(std::move(request), deadline, executor, [promise](HttpOutcome done) { promise->set_value(std::move(done)); });
  return outcome.get();
}

// Dannan's http::Client as the Requester port: the adapter the root builds
// for each external system's connection.
class ClientRequester final : public dannan::http::Requester {
 public:
  // `names` looks the hosts up and `time` keeps the deadlines; both must outlive this.
  ClientRequester(boost::asio::any_io_executor executor, dannan::dns::Resolver& names, dannan::http::ClientOptions options,
                  const dannan::contract::TimeSource& time)
      : _client(std::move(executor), names, std::move(options), &time) {}

  void send(dannan::http::ClientRequest request, std::chrono::milliseconds deadline, boost::asio::any_io_executor executor,
            std::function<void(HttpOutcome)> done) override {
    _client.send(std::move(request), deadline, std::move(executor), std::move(done));
  }

 private:
  dannan::http::Client _client;
};

}  // namespace manannan
