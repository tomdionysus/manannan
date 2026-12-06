//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// A fake of Dannan's HTTP Requester port: each request answered by the
// test's function, posted to the caller's executor as the real client posts
// it, and kept with its deadline for the test to read.
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <chrono>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "dannan/http/requester.h"

namespace manannan::test {

using HttpAnswer = dannan::contract::Outcome<dannan::http::ClientResponse>;

// An answer with `status` and `body`.
inline HttpAnswer respond(unsigned status, std::string body) {
  dannan::http::ClientResponse response;
  response.status = status;
  response.body = std::move(body);
  return HttpAnswer::success(std::move(response));
}

class FakeRequester final : public dannan::http::Requester {
 public:
  using Answer = std::function<HttpAnswer(const dannan::http::ClientRequest&)>;

  explicit FakeRequester(Answer answer) : _answer(std::move(answer)) {}

  void send(dannan::http::ClientRequest request, std::chrono::milliseconds deadline, boost::asio::any_io_executor executor,
            std::function<void(HttpAnswer)> done) override {
    auto outcome = _answer(request);
    {
      std::lock_guard lock(_mutex);
      _requests.push_back(std::move(request));
      _deadlines.push_back(deadline);
    }
    boost::asio::post(executor, [done = std::move(done), outcome = std::move(outcome)]() mutable { done(std::move(outcome)); });
  }

  std::vector<dannan::http::ClientRequest> requests() const {
    std::lock_guard lock(_mutex);
    return _requests;
  }

  std::vector<std::chrono::milliseconds> deadlines() const {
    std::lock_guard lock(_mutex);
    return _deadlines;
  }

 private:
  Answer _answer;
  mutable std::mutex _mutex;
  std::vector<dannan::http::ClientRequest> _requests;
  std::vector<std::chrono::milliseconds> _deadlines;
};

// A thread of its own for the answers, running an io_context (Dannan's
// client connects only on one): the code under test waits on the test's thread.
class AnswerThread {
 public:
  AnswerThread() : _thread([this] { _io.run(); }) {}
  ~AnswerThread() {
    _work.reset();
    _io.stop();
    _thread.join();
  }
  AnswerThread(const AnswerThread&) = delete;
  AnswerThread& operator=(const AnswerThread&) = delete;

  boost::asio::any_io_executor executor() { return _io.get_executor(); }

 private:
  boost::asio::io_context _io;
  boost::asio::executor_work_guard<boost::asio::io_context::executor_type> _work = boost::asio::make_work_guard(_io);
  std::thread _thread;
};

}  // namespace manannan::test
