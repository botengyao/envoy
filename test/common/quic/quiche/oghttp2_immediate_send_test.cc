#include <algorithm>
#include <cstdint>
#include <functional>
#include <limits>
#include <list>
#include <map>
#include <memory>
#include <random>
#include <string>
#include <utility>
#include <vector>

#include "absl/strings/str_cat.h"
#include "absl/types/span.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "quiche/http2/adapter/http2_adapter.h"
#include "quiche/http2/adapter/http2_protocol.h"
#include "quiche/http2/adapter/oghttp2_session.h"
#include "quiche/http2/adapter/recording_http2_visitor.h"
#include "quiche/http2/adapter/test_frame_sequence.h"
#include "quiche/http2/core/spdy_protocol.h"

namespace Envoy {
namespace {

using http2::adapter::Http2Adapter;
using http2::adapter::Http2StreamId;
using http2::adapter::OgHttp2Session;
using http2::adapter::Perspective;
using http2::adapter::test::RecordingHttp2Visitor;
using http2::adapter::test::ToHeaders;

using HeaderList = std::vector<std::pair<std::string, std::string>>;

// How the frames are written: either the session queues them and asks for data, or they are written
// right away whenever that is possible.
enum class Mode { Queued, Immediate };

// One side of a connection. Records what the session does and the bytes that it writes.
class Endpoint : public RecordingHttp2Visitor {
public:
  Endpoint(Perspective perspective, Mode mode) : mode_(mode) {
    OgHttp2Session::Options options;
    options.perspective = perspective;
    session_ = std::make_unique<OgHttp2Session>(*this, options);
  }

  Http2StreamId request(const HeaderList& headers, bool end_stream) {
    if (mode_ == Mode::Immediate) {
      Http2StreamId stream_id = 0;
      if (session_->SendRequest(views(headers), end_stream, this, stream_id)) {
        ++immediate_;
        return stream_id;
      }
    }
    const Http2StreamId stream_id =
        session_->SubmitRequest(ToHeaders(views(headers)), end_stream, this);
    EXPECT_EQ(0, session_->Send());
    return stream_id;
  }

  void response(Http2StreamId stream_id, const HeaderList& headers, bool end_stream) {
    if (mode_ == Mode::Immediate && session_->SendResponse(stream_id, views(headers), end_stream)) {
      ++immediate_;
      return;
    }
    EXPECT_EQ(0, session_->SubmitResponse(stream_id, ToHeaders(views(headers)), end_stream));
    EXPECT_EQ(0, session_->Send());
  }

  void data(Http2StreamId stream_id, const std::string& payload, bool end_stream) {
    Body& body = bodies_[stream_id];
    body.pending += payload;
    body.end_stream = end_stream;
    if (mode_ == Mode::Immediate) {
      while (!body.pending.empty() || end_stream) {
        const int64_t sent = session_->SendData(stream_id, body.pending.size(), end_stream);
        if (sent < 0) {
          break;
        }
        ++immediate_;
        if (body.pending.empty()) {
          return;
        }
      }
    }
    session_->ResumeStream(stream_id);
    EXPECT_EQ(0, session_->Send());
  }

  void trailers(Http2StreamId stream_id, const HeaderList& headers) {
    if (mode_ == Mode::Immediate && session_->SendTrailer(stream_id, views(headers))) {
      ++immediate_;
      return;
    }
    bodies_[stream_id].trailers = true;
    EXPECT_EQ(0, session_->SubmitTrailer(stream_id, ToHeaders(views(headers))));
    session_->ResumeStream(stream_id);
    EXPECT_EQ(0, session_->Send());
  }

  void receive(const std::string& bytes) {
    EXPECT_EQ(bytes.size(), session_->ProcessBytes(bytes));
    EXPECT_EQ(0, session_->Send());
  }

  std::string takeOutput() { return std::exchange(output_, {}); }

  // http2::adapter::Http2VisitorInterface
  int64_t OnReadyToSend(absl::string_view serialized) override {
    const size_t accepted = std::min(serialized.size(), write_limit_);
    output_.append(serialized.substr(0, accepted));
    if (on_write_ != nullptr) {
      on_write_();
    }
    return accepted == 0 ? kSendBlocked : static_cast<int64_t>(accepted);
  }
  int OnFrameSent(uint8_t frame_type, Http2StreamId stream_id, size_t length, uint8_t flags,
                  uint32_t error_code) override {
    const int result =
        RecordingHttp2Visitor::OnFrameSent(frame_type, stream_id, length, flags, error_code);
    return frame_sent_fails_ ? -1 : result;
  }
  DataFrameHeaderInfo OnReadyToSendDataForStream(Http2StreamId stream_id,
                                                 size_t max_length) override {
    const Body& body = bodies_[stream_id];
    if (body.pending.empty() && !body.end_stream && !body.trailers) {
      return {0, false, false};
    }
    const size_t length = std::min(body.pending.size(), max_length);
    const bool all = length == body.pending.size();
    return {static_cast<int64_t>(length), all && (body.end_stream || body.trailers),
            all && body.end_stream};
  }
  bool SendDataFrame(Http2StreamId stream_id, absl::string_view frame_header,
                     size_t payload_bytes) override {
    std::string& pending = bodies_[stream_id].pending;
    EXPECT_LE(payload_bytes, pending.size());
    absl::StrAppend(&output_, frame_header, absl::string_view(pending).substr(0, payload_bytes));
    pending.erase(0, payload_bytes);
    if (on_write_ != nullptr) {
      on_write_();
    }
    return RecordingHttp2Visitor::SendDataFrame(stream_id, frame_header, payload_bytes);
  }

  bool OnDataForStream(Http2StreamId stream_id, absl::string_view data) override {
    session_->Consume(stream_id, data.size());
    return RecordingHttp2Visitor::OnDataForStream(stream_id, data);
  }

  static std::vector<Http2Adapter::HeaderView> views(const HeaderList& headers) {
    return {headers.begin(), headers.end()};
  }

  const Mode mode_;
  std::unique_ptr<OgHttp2Session> session_;
  size_t write_limit_{std::numeric_limits<size_t>::max()};
  // Runs while a frame is being written, like the watermark callbacks of a connection.
  std::function<void()> on_write_;
  bool frame_sent_fails_{false};
  // The number of frames that did not go through the queue.
  int immediate_{0};

private:
  struct Body {
    std::string pending;
    bool end_stream{false};
    bool trailers{false};
  };
  std::map<Http2StreamId, Body> bodies_;
  std::string output_;
};

// Everything that an observer can see of a connection.
struct Transcript {
  std::vector<std::string> client_output;
  std::vector<std::string> server_output;
  std::list<std::string> client_events;
  std::list<std::string> server_events;
  int immediate{0};
};

// Runs a random but reproducible conversation between a client and a server.
Transcript converse(Mode mode, uint32_t seed) {
  Endpoint client(Perspective::kClient, mode);
  Endpoint server(Perspective::kServer, mode);
  Transcript transcript;
  std::mt19937 rng(seed);
  const auto deliver = [&] {
    for (int i = 0; i < 4; ++i) {
      transcript.client_output.push_back(client.takeOutput());
      server.receive(transcript.client_output.back());
      transcript.server_output.push_back(server.takeOutput());
      client.receive(transcript.server_output.back());
    }
  };
  deliver();

  struct Exchange {
    Http2StreamId id;
    bool request_done;
    bool response_started;
    bool response_done;
  };
  std::vector<Exchange> exchanges;
  const auto payload = [&] { return std::string(rng() % (rng() % 20 == 0 ? 60000 : 200), 'x'); };
  for (int step = 0; step < 400; ++step) {
    const bool end_stream = rng() % 3 == 0;
    if (exchanges.size() < 4 && rng() % 4 == 0) {
      const bool large_headers = rng() % 30 == 0;
      const HeaderList headers = {{":method", "POST"},
                                  {":scheme", "https"},
                                  {":authority", "example.com"},
                                  {":path", absl::StrCat("/", step)},
                                  // Together more than one frame can have.
                                  {"x-long", std::string(large_headers ? 10000 : 10, 'v')},
                                  {"x-long-2", std::string(large_headers ? 10000 : 10, 'w')}};
      exchanges.push_back({client.request(headers, end_stream), end_stream, false, false});
    } else if (!exchanges.empty()) {
      Exchange& exchange = exchanges[rng() % exchanges.size()];
      const bool trailers = rng() % 5 == 0;
      const HeaderList trailing = {{"grpc-status", absl::StrCat(rng() % 17)}};
      if (rng() % 2 == 0) {
        if (!exchange.request_done) {
          trailers ? client.trailers(exchange.id, trailing)
                   : client.data(exchange.id, payload(), end_stream);
          exchange.request_done = trailers || end_stream;
        }
      } else if (!exchange.response_started) {
        deliver();
        server.response(exchange.id, {{":status", "200"}, {"x-step", absl::StrCat(step)}},
                        end_stream);
        exchange.response_started = true;
        exchange.response_done = end_stream;
      } else if (!exchange.response_done) {
        trailers ? server.trailers(exchange.id, trailing)
                 : server.data(exchange.id, payload(), end_stream);
        exchange.response_done = trailers || end_stream;
      }
    }
    switch (rng() % 12) {
    case 0:
      // Stays in the queue until something else is sent.
      client.session_->EnqueueFrame(std::make_unique<spdy::SpdyPingIR>(step));
      break;
    case 1:
    case 2:
    case 3:
      deliver();
      break;
    default:
      break;
    }
    exchanges.erase(std::remove_if(exchanges.begin(), exchanges.end(),
                                   [](const Exchange& exchange) {
                                     return exchange.request_done && exchange.response_done;
                                   }),
                    exchanges.end());
  }
  deliver();
  transcript.client_events = client.GetEventSequence();
  transcript.server_events = server.GetEventSequence();
  transcript.immediate = client.immediate_ + server.immediate_;
  return transcript;
}

// Writing frames right away must not make a difference for anyone else.
TEST(OgHttp2ImmediateSendTest, SameAsQueued) {
  int immediate = 0;
  for (uint32_t seed = 1; seed <= 100; ++seed) {
    SCOPED_TRACE(seed);
    const Transcript queued = converse(Mode::Queued, seed);
    const Transcript sent = converse(Mode::Immediate, seed);
    ASSERT_EQ(queued.client_output, sent.client_output);
    ASSERT_EQ(queued.server_output, sent.server_output);
    ASSERT_EQ(queued.client_events, sent.client_events);
    ASSERT_EQ(queued.server_events, sent.server_events);
    EXPECT_EQ(0, queued.immediate);
    immediate += sent.immediate;
  }
  EXPECT_GT(immediate, 5000);
}

// A client and a server that have exchanged their settings and one request.
class OgHttp2ImmediateSendFailureTest : public testing::Test {
public:
  OgHttp2ImmediateSendFailureTest()
      : client_(Perspective::kClient, Mode::Immediate),
        server_(Perspective::kServer, Mode::Immediate) {
    deliver();
    stream_id_ = client_.request(RequestHeaders, false);
    deliver();
    server_.response(stream_id_, ResponseHeaders, false);
    deliver();
    client_.Clear();
    server_.Clear();
  }

  void deliver() {
    for (int i = 0; i < 3; ++i) {
      server_.receive(client_.takeOutput());
      client_.receive(server_.takeOutput());
    }
  }

  // No frame can be sent, and the attempt does not leave any traces.
  void expectFailures(Endpoint& endpoint) {
    endpoint.Clear();
    Http2StreamId stream_id = 0;
    EXPECT_FALSE(
        endpoint.session_->SendRequest(Endpoint::views(RequestHeaders), true, nullptr, stream_id));
    EXPECT_EQ(0, stream_id);
    EXPECT_FALSE(
        endpoint.session_->SendResponse(stream_id_, Endpoint::views(ResponseHeaders), true));
    EXPECT_FALSE(endpoint.session_->SendTrailer(stream_id_, Endpoint::views(Trailers)));
    EXPECT_LT(endpoint.session_->SendData(stream_id_, 0, true), 0);
    EXPECT_TRUE(endpoint.GetEventSequence().empty());
    EXPECT_EQ("", endpoint.takeOutput());
  }

  // Frames can be sent.
  void expectSuccess(Endpoint& endpoint) {
    const int before = endpoint.immediate_;
    endpoint.data(stream_id_, "body", false);
    EXPECT_EQ(before + 1, endpoint.immediate_);
  }

  const HeaderList RequestHeaders = {
      {":method", "POST"}, {":scheme", "https"}, {":authority", "example.com"}, {":path", "/"}};
  const HeaderList ResponseHeaders = {{":status", "200"}};
  const HeaderList Trailers = {{"grpc-status", "0"}};
  Endpoint client_;
  Endpoint server_;
  Http2StreamId stream_id_{};
};

TEST_F(OgHttp2ImmediateSendFailureTest, BeforePreface) {
  Endpoint client(Perspective::kClient, Mode::Immediate);
  expectFailures(client);
  EXPECT_EQ(1, client.request(RequestHeaders, true));
  EXPECT_EQ(0, client.immediate_);
}

TEST_F(OgHttp2ImmediateSendFailureTest, OtherFramesAreQueued) {
  client_.session_->EnqueueFrame(std::make_unique<spdy::SpdyPingIR>(1));
  expectFailures(client_);
  EXPECT_EQ(0, client_.session_->Send());
  client_.takeOutput();
  expectSuccess(client_);
}

TEST_F(OgHttp2ImmediateSendFailureTest, WriteIsBlocked) {
  // The rest of the frame is sent before anything else.
  client_.write_limit_ = 10;
  const std::string path = absl::StrCat("/", std::string(200, 'p'));
  HeaderList headers = RequestHeaders;
  headers.back().second = path;
  Http2StreamId stream_id = 0;
  EXPECT_TRUE(client_.session_->SendRequest(Endpoint::views(headers), true, nullptr, stream_id));
  EXPECT_EQ(3, stream_id);
  std::string output = client_.takeOutput();
  EXPECT_EQ(10, output.size());
  client_.write_limit_ = 0;
  expectFailures(client_);

  client_.write_limit_ = std::numeric_limits<size_t>::max();
  EXPECT_EQ(0, client_.session_->Send());
  server_.Clear();
  server_.receive(output + client_.takeOutput());
  EXPECT_THAT(server_.GetEventSequence(),
              testing::Contains(absl::StrCat("OnHeaderForStream 3 :path ", path)));
}

TEST_F(OgHttp2ImmediateSendFailureTest, UnknownStream) {
  EXPECT_FALSE(server_.session_->SendResponse(7, Endpoint::views(ResponseHeaders), true));
  EXPECT_FALSE(server_.session_->SendTrailer(7, Endpoint::views(Trailers)));
  EXPECT_LT(server_.session_->SendData(7, 5, false), 0);
}

TEST_F(OgHttp2ImmediateSendFailureTest, StreamHasEnded) {
  client_.data(stream_id_, "body", true);
  EXPECT_LT(client_.session_->SendData(stream_id_, 5, false), 0);
  EXPECT_FALSE(client_.session_->SendTrailer(stream_id_, Endpoint::views(Trailers)));
}

TEST_F(OgHttp2ImmediateSendFailureTest, StreamWasReset) {
  client_.session_->EnqueueFrame(
      std::make_unique<spdy::SpdyRstStreamIR>(stream_id_, spdy::SpdyErrorCode::ERROR_CODE_CANCEL));
  expectFailures(client_);
  EXPECT_EQ(0, client_.session_->Send());
  client_.takeOutput();
  EXPECT_LT(client_.session_->SendData(stream_id_, 5, false), 0);
}

TEST_F(OgHttp2ImmediateSendFailureTest, FlowControl) {
  // The frame is as large as the window allows, and then the stream has to wait.
  const std::string body(70000, 'b');
  client_.data(stream_id_, body, true);
  EXPECT_EQ(0, client_.session_->GetStreamSendWindowSize(stream_id_));
  EXPECT_LT(client_.session_->SendData(stream_id_, 5, false), 0);

  deliver();
  std::string received;
  for (const std::string& event : server_.GetEventSequence()) {
    const std::string prefix = absl::StrCat("OnDataForStream ", stream_id_, " ");
    if (event.compare(0, prefix.size(), prefix) == 0) {
      received += event.substr(prefix.size());
    }
  }
  EXPECT_EQ(body, received);
}

TEST_F(OgHttp2ImmediateSendFailureTest, StreamLimit) {
  server_.session_->SubmitSettings({{http2::adapter::MAX_CONCURRENT_STREAMS, 1}});
  EXPECT_EQ(0, server_.session_->Send());
  deliver();
  Http2StreamId stream_id = 0;
  EXPECT_FALSE(
      client_.session_->SendRequest(Endpoint::views(RequestHeaders), true, nullptr, stream_id));
  expectSuccess(client_);
}

// The peer has sent an invalid frame for the stream before it exists.
TEST_F(OgHttp2ImmediateSendFailureTest, NextStreamWasReset) {
  const uint8_t empty_window_update[] = {0, 0, 4, 8, 0, 0, 0, 0, 3, 0, 0, 0, 0};
  client_.receive(std::string(std::begin(empty_window_update), std::end(empty_window_update)));
  client_.takeOutput();
  Http2StreamId stream_id = 0;
  EXPECT_FALSE(
      client_.session_->SendRequest(Endpoint::views(RequestHeaders), true, nullptr, stream_id));
  // The request is not written at all.
  EXPECT_EQ(3, client_.request(RequestHeaders, true));
  EXPECT_EQ("", client_.takeOutput());
  EXPECT_EQ(5, client_.request(RequestHeaders, true));
  EXPECT_NE("", client_.takeOutput());
}

// Callbacks may start many streams while a frame is being written.
TEST_F(OgHttp2ImmediateSendFailureTest, StreamsAreCreatedDuringCall) {
  const auto create_streams = [this]() {
    for (int i = 0; i < 20; ++i) {
      client_.session_->SubmitRequest(ToHeaders(Endpoint::views(RequestHeaders)), true, nullptr);
    }
  };
  client_.on_write_ = create_streams;
  Http2StreamId stream_id = 0;
  EXPECT_TRUE(
      client_.session_->SendRequest(Endpoint::views(RequestHeaders), false, nullptr, stream_id));
  client_.on_write_ = nullptr;
  EXPECT_EQ(3, stream_id);
  EXPECT_EQ(0, client_.session_->Send());

  client_.on_write_ = create_streams;
  client_.data(stream_id_, "body", false);
  client_.on_write_ = nullptr;
  EXPECT_EQ(0, client_.session_->Send());
  EXPECT_EQ(http2::adapter::kInitialFlowControlWindowSize - 4,
            client_.session_->GetStreamSendWindowSize(stream_id_));
  deliver();
  EXPECT_THAT(server_.GetEventSequence(),
              testing::Contains(absl::StrCat("OnDataForStream ", stream_id_, " body")));
  EXPECT_THAT(server_.GetEventSequence(), testing::Contains("OnEndStream 83"));
}

// The session cannot be used any more, as if the frame had been queued.
TEST_F(OgHttp2ImmediateSendFailureTest, VisitorFails) {
  client_.frame_sent_fails_ = true;
  EXPECT_LE(0, client_.session_->SendData(stream_id_, 0, true));
  client_.takeOutput();
  EXPECT_NE(0, client_.session_->Send());
  EXPECT_EQ("", client_.takeOutput());

  server_.frame_sent_fails_ = true;
  EXPECT_TRUE(server_.session_->SendTrailer(stream_id_, Endpoint::views(Trailers)));
  server_.takeOutput();
  EXPECT_NE(0, server_.session_->Send());
  EXPECT_EQ("", server_.takeOutput());
}

TEST_F(OgHttp2ImmediateSendFailureTest, GoAway) {
  server_.session_->SubmitGoAway(stream_id_, http2::adapter::Http2ErrorCode::HTTP2_NO_ERROR, "");
  EXPECT_EQ(0, server_.session_->Send());
  deliver();
  expectFailures(client_);
}

} // namespace
} // namespace Envoy
