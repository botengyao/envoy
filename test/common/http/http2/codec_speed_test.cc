// Compares the CPU cost of the HTTP/2 codec on top of nghttp2 and oghttp2. Every benchmark takes
// the library as its first argument: 0 is nghttp2 and 1 is oghttp2.

#include <memory>
#include <string>
#include <vector>

#include "envoy/config/core/v3/protocol.pb.h"

#include "source/common/api/api_impl.h"
#include "source/common/buffer/buffer_impl.h"
#include "source/common/common/random_generator.h"
#include "source/common/event/libevent.h"
#include "source/common/http/header_map_impl.h"
#include "source/common/http/http2/codec_impl.h"
#include "source/common/http/utility.h"
#include "source/common/stats/isolated_store_impl.h"

#include "test/mocks/network/connection.h"
#include "test/mocks/server/overload_manager.h"
#include "test/test_common/simulated_time_system.h"
#include "test/test_common/utility.h"

#include "benchmark/benchmark.h"

using testing::NiceMock;

namespace Envoy {
namespace Http {
namespace Http2 {
namespace {

// The hot methods bypass gMock, which would otherwise dominate the profile.
class BenchmarkConnection : public NiceMock<Network::MockConnection> {
public:
  explicit BenchmarkConnection(Event::Dispatcher& dispatcher) : real_dispatcher_(dispatcher) {}

  // Network::Connection
  Event::Dispatcher& dispatcher() const override { return real_dispatcher_; }
  uint64_t id() const override { return 1; }
  State state() const override { return State::Open; }
  uint32_t bufferLimit() const override { return 1024 * 1024; }
  bool aboveHighWatermark() const override { return false; }
  void write(Buffer::Instance& data, bool) override { output_.move(data); }

  Buffer::OwnedImpl output_;

private:
  Event::Dispatcher& real_dispatcher_;
};

class BenchmarkRequestDecoder : public RequestDecoder {
public:
  struct Handle : public RequestDecoderHandle {
    explicit Handle(RequestDecoder& decoder) : decoder_(decoder) {}
    OptRef<RequestDecoder> get() override { return decoder_; }
    RequestDecoder& decoder_;
  };

  // Http::StreamDecoder
  void decodeData(Buffer::Instance& data, bool end_stream) override {
    bytes_ += data.length();
    data.drain(data.length());
    complete_ |= end_stream;
  }
  void decodeMetadata(MetadataMapPtr&&) override {}

  // Http::RequestDecoder
  void decodeHeaders(RequestHeaderMapSharedPtr&& headers, bool end_stream) override {
    headers_ = std::move(headers);
    complete_ |= end_stream;
  }
  void decodeTrailers(RequestTrailerMapPtr&&) override { complete_ = true; }
  void sendLocalReply(Code, absl::string_view, const std::function<void(ResponseHeaderMap&)>&,
                      const std::optional<Grpc::Status::GrpcStatus>, absl::string_view) override {
    PANIC("unexpected local reply");
  }
  StreamInfo::StreamInfo& streamInfo() override { PANIC("not used"); }
  AccessLog::InstanceSharedPtrVector accessLogHandlers() override { return {}; }
  RequestDecoderHandlePtr getRequestDecoderHandle() override {
    return std::make_unique<Handle>(*this);
  }

  RequestHeaderMapSharedPtr headers_;
  ResponseEncoder* encoder_{};
  uint64_t bytes_{};
  bool complete_{};
};

class BenchmarkResponseDecoder : public ResponseDecoder {
public:
  // Http::StreamDecoder
  void decodeData(Buffer::Instance& data, bool end_stream) override {
    bytes_ += data.length();
    data.drain(data.length());
    complete_ |= end_stream;
  }
  void decodeMetadata(MetadataMapPtr&&) override {}

  // Http::ResponseDecoder
  void decode1xxHeaders(ResponseHeaderMapPtr&&) override {}
  void decodeHeaders(ResponseHeaderMapPtr&& headers, bool end_stream) override {
    headers_ = std::move(headers);
    complete_ |= end_stream;
  }
  void decodeTrailers(ResponseTrailerMapPtr&&) override { complete_ = true; }
  void dumpState(std::ostream&, int) const override {}
  ResponseDecoderHandlePtr createResponseDecoderHandle() override { return nullptr; }

  ResponseHeaderMapPtr headers_;
  uint64_t bytes_{};
  bool complete_{};
};

// A client and a server codec joined by in-memory buffers.
class CodecPair : public ServerConnectionCallbacks {
public:
  explicit CodecPair(bool use_oghttp2)
      : api_(createApi(time_system_)), dispatcher_(api_->allocateDispatcher("benchmark")),
        client_connection_(*dispatcher_), server_connection_(*dispatcher_),
        stats_(CodecStats::atomicGet(stats_ptr_, *store_.rootScope())) {
    envoy::config::core::v3::Http2ProtocolOptions base;
    base.mutable_use_oghttp2_codec()->set_value(use_oghttp2);
    base.mutable_initial_stream_window_size()->set_value(16 * 1024 * 1024);
    base.mutable_initial_connection_window_size()->set_value(64 * 1024 * 1024);
    const auto options = ::Envoy::Http2::Utility::initializeAndValidateOptions(base).value();
    client_ = std::make_unique<ClientConnectionImpl>(client_connection_, client_callbacks_, stats_,
                                                     random_, options, 60, 100,
                                                     ProdNghttp2SessionFactory::get());
    server_ = std::make_unique<ServerConnectionImpl>(
        server_connection_, *this, stats_, random_, options, 60, 100,
        envoy::config::core::v3::HttpProtocolOptions::ALLOW, overload_manager_);
    exchange();
  }

  ~CodecPair() override { dispatcher_->clearDeferredDeleteList(); }

  // Http::ConnectionCallbacks
  void onGoAway(GoAwayErrorCode) override { PANIC("unexpected GOAWAY"); }

  // Http::ServerConnectionCallbacks
  RequestDecoder& newStream(ResponseEncoder& encoder, bool) override {
    BenchmarkRequestDecoder& decoder = *request_decoders_[next_request_decoder_++];
    decoder.encoder_ = &encoder;
    decoder.complete_ = false;
    return decoder;
  }

  void setStreams(uint32_t count) {
    request_decoders_.clear();
    response_decoders_.clear();
    for (uint32_t i = 0; i < count; ++i) {
      request_decoders_.push_back(std::make_unique<BenchmarkRequestDecoder>());
      response_decoders_.push_back(std::make_unique<BenchmarkResponseDecoder>());
    }
  }

  void toServer() { deliver(client_connection_.output_, *server_); }
  void toClient() { deliver(server_connection_.output_, *client_); }

  // Runs until neither side has bytes in flight.
  void exchange() {
    while (client_connection_.output_.length() > 0 || server_connection_.output_.length() > 0) {
      toServer();
      toClient();
    }
  }

  void finishRound() {
    exchange();
    dispatcher_->clearDeferredDeleteList();
    next_request_decoder_ = 0;
    for (uint32_t i = 0; i < request_decoders_.size(); ++i) {
      RELEASE_ASSERT(request_decoders_[i]->complete_ && response_decoders_[i]->complete_,
                     "stream did not complete");
      response_decoders_[i]->complete_ = false;
    }
  }

  struct ClientCallbacks : public ConnectionCallbacks {
    void onGoAway(GoAwayErrorCode) override { PANIC("unexpected GOAWAY"); }
  };

  Event::SimulatedTimeSystem time_system_;
  Api::ApiPtr api_;
  Event::DispatcherPtr dispatcher_;
  BenchmarkConnection client_connection_;
  BenchmarkConnection server_connection_;
  ClientCallbacks client_callbacks_;
  Stats::IsolatedStoreImpl store_;
  CodecStats::AtomicPtr stats_ptr_;
  CodecStats& stats_;
  Random::RandomGeneratorImpl random_;
  NiceMock<Server::MockOverloadManager> overload_manager_;
  std::vector<std::unique_ptr<BenchmarkRequestDecoder>> request_decoders_;
  std::vector<std::unique_ptr<BenchmarkResponseDecoder>> response_decoders_;
  uint32_t next_request_decoder_{};
  std::unique_ptr<ClientConnectionImpl> client_;
  std::unique_ptr<ServerConnectionImpl> server_;

private:
  static Api::ApiPtr createApi(Event::SimulatedTimeSystem& time_system) {
    if (!Event::Libevent::Global::initialized()) {
      Event::Libevent::Global::initialize();
    }
    return Api::createApiForTest(time_system);
  }

  static void deliver(Buffer::OwnedImpl& wire, ConnectionImpl& codec) {
    if (wire.length() == 0) {
      return;
    }
    // A socket read hands the codec 16 KiB slices that do not line up with the sender's slices.
    Buffer::OwnedImpl input;
    const uint64_t length = wire.length();
    auto reservation = input.reserveSingleSlice(length);
    wire.copyOut(0, length, reservation.slice().mem_);
    reservation.commit(length);
    wire.drain(length);
    const Status status = codec.dispatch(input);
    RELEASE_ASSERT(status.ok(), std::string(status.message()));
  }
};

// Values that change on every request defeat the HPACK dynamic table, as ids and paths do in
// production.
std::string uniqueId(uint64_t n) {
  return absl::StrCat("7f3d9b1c-52ae-4c0e-9d41-",
                      absl::Hex(n * 0x9E3779B97F4A7C15, absl::kZeroPad16));
}

RequestHeaderMapPtr requestHeaders(uint64_t n) {
  RequestHeaderMapPtr headers = RequestHeaderMapImpl::create();
  headers->setReferenceMethod(Headers::get().MethodValues.Post);
  headers->setReferenceScheme(Headers::get().SchemeValues.Https);
  headers->setHost("inventory.prod.example.com");
  headers->setPath(absl::StrCat("/v1/items/", n, "?region=us-east-1&verbose=true"));
  headers->setContentType("application/grpc");
  headers->setUserAgent("grpc-go/1.68.0");
  headers->setTE("trailers");
  headers->setRequestId(uniqueId(n));
  headers->setForwardedFor("10.24.118.7");
  headers->setForwardedProto("https");
  headers->setEnvoyExpectedRequestTimeoutMs(15000);
  headers->addCopy(LowerCaseString("traceparent"),
                   absl::StrCat("00-", uniqueId(n + 1), "-00f067aa0ba902b7-01"));
  headers->addCopy(LowerCaseString("authorization"),
                   "Bearer eyJhbGciOiJSUzI1NiIsImtpZCI6IjEifQ.eyJzdWIiOiJzcGlmZmU6Ly9leGFtcGxlLmNvb"
                   "S9ucy9wcm9kL3NhL2Zyb250ZW5kIiwiZXhwIjoxNzk4NzQwMDAwfQ.c2lnbmF0dXJl");
  return headers;
}

ResponseHeaderMapPtr responseHeaders(uint64_t n) {
  ResponseHeaderMapPtr headers = ResponseHeaderMapImpl::create();
  headers->setStatus(200);
  headers->setContentType("application/grpc");
  headers->setServer("envoy");
  headers->setDate("Thu, 31 Dec 2026 17:00:00 GMT");
  headers->setEnvoyUpstreamServiceTime(n % 97);
  headers->addCopy(LowerCaseString("grpc-accept-encoding"), "identity,deflate,gzip");
  headers->addCopy(LowerCaseString("x-request-id"), uniqueId(n));
  return headers;
}

// Args: library, concurrent streams, request body bytes, response body bytes, DATA writes per
// response, whether the response has trailers.
void codecRoundTrip(benchmark::State& state) {
  const uint32_t streams = state.range(1);
  const uint64_t request_bytes = state.range(2);
  const uint64_t response_bytes = state.range(3);
  const uint64_t writes = state.range(4);
  const bool trailers = state.range(5) != 0;

  CodecPair pair(state.range(0) != 0);
  pair.setStreams(streams);
  const std::string request_body(request_bytes, 'q');
  const std::string response_chunk(writes > 0 ? response_bytes / writes : 0, 'r');
  ResponseTrailerMapPtr response_trailers = ResponseTrailerMapImpl::create();
  response_trailers->setGrpcStatus(0);
  response_trailers->setGrpcMessage("");

  // Header maps are built outside of the measured loop.
  constexpr uint32_t DistinctRequests = 512;
  std::vector<RequestHeaderMapPtr> request_headers;
  std::vector<ResponseHeaderMapPtr> response_headers;
  for (uint32_t i = 0; i < DistinctRequests; ++i) {
    request_headers.push_back(requestHeaders(i));
    response_headers.push_back(responseHeaders(i));
  }

  uint64_t n = 0;
  for (auto _ : state) { // NOLINT
    for (uint32_t i = 0; i < streams; ++i) {
      RequestEncoder& encoder = pair.client_->newStream(*pair.response_decoders_[i]);
      const Status status =
          encoder.encodeHeaders(*request_headers[(n + i) % DistinctRequests], request_bytes == 0);
      RELEASE_ASSERT(status.ok(), "");
      if (request_bytes > 0) {
        Buffer::OwnedImpl body(request_body);
        encoder.encodeData(body, true);
      }
    }
    pair.exchange();
    for (uint32_t i = 0; i < streams; ++i) {
      pair.request_decoders_[i]->encoder_->encodeHeaders(
          *response_headers[(n + i) % DistinctRequests], writes == 0 && !trailers);
    }
    for (uint64_t write = 0; write < writes; ++write) {
      for (uint32_t i = 0; i < streams; ++i) {
        Buffer::OwnedImpl body(response_chunk);
        pair.request_decoders_[i]->encoder_->encodeData(body, write + 1 == writes && !trailers);
      }
    }
    if (trailers) {
      for (uint32_t i = 0; i < streams; ++i) {
        pair.request_decoders_[i]->encoder_->encodeTrailers(*response_trailers);
      }
    }
    pair.finishRound();
    n += streams;
  }
  state.SetItemsProcessed(state.iterations() * streams);
}

BENCHMARK(codecRoundTrip)
    ->ArgNames({"og", "streams", "req", "resp", "writes", "trailers"})
    // Headers only.
    ->ArgsProduct({{0, 1}, {1, 100}, {0}, {0}, {0}, {0}})
    // Unary gRPC.
    ->ArgsProduct({{0, 1}, {1, 100}, {256}, {1024}, {1}, {1}})
    // Streaming with small messages.
    ->ArgsProduct({{0, 1}, {10}, {256}, {6400}, {100}, {1}})
    // Bulk download.
    ->ArgsProduct({{0, 1}, {1}, {0}, {1048576}, {16}, {0}})
    // Bulk upload.
    ->ArgsProduct({{0, 1}, {1}, {1048576}, {0}, {0}, {0}});

} // namespace
} // namespace Http2
} // namespace Http
} // namespace Envoy
