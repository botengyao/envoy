// Compares the CPU cost of the HTTP/2 codec on top of nghttp2 and oghttp2. Every benchmark takes
// the library as its first argument: 0 is nghttp2 and 1 is oghttp2.

#include <iterator>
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
  CodecPair(bool use_oghttp2, uint32_t window)
      : api_(createApi(time_system_)), dispatcher_(api_->allocateDispatcher("benchmark")),
        client_connection_(*dispatcher_), server_connection_(*dispatcher_),
        stats_(CodecStats::atomicGet(stats_ptr_, *store_.rootScope())) {
    envoy::config::core::v3::Http2ProtocolOptions base;
    base.mutable_use_oghttp2_codec()->set_value(use_oghttp2);
    base.mutable_initial_stream_window_size()->set_value(window);
    base.mutable_initial_connection_window_size()->set_value(4 * window);
    options_ = ::Envoy::Http2::Utility::initializeAndValidateOptions(base).value();
    reconnect();
  }

  // Replaces both codecs, which includes the connection preface and the SETTINGS exchange.
  void reconnect() {
    client_.reset();
    server_.reset();
    client_connection_.output_.drain(client_connection_.output_.length());
    server_connection_.output_.drain(server_connection_.output_.length());
    client_ = std::make_unique<ClientConnectionImpl>(client_connection_, client_callbacks_, stats_,
                                                     random_, options_, 60, 100,
                                                     ProdNghttp2SessionFactory::get());
    server_ = std::make_unique<ServerConnectionImpl>(
        server_connection_, *this, stats_, random_, options_, 60, 100,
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
  uint64_t wire_bytes_{};
  envoy::config::core::v3::Http2ProtocolOptions options_;
  std::unique_ptr<ClientConnectionImpl> client_;
  std::unique_ptr<ServerConnectionImpl> server_;

private:
  static Api::ApiPtr createApi(Event::SimulatedTimeSystem& time_system) {
    if (!Event::Libevent::Global::initialized()) {
      Event::Libevent::Global::initialize();
    }
    return Api::createApiForTest(time_system);
  }

  void deliver(Buffer::OwnedImpl& wire, ConnectionImpl& codec) {
    if (wire.length() == 0) {
      return;
    }
    // Copy as a socket would, so that the receiver does not reuse the sender's slices.
    Buffer::OwnedImpl input;
    const uint64_t length = wire.length();
    wire_bytes_ += length;
    auto reservation = input.reserveSingleSlice(length);
    wire.copyOut(0, length, reservation.slice().mem_);
    reservation.commit(length);
    wire.drain(length);
    const Status status = codec.dispatch(input);
    RELEASE_ASSERT(status.ok(), std::string(status.message()));
  }
};

using HeaderList = std::vector<std::pair<std::string, std::string>>;

// Values that change on every request defeat the HPACK dynamic table, as ids do in production.
std::string uniqueId(uint64_t n) {
  return absl::StrCat("7f3d9b1c-52ae-4c0e-9d41-",
                      absl::Hex(n * 0x9E3779B97F4A7C15, absl::kZeroPad16));
}

// Alphanumeric characters without repetition, so that the cost of Huffman coding is realistic.
std::string randomText(uint64_t seed, size_t size) {
  constexpr absl::string_view Alphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  std::string text;
  for (size_t i = 0; i < size; ++i) {
    seed = seed * 6364136223846793005 + 1442695040888963407;
    text.push_back(Alphabet[(seed >> 33) % Alphabet.size()]);
  }
  return text;
}

HeaderList minimalRequest(uint64_t) { return {}; }

HeaderList grpcRequest(uint64_t n) {
  return {{"content-type", "application/grpc"},
          {"user-agent", "grpc-go/1.68.0"},
          {"te", "trailers"},
          {"x-request-id", uniqueId(n)},
          {"x-forwarded-for", "10.24.118.7"},
          {"x-forwarded-proto", "https"},
          {"x-envoy-expected-rq-timeout-ms", "15000"},
          {"traceparent", absl::StrCat("00-", uniqueId(n + 1), "-00f067aa0ba902b7-01")},
          {"authorization", absl::StrCat("Bearer ", randomText(1, 160))}};
}

HeaderList browserRequest(uint64_t n) {
  return {{"user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                         "(KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"},
          {"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,"
                     "image/webp,image/apng,*/*;q=0.8"},
          {"accept-encoding", "gzip, deflate, br, zstd"},
          {"accept-language", "en-US,en;q=0.9"},
          {"cookie", absl::StrCat("session=", randomText(2, 400), "; prefs=", randomText(3, 300))},
          {"sec-ch-ua", "\"Chromium\";v=\"143\", \"Not A(Brand\";v=\"24\""},
          {"sec-ch-ua-mobile", "?0"},
          {"sec-ch-ua-platform", "\"macOS\""},
          {"sec-fetch-dest", "document"},
          {"sec-fetch-mode", "navigate"},
          {"sec-fetch-site", "same-origin"},
          {"referer", absl::StrCat("https://shop.example.com/category/", n % 37)},
          {"x-request-id", uniqueId(n)}};
}

HeaderList browserResponse(uint64_t n) {
  return {{"content-type", "text/html; charset=utf-8"},
          {"cache-control", "private, max-age=0, must-revalidate"},
          {"etag", absl::StrCat("\"", uniqueId(n), "\"")},
          {"last-modified", "Thu, 31 Dec 2026 16:00:00 GMT"},
          {"vary", "Accept-Encoding, Cookie"},
          {"strict-transport-security", "max-age=63072000; includeSubDomains; preload"},
          {"content-security-policy",
           absl::StrCat("default-src 'self'; script-src ", randomText(4, 200))},
          {"set-cookie", absl::StrCat("session=", uniqueId(n), "; Path=/; Secure; HttpOnly")},
          {"set-cookie", absl::StrCat("seen=", n, "; Path=/; Secure")},
          {"x-content-type-options", "nosniff"},
          {"x-frame-options", "SAMEORIGIN"}};
}

// https://github.com/envoyproxy/envoy/issues/40070: the only extra header is a 4 KB user agent,
// which does not fit into the default HPACK table.
HeaderList oversizedUserAgentRequest(uint64_t) {
  return {{"content-type", "application/grpc"},
          {"te", "trailers"},
          {"user-agent", randomText(5, 4096)}};
}

// The working set of one request exceeds the default HPACK table, so every field is evicted before
// it repeats.
HeaderList manyHeaders(uint64_t) {
  HeaderList headers;
  for (uint64_t i = 0; i < 50; ++i) {
    headers.push_back({absl::StrCat("x-custom-header-", i), randomText(100 + i, 128)});
  }
  return headers;
}

HeaderList apiResponse(uint64_t n) {
  return {{"content-type", "application/grpc"},
          {"server", "envoy"},
          {"date", "Thu, 31 Dec 2026 17:00:00 GMT"},
          {"x-envoy-upstream-service-time", absl::StrCat(n % 97)},
          {"grpc-accept-encoding", "identity,deflate,gzip"},
          {"x-request-id", uniqueId(n)}};
}

struct Pattern {
  const char* name;
  HeaderList (*request_headers)(uint64_t);
  HeaderList (*response_headers)(uint64_t);
  uint32_t streams;
  uint64_t request_bytes;
  uint64_t request_writes;
  uint64_t response_bytes;
  uint64_t response_writes;
  bool trailers;
  // The initial window of a stream. The connection window is four times as large.
  uint32_t window;
  // The number of rounds before the connection is replaced, 0 for never.
  uint32_t rounds_per_connection;
};

constexpr uint32_t LargeWindow = 16 * 1024 * 1024;

constexpr Pattern Patterns[] = {
    // A health check or a cache hit.
    {"minimal", minimalRequest, minimalRequest, 1, 0, 0, 0, 0, false, LargeWindow, 0},
    {"headers", grpcRequest, apiResponse, 1, 0, 0, 0, 0, false, LargeWindow, 0},
    {"headers_100_streams", grpcRequest, apiResponse, 100, 0, 0, 0, 0, false, LargeWindow, 0},
    {"unary", grpcRequest, apiResponse, 1, 256, 1, 1024, 1, true, LargeWindow, 0},
    {"unary_100_streams", grpcRequest, apiResponse, 100, 256, 1, 1024, 1, true, LargeWindow, 0},
    {"browser", browserRequest, browserResponse, 6, 0, 0, 30000, 2, false, LargeWindow, 0},
    {"issue_40070", oversizedUserAgentRequest, apiResponse, 1, 5120, 1, 5120, 1, true, LargeWindow,
     0},
    {"many_headers", manyHeaders, manyHeaders, 1, 0, 0, 0, 0, false, LargeWindow, 0},
    // Server-sent events or tokens of a model.
    {"server_stream", grpcRequest, apiResponse, 10, 256, 1, 6400, 100, true, LargeWindow, 0},
    {"client_stream", grpcRequest, apiResponse, 10, 6400, 100, 64, 1, true, LargeWindow, 0},
    {"download", grpcRequest, apiResponse, 1, 0, 0, 1048576, 16, false, LargeWindow, 0},
    {"upload", grpcRequest, apiResponse, 1, 1048576, 16, 0, 0, false, LargeWindow, 0},
    // The sender runs out of window about 16 times.
    {"download_64k_window", grpcRequest, apiResponse, 1, 0, 0, 1048576, 16, false, 65535, 0},
    {"new_connections", grpcRequest, apiResponse, 1, 256, 1, 1024, 1, true, LargeWindow, 1},
};

// Args: library, index into Patterns.
void codecRoundTrip(benchmark::State& state) {
  const bool use_oghttp2 = state.range(0) != 0;
  const Pattern& pattern = Patterns[state.range(1)];
  state.SetLabel(pattern.name);
  const bool request_ends_with_headers = pattern.request_writes == 0;
  const bool response_ends_with_headers = pattern.response_writes == 0 && !pattern.trailers;
  const std::string request_chunk(
      request_ends_with_headers ? 0 : pattern.request_bytes / pattern.request_writes, 'q');
  const std::string response_chunk(
      pattern.response_writes == 0 ? 0 : pattern.response_bytes / pattern.response_writes, 'r');
  ResponseTrailerMapPtr response_trailers = ResponseTrailerMapImpl::create();
  response_trailers->setGrpcStatus(0);
  response_trailers->setGrpcMessage("");

  // Header maps are built outside of the measured loop.
  constexpr uint32_t DistinctRequests = 512;
  std::vector<RequestHeaderMapPtr> request_headers;
  std::vector<ResponseHeaderMapPtr> response_headers;
  for (uint32_t i = 0; i < DistinctRequests; ++i) {
    RequestHeaderMapPtr request = RequestHeaderMapImpl::create();
    request->setReferenceMethod(Headers::get().MethodValues.Post);
    request->setReferenceScheme(Headers::get().SchemeValues.Https);
    request->setHost("inventory.prod.example.com");
    request->setPath(absl::StrCat("/v1/items/", i, "?region=us-east-1&verbose=true"));
    for (const auto& [name, value] : pattern.request_headers(i)) {
      request->addCopy(LowerCaseString(name), value);
    }
    request_headers.push_back(std::move(request));
    ResponseHeaderMapPtr response = ResponseHeaderMapImpl::create();
    response->setStatus(200);
    for (const auto& [name, value] : pattern.response_headers(i)) {
      response->addCopy(LowerCaseString(name), value);
    }
    response_headers.push_back(std::move(response));
  }

  auto pair = std::make_unique<CodecPair>(use_oghttp2, pattern.window);
  pair->setStreams(pattern.streams);
  uint64_t n = 0;
  uint64_t round = 0;
  std::vector<RequestEncoder*> encoders(pattern.streams);
  for (auto _ : state) { // NOLINT
    if (pattern.rounds_per_connection > 0 && round++ % pattern.rounds_per_connection == 0) {
      pair->reconnect();
    }
    for (uint32_t i = 0; i < pattern.streams; ++i) {
      encoders[i] = &pair->client_->newStream(*pair->response_decoders_[i]);
      const Status status = encoders[i]->encodeHeaders(*request_headers[(n + i) % DistinctRequests],
                                                       request_ends_with_headers);
      RELEASE_ASSERT(status.ok(), "");
    }
    for (uint64_t write = 0; write < pattern.request_writes; ++write) {
      for (uint32_t i = 0; i < pattern.streams; ++i) {
        Buffer::OwnedImpl body(request_chunk);
        encoders[i]->encodeData(body, write + 1 == pattern.request_writes);
      }
    }
    pair->exchange();
    for (uint32_t i = 0; i < pattern.streams; ++i) {
      pair->request_decoders_[i]->encoder_->encodeHeaders(
          *response_headers[(n + i) % DistinctRequests], response_ends_with_headers);
    }
    for (uint64_t write = 0; write < pattern.response_writes; ++write) {
      for (uint32_t i = 0; i < pattern.streams; ++i) {
        Buffer::OwnedImpl body(response_chunk);
        pair->request_decoders_[i]->encoder_->encodeData(
            body, write + 1 == pattern.response_writes && !pattern.trailers);
      }
    }
    if (pattern.trailers) {
      for (uint32_t i = 0; i < pattern.streams; ++i) {
        pair->request_decoders_[i]->encoder_->encodeTrailers(*response_trailers);
      }
    }
    pair->finishRound();
    n += pattern.streams;
  }
  state.SetItemsProcessed(state.iterations() * pattern.streams);
  state.counters["wire_bytes"] = benchmark::Counter(static_cast<double>(pair->wire_bytes_) /
                                                    (state.iterations() * pattern.streams));
}
BENCHMARK(codecRoundTrip)
    ->ArgNames({"og", "pattern"})
    ->ArgsProduct({{0, 1}, benchmark::CreateDenseRange(0, std::size(Patterns) - 1, 1)});

} // namespace
} // namespace Http2
} // namespace Http
} // namespace Envoy
