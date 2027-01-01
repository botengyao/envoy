// Measures Envoy's HTTP/2 codec on top of nghttp2 and oghttp2. A client and a server codec exchange
// real frames in memory; the peer reads them in 16 KB slices like a socket would. Needs macOS for
// the hardware counters and gperftools for the allocation counters. Prints one JSON object per
// line.
//
//   codec_lab cpu    <ng|og|none> [milliseconds per pattern] [pattern,...]
//   codec_lab memory <ng|og>
//   codec_lab digest <ng|og>
//   codec_lab heap <ng|og> <server|client>     call stacks behind the memory of a used connection
//   codec_lab allocations <ng|og> <pattern>    call stacks of all allocations of ten rounds
//
// "none" runs the harness without a codec, which is the cost to subtract from the other two.
// CODEC_LAB_GUARDS turns on runtime guards: a comma-separated list without the common prefix.

#include <execinfo.h>
#include <libproc.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

#include "envoy/config/core/v3/protocol.pb.h"

#include "source/common/api/api_impl.h"
#include "source/common/buffer/buffer_impl.h"
#include "source/common/buffer/watermark_buffer.h"
#include "source/common/common/logger.h"
#include "source/common/common/random_generator.h"
#include "source/common/event/libevent.h"
#include "source/common/http/header_map_impl.h"
#include "source/common/http/http2/codec_impl.h"
#include "source/common/http/utility.h"
#include "source/common/memory/stats.h"
#include "source/common/runtime/runtime_features.h"
#include "source/common/stats/isolated_store_impl.h"

#include "test/mocks/network/connection.h"
#include "test/mocks/server/overload_manager.h"
#include "test/test_common/simulated_time_system.h"
#include "test/test_common/utility.h"

#include "absl/strings/str_split.h"
#include "gperftools/malloc_extension.h"
#include "gperftools/malloc_hook.h"

using testing::NiceMock;

namespace Envoy {
namespace Http {
namespace Http2 {
namespace {

enum class Library { Nghttp2, Oghttp2, None };

struct Counters {
  uint64_t cycles;
  uint64_t instructions;
  uint64_t nanoseconds;

  static Counters now() {
    rusage_info_v6 info;
    proc_pid_rusage(getpid(), RUSAGE_INFO_V6, reinterpret_cast<rusage_info_t*>(&info));
    return {info.ri_cycles, info.ri_instructions, clock_gettime_nsec_np(CLOCK_UPTIME_RAW)};
  }
};

uint64_t allocations = 0;
uint64_t allocated_bytes = 0;
void onAllocation(const void*, size_t size) {
  ++allocations;
  allocated_bytes += size;
}

// Order-sensitive hash of everything a stream delivers, independent of how the body is chunked.
class Digest {
public:
  void add(absl::string_view bytes) {
    for (const unsigned char c : bytes) {
      value_ = (value_ ^ c) * 1099511628211ULL;
    }
  }
  void add(uint64_t value) {
    add(absl::string_view(reinterpret_cast<const char*>(&value), sizeof(value)));
  }
  void add(const HeaderMap& headers) {
    headers.iterate([this](const HeaderEntry& entry) {
      add(entry.key().getStringView());
      add(entry.key().size());
      add(entry.value().getStringView());
      add(entry.value().size());
      return HeaderMap::Iterate::Continue;
    });
    add(headers.size());
  }
  void add(const Buffer::Instance& data) {
    for (const Buffer::RawSlice& slice : data.getRawSlices()) {
      add(absl::string_view(static_cast<const char*>(slice.mem_), slice.len_));
    }
  }
  uint64_t value_{14695981039346656037ULL};
};

bool digest_enabled = false;

// The hot methods bypass gMock, which would otherwise dominate the profile.
class LabConnection : public NiceMock<Network::MockConnection> {
public:
  explicit LabConnection(Event::Dispatcher& dispatcher) : real_dispatcher_(dispatcher) {}

  // Network::Connection
  Event::Dispatcher& dispatcher() const override { return real_dispatcher_; }
  uint64_t id() const override { return 1; }
  State state() const override { return State::Open; }
  uint32_t bufferLimit() const override { return 1024 * 1024; }
  bool aboveHighWatermark() const override { return false; }
  void write(Buffer::Instance& data, bool) override {
    ++writes_;
    output_.move(data);
  }

  Buffer::OwnedImpl output_;
  Buffer::OwnedImpl read_buffer_;
  uint64_t writes_{};

private:
  Event::Dispatcher& real_dispatcher_;
};

class LabRequestDecoder : public RequestDecoder {
public:
  struct Handle : public RequestDecoderHandle {
    explicit Handle(RequestDecoder& decoder) : decoder_(decoder) {}
    OptRef<RequestDecoder> get() override { return decoder_; }
    RequestDecoder& decoder_;
  };

  // Http::StreamDecoder
  void decodeData(Buffer::Instance& data, bool end_stream) override {
    if (digest_enabled) {
      digest_.add(data);
    }
    data.drain(data.length());
    complete_ |= end_stream;
  }
  void decodeMetadata(MetadataMapPtr&&) override {}

  // Http::RequestDecoder
  void decodeHeaders(RequestHeaderMapSharedPtr&& headers, bool end_stream) override {
    headers_ = std::move(headers);
    if (digest_enabled) {
      digest_.add(*headers_);
    }
    complete_ |= end_stream;
  }
  void decodeTrailers(RequestTrailerMapPtr&& trailers) override {
    if (digest_enabled) {
      digest_.add(*trailers);
    }
    complete_ = true;
  }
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
  Digest digest_;
  bool complete_{};
};

class LabResponseDecoder : public ResponseDecoder {
public:
  // Http::StreamDecoder
  void decodeData(Buffer::Instance& data, bool end_stream) override {
    if (digest_enabled) {
      digest_.add(data);
    }
    data.drain(data.length());
    complete_ |= end_stream;
  }
  void decodeMetadata(MetadataMapPtr&&) override {}

  // Http::ResponseDecoder
  void decode1xxHeaders(ResponseHeaderMapPtr&&) override {}
  void decodeHeaders(ResponseHeaderMapPtr&& headers, bool end_stream) override {
    headers_ = std::move(headers);
    if (digest_enabled) {
      digest_.add(*headers_);
    }
    complete_ |= end_stream;
  }
  void decodeTrailers(ResponseTrailerMapPtr&& trailers) override {
    if (digest_enabled) {
      digest_.add(*trailers);
    }
    complete_ = true;
  }
  void dumpState(std::ostream&, int) const override {}
  ResponseDecoderHandlePtr createResponseDecoderHandle() override { return nullptr; }

  ResponseHeaderMapPtr headers_;
  Digest digest_;
  bool complete_{};
};

struct Environment {
  Environment()
      : api_(createApi(time_system_)), dispatcher_(api_->allocateDispatcher("lab")),
        stats_(CodecStats::atomicGet(stats_ptr_, *store_.rootScope())) {}
  ~Environment() { dispatcher_->clearDeferredDeleteList(); }

  static Api::ApiPtr createApi(Event::SimulatedTimeSystem& time_system) {
    if (!Event::Libevent::Global::initialized()) {
      Event::Libevent::Global::initialize();
    }
    return Api::createApiForTest(time_system);
  }

  Event::SimulatedTimeSystem time_system_;
  Api::ApiPtr api_;
  Event::DispatcherPtr dispatcher_;
  Stats::IsolatedStoreImpl store_;
  CodecStats::AtomicPtr stats_ptr_;
  CodecStats& stats_;
  Random::RandomGeneratorImpl random_;
  NiceMock<Server::MockOverloadManager> overload_manager_;
};

// A client and a server codec joined by in-memory buffers.
class CodecPair : public ServerConnectionCallbacks {
public:
  CodecPair(Environment& env, Library library, uint32_t window)
      : env_(env), library_(library), client_connection_(*env.dispatcher_),
        server_connection_(*env.dispatcher_) {
    envoy::config::core::v3::Http2ProtocolOptions base;
    base.mutable_use_oghttp2_codec()->set_value(library == Library::Oghttp2);
    base.mutable_initial_stream_window_size()->set_value(window);
    base.mutable_initial_connection_window_size()->set_value(4 * window);
    // nghttp2 closes connections with many resets, which one of the patterns does on purpose.
    base.mutable_stream_reset_burst()->set_value(1000000000);
    base.mutable_stream_reset_rate()->set_value(1000000000);
    options_ = ::Envoy::Http2::Utility::initializeAndValidateOptions(base).value();
    reconnect();
  }

  // Replaces both codecs, which includes the connection preface and the SETTINGS exchange.
  void reconnect() {
    client_.reset();
    server_.reset();
    client_connection_.output_.drain(client_connection_.output_.length());
    server_connection_.output_.drain(server_connection_.output_.length());
    if (library_ == Library::None) {
      return;
    }
    client_ = std::make_unique<ClientConnectionImpl>(client_connection_, client_callbacks_,
                                                     env_.stats_, env_.random_, options_, 60, 100,
                                                     ProdNghttp2SessionFactory::get());
    server_ = std::make_unique<ServerConnectionImpl>(
        server_connection_, *this, env_.stats_, env_.random_, options_, 60, 100,
        envoy::config::core::v3::HttpProtocolOptions::ALLOW, env_.overload_manager_);
    exchange();
  }

  // Http::ConnectionCallbacks
  void onGoAway(GoAwayErrorCode) override { PANIC("unexpected GOAWAY"); }

  // Http::ServerConnectionCallbacks
  RequestDecoder& newStream(ResponseEncoder& encoder, bool) override {
    LabRequestDecoder& decoder = *request_decoders_[next_request_decoder_++];
    decoder.encoder_ = &encoder;
    decoder.complete_ = false;
    return decoder;
  }

  void setStreams(uint32_t count) {
    next_request_decoder_ = 0;
    request_decoders_.clear();
    response_decoders_.clear();
    for (uint32_t i = 0; i < count; ++i) {
      request_decoders_.push_back(std::make_unique<LabRequestDecoder>());
      response_decoders_.push_back(std::make_unique<LabResponseDecoder>());
    }
  }

  // Runs until neither side has bytes in flight.
  void exchange() {
    while (client_connection_.output_.length() > 0 || server_connection_.output_.length() > 0) {
      deliver(client_connection_.output_, server_connection_.read_buffer_, server_.get());
      deliver(server_connection_.output_, client_connection_.read_buffer_, client_.get());
    }
  }

  void finishRound(bool expect_complete) {
    exchange();
    env_.dispatcher_->clearDeferredDeleteList();
    next_request_decoder_ = 0;
    if (library_ == Library::None || !expect_complete) {
      return;
    }
    for (uint32_t i = 0; i < request_decoders_.size(); ++i) {
      RELEASE_ASSERT(request_decoders_[i]->complete_ && response_decoders_[i]->complete_,
                     "stream did not complete");
      response_decoders_[i]->complete_ = false;
    }
  }

  struct ClientCallbacks : public ConnectionCallbacks {
    void onGoAway(GoAwayErrorCode) override { PANIC("unexpected GOAWAY"); }
  };

  Environment& env_;
  const Library library_;
  LabConnection client_connection_;
  LabConnection server_connection_;
  ClientCallbacks client_callbacks_;
  std::vector<std::unique_ptr<LabRequestDecoder>> request_decoders_;
  std::vector<std::unique_ptr<LabResponseDecoder>> response_decoders_;
  uint32_t next_request_decoder_{};
  uint64_t wire_bytes_{};
  envoy::config::core::v3::Http2ProtocolOptions options_;
  std::unique_ptr<ClientConnectionImpl> client_;
  std::unique_ptr<ServerConnectionImpl> server_;

private:
  void deliver(Buffer::OwnedImpl& wire, Buffer::OwnedImpl& read_buffer, ConnectionImpl* codec) {
    while (wire.length() > 0) {
      // One readv() of the raw buffer socket: up to eight slices of 16 KB.
      Buffer::Reservation reservation = read_buffer.reserveForRead();
      const uint64_t length =
          wire.copyOutToSlices(reservation.length(), reservation.slices(), reservation.numSlices());
      reservation.commit(length);
      wire.drain(length);
      wire_bytes_ += length;
      if (codec == nullptr) {
        read_buffer.drain(length);
        continue;
      }
      const Status status = codec->dispatch(read_buffer);
      RELEASE_ASSERT(status.ok(), std::string(status.message()));
    }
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

HeaderList noHeaders(uint64_t) { return {}; }

HeaderList restRequest(uint64_t n) {
  return {{"user-agent", "okhttp/4.12.0"},
          {"accept", "application/json"},
          {"accept-encoding", "gzip"},
          {"content-type", "application/json; charset=utf-8"},
          {"x-request-id", uniqueId(n)},
          {"x-forwarded-for", absl::StrCat("203.0.113.", n % 251)},
          {"x-forwarded-proto", "https"},
          {"authorization", absl::StrCat("Bearer ", randomText(1, 320))}};
}

HeaderList restResponse(uint64_t n) {
  return {{"content-type", "application/json"},
          {"content-length", "2048"},
          {"cache-control", "no-store"},
          {"date", "Thu, 31 Dec 2026 17:00:00 GMT"},
          {"server", "envoy"},
          {"vary", "Accept-Encoding"},
          {"x-envoy-upstream-service-time", absl::StrCat(n % 97)},
          {"x-request-id", uniqueId(n)},
          {"x-ratelimit-remaining", absl::StrCat(5000 - n % 5000)}};
}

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

HeaderList grpcResponse(uint64_t n) {
  return {{"content-type", "application/grpc"},
          {"server", "envoy"},
          {"date", "Thu, 31 Dec 2026 17:00:00 GMT"},
          {"x-envoy-upstream-service-time", absl::StrCat(n % 97)},
          {"grpc-accept-encoding", "identity,deflate,gzip"},
          {"x-request-id", uniqueId(n)}};
}

// A sidecar to sidecar hop: identity, tracing and baggage headers on top of a gRPC request.
HeaderList meshRequest(uint64_t n) {
  HeaderList headers = grpcRequest(n);
  headers.insert(
      headers.end(),
      {{"x-forwarded-client-cert",
        absl::StrCat("By=spiffe://cluster.local/ns/shop/sa/cart;Hash=", randomText(6, 64),
                     ";Subject=\"\";URI=spiffe://cluster.local/ns/shop/sa/frontend,",
                     "By=spiffe://cluster.local/ns/shop/sa/frontend;Hash=", randomText(7, 64),
                     ";Subject=\"\";URI=spiffe://cluster.local/ns/edge/sa/ingress")},
       {"x-envoy-peer-metadata", randomText(8, 480)},
       {"x-envoy-peer-metadata-id", "sidecar~10.4.2.17~frontend-7d9f6c5b8-x2x4z.shop~shop.svc"},
       {"x-envoy-attempt-count", "1"},
       {"x-envoy-decorator-operation", "cart.shop.svc.cluster.local:8080/*"},
       {"x-b3-traceid", uniqueId(n + 2)},
       {"x-b3-spanid", absl::StrCat(absl::Hex(n * 2654435761, absl::kZeroPad16))},
       {"x-b3-sampled", "0"},
       {"tracestate", "congo=t61rcWkgMzE,rojo=00f067aa0ba902b7"},
       {"baggage", absl::StrCat("userId=", n % 1000, ",tenant=acme,region=us-east-1")},
       {"grpc-timeout", "14998m"},
       {"x-tenant-id", absl::StrCat("tenant-", n % 50)}});
  return headers;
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

enum class Flow {
  // Every stream sends its request, then every stream sends its response.
  RequestResponse,
  // Client and server take turns and wait for each message of the peer.
  PingPong,
  // The client resets the stream after the first bytes of the response.
  Cancel,
};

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
  // Whether every round uses a new connection.
  bool new_connections;
  Flow flow;
};

constexpr uint32_t LargeWindow = 16 * 1024 * 1024;
constexpr uint64_t MB = 1024 * 1024;

constexpr Pattern Patterns[] = {
    // A health check or a cache hit.
    {"minimal", noHeaders, noHeaders, 1, 0, 0, 0, 0, false, LargeWindow, false,
     Flow::RequestResponse},
    {"headers", grpcRequest, grpcResponse, 1, 0, 0, 0, 0, false, LargeWindow, false,
     Flow::RequestResponse},
    {"headers_100_streams", grpcRequest, grpcResponse, 100, 0, 0, 0, 0, false, LargeWindow, false,
     Flow::RequestResponse},
    {"rest", restRequest, restResponse, 1, 0, 0, 2048, 1, false, LargeWindow, false,
     Flow::RequestResponse},
    {"unary", grpcRequest, grpcResponse, 1, 256, 1, 1024, 1, true, LargeWindow, false,
     Flow::RequestResponse},
    {"unary_100_streams", grpcRequest, grpcResponse, 100, 256, 1, 1024, 1, true, LargeWindow, false,
     Flow::RequestResponse},
    {"mesh", meshRequest, grpcResponse, 10, 512, 1, 2048, 1, true, LargeWindow, false,
     Flow::RequestResponse},
    {"browser", browserRequest, browserResponse, 6, 0, 0, 30000, 2, false, LargeWindow, false,
     Flow::RequestResponse},
    {"issue_40070", oversizedUserAgentRequest, grpcResponse, 1, 5120, 1, 5120, 1, true, LargeWindow,
     false, Flow::RequestResponse},
    {"many_headers", manyHeaders, manyHeaders, 1, 0, 0, 0, 0, false, LargeWindow, false,
     Flow::RequestResponse},
    // Server-sent events or tokens of a model.
    {"server_stream", grpcRequest, grpcResponse, 10, 256, 1, 6400, 100, true, LargeWindow, false,
     Flow::RequestResponse},
    // Telemetry or log upload.
    {"client_stream", grpcRequest, grpcResponse, 10, 6400, 100, 64, 1, true, LargeWindow, false,
     Flow::RequestResponse},
    // A chat or control stream with one message per read.
    {"bidi", grpcRequest, grpcResponse, 1, 6400, 50, 6400, 50, true, LargeWindow, false,
     Flow::PingPong},
    {"download", grpcRequest, grpcResponse, 1, 0, 0, MB, 16, false, LargeWindow, false,
     Flow::RequestResponse},
    {"upload", grpcRequest, grpcResponse, 1, MB, 16, 0, 0, false, LargeWindow, false,
     Flow::RequestResponse},
    // The sender runs out of window about 16 times.
    {"download_64k_window", grpcRequest, grpcResponse, 1, 0, 0, MB, 16, false, 65535, false,
     Flow::RequestResponse},
    {"new_connections", grpcRequest, grpcResponse, 1, 256, 1, 1024, 1, true, LargeWindow, true,
     Flow::RequestResponse},
    // Hedged or timed out requests.
    {"cancel", grpcRequest, grpcResponse, 10, 256, 1, 16384, 1, false, LargeWindow, false,
     Flow::Cancel},
};

// Runs a pattern round by round on one connection.
class Workload {
public:
  Workload(Environment& env, const Pattern& pattern, Library library)
      : pattern_(pattern), pair_(env, library, pattern.window), encoders_(pattern.streams),
        request_chunk_(chunk(11, pattern.request_bytes, pattern.request_writes)),
        response_chunk_(chunk(12, pattern.response_bytes, pattern.response_writes)) {
    pair_.setStreams(pattern.streams);
    response_trailers_ = ResponseTrailerMapImpl::create();
    response_trailers_->setGrpcStatus(0);
    response_trailers_->setGrpcMessage("");
    for (uint32_t i = 0; i < DistinctRequests; ++i) {
      RequestHeaderMapPtr request = RequestHeaderMapImpl::create();
      request->setReferenceMethod(Headers::get().MethodValues.Post);
      request->setReferenceScheme(Headers::get().SchemeValues.Https);
      request->setHost("inventory.prod.example.com");
      request->setPath(absl::StrCat("/v1/items/", i, "?region=us-east-1&verbose=true"));
      for (const auto& [name, value] : pattern.request_headers(i)) {
        request->addCopy(LowerCaseString(name), value);
      }
      request_headers_.push_back(std::move(request));
      ResponseHeaderMapPtr response = ResponseHeaderMapImpl::create();
      response->setStatus(200);
      for (const auto& [name, value] : pattern.response_headers(i)) {
        response->addCopy(LowerCaseString(name), value);
      }
      response_headers_.push_back(std::move(response));
    }
  }

  void round() {
    if (pattern_.new_connections) {
      pair_.reconnect();
    }
    if (pair_.library_ == Library::None) {
      harnessRound();
    } else {
      codecRound();
    }
    next_ += pattern_.streams;
  }

  uint64_t digest() {
    Digest all;
    for (uint32_t i = 0; i < pattern_.streams; ++i) {
      all.add(pair_.request_decoders_[i]->digest_.value_);
      all.add(pair_.response_decoders_[i]->digest_.value_);
    }
    return all.value_;
  }

  CodecPair& pair() { return pair_; }

private:
  static constexpr uint32_t DistinctRequests = 512;

  static std::string chunk(uint64_t seed, uint64_t bytes, uint64_t writes) {
    return writes == 0 ? "" : randomText(seed, bytes / writes);
  }

  // The body arrives in slices of at most 16 KB, as it does after Envoy has read it from a socket.
  void fillBody(Buffer::OwnedImpl& body, absl::string_view content) {
    while (!content.empty()) {
      const absl::string_view piece = content.substr(0, Buffer::Slice::default_slice_size_);
      body.appendSliceForTest(piece);
      content.remove_prefix(piece.size());
    }
  }

  void sendRequestData(uint32_t stream, bool end_stream) {
    Buffer::OwnedImpl body;
    fillBody(body, request_chunk_);
    encoders_[stream]->encodeData(body, end_stream);
  }
  void sendResponseData(uint32_t stream, bool end_stream) {
    Buffer::OwnedImpl body;
    fillBody(body, response_chunk_);
    pair_.request_decoders_[stream]->encoder_->encodeData(body, end_stream);
  }

  void codecRound() {
    const bool request_ends_with_headers = pattern_.request_writes == 0;
    for (uint32_t i = 0; i < pattern_.streams; ++i) {
      encoders_[i] = &pair_.client_->newStream(*pair_.response_decoders_[i]);
      const Status status = encoders_[i]->encodeHeaders(
          *request_headers_[(next_ + i) % DistinctRequests], request_ends_with_headers);
      RELEASE_ASSERT(status.ok(), "");
    }
    if (pattern_.flow == Flow::PingPong) {
      pair_.exchange();
      respondWithHeaders(false);
      for (uint64_t write = 0; write < pattern_.request_writes; ++write) {
        sendRequestData(0, write + 1 == pattern_.request_writes);
        pair_.exchange();
        sendResponseData(0, false);
        pair_.exchange();
      }
    } else {
      for (uint64_t write = 0; write < pattern_.request_writes; ++write) {
        for (uint32_t i = 0; i < pattern_.streams; ++i) {
          sendRequestData(i, write + 1 == pattern_.request_writes);
        }
      }
      pair_.exchange();
      respondWithHeaders(pattern_.response_writes == 0 && !pattern_.trailers);
      const bool body_ends_stream = !pattern_.trailers && pattern_.flow != Flow::Cancel;
      for (uint64_t write = 0; write < pattern_.response_writes; ++write) {
        for (uint32_t i = 0; i < pattern_.streams; ++i) {
          sendResponseData(i, body_ends_stream && write + 1 == pattern_.response_writes);
        }
      }
    }
    if (pattern_.flow == Flow::Cancel) {
      pair_.exchange();
      for (RequestEncoder* encoder : encoders_) {
        encoder->getStream().resetStream(StreamResetReason::LocalReset);
      }
    } else if (pattern_.trailers) {
      for (uint32_t i = 0; i < pattern_.streams; ++i) {
        pair_.request_decoders_[i]->encoder_->encodeTrailers(*response_trailers_);
      }
    }
    pair_.finishRound(pattern_.flow != Flow::Cancel);
  }

  void respondWithHeaders(bool end_stream) {
    for (uint32_t i = 0; i < pattern_.streams; ++i) {
      pair_.request_decoders_[i]->encoder_->encodeHeaders(
          *response_headers_[(next_ + i) % DistinctRequests], end_stream);
    }
  }

  // The same buffers and deliveries without a codec.
  void harnessRound() {
    static const std::string header_block(150, 'h');
    for (uint32_t i = 0; i < pattern_.streams; ++i) {
      pair_.client_connection_.output_.add(header_block);
    }
    if (pattern_.flow == Flow::PingPong) {
      for (uint64_t write = 0; write < pattern_.request_writes; ++write) {
        writeBody(pair_.client_connection_, request_chunk_);
        pair_.exchange();
        writeBody(pair_.server_connection_, response_chunk_);
        pair_.exchange();
      }
    } else {
      for (uint64_t write = 0; write < pattern_.request_writes * pattern_.streams; ++write) {
        writeBody(pair_.client_connection_, request_chunk_);
      }
      pair_.exchange();
      for (uint32_t i = 0; i < pattern_.streams; ++i) {
        pair_.server_connection_.output_.add(header_block);
      }
      for (uint64_t write = 0; write < pattern_.response_writes * pattern_.streams; ++write) {
        writeBody(pair_.server_connection_, response_chunk_);
      }
    }
    pair_.finishRound(false);
  }
  void writeBody(LabConnection& connection, absl::string_view content) {
    Buffer::OwnedImpl body;
    fillBody(body, content);
    connection.output_.move(body);
  }

  const Pattern& pattern_;
  CodecPair pair_;
  std::vector<RequestEncoder*> encoders_;
  const std::string request_chunk_;
  const std::string response_chunk_;
  std::vector<RequestHeaderMapPtr> request_headers_;
  std::vector<ResponseHeaderMapPtr> response_headers_;
  ResponseTrailerMapPtr response_trailers_;
  uint64_t next_{};
};

void measureCpu(Environment& env, Library library, double milliseconds,
                const std::vector<std::string>& only) {
  constexpr int Blocks = 5;
  bool first = true;
  printf("{");
  for (const Pattern& pattern : Patterns) {
    if (!only.empty() && std::find(only.begin(), only.end(), pattern.name) == only.end()) {
      continue;
    }
    Workload workload(env, pattern, library);
    // The second half of the warm-up sets the number of rounds.
    uint64_t rounds = 1;
    double round_ns = 0;
    for (double spent = 0; spent < milliseconds * 1e6 / 4;) {
      const Counters start = Counters::now();
      for (uint64_t i = 0; i < rounds; ++i) {
        workload.round();
      }
      const double elapsed = Counters::now().nanoseconds - start.nanoseconds;
      round_ns = elapsed / rounds;
      spent += elapsed;
      rounds *= 2;
    }
    rounds = std::max<uint64_t>(1, milliseconds * 1e6 / Blocks / round_ns);
    std::vector<Counters> blocks;
    for (int block = 0; block < Blocks; ++block) {
      const Counters start = Counters::now();
      for (uint64_t i = 0; i < rounds; ++i) {
        workload.round();
      }
      const Counters end = Counters::now();
      blocks.push_back({end.cycles - start.cycles, end.instructions - start.instructions,
                        end.nanoseconds - start.nanoseconds});
    }
    // The median block, which drops the ones with an interrupt or a migration to another core.
    std::sort(blocks.begin(), blocks.end(),
              [](const Counters& a, const Counters& b) { return a.cycles < b.cycles; });
    const Counters& median = blocks[Blocks / 2];

    const uint64_t counted_rounds = std::min<uint64_t>(rounds, 64);
    const uint64_t wire = workload.pair().wire_bytes_;
    const uint64_t writes =
        workload.pair().client_connection_.writes_ + workload.pair().server_connection_.writes_;
    allocations = 0;
    allocated_bytes = 0;
    MallocHook::AddNewHook(&onAllocation);
    for (uint64_t i = 0; i < counted_rounds; ++i) {
      workload.round();
    }
    MallocHook::RemoveNewHook(&onAllocation);

    const double requests = static_cast<double>(rounds) * pattern.streams;
    const double counted = static_cast<double>(counted_rounds) * pattern.streams;
    printf("%s\"%s\":{\"cycles\":%.1f,\"instructions\":%.1f,\"ns\":%.1f,\"allocs\":%.2f,"
           "\"alloc_bytes\":%.0f,\"wire\":%.1f,\"writes\":%.2f}",
           first ? "" : ",", pattern.name, median.cycles / requests, median.instructions / requests,
           median.nanoseconds / requests, allocations / counted, allocated_bytes / counted,
           (workload.pair().wire_bytes_ - wire) / counted,
           (workload.pair().client_connection_.writes_ +
            workload.pair().server_connection_.writes_ - writes) /
               counted);
    first = false;
  }
  printf("}\n");
}

struct MemoryCase {
  const char* name;
  // Completed requests before the measurement, which fill the HPACK tables.
  uint32_t requests;
  uint32_t open_streams;
  // Messages received on every open stream.
  uint32_t messages;
};

constexpr MemoryCase MemoryCases[] = {
    {"idle_new", 0, 0, 0},
    {"idle_used", 200, 0, 0},
    {"open_stream", 200, 50, 0},
    {"streaming", 200, 50, 20},
};

// Live heap per connection, or per stream on top of a used connection for the last two cases.
void measureMemory(Environment& env, Library library) {
  constexpr uint32_t Connections = 64;
  double idle_server = 0;
  double idle_client = 0;
  bool first = true;
  printf("{");
  for (const MemoryCase& memory_case : MemoryCases) {
    std::vector<std::unique_ptr<CodecPair>> pairs;
    for (uint32_t i = 0; i < Connections; ++i) {
      pairs.push_back(std::make_unique<CodecPair>(env, library, LargeWindow));
    }
    std::vector<RequestHeaderMapPtr> requests;
    std::vector<ResponseHeaderMapPtr> responses;
    for (uint32_t i = 0; i < 250; ++i) {
      RequestHeaderMapPtr request = RequestHeaderMapImpl::create();
      request->setReferenceMethod(Headers::get().MethodValues.Get);
      request->setReferenceScheme(Headers::get().SchemeValues.Https);
      request->setHost("inventory.prod.example.com");
      request->setPath(absl::StrCat("/v1/items/", i));
      for (const auto& [name, value] : i % 4 == 0 ? browserRequest(i) : grpcRequest(i)) {
        request->addCopy(LowerCaseString(name), value);
      }
      requests.push_back(std::move(request));
      ResponseHeaderMapPtr response = ResponseHeaderMapImpl::create();
      response->setStatus(200);
      for (const auto& [name, value] : i % 4 == 0 ? browserResponse(i) : grpcResponse(i)) {
        response->addCopy(LowerCaseString(name), value);
      }
      responses.push_back(std::move(response));
    }
    for (auto& pair : pairs) {
      pair->setStreams(1);
      for (uint32_t i = 0; i < memory_case.requests; ++i) {
        RequestEncoder& encoder = pair->client_->newStream(*pair->response_decoders_[0]);
        RELEASE_ASSERT(encoder.encodeHeaders(*requests[i], true).ok(), "");
        pair->exchange();
        pair->request_decoders_[0]->encoder_->encodeHeaders(*responses[i], true);
        pair->finishRound(true);
      }
      pair->setStreams(memory_case.open_streams);
      for (uint32_t i = 0; i < memory_case.open_streams; ++i) {
        RequestEncoder& encoder = pair->client_->newStream(*pair->response_decoders_[i]);
        RELEASE_ASSERT(encoder.encodeHeaders(*requests[200 + i], true).ok(), "");
        pair->exchange();
        if (memory_case.messages > 0) {
          pair->request_decoders_[i]->encoder_->encodeHeaders(*responses[200 + i], false);
        }
      }
      const std::string message(100, 'm');
      for (uint32_t m = 0; m < memory_case.messages; ++m) {
        for (uint32_t i = 0; i < memory_case.open_streams; ++i) {
          Buffer::OwnedImpl body(message);
          pair->request_decoders_[i]->encoder_->encodeData(body, false);
        }
        pair->exchange();
      }
    }
    env.dispatcher_->clearDeferredDeleteList();

    // Whatever disappears with a codec belongs to it.
    const uint64_t all = Memory::Stats::totalCurrentlyAllocated();
    for (auto& pair : pairs) {
      pair->server_.reset();
    }
    env.dispatcher_->clearDeferredDeleteList();
    const uint64_t without_servers = Memory::Stats::totalCurrentlyAllocated();
    for (auto& pair : pairs) {
      pair->client_.reset();
    }
    env.dispatcher_->clearDeferredDeleteList();
    const uint64_t without_codecs = Memory::Stats::totalCurrentlyAllocated();

    double server = static_cast<double>(all - without_servers) / Connections;
    double client = static_cast<double>(without_servers - without_codecs) / Connections;
    if (memory_case.open_streams > 0) {
      server = (server - idle_server) / memory_case.open_streams;
      client = (client - idle_client) / memory_case.open_streams;
    } else {
      idle_server = server;
      idle_client = client;
    }
    printf("%s\"%s_server\":%.0f,\"%s_client\":%.0f", first ? "" : ",", memory_case.name, server,
           memory_case.name, client);
    first = false;
  }
  printf("}\n");
}

void printDigests(Environment& env, Library library) {
  digest_enabled = true;
  bool first = true;
  printf("{");
  for (const Pattern& pattern : Patterns) {
    Workload workload(env, pattern, library);
    const uint64_t body = pattern.streams * (pattern.request_bytes + pattern.response_bytes);
    const int rounds = body > 100000 ? 20 : 600;
    for (int i = 0; i < rounds; ++i) {
      workload.round();
    }
    printf("%s\"%s\":\"%016llx\"", first ? "" : ",", pattern.name, workload.digest());
    first = false;
  }
  printf("}\n");
}

// Costs of the building blocks of a small message.
void measurePrimitives(Environment& env) {
  const std::string message(64, 'm');
  const std::string header(9, 'h');
  LabConnection connection(*env.dispatcher_);
  Buffer::WatermarkBuffer watermark_buffer([]() {}, []() {}, []() {});
  watermark_buffer.setWatermarks(1 << 20);
  Buffer::OwnedImpl sink;
  auto measure = [](const char* name, const std::function<void()>& operation) {
    constexpr int Iterations = 200000;
    for (int i = 0; i < 1000; ++i) {
      operation();
    }
    const Counters start = Counters::now();
    for (int i = 0; i < Iterations; ++i) {
      operation();
    }
    const Counters end = Counters::now();
    printf("%-44s %7.0f instructions %7.1f cycles\n", name,
           static_cast<double>(end.instructions - start.instructions) / Iterations,
           static_cast<double>(end.cycles - start.cycles) / Iterations);
  };
  printf("sizes: Slice %zu, OwnedImpl %zu, WatermarkBuffer %zu, HeaderString %zu, request headers "
         "%zu\n",
         sizeof(Buffer::Slice), sizeof(Buffer::OwnedImpl), sizeof(Buffer::WatermarkBuffer),
         sizeof(HeaderString), sizeof(RequestHeaderMapImpl));
  measure("nothing", []() {});
  measure("OwnedImpl", []() { Buffer::OwnedImpl buffer; });
  measure("OwnedImpl + add 64", [&]() {
    Buffer::OwnedImpl buffer;
    buffer.add(message);
  });
  measure("WatermarkBuffer add 64 + drain", [&]() {
    watermark_buffer.add(message);
    watermark_buffer.drain(64);
  });
  measure("persistent OwnedImpl add 64 + drain", [&]() {
    sink.add(message);
    sink.drain(64);
  });
  measure("OwnedImpl + add 9 + tracker", [&]() {
    Buffer::OwnedImpl buffer;
    buffer.add(header);
    buffer.addDrainTracker([&sink]() { (void)sink; });
  });
  measure("OwnedImpl + add 9 + move 64", [&]() {
    Buffer::OwnedImpl body;
    body.add(message);
    Buffer::OwnedImpl buffer;
    buffer.add(header);
    buffer.move(body, 64);
  });
  measure("OwnedImpl + add 9 + move 64 + move to sink", [&]() {
    Buffer::OwnedImpl body;
    body.add(message);
    Buffer::OwnedImpl buffer;
    buffer.add(header);
    buffer.move(body, 64);
    sink.move(buffer);
    sink.drain(73);
  });
  measure("gauge set", [&]() { env.stats_.outbound_frames_active_.set(5); });
  measure("runtime flag", []() {
    Runtime::runtimeFeatureEnabled("envoy.reloadable_features.http_preserve_rst_no_error");
  });
  measure("monotonicTime", [&]() { env.dispatcher_->timeSource().monotonicTime(); });
  measure("new WatermarkBuffer from factory", [&]() {
    env.dispatcher_->getWatermarkFactory().createBuffer([]() {}, []() {}, []() {});
  });
  measure("RequestHeaderMap", []() { RequestHeaderMapImpl::create(60, 100); });
  measure("RequestHeaderMap + 1 custom header", []() {
    auto headers = RequestHeaderMapImpl::create(60, 100);
    HeaderString name, value;
    name.setCopy("x-request-id-2");
    value.setCopy("0123456789");
    headers->addViaMove(std::move(name), std::move(value));
  });
  measure("make_shared<BytesMeter>", []() { (void)std::make_shared<StreamInfo::BytesMeter>(); });
}

// Allocations that are still alive, by call stack. Uses static memory because it runs inside
// malloc.
struct LiveAllocation {
  const void* pointer;
  size_t size;
  void* stack[12];
  int depth;
};
LiveAllocation live_allocations[200000];
constexpr size_t LiveSlots = std::size(live_allocations);

LiveAllocation& slotFor(const void* pointer) {
  size_t slot = (reinterpret_cast<uintptr_t>(pointer) >> 4) * 11400714819323198485ULL % LiveSlots;
  while (live_allocations[slot].pointer != nullptr && live_allocations[slot].pointer != pointer) {
    slot = (slot + 1) % LiveSlots;
  }
  return live_allocations[slot];
}
void recordAllocation(const void* pointer, size_t size) {
  LiveAllocation& allocation = slotFor(pointer);
  allocation.pointer = pointer;
  allocation.size = MallocExtension::instance()->GetAllocatedSize(pointer);
  (void)size;
  allocation.depth = backtrace(allocation.stack, std::size(allocation.stack));
}
void recordDeallocation(const void* pointer) {
  LiveAllocation& allocation = slotFor(pointer);
  // Keeps the pointer so that probing still works.
  allocation.size = 0;
}

// Prints the heap of one used idle connection: bytes and the addresses of the call stack.
void printHeap(Environment& env, Library library, absl::string_view side) {
  CodecPair pair(env, library, LargeWindow);
  pair.setStreams(1);
  std::vector<RequestHeaderMapPtr> requests;
  std::vector<ResponseHeaderMapPtr> responses;
  for (uint32_t i = 0; i < 200; ++i) {
    requests.push_back(RequestHeaderMapImpl::create());
    requests.back()->setReferenceMethod(Headers::get().MethodValues.Get);
    requests.back()->setReferenceScheme(Headers::get().SchemeValues.Https);
    requests.back()->setHost("inventory.prod.example.com");
    requests.back()->setPath(absl::StrCat("/v1/items/", i));
    for (const auto& [name, value] : i % 4 == 0 ? browserRequest(i) : grpcRequest(i)) {
      requests.back()->addCopy(LowerCaseString(name), value);
    }
    responses.push_back(ResponseHeaderMapImpl::create());
    responses.back()->setStatus(200);
    for (const auto& [name, value] : i % 4 == 0 ? browserResponse(i) : grpcResponse(i)) {
      responses.back()->addCopy(LowerCaseString(name), value);
    }
  }
  printf("%p\n", static_cast<const void*>(_dyld_get_image_header(0)));
  void* warm_up[2];
  backtrace(warm_up, 2);
  MallocHook::AddNewHook(&recordAllocation);
  MallocHook::AddDeleteHook(&recordDeallocation);
  pair.reconnect();
  for (uint32_t i = 0; i < 200; ++i) {
    RequestEncoder& encoder = pair.client_->newStream(*pair.response_decoders_[0]);
    RELEASE_ASSERT(encoder.encodeHeaders(*requests[i], true).ok(), "");
    pair.exchange();
    pair.request_decoders_[0]->encoder_->encodeHeaders(*responses[i], true);
    pair.finishRound(true);
  }
  MallocHook::RemoveNewHook(&recordAllocation);
  // The allocations that the codec releases are its heap.
  static std::vector<LiveAllocation> before;
  for (const LiveAllocation& allocation : live_allocations) {
    if (allocation.size > 0) {
      before.push_back(allocation);
    }
  }
  if (side == "client") {
    pair.client_.reset();
  } else {
    pair.server_.reset();
  }
  env.dispatcher_->clearDeferredDeleteList();
  MallocHook::RemoveDeleteHook(&recordDeallocation);
  for (const LiveAllocation& allocation : before) {
    if (slotFor(allocation.pointer).size == 0) {
      printf("%zu", allocation.size);
      for (int i = 2; i < allocation.depth; ++i) {
        printf(" %p", allocation.stack[i]);
      }
      printf("\n");
    }
  }
}

// Prints every allocation of some rounds of a pattern: bytes and the addresses of the call stack.
size_t recorded_allocations = 0;
void appendAllocation(const void*, size_t size) {
  if (recorded_allocations < LiveSlots) {
    LiveAllocation& allocation = live_allocations[recorded_allocations++];
    allocation.size = size;
    allocation.depth = backtrace(allocation.stack, std::size(allocation.stack));
  }
}

void printAllocations(Environment& env, Library library, absl::string_view name, int rounds) {
  for (const Pattern& pattern : Patterns) {
    if (pattern.name != name) {
      continue;
    }
    Workload workload(env, pattern, library);
    for (int i = 0; i < 600; ++i) {
      workload.round();
    }
    printf("%p\n", static_cast<const void*>(_dyld_get_image_header(0)));
    void* warm_up[2];
    backtrace(warm_up, 2);
    MallocHook::AddNewHook(&appendAllocation);
    for (int i = 0; i < rounds; ++i) {
      workload.round();
    }
    MallocHook::RemoveNewHook(&appendAllocation);
  }
  for (size_t i = 0; i < recorded_allocations; ++i) {
    printf("%zu", live_allocations[i].size);
    for (int j = 2; j < live_allocations[i].depth; ++j) {
      printf(" %p", live_allocations[i].stack[j]);
    }
    printf("\n");
  }
}

int run(int argc, char** argv) {
  RELEASE_ASSERT(argc >= 3, "usage: codec_lab cpu|memory|digest ng|og|none [ms] [patterns]");
  pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
  Logger::Registry::setLogLevel(Logger::Levels::error);
  if (const char* guards = getenv("CODEC_LAB_GUARDS"); guards != nullptr) {
    for (const absl::string_view guard : absl::StrSplit(guards, ',', absl::SkipEmpty())) {
      Runtime::maybeSetRuntimeGuard(absl::StrCat("envoy.reloadable_features.", guard), true);
    }
  }
  const absl::string_view mode = argv[1];
  const absl::string_view name = argv[2];
  const Library library = name == "ng"   ? Library::Nghttp2
                          : name == "og" ? Library::Oghttp2
                                         : Library::None;
  Environment env;
  if (mode == "cpu") {
    const double milliseconds = argc > 3 ? atof(argv[3]) : 50;
    const std::vector<std::string> only =
        argc > 4 ? absl::StrSplit(argv[4], ',') : std::vector<std::string>{};
    measureCpu(env, library, milliseconds, only);
  } else if (mode == "heap") {
    printHeap(env, library, argc > 3 ? argv[3] : "server");
  } else if (mode == "allocations") {
    printAllocations(env, library, argc > 3 ? argv[3] : "unary", 10);
  } else if (mode == "primitives") {
    measurePrimitives(env);
  } else if (mode == "memory") {
    measureMemory(env, library);
  } else {
    printDigests(env, library);
  }
  return 0;
}

} // namespace
} // namespace Http2
} // namespace Http
} // namespace Envoy

int main(int argc, char** argv) { return Envoy::Http::Http2::run(argc, argv); }
