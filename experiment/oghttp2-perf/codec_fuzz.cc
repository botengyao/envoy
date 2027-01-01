// Feeds random HTTP/2 frames, many of them invalid, to Envoy's codec and records everything that it
// does: the callbacks with their contents, resets, errors, back-pressure, memory accounts and the
// bytes written. A run of the original build and one of a changed build must print the same lines.
//
//   codec_fuzz <ng|og> <server|client> <first seed> <number of cases>
//
// Prints one digest per case, or the whole record if there is only one case or with
// CODEC_FUZZ_PRINT=1.
//
// CODEC_FUZZ_FEATURES adds more kinds of events. It is a comma-separated list of these names:
//
// - conn: the connection has small buffers and reports their watermarks.
// - act: streams send, reset or stop reading in the watermark callbacks of the connection.
// - own: the same in the watermark callbacks of their own buffers.
// - react: streams do so more often when they receive data.
// - close: the connection is closed by callbacks and between reads.
// - hold: received bodies are kept, sometimes for longer than the codec.
// - hcm: a stream is reset if its response ends before the request, as by the connection manager.
// - connect: CONNECT, extended CONNECT, upgrades and HEAD.
// - big: header blocks of several frames and above the limits.
// - dup: repeated header names.
// - time: time passes, which means keepalive pings and flush timeouts.
// - shed: load shed points.
// - stats: also records all stats and byte counters.
// - oracle: compares the headers and bodies of every stream with what the other side has sent,
//   without the original build, and prints ORACLE lines for violations.
//
// CODEC_FUZZ_GUARDS turns on runtime guards: a comma-separated list without the common prefix.
//
// CODEC_FUZZ_BY_STREAM=1 records every stream on its own, so that the order of streams and the time
// at which something is written do not matter, and lets all streams finish. What is written is
// decoded first. CODEC_FUZZ_MERGE=1 also ignores the boundaries of decodeData() calls, for guards
// that change them.
//
// CODEC_FUZZ_AVOID=window lets the peer always grant enough window, CODEC_FUZZ_AVOID=trailers lets
// the proxy send neither trailers nor 1xx headers. The original oghttp2 makes trailers wait for
// window.
//
// CODEC_FUZZ_TRACE=1 prints the seed of every case before it runs, CODEC_FUZZ_LOG=1 shows failed
// assertions.

#include <cstdio>
#include <deque>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "envoy/config/core/v3/protocol.pb.h"
#include "envoy/config/overload/v3/overload.pb.h"

#include "source/common/api/api_impl.h"
#include "source/common/buffer/buffer_impl.h"
#include "source/common/buffer/watermark_buffer.h"
#include "source/common/common/logger.h"
#include "source/common/common/random_generator.h"
#include "source/common/event/libevent.h"
#include "source/common/http/header_map_impl.h"
#include "source/common/http/http2/codec_impl.h"
#include "source/common/http/utility.h"
#include "source/common/runtime/runtime_features.h"
#include "source/common/stats/isolated_store_impl.h"

#include "test/mocks/network/connection.h"
#include "test/mocks/server/overload_manager.h"
#include "test/test_common/simulated_time_system.h"
#include "test/test_common/utility.h"

#include "absl/strings/str_cat.h"
#include "absl/strings/str_split.h"
#include "absl/strings/strip.h"
#include "quiche/http2/core/spdy_headers_handler_interface.h"
#include "quiche/http2/hpack/hpack_decoder_adapter.h"

using testing::NiceMock;

namespace Envoy {
namespace Http {
namespace Http2 {
namespace {

bool avoid_trailers = false;
bool avoid_small_windows = false;
bool by_stream = false;
bool merge_data = false;
std::set<std::string> features;
bool feature(const char* name) { return features.count(name) > 0; }
bool nghttp2_run = false;

// The same sequence on every platform.
class Choices {
public:
  explicit Choices(uint64_t seed) : state_(seed * 0x9E3779B97F4A7C15 + 1) {}

  uint64_t next() {
    state_ += 0x9E3779B97F4A7C15;
    uint64_t z = state_;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
    return z ^ (z >> 31);
  }
  uint32_t below(uint32_t limit) { return next() % limit; }
  bool percent(uint32_t probability) { return below(100) < probability; }
  template <class T> const T& pick(const std::vector<T>& values) {
    return values[below(values.size())];
  }

private:
  uint64_t state_;
};

uint64_t hashOf(absl::string_view bytes) {
  uint64_t value = 14695981039346656037ULL;
  for (const unsigned char c : bytes) {
    value = (value ^ c) * 1099511628211ULL;
  }
  return value;
}

std::string largeValue(Choices& random, size_t size) {
  const bool compressible = random.percent(50);
  std::string value(size, 'x');
  for (char& c : value) {
    c = static_cast<char>(compressible ? "aeiost012"[random.below(9)] : '!' + random.below(90));
  }
  return value;
}

// A large body whose bytes tell the stream and the position, so that misplaced data is noticed.
std::string bodyOf(uint32_t stream_id, size_t offset, size_t size) {
  std::string body(size, '\0');
  for (size_t i = 0; i < size; ++i) {
    body[i] = static_cast<char>('a' + (stream_id * 7 + (offset + i) / 3) % 26);
  }
  return body;
}

std::string describe(const HeaderMap& headers) {
  std::string text;
  headers.iterate([&text](const HeaderEntry& entry) {
    absl::StrAppend(&text, " ", entry.key().getStringView(), "=", entry.value().getStringView());
    return HeaderMap::Iterate::Continue;
  });
  return absl::StrCat(text, " (", headers.size(), ", ", headers.byteSize(), ")");
}

class Record {
public:
  void add(uint32_t stream_id, std::string event) {
    flush(stream_id);
    append(stream_id, std::move(event));
  }
  void addData(uint32_t stream_id, const Buffer::Instance& data, bool end_stream) {
    if (!merge_data) {
      append(stream_id, absl::StrCat("data ", data.length(), " ", hashOf(data.toString()),
                                     end_stream ? " end" : ""));
      return;
    }
    merged_[stream_id] += data.toString();
    if (end_stream) {
      add(stream_id, "end of data");
    }
  }
  void addEncodeComplete(uint32_t stream_id) {
    if (by_stream) {
      ++encode_complete_[stream_id];
    } else {
      add(stream_id, "encode complete");
    }
  }
  std::string finish() {
    for (const auto& [stream_id, count] : encode_complete_) {
      add(stream_id, absl::StrCat("encode complete ", count));
    }
    for (const auto& [stream_id, body] : merged_) {
      if (!body.empty()) {
        append(stream_id, absl::StrCat("data ", body.size(), " ", hashOf(body)));
      }
    }
    std::string text;
    for (const auto& [stream_id, events] : events_) {
      text += events;
    }
    return text;
  }

private:
  void flush(uint32_t stream_id) {
    if (std::string& body = merged_[stream_id]; !body.empty()) {
      append(stream_id, absl::StrCat("data ", body.size(), " ", hashOf(body)));
      body.clear();
    }
  }
  void append(uint32_t stream_id, std::string event) {
    absl::StrAppend(&events_[by_stream ? stream_id : 0], "stream ", stream_id, ": ", event, "\n");
  }

  std::map<uint32_t, std::string> events_;
  std::map<uint32_t, std::string> merged_;
  std::map<uint32_t, int> encode_complete_;
};

// Decodes what the codec writes, and records it by stream.
class WrittenFrames : public spdy::SpdyHeadersHandlerInterface {
public:
  explicit WrittenFrames(bool server) : server_(server) {
    // The largest size that the peer allows.
    decoder_.ApplyHeaderTableSizeSetting(100000);
    decoder_.set_max_decode_buffer_size_bytes(1 << 20);
  }

  // spdy::SpdyHeadersHandlerInterface
  void OnHeaderBlockStart() override {}
  void OnHeader(absl::string_view name, absl::string_view value) override {
    absl::StrAppend(&fields_, " ", name, "=", value);
  }
  void OnHeaderBlockEnd(size_t, size_t) override {}

  // Takes complete frames only.
  void add(absl::string_view bytes) {
    if (!bytes.empty() && !server_ && !std::exchange(preface_seen_, true)) {
      RELEASE_ASSERT(absl::ConsumePrefix(&bytes, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), "");
    }
    while (!bytes.empty()) {
      const auto* const header = reinterpret_cast<const uint8_t*>(bytes.data());
      const size_t length = header[0] << 16 | header[1] << 8 | header[2];
      RELEASE_ASSERT(bytes.size() >= 9 + length, "incomplete frame");
      addFrame(header[3], header[4], header[7] << 8 | header[8], bytes.substr(9, length));
      bytes.remove_prefix(9 + length);
    }
  }

  std::string finish() {
    std::string text;
    for (auto& [stream_id, stream] : streams_) {
      endBody(stream);
      absl::StrAppend(&text, "wrote ", stream_id, ":", stream.events, " window ", stream.window,
                      "\n");
    }
    return text;
  }

private:
  struct Stream {
    std::string events;
    std::string body;
    uint64_t window{0};
    // For the oracle.
    std::string all_body;
    std::vector<std::string> blocks;
    bool ended{false};
    bool reset{false};
    std::string problems;
  };

public:
  const Stream* find(uint32_t id) const {
    auto it = streams_.find(id);
    return it == streams_.end() ? nullptr : &it->second;
  }

private:
  static void endBody(Stream& stream) {
    if (!stream.body.empty()) {
      absl::StrAppend(&stream.events, " body ", stream.body.size(), " ", hashOf(stream.body));
      stream.body.clear();
    }
  }

  void addFrame(uint8_t type, uint8_t flags, uint32_t stream_id, absl::string_view payload) {
    Stream& stream = streams_[stream_id];
    if (stream_id != 0 && (type == 0 || type == 1) && (stream.ended || stream.reset)) {
      absl::StrAppend(&stream.problems, " frame ", type, "/", flags, " after the ",
                      stream.ended ? "end" : "reset");
    }
    if (type == 0 && stream.blocks.empty()) {
      stream.problems += " DATA before HEADERS";
    }
    if ((type == 0 || type == 1) && (flags & 1)) {
      stream.ended = true;
    }
    if (type == 3) {
      stream.reset = true;
    }
    if (type == 0) {
      stream.body += payload;
      stream.all_body += payload;
      if (flags & 1) {
        endBody(stream);
        stream.events += " end";
      }
      return;
    }
    if (type == 8) {
      const auto* const bytes = reinterpret_cast<const uint8_t*>(payload.data());
      stream.window += bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3];
      return;
    }
    endBody(stream);
    if (type == 1 || type == 9) {
      end_stream_ = type == 1 ? flags & 1 : end_stream_;
      block_ += payload;
      if (flags & 4) {
        fields_.clear();
        decoder_.HandleControlFrameHeadersStart(this);
        const bool ok = decoder_.HandleControlFrameHeadersData(block_.data(), block_.size()) &&
                        decoder_.HandleControlFrameHeadersComplete();
        absl::StrAppend(&stream.events, ok ? " headers" : " INVALID HEADERS", fields_,
                        end_stream_ ? " end" : "");
        stream.blocks.push_back(fields_);
        block_.clear();
      }
      return;
    }
    absl::StrAppend(&stream.events, " frame ", type, "/", flags, "/", hashOf(payload));
  }

  const bool server_;
  bool preface_seen_{false};
  bool end_stream_{false};
  std::string block_;
  std::string fields_;
  spdy::HpackDecoderAdapter decoder_;
  std::map<uint32_t, Stream> streams_;
};

// Writes the frames of the peer. HPACK blocks use literals, the static table for a few names and
// the dynamic table for fields that have been sent before.
class PeerWriter {
public:
  enum Type : uint8_t {
    Data,
    Headers,
    Priority,
    RstStream,
    Settings,
    PushPromise,
    Ping,
    GoAway,
    WindowUpdate,
    Continuation,
    Metadata = 0x4d
  };
  static constexpr uint8_t EndStream = 0x1;
  static constexpr uint8_t Ack = 0x1;
  static constexpr uint8_t EndHeaders = 0x4;
  static constexpr uint8_t Padded = 0x8;
  static constexpr uint8_t HasPriority = 0x20;

  using Fields = std::vector<std::pair<std::string, std::string>>;

  void frame(uint8_t type, uint8_t flags, uint32_t stream_id, absl::string_view payload) {
    for (const int shift : {16, 8, 0}) {
      bytes_.push_back(static_cast<char>(payload.size() >> shift));
    }
    bytes_.push_back(static_cast<char>(type));
    bytes_.push_back(static_cast<char>(flags));
    bytes_ += number(stream_id);
    bytes_ += payload;
  }

  static std::string number(uint32_t value) {
    std::string text;
    for (const int shift : {24, 16, 8, 0}) {
      text.push_back(static_cast<char>(value >> shift));
    }
    return text;
  }
  static std::string setting(uint16_t id, uint32_t value) {
    return std::string{static_cast<char>(id >> 8), static_cast<char>(id)} + number(value);
  }

  void headers(Choices& random, uint32_t stream_id, const Fields& fields, bool end_stream) {
    std::string block;
    for (const auto& [name, value] : fields) {
      block += field(random, name, value);
    }
    uint8_t flags = end_stream ? EndStream : 0;
    std::string prefix;
    std::string padding;
    if (random.percent(10)) {
      flags |= Padded;
      padding.assign(random.below(40), '\0');
      prefix.push_back(static_cast<char>(padding.size()));
    }
    if (random.percent(10)) {
      flags |= HasPriority;
      prefix += number(0) + static_cast<char>(random.below(256));
    }
    if (block.size() > 16000) {
      frame(Headers, flags, stream_id, prefix + block.substr(0, 16000) + padding);
      for (size_t offset = 16000; offset < block.size(); offset += 16384) {
        frame(Continuation, offset + 16384 >= block.size() ? EndHeaders : 0, stream_id,
              block.substr(offset, 16384));
      }
      return;
    }
    if (!random.percent(10)) {
      frame(Headers, flags | EndHeaders, stream_id, prefix + block + padding);
      return;
    }
    const size_t first = random.below(block.size() + 1);
    frame(Headers, flags, stream_id, prefix + block.substr(0, first) + padding);
    const size_t second = first + random.below(block.size() - first + 1);
    frame(Continuation, 0, stream_id, block.substr(first, second - first));
    frame(Continuation, EndHeaders, stream_id, block.substr(second));
  }

  void data(Choices& random, uint32_t stream_id, const std::string& body, bool end_stream) {
    uint8_t flags = end_stream ? EndStream : 0;
    if (random.percent(85) || body.size() > 16000) {
      frame(Data, flags, stream_id, body);
      return;
    }
    const size_t padding = random.below(256);
    frame(Data, flags | Padded, stream_id,
          static_cast<char>(padding) + body + std::string(padding, '\0'));
  }

  std::string bytes_;

private:
  static std::string integer(uint8_t first_bits, int prefix, size_t value) {
    const size_t limit = (size_t{1} << prefix) - 1;
    if (value < limit) {
      return std::string(1, static_cast<char>(first_bits | value));
    }
    std::string text(1, static_cast<char>(first_bits | limit));
    for (value -= limit; value >= 128; value /= 128) {
      text.push_back(static_cast<char>(value % 128 + 128));
    }
    text.push_back(static_cast<char>(value));
    return text;
  }
  static std::string literal(absl::string_view text) {
    return absl::StrCat(integer(0, 7, text.size()), text);
  }

  std::string field(Choices& random, const std::string& name, const std::string& value) {
    for (size_t i = 0; i < table_.size(); ++i) {
      if (table_[i].first == name && table_[i].second == value) {
        return integer(0x80, 7, 61 + table_.size() - i);
      }
    }
    // Leave the table alone once it is half full, so that nothing is evicted.
    const size_t size = name.size() + value.size() + 32;
    if (table_size_ + size < 2000 && random.percent(50)) {
      table_size_ += size;
      table_.emplace_back(name, value);
      return absl::StrCat(std::string(1, 0x40), literal(name), literal(value));
    }
    return absl::StrCat(std::string(1, random.percent(20) ? 0x10 : 0), literal(name),
                        literal(value));
  }

  Fields table_;
  size_t table_size_{0};
};

class FuzzConnection : public NiceMock<Network::MockConnection> {
public:
  explicit FuzzConnection(Event::Dispatcher& dispatcher) : real_dispatcher_(dispatcher) {}

  // Network::Connection
  Event::Dispatcher& dispatcher() const override { return real_dispatcher_; }
  uint64_t id() const override { return 1; }
  State state() const override { return state_; }
  uint32_t bufferLimit() const override { return buffer_limit_; }
  bool aboveHighWatermark() const override { return above_; }
  void write(Buffer::Instance& data, bool) override {
    if (state_ != State::Open) {
      data.drain(data.length());
      return;
    }
    written_ += data.toString();
    output_.move(data);
    if (feature("conn") && !above_ && output_.length() > high_) {
      above_ = true;
      ++in_write_;
      on_high_();
      --in_write_;
    }
  }
  void close(Network::ConnectionCloseType type) override { close(type, ""); }
  void close(Network::ConnectionCloseType, absl::string_view details) override {
    if (!feature("close") || state_ != State::Open) {
      return;
    }
    if (in_write_ == 0) {
      drainOutput(output_.length());
    }
    if (state_ != State::Open) {
      return;
    }
    state_ = State::Closed;
    on_close_(std::string(details));
  }
  void drainOutput(uint64_t size) {
    output_.drain(size);
    if (above_ && output_.length() <= high_ / 2) {
      above_ = false;
      on_low_();
    }
  }

  State state_{State::Open};
  uint32_t buffer_limit_{1024 * 1024};
  uint64_t high_{1024 * 1024};
  bool above_{false};
  int in_write_{0};
  std::function<void()> on_high_;
  std::function<void()> on_low_;
  std::function<void(std::string)> on_close_;

  std::string written_;
  // Frames stay here until the socket accepts them.
  Buffer::OwnedImpl output_;

private:
  Event::Dispatcher& real_dispatcher_;
};

struct Environment {
  Environment()
      : api_(createApi(time_system_)), dispatcher_(api_->allocateDispatcher("fuzz")),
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

// A stream as seen by the proxy, on either side.
class FuzzStream : public RequestDecoder,
                   public ResponseDecoder,
                   public StreamCallbacks,
                   public CodecEventCallbacks,
                   public StreamResetHandler {
public:
  struct Handle : public RequestDecoderHandle {
    explicit Handle(RequestDecoder& decoder) : decoder_(decoder) {}
    OptRef<RequestDecoder> get() override { return decoder_; }
    RequestDecoder& decoder_;
  };

  FuzzStream(uint64_t seed, uint32_t id, Record& record)
      : id_(id), decisions_(seed ^ (uint64_t{id} << 32)), record_(record) {}

  void setEncoder(StreamEncoder& encoder, ResponseEncoder* response, RequestEncoder* request) {
    encoder_ = &encoder;
    response_encoder_ = response;
    request_encoder_ = request;
    encoder_->getStream().addCallbacks(*this);
    stream_ = &encoder_->getStream();
    if (response != nullptr) {
      encoder_->getStream().registerCodecEventCallbacks(this);
    }
    bytes_ = encoder_->getStream().bytesMeter();
  }

  // Http::StreamDecoder
  void decodeData(Buffer::Instance& data, bool end_stream) override {
    record_.addData(id_, data, end_stream);
    received_ += data.toString();
    received_end_ += end_stream ? 1 : 0;
    if (feature("hold") && decisions_.percent(50)) {
      held_.emplace_back(hashOf(data.toString()), std::make_unique<Buffer::OwnedImpl>());
      held_.back().second->move(data);
      if (held_.size() > 5) {
        release();
      }
    }
    data.drain(data.length());
    if (!merge_data || feature("react")) {
      react(feature("react") ? 25 : 5);
    }
    remoteEnd(end_stream);
  }
  void decodeMetadata(MetadataMapPtr&& metadata) override {
    std::string text = "metadata";
    for (const auto& [key, value] :
         std::map<std::string, std::string>(metadata->begin(), metadata->end())) {
      absl::StrAppend(&text, " ", key, "=", value);
    }
    record_.add(id_, text);
  }

  // Http::RequestDecoder
  void decodeHeaders(RequestHeaderMapSharedPtr&& headers, bool end_stream) override {
    onHeaders(*headers, end_stream);
  }
  void decodeTrailers(RequestTrailerMapPtr&& trailers) override { onTrailers(*trailers); }
  void sendLocalReply(Code code, absl::string_view body,
                      const std::function<void(ResponseHeaderMap&)>&,
                      const std::optional<Grpc::Status::GrpcStatus>,
                      absl::string_view details) override {
    record_.add(id_, absl::StrCat("local reply ", static_cast<int>(code), " ", body, " ", details));
  }
  StreamInfo::StreamInfo& streamInfo() override { PANIC("not used"); }
  AccessLog::InstanceSharedPtrVector accessLogHandlers() override { return {}; }
  RequestDecoderHandlePtr getRequestDecoderHandle() override {
    return std::make_unique<Handle>(*this);
  }

  // Http::ResponseDecoder
  void decode1xxHeaders(ResponseHeaderMapPtr&& headers) override {
    record_.add(id_, absl::StrCat("1xx", describe(*headers)));
  }
  void decodeHeaders(ResponseHeaderMapPtr&& headers, bool end_stream) override {
    onHeaders(*headers, end_stream);
  }
  void decodeTrailers(ResponseTrailerMapPtr&& trailers) override { onTrailers(*trailers); }
  void dumpState(std::ostream&, int) const override {}
  ResponseDecoderHandlePtr createResponseDecoderHandle() override { return nullptr; }

  // Http::StreamCallbacks
  void onResetStream(StreamResetReason reason, absl::string_view details) override {
    record_.add(id_, absl::StrCat("reset ", static_cast<int>(reason), " ", details, " ",
                                  encoder_->getStream().responseDetails()));
    was_reset_ = true;
    encoder_ = nullptr;
  }
  void onAboveWriteBufferHighWatermark() override {
    ++blocked_;
    if (connection_event_ != nullptr && (*connection_event_ || feature("own"))) {
      reactToWatermark(25);
    }
  }
  void onBelowWriteBufferLowWatermark() override {
    --blocked_;
    // The own buffer of a stream is drained while the library writes, when nghttp2 cannot be
    // called.
    if (connection_event_ != nullptr && (*connection_event_ || (feature("own") && !nghttp2_run))) {
      reactToWatermark(50);
    }
  }
  void reactToWatermark(uint32_t probability) {
    if (!open() || !(feature("act") || feature("own")) || !decisions_.percent(probability)) {
      return;
    }
    const uint32_t kind = decisions_.below(100);
    // nghttp2 cannot be called while it writes.
    if (nghttp2_run && connection_->in_write_ > 0) {
      readDisable(true);
      return;
    }
    if (kind < 20) {
      resetStream(StreamResetReason::LocalReset);
    } else if (kind < 30) {
      readDisable(true);
    } else if (kind < 33 && feature("close")) {
      connection_->close(Network::ConnectionCloseType::NoFlush, "watermark");
    } else {
      send(decisions_);
    }
  }

  // Http::CodecEventCallbacks
  void onCodecEncodeComplete() override { record_.addEncodeComplete(id_); }
  void onCodecLowLevelReset() override { record_.add(id_, "low level reset"); }

  // Http::StreamResetHandler
  void resetStream(StreamResetReason reason) override {
    if (open()) {
      encoder_->getStream().resetStream(reason);
    }
  }

  bool open() const { return encoder_ != nullptr; }

  void setAccount(Buffer::BufferMemoryAccountSharedPtr account) {
    account_ = std::move(account);
    encoder_->getStream().setAccount(account_);
  }

  void readDisable(bool disable) {
    if (disable || reads_disabled_ > 0) {
      reads_disabled_ += disable ? 1 : -1;
      encoder_->getStream().readDisable(disable);
    }
  }

  static std::string fieldsOf(const HeaderMap& headers) {
    std::string pseudo, regular;
    headers.iterate([&](const HeaderEntry& entry) {
      const absl::string_view name = entry.key().getStringView();
      absl::StrAppend(name[0] == ':' ? &pseudo : &regular, " ", name, "=",
                      entry.value().getStringView());
      return HeaderMap::Iterate::Continue;
    });
    return pseudo + regular;
  }
  void expectBlock(const HeaderMap& headers) { expected_blocks_.push_back(fieldsOf(headers)); }
  std::vector<std::string> expected_blocks_;
  std::string expected_body_;
  Stream* stream_{nullptr};
  std::optional<uint32_t> encoder_id_;
  std::string received_;
  int received_end_{0};
  int reads_disabled_{0};
  bool expect_end_{false};
  bool was_reset_{false};

  // Sends the next part of the message, if there is one.
  void send(Choices& random) {
    if (local_end_) {
      return;
    }
    if (!headers_sent_) {
      headers_sent_ = true;
      local_end_ = random.percent(20);
      if (response_encoder_ != nullptr) {
        if (!avoid_trailers && random.percent(5)) {
          expectBlock(TestResponseHeaderMapImpl{{":status", "103"}});
          response_encoder_->encode1xxHeaders(TestResponseHeaderMapImpl{{":status", "103"}});
          if (!open()) {
            return;
          }
        }
        TestResponseHeaderMapImpl headers{{":status", "200"},
                                          {"content-type", "text/plain"},
                                          {"x-id", absl::StrCat(random.below(20))},
                                          {"x-value", std::string(random.below(200), 'v')}};
        if (feature("connect") && random.percent(15)) {
          headers.setStatus(101);
          headers.setReferenceKey(Headers::get().Connection, "upgrade");
          headers.setReferenceKey(Headers::get().Upgrade, "websocket");
          local_end_ = false;
        }
        addMore(random, headers);
        expectBlock(headers);
        expect_end_ = local_end_;
        response_encoder_->encodeHeaders(headers, local_end_);
      } else {
        TestRequestHeaderMapImpl headers{{":method", local_end_ ? "GET" : "POST"},
                                         {":path", absl::StrCat("/", random.below(20))},
                                         {":scheme", "http"},
                                         {":authority", "host"},
                                         {"x-value", std::string(random.below(200), 'v')}};
        if (feature("connect")) {
          const uint32_t kind = random.below(100);
          if (kind < 15) {
            headers.setMethod("CONNECT");
            headers.removePath();
            headers.removeScheme();
            local_end_ = false;
          } else if (kind < 30) {
            headers.setMethod("GET");
            headers.setReferenceKey(Headers::get().Connection, "upgrade");
            headers.setReferenceKey(Headers::get().Upgrade, "websocket");
            local_end_ = false;
          } else if (kind < 45) {
            headers.setMethod("HEAD");
          }
        }
        addMore(random, headers);
        expectBlock(headers);
        expect_end_ = local_end_;
        const Status status = request_encoder_->encodeHeaders(headers, local_end_);
        RELEASE_ASSERT(status.ok(), "");
      }
    } else if (!avoid_trailers && feature("connect") && random.percent(5)) {
      local_end_ = true;
      expect_end_ = true;
      if (response_encoder_ != nullptr) {
        response_encoder_->encodeTrailers(TestResponseTrailerMapImpl{});
      } else {
        request_encoder_->encodeTrailers(TestRequestTrailerMapImpl{});
      }
    } else if (!avoid_trailers && random.percent(15)) {
      local_end_ = true;
      expect_end_ = true;
      if (response_encoder_ != nullptr) {
        TestResponseTrailerMapImpl trailers{{"grpc-status", "0"},
                                            {"x-id", absl::StrCat(random.below(9))}};
        expectBlock(trailers);
        response_encoder_->encodeTrailers(trailers);
      } else {
        TestRequestTrailerMapImpl trailers{{"x-trailer", "value"}};
        expectBlock(trailers);
        request_encoder_->encodeTrailers(trailers);
      }
    } else {
      local_end_ = random.percent(20);
      const size_t size = random.pick<size_t>({0, 1, 10, 100, 1000, 5000, 20000, 70000});
      Buffer::OwnedImpl body;
      if (random.percent(50)) {
        body.add(bodyOf(id_, sent_, size));
      } else {
        for (size_t offset = 0; offset < size;) {
          const size_t part = std::min<size_t>(size - offset, 1 + random.below(5000));
          body.appendSliceForTest(bodyOf(id_, sent_ + offset, part));
          offset += part;
        }
      }
      expected_body_ += bodyOf(id_, sent_, size);
      expect_end_ = local_end_;
      sent_ += size;
      encoder_->encodeData(body, local_end_);
    }
    maybeComplete();
  }

  // Filters may hold the body for longer than the codec lives.
  void release() {
    if (!held_.empty()) {
      RELEASE_ASSERT(hashOf(held_.front().second->toString()) == held_.front().first,
                     "held body has changed");
      held_.pop_front();
    }
  }
  void finish(Record& record) {
    while (!held_.empty()) {
      release();
    }
    if (feature("stats") && bytes_ != nullptr) {
      record.add(id_,
                 absl::StrCat("bytes ", bytes_->wireBytesSent(), " ", bytes_->wireBytesReceived(),
                              " ", bytes_->headerBytesSent(), " ", bytes_->headerBytesReceived(),
                              " ", bytes_->decompressedHeaderBytesSent(), " ",
                              bytes_->decompressedHeaderBytesReceived()));
    }
  }
  std::deque<std::pair<uint64_t, std::unique_ptr<Buffer::OwnedImpl>>> held_;
  StreamInfo::BytesMeterSharedPtr bytes_;
  const bool* connection_event_{nullptr};
  FuzzConnection* connection_{nullptr};

  const uint32_t id_;
  int blocked_{0};
  Buffer::BufferMemoryAccountSharedPtr account_;

  template <class Headers> void addMore(Choices& random, Headers& headers) {
    if (feature("dup") && random.percent(30)) {
      for (uint32_t i = 1 + random.below(3); i > 0; --i) {
        headers.addCopy(LowerCaseString("set-cookie"), absl::StrCat("c", random.below(4), "=1"));
      }
      for (uint32_t i = 1 + random.below(3); i > 0; --i) {
        headers.addCopy(LowerCaseString("cookie"), absl::StrCat("d", random.below(4), "=1; e=2"));
      }
      for (uint32_t i = 1 + random.below(3); i > 0; --i) {
        headers.addCopy(LowerCaseString("x-empty"), "");
      }
    }
    if (feature("big") && random.percent(30)) {
      for (uint32_t i = 1 + random.below(3); i > 0; --i) {
        headers.addCopy(LowerCaseString(absl::StrCat("x-big-", i)),
                        largeValue(random, random.pick<size_t>({400, 5000, 16300, 16384, 30000})));
      }
    }
  }

private:
  void onHeaders(const HeaderMap& headers, bool end_stream) {
    if (stream_ != nullptr && open()) {
      encoder_id_ = stream_->codecStreamId();
    }
    record_.add(id_, absl::StrCat("headers", describe(headers), end_stream ? " end" : ""));
    received_end_ += end_stream ? 1 : 0;
    react(20);
    remoteEnd(end_stream);
  }
  void onTrailers(const HeaderMap& trailers) {
    ++received_end_;
    record_.add(id_, absl::StrCat("trailers", describe(trailers)));
    remoteEnd(true);
  }

  // What the filters do inside a callback. Independent of other streams.
  void react(uint32_t probability) {
    if (!open() || !decisions_.percent(probability)) {
      return;
    }
    if (feature("close") && decisions_.percent(3)) {
      connection_->close(Network::ConnectionCloseType::NoFlush, "callback");
      return;
    }
    switch (decisions_.below(6)) {
    case 0:
      resetStream(StreamResetReason::LocalReset);
      break;
    case 1:
    case 2:
      readDisable(true);
      break;
    default:
      send(decisions_);
    }
  }

  void remoteEnd(bool end_stream) {
    remote_end_ |= end_stream;
    maybeComplete();
  }
  // The connection manager and the router detach from a stream once both sides are done.
  void maybeComplete() {
    // The connection manager resets a stream if the response is complete before the request.
    if (feature("hcm") && open() && response_encoder_ != nullptr && local_end_ && !remote_end_) {
      resetStream(StreamResetReason::LocalReset);
      return;
    }
    if (open() && local_end_ && remote_end_) {
      encoder_->getStream().removeCallbacks(*this);
      if (response_encoder_ != nullptr) {
        encoder_->getStream().registerCodecEventCallbacks(nullptr);
      }
      encoder_ = nullptr;
    }
  }

  Choices decisions_;
  Record& record_;
  StreamEncoder* encoder_{};
  ResponseEncoder* response_encoder_{};
  RequestEncoder* request_encoder_{};
  bool headers_sent_{false};
  bool local_end_{false};
  bool remote_end_{false};
  size_t sent_{0};
};

class FuzzCase : public ServerConnectionCallbacks {
public:
  FuzzCase(Environment& env, uint64_t seed, bool oghttp2, bool server)
      : env_(env), seed_(seed), random_(seed), server_(server), connection_(*env.dispatcher_),
        written_frames_(server) {
    envoy::config::core::v3::Http2ProtocolOptions options;
    options.mutable_use_oghttp2_codec()->set_value(oghttp2);
    options.mutable_hpack_table_size()->set_value(
        random_.pick<uint32_t>({4096, 4096, 0, 100, 65536}));
    options.mutable_initial_stream_window_size()->set_value(
        random_.pick<uint32_t>({65535, 100000, 1 << 24}));
    options.mutable_initial_connection_window_size()->set_value(
        random_.pick<uint32_t>({65535, 200000, 1 << 24}));
    options.mutable_max_concurrent_streams()->set_value(random_.pick<uint32_t>({100, 100, 4}));
    options.set_allow_metadata(random_.percent(20));
    if (feature("connect")) {
      options.set_allow_connect(random_.percent(70));
    }
    if (feature("time")) {
      if (random_.percent(50)) {
        auto* const keepalive = options.mutable_connection_keepalive();
        keepalive->mutable_interval()->set_seconds(10);
        keepalive->mutable_timeout()->set_seconds(5);
        keepalive->mutable_interval_jitter()->set_value(0);
        if (random_.percent(50)) {
          keepalive->mutable_connection_idle_interval()->set_seconds(7);
        }
      }
      flush_timeout_ = random_.percent(70);
    }
    if (feature("conn")) {
      connection_.high_ = random_.pick<uint64_t>({500, 20000, 100000, 1024 * 1024});
      connection_.buffer_limit_ = random_.pick<uint32_t>({1024 * 1024, 32768, 3000, 0});
    }
    connection_.on_high_ = [this]() {
      connection_event_ = true;
      connection().onUnderlyingConnectionAboveWriteBufferHighWatermark();
      connection_event_ = false;
    };
    connection_.on_low_ = [this]() {
      connection_event_ = true;
      connection().onUnderlyingConnectionBelowWriteBufferLowWatermark();
      connection_event_ = false;
    };
    connection_.on_close_ = [this](std::string details) {
      record_.add(0, absl::StrCat("closed ", details));
      for (size_t i = 0; i < streams_.size(); ++i) {
        streams_[i]->resetStream(StreamResetReason::ConnectionTermination);
      }
    };
    if (feature("shed") && random_.percent(50)) {
      ON_CALL(env.overload_manager_, getLoadShedPoint(testing::_))
          .WillByDefault(testing::Return(&shed_point_));
    } else {
      ON_CALL(env.overload_manager_, getLoadShedPoint(testing::_))
          .WillByDefault(testing::Return(nullptr));
    }
    options.mutable_override_stream_error_on_invalid_http_message()->set_value(random_.percent(30));
    if (random_.percent(30)) {
      options.mutable_max_outbound_frames()->set_value(5 + random_.below(40));
      options.mutable_max_outbound_control_frames()->set_value(3 + random_.below(10));
      options.mutable_max_consecutive_inbound_frames_with_empty_payload()->set_value(
          random_.below(4));
      options.mutable_max_inbound_priority_frames_per_stream()->set_value(random_.below(4));
      options.mutable_max_inbound_window_update_frames_per_data_frame_sent()->set_value(
          1 + random_.below(3));
    }
    const auto valid_options =
        ::Envoy::Http2::Utility::initializeAndValidateOptions(options).value();
    if (server) {
      codec_ = std::make_unique<ServerConnectionImpl>(
          connection_, *this, env.stats_, env.random_, valid_options, 60, 100,
          envoy::config::core::v3::HttpProtocolOptions::ALLOW, env.overload_manager_);
      peer_.bytes_ = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    } else {
      client_ = std::make_unique<ClientConnectionImpl>(connection_, *this, env.stats_, env.random_,
                                                       valid_options, 60, 100,
                                                       ProdNghttp2SessionFactory::get());
    }
    if (random_.percent(20)) {
      envoy::config::overload::v3::BufferFactoryConfig config;
      config.set_minimum_account_to_track_power_of_two(10);
      buffer_factory_ = std::make_unique<Buffer::WatermarkBufferFactory>(config);
    }
    sendSettings();
  }

  // Destroys the codec, and adds what is only known afterwards.
  void end(std::string& record) {
    destroyCodec();
    absl::StrAppend(&record, late_.finish());
    std::string state;
    for (const auto& gauge : env_.store_.gauges()) {
      if (feature("stats") && gauge->value() > 0) {
        absl::StrAppend(&state, " ", gauge->name(), "=", gauge->value());
      }
    }
    absl::StrAppend(&record, "left over", state, "\n");
  }

  ~FuzzCase() override { destroyCodec(); }

  void destroyCodec() {
    if (std::exchange(destroyed_, true)) {
      return;
    }
    // The codec has to outlive what it has written.
    connection_.output_.drain(connection_.output_.length());
    codec_.reset();
    client_.reset();
    env_.dispatcher_->clearDeferredDeleteList();
    for (const auto& stream : streams_) {
      if (stream->account_ != nullptr) {
        stream->account_->clearDownstream();
      }
      stream->finish(late_);
    }
  }

  // Http::ConnectionCallbacks
  void onGoAway(GoAwayErrorCode error) override {
    record_.add(0, absl::StrCat("goaway ", static_cast<int>(error)));
  }
  void onSettings(ReceivedSettings& settings) override {
    record_.add(0, absl::StrCat("settings ", settings.maxConcurrentStreams().value_or(0)));
  }
  void onMaxStreamsChanged(uint32_t streams) override {
    record_.add(0, absl::StrCat("max streams ", streams));
  }

  // Http::ServerConnectionCallbacks
  RequestDecoder& newStream(ResponseEncoder& encoder, bool) override {
    // The codec does not know the stream ID yet.
    const uint32_t id = streams_.size() + 1;
    FuzzStream& stream = *streams_.emplace_back(std::make_unique<FuzzStream>(seed_, id, record_));
    stream.setEncoder(encoder, &encoder, nullptr);
    connect(stream);
    if (flush_timeout_) {
      encoder.getStream().setFlushTimeout(std::chrono::seconds(6));
    }
    addAccount(stream);
    return stream;
  }

  void connect(FuzzStream& stream) {
    stream.connection_event_ = &connection_event_;
    stream.connection_ = &connection_;
  }

  std::string run() {
    const int steps = 10 + random_.below(60);
    for (int i = 0; i < steps && ok_ && isOpen(); ++i) {
      addFrames();
      if (random_.percent(40)) {
        // Often in the middle of a frame.
        deliver(random_.percent(60) ? peer_.bytes_.size() : random_.below(peer_.bytes_.size() + 1));
      }
      if (ok_ && isOpen() && random_.percent(50)) {
        act();
      }
      if (feature("conn")) {
        if (isOpen() && random_.percent(70)) {
          connection_.drainOutput(random_.percent(50)
                                      ? connection_.output_.length()
                                      : random_.below(connection_.output_.length() + 1));
          finishStep();
        }
      } else if (random_.percent(70)) {
        connection_.output_.drain(connection_.output_.length());
      }
      if (feature("time") && ok_ && isOpen() && random_.percent(20)) {
        env_.time_system_.advanceTimeAndRun(std::chrono::seconds(1 + random_.below(5)),
                                            *env_.dispatcher_,
                                            Event::Dispatcher::RunType::NonBlock);
        finishStep();
      }
      if (feature("hold") && !streams_.empty() && random_.percent(30)) {
        random_.pick(streams_)->release();
      }
    }
    if (ok_ && isOpen()) {
      deliver(peer_.bytes_.size());
    }
    if (!by_stream) {
      return record_.finish();
    }
    for (int i = 0; i < 3 && ok_ && isOpen(); ++i) {
      connection_.drainOutput(connection_.output_.length());
      for (const PeerStream& stream : peer_streams_) {
        peer_.frame(PeerWriter::WindowUpdate, 0, stream.id, PeerWriter::number(1000000));
      }
      peer_.frame(PeerWriter::WindowUpdate, 0, 0, PeerWriter::number(10000000));
      deliver(peer_.bytes_.size());
    }
    if (feature("oracle")) {
      checkStreams();
    }
    return record_.finish() + written_frames_.finish();
  }

  // Compares what the proxy has sent with what the peer has received.
  void checkStreams() {
    for (size_t i = 0; i < streams_.size(); ++i) {
      const FuzzStream& stream = *streams_[i];
      // The server does not know the ID of its streams; their headers tell it.
      const auto id = server_ ? stream.encoder_id_ : std::optional<uint32_t>(stream.id_);
      if (!id.has_value()) {
        continue;
      }
      const auto* const received = written_frames_.find(*id);
      std::string problems;
      if (!hostile_) {
        const std::string& sent = peer_sent_[*id];
        if (!absl::StartsWith(sent, stream.received_)) {
          problems += " WRONG INBOUND BODY";
        }
        if (stream.received_end_ > 1) {
          problems += " several inbound ends";
        }
        bool peer_open = true;
        for (const PeerStream& peer : peer_streams_) {
          if (peer.id == *id) {
            peer_open = peer.open;
          }
        }
        if (ok_ && isOpen() && !stream.was_reset_ && stream.reads_disabled_ == 0 &&
            (received == nullptr || !received->reset)) {
          if (stream.received_.size() != sent.size()) {
            absl::StrAppend(&problems, " inbound body is not complete ", stream.received_.size(),
                            " of ", sent.size());
          }
          if (!peer_open && stream.received_end_ == 0 && !peer_reset_[*id]) {
            problems += " inbound end is missing";
          }
        }
      }
      if (received == nullptr) {
        if (!stream.expected_blocks_.empty() && ok_ && isOpen() && !stream.was_reset_) {
          problems += " nothing was written";
        }
      } else {
        problems += received->problems;
        if (!absl::StartsWith(stream.expected_body_, received->all_body)) {
          problems += " WRONG BODY";
        }
        for (size_t j = 0; j < received->blocks.size(); ++j) {
          if (j >= stream.expected_blocks_.size() ||
              received->blocks[j] != stream.expected_blocks_[j]) {
            problems += " WRONG HEADERS";
            break;
          }
        }
        if (ok_ && isOpen() && !stream.was_reset_ && !received->reset) {
          if (received->all_body.size() != stream.expected_body_.size()) {
            absl::StrAppend(&problems, " body is not complete ", received->all_body.size(), " of ",
                            stream.expected_body_.size());
          }
          if (received->blocks.size() != stream.expected_blocks_.size()) {
            problems += " header block is missing";
          }
          if (received->ended != stream.expect_end_) {
            problems += received->ended ? " ended too early" : " END_STREAM is missing";
          }
        }
      }
      if (!problems.empty()) {
        printf("ORACLE seed %llu stream %u:%s\n", static_cast<unsigned long long>(seed_), *id,
               problems.c_str());
      }
    }
  }

private:
  struct PeerStream {
    uint32_t id;
    bool open;
    // What the peer has declared and sent.
    std::optional<size_t> content_length;
    size_t sent;
    bool headers_sent;
  };

  bool isOpen() const { return connection_.state() == Network::Connection::State::Open; }

  ConnectionImpl& codec() { return server_ ? static_cast<ConnectionImpl&>(*codec_) : *client_; }
  Connection& connection() { return server_ ? static_cast<Connection&>(*codec_) : *client_; }

  void addAccount(FuzzStream& stream) {
    if (buffer_factory_ != nullptr) {
      stream.setAccount(buffer_factory_->createAccount(stream));
    }
  }

  void sendSettings() {
    std::string payload;
    if (avoid_small_windows) {
      payload += PeerWriter::setting(4, 100000000);
      peer_.frame(PeerWriter::WindowUpdate, 0, 0, PeerWriter::number(100000000));
    } else if (random_.percent(50)) {
      payload += PeerWriter::setting(4, random_.pick<uint32_t>({0, 100, 30000, 65535, 1000000}));
    }
    if (random_.percent(30)) {
      payload += PeerWriter::setting(1, random_.pick<uint32_t>({0, 200, 4096, 100000}));
    }
    if (random_.percent(20)) {
      payload += PeerWriter::setting(5, random_.pick<uint32_t>({16384, 20000, 100000}));
    }
    if (!server_ && random_.percent(30)) {
      payload += PeerWriter::setting(3, random_.pick<uint32_t>({1, 3, 1000}));
    }
    if (random_.percent(10)) {
      payload += PeerWriter::setting(0x99, 1);
    }
    peer_.frame(PeerWriter::Settings, 0, 0, payload);
  }

  // One of the last streams of the peer, or nullptr.
  PeerStream* pickStream(bool open) {
    std::vector<PeerStream*> candidates;
    for (PeerStream& stream : peer_streams_) {
      if (stream.open == open) {
        candidates.push_back(&stream);
      }
    }
    return candidates.empty() ? nullptr : random_.pick(candidates);
  }

  void addMessageHeaders(PeerStream& stream, PeerWriter::Fields fields) {
    for (uint32_t i = random_.below(4); i > 0; --i) {
      fields.emplace_back(absl::StrCat("x-header-", random_.below(8)),
                          std::string(random_.pick<size_t>({0, 1, 20, 60, 300}), 'h'));
    }
    if (feature("big") && random_.percent(15)) {
      for (uint32_t i = 1 + random_.below(3); i > 0; --i) {
        fields.emplace_back("x-large",
                            std::string(random_.pick<size_t>({3000, 15000, 25000}), 'l'));
      }
    }
    if (feature("big") && random_.percent(5)) {
      for (uint32_t i = 0; i < 105; ++i) {
        fields.emplace_back(absl::StrCat("x-", i), "1");
      }
    }
    if (random_.percent(10)) {
      fields.emplace_back("cookie", absl::StrCat("a=", random_.below(5)));
      fields.emplace_back("cookie", "b=2");
    }
    if (random_.percent(35)) {
      stream.content_length = random_.pick<size_t>({0, 5, 10, 50, 1000, 6000, 20000});
      fields.emplace_back("content-length", absl::StrCat(*stream.content_length));
    }
    if (hostile_ && random_.percent(4)) {
      // Some of these are not allowed.
      fields.push_back(random_.pick<std::pair<std::string, std::string>>({{"Upper", "case"},
                                                                          {"connection", "close"},
                                                                          {"te", "trailers"},
                                                                          {"te", "gzip"},
                                                                          {"host", "other"},
                                                                          {"x-value", "a\nb"},
                                                                          {"x-utf8", "\xc3\xa4"},
                                                                          {"bad name", "x"},
                                                                          {"", "empty"},
                                                                          {":late", "pseudo"},
                                                                          {"content-length", "7"},
                                                                          {"under_score", "1"}}));
    }
    stream.headers_sent = true;
    const bool end_stream = random_.percent(15);
    stream.open = !end_stream;
    peer_.headers(random_, stream.id, fields, end_stream);
  }

  void addRequest() {
    next_stream_id_ += 2;
    peer_streams_.push_back({next_stream_id_, true, {}, 0, false});
    PeerWriter::Fields fields = {{":method", random_.percent(70) ? "POST" : "GET"},
                                 {":path", absl::StrCat("/", random_.below(10))},
                                 {":scheme", "http"},
                                 {":authority", "host"}};
    if (feature("connect")) {
      const uint32_t kind = random_.below(100);
      if (kind < 10) {
        fields = {{":method", "CONNECT"}, {":authority", "host:443"}};
      } else if (kind < 25) {
        fields[0].second = "CONNECT";
        fields.emplace_back(":protocol", "websocket");
      } else if (kind < 35) {
        fields[0].second = "HEAD";
      }
    }
    if (hostile_ && random_.percent(2)) {
      fields.erase(fields.begin() + random_.below(fields.size()));
    }
    addMessageHeaders(peer_streams_.back(), std::move(fields));
  }

  void addResponseHeaders(PeerStream& stream) {
    if (random_.percent(10)) {
      peer_.headers(random_, stream.id, {{":status", random_.percent(50) ? "103" : "100"}}, false);
    }
    addMessageHeaders(
        stream,
        {{":status", random_.pick<std::string>({"200", "200", "200", "404", "204", "304"})}});
  }

  void addData(PeerStream& stream) {
    size_t size = random_.pick<size_t>({0, 1, 5, 10, 50, 1000, 4096, 5000, 16384});
    bool end_stream = random_.percent(15);
    if (stream.content_length.has_value() && random_.percent(70)) {
      // Mostly stay within the declared length.
      size = std::min(size, *stream.content_length - std::min(*stream.content_length, stream.sent));
      end_stream = stream.sent + size == *stream.content_length;
    }
    peer_.data(random_, stream.id, bodyOf(stream.id, stream.sent, size), end_stream);
    peer_sent_[stream.id] += bodyOf(stream.id, stream.sent, size);
    stream.sent += size;
    stream.open = !end_stream;
  }

  void addFrames() {
    PeerStream* stream = pickStream(true);
    const uint32_t kind = random_.below(100);
    if (server_ && (kind < 20 || (stream == nullptr && kind < 80))) {
      addRequest();
    } else if (kind < 80) {
      if (stream == nullptr) {
        return;
      }
      if (!stream->headers_sent) {
        addResponseHeaders(*stream);
      } else if (kind < 74) {
        // Frames of one stream often come in a row.
        for (uint32_t i = 1 + random_.below(4); i > 0 && stream->open; --i) {
          addData(*stream);
        }
      } else {
        stream->open = false;
        peer_.headers(random_, stream->id, {{"x-trailer", absl::StrCat(random_.below(3))}},
                      !(hostile_ && random_.percent(5)));
      }
    } else if (kind < 90) {
      const uint32_t id = stream == nullptr || random_.percent(50) ? 0 : stream->id;
      peer_.frame(PeerWriter::WindowUpdate, 0, id,
                  PeerWriter::number(random_.pick<uint32_t>({1, 100, 10000, 100000})));
    } else if (kind < 93 && stream != nullptr) {
      stream->open = false;
      peer_reset_[stream->id] = true;
      peer_.frame(PeerWriter::RstStream, 0, stream->id, PeerWriter::number(random_.below(14)));
    } else if (kind < 95) {
      peer_.frame(PeerWriter::Ping, random_.percent(20) ? PeerWriter::Ack : 0, 0, "12345678");
    } else if (kind < 96) {
      sendSettings();
    } else if (kind < 97) {
      peer_.frame(PeerWriter::Settings, PeerWriter::Ack, 0, "");
    } else if (kind < 98) {
      peer_.frame(PeerWriter::Priority, 0, stream == nullptr ? 1 : stream->id,
                  PeerWriter::number(0) + "a");
    } else if (hostile_) {
      addUnusualFrame(stream);
    }
  }

  void addUnusualFrame(PeerStream* stream) {
    PeerStream* closed = pickStream(false);
    const uint32_t id = stream != nullptr ? stream->id : 1;
    const uint32_t closed_id = closed != nullptr ? closed->id : 1;
    switch (random_.below(16)) {
    case 0:
      peer_.frame(PeerWriter::GoAway, 0, 0,
                  PeerWriter::number(id) + PeerWriter::number(random_.below(3)));
      break;
    case 1:
      peer_.frame(0x20, 0xff, id, "unknown");
      break;
    case 2:
      peer_.data(random_, closed_id, bodyOf(closed_id, 0, random_.below(6000)), false);
      break;
    case 3:
      peer_.headers(random_, closed_id, {{"x-late", "1"}}, true);
      break;
    case 4:
      peer_.data(random_, next_stream_id_ + 20, "idle", false);
      break;
    case 5:
      peer_.frame(PeerWriter::WindowUpdate, 0, random_.percent(50) ? 0 : id, PeerWriter::number(0));
      break;
    case 6:
      peer_.frame(PeerWriter::WindowUpdate, 0, random_.percent(50) ? 0 : id,
                  PeerWriter::number(0x7fffffff));
      break;
    case 7:
      peer_.frame(PeerWriter::Continuation, PeerWriter::EndHeaders, id, "");
      break;
    case 8:
      peer_.frame(PeerWriter::Data, 0, id, bodyOf(id, 0, 16385));
      break;
    case 9:
      // More padding than payload.
      peer_.frame(PeerWriter::Data, PeerWriter::Padded, id, "\x10short");
      break;
    case 10:
      // An index that does not exist.
      peer_.frame(PeerWriter::Headers, PeerWriter::EndHeaders, next_stream_id_ + 2, "\xff\x7f");
      break;
    case 11:
      peer_.frame(PeerWriter::RstStream, 0, closed_id, PeerWriter::number(8));
      break;
    case 12:
      peer_.frame(PeerWriter::Ping, 0, 0, "short");
      break;
    case 13:
      peer_.frame(PeerWriter::Metadata, PeerWriter::EndHeaders, id, std::string("\0\1k\1v", 5));
      break;
    case 14:
      peer_.frame(PeerWriter::PushPromise, PeerWriter::EndHeaders, id, PeerWriter::number(2));
      break;
    default:
      peer_.frame(PeerWriter::RstStream, 0, next_stream_id_ + 20, PeerWriter::number(8));
    }
  }

  // Lets the codec read the next bytes of the peer.
  void deliver(size_t size) {
    if (size == 0) {
      return;
    }
    Buffer::OwnedImpl read_buffer;
    const bool small_slices = random_.percent(30);
    for (size_t offset = 0; offset < size;) {
      if (small_slices) {
        const size_t part = std::min<size_t>(size - offset, 1 + random_.below(3000));
        read_buffer.appendSliceForTest(peer_.bytes_.substr(offset, part));
        offset += part;
        continue;
      }
      // Like a read from a socket.
      Buffer::Reservation reservation = read_buffer.reserveForRead();
      const size_t part = std::min<size_t>(size - offset, reservation.slices()[0].len_);
      memcpy(reservation.slices()[0].mem_, peer_.bytes_.data() + offset, part);
      reservation.commit(part);
      offset += part;
    }
    peer_.bytes_.erase(0, size);
    const Status status = codec().dispatch(read_buffer);
    if (!status.ok()) {
      ok_ = false;
      record_.add(0, absl::StrCat("error ", status.message()));
    } else if (read_buffer.length() > 0) {
      record_.add(0, absl::StrCat("left ", read_buffer.length()));
    }
    finishStep();
  }

  // Something that happens between two reads.
  void act() {
    const uint32_t kind = random_.below(100);
    if (!server_ && kind < 35) {
      newRequest();
    } else if (kind < 37) {
      connection().goAway();
    } else if (kind < 39) {
      connection().shutdownNotice();
    } else {
      std::vector<FuzzStream*> open;
      for (const auto& stream : streams_) {
        if (stream->open()) {
          open.push_back(stream.get());
        }
      }
      if (open.empty()) {
        return;
      }
      FuzzStream& stream = *random_.pick(open);
      if (kind < 80) {
        for (uint32_t i = 1 + random_.below(3); i > 0 && stream.open(); --i) {
          stream.send(random_);
        }
      } else if (kind < 92) {
        stream.readDisable(random_.percent(30));
      } else {
        stream.resetStream(random_.percent(50) ? StreamResetReason::LocalReset
                                               : StreamResetReason::LocalRefusedStreamReset);
        if (feature("close") && isOpen() && random_.percent(10)) {
          connection_.close(Network::ConnectionCloseType::NoFlush, "action");
        }
      }
    }
    finishStep();
  }

  void newRequest() {
    next_stream_id_ += 2;
    FuzzStream& stream =
        *streams_.emplace_back(std::make_unique<FuzzStream>(seed_, next_stream_id_, record_));
    RequestEncoder& encoder = client_->newStream(stream);
    stream.setEncoder(encoder, nullptr, &encoder);
    connect(stream);
    stream.send(random_);
    peer_streams_.push_back({next_stream_id_, true, {}, 0, false});
  }

  void finishStep() {
    env_.dispatcher_->run(Event::Dispatcher::RunType::NonBlock);
    if (by_stream) {
      written_frames_.add(std::exchange(connection_.written_, {}));
      return;
    }
    if (!connection_.written_.empty()) {
      std::string frames;
      // Only complete frames are written.
      for (size_t i = 0; i + 9 <= connection_.written_.size();) {
        const auto* header = reinterpret_cast<const uint8_t*>(connection_.written_.data()) + i;
        if (!server_ && i == 0 && absl::StartsWith(connection_.written_, "PRI * ")) {
          i += 24;
          continue;
        }
        const size_t length = header[0] << 16 | header[1] << 8 | header[2];
        absl::StrAppend(&frames, " ", header[3], "/", header[4], "/", header[7] << 8 | header[8],
                        "/", length);
        i += 9 + length;
      }
      record_.add(0, absl::StrCat("wrote ", connection_.written_.size(), " ",
                                  hashOf(connection_.written_), frames));
      connection_.written_.clear();
    }
    std::string state;
    for (const auto& stream : streams_) {
      if (stream->blocked_ != 0) {
        absl::StrAppend(&state, " blocked ", stream->id_);
      }
      if (stream->account_ != nullptr) {
        const auto* account =
            static_cast<const Buffer::BufferMemoryAccountImpl*>(stream->account_.get());
        if (account->balance() != 0) {
          absl::StrAppend(&state, " balance ", stream->id_, "=", account->balance());
        }
      }
    }
    if (feature("stats")) {
      std::map<std::string, uint64_t> values;
      for (const auto& counter : env_.store_.counters()) {
        values[counter->name()] = counter->value();
      }
      for (const auto& gauge : env_.store_.gauges()) {
        values[gauge->name()] = gauge->value();
      }
      for (const auto& [name, value] : values) {
        if (value > 0) {
          absl::StrAppend(&state, " ", absl::StripPrefix(name, "http2."), "=", value);
        }
      }
    }
    if (!state.empty()) {
      record_.add(0, state);
    }
  }

  struct ShedPoint : public Server::LoadShedPoint {
    explicit ShedPoint(Choices& random) : random_(random) {}
    bool shouldShedLoad() override { return random_.percent(3); }
    Choices& random_;
  };

  Environment& env_;
  const uint64_t seed_;
  Choices random_;
  ShedPoint shed_point_{random_};
  std::map<uint32_t, std::string> peer_sent_;
  std::map<uint32_t, bool> peer_reset_;
  bool flush_timeout_{false};
  bool connection_event_{false};
  bool destroyed_{false};
  Record late_;
  const bool server_;
  FuzzConnection connection_;
  Record record_;
  WrittenFrames written_frames_;
  PeerWriter peer_;
  std::vector<PeerStream> peer_streams_;
  uint32_t next_stream_id_{static_cast<uint32_t>(-1)};
  std::unique_ptr<Buffer::WatermarkBufferFactory> buffer_factory_;
  // Outlive the codec, which refers to them.
  std::vector<std::unique_ptr<FuzzStream>> streams_;
  std::unique_ptr<ServerConnectionImpl> codec_;
  std::unique_ptr<ClientConnectionImpl> client_;
  // Whether the peer breaks the rules of the protocol.
  const bool hostile_{random_.percent(50)};
  bool ok_{true};
};

int run(int argc, char** argv) {
  RELEASE_ASSERT(argc == 5, "usage: codec_fuzz ng|og server|client <first seed> <cases>");
  Logger::Registry::setLogLevel(getenv("CODEC_FUZZ_LOG") != nullptr ? Logger::Levels::critical
                                                                    : Logger::Levels::off);
  if (const char* guards = getenv("CODEC_FUZZ_GUARDS"); guards != nullptr) {
    for (const absl::string_view guard : absl::StrSplit(guards, ',', absl::SkipEmpty())) {
      Runtime::maybeSetRuntimeGuard(absl::StrCat("envoy.reloadable_features.", guard), true);
    }
  }
  merge_data = getenv("CODEC_FUZZ_MERGE") != nullptr;
  by_stream = merge_data || getenv("CODEC_FUZZ_BY_STREAM") != nullptr;
  const char* const avoid = getenv("CODEC_FUZZ_AVOID");
  avoid_trailers = avoid != nullptr && absl::string_view(avoid) == "trailers";
  avoid_small_windows = avoid != nullptr && absl::string_view(avoid) == "window";
  if (const char* names = getenv("CODEC_FUZZ_FEATURES"); names != nullptr) {
    for (const absl::string_view name : absl::StrSplit(names, ',', absl::SkipEmpty())) {
      features.insert(std::string(name));
    }
  }
  nghttp2_run = absl::string_view(argv[1]) == "ng";
  const uint64_t first = std::strtoull(argv[3], nullptr, 10);
  const uint64_t count = std::strtoull(argv[4], nullptr, 10);
  const bool print_records = count == 1 || getenv("CODEC_FUZZ_PRINT") != nullptr;
  for (uint64_t seed = first; seed < first + count; ++seed) {
    Environment env;
    env.time_system_.setSystemTime(SystemTime(std::chrono::seconds(1000000)));
    if (getenv("CODEC_FUZZ_TRACE") != nullptr) {
      printf("seed %llu\n", static_cast<unsigned long long>(seed));
      fflush(stdout);
    }
    std::string record;
    {
      auto fuzz_case = std::make_unique<FuzzCase>(env, seed, absl::string_view(argv[1]) == "og",
                                                  absl::string_view(argv[2]) == "server");
      record = fuzz_case->run();
      fuzz_case->end(record);
    }
    if (print_records) {
      printf("== %llu\n%s", static_cast<unsigned long long>(seed), record.c_str());
    } else {
      printf("%llu %016llx %zu\n", static_cast<unsigned long long>(seed),
             static_cast<unsigned long long>(hashOf(record)), record.size());
    }
  }
  return 0;
}

} // namespace
} // namespace Http2
} // namespace Http
} // namespace Envoy

int main(int argc, char** argv) { return Envoy::Http::Http2::run(argc, argv); }
