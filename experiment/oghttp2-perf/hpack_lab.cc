// Measures and compares QUICHE's HPACK coder alone. Uses only classes that every version of QUICHE
// has, so that the original version can serve as the reference. Needs macOS for the cycle counter.
//
//   hpack_lab digest   prints hashes of everything that the encoder writes and that the decoder
//                      delivers, for valid, truncated and damaged input in random fragments
//   hpack_lab cpu      prints the cost of encoding and decoding some typical values

#include <libproc.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <functional>
#include <random>
#include <string>
#include <utility>
#include <vector>

#include "absl/strings/str_cat.h"
#include "absl/types/span.h"
#include "quiche/common/http/http_header_block.h"
#include "quiche/http2/core/spdy_headers_handler_interface.h"
#include "quiche/http2/hpack/hpack_decoder_adapter.h"
#include "quiche/http2/hpack/hpack_encoder.h"

namespace {

using HeaderList = std::vector<std::pair<std::string, std::string>>;
using Random = std::mt19937_64;

constexpr absl::string_view Alphanumeric =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

std::string randomText(Random& rng, absl::string_view alphabet, size_t size) {
  std::string text;
  for (size_t i = 0; i < size; ++i) {
    text.push_back(alphabet[rng() % alphabet.size()]);
  }
  return text;
}

struct Digest {
  void add(absl::string_view bytes) {
    for (const unsigned char c : bytes) {
      value = (value ^ c) * 1099511628211ULL;
    }
    value = (value ^ bytes.size()) * 1099511628211ULL;
  }
  uint64_t value{14695981039346656037ULL};
};

class RecordingHandler : public spdy::SpdyHeadersHandlerInterface {
public:
  void OnHeaderBlockStart() override {}
  void OnHeader(absl::string_view key, absl::string_view value) override {
    if (digest_ != nullptr) {
      digest_->add(key);
      digest_->add(value);
    }
    ++headers_;
  }
  void OnHeaderBlockEnd(size_t uncompressed, size_t) override { uncompressed_ += uncompressed; }

  Digest* digest_{};
  uint64_t headers_{};
  uint64_t uncompressed_{};
};

// The encoder takes the header list directly if this version can do that, as Envoy does then.
template <class Encoder> std::string encode(Encoder& encoder, const HeaderList& headers) {
  if constexpr (requires(std::vector<typename Encoder::Representation> fields) {
                  encoder.EncodeFields(fields, 0);
                }) {
    std::vector<typename Encoder::Representation> fields(headers.begin(), headers.end());
    return encoder.EncodeFields(fields, 0);
  } else {
    quiche::HttpHeaderBlock block;
    for (const auto& [name, value] : headers) {
      block.AppendValueOrAddHeader(name, value);
    }
    return encoder.EncodeHeaderBlock(block);
  }
}

std::string randomValue(Random& rng) {
  switch (rng() % 9) {
  case 0:
    return absl::StrCat(rng() % 20);
  case 1: // No cursor ever gets in step with another one if all codes have the same length.
    return std::string(rng() % 400, "0aX~\x01{"[rng() % 6]);
  case 2: {
    std::string value;
    for (size_t i = rng() % 120; i > 0; --i) {
      value.push_back(static_cast<char>(1 + rng() % 255));
    }
    return value;
  }
  case 3:
    return absl::StrCat("a=", rng() % 9, "; b=", rng() % 9);
  case 4:
    return rng() % 2 == 0 ? "GET" : "gzip, deflate";
  case 5:
    return randomText(rng, Alphanumeric, rng() % 700);
  case 6:
    return randomText(rng, "0123456789abcdef-", rng() % 90);
  case 7: // Long codes between short ones.
    return randomText(rng, "aeiou019{}|~^<>\\\"", rng() % 300);
  default:
    return "";
  }
}

HeaderList randomHeaders(Random& rng) {
  static const std::vector<std::string> names = {
      ":method",        ":path",       ":scheme",      ":authority", ":status",
      "accept",         "cookie",      "content-type", "set-cookie", "accept-encoding",
      "x-request-id",   "x-a",         "x-b",          "etag",       "x-a-very-long-name-number-1",
      "content-length", "traceparent", "user-agent",   "te",         ""};
  HeaderList headers;
  for (size_t count = rng() % 18; count > 0; --count) {
    std::string name = names[rng() % names.size()];
    if (rng() % 10 == 0) {
      absl::StrAppend(&name, rng() % 300);
    }
    if (std::none_of(headers.begin(), headers.end(),
                     [&](const auto& header) { return header.first == name; })) {
      headers.emplace_back(std::move(name), randomValue(rng));
    }
  }
  return headers;
}

// Feeds a block in random fragments. Returns false after an error.
bool decode(spdy::HpackDecoderAdapter& decoder, RecordingHandler& handler, absl::string_view block,
            Random& rng, size_t max_fragment) {
  decoder.HandleControlFrameHeadersStart(&handler);
  while (!block.empty()) {
    const size_t size = std::min<size_t>(block.size(), 1 + rng() % max_fragment);
    if (!decoder.HandleControlFrameHeadersData(block.data(), size)) {
      return false;
    }
    block.remove_prefix(size);
  }
  return decoder.HandleControlFrameHeadersComplete();
}

void printDigests() {
  Digest encoded;
  Digest decoded;
  uint64_t bytes = 0;
  uint64_t errors = 0;
  uint64_t blocks = 0;
  for (const size_t bound : {0, 32, 100, 512, 4096, 65536}) {
    for (int variant = 0; variant < 4; ++variant) {
      Random rng(bound * 7 + variant);
      spdy::HpackEncoder encoder;
      encoder.SetHeaderTableSizeBound(bound);
      encoder.ApplyHeaderTableSizeSetting(65536);
      if (variant % 2 == 1) {
        encoder.DisableCookieCrumbling();
      }
      if (variant / 2 == 1) {
        encoder.DisableHuffman();
      }
      spdy::HpackDecoderAdapter decoder;
      decoder.ApplyHeaderTableSizeSetting(65536);
      RecordingHandler handler;
      handler.digest_ = &decoded;
      for (int i = 0; i < 1500; ++i, ++blocks) {
        if (rng() % 200 == 0) {
          encoder.ApplyHeaderTableSizeSetting(rng() % 5000);
        }
        const std::string block = encode(encoder, randomHeaders(rng));
        encoded.add(block);
        bytes += block.size();
        if (!decode(decoder, handler, block, rng, i % 3 == 0 ? 40 : 1 << 20)) {
          printf("the decoder does not accept the output of the encoder\n");
          exit(1);
        }

        // The same block for a fresh decoder, which may fail anywhere.
        std::string damaged = block;
        for (size_t changes = 1 + rng() % 3; changes > 0 && !damaged.empty(); --changes) {
          const size_t position = rng() % damaged.size();
          switch (rng() % 4) {
          case 0:
            damaged.resize(position);
            break;
          case 1:
            damaged[position] ^= 1 << (rng() % 8);
            break;
          case 2:
            damaged[position] = '\xff';
            break;
          default:
            damaged[position] = static_cast<char>(rng());
          }
        }
        for (const size_t max_fragment : {size_t{1} << 20, size_t{50}}) {
          spdy::HpackDecoderAdapter fresh;
          if (rng() % 2 == 0) {
            fresh.set_max_decode_buffer_size_bytes(200);
          }
          const bool ok = decode(fresh, handler, damaged, rng, max_fragment);
          errors += ok ? 0 : 1;
          decoded.add(absl::StrCat(ok, " ", static_cast<int>(fresh.error()), " ",
                                   fresh.GetDynamicTableSize()));
        }
      }
      decoded.add(absl::StrCat(handler.headers_, " ", handler.uncompressed_));
    }
  }
  printf("encoder %016llx, %llu blocks, %llu bytes\n",
         static_cast<unsigned long long>(encoded.value), static_cast<unsigned long long>(blocks),
         static_cast<unsigned long long>(bytes));
  printf("decoder %016llx, %llu damaged blocks rejected\n",
         static_cast<unsigned long long>(decoded.value), static_cast<unsigned long long>(errors));
}

struct Cost {
  double cycles;
  double instructions;
};

// The cheapest of several runs.
Cost perBlock(size_t blocks, const std::function<void()>& run) {
  Cost best{1e18, 1e18};
  for (int i = 0; i < 9; ++i) {
    rusage_info_v6 start;
    rusage_info_v6 end;
    proc_pid_rusage(getpid(), RUSAGE_INFO_V6, reinterpret_cast<rusage_info_t*>(&start));
    run();
    proc_pid_rusage(getpid(), RUSAGE_INFO_V6, reinterpret_cast<rusage_info_t*>(&end));
    best.cycles = std::min(best.cycles, static_cast<double>(end.ri_cycles - start.ri_cycles) /
                                            static_cast<double>(blocks));
    best.instructions = std::min(best.instructions,
                                 static_cast<double>(end.ri_instructions - start.ri_instructions) /
                                     static_cast<double>(blocks));
  }
  return best;
}

void measure() {
  Random rng(1);
  const std::string token = randomText(rng, Alphanumeric, 160);
  const auto id = [&] { return randomText(rng, "0123456789abcdef", 36); };
  const std::vector<std::pair<const char*, std::function<HeaderList()>>> cases = {
      {"all fields indexed",
       [&] {
         return HeaderList{{":method", "POST"},
                           {":scheme", "https"},
                           {":path", "/shop.Cart/Get"},
                           {":authority", "cart.example.com"},
                           {"content-type", "application/grpc"},
                           {"user-agent", "grpc-go/1.68.0"},
                           {"te", "trailers"},
                           {"x-forwarded-proto", "https"},
                           {"x-envoy-expected-rq-timeout-ms", "15000"},
                           {"authorization", token}};
       }},
      {"two new ids",
       [&] {
         return HeaderList{{"x-request-id", id()}, {"traceparent", id() + id().substr(0, 19)}};
       }},
      {"new url",
       [&] {
         return HeaderList{
             {":path", absl::StrCat("/v2/accounts/", rng() % 1000000, "/orders?limit=50&cursor=",
                                    randomText(rng, Alphanumeric, 24))}};
       }},
      {"new 128 byte value",
       [&] { return HeaderList{{"x-value", randomText(rng, Alphanumeric, 128)}}; }},
      {"new 900 byte token",
       [&] { return HeaderList{{"authorization", randomText(rng, Alphanumeric, 900)}}; }},
      {"new 4 KB cookie",
       [&] { return HeaderList{{"cookie", randomText(rng, Alphanumeric, 4096)}}; }},
      {"new json value",
       [&] {
         return HeaderList{{"x-json", absl::StrCat("{\"user\":\"", id(), "\",\"roles\":[\"",
                                                   randomText(rng, Alphanumeric, 12), "\"]}")}};
       }},
      // The parallel decoder never finds a common position in these, which is its worst case.
      {"4 KB of one letter",
       [&] { return HeaderList{{"x-letters", std::string(4096, 'a' + rng() % 26)}}; }},
      // All codes have 13 to 15 bits, which needs the slow path for every character.
      {"4 KB of rare letters",
       [&] { return HeaderList{{"x-rare", randomText(rng, "$@[]~^}<`{", 4096)}}; }},
      {"binary value", [&] {
         std::string value;
         for (int i = 0; i < 100; ++i) {
           value.push_back(static_cast<char>(128 + rng() % 128));
         }
         return HeaderList{{"x-binary", value}};
       }}};
  for (const auto& [name, make] : cases) {
    std::vector<HeaderList> lists;
    for (int i = 0; i < 2000; ++i) {
      lists.push_back(make());
    }
    spdy::HpackEncoder encoder;
    std::vector<std::string> blocks;
    for (const HeaderList& list : lists) {
      encode(encoder, list);
    }
    const Cost encoding = perBlock(lists.size(), [&] {
      for (const HeaderList& list : lists) {
        encode(encoder, list);
      }
    });
    // Without indexing, a block can be decoded any number of times.
    spdy::HpackEncoder fresh;
    for (const HeaderList& list : lists) {
      blocks.push_back(encode(fresh, list));
    }
    const Cost decoding = perBlock(lists.size(), [&] {
      spdy::HpackDecoderAdapter decoder;
      RecordingHandler handler;
      for (const std::string& block : blocks) {
        decoder.HandleControlFrameHeadersStart(&handler);
        decoder.HandleControlFrameHeadersData(block.data(), block.size());
        decoder.HandleControlFrameHeadersComplete();
      }
    });
    printf("%-22s encode %6.0f (%6.0f) decode %6.0f (%6.0f) cycles (instructions)\n", name,
           encoding.cycles, encoding.instructions, decoding.cycles, decoding.instructions);
  }
}

} // namespace

int main(int argc, char** argv) {
  const std::string mode = argc > 1 ? argv[1] : "";
  if (mode == "digest") {
    printDigests();
  } else if (mode == "cpu") {
    measure();
  } else {
    printf("usage: hpack_lab digest|cpu\n");
    return 1;
  }
  return 0;
}
