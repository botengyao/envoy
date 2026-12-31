// Prints a digest of the HPACK encoding of a fixed pseudo-random workload. The digests of two QUICHE
// versions match only if both encoders emit the same bytes.
#include <cstdio>
#include <random>
#include <string>
#include <vector>

#include "absl/strings/str_cat.h"
#include "gtest/gtest.h"
#include "quiche/common/http/http_header_block.h"
#include "quiche/http2/core/recording_headers_handler.h"
#include "quiche/http2/core/spdy_framer.h"
#include "quiche/http2/hpack/hpack_decoder_adapter.h"
#include "quiche/http2/hpack/hpack_encoder.h"
#include "quiche/http2/hpack/hpack_header_table.h"

namespace {
uint64_t fnv(uint64_t h, const std::string& s) {
  for (unsigned char c : s) {
    h = (h ^ c) * 1099511628211ULL;
  }
  return (h ^ s.size()) * 1099511628211ULL;
}

TEST(HpackDiffTest, Digest) {
  const std::vector<std::string> names = {
      ":method", ":path", ":scheme", ":authority", ":status", "accept", "accept-encoding", "cookie",
      "content-length", "content-type", "x-request-id", "x-a", "x-b", "x-long-header-name-number-1",
      "user-agent", "te", "traceparent", "set-cookie", "etag", ""};
  uint64_t digest = 14695981039346656037ULL;
  uint64_t bytes = 0;
  for (size_t bound : {0, 32, 100, 512, 4096, 65536}) {
    for (int variant = 0; variant < 4; ++variant) {
      std::mt19937 rng(bound * 7 + variant);
      spdy::HpackEncoder encoder;
      spdy::HpackEncoder fields_encoder;
      spdy::HpackDecoderAdapter decoder;
      for (spdy::HpackEncoder* e : {&encoder, &fields_encoder}) {
        e->SetHeaderTableSizeBound(bound);
        e->ApplyHeaderTableSizeSetting(65536);
        if (variant & 1) {
          e->DisableCookieCrumbling();
        }
        if (variant & 2) {
          e->DisableHuffman();
        }
      }
      decoder.ApplyHeaderTableSizeSetting(65536);
      for (int block = 0; block < 3000; ++block) {
        if (rng() % 200 == 0) {
          const size_t size = rng() % 5000;
          encoder.ApplyHeaderTableSizeSetting(size);
          fields_encoder.ApplyHeaderTableSizeSetting(size);
        }
        std::vector<std::pair<std::string, std::string>> list;
        const int count = rng() % 18;
        for (int i = 0; i < count; ++i) {
          std::string name = names[rng() % names.size()];
          if (rng() % 10 == 0) {
            absl::StrAppend(&name, rng() % 300);
          }
          std::string value;
          switch (rng() % 6) {
          case 0:
            value = absl::StrCat(rng() % 20);
            break;
          case 1:
            value = std::string(rng() % 300, static_cast<char>('a' + rng() % 26));
            break;
          case 2:
            for (int j = rng() % 80; j > 0; --j) {
              value.push_back(static_cast<char>(1 + rng() % 255));
            }
            break;
          case 3:
            value = absl::StrCat("a=", rng() % 9, "; b=", rng() % 9);
            break;
          case 4:
            value = (rng() % 2) ? "GET" : "gzip, deflate";
            break;
          default:
            value = "";
          }
          bool duplicate = false;
          for (const auto& [n, v] : list) {
            duplicate |= n == name;
          }
          if (!duplicate) {
            list.push_back({name, value});
          }
        }
        quiche::HttpHeaderBlock headers;
        for (const auto& [n, v] : list) {
          headers.AppendValueOrAddHeader(n, v);
        }
        const std::string encoded = encoder.EncodeHeaderBlock(headers);
        digest = fnv(digest, encoded);
        bytes += encoded.size();
#ifdef HAS_ENCODE_FIELDS
        std::vector<spdy::HpackEncoder::Representation> fields(list.begin(), list.end());
        const std::string framed = fields_encoder.EncodeFields(fields, 9);
        ASSERT_EQ(encoded, framed.substr(9));
#endif
      }
    }
  }
  printf("DIGEST %016llx bytes %llu\n", static_cast<unsigned long long>(digest),
         static_cast<unsigned long long>(bytes));
}

TEST(HpackDiffTest, HeaderTableDigest) {
  std::mt19937 rng(42);
  uint64_t digest = 14695981039346656037ULL;
  spdy::HpackHeaderTable table;
  table.SetSettingsHeaderTableSize(16384);
  for (int i = 0; i < 2000000; ++i) {
    // Few distinct names and values, so that exact duplicates are inserted as well.
    const std::string name = (rng() % 8 == 0) ? "accept-encoding" : absl::StrCat("n", rng() % 40);
    const std::string value((rng() % 4 == 0) ? rng() % 200 : rng() % 6, 'v');
    switch (rng() % 1000) {
    case 0:
      table.SetMaxSize(rng() % 16385);
      break;
    case 1:
      table.SetSettingsHeaderTableSize(16384);
      break;
    default:
      if (rng() % 3 == 0) {
        table.TryAddEntry(name, value);
      }
    }
    digest = fnv(digest, absl::StrCat(table.GetByName(name), ",",
                                      table.GetByNameAndValue(name, value), ",", table.size()));
  }
  printf("DIGEST table %016llx\n", static_cast<unsigned long long>(digest));
}

#ifdef HAS_ENCODE_FIELDS
TEST(HpackDiffTest, FramesAroundTheContinuationBoundary) {
  std::vector<size_t> sizes = {0, 1, 32700, 32760, 70000, 200000};
  for (size_t size = 16330; size < 16400; ++size) {
    sizes.push_back(size);
    sizes.push_back(size + 16375);
  }
  for (size_t size : sizes) {
    for (bool fin : {false, true}) {
      spdy::SpdyFramer old_framer(spdy::SpdyFramer::DISABLE_HUFFMAN);
      spdy::SpdyFramer new_framer(spdy::SpdyFramer::DISABLE_HUFFMAN);
      const std::string value(size, 'v');
      quiche::HttpHeaderBlock block;
      block.AppendValueOrAddHeader("name", value);
      spdy::SpdyHeadersIR ir(0x01020305, std::move(block));
      ir.set_fin(fin);
      const spdy::SpdySerializedFrame expected = old_framer.SerializeHeaders(ir);
      const std::vector<spdy::HpackEncoder::Representation> fields = {{"name", value}};
      EXPECT_EQ(absl::string_view(expected),
                absl::string_view(new_framer.SerializeHeaders(0x01020305, fin, fields)))
          << size;
    }
  }
}
#endif
} // namespace
