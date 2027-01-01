# oghttp2 CPU and memory, part two: report

Base: `upstream/main` 7ba34ecb87, QUICHE 0.0.0-261223-27c170c. Branch `oghttp2-perf`, on top of `oghttp2-cpu`
(`experiment/oghttp2-cpu/`, called "the earlier patch" below). QUICHE changes are in `bazel/quiche_oghttp2_cpu.patch`.
Apple M5 Pro, macOS, `-c opt`, gperftools tcmalloc. **Nothing was measured or run on Linux, with GCC or with sanitizers.**

[CHANGES.md](CHANGES.md) explains every commit, and `report.html` shows both rounds of the work on one page.

## Verdict

**Patched oghttp2 is 2.4 times cheaper than nghttp2 in the codec and 1.3 times in the whole proxy, and its codec needs a third of the memory. A factor
of 100 is not possible behind Envoy's codec interface.** Before this work, oghttp2 was 1.1 times more expensive than nghttp2 in the codec.

| times less than nghttp2 of the original build | patched oghttp2 | with both optional settings on | original oghttp2 |
|---|---|---|---|
| codec, cycles, geometric mean of 18 patterns | **2.41x [2.39, 2.46]** | 2.51x [2.49, 2.53] | 0.90x |
| codec, live heap, geometric mean of 8 states | **3.05x** | 3.96x | 1.86x |
| whole proxy, cycles, geometric mean of 10 scenarios | **1.30x [1.29, 1.31]** | 1.42x [1.41, 1.44] | 0.98x |
| whole proxy, memory of an idle downstream connection | **2.56x** (18.7 instead of 47.9 KB) | 2.56x | 1.95x |
| whole proxy, memory of a proxied stream that waits | **1.52x** (14.9 instead of 22.6 KB) | 1.70x (13.4 KB) | 1.01x |

Above 1 is better. Brackets are 95% bootstrap intervals from one run that was planned before it started.

- Against the original oghttp2, the codec needs 2.70x [2.66, 2.75] fewer cycles and the proxy 1.34x [1.32, 1.35].
- No pattern and no state got worse with oghttp2.
- nghttp2 gains as well, because buffers and header maps are shared: 1.32x in the codec and 1.07x in the proxy. Its only loss is at most
  64 bytes of codec memory (0.3%) per connection.

## Can it be 100 times better?

No. The codec has to hand a header map and buffers to Envoy, and every header field costs at least a parse, an allocation and a copy.

- One unary exchange costs 29,000 cycles in the nghttp2 codec, client and server side together. 1% of that is 290 cycles for 22 header
  fields that are encoded once and decoded once, or 13 cycles per field. Allocating and freeing a single header entry takes longer.
- Floors estimated before the work: 2.5x for unary, 7x for a small message, 10x for a 16 KB DATA frame, 4 to 5x for the memory of a used
  idle connection. Headers are at that floor now, the others are not.
- In the whole proxy, HTTP/2 code is about half of the CPU of a unary request with nghttp2. If it cost nothing at all, the request would be 2 times
  cheaper. After this work, 38% of what is left is HTTP/2 code, 23% is spent in the kernel and 39% in the rest of Envoy (by profile).

## Results

### Codec

Client and server codec in memory, 15 repetitions. How many times fewer cycles than nghttp2 of the original build, without the cost of the harness:

| pattern | nghttp2, cycles | original oghttp2 | oghttp2 | oghttp2, both settings on | nghttp2, new build |
|---|---|---|---|---|---|
| minimal | 6,622 | 0.72 [0.71, 0.72] | 1.73 [1.72, 1.77] | 1.95 [1.93, 1.97] | 1.32 [1.30, 1.33] |
| headers | 23,652 | 0.89 [0.89, 0.91] | 2.41 [2.39, 2.42] | 2.51 [2.48, 2.54] | 1.14 [1.13, 1.15] |
| headers_100_streams | 22,977 | 0.90 [0.89, 0.91] | 2.35 [2.33, 2.36] | 2.44 [2.43, 2.46] | 1.14 [1.13, 1.14] |
| rest | 29,606 | 1.02 [1.02, 1.03] | 2.64 [2.59, 2.66] | 2.71 [2.66, 2.73] | 1.14 [1.13, 1.15] |
| unary | 29,404 | 0.88 [0.86, 0.90] | 2.40 [2.39, 2.43] | 2.42 [2.42, 2.47] | 1.19 [1.19, 1.20] |
| unary_100_streams | 27,522 | 0.88 [0.87, 0.89] | 2.31 [2.30, 2.35] | 2.38 [2.35, 2.39] | 1.17 [1.15, 1.19] |
| mesh | 44,386 | 0.84 [0.82, 0.86] | 2.28 [2.25, 2.32] | 2.32 [2.31, 2.36] | 1.14 [1.13, 1.17] |
| browser | 34,891 | 0.77 [0.75, 0.78] | 2.09 [2.01, 2.13] | 2.14 [2.12, 2.16] | 1.28 [1.25, 1.29] |
| issue_40070 | 103,335 | 1.01 [0.99, 1.02] | 3.74 [3.71, 3.78] | 3.78 [3.76, 3.82] | 1.05 [1.04, 1.07] |
| many_headers | 367,620 | 0.95 [0.93, 0.96] | 2.88 [2.85, 2.89] | 2.88 [2.87, 2.92] | 1.03 [1.02, 1.05] |
| server_stream | 131,336 | 0.89 [0.88, 0.90] | 2.80 [2.70, 2.83] | 3.17 [3.13, 3.20] | 1.54 [1.51, 1.57] |
| client_stream | 130,160 | 0.89 [0.87, 0.91] | 2.78 [2.73, 2.81] | 3.16 [3.13, 3.21] | 1.55 [1.52, 1.57] |
| bidi | 158,125 | 0.94 [0.93, 0.96] | 2.94 [2.86, 3.00] | 2.94 [2.87, 2.96] | 1.61 [1.59, 1.61] |
| download | 217,152 | 0.98 [0.92, 1.02] | 1.87 [1.80, 2.56] | 2.03 [1.91, 2.29] | 1.60 [1.56, 1.94] |
| upload | 169,637 | 0.89 [0.88, 0.95] | 3.25 [3.03, 3.55] | 3.35 [3.15, 3.63] | 2.34 [2.20, 2.63] |
| download_64k_window | 288,698 | 0.94 [0.93, 0.97] | 1.90 [1.85, 1.96] | 1.86 [1.80, 1.92] | 1.72 [1.68, 1.77] |
| new_connections | 50,469 | 0.86 [0.85, 0.87] | 1.73 [1.72, 1.74] | 1.75 [1.74, 1.75] | 1.16 [1.14, 1.17] |
| cancel | 29,563 | 0.92 [0.90, 0.93] | 2.30 [2.27, 2.34] | 2.33 [2.28, 2.41] | 1.20 [1.18, 1.23] |
| **geometric mean** |  | **0.90 [0.89, 0.90]** | **2.41 [2.39, 2.46]** | **2.51 [2.49, 2.53]** | **1.32 [1.31, 1.34]** |

nghttp2 of the original build against itself gives 1.000 [0.994, 1.007].

### HPACK

Cycles per header block, encoding and decoding, original QUICHE against the patch. "4 KB of one letter" and "4 KB of rare letters" are the worst cases of
the new Huffman code:

| header block | encode, before | after | decode, before | after |
|---|---|---|---|---|
| all fields indexed | 2,323 | 516 | 520 | 237 |
| two new ids | 2,006 | 550 | 1,707 | 562 |
| new url | 667 | 255 | 1,135 | 372 |
| new 128 byte value | 1,132 | 451 | 2,160 | 657 |
| new 900 byte token | 3,759 | 1,566 | 14,175 | 2,567 |
| new 4 KB cookie | 14,291 | 5,924 | 63,805 | 10,163 |
| new json value | 1,017 | 352 | 1,255 | 561 |
| 4 KB of one letter | 9,945 | 5,623 | 52,619 | 14,567 |
| 4 KB of rare letters | 3,988 | 3,421 | 492 | 103 |
| binary value | 798 | 348 | 148 | 96 |

### Memory of the codec

Live heap in bytes:

| state | nghttp2 | original oghttp2 | oghttp2 | oghttp2, both settings on | nghttp2, new build |
|---|---|---|---|---|---|
| idle_new_server | 24,496 | 3,776 (6.5x) | 3,584 (6.8x) | 3,584 (6.8x) | 24,560 (1.0x) |
| idle_new_client | 24,496 | 4,992 (4.9x) | 3,616 (6.8x) | 3,616 (6.8x) | 24,528 (1.0x) |
| idle_used_server | 42,704 | 17,344 (2.5x) | 13,152 (3.2x) | 13,152 (3.2x) | 42,768 (1.0x) |
| idle_used_client | 42,048 | 22,784 (1.8x) | 12,816 (3.3x) | 12,816 (3.3x) | 42,080 (1.0x) |
| open_stream_server | 3,188 | 3,223 (1.0x) | 1,605 (2.0x) | 837 (3.8x) | 1,588 (2.0x) |
| open_stream_client | 3,492 | 3,539 (1.0x) | 1,909 (1.8x) | 1,141 (3.1x) | 1,892 (1.8x) |
| streaming_server | 3,348 | 3,317 (1.0x) | 1,605 (2.1x) | 837 (4.0x) | 1,748 (1.9x) |
| streaming_client | 3,172 | 3,219 (1.0x) | 1,589 (2.0x) | 1,205 (2.6x) | 1,572 (2.0x) |
| **geometric mean** |  | **1.86x** | **3.05x** | **3.96x** | **1.39x** |

### Whole proxy

One worker, HTTP/2 on both sides, 256 concurrent requests, 16 downstream connections, 8 upstream endpoints, 9 repetitions. How many times fewer cycles per
request than the original build with nghttp2:

| scenario | nghttp2, k cycles per request | original oghttp2 | oghttp2 | oghttp2, both settings on | nghttp2, new build |
|---|---|---|---|---|---|
| browser | 133.7 | 0.94 [0.90, 0.95] | 1.18 [1.14, 1.23] | 1.19 [1.11, 1.25] | 1.07 [1.05, 1.10] |
| client_stream | 1,058.1 | 1.00 [0.98, 1.01] | 1.00 [0.99, 1.01] | 1.92 [1.81, 1.97] | 1.00 [0.97, 1.02] |
| download | 1,798.3 | 1.02 [1.00, 1.03] | 1.11 [1.09, 1.17] | 1.12 [1.11, 1.14] | 1.07 [1.04, 1.08] |
| headers | 63.2 | 0.95 [0.94, 0.97] | 1.31 [1.26, 1.33] | 1.33 [1.29, 1.35] | 1.11 [1.07, 1.13] |
| issue_40070 | 202.3 | 1.07 [1.00, 1.12] | 1.79 [1.76, 1.82] | 1.79 [1.71, 1.83] | 1.06 [1.01, 1.07] |
| many_headers | 452.0 | 0.92 [0.90, 0.92] | 1.95 [1.85, 1.97] | 1.87 [1.82, 1.91] | 1.04 [1.02, 1.07] |
| mixed | 207.5 | 0.96 [0.93, 1.00] | 1.28 [1.27, 1.32] | 1.40 [1.38, 1.44] | 1.09 [1.08, 1.12] |
| server_stream | 399.5 | 0.95 [0.92, 0.98] | 1.34 [1.30, 1.37] | 1.54 [1.49, 1.59] | 1.17 [1.16, 1.20] |
| unary | 93.3 | 0.95 [0.94, 0.99] | 1.26 [1.22, 1.35] | 1.32 [1.28, 1.38] | 1.11 [1.09, 1.16] |
| upload | 1,573.0 | 1.01 [1.00, 1.05] | 1.07 [1.02, 1.09] | 1.05 [1.01, 1.13] | 1.02 [0.98, 1.08] |
| **geometric mean** |  | **0.98 [0.97, 0.98]** | **1.30 [1.29, 1.31]** | **1.42 [1.41, 1.44]** | **1.07 [1.06, 1.08]** |

- No scenario got slower with either library. For `client_stream` and `upload` with the default settings, the gain is within the noise.
- `client_stream` spends 77% of its time in the kernel, so the codec alone does not help. Joining does, because larger DATA frames make the upstream send fewer
  WINDOW_UPDATE frames: the proxy reads and writes half as often. The gain depends on how the upstream sends them; here it was Go.
- Paced tokens, with the proxy only 20% busy: 1.18x in cycles [1.12, 1.23] and 1.12x in CPU time [1.07, 1.15]. Joining adds nothing there, as messages rarely
  arrive together. The saturated streaming scenarios overstate what such traffic gains.
- Latency of unary requests and server streams at 500 and 2,000 requests per second, 50th and 90th percentile: between 0.4% and 8.2% lower. Most of the
  intervals include no change, and none excludes it on the worse side (`results/latency.txt`).

## What changed

The third column is what the codec lab loses, in cycles, without that one step (9 repetitions, geometric mean of 18 patterns).

| change | where | loss without it |
|---|---|---|
| Header entries that are complete are decoded in one loop, without the state machine; strings of a table live in one ring buffer | QUICHE | 32% |
| Headers, trailers and data are written at once if nothing waits, instead of being queued and asked for (new `Send*()` methods) | QUICHE, codec | 18% |
| DATA payloads of at least 8 KB that fill at least half of a slice of the read buffer refer to it | codec | 9% (33% on downloads), measured with a limit of 4 KB |
| Huffman: several characters per table lookup, and three cursors in one long string that are joined where they meet | QUICHE | 5% for the cursors (63% on `issue_40070`) |
| The encoder first tries the table entry that followed last time | QUICHE | 3% |
| Header characters are checked eight at a time | QUICHE | 3% |
| Huffman encoding in a single pass, straight into the frame | QUICHE | not measured alone |
| A buffer has room for 2 slices instead of 8, and creates them in place (branch `buffer-lazy-slice-slots`); frames are counted per slice instead of by one callback each | buffer | 0%, memory 2.3x instead of 3.0x; the callbacks were not measured alone |
| Inline storage of header strings: 56 instead of 128 bytes | header map | 0% (`many_headers` gets 2% slower), but 18% less memory per proxied stream |
| Received headers are created in the header map, without temporary strings | codec, header map | not measured alone |
| A stream timer is not restarted twice in one iteration of the event loop | event | not in the lab; 5% of `server_stream` end to end |
| The check of the `Referer` header does not build a hash map of all headers | connection manager | not in the lab; 3% fewer instructions for `headers`, measured with an earlier form of the change |

Two steps change what other code can observe, and are **off by default** (`envoy.reloadable_features.`):

- `http2_join_data_frames`: small DATA frames that one read has for the same stream reach the filters together. The first one is never delayed.
- `http2_create_stream_buffers_on_demand`: the two buffers of a stream are only created once there is data for them.

## Traffic

The codec lab and the end-to-end harness use the patterns of the earlier report, plus:

| pattern | shape | why |
|---|---|---|
| rest | 12 request and 10 response headers, 2 KB JSON response | plain REST calls |
| mesh | 10 streams, 12 more headers than gRPC: client certificates, peer metadata, three kinds of trace headers | sidecars |
| bidi | 50 messages of 128 bytes each way on one stream, each side waits for the other | chat, agents |
| cancel | 10 streams that the client resets after the first 16 KB of the response | timeouts, hedged requests |
| tokens | 256 streams, one event of 180 bytes every 10 ms each, proxy 20% busy | model output through a gateway, without saturation |

## Differences in behaviour

`codec_fuzz` feeds both builds the same random, partly invalid frames and the same random actions of the proxy, and compares every
callback, error, memory account and written byte. These are the differences that it and the reviewers found:

| library | difference | why it is acceptable |
|---|---|---|
| oghttp2 | Trailers no longer wait for the flow control window of the peer | Only DATA is flow controlled (RFC 9113, 5.2.1), and nghttp2 sends them at once as well |
| oghttp2 | Streams that wait for the connection window are served in another order | In the original the order came from a hash table, so it was arbitrary |
| oghttp2 | A large write only fires the watermark callbacks of its stream if the part that cannot be sent at once exceeds the limit | What is buffered is limited as before |
| oghttp2 | Repeated header names keep their position, from the earlier patch | nghttp2 does the same |
| both | A DATA payload that is at least 8 KB and at least half of a 16 KB slice of the read buffer keeps that slice alive while it waits | At most twice its size; the original copied it |

## Two decisions

| setting | what it saves | why it is off | what turning it on needs |
|---|---|---|---|
| `http2_join_data_frames` | `client_stream` 1.00x becomes 1.92x, `server_stream` 1.34x becomes 1.54x, `mixed` 1.28x becomes 1.40x | 17 existing tests assume one outbound frame, or one `decodeData()`, for every inbound DATA frame | Adapt `prefillOutboundDownstreamQueue()` in `http2_flood_integration_test` (16 tests) and `ResponseDataFloodMitigationDisabled` |
| `http2_create_stream_buffers_on_demand` | 1.5 KB of 14.9 KB per waiting stream, and 11% of the codec cycles of the smallest request | Two existing tests count the buffers of a stream | Adapt `Http2FloodMitigationTest.Data` and `Http2BufferWatermarksTest.ShouldCreateFourBuffersPerAccount` |

No existing test was changed. With both settings on, `common/{http,buffer,router,runtime}`, eight integration suites and 122 integration
targets of extensions were run. Besides tests that also fail on the untouched base, only these tests fail:

- the 18 tests in the table, always
- `GrpcJsonTranscoderIntegrationTest.ServerStreamingGetUnderBufferLimit`, in 9 of 150 runs under load, against 0 of 150 with the settings off

The last one is a real side effect of joining. Filters such as the gRPC-JSON transcoder compare each piece of a body with the buffer limit, which
is 3 KB in this test and 1 MB by default. Joined frames have up to 32 KB, so a stream can be rejected if the limit is lower than that. HTTP/1
passes the body of a whole read at once, too.

## Defects on the way

Unit tests, integration tests, fuzz corpora and identical digests were green while the change still had serious defects. Four independent
reviews and then two more found them. All are fixed, and each has a test unless noted. The main ones:

| defect | effect | what came of it |
|---|---|---|
| One receive buffer for all streams of a connection. If the library rejected a DATA frame after its payload had arrived, the next stream got the bytes | **Request smuggling between clients** | The shared buffer is gone. It did not even make a measurable difference |
| Hash chains of the HPACK table became a cycle after 2^32 insertions | On a connection that lives long enough, a worker could spin forever | Links only lead to older entries |
| 32-bit size of the string ring | Heap overflow with an HPACK table of several GB | Full-width sizes; no test, as it needs gigabytes |
| Data sent by a watermark callback during a write was lost or reordered. The first fix was wrong, too | Silent corruption, if a filter does that | The order is kept in both cases |
| Bodies were not charged to the memory account of their stream | Overload protection did not see them | Streams with an account copy as before |
| Payloads of 4 KB could keep 16 KB alive, and memory of the kernel (io_uring) could be given back on another thread | Four times the memory for stalled streams | Limited to half a slice, and only to memory of our own |
| Read-only lookups changed a header map | Data race if a map is shared | The change is gone; the one caller that mattered scans the headers |
| A request was written on a stream ID that was about to be reset | The upstream runs a request that the client sees as failed | Checked before |

`codec_fuzz` exists because of the first one. With the first or the fourth defect put back, it reports it within seconds.

## Checks

| check | result |
|---|---|
| Random frames, nghttp2, every callback and byte in order | 300,000 cases with connection closes, callbacks that send, CONNECT, large headers and stats: identical |
| Random frames, both libraries, by stream, enough window | 600,000 cases, a third of them with both settings on: identical |
| Random frames without the original build: bodies and headers against what was sent, with small windows and filters that act in callbacks | 200,000 cases, no wrong byte. Missing or duplicate ends of streams occur in both builds, slightly less often in the new one |
| HPACK bytes of 36,000 header blocks, 50,862 damaged blocks | identical bytes and errors |
| Unit and integration tests of `common/` and HTTP/2, 31 QUICHE suites, 9 fuzz corpora, debug assertions on | 425 of 435 targets pass. The other 10 fail on the untouched base as well, 2 of them do not build on macOS |
| Extension suites without Wasm, V8 and dynamic modules, on the version before the last fixes | 587 of 599. The other 12 fail on the untouched base as well |
| Every commit built and tested on its own, with the QUICHE patch from `MODULE.bazel` | pass. The last one gives the same bytes, callbacks and memory as the build that was measured |
| Issues #40821, #40085, #48807 and a soak with resets | pass (`results/verify_issues.txt`) |

`codec_fuzz` does not cover every feature, for example TLS and io_uring.

Two bugs of the original oghttp2 showed up and are unchanged:

- A final response without a body that follows a 1xx response in the same flush gets a second END_STREAM, in an empty DATA frame.
- A request that had to wait for a free stream can send its DATA before its HEADERS.

## Improvement areas

| # | area | size | idea and risk |
|---|---|---|---|
| 1 | The two settings above | see there | Needs the tests above adapted. With joining, filters get fewer and larger pieces |
| 2 | Linux | unknown | Everything here was measured on macOS. Kernel, clock and allocator differ. `e2e/` compiles for Linux |
| 3 | Connection manager, router and filter chain | 39% of a unary request, 6 KB per waiting stream | Flat profile, no single cause. The branches `elide-noop-stat-joins` and `cached-runtime-flag-checks` cover two of them |
| 4 | Kernel | 23% of a unary request, 77% of client streaming | In client streaming, 44% of the reads return nothing. Not repeating a short read saves only 1.2%, and could miss a close |
| 5 | Header entries | a third of the memory of a waiting stream | An entry has room for two strings of 56 bytes, although most names refer to constants |
| 6 | Small DATA frames in QUICHE | 10% of the codec for small messages, by estimate 2% of the proxy | One function for complete DATA frames instead of five layers |
| 7 | Clock | 5% of a unary request on macOS | About a dozen reads per request. The time of the event loop is cheaper but less exact |
| 8 | Header characters | 4% of a header exchange | Check them when a field enters the HPACK table, not on every use. Needs care after errors, as fields may have entered unchecked |
| 9 | HPACK table entries | 8% of an idle connection | 20 instead of 32 bytes per entry |
| 10 | HTTP/3 | not measured | QPACK already uses the new Huffman encoder. It could use the new decoder for complete strings |
| 11 | Fairness | none | Waiting streams are served in an arbitrary order; a queue would be fair |

## Tried and dropped

- **All frames of a send pass in one write**: no gain, and three existing tests fail.
- **Joining only frames that directly follow each other**: 2.7% of the frames in a loaded proxy, against 94% for any frame of the same stream in a read.
- **A pool for header entries** (branch `header-map-node-pool`): a large gain with the macOS allocator, none with tcmalloc, and 1.4 KB more per stream.
- **Building the hash map of a header map only after a few lookups**: fast, but it made read-only lookups write.
- **One receive buffer per connection**: see the first defect.

## Way upstream

Each commit builds and passes its tests without the later ones.

1. `buffer`, `common`, `http` and `event` (six commits, about 320 lines without tests) do not need the new QUICHE patch and make nghttp2 cheaper as well.
   They can go first. `buffer` continues `buffer-lazy-slice-slots`. It conflicts with `slice-fragment-pointer`, and step 3 with `cached-runtime-flag-checks`.
2. The QUICHE patch (4,600 lines with tests) has to be accepted by google/quiche. It is the larger part of the gain with oghttp2.
3. `http2: send without queueing` needs the new `Send*()` methods of that patch.
4. The two settings come last.

## Reproduce

```bash
bazel build -c opt --define tcmalloc=gperftools //experiment/oghttp2-perf:codec_lab
```

- `lab.py base=<original codec_lab> new=<new codec_lab>` compares builds, `tables.py` prints the tables above from `results/`.
- `codec_fuzz` and `hpack_lab` print one line per case. Build them in both trees and compare the output; their usage is in the sources.
- `e2e/` compares Envoy binaries: `go run . name=<envoy>:ng|og[:guard,guard] ...`, with `-memory`, `-latency 500,2000` or `-verify`. On macOS, build
  `preload.cpp.txt` and pass it with `-preload`, as Envoy uses the slow system allocator there otherwise.
- `quiche_tests` runs the HTTP/2 tests of QUICHE that the Envoy registry does not build. It needs a checkout of the patched QUICHE with
  `quiche_tests/test_targets.patch` and `--override_module=quiche=<path>`. `corpus_tests` replays the fuzz corpora, as fuzz targets are empty on macOS.
