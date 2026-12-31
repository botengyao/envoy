# oghttp2 CPU versus nghttp2

Base: `upstream/main` abdde6a550, QUICHE 0.0.0-261223-27c170c. Apple M5 Pro, macOS, `-c opt`. Not measured on Linux.

## Result

Change in CPU time against the original nghttp2 path. Lower is better; brackets are 95% intervals of the median of
11 paired repetitions.

End to end, one Envoy worker, HTTP/2 on both sides, macOS malloc, user + system time:

| case | nghttp2 | original oghttp2 | patched oghttp2 | nghttp2, patched binary |
|---|---|---|---|---|
| headers only | 17.2 us/req | +8.7% [+6.8, +8.7] | **-6.7% [-7.7, -5.8]** | +0.0% [-1.0, +1.9] |
| unary gRPC, 256 B / 1 KB | 24.6 us/req | +5.7% [+4.9, +5.7] | **-7.3% [-8.9, -6.6]** | -1.6% [-1.6, -0.8] |
| stream, 100 x 64 B | 120 us/req | +0.7% [+0.0, +1.4] | **-8.3% [-9.0, -7.6]** | +1.4% [+0.7, +2.8] |
| download, 1 MB | 620 us/req | +0.0% [-1.1, +0.5] | **-2.1% [-3.7, -1.6]** | -0.5% [-4.3, +0.0] |

Codec only (`//test/common/http/http2:codec_speed_test`, client plus server codec, gperftools tcmalloc):

| case | nghttp2 | original oghttp2 | patched oghttp2 | nghttp2, patched binary |
|---|---|---|---|---|
| headers, 1 stream | 5.4 us | +11.2% [+9.2, +12.2] | **-20.9% [-23.3, -18.7]** | -2.4% [-4.9, -1.7] |
| headers, 100 streams | 506 us | +12.2% [+11.5, +14.1] | **-20.5% [-21.8, -19.1]** | -2.8% [-3.3, -1.8] |
| unary, 1 stream | 6.6 us | +14.0% [+13.5, +16.5] | **-19.9% [-21.4, -19.5]** | -2.6% [-3.4, -2.3] |
| unary, 100 streams | 619 us | +15.6% [+14.4, +15.9] | **-19.0% [-19.7, -17.2]** | -2.6% [-3.4, -2.1] |
| stream, 10 x 100 x 64 B | 349 us | +10.0% [+7.7, +11.3] | **-12.3% [-13.3, -11.4]** | -2.8% [-5.5, -1.7] |
| download, 1 MB | 83.8 us | +2.2% [+1.3, +3.6] | -3.4% [-4.4, -0.1] | -1.6% [-2.7, +3.0] |
| upload, 1 MB | 87.5 us | +1.1% [-1.4, +1.7] | -3.6% [-5.3, -2.9] | -0.0% [-2.5, +2.2] |

With macOS malloc the 100-stream cases agree (headers -15.8%, unary -14.1%). That run was too noisy for the
single-stream cases: the nghttp2 control moved by up to 27%. See `results/`.

## What changed

| change | where | why it helps |
|---|---|---|
| Flat header list instead of `HttpHeaderBlock` on submission | QUICHE | the linked hash map was 11.5% of a headers-only round trip and was only iterated |
| HPACK encoder table hashes the name once, and the value only when needed | QUICHE | there were about 10 hashes per inserted field; eviction no longer touches the index |
| HEADERS serialised into one buffer, DATA frame header on the stack | QUICHE | removes a copy and an allocation per frame |
| Last found stream is cached; connection-specific names matched by size | QUICHE | one frame looked its stream up about 8 times, one header name was hashed for a set lookup |
| Trace logger bypassed unless tracing is on | QUICHE | one virtual hop per decoder event |
| Verbose log threshold checked before the logger lookup | Envoy | 6% of the small-message case; also applies to HTTP/3 |
| `buildHeaders()` passes views to oghttp2 | Envoy | values were copied twice |

Wire format: HPACK output is byte-identical to the original encoder (18.6 MB of random header blocks over six table
sizes, `hpack_diff/`), and so are HEADERS and CONTINUATION frames around the 16 KB split. One intended difference:
duplicate names that are not adjacent now keep their original position instead of moving next to the first one, as
nghttp2 does. The order of values within a name is unchanged.

Cost: the encoder index is larger. By size, about 3.6 KB instead of 1.2 KB per connection with 50 live entries and at
most 7 KB with the default 4 KB table (calculated, not measured).

## Improvement areas

Shares are of the patched oghttp2 codec benchmark, in the unary case unless noted.

| # | area | share | where | idea and risk |
|---|---|---|---|---|
| 1 | Small-frame buffer handling | about 27% of the stream case | Envoy buffer | `Slice` moves and drain-tracker cleanup. Every frame creates a transient `OwnedImpl` and a `std::function` tracker; count outbound frames without a closure, or write the 9-byte header into the previous slice. Helps nghttp2 equally. |
| 2 | Huffman decoding | 12% | QUICHE | Decodes one symbol per table lookup. Refill 8 bytes at a time and decode several short codes per refill. Untrusted input, so it needs fuzzing. Already cheaper than nghttp2 (16.6% of its profile). |
| 3 | HPACK encoding | 12% | QUICHE | Huffman size and encoding are two passes. Entries own two strings each; one allocation is enough. |
| 4 | Indexing policy | not measured | QUICHE | oghttp2 indexes every regular field, nghttp2 skips some that rarely repeat (`etag`, `content-length`, ...). Skipping per-request ids avoids insertions and evictions but changes compression, so measure bytes too. |
| 5 | Header validation done twice | 3.4% + 1.7% | both | `HeaderValidator` checks each received field and Envoy checks again on encode. |
| 6 | Encoder index memory | none | QUICHE | 32-bit hashes would shrink each slot from 40 to 32 bytes. |
| 7 | `buildHeaders()` vector of variants | 4% | Envoy, QUICHE API | An adapter call that takes a header iterator would avoid building the 64-byte pairs. |
| 8 | Side tables per stream | about 1-2% | QUICHE | `queued_frames_` and the write scheduler are keyed by stream id; the state could live in `StreamState`. |

## Before turning oghttp2 on by default

- The runtime guard also waits for https://github.com/envoyproxy/envoy/issues/40070, which this work does not touch.
- Measure on Linux x86-64 and arm64 with Google tcmalloc.
- Run ASAN, MSAN and TSAN; only debug-assert builds were run here.
- Land the QUICHE part in google/quiche. `bazel/quiche_oghttp2_cpu.patch` is for this prototype.

## Reproduce

```bash
bazel build -c opt --define tcmalloc=gperftools //test/common/http/http2:codec_speed_test
```

`compare.py` runs copies of that binary pairwise and `e2e/` drives Envoy binaries; both print the tables above. Keep
Envoy saturated: with an idle worker, CPU per request follows read batching, not the codec.
