# oghttp2 CPU versus nghttp2: report

Base: `upstream/main` abdde6a550, QUICHE 0.0.0-261223-27c170c. Branch `oghttp2-cpu`, QUICHE changes in
`bazel/quiche_oghttp2_cpu.patch`. Apple M5 Pro, macOS, `-c opt`. **Nothing here was measured on Linux.**

## Verdict

Patched oghttp2 uses less CPU than nghttp2 in 9 of 10 end-to-end scenarios and 13 of 14 codec patterns. The other two are inconclusive or tied:
client streaming end to end, where Envoy was not fully busy, and requests with almost no headers in the codec benchmark.
The original oghttp2 was up to 11% more expensive end to end and up to 35% in the codec.

All changes are against the original nghttp2 path; negative is cheaper. Brackets are 95% bootstrap intervals of the median of
11 paired repetitions. Bold marks a win, which requires the whole interval to be below zero.

### End to end

One Envoy worker, HTTP/2 on both sides, 256 concurrent requests, 16 downstream connections, 8 upstream endpoints, macOS
malloc. User plus system CPU time per request.

| pattern | nghttp2 | original oghttp2 | patched oghttp2 | nghttp2, patched build |
|---|---|---|---|---|
| browser | 32.6 us | +10.6% [+9.0, +11.5] | **-1.7% [-4.6, -0.9]** | -0.3% [-3.4, +1.2] |
| client_stream | 249.7 us | -0.2% [-0.8, +2.6] | +0.6% [-1.3, +1.5] | +0.1% [-1.3, +2.3] |
| download | 426.6 us | +0.6% [-2.0, +1.1] | **-2.7% [-5.0, -1.7]** | -1.2% [-1.9, -0.2] |
| headers | 16.3 us | +9.4% [+7.5, +10.3] | **-8.0% [-8.3, -6.3]** | -0.6% [-2.7, -0.3] |
| issue_40070 | 48.1 us | -0.4% [-6.6, +2.3] | -4.1% [-6.3, +3.3] | +0.1% [-1.1, +0.9] |
| many_headers | 107.0 us | +7.5% [+6.9, +8.2] | **-8.2% [-8.8, -7.7]** | -3.6% [-4.0, -3.2] |
| mixed | 51.1 us | +5.7% [+5.4, +6.4] | **-5.1% [-5.6, -3.9]** | -1.0% [-2.8, -0.1] |
| server_stream | 98.9 us | +6.1% [+5.0, +6.7] | **-6.8% [-7.9, -6.4]** | -1.3% [-2.0, -0.1] |
| unary | 23.7 us | +7.1% [+6.1, +7.6] | **-7.1% [-9.4, -3.2]** | -0.4% [-3.1, +0.4] |
| upload | 399.8 us | -1.2% [-3.2, +2.7] | **-4.6% [-6.0, -3.0]** | -1.7% [-3.3, -0.2] |

`issue_40070` was too noisy in that run. A dedicated run with 31 repetitions gives **-5.0% [-6.7, -3.5]** for patched oghttp2
and +1.6% [+1.0, +2.3] for the original. `mixed` draws from all other patterns, mostly unary and headers only.
In `client_stream` the worker was 88 to 96% busy, so its total also reflects read batching. Its user time is -6.1% [-8.0, -4.2].

### Codec only

`//test/common/http/http2:codec_speed_test`: client plus server codec in memory, gperftools tcmalloc, CPU time per round.

| pattern | nghttp2 | original oghttp2 | patched oghttp2 | nghttp2, patched build |
|---|---|---|---|---|
| minimal | 1.6 us | +34.5% [+32.9, +35.0] | +0.4% [-1.4, +1.9] | -3.5% [-4.5, -2.6] |
| headers | 5.4 us | +10.5% [+10.2, +11.3] | **-22.9% [-23.0, -22.0]** | -1.8% [-2.6, -1.3] |
| headers_100_streams | 507.1 us | +9.6% [+9.1, +10.5] | **-23.4% [-23.8, -23.1]** | -1.7% [-2.9, +0.2] |
| unary | 6.7 us | +11.5% [+10.0, +13.4] | **-20.7% [-22.4, -19.8]** | -2.4% [-3.6, -0.6] |
| unary_100_streams | 619.3 us | +13.0% [+12.4, +13.8] | **-20.8% [-21.0, -19.9]** | -2.8% [-3.0, -2.0] |
| browser | 50.0 us | +24.8% [+23.2, +26.8] | **-7.1% [-7.9, -3.7]** | -2.6% [-3.7, -1.6] |
| issue_40070 | 22.9 us | +0.7% [-0.3, +2.2] | **-8.8% [-9.2, -7.8]** | -1.5% [-2.6, -0.2] |
| many_headers | 80.4 us | +5.3% [+3.2, +6.6] | **-10.5% [-11.9, -9.8]** | -1.3% [-4.1, +0.3] |
| server_stream | 344.9 us | +9.8% [+8.1, +10.9] | **-13.4% [-13.5, -12.4]** | -2.1% [-2.8, -1.9] |
| client_stream | 346.2 us | +9.4% [+8.2, +10.1] | **-12.2% [-14.2, -11.8]** | -3.1% [-4.7, -1.6] |
| download | 82.6 us | +2.2% [+1.7, +4.3] | **-1.9% [-3.3, -1.2]** | -0.4% [-1.6, +1.3] |
| upload | 84.7 us | +1.5% [-2.3, +3.8] | **-3.8% [-7.8, -2.7]** | -2.8% [-5.3, -1.0] |
| download_64k_window | 115.8 us | -0.0% [-0.6, +2.7] | **-3.6% [-6.2, -1.0]** | +1.1% [-1.4, +1.7] |
| new_connections | 11.2 us | +15.7% [+14.1, +16.6] | **-7.5% [-9.0, -6.3]** | -1.3% [-3.3, -0.5] |

## Traffic patterns

| pattern | shape | why |
|---|---|---|
| minimal | 4 request headers, 1 response header, no body | fixed cost per stream |
| headers, unary | 13 request headers with fresh ids, 1 KB response with trailers, 1 and 100 streams | gRPC |
| browser | 17 request headers with a 700-byte cookie, 12 response headers, 30 KB body | duplicate `set-cookie`, long stable values |
| issue_40070 | one random 4 KB `user-agent`, 5 KB each way | the reported regression; the field does not fit the HPACK table |
| many_headers | 50 headers of 128 bytes each way | the table overflows on every request |
| server_stream, client_stream | 100 messages of 64 bytes | tokens, events, telemetry |
| download, upload | 1 MB | bulk |
| download_64k_window | 1 MB through a 64 KB window | flow control stalls, WINDOW_UPDATE |
| new_connections | one request per connection | session setup |
| mixed | weighted mix of the above on shared connections | closest to production |

## Related issues

Checked with `e2e -verify`, which speaks raw HTTP/2 frames, on the original and the patched build, with both libraries.

| issue | what was checked | result |
|---|---|---|
| [#40070](https://github.com/envoyproxy/envoy/issues/40070) higher CPU and latency | its traffic pattern, CPU and latency at fixed rates | see below |
| [#40821](https://github.com/envoyproxy/envoy/issues/40821) trailers lost at 65535 bytes | seven body sizes around one and two windows | pass |
| [#40085](https://github.com/envoyproxy/envoy/issues/40085) connection window leak after reset | 30 resets, each followed by more DATA, on a 64 KB window | pass |
| [#48807](https://github.com/envoyproxy/envoy/issues/48807) pseudo-header after a regular header | seven malformed header lists, including the connection-specific names whose check changed | pass |
| [istio#57154](https://github.com/istio/istio/issues/57154) streams stop | mixed load, slow readers and about 25,000 cancelled downloads on 64 KB windows; every other request completes | not reproduced, on either build |
| [#47987](https://github.com/envoyproxy/envoy/pull/47987) WINDOW_UPDATE flood | `http2_flood_integration_test` | pass |
| [#48808](https://github.com/envoyproxy/envoy/issues/48808) duplicate pseudo-headers in UHV builds | not checked: needs a UHV build, and the receive path it concerns is unchanged | open upstream |

The checks can fail: with the runtime guards of the two fixes off, #40821 and #48807 reproduce as reported
(`results/verify_guards_off.txt`).

### #40070

- The analysis in the last technical comment is right: the hash map built for every header list was the largest avoidable cost.
  This patch removes it.
- The regression in that thread is larger than what current `main` shows here. On its own traffic pattern original oghttp2 costs
  +1.6% CPU, not 15%. The gap on other patterns is up to 11% end to end. Its setup was Xeon and Linux, so this is not a refutation.
- Latency at a fixed rate, patched and original oghttp2 against nghttp2 (9 paired runs of 2 s):

| rate | percentile | nghttp2 | original oghttp2 | patched oghttp2 |
|---|---|---|---|---|
| 1000/s | p50 | 597 us | +0.5% [-1.3, +1.5] | **-1.5% [-3.9, -1.0]** |
| 1000/s | p90 | 684 us | +0.1% [-1.6, +0.7] | **-3.4% [-4.6, -2.4]** |
| 4000/s | p50 | 174 us | +1.1% [+0.6, +1.2] | +0.0% [-0.6, +0.6] |
| 4000/s | p90 | 190 us | +0.5% [+0.0, +1.6] | -0.5% [-1.0, +0.5] |
| 8000/s | p50 | 202 us | +2.1% [+1.0, +3.0] | **-3.5% [-9.5, -1.9]** |
| 8000/s | p90 | 237 us | +0.9% [-0.8, +2.5] | **-2.1% [-3.4, -1.3]** |

All arms are slower at 1000/s because idle threads have to wake up.

## What worked

| change | where |
|---|---|
| Flat header list instead of `HttpHeaderBlock` when submitting headers | QUICHE |
| HPACK encoder table hashes a name once, and a value only when needed; eviction does not touch the index | QUICHE |
| HEADERS serialised into one buffer, DATA frame header on the stack | QUICHE |
| Last found stream cached; connection-specific names matched by size; path checked in one loop | QUICHE |
| Trace logger bypassed unless tracing is on | QUICHE |
| Verbose log threshold checked before the logger lookup, also for HTTP/3 | Envoy |
| `buildHeaders()` passes views to oghttp2, which copies once | Envoy |

The changes were measured together, apart from the path check (-1.7% [-2.7, -0.6] on `minimal`). How the gain splits between
the others is inferred from profiles, not measured.

## What failed or was dropped

- **Not indexing fields above 3/4 of the table**, as nghttp2 does: -1.6% [-1.8, -1.5] on `issue_40070`, nothing elsewhere. Dropped,
  because it changes the wire format for a small gain. A good candidate to propose to QUICHE on its own.
- **First end-to-end harness**: the worker was idle 16 to 41% of the time, and nghttp2 itself moved by 34% between two builds. Those
  numbers were discarded.
- **Two claims from the first version of this report**: "cheaper in every case" was only true for the seven cases tested then, and
  the nghttp2 streaming check (+1.4% [+0.7, +2.8]) was accepted on its median although its bound exceeded the margin. A rerun
  with 21 repetitions gives -0.9% [-1.7, -0.9].

## Protected behaviour

| check | margin | result |
|---|---|---|
| nghttp2 does not get slower, end to end | upper bound at most +1.5%, from baseline against itself | pass in the 21-repetition check of headers, unary, stream and download (bounds -0.9 to 0.0%). In the 11-repetition pattern run the medians are at most +0.1%, but the `client_stream` bound is +2.3%: unverified for that pattern |
| HPACK bytes identical to the original encoder | exact | pass on 18.6 MB of random blocks and 2 million table operations |
| HEADERS and CONTINUATION bytes identical | exact | pass around 16 KB, 32 KB, 70 KB and 200 KB |
| Unit, integration and QUICHE adapter tests | exact | 33 of 33 targets on the final version, with debug assertions |
| Fuzz corpora | exact | 44 seeds pass on the final version, through a plain test binary because fuzz targets are stubs on macOS |
| Memory per connection | bounded by the HPACK table setting | about 3.6 KB instead of 1.2 KB with 50 live entries, at most 7 KB with the default table; calculated, not measured |

- `MultiplexedUpstreamIntegrationTest.NoInitialStreams` crashes on macOS on clean `upstream/main` as well, with both libraries. The
  other tests of that target pass.
- One intended wire difference: duplicate names that are not adjacent keep their position instead of moving next to the first one,
  as nghttp2 does. The order of values within a name is unchanged.

## Remaining gap and improvement areas

| # | area | share of the profile | where | idea and risk |
|---|---|---|---|---|
| 1 | Small-frame buffer handling | about 27% of small-message streams | Envoy buffer | `Slice` moves and drain trackers; every frame creates a transient `OwnedImpl` and a `std::function`. Helps nghttp2 equally. |
| 2 | Huffman decoding | 12% of unary | QUICHE | One symbol per lookup; decode several per refill. Untrusted input, so it needs fuzzing. |
| 3 | HPACK encoding | 12% of unary | QUICHE | Size and encoding are two passes; an entry owns two strings. |
| 4 | Indexing policy | 1.6% of `issue_40070` | QUICHE | The dropped 3/4 rule, and not indexing per-request ids. Measure bytes as well. |
| 5 | Fixed cost per stream | tie on `minimal` | QUICHE | `queued_frames_` and the write scheduler are separate maps keyed by stream id. |
| 6 | `buildHeaders()` | 4% of unary | Envoy, QUICHE API | An adapter call that takes a header iterator avoids the vector of variants. |
| 7 | Validation done twice | 3.4% + 1.7% of unary | both | `HeaderValidator` on receive, Envoy again on encode. |
| 8 | Encoder index memory | none | QUICHE | 32-bit hashes shrink a slot from 40 to 32 bytes. |

## Open question

Does the gain hold on Linux x86-64 with Google tcmalloc, the setup in which #40070 was reported? `e2e/` compiles
for Linux but has not been run there; the same commands would settle it. ASAN, MSAN and TSAN runs are also missing.

## Reproduce

```bash
bazel build -c opt --define tcmalloc=gperftools //test/common/http/http2:codec_speed_test
```

`compare.py` compares copies of that binary, and `e2e/` compares Envoy binaries: CPU by default, `-latency 1000,4000` for fixed
rates, `-verify` for the issues. Raw data is in `results/`. `report.py` builds `report.html` from this file and `results/`. The experiment log is `.hone/log.md` in the worktree and is not
committed.
