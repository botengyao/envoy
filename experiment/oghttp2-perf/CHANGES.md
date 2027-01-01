# oghttp2 in Envoy: every change with its commit

This lists all changes of both rounds: the earlier one (30 and 31 December 2026) and the second one (1 January 2027).

- **Where:** branch `oghttp2-perf`, 21 commits on top of `upstream/main` 7ba34ecb87. af895e94b7 is also open as
  [envoyproxy/envoy#50547](https://github.com/envoyproxy/envoy/pull/50547), with the hash 33cf61a48f.
- **Tests:** every code commit of the second round was built and tested on its own. At the end, 425 of 435 test targets pass, and the other 10 fail in the same
  way without the changes.
- **Numbers:** "2x" means half of what nghttp2 needs in the original build. Apple M5 Pro, macOS, gperftools tcmalloc. **Nothing was measured on Linux.**
- **"Without it"** is the cost of the HTTP/2 codec with only that step removed: geometric mean of 18 traffic patterns, 9 repetitions.
- **0.89x and 0.90x** are two runs of the same build: 0.89x is from the development runs, like all numbers of single steps, and 0.90x from the final run.
- All results, traffic patterns, tests and dropped ideas are in [README.md](README.md) and, for the earlier round, in
  [../oghttp2-cpu/README.md](../oghttp2-cpu/README.md).

## Result

| times less than nghttp2 of the original build | original oghttp2 | after the earlier round | after both rounds | with both optional settings |
|---|---|---|---|---|
| codec, CPU cycles | 0.90x | 1.29x | **2.41x** | 2.51x |
| codec, memory | 1.86x | 1.88x | **3.05x** | 3.96x |
| whole proxy, CPU cycles | 0.98x | see below | **1.30x** | 1.42x |
| whole proxy, memory of an idle connection | 1.95x | not measured | **2.56x** | 2.56x |
| whole proxy, memory of a waiting stream | 1.01x | not measured | **1.52x** | 1.70x |

After the earlier round, without af895e94b7, the whole proxy needed 1.7 to 8.2% less CPU time than nghttp2 in 9 of 10 scenarios. That was measured with
the macOS allocator, so it does not compare with the other numbers of this table.

## All commits

| # | commit | change | effect |
|---|---|---|---|
| | **Earlier round** | | |
| 1 | `492b0c9d7f` | Codec benchmark, cheap check for verbose logs | nghttp2 2% cheaper; it gets only this one of 1 to 4 |
| 2 | `2c8f073fea` | Header values are not copied twice | together with 1, 3 and 4: codec 0.89x to 1.16x |
| 3 | `af9e93f55b` | QUICHE patch, part one | see change 2 |
| 4 | `31bcedd499` | Faster check of `:path`, more traffic patterns, replay of known issues | 1.7% less CPU for the smallest requests |
| 5 | `699999a6b1`, `ea451916d5`, `f29d22b0a6`, `1f6f2d4bab`, `385a103fed` | Reports and the first test harness | no effect on speed |
| 6 | `af895e94b7` | Buffer slices are created when they are needed | codec 1.16x to 1.29x |
| | **Second round** | | |
| 7 | `6c41d800f3` | Smaller buffers, frames counted per slice | empty buffer 840 to 248 bytes |
| 8 | `a991ff2b8e` | Smaller header strings | 18% less memory per waiting stream |
| 9 | `e0e97be58b` | Received headers are created in place | codec 2.10x to 2.13x |
| 10 | `0ba8604b8a` | Cheaper checks of `Referer` and header names | 3% fewer instructions for requests without a body |
| 11 | `fb531d1244` | Idle timers are not restarted for nothing | 5% fewer cycles in the proxy for streamed responses |
| 12 | `dd2e47158e` | Log check and constants are inlined | not measured alone |
| 13 | `a48fff1183` | QUICHE patch, part two | the largest step, see below |
| 14 | `4189cff543` | Send without queueing, share large payloads | without them: 18% and 9% more cycles |
| 15 | `46280606eb` | Stream buffers on demand, **off by default** | codec memory 3.05x to 3.96x |
| 16 | `301eb9d499` | Join small DATA frames, **off by default** | client streaming 1.00x to 1.92x in the proxy |
| 17 | `b71a252211` | Second report, labs, fuzzer | no effect on speed |

Changes 3, 13 and 14 alter behaviour in small ways, which are listed with each of them. 15 and 16 do so only if they are turned on.

## Earlier round

### 1. `492b0c9d7f` http2: add a codec benchmark and a cheap QUICHE verbose log gate

- **Before:** every verbose log statement in QUICHE looked up the logger and called a function for the log level, even with logging off.
- **Now:** a single read of a number rules the log out. `ENVOY_QUICHE_VERBOSITY` still works. HTTP/3 uses the same check.
- **Also:** `//test/common/http/http2:codec_speed_test`, in which a client and a server codec talk to each other in memory.

### 2. `2c8f073fea` http2: do not copy header values twice when using oghttp2

- **Before:** Envoy copied every name and value that is not a constant into a string, and oghttp2 then copied all of them again.
- **Now:** Envoy hands over references, and only oghttp2 copies. nghttp2 still gets copies, because it reads the strings later.

### 3. `af9e93f55b` deps: patch QUICHE to reduce oghttp2 CPU

The first part of `bazel/quiche_oghttp2_cpu.patch`, which `MODULE.bazel` applies to QUICHE:

- **Header lists** are a flat list in one block of memory. Before, every list became a hash map, which is the cost that
  [#40070](https://github.com/envoyproxy/envoy/issues/40070) points to.
- **The table of the HPACK encoder** hashes each name once, and a value only if that is needed. Removing old entries does not touch the index any more.
- **HEADERS frames** are encoded straight into their final place, instead of into a string that is copied afterwards.
- **DATA frames:** the 9 bytes in front of the payload are written on the stack, without an allocation.
- **Streams:** the session remembers the last stream that it found, as each frame looks its stream up several times.
- **Forbidden names** such as `connection` are recognised by their length first, instead of with a hash set.
- **Frame logging** is skipped completely unless tracing is on.
- **Behaviour:** repeated header names that are not next to each other keep their position, as with nghttp2. Before, they moved next to the first one.

### 4. `31bcedd499` http2: cover more traffic patterns and replay known oghttp2 issues

- **Code:** `:path` is searched for spaces and tabs in one simple loop: 1.7% [0.6, 2.7] less CPU time for the smallest requests.
- **Tests:** 14 patterns in the codec benchmark and 10 scenarios for the whole proxy. `-verify` replays #40821, #40085 and #48807 with raw frames.

### 5. Reports: `699999a6b1`, `ea451916d5`, `f29d22b0a6`, `1f6f2d4bab`, `385a103fed`

- The first report with its harness and a comparison of HPACK bytes, two corrections of the report, a fixed comment and an HTML version.

### 6. `af895e94b7` buffer: construct slice ring entries on demand

- **Before:** every empty buffer created eight slices that most buffers never use, and destroyed them again.
- **Now:** a slice is created when data is added. The callback that releases external memory is a pointer instead of a `std::function`.
- **Effect:** codec 1.16x to 1.29x, streaming patterns 1.18x to 1.6x. An empty buffer takes 840 instead of 968 bytes.

## Second round

### 7. `6c41d800f3` buffer: count drain trackers per slice and shrink empty buffers

- **Size:** a buffer has room for 2 slices inside instead of 8. If it needs more, they go to the heap, 8 at first.
- **Slices** are created in place instead of being created and then moved.
- **Frames:** a slice counts how often the same tracker was added (new class `DrainTracker`). Before, every HTTP/2 frame added a callback object, which
  costs an allocation. The codec uses this since change 14.
- **Interface:** `SliceData::isMutable()` is new. Change 14 needs it.
- **Effect:** an empty buffer takes 248 bytes (originally 968), and one with watermarks 376 (1,096). Every stream has two of those. The smaller size
  improved the memory of the codec from 2.3x to 3.0x, and CPU stayed the same. Frame counting and slices in place improved CPU from 1.82x to 2.03x.
- **Tests:** 4 new.

### 8. `a991ff2b8e` common: keep 56 instead of 128 bytes inline in header strings

- **Before:** every header name and value had room for 128 bytes, even if it only refers to a constant.
- **Now:** 56 bytes. Longer strings go to the heap.
- **Effect:** a header entry takes 144 instead of 288 bytes, and a waiting stream in the proxy went from 19.7 to 16.1 KB. There is no clear
  change in CPU, except for 2% more with 100 values of 128 bytes per request.
- **Tests:** 1 new.

### 9. `e0e97be58b` http: create received headers in place in the header map

- **Before:** the codec built two strings of 136 bytes for each header, moved them into the map, and looked the name up twice.
- **Now:** `HeaderMap::addViaCopy()` creates the entry inside the map, with one lookup. The codec uses it since change 14.
- **Interface:** the method is pure virtual, so other implementations of `HeaderMap` have to add it.
- **Effect:** codec 2.10x to 2.13x, measured together with a pool for header entries that was dropped later.
- **Tests:** 3 new.

### 10. `0ba8604b8a` http: make the referer and header name checks cheaper

- **Referer:** Envoy checks it on every request. The normal lookup first builds a hash map of all headers; a plain scan is enough here.
- **Names:** `headerNameIsValid()` tries the fast HTTP/2 check first. Names with capital letters still get the HTTP/1 check.
- **Effect:** 3% fewer instructions in the proxy for requests without a body, measured with an earlier form and together with the constants of change 12.
- **Tests:** existing ones only.

### 11. `fb531d1244` event: do not restart a scaled timer twice at the same time

- **Before:** the idle timer of a stream was removed and added again for every frame, often many times in one pass of the event loop.
- **Now:** nothing happens if it was already set in the same pass with the same duration, because the deadline would be the same.
- **Effect:** streamed responses in the proxy need 5% fewer cycles and 10% fewer instructions, mixed traffic 3% fewer instructions.
- **Tests:** 4 new.

### 12. `dd2e47158e` common: inline the hot checks of the logger and const singletons

- **Log statements** check for fine-grained logging with one memory read instead of a function call.
- **Constants** such as `Headers::get()` are small enough to be inlined, because creating them is a separate function now.
- **Effect:** only measured together with other steps.
- **Tests:** existing ones only.

### 13. `a48fff1183` deps: extend the QUICHE patch for oghttp2 CPU and memory

Reading headers:

- **Complete entries in one step.** The old decoder can stop after any byte, so it keeps state and copies every string. Entries that are completely in
  memory do not need that. Incomplete, invalid and unusual ones still go through the old code, so errors are the same. **Without it: 32% more cycles.**
- **Huffman decoding.** One table lookup gives up to two characters. Strings of 40 encoded bytes or more are decoded in three places at the same time
  and joined where the parts meet. Without the three places: 5% more cycles, and 63% more for the pattern of #40070.
- **Character checks** look at eight characters at a time. Without it: 3% more cycles.

Writing headers:

- **Guess the next entry.** Most peers send their headers in the same order, so the encoder first tries the table entry that came next the last time.
  Without it: 3% more cycles.
- **Huffman encoding** takes one pass instead of two and writes straight into the frame.

Header tables:

- **One block of memory** holds the strings of all entries of a table, used as a ring. Before, an entry had up to two allocations of its own.
- **Smaller entries:** 32 bytes in the encoder and 16 in the decoder, instead of 56 in both plus a separate index in the encoder.
- **Effect:** a used idle connection takes 13 KB in the codec. The original oghttp2 needs 17 KB for a server and 23 KB for a client, and nghttp2 42 KB.

Session:

- **New methods** `SendRequest()`, `SendResponse()`, `SendTrailer()` and `SendData()` write a frame at once if nothing else waits. Otherwise they do nothing,
  and the caller uses the queue as before. nghttp2 never uses them.
- **Stream state in one place:** the number of queued frames and whether a stream is ready belong to the stream instead of separate tables. Ready streams
  are in a simple queue; the scheduler with eight priorities is gone, as all streams had the same one.
- **No needless work:** no search in the set of reset streams if it is empty, and no send pass if nothing waits.
- **Behaviour:** streams that wait for the window of the connection are served in another order. The old order came from a hash table, so it was arbitrary.

Tests: 12 new in QUICHE, and 13 in `oghttp2_immediate_send_test`. One of these runs 100 random conversations through the queue and through the new
methods and compares all bytes and callbacks.

### 14. `4189cff543` http2: send without queueing and share large DATA payloads

- **Sending (oghttp2):** headers, data and trailers are written at once with the new methods, without a copy of the header list and without parking the
  data in a second buffer. While data of the same connection is being read, frames are queued as before. **Without it: 18% more cycles.**
- **Large payloads (both libraries):** a DATA payload of at least 8 KB that fills at least half of its slice of the read buffer is passed on without
  copying. **Without it: 9% more cycles, 33% on downloads** (measured when the limit was 4 KB). Payloads are still copied if the stream has stopped reading, if
  its memory is accounted, or if the memory belongs to the kernel.
- **Flood protection** counts frames per slice with `DrainTracker`. The limits are the same.
- **Received headers** go straight into the header map with `addViaCopy()`. The codec's own table of 36 known names is gone.
- **Runtime flag:** the one for the GOAWAY load shed point is only read if such a point is configured.
- **Behaviour:** trailers no longer wait for the flow control window, which only applies to DATA. A large write only triggers the watermark callbacks if the
  part that cannot be sent at once exceeds the limit. A shared payload can keep up to twice its size in memory while it waits.
- **Tests:** 11 new, for both libraries.

### 15. `46280606eb` http2: create stream buffers on demand behind a runtime guard

`envoy.reloadable_features.http2_create_stream_buffers_on_demand`, off by default

- **Before:** every stream creates a receive and a send buffer when it starts.
- **Now:** each of them is created once there is data for it. With oghttp2, data that can be sent at once does not need the send buffer at all.
- **Effect:** up to 768 bytes less per stream in the codec and 1.5 KB less per stream in the proxy. The smallest requests need 11% fewer cycles in the codec.
- **Why it is off:** two existing tests count the buffers of a stream.
- **Tests:** 2 new.

### 16. `301eb9d499` http2: join small DATA frames of one read behind a runtime guard

`envoy.reloadable_features.http2_join_data_frames`, off by default

- **Before:** every DATA frame goes through the whole filter chain on its own, even if one read has hundreds of small ones.
- **Now:** small frames that one read has for the same stream are passed on together, up to 32 KB. The first one is never delayed. Everything that was held
  back is passed on before trailers, a reset or a GOAWAY.
- **Effect in the proxy:** client streaming 1.00x to 1.92x, server streaming 1.34x to 1.54x, mixed traffic 1.28x to 1.40x. There is no gain if messages
  arrive one at a time.
- **Why it is off:** 17 existing tests expect one call or one outbound frame for every inbound frame. Also, with a buffer limit below 32 KB, filters such
  as the gRPC-JSON transcoder can reject a stream that they accept today.
- **Tests:** 17 new, for both libraries.

### 17. `b71a252211` experiment: add the second oghttp2 report, labs and fuzzer

- `codec_lab` and `hpack_lab` measure CPU and memory. `codec_fuzz` sends the same random frames to two builds and compares every callback and byte.
- `e2e/` measures the whole proxy, now also its memory and slow token streams. `results/` has the raw data.

## Way upstream

1. **af895e94b7** is in review as [#50547](https://github.com/envoyproxy/envoy/pull/50547). **6c41d800f3** applies cleanly on top of that branch and can follow.
2. **Seven commits** need neither the QUICHE patch nor each other, and each of them applies cleanly to `upstream/main`: 492b0c9d7f, 2c8f073fea, a991ff2b8e,
   e0e97be58b, 0ba8604b8a, fb531d1244 and dd2e47158e. They were built and tested in the order of this branch, not yet one by one on `upstream/main`.
   e0e97be58b only pays off once the codec uses it. fb531d1244 and a991ff2b8e have the best ratio of gain to size: 12 lines and 1 line of source code.
3. **The QUICHE patch** (af9e93f55b, 31bcedd499 and a48fff1183) has to be accepted by google/quiche. An open PR,
   [google/quiche#165](https://github.com/google/quiche/pull/165), already has the idea of the flat header list in af9e93f55b, so the two have to be
   brought together first.
4. **4189cff543** needs that patch, 6c41d800f3 and e0e97be58b.
5. **46280606eb** and **301eb9d499** come last.

Small things to clean up before a PR:

- The test `EntriesAreStableAcrossNodeChunks` (e0e97be58b) is named after the dropped pool. The test itself is still useful.
- In `hpack_header_table_test.cc` of the QUICHE patch, a new test sits between the comment of `TryAddTooLargeEntry` and that test.
- Also in the patch: a comment in `hpack_entry.h` still talks about `std::string` members, and the includes of `oghttp2_session.cc` are not sorted.
