# Multi-Tenant OpenTelemetry Observability Enhancement Plan

**Author:** [@botengyao](https://github.com/botengyao)
**Status:** Draft / RFC

## 1. Motivation & Design Philosophy

Modern shared proxies—such as AI/LLM/MCP gateways and multi-tenant ingress/egress proxies—serve many tenants, applications, and cloud accounts through a single Envoy instance while emitting rich, high-cardinality telemetry (models, tool names, principals, and per-tenant identities).

Today, Envoy's OpenTelemetry (OTel) extensions were largely designed around a single static `Resource` per listener or sink, and lack collector-safe batch splitting and export backpressure. Meanwhile, high-cardinality multi-tenant dimensions strain Envoy's persistent `Stats::Store` memory and main-thread flush path.

### Architectural Principle: Enhance Existing Subsystems (No Parallel Metric Pipeline)

Rather than introducing a separate OTel-only metrics access logger that duplicates `envoy.access_loggers.stats`, this design strengthens Envoy's **three existing signal paths** while uniting them over a shared OTLP batching and backpressure layer:

| OTel Signal | Existing OSS Extension Path | Enhancement Summary |
| :--- | :--- | :--- |
| **Traces** | `envoy.tracers.opentelemetry` + `envoy.filters.http.mcp` | Dynamic Resource/Scope promotion, `SpanKind` override, `Span::updateParent()` + MCP body rewrite, pluggable `SpanProcessor`, batch splitting & backpressure. |
| **Logs** | `envoy.access_loggers.open_telemetry` | Per-request `dynamic_resource_attributes`, multi-resource regrouping on flush, hard batch limits, backpressure, and pluggable `exporter`. |
| **Metrics** | `envoy.access_loggers.stats` + `Stats::Store` + `envoy.stat_sinks.open_telemetry` | Scope-level `tenant_tags` (reading `DynamicMetadata`/`FilterState` once per request), per-tenant isolation, `EphemeralScope` double-buffered TLS memory model, and OTel StatSink batch limits + background offload. |

This preserves clean separation of concerns across signals, avoids duplicate metric configuration schemas, maintains zero runtime overhead when multi-tenancy is disabled, and benefits non-OTLP stat sinks (Prometheus, StatsD, Admin `/stats`) as well.

---

## 2. Current OSS Envoy Codebase Audit

An audit of `envoyproxy/envoy` (`main`) shows strong existing foundations alongside four remaining structural gaps:

### What Already Works Well in OSS Envoy
- **Dynamic tag values do not contend on `SymbolTable`:** `envoy.access_loggers.stats` encodes dynamic tag values via `StatNameDynamicStorage` (`source/extensions/access_loggers/stats/stats.cc`), which uses `SymbolTable::makeDynamicStorage()` (`LiteralStringIndicator` inline bytes in `source/common/stats/symbol_table.cc`) without acquiring `SymbolTable::lock_` or inserting into `encode_map_`.
- **Request-level metadata access already exists in `envoy.access_loggers.stats`:** `StatsAccessLog::emitLog()` has full `StreamInfo` access and already evaluates `%DYNAMIC_METADATA(...)%` and `%FILTER_STATE(...)%` via `FormatterImpl`, along with `TransformStat` matchers and `type.v3.Scope` limits/eviction (`api/envoy/type/v3/scope.proto`).
- **Explicit Tags Scope inheritance already exists:** `ThreadLocalStoreImpl` (`use_explicit_tags_`) and `Scope::scopeFromTaggedName` / `createScopeWithTaggedName` (`source/common/stats/tag_utility.h`) support inheriting `prefix_tags_` onto metrics with `Flags::NoTagExtraction`, bypassing regex tag extraction.
- **OTel Stat Sink already supports multi-tenant Resources:** `envoy.stat_sinks.open_telemetry` already implements `SinkConfig.ResourceConversion` (`tags_to_resource_attributes`) and `max_data_points_per_request` (`api/envoy/extensions/stat_sinks/open_telemetry/v3/open_telemetry.proto`).
- **Foundations for Tracing & MCP are partially landed:** `OpenTelemetryConfig.exporter` exists behind `[#not-implemented-hide:]` (`api/envoy/config/trace/v3/opentelemetry.proto`), `Tracing::Span::updateParent()` is declared in `envoy/tracing/trace_driver.h`, and `Mcp::TraceContextPropagationConfig` already defines `COPY`, `COPY_AND_REPARENT_SPAN`, and `REWRITE_AND_REPARENT_SPAN` (`api/envoy/extensions/filters/http/mcp/v3/mcp.proto`).

### Remaining Production Gaps
1. **Tracing:** Static `Resource` built once at startup; single `ResourceSpans`/`ScopeSpans` per flush; no `SpanKind` override; `OpenTelemetry::Span::updateParent()` unimplemented; no batch splitting, backpressure, or accurate async failure stats.
2. **Access Logging:** `initOtlpMessageRoot()` (`source/extensions/access_loggers/open_telemetry/otlp_log_utils.cc`) constructs a single static `ResourceLogs` at startup; `buffer_size_bytes` is only a soft flush trigger with no multi-resource splitting or backpressure.
3. **Stats & Multi-Tenant Metrics:**
   - **Noisy Neighbor:** `ScopeStatsLimitSettings` (`max_counters`, `max_histograms`) is global to the entire scope (`source/common/stats/thread_local_store.cc`). One high-cardinality tenant exhausts the cap and silently drops other tenants' new metrics into `null_counter_`/`null_histogram_`.
   - **Histogram Memory & Eviction Race:** Each active `(tenant × dimensions)` histogram allocates a `ParentHistogramImpl` (2 `circllhist` instances) plus `2` double-buffered `circllhist` instances per worker. `evictUnused()` uses 2-pass mark-and-sweep (1–2 full eviction intervals of retention) and has a known race where TLS writes between central cache removal and `runOnAllThreads` cleanup can be dropped.
   - **Main-Thread Bottleneck:** `mergeHistograms()` and `OtlpMetricsFlusherImpl::flush()` (aggregation, grouping, and protobuf serialization) run synchronously on Envoy's main thread, competing with xDS updates and timers.
   - **Export Limits & Backpressure:** `envoy.stat_sinks.open_telemetry` lacks `max_resources_per_request`, `max_request_size_bytes`, grouping-key sorting, `max_in_flight_requests` backpressure, and failure counters (`onFailure` and `partial_success` currently only emit debug logs).
4. **Duplicated OTLP Plumbing:** Tracing, Access Logging, and Stat Sinks each reimplement OTLP gRPC/HTTP export handling and resource assembly independently.

---

## 3. Target Architecture

```mermaid
flowchart TB
    Req["Incoming Request & HTTP Filters<br/>(Auth, MCP, AI / LLM Filters writing DynamicMetadata & FilterState)"]

    Req --> Tracer["envoy.tracers.opentelemetry<br/>(Dynamic Resource/Scope + Span::updateParent<br/>+ SpanProcessor)"]
    Req --> AccessLog["envoy.access_loggers.open_telemetry<br/>(Dynamic Resource Logs)"]
    Req --> StatsLog["envoy.access_loggers.stats<br/>(Scope-level tenant_tags + per-tenant quota)"]

    StatsLog -->|"ephemeral: true<br/>(high-cardinality delta)"| EphemStore["Stats::Store EphemeralScope<br/>(Lock-free TLS double-buffer<br/>+ FixedBucketHistogram)"]
    StatsLog -->|"ephemeral: false<br/>(low-cardinality / Admin)"| RegStore["Stats::Store LRU Tenant Sub-Scopes<br/>(Explicit prefix_tags_ + per-tenant limits)"]

    EphemStore --> Snapshot["MetricSnapshot<br/>(ephemeralMetrics + standard stats)"]
    RegStore --> Snapshot
    Snapshot --> StatSink["envoy.stat_sinks.open_telemetry<br/>(ResourceConversion + Background Merge/Serialize)"]
    Snapshot -.-> OtherSinks["Other Stats::Sinks & Admin /stats"]

    subgraph Common["Shared: source/extensions/common/opentelemetry/"]
        Group["ResourceGroupKey & Tenant Key Sorting"]
        Split["OtlpBatchSplitter<br/>(max_items, max_resources, max_bytes, grouping_key)"]
        Export["Bounded OTLP Exporter<br/>(max_in_flight backpressure + failure/partial_success stats)"]
        Group --> Split --> Export
    end

    Tracer --> Group
    AccessLog --> Group
    StatSink --> Group
    Export --> Collector["OTLP Collector / Backend"]
```

---

## 4. Detailed Component Design

### 4.1 Shared OTLP Utilities (`source/extensions/common/opentelemetry/`)

Extract signal-agnostic building blocks reused by Tracing, Access Logging, and Stat Sinks:

1. **`OtlpBatchLimits` (Shared Proto & `OtlpBatchSplitter`):**
   ```protobuf
   message OtlpBatchLimits {
     // Maximum number of items (spans, log records, or data points) per OTLP request.
     uint32 max_items_per_request = 1;

     // Maximum number of distinct Resource blocks per OTLP request.
     uint32 max_resources_per_request = 2;

     // Hard upper bound on serialized Export*ServiceRequest size in bytes.
     uint32 max_request_size_bytes = 3;

     // Optional Resource attribute key (e.g., "cloud.account.id" or "tenant.id") used to
     // sort Resource blocks before splitting so related workloads pack together.
     string grouping_resource_attribute = 4;

     // Maximum distinct values of `grouping_resource_attribute` allowed in one OTLP request.
     uint32 max_grouping_attribute_values_per_request = 5;
   }
   ```
2. **`OtlpExportBackpressure`:**
   - Configurable `max_in_flight_requests` (and optional `max_pending_bytes`) across gRPC and HTTP OTLP exporters.
   - Standardized counters for `requests_sent`, `items_sent`, `items_dropped_backpressure`, `items_export_failed`, and `items_rejected_partial_success`.
3. **`ResourceGroupKey`:**
   - Canonicalized, inline-allocated (`absl::InlinedVector<std::pair<std::string, AnyValue>, 4>`) hashable key for grouping telemetry items by OTel `Resource` or `InstrumentationScope`.

---

### 4.2 Tracing (`envoy.tracers.opentelemetry`) & MCP Propagation (`envoy.filters.http.mcp`)

#### A. Complete MCP Trace Context Propagation & Span Reparenting

MCP embeds W3C `traceparent` inside the JSON-RPC POST body (`params._meta.traceparent`), which Envoy does not see until `decodeData`—after the HTTP Connection Manager has already created an orphaned active span in `decodeHeaders`.

```mermaid
sequenceDiagram
    participant Client as MCP Client (Span A)
    participant HCM as Envoy HCM / OTel Tracer
    participant MCP as Envoy MCP Filter
    participant Up as Upstream MCP Server

    Client->>HCM: POST /mcp (body _meta.traceparent: T, parent A)
    HCM->>HCM: decodeHeaders creates Span B (random trace X)
    HCM->>MCP: decodeData parses buffered JSON body
    MCP->>HCM: activeSpan().updateParent(trace_context) + optional resample
    MCP->>MCP: Rewrite body _meta.traceparent & headers to (T, Span B)
    MCP->>Up: Forward POST /mcp (trace T, parent B)
    Up->>Up: Start Span C (trace T, parent B)
```

- **Implement `OpenTelemetry::Span::updateParent()`** in `source/extensions/tracers/opentelemetry/tracer.{h,cc}`:
  - Extract parent `SpanContext` using `incoming_trace_context_` formats.
  - Mutate `trace_id`, `parent_span_id`, `parent_context_is_remote_`, and `tracestate` on the in-flight `Span` proto.
  - Re-run `sampler_->shouldSample(...)` (or adopt parent's `sampled` bit when no custom sampler is configured).
- **Complete `McpFilter` propagation modes** (`source/extensions/filters/http/mcp/mcp_filter.cc`):
  - Implement `COPY_AND_REPARENT_SPAN` and `REWRITE_AND_REPARENT_SPAN` (already defined in `mcp.proto`) and remove `[#not-implemented-hide:]`.

#### B. Multi-Tenant Resource/Scope Promotion, `SpanKind`, and `SpanProcessor`

Because tenant metadata is often discovered mid-request (after Auth or metadata filters run), we keep Envoy's single TLS `Tracer` and regroup spans lazily at flush time:

- **Graduate `OpenTelemetryConfig.exporter`:** Remove `[#not-implemented-hide:]` on `exporter` in `api/envoy/config/trace/v3/opentelemetry.proto` and document the `envoy.tracers.opentelemetry.exporters` category.
- **Dynamic Resource/Scope Promotion & `SpanKind` Override:**
  - Add declarative `resource_conversion` (supporting either explicit `span_attributes_to_resource_attributes` mappings mirroring `SinkConfig.ResourceConversion`, or configurable attribute prefix promotion for `Resource` and `InstrumentationScope` attributes, stripping synthetic prefixes before export).
  - Support `default_span_kind` (allowing `SPAN_KIND_INTERNAL` for transparent proxies) and optional per-span `span_kind` attribute override.
  - Regroup `span_buffer_` by `(ResourceGroupKey, ScopeGroupKey)` in `Tracer::flushSpans()` and split via shared `OtlpBatchSplitter`.
  - Optimize `Span::setAttribute()` (currently an O(N) linear scan over `span_.attributes()`).
- **Pluggable `SpanProcessor` Extension Point (`envoy.tracers.opentelemetry.span_processors`):**
  - Expose an OTel-spec-aligned lifecycle interface (`onStart`, `onEnd`, tag filtering/sanitization, and optional child-span suppression with parent context propagation) so semantic convention enrichment (GenAI/MCP/HTTP sanitization) can plug cleanly into `envoy.tracers.opentelemetry` without wrapping `Tracing::Driver`.

---

### 4.3 Access Logging (`envoy.access_loggers.open_telemetry`)

- **Dynamic Per-Request `Resource` Attributes:**
  - Add `opentelemetry.proto.common.v1.KeyValueList dynamic_resource_attributes` to `OpenTelemetryAccessLogConfig` (`api/envoy/extensions/access_loggers/open_telemetry/v3/logs_service.proto`), formatted per request via `OpenTelemetryFormatter` (`%DYNAMIC_METADATA(...)%`, `%FILTER_STATE(...)%`, `%REQ(...)%`).
  - **Fast path:** When `dynamic_resource_attributes` is unset, preserve the current single-`ResourceLogs` path with zero extra allocations.
  - **Multi-tenant path:** Buffer `LogRecord`s per `ResourceGroupKey` in TLS; on timer or byte threshold, regroup and split via `OtlpBatchSplitter`.
- **Backpressure & Extensibility:**
  - Wire shared `OtlpBatchLimits` and `OtlpExportBackpressure` into both `GrpcAccessLoggerImpl` and `HttpAccessLoggerImpl`, and add a pluggable `TypedExtensionConfig exporter`.

---

### 4.4 Multi-Tenant Stats & Ephemeral Memory Model

#### A. Layering Rule: How Dynamic Metadata Reaches Stats

`source/common/stats` is a foundational library and must not depend on `StreamInfo` or protobuf `DynamicMetadata`. Instead:
- HTTP filters (such as `mcp` and AI/LLM filters) write structured request attributes into `DynamicMetadata` / `FilterState`.
- `envoy.access_loggers.stats` acts as the request-layer bridge, extracting tenant dimensions once per request and passing them down as `TenantKey` / Explicit Tags (`StatNameTagSpan`).
- Modifying individual HTTP filters' static `POOL_COUNTER_PREFIX` counters to read `DynamicMetadata` is explicitly a **non-goal** due to high invasiveness and low ROI.

#### B. Multi-Tenant Extensions to `envoy.access_loggers.stats`

Add a `MultiTenantConfig` to `envoy.extensions.access_loggers.stats.v3.Config` (and optional `explicit_buckets` on `Config.Histogram`):

```protobuf
message MultiTenantConfig {
  // Tenant identity tags extracted once per request via Envoy formatters
  // (e.g., %DYNAMIC_METADATA(ns:tenant_id)%, %FILTER_STATE(...)%).
  // Used both as the per-tenant quota isolation key and as inherited Explicit Tags
  // attached to every metric emitted for the request.
  repeated Config.Tag tenant_tags = 1 [(validate.rules).repeated = {min_items: 1}];

  // Maximum number of active tenants tracked concurrently (per flush window in ephemeral mode,
  // or LRU pool size in persistent mode).
  google.protobuf.UInt32Value max_active_tenants = 2;

  // Maximum number of unique series (counters + histograms) per tenant, preventing noisy neighbors.
  google.protobuf.UInt32Value max_series_per_tenant = 3;

  // When true, metrics use EphemeralScope (lock-free TLS double-buffered delta aggregation,
  // zero memory for idle tenants, no Allocator/circllhist overhead).
  // When false, uses a bounded LRU pool of regular child scopes with Explicit prefix_tags_
  // (compatible with Admin /stats and Prometheus scraping).
  bool ephemeral = 4;
}
```

- **Optimization in `StatsAccessLog::emitLogConst()`:** Evaluate `tenant_tags` **once** per request instead of repeating tenant formatter evaluation for every configured counter and histogram.

#### C. `EphemeralScope` in `Stats::Store` & `MetricSnapshot`

Inspired by Envoy's existing `PrimitiveCounterSnapshot` / `hostCounters()` pattern (created to prevent high-cardinality EDS hosts from exhausting `Stats::Allocator`), `EphemeralScope` brings the access-logger ephemeral memory model natively into `Stats::Store`:

1. **Lock-Free Per-Worker Double-Buffered Storage:**
   - Each worker's `TlsCache` holds `TlsEphemeralBuffer buffers_[2]` per ephemeral scope (no entries in `Allocator`, `CentralCacheEntry`, or `histogram_set_`):
     ```cpp
     struct FixedBucketHistogram {
       uint64_t count{0};
       double sum{0.0};
       // Compact exact bucket counts (~184B for 20 buckets vs. tens of KB for circllhist).
       absl::InlinedVector<uint64_t, 24> bucket_counts;
     };

     struct TenantBucket {
       absl::flat_hash_map<SeriesKey, uint64_t> counters;
       absl::flat_hash_map<SeriesKey, FixedBucketHistogram> histograms;
     };

     struct TlsEphemeralBuffer {
       // Partitioned by TenantKey -> enforces strict per-tenant series quotas.
       absl::flat_hash_map<TenantKey, TenantBucket> tenants;
     };
     ```
   - **Noisy Neighbor Protection:** If a single tenant exceeds `max_series_per_tenant`, only that tenant's excess series are dropped (incrementing an operational `ephemeral.series_overflow` counter); all other tenants remain unaffected.
2. **Zero-Race Flush Handoff (Piggybacked on `mergeHistograms()`):**
   ```mermaid
   sequenceDiagram
       participant Main as Envoy Main Thread
       participant Workers as Worker Threads 1..N
       participant Sink as OTel StatSink (Background Worker)

       Main->>Workers: flushStats() -> runOnAllThreads()
       Workers->>Workers: Swap active_idx_ ^= 1 (O(1)) & move old TlsEphemeralBuffer
       Workers-->>Main: Return EphemeralBatch (std::shared_ptr<vector<TlsEphemeralBuffer>>)
       Main->>Sink: flush(MetricSnapshot) -> enqueue EphemeralBatch (microseconds)
       Note over Workers: Immediately record next window into empty buffer
       Sink->>Sink: Merge N worker buffers per TenantKey (exact integer addition)
       Sink->>Sink: ResourceConversion (once per TenantBucket) -> Sort -> Split -> Export
       Sink->>Sink: Drop EphemeralBatch -> idle tenants cost 0 bytes
   ```
   - Reuses the existing `tls_cache_->runOnAllThreads()` barrier in `ThreadLocalStoreImpl::mergeHistograms()` (`source/common/stats/thread_local_store.cc`).
   - Eliminates both the 1–2 cycle retention lag of `evictUnused()` and the race window where TLS updates are lost during eviction.
3. **Operational Boundaries:**
   - `EphemeralScope` supports Delta `Counter` and explicit-bucket Delta `Histogram`. Stateful `Gauge`s (`PairedAddSubtract` / `Set`) remain on standard scopes.
   - Ephemeral tenant series are intentionally excluded from `/stats` admin scraping to prevent high-cardinality admin DoS; four standard health counters are exposed per scope instead: `active_tenants`, `active_series`, `tenants_overflow`, and `series_overflow`.

#### D. `envoy.stat_sinks.open_telemetry` Enhancements

- **Direct `EphemeralBatch` Consumption:**
  - Expose `ephemeralMetrics()` on `Stats::MetricSnapshot` (mirroring `hostCounters()`).
  - In `OtlpMetricsFlusherImpl`, compute `ResourceConversion` **once per `TenantBucket`** instead of per data point, and merge worker `FixedBucketHistogram` arrays via exact integer addition—guaranteeing a **single aggregated writer per tenant window** even when `concurrency > 1`.
- **Main-Thread Offloading:**
  - Allow `OtlpMetricsFlusherImpl` to move `EphemeralBatch` ownership into a bounded queue processed by a background thread for cross-worker merging, resource sorting, batch splitting, and protobuf serialization—keeping Envoy's main thread latency in the microsecond range.
- **Shared Batch Splitting & Backpressure:**
  - Adopt `OtlpBatchLimits` (`max_resources_per_request`, `max_request_size_bytes`, `grouping_resource_attribute` sorting in `RequestStreamer`) and `OtlpExportBackpressure` with real failure/rejection counters.

#### E. Before vs. After Comparison (Metrics Path)

| Dimension | Current OSS Stats Pipeline | Enhanced Route A (`EphemeralScope` + OTel StatSink) |
| :--- | :--- | :--- |
| **Hot-path locking** | Cache misses contend on `lock_` and `hist_mutex_` | **Lock-free** (TLS active buffer only) |
| **Histogram memory** | `2(N+1)` `circllhist` instances per series | **1 compact fixed-bucket struct (~200B)** on active workers only |
| **Histogram accuracy** | `circllhist` log-linear approximation | **Exact** explicit-bucket counts |
| **Idle tenant footprint** | 1–2 eviction intervals + eviction/flush race | **0 bytes** immediately after flush; zero drop race |
| **Noisy neighbor isolation** | Global scope cap (one tenant starves all) | **Per-tenant quota** (`max_series_per_tenant`) + `max_active_tenants` |
| **Main-thread impact** | `mergeHistograms()` + OTLP serialization on main thread | O(1) batch enqueue on main thread; merge/serialize offloaded |
| **Multi-worker (`concurrency > 1`)** | Main-thread merge | Exact single-writer aggregation per tenant per flush window |

---

## 5. Phased Upstream PR Roadmap

Each phase is scoped as an independent, vendor-neutral PR with zero overhead when features are disabled:

| Phase | Target Components | Scope | Effort |
| :--- | :--- | :--- | :--- |
| **PR 1** | `tracers/opentelemetry`, `filters/http/mcp` | Implement `OpenTelemetry::Span::updateParent()` (with optional resampling) and complete `McpFilter` `COPY_AND_REPARENT_SPAN` & `REWRITE_AND_REPARENT_SPAN`. | Small |
| **PR 2** | `extensions/common/opentelemetry`, `stat_sinks/open_telemetry`, `tracers/opentelemetry` | Introduce shared `ResourceGroupKey`, `OtlpBatchLimits` splitter, and `OtlpExportBackpressure` with failure/partial-success stats; graduate `OpenTelemetryConfig.exporter`. | Medium |
| **PR 3** | `tracers/opentelemetry`, `access_loggers/open_telemetry` | Add dynamic Resource/Scope promotion & `SpanKind` override to OTel Tracer; add `dynamic_resource_attributes` & multi-resource regrouping to OTel Access Logger. | Medium |
| **PR 4** | `common/stats`, `envoy/stats`, `server` | Introduce `EphemeralScope` (`TlsEphemeralBuffer`, `FixedBucketHistogram`, `runOnAllThreads` swap) and `MetricSnapshot::ephemeralMetrics()`. | Large |
| **PR 5** | `access_loggers/stats`, `stat_sinks/open_telemetry` | Add `MultiTenantConfig` (`tenant_tags`, per-tenant quotas, `ephemeral` toggle, `explicit_buckets`) to Stats Access Logger; wire `EphemeralBatch` consumption & background merge/serialization offload into OTel StatSink. | Medium |
| **PR 6** | `tracers/opentelemetry` | Add pluggable `envoy.tracers.opentelemetry.span_processors` extension point (`onStart`, `onEnd`, tag filtering, child-span suppression). | Medium |

---

## 6. Open Questions for Community Feedback

1. **Tracing Dynamic Resource API:** Should `OpenTelemetryConfig` mirror the explicit `ResourceConversion` mapping already used in `stat_sinks.open_telemetry`, or also support prefix-based promotion (e.g., `resource_attribute_prefix` / `scope_attribute_prefix`) for cases where filter-supplied resource keys are dynamic?
2. **`EphemeralScope` Placement in `Stats::Store`:** Should `EphemeralScope` be configured via an optional field on `envoy.type.v3.Scope` (making it reusable across other extensions) or scoped initially inside `envoy.extensions.access_loggers.stats.v3.Config`?
3. **Background Offloading Scope for `OtlpMetricsFlusherImpl`:** Should background merge/serialization use a dedicated single worker thread per sink instance, or a shared Envoy thread pool / dispatcher so `Grpc::AsyncClient` dispatch stays strictly aligned with Envoy's threading model?
