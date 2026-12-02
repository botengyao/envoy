# Multi-tenant OpenTelemetry observability

**Author:** [@botengyao](https://github.com/botengyao)
**Status:** Draft / RFC

## 1. Summary

A shared Envoy, such as an AI gateway or a multi-tenant ingress, serves many tenants from one
process. Operators need every span, log record and metric point to say which tenant it belongs to,
in a form an OpenTelemetry Collector can route and limit on. One tenant's traffic must not cost
another tenant its telemetry.

The proposal in one sentence: **resolve a few tenant attributes per request, and report each item
under an OTLP `Resource` that carries them**, with bounded memory in Envoy and a counter for
everything that is dropped.

Envoy already has the three extensions this needs. The design extends them and gives them one
shared OTLP export layer. It does not add a new telemetry pipeline.

| Goal | Meaning |
| :--- | :--- |
| Attribution | Each item is exported under a `Resource` that has the tenant's attributes [O4]. |
| Isolation | A tenant that floods, or that creates too many series, loses only its own telemetry. |
| Bounded cost | Memory and request size have configured caps. Idle tenants cost nothing. |
| Honest accounting | Every item is counted as sent, rejected, failed or dropped. |
| Free when unused | Without tenant config, today's code path runs unchanged. |

## 2. Where Envoy is today

| Signal | Extension | Works today | Gap |
| :--- | :--- | :--- | :--- |
| Traces | `envoy.tracers.opentelemetry` | Custom tags put tenant attributes on downstream and upstream spans [E1]. | One static `Resource` per export [E2]. A failed or partly rejected export is only debug-logged [E3]. A flush happens every 5 spans, and only runtime can change that [E2]. |
| Logs | `envoy.access_loggers.open_telemetry` | Formatters put tenant attributes on each record. The gRPC exporter counts failures and partial success [E5]. | One static `Resource`, built at startup [E4]. The HTTP exporter miscounts when more than one request is in flight [E6]. On gRPC, the top-level `buffer_size_bytes` and `buffer_flush_interval` are ignored [E5]. |
| Metrics | `envoy.access_loggers.stats`, the stats store, `envoy.stat_sinks.open_telemetry` | Stats get per-request tags from formatters [E7]. Scopes have limits and eviction [E8]. The sink turns stat tags into a per-tenant `Resource` and caps data points per request [E9]. | Limits are per scope, not per tenant. An over-limit series takes the store-wide lock on every increment. Every histogram series holds two `circllhist` plus two per worker [E10]. A failed export is only debug-logged [E11]. |

All three extensions also carry their own copy of the gRPC and HTTP export code.

## 3. Design

### 3.1 Overview

```mermaid
flowchart TB
    F["HTTP filters (auth, AI, ...)"] -->|"tenant in dynamic metadata<br/>or filter state"| SI["StreamInfo"]
    SI --> T["Tracer<br/>spans"]
    SI --> L["OTel access logger<br/>log records"]
    SI --> M["Stats access logger<br/>tagged stats"]
    M --> ST["Stats store"]
    ST --> K["OTel stat sink<br/>data points"]
    X["Shared OTLP export layer (new)<br/>group by tenant Resource, split to batch limits,<br/>bounded send with counters"]
    T --> X
    L --> X
    K --> X
    X --> C["OTel Collector<br/>routes by Resource"]
```

What changes on the wire is the grouping. The items are the same; the tenant attributes move from
each item to the `Resource` above it:

```mermaid
flowchart TB
    subgraph After["Proposed: one Resource per tenant"]
        R1["Resource<br/>service.name=gateway<br/>tenant.id=acme"] --> b1["item 1"]
        R1 --> b3["item 3"]
        R2["Resource<br/>service.name=gateway<br/>tenant.id=bolt"] --> b2["item 2"]
    end
    subgraph Before["Today: one Resource per export"]
        R0["Resource<br/>service.name=gateway"] --> a1["item 1<br/>tenant.id=acme"]
        R0 --> a2["item 2<br/>tenant.id=bolt"]
        R0 --> a3["item 3<br/>tenant.id=acme"]
    end
```

### 3.2 Tenant identity

Filters decide who the tenant is and write it to dynamic metadata or filter state. Each signal reads
it where that signal already produces attributes, so no extension needs a new way to look at the
request.

| Signal | Tenant attributes come from | They reach the `Resource` by | New config |
| :--- | :--- | :--- | :--- |
| Traces | HCM `custom_tags`, or a filter calling `setTag()` | promoting named span attributes | `resource_conversion` on the tracer |
| Logs | formatters in the logger config | a per-request attribute list | `dynamic_resource_attributes` on the logger |
| Metrics | `Tag.value_format` on each stat | promoting named stat tags | none, the sink has `ResourceConversion` [E9] |

The same five rules apply to every signal:

1. **Tenant `Resource` = static `Resource` + tenant attributes.** The tenant attributes win on a key
   conflict. Keeping the static part keeps each Envoy instance a distinct writer [O3].
2. **No tenant, no promotion.** If an item lacks a tenant attribute, or has it empty, it goes under
   the static `Resource` and keeps its attributes. The sink already works this way [E9].
3. **Promoted attributes leave the item**, so nothing is sent twice.
4. **Values are strings.** This lets all signals share the sink's `ResourceRegistry`, which maps a
   sorted attribute list to a small index [E11].
5. **The number of tenant Resources per worker per flush is capped.** Past the cap, rule 2 applies
   and `resources_overflow` is incremented. A tenant value can come from a client header, so it
   must not be able to grow memory without bound.

### 3.3 Shared OTLP export layer

New directory `source/extensions/common/opentelemetry/`, used by all three signals:

- `ResourceRegistry`, moved out of the stat sink.
- `OtlpExporter`, one gRPC and HTTP exporter that knows how many items each request holds.
- `OtlpBatchLimits`, the limits below.

```mermaid
flowchart TB
    I["Item with tenant attributes"] --> Q{"Resource table full?"}
    Q -- "no" --> R["Intern tenant Resource"]
    Q -- "yes" --> D["Use static Resource,<br/>keep attributes on the item<br/>resources_overflow"]
    R --> BUF["Per-worker buffer"]
    D --> BUF
    BUF -->|"timer or size"| SP["Split by items, bytes<br/>and Resources per request"]
    SP --> W{"In-flight requests<br/>below the cap?"}
    W -- "no" --> DROP["items_dropped"]
    W -- "yes" --> SEND["Send"]
    SEND --> OK["items_sent"]
    SEND --> PS["items_rejected<br/>(partial success)"]
    SEND --> FAIL["items_failed"]
```

```protobuf
message OtlpBatchLimits {
  // Spans, log records or data points in one request.
  uint32 max_items_per_request = 1;

  // Estimated serialized size of one request. An item larger than this is sent alone.
  uint32 max_request_bytes = 2;

  // Resources in one request. 1 means one tenant per request.
  uint32 max_resources_per_request = 3;

  // Requests awaiting a response. Further batches are dropped and counted.
  uint32 max_in_flight_requests = 4;
}
```

- **Counters.** Every exporter reports `requests_sent`, `items_sent`, `items_rejected`,
  `items_failed`, `items_dropped` and `resources_overflow`. Existing stat names such as
  `spans_sent` and `logs_written` stay.
- **Size.** gRPC servers usually reject messages over 4 MiB [O1], and the stat sink has no size
  limit today, so one flush can become one very large request.
- **Order.** Items of one `Resource` are written next to each other, so a split rarely repeats a
  `Resource`.
- **Retries.** No new retry logic. gRPC keeps using `GrpcService.retry_policy`. Honoring the
  collector's throttling hints [O1] is a follow-up.

### 3.4 Traces

- Add `resource_conversion` to `OpenTelemetryConfig` [E12], shaped like the sink's: a list of span
  attributes to promote, each with an optional `Resource` key.
- Resolve the `Resource` when a span finishes, and group spans by it in `Tracer::flushSpans()`. Move
  each span into the request; today it is copied twice [E2].
- Spans from side calls, such as ext_authz or ext_proc, are finished without the HCM custom tags
  [E13]. By rule 2 they stay under the static `Resource`.
- Make the flush threshold a config field. With 5 spans per request, most requests would carry one
  `Resource` per span. The OTel SDK batches 512 [O5].
- Custom exporters must accept several `ResourceSpans` in one request. The helper
  `logExportedSpans()` assumes one.

### 3.5 Logs

- Add `dynamic_resource_attributes` to `OpenTelemetryAccessLogConfig` [E14]: a key-value list whose
  values are formatters, evaluated in `emitLog()`.
- Each worker keeps one `ResourceLogs` per tenant `Resource` instead of a single root, and flushes
  them together.
- When the field is unset, the single-root path is used as it is today.
- Fix first: honor the top-level buffer fields on gRPC, and count per request in the HTTP exporter.

### 3.6 Metrics

`source/common/stats` must not learn about requests or tenants. The stats access logger stays the
bridge: it reads the tenant from `StreamInfo` and hands the store plain tags.

```mermaid
flowchart TB
    REQ["Request ends"] --> TK["Evaluate tenant tags once"]
    TK --> MODE{"Storage mode"}
    MODE -- "scoped (default)" --> SC["Per-tenant child scope<br/>own limits, evictable"]
    MODE -- "per-flush delta" --> DM["Per-worker delta map"]
    SC -. "tenant over its limit" .-> OV["Overflow series<br/>otel.metric.overflow=true"]
    DM -. "tenant over its limit" .-> OV
    SC --> SNAP["MetricSnapshot"]
    OV --> SNAP
    DM -->|"moved out at flush"| SNAP
    SNAP --> SINK["OTel stat sink<br/>tenant tags become the Resource"]
    SNAP -.-> OTHER["Other sinks and admin<br/>(scoped mode only)"]
```

```protobuf
// In envoy.extensions.access_loggers.stats.v3.Config.
message MultiTenantConfig {
  // Evaluated once per request and added to every stat this logger emits.
  repeated Config.Tag tenant_tags = 1 [(validate.rules).repeated = {min_items: 1}];

  // Tenants tracked at once. Further tenants share one overflow tenant.
  google.protobuf.UInt32Value max_active_tenants = 2;

  // Series per tenant. Further series are added up in one overflow series per metric.
  google.protobuf.UInt32Value max_series_per_tenant = 3;
}
```

**Scoped mode (default).** Stats stay ordinary Envoy stats, visible to every sink and to admin.

- `tenant_tags` are evaluated once per request. Today every stat formats every tag again [E7].
- Each active tenant gets a child scope with its own limits, so the existing per-scope limit [E8]
  becomes a per-tenant quota. Idle tenants leave through the existing eviction sweep.
- A series past the quota is added to an overflow series tagged `otel.metric.overflow=true`, as the
  OTel SDK does [O2]. Totals stay exact. Today the store returns a null stat and the value is lost,
  so this needs a small store hook.
- Store fix: an over-limit lookup must not take the store-wide lock on every increment [E10].
- Sink fixes: skip series with no change before matching, tag decoding and sorting [E11], and let a
  converted `Resource` inherit the sink `Resource` (rule 1), which it does not do today [E9].

This mode is enough for counters. Histograms are its limit, because each series holds two
`circllhist` in the parent and two per worker [E10].

**Per-flush delta mode (later, OTLP only).** For many tenants with histograms.

```mermaid
sequenceDiagram
    participant M as Main thread
    participant W as Workers
    participant S as OTel stat sink
    M->>W: flush starts (runOnAllThreads)
    W->>W: move delta map out, start an empty one
    W-->>M: maps from every worker
    M->>S: MetricSnapshot with delta series
    S->>S: add up each series across workers
    S->>S: group by tenant Resource, split, export
    Note over W: an idle tenant now holds no memory
```

- Each worker keeps a map from (metric, tags) to a counter delta or a fixed-bucket histogram.
  Nothing is created in the store, and recording takes no lock.
- Quotas are checked per worker. Overflow series keep the sums exact even though workers may fold
  different series.
- It is delta only, with explicit buckets, and it is not visible to admin, Prometheus or statsd.
  Gauges stay in scoped mode.
- A delta that fails to export is gone, unlike a cumulative value. The sink keeps the last few
  batches for one resend and counts the rest as dropped.
- The core change is small and has no tenant in it: a `deltaSeries()` list on `MetricSnapshot`, next
  to `hostCounters()` [E15]. Tenant keys and quotas stay in the access logger.

### 3.7 Example

Abbreviated. Fields marked `new` are proposed here.

```yaml
# Traces: the HCM tags the span, the tracer promotes the tag.
tracing:
  custom_tags:
  - tag: tenant.id
    value: "%DYNAMIC_METADATA(envoy.filters.http.jwt_authn:tenant)%"
  provider:
    name: envoy.tracers.opentelemetry
    typed_config:
      grpc_service: {envoy_grpc: {cluster_name: otel_collector}}
      resource_conversion:                              # new
        span_attributes_to_resource_attributes:
        - span_attribute: tenant.id
      batch_limits: {max_in_flight_requests: 4}         # new

access_log:
# Logs: the logger formats the tenant into the Resource.
- name: envoy.access_loggers.open_telemetry
  typed_config:
    grpc_service: {envoy_grpc: {cluster_name: otel_collector}}
    dynamic_resource_attributes:                        # new
      values:
      - key: tenant.id
        value: {string_value: "%DYNAMIC_METADATA(envoy.filters.http.jwt_authn:tenant)%"}
# Metrics: the logger tags every stat, the sink promotes the tag (tags_to_resource_attributes).
- name: envoy.access_loggers.stats
  typed_config:
    multi_tenant:                                       # new
      tenant_tags:
      - name: tenant.id
        value_format: "%DYNAMIC_METADATA(envoy.filters.http.jwt_authn:tenant)%"
      max_active_tenants: 10000
      max_series_per_tenant: 200
    counters:
    - stat: {name: requests}
      value_fixed: 1
```

## 4. Rollout

Each phase is useful alone, and none changes behavior unless configured.

| Phase | Change | New API |
| :--- | :--- | :--- |
| 1 | Shared `OtlpExporter` with full accounting for all three signals. Fix the two log exporter bugs. | none |
| 2 | Batch limits and the in-flight cap. Stat sink first, since it already splits by data points, then tracer and logger. | `OtlpBatchLimits`, tracer flush size |
| 3 | Tenant Resources for logs, then traces. | `dynamic_resource_attributes`, `resource_conversion` |
| 4 | Metrics in scoped mode: tenant tags, per-tenant scopes, overflow series, store and sink fixes. | `MultiTenantConfig`, sink `Resource` inheritance |
| 5 | Per-flush delta mode, if phase 4 measurements show histogram memory is the limit. | `MetricSnapshot::deltaSeries()`, mode switch |

## 5. Non-goals

- MCP trace-context propagation and span re-parenting. That is a separate proposal.
- Span processors, span kind overrides and per-request `InstrumentationScope`.
- Per-tenant endpoints, credentials or sampling. The Collector can route on the `Resource` [O6].
- Tenant labels on the built-in stats of filters.
- A background thread for sink serialization. Phases 4 and 5 remove most of that work, so measure
  first.

## 6. Open questions

1. **Sink `Resource` inheritance.** Rule 1 changes what a converted `Resource` contains. Should it
   be opt-in to keep today's output?
2. **Grouping key.** Is `max_resources_per_request` enough, or does a backend need several Resources
   of one account kept in one request, as the earlier draft's `grouping_resource_attribute` allowed?
3. **Delta handoff.** Should the store run the worker handoff on its existing `mergeHistograms()`
   barrier, or should the access logger run it and only hand the result to the snapshot?
4. **Tracer flush default.** Keep 5 spans, or move to the SDK default of 512 [O5]?

## 7. References

Envoy:

- [E1] `ConnectionManagerImpl::ActiveStream::modifySpan()` applies custom tags to both span kinds.
- [E2] `Tracer::flushSpans()` and `Tracer::sendSpan()`.
- [E3] `OpenTelemetryGrpcTraceExporter`; the HTTP exporter next to it behaves the same.
- [E4] `initOtlpMessageRoot()`.
- [E5] `GrpcAccessLoggerImpl`: `OTelLogRequestCallbacks` counts the outcomes; the constructor in the
  `.cc` file reads only `common_config`.
- [E6] `HttpAccessLoggerImpl::flush()` and `onSuccess()`.
- [E7] `StatsAccessLog::emitLogConst()` and `NameAndTags::tags()`.
- [E8] `envoy.type.v3.Scope`.
- [E9] `SinkConfig.ResourceConversion`, added by
  [#48518](https://github.com/envoyproxy/envoy/pull/48518).
- [E10] `ThreadLocalStoreImpl`: `safeMakeStat()`, `getOrCreateHistogramBase()`, `mergeInternal()`,
  `evictUnused()`. Background in [stats.md](stats.md).
- [E11] `ResourceRegistry`, `OtlpMetricsFlusherImpl` and the metrics exporters.
- [E12] `envoy.config.trace.v3.OpenTelemetryConfig`.
- [E13] `AsyncRequestSharedImpl` finishes side-call spans with `EgressConfig` and its own stream
  info, so the HCM custom tags are not applied.
- [E14] `OpenTelemetryAccessLogConfig`.
- [E15] `MetricSnapshot::hostCounters()`.

OpenTelemetry:

- [O1] OTLP specification: partial success, failures, throttling and message size.
- [O2] Metrics SDK, cardinality limits and the `otel.metric.overflow` attribute.
- [O3] Metrics data model, single-writer rule.
- [O4] Resource SDK.
- [O5] Trace SDK, batching processor defaults.
- [O6] Collector routing connector.

[E1]: ../common/http/conn_manager_impl.cc
[E2]: ../extensions/tracers/opentelemetry/tracer.cc
[E3]: ../extensions/tracers/opentelemetry/grpc_trace_exporter.cc
[E4]: ../extensions/access_loggers/open_telemetry/otlp_log_utils.cc
[E5]: ../extensions/access_loggers/open_telemetry/grpc_access_log_impl.h
[E6]: ../extensions/access_loggers/open_telemetry/http_access_log_impl.cc
[E7]: ../extensions/access_loggers/stats/stats.cc
[E8]: ../../api/envoy/type/v3/scope.proto
[E9]: ../../api/envoy/extensions/stat_sinks/open_telemetry/v3/open_telemetry.proto
[E10]: ../common/stats/thread_local_store.cc
[E11]: ../extensions/stat_sinks/open_telemetry/open_telemetry_impl.cc
[E12]: ../../api/envoy/config/trace/v3/opentelemetry.proto
[E13]: ../common/http/async_client_impl.cc
[E14]: ../../api/envoy/extensions/access_loggers/open_telemetry/v3/logs_service.proto
[E15]: ../../envoy/stats/sink.h
[O1]: https://opentelemetry.io/docs/specs/otlp/
[O2]: https://opentelemetry.io/docs/specs/otel/metrics/sdk/#cardinality-limits
[O3]: https://opentelemetry.io/docs/specs/otel/metrics/data-model/#single-writer
[O4]: https://opentelemetry.io/docs/specs/otel/resource/sdk/
[O5]: https://opentelemetry.io/docs/specs/otel/trace/sdk/#batching-processor
[O6]: https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/connector/routingconnector
