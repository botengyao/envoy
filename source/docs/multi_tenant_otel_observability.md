# Multi-tenant OpenTelemetry observability

**Author:** [@botengyao](https://github.com/botengyao)
**Status:** Draft / RFC

## 1. Summary

A shared Envoy, such as an AI gateway or a multi-tenant ingress, serves many tenants from one
process. Operators need every metric point, span and log record to say which tenant it belongs to,
in a form an OpenTelemetry Collector can route and limit on. One tenant's traffic must not cost
another tenant its telemetry.

The proposal in one sentence: **resolve a few tenant attributes per request, and report each item
under an OTLP `Resource` that carries them**, with bounded memory in Envoy and a counter for
everything that is dropped.

Envoy already has the three extensions this needs. The design extends them; it does not add a new
telemetry pipeline. The work is ordered **metrics, then traces, then logs**. Metrics come first
because one stat sink is shared by every tenant, and its flush is where a busy tenant hurts the
others today. Section 4 says which component to use for what, and what each choice gives up.
Section 5 has the step-by-step plan.

Some metrics must be recorded by a filter, because only the filter sees the data. The first are the
GenAI client metrics of the AI protocol manager. They use the same tenant tags, quotas, overflow
series and sink as stats defined in config (section 3.3.5), not a limiter or storage of their own.

| Goal | Meaning |
| :--- | :--- |
| Attribution | Each item is exported under a `Resource` that has the tenant's attributes [O4]. |
| Isolation | A tenant that floods, or that creates too many series, loses only its own telemetry. |
| Bounded cost | Memory and request size have configured caps. Idle tenants cost nothing. |
| Honest accounting | Every item is counted as sent, rejected, failed or dropped. |
| Free when unused | Without tenant config, today's code path runs unchanged. |
| One set of rules | Stats defined in config and metrics recorded by filters share the tenant, quota and overflow code. |

## 2. Where Envoy is today

| Signal | Extension | Works today | Gap |
| :--- | :--- | :--- | :--- |
| Metrics | `envoy.access_loggers.stats`, the stats store, `envoy.stat_sinks.open_telemetry` | Stats get per-request tags from formatters [E7]. Scopes have limits and eviction [E8]. The sink turns stat tags into a per-tenant `Resource` and caps data points per request [E9]. | The sink sends a flush as one burst and counts nothing [E11]. Limits are per scope, not per tenant. An over-limit series takes the store-wide lock on every increment. Every histogram series holds two `circllhist` plus two per worker [E10]. |
| Metrics, recorded by a filter | the AI protocol manager | It publishes the request model and token usage for formatters [E18]. Its SSE handler sees every event of a streamed response [E19]. | It records only its own fixed counters. There are no semantic-convention metrics, and an access log, which runs once at the end of the stream, cannot time output chunks. |
| Traces | `envoy.tracers.opentelemetry` | Custom tags put tenant attributes on downstream and upstream spans [E1]. | One static `Resource` per export [E2]. A failed or partly rejected export is only debug-logged [E3]. A flush happens every 5 spans, and only runtime can change that [E2]. |
| Logs | `envoy.access_loggers.open_telemetry` | Formatters put tenant attributes on each record. The gRPC exporter counts failures and partial success [E5]. | One static `Resource`, built at startup [E4]. The HTTP exporter miscounts when more than one request is in flight [E6]. On gRPC, the top-level `buffer_size_bytes` and `buffer_flush_interval` are ignored [E5]. |

All three extensions also carry their own copy of the gRPC and HTTP export code.

## 3. Design

### 3.1 Overview

```mermaid
flowchart TB
    F["HTTP filters (auth, AI, ...)"] -->|"tenant in dynamic metadata<br/>or filter state"| SI["StreamInfo"]
    SI --> M["Stats access logger<br/>tagged stats"]
    SI --> G["Recording filters<br/>semantic-convention metrics"]
    SI --> T["Tracer<br/>spans"]
    SI --> L["OTel access logger<br/>log records"]
    M --> ST["Stats store"]
    G --> ST
    ST --> K["OTel stat sink<br/>data points"]
    X["OTLP export<br/>group by tenant Resource, split to batch limits,<br/>bounded send with counters"]
    K --> X
    T --> X
    L --> X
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
| Metrics | `Tag.value_format` on each stat | promoting named stat tags | none, the sink has `ResourceConversion` [E9] |
| Metrics, recorded by a filter | the same `tenant_tags`, in the filter's `metrics` block | promoting named stat tags | the filter's `metrics` block |
| Traces | HCM `custom_tags`, or a filter calling `setTag()` | promoting named span attributes | `resource_conversion` on the tracer |
| Logs | formatters in the logger config | a per-request attribute list | `dynamic_resource_attributes` on the logger |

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

### 3.3 Metrics

`source/common/stats` must not learn about requests or tenants. The stats access logger stays the
bridge: it reads the tenant from `StreamInfo` and hands the store plain tags. The sink turns the
tenant tag into the `Resource`. A filter that records metrics itself uses the same bridge code
(3.3.5).

```mermaid
flowchart TB
    REQ["Request ends<br/>(access log or recording filter)"] --> TK["Evaluate tenant tags once"]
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

#### 3.3.1 Where tenant metrics come from

Most tenant metrics are defined in config and filled in per request. A few must be recorded by a
filter (3.3.5).

1. The operator lists counters, histograms and gauges in the stats access logger config. Each has
   a name, tags and a value; tags and values are formatters.
2. When a request's access log fires, the logger evaluates them against that request's
   `StreamInfo` [E7].
3. The first time a name and its tag values appear together, the stat is created in the store.
   Later requests find it in the worker's cache and add to it.
4. Each flush interval, the sink exports the snapshot.

Filters only publish what the formatters read. The AI protocol manager, for example, publishes the
request model as filter state and the token usage as typed dynamic metadata [E18]. Section 3.7
builds a per-tenant, per-model token counter from the two, without any change to that filter.

Config cannot express everything. An access log runs once, at the end of the stream, and sees only
`StreamInfo` and headers, so it cannot time the first or each output chunk of a streamed response.
A semantic convention also fixes names, units and attributes, which should not depend on each
operator's config. Such metrics are recorded by the filter that sees the data.

| Kind of metric | Example | Recorded by | Has a tenant |
| :--- | :--- | :--- | :--- |
| Built-in filter stats | `ai_protocol_manager.request_parse_error` | the filter's code | no, see section 6 |
| Config-defined stats | requests or tokens per tenant and model | the stats access logger | yes |
| Semantic-convention metrics | `gen_ai.client.inference.duration` per tenant and model | the filter, through the shared recorder (3.3.5) | yes |

#### 3.3.2 Stat sink flush

One sink serves every tenant. Each flush interval the server hands it a full snapshot on the main
thread [E16], so one flush can hold many Resources and far more data points than one request
should carry.

What the sink already does [E11]:

- With a conversion configured, it groups the whole snapshot by `Resource` and then writes one
  `Resource` after another, so a tenant's points stay together.
- `max_data_points_per_request` splits the result into requests.

What changes for many tenants:

| Aspect | Today | Proposed |
| :--- | :--- | :--- |
| Request size | Only a data point limit, unlimited by default. A flush can be one request of any size, and gRPC servers usually reject messages over 4 MiB [O1]. | Also a byte limit and a `Resource` limit. A request closes when it reaches any limit. |
| Sending | Every request of a flush is sent at once. Only the collector cluster's circuit breaker bounds the burst. | At most `max_in_flight_requests` outstanding. The next batch is built when a response arrives, so the sink holds the grouped data, not every serialized request. |
| Deadline | None. | Batches still waiting at the next snapshot are dropped and counted. A cumulative flush loses nothing, since the next snapshot carries the totals. A delta flush loses those points. |
| Accounting | A rejected, failed or partly accepted request leaves only a debug log. | `requests_sent`, `items_sent`, `items_rejected` (partial success [O1]), `items_failed` and `items_dropped`, in data points, attributed per request. |
| Fairness | Resources are written in the same order on every flush, so the same tenants lose a lost tail. | The static `Resource` goes first, so tenants cannot delay Envoy's own stats. Tenant Resources start from a different position on each flush. |
| Idle series | Matched, decoded and sorted before the sink checks whether they changed. | Skipped first, when reporting deltas. |
| Start time | Every cumulative point uses the sink's creation time, so an evicted series that returns restarts from zero with an old start time. | Report tenant metrics as deltas. Every sink reads the same snapshot, so a second sink can keep cumulative reporting for Envoy's own stats. |
| Identity | A converted `Resource` does not inherit the sink `Resource` [E9], so several Envoy instances report the same tenant stream. | A conversion can opt in to inherit it (rule 1). |

With no limits set, the sink behaves as it does today. With them, a flush runs like this:

```mermaid
sequenceDiagram
    participant F as Stats flush (main thread)
    participant S as OTel stat sink
    participant C as Collector
    F->>S: MetricSnapshot
    S->>S: skip unchanged series, group the rest by Resource
    S->>S: order Resources (static first, tenants rotated)
    loop until the snapshot is sent
        S->>C: next batch, within the limits
        Note over S,C: at most max_in_flight_requests outstanding
        C-->>S: ok, partial success or failure
        S->>S: count the items, build the next batch
    end
    F->>S: next MetricSnapshot
    S->>S: drop batches still waiting (items_dropped)
```

```protobuf
// Added to SinkConfig, next to max_data_points_per_request.

// Estimated serialized size of one request. A data point larger than this is sent alone.
uint32 max_request_bytes = 11;

// Resources in one request. 1 means one tenant per request.
uint32 max_resources_per_request = 12;

// Requests awaiting a response. Further batches wait for a response or the next flush.
uint32 max_in_flight_requests = 13;
```

#### 3.3.3 Tenant quotas

Stats stay ordinary Envoy stats, visible to every sink and to admin ("scoped mode").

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

- `tenant_tags` are evaluated once per request. Today every stat formats every tag again [E7].
- Each active tenant gets a child scope with its own limits, so the existing per-scope limit [E8]
  becomes a per-tenant quota. Idle tenants leave through the existing eviction sweep.
- A series past the quota is added to an overflow series tagged `otel.metric.overflow=true`, as the
  OTel SDK does [O2]. Totals stay exact. Today the store returns a null stat and the value is lost,
  so this needs a small store hook.
- Store fix: an over-limit lookup must not take the store-wide lock on every increment, nor match
  histogram settings under it before checking the limit [E10].
- The quota code is a small recorder: given the tenant tags, a metric and its tags, it returns the
  tenant's stat or the overflow stat. The stats access logger is its first user; filters use it too
  (3.3.5).
- Tenant scopes hang off a scope from the process-wide provider that the stats access logger
  already has. It shares one scope between configs with the same `sharing_name` and limits [E20].
  Loggers and filters that share it count against one quota, and a listener update does not reset
  it.
- A tenant scope adds no name and no scope tags; the tenant tags travel with each stat, as all tags
  do today [E7]. Settings that match stat names, such as `histogram_bucket_settings` and the stats
  matcher, then match a tenant's stats like any others.
- A scope limit is per stat kind, not per metric [E8], so inside one tenant one metric can use the
  whole histogram quota. See open question 7.

This mode is enough for counters. Histograms are its limit, because each series holds two
`circllhist` in the parent and two per worker [E10].

#### 3.3.4 Per-flush delta mode (later, OTLP only)

For many tenants with histograms. Built only if measurements of 3.3.3 show that histogram memory
is the limit. The GenAI metrics of 3.3.5 are half histograms, so they are the likely first user.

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

#### 3.3.5 Metrics recorded by filters

Some metrics follow a semantic convention and need data only a filter sees. The first are the GenAI
client metrics [O7], recorded by the AI protocol manager:

| Metric | Kind | Recorded when |
| :--- | :--- | :--- |
| `gen_ai.client.inference.usage.input_tokens`, `.output_tokens`, `.cache_read.input_tokens`, `.cache_write.input_tokens`, `.reasoning.output_tokens` | counter | the provider reports a count above 0 |
| `gen_ai.client.inference.operation.input_tokens`, `.output_tokens` | histogram | the provider reports token usage |
| `gen_ai.client.inference.duration` | histogram, seconds | every stream on an AI route, with `error.type` on failures |
| `gen_ai.client.inference.time_to_first_chunk` | histogram, seconds | the first output chunk of a streamed response arrives |
| `gen_ai.client.inference.time_per_output_chunk` | histogram, seconds | each later output chunk arrives; the value is the gap since the previous one |

They carry `gen_ai.operation.name`, `gen_ai.provider.name`, `gen_ai.request.model`,
`gen_ai.response.model`, `server.address` and `server.port`. The usage counters also carry
`gen_ai.token.modality`, which is `unknown` until the provider's split by modality is parsed. Token
counts come from the provider's response, never from a local tokenizer. Timing starts when the
request reaches Envoy, so it includes authentication and retries, as the convention asks. Only SSE
events that carry output count as chunks. The SSE handler recognizes them by event name where the
protocol names its events, and from the parse it already does where it does not [E19]. `error.type`
is the upstream status code, or one of a few fixed names for local failures such as `timeout` or
`upstream_reset`.

Durations and token counts are recorded when the stream completes, because token usage and
`error.type` are known only then. The chunk metrics are recorded as the chunks arrive, as the
convention asks [O7], so a stream keeps the time of its last chunk, not a list of them. Everything
else about these metrics follows the rest of this section:

```mermaid
flowchart LR
    AL["Stats access logger<br/>access log fires"] --> R["Shared recorder"]
    AI["AI protocol manager<br/>output chunk or stream end"] --> R
    R --> TT["Tenant tags,<br/>evaluated once"]
    TT --> Q{"Within the<br/>tenant quota?"}
    Q -- yes --> SC["Tenant child scope"]
    Q -- no --> OV["Overflow series"]
    SC --> ST["Stats store"]
    OV --> ST
    ST --> K["OTel stat sink"]
```

- **One recorder.** The filter records through the recorder of 3.3.3. Its `metrics` block takes the
  same `MultiTenantConfig`, so a GenAI metric gets the same tenant tag, quota and overflow series as
  a config-defined stat. There is no limiter per filter config. Such a limiter exists once per
  listener, so its limit grows with the number of listeners, and it starts from zero when the
  listener is updated, while the stats it counted stay in the store.
- **Without tenant config**, every series goes into one shared scope with the configured limits.
  Until M7, a series past the limit is dropped and counted by the store's existing overflow counter
  [E10]; after M7 it goes to the overflow series.
- **Opt in.** Nothing is recorded without the `metrics` block. The stats cost memory, and the GenAI
  conventions are still in development, so their names may change. The block selects the convention
  version, so a rename is a config change and not an upgrade surprise.
- **Bounded values.** The request model is chosen by the client. It is used only when the upstream
  answered 2xx, or when the model router matched it to a configured model [E21]; otherwise it is
  `_OTHER`. Other strings are checked for length and characters and fall back to `_OTHER`.
- **Locks.** A series already in the worker's cache takes no lock. Its first use takes the store
  lock, and for a histogram also the histogram registry lock [E10]. M5 keeps a tenant over its quota
  off both.
- **Memory.** Half of these metrics are histograms. A histogram series holds two `circllhist` in the
  parent and two in each worker that recorded it, each starting at 100 bins of 10 bytes [E22]. With
  16 workers that is about 34 KB per series, so 10,000 series take about 340 MB. They are the likely
  reason to build M8. Meanwhile `histogram_bucket_settings.bins` can lower the workers' start size.
- **Buckets.** Bounds come from `histogram_bucket_settings` (3.7). The convention advises bounds for
  the token histograms only. In scoped mode the sink derives bucket counts from `circllhist`, so
  they are close but not exact; delta mode (M8) counts them exactly.
- **Temporality.** Tenant scopes are evictable, so with tenants configured these metrics follow the
  start-time rule of 3.3.2 and are reported as deltas.
- **Sink output.** The sink gains two fields: send each histogram's unit, and report time
  histograms in seconds, as the conventions require.
- **Other filters.** The MCP filter can record the MCP conventions' `mcp.client.operation.duration`
  [O7] through the same recorder.

### 3.4 Traces

- Count export outcomes. Today a failed or partly rejected export is only debug-logged [E3].
- Make the flush threshold a config field, and move each span into the request; today it is copied
  twice [E2]. With 5 spans per request, most requests would carry one `Resource` per span. The OTel
  SDK batches 512 [O5].
- Add `resource_conversion` to `OpenTelemetryConfig` [E12], shaped like the sink's: a list of span
  attributes to promote, each with an optional `Resource` key. Resolve the `Resource` when a span
  finishes, and group spans by it in `Tracer::flushSpans()`.
- Apply the same limits as the sink. A batch that finds the in-flight cap reached is dropped and
  counted; spans are not worth queueing.
- Spans from side calls, such as ext_authz or ext_proc, are finished without the HCM custom tags
  [E13]. By rule 2 they stay under the static `Resource`.
- A filter that creates its own span, such as a GenAI inference span, should pass it through
  `Tracing::Config::modifySpan()` [E17] so it gets the same tenant tags as the spans Envoy creates.
- Custom exporters must accept several `ResourceSpans` in one request. The helper
  `logExportedSpans()` assumes one.

### 3.5 Logs

- Fix first: honor the top-level buffer fields on gRPC [E5], and count per request in the HTTP
  exporter [E6].
- Add `dynamic_resource_attributes` to `OpenTelemetryAccessLogConfig` [E14]. It is a key-value list
  whose values are formatters, evaluated in `emitLog()`.
- Each worker keeps one `ResourceLogs` per tenant `Resource` instead of a single root, and flushes
  them together. When the field is unset, the single-root path is used as it is today.
- Apply the same limits as the sink, dropping and counting like the tracer.

### 3.6 Shared code

Nothing shared is built up front. Each piece is written where it is first needed and moves to shared
code when a second extension needs it: export pieces to `source/extensions/common/opentelemetry/`,
stats pieces to `source/extensions/common/stats/`.

| Piece | First built in | Moves when |
| :--- | :--- | :--- |
| gRPC and HTTP exporter that counts items per request | stat sink (M2) | the tracer adopts it (T1) |
| `ResourceRegistry` | stat sink, exists today | the tracer adopts it (T3) |
| Batch limits and the in-flight cap | stat sink (M3) | the tracer adopts them (T4) |
| Scope provider keyed by `sharing_name` | stats access logger, exists today [E20] | the AI protocol manager adopts it (G1) |
| Tenant quota and overflow recorder | stats access logger (M6, M7) | the AI protocol manager adopts it (G5) |

Each extension's config gets the same field names (`max_request_bytes`,
`max_resources_per_request`, `max_in_flight_requests`) next to its own item limit, and reports the
same counter names next to the ones it has today, such as `spans_sent` and `logs_written`.

### 3.7 Example

Abbreviated. Fields marked `new` are proposed here.

```yaml
# Metrics: the logger tags every stat, the sink promotes the tag and flushes in paced batches.
access_log:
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
    # Built from what the AI protocol manager publishes. TYPED_CEL reads typed metadata, which
    # DYNAMIC_METADATA cannot.
    - stat:
        name: input_tokens
        tags:
        - name: model
          value_format: "%FILTER_STATE(envoy.ai.model.request:PLAIN)%"
      value_format: >-
        %TYPED_CEL(metadata.typed_filter_metadata['envoy.ai.token_usage'].input_tokens)%

stats_sinks:
- name: envoy.stat_sinks.open_telemetry
  typed_config:
    grpc_service: {envoy_grpc: {cluster_name: otel_collector}}
    report_counters_as_deltas: true
    report_histograms_as_deltas: true
    max_data_points_per_request: 2000
    max_request_bytes: 2097152                          # new
    max_in_flight_requests: 4                           # new
    # custom_metric_conversions: a ConversionAction whose resource_conversion has
    # tags_to_resource_attributes: [{tag_name: tenant.id}]
```

```yaml
# GenAI metrics: the AI protocol manager records them under the same tenant rules.
http_filters:
- name: envoy.filters.http.ai_protocol_manager
  typed_config:
    response_handling:
      token_usage: {}
    metrics:                                            # new
      multi_tenant:                                     # same message as the stats logger's
        tenant_tags:
        - name: tenant.id
          value_format: "%DYNAMIC_METADATA(envoy.filters.http.jwt_authn:tenant)%"
        max_active_tenants: 10000
        max_series_per_tenant: 500

stats_config:
  histogram_bucket_settings:                            # the first match wins
  - match: {prefix: "gen_ai.client.inference.operation."}
    # The convention's advice.
    buckets: [1, 4, 16, 64, 256, 1024, 4096, 16384, 65536, 262144, 1048576, 4194304,
              16777216, 67108864]
  - match: {prefix: "gen_ai.client.inference."}
    # Milliseconds. The convention has no advice for these, so this is its advice for
    # gen_ai.client.operation.duration.
    buckets: [10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000]

# Added to the sink above.
stats_sinks:
- name: envoy.stat_sinks.open_telemetry
  typed_config:
    emit_histogram_units: true                          # new
    convert_time_histograms_to_seconds: true            # new
```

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
```

```yaml
# Logs: the logger formats the tenant into the Resource.
access_log:
- name: envoy.access_loggers.open_telemetry
  typed_config:
    grpc_service: {envoy_grpc: {cluster_name: otel_collector}}
    dynamic_resource_attributes:                        # new
      values:
      - key: tenant.id
        value: {string_value: "%DYNAMIC_METADATA(envoy.filters.http.jwt_authn:tenant)%"}
```

## 4. When to use what

Section 3 changes several extensions. This section says which one to use for which need, which
settings matter, and what each design choice gives up.

### 4.1 Components

```mermaid
flowchart TB
    Q1{"One request,<br/>or many together?"}
    Q1 -- "one request" --> Q2{"Detail,<br/>or timing?"}
    Q2 -- "detail" --> LOG["Log record<br/>OTel access logger (3.5)"]
    Q2 -- "timing" --> SPAN["Span<br/>tracer (3.4)"]
    Q1 -- "many together" --> Q3{"About Envoy,<br/>or about a tenant?"}
    Q3 -- "Envoy" --> BUILT["Built-in filter stats<br/>no tenant"]
    Q3 -- "a tenant" --> Q4{"Defined by a convention,<br/>or timed inside the stream?"}
    Q4 -- "no" --> CFG["Config-defined stat<br/>stats access logger (3.3.1)"]
    Q4 -- "yes" --> FIL["Filter-recorded metric<br/>shared recorder (3.3.5)"]
```

| Need | Use | Not |
| :--- | :--- | :--- |
| Requests, errors or tokens per tenant, from what a request carries when it ends | A config-defined stat in the stats access logger (3.3.1) | A filter change. Config is enough, and the operator picks the names and tags. |
| A metric that a semantic convention defines, or a time inside the stream such as the first chunk | A metric recorded by the filter through the shared recorder (3.3.5) | The stats access logger. It runs once, at the end of the stream, and sees only `StreamInfo`. |
| The health of a filter, such as parse errors or limits hit | The filter's built-in stats | Tenant tags. These stats describe Envoy, not a tenant (section 6). |
| Detail about one request: its ID, the raw model name, an error message | A log record from the OTel access logger (3.5) | A metric. Every new value would be a new series. |
| Where one request spent its time, across services | A span from the tracer. A filter's own span, such as a GenAI inference span, goes through `modifySpan()` to get the tenant tags (3.4). | A metric. It cannot tie the steps of one request together. |
| A tenant's data in its own backend, with its own credentials or sampling | The Collector, routing on the `Resource` [O6] | Envoy. Per-tenant exporters are a non-goal (section 6). |

### 4.2 Settings

| Situation | Setting | What it gives up |
| :--- | :--- | :--- |
| A few tenants, mostly counters | Scoped mode with default limits (3.3.3) | Nothing. Stats stay visible to admin and to every sink. |
| Many tenants, or tenant values a client can make up | `max_active_tenants` and `max_series_per_tenant` (3.3.3) | Series past the quota fold into overflow series. Totals stay exact; the detail is lost. |
| Histograms take too much memory | `histogram_bucket_settings.bins` first, then per-flush delta mode (3.3.4) | `bins` saves little on dense histograms, which grow back. Delta mode is OTLP only, is not in admin or Prometheus, and a failed export loses points. |
| Tenant metrics and Envoy's own stats in one process | Two OTel sinks: deltas for tenant metrics, cumulative for the rest. Each drops the other's stats with a `DropAction` (3.3.2). | Both sinks walk every snapshot. |
| A Collector or backend that limits message size | `max_request_bytes`, and `max_resources_per_request: 1` for one tenant per request (3.3.2) | More, smaller requests. |
| A flush burst overloads the Collector | `max_in_flight_requests` (3.3.2) | Batches still waiting at the next flush are dropped and counted. Cumulative values recover; deltas do not. |
| A backend that accepts only cumulative values | Deltas from Envoy, converted in the Collector [O8] | A Collector processor that keeps state per series. |

### 4.3 Trade-offs

| Decision | Chosen | Instead of | Because | At the cost of |
| :--- | :--- | :--- | :--- | :--- |
| Where tenant support lives | The three existing extensions | A new multi-tenant telemetry extension | There is no second pipeline, and today's users get the fixes. | The same change in three places, until the code is shared (3.6). |
| How the tenant is found | A filter writes it to metadata or filter state; each signal reads it with a formatter or a custom tag | A tenant resolver extension | It works with any auth filter and needs no new extension point. | The tenant is configured once per signal; 3.7 repeats it four times. |
| Where the tenant goes on the wire | The `Resource` | An attribute on every item | The Collector can route and limit by tenant [O6], and the tenant is sent once per `Resource`. | Grouping at flush, and a cap on Resources per flush (rule 5). |
| How metrics leave Envoy | The stats store and the OTel stat sink | An OTLP metrics client in the access logger | One exporter with one set of limits and counters, and the stats are visible to every sink. | Values leave once per flush interval, and names follow stat naming rules. |
| Where metrics are kept | The stats store (scoped mode) | Per-worker storage (delta mode) | It reuses scope limits and eviction. Delta mode waits for measurements. | Histogram memory, approximate buckets, and the store lock on a series' first use. |
| How tenant metrics are defined | In config | In each filter's code | No code per metric, and operators choose names and tags. | Config cannot time inside a stream, so a few metrics are code (3.3.5). |
| How series are limited | One quota per tenant, shared by loggers and filters | A limiter per extension or per filter config | One number to set, and it survives listener updates. | Process-wide state: configs with the same `sharing_name` share one quota. |
| What happens past the limit | An overflow series | Dropping the value | Totals stay exact, as in the OTel SDK [O2]. | A store hook, and one more series per metric and tenant. |
| Temporality of tenant metrics | Delta | Cumulative | A tenant series that is evicted and returns would restart with an old start time. | A failed export loses points, and some backends need a conversion. |
| How a flush is sent | A bounded number of requests in flight; batches still waiting are dropped at the next flush | Everything at once, or an unbounded queue | Memory and Collector load stay bounded. | Drops under sustained overload, all counted. |
| Client-chosen values, such as the model | Trusted only on 2xx or a router match, else `_OTHER` | The raw value | A client cannot grow the series count. | Unknown models share one series; logs keep the raw value. |

## 5. Plan

One step is one PR. Arrows give the order of work; the tables list what each step needs. The GenAI
steps need only M5 (G1) and M7 (G5), so they can run next to the trace steps.

```mermaid
flowchart LR
    subgraph Metrics
        direction TB
        M1["M1 skip unchanged series"] --> M2["M2 export counters"]
        M2 --> M3["M3 batch limits, paced flush"]
        M3 --> M4["M4 Resource inheritance"]
        M4 --> M5["M5 store: over-limit lock"]
        M5 --> M6["M6 tenant quotas"]
        M6 --> M7["M7 overflow series"]
        M7 -.-> M8["M8 per-flush delta mode<br/>(only if measured need)"]
    end
    subgraph GenAI["GenAI metrics"]
        direction TB
        G1["G1 token metrics,<br/>shared scope, opt-in"] --> G2["G2 duration, error.type"]
        G2 --> G3["G3 time to first chunk"]
        G3 --> G4["G4 time per chunk,<br/>sink units"]
        G4 --> G5["G5 tenant tags and quotas"]
    end
    subgraph Traces
        direction TB
        T1["T1 export counters,<br/>shared exporter"] --> T2["T2 cheaper flush"]
        T2 --> T3["T3 tenant Resources"]
        T3 --> T4["T4 batch limits"]
    end
    subgraph Logs
        direction TB
        L1["L1 gRPC buffer fix"] --> L2["L2 shared exporter"]
        L2 --> L3["L3 tenant Resources"]
        L3 --> L4["L4 batch limits"]
    end
    Metrics --> Traces --> Logs
    Metrics --> GenAI
```

### 5.1 Metrics

| Step | Change | New API | Needs |
| :--- | :--- | :--- | :--- |
| M1 | The sink skips unchanged series before conversion when reporting deltas. | none | |
| M2 | Sink export counters, attributed per request. | stats | |
| M3 | Sink batch limits and paced flush (3.3.2). | three `SinkConfig` fields | M2 |
| M4 | A converted `Resource` can inherit the sink `Resource`. | one `ResourceConversion` field | |
| M5 | Stats store: an over-limit lookup stays off the store-wide lock. | none | |
| M6 | Tenant quotas in the stats access logger: tenant tags once, a child scope per tenant, an overflow tenant (3.3.3). | `MultiTenantConfig` | M5 |
| M7 | Overflow series in place of the null stat. | store hook | M6 |
| M8 | Per-flush delta mode (3.3.4), only if M6 or G1 measurements show histogram memory is the limit. | `MetricSnapshot::deltaSeries()`, mode switch | M7 |

M1 to M4 make the shared sink safe and visible with the tags that exist today. M5 to M7 stop one
tenant from using another tenant's series.

Done when one sink shared by many tenants sends bounded requests, counts every outcome, spends no
flush time on idle tenants, and a tenant over its quota affects only its own series. Checked by the
sink benchmark with mostly idle series, and by an integration test with several tenants and small
limits.

### 5.2 Traces

| Step | Change | New API | Needs |
| :--- | :--- | :--- | :--- |
| T1 | The tracer counts failed and partly rejected exports. The exporter from M2 moves to shared code. | stats | M2 |
| T2 | Cheaper flush: flush size as config, spans moved into the request. | one field | |
| T3 | Tenant Resources: `resource_conversion`, grouping at flush, the `Resource` cap. `ResourceRegistry` moves to shared code. | `resource_conversion` | T2 |
| T4 | Batch limits and the in-flight cap. | three fields | T1, M3 |

Done when spans of two tenants in one flush arrive under two Resources, and every dropped or
rejected span is counted.

### 5.3 Logs

| Step | Change | New API | Needs |
| :--- | :--- | :--- | :--- |
| L1 | Fix: the top-level buffer fields take effect on gRPC. | none | |
| L2 | Both log exporters use the shared exporter, which fixes the HTTP counts. | none | T1 |
| L3 | Tenant Resources: `dynamic_resource_attributes`, one `ResourceLogs` per tenant, the `Resource` cap. | `dynamic_resource_attributes` | T3 |
| L4 | Batch limits and the in-flight cap. | three fields | L2, T4 |

Done when log records of two tenants in one flush arrive under two Resources, on gRPC and HTTP.

### 5.4 GenAI metrics

| Step | Change | New API | Needs |
| :--- | :--- | :--- | :--- |
| G1 | Token usage counters and histograms, recorded when the stream completes, into one shared scope with limits. The scope provider moves to shared code. | `metrics` block in the AI protocol manager | M5 |
| G2 | `gen_ai.client.inference.duration` on every AI stream, with `error.type`. | none | G1 |
| G3 | Time to first chunk, from the SSE handler's output events. | none | G2 |
| G4 | Time per output chunk. The sink sends units and reports milliseconds as seconds. | two `SinkConfig` fields | G3 |
| G5 | Tenant tags, per-tenant quotas and overflow series through the shared recorder. | `multi_tenant` in the `metrics` block | G1, M6, M7 |

Done when streamed and non-streamed requests produce the expected metrics with OTel units, made-up
model names cannot grow the series count, and two tenants get separate series and quotas. Checked
by an integration test, and by a benchmark of the request path with metrics on and off.

## 6. Non-goals

- MCP trace-context propagation and span re-parenting. That is a separate proposal.
- GenAI semantic conventions for spans. Their attributes have a separate plan. The GenAI metrics are
  covered here only in how they use tenant tags, quotas and storage (3.3.5).
- Span processors, span kind overrides and per-request `InstrumentationScope`.
- Per-tenant endpoints, credentials or sampling. The Collector can route on the `Resource` [O6].
- Tenant labels on the built-in stats of filters, the fixed counters each filter declares.
- A background thread for sink serialization. M1 and M3 remove most of that work, so measure first.

## 7. Open questions

1. **Limit fields.** The plan adds the same three field names to each extension's config. Is one
   shared `OtlpBatchLimits` message better, at the cost of a new common proto package and an item
   limit that duplicates `max_data_points_per_request`?
2. **Sink `Resource` inheritance.** Rule 1 changes what a converted `Resource` contains. M4 makes it
   opt-in to keep today's output. Should it become the default later?
3. **Grouping key.** Is `max_resources_per_request` enough, or does a backend need several
   Resources of one account kept in one request?
4. **Delta handoff.** Should the store run the worker handoff on its existing `mergeHistograms()`
   barrier, or should the access logger run it and only hand the result to the snapshot?
5. **Tracer flush default.** Keep 5 spans, or move to the SDK default of 512 [O5]?
6. **Recorder location.** Should the shared recorder and scope provider live in
   `source/extensions/common/stats/`, or in `source/common/stats/` next to the store hook of M7?
7. **Quota per metric.** A tenant quota is per stat kind [E8], so one metric can use a tenant's
   whole histogram quota. Is a cap per metric inside the tenant quota worth the extra bookkeeping?
8. **Convention version.** How should a filter select the semantic-convention version: a field per
   filter, or one shared enum for every filter that records convention metrics?
9. **On by default.** Should the GenAI metrics turn on whenever token usage extraction is
   configured, or stay opt-in as proposed here?

## 8. References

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
  `evictUnused()`, and the `counters_overflow_` and `histograms_overflow_` counters. Background in
  [stats.md](stats.md).
- [E11] `ResourceRegistry`, `OtlpMetricsFlusherImpl` and the metrics exporters.
- [E12] `envoy.config.trace.v3.OpenTelemetryConfig`.
- [E13] `AsyncRequestSharedImpl` finishes side-call spans with `EgressConfig` and its own stream
  info, so the HCM custom tags are not applied.
- [E14] `OpenTelemetryAccessLogConfig`.
- [E15] `MetricSnapshot::hostCounters()`.
- [E16] `InstanceUtil::flushMetricsToSinks()` builds one snapshot and passes it to every sink.
- [E17] `Tracing::Config::modifySpan()`, reachable from a filter through `tracingConfig()`.
- [E18] The AI protocol manager: token usage as typed metadata under `envoy.ai.token_usage`, the
  request model as filter state `envoy.ai.model.request`, and its own counters in `stats.h`.
- [E19] `SseResponseHandler` in the AI protocol manager, which sees each event of a streamed
  response.
- [E20] `ScopeProviderSingleton`, which hands one stats scope to every logger whose scope config,
  including `sharing_name`, is the same.
- [E21] The model router AI filter, which matches the requested model to configured models.
- [E22] `ThreadLocalHistogramImpl` and `ParentHistogramImpl` allocate each `circllhist` with 100
  bins by default; `HistogramBucketSettings.bins` sets the start size of the workers' copies.

OpenTelemetry:

- [O1] OTLP specification: partial success, failures, throttling and message size.
- [O2] Metrics SDK, cardinality limits and the `otel.metric.overflow` attribute.
- [O3] Metrics data model, single-writer rule.
- [O4] Resource SDK.
- [O5] Trace SDK, batching processor defaults.
- [O6] Collector routing connector.
- [O7] GenAI semantic conventions, including the client inference metrics and MCP (development
  status).
- [O8] Collector delta-to-cumulative processor.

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
[E16]: ../server/server.cc
[E17]: ../../envoy/tracing/trace_config.h
[E18]: ../extensions/filters/http/ai_protocol_manager/
[E19]: ../extensions/filters/http/ai_protocol_manager/response_handler.h
[E20]: ../extensions/access_loggers/stats/scope_provider_singleton.cc
[E21]: ../extensions/http/ai_filters/model_router/
[E22]: ../common/stats/thread_local_store.cc
[O1]: https://opentelemetry.io/docs/specs/otlp/
[O2]: https://opentelemetry.io/docs/specs/otel/metrics/sdk/#cardinality-limits
[O3]: https://opentelemetry.io/docs/specs/otel/metrics/data-model/#single-writer
[O4]: https://opentelemetry.io/docs/specs/otel/resource/sdk/
[O5]: https://opentelemetry.io/docs/specs/otel/trace/sdk/#batching-processor
[O6]: https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/connector/routingconnector
[O7]: https://github.com/open-telemetry/semantic-conventions-genai
[O8]: https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/processor/deltatocumulativeprocessor
