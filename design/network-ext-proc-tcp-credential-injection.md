# Design: L4 credential injection with network ext_proc (Postgres example)

| | |
| :-- | :-- |
| **Author** | @botengyao |
| **Status** | Draft for discussion |
| **Scope** | Envoy `envoy.filters.network.ext_proc` (network ext_proc), upstream TLS origination for opaque TCP, and a reference pattern for multi-tenant egress gateways |

## 1. Summary

Sandboxed workloads (for example, AI agents) often need to reach databases such as
Postgres **without the database credential ever entering the sandbox**. A practical
pattern is:

```
client (plaintext pgwire, no password)
   -> Envoy egress gateway
        network ext_proc processor: injects credentials, then detaches
   -> TLS -> Postgres
```

This document:

1. Defines the requirements for that pattern.
2. Shows that current Envoy (main, 1.41-dev) can implement it with **no
   protocol-specific code in Envoy**.
3. Proposes a credential-delivery model that keeps secrets out of Envoy entirely.
4. Lists the **network ext_proc changes** needed to make the pattern safe against
   untrusted downstreams.
5. Proposes one protocol-agnostic primitive, `start_upstream_secure_transport`, so
   in-band STARTTLS protocols (Postgres <= 16 `SSLRequest`, MySQL, SMTP) work
   without contrib protocol filters.

A minimal prototype was built and run. Its results and the issues it exposed are in §7.

## 2. Requirements

### 2.1 Functional

* **FR1 Hostname-based TCP policy.** A workload may open TCP to `host:port` only if
  policy allows it. The gateway resolves the name itself.
* **FR2 TLS origination for opaque TCP.** The gateway originates TLS upstream: it sets
  SNI, verifies the server certificate (SAN = SNI) against a configurable trust
  bundle, and sends a configurable ALPN. The client leg stays plaintext inside an
  already-authenticated tunnel.
* **FR3 Pluggable L4 extension.** An operator-provided network ext_proc processor is
  attached only to the connections that need it.
* **FR4 Credential delivery.** The processor obtains the credential for this
  connection only, bound to (workload identity, destination, policy rule).
* **FR5 In-band STARTTLS.** Support protocols that upgrade to TLS in-band, without a
  protocol parser in Envoy.

### 2.2 Non-functional

* **Security.**
  * No secret in the sandbox, in Envoy filter state or metadata, in Envoy logs, or in
    admin output.
  * One tenant can never receive another tenant's credential.
* **Performance.**
  * Zero per-query overhead after authentication.
  * Bounded connection-setup cost.
* **Portability.** The credential-delivery contract must not depend on Envoy
  internals, so non-Envoy gateways can implement it.
* **Fail closed.**

### 2.3 Non-goals

* Database wire parsing in Envoy core.
* Contrib `v3alpha` protocol filters in a security-sensitive egress path.
* L7 database policy (query filtering).

## 3. Design overview

```mermaid
flowchart LR
  A["workload: psql<br/>plaintext pgwire<br/>no password"] -->|"mTLS CONNECT db:5432"| H
  subgraph GW["egress gateway (Envoy)"]
    H["HCM CONNECT<br/>HTTP ext_proc authz"] -->|"filter state:<br/>host, SNI, ALPN, grant<br/>(hashable)"| IL
    subgraph IL["internal listener tcp_egress<br/>no listener filters"]
      D["sni_dynamic_forward_proxy"] --> X["network ext_proc"] --> T["tcp_proxy"]
    end
    T --> C["DFP cluster<br/>UpstreamTlsContext<br/>SNI+ALPN from filter state<br/>auto_sni_san_validation"]
  end
  H -.->|"policy match + mint grant"| R["gateway control logic<br/>(authz + credential broker)"]
  X <-->|"gRPC stream<br/>(detaches at ReadyForQuery)"| P["credential-injecting processor"]
  P -->|"redeem(grant), mTLS"| R
  R -->|"fetch secret"| S["secret store"]
  C -->|"TLS, ALPN=postgresql"| PG[("Postgres 17")]
```

**Connection lifecycle**

1. The workload's tunnel client sends `CONNECT db.example.com:5432` with the
   workload's mTLS identity.
2. An HTTP ext_proc authz callout matches a TCP policy rule. It returns dynamic
   metadata with the host, SNI, ALPN, and a **grant**. `set_filter_state` copies these
   into filter state with `shared_with_upstream: ONCE`. The grant uses a **hashable**
   factory (§7, F1).
3. The router terminates the CONNECT into an internal listener with **no listener
   filters**. With `tls_inspector` or `http_inspector`, server-speaks-first protocols
   would stall until the listener filter timeout.
4. `sni_dynamic_forward_proxy` resolves the host. `tcp_proxy` dials a dynamic
   forward proxy cluster that originates TLS using the SNI and ALPN from filter
   state and validates SAN = SNI.
5. Network ext_proc streams the client's StartupMessage to the processor. The
   processor:
   * redeems the grant;
   * rewrites `user`;
   * forwards the startup message;
   * answers the server's auth challenge (cleartext, MD5, or SCRAM-SHA-256);
   * forwards AuthenticationOk and the parameters;
   * **detaches** (`close_stream_to_ext_proc_server`) on the response carrying
     `ReadyForQuery`.

   After that, bytes bypass ext_proc entirely.

## 4. TLS origination for opaque TCP (FR2)

Core Envoy already provides this:

* **SNI:** filter state `envoy.network.upstream_server_name`. `tcp_proxy` builds
  transport socket options from downstream filter state.
* **ALPN:** filter state `envoy.network.application_protocols` (comma separated).
* **SAN pinning:** `UpstreamTlsContext.auto_sni_san_validation: true` validates
  against the SNI actually sent.
* **Dynamic destination:** `envoy.clusters.dynamic_forward_proxy` together with
  `envoy.filters.network.sni_dynamic_forward_proxy`, keyed by
  `envoy.upstream.dynamic_host`.

> [!WARNING]
> **PostgreSQL 17+ direct SSL requires ALPN `postgresql`.**
> * Without it the server logs `received direct SSL connection request without ALPN
>   protocol negotiation extension` and closes the connection.
> * Any policy API for TCP TLS origination must expose ALPN.

**Channel binding.** libpq refuses SCRAM if the server offers `SCRAM-SHA-256-PLUS` on a
connection the client sees as non-TLS. So *gateway TLS origination plus client-side
SCRAM* does not work with libpq, and credentials must be injected on the gateway side.
A processor can still do SCRAM-SHA-256-PLUS (`tls-server-end-point`) using the CEL
attribute `upstream.sha256_peer_certificate_digest` from `connection_attributes`.

**Minor wart.** Dynamic forward proxy cluster validation requires the HTTP options
`auto_sni` and `auto_san_validation` even when the cluster only carries TCP; the
effective guard for TCP is `auto_sni_san_validation`. Possible cleanup: skip or relax
that check for TCP-only use.

## 5. Credential delivery: grant and broker (FR4)

Three options were considered:

| | A: gateway resolves the secret and passes it as metadata | B: processor calls the secret store directly | **C: gateway mints a grant, processor redeems it (proposed)** |
| :-- | :-- | :-- | :-- |
| Secret in Envoy | **Yes.** Dynamic metadata and filter state live on `StreamInfo` for the whole TCP connection (possibly hours). `send_once` stops re-sending but does not scrub. Reachable by access-log formatters, tap, and other filters. | No | No. Only an opaque grant. |
| Who can obtain which secret | Gateway only | **Processor can request any (secret, identity) pair.** A compromised processor reads every tenant's secrets (confused deputy). | Broker verifies signature, expiry, single use, caller identity = grant's extension, secret = the rule's reference |
| Secret store changes | None | Every store must authorize processors | None |
| Portability | Envoy-specific channel | Generic | Generic: a grant is an opaque string |

**Grant.**
* **Format:** compact signed token. Claims: workload identity, destination
  `host:port`, secret reference, extension name, `exp` (≤ 30 s), `jti` (single use).
* **Transport:** filter state created with **`envoy.hashable_string`**, delivered to
  the processor with `connection_attributes:
  ["filter_state['<grant key>']"]` on the first message.

**Broker.**
* Runs next to the gateway's policy logic.
* Authenticates the processor by mTLS identity and requires it to match the grant's
  extension.
* Returns the secret exactly once and never logs it.

## 6. In-band STARTTLS without protocol filters (FR5)

Postgres <= 16 has no direct SSL. The client sends `SSLRequest`, the server answers
`S`, and only then does TLS start. The contrib `postgres_proxy` (`v3alpha`) can do
this, but it is outside Envoy's threat model and brings a protocol parser into the
data path. The only capability actually needed is *"switch the upstream socket to TLS
now."*

**Proposed API addition**
(`envoy.service.network_ext_proc.v3.ProcessingResponse`):

```proto
// Ask the terminal filter (tcp_proxy) to switch the upstream connection to TLS
// using its StartTLS transport socket, after any data in this response is applied
// and before any subsequently injected read_data is written upstream.
bool start_upstream_secure_transport = 7;
```

* **Filter:** call `read_callbacks_->startUpstreamSecureTransport()`. The callback
  already exists, and dynamic modules already expose it.
* **Cluster:** `envoy.transport_sockets.starttls` (`UpstreamStartTlsConfig`). It is
  core, stable, and `robust_to_untrusted_downstream_and_upstream`.

**Processor flow**

1. The processor holds the client's StartupMessage.
2. It injects `SSLRequest` upstream.
3. It swallows the server's `S` reply and responds with
   `start_upstream_secure_transport`.
4. Envoy runs the TLS handshake (SNI, ALPN, SAN = SNI).
5. The processor injects the held StartupMessage over TLS. Authentication and detach
   proceed as usual.

The same primitive covers MySQL `SSLRequest`, SMTP `STARTTLS`, and LDAP StartTLS.

## 7. network ext_proc: proposed changes

The filter should stay a **protocol-agnostic byte pipe**. These changes make it safe
for this pattern:

| Priority | Change | Why |
| :-: | :-- | :-- |
| P0 | **Lossless detach.** Optionally keep at most one request outstanding per direction; buffer bytes arriving meanwhile in Envoy; on `close_stream_to_ext_proc_server`, re-inject the buffered bytes into the filter chain instead of dropping them. | Today each chunk is serialized, sent, and drained immediately, so bytes in flight at detach are lost. The proto documents this. With untrusted clients, that race is attackable. |
| P0 | **Hardening for untrusted downstreams.** Cap in-flight bytes per connection (pause socket reads when exceeded), cap message size, set a maximum pre-detach duration and byte budget, fuzz interleaved, unsolicited, and EOS responses. | The security posture is `requires_trusted_downstream_and_upstream`. |
| P1 | **Never lose a half-close.** Track EOS sent per direction; if the processor's response omits `end_of_stream`, propagate it anyway (runtime guarded) or treat it as an error. | Observed in the prototype: a processor that dropped EOS left the peer hanging until its own timeout (F2). |
| P1 | **Make processor-initiated injection official.** Document and test that responses may be processor-initiated in either direction. | SCRAM requires sending upstream bytes while handling downstream-bound data. It works today, but the proto says each response corresponds to a request. |
| P2 | **`start_upstream_secure_transport`** (§6) | STARTTLS protocols with no parser in Envoy |
| P3 | **Observability.** Add a `streams_detached` counter and a detach-latency histogram; expose the detach reason in access logs. | Today a detach is indistinguishable from other stream closes in stats. |

**Processor contract** (to document alongside the API):

1. Echo `end_of_stream` in both directions.
2. Detach only at a protocol-synchronous boundary. For Postgres that is the response
   carrying `ReadyForQuery`.
3. Reject client bytes before authentication completes.
4. Fail closed: send an ErrorResponse (SQLSTATE 28000), then `CLOSE`.

## 8. Prototype results

Envoy main (`1.41.0-dev`), Postgres 17 and 15, all in Docker on one host:

| Test | Result |
| :-- | :-- |
| Plaintext client, no password | Authenticated as the injected user over TLS 1.3 |
| `sslmode=prefer` clients | Processor answers `SSLRequest` with `N`; session succeeds |
| Workload without a matching rule | CONNECT denied (403) |
| Rule without ALPN | PG17 refuses direct SSL; the client fails fast once EOS is propagated |
| PG15 with direct TLS origination | Fails (`invalid length of startup packet`). This motivates §6. |
| Detach | 2000 queries in one session add zero processor messages |
| Grant replay | Broker rejects it |
| 64 concurrent sessions | 64/64 OK, 0 grants reused |
| Secret leakage | 0 occurrences in Envoy logs, `config_dump`, and stats |

**Performance** (pgbench `-S`, 10 s)

| Path | Steady state, 8 conns | Setup cost per conn (`-C`) |
| :-- | :-- | :-- |
| Direct TLS | 25.2k tps / 0.32 ms | 22.5 ms |
| Envoy, opaque passthrough | 8.3k tps / 0.97 ms | 31.1 ms |
| Envoy, TLS origination + inject + detach | 8.5k tps / 0.95 ms | 26.8 ms |

* After detach, ext_proc adds no data-path cost: inject + detach matches passthrough.
* The gap to direct comes from the prototype running an extra emulated tunnel hop in
  the same Envoy.

### Findings

* **F1 (P0): non-hashable filter state shared with the upstream can cross
  connections.**
  * **What happened:** with the grant stored via `factory_key: envoy.string`, **13 of
    64** concurrent sessions received a grant minted for a different CONNECT.
  * **Why:** transport socket options include only `Hashable` shared objects in the
    connection-pool key. Requests to the same destination therefore share a pool, and
    a connection created with one request's filter state can serve another.
  * **Fix:** `envoy.hashable_string` (0 of 64).
  * **Proposal:**
    * Document this prominently for `set_filter_state`.
    * Consider a config-time warning when a non-hashable object is shared with an
      upstream that uses connection pooling.
* **F2 (P1): a dropped `end_of_stream` hangs connections** (§7).

## 9. Open questions

1. Is one extra gRPC round trip per connection setup acceptable for high-churn
   workloads? Or should a dynamic-module injector implement the same contract?
2. Where should the broker live, so that non-Envoy gateways can reuse the
   grant contract?
3. Should lossless detach become the default behavior or an opt-in processing mode?
