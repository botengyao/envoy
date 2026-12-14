# Post-Quantum Cryptography in Envoy: Where We Are and What's Next

*Status as of December 13, 2026. Envoy `main` references point to
[`2f1e740`](https://github.com/envoyproxy/envoy/tree/2f1e7404f6c0c20172f0cc634a65daa55fa3b104).*

In December 2026 the NSA issued an advisory urging an
[immediate transition to post-quantum cryptography (PQC)](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).
The advisory is aimed primarily at owners and operators of National Security Systems, but it is
being read across the industry as a signal to accelerate. In its
[PQC update](https://istio.io/latest/blog/2026/pqc-update/), the Istio project summarizes the
advisory's guidance as follows: 256-bit elliptic-curve algorithms such as P-256, X25519, and Ed25519
should be treated as weakened; RSA-3072 and P-384 are acceptable as an interim step; ML-KEM and
ML-DSA are the target.

Envoy terminates TLS at the edge, in API gateways, and in the data plane of service meshes such as
Istio and Envoy Gateway, so it is one of the highest-leverage places to roll out cryptographic
changes without touching application code. This post covers what Envoy ships today, how to enable
and *verify* post-quantum protection, the performance and interoperability trade-offs, and the
community work that extends PQC beyond key exchange.

The most important point up front:

> An Envoy gateway can negotiate post-quantum hybrid key exchange with a browser while still using
> classical key exchange to reach its upstream services. Understanding and verifying both sides of
> the proxy is essential to a successful post-quantum migration.

---

## Why PQC Matters Now

* **Key exchange is urgent.** An attacker can record TLS traffic today and decrypt it later once
  the key exchange can be broken ("harvest now, decrypt later"). Protecting confidentiality
  requires post-quantum key exchange *now*.
* **Authentication is less urgent, but slower to migrate.** A signature only has to be unforgeable
  at handshake time, so breaking it later does not expose past traffic. However, certificate
  chains, issuers, and token formats take years to change across an ecosystem.

Envoy is ahead on the first and actively working on the second.

---

## What Envoy Supports Today

Envoy builds on BoringSSL (currently
[`0.20260929.0` on `main`](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/MODULE.bazel#L18-L20)),
which implements ML-KEM ([NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) and ML-DSA
([NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)).

| Capability | 1.39 | 1.40 | `main` (1.41-dev) |
|---|---|---|---|
| `X25519MLKEM768` in default TLS groups ([#1](#1-hybrid-post-quantum-key-exchange-is-available-by-default)) | opt-in via `ecdh_curves` | ✅ | ✅ |
| `P-384` appended to default groups ([#49887](https://github.com/envoyproxy/envoy/pull/49887)) | — | — | ✅ |
| Upstream default maximum TLS version | TLS 1.2 | TLS 1.2 | **TLS 1.3** |
| `CNSA1_202603` / `CNSA2_202603` policy presets | ✅ | ✅ | ✅ |
| `%DOWNSTREAM_TLS_GROUP%` / `%UPSTREAM_TLS_GROUP%` ([#44347](https://github.com/envoyproxy/envoy/pull/44347)) | ✅ | ✅ | ✅ |
| P-384 / P-521 ECDSA certificates on QUIC listeners ([#46701](https://github.com/envoyproxy/envoy/pull/46701)) | — | ✅ | ✅ |
| Per-certificate `tls_params` (TCP TLS only) | — | ✅ | ✅ |
| QUIC listeners apply `ecdh_curves` and `compliance_policies` ([#49859](https://github.com/envoyproxy/envoy/pull/49859)) | — | — | ✅ |
| `ssl.hello_retry_requests.*`, `ssl.local_sigalgs.*`, `ssl.certificate.<name>.selected`, TLS stats for QUIC | — | — | ✅ |
| `JwtProvider.allowed_algorithms` ([#48830](https://github.com/envoyproxy/envoy/pull/48830)) | — | — | ✅ |
| SPIFFE certificate validator promoted to stable ([#48986](https://github.com/envoyproxy/envoy/pull/48986)) | — | — | ✅ |

### 1. Hybrid Post-Quantum Key Exchange Is Available by Default

Starting in [Envoy 1.40](https://www.envoyproxy.io/docs/envoy/v1.40.0/version_history/v1.40/v1.40.0),
`X25519MLKEM768` is included in the default key exchange groups for both downstream and upstream
TLS contexts, including FIPS builds. This hybrid group, standardized in
[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html), combines classical X25519 with
ML-KEM-768. As analyzed in [RFC 9954](https://www.rfc-editor.org/rfc/rfc9954.html), the resulting
shared secret is designed to remain secure as long as at least one of the two components remains
unbroken.

Negotiating this group requires **TLS 1.3 and support from both peers**. It is *available* by
default, not *enforced*: peers without ML-KEM support negotiate a classical group instead.

On `main`, [#49887](https://github.com/envoyproxy/envoy/pull/49887) also appends `P-384` as the
least-preferred group. This change came out of
[a production incident](https://github.com/envoyproxy/envoy/pull/49887#issuecomment-7468311028):
Envoy clients on the default groups could not connect over TLS 1.2 to servers that had rolled out
ECDSA P-384 certificates. The resulting
[defaults](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/source/common/tls/context_config_impl.cc#L368-L382) are:

| Build | 1.40 | `main` (1.41-dev) |
|---|---|---|
| Standard | `X25519MLKEM768:X25519:P-256` | `X25519MLKEM768:X25519:P-256:P-384` |
| BoringSSL FIPS | `X25519MLKEM768:P-256` | `X25519MLKEM768:P-256:P-384` |

Both changes can be reverted without rewriting configuration, using the runtime guards
`envoy.reloadable_features.pqc_default_ecdh_curves` and
`envoy.reloadable_features.p384_default_ecdh_curves`. This matters during fleet rollouts if a
legacy middlebox mishandles the larger `ClientHello` (see
[Trade-Offs](#performance-and-interoperability-trade-offs)).

### 2. Upstream TLS 1.3 by Default (1.41-dev)

In Envoy 1.40, upstream TLS contexts default to a maximum of TLS 1.2. BoringSSL does not even
advertise post-quantum groups on a connection whose maximum version is below TLS 1.3
([`extensions.cc`](https://github.com/google/boringssl/blob/0.20260929.0/ssl/extensions.cc#L2747-L2754)),
so **Envoy 1.40 upstream TCP connections do not use hybrid key exchange unless TLS 1.3 is
explicitly allowed**.

On `main`, the
[upstream default maximum is TLS 1.3](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/source/common/tls/context_config_impl.cc#L353-L354)
when `tls_maximum_protocol_version` is unset (guarded by
`envoy.reloadable_features.default_client_tls_max_version_is_1_3`). This change *enables*
upstream hybrid key exchange; it does not guarantee it, because the upstream must also support
TLS 1.3 and ML-KEM.

> **Operational note.** With TLS 1.3, an upstream that rejects Envoy's mTLS client certificate does
> so *after* the connection is established. The rejection is reported as a reset rather than a
> connection failure, which changes the behavior of `connect-failure` retries, TCP proxy
> `max_connect_attempts`, TCP health checks, the `upstream_cx_connect_fail` statistic, and outlier
> detection. See the
> [changelog entry](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/changelogs/current/behavior_changes/tls__default-client-max-version-tls-1-3.rst).
> The same applies on 1.40 if you set `tls_maximum_protocol_version: TLSv1_3` explicitly.

### 3. Built-in TLS Policy Presets for CNSA Deployments (1.39+)

[`TlsParameters.compliance_policies`](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/api/envoy/extensions/transport_sockets/tls/v3/common.proto#L48-L97)
exposes BoringSSL policy presets. The policy is applied last and overrides other TLS parameters.

* **`CNSA1_202603`** (transitional): TLS 1.2 or 1.3; `MLKEM1024` or `P-384` for key agreement,
  preferring `MLKEM1024`; ECDSA P-384/SHA-384 or RSA/SHA-384 handshake signatures.
* **`CNSA2_202603`** (strict): TLS 1.3 only, AES-256-GCM, and **pure `MLKEM1024`** key agreement.
  Handshake signatures are still classical (ECDSA P-384/SHA-384 or RSA/SHA-384).

Operators should know about several caveats before enabling these presets:

* **These policies help, but they do not guarantee compliance.** Enabling a policy alone does not
  make a deployment CNSA-compliant. Certificate chains, signature algorithms, key sizes, and
  cryptographic module validation are all out of scope. Envoy's API documentation says the same.
* **`CNSA2_202603` is a key-exchange preset, not a full CNSA 2.0 TLS profile.** The current
  [CNSA 2.0 TLS profile draft](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/07/)
  (§8) requires ML-DSA-87 signatures and certificates. Envoy cannot serve those yet (see
  [Beyond Key Exchange](#beyond-key-exchange)).
* **The `CNSA1_202603` TLS 1.2 cipher list allows a suite without forward secrecy.** In BoringSSL
  `0.20260929.0` it also includes `TLS_RSA_WITH_AES_256_GCM_SHA384`
  ([`ssl_lib.cc`](https://github.com/google/boringssl/blob/0.20260929.0/ssl/ssl_lib.cc#L3832-L3871)).
  This static-RSA key transport suite does not provide forward secrecy (see
  [RFC 9325 §4.1](https://www.rfc-editor.org/rfc/rfc9325.html#section-4.1)). Envoy's API comment
  lists only the ECDHE suites.
* **`MLKEM1024` and `X25519MLKEM768` are different TLS groups**
  ([`ssl_key_share.cc`](https://github.com/google/boringssl/blob/0.20260929.0/ssl/ssl_key_share.cc#L348-L355)).
  Browsers offer the hybrid group, not pure `MLKEM1024`. A `CNSA2_202603` listener therefore
  rejects essentially all browsers. The following table shows what an Envoy client gets against a
  CNSA-configured server:

  | Envoy client groups | Server policy | Result |
  |---|---|---|
  | 1.40 default | `CNSA1_202603` | ❌ no common group, handshake fails |
  | `main` default (P-384 last) | `CNSA1_202603` | ⚠️ classical `P-384` |
  | Any default | `CNSA2_202603` | ❌ handshake fails |

* **QUIC applies only part of a policy.** On `main`, QUIC listeners apply a policy's groups but
  not its server signature algorithm restrictions.

### 4. Extending TLS Policy and Observability to QUIC / HTTP/3

Several changes on `main` narrow the gap between TCP TLS and QUIC. Parity is **not complete
yet**. The following table shows what applies on `main`:

| Feature | TCP TLS | Downstream QUIC |
|---|---|---|
| `ecdh_curves` ([#49859](https://github.com/envoyproxy/envoy/pull/49859)) | ✅ | ✅ |
| Groups from `compliance_policies` | ✅ | ✅ |
| `signature_algorithms` | ✅ | ❌ ([API](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/api/envoy/extensions/transport_sockets/tls/v3/common.proto#L215-L223)) |
| Policy server signature restrictions | ✅ | ❌ |
| Per-certificate `tls_params` | ✅ | ❌ ([API](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/api/envoy/extensions/transport_sockets/tls/v3/common.proto#L346-L347)) |
| `ssl.curves.*`, `ssl.hello_retry_requests.*`, `ssl.sigalgs.*` ([#49856](https://github.com/envoyproxy/envoy/pull/49856)) | ✅ | ✅ |
| `ssl.local_sigalgs.*` | ✅ | ❌ ([source](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/source/common/tls/context_impl.cc#L604-L615)) |
| `ssl.certificate.<name>.selected` ([#49857](https://github.com/envoyproxy/envoy/pull/49857)) | ✅ | ✅ |

Some related identity hardening also lands on `main`:

* [`JwtProvider.allowed_algorithms`](https://github.com/envoyproxy/envoy/pull/48830) rejects tokens
  whose `alg` is not allowlisted before any key is tried.
* The `SPIFFECertValidatorConfig` workload identity validator has been
  [promoted to stable](https://github.com/envoyproxy/envoy/pull/48986).

---

## Understanding Both Sides of the Proxy

The proxy terminates TLS, so each hop negotiates its own key exchange independently:

| | Envoy 1.40 | Envoy 1.41-dev |
|---|---|---|
| Downstream default maximum TLS version | TLS 1.3 | TLS 1.3 |
| Upstream default maximum TLS version | TLS 1.2 | TLS 1.3 |
| `X25519MLKEM768` in default groups | ✅ | ✅ |
| Downstream can negotiate hybrid by default | ✅ | ✅ |
| Upstream TCP can negotiate hybrid by default | ❌ | ✅ |
| PQC enforced | ❌ | ❌ |

A browser-to-gateway hop can be protected while the gateway-to-service hop is not. The only way
to know is to measure each hop.

---

## How to Enable and Verify PQC

### Step 1: Upgrade to 1.40+ and Allow TLS 1.3 Upstream

On Envoy 1.40, add this to the `common_tls_context` of each cluster's existing
`UpstreamTlsContext`:

```yaml
# Merge into the existing UpstreamTlsContext.common_tls_context.
# Keep your existing validation_context, SNI and client certificate settings.
tls_params:
  tls_maximum_protocol_version: TLSv1_3
```

> **Do not copy a bare `UpstreamTlsContext` from a blog post.** Without a validation context, an
> upstream TLS context does not verify the server certificate. Change only `tls_params` in a
> configuration that already validates its peer.

Unless you have a specific policy requirement, leave `ecdh_curves` unset so that you keep Envoy's
defaults and pick up future improvements. Operators on 1.33–1.39 with a standard (non-FIPS)
BoringSSL build can opt in by setting `ecdh_curves` explicitly to
`X25519MLKEM768:X25519:P-256` (BoringSSL already
[supported the group](https://github.com/google/boringssl/blob/58f3bc83230d2958bb9710bc910972c4f5d382dc/ssl/ssl_key_share.cc#L376-L385)
in 1.33). Older FIPS builds use an older validated module and may not support ML-KEM.

If you want to remove the weakened 256-bit groups, Istio's update recommends
`[X25519MLKEM768, P-384]`. Before you adopt that list, read the
[trade-offs below](#performance-and-interoperability-trade-offs): clients that support neither
ML-KEM nor P-384 can no longer connect.

### Step 2: Verify Each Hop with Access Logs

The `%DOWNSTREAM_TLS_GROUP%` and `%UPSTREAM_TLS_GROUP%` operators (1.39+) record the negotiated
group on each side of the proxy:

```text
down=%DOWNSTREAM_TLS_VERSION%/%DOWNSTREAM_TLS_GROUP% up=%UPSTREAM_TLS_VERSION%/%UPSTREAM_TLS_GROUP% cluster=%UPSTREAM_CLUSTER%
```

Suppose a log line reads:

```text
down=TLSv1.3/X25519MLKEM768 up=TLSv1.3/X25519 cluster=payment-service
```

This line means the external connection is protected by hybrid key exchange, but the connection
to `payment-service` still uses classical key exchange.

To check a listener from outside, use OpenSSL 3.5 or later:

```shell
openssl s_client -connect gateway.example.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 \
  | grep -E 'Negotiated TLS1.3 group|Temp Key'
```

### Step 3: Audit with Statistics Before Tightening Policies

The following statistics are described in the
[TLS statistics docs](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/docs/root/_include/ssl_stats.rst#L18-L26):

| Statistic | What it counts |
|---|---|
| `ssl.curves.<curve>` | Successful handshakes that negotiated `<curve>` |
| `ssl.hello_retry_requests.<curve>` | Successful TLS 1.3 handshakes on `<curve>` that needed a HelloRetryRequest ([#49901](https://github.com/envoyproxy/envoy/pull/49901)) |
| `ssl.sigalgs.<alg>` | Handshake signature algorithm used by the peer |
| `ssl.local_sigalgs.<alg>` | Handshake signature algorithm used by Envoy (TCP TLS only; resumed sessions not counted) ([#49642](https://github.com/envoyproxy/envoy/pull/49642)) |
| `ssl.certificate.<name>.selected` | Times a listener selected each certificate, including resumptions and handshakes that fail after selection. Name it with `TlsCertificate.name` ([#49855](https://github.com/envoyproxy/envoy/pull/49855)) |

Keep three caveats in mind when you read these statistics:

* **Handshakes are not traffic.** HTTP/2 and HTTP/3 multiplex many requests over one connection, so
  handshake ratios do not equal request or byte ratios.
* **Not every HelloRetryRequest is a group mismatch.** On the client side, a HelloRetryRequest can
  also be a server asking only for a cookie. Builds that use OpenSSL instead of BoringSSL do not
  count HelloRetryRequests at all.
* **The negotiated group is not the peer's capability.** A connection on `X25519` may come from a
  PQC-capable peer, depending on both sides' preference lists.

---

## Performance and Interoperability Trade-Offs

### Handshake size

[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) specifies the `X25519MLKEM768` sizes:

| | Size |
|---|---|
| Client key share | 1,216 bytes |
| Server key share | 1,120 bytes |
| Combined shared secret | 64 bytes |

The total `ClientHello` size also depends on SNI, ALPN, other key shares, and extensions. A
`ClientHello` that grows by about 1.2 KB often spans more than one packet, and some middleboxes
handle that poorly. Watch handshake failure metrics when you enable PQC on external paths.

### Why P-384 is last: key shares and HelloRetryRequests

A TLS 1.3 client sends key shares for the groups it predicts the server will pick. By default,
BoringSSL sends one key share for the first group in the list, plus one for the first group of
the other kind: post-quantum versus classical
([`extensions.cc`](https://github.com/google/boringssl/blob/0.20260929.0/ssl/extensions.cc#L2441-L2462)).
The order of the list therefore determines the cost:

| Client group order | Initial key shares |
|---|---|
| `X25519MLKEM768:X25519:P-256:P-384` (default) | `X25519MLKEM768` + `X25519` |
| `X25519MLKEM768:P-384:X25519:P-256` | `X25519MLKEM768` + `P-384` |

Moving P-384 to second place costs extra CPU on every full upstream handshake. Servers that prefer
X25519 respond with a HelloRetryRequest, which adds a round trip. On listeners, Envoy uses server
preference, so classical clients that list P-384 but send only an X25519 or P-256 key share would
also get a HelloRetryRequest. Greg Greenway
[analyzes these trade-offs](https://github.com/envoyproxy/envoy/pull/49887#issuecomment-7465351725)
(CPU, retries, and pure `MLKEM1024` on upstreams) in the discussion on #49887. RFC 10024 also defines a
P-384 hybrid group, `SecP384r1MLKEM1024`, but BoringSSL does not implement it today, so "P-384
plus ML-KEM" is not available as a single group in Envoy.

Appending P-384 *last* keeps today's handshakes unchanged and adds compatibility with P-384-only
peers. Operators who want Istio's stricter list should measure `ssl.curves.*` and
`ssl.hello_retry_requests.*` first.

---

## Beyond Key Exchange

### Post-quantum certificates (ML-DSA)

BoringSSL can sign TLS handshakes with ML-DSA; ML-DSA-44/65/87 lead its *default signing* list. It
does not *accept* ML-DSA signatures by default, though: its default verification list is classical
only
([`extensions.cc`](https://github.com/google/boringssl/blob/0.20260929.0/ssl/extensions.cc#L284-L338)).
Having the primitives is therefore not the same as being able to authenticate. Peers must opt in,
and servers must pick the right certificate for each client.
[RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) defines ML-DSA in X.509. Work in Envoy:

* [#49878](https://github.com/envoyproxy/envoy/pull/49878) (merged December 11) adds key-type and
  key-size certificate preference for TCP and QUIC listeners, behind
  `envoy.reloadable_features.tls_certificate_key_preference` (default `false`). A server name can
  then hold one certificate per key type and size, for example ECDSA P-384 next to RSA or P-256.
* [#49864](https://github.com/envoyproxy/envoy/pull/49864) (draft) prefers ML-DSA certificates for
  clients that support them.
* [#49895](https://github.com/envoyproxy/envoy/issues/49895) tracks the overall plan: selecting
  certificates by key type and size, with ML-DSA and QUIC support.

### Post-quantum JWT verification

[#49838](https://github.com/envoyproxy/envoy/issues/49838) and
[#49839](https://github.com/envoyproxy/envoy/pull/49839) (open, out of draft) add ML-DSA JWS
verification to `jwt_authn`, using [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) `AKP`
JWKS keys. One practical consequence is token size:

| Algorithm | Raw signature ([`mldsa.h`](https://github.com/google/boringssl/blob/0.20260929.0/include/openssl/mldsa.h#L72-L74)) | Base64url |
|---|---|---|
| ML-DSA-44 | 2,420 B | 3,227 B |
| ML-DSA-65 | 3,309 B | 4,412 B |
| ML-DSA-87 | 4,627 B | 6,170 B |

When the JWT cache is enabled, its default per-token limit is
[4,096 bytes](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/api/envoy/extensions/filters/http/jwt_authn/v3/config.proto#L442-L450).
Larger tokens are
[not cached](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/source/extensions/filters/http/jwt_authn/jwt_cache.cc#L59-L67).
The signature of an ML-DSA-65 or ML-DSA-87 token alone exceeds that limit, so these tokens are
verified on every request. Verification still succeeds, but operators should raise
`jwt_max_token_size` deliberately, and benchmarking this path is good follow-up work.

### QUIC parity follow-ups

[#25418](https://github.com/envoyproxy/envoy/issues/25418) tracks the remaining QUIC work:

* `signature_algorithms`
* Policy server signature restrictions
* Per-certificate `tls_params`
* `ssl.local_sigalgs`
* `TlsParameters` parity for upstream QUIC

---

## Community Roadmap

| State | Work |
|---|---|
| **Merged** | Hybrid default groups (1.40); P-384 default ([#49887](https://github.com/envoyproxy/envoy/pull/49887)); upstream TLS 1.3 default; QUIC `ecdh_curves`/policies ([#49859](https://github.com/envoyproxy/envoy/pull/49859)); QUIC TLS stats ([#49856](https://github.com/envoyproxy/envoy/pull/49856)); HelloRetryRequest, local sigalg, and certificate-selection stats ([#49901](https://github.com/envoyproxy/envoy/pull/49901), [#49642](https://github.com/envoyproxy/envoy/pull/49642), [#49855](https://github.com/envoyproxy/envoy/pull/49855), [#49857](https://github.com/envoyproxy/envoy/pull/49857)); key-type certificate preference ([#49878](https://github.com/envoyproxy/envoy/pull/49878), off by default) |
| **In progress** | ML-DSA JWT verification ([#49839](https://github.com/envoyproxy/envoy/pull/49839)); ML-DSA certificate preference ([#49864](https://github.com/envoyproxy/envoy/pull/49864)) |
| **Under discussion** | Stricter default groups and pure `MLKEM1024` upstream (#49887 discussion); certificate selection roadmap ([#49895](https://github.com/envoyproxy/envoy/issues/49895)); full QUIC TLS parity ([#25418](https://github.com/envoyproxy/envoy/issues/25418)) |

---

## Get Involved

Post-quantum migration is an ecosystem-wide effort that balances cryptographic strength, handshake
latency, and compatibility. We would love to hear from operators and downstream projects:

* Share `ssl.curves.*` and `ssl.hello_retry_requests.*` data, plus middlebox experiences, on GitHub.
* Join the design discussions in [#49895](https://github.com/envoyproxy/envoy/issues/49895)
  (certificates), [#49838](https://github.com/envoyproxy/envoy/issues/49838) (JWT), and
  [#25418](https://github.com/envoyproxy/envoy/issues/25418) (QUIC).
* Find us in the `#envoy` channels on CNCF Slack or at community meetings.

---

## References

* NSA: [NSA advises immediate transition to post-quantum cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
* Istio: [Istio PQC Update](https://istio.io/latest/blog/2026/pqc-update/)
* Envoy: [TLS architecture overview: Post-Quantum Cryptography](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/security/ssl#arch-overview-ssl-pqc)
* [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM) and
  [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA)
* [RFC 9954](https://www.rfc-editor.org/rfc/rfc9954.html): Hybrid key exchange in TLS 1.3
* [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html): Hybrid ECDHE-MLKEM key agreement for TLS 1.3 (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`)
* [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html): ML-DSA for JOSE and COSE
* [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html): ML-DSA in Internet X.509 certificates
* [RFC 9325](https://www.rfc-editor.org/rfc/rfc9325.html): Recommendations for secure use of TLS
* [draft-becker-cnsa2-tls-profile-07](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/07/): CNSA 2.0 TLS profile
