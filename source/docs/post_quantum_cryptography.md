# Post-Quantum Cryptography in Envoy: Where We Are and What's Next

*Status as of December 13, 2026. Envoy `main` references point to
[`2f1e740`](https://github.com/envoyproxy/envoy/tree/2f1e7404f6c0c20172f0cc634a65daa55fa3b104).*

## Why PQC Matters Now

In December 2026 the NSA issued an advisory urging an
[immediate transition to post-quantum cryptography (PQC)](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).
The advisory is aimed primarily at National Security Systems, but the whole industry has taken it
as a signal to move faster. The Istio community has also published a
[PQC update](https://istio.io/latest/blog/2026/pqc-update/) for service mesh users, which is a
useful companion reference.

A TLS connection does two jobs:

1. **Agree on a secret key** (*key exchange*), so that nobody else can read the traffic.
2. **Prove who you are** (*authentication*, with certificates and signatures), so that you are not
   talking to an impostor.

A future quantum computer could break the math behind both: today's key exchange (elliptic curves
such as X25519 and P-256) and today's signatures (RSA, ECDSA).

**Key exchange is the urgent part.** An attacker can record encrypted traffic today and store it
until they can break the key exchange, and then read everything. This is called *harvest now,
decrypt later*. It is like photocopying sealed letters today and opening them years later, once
someone invents a master key. Only post-quantum key exchange deployed *now* protects today's
traffic.

**Authentication is less urgent, but slower to change.** A signature only has to hold during the
handshake: forging it years later does not expose old traffic. But replacing certificates,
certificate authorities, and token formats across an ecosystem takes years.

Envoy terminates TLS at the edge, in API gateways, and in service meshes such as Istio and Envoy
Gateway, so a change in Envoy can protect a whole fleet without touching application code.

### Key terms

| Term | What it means |
|---|---|
| **ML-KEM** | The NIST post-quantum key exchange algorithm ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) |
| **ML-DSA** | The NIST post-quantum signature algorithm ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), used in certificates and tokens |
| **`X25519MLKEM768`** | A *hybrid* key exchange that combines classical X25519 with ML-KEM-768 ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)). Browsers and Envoy use it today. |
| **`MLKEM1024`** | *Pure* post-quantum key exchange, with no classical part, used by strict CNSA 2.0 profiles. It is a different TLS group from the hybrid, so peers that each support only one of them cannot connect to each other. |
| **TLS group** | The key exchange method a connection uses. Envoy configures groups with `ecdh_curves`. |
| **HelloRetryRequest (HRR)** | The server's request that the client try again with a different group, because its first guess was wrong. Each one costs an extra round trip. |
| **CNSA** | The NSA's algorithm requirements for national security systems |

**Why hybrid?** The shared secret stays secure as long as *either* algorithm holds
([RFC 9954](https://www.rfc-editor.org/rfc/rfc9954.html)). If ML-KEM turns out to have a flaw,
X25519 still protects the connection; if a quantum computer breaks X25519, ML-KEM still protects
it. That makes hybrid the safe default during the transition.

---

## What Envoy Supports Today

Envoy uses BoringSSL
([`0.20260929.0` on `main`](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/MODULE.bazel#L18-L20)),
which implements both ML-KEM and ML-DSA.

| Capability | 1.39 | 1.40 | 1.41-dev (`main`) |
|---|---|---|---|
| `X25519MLKEM768` in default groups (listeners and clusters, including FIPS builds) | opt-in via `ecdh_curves` | ✅ | ✅ |
| Upstream default maximum TLS version | TLS 1.2 | TLS 1.2 | **TLS 1.3** |
| `P-384` appended to default groups ([#49887](https://github.com/envoyproxy/envoy/pull/49887)) | — | — | ✅ |
| `CNSA1_202603` / `CNSA2_202603` policy presets | ✅ | ✅ | ✅ |
| `%DOWNSTREAM_TLS_GROUP%` / `%UPSTREAM_TLS_GROUP%` access log operators ([#44347](https://github.com/envoyproxy/envoy/pull/44347)) | ✅ | ✅ | ✅ |
| P-384 / P-521 ECDSA certificates on HTTP/3 listeners ([#46701](https://github.com/envoyproxy/envoy/pull/46701)) | — | ✅ | ✅ |
| Per-certificate `tls_params` (TCP TLS only) | — | ✅ | ✅ |
| HTTP/3 listeners apply `ecdh_curves` and `compliance_policies` ([#49859](https://github.com/envoyproxy/envoy/pull/49859)) | — | — | ✅ |
| `ssl.hello_retry_requests.*`, `ssl.local_sigalgs.*`, `ssl.certificate.<name>.selected`, TLS stats for HTTP/3 | — | — | ✅ |
| `JwtProvider.allowed_algorithms` ([#48830](https://github.com/envoyproxy/envoy/pull/48830)) | — | — | ✅ |
| SPIFFE certificate validator promoted to stable ([#48986](https://github.com/envoyproxy/envoy/pull/48986)) | — | — | ✅ |

Post-quantum key exchange is *offered*, not *forced*. A peer without ML-KEM support negotiates a
classical group instead of failing. The
[default groups](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/source/common/tls/context_config_impl.cc#L368-L382)
are:

| Build | 1.40 | 1.41-dev |
|---|---|---|
| Standard | `X25519MLKEM768:X25519:P-256` | `X25519MLKEM768:X25519:P-256:P-384` |
| BoringSSL FIPS | `X25519MLKEM768:P-256` | `X25519MLKEM768:P-256:P-384` |

### CNSA policy presets

[`TlsParameters.compliance_policies`](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/api/envoy/extensions/transport_sockets/tls/v3/common.proto#L48-L97)
(1.39+) applies BoringSSL policy presets. A preset is applied last and overrides other TLS
parameters.

* **`CNSA1_202603`** (transitional) allows TLS 1.2 or 1.3. Key agreement uses `MLKEM1024` or
  `P-384`, preferring `MLKEM1024`. Handshake signatures use ECDSA P-384/SHA-384 or RSA/SHA-384.
  In BoringSSL `0.20260929.0`, the TLS 1.2 cipher list also includes
  `TLS_RSA_WITH_AES_256_GCM_SHA384`
  ([source](https://github.com/google/boringssl/blob/0.20260929.0/ssl/ssl_lib.cc#L3832-L3871)).
  This suite has no forward secrecy
  ([RFC 9325 §4.1](https://www.rfc-editor.org/rfc/rfc9325.html#section-4.1)), and Envoy's API
  comment does not mention it.
* **`CNSA2_202603`** (strict) allows only TLS 1.3, with AES-256-GCM and pure `MLKEM1024`.
  Handshake signatures are still classical, whereas the
  [CNSA 2.0 TLS profile draft](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/07/)
  (§8) requires ML-DSA-87. This preset therefore covers key exchange, not the full CNSA 2.0 profile.

These presets help you configure CNSA-aligned TLS, but **they do not guarantee compliance**.
Certificate chains, signature algorithms, key sizes, and validated crypto modules remain your
responsibility. They also do not interoperate with Envoy's default client settings or with
browsers (see [Trade-Offs](#performance-and-interoperability-trade-offs)).

---

## Understanding Both Sides of the Proxy

Envoy terminates TLS, so the client-to-Envoy connection (*downstream*) and the Envoy-to-backend
connection (*upstream*) each negotiate their own key exchange:

```text
Browser ──── TLS 1.3, X25519MLKEM768 ────▶ Envoy ──── TLS 1.2, X25519 ────▶ payment-service
            (post-quantum protected)                  (classical only)
```

This is what a default Envoy 1.40 gateway looks like.

> An Envoy gateway can negotiate post-quantum hybrid key exchange with a browser while still using
> classical key exchange to reach its upstream services. Understanding and verifying both sides of
> the proxy is essential to a successful post-quantum migration.

| | Envoy 1.40 | Envoy 1.41-dev |
|---|---|---|
| Downstream default maximum TLS version | TLS 1.3 | TLS 1.3 |
| Upstream default maximum TLS version | TLS 1.2 | TLS 1.3 |
| Downstream can negotiate hybrid by default | ✅ | ✅ |
| Upstream TCP can negotiate hybrid by default | ❌ | ✅ |
| PQC enforced | ❌ | ❌ |

### Downstream

Listeners default to TLS 1.3 and offer `X25519MLKEM768` first, so modern clients negotiate hybrid
key exchange without any configuration. Envoy listeners choose groups by server preference.

### Upstream

Post-quantum key exchange requires TLS 1.3. In Envoy 1.40, upstream TLS contexts default to a
maximum of TLS 1.2. BoringSSL does not even advertise post-quantum groups when the maximum version
is below TLS 1.3
([source](https://github.com/google/boringssl/blob/0.20260929.0/ssl/extensions.cc#L2747-L2754)),
so **Envoy 1.40 upstream TCP connections stay classical unless TLS 1.3 is allowed explicitly**.

On `main`, the
[upstream default maximum is TLS 1.3](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/source/common/tls/context_config_impl.cc#L353-L354)
(guarded by `envoy.reloadable_features.default_client_tls_max_version_is_1_3`). This *enables*
hybrid key exchange towards backends, but the backend must also support TLS 1.3 and ML-KEM.

> **Behavior change.** With TLS 1.3, an upstream that rejects Envoy's mTLS client certificate does
> so *after* the connection is established. Envoy reports this as a reset instead of a connection
> failure, which affects `connect-failure` retries, TCP proxy `max_connect_attempts`, TCP health
> checks, the `upstream_cx_connect_fail` statistic, and outlier detection
> ([details](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/changelogs/current/behavior_changes/tls__default-client-max-version-tls-1-3.rst)).
> This also applies on 1.40 if you allow TLS 1.3 upstream explicitly.

### QUIC / HTTP/3

HTTP/3 always uses TLS 1.3. Before [#49859](https://github.com/envoyproxy/envoy/pull/49859),
HTTP/3 listeners ignored `ecdh_curves` and `compliance_policies` and used the TLS library's
defaults. On `main` they follow the listener's TLS settings, but parity is not complete yet:

| Feature | TCP TLS | HTTP/3 listener (`main`) |
|---|---|---|
| `ecdh_curves`, and the groups from `compliance_policies` | ✅ | ✅ |
| `signature_algorithms` | ✅ | ❌ ([API](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/api/envoy/extensions/transport_sockets/tls/v3/common.proto#L215-L223)) |
| Policy signature restrictions | ✅ | ❌ |
| Per-certificate `tls_params` | ✅ | ❌ ([API](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/api/envoy/extensions/transport_sockets/tls/v3/common.proto#L346-L347)) |
| `ssl.curves.*`, `ssl.hello_retry_requests.*`, `ssl.sigalgs.*` ([#49856](https://github.com/envoyproxy/envoy/pull/49856)) | ✅ | ✅ |
| `ssl.local_sigalgs.*` | ✅ | ❌ ([source](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/source/common/tls/context_impl.cc#L604-L615)) |
| `ssl.certificate.<name>.selected` ([#49857](https://github.com/envoyproxy/envoy/pull/49857)) | ✅ | ✅ |

---

## How to Enable and Verify PQC

### Step 1: Upgrade to Envoy 1.40 or later

Envoy 1.40 adds `X25519MLKEM768` to the default groups
([release notes](https://www.envoyproxy.io/docs/envoy/v1.40.0/version_history/v1.40/v1.40.0)).
For downstream connections, upgrading is all you need to do.

If you cannot upgrade yet, Envoy 1.33–1.39 with a standard (non-FIPS) BoringSSL build can opt in
by setting `ecdh_curves: [X25519MLKEM768, X25519, P-256]`. BoringSSL already
[supported the group](https://github.com/google/boringssl/blob/58f3bc83230d2958bb9710bc910972c4f5d382dc/ssl/ssl_key_share.cc#L376-L385)
in 1.33. Older FIPS builds use an older validated module and may not support ML-KEM.

### Step 2: Make safe, incremental configuration changes

On Envoy 1.40, allow TLS 1.3 towards your backends by adding one setting to each cluster's
existing TLS configuration:

```yaml
# Merge into the existing UpstreamTlsContext.common_tls_context of each cluster.
# Keep your existing validation_context, SNI and client certificate settings.
tls_params:
  tls_maximum_protocol_version: TLSv1_3
```

Backends that only support TLS 1.2 keep working, because the minimum version stays TLS 1.2. On
1.41, this is already the default.

> **Do not copy a complete TLS example from a blog post, including this one.** An
> `UpstreamTlsContext` without a validation context does not check the backend's certificate.
> Change only `tls_params`, inside a configuration that already validates its peer.

Leave `ecdh_curves` unset unless a policy requires a specific list. Setting it yourself means you
no longer pick up future improvements to the defaults, and the order of the list affects
performance (see [Trade-Offs](#performance-and-interoperability-trade-offs)).

Use `compliance_policies` (CNSA presets) only in environments where you control both ends.

### Step 3: Verify every hop with access logs

The `%DOWNSTREAM_TLS_GROUP%` and `%UPSTREAM_TLS_GROUP%` operators (1.39+) record the negotiated
group on each side of the proxy:

```text
down=%DOWNSTREAM_TLS_VERSION%/%DOWNSTREAM_TLS_GROUP% up=%UPSTREAM_TLS_VERSION%/%UPSTREAM_TLS_GROUP% cluster=%UPSTREAM_CLUSTER%
```

Typical results look like this:

| Log line | Meaning |
|---|---|
| `down=TLSv1.3/X25519MLKEM768 up=TLSv1.3/X25519MLKEM768` | Both hops are post-quantum protected |
| `down=TLSv1.3/X25519MLKEM768 up=TLSv1.2/X25519` | The backend hop is classical: allow TLS 1.3 upstream, or upgrade the backend |
| `down=TLSv1.3/X25519MLKEM768 up=TLSv1.3/X25519` | The backend supports TLS 1.3 but either lacks ML-KEM or prefers a classical group: upgrade or reconfigure the backend's TLS stack |
| `down=TLSv1.3/X25519 ...` | The client does not offer post-quantum key exchange, for example an old client library |

To spot-check a listener from outside, use OpenSSL 3.5 or later:

```shell
openssl s_client -connect gateway.example.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 \
  | grep -E 'Negotiated TLS1.3 group|Temp Key'
```

### Step 4: Measure with metrics

Listener and cluster TLS statistics give you fleet-wide numbers. The definitions below come from
the
[TLS statistics docs](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/docs/root/_include/ssl_stats.rst#L18-L26):

| Statistic | What it counts |
|---|---|
| `ssl.curves.<group>` | Successful handshakes that used `<group>`. Compare `ssl.curves.X25519MLKEM768` with `ssl.curves.X25519`. |
| `ssl.hello_retry_requests.<group>` | Successful TLS 1.3 handshakes on `<group>` that needed a HelloRetryRequest ([#49901](https://github.com/envoyproxy/envoy/pull/49901)) |
| `ssl.sigalgs.<alg>` | Signature algorithm used by the peer |
| `ssl.local_sigalgs.<alg>` | Signature algorithm used by Envoy (TCP TLS only; resumed sessions not counted) ([#49642](https://github.com/envoyproxy/envoy/pull/49642)) |
| `ssl.certificate.<name>.selected` | Times each certificate was selected, including resumptions and handshakes that fail afterwards ([#49855](https://github.com/envoyproxy/envoy/pull/49855)) |
| `ssl.connection_error` | TLS connection errors. Watch it while you roll out. |

Three pitfalls when reading these numbers:

* **Handshakes are not traffic.** HTTP/2 and HTTP/3 carry many requests over one connection.
* **Not every HelloRetryRequest is a group mismatch.** As a client, Envoy also counts one in which
  the server only asked for a cookie. Builds that use OpenSSL instead of BoringSSL do not count
  them at all.
* **The negotiated group is not the peer's capability.** A connection on `X25519` can come from a
  client that supports ML-KEM, depending on both sides' preference lists.

### Step 5: Roll out gradually, with an off switch

Canary first, especially on paths that cross corporate networks or legacy appliances. Each
change has a runtime guard that turns it off without rewriting configuration:

| Runtime guard | Effect of setting it to `false` |
|---|---|
| `envoy.reloadable_features.pqc_default_ecdh_curves` | Removes `X25519MLKEM768` from the default groups |
| `envoy.reloadable_features.p384_default_ecdh_curves` | Removes the P-384 fallback (1.41) |
| `envoy.reloadable_features.default_client_tls_max_version_is_1_3` | Restores TLS 1.2 as the upstream maximum (1.41) |
| `envoy.reloadable_features.quic_apply_tls_params` | Restores the previous HTTP/3 behavior (1.41) |

The group and version guards are read when a TLS context is created, so a change applies to
listeners and clusters that are created or updated afterwards. Setting a guard in the bootstrap is
the most predictable approach:

```yaml
layered_runtime:
  layers:
  - name: static
    static_layer:
      envoy.reloadable_features.pqc_default_ecdh_curves: false
```

### Quick guide by deployment

| Deployment | Recommendation |
|---|---|
| **Internet-facing gateway** | Upgrade to 1.40+, keep the default groups, and log `%DOWNSTREAM_TLS_GROUP%`. Do not enable CNSA presets. |
| **Gateway to internal backends** | On 1.40, allow TLS 1.3 upstream and log `%UPSTREAM_TLS_GROUP%`. Upgrade backends that stay classical. |
| **Service mesh (Envoy on both ends)** | Upgrade both sides. Because you control every client, this is the easiest place to tighten later. |
| **Egress to third-party APIs** | Allow TLS 1.3 and keep the default groups. Track the external services that stay classical. |
| **Regulated or closed environments** | Consider CNSA presets after testing every client, and check certificate and module requirements separately. |
| **FIPS builds** | Use 1.40+ and keep the FIPS defaults, which already include `X25519MLKEM768`. |

### Checklist

- [ ] Running Envoy 1.40+ (or 1.41 once released)
- [ ] On 1.40: `tls_maximum_protocol_version: TLSv1_3` set on upstream clusters
- [ ] `ecdh_curves` left unset, unless a policy requires otherwise
- [ ] `%DOWNSTREAM_TLS_GROUP%` and `%UPSTREAM_TLS_GROUP%` in access logs
- [ ] Dashboard for `ssl.curves.*` on listeners and clusters
- [ ] Rollback plan using the runtime guards
- [ ] Certificate plan: P-384 or RSA-3072+ now, ML-DSA later

---

## Performance and Interoperability Trade-Offs

### ClientHello size

[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) specifies these sizes for
`X25519MLKEM768`:

| | Size |
|---|---|
| Client key share | 1,216 bytes |
| Server key share | 1,120 bytes |
| Combined shared secret | 64 bytes |

The `ClientHello` grows by about 1.2 KB and often no longer fits in a single packet. Its exact size
depends on SNI, ALPN, other key shares, and extensions, and whether it spans packets depends on the
network path. Some old firewalls and middleboxes handle multi-packet `ClientHello` messages poorly,
which is why the runtime guard matters during rollout.

### Key shares, HRR, and CPU

To save a round trip, a TLS 1.3 client guesses which group the server will pick and sends a key
share for it up front. By default, BoringSSL sends two key shares: one for the first group in the
list, and one for the first group of the other kind, post-quantum or classical
([source](https://github.com/google/boringssl/blob/0.20260929.0/ssl/extensions.cc#L2441-L2462)).
The order of the list therefore decides the cost:

| Client group order | Key shares sent up front |
|---|---|
| `X25519MLKEM768:X25519:P-256:P-384` (default) | `X25519MLKEM768` + `X25519` |
| `X25519MLKEM768:P-384:X25519:P-256` | `X25519MLKEM768` + `P-384` |

With the second order, every full handshake computes a P-384 key share, which costs more CPU than
X25519. Servers that prefer X25519 then reply with an HRR, adding a round trip.

### Why P-384 is last

[#49887](https://github.com/envoyproxy/envoy/pull/49887) appended P-384 *last* because of
[a production incident](https://github.com/envoyproxy/envoy/pull/49887#issuecomment-7468311028):
Envoy clients could not reach servers with P-384 certificates over TLS 1.2. Putting it last fixes
that without changing any handshake that already worked. Greg Greenway's
[analysis](https://github.com/envoyproxy/envoy/pull/49887#issuecomment-7465351725) covers what it
would cost to go further: CPU, retries, and pure `MLKEM1024` on upstreams.
[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) defines a P-384 hybrid group,
`SecP384r1MLKEM1024`, but BoringSSL does not implement it today.

### Removing 256-bit classical groups

After "post-quantum when possible", the next step is to drop X25519 and P-256. The
[Istio PQC update](https://istio.io/latest/blog/2026/pqc-update/) suggests
`[X25519MLKEM768, P-384]` for gateways that want to do this. The trade-offs:

* Clients that support neither ML-KEM nor P-384 can no longer connect at all.
* Because listeners use server preference, classical clients that list P-384 but send only an
  X25519 or P-256 key share need an extra round trip.
* P-384 costs more CPU than X25519.

Use `%DOWNSTREAM_TLS_GROUP%`, `ssl.curves.*`, and `ssl.hello_retry_requests.*` to see who would be
affected. Start with internal hops, where you control both ends.

### Hybrid vs. pure ML-KEM (CNSA interoperability)

`X25519MLKEM768` and `MLKEM1024` are different TLS groups
([source](https://github.com/google/boringssl/blob/0.20260929.0/ssl/ssl_key_share.cc#L348-L355)).
Browsers offer only the hybrid, so a public-facing `CNSA2_202603` listener rejects essentially all
browsers. Envoy's default client settings do not match the CNSA presets either:

| Envoy client groups | Server policy | Result |
|---|---|---|
| 1.40 default | `CNSA1_202603` | ❌ No common group; the handshake fails |
| 1.41-dev default (P-384 last) | `CNSA1_202603` | ⚠️ Classical `P-384` |
| Any default | `CNSA2_202603` | ❌ The handshake fails |

---

## Beyond Key Exchange

### ML-DSA and X.509 certificates

BoringSSL can already *sign* TLS handshakes with ML-DSA, but by default it does not *accept* ML-DSA
signatures
([source](https://github.com/google/boringssl/blob/0.20260929.0/ssl/extensions.cc#L284-L338)).
Having the algorithm is therefore not enough to authenticate: clients have to opt in, and servers
have to choose the right certificate for each client.
[RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) defines ML-DSA in X.509 certificates.

Until post-quantum certificates are ready:

* As an interim step, move to **ECDSA P-384 or RSA-3072+** certificates where your clients support
  them. Envoy 1.40 also accepts P-384 and P-521 certificates on HTTP/3 listeners
  ([#46701](https://github.com/envoyproxy/envoy/pull/46701)).
* Name your certificates with `TlsCertificate.name` (1.41) and watch
  `ssl.certificate.<name>.selected` to see which certificate clients actually receive.

### Certificate selection

To serve ML-DSA certificates to clients that support them, while falling back to classical
certificates for everyone else, Envoy has to select certificates by key type:

* [#49878](https://github.com/envoyproxy/envoy/pull/49878) (merged December 11) selects certificates
  by key type and size on TCP and HTTP/3 listeners. It is behind
  `envoy.reloadable_features.tls_certificate_key_preference`, which is off by default. With it, a
  server name can have one certificate per key type and size, for example ECDSA P-384 alongside RSA.
* [#49864](https://github.com/envoyproxy/envoy/pull/49864) (draft) prefers ML-DSA certificates for
  clients that support them.
* [#49895](https://github.com/envoyproxy/envoy/issues/49895) tracks the overall plan, including
  ML-DSA and HTTP/3 support.

### JWT

* [`JwtProvider.allowed_algorithms`](https://github.com/envoyproxy/envoy/pull/48830) (1.41) rejects
  tokens whose `alg` is not allowlisted, before any key is tried.
* [#49838](https://github.com/envoyproxy/envoy/issues/49838) and
  [#49839](https://github.com/envoyproxy/envoy/pull/49839) (open) add ML-DSA verification to
  `jwt_authn`, using [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) `AKP` keys.

ML-DSA signatures are large:

| Algorithm | Signature ([`mldsa.h`](https://github.com/google/boringssl/blob/0.20260929.0/include/openssl/mldsa.h#L72-L74)) | In a JWT (base64url) |
|---|---|---|
| ML-DSA-44 | 2,420 B | 3,227 B |
| ML-DSA-65 | 3,309 B | 4,412 B |
| ML-DSA-87 | 4,627 B | 6,170 B |

By default, Envoy's JWT cache
[skips tokens larger than 4,096 bytes](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/api/envoy/extensions/filters/http/jwt_authn/v3/config.proto#L442-L450)
([source](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/source/extensions/filters/http/jwt_authn/jwt_cache.cc#L59-L67)).
The signature alone of an ML-DSA-65 or ML-DSA-87 token exceeds that limit. These tokens still
verify correctly, but Envoy verifies them again on every request unless you raise
`jwt_max_token_size`.

### SPIFFE and workload identity

The `SPIFFECertValidatorConfig` workload identity validator has been
[promoted to stable](https://github.com/envoyproxy/envoy/pull/48986) on `main`. Post-quantum
workload identities also depend on issuers such as SPIFFE/SPIRE, cert-manager, and Istio rolling out
ML-DSA leaf and CA certificates, and on Envoy's certificate selection work above.

---

## Community Roadmap

| State | Work |
|---|---|
| **Done** | Hybrid default groups (1.40); P-384 fallback ([#49887](https://github.com/envoyproxy/envoy/pull/49887)); upstream TLS 1.3 default; HTTP/3 groups and policies ([#49859](https://github.com/envoyproxy/envoy/pull/49859)); HTTP/3 TLS metrics ([#49856](https://github.com/envoyproxy/envoy/pull/49856)); HRR, signature, and certificate metrics ([#49901](https://github.com/envoyproxy/envoy/pull/49901), [#49642](https://github.com/envoyproxy/envoy/pull/49642), [#49855](https://github.com/envoyproxy/envoy/pull/49855), [#49857](https://github.com/envoyproxy/envoy/pull/49857)); key-type certificate selection ([#49878](https://github.com/envoyproxy/envoy/pull/49878), off by default); JWT algorithm allowlist ([#48830](https://github.com/envoyproxy/envoy/pull/48830)); stable SPIFFE validator ([#48986](https://github.com/envoyproxy/envoy/pull/48986)) |
| **In progress** | ML-DSA JWT verification ([#49839](https://github.com/envoyproxy/envoy/pull/49839)); ML-DSA certificate preference ([#49864](https://github.com/envoyproxy/envoy/pull/49864)) |
| **Under discussion** | Stricter default groups and pure `MLKEM1024` upstream (#49887 discussion); certificate selection roadmap ([#49895](https://github.com/envoyproxy/envoy/issues/49895)); full HTTP/3 TLS parity, covering `signature_algorithms`, policy signature restrictions, per-certificate `tls_params`, `ssl.local_sigalgs`, and upstream HTTP/3 ([#25418](https://github.com/envoyproxy/envoy/issues/25418)) |

We would love your help:

* Share your `ssl.curves.*` and `ssl.hello_retry_requests.*` numbers and any middlebox stories on
  GitHub.
* Join the discussions in [#49895](https://github.com/envoyproxy/envoy/issues/49895)
  (certificates), [#49838](https://github.com/envoyproxy/envoy/issues/49838) (JWT), and
  [#25418](https://github.com/envoyproxy/envoy/issues/25418) (HTTP/3).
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
