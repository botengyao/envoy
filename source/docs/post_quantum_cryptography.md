# Post-Quantum Cryptography in Envoy: Where We Are and What's Next

Following the NSA's December 2026 Cybersecurity Advisory urging organizations to accelerate their transition to Post-Quantum Cryptography (PQC) and move off standalone 256-bit elliptic curves, infrastructure teams are looking closely at the networking layer. Because Envoy sits at the edge, inside API gateways, and as the data plane for service meshes like Istio and Envoy Gateway, it is one of the highest-leverage places to introduce cryptographic agility—upgrading key exchange, tightening policies, and auditing cryptographic posture across fleets without requiring application code changes.

Just as Istio recently shared an update on post-quantum readiness across the service mesh, this post summarizes what open-source Envoy already ships today (in v1.40 and on `main` for the upcoming v1.41 release), practical steps operators can take immediately, and the ongoing community work to extend post-quantum protections beyond key exchange to authentication and workload identities.

---

## What Envoy Ships Today

Envoy builds on BoringSSL (currently tracking `0.20260929.0` on `main`, which includes NIST FIPS 203 ML-KEM and FIPS 204 ML-DSA primitives) and provides production-ready post-quantum capabilities across TCP TLS and QUIC / HTTP/3 connections.

### 1. Hybrid Post-Quantum Key Exchange by Default (Envoy 1.40+, Expanded on `main`)

Starting in **Envoy v1.40.0**, Envoy includes the standardized hybrid post-quantum key exchange group **`X25519MLKEM768`** (combining classical `X25519` with NIST FIPS 203 `ML-KEM-768`, RFC 10024) at the front of its default ECDH curve list for both downstream listeners and upstream clusters. On `main` ([PR #49887](https://github.com/envoyproxy/envoy/pull/49887)), Envoy also appended **`P-384`** to the default curves (guarded by `envoy.reloadable_features.p384_default_ecdh_curves`) so deployments can interoperate with ECDSA P-384 certificates over TLS 1.2 and with peers that restrict key agreement to P-384 (including CNSA 1.0 peers):

* **Standard builds (v1.41-dev):** `X25519MLKEM768:X25519:P-256:P-384` *(v1.40: `X25519MLKEM768:X25519:P-256`)*
* **BoringSSL FIPS builds (v1.41-dev):** `X25519MLKEM768:P-256:P-384` *(v1.40: `X25519MLKEM768:P-256`)*

Hybrid key exchange protects TLS 1.3 traffic against "harvest now, decrypt later" threats while retaining full classical security if either algorithm were weakened. Peers that do not yet support ML-KEM seamlessly negotiate a classical fallback curve during the TLS handshake.

For operational safety during fleet rollouts—for example, if a legacy middlebox or firewall struggles with larger (~1.4 KB) multi-packet `ClientHello` messages—the default PQC curve can be toggled without config rewrites via the runtime guard:

```text
envoy.reloadable_features.pqc_default_ecdh_curves
```

### 2. Upstream TLS 1.3 by Default (v1.41-dev)

Because hybrid ML-KEM key exchange requires TLS 1.3, Envoy's upstream client TLS maximum protocol version now defaults to **`TLSv1_3`** on `main` (previously `TLSv1_2`, guarded by `envoy.reloadable_features.default_client_tls_max_version_is_1_3`). This ensures Envoy-to-upstream hops automatically negotiate TLS 1.3 and `X25519MLKEM768` out of the box when `tls_maximum_protocol_version` is left unset, while still falling back to TLS 1.2 for older upstreams.

### 3. Built-In NSA CNSA Compliance Policies (Envoy 1.39+)

For deployments targeting NSA Commercial National Security Algorithm (CNSA) profiles, Envoy exposes BoringSSL's compliance policies directly in `TlsParameters.compliance_policies`:

* **`CNSA1_202603`** *(transitional)*: Permits TLS 1.2 or TLS 1.3 with AES-256-GCM, allows `ML-KEM-1024` or `P-384` for key agreement (preferring `ML-KEM-1024` when supported by the peer), and restricts handshake signatures to ECDSA P-384/SHA-384 or RSA/SHA-384.
* **`CNSA2_202603`** *(strict)*: Enforces TLS 1.3 only with AES-256-GCM, pure **`ML-KEM-1024`** for key agreement, and ECDSA P-384/SHA-384 or RSA/SHA-384 for handshake signatures.

### 4. Unified Policy Across TCP TLS and QUIC / HTTP/3

Recent changes on `main` close major gaps between TCP TLS and QUIC / HTTP/3:

* **Downstream QUIC `ecdh_curves` & `compliance_policies`** ([PR #49859](https://github.com/envoyproxy/envoy/pull/49859), guarded by `envoy.reloadable_features.quic_apply_tls_params`): QUIC listeners now apply the matched filter chain's `ecdh_curves` (or Envoy's PQC defaults) and `compliance_policies` instead of falling back to QUICHE's library defaults, so one listener TLS policy governs both TCP and HTTP/3.
* **Stronger ECDSA curves for QUIC**: Envoy supports `P-384` and `P-521` ECDSA server certificates over QUIC in addition to `P-256` (`envoy.reloadable_features.quic_support_additional_ecdsa_curves`, enabled by default).
* **Per-certificate TLS parameters**: `tls_certificates[].tls_params` lets operators enforce stricter curves, signature algorithms, or compliance policies for specific domains or tenants on a shared listener.
* **JWT algorithm allowlisting & stable SPIFFE validation**: `JwtProvider.allowed_algorithms` restricts accepted JWS signing algorithms before key lookup, and `SPIFFECertValidatorConfig` has been promoted to stable status for workload identity verification.

### 5. First-Class Observability for Migration Auditing (TCP & QUIC)

You cannot migrate what you cannot measure. Envoy provides comprehensive telemetry—across both TCP TLS and HTTP/3 ([PR #49856](https://github.com/envoyproxy/envoy/pull/49856))—to track PQC adoption, pinpoint legacy peers, and measure handshake overhead before tightening defaults:

* **Key exchange & HelloRetryRequest metrics:**
  * `ssl.curves.<curve>` (for example, `ssl.curves.X25519MLKEM768` vs. `ssl.curves.X25519` or `ssl.curves.P-256`)
  * `ssl.hello_retry_requests.<curve>` ([PR #49901](https://github.com/envoyproxy/envoy/pull/49901)), tagged with the same `envoy.ssl_curve` tag so operators can directly measure extra round trips caused by curve preference mismatches
* **Signature & certificate selection metrics:**
  * `ssl.sigalgs.<alg>` and `ssl.local_sigalgs.<alg>` ([PR #49642](https://github.com/envoyproxy/envoy/pull/49642)) for peer and local handshake signature algorithms
  * Named TLS certificates (`TlsCertificate.name`, [PR #49855](https://github.com/envoyproxy/envoy/pull/49855)) and `ssl.certificate.<cert_name>.selected` ([PR #49857](https://github.com/envoyproxy/envoy/pull/49857)) to see which certificate (for example, ECDSA P-384 vs. RSA) is actually selected on both TCP TLS and QUIC connections
* **Access log & formatter operators (Envoy 1.39+):**
  * `%DOWNSTREAM_TLS_GROUP%` and `%UPSTREAM_TLS_GROUP%` (supported across both TLS and QUIC) to record the negotiated key exchange group per connection or request.

---

## Practical Guidance: What Operators Can Do Today

### Step 1: Upgrade to Envoy 1.40+ and Enable TLS 1.3 End-to-End

Upgrading to **Envoy 1.40+** enables `X25519MLKEM768` by default on listeners and clusters. On Envoy 1.40.x (prior to the v1.41 upstream default change), make sure upstream clusters explicitly allow `TLSv1_3` so outbound connections negotiate PQC key exchange:

```yaml
transport_socket:
  name: envoy.transport_sockets.tls
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
    common_tls_context:
      tls_params:
        tls_minimum_protocol_version: TLSv1_2
        tls_maximum_protocol_version: TLSv1_3
        ecdh_curves:
          - X25519MLKEM768
          - P-384
          - X25519
          - P-256
```

*(Note: Operators running Envoy 1.33–1.39 with a PQC-capable BoringSSL build can also opt in immediately by setting `ecdh_curves` explicitly as shown above.)*

### Step 2: Audit Your Fleet Before Tightening Policies

Before removing classical fallback curves or enforcing strict compliance profiles, instrument dashboards and access logs using:

* `ssl.curves.*` and `ssl.hello_retry_requests.*` on listeners and clusters (TCP and QUIC) to measure what share of traffic still negotiates plain `X25519` or `P-256` and whether reordering curves triggers `HelloRetryRequest` round trips.
* `%DOWNSTREAM_TLS_GROUP%` and `%UPSTREAM_TLS_GROUP%` in access logs to pinpoint the exact clients or upstreams that have not yet upgraded to PQC-capable TLS 1.3 stacks.
* `ssl.sigalgs.*`, `ssl.local_sigalgs.*`, and `ssl.certificate.<name>.selected` to verify certificate and signature algorithm migration before retiring RSA-2048 or ECDSA P-256 certificates.
* TLS handshake failure metrics when enabling PQC on external paths to catch middleboxes or firewalls that drop multi-packet TLS 1.3 `ClientHello` messages.

### Step 3: Strengthen Interim Classical Baselines (or Enable CNSA Policies)

While post-quantum X.509 certificate ecosystems continue to mature, operators can harden authentication and classical fallbacks today:

* **Move certificates to ECDSA P-384 or RSA-3072+**, and restrict `signature_algorithms` accordingly where interoperability permits.
* **Restrict JWT algorithms** with `JwtProvider.allowed_algorithms` so weak or unexpected signing algorithms are rejected up front.
* **Use built-in CNSA compliance policies** for workloads that must align with CNSA 1.0/2.0 profiles:

```yaml
transport_socket:
  name: envoy.transport_sockets.tls
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
    common_tls_context:
      tls_params:
        compliance_policies:
          - CNSA1_202603 # Use CNSA2_202603 for strict TLS 1.3 + ML-KEM-1024 only
```

---

## Beyond Key Exchange: Ongoing Community Efforts

Securing key exchange protects traffic confidentiality against harvest-now-decrypt-later attacks, but a complete post-quantum transition also requires protecting authentication, tokens, and workload identities—while preserving interoperability and performance. Active work and discussions in the Envoy community focus on four areas:

1. **Evaluating Stricter Default Curves and CNSA 2.0 Trade-Offs**
   With `P-384` appended to the default curves ([PR #49887](https://github.com/envoyproxy/envoy/pull/49887)) and `ssl.hello_retry_requests.<curve>` ([PR #49901](https://github.com/envoyproxy/envoy/pull/49901)) available to measure retry cost, the community is evaluating whether and when Envoy's defaults should move away from plain `X25519` and `P-256` or include pure `MLKEM1024`. Reordering `P-384` ahead of `X25519`/`P-256`—or offering `MLKEM1024` on upstreams—carries real trade-offs (extra `HelloRetryRequest` round trips, higher upstream handshake CPU, and BoringSSL's current lack of a `P-384` hybrid group), so real-world `ssl.curves.*` and `ssl.hello_retry_requests.*` telemetry will guide future defaults.

2. **Post-Quantum Authentication in `jwt_authn` (ML-DSA / RFC 9964)**
   Authentication tokens signed with RSA, ECDSA, or EdDSA will also need a post-quantum migration path. Work is underway in [envoyproxy/envoy#49838](https://github.com/envoyproxy/envoy/issues/49838) and draft [envoyproxy/envoy#49839](https://github.com/envoyproxy/envoy/pull/49839) to add native **ML-DSA** (`ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`) JWS verification using RFC 9964 `AKP` JWKS keys in the `jwt_authn` HTTP filter, backed directly by BoringSSL.

3. **Post-Quantum X.509 Certificates and Dual-Certificate Negotiation**
   While BoringSSL already includes ML-DSA TLS signature primitives (`mldsa44`, `mldsa65`, `mldsa87`), serving post-quantum certificates smoothly in production requires Envoy-level support for:
   * Certificate validation and FIPS checks for ML-DSA keys.
   * Extending `DefaultTlsCertificateSelector` (which today distinguishes primarily between ECDSA and RSA client capabilities) so a single listener can serve ML-DSA certificates to PQC-capable peers while falling back to ECDSA P-384 or RSA certificates for classical clients.
   * Parity across TLS and QUIC proof sources as PKI standards and control-plane issuers (including SPIFFE/SPIRE, cert-manager, and Istio) roll out post-quantum leaf and CA chains.

4. **Full QUIC / HTTP/3 TLS Policy Parity**
   Following [PR #49859](https://github.com/envoyproxy/envoy/pull/49859), remaining QUIC follow-ups (tracked under [envoyproxy/envoy#25418](https://github.com/envoyproxy/envoy/issues/25418)) include propagating `signature_algorithms` and compliance-policy server signature algorithms through QUICHE's `QuicSSLConfig`, as well as extending `TlsParameters` parity to upstream QUIC clients.

---

## Get Involved

Post-quantum migration is an ecosystem-wide effort that balances cryptographic strength, handshake latency, and backwards compatibility. We welcome feedback from operators and downstream projects:

* Share your `ssl.curves.*`, `ssl.hello_retry_requests.*`, and middlebox rollout experiences on GitHub issues and discussions.
* Join the design discussions on post-quantum JWT verification ([Issue #49838](https://github.com/envoyproxy/envoy/issues/49838)) and QUIC TLS parity ([Issue #25418](https://github.com/envoyproxy/envoy/issues/25418)).
* Connect with maintainers in the `#envoy` CNCF Slack channels or community meetings if you are interested in contributing to ML-DSA certificate selection, QUIC PQC parity, or documentation improvements.
