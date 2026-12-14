# Post-Quantum Cryptography in Envoy: Where We Are and What's Next

*An update from the Envoy community · December 2026*

Over the last few months, Envoy contributors have landed a steady stream of changes to help
operators move to post-quantum cryptography (PQC). Some changes are obvious, such as a new default
key exchange. Others are easy to miss, like a metric that finally tells you which certificate a
client received. This post brings the work together: what Envoy ships today, how to turn it on and
confirm it works, what it costs, and what we are working on next.

---

## Why PQC Matters Now

In December 2026, the NSA published an advisory urging an
[immediate transition to post-quantum cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).
The advisory is aimed primarily at National Security Systems, but the industry has read it as a
signal that the timeline just got shorter. Our friends in the Istio community have also published a
[PQC update](https://istio.io/latest/blog/2026/pqc-update/) for service mesh users, which pairs well
with this post.

Why the urgency? Every TLS connection does two jobs. It **agrees on a secret key** (key exchange),
and it **proves who is on the other end** (authentication, through certificates and signatures). A
large enough quantum computer could break the math behind both.

Key exchange is the part that cannot wait, because of a threat known as *harvest now, decrypt
later*. An attacker can record encrypted traffic today, store it, and decrypt it years from now
once the key exchange can be broken. Think of someone photocopying sealed letters today and opening
them once a master key exists. Only post-quantum key exchange deployed *today* protects the traffic
you send today.

Authentication is less urgent, because a forged signature in the future cannot reach back and
unlock old traffic. It is, however, much slower to migrate: certificates, certificate authorities,
and token formats change across an entire ecosystem, not in a single binary.

This is where Envoy can make a real difference. Envoy terminates TLS at the edge, in API gateways,
and in meshes such as Istio and Envoy Gateway. A change in Envoy protects every application behind
it, with no application code changes.

### A quick glossary

* **ML-KEM** ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) is NIST's post-quantum key
  exchange. **ML-DSA** ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) is its post-quantum
  signature scheme, for certificates and tokens.
* **`X25519MLKEM768`** ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)) is a *hybrid*
  that runs classical X25519 and ML-KEM-768 together. Browsers and Envoy use it today. The
  connection stays secure as long as *either* half holds
  ([RFC 9954](https://www.rfc-editor.org/rfc/rfc9954.html)), which makes hybrid the safe choice
  during a transition.
* **`MLKEM1024`** is *pure* post-quantum key exchange, used by strict CNSA 2.0 profiles. It is a
  different option from the hybrid, and peers that support only one of the two cannot connect to
  each other.
* A **HelloRetryRequest (HRR)** happens when the client guessed the wrong key exchange group up
  front and the server asks it to try again. Each one costs an extra round trip.

---

## What Envoy Supports Today

The headline: **since Envoy 1.40, every listener and cluster offers hybrid post-quantum key exchange
by default**, including FIPS builds. Envoy does not force it on anyone: if the other side doesn't
support ML-KEM, the handshake falls back to a classical group instead of failing. Under the hood,
Envoy relies on BoringSSL, which implements both ML-KEM and ML-DSA.

Here is how the capabilities have built up across recent releases:

| | 1.39 | 1.40 | 1.41-dev (`main`) |
|---|---|---|---|
| Hybrid `X25519MLKEM768` in default groups | opt-in | ✅ | ✅ |
| Upstream default maximum TLS version | 1.2 | 1.2 | **1.3** |
| P-384 as a default fallback group ([#49887](https://github.com/envoyproxy/envoy/pull/49887)) | — | — | ✅ |
| CNSA policy presets (`CNSA1_202603`, `CNSA2_202603`) | ✅ | ✅ | ✅ |
| `%DOWNSTREAM_TLS_GROUP%` / `%UPSTREAM_TLS_GROUP%` in access logs ([#44347](https://github.com/envoyproxy/envoy/pull/44347)) | ✅ | ✅ | ✅ |
| P-384 / P-521 certificates on HTTP/3 ([#46701](https://github.com/envoyproxy/envoy/pull/46701)) | — | ✅ | ✅ |
| Per-certificate `tls_params` (TCP TLS) | — | ✅ | ✅ |
| HTTP/3 listeners honor `ecdh_curves` and policies ([#49859](https://github.com/envoyproxy/envoy/pull/49859)) | — | — | ✅ |
| New TLS metrics: HRRs, local signatures, certificate selection, HTTP/3 handshakes | — | — | ✅ |
| JWT algorithm allowlist ([#48830](https://github.com/envoyproxy/envoy/pull/48830)) | — | — | ✅ |
| SPIFFE validator promoted to stable ([#48986](https://github.com/envoyproxy/envoy/pull/48986)) | — | — | ✅ |

The default groups are `X25519MLKEM768:X25519:P-256` in 1.40, and `main` appends `P-384` at the
end. FIPS builds are the same without `X25519`.

### A note on the CNSA presets

Since 1.39, `TlsParameters.compliance_policies` exposes two BoringSSL presets.
**`CNSA1_202603`** is transitional: TLS 1.2 or 1.3, `MLKEM1024` or P-384, and P-384 or RSA-SHA384
signatures. **`CNSA2_202603`** is strict: TLS 1.3 only, with pure `MLKEM1024`.

The presets are handy, but they come with fine print:

* **They help you configure CNSA-aligned TLS, but they do not guarantee compliance.**
  Certificates, key sizes, and validated crypto modules remain your responsibility.
* **`CNSA2_202603` still uses classical handshake signatures,** while the
  [CNSA 2.0 TLS profile draft](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/07/)
  asks for ML-DSA-87.
* **In the BoringSSL version Envoy ships, the TLS 1.2 cipher list of `CNSA1_202603` includes a
  static-RSA suite without forward secrecy**
  ([source](https://github.com/google/boringssl/blob/0.20260929.0/ssl/ssl_lib.cc#L3832-L3871)).
  Envoy's API docs don't mention it yet.

---

## Understanding Both Sides of the Proxy

If you remember one thing from this post, make it this:

> An Envoy gateway can negotiate post-quantum hybrid key exchange with a browser while still using
> classical key exchange to reach its upstream services. Understanding and verifying both sides of
> the proxy is essential to a successful post-quantum migration.

Because Envoy terminates TLS, the browser-to-Envoy connection (*downstream*) and the
Envoy-to-backend connection (*upstream*) each pick their own key exchange. On a default Envoy 1.40
gateway, it looks like this:

```text
Browser ──── TLS 1.3, X25519MLKEM768 ────▶ Envoy ──── TLS 1.2, X25519 ────▶ payment-service
            (post-quantum protected)                  (classical only)
```

**Downstream is in good shape.** Listeners default to TLS 1.3 and prefer `X25519MLKEM768`, so
modern browsers get hybrid key exchange without any configuration.

**Upstream is where 1.40 falls short.** Post-quantum key exchange needs TLS 1.3, but in 1.40
upstream connections default to a maximum of TLS 1.2. BoringSSL doesn't even
[advertise post-quantum groups](https://github.com/google/boringssl/blob/0.20260929.0/ssl/extensions.cc#L2747-L2754)
below TLS 1.3. On `main`, the upstream default moves to TLS 1.3, which *enables* hybrid key
exchange towards your backends. The backend still needs to support it, though.

That upstream change has one side effect worth knowing about. Under TLS 1.3, a backend that rejects
Envoy's mTLS client certificate does so *after* the connection is established. Envoy therefore sees
a reset rather than a connection failure, which affects `connect-failure` retries, TCP health
checks, `upstream_cx_connect_fail`, and outlier detection. The
[changelog entry](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/changelogs/current/behavior_changes/tls__default-client-max-version-tls-1-3.rst)
has the full details.

**HTTP/3 is catching up.** QUIC always uses TLS 1.3, but HTTP/3 listeners used to ignore
`ecdh_curves` and `compliance_policies` and fall back to library defaults.
[#49859](https://github.com/envoyproxy/envoy/pull/49859) fixes that on `main`, so a single listener
policy now covers both TCP and HTTP/3. A few settings still apply to TCP only:

* `signature_algorithms`
* A policy's signature restrictions
* Per-certificate `tls_params`
* The `ssl.local_sigalgs` metric

Those gaps are tracked in [#25418](https://github.com/envoyproxy/envoy/issues/25418).

---

## How to Enable and Verify PQC

### Upgrade, then allow TLS 1.3 upstream

Upgrading to **Envoy 1.40+** turns on hybrid key exchange for your listeners with no configuration.
On 1.40, add one line to each cluster's existing TLS settings so that backends can benefit too:

```yaml
# Merge into the existing UpstreamTlsContext.common_tls_context of each cluster.
# Keep your existing validation_context, SNI and client certificate settings.
tls_params:
  tls_maximum_protocol_version: TLSv1_3
```

Backends that only speak TLS 1.2 keep working. In 1.41 this is already the default.

> **Please don't copy a complete TLS example from a blog post, including this one.** An
> `UpstreamTlsContext` without a validation context does not check the backend's certificate.
> Change only `tls_params`, inside a configuration that already validates its peer.

We also recommend leaving `ecdh_curves` unset unless a policy requires a specific list. That way
you keep getting improvements to the defaults, and you avoid the ordering pitfalls described in the
next section. If you are stuck on 1.33–1.39 with a standard (non-FIPS) build, you can opt in today
with `ecdh_curves: [X25519MLKEM768, X25519, P-256]`.

### Verify every hop with access logs

The `%DOWNSTREAM_TLS_GROUP%` and `%UPSTREAM_TLS_GROUP%` operators (1.39+) are the fastest way to
see what each hop actually negotiated:

```text
down=%DOWNSTREAM_TLS_VERSION%/%DOWNSTREAM_TLS_GROUP% up=%UPSTREAM_TLS_VERSION%/%UPSTREAM_TLS_GROUP% cluster=%UPSTREAM_CLUSTER%
```

A line like `down=TLSv1.3/X25519MLKEM768 up=TLSv1.2/X25519 cluster=payment-service` tells you right
away that the browser side is protected and the backend side is not. Here is how to read the common
cases:

| What you see | What it means |
|---|---|
| `X25519MLKEM768` on both sides | Both hops are post-quantum protected 🎉 |
| `up=TLSv1.2/X25519` | Allow TLS 1.3 upstream, or upgrade the backend |
| `up=TLSv1.3/X25519` | The backend speaks TLS 1.3, but either doesn't support ML-KEM or prefers a classical group |
| `down=TLSv1.3/X25519` | That client doesn't offer post-quantum key exchange yet |

To spot-check a listener from your laptop, use OpenSSL 3.5 or later:

```shell
openssl s_client -connect gateway.example.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 \
  | grep -E 'Negotiated TLS1.3 group|Temp Key'
```

### Watch the metrics

For fleet-wide numbers, start with these listener and cluster statistics:

* **`ssl.curves.<group>`** counts successful handshakes per key exchange group. Plot
  `ssl.curves.X25519MLKEM768` against `ssl.curves.X25519` to see your PQC adoption.
* **`ssl.hello_retry_requests.<group>`** (1.41, [#49901](https://github.com/envoyproxy/envoy/pull/49901))
  counts handshakes that paid an extra round trip.
* **`ssl.sigalgs.<alg>`** and **`ssl.local_sigalgs.<alg>`**
  ([#49642](https://github.com/envoyproxy/envoy/pull/49642)) show which signature algorithms the
  peer and Envoy used.
* **`ssl.certificate.<name>.selected`** ([#49857](https://github.com/envoyproxy/envoy/pull/49857))
  shows which certificate clients actually received. Name your certificates with
  `TlsCertificate.name` ([#49855](https://github.com/envoyproxy/envoy/pull/49855)).
* **`ssl.connection_error`** is the one to watch while you roll out.

A few things trip people up when reading these numbers:

* **Handshakes are not traffic.** HTTP/2 and HTTP/3 carry many requests on one connection.
* **Not every HRR is a group mismatch.** As a client, Envoy also counts the case where the server
  only asked for a cookie.
* **The negotiated group is not the peer's capability.** A connection on `X25519` can still come from
  a PQC-capable peer, depending on both sides' preferences.

The [TLS statistics docs](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/docs/root/_include/ssl_stats.rst#L18-L26)
have the exact definitions.

### Roll out gradually, with an off switch

Canary first, especially on paths through corporate networks or older appliances. Every change has
a runtime guard that you can set to `false` without touching your TLS configuration:

* `envoy.reloadable_features.pqc_default_ecdh_curves` turns off the hybrid default.
* `envoy.reloadable_features.p384_default_ecdh_curves` turns off the P-384 fallback (1.41).
* `envoy.reloadable_features.default_client_tls_max_version_is_1_3` restores TLS 1.2 as the
  upstream maximum (1.41).
* `envoy.reloadable_features.quic_apply_tls_params` restores the previous HTTP/3 behavior (1.41).

Envoy reads these guards when it creates a TLS context, so a change applies to listeners and
clusters created or updated afterwards. Putting the guard in the bootstrap is the most predictable
approach:

```yaml
layered_runtime:
  layers:
  - name: static
    static_layer:
      envoy.reloadable_features.pqc_default_ecdh_curves: false
```

### Which setup do you have?

* **Internet-facing gateway:** upgrade, keep the default groups, log `%DOWNSTREAM_TLS_GROUP%`, and
  don't enable CNSA presets.
* **Gateway to internal backends:** allow TLS 1.3 upstream on 1.40, log `%UPSTREAM_TLS_GROUP%`, and
  chase down the backends that stay classical.
* **Service mesh (Envoy on both ends):** upgrade both sides. Because you control every client, this
  is the easiest place to tighten later.
* **Egress to third-party APIs:** allow TLS 1.3, keep the defaults, and track which services stay
  classical.
* **Regulated or closed environments:** consider the CNSA presets, but test every client first.
* **FIPS builds:** use 1.40+. The FIPS defaults already include `X25519MLKEM768`.

---

## Performance and Interoperability Trade-Offs

Post-quantum key exchange is not free. Most of the trade-offs come down to three things: a bigger
`ClientHello`, the order of your groups, and the CPU cost of P-384.

### A bigger ClientHello

An `X25519MLKEM768` key share is 1,216 bytes from the client and 1,120 bytes from the server
([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)). The `ClientHello` grows by about
1.2 KB and often no longer fits in a single packet. Modern networks handle this fine, but some
older firewalls and middleboxes don't. That is exactly why the runtime guard exists.

### Why the order of groups matters

To save a round trip, a TLS 1.3 client guesses which group the server will pick and sends a key
share for it up front. BoringSSL hedges by sending two key shares: one for the first group in the
list, and one for the first group of the other kind
([source](https://github.com/google/boringssl/blob/0.20260929.0/ssl/extensions.cc#L2441-L2462)):

| Client group order | Key shares sent up front |
|---|---|
| `X25519MLKEM768:X25519:P-256:P-384` (Envoy default) | `X25519MLKEM768` + `X25519` |
| `X25519MLKEM768:P-384:X25519:P-256` | `X25519MLKEM768` + `P-384` |

Move P-384 to second place and two things happen. Every full handshake pays for a P-384 key share,
which costs more CPU than X25519. On top of that, servers that prefer X25519 answer with an HRR,
which adds a round trip.

That is why [#49887](https://github.com/envoyproxy/envoy/pull/49887) appended P-384 *last*. The PR
came out of
[a real production incident](https://github.com/envoyproxy/envoy/pull/49887#issuecomment-7468311028):
Envoy clients could not reach servers that had rolled out P-384 certificates over TLS 1.2. Putting
P-384 at the end fixed that without changing a single handshake that already worked. If you want
the deeper analysis of going further (CPU, retries, and pure `MLKEM1024` on upstreams), Greg
Greenway's
[comment on the PR](https://github.com/envoyproxy/envoy/pull/49887#issuecomment-7465351725) is well
worth reading. A P-384 hybrid group does exist in RFC 10024 (`SecP384r1MLKEM1024`), but BoringSSL
doesn't implement it yet.

### Dropping the 256-bit classical groups

The next step after "post-quantum when possible" is to stop accepting X25519 and P-256 entirely.
The Istio update suggests `[X25519MLKEM768, P-384]` for gateways that want to go there. If you do
this in Envoy, expect three things:

* Clients that support neither ML-KEM nor P-384 can no longer connect.
* Classical clients that list P-384 but only send an X25519 or P-256 key share pay an extra round
  trip, because Envoy listeners use server preference.
* Your handshake CPU goes up.

Let `%DOWNSTREAM_TLS_GROUP%` and `ssl.curves.*` tell you who would be affected, and start with
internal hops where you control both ends.

### Hybrid and pure ML-KEM don't mix

`X25519MLKEM768` and `MLKEM1024` are different TLS groups. Browsers only offer the hybrid, so a
public listener with `CNSA2_202603` rejects essentially every browser. Envoy's own default client
settings don't line up with the presets either:

| Envoy client (default groups) | Server policy | Result |
|---|---|---|
| 1.40 | `CNSA1_202603` | ❌ No common group |
| 1.41-dev (P-384 last) | `CNSA1_202603` | ⚠️ Connects, but with classical P-384 |
| Any | `CNSA2_202603` | ❌ No common group |

---

## Beyond Key Exchange

Hybrid key exchange protects confidentiality. A complete migration also has to cover
authentication: certificates, tokens, and workload identities. This is where most of the active
work in the community is happening.

### ML-DSA certificates and X.509

BoringSSL can already *sign* handshakes with ML-DSA, but by default it doesn't *accept* ML-DSA
signatures
([source](https://github.com/google/boringssl/blob/0.20260929.0/ssl/extensions.cc#L284-L338)).
The algorithm is there; the ecosystem plumbing is not, yet. Clients need to opt in, issuers need to
produce ML-DSA chains ([RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) defines ML-DSA in
X.509), and servers need to hand each client a certificate it can verify.

Until then, the practical step is to move to **ECDSA P-384 or RSA-3072+** certificates where your
clients support them. Envoy 1.40 already supports P-384 and P-521 certificates on HTTP/3 as well.

### Certificate agility: the algorithm is not enough

Serving ML-DSA certificates to clients that support them, while falling back to classical
certificates for everyone else, sounds like a matter of picking certificates by key type. But as
[David Benjamin pointed out](https://github.com/envoyproxy/envoy/issues/49895#issuecomment-7631945900),
*supporting ML-DSA is not the same as trusting this ML-DSA CA*. When post-quantum Web PKI CAs start
issuing certificates, a server that selects purely by algorithm would hand new chains to clients
that can verify ML-DSA but do not yet trust the new root, and break them.

What is needed is **trust anchor negotiation**. With
[Trust Anchor IDs](https://datatracker.ietf.org/doc/draft-ietf-tls-trust-anchor-ids/), a client
tells the server which CAs it trusts using short identifiers, and the server picks a chain the
client can actually validate.
[Merkle Tree Certificates](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/),
which keep post-quantum authentication compact, rely on the same kind of negotiation. The TLS
working group's
[certificate agility guide](https://github.com/tlswg/tls-trust-anchor-ids/blob/main/certificate-agility.md)
explains how the pieces fit together.

BoringSSL already implements the server side through its
[`SSL_CREDENTIAL`](https://commondatastorage.googleapis.com/chromium-boringssl-docs/ssl.h.html#Credentials)
API. An application configures an ordered list of credentials, each with its chain, key, OCSP
response, and optional trust anchor ID. BoringSSL then picks the first one that is usable under the
TLS protocol rules and the client's advertised trust anchors.

The community is working on two tracks:

* **Near term: more flexible selection in Envoy**
  ([#49895](https://github.com/envoyproxy/envoy/issues/49895)).
  [#49878](https://github.com/envoyproxy/envoy/pull/49878), merged December 11, selects
  certificates by key type and size, so that, for example, a P-384 certificate can sit next to a
  P-256 one for the same name. It is behind
  `envoy.reloadable_features.tls_certificate_key_preference`, off by default. Follow-ups let HTTP/3
  listeners make the same choices from the ClientHello and make the preference order configurable.
  [#49864](https://github.com/envoyproxy/envoy/pull/49864) (draft) adds an ML-DSA preference.
* **Long term: adopting `SSL_CREDENTIAL`**
  ([#32793](https://github.com/envoyproxy/envoy/issues/32793)). This lets BoringSSL own the protocol
  rules and brings trust anchor negotiation and Merkle Tree Certificate support. The main open
  design question is Envoy's per-certificate `tls_params`. Envoy applies them right after it
  selects a certificate, before the TLS version is negotiated. A credential is chosen later in the
  handshake and cannot carry those parameters today. A community design doc is in progress.

In short, the first track helps with the classical P-384 and RSA-3072 transition happening now,
and the second is what will let Envoy complete the post-quantum transition for authentication.

### Post-quantum JWTs

On `main`, [`JwtProvider.allowed_algorithms`](https://github.com/envoyproxy/envoy/pull/48830) lets
you reject unexpected signing algorithms before any key is tried. In parallel,
[#49838](https://github.com/envoyproxy/envoy/issues/49838) and
[#49839](https://github.com/envoyproxy/envoy/pull/49839) are adding ML-DSA verification to
`jwt_authn`, using [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) keys.

One practical heads-up: ML-DSA tokens are *big*. An ML-DSA-65 signature is 3,309 bytes, or
4,412 bytes once base64url-encoded, and ML-DSA-87 is larger still. Envoy's JWT cache skips tokens
over
[4,096 bytes by default](https://github.com/envoyproxy/envoy/blob/2f1e7404f6c0c20172f0cc634a65daa55fa3b104/api/envoy/extensions/filters/http/jwt_authn/v3/config.proto#L442-L450).
These tokens still verify correctly, but Envoy re-verifies them on every request unless you raise
`jwt_max_token_size`. We expect benchmarks here to shape the defaults.

### SPIFFE and workload identity

The SPIFFE certificate validator has been
[promoted to stable](https://github.com/envoyproxy/envoy/pull/48986). Post-quantum workload
identities will also depend on issuers such as SPIFFE/SPIRE, cert-manager, and Istio rolling out
ML-DSA leaf and CA certificates, which is one more reason the certificate selection work matters.

---

## Community Roadmap

Here is where things stand:

**Landed.**

* Hybrid default groups (1.40)
* The P-384 fallback ([#49887](https://github.com/envoyproxy/envoy/pull/49887))
* TLS 1.3 by default upstream
* HTTP/3 policy support ([#49859](https://github.com/envoyproxy/envoy/pull/49859))
* HTTP/3 TLS metrics ([#49856](https://github.com/envoyproxy/envoy/pull/49856))
* HRR, signature, and certificate-selection metrics
* Key-type certificate selection ([#49878](https://github.com/envoyproxy/envoy/pull/49878), off by
  default)
* The JWT algorithm allowlist
* The stable SPIFFE validator

**In progress.**

* ML-DSA JWT verification ([#49839](https://github.com/envoyproxy/envoy/pull/49839))
* ClientHello-based certificate selection for HTTP/3, and a configurable preference order
  ([#49895](https://github.com/envoyproxy/envoy/issues/49895))
* ML-DSA certificate preference ([#49864](https://github.com/envoyproxy/envoy/pull/49864), draft)
* A design for adopting BoringSSL's `SSL_CREDENTIAL` API
  ([#32793](https://github.com/envoyproxy/envoy/issues/32793))

**Under discussion.**

* Trust anchor negotiation and Merkle Tree Certificates, built on `SSL_CREDENTIAL`
  ([#32793](https://github.com/envoyproxy/envoy/issues/32793))
* How per-certificate `tls_params` fit the credentials model
* Whether the defaults should move further, towards dropping X25519 and P-256 or offering pure
  `MLKEM1024` upstream (see the #49887 thread)
* Full HTTP/3 TLS parity ([#25418](https://github.com/envoyproxy/envoy/issues/25418))

### Get involved

The right defaults depend on real-world data, and that is where you come in:

* **Share your numbers.** Post your `ssl.curves.*` and `ssl.hello_retry_requests.*` data, and any
  middlebox war stories, on GitHub.
* **Join the design discussions** on certificate agility in
  [#32793](https://github.com/envoyproxy/envoy/issues/32793) and
  [#49895](https://github.com/envoyproxy/envoy/issues/49895), JWT in
  [#49838](https://github.com/envoyproxy/envoy/issues/49838), and HTTP/3 in
  [#25418](https://github.com/envoyproxy/envoy/issues/25418). If you use per-certificate
  `tls_params`, especially with different values for certificates that serve the same server name,
  please tell us in #32793.
* **Come say hi** in the `#envoy` channels on CNCF Slack or at a community meeting.

### Thank you

None of this happens without the people who wrote, reviewed, and tested the changes. A special
thanks to @ggreenway, @Timer, @basundhara-c, @wdauchy, @Amila-Rukshan, @meierfra-ergon,
@kanurag94, and @brightsparc for the work described in this post, to @davidben and @jmcrawford45
for pushing the certificate agility design forward, and to everyone who reviewed and reported
issues along the way.

---

## References

* NSA: [NSA advises immediate transition to post-quantum cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
* Istio: [Istio PQC Update](https://istio.io/latest/blog/2026/pqc-update/)
* Envoy: [TLS architecture overview: Post-Quantum Cryptography](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/security/ssl#arch-overview-ssl-pqc)
* [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM) and
  [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA)
* [RFC 9954](https://www.rfc-editor.org/rfc/rfc9954.html): Hybrid key exchange in TLS 1.3
* [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html): Hybrid ECDHE-MLKEM key agreement for TLS 1.3
* [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html): ML-DSA for JOSE and COSE
* [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html): ML-DSA in Internet X.509 certificates
* [draft-ietf-tls-trust-anchor-ids](https://datatracker.ietf.org/doc/draft-ietf-tls-trust-anchor-ids/): TLS Trust Anchor Identifiers
* [draft-ietf-plants-merkle-tree-certs](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/): Merkle Tree Certificates
* [Certificate agility guide](https://github.com/tlswg/tls-trust-anchor-ids/blob/main/certificate-agility.md) (TLS working group)
* [draft-becker-cnsa2-tls-profile-07](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/07/): CNSA 2.0 TLS profile
