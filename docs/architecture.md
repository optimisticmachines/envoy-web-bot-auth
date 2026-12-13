# Architecture

## Protocol profile

This project implements a profile of
[`draft-ietf-webbotauth-httpsig-protocol-01`](https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.html).
The [IETF Datatracker](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/)
records the current working-group revision and document status.
The module accepts one Web Bot Auth signature and one identity per request.
The signed `Signature-Agent` dictionary member must match the signature label,
carry no parameters and identify the HTTPS JWK Set URL to fetch directly.
A bare origin resolves to its root path. Agents using the well-known directory
must sign its full URL.

The resolver indexes supported public keys by their SHA-256 JWK thumbprints.
The signed `keyid` selects one key. The module checks its thumbprint and
requires its algorithm to be enabled. If the signature specifies `alg`, it
must agree with the selected key. Verification uses that key once.

Ed25519 uses an OKP JWK with `crv` set to `Ed25519` and `x` containing 32
public key bytes encoded as unpadded base64url. The HTTP algorithm is
`ed25519`. The thumbprint covers `crv`, `kty` and `x` as specified in
[RFC 8037](https://www.rfc-editor.org/rfc/rfc8037.html#appendix-A.3).

The profile extends draft -01 with ML-DSA-44 using AKP public keys defined
in [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).
The JWK specifies `alg` as `ML-DSA-44` and `pub` as the unpadded
base64url encoding of 1,312 public key bytes. The HTTP signature algorithm,
when present, must be `ml-dsa-44`. The signed `keyid` must match the SHA-256
thumbprint computed over the canonical `alg`, `kty` and `pub` members.

The module builds on Cloudflare's
[`web-bot-auth`](https://docs.rs/web-bot-auth/0.9.0/web_bot_auth/) Rust crate for
HTTP Message Signature parsing, signature-base construction, JWK handling, and
signature verification. This project adds Envoy integration, profile
enforcement, key discovery, and admission policy.

The default signature coverage requires `@authority` or `@target-uri` and the
`Signature-Agent` member named by the signed component key. Operators can require
additional supported components including `@method`, `@authority`, `@scheme`,
`@target-uri`, `@path`, `@query`, `signature`, `signature-input`, and
`signature-agent`.

The profile does not verify request bodies, arbitrary HTTP fields, multiple Web
Bot Auth signatures, redistributed key material, or directory response signatures.

The protocol is an active Internet Draft. This project does not change behavior
automatically when a new revision appears. Each revision requires a normative
review, fixtures, compatibility tests, and an explicit release decision. An RFC
is treated as a new target until it passes the same review.

The [Ed25519](../tests/vectors/ed25519.json) and
[ML-DSA-44](../tests/vectors/ml-dsa-44.json) vectors show the signed
headers and public JWK. Known fixture keys are rejected unless
`--allow-test-keys` is set for development.

This implementation has no nonce store, so a valid signature can be replayed
until its expiry and covered request scope no longer permit it.

## Module-resolver API

The module posts JSON to `/v2/resolve` with `api_version` set to `v2`, the
signed `agent_url` and the requested `key_id`. A successful lookup returns a
public JWK and the normalized identifier. Deploy the module and resolver
together.

## Request flow

Envoy removes caller supplied assertion headers, parses the Web Bot Auth fields,
and sends a resolve request to the local resolver unless the optional module
cache has a fresh answer.
The resolver returns either a normalized identifier with a public JWK or
authoritative key absence. The module recomputes the identifier and thumbprint
and verifies the signature before emitting trusted headers.

```text
Client request
  |  Signature-Agent, Signature-Input, Signature
  v
Envoy + Web Bot Auth module
  |  remove caller identity headers and parse signed fields
  |  look up answer in optional module cache
  +-- fresh cached answer ---------------------------------------+
  |                                                              |
  v  miss or disabled                                            |
Resolver callout (Unix socket or TCP)                            |
  |  resource cache, then bounded HTTPS discovery when needed    |
  |  public JWK and identity, or authoritative key absence       |
  +--------------------------------------------------------------+
  v
Envoy module
  |  check identity and key thumbprint and verify this signature
  +-- verified --------------------> upstream request + trusted identity metadata
  `-- absent, invalid, unavailable -> admission-mode policy result
```

Resolver response errors, callout ID mismatch, identifier mismatch, thumbprint
mismatch, and unusable keys are unavailable results. They never create identity
metadata.

## Resolver and cache

The resolver has separate service, resource, fetch, cache, and limit layers.
Resources are cached by exact fetch URL. The resolver retains the query for
the fetch and removes the query and fragment from the identity. Each resolution
uses one JWK Set. The resolver and the HTTPS trust chain establish which keys
belong to the URL.

[Moka](https://docs.rs/moka/0.12/moka/) caches validated responses and ensures
that concurrent requests for the same resource share one refresh operation.
Standard HTTP caching rules determine when a cached response can be reused,
when to send a conditional request or revalidate it, and when serving a stale
response is allowed. A successful refresh replaces the whole resource. An
eligible transient refresh failure may serve the earlier representation within
its `stale-if-error` window; `must-revalidate` disables that fallback.

[Governor](https://docs.rs/governor/0.10/governor/) applies global, origin, and
resolved address rate limits. Tokio semaphores bound active handlers and outbound
fetches. Per resource circuits and refresh backoff reduce repeated failed work.
These controls are local to each resolver process and pod.

| Limit | Default |
|---|---:|
| Inbound JSON body | 8 KiB |
| Active handlers | 64 |
| Outbound fetches | 32 |
| Global fetch rate and burst | 16 and 32 per second |
| Per origin rate and burst | 2 and 4 per second |
| Per resolved address rate and burst | 8 and 16 per second |
| New origins | 256 per rolling minute |
| Cache, refresh, limiter, circuit entries | 1,024 each |
| Resolution deadline | 1,800 ms |
| Envoy callout timeout | 2,000 ms |

### Optional module cache

The module cache stores selected public keys and identities by effective resolver
cluster, fetch URL, and key ID. Requests that use the same filter configuration
share this cache across workers.
Backend aliases are resolved from the current route before any cache lookup.
The generated cluster name is copied within the request callback and never
reused as the binding for another request.

The resolver reports how long an answer can be reused in
`x-web-bot-auth-cache-valid-for-ms`. The module can shorten this time but
cannot extend it. Only positive answers that verify the current request are
stored. Cache hits use the same verification, trusted outputs, and admission
policy as resolver responses.

The cache is disabled unless `resolver.cache` is present. It does not combine
concurrent misses, refresh entries in the background, or serve expired entries.

## Egress

Direct mode disables system proxy discovery, validates every DNS answer, rejects
unsafe or mixed answers, and pins the selected address for TLS. Redirects and
response decoding are disabled.

Proxy mode requires `HTTPS_PROXY`, ignores `NO_PROXY`, and has no direct fallback.
The proxy performs final hostname resolution and routing. It is therefore the
SSRF trust boundary and must enforce the required destination policy. The resolver
still validates the requested URL, port, and local DNS answers. It uses platform
trust roots and provides no custom CA setting.

HTTPS port 443 is allowed by default. Additional destination ports require
`--allowed-port`. Discovery responses require accepted JSON media types, identity
encoding, at most 64 KiB, and at most 32 keys.

## Transport and Kubernetes

The standalone resolver defaults to loopback TCP. The Kubernetes sidecar uses a
Unix socket. Socket mode is `0660`. Startup removes only a stale Unix
socket and rejects regular files and symlinks. SIGTERM removes the socket during
graceful shutdown.

The Kubernetes base uses a resolver sidecar, a shared `emptyDir`, UID and GID
65532, `fsGroup: 65532`, and an Envoy pipe cluster. The required overlay adds
readiness gating. Envoy loads the module from an image volume, which requires
Kubernetes 1.35 or newer.

The optional external-resolver overlay uses TCP through a ClusterIP Service and
a NetworkPolicy instead. It separates the resolver lifecycle from Envoy, but
adds a network hop and a shared failure and trust boundary. The resolver logs a
warning when an explicit non-loopback TCP listener is configured.
