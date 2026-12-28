# Technical documentation

## Scope and intended scale

This proxy is a single-process Node.js egress gateway designed for small to medium workloads: an SSRF sidecar beside a backend service, a local sandbox for scrapers or AI agents, a personal VPS HTTPS proxy, or a self-contained protocol reference. For high-throughput multi-core fleets, mTLS client certificates, or HTTP/2 and HTTP/3 `CONNECT` support, use Go or C++ proxies such as Stripe Smokescreen, Envoy, Squid, or Caddy `forwardproxy`.

## Architecture

```text
[Client / App] --TLS--> [Proxy (CONNECT)] --RFC 8484 DoH--> [DoH Resolver]
                               │
                               ├─ Pre-CONNECT timeouts (10s headers/TLS, maxConnections)
                               ├─ Phase-1 rate limits (token bucket + global/client caps)
                               ├─ Auth (RFC 7617, 4 KB cap, SHA-256 timingSafeEqual)
                               ├─ Authority parser (RFC 9110 §9.3.6) + Port/Domain ACL
                               ├─ Numeric RFC 6890 IPv4/IPv6 SSRF guard (validate-all)
                               ├─ Phase-2 per-destination IP concurrency cap
                               ├─ Pinned-IP dialer with multi-IP failover
                               ├─ Optional passive TLS ClientHello SNI + ECH inspector
                               │
                               └──TCP (pinned IP)──> [Destination:443]
                                  (end-to-end TLS remains untouched)
```

## Module layout

```text
src/
├── index.ts      CLI entrypoint + SIGINT/SIGTERM graceful drain
├── config.ts     Strict fail-fast env parser and validation
├── ip.ts         Numeric IPv4/IPv6 parser + full RFC 6890 CIDR classifier
├── policy.ts     RFC 9110 authority-form parser + normalized domain/port ACLs
├── auth.ts       Timing-safe RFC 7617 Basic proxy authentication
├── dns.ts        RFC 1035/8484 binary DoH codec, JSON fallback, system DNS, LRU TTL cache
├── sni.ts        Passive TLS ClientHello SNI & ECH (0xfe0d) parser (fragmentation-safe)
├── ratelimit.ts  Global cap, per-client token bucket & concurrency, idempotent leases
├── telemetry.ts  NDJSON structured logger + Prometheus text exposition registry
└── proxy.ts      HTTP/HTTPS server, CONNECT state machine, half-close backpressure relay
```

## Protocol and security design

### 1. RFC 9110 §9.3.6 `CONNECT` state machine

With `STRICT_AUTHORITY=1`, the parser requires explicit `host:port` authority-form targets and rejects userinfo (`trusted.com@127.0.0.1`), paths, backslashes, whitespace, out-of-range IPv6 ports, and obfuscated IPv4 literals (`2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`).

Successful tunnel handshakes write `HTTP/1.1 200 Connection Established\r\n\r\n` with no `Content-Length` or `Transfer-Encoding` headers. After writing `200`, the handler never injects HTTP error text (such as `502 Bad Gateway`) into the encrypted byte stream. Error listeners attach to `clientSocket` before any `await`, so early client disconnects during DNS lookup cannot crash the process.

Pre-`CONNECT` and idle HTTP sockets use tight bounds against Slowloris and file-descriptor exhaustion: `headersTimeout` of `10s`, `requestTimeout` of `15s`, `keepAliveTimeout` of `5s`, TLS `handshakeTimeout` of `10s` with `minVersion: 'TLSv1.2'`, `maxConnections` capped at `max(MAX_GLOBAL_CONNS * 2, MAX_GLOBAL_CONNS + 100)`, a `4096`-byte cap on `Proxy-Authorization` headers, and a `2s` flush deadline on rejected sockets.

### 2. RFC 6890 SSRF defense and IP pinning

IPs are parsed into unsigned 32-bit integers (IPv4) or 128-bit `BigInt` values (IPv6) instead of matched with string prefixes. IPv6 zone identifiers (`%eth0`) are rejected.

- Blocked IPv4 ranges: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT, including Alibaba IMDS `100.100.100.200`), `127.0.0.0/8`, `169.254.0.0/16` (AWS/GCP/Azure IMDS `169.254.169.254`), `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`.
- Blocked IPv6 ranges: `::/96` (`::/128`, `::1/128`, deprecated IPv4-compat), `::ffff:0:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48` (NAT64), `100::/64`, `2001::/23` (IETF protocol assignments and Teredo), `2001:db8::/32`, `2002::/16` (6to4), `fc00::/7` (ULA, including AWS IPv6 IMDS `fd00:ec2::254`), `fe80::/10`, `fec0::/10`, `ff00::/8`.
- IPv4-mapped IPv6 (`::ffff:0:0/96`): the embedded 32-bit IPv4 address is unwrapped and tested against the IPv4 rules (`::ffff:127.0.0.1` and `::ffff:169.254.169.254` are blocked; `::ffff:1.1.1.1` is allowed).

DNS resolution always fails closed: empty or failed lookups return `502 Bad Gateway` and never fall through to `net.connect({ host: null })`. When `DOH_ENABLED=0`, hostnames still resolve through `dns.promises.lookup(..., { all: true })` before dialing. If any returned IP for a host is blocked, the whole request returns `403`. The dialer then connects directly to the validated IP (failing over across validated IPs if the first refuses), preventing DNS rebinding TOCTOU.

### 3. RFC 8484 binary DoH and LRU cache

`src/dns.ts` includes a zero-dependency RFC 1035 binary encoder and decoder (`POST` with `Content-Type: application/dns-message` and DNS transaction ID `0` per RFC 8484 §4.1), so it works with any compliant DoH resolver (Cloudflare, Quad9, Google, NextDNS, or a local resolver). Legacy `application/dns-json` remains available via `DOH_FORMAT=json`.

`A` and `AAAA` queries run concurrently with `Promise.allSettled`. Valid answers sit in a bounded LRU map (`DNS_CACHE_MAX_ENTRIES`) using each record's DNS TTL clamped to `[DNS_CACHE_MIN_TTL_MS, DNS_CACHE_TTL_MS]`.

### 4. Passive TLS `ClientHello` SNI and ECH inspection

When `SNI_MODE` is `warn` or `enforce` for domain targets:

- Initial client bytes (including any pipelined `head`) buffer up to `16 KB + 5` bytes across TCP segments and multi-record TLS handshakes, covering large post-quantum hybrid `ClientHello` packets (`X25519MLKEM768`).
- The parser extracts extension `0x0000` (`server_name`), rejects duplicate `server_name` extensions or non-ASCII SNI bytes, and structurally validates extension `0xfe0d` (`encrypted_client_hello`) against the RFC 9849 `ECHClientHello` `outer` wire format so empty or forged `0xfe0d` extensions cannot bypass SNI checks.
- Exact SNI matches (`sni === connectHost`) pass first, allowing normal Chrome and Firefox GREASE `0xfe0d` handshakes even under `ECH_POLICY=reject`.
- When SNI does not match and a structurally valid `ECH` outer extension is present, `ECH_POLICY` (`allow`, `warn`, or `reject`) decides whether to allow or drop the tunnel.
- When allowed, the exact original buffered bytes go straight to upstream before switching to the raw relay.

### 5. Relay lifecycle, half-closure, and rate limiting

The relay manages backpressure explicitly with `.pause()` and `.resume()`, enables `allowHalfOpen` on established tunnel sockets, and propagates `'end'` via `.end()` so one-sided upload closes do not truncate trailing responses.

Traffic caps run in two phases. Before auth and DNS, the proxy checks the per-client token bucket (`RATE_LIMIT_PER_MIN` and `RATE_LIMIT_BURST`, returning `429` with `Retry-After`), `MAX_GLOBAL_CONNS` (`503`), and `MAX_CONNS_PER_CLIENT` (`429`). After DNS resolution, it checks the optional `MAX_CONNS_PER_IP` (`429`) cap. Each acquired lease returns an idempotent `release()` function so duplicate close events cannot corrupt active counts.

On `SIGINT` or `SIGTERM`, `/ready` returns `503`, new `CONNECT` requests receive `503`, idle keep-alive connections close when no tunnels are active, and active tunnels get up to `SHUTDOWN_TIMEOUT_MS` to finish.

## Threat model

| Threat | Status | Mechanism |
|---|---|---|
| SSRF to localhost / RFC 1918 / Cloud IMDS | Mitigated | Numeric RFC 6890 IPv4+IPv6 filter, validate-all, fail-closed DNS |
| IPv6 / alternate IPv4 filter bypasses | Mitigated | 128-bit IPv6 parsing, `::ffff:` unwrap, rejection of hex/octal/dword/shorthand IPv4 |
| DNS rebinding (TOCTOU) | Mitigated | Resolve once, validate all, connect directly to pinned IP |
| Domain ACL trailing-dot / wildcard bypass | Mitigated | Hostname normalization (lowercase, strip single trailing dot) and safe suffix match |
| Arbitrary port tunneling (SSH/SMTP/Redis) | Mitigated | Default `ALLOWED_PORTS=443` |
| Classic domain fronting (`CONNECT` != SNI) | Mitigated | `SNI_MODE=enforce` passive ClientHello check |
| Basic auth timing side-channel | Mitigated | SHA-256 digest comparison via `crypto.timingSafeEqual` |
| Socket/FD exhaustion & connection storms | Mitigated | Global cap, per-client concurrency, token bucket, and connect/idle timeouts |
| ECH domain hiding (encrypted inner SNI) | Partial | Detected via `0xfe0d`; set `ECH_POLICY=reject` if policy requires |
| Plaintext content / malware inspection | Out of scope | End-to-end TLS is never decrypted |
| Anonymity / traffic analysis resistance | Out of scope | Single-hop proxy; use Tor or a VPN for anonymity |
| Volumetric L3/L4 DDoS | Out of scope | Put a network firewall or cloud WAF ahead of the proxy |

## HTTP endpoints and status codes

- `GET /health`: `200 ok` (liveness probe)
- `GET /ready`: `200 ready` or `503 draining` (readiness probe)
- `GET /metrics`: Prometheus exposition format (`METRICS_ENABLED=1`)
- Other non-`CONNECT` requests: `405 Method Not Allowed`

`CONNECT` error responses:

- `400 Bad Request`: malformed authority-form target or obfuscated IP literal
- `403 Forbidden`: disallowed port, denied domain, or RFC 6890 blocked IP
- `407 Proxy Authentication Required`: missing or invalid `Proxy-Authorization`
- `429 Too Many Requests`: per-client token bucket or per-client/per-IP concurrency limit hit
- `502 Bad Gateway`: DNS failure, empty DNS answer, or upstream connect failure/timeout
- `503 Service Unavailable`: global connection cap reached or server draining

## Prometheus metrics

| Metric | Type | Labels |
|---|---|---|
| `swp_tunnels_active` | gauge | — |
| `swp_tunnels_total` | counter | `outcome` (`ok`, `auth_failed`, `bad_request`, `policy_blocked`, `ssrf_blocked`, `rate_limited`, `sni_blocked`, `dns_failed`, `upstream_failed`, `draining`) |
| `swp_bytes_transferred_total` | counter | `direction` (`client_to_upstream`, `upstream_to_client`) |
| `swp_dns_lookups_total` | counter | `result` (`literal`, `cache_hit`, `doh_ok`, `system_ok`, `error`) |
| `swp_sni_inspections_total` | counter | `result` (`match`, `mismatch`, `ech_allowed`, `ech_rejected`, `non_tls`, `missing`) |
| `swp_uptime_seconds` | gauge | — |

## Testing

```bash
npm run typecheck   # strict TypeScript check
npm test            # offline unit + end-to-end integration tests (node:test)
npm run build       # compile to dist/
```

All automated tests run offline against local mock TCP targets and a local mock RFC 8484 binary DoH server (`port 0`), requiring no external network access.
