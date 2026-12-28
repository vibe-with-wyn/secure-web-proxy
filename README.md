# Secure Web Proxy

An SSRF-hardened HTTPS `CONNECT` egress proxy written in TypeScript using Node.js built-ins and `dotenv`. It works like a small, single-process version of Stripe's Smokescreen: route untrusted outbound requests through one choke point so they cannot hit localhost, your LAN, or cloud metadata APIs.

- Local setup, Docker sandbox, and curl checks: [SETUP.md](SETUP.md)
- Self-hosting on a VPS (Let's Encrypt, firewall, Docker/systemd): [DEPLOY.md](DEPLOY.md)
- Architecture, RFC details, and threat model: [DOCS.md](DOCS.md)

## Purpose and scope

Validating URLs inside app code is a reliable way to lose an SSRF bug bounty. String filters miss `::ffff:127.0.0.1`, `0x7f000001`, trailing dots like `blocked.com.`, and DNS rebinding. Moving outbound checks into a dedicated `CONNECT` proxy keeps the rules in one place, resolves DNS before dialing, pins the verified IP, and leaves end-to-end TLS alone.

Where this actually fits:

- A lightweight egress sidecar for small or medium backend services (webhooks, link previewers, scrapers)
- A local sandbox for AI agents or crawlers so they can reach the public web without touching your local databases, dev servers, or home router
- A personal self-hosted HTTPS proxy on a VPS if you follow [DEPLOY.md](DEPLOY.md)
- A readable TypeScript codebase showing how `CONNECT`, RFC 6890 SSRF blocking, RFC 8484 DoH, and passive SNI/ECH parsing work without heavy frameworks

Where it stops:

- Single-process Node.js. Do not put it in charge of 100k req/s instead of Envoy, Squid, or Smokescreen.
- `CONNECT` tunnels only. Plain HTTP proxying (`GET http://...`) gets `405`.
- No TLS decryption or MITM content inspection.
- No distributed cache or rate-limit state; everything lives in process memory.
- Not a VPN, and running it on `127.0.0.1` does not hide your IP.
- No L3/L4 DDoS protection. Put a real firewall in front of it if you expose a port publicly.

## What it does

- Enforces a strict RFC 9110 `CONNECT` state machine (explicit `host:port` authority, port allowlist defaulting to `443`, no framing headers on `200`, never writes `502` into an already-open TLS stream)
- Parses IPv4 and IPv6 numerically against the RFC 6890 / IANA special-purpose ranges, blocking private networks, loopback, AWS/GCP/Azure/Alibaba metadata ranges, IPv4-mapped IPv6, expanded loopback, NAT64, 6to4, Teredo, zone IDs, and obfuscated IPv4 literals
- Speaks RFC 8484 binary wire-format DoH (`application/dns-message`), with legacy JSON and system DNS fallbacks, parallel `A`/`AAAA` lookups, a bounded TTL-respecting LRU cache, and multi-IP failover
- Fails closed on DNS errors or empty answers and rejects the whole request if any returned IP is non-global
- Optionally peeks at the TLS `ClientHello` SNI (`0x0000`) to catch domain fronting, handling TCP-fragmented post-quantum handshakes and Encrypted ClientHello (`0xfe0d`) without decrypting traffic
- Checks Basic auth in constant time using SHA-256 digests and `crypto.timingSafeEqual`
- Caps traffic with a global tunnel limit, per-client concurrency limit, per-client token bucket, and optional per-destination IP cap
- Supports TCP half-closure, explicit backpressure, idle timeouts, graceful `SIGINT`/`SIGTERM` draining, NDJSON access logs, and Prometheus `/metrics`

## How a request flows

1. Client rate limits (token bucket, global cap, per-client concurrency) and Basic auth run first. Floods get `429` or `503`; bad credentials get `407`.
2. The authority parser requires `host:port`, strips a single trailing dot, rejects obfuscated IPs and userinfo tricks (`good.com@127.0.0.1`), and checks `ALLOWED_PORTS` plus `ALLOW_DOMAINS`/`DENY_DOMAINS`.
3. The resolver queries `A` and `AAAA` in parallel over RFC 8484 DoH (or system DNS when `DOH_ENABLED=0`). Failed or empty lookups return `502`.
4. Every returned IP is checked numerically against RFC 6890. If any IP is non-global, the request gets `403`.
5. The proxy dials the verified IP directly (failing over across verified IPs if the first refuses), replies `200 Connection Established`, optionally inspects the TLS `ClientHello` SNI, and relays bytes with backpressure until both sides close.

## Security reminders

- Default bind is `HOST=127.0.0.1`. Read [DEPLOY.md](DEPLOY.md) before changing it to `0.0.0.0`.
- Basic auth is Base64 encoding, not encryption. Use TLS (`PROXY_TLS_CERT` and `PROXY_TLS_KEY`) whenever traffic crosses an untrusted network.
- Set `METRICS_ENABLED=0` if you expose the proxy publicly so strangers cannot scrape `/metrics`.

## License

MIT License. See [LICENSE](LICENSE).
