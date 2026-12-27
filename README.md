# Secure Web Proxy

An HTTPS forward proxy built from scratch in TypeScript because reading RFCs sounded easier than installing a real proxy. It covers HTTP CONNECT tunneling, optional client-to-proxy TLS, Basic auth, DNS-over-HTTPS, private IP blocking, and per-IP rate limiting.

See [SETUP.md](SETUP.md) to run and test it locally, and [DOCS.md](DOCS.md) for the protocol breakdown.

## Why this exists

To see how an HTTPS proxy works without hiding behind nginx or Squid. Client traffic uses TLS to the proxy and TLS again to the destination, DNS lookups go over HTTPS instead of leaking in plaintext, private IPs get blocked to stop SSRF, and requests require auth before going anywhere.

## What it does

- HTTP CONNECT tunneling (RFC 7231)
- Optional TLS between client and proxy
- Basic auth (RFC 7617)
- DNS-over-HTTPS with 60s caching via Cloudflare's JSON API
- Private IP blocking (RFC 1918, loopback, link-local, multicast, and reserved ranges)
- Per-destination IP connection rate limiting
- Configurable connect and idle timeouts

## How it works

1. The client sends `CONNECT example.com:443`. Once auth passes, the proxy opens a TCP connection to the destination, replies `200 Connection Established`, and pipes bytes blindly in both directions. End-to-end TLS stays intact because the proxy has no business reading your traffic.
2. Hostnames resolve over HTTPS using Cloudflare's JSON API. It skips RFC 8484 wire format because JSON is simpler and this is a learning repo. Results stay cached in memory for 60s.
3. After resolution, the proxy checks the IP against RFC 1918, loopback, link-local, multicast, and reserved ranges. Hit one and you get a `403`.
4. The proxy counts active connections per destination IP. Go over the cap and you get a `429`.
5. Upstream connections time out after 10s. Idle tunnels get closed after 120s of silence.

## What it doesn't do

Do not run this in production unless you want to learn incident response next.

- No plain HTTP proxy support; it only handles `CONNECT` for HTTPS tunneling
- No SNI inspection or filtering
- No logging or metrics (if something breaks, good luck)
- Single-process only, no clustering
- In-memory state only, so restarting wipes the DNS cache and connection counts
- No monitoring, graceful shutdown, or error recovery

## Security warnings

- It binds to `HOST=127.0.0.1` by default for a reason. Do not expose it to the internet without hardening it first.
- Self-signed certs are for local dev only. Let's Encrypt ("Step 6") was never implemented, so sort out real certificates if you ignore the warning above.
- Basic auth sends credentials in Base64, which is encoding, not encryption. Use it over TLS or stop pretending it is secure.
- No request logging means no audit trail.

## License and credits

Licensed under the MIT License. See [LICENSE](LICENSE).

Built for learning using Node.js built-ins (`http`, `https`, `net`), `dotenv` for config, and TypeScript.
