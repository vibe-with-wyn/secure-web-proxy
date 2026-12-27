# Local setup

How to run, configure, and test the proxy on your own machine or inside a private Docker network (for example, sandboxing a local backend app, scraper, or AI agent). Running it locally checks and filters outbound traffic, but it does not mask your IP. If you want a remote exit proxy on a VPS, see [DEPLOY.md](DEPLOY.md).

## Quick start

```bash
# 1. Install dependencies (Node.js >= 20 required)
npm install

# 2. Run the offline unit + integration test suite
npm test

# 3. Generate a local TLS cert (optional, for HTTPS proxy mode)
mkcert -install && mkcert 127.0.0.1
# or with OpenSSL:
# openssl req -x509 -newkey rsa:2048 -nodes -keyout 127.0.0.1-key.pem -out 127.0.0.1.pem -days 365 -subj "/CN=127.0.0.1"

# 4. Copy the example config
cp .env.example .env

# 5. Start the proxy in dev mode
npm run dev

# 6. Check health, readiness, and Prometheus metrics
curl -sk https://127.0.0.1:8443/health
curl -sk https://127.0.0.1:8443/ready
curl -sk https://127.0.0.1:8443/metrics

# 7. Test tunneling through the proxy
curl -v --proxy https://127.0.0.1:8443 \
  --proxy-user myuser:mypassword \
  --proxy-insecure \
  https://example.com
```

## Build and run without `tsx`

```bash
npm run typecheck
npm run build
npm start
```

## Run in Docker (local sidecar or sandbox)

Use this to keep a local app, scraper, or AI agent on the public web while blocking localhost, your LAN, and cloud metadata ranges.

```bash
docker build -t secure-web-proxy .
docker run --rm -p 127.0.0.1:8080:8080 \
  -e PROXY_USER=myuser \
  -e PROXY_PASS=mypassword \
  -e SNI_MODE=enforce \
  secure-web-proxy
```

## Configuration (`.env`)

Every setting is optional. Bad values fail fast on startup instead of silently turning into `NaN`.

```bash
# Network
HOST=127.0.0.1
PORT=8443                     # defaults to 8443 with TLS, 8080 without

# TLS (both required together to enable HTTPS proxy mode)
PROXY_TLS_CERT=./127.0.0.1.pem
PROXY_TLS_KEY=./127.0.0.1-key.pem

# Basic auth (both required together; change these before sharing the machine)
PROXY_USER=myuser
PROXY_PASS=mypassword

# DNS-over-HTTPS (RFC 8484 binary wire format by default)
DOH_ENABLED=1                 # 1=DoH, 0=system DNS (SSRF blocking still enforced)
DOH_URL=https://cloudflare-dns.com/dns-query
DOH_FORMAT=wire               # wire (RFC 8484) | json (legacy Cloudflare/Google JSON)
DOH_TIMEOUT_MS=3000
DNS_CACHE_TTL_MS=60000        # max cache TTL cap
DNS_CACHE_MIN_TTL_MS=5000     # min cache TTL floor
DNS_CACHE_MAX_ENTRIES=2000    # LRU entry cap

# SSRF & destination ACLs
BLOCK_PRIVATE=1               # 1=block RFC 6890 non-global IPs, 0=allow all
STRICT_AUTHORITY=1            # 1=require explicit host:port per RFC 9110
ALLOWED_PORTS=443             # comma-separated ports or "*"
# ALLOW_DOMAINS=*.github.com,api.stripe.com
# DENY_DOMAINS=evil.example,*.tracker.test

# Passive TLS ClientHello SNI inspection
SNI_MODE=off                  # off | warn | enforce
ECH_POLICY=allow              # allow | warn | reject (Encrypted ClientHello)
SNI_TIMEOUT_MS=5000

# Limits & timeouts
MAX_GLOBAL_CONNS=1000
MAX_CONNS_PER_CLIENT=100
MAX_CONNS_PER_IP=50           # 0 disables per-destination cap
RATE_LIMIT_PER_MIN=300        # per-client token bucket; 0 disables
RATE_LIMIT_BURST=60
CONNECT_TIMEOUT_MS=10000
IDLE_TIMEOUT_MS=120000
SHUTDOWN_TIMEOUT_MS=10000

# Telemetry
METRICS_ENABLED=1             # set 0 when exposing proxy publicly
LOG_LEVEL=info                # silent | error | info | debug
```

## Manual curl checks

```bash
# Auth check without credentials (expect 407)
curl -v --proxy https://127.0.0.1:8443 --proxy-insecure https://example.com

# Private IPv4 SSRF check (expect 403)
curl -v --proxy https://127.0.0.1:8443 \
  --proxy-user myuser:mypassword \
  --proxy-insecure \
  https://169.254.169.254/

# IPv4-mapped IPv6 bypass check (expect 403)
curl -v --proxy https://127.0.0.1:8443 \
  --proxy-user myuser:mypassword \
  --proxy-insecure \
  "https://[::ffff:127.0.0.1]/"

# Disallowed port check (expect 403 with default ALLOWED_PORTS=443)
curl -v --proxy https://127.0.0.1:8443 \
  --proxy-user myuser:mypassword \
  --proxy-insecure \
  https://example.com:22/

# HTTP proxy mode (comment out PROXY_TLS_CERT/KEY and set PORT=8080 in .env)
curl -v -x http://127.0.0.1:8080 --proxy-user myuser:mypassword https://example.com
```

## Browser and shell usage

1. Firefox: Settings → Network → Connection Settings → Manual proxy
   - HTTPS Proxy: `127.0.0.1`, Port: `8443`
   - Check "Use this proxy for all protocols"
   - Expect a credentials prompt on the first request

2. Chrome/Edge: configure your system proxy, or launch with `--proxy-server=https://127.0.0.1:8443`

3. macOS/Linux shell:
   ```bash
   export https_proxy=https://myuser:mypassword@127.0.0.1:8443
   unset https_proxy
   ```
