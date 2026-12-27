# Setup

How to get the proxy running locally before you break your own network settings.

## Quick start

```bash
# 1. Install dependencies
npm install

# 2. Generate local TLS cert (optional, for HTTPS proxy mode)
mkcert -install && mkcert 127.0.0.1
# or: openssl req -x509 -newkey rsa:2048 -nodes -keyout 127.0.0.1-key.pem -out 127.0.0.1.pem -days 365 -subj "/CN=127.0.0.1"

# 3. Create .env (or use the included one)
cp .env.example .env  # if you have .env.example, otherwise create .env

# 4. Run the proxy
npm run dev

# 5. Test health endpoint
curl -v https://127.0.0.1:8443/health --insecure

# 6. Test proxy (with auth)
curl -v --proxy https://127.0.0.1:8443 --proxy-user myuser:mypassword --proxy-insecure https://example.com
```

## Configuration (`.env`)

Every setting is optional. Leave them out and you get the defaults below, including placeholder credentials you should probably change if anyone else touches your machine.

```bash
# Network
HOST=127.0.0.1           # bind address (local-only by default)
PORT=8443                # listen port (8080 for HTTP, 8443 for HTTPS)

# TLS (enables HTTPS proxy mode when both are set)
PROXY_TLS_CERT=./127.0.0.1.pem
PROXY_TLS_KEY=./127.0.0.1-key.pem

# Auth (enables Basic auth when both are set)
PROXY_USER=myuser
PROXY_PASS=mypassword

# DNS-over-HTTPS
DOH_ENABLED=1            # 1=on, 0=use system DNS
DOH_URL=https://cloudflare-dns.com/dns-query
DOH_TIMEOUT_MS=3000
DNS_CACHE_TTL_MS=60000

# Security
BLOCK_PRIVATE=1          # 1=block RFC1918/loopback/etc, 0=allow all

# Limits
CONNECT_TIMEOUT_MS=10000      # max time to establish upstream connection
IDLE_TIMEOUT_MS=120000        # max idle time before closing tunnel
MAX_CONNS_PER_IP=50           # per-destination IP connection cap
```

## Testing

Verify the proxy works with `curl` before blaming your browser.

```bash
# Health check (no auth required)
curl -v https://127.0.0.1:8443/health --insecure

# Proxy with auth (HTTPS mode)
curl -v --proxy https://127.0.0.1:8443 \
  --proxy-user myuser:mypassword \
  --proxy-insecure \
  https://example.com

# HTTP proxy mode (no TLS to proxy, but still tunnels HTTPS sites)
# In .env: comment out PROXY_TLS_CERT/KEY, set PORT=8080
curl -v -x http://127.0.0.1:8080 --proxy-user myuser:mypassword https://example.com

# Test private IP blocking (should get 403)
curl -v --proxy https://127.0.0.1:8443 \
  --proxy-user myuser:mypassword \
  --proxy-insecure \
  https://127.0.0.1/

# Test rate-limit (fires 60 parallel requests, some should 429)
for i in {1..60}; do
  curl -s --proxy https://127.0.0.1:8443 \
    --proxy-user myuser:mypassword \
    --proxy-insecure \
    https://example.com &
done
wait
```

## Browser setup

If you insist on pointing a real browser at a learning project:

1. Firefox: Settings → Network → Connection Settings → Manual proxy
   - HTTPS Proxy: `127.0.0.1`, Port: `8443`
   - Check "Use this proxy for all protocols"
   - Expect a credentials prompt on the first request

2. Chrome/Edge: configure your system proxy, or launch with `--proxy-server=https://127.0.0.1:8443`

3. macOS/Linux (environment variables):
   ```bash
   # Set
   export https_proxy=https://myuser:mypassword@127.0.0.1:8443
   # Unset
   unset https_proxy
   ```
