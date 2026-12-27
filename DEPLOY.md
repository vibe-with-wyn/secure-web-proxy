# Self-hosting on a VPS

Running this proxy on `127.0.0.1` protects local apps from SSRF, but it does not mask your IP address. If you want your traffic to exit from a remote server you control, deploy it on a VPS with real TLS certificates, random credentials, and firewall rules.

This setup is meant for personal or small-team use as an HTTPS `CONNECT` exit proxy. If you only want a personal VPN for public Wi-Fi, WireGuard, Tailscale, or `ssh -D` is simpler and covers all TCP and UDP traffic. If you need multi-tenant proxy infrastructure at high throughput, use Envoy, Squid, Caddy `forwardproxy`, or Stripe Smokescreen instead.

## Prerequisites

- A Linux VPS (Ubuntu or Debian) with a public IPv4 or IPv6 address
- A domain or subdomain pointed at the VPS (for example, `proxy.yourdomain.com`)
- Docker (or Node.js >= 20) and `ufw` (or your cloud provider's security group)

## 1. Issue a TLS certificate with Let's Encrypt

Do not expose Basic auth without real TLS. Self-signed certs invite interception and constant browser warnings.

```bash
sudo apt update && sudo apt install -y certbot
sudo certbot certonly --standalone -d proxy.yourdomain.com
```

Certbot writes the files here:

- Cert: `/etc/letsencrypt/live/proxy.yourdomain.com/fullchain.pem`
- Key: `/etc/letsencrypt/live/proxy.yourdomain.com/privkey.pem`

Port `80` needs to be open during standalone issuance and renewal, or you can use Certbot's DNS-01 challenge so port `80` stays closed.

## 2. Create a hardened `.env`

Generate random credentials instead of reusing a human password:

```bash
openssl rand -hex 12    # PROXY_USER
openssl rand -base64 32 # PROXY_PASS
```

Create `/opt/secure-web-proxy/.env` and restrict it with `chmod 600`:

```bash
HOST=0.0.0.0
PORT=8443

# Real Let's Encrypt certificate (mandatory for public deployment)
PROXY_TLS_CERT=/etc/letsencrypt/live/proxy.yourdomain.com/fullchain.pem
PROXY_TLS_KEY=/etc/letsencrypt/live/proxy.yourdomain.com/privkey.pem

# Strong random credentials
PROXY_USER=replace_with_random_user
PROXY_PASS=replace_with_long_random_pass

# Encrypted RFC 8484 DoH (swap to Quad9/NextDNS/custom resolver if preferred)
DOH_ENABLED=1
DOH_URL=https://cloudflare-dns.com/dns-query
DOH_FORMAT=wire

# SSRF & tunnel hardening
BLOCK_PRIVATE=1
STRICT_AUTHORITY=1
ALLOWED_PORTS=443
SNI_MODE=enforce
ECH_POLICY=allow

# Resource caps (prevents abuse / FD exhaustion)
MAX_GLOBAL_CONNS=500
MAX_CONNS_PER_CLIENT=50
MAX_CONNS_PER_IP=30
RATE_LIMIT_PER_MIN=300
RATE_LIMIT_BURST=60
CONNECT_TIMEOUT_MS=10000
IDLE_TIMEOUT_MS=120000

# Do NOT expose /metrics to the public internet
METRICS_ENABLED=0
LOG_LEVEL=info
```

## 3. Lock down the firewall

Scanners probe the whole IPv4 space for open proxies constantly. Restrict port `8443` to your own IP whenever you can.

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow OpenSSH

# Best option: allow only your home/office IP
sudo ufw allow from YOUR_IP_ADDRESS to any port 8443 proto tcp

# Or, if you travel on dynamic IPs (relies on TLS + strong Basic auth + rate limits):
# sudo ufw allow 8443/tcp

sudo ufw enable
sudo ufw status verbose
```

## 4. Run the proxy

### Option A: Docker (recommended)

```bash
cd /opt/secure-web-proxy
docker build -t secure-web-proxy .

docker run -d \
  --name secure-web-proxy \
  --restart unless-stopped \
  --read-only \
  --cap-drop ALL \
  -p 8443:8443 \
  --env-file /opt/secure-web-proxy/.env \
  -v /etc/letsencrypt:/etc/letsencrypt:ro \
  -e PROXY_TLS_CERT=/etc/letsencrypt/live/proxy.yourdomain.com/fullchain.pem \
  -e PROXY_TLS_KEY=/etc/letsencrypt/live/proxy.yourdomain.com/privkey.pem \
  secure-web-proxy
```

Check permissions on `/etc/letsencrypt/archive` and `/etc/letsencrypt/live` so the container's non-root `proxy` user can read the certs, or have a Certbot deploy hook copy renewed certs into a local `certs/` folder readable by UID 1000.

### Option B: `systemd` (Node.js directly)

```bash
cd /opt/secure-web-proxy
npm ci && npm run build
```

Create `/etc/systemd/system/secure-web-proxy.service`:

```ini
[Unit]
Description=Secure Web Proxy (HTTPS CONNECT Egress Gateway)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/secure-web-proxy
EnvironmentFile=/opt/secure-web-proxy/.env
ExecStart=/usr/bin/node /opt/secure-web-proxy/dist/index.js
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
LimitNOFILE=65536
TimeoutStopSec=15

[Install]
WantedBy=multi-user.target
```

Enable and start the service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now secure-web-proxy
sudo journalctl -u secure-web-proxy -f
```

## 5. Reload after certificate renewal

Add a Certbot deploy hook at `/etc/letsencrypt/renewal-hooks/deploy/reload-swp.sh` and make it executable (`chmod +x`):

```bash
#!/usr/bin/env bash
set -euo pipefail
# For Docker:
docker restart secure-web-proxy || true
# Or for systemd:
# systemctl restart secure-web-proxy || true
```

## 6. Verify from your local machine

```bash
# 1. Confirm your traffic exits via the VPS IP (no --proxy-insecure needed with Let's Encrypt!)
curl --proxy https://proxy.yourdomain.com:8443 \
  --proxy-user "YOUR_USER:YOUR_PASS" \
  https://ifconfig.me

# 2. Confirm unauthenticated access is rejected (expect 407)
curl -i --proxy https://proxy.yourdomain.com:8443 https://example.com

# 3. Confirm cloud metadata SSRF is blocked (expect 403)
curl -i --proxy https://proxy.yourdomain.com:8443 \
  --proxy-user "YOUR_USER:YOUR_PASS" \
  https://169.254.169.254/

# 4. Confirm /metrics is disabled publicly (expect 405)
curl -i https://proxy.yourdomain.com:8443/metrics
```

## Connecting from browsers and shells

- Firefox: Settings → Network → Connection Settings → Manual proxy → HTTPS Proxy `proxy.yourdomain.com`, Port `8443`, check "Use this proxy for all protocols".
- Chrome/Edge: launch with `--proxy-server="https://proxy.yourdomain.com:8443"`, or use a proxy extension such as FoxyProxy or SwitchyOmega.
- Shell / CLI tools:
  ```bash
  export https_proxy="https://YOUR_USER:YOUR_PASS@proxy.yourdomain.com:8443"
  ```
