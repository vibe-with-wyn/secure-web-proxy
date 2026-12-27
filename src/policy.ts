import { ProxyConfig } from './config';
import { isIpLiteral, looksLikeAlternativeIPv4, parseIPv6 } from './ip';

export interface ParsedAuthority {
  host: string;
  port: number;
  isIpLiteral: boolean;
}

export type PolicyDecision =
  | { allowed: true }
  | { allowed: false; status: 400 | 403; reason: string };

/**
 * Normalizes a DNS hostname: lowercases and strips at most one trailing dot
 * (preventing trailing-dot ACL bypasses like "blocked.com.").
 */
export function normalizeHostname(raw: string): string | null {
  if (!raw || raw.length > 254) return null;
  let host = raw.toLowerCase();
  if (host.endsWith('.')) {
    host = host.slice(0, -1);
  }
  if (!host || host.length > 253) return null;

  const labels = host.split('.');
  for (const label of labels) {
    if (label.length < 1 || label.length > 63) return null;
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return null;
  }
  return host;
}

function parsePortStrict(portStr: string): number | null {
  if (!/^[1-9]\d{0,4}$/.test(portStr)) return null;
  const port = Number(portStr);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) return null;
  return port;
}

/**
 * Strict RFC 9110 §9.3.6 authority-form parser ("host:port" or "[ipv6]:port").
 * Rejects userinfo ("@"), paths, backslashes, whitespace, alternative IPv4 encodings,
 * invalid ports, and unbracketed IPv6 literals.
 */
export function parseConnectAuthority(
  authority: string,
  strict = true
): ParsedAuthority | null {
  if (!authority || authority.length > 300) return null;
  if (/[\s@/\\?#]/.test(authority)) return null;

  // Bracketed IPv6: [addr]:port
  if (authority.startsWith('[')) {
    const closeIdx = authority.indexOf(']');
    if (closeIdx === -1) return null;
    const ipv6Raw = authority.slice(1, closeIdx);
    const rest = authority.slice(closeIdx + 1);

    let port: number;
    if (rest === '') {
      if (strict) return null;
      port = 443;
    } else if (rest.startsWith(':')) {
      const parsedPort = parsePortStrict(rest.slice(1));
      if (parsedPort === null) return null;
      port = parsedPort;
    } else {
      return null;
    }

    if (parseIPv6(ipv6Raw) === null) return null;
    return { host: ipv6Raw.toLowerCase(), port, isIpLiteral: true };
  }

  // Reject any leftover brackets
  if (authority.includes('[') || authority.includes(']')) return null;

  const colonIdx = authority.indexOf(':');
  let rawHost: string;
  let port: number;

  if (colonIdx === -1) {
    if (strict) return null;
    rawHost = authority;
    port = 443;
  } else {
    // Reject multiple colons outside brackets
    if (authority.indexOf(':', colonIdx + 1) !== -1) return null;
    rawHost = authority.slice(0, colonIdx);
    const parsedPort = parsePortStrict(authority.slice(colonIdx + 1));
    if (parsedPort === null) return null;
    port = parsedPort;
  }

  if (!rawHost) return null;

  // Canonical IPv4 literal
  if (isIpLiteral(rawHost) === 4) {
    return { host: rawHost, port, isIpLiteral: true };
  }

  // Reject obfuscated IPv4 encodings (dword, hex, octal, shorthand)
  if (looksLikeAlternativeIPv4(rawHost)) {
    return null;
  }

  const normalized = normalizeHostname(rawHost);
  if (!normalized) return null;

  return { host: normalized, port, isIpLiteral: false };
}

/**
 * Matches a normalized host against an exact domain or "*.domain.tld" wildcard rule.
 * Wildcard "*.example.com" matches subdomains ("a.example.com", "a.b.example.com")
 * and does NOT match "example.com" or "notexample.com".
 */
export function matchesDomainRule(host: string, rawRule: string): boolean {
  const target = host.toLowerCase().replace(/\.$/, '');
  const rule = rawRule.trim().toLowerCase().replace(/\.$/, '');
  if (!rule) return false;

  if (rule.startsWith('*.')) {
    const suffix = rule.slice(1); // ".example.com"
    return target.length > suffix.length && target.endsWith(suffix);
  }
  return target === rule;
}

export function evaluateDestinationPolicy(
  target: ParsedAuthority,
  config: Pick<ProxyConfig, 'allowedPorts' | 'allowDomains' | 'denyDomains'>
): PolicyDecision {
  if (config.allowedPorts !== 'all' && !config.allowedPorts.has(target.port)) {
    return { allowed: false, status: 403, reason: 'port_not_allowed' };
  }

  // Explicit deny always takes precedence
  for (const rule of config.denyDomains) {
    if (matchesDomainRule(target.host, rule)) {
      return { allowed: false, status: 403, reason: 'domain_denied' };
    }
  }

  // Allowlist mode: default-deny anything not matching
  if (config.allowDomains.length > 0) {
    const matched = config.allowDomains.some((rule) => matchesDomainRule(target.host, rule));
    if (!matched) {
      return { allowed: false, status: 403, reason: 'domain_not_allowed' };
    }
  }

  return { allowed: true };
}
