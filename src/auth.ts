import crypto from 'node:crypto';
import type http from 'node:http';

export interface Authenticator {
  readonly required: boolean;
  verify(req: http.IncomingMessage): boolean;
}

const MAX_AUTH_HEADER_BYTES = 4096;

function sha256(value: string): Buffer {
  return crypto.createHash('sha256').update(value, 'utf8').digest();
}

/**
 * Timing-safe RFC 7617 Basic proxy authentication.
 * Caps header size before Base64 decoding/hashing and compares SHA-256 digests
 * so credential lengths are never leaked via timing.
 */
export function createAuthenticator(
  credentials: { user: string; pass: string } | null
): Authenticator {
  if (!credentials) {
    return {
      required: false,
      verify: () => true,
    };
  }

  const expectedUserHash = sha256(credentials.user);
  const expectedPassHash = sha256(credentials.pass);

  return {
    required: true,
    verify(req: http.IncomingMessage): boolean {
      const hdr = req.headers['proxy-authorization'];
      if (!hdr || Array.isArray(hdr)) return false;
      if (hdr.length > MAX_AUTH_HEADER_BYTES) return false;

      const trimmed = hdr.trim();
      const match = /^basic[ \t]+([A-Za-z0-9+/]+={0,2})$/i.exec(trimmed);
      if (!match) return false;

      const encoded = match[1];
      if (encoded.length % 4 !== 0) return false;

      const decoded = Buffer.from(encoded, 'base64').toString('utf8');
      const sep = decoded.indexOf(':');
      if (sep < 0) return false;

      const userHash = sha256(decoded.slice(0, sep));
      const passHash = sha256(decoded.slice(sep + 1));

      // Evaluate both before combining so short-circuiting doesn't leak which side matched
      const userOk = crypto.timingSafeEqual(userHash, expectedUserHash);
      const passOk = crypto.timingSafeEqual(passHash, expectedPassHash);
      return userOk && passOk;
    },
  };
}
