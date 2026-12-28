/**
 * Passive TLS ClientHello parser (RFC 6066 / RFC 8446 / RFC 9849 ECH).
 * Extracts Server Name Indication (SNI, ext 0x0000) and structurally validates
 * Encrypted ClientHello outer extensions (ECH, ext 0xfe0d) without decrypting
 * or modifying the TLS byte stream.
 *
 * Handles TCP segmentation (including large post-quantum hybrid ClientHello packets
 * > 1460 bytes) and multi-record TLS handshake fragmentation up to MAX_SNI_INSPECT_BYTES.
 */

export const MAX_SNI_INSPECT_BYTES = 16 * 1024 + 5;

const TLS_RECORD_HANDSHAKE = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO = 0x01;
const EXT_SERVER_NAME = 0x0000;
const EXT_ECH = 0xfe0d;

export type ClientHelloResult =
  | { status: 'need_more' }
  | { status: 'not_tls' }
  | { status: 'too_large' }
  | { status: 'ok'; sni: string | null; hasEch: boolean };

/**
 * Validates the wire structure of an RFC 9849 ECHClientHello `outer` extension:
 *   type (1B == 0x00) | kdf_id (2B) | aead_id (2B) | config_id (1B) |
 *   enc_len (2B) | enc (enc_len B) | payload_len (2B) | payload (payload_len B >= 1)
 *
 * Prevents trivial bypasses using empty or garbage 0xfe0d extensions.
 */
function isValidOuterEchExtension(buf: Buffer, start: number, extLen: number): boolean {
  if (extLen < 11) return false; // 1 + 2 + 2 + 1 + 2 + 0 + 2 + >=1
  const end = start + extLen;
  if (buf[start] !== 0x00) return false; // ECHClientHelloType.outer = 0

  const kdfId = buf.readUInt16BE(start + 1);
  const aeadId = buf.readUInt16BE(start + 3);
  if (kdfId === 0 || aeadId === 0) return false;

  const encLen = buf.readUInt16BE(start + 6);
  const payloadLenOffset = start + 8 + encLen;
  if (payloadLenOffset + 2 > end) return false;

  const payloadLen = buf.readUInt16BE(payloadLenOffset);
  if (payloadLen < 1) return false;

  return payloadLenOffset + 2 + payloadLen === end;
}

export function parseClientHello(buf: Buffer): ClientHelloResult {
  if (buf.length === 0) return { status: 'need_more' };
  if (buf[0] !== TLS_RECORD_HANDSHAKE) return { status: 'not_tls' };
  if (buf.length < 5) return { status: 'need_more' };

  // Validate legacy TLS record version (0x0300..0x0304)
  if (buf[1] !== 0x03 || buf[2] > 0x04) return { status: 'not_tls' };

  // Reassemble handshake payload across one or more TLS Handshake records
  const handshakeChunks: Buffer[] = [];
  let handshakeBytes = 0;
  let expectedHandshakeTotal: number | null = null;
  let offset = 0;

  while (offset < buf.length) {
    if (offset + 5 > buf.length) {
      return { status: 'need_more' };
    }
    if (buf[offset] !== TLS_RECORD_HANDSHAKE) {
      return { status: 'not_tls' };
    }
    if (buf[offset + 1] !== 0x03 || buf[offset + 2] > 0x04) {
      return { status: 'not_tls' };
    }

    const recordLen = buf.readUInt16BE(offset + 3);
    if (recordLen === 0 || recordLen > 16384) {
      return { status: 'not_tls' };
    }
    if (offset + 5 + recordLen > MAX_SNI_INSPECT_BYTES) {
      return { status: 'too_large' };
    }
    if (offset + 5 + recordLen > buf.length) {
      return { status: 'need_more' };
    }

    const payload = buf.subarray(offset + 5, offset + 5 + recordLen);
    handshakeChunks.push(payload);
    handshakeBytes += payload.length;
    offset += 5 + recordLen;

    if (expectedHandshakeTotal === null && handshakeBytes >= 4) {
      const combinedHead =
        handshakeChunks.length === 1 ? handshakeChunks[0] : Buffer.concat(handshakeChunks);
      if (combinedHead[0] !== TLS_HANDSHAKE_CLIENT_HELLO) {
        return { status: 'not_tls' };
      }
      const hsLen = (combinedHead[1] << 16) | (combinedHead[2] << 8) | combinedHead[3];
      expectedHandshakeTotal = 4 + hsLen;
      if (expectedHandshakeTotal > MAX_SNI_INSPECT_BYTES) {
        return { status: 'too_large' };
      }
    }

    if (expectedHandshakeTotal !== null && handshakeBytes >= expectedHandshakeTotal) {
      break;
    }
  }

  if (expectedHandshakeTotal === null || handshakeBytes < expectedHandshakeTotal) {
    return { status: 'need_more' };
  }

  const hs =
    handshakeChunks.length === 1 ? handshakeChunks[0] : Buffer.concat(handshakeChunks);

  // ClientHello structure inside handshake payload (after 4-byte handshake header):
  //   client_version: 2 bytes
  //   random: 32 bytes
  //   session_id: 1-byte len + bytes
  //   cipher_suites: 2-byte len + bytes
  //   compression_methods: 1-byte len + bytes
  //   extensions: 2-byte len + entries
  let pos = 4;
  const end = expectedHandshakeTotal;

  // version (2) + random (32)
  if (pos + 34 > end) return { status: 'not_tls' };
  pos += 34;

  // session_id
  if (pos + 1 > end) return { status: 'not_tls' };
  const sessionIdLen = hs[pos++];
  if (pos + sessionIdLen > end) return { status: 'not_tls' };
  pos += sessionIdLen;

  // cipher_suites
  if (pos + 2 > end) return { status: 'not_tls' };
  const cipherSuitesLen = hs.readUInt16BE(pos);
  pos += 2;
  if (cipherSuitesLen < 2 || pos + cipherSuitesLen > end) return { status: 'not_tls' };
  pos += cipherSuitesLen;

  // compression_methods
  if (pos + 1 > end) return { status: 'not_tls' };
  const compLen = hs[pos++];
  if (compLen < 1 || pos + compLen > end) return { status: 'not_tls' };
  pos += compLen;

  // Extensions are optional in older TLS versions
  if (pos === end) {
    return { status: 'ok', sni: null, hasEch: false };
  }

  if (pos + 2 > end) return { status: 'not_tls' };
  const extensionsLen = hs.readUInt16BE(pos);
  pos += 2;
  if (pos + extensionsLen > end) return { status: 'not_tls' };

  const extEnd = pos + extensionsLen;
  let sni: string | null = null;
  let sawSniExt = false;
  let hasEch = false;

  while (pos + 4 <= extEnd) {
    const extType = hs.readUInt16BE(pos);
    const extLen = hs.readUInt16BE(pos + 2);
    pos += 4;
    if (pos + extLen > extEnd) return { status: 'not_tls' };

    if (extType === EXT_SERVER_NAME && extLen >= 2) {
      if (sawSniExt) return { status: 'not_tls' }; // reject duplicate SNI extension (parser differential)
      sawSniExt = true;

      const listLen = hs.readUInt16BE(pos);
      let sPos = pos + 2;
      const sEnd = Math.min(pos + extLen, sPos + listLen);
      while (sPos + 3 <= sEnd) {
        const nameType = hs[sPos];
        const nameLen = hs.readUInt16BE(sPos + 1);
        sPos += 3;
        if (sPos + nameLen > sEnd) break;
        if (nameType === 0 && nameLen > 0) {
          const rawBytes = hs.subarray(sPos, sPos + nameLen);
          // Reject non-ASCII high-bit bytes (Buffer.toString('ascii') silently strips bit 7)
          for (let i = 0; i < rawBytes.length; i++) {
            if (rawBytes[i] > 0x7f || rawBytes[i] < 0x20) return { status: 'not_tls' };
          }
          sni = rawBytes.toString('latin1').toLowerCase().replace(/\.$/, '');
          break;
        }
        sPos += nameLen;
      }
    } else if (extType === EXT_ECH) {
      if (isValidOuterEchExtension(hs, pos, extLen)) {
        hasEch = true;
      }
    }

    pos += extLen;
  }

  return { status: 'ok', sni, hasEch };
}
