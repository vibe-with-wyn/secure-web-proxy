/** Builds a valid synthetic TLS 1.3 ClientHello record for testing SNI / ECH / fragmentation. */
export function buildClientHelloRecord(options: {
  sni?: string;
  includeEch?: boolean;
  paddingBytes?: number;
}): Buffer {
  const extensions: Buffer[] = [];

  if (options.sni) {
    const nameBuf = Buffer.from(options.sni, 'ascii');
    const entry = Buffer.alloc(3 + nameBuf.length);
    entry[0] = 0; // host_name
    entry.writeUInt16BE(nameBuf.length, 1);
    nameBuf.copy(entry, 3);

    const list = Buffer.alloc(2 + entry.length);
    list.writeUInt16BE(entry.length, 0);
    entry.copy(list, 2);

    const ext = Buffer.alloc(4 + list.length);
    ext.writeUInt16BE(0x0000, 0); // server_name
    ext.writeUInt16BE(list.length, 2);
    list.copy(ext, 4);
    extensions.push(ext);
  }

  if (options.includeEch) {
    const payload = Buffer.from([0x00, 0x01, 0x02, 0x03]);
    const ext = Buffer.alloc(4 + payload.length);
    ext.writeUInt16BE(0xfe0d, 0); // encrypted_client_hello
    ext.writeUInt16BE(payload.length, 2);
    payload.copy(ext, 4);
    extensions.push(ext);
  }

  if (options.paddingBytes && options.paddingBytes > 0) {
    const pad = Buffer.alloc(4 + options.paddingBytes);
    pad.writeUInt16BE(0x0015, 0); // padding extension
    pad.writeUInt16BE(options.paddingBytes, 2);
    extensions.push(pad);
  }

  const extAll = Buffer.concat(extensions);
  const extSection =
    extAll.length > 0
      ? Buffer.concat([Buffer.from([(extAll.length >> 8) & 0xff, extAll.length & 0xff]), extAll])
      : Buffer.alloc(0);

  const clientVersion = Buffer.from([0x03, 0x03]);
  const random = Buffer.alloc(32, 0xaa);
  const sessionId = Buffer.from([0x00]); // 0-len session_id
  const cipherSuites = Buffer.from([0x00, 0x02, 0x13, 0x01]); // TLS_AES_128_GCM_SHA256
  const compression = Buffer.from([0x01, 0x00]); // null compression

  const body = Buffer.concat([
    clientVersion,
    random,
    sessionId,
    cipherSuites,
    compression,
    extSection,
  ]);

  const hsHeader = Buffer.alloc(4);
  hsHeader[0] = 0x01; // ClientHello
  hsHeader[1] = (body.length >> 16) & 0xff;
  hsHeader[2] = (body.length >> 8) & 0xff;
  hsHeader[3] = body.length & 0xff;

  const handshake = Buffer.concat([hsHeader, body]);

  const recHeader = Buffer.alloc(5);
  recHeader[0] = 0x16; // Handshake
  recHeader[1] = 0x03;
  recHeader[2] = 0x01; // legacy record version TLS 1.0
  recHeader.writeUInt16BE(handshake.length, 3);

  return Buffer.concat([recHeader, handshake]);
}
