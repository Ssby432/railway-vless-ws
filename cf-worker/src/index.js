import { connect } from 'cloudflare:sockets';

function uuidBytes(uuid) {
  const hex = (uuid || '').replace(/-/g, '').toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(hex)) return null;
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function parseHeader(buf, expectedUuid) {
  if (buf.length < 18) return null;
  if (buf[0] !== 0) throw new Error('bad version');
  for (let i = 0; i < 16; i++) {
    if (buf[1 + i] !== expectedUuid[i]) throw new Error('unauthorized');
  }
  let off = 18 + buf[17];
  if (buf.length < off + 4) return null;
  const command = buf[off]; off += 1;
  if (command !== 1) throw new Error('only TCP supported');
  const port = (buf[off] << 8) | buf[off + 1]; off += 2;
  const addrType = buf[off]; off += 1;
  let host;
  if (addrType === 1) {
    if (buf.length < off + 4) return null;
    host = [...buf.slice(off, off + 4)].join('.');
    off += 4;
  } else if (addrType === 2) {
    if (buf.length < off + 1) return null;
    const len = buf[off]; off += 1;
    if (buf.length < off + len) return null;
    host = new TextDecoder().decode(buf.slice(off, off + len));
    off += len;
  } else if (addrType === 3) {
    if (buf.length < off + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) {
      parts.push(((buf[off + i] << 8) | buf[off + i + 1]).toString(16));
    }
    host = parts.join(':');
    off += 16;
  } else {
    throw new Error('bad address type');
  }
  return { host, port, payload: buf.slice(off) };
}

async function handleWs(request, env) {
  const expected = uuidBytes(env.UUID);
  if (!expected) return new Response('UUID not configured', { status: 500 });

  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();

  let buffer = new Uint8Array(0);
  let writer = null;
  let headerDone = false;
  const pending = [];

  const closeAll = () => { try { server.close(); } catch {} };

  // Optional WebSocket early data (Sec-WebSocket-Protocol, base64url).
  const early = request.headers.get('sec-websocket-protocol');
  let earlyData = null;
  if (early) {
    try {
      const b64 = early.replace(/-/g, '+').replace(/_/g, '/');
      const bin = atob(b64);
      earlyData = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    } catch {}
  }

  async function onChunk(chunk) {
    if (headerDone) {
      if (writer) await writer.write(chunk);
      else pending.push(chunk);
      return;
    }
    const merged = new Uint8Array(buffer.length + chunk.length);
    merged.set(buffer); merged.set(chunk, buffer.length);
    buffer = merged;
    let parsed;
    try {
      parsed = parseHeader(buffer, expected);
    } catch {
      closeAll();
      return;
    }
    if (!parsed) return;
    headerDone = true;
    if (parsed.payload.length) pending.push(parsed.payload);

    const socket = connect({ hostname: parsed.host, port: parsed.port });
    writer = socket.writable.getWriter();
    server.send(new Uint8Array([0, 0])); // VLESS response header
    for (const p of pending) await writer.write(p);
    pending.length = 0;

    socket.readable.pipeTo(new WritableStream({
      write(data) { server.send(data); },
      close() { closeAll(); },
      abort() { closeAll(); },
    })).catch(closeAll);
  }

  server.addEventListener('message', (event) => {
    const chunk = event.data instanceof ArrayBuffer
      ? new Uint8Array(event.data)
      : new TextEncoder().encode(event.data);
    onChunk(chunk).catch(closeAll);
  });
  server.addEventListener('close', () => {
    if (writer) writer.close().catch(() => {});
  });
  server.addEventListener('error', closeAll);

  if (earlyData && earlyData.length) onChunk(earlyData).catch(closeAll);

  return new Response(null, { status: 101, webSocket: client });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/' || url.pathname === '/health') {
      return new Response('ok', { headers: { 'content-type': 'text/plain' } });
    }
    if (url.pathname === '/sub') {
      if (env.SUB_TOKEN && url.searchParams.get('token') !== env.SUB_TOKEN) {
        return new Response('forbidden', { status: 403 });
      }
      if (!env.UUID) return new Response('UUID not configured', { status: 500 });
      const host = url.hostname;
      const q = new URLSearchParams({
        encryption: 'none',
        security: 'tls',
        type: 'ws',
        host,
        path: '/ws',
        sni: host,
      });
      const link = `vless://${env.UUID}@${host}:443?${q.toString()}#${encodeURIComponent('Cloudflare节点')}`;
      return new Response(btoa(link), {
        headers: { 'content-type': 'text/plain', 'cache-control': 'no-store' },
      });
    }
    if (url.pathname === '/ws') {
      if (request.headers.get('upgrade') !== 'websocket') {
        return new Response('expected websocket', { status: 426 });
      }
      return handleWs(request, env);
    }
    return new Response('not found', { status: 404 });
  },
};
