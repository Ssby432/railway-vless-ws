'use strict';

const http = require('http');
const net = require('net');
const dns = require('dns').promises;
const { WebSocketServer } = require('ws');

const PORT = Number(process.env.PORT || 8080);
const UUID = (process.env.UUID || '').trim().toLowerCase();
const SUB_TOKEN = (process.env.SUB_TOKEN || '').trim();

function uuidToBytes(uuid) {
  const hex = uuid.replace(/-/g, '');
  if (!/^[0-9a-f]{32}$/.test(hex)) return null;
  return Buffer.from(hex, 'hex');
}
const UUID_BYTES = uuidToBytes(UUID);

function nodeLink(host, label) {
  const q = new URLSearchParams({
    encryption: 'none',
    security: 'tls',
    type: 'ws',
    host,
    path: '/ws',
    sni: host,
  });
  return `vless://${UUID}@${host}:443?${q.toString()}#${encodeURIComponent(label)}`;
}

function subscription(req) {
  const nodes = [];
  const us = (process.env.NODE_US_HOST || '').trim();
  const sg = (process.env.NODE_SG_HOST || '').trim();
  if (us) nodes.push(nodeLink(us, '美国加利福尼亚机房'));
  if (sg) nodes.push(nodeLink(sg, '新加坡机房'));
  if (!nodes.length) {
    const host = (req.headers.host || '').split(':')[0];
    if (host) nodes.push(nodeLink(host, '节点'));
  }
  return Buffer.from(nodes.join('\n'), 'utf8').toString('base64');
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/' || url.pathname === '/health') {
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('ok');
    return;
  }
  if (url.pathname === '/sub') {
    if (SUB_TOKEN && url.searchParams.get('token') !== SUB_TOKEN) {
      res.writeHead(403, { 'content-type': 'text/plain' });
      res.end('forbidden');
      return;
    }
    if (!UUID_BYTES) {
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end('UUID not configured');
      return;
    }
    res.writeHead(200, {
      'content-type': 'text/plain; charset=utf-8',
      'cache-control': 'no-store',
      'profile-update-interval': '24',
    });
    res.end(subscription(req));
    return;
  }
  res.writeHead(404, { 'content-type': 'text/plain' });
  res.end('not found');
});

const wss = new WebSocketServer({ noServer: true });

server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname !== '/ws') {
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
});

// Parse a VLESS request header. Returns null if more bytes are needed,
// throws on a malformed/unauthorized header.
function parseVlessHeader(buf) {
  if (buf.length < 1 + 16 + 1) return null;
  if (buf[0] !== 0) throw new Error('bad version');
  if (!UUID_BYTES || !buf.subarray(1, 17).equals(UUID_BYTES)) {
    throw new Error('unauthorized');
  }
  const addonLen = buf[17];
  let off = 18 + addonLen;
  if (buf.length < off + 1 + 2 + 1) return null;
  const command = buf[off]; off += 1;
  if (command !== 1) throw new Error('only TCP supported');
  const port = buf.readUInt16BE(off); off += 2;
  const addrType = buf[off]; off += 1;
  let host;
  if (addrType === 1) {
    if (buf.length < off + 4) return null;
    host = [...buf.subarray(off, off + 4)].join('.');
    off += 4;
  } else if (addrType === 2) {
    if (buf.length < off + 1) return null;
    const len = buf[off]; off += 1;
    if (buf.length < off + len) return null;
    host = buf.subarray(off, off + len).toString('utf8');
    off += len;
  } else if (addrType === 3) {
    if (buf.length < off + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(off + i).toString(16));
    host = parts.join(':');
    off += 16;
  } else {
    throw new Error('bad address type');
  }
  return { host, port, payload: buf.subarray(off) };
}

wss.on('connection', (ws) => {
  let headerBuf = Buffer.alloc(0);
  let upstream = null;
  let headerDone = false;
  const pending = [];

  const closeAll = () => {
    try { ws.close(); } catch {}
    if (upstream) upstream.destroy();
  };

  ws.on('message', async (data) => {
    const chunk = Buffer.isBuffer(data) ? data : Buffer.from(data);
    if (headerDone) {
      if (upstream && !upstream.destroyed) upstream.write(chunk);
      else pending.push(chunk);
      return;
    }
    headerBuf = Buffer.concat([headerBuf, chunk]);
    let parsed;
    try {
      parsed = parseVlessHeader(headerBuf);
    } catch {
      closeAll();
      return;
    }
    if (!parsed) return;
    headerDone = true;
    if (parsed.payload.length) pending.push(Buffer.from(parsed.payload));

    let targetHost = parsed.host;
    try {
      if (!net.isIP(targetHost)) {
        const records = await dns.lookup(targetHost, { all: true });
        if (records.length) targetHost = records[0].address;
      }
    } catch {
      closeAll();
      return;
    }

    upstream = net.connect(parsed.port, targetHost, () => {
      ws.send(Buffer.from([0, 0])); // VLESS response header
      for (const p of pending) upstream.write(p);
      pending.length = 0;
    });
    upstream.setNoDelay(true);
    upstream.on('data', (d) => {
      if (ws.readyState === ws.OPEN) ws.send(d);
    });
    upstream.on('error', closeAll);
    upstream.on('close', () => { try { ws.close(); } catch {} });
  });

  ws.on('close', () => { if (upstream) upstream.destroy(); });
  ws.on('error', () => { if (upstream) upstream.destroy(); });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`listening on ${PORT}`);
});
