import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import { describe, it } from 'node:test';

import WebSocket from 'ws';

const { WebSocketServer } = WebSocket;

// A peer that sends WebSocket ping frames and does not read the replies must not be able to
// keep the socket open while automatic pong frames pile up in the process. ws 8.23.0 closes
// that socket once pending automatic pongs pass the library default. These tests use the ws
// constructors this repo's dev servers leave on that default.

const PING_PAYLOAD = Buffer.alloc(125, 0x61);
const BUFFER_LIMIT = 1024 * 1024;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function maskedFrame(opcode, payload) {
  const mask = crypto.randomBytes(4);
  const header = Buffer.alloc(6);
  header[0] = 0x80 | opcode;
  header[1] = 0x80 | payload.length;
  mask.copy(header, 2);
  const body = Buffer.alloc(payload.length);
  for (let i = 0; i < payload.length; i++) {
    body[i] = payload[i] ^ mask[i & 3];
  }
  return Buffer.concat([header, body]);
}

function serverFrame(opcode, payload) {
  const header = Buffer.alloc(2);
  header[0] = 0x80 | opcode;
  header[1] = payload.length;
  return Buffer.concat([header, payload]);
}

function ignoreSocketErrors(socket) {
  socket.on('error', () => {});
}

function connectRaw(port, path) {
  const client = net.connect({ host: '127.0.0.1', port });
  ignoreSocketErrors(client);
  const key = crypto.randomBytes(16).toString('base64');
  const opened = new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const end = buf.indexOf('\r\n\r\n');
      if (end === -1) {
        return;
      }
      client.off('data', onData);
      // Leave the peer's pong frames unread so the sender has to queue them.
      client.pause();
      const head = buf.subarray(0, end).toString('utf8');
      if (!head.startsWith('HTTP/1.1 101')) {
        reject(new Error(head.split('\r\n')[0]));
      } else {
        resolve(client);
      }
    };
    client.on('data', onData);
  });
  client.write(
    `GET ${path} HTTP/1.1\r\n` +
      `Host: 127.0.0.1:${port}\r\n` +
      `Upgrade: websocket\r\n` +
      `Connection: Upgrade\r\n` +
      `Sec-WebSocket-Key: ${key}\r\n` +
      `Sec-WebSocket-Version: 13\r\n\r\n`
  );
  return opened;
}

async function writeFrame(socket, frame) {
  if (socket.destroyed || !socket.writable) {
    return false;
  }
  if (socket.write(frame)) {
    return true;
  }
  await new Promise((resolve) => {
    const done = () => resolve();
    socket.once('drain', done);
    socket.once('close', done);
    socket.once('error', done);
  });
  return !socket.destroyed && socket.writable;
}

async function floodPings(socket, frame, victim) {
  const deadline = Date.now() + 8000;
  let sent = 0;
  while (
    sent < 100000 &&
    Date.now() < deadline &&
    victim.readyState === WebSocket.OPEN &&
    victim.bufferedAmount <= BUFFER_LIMIT
  ) {
    sent += 1;
    const wrote = await writeFrame(socket, frame);
    if (!wrote) {
      break;
    }
    if (sent % 200 === 0) {
      await delay(5);
    }
  }
  await delay(50);
  return sent;
}

function assertPongsStayBounded(ws) {
  assert.notEqual(ws.readyState, WebSocket.OPEN);
  assert.ok(
    ws.bufferedAmount < BUFFER_LIMIT,
    `automatic pong buffer grew to ${ws.bufferedAmount} bytes while the peer was not reading`
  );
}

async function withServer(listenOptions, setup, run) {
  const server = http.createServer();
  server.on('clientError', (_err, socket) => socket.destroy());
  const ctx = setup(server);
  await new Promise((resolve) => server.listen(listenOptions, resolve));
  try {
    await run(server, ctx);
  } finally {
    ctx.wss?.close();
    server.close();
  }
}

describe('automatic WebSocket pongs', () => {
  // Storybook's dev server (packages/grafana-ui `storybook dev`, no --host) listens on the
  // unspecified address and publishes the channel token in the index document, then upgrades
  // /storybook-server-channel with WebSocketServer({ noServer: true }) and autoPong left on.
  it('stops a peer that reads the dev-server channel token from the index page and sends pings without reading', async () => {
    const token = crypto.randomUUID();
    await withServer({ port: 0, host: undefined }, (server) => {
      const wss = new WebSocketServer({ noServer: true });
      const state = { wss, victim: undefined };
      server.on('request', (req, res) => {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(`<script>window['CHANNEL_OPTIONS'] = ${JSON.stringify({ wsToken: token })};</script>`);
      });
      wss.on('connection', (ws) => {
        state.victim = ws;
        ws.on('error', () => {});
      });
      server.on('upgrade', (req, socket, head) => {
        ignoreSocketErrors(socket);
        let url;
        try {
          url = new URL(req.url, 'http://localhost');
        } catch {
          socket.destroy();
          return;
        }
        if (url.pathname !== '/storybook-server-channel') {
          return;
        }
        const presented = url.searchParams.get('token') ?? '';
        const a = Buffer.from(presented);
        const b = Buffer.from(token);
        if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
          socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
          socket.destroy();
          return;
        }
        wss.handleUpgrade(req, socket, head, (ws) => {
          wss.emit('connection', ws, req);
        });
      });
      return state;
    }, async (server, state) => {
      const address = server.address();
      assert.ok(address.address === '::' || address.address === '0.0.0.0');
      const page = await fetch(`http://127.0.0.1:${address.port}/`).then((response) => response.text());
      const match = page.match(/window\['CHANNEL_OPTIONS'\] = (\{.*?\});/);
      assert.ok(match, 'index document did not publish the channel token');
      const learned = JSON.parse(match[1]).wsToken;
      const client = await connectRaw(
        address.port,
        `/storybook-server-channel?token=${encodeURIComponent(learned)}`
      );
      await delay(20);
      await floodPings(client, maskedFrame(0x9, PING_PAYLOAD), state.victim);
      assertPongsStayBounded(state.victim);
      client.destroy();
    });
  });

  // engine.io 6.6.9 builds its WebSocket server with these options and does not turn autoPong off.
  // @rsdoctor/sdk attaches that server and only then checks a token, which it also writes into the
  // manifest a local client can fetch.
  it('stops ping floods on an engine.io WebSocket server', async () => {
    await withServer({ port: 0, host: '127.0.0.1' }, (server) => {
      const wss = new WebSocketServer({
        noServer: true,
        clientTracking: false,
        perMessageDeflate: undefined,
        maxPayload: 1e6,
      });
      const state = { wss, victim: undefined };
      server.on('upgrade', (req, socket, head) => {
        ignoreSocketErrors(socket);
        wss.handleUpgrade(req, socket, head, (ws) => {
          state.victim = ws;
          ws.on('error', () => {});
        });
      });
      return state;
    }, async (server, state) => {
      const client = await connectRaw(server.address().port, '/socket.io/?transport=websocket');
      await delay(20);
      await floodPings(client, maskedFrame(0x9, PING_PAYLOAD), state.victim);
      assertPongsStayBounded(state.victim);
      client.destroy();
    });
  });

  // webpack-bundle-analyzer's server mode uses new WebSocket.Server({ server }). The stats build
  // currently asks for a static report, so this constructor is not started by that command; the
  // same package still ships it with autoPong on.
  it('stops ping floods on a WebSocket server attached to an HTTP server', async () => {
    await withServer({ port: 0, host: '127.0.0.1' }, (server) => {
      const wss = new WebSocketServer({ server });
      const state = { wss, victim: undefined };
      wss.on('connection', (ws) => {
        state.victim = ws;
        ws.on('error', () => {});
      });
      return state;
    }, async (server, state) => {
      const client = await connectRaw(server.address().port, '/');
      await delay(20);
      await floodPings(client, maskedFrame(0x9, PING_PAYLOAD), state.victim);
      assertPongsStayBounded(state.victim);
      client.destroy();
    });
  });

  // jsdom 20.0.2 constructs its WebSocket client as new WebSocket(url, protocols, { headers, rejectUnauthorized })
  // and does not disable autoPong. A server that pings and does not read queues pongs on that client.
  it('stops ping floods against a jsdom-shaped WebSocket client', async () => {
    const server = http.createServer();
    let attacker;
    server.on('upgrade', (req, socket) => {
      ignoreSocketErrors(socket);
      const key = req.headers['sec-websocket-key'];
      const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
      socket.write(
        'HTTP/1.1 101 Switching Protocols\r\n' +
          'Upgrade: websocket\r\n' +
          'Connection: Upgrade\r\n' +
          `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
      );
      attacker = socket;
      socket.pause();
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const port = server.address().port;
      const ws = new WebSocket(`ws://127.0.0.1:${port}/`, [], {
        headers: {
          origin: 'http://localhost',
          'user-agent': 'grafana-test',
        },
      });
      ws.on('error', () => {});
      await new Promise((resolve, reject) => {
        ws.once('open', resolve);
        ws.once('error', reject);
      });
      const frame = serverFrame(0x9, PING_PAYLOAD);
      const deadline = Date.now() + 8000;
      let sent = 0;
      while (
        sent < 100000 &&
        Date.now() < deadline &&
        ws.readyState === WebSocket.OPEN &&
        ws.bufferedAmount <= BUFFER_LIMIT
      ) {
        sent += 1;
        const wrote = await writeFrame(attacker, frame);
        if (!wrote) {
          break;
        }
        if (sent % 200 === 0) {
          await delay(5);
        }
      }
      await delay(50);
      assertPongsStayBounded(ws);
    } finally {
      attacker?.destroy();
      server.close();
    }
  });
});
