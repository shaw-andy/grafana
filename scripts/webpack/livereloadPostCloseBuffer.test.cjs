'use strict';

const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const { after, before, describe, it } = require('node:test');

const LiveReloadPlugin = require('webpack-livereload-plugin');

// Bytes the parser may hold for a frame it is still reading. Post-close input
// has to stay under this, including the unread tail of the chunk that carried
// the close frame.
const RETAINED_BYTE_LIMIT = 64 * 1024;
const FLOOD_BYTES = 2 * 1024 * 1024;

function hook() {
  const taps = [];
  return {
    tap(_name, fn) {
      taps.push(fn);
    },
    tapAsync(_name, fn) {
      taps.push(fn);
    },
    callAsync(arg, cb) {
      let index = 0;
      const next = (err) => {
        if (err || index >= taps.length) {
          cb(err);
          return;
        }
        const fn = taps[index++];
        fn(arg, next);
      };
      next();
    },
  };
}

function devConfigOptions() {
  const source = fs.readFileSync(path.join(__dirname, 'webpack.dev.ts'), 'utf8');
  assert.match(
    source,
    /if \(Number\(env\.liveReload\)\)[\s\S]*new LiveReloadPlugin\(\{[\s\S]*?hostname:\s*'localhost'[\s\S]*?protocol:\s*'http'[\s\S]*?port:\s*35750/
  );
  return {
    appendScriptTag: true,
    useSourceHash: true,
    hostname: 'localhost',
    protocol: 'http',
    // webpack.dev.ts pins 35750. Port 0 takes the plugin's portfinder path
    // (still listen(port) with no host) so the test can bind without colliding.
    port: 0,
  };
}

function startLiveReload() {
  const plugin = new LiveReloadPlugin(devConfigOptions());
  const compiler = {
    webpack: { version: '5' },
    getInfrastructureLogger() {
      return { error() {}, info() {}, warn() {}, log() {} };
    },
    hooks: {
      compilation: hook(),
      watchRun: hook(),
      afterEmit: hook(),
      emit: hook(),
      failed: hook(),
    },
  };
  plugin.apply(compiler);
  return new Promise((resolve, reject) => {
    compiler.hooks.watchRun.callAsync(compiler, (err) => {
      if (err) {
        reject(err);
        return;
      }
      const httpServer = plugin.server && plugin.server.server;
      if (!httpServer || !httpServer.listening) {
        reject(new Error('livereload server did not listen'));
        return;
      }
      resolve(plugin.server);
    });
  });
}

function retainedParserBytes(client) {
  const driver = client && client.ws && client.ws._driver;
  if (!driver) {
    return 0;
  }
  let total = 0;
  const readers = [driver._reader, driver._delegate && driver._delegate._reader];
  for (const reader of readers) {
    if (reader && typeof reader._queueSize === 'number') {
      total += reader._queueSize;
    }
  }
  return total;
}

function maskFrame(opcode, payload) {
  const mask = crypto.randomBytes(4);
  const length = payload.length;
  let header;
  if (length < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | opcode;
    header[1] = 0x80 | length;
  } else if (length <= 0xffff) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(length, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 0x80 | 127;
    header.writeUInt32BE(0, 2);
    header.writeUInt32BE(length, 6);
  }
  const masked = Buffer.alloc(length);
  for (let i = 0; i < length; i++) {
    masked[i] = payload[i] ^ mask[i % 4];
  }
  return Buffer.concat([header, mask, masked]);
}

function nonLoopbackIPv4() {
  const found = [];
  for (const entries of Object.values(os.networkInterfaces())) {
    for (const entry of entries || []) {
      const family = entry.family;
      if (entry.internal) {
        continue;
      }
      if (family === 'IPv4' || family === 4) {
        found.push(entry.address);
      }
    }
  }
  return found;
}

function connectWebSocket(port, host) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ port, host, allowHalfOpen: true });
    let buf = Buffer.alloc(0);
    const key = crypto.randomBytes(16).toString('base64');
    const fail = (err) => {
      socket.destroy();
      reject(err);
    };
    socket.setTimeout(5000, () => fail(new Error(`websocket handshake timed out for ${host}`)));
    socket.on('error', fail);
    socket.on('data', function onData(chunk) {
      buf = Buffer.concat([buf, chunk]);
      const end = buf.indexOf('\r\n\r\n');
      if (end === -1) {
        return;
      }
      const header = buf.slice(0, end).toString('utf8');
      if (!/^HTTP\/1\.1 101 /.test(header)) {
        fail(new Error(`expected 101 from ${host}, got ${header.split('\r\n')[0]}`));
        return;
      }
      socket.setTimeout(0);
      socket.removeListener('data', onData);
      socket.on('data', () => {});
      resolve(socket);
    });
    socket.write(
      'GET /livereload HTTP/1.1\r\n' +
        `Host: ${host}\r\n` +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Key: ${key}\r\n` +
        'Sec-WebSocket-Version: 13\r\n' +
        '\r\n'
    );
  });
}

function writeAll(socket, buffer) {
  return new Promise((resolve, reject) => {
    socket.write(buffer, (err) => {
      if (err) {
        reject(err);
        return;
      }
      resolve();
    });
  });
}

async function openClient(server) {
  const address = server.server.address();
  const peers = nonLoopbackIPv4();
  const host = peers[0] || (address.family === 'IPv6' ? '::1' : '127.0.0.1');
  const before = new Set(Object.keys(server.clients));
  const socket = await connectWebSocket(address.port, host);
  await new Promise((resolve) => setImmediate(resolve));
  const id = Object.keys(server.clients).find((key) => !before.has(key));
  const client = id ? server.clients[id] : undefined;
  assert.ok(client && client.ws && client.ws._driver, 'livereload did not attach a websocket driver');
  assert.equal(client.ws._driver.version, 'hybi-13');
  if (peers.length > 0) {
    assert.equal(peers.includes(host), true, `connection host ${host} was not a non-loopback address`);
  }
  return { socket, host, address, client };
}

describe('webpack livereload post-close buffering', () => {
  /** @type {import('events').EventEmitter & { server: import('net').Server, clients: Record<string, any>, close: Function }} */
  let server;

  before(async () => {
    server = await startLiveReload();
    const address = server.server.address();
    assert.ok(
      address.address === '::' || address.address === '0.0.0.0',
      `livereload must be reachable beyond loopback, bound to ${address.address}`
    );
  });

  after(() => {
    for (const client of Object.values(server.clients || {})) {
      try {
        client.close();
      } catch {
        // already closed
      }
    }
    server.close();
  });

  it('does not keep the unread tail of the chunk that contained the close frame', async () => {
    const { socket, client } = await openClient(server);

    const text = maskFrame(0x1, Buffer.alloc(32 * 1024, 0x61));
    await writeAll(socket, text);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(retainedParserBytes(client), 0, 'a complete data frame before close should be consumed');

    const tail = Buffer.alloc(FLOOD_BYTES, 0x62);
    await writeAll(socket, Buffer.concat([maskFrame(0x8, Buffer.alloc(0)), tail]));
    await new Promise((resolve) => setTimeout(resolve, 50));

    const retained = retainedParserBytes(client);
    socket.destroy();
    assert.ok(
      retained < RETAINED_BYTE_LIMIT,
      `parser retained ${retained} bytes from the chunk that followed the close frame`
    );
  });

  it('does not retain bytes streamed after the close frame on a half-open connection', async () => {
    const { socket, client } = await openClient(server);
    await writeAll(socket, maskFrame(0x8, Buffer.alloc(0)));
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal(socket.destroyed, false);
    assert.equal(socket.writable, true);

    const chunk = Buffer.alloc(256 * 1024, 0x63);
    let sent = 0;
    while (sent < FLOOD_BYTES) {
      await writeAll(socket, chunk);
      sent += chunk.length;
    }
    await new Promise((resolve) => setTimeout(resolve, 50));

    const retained = retainedParserBytes(client);
    assert.equal(socket.destroyed, false, 'server closed its read side when the client stayed half-open');
    socket.destroy();
    assert.ok(
      retained < RETAINED_BYTE_LIMIT,
      `parser retained ${retained} bytes streamed after the close frame`
    );
  });
});
