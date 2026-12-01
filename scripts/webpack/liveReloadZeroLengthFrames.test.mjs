import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import net from 'node:net';
import { createRequire } from 'node:module';
import { test } from 'node:test';

const require = createRequire(import.meta.url);
const LiveReloadPlugin = require('webpack-livereload-plugin');

// Same options scripts/webpack/webpack.dev.ts passes when liveReload is enabled.
// The server is started from the plugin's watchRun hook, which is the path webpack --watch runs.
const LIVE_RELOAD_OPTIONS = {
  appendScriptTag: true,
  useSourceHash: true,
  hostname: 'localhost',
  protocol: 'http',
  port: 35750,
};

const ZERO_LENGTH_CONTINUATIONS = 100_000;

function maskedFrame(opcode, payload, fin) {
  const mask = crypto.randomBytes(4);
  const buf = Buffer.alloc(6 + payload.length);
  buf[0] = (fin ? 0x80 : 0x00) | opcode;
  buf[1] = 0x80 | payload.length;
  mask.copy(buf, 2);
  for (let i = 0; i < payload.length; i++) {
    buf[6 + i] = payload[i] ^ mask[i % 4];
  }
  return buf;
}

function startLiveReload() {
  return new Promise((resolve, reject) => {
    const plugin = new LiveReloadPlugin(LIVE_RELOAD_OPTIONS);
    let start;
    const compiler = {
      webpack: {
        javascript: {
          JavascriptModulesPlugin: {
            getCompilationHooks() {
              return { renderRequire: { tap() {} } };
            },
          },
        },
      },
      getInfrastructureLogger() {
        return { error() {}, info() {}, warn() {}, log() {} };
      },
      hooks: {
        compilation: { tap() {} },
        watchRun: {
          tapAsync(_name, fn) {
            start = fn;
          },
        },
        afterEmit: { tap() {} },
        emit: { tap() {} },
        failed: { tap() {} },
      },
    };

    plugin.apply(compiler);
    start(null, (err) => {
      if (err) {
        reject(err);
        return;
      }
      const address = plugin.server && plugin.server.server && plugin.server.server.address();
      if (!address || address.port !== LIVE_RELOAD_OPTIONS.port) {
        reject(new Error('live reload server did not listen on port ' + LIVE_RELOAD_OPTIONS.port));
        return;
      }
      resolve(plugin);
    });
  });
}

function connect(port) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ port, host: '127.0.0.1' }, () => {
      const key = crypto.randomBytes(16).toString('base64');
      socket.write(
        'GET /livereload HTTP/1.1\r\n' +
          'Host: 127.0.0.1:' +
          port +
          '\r\n' +
          'Upgrade: websocket\r\n' +
          'Connection: Upgrade\r\n' +
          'Sec-WebSocket-Key: ' +
          key +
          '\r\n' +
          'Sec-WebSocket-Version: 13\r\n' +
          '\r\n'
      );
    });
    let buf = Buffer.alloc(0);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const end = buf.indexOf('\r\n\r\n');
      if (end !== -1) {
        socket.off('data', onData);
        resolve({ socket, status: buf.toString('utf8', 0, buf.indexOf('\r\n')) });
      }
    };
    socket.on('data', onData);
    socket.on('error', reject);
  });
}

function fragmentBuffer(plugin) {
  const clients = Object.values(plugin.server.clients);
  if (clients.length !== 1 || !clients[0].ws) {
    return null;
  }
  const message = clients[0].ws._driver._message;
  if (!message) {
    return { chunks: 0, byteLength: 0, readyState: clients[0].ws._driver.readyState };
  }
  return {
    chunks: message._chunks.length,
    byteLength: message.length,
    readyState: clients[0].ws._driver.readyState,
  };
}

async function waitForBuffer(plugin) {
  const deadline = Date.now() + 2000;
  let previous = -1;
  let stable = 0;
  let latest = null;
  while (Date.now() < deadline) {
    latest = fragmentBuffer(plugin);
    const chunks = latest ? latest.chunks : -1;
    if (chunks === previous && chunks >= 0) {
      stable += 1;
      if (stable >= 3) {
        return latest;
      }
    } else {
      stable = 0;
      previous = chunks;
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  return latest;
}

async function sendUnfinishedMessage(socket, opcode) {
  const opening = maskedFrame(opcode, Buffer.from('x'), false);
  const zeroContinuation = maskedFrame(0x0, Buffer.alloc(0), false);
  const batch = Buffer.alloc(zeroContinuation.length * ZERO_LENGTH_CONTINUATIONS);
  for (let i = 0; i < ZERO_LENGTH_CONTINUATIONS; i++) {
    zeroContinuation.copy(batch, i * zeroContinuation.length);
  }
  socket.write(opening);
  await new Promise((resolve, reject) => {
    socket.write(batch, (err) => (err ? reject(err) : resolve()));
  });
}

test('live reload does not buffer zero-length continuation frames', async () => {
  const driverVersion = require('websocket-driver/package.json').version;
  const plugin = await startLiveReload();
  try {
    for (const opcode of [0x1, 0x2]) {
      const { socket, status } = await connect(LIVE_RELOAD_OPTIONS.port);
      try {
        assert.equal(status, 'HTTP/1.1 101 Switching Protocols');
        await sendUnfinishedMessage(socket, opcode);
        const buffered = await waitForBuffer(plugin);
        assert.ok(buffered, 'expected the unfinished message to stay open on the live reload socket');
        assert.equal(buffered.readyState, 1);
        assert.equal(
          buffered.byteLength,
          1,
          'websocket-driver ' + driverVersion + ' changed the unfinished payload size'
        );
        assert.equal(
          buffered.chunks,
          1,
          'websocket-driver ' +
            driverVersion +
            ' stored ' +
            buffered.chunks +
            ' fragment buffers for one unfinished byte and ' +
            ZERO_LENGTH_CONTINUATIONS +
            ' zero-length continuation frames'
        );
      } finally {
        socket.destroy();
      }
      const deadline = Date.now() + 1000;
      while (Object.keys(plugin.server.clients).length > 0 && Date.now() < deadline) {
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
    }
  } finally {
    plugin.server.close();
  }
});
