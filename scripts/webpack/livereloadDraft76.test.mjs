import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const serverScript = fileURLToPath(import.meta.url);

// Same shape as scripts/webpack/webpack.dev.ts when --env liveReload=1.
// Port is chosen per test so parallel runs do not collide with 35750.
const pluginOptions = {
  appendScriptTag: true,
  useSourceHash: true,
  hostname: 'localhost',
  protocol: 'http',
  quiet: true,
};

const IN_RANGE_KEY = '1 6';
// Digits divided by the single embedded space are 2^32, which does not fit in uint32.
const OVERFLOW_KEY = '4 294967296';
const KEY_BODY = 'abcdefgh';

if (process.env.LIVERELOAD_TEST_SERVER === '1') {
  const LiveReloadPlugin = require('webpack-livereload-plugin');
  const plugin = new LiveReloadPlugin({
    ...pluginOptions,
    port: Number(process.env.LIVERELOAD_TEST_PORT),
  });
  plugin._start(null, (err) => {
    if (err) {
      console.error(err);
      process.exit(2);
    }
    const address = plugin.server.server.address();
    process.stdout.write(`READY ${JSON.stringify(address)}\n`);
  });
} else {
  test('draft76 Key1 above uint32 in the upgrade head does not crash liveReload', async () => {
    await assertRejectedOverflow({ overflowHeader: 'key1', bodyTiming: 'head' });
  });

  test('draft76 Key2 above uint32 on a later socket write does not crash liveReload', async () => {
    await assertRejectedOverflow({ overflowHeader: 'key2', bodyTiming: 'later' });
  });
}

async function assertRejectedOverflow({ overflowHeader, bodyTiming }) {
  const port = await freePort();
  const child = spawn(process.execPath, [serverScript], {
    env: {
      PATH: process.env.PATH,
      NODE_PATH: process.env.NODE_PATH,
      HOME: process.env.HOME,
      LIVERELOAD_TEST_SERVER: '1',
      LIVERELOAD_TEST_PORT: String(port),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => {
    stdout += chunk.toString();
  });
  child.stderr.on('data', (chunk) => {
    stderr += chunk.toString();
  });

  try {
    const ready = await waitForReady(child, () => stdout);
    assert.equal(ready.port, port);

    const response = await sendDraft76(port, {
      key1: overflowHeader === 'key1' ? OVERFLOW_KEY : IN_RANGE_KEY,
      key2: overflowHeader === 'key2' ? OVERFLOW_KEY : IN_RANGE_KEY,
      bodyTiming,
    });

    await delay(500);

    assert.equal(
      child.exitCode,
      null,
      `liveReload process exited after a draft76 ${overflowHeader} overflow (${bodyTiming})\n${stderr}`
    );
    assert.match(
      response,
      /^HTTP\/1\.1 400 /,
      `overflow ${overflowHeader} (${bodyTiming}) should be rejected, got ${JSON.stringify(response.slice(0, 180))}`
    );

    const followUp = await sendHybi(port);
    assert.match(followUp, /^HTTP\/1\.1 101 /, 'listener should still accept a handshake after rejecting the overflow');
    assert.equal(child.exitCode, null, `liveReload process exited after the follow-up handshake\n${stderr}`);
  } finally {
    if (child.exitCode === null) {
      child.kill('SIGTERM');
    }
  }
}

function freePort() {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
}

function waitForReady(child, readStdout) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`liveReload server did not listen\n${readStdout()}`));
    }, 5000);
    const poll = setInterval(() => {
      if (child.exitCode !== null) {
        clearInterval(poll);
        clearTimeout(timer);
        reject(new Error(`liveReload server exited before listening (code ${child.exitCode})`));
        return;
      }
      const match = readStdout().match(/READY (\{.*\})/);
      if (!match) {
        return;
      }
      clearInterval(poll);
      clearTimeout(timer);
      resolve(JSON.parse(match[1]));
    }, 20);
  });
}

function sendDraft76(port, { key1, key2, bodyTiming }) {
  const head = [
    'GET /livereload HTTP/1.1',
    'Host: localhost',
    'Upgrade: WebSocket',
    'Connection: Upgrade',
    'Origin: http://localhost',
    `Sec-WebSocket-Key1: ${key1}`,
    `Sec-WebSocket-Key2: ${key2}`,
    '',
    '',
  ].join('\r\n');

  return new Promise((resolve) => {
    let payload = Buffer.alloc(0);
    let sentBody = bodyTiming === 'head';
    let settled = false;
    const socket = net.connect({ port, host: '127.0.0.1' }, () => {
      socket.write(bodyTiming === 'head' ? head + KEY_BODY : head);
    });
    const finish = () => {
      if (settled) {
        return;
      }
      settled = true;
      socket.destroy();
      resolve(payload.toString('latin1'));
    };
    socket.setTimeout(2000, finish);
    socket.on('data', (chunk) => {
      payload = Buffer.concat([payload, chunk]);
      const text = payload.toString('latin1');
      const headerEnd = text.indexOf('\r\n\r\n');
      if (headerEnd === -1) {
        return;
      }
      if (!sentBody) {
        sentBody = true;
        socket.write(KEY_BODY);
      }
      const lengthMatch = text.slice(0, headerEnd).match(/Content-Length:\s*(\d+)/i);
      if (!lengthMatch || payload.length >= headerEnd + 4 + Number(lengthMatch[1])) {
        finish();
      }
    });
    socket.on('error', finish);
    socket.on('close', finish);
  });
}

function sendHybi(port) {
  const head = [
    'GET /livereload HTTP/1.1',
    'Host: localhost',
    'Upgrade: websocket',
    'Connection: Upgrade',
    'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==',
    'Sec-WebSocket-Version: 13',
    '',
    '',
  ].join('\r\n');

  return new Promise((resolve) => {
    let payload = '';
    let settled = false;
    const socket = net.connect({ port, host: '127.0.0.1' }, () => {
      socket.write(head);
    });
    const finish = () => {
      if (settled) {
        return;
      }
      settled = true;
      socket.destroy();
      resolve(payload);
    };
    socket.setTimeout(2000, finish);
    socket.on('data', (chunk) => {
      payload += chunk.toString('latin1');
      if (payload.includes('\r\n\r\n')) {
        finish();
      }
    });
    socket.on('error', finish);
    socket.on('close', finish);
  });
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
