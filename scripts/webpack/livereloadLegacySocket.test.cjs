'use strict';

/**
 * Spec for the legacy draft75/draft76 parser used by the webpack live-reload
 * server (webpack-livereload-plugin -> tiny-lr -> faye-websocket -> websocket-driver).
 *
 * These tests fail while websocket-driver 0.7.5 is installed. A length-prefixed
 * legacy frame whose payload is 0xFF is parsed by the same state that collects
 * a text frame, so the driver either throws (and the dev process exits) or
 * emits the previous text frame a second time. They pass once that parser no
 * longer does either, including when legacy drafts are refused before the
 * frame is parsed.
 *
 * Run from the repository root, after installing dependencies:
 *   node --test scripts/webpack/livereloadLegacySocket.test.cjs
 */

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const net = require('net');
const os = require('os');
const { test } = require('node:test');

const HELLO = '{"command":"hello"}';
const REPLY = '"serverName":"tiny-lr"';
const CRAFTED = Buffer.from([0x80, 0x01, 0xff]);
const CLOSE_LEADING = Buffer.from([0xff, 0x01, 0xff]);

if (process.argv[2] === '--harness') {
  runHarness(process.argv[3], Number(process.argv[4])).catch((err) => {
    process.stderr.write(err.stack + '\n');
    process.exit(2);
  });
} else {
  for (const mode of ['draft75-crash', 'draft75-duplicate', 'draft76-crash', 'draft76-duplicate', 'draft76-close-crash']) {
    test(mode + ' does not crash the live-reload process or deliver the message twice', async () => {
      const result = await runCase(mode);
      assert.equal(
        result.exitCode,
        0,
        `live-reload process exited ${result.exitCode} after a legacy client sent a crafted frame\n${result.stderr}`
      );
      assert.ok(
        result.replies < 2,
        `legacy client frame was delivered ${result.replies} times: ${JSON.stringify(result)}`
      );
    });
  }
}

function runCase(mode) {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.listen(0, '127.0.0.1', () => {
      const port = probe.address().port;
      probe.close(() => {
        const child = spawn(process.execPath, [__filename, '--harness', mode, String(port)], {
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let stdout = '';
        let stderr = '';
        const timer = setTimeout(() => {
          child.kill('SIGKILL');
        }, 8000);
        child.stdout.on('data', (chunk) => {
          stdout += chunk;
        });
        child.stderr.on('data', (chunk) => {
          stderr += chunk;
        });
        child.on('error', (err) => {
          clearTimeout(timer);
          reject(err);
        });
        child.on('exit', (exitCode) => {
          clearTimeout(timer);
          const line = stdout.trim().split('\n').filter(Boolean).pop();
          let parsed = {};
          if (line) {
            try {
              parsed = JSON.parse(line);
            } catch {
              parsed = { parseError: line };
            }
          }
          resolve({ exitCode, stderr, replies: parsed.replies, ...parsed });
        });
      });
    });
  });
}

async function runHarness(mode, port) {
  const LiveReloadPlugin = require('webpack-livereload-plugin');
  const plugin = new LiveReloadPlugin({
    appendScriptTag: true,
    useSourceHash: true,
    hostname: 'localhost',
    protocol: 'http',
    port,
  });

  let watchRun;
  plugin.apply({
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
          watchRun = fn;
        },
      },
      afterEmit: { tap() {} },
      emit: { tap() {} },
      failed: { tap() {} },
    },
  });

  await new Promise((resolve, reject) => {
    watchRun(null, (err) => {
      if (err) {
        reject(err);
      }
    });
    const timer = setInterval(() => {
      if (plugin.server && plugin.server.server && plugin.server.server.listening) {
        clearInterval(timer);
        resolve();
      }
    }, 20);
    setTimeout(() => {
      clearInterval(timer);
      reject(new Error('live-reload server did not listen'));
    }, 4000);
  });

  const address = plugin.server.server.address();
  const host = candidateHosts().find((item) => item !== '127.0.0.1') || '127.0.0.1';
  const handshake = mode.startsWith('draft76') ? draft76Handshake() : draft75Handshake();
  const attack = mode.endsWith('duplicate')
    ? Buffer.concat([textFrame(HELLO), CRAFTED])
    : Buffer.concat([mode.endsWith('close-crash') ? CLOSE_LEADING : CRAFTED, textFrame(HELLO)]);
  const response = await send(host, address.port, handshake, attack);
  const replies = response.toString('latin1').split(REPLY).length - 1;

  process.stdout.write(
    JSON.stringify({
      mode,
      bind: address,
      host,
      replies,
      bytes: response.length,
    }) + '\n'
  );
  plugin.server.close();
  setTimeout(() => process.exit(0), 50);
}

function candidateHosts() {
  const hosts = [];
  for (const infos of Object.values(os.networkInterfaces())) {
    for (const info of infos || []) {
      if (info.family === 'IPv4' && !info.internal) {
        hosts.push(info.address);
      }
    }
  }
  hosts.push('127.0.0.1');
  return hosts;
}

function draft75Handshake() {
  return Buffer.from(
    'GET /livereload HTTP/1.1\r\n' +
      'Host: grafana.invalid\r\n' +
      'Upgrade: WebSocket\r\n' +
      'Connection: Upgrade\r\n' +
      'Origin: http://grafana.invalid\r\n' +
      '\r\n',
    'utf8'
  );
}

function draft76Handshake() {
  const head =
    'GET /livereload HTTP/1.1\r\n' +
    'Host: grafana.invalid\r\n' +
    'Upgrade: WebSocket\r\n' +
    'Connection: Upgrade\r\n' +
    'Origin: http://grafana.invalid\r\n' +
    'Sec-WebSocket-Key1: 1 x\r\n' +
    'Sec-WebSocket-Key2: 2 y\r\n' +
    '\r\n';
  return Buffer.concat([Buffer.from(head, 'utf8'), Buffer.alloc(8, 0x61)]);
}

function textFrame(text) {
  return Buffer.concat([Buffer.from([0x00]), Buffer.from(text, 'utf8'), Buffer.from([0xff])]);
}

function send(host, port, handshake, afterOpen) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    const socket = net.connect({ host, port }, () => {
      socket.write(handshake);
    });
    socket.on('data', (chunk) => chunks.push(chunk));
    socket.on('error', reject);
    const started = Date.now();
    const timer = setInterval(() => {
      const buf = Buffer.concat(chunks);
      if (buf.includes(Buffer.from('101')) || Date.now() - started > 1000) {
        clearInterval(timer);
        socket.write(afterOpen);
        setTimeout(() => {
          socket.destroy();
          resolve(Buffer.concat(chunks));
        }, 300);
      }
    }, 20);
  });
}
