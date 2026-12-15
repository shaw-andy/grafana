/**
 * Security property: a document from an origin other than the proxy must not be
 * able to read a credentialed response body from the Prometheus basic-auth proxy.
 *
 * Run: node devenv/docker/blocks/auth/prometheus_basic_auth_proxy/cors_credential_read_test.mjs
 *
 * The nginx config under test is the repository file. Only the listen port, the
 * credential file path, and the upstream address are rewritten so the block can
 * run outside compose. Header directives are left as shipped.
 */
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtemp, readFile, rm, writeFile, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import net from 'node:net';

const here = dirname(fileURLToPath(import.meta.url));
const nginxConfPath = join(here, 'nginx.conf');
const USER = 'proxy-user';
const PASSWORD = 'placeholder';
const MARKER = 'prom-query-series-marker';

const failures = [];

function fail(message) {
  failures.push(message);
  console.error(`FAIL ${message}`);
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

function listen(server, port, host = '127.0.0.1') {
  return new Promise((resolve) => server.listen(port, host, resolve));
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(fn, label, timeoutMs = 8000) {
  const start = Date.now();
  let lastError;
  while (Date.now() - start < timeoutMs) {
    try {
      if (await fn()) {
        return;
      }
    } catch (error) {
      lastError = error;
    }
    await sleep(50);
  }
  throw new Error(`timeout waiting for ${label}${lastError ? `: ${lastError.message}` : ''}`);
}

function basicHeader() {
  return `Basic ${Buffer.from(`${USER}:${PASSWORD}`).toString('base64')}`;
}

function exposesCredentialedRead(headers, attackerOrigin) {
  const allowOrigin = headers.get('access-control-allow-origin');
  const allowCredentials = (headers.get('access-control-allow-credentials') || '').toLowerCase();
  // Browsers expose a credentialed response only when credentials are allowed
  // and the allow-origin value is the requesting origin.
  return allowCredentials === 'true' && allowOrigin === attackerOrigin;
}

async function assertServerDoesNotExpose(proxyOrigin, attackerOrigin, method) {
  const response = await fetch(`${proxyOrigin}/api/v1/query?query=up`, {
    method,
    headers: {
      Origin: attackerOrigin,
      Authorization: basicHeader(),
    },
    redirect: 'manual',
  });
  const body = await response.text();
  if (response.status === 200 && body.includes(MARKER) && exposesCredentialedRead(response.headers, attackerOrigin)) {
    fail(`${method} credentialed response from ${proxyOrigin} is readable by ${attackerOrigin}`);
  }
}

class Cdp {
  constructor(ws) {
    this.ws = ws;
    this.next = 1;
    this.pending = new Map();
    this.listeners = [];
    ws.addEventListener('message', (event) => {
      const message = JSON.parse(event.data);
      if (message.id && this.pending.has(message.id)) {
        const pending = this.pending.get(message.id);
        this.pending.delete(message.id);
        if (message.error) {
          pending.reject(new Error(message.error.message || JSON.stringify(message.error)));
        } else {
          pending.resolve(message.result || {});
        }
        return;
      }
      if (message.method) {
        for (const listener of this.listeners) {
          if (listener.method === message.method) {
            listener.fn(message.params || {});
          }
        }
      }
    });
  }

  send(method, params = {}) {
    const id = this.next++;
    const payload = JSON.stringify({ id, method, params });
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(payload);
    });
  }

  once(method) {
    return new Promise((resolve) => {
      const listener = {
        method,
        fn: (params) => {
          this.listeners = this.listeners.filter((item) => item !== listener);
          resolve(params);
        },
      };
      this.listeners.push(listener);
    });
  }
}

async function openPage(debugPort, url) {
  const response = await fetch(`http://127.0.0.1:${debugPort}/json/new?${encodeURI(url)}`, { method: 'PUT' });
  if (!response.ok) {
    throw new Error(`opening a browser page failed: ${response.status}`);
  }
  const page = await response.json();
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve, { once: true });
    ws.addEventListener('error', () => reject(new Error('browser devtools socket failed')), { once: true });
  });
  return { page, cdp: new Cdp(ws), ws };
}

async function signIn(debugPort, proxyOrigin) {
  const { cdp, ws } = await openPage(debugPort, 'about:blank');
  cdp.listeners.push({
    method: 'Fetch.authRequired',
    fn: (params) => {
      cdp
        .send('Fetch.continueWithAuth', {
          requestId: params.requestId,
          authChallengeResponse: {
            response: 'ProvideCredentials',
            username: USER,
            password: PASSWORD,
          },
        })
        .catch(() => {});
    },
  });
  cdp.listeners.push({
    method: 'Fetch.requestPaused',
    fn: (params) => {
      cdp.send('Fetch.continueRequest', { requestId: params.requestId }).catch(() => {});
    },
  });
  await cdp.send('Page.enable');
  await cdp.send('Fetch.enable', { handleAuthRequests: true });
  const loaded = cdp.once('Page.loadEventFired');
  await cdp.send('Page.navigate', { url: `${proxyOrigin}/` });
  await loaded;
  const body = await cdp.send('Runtime.evaluate', {
    expression: `fetch(${JSON.stringify(`${proxyOrigin}/api/v1/query?query=up`)}).then(async (response) => response.text()).catch(() => '')`,
    awaitPromise: true,
    returnByValue: true,
  });
  await cdp.send('Fetch.disable');
  ws.close();
  const text = body?.result?.value || '';
  if (!text.includes(MARKER)) {
    throw new Error('sign-in did not reach the proxied response');
  }
}

async function browserRead(debugPort, attackerOrigin, proxyOrigin) {
  const { cdp, ws } = await openPage(debugPort, 'about:blank');
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  const loaded = cdp.once('Page.loadEventFired');
  await cdp.send('Page.navigate', { url: `${attackerOrigin}/` });
  await loaded;
  const target = `${proxyOrigin}/api/v1/query?query=up`;
  const evaluated = await cdp.send('Runtime.evaluate', {
    expression: `fetch(${JSON.stringify(target)}, {credentials: 'include'}).then(async (response) => ({status: response.status, text: await response.text()})).catch((error) => ({error: String(error && error.name) + ': ' + String(error && error.message)}))`,
    awaitPromise: true,
    returnByValue: true,
  });
  ws.close();
  return evaluated?.result?.value || { error: 'no browser result' };
}

function findChrome() {
  const candidates = [
    process.env.CHROME_PATH,
    '/usr/local/bin/google-chrome',
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);
  for (const candidate of candidates) {
    const check = spawnSync(candidate, ['--version'], { encoding: 'utf8' });
    if (check.status === 0) {
      return candidate;
    }
  }
  throw new Error('Chrome is required to exercise the cross-origin read');
}

async function writeNginxConf(root, backendPort, proxyPort) {
  const hashed = spawnSync('openssl', ['passwd', '-apr1', PASSWORD], { encoding: 'utf8' });
  if (hashed.status !== 0) {
    throw new Error('openssl could not create the proxy credential file');
  }
  const htpasswdPath = join(root, 'htpasswd');
  await writeFile(htpasswdPath, `${USER}:${hashed.stdout.trim()}\n`);
  const source = await readFile(nginxConfPath, 'utf8');
  let conf = source
    .replace('listen 10090;', `listen 127.0.0.1:${proxyPort};`)
    .replace('auth_basic_user_file /etc/nginx/htpasswd;', `auth_basic_user_file ${htpasswdPath};`)
    .replace('proxy_pass http://prometheus:9090/;', `proxy_pass http://127.0.0.1:${backendPort}/;`);
  if (conf === source) {
    throw new Error('the shipped nginx.conf no longer has the listen, credential file, or upstream lines this harness rewrites');
  }
  conf = conf.replace(
    'events { }',
    `pid ${join(root, 'nginx.pid')};\nevents { }\n`
  );
  conf = conf.replace(
    'http {',
    `http {\n  client_body_temp_path ${join(root, 'body')};\n  proxy_temp_path ${join(root, 'proxy')};\n  fastcgi_temp_path ${join(root, 'fastcgi')};\n  uwsgi_temp_path ${join(root, 'uwsgi')};\n  scgi_temp_path ${join(root, 'scgi')};\n  access_log ${join(root, 'access.log')};\n  error_log ${join(root, 'error.log')} info;\n`
  );
  const confPath = join(root, 'nginx.conf');
  await writeFile(confPath, conf);
  return confPath;
}

async function main() {
  const chromePath = findChrome();
  const root = await mkdtemp(join(tmpdir(), 'prom-proxy-cors-'));
  await mkdir(join(root, 'logs'));
  const backendPort = await freePort();
  const proxyPort = await freePort();
  const attackerPort = await freePort();
  const debugPort = await freePort();
  const proxyOrigin = `http://127.0.0.1:${proxyPort}`;
  const attackerOrigins = [`http://127.0.0.1:${attackerPort}`, `http://localhost:${attackerPort}`];

  const backend = createServer((request, response) => {
    const body = JSON.stringify({ status: 'success', data: MARKER });
    response.writeHead(200, {
      'content-type': 'application/json',
      'content-length': Buffer.byteLength(body),
    });
    if (request.method === 'HEAD' || request.method === 'OPTIONS') {
      response.end();
      return;
    }
    response.end(body);
  });
  const attacker = createServer((_request, response) => {
    const body = '<!doctype html><title>other-origin</title>';
    response.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    response.end(body);
  });
  await listen(backend, backendPort);
  await listen(attacker, attackerPort, '0.0.0.0');

  const confPath = await writeNginxConf(root, backendPort, proxyPort);
  const nginx = spawn('nginx', ['-c', confPath, '-p', join(root, 'logs'), '-g', 'daemon off;'], {
    stdio: 'ignore',
  });
  let nginxExited = false;
  nginx.on('exit', () => {
    nginxExited = true;
  });
  const chromeProfile = join(root, 'chrome');
  await mkdir(chromeProfile);
  const chrome = spawn(
    chromePath,
    [
      '--headless=new',
      '--no-sandbox',
      '--disable-gpu',
      '--disable-dev-shm-usage',
      `--remote-debugging-port=${debugPort}`,
      `--user-data-dir=${chromeProfile}`,
      'about:blank',
    ],
    { stdio: 'ignore' }
  );

  try {
    await waitFor(async () => {
      if (nginxExited) {
        throw new Error('nginx exited while starting');
      }
      const probe = await fetch(`${proxyOrigin}/`, { headers: { Authorization: basicHeader() } }).catch(() => null);
      return probe && probe.status === 200;
    }, 'nginx proxy');
    await waitFor(async () => {
      const version = await fetch(`http://127.0.0.1:${debugPort}/json/version`).catch(() => null);
      return version && version.ok;
    }, 'chrome devtools');

    for (const attackerOrigin of attackerOrigins) {
      for (const method of ['GET', 'POST']) {
        await assertServerDoesNotExpose(proxyOrigin, attackerOrigin, method);
      }
    }

    await signIn(debugPort, proxyOrigin);
    for (const attackerOrigin of attackerOrigins) {
      const result = await browserRead(debugPort, attackerOrigin, proxyOrigin);
      if (!result.error && result.text && result.text.includes(MARKER)) {
        fail(`browser document at ${attackerOrigin} read the proxied query body`);
      }
    }
  } finally {
    chrome.kill('SIGKILL');
    nginx.kill('SIGQUIT');
    backend.close();
    attacker.close();
    await sleep(200);
    await rm(root, { recursive: true, force: true });
  }

  if (failures.length) {
    process.exitCode = 1;
    return;
  }
  console.log('PASS credentialed cross-origin reads are not exposed');
}

main().catch((error) => {
  console.error(`ERROR ${error.message}`);
  process.exitCode = 2;
});
