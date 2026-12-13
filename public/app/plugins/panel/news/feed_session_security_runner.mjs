// Drives the news-panel feed loader in a real browser against the session server
// started by feed_session_security_test.go.
//
//   node feed_session_security_runner.mjs bundle
//   node feed_session_security_runner.mjs drive <origin>
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = path.dirname(fileURLToPath(import.meta.url));

function bundleFile(rel, seen, parts) {
  const abs = path.resolve(dir, rel);
  if (seen.has(abs)) {
    return;
  }
  seen.add(abs);
  const stripped = stripTypeScriptTypes(fs.readFileSync(abs, 'utf8'), { mode: 'strip' });
  const specRe = /from\s*['"](\.[^'"]+)['"]/g;
  const specs = [];
  let match;
  while ((match = specRe.exec(stripped)) !== null) {
    specs.push(match[1]);
  }
  for (const spec of specs) {
    const target = spec.endsWith('.ts') || spec.endsWith('.tsx') ? spec : `${spec}.ts`;
    bundleFile(path.join(path.dirname(rel), target), seen, parts);
  }
  const body = stripped
    .replace(/^\s*import[\s\S]*?;[ \t]*$/gm, '')
    .replace(/^export\s+(?=async function|function|const|class|let|var)/gm, '');
  parts.push(body);
}

export function bundleFeedLoader() {
  const parts = [];
  bundleFile('feed.ts', new Set(), parts);
  return `${parts.join('\n')}\nglobalThis.loadFeed = loadFeed;\n`;
}

function chromeBinary() {
  const candidates = [
    process.env.CHROME_PATH,
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(`no Chrome binary found (set CHROME_PATH); looked in ${candidates.join(', ')}`);
}

function messageText(data) {
  if (typeof data === 'string') {
    return data;
  }
  if (Buffer.isBuffer(data)) {
    return data.toString('utf8');
  }
  if (data instanceof ArrayBuffer) {
    return Buffer.from(data).toString('utf8');
  }
  return String(data);
}

function connectCdp(wsUrl) {
  const ws = new WebSocket(wsUrl);
  let nextId = 0;
  const pending = new Map();
  const eventWaiters = [];

  const opened = new Promise((resolve, reject) => {
    ws.addEventListener('open', () => resolve());
    ws.addEventListener('error', () => reject(new Error(`CDP websocket failed: ${wsUrl}`)));
  });

  ws.addEventListener('message', (event) => {
    const message = JSON.parse(messageText(event.data));
    if (message.id && pending.has(message.id)) {
      const { resolve, reject } = pending.get(message.id);
      pending.delete(message.id);
      if (message.error) {
        reject(new Error(`${message.error.message || 'CDP error'}: ${JSON.stringify(message.error)}`));
      } else {
        resolve(message.result);
      }
      return;
    }
    if (message.method) {
      for (const waiter of eventWaiters) {
        waiter(message);
      }
    }
  });

  function send(method, params = {}) {
    const id = ++nextId;
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      ws.send(JSON.stringify({ id, method, params }));
    });
  }

  function waitFor(method, timeoutMs) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`timed out waiting for ${method}`)), timeoutMs);
      const waiter = (message) => {
        if (message.method !== method) {
          return;
        }
        clearTimeout(timer);
        const index = eventWaiters.indexOf(waiter);
        if (index >= 0) {
          eventWaiters.splice(index, 1);
        }
        resolve(message.params);
      };
      eventWaiters.push(waiter);
    });
  }

  return { opened, send, waitFor, close: () => ws.close() };
}

const exerciseExpression = `
(async () => {
  if (typeof loadFeed !== 'function') {
    throw new Error('loadFeed was not installed from the news panel bundle');
  }
  const cases = [];
  async function readSession() {
    const rsp = await fetch('/api/session');
    const body = await rsp.json();
    return { status: rsp.status, orgId: body.orgId ?? null };
  }
  async function establish() {
    const rsp = await fetch('/establish-session', { method: 'POST' });
    if (!rsp.ok) {
      throw new Error('establish-session failed: ' + rsp.status);
    }
  }
  async function run(label, request) {
    await establish();
    const before = await readSession();
    let thrown = null;
    try {
      await request();
    } catch (err) {
      thrown = err && err.message ? err.message : String(err);
    }
    const after = await readSession();
    cases.push({ label, before, after, thrown });
  }

  const origin = location.origin;
  await run('control-fetch-logout', () => fetch('/logout'));
  await run('control-fetch-switch-org', () => fetch('/profile/switch-org/2'));
  await run('loadFeed-relative-logout', () => loadFeed('/logout'));
  await run('loadFeed-absolute-logout', () => loadFeed(origin + '/logout'));
  await run('loadFeed-scheme-relative-logout', () => loadFeed('//' + location.host + '/logout'));
  await run('loadFeed-relative-switch-org', () => loadFeed('/profile/switch-org/2'));
  await run('loadFeed-absolute-switch-org', () => loadFeed(origin + '/profile/switch-org/2'));
  await run('loadFeed-query-logout', () => loadFeed('/logout?continue=/'));
  const traceRsp = await fetch('/api/trace');
  const trace = await traceRsp.json();
  return { cases, trace };
})()
`;

async function drive(origin) {
  const debugPort = 9222 + Math.floor(Math.random() * 1000);
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'news-feed-chrome-'));
  const chrome = spawn(
    chromeBinary(),
    [
      '--headless=new',
      '--no-sandbox',
      '--disable-gpu',
      '--disable-dev-shm-usage',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-background-networking',
      `--remote-debugging-port=${debugPort}`,
      '--remote-allow-origins=*',
      `--user-data-dir=${userDataDir}`,
      'about:blank',
    ],
    { stdio: ['ignore', 'pipe', 'pipe'] }
  );
  chrome.stderr.on('data', (chunk) => {
    process.stderr.write(chunk);
  });

  try {
    const version = await waitForDebugPort(debugPort, chrome);
    const browser = connectCdp(version.webSocketDebuggerUrl);
    await browser.opened;
    const { targetId } = await browser.send('Target.createTarget', { url: 'about:blank' });
    const targets = await browser.send('Target.getTargets');
    const page = targets.targetInfos.find((info) => info.targetId === targetId);
    if (!page) {
      throw new Error('Chrome did not create a page target');
    }
    const list = await fetch(`http://127.0.0.1:${debugPort}/json/list`).then((rsp) => rsp.json());
    const described = list.find((entry) => entry.id === targetId);
    if (!described) {
      throw new Error('Chrome debugging list has no page websocket');
    }
    const pageCdp = connectCdp(described.webSocketDebuggerUrl);
    await pageCdp.opened;
    await pageCdp.send('Page.enable');
    const loaded = pageCdp.waitFor('Page.loadEventFired', 15000);
    await pageCdp.send('Page.navigate', { url: `${origin}/` });
    await loaded;
    const evaluated = await pageCdp.send('Runtime.evaluate', {
      expression: exerciseExpression,
      awaitPromise: true,
      returnByValue: true,
    });
    pageCdp.close();
    browser.close();
    if (evaluated.exceptionDetails) {
      const text = evaluated.exceptionDetails.text || 'evaluate failed';
      const description = evaluated.exceptionDetails.exception?.description || '';
      throw new Error(`${text} ${description}`.trim());
    }
    process.stdout.write(JSON.stringify(evaluated.result.value));
  } finally {
    chrome.kill('SIGKILL');
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

async function waitForDebugPort(port, chrome) {
  const deadline = Date.now() + 15000;
  let lastError;
  while (Date.now() < deadline) {
    if (chrome.exitCode !== null) {
      throw new Error(`Chrome exited before the debugging port opened (code ${chrome.exitCode})`);
    }
    try {
      const rsp = await fetch(`http://127.0.0.1:${port}/json/version`);
      if (rsp.ok) {
        return await rsp.json();
      }
    } catch (err) {
      lastError = err;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`Chrome debugging port did not open: ${lastError}`);
}

const command = process.argv[2];
if (command === 'bundle') {
  process.stdout.write(bundleFeedLoader());
} else if (command === 'drive') {
  const origin = process.argv[3];
  if (!origin) {
    throw new Error('drive requires an origin');
  }
  await drive(origin);
} else {
  throw new Error('usage: node feed_session_security_runner.mjs bundle|drive <origin>');
}
