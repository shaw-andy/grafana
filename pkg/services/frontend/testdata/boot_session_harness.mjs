// Loads a frontend-service page, runs its inline scripts, then runs the real
// public/boot/index.ts. Type-only imports are removed first because they have
// no runtime behavior and this process cannot resolve the workspace packages.
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { pathToFileURL } from 'node:url';

const pageURL = process.argv[2];
const bootSource = process.argv[3];
const resultPath = process.argv[4];
const sessionCookie = process.env.SESSION_COOKIE || '';

const realFetch = globalThis.fetch.bind(globalThis);

function writeResult(result) {
  fs.writeFileSync(resultPath, JSON.stringify(result));
}

const pageResponse = await realFetch(pageURL, { redirect: 'manual' });
const html = await pageResponse.text();
if (pageResponse.status !== 200) {
  writeResult({ status: pageResponse.status, fetches: [] });
  process.exit(0);
}

globalThis.window = globalThis;
globalThis.location = new URL(pageURL);
globalThis.document = {
  cookie: '',
  documentElement: { lang: '' },
  body: { classList: { add() {} } },
  head: { appendChild() {} },
  querySelector() {
    return null;
  },
  getElementById() {
    return null;
  },
  createElement() {
    return { rel: '', type: '', id: '', href: '' };
  },
};

const fetches = [];
globalThis.fetch = async (input, init) => {
  let url;
  if (typeof input === 'string') {
    url = new URL(input, globalThis.location.href);
  } else if (input instanceof URL) {
    url = input;
  } else {
    url = new URL(input.url, globalThis.location.href);
  }
  const request = new Request(url, init);
  const headers = new Headers(request.headers);
  const sameOrigin = url.origin === new URL(globalThis.location.href).origin;
  const sendCookie =
    sessionCookie !== '' &&
    (request.credentials === 'include' || (request.credentials === 'same-origin' && sameOrigin));
  if (sendCookie) {
    headers.set('cookie', sessionCookie);
  }
  fetches.push({
    pathname: url.pathname,
    credentials: request.credentials,
    cookie: sendCookie,
  });
  // Cookie is a forbidden request header for the fetch Headers API. The user
  // agent appends it while sending, which is this transport.
  return transportFetch(url, request.method, headers);
};

function transportFetch(url, method, headers) {
  const client = url.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const req = client.request(
      url,
      { method, headers: Object.fromEntries(headers.entries()) },
      (response) => {
        const chunks = [];
        response.on('data', (chunk) => chunks.push(chunk));
        response.on('end', () => {
          const headerPairs = [];
          for (const [name, value] of Object.entries(response.headers)) {
            const values = Array.isArray(value) ? value : [value];
            for (const item of values) {
              if (item != null) {
                headerPairs.push([name, String(item)]);
              }
            }
          }
          resolve(
            new Response(Buffer.concat(chunks), {
              status: response.statusCode,
              headers: headerPairs,
            })
          );
        });
      }
    );
    req.on('error', reject);
    req.end();
  });
}

const scripts = html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g);
for (const match of scripts) {
  const source = match[1];
  if (source.trim() === '') {
    continue;
  }
  vm.runInThisContext(source);
}

let boot = fs.readFileSync(bootSource, 'utf8');
boot = boot.replace(/^\s*import\s+\{[^}]*\}\s+from\s+[^;]+;\s*$/gm, (line) => {
  const clause = line.match(/\{([^}]*)\}/)[1];
  const specifiers = clause
    .split(',')
    .map((specifier) => specifier.trim())
    .filter(Boolean);
  if (specifiers.every((specifier) => specifier.startsWith('type '))) {
    return '';
  }
  throw new Error('boot script has a runtime import that the harness would drop: ' + line);
});

const stripped = path.join(os.tmpdir(), `grafana-boot-${process.pid}.ts`);
fs.writeFileSync(stripped, boot);
try {
  await import(pathToFileURL(stripped).href);
  try {
    await globalThis.__grafana_boot_data_promise;
  } catch {
    // A non-bootdata response rejects after the request has already been sent.
  }
} finally {
  fs.unlinkSync(stripped);
}

if (fetches.length === 0) {
  console.error('boot script produced no requests');
  process.exit(1);
}

writeResult({ status: pageResponse.status, fetches });
process.exit(0);
