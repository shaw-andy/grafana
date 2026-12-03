/**
 * @jest-environment <rootDir>/public/app/features/live/centrifuge/nodeWebSocketEnvironment.js
 */
import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { of } from 'rxjs';

import { config } from '@grafana/runtime';
import { contextSrv } from 'app/core/services/context_srv';
import { loadUrlToken } from 'app/core/utils/urlToken';

import { initGrafanaLive } from '../index';

import { CentrifugeService, type CentrifugeSrvDeps } from './service';

const placeholderAuthToken = 'PLACEHOLDER_AUTH_TOKEN';

interface CapturedUpgrade {
  target: string;
}

function requestHasLoginToken(target: string): boolean {
  const parsed = new URL(target, 'http://127.0.0.1');
  if (parsed.searchParams.has('auth_token')) {
    return true;
  }
  return parsed.search.includes(placeholderAuthToken) || parsed.pathname.includes(placeholderAuthToken);
}

async function captureUpgrades(run: (origin: string) => void): Promise<CapturedUpgrade[]> {
  const captured: CapturedUpgrade[] = [];
  const server = http.createServer((req, res) => {
    captured.push({ target: req.url ?? '' });
    // Complete the upgrade, then drop the socket. Centrifuge treats that as a
    // transport close and opens the same endpoint again.
    const key = req.headers['sec-websocket-key'];
    if (typeof key !== 'string') {
      res.writeHead(400);
      res.end();
      return;
    }
    const accept = crypto
      .createHash('sha1')
      .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
      .digest('base64');
    res.writeHead(101, {
      Upgrade: 'websocket',
      Connection: 'Upgrade',
      'Sec-WebSocket-Accept': accept,
    });
    res.end();
    setTimeout(() => req.socket.destroy(), 20);
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });

  const { port } = server.address() as AddressInfo;
  try {
    run(`http://127.0.0.1:${port}`);
    const deadline = Date.now() + 4000;
    while (captured.length < 2 && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    return captured;
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
}

function assertLoginTokenStaysOffTheWire(captured: CapturedUpgrade[]) {
  expect(captured.length).toBeGreaterThanOrEqual(2);
  const leaked = captured.filter((entry) => requestHasLoginToken(entry.target));
  expect(leaked).toEqual([]);
}

describe('Grafana Live websocket login token', () => {
  beforeEach(() => {
    config.liveEnabled = true;
    config.appSubUrl = '';
    config.liveNamespaced = false;
    contextSrv.user.orgRole = 'Admin';
    contextSrv.user.orgId = 1;
  });

  it('does not send the page auth_token on the live websocket handshake or on reconnect', async () => {
    const captured = await captureUpgrades((origin) => {
      window.history.replaceState(null, '', `/?auth_token=${placeholderAuthToken}`);
      Object.defineProperty(window, 'location', {
        configurable: true,
        value: {
          origin,
          search: `?auth_token=${placeholderAuthToken}`,
          href: `${origin}/?auth_token=${placeholderAuthToken}`,
          pathname: '/',
        },
      });

      initGrafanaLive();
    });

    assertLoginTokenStaysOffTheWire(captured);
  });

  it('does not send a cached auth_token after it has been removed from the page URL', async () => {
    const captured = await captureUpgrades((origin) => {
      Object.defineProperty(window, 'location', {
        configurable: true,
        value: {
          origin,
          search: `?auth_token=${placeholderAuthToken}`,
          href: `${origin}/?auth_token=${placeholderAuthToken}`,
          pathname: '/',
        },
      });
      expect(loadUrlToken()).toBe(placeholderAuthToken);

      window.location.search = '';
      window.location.href = `${origin}/`;
      expect(window.location.search).toBe('');

      initGrafanaLive();
    });

    assertLoginTokenStaysOffTheWire(captured);
  });

  it('does not put a supplied login token on the centrifuge endpoint used for connect and reconnect', async () => {
    const captured = await captureUpgrades((origin) => {
      const deps: CentrifugeSrvDeps = {
        grafanaAuthToken: placeholderAuthToken,
        appUrl: origin,
        namespace: '1',
        orgRole: 'Admin',
        liveEnabled: true,
        dataStreamSubscriberReadiness: of(true),
      };
      new CentrifugeService(deps);
    });

    assertLoginTokenStaysOffTheWire(captured);
  });
});
