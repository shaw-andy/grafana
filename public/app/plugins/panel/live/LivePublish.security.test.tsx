import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Observable } from 'rxjs';

import {
  createTheme,
  LiveChannelConnectionState,
  LiveChannelEventType,
  LiveChannelScope,
  type LiveChannelEvent,
} from '@grafana/data';
import { config, setBackendSrv, setGrafanaLiveSrv, type GrafanaLiveSrv } from '@grafana/runtime';
import type { CodeMirrorEditorProps } from '@grafana/ui/unstable';
import { BackendSrv } from 'app/core/services/backend_srv';

import { getPanelProps } from '../test-utils';

import { LivePanel } from './LivePanel';
import { type LivePanelOptions, MessageDisplayMode, MessagePublishMode } from './types';

jest.mock('@grafana/ui/unstable', () => ({
  ...jest.requireActual('@grafana/ui/unstable'),
  CodeMirrorEditor: ({ value, onChange, 'aria-label': ariaLabel }: CodeMirrorEditorProps) => (
    <textarea aria-label={ariaLabel} value={value} onChange={(event) => onChange(event.currentTarget.value)} />
  ),
}));

const ORIGIN = 'http://grafana.example';

interface CapturedRequest {
  method: string;
  pathname: string;
  href: string;
  credentials: RequestCredentials;
  body: string;
}

/**
 * Resolution applied to a relative fetch URL before it is sent. The document
 * base URL comes from the page <base href>, and dot segments are removed, so
 * api/live/push/../../admin/... is requested as /api/admin/...
 */
function resolveAgainstDocument(url: string): URL {
  return new URL(url, document.baseURI);
}

function isConfinedToLivePush(pathname: string, appSubUrl: string): boolean {
  const prefix = `${appSubUrl}/api/live/push/`;
  if (!pathname.startsWith(prefix)) {
    return false;
  }
  const segment = pathname.slice(prefix.length);
  return segment.length > 0 && !segment.includes('/');
}

function setDocumentBase(appSubUrl: string) {
  const href = `${ORIGIN}${appSubUrl}/`;
  let base = document.head.querySelector('base');
  if (!base) {
    base = document.createElement('base');
    document.head.prepend(base);
  }
  base.setAttribute('href', href);
}

describe('Live panel Influx publish request target', () => {
  const originalFetch = window.fetch;
  let captured: CapturedRequest[] = [];

  beforeEach(() => {
    captured = [];
    config.theme2 = createTheme();
    setBackendSrv(new BackendSrv());
    setGrafanaLiveSrv(liveService());
    jest.spyOn(console, 'log').mockImplementation(() => {});
    jest.spyOn(console, 'error').mockImplementation(() => {});

    window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const resolved = resolveAgainstDocument(raw);
      captured.push({
        method: init?.method ?? 'GET',
        pathname: resolved.pathname,
        href: resolved.href,
        credentials: init?.credentials ?? 'same-origin',
        body: typeof init?.body === 'string' ? init.body : '',
      });
      return new Response('{}', {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };
  });

  afterEach(() => {
    window.fetch = originalFetch;
    document.head.querySelector('base')?.remove();
    jest.restoreAllMocks();
  });

  it('posts a single-segment stream to the live push route with the saved body', async () => {
    const body = 'cpu,host=edge value=1';
    await publish('cpu', body, '');

    expect(captured).toEqual([
      {
        method: 'POST',
        pathname: '/api/live/push/cpu',
        href: `${ORIGIN}/api/live/push/cpu`,
        credentials: 'same-origin',
        body,
      },
    ]);
  });

  it.each([
    {
      name: 'parent segments to the admin disable route',
      appSubUrl: '',
      stream: '../../admin/users/1/disable',
      body: 'cpu,host=edge value=1',
    },
    {
      name: 'parent segments to the admin create-user route',
      appSubUrl: '',
      stream: '../../admin/users',
      body: '{"login":"new-user","email":"new-user@example","password":"placeholder"}',
    },
    {
      name: 'percent-encoded dot segments to the admin disable route',
      appSubUrl: '',
      stream: '%2e%2e/%2e%2e/admin/users/1/disable',
      body: 'cpu,host=edge value=1',
    },
    {
      name: 'parent segments under an application subpath',
      appSubUrl: '/grafana',
      stream: '../../admin/users/1/disable',
      body: 'cpu,host=edge value=1',
    },
    {
      name: 'parent segments to the provisioning reload route',
      appSubUrl: '',
      stream: '../../admin/provisioning/dashboards/reload',
      body: 'cpu,host=edge value=1',
    },
  ])('does not send the saved body outside live push ($name)', async ({ appSubUrl, stream, body }) => {
    await publish(stream, body, appSubUrl);

    const outsideLivePush = captured.filter((request) => !isConfinedToLivePush(request.pathname, appSubUrl));
    expect(outsideLivePush).toEqual([]);
    for (const request of captured) {
      expect(request.method).toBe('POST');
      expect(request.credentials).toBe('same-origin');
      expect(request.body).toBe(body);
    }
  });

  async function publish(stream: string, body: string, appSubUrl: string) {
    setDocumentBase(appSubUrl);
    const user = userEvent.setup();
    render(
      <LivePanel
        {...getPanelProps<LivePanelOptions>({
          channel: {
            scope: LiveChannelScope.Stream,
            stream,
            path: 'line',
          },
          publish: MessagePublishMode.Influx,
          display: MessageDisplayMode.None,
          message: body,
        })}
      />
    );

    await user.click(await screen.findByRole('button', { name: 'Publish' }));
    await waitForCapturedRequest();
  }

  async function waitForCapturedRequest() {
    const started = Date.now();
    while (Date.now() - started < 2000) {
      if (captured.length > 0) {
        await new Promise((resolve) => setTimeout(resolve, 30));
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
  }
});

function liveService(): GrafanaLiveSrv {
  return {
    getConnectionState: () => noopObservable<boolean>(),
    getStream: () =>
      new Observable<LiveChannelEvent>((subscriber) => {
        subscriber.next({
          type: LiveChannelEventType.Status,
          id: 'stream/ignored/line',
          timestamp: 0,
          state: LiveChannelConnectionState.Pending,
        });
      }),
    getDataStream: () => noopObservable(),
    getPresence: async () => ({ users: [] }),
    publish: async () => undefined,
  };
}

function noopObservable<T>() {
  return new Observable<T>(() => {});
}
