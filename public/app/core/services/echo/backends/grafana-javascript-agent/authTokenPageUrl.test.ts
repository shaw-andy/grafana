import { FetchTransport, initializeFaro, SessionInstrumentation } from '@grafana/faro-web-sdk';
import { locationService } from '@grafana/runtime';

import { prepareContext } from 'app/core/crash/crash.utils';

import { beforeSendHandler } from './beforeSendHandler';
import { setupFaroPageMeta } from './faroPageMeta';

const CREDENTIAL = 'placeholder-token';
const COLLECTOR_PATH = '/log-grafana-javascript-agent';

/**
 * The product wires Faro like GrafanaJavascriptAgentBackend: SessionInstrumentation emits
 * a session signal while initializeFaro is still running, setupFaroPageMeta then copies
 * window.location.href, and beforeSendHandler is the last filter before FetchTransport
 * posts getTransportBody to the collector.
 */
describe('frontend observability auth_token redaction', () => {
  const originalHref = window.location.href;
  const fetchMock = jest.fn();

  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    fetchMock.mockReset();
    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      headers: { get: () => null },
      text: () => Promise.resolve(''),
    });
    window.fetch = fetchMock;
  });

  afterEach(() => {
    window.history.replaceState({}, '', originalHref);
  });

  async function flushTransport() {
    for (let i = 0; i < 20; i++) {
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
  }

  function postedBodies(): string[] {
    return fetchMock.mock.calls.map((call) => String(call[1]?.body ?? ''));
  }

  it('does not post auth_token on the session signal, later logs, or a crash-report context', async () => {
    window.history.replaceState({}, '', `/d/abc?orgId=1&auth_token=${CREDENTIAL}&from=now-1h`);

    const history = locationService.getHistory();
    const originalListen = history.listen;
    const unlistens: Array<() => void> = [];
    history.listen = (listener) => {
      const unlisten = originalListen(listener);
      unlistens.push(unlisten);
      return unlisten;
    };

    try {
      const faro = initializeFaro({
        isolate: true,
        app: { name: 'grafana-frontend', version: 'test' },
        instrumentations: [new SessionInstrumentation()],
        transports: [new FetchTransport({ url: COLLECTOR_PATH, requestTimeoutMs: 0 })],
        batching: { enabled: false },
        sessionTracking: { enabled: true, persistent: true },
        beforeSend: (item) => beforeSendHandler(false, item),
      });

      expect(faro).toBeDefined();
      await flushTransport();
      expect(postedBodies().length).toBeGreaterThan(0);

      setupFaroPageMeta(faro!);
      faro!.api.pushLog(['panel rendered']);
      await flushTransport();

      window.history.replaceState({}, '', `/explore?orgId=1&auth_token=${CREDENTIAL}`);
      locationService.push('/explore');
      faro!.api.pushLog(['after navigation']);
      await flushTransport();

      const crashContext = prepareContext({
        app: { version: 'test', url: window.location.href },
      });
      faro!.api.pushLog(['browser crash detected'], { context: crashContext });
      await flushTransport();

      const bodies = postedBodies();
      const combined = bodies.join('\n');
      expect(combined).toContain('/d/abc');
      expect(combined).toContain('panel rendered');
      expect(combined).toContain('after navigation');
      expect(combined).toContain('browser crash detected');
      expect(combined).toContain('/explore');
      expect(combined).not.toContain(CREDENTIAL);
      expect(combined).not.toContain('auth_token');
    } finally {
      unlistens.forEach((unlisten) => unlisten());
      history.listen = originalListen;
    }
  });
});
