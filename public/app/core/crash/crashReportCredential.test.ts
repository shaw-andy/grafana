import './crashReportCredential.setup';

import { faro } from '@grafana/faro-web-sdk';
import { config, locationService } from '@grafana/runtime';
import { initializeLoggersRegistry } from '@grafana/runtime/unstable';

import { contextSrv } from '../services/context_srv';
import { handleRedirectTo } from '../navigation/handleRedirectTo';

import { initializeCrashDetection } from './index';

// Obvious stand-in for the auth_token query value. Not a credential.
const credential = 'URL_LOGIN_CREDENTIAL_PLACEHOLDER';
const pagePath = `/d/uid?orgId=1&auth_token=${credential}`;

const mockInitCrashDetection = jest.fn();

jest.mock('crashme', () => {
  const actual = jest.requireActual('crashme');
  return {
    ...actual,
    initCrashDetection: (options: unknown) => {
      mockInitCrashDetection(options);
    },
    initDetectorWorker: (options: unknown) => actual.initDetectorWorker(options),
  };
});

// Registers the real detector with the options this module ships.
import './detector.worker';

type CrashOptions = {
  updateInfo: (report: Record<string, unknown>) => void;
  reportCrash: (report: Record<string, unknown>) => Promise<boolean>;
  reportStaleTab: (report: Record<string, unknown>) => Promise<boolean>;
};

type RecordedLog = { args: unknown; options?: { context?: Record<string, unknown> } };

function installSharedWorker() {
  if (typeof window.SharedWorker === 'undefined') {
    class SharedWorkerPolyfill {
      port = { start() {}, addEventListener() {}, postMessage() {}, close() {} };
    }
    Object.defineProperty(window, 'SharedWorker', { configurable: true, writable: true, value: SharedWorkerPolyfill });
  }
}

function installMemoryIndexedDB() {
  const databases = new Map<string, MemoryDatabase>();

  class MemoryDatabase {
    private tabs = new Map<IDBValidKey, unknown>();
    private storeReady = false;
    objectStoreNames = {
      contains: (name: string) => name === 'tabs' && this.storeReady,
    };
    createObjectStore(name: string) {
      if (name === 'tabs') {
        this.storeReady = true;
      }
      return this.store();
    }
    transaction() {
      return { objectStore: () => this.store() };
    }
    store() {
      return {
        put: (value: { id: IDBValidKey }) => {
          this.tabs.set(value.id, structuredClone(value));
        },
        delete: (id: IDBValidKey) => {
          this.tabs.delete(id);
        },
        getAll: () => {
          const request: { result?: unknown; onsuccess?: () => void } = {};
          queueMicrotask(() => {
            request.result = [...this.tabs.values()].map((value) => structuredClone(value));
            request.onsuccess?.();
          });
          return request;
        },
      };
    }
  }

  const open = (name: string) => {
    const request: {
      result?: MemoryDatabase;
      onsuccess?: () => void;
      onupgradeneeded?: (event: { target: { result: MemoryDatabase } }) => void;
      onerror?: () => void;
    } = {};
    queueMicrotask(() => {
      let db = databases.get(name);
      if (!db) {
        db = new MemoryDatabase();
        request.result = db;
        request.onupgradeneeded?.({ target: { result: db } });
        databases.set(name, db);
      }
      request.result = db;
      request.onsuccess?.();
    });
    return request;
  };

  Object.defineProperty(globalThis, 'indexedDB', { configurable: true, writable: true, value: { open } });
  Object.defineProperty(window, 'indexedDB', { configurable: true, writable: true, value: { open } });
}

async function flushMicrotasks() {
  for (let i = 0; i < 5; i++) {
    await Promise.resolve();
  }
}

function recordedText(records: RecordedLog[]): string {
  return JSON.stringify(records.map((record) => record.options?.context ?? record));
}

describe('crash reports and URL login credentials', () => {
  const pushed: RecordedLog[] = [];
  let originalPushLog: typeof faro.api.pushLog;
  let loggingEnabled = false;

  beforeAll(() => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    initializeLoggersRegistry();
    warn.mockRestore();
  });

  beforeEach(() => {
    installSharedWorker();
    mockInitCrashDetection.mockClear();
    pushed.length = 0;

    loggingEnabled = config.grafanaJavascriptAgent.enabled;
    config.grafanaJavascriptAgent.enabled = true;

    contextSrv.user.email = 'user@example.com';
    contextSrv.user.login = 'user';
    contextSrv.user.name = 'User Example';
    contextSrv.user.isSignedIn = true;

    originalPushLog = faro.api.pushLog.bind(faro.api);
    faro.api.pushLog = ((args: unknown, options?: RecordedLog['options']) => {
      pushed.push({ args, options });
      return originalPushLog(args as never, options as never);
    }) as typeof faro.api.pushLog;

    locationService.push(pagePath);
    window.history.pushState(null, '', pagePath);
  });

  afterEach(() => {
    faro.api.pushLog = originalPushLog;
    config.grafanaJavascriptAgent.enabled = loggingEnabled;
    jest.useRealTimers();
  });

  async function reportStoredPage(report: Record<string, unknown>) {
    const options = mockInitCrashDetection.mock.calls[0][0] as CrashOptions;
    await options.reportCrash(report);
    await options.reportStaleTab(report);
  }

  it('does not send the URL login credential when a crash or stale tab is reported', async () => {
    handleRedirectTo();
    initializeCrashDetection();

    const options = mockInitCrashDetection.mock.calls[0][0] as CrashOptions;
    const report: Record<string, unknown> = {
      id: 'tab-1',
      tabFirstActive: 1,
      tabLastActive: 1,
      workerLastActive: 1,
    };
    options.updateInfo(report);
    // crashme's client worker persists a structured clone of the report and the detector
    // posts that stored object back to reportCrash / reportStaleTab.
    const stored = structuredClone(report);

    await options.reportCrash(stored);
    await options.reportStaleTab(stored);

    expect(recordedText(pushed)).not.toContain(credential);
  });

  it('does not log the credential from a report the detector emits for a stale or crashed tab', async () => {
    installMemoryIndexedDB();
    jest.useFakeTimers({ doNotFake: ['queueMicrotask', 'nextTick', 'setImmediate'] });
    handleRedirectTo();
    initializeCrashDetection();

    const options = mockInitCrashDetection.mock.calls[0][0] as CrashOptions;
    const now = Date.now();
    const staleReport: Record<string, unknown> = {
      id: 'stale-tab',
      tabFirstActive: now,
      tabLastActive: now,
      workerLastActive: now,
    };
    options.updateInfo(staleReport);
    const storedStale = structuredClone(staleReport);
    storedStale.tabLastActive = now - 10_000;
    storedStale.workerLastActive = now;

    const crashedReport: Record<string, unknown> = {
      id: 'crashed-tab',
      tabFirstActive: now,
      tabLastActive: now,
      workerLastActive: now,
    };
    options.updateInfo(crashedReport);
    const storedCrashed = structuredClone(crashedReport);
    storedCrashed.workerLastActive = now - 10_000;
    storedCrashed.tabLastActive = now - 10_000;

    const messages: Array<{ event?: string; report?: Record<string, unknown> }> = [];
    const port = {
      start() {},
      addEventListener() {},
      postMessage(data: { event?: string; report?: Record<string, unknown> }) {
        messages.push(data);
      },
    };

    window.dispatchEvent(Object.assign(new Event('connect'), { ports: [port] }));
    await flushMicrotasks();

    const openRequest = indexedDB.open('grafana.crashes') as unknown as {
      result?: { transaction: () => { objectStore: () => { put: (value: unknown) => void } } };
    };
    await flushMicrotasks();
    const db = openRequest.result;
    expect(db).toBeDefined();
    const store = db!.transaction().objectStore();
    store.put({
      id: 'active-tab',
      tabFirstActive: now,
      tabLastActive: now,
      workerLastActive: now,
      app: { url: 'https://grafana.example/d/other', version: '1' },
    });
    store.put(storedStale);
    store.put(storedCrashed);

    jest.advanceTimersByTime(5000);
    await flushMicrotasks();

    const delivered = messages.filter(
      (message) => message.event === 'crash-detected' || message.event === 'stale-tab-detected'
    );
    expect(delivered.length).toBeGreaterThan(0);
    for (const message of delivered) {
      await reportStoredPage(message.report ?? {});
    }

    expect(recordedText(pushed)).not.toContain(credential);
  });
});
