import { State } from 'centrifuge';
import { type Observable, type Subscription } from 'rxjs';

import { type DataFrameJSON, FieldType, type LiveChannelAddress, LiveChannelScope } from '@grafana/data';
import { StreamingFrameAction } from '@grafana/runtime';

import { isStreamingResponseData, StreamingResponseDataType } from '../data/utils';

import { CentrifugeService, type CentrifugeSrvDeps, type StreamingDataQueryResponse } from './service';

/**
 * CentrifugeService creates the streaming frame at this length and will not
 * shrink it. While the frame timer says the browser is behind, packet values
 * outside this window must be released, and the rows emitted when the timer
 * recovers must fit in the same window.
 */
const STREAM_WINDOW = 100;
const PACKETS_WHILE_BEHIND = STREAM_WINDOW * 3;
// The frame keeps STREAM_WINDOW rows. The packet trimmed on the latest push can
// still be referenced until that turn ends, so retention is the window plus one.
const MAX_RETAINED_PACKETS = STREAM_WINDOW + 1;

// Fake timers replace setTimeout. Keep the real one so a yield can drop stack
// slots that would otherwise keep packet objects alive until the test returns.
const realSetTimeout = setTimeout;

let mockCentrifugeState = State.Disconnected;

const mockCentrifuge = {
  get state() {
    return mockCentrifugeState;
  },
  connect: jest.fn(),
  on: jest.fn(),
  addListener: jest.fn(),
  removeListener: jest.fn(),
  newSubscription: jest.fn(() => mockSubscription),
  getSubscription: jest.fn(() => null),
  removeSubscription: jest.fn(),
  rpc: jest.fn(),
};

const handlers: Record<string, (ctx: { data?: DataFrameJSON; error?: { message: string } }) => void> = {};

const mockSubscription = {
  subscribe: jest.fn(),
  unsubscribe: jest.fn(),
  removeAllListeners: jest.fn(),
  publish: jest.fn(),
  presence: jest.fn(),
  on: jest.fn((event: string, cb: (ctx: { data?: DataFrameJSON; error?: { message: string } }) => void) => {
    handlers[event] = cb;
    return mockSubscription;
  }),
};

jest.mock('centrifuge', () => ({
  ...jest.requireActual('centrifuge'),
  Centrifuge: jest.fn(() => mockCentrifuge),
}));

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getBackendSrv: jest.fn(() => ({ get: jest.fn() })),
}));

const channelAddress: LiveChannelAddress = {
  scope: LiveChannelScope.Grafana,
  stream: 'testdata',
  path: 'random-20Hz-stream',
};

type LiveTimer = {
  ok: { getValue: () => boolean; asObservable: () => Observable<boolean> };
  lastUpdate: number;
  measure: () => void;
};

type Marker = { packet: number };

function schemaFrame(): DataFrameJSON {
  return {
    schema: {
      fields: [
        { name: 'time', type: FieldType.time },
        { name: 'value', type: FieldType.other },
      ],
    },
    data: {
      values: [[1], [0]],
    },
  };
}

function pointFrame(time: number, marker: Marker | number = time): DataFrameJSON {
  return {
    data: {
      values: [[time], [marker]],
    },
  };
}

function timeValues(response: StreamingDataQueryResponse): number[] {
  const data = response.data[0];
  if (isStreamingResponseData(data, StreamingResponseDataType.NewValuesSameSchema)) {
    return data.values[0] as number[];
  }
  if (isStreamingResponseData(data, StreamingResponseDataType.FullFrame)) {
    const time = data.frame.fields.find((field) => field.name === 'time');
    return (time?.values ?? []) as number[];
  }
  throw new Error(`unexpected streaming payload on ${response.state}`);
}

function collectGarbage() {
  const gc = (globalThis as { gc?: (options?: { type: 'major'; execution: 'sync' }) => void }).gc;
  if (typeof gc !== 'function') {
    throw new Error('Run this test with NODE_OPTIONS=--expose-gc so retained packet values can be observed.');
  }
  gc({ type: 'major', execution: 'sync' });
  gc({ type: 'major', execution: 'sync' });
}

function countLive(refs: Array<WeakRef<Marker>>): number {
  let live = 0;
  for (const ref of refs) {
    if (ref.deref() !== undefined) {
      live += 1;
    }
  }
  return live;
}

function releaseStack(): Promise<void> {
  return new Promise((resolve) => {
    realSetTimeout(resolve, 0);
  });
}

function makeDeps(readiness: LiveTimer['ok']): CentrifugeSrvDeps {
  return {
    grafanaAuthToken: null,
    appUrl: 'http://localhost:3000',
    namespace: 'default',
    orgRole: 'Viewer',
    liveEnabled: true,
    dataStreamSubscriberReadiness: readiness.asObservable(),
  };
}

describe('LiveDataStream readiness buffer', () => {
  let liveTimer: LiveTimer;
  let emissions: StreamingDataQueryResponse[];
  let subscription: Subscription | undefined;

  beforeEach(async () => {
    jest.useFakeTimers();
    jest.spyOn(console, 'log').mockImplementation(() => undefined);
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    jest.resetModules();
    liveTimer = (await import('../../dashboard/dashgrid/liveTimer')).liveTimer;
    mockCentrifugeState = State.Connected;
    for (const key of Object.keys(handlers)) {
      delete handlers[key];
    }
    emissions = [];
    subscription = undefined;
  });

  afterEach(() => {
    subscription?.unsubscribe();
    jest.clearAllTimers();
    jest.useRealTimers();
    jest.restoreAllMocks();
    mockCentrifugeState = State.Disconnected;
  });

  function openStream(action: StreamingFrameAction = StreamingFrameAction.Append) {
    const service = new CentrifugeService(makeDeps(liveTimer.ok));
    const stream = service.getDataStream({
      addr: channelAddress,
      buffer: {
        maxLength: STREAM_WINDOW,
        maxDelta: Infinity,
        action,
      },
    });
    expect(handlers.publication).toEqual(expect.any(Function));
    subscription = stream.subscribe((packet) => {
      emissions.push(packet);
    });
    handlers.publication({ data: schemaFrame() });
    expect(emissions).toHaveLength(1);
    expect(timeValues(emissions[0])).toEqual([1]);
  }

  function fallBehind() {
    liveTimer.lastUpdate = Date.now() - 10_000;
    liveTimer.measure();
    expect(liveTimer.ok.getValue()).toBe(false);
  }

  function catchUp() {
    liveTimer.measure();
    expect(liveTimer.ok.getValue()).toBe(true);
  }

  function publishWhileBehind(): { refs: Array<WeakRef<Marker>>; latestTime: number } {
    const before = emissions.length;
    const refs: Array<WeakRef<Marker>> = [];
    for (let i = 0; i < PACKETS_WHILE_BEHIND; i++) {
      const marker: Marker = { packet: i };
      refs.push(new WeakRef(marker));
      handlers.publication({ data: pointFrame(1_000 + i, marker) });
    }
    expect(emissions).toHaveLength(before);
    return { refs, latestTime: 1_000 + PACKETS_WHILE_BEHIND - 1 };
  }

  async function expectPacketCopiesStayInsideTheWindow(refs: Array<WeakRef<Marker>>) {
    await releaseStack();
    collectGarbage();
    expect(countLive(refs)).toBeLessThanOrEqual(MAX_RETAINED_PACKETS);
  }

  function expectRecoveredRowsStayInsideTheWindow(latestTime: number) {
    expect(emissions).toHaveLength(2);
    const times = timeValues(emissions[1]);
    expect(times).toContain(latestTime);
    expect(times.length).toBeLessThanOrEqual(STREAM_WINDOW);
  }

  it('emits each packet and trims the frame to the stream window while the frame timer is on time', () => {
    openStream();
    expect(liveTimer.ok.getValue()).toBe(true);

    for (let i = 0; i < PACKETS_WHILE_BEHIND; i++) {
      handlers.publication({ data: pointFrame(1_000 + i) });
    }
    expect(emissions).toHaveLength(1 + PACKETS_WHILE_BEHIND);

    handlers.error({ error: { message: 'stop' } });
    const times = timeValues(emissions[emissions.length - 1]);
    expect(times).toHaveLength(STREAM_WINDOW);
    expect(times[times.length - 1]).toBe(1_000 + PACKETS_WHILE_BEHIND - 1);
  });

  it('does not keep every same-schema packet while the frame timer is behind', async () => {
    openStream(StreamingFrameAction.Append);
    fallBehind();
    const { refs, latestTime } = publishWhileBehind();

    await expectPacketCopiesStayInsideTheWindow(refs);

    catchUp();
    expectRecoveredRowsStayInsideTheWindow(latestTime);
  });

  it('does not keep every replace-mode packet while the frame timer is behind', async () => {
    openStream(StreamingFrameAction.Replace);
    fallBehind();
    const { refs, latestTime } = publishWhileBehind();

    await expectPacketCopiesStayInsideTheWindow(refs);

    catchUp();
    expectRecoveredRowsStayInsideTheWindow(latestTime);
  });

  it('drops packet copies held before a schema change while the frame timer is behind', async () => {
    openStream();
    fallBehind();
    const { refs } = publishWhileBehind();
    handlers.publication({
      data: {
        schema: {
          fields: [
            { name: 'time', type: FieldType.time },
            { name: 'value', type: FieldType.string },
          ],
        },
        data: { values: [[9_999], ['latest']] },
      },
    });
    expect(emissions).toHaveLength(1);

    await expectPacketCopiesStayInsideTheWindow(refs);

    catchUp();
    expect(emissions).toHaveLength(2);
    const times = timeValues(emissions[1]);
    expect(times).toContain(9_999);
    expect(times.length).toBeLessThanOrEqual(STREAM_WINDOW);
  });

  it('drops packet copies held before a stream error while the frame timer is behind', async () => {
    openStream();
    fallBehind();
    const { refs, latestTime } = publishWhileBehind();
    handlers.error({ error: { message: 'stream failed' } });
    expect(emissions).toHaveLength(1);

    await expectPacketCopiesStayInsideTheWindow(refs);

    catchUp();
    expect(emissions).toHaveLength(2);
    expect(emissions[1].error?.message).toContain('stream failed');
    const times = timeValues(emissions[1]);
    expect(times).toContain(latestTime);
    expect(times.length).toBeLessThanOrEqual(STREAM_WINDOW);
  });
});
