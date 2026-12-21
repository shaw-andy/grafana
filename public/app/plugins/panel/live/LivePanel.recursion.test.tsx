import { act, render } from '@testing-library/react';
import { type ComponentType } from 'react';
import { Subject } from 'rxjs';
import {
  childLabels,
  levelPath,
  nestAtDepth,
  openNode,
  rowAtPath,
  wideFieldObject,
  WIDE_NODE_SIZE,
} from 'test/jsonFormatterDom';

import { LiveChannelEventType, LiveChannelScope, type LiveChannelEvent, type PanelProps } from '@grafana/data';
import { setGrafanaLiveSrv, type GrafanaLiveSrv } from '@grafana/runtime';

import { getPanelProps } from '../test-utils';

import { type LivePanelOptions, MessageDisplayMode, MessagePublishMode } from './types';

const mockLiveEvents = new Subject<LiveChannelEvent>();

let LivePanel!: ComponentType<PanelProps<LivePanelOptions>>;

beforeAll(async () => {
  Error.stackTraceLimit = 50;
  ({ LivePanel } = await import('./LivePanel'));
});

beforeEach(() => {
  jest.spyOn(console, 'log').mockImplementation(() => undefined);
  setGrafanaLiveSrv({
    getStream: () => mockLiveEvents.asObservable(),
  } as unknown as GrafanaLiveSrv);
});

afterEach(() => {
  jest.restoreAllMocks();
});

describe('LivePanel', () => {
  it('renders every field when a viewer opens a wide object in a live JSON message', () => {
    const options: LivePanelOptions = {
      channel: { scope: LiveChannelScope.Grafana, stream: 'broadcast', path: 'room' },
      display: MessageDisplayMode.JSON,
      publish: MessagePublishMode.None,
    };
    // LivePanel passes open={5}. Nest past that depth so the wide object is not auto-expanded.
    const message = nestAtDepth(8, wideFieldObject());

    render(<LivePanel {...getPanelProps(options)} />);

    act(() => {
      mockLiveEvents.next({
        type: LiveChannelEventType.Message,
        message,
      });
    });

    const wideRow = rowAtPath(document.body, levelPath(8));
    const children = openNode(wideRow);
    const labels = childLabels(children);

    expect(labels).toHaveLength(WIDE_NODE_SIZE);
    expect(labels[0]).toBe('field-0:');
    expect(labels[10]).toBe('field-10:');
    expect(labels[WIDE_NODE_SIZE - 1]).toBe(`field-${WIDE_NODE_SIZE - 1}:`);
  });
});
