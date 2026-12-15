import { render, screen } from 'test/test-utils';
import userEvent from '@testing-library/user-event';

import { createDataFrame, CoreApp, type DataFrame, type LinkModel, type TimeRange } from '@grafana/data';
import { locationService } from '@grafana/runtime';

import { createSpanLinkFactory } from './createSpanLink';
import { SpanDetailLinkButtons } from './components/TraceTimelineViewer/SpanDetail/SpanDetailLinkButtons';
import { SpanBarRow, type SpanBarRowProps } from './components/TraceTimelineViewer/SpanBarRow';
import { SpanLinkType, type SpanLinkDef, type SpanLinkFunc } from './components/types/links';
import { type Trace, type TraceSpan } from './components/types/trace';
import { transformDataFrames } from './utils/transform';

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  usePluginLinks: jest.fn().mockReturnValue({ isLoading: false, links: [] }),
}));

jest.mock('@grafana/runtime/unstable', () => ({
  ...jest.requireActual('@grafana/runtime/unstable'),
  useDataSourceInstanceSettings: jest.fn().mockReturnValue({ isLoading: false, settings: undefined }),
  useDataSourceInstanceList: jest.fn().mockReturnValue({ isLoading: false, items: [] }),
  getDataSourceInstance: jest.fn().mockResolvedValue({ query: jest.fn() }),
}));

const ATTACKER_ORG_ID = '2';
const APP_TAG = 'gf.feo11y.app.id';

const focusSpanLink = {
  href: '/explore',
  title: 'Focus',
  target: '_self',
  origin: {},
} as unknown as LinkModel;

const timeRange = {
  from: new Date(0),
  to: new Date(60_000),
} as unknown as TimeRange;

type TagPayload = {
  label: string;
  appId: string;
  sessionKey: 'session.id' | 'session_id';
  sessionId: string;
};

const payloads: TagPayload[] = [
  {
    label: 'parent-directory session id',
    appId: 'app',
    sessionKey: 'session.id',
    sessionId: '../../../../../logout',
  },
  {
    label: 'percent-encoded parent-directory session id',
    appId: 'app',
    sessionKey: 'session.id',
    sessionId: '%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/logout',
  },
  {
    label: 'parent-directory session_id tag',
    appId: 'app',
    sessionKey: 'session_id',
    sessionId: '../../../../../logout',
  },
  {
    label: 'app id and session id that climb to logout',
    appId: '../../../../logout',
    sessionKey: 'session.id',
    sessionId: '..',
  },
  {
    label: 'session id that adds an orgId query',
    appId: 'app',
    sessionKey: 'session.id',
    sessionId: `ordinary-session?orgId=${ATTACKER_ORG_ID}`,
  },
];

function traceFromTags(payload: TagPayload): { frame: DataFrame; trace: Trace; span: TraceSpan } {
  const frame = createDataFrame({
    fields: [
      { name: 'traceID', values: ['trace-1'] },
      { name: 'spanID', values: ['span-1'] },
      { name: 'operationName', values: ['GET /api'] },
      { name: 'serviceName', values: ['frontend'] },
      { name: 'startTime', values: [1_700_000_000_000] },
      { name: 'duration', values: [15] },
      {
        name: 'serviceTags',
        values: [[{ key: APP_TAG, value: payload.appId }]],
      },
      {
        name: 'tags',
        values: [[{ key: payload.sessionKey, value: payload.sessionId }]],
      },
    ],
  });
  const trace = transformDataFrames(frame);
  if (!trace) {
    throw new Error('trace frame did not transform');
  }
  return { frame, trace, span: trace.spans[0] };
}

function linkFactory(frame: DataFrame, trace: Trace): SpanLinkFunc {
  const createLink = createSpanLinkFactory({
    splitOpenFn: jest.fn(),
    dataFrame: frame,
    trace,
  });
  if (!createLink) {
    throw new Error('span link factory was not created');
  }
  return createLink;
}

/**
 * URL the browser requests for an href, using the same resolution as an anchor.
 * A trailing slash is not a different Grafana route.
 */
function navigationTarget(href: string): URL {
  const url = new URL(href, window.location.origin);
  if (url.pathname.length > 1) {
    url.pathname = url.pathname.replace(/\/+$/, '');
  }
  return url;
}

function isLogout(url: URL): boolean {
  return url.pathname === '/logout';
}

function switchesToAttackerOrg(url: URL): boolean {
  return url.searchParams.get('orgId') === ATTACKER_ORG_ID;
}

function expectSafeDestination(href: string) {
  const url = navigationTarget(href);
  expect(isLogout(url)).toBe(false);
  expect(switchesToAttackerOrg(url)).toBe(false);
}

function expectSafeAnchors() {
  for (const anchor of document.querySelectorAll('a')) {
    const raw = anchor.getAttribute('href');
    if (!raw) {
      continue;
    }
    expectSafeDestination(raw);
    expectSafeDestination(anchor.href);
  }
}

function destinationsAfterClick(): string[] {
  const location = locationService.getLocation();
  const landed = `${location.pathname}${location.search}${location.hash}`;
  return [landed];
}

describe('session links built from trace tags', () => {
  beforeEach(() => {
    locationService.push('/explore');
    jest.spyOn(window, 'open').mockImplementation(() => null);
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  describe('span details', () => {
    it.each(payloads)('$label does not log the viewer out or switch organization', async (payload) => {
      const { frame, trace, span } = traceFromTags(payload);
      const createSpanLink = linkFactory(frame, trace);

      render(
        <SpanDetailLinkButtons
          span={span}
          createSpanLink={createSpanLink}
          datasourceType="tempo"
          datasourceUid="tempo-uid"
          traceToProfilesOptions={undefined}
          timeRange={timeRange}
          app={CoreApp.Explore}
          focusSpanLink={focusSpanLink}
        />
      );

      expectSafeAnchors();

      const sessionLink = screen.queryByRole('link', { name: /session for this span/i });
      if (sessionLink) {
        await userEvent.click(sessionLink);
      }

      for (const href of destinationsAfterClick()) {
        expectSafeDestination(href);
      }
      const opened = jest.mocked(window.open).mock.calls.map(([url]) => String(url));
      for (const href of opened) {
        expectSafeDestination(href);
      }
    });

    it.each(payloads)('$label in the links menu does not log the viewer out or switch organization', async (payload) => {
      const { frame, trace, span } = traceFromTags(payload);
      const real = linkFactory(frame, trace);
      const fillers: SpanLinkDef[] = [
        { href: '/explore', title: 'Metrics', type: SpanLinkType.Metrics, content: null, field: undefined! },
        { href: '/explore', title: 'Profiles', type: SpanLinkType.Profiles, content: null, field: undefined! },
        { href: '/explore', title: 'Other', type: SpanLinkType.Unknown, content: null, field: undefined! },
      ];
      const createSpanLink: SpanLinkFunc = (candidate) => [...(real(candidate) ?? []), ...fillers];

      render(
        <SpanDetailLinkButtons
          span={span}
          createSpanLink={createSpanLink}
          datasourceType="tempo"
          datasourceUid="tempo-uid"
          traceToProfilesOptions={undefined}
          timeRange={timeRange}
          app={CoreApp.Explore}
          focusSpanLink={focusSpanLink}
        />
      );

      const menuButton = screen.queryByRole('button', { name: /^links$/i });
      if (!menuButton) {
        expectSafeAnchors();
        const sessionLink = screen.queryByRole('link', { name: /session for this span/i });
        if (sessionLink) {
          await userEvent.click(sessionLink);
        }
      } else {
        await userEvent.click(menuButton);
        expectSafeAnchors();
        const item = screen.queryByRole('menuitem', { name: /session for this span/i });
        if (item) {
          await userEvent.click(item);
        }
      }

      for (const href of destinationsAfterClick()) {
        expectSafeDestination(href);
      }
      const opened = jest.mocked(window.open).mock.calls.map(([url]) => String(url));
      for (const href of opened) {
        expectSafeDestination(href);
      }
    });
  });

  describe('span bar', () => {
    it.each(payloads)('$label does not log the viewer out or switch organization', (payload) => {
      const { frame, trace, span } = traceFromTags(payload);
      const createSpanLink = linkFactory(frame, trace);
      const props = {
        addHoverIndentGuideId: jest.fn(),
        removeHoverIndentGuideId: jest.fn(),
        className: '',
        color: '#5794f2',
        columnDivision: 0.5,
        hoverIndentGuideIds: new Set<string>(),
        isChildrenExpanded: true,
        isDetailExpanded: false,
        isMatchingFilter: false,
        isFocused: false,
        showSpanFilterMatchesOnly: false,
        onDetailToggled: jest.fn(),
        onChildrenToggled: jest.fn(),
        numTicks: 5,
        showErrorIcon: false,
        getViewedBounds: () => ({ start: 0, end: 1 }),
        traceStartTime: 0,
        showServiceName: true,
        datasourceType: 'tempo',
        visibleSpanIds: [span.spanID],
        criticalPath: [],
        span,
        createSpanLink,
      };

      render(<SpanBarRow {...(props as unknown as SpanBarRowProps)} />);
      expectSafeAnchors();
    });
  });
});
