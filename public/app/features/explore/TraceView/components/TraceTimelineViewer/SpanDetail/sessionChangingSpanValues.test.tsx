import { render, screen } from '@testing-library/react';

import { CoreApp, type DataSourceInstanceSettings, type TraceLog, dateTime } from '@grafana/data';
import { config, setDataSourceSrv, setPluginLinksHook, type DataSourceSrv } from '@grafana/runtime';

import traceGenerator from '../../demo/trace-generators';
import transformTraceData from '../../model/transform-trace-data';
import { type TraceSpanReference } from '../../types/trace';

import DetailState from './DetailState';
import KeyValuesTable from './KeyValuesTable';
import SpanDetail, { type SpanDetailProps } from './index';

jest.mock('../../utils/date');

jest.mock('@grafana/runtime/unstable', () => ({
  ...jest.requireActual('@grafana/runtime/unstable'),
  useDataSourceInstanceSettings: jest.fn().mockReturnValue({ isLoading: false, settings: undefined }),
}));

jest.mock('./pluginPromo/attributePluginPromos', () => ({
  ...jest.requireActual('./pluginPromo/attributePluginPromos'),
  useAttributePluginPromoGetter: jest.fn(() => () => undefined),
}));

const originalAppSubUrl = config.appSubUrl;

function endpointUrl(pathWithQuery: string): string {
  const prefix = (config.appSubUrl || '').replace(/\/$/, '');
  const path = pathWithQuery.startsWith('/') ? pathWithQuery : `/${pathWithQuery}`;
  return new URL(`${prefix}${path}`, window.location.origin).href;
}

function normalizedPathname(pathname: string): string {
  let path = pathname;
  try {
    path = decodeURIComponent(pathname);
  } catch {
    path = pathname;
  }
  if (path.length > 1 && path.endsWith('/')) {
    path = path.slice(0, -1);
  }
  return path;
}

/** True when following href would request this Grafana server's logout or organization-switch endpoint. */
function isSessionChangingHref(href: string): boolean {
  let url: URL;
  try {
    url = new URL(href, window.location.href);
  } catch {
    return false;
  }
  if (url.origin !== window.location.origin) {
    return false;
  }
  const path = normalizedPathname(url.pathname);
  const prefix = (config.appSubUrl || '').replace(/\/$/, '');
  if (path === `${prefix}/logout`) {
    return true;
  }
  const escapedPrefix = prefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`^${escapedPrefix}/profile/switch-org/\\d+$`).test(path);
}

function sessionChangingHrefs(root: ParentNode): string[] {
  return [...root.querySelectorAll('a[href]')].flatMap((node) => {
    const href = (node as HTMLAnchorElement).href;
    return isSessionChangingHref(href) ? [href] : [];
  });
}

function expectVisibleValuesAreNotSessionLinks(values: string[]) {
  for (const value of values) {
    expect(screen.getAllByText(value, { exact: false }).length).toBeGreaterThan(0);
  }
  expect(sessionChangingHrefs(document.body)).toEqual([]);
}

beforeEach(() => {
  config.appSubUrl = originalAppSubUrl;
  setPluginLinksHook(() => ({
    isLoading: false,
    links: [],
  }));
});

afterEach(() => {
  config.appSubUrl = originalAppSubUrl;
});

describe('span attribute values that address this server', () => {
  it('are still shown when they target logout or an organization switch, and are not links to those endpoints', () => {
    const logoutUrl = endpointUrl('/logout');
    const logoutWithQuery = endpointUrl('/logout?continue=home');
    const logoutWithSlash = endpointUrl('/logout/');
    const switchOrgUrl = endpointUrl('/profile/switch-org/2');
    const switchOrgWithHash = endpointUrl('/profile/switch-org/15#org');

    render(
      <KeyValuesTable
        data={[
          { key: 'http.url', value: logoutUrl },
          { key: 'http.target', value: logoutWithQuery },
          { key: 'http.slash', value: logoutWithSlash },
          { key: 'org.switch', value: switchOrgUrl },
          { key: 'org.switch.hash', value: switchOrgWithHash },
          { key: 'warning.url', value: logoutUrl, type: 'warning' },
        ]}
      />
    );

    expectVisibleValuesAreNotSessionLinks([
      logoutUrl,
      logoutWithQuery,
      logoutWithSlash,
      switchOrgUrl,
      switchOrgWithHash,
    ]);
  });

  it('are not links when the same endpoints are nested in JSON, percent-encoded, or hidden behind dot segments', () => {
    const logoutUrl = endpointUrl('/logout');
    const switchOrgUrl = endpointUrl('/profile/switch-org/4');
    const nested = JSON.stringify({ url: logoutUrl, list: [switchOrgUrl] });
    const encodedLogout = `${window.location.origin}/%6Cogout`;
    const encodedSwitch = `${window.location.origin}/profile/%73witch-org/8`;
    const dotLogout = `${window.location.origin}/public/../logout`;
    const dotSwitch = `${window.location.origin}/profile/switch-org/foo/../9`;

    render(
      <KeyValuesTable
        data={[
          { key: 'payload', value: nested },
          { key: 'encoded.logout', value: encodedLogout },
          { key: 'encoded.switch', value: encodedSwitch },
          { key: 'dot.logout', value: dotLogout },
          { key: 'dot.switch', value: dotSwitch },
        ]}
      />
    );

    expectVisibleValuesAreNotSessionLinks([
      logoutUrl,
      switchOrgUrl,
      encodedLogout,
      encodedSwitch,
      dotLogout,
      dotSwitch,
    ]);
  });

  it('are not links when Grafana is served from a subpath', () => {
    config.appSubUrl = '/grafana';
    const logoutUrl = endpointUrl('/logout');
    const switchOrgUrl = endpointUrl('/profile/switch-org/3');
    const encodedLogout = `${window.location.origin}/grafana/%6Cogout`;

    render(
      <KeyValuesTable
        data={[
          { key: 'http.url', value: logoutUrl },
          { key: 'org.switch', value: switchOrgUrl },
          { key: 'encoded.logout', value: encodedLogout },
        ]}
      />
    );

    expectVisibleValuesAreNotSessionLinks([logoutUrl, switchOrgUrl, encodedLogout]);
  });
});

describe('opened span detail', () => {
  const baseSpan = transformTraceData(traceGenerator.trace({ numberOfSpans: 1 }))!.spans[0];

  function renderAttackedSpan(values: { logoutUrl: string; switchOrgUrl: string }) {
    const log: TraceLog = {
      timestamp: 10,
      name: 'http.request',
      fields: [{ key: 'event.url', value: values.logoutUrl }],
    };
    const reference = {
      refType: 'FOLLOWS_FROM' as const,
      spanID: 'other-span',
      traceID: baseSpan.traceID,
      tags: [{ key: 'ref.url', value: values.switchOrgUrl }],
    };
    const detailState = new DetailState()
      .toggleLogs()
      .toggleLogItem(log)
      .toggleReferences()
      .toggleReferenceItem(reference as TraceSpanReference)
      .toggleWarnings();
    const span = {
      ...baseSpan,
      tags: [{ key: 'http.url', value: values.logoutUrl }],
      process: {
        ...baseSpan.process,
        tags: [{ key: 'resource.url', value: values.switchOrgUrl }],
      },
      logs: [log],
      references: [reference],
      warnings: [values.logoutUrl],
      stackTraces: [],
    };

    const pyroSettings = {
      uid: 'profiling1_uid',
      name: 'profiling1',
      type: 'grafana-pyroscope-datasource',
      meta: { info: { logos: { small: '' } } },
    } as unknown as DataSourceInstanceSettings;
    setDataSourceSrv({
      getList() {
        return [pyroSettings];
      },
      getInstanceSettings() {
        return pyroSettings;
      },
    } as unknown as DataSourceSrv);

    const props = {
      color: 'red',
      detailState,
      span,
      traceStartTime: 0,
      traceDuration: 100,
      traceName: 'trace',
      logItemToggle: jest.fn(),
      logsToggle: jest.fn(),
      processToggle: jest.fn(),
      tagsToggle: jest.fn(),
      summaryAttributesToggle: jest.fn(),
      warningsToggle: jest.fn(),
      stackTracesToggle: jest.fn(),
      referencesToggle: jest.fn(),
      referenceItemToggle: jest.fn(),
      createFocusSpanLink: jest.fn().mockReturnValue({}),
      traceFlameGraphs: {},
      setTraceFlameGraphs: jest.fn(),
      setRedrawListView: jest.fn(),
      timeRange: {
        from: dateTime(0),
        to: dateTime(1000000000000),
        raw: { from: 0, to: 1000000000000 },
      },
      timeZone: 'browser',
      datasourceType: 'tempo',
      datasourceUid: 'grafanacloud-traces',
      app: CoreApp.Explore,
    };

    return render(<SpanDetail {...(props as unknown as SpanDetailProps)} />);
  }

  it('shows attacker-controlled span, resource, event, reference, and warning values without linking logout or organization switch', () => {
    const logoutUrl = endpointUrl('/logout');
    const switchOrgUrl = endpointUrl('/profile/switch-org/2');

    renderAttackedSpan({ logoutUrl, switchOrgUrl });

    expect(screen.getByText('Span attributes')).toBeInTheDocument();
    expect(screen.getByText('Resource attributes')).toBeInTheDocument();
    expectVisibleValuesAreNotSessionLinks([logoutUrl, switchOrgUrl]);
  });
});
