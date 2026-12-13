// Copyright (c) 2017 Uber Technologies, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

jest.mock('@grafana/runtime/unstable', () => ({
  ...jest.requireActual('@grafana/runtime/unstable'),
  useDataSourceInstanceSettings: jest.fn().mockReturnValue({ isLoading: false, settings: undefined }),
}));

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  useAppPluginInstalled: jest.fn().mockReturnValue({ loading: false, value: false, error: undefined }),
}));

jest.mock('./pluginPromo/attributePluginPromos', () => ({
  ...jest.requireActual('./pluginPromo/attributePluginPromos'),
  useAttributePluginPromoGetter: jest.fn(() => () => undefined),
}));

import { render, screen } from '@testing-library/react';

import { createDataFrame, dateTime, FieldType } from '@grafana/data';
import { type DataSourceSrv, setDataSourceSrv, setPluginLinksHook } from '@grafana/runtime';

import { transformDataFrames } from '../../../utils/transform';
import { type TraceSpan } from '../../types/trace';

import DetailState from './DetailState';
import KeyValuesTable from './KeyValuesTable';
import SpanDetail, { type SpanDetailProps } from './index';

// A stack frame whose markup addresses the same server's session endpoints.
// The visible text is an ordinary frame so the control does not look like a link.
const logoutFrame = '<a href="/logout">/app/main.go:10</a>';
const orgSwitchFrame = '<a href="/profile/switch-org/2">/app/org.go:4</a>';

function sameOriginSessionPaths(root: ParentNode): string[] {
  const paths: string[] = [];
  for (const anchor of root.querySelectorAll('a[href]')) {
    const href = anchor.getAttribute('href');
    if (!href) {
      continue;
    }
    let url: URL;
    try {
      url = new URL(href, window.location.href);
    } catch {
      continue;
    }
    if (url.origin !== window.location.origin) {
      continue;
    }
    const path = url.pathname.replace(/\/+$/, '') || '/';
    if (path === '/logout' || path.startsWith('/profile/switch-org/')) {
      paths.push(`${path}${url.search}`);
    }
  }
  return paths;
}

function traceFrameWithStackTraces(stackTraces: string[]) {
  return createDataFrame({
    refId: 'A',
    fields: [
      { name: 'traceID', type: FieldType.string, values: ['trace-1'] },
      { name: 'spanID', type: FieldType.string, values: ['span-1'] },
      { name: 'parentSpanID', type: FieldType.string, values: [''] },
      { name: 'operationName', type: FieldType.string, values: ['GET /checkout'] },
      { name: 'serviceName', type: FieldType.string, values: ['checkout'] },
      { name: 'serviceTags', type: FieldType.other, values: [[]] },
      { name: 'startTime', type: FieldType.number, values: [1_700_000_000_000] },
      { name: 'duration', type: FieldType.number, values: [12] },
      { name: 'logs', type: FieldType.other, values: [[]] },
      { name: 'tags', type: FieldType.other, values: [[]] },
      { name: 'warnings', type: FieldType.other, values: [[]] },
      { name: 'stackTraces', type: FieldType.other, values: [stackTraces] },
    ],
    meta: { preferredVisualisationType: 'trace' },
  });
}

describe('span stack traces', () => {
  beforeEach(() => {
    setPluginLinksHook(() => ({
      isLoading: false,
      links: [],
    }));
    setDataSourceSrv({
      getList() {
        return [];
      },
      getInstanceSettings() {
        return undefined;
      },
    } as unknown as DataSourceSrv);
  });

  it('shows a trace data frame stack trace without a same-origin logout or organization-switch link', () => {
    const trace = transformDataFrames(traceFrameWithStackTraces([logoutFrame, orgSwitchFrame]));
    expect(trace).not.toBeNull();
    const span = trace!.spans[0] as TraceSpan;
    expect(span.stackTraces).toEqual([logoutFrame, orgSwitchFrame]);

    render(
      <SpanDetail
        {...({
          color: '#5794f2',
          detailState: new DetailState().toggleStackTraces(),
          logItemToggle: jest.fn(),
          logsToggle: jest.fn(),
          processToggle: jest.fn(),
          span,
          timeZone: 'browser',
          tagsToggle: jest.fn(),
          summaryAttributesToggle: jest.fn(),
          traceStartTime: 0,
          traceDuration: 12_000,
          traceName: 'checkout',
          warningsToggle: jest.fn(),
          stackTracesToggle: jest.fn(),
          referenceItemToggle: jest.fn(),
          referencesToggle: jest.fn(),
          createFocusSpanLink: () => ({ href: '/explore', title: 'focus' }),
          datasourceType: 'jaeger',
          datasourceUid: 'jaeger-uid',
          traceFlameGraphs: {},
          setTraceFlameGraphs: jest.fn(),
          setRedrawListView: jest.fn(),
          timeRange: {
            from: dateTime(0),
            to: dateTime(1),
            raw: { from: 'now-1h', to: 'now' },
          },
          app: 'explore',
        } as unknown as SpanDetailProps)}
      />
    );

    const stackTrace = screen.getByText('Stack trace').parentElement?.parentElement;
    expect(stackTrace).toBeTruthy();
    expect(stackTrace).toHaveTextContent('/app/main.go:10');
    expect(stackTrace).toHaveTextContent('/app/org.go:4');
    expect(sameOriginSessionPaths(stackTrace!)).toEqual([]);
  });

  it('shows code and text trace values without a same-origin logout or organization-switch link', () => {
    render(
      <KeyValuesTable
        data={[
          { key: 'stack', value: logoutFrame, type: 'code' },
          { key: 'stack', value: orgSwitchFrame, type: 'code' },
          { key: 'stack', value: logoutFrame, type: 'text' },
          { key: 'stack', value: orgSwitchFrame, type: 'text' },
        ]}
      />
    );

    const table = screen.getByTestId('KeyValueTable');
    expect(table).toHaveTextContent('/app/main.go:10');
    expect(table).toHaveTextContent('/app/org.go:4');
    expect(sameOriginSessionPaths(table)).toEqual([]);
  });
});
