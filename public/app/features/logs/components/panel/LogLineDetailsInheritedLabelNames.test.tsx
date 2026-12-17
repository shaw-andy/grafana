import { firstValueFrom } from 'rxjs';

import {
  CoreApp,
  DataFrameType,
  type DataQueryRequest,
  type DataSourceInstanceSettings,
  dateTime,
  FieldType,
  LogsSortOrder,
} from '@grafana/data';
import { setPluginLinksHook } from '@grafana/runtime';
import { ErrorBoundaryAlert } from '@grafana/ui';
import { getTemplateSrv } from 'app/features/templating/template_srv';
import { TestDataDataSource } from 'app/plugins/datasource/grafana-testdata-datasource/datasource';
import { TestDataQueryType, type TestDataDataQuery } from 'app/plugins/datasource/grafana-testdata-datasource/dataquery';
import { render, screen } from 'test/test-utils';

import { logSeriesToLogsModel } from '../../logsModel';

import { LogLineDetailsComponent } from './LogLineDetailsComponent';
import { preProcessLogs, type LogListModel } from './processing';

const timeRange = {
  from: dateTime(1_700_000_000_000),
  to: dateTime(1_700_003_600_000),
  raw: { from: 'now-1h', to: 'now' },
};

const SAFE_LABEL_VALUE = 'checkout-api';
const LOG_BODY = 'payment failed for checkout';

beforeAll(() => {
  // No plugin contributes attribute links. The details view still indexes its
  // link map by every label name from the line.
  setPluginLinksHook(() => ({ links: [], isLoading: false }));
});

describe('log details with label names that collide with inherited properties', () => {
  it('keeps the other fields visible for an ordinary label name', async () => {
    const log = await logLineFromTestDataRawFrame();

    renderDetails(log);

    expect(await screen.findByText(SAFE_LABEL_VALUE)).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it.each(['constructor', '__proto__', 'toString'])(
    'keeps the other fields visible when a label is named %s',
    async (labelName) => {
      const log = await logLineFromTestDataRawFrame(labelName);

      renderDetails(log);

      // The fields section is open by default. A colliding name must not replace
      // the details, or the panel wrapped around them, with the error boundary.
      expect(await screen.findByText(SAFE_LABEL_VALUE)).toBeInTheDocument();
      expect(screen.getByText('Fields')).toBeInTheDocument();
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    }
  );
});

function renderDetails(log: LogListModel) {
  return render(
    <ErrorBoundaryAlert boundaryName="explore-logs-panel">
      <LogLineDetailsComponent
        log={log}
        logs={[log]}
        prettifyDetailsJSON={false}
        setPrettifyDetailsJSON={() => undefined}
        timeRange={timeRange}
        timeZone="browser"
      />
    </ErrorBoundaryAlert>
  );
}

/**
 * Dashboard editors store this JSON on a TestData raw-frame query. Viewers
 * execute that saved query in the browser.
 */
async function logLineFromTestDataRawFrame(inheritedLabelName?: string): Promise<LogListModel> {
  const labels = JSON.parse(labelsJson(inheritedLabelName)) as Record<string, string>;
  const rawFrameContent = JSON.stringify([
    {
      refId: 'A',
      name: 'logs',
      length: 1,
      meta: { type: DataFrameType.LogLines },
      fields: [
        { name: 'timestamp', type: FieldType.time, config: {}, values: [1_700_000_000_000] },
        { name: 'body', type: FieldType.string, config: {}, values: [LOG_BODY] },
        { name: 'labels', type: FieldType.other, config: {}, values: [labels] },
      ],
    },
  ]);

  const ds = new TestDataDataSource(testDataSettings(), getTemplateSrv());
  const response = await firstValueFrom(
    ds.query({
      requestId: 'inherited-label',
      interval: '1s',
      intervalMs: 1000,
      range: timeRange,
      scopedVars: {},
      timezone: 'browser',
      app: CoreApp.Dashboard,
      startTime: 0,
      targets: [
        {
          refId: 'A',
          scenarioId: TestDataQueryType.RawFrame,
          rawFrameContent,
        },
      ],
    } as DataQueryRequest<TestDataDataQuery>)
  );

  const model = logSeriesToLogsModel(response.data);
  if (!model || model.rows.length !== 1) {
    throw new Error('TestData raw frame was not parsed as a log line');
  }

  const [log] = preProcessLogs(model.rows, {
    escape: false,
    order: LogsSortOrder.Descending,
    timeZone: 'browser',
    wrapLogMessage: true,
  });
  return log;
}

function labelsJson(inheritedLabelName?: string): string {
  const entries = ['"service":"checkout-api"'];
  if (inheritedLabelName) {
    entries.push(`${JSON.stringify(inheritedLabelName)}:"inherited-label"`);
  }
  return `{${entries.join(',')}}`;
}

function testDataSettings(): DataSourceInstanceSettings {
  return {
    uid: 'testdata-uid',
    type: 'grafana-testdata-datasource',
    name: 'TestData',
    access: 'proxy',
    readOnly: true,
    jsonData: {},
    meta: { id: 'grafana-testdata-datasource', name: 'TestData', type: 'datasource' },
  } as DataSourceInstanceSettings;
}
