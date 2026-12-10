import { render, screen } from '@testing-library/react';
import { lastValueFrom } from 'rxjs';

import {
  CoreApp,
  createDataFrame,
  createTheme,
  type DataFrame,
  type DataQuery,
  type DataQueryRequest,
  DataFrameType,
  dateTimeParse,
  FieldType,
  getDefaultTimeRange,
  LoadingState,
  LogLevel,
  LogsDedupStrategy,
  LogsSortOrder,
  toDataFrame,
} from '@grafana/data';
import { ErrorBoundaryAlert } from '@grafana/ui';

import { MockObservableDataSourceApi } from '../../../test/mocks/datasource_srv';

import { getStyles, LogLine } from './components/panel/LogLine';
import { LogListContextProvider } from './components/panel/LogListContext';
import { preProcessLogs } from './components/panel/processing';
import { LogLineVirtualization } from './components/panel/virtualization';
import { dataFrameToLogsModel, queryLogsVolume } from './logsModel';
import { getLogLevelFromKey } from './utils';

jest.mock('@grafana/assistant', () => ({
  ...jest.requireActual('@grafana/assistant'),
  useAssistant: jest.fn().mockReturnValue({
    isLoading: false,
    isAvailable: false,
    openAssistant: jest.fn(),
  }),
}));

jest.mock('@openfeature/react-sdk', () => ({
  ...jest.requireActual('@openfeature/react-sdk'),
  useBooleanFlagValue: (_flag: string, defaultValue: boolean) => defaultValue,
  useFlag: (_flag: string, defaultValue: boolean) => ({ value: defaultValue }),
}));

const INHERITED_LEVEL_NAMES = ['__proto__', 'constructor', '__PROTO__', 'Constructor'];

const SAFE_LEVEL_TEXT = new Set<string>([
  '',
  'crit',
  'warn',
  'unk',
  'critical',
  'warning',
  'error',
  'info',
  'debug',
  'trace',
  'unknown',
  'unspecified',
  'logs',
  ...INHERITED_LEVEL_NAMES,
  ...INHERITED_LEVEL_NAMES.map((name) => name.toLowerCase()),
]);

function assertSafeLevelText(value: unknown, raw: string) {
  expect(typeof value).toBe('string');
  expect(value).not.toBe(Object.prototype);
  expect(SAFE_LEVEL_TEXT.has(value as string) || value === raw || value === raw.toLowerCase()).toBe(true);
}

function legacyFrame(options: {
  labelKey?: 'level' | 'detected_level';
  fieldName?: 'level' | 'detected_level';
  inherited: string;
}): DataFrame {
  const labels = options.labelKey
    ? [
        { [options.labelKey]: options.inherited, job: 'app' },
        { [options.labelKey]: 'info', job: 'app' },
      ]
    : [{ job: 'app' }, { job: 'app' }];

  const fields: DataFrame['fields'] = [
    {
      name: 'time',
      type: FieldType.time,
      values: ['2019-04-26T09:28:11.352440161Z', '2019-04-26T14:42:50.991981292Z'],
      config: {},
    },
    {
      name: 'message',
      type: FieldType.string,
      values: ['crafted line', 'following line'],
      config: {},
    },
    {
      name: 'labels',
      type: FieldType.other,
      values: labels,
      config: {},
    },
  ];

  if (options.fieldName) {
    fields.push({
      name: options.fieldName,
      type: FieldType.string,
      values: [options.inherited, 'info'],
      config: {},
    });
  }

  return createDataFrame({
    refId: 'A',
    fields,
  });
}

function dataplaneFrame(inherited: string): DataFrame {
  return createDataFrame({
    refId: 'A',
    meta: { type: DataFrameType.LogLines },
    fields: [
      {
        name: 'timestamp',
        type: FieldType.time,
        values: [1556270891352, 1556289770991],
        config: {},
      },
      {
        name: 'body',
        type: FieldType.string,
        values: ['crafted line', 'following line'],
        config: {},
      },
      {
        name: 'severity',
        type: FieldType.string,
        values: [inherited, 'info'],
        config: {},
      },
    ],
  });
}

const theme = createTheme();
const virtualization = new LogLineVirtualization(theme, 'default');
const styles = getStyles(theme, virtualization);

function renderLines(frame: DataFrame, inherited: string) {
  const model = dataFrameToLogsModel([frame], 1);
  const logs = preProcessLogs(model.rows, {
    escape: false,
    order: LogsSortOrder.Ascending,
    timeZone: 'browser',
    wrapLogMessage: false,
  });

  expect(logs).toHaveLength(2);
  const [crafted, following] = logs;
  expect(following.logLevel).toBe(LogLevel.info);
  expect(following.displayLevel).toBe('info');

  render(
    <ErrorBoundaryAlert boundaryName="logs-panel" style="alertbox">
      <LogListContextProvider
        app={CoreApp.Dashboard}
        dedupStrategy={LogsDedupStrategy.none}
        displayedFields={[]}
        fontSize="default"
        logs={logs}
        showControls={false}
        showLevel={true}
        showTime={false}
        sortOrder={LogsSortOrder.Ascending}
        wrapLogMessage={false}
      >
        {logs.map((log, index) => (
          <LogLine
            key={log.uid}
            displayedFields={[]}
            index={index}
            log={log}
            logs={logs}
            onClick={jest.fn()}
            showTime={false}
            style={{}}
            styles={styles}
            timeRange={getDefaultTimeRange()}
            timeZone="browser"
            wrapLogMessage={false}
          />
        ))}
      </LogListContextProvider>
    </ErrorBoundaryAlert>
  );

  expect(screen.getByText('crafted line')).toBeInTheDocument();
  expect(screen.getByText('following line')).toBeInTheDocument();
  expect(screen.queryByText('An unexpected error happened')).not.toBeInTheDocument();
  assertSafeLevelText(crafted.logLevel, inherited);
  assertSafeLevelText(crafted.displayLevel, inherited);
  model.series?.forEach((series) => {
    expect(typeof series.name).toBe('string');
  });
}

describe('inherited log level names', () => {
  describe('getLogLevelFromKey', () => {
    it.each(INHERITED_LEVEL_NAMES)('resolves %s to text from the level table only', (name) => {
      const level = getLogLevelFromKey(name);
      assertSafeLevelText(level, name);
      expect(level).not.toBe(Object.prototype);
      expect(typeof level).not.toBe('function');
    });

    it('still resolves a real level and a numeric level', () => {
      expect(getLogLevelFromKey('info')).toBe(LogLevel.info);
      expect(getLogLevelFromKey('INFO')).toBe(LogLevel.info);
      expect(getLogLevelFromKey('3')).toBe(LogLevel.error);
      expect(getLogLevelFromKey(3)).toBe(LogLevel.error);
      expect(getLogLevelFromKey('not-a-level')).toBe(LogLevel.unspecified);
    });
  });

  describe('log lines built from query frames', () => {
    it.each(INHERITED_LEVEL_NAMES)('keeps a labels.level value of %s from crashing the logs panel', (name) => {
      renderLines(legacyFrame({ labelKey: 'level', inherited: name }), name);
    });

    it.each(INHERITED_LEVEL_NAMES)('keeps a labels.detected_level value of %s from crashing the logs panel', (name) => {
      renderLines(legacyFrame({ labelKey: 'detected_level', inherited: name }), name);
    });

    it.each(INHERITED_LEVEL_NAMES)('keeps a level field value of %s from crashing the logs panel', (name) => {
      renderLines(legacyFrame({ fieldName: 'level', inherited: name }), name);
    });

    it.each(INHERITED_LEVEL_NAMES)('keeps a detected_level field value of %s from crashing the logs panel', (name) => {
      renderLines(legacyFrame({ fieldName: 'detected_level', inherited: name }), name);
    });

    it.each(INHERITED_LEVEL_NAMES)('keeps a dataplane severity value of %s from crashing the logs panel', (name) => {
      renderLines(dataplaneFrame(name), name);
    });
  });

  describe('logs volume level labels', () => {
    const from = dateTimeParse('2021-06-17 00:00:00', { timeZone: 'utc' });
    const to = dateTimeParse('2021-06-17 01:00:00', { timeZone: 'utc' });

    async function volumeName(labels: Record<string, string>) {
      class TestDataQuery implements DataQuery {
        refId = 'A';
      }

      const frame = toDataFrame({
        refId: 'A',
        fields: [
          { name: 'Time', type: FieldType.time, values: [100, 200] },
          { name: 'Number', type: FieldType.number, values: [1, 2], labels },
        ],
      });
      const request: DataQueryRequest<TestDataQuery> = {
        targets: [{ refId: 'A' }],
        scopedVars: {},
        requestId: '',
        interval: '',
        intervalMs: 0,
        range: { from, to, raw: { from, to } },
        timezone: '',
        app: '',
        startTime: 0,
      };
      const datasource = new MockObservableDataSourceApi('loki', [{ state: LoadingState.Done, data: [frame] }]);
      const response = await lastValueFrom(queryLogsVolume(datasource, request, { targets: request.targets }));
      const numberField = response.data[0].fields.find((field) => field.type === FieldType.number);
      return numberField?.config?.displayNameFromDS;
    }

    it.each(['level', 'detected_level', 'lvl', 'loglevel'] as const)(
      'resolves a %s label of an inherited name to text',
      async (labelKey) => {
        for (const name of INHERITED_LEVEL_NAMES) {
          const displayName = await volumeName({ [labelKey]: name });
          assertSafeLevelText(displayName, name);
        }
      }
    );
  });
});
