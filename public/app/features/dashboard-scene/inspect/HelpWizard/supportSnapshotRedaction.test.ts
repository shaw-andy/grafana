import saveAs from 'file-saver';

import {
  DataTopic,
  FieldType,
  LoadingState,
  dataFrameToJSON,
  getDefaultTimeRange,
  type DataFrame,
  type DataFrameJSON,
  type PanelData,
} from '@grafana/data';
import { toDataQueryResponse } from '@grafana/runtime';
import { SceneQueryRunner, SceneTimeRange, VizPanel, VizPanelMenu } from '@grafana/scenes';
import { SupportSnapshotService as LegacySupportSnapshotService } from 'app/features/dashboard/components/HelpWizard/SupportSnapshotService';
import { PanelModel } from 'app/features/dashboard/state/PanelModel';

import { DashboardScene } from '../../scene/DashboardScene';
import { VizPanelLinks, VizPanelLinksMenu } from '../../scene/PanelLinks';
import { panelMenuBehavior } from '../../scene/PanelMenuBehavior';
import { DefaultGridLayoutManager } from '../../scene/layout-default/DefaultGridLayoutManager';

import { SupportSnapshotService } from './SupportSnapshotService';
import { randomizeData, type Randomize } from './randomizer';

jest.mock('file-saver', () => jest.fn());

const EXECUTED_QUERY = 'SEARCH MetricName IncomingBytes LogGroupName ExecutedQueryToken FilterPattern ErrorText';
const ANNOTATION_QUERY = 'AnnotationExecutedQueryToken';
const SERIES_NAME = 'SeriesNameToken';
const ANNOTATION_SERIES_NAME = 'AnnotationSeriesNameToken';
const DISPLAY_NAME = 'DisplayNameToken';
const DISPLAY_NAME_FROM_DS = 'DisplayFromDsToken';
const ANNOTATION_DISPLAY_NAME = 'AnnotationDisplayNameToken';
const CUSTOM_META = '{\n\t\t\t"period": 60,\n\t\t\t"id":     "CustomMetaToken",\n\t\t}';
const ANNOTATION_CUSTOM = 'AnnotationCustomMetaToken';
const FRAME_PATH = 'FramePathToken';
const SEARCH_WORD = 'SearchWordToken';
const NOTICE_TEXT = 'NoticeTextToken';
const LABEL_VALUE = 'LabelValueToken';
const STRING_CELL = 'StringCellToken';
const FIELD_NAME = 'FieldNameToken';

const ALWAYS_HIDDEN = [
  'ExecutedQueryToken',
  ANNOTATION_QUERY,
  SERIES_NAME,
  ANNOTATION_SERIES_NAME,
  DISPLAY_NAME,
  DISPLAY_NAME_FROM_DS,
  ANNOTATION_DISPLAY_NAME,
  'CustomMetaToken',
  ANNOTATION_CUSTOM,
  FRAME_PATH,
  SEARCH_WORD,
  NOTICE_TEXT,
];

/**
 * Wire shape produced by grafana-plugin-sdk-go data.Frame.MarshalJSON / backend.DataResponse:
 * schema carries name, meta (including executedQueryString), and field config.
 * toDataQueryResponse is what the panel query path uses to turn that JSON into DataFrames.
 */
function panelDataFromQueryResponse(): PanelData {
  const response = toDataQueryResponse({
    data: {
      results: {
        A: {
          status: 200,
          frames: [
            {
              schema: {
                name: SERIES_NAME,
                refId: 'A',
                meta: {
                  type: 'timeseries-multi',
                  executedQueryString: EXECUTED_QUERY,
                  custom: CUSTOM_META,
                  path: FRAME_PATH,
                  searchWords: [SEARCH_WORD],
                  notices: [{ severity: 'warning', text: NOTICE_TEXT }],
                },
                fields: [
                  { name: 'Time', type: FieldType.time, config: {} },
                  {
                    name: 'Value',
                    type: FieldType.number,
                    labels: { LogGroupName: LABEL_VALUE },
                    config: {
                      displayName: DISPLAY_NAME,
                      displayNameFromDS: DISPLAY_NAME_FROM_DS,
                      links: [
                        {
                          title: 'View in CloudWatch console',
                          url: `https://example.com/cloudwatch?expr=${EXECUTED_QUERY}`,
                          targetBlank: true,
                        },
                      ],
                    },
                  },
                  { name: FIELD_NAME, type: FieldType.string, config: {} },
                ],
              },
              data: { values: [[1], [2], [STRING_CELL]] },
            },
            {
              schema: {
                name: ANNOTATION_SERIES_NAME,
                refId: 'A',
                meta: {
                  dataTopic: DataTopic.Annotations,
                  executedQueryString: ANNOTATION_QUERY,
                  custom: ANNOTATION_CUSTOM,
                },
                fields: [
                  {
                    name: 'text',
                    type: FieldType.string,
                    config: { displayName: ANNOTATION_DISPLAY_NAME },
                  },
                ],
              },
              data: { values: [['annotation body']] },
            },
          ],
        },
      },
    },
  });

  const series: DataFrame[] = [];
  const annotations: DataFrame[] = [];
  for (const frame of response.data) {
    if (frame.meta?.dataTopic === DataTopic.Annotations) {
      annotations.push(frame);
    } else {
      series.push(frame);
    }
  }

  return {
    state: LoadingState.Done,
    series,
    annotations,
    timeRange: getDefaultTimeRange(),
  };
}

function expectLetterReplaced(actual: string | undefined, original: string) {
  expect(actual).toBeDefined();
  expect(actual).toHaveLength(original.length);
  expect(actual).not.toBe(original);
  for (let i = 0; i < original.length; i++) {
    const source = original.charAt(i);
    const out = actual!.charAt(i);
    if (source.toLowerCase() !== source.toUpperCase()) {
      expect(out).toMatch(/[a-z]/);
    } else {
      expect(out).toBe(source);
    }
  }
}

function snapshotFrames(dashboard: {
  panels: Array<{ targets?: Array<{ snapshot?: DataFrameJSON[] }> }>;
}): DataFrameJSON[] {
  return dashboard.panels[0].targets?.[0].snapshot ?? [];
}

function expectRedactedFrames(frames: DataFrameJSON[], opts: Randomize) {
  const series = frames.find((frame) => frame.schema?.fields.some((field) => field.name === 'Time'));
  const annotation = frames.find((frame) => frame !== series);
  expect(series).toBeDefined();
  expect(annotation).toBeDefined();

  expect(series!.schema?.meta?.executedQueryString ?? '').toBe('');
  expect(annotation!.schema?.meta?.executedQueryString ?? '').toBe('');
  expect(JSON.stringify(series!.schema?.meta ?? {})).not.toContain('CustomMetaToken');
  expect(JSON.stringify(series!.schema?.meta ?? {})).not.toContain(FRAME_PATH);
  expect(JSON.stringify(series!.schema?.meta ?? {})).not.toContain(SEARCH_WORD);
  expect(JSON.stringify(series!.schema?.meta ?? {})).not.toContain(NOTICE_TEXT);
  expect(JSON.stringify(annotation!.schema?.meta ?? {})).not.toContain(ANNOTATION_CUSTOM);

  expectLetterReplaced(series!.schema?.name, SERIES_NAME);
  expectLetterReplaced(annotation!.schema?.name, ANNOTATION_SERIES_NAME);

  const valueField = series!.schema?.fields.find((field) => field.name === 'Value');
  expectLetterReplaced(valueField?.config?.displayName, DISPLAY_NAME);
  expectLetterReplaced(valueField?.config?.displayNameFromDS, DISPLAY_NAME_FROM_DS);
  const annotationField = annotation!.schema?.fields[0];
  expectLetterReplaced(annotationField?.config?.displayName, ANNOTATION_DISPLAY_NAME);

  expect(JSON.stringify(series!.schema?.fields ?? [])).not.toContain('ExecutedQueryToken');

  const timeField = series!.schema?.fields.find((field) => field.name === 'Time');
  const keptValue = series!.schema?.fields.find((field) => field.name === 'Value');
  expect(timeField?.name).toBe('Time');
  expect(keptValue?.name).toBe('Value');

  if (opts.labels) {
    expect(JSON.stringify(series!.schema?.fields ?? [])).not.toContain(LABEL_VALUE);
  }
  if (opts.names) {
    expect(series!.schema?.fields.map((field) => field.name)).not.toContain(FIELD_NAME);
  }
  if (opts.values) {
    expect(JSON.stringify(series!.data?.values ?? [])).not.toContain(STRING_CELL);
  }
}

function expectSharedTextHidesSensitiveData(text: string) {
  for (const token of ALWAYS_HIDDEN) {
    expect(text).not.toContain(token);
  }
}

async function downloadedText(): Promise<string> {
  const blob = (saveAs as unknown as jest.Mock).mock.calls.at(-1)?.[0] as Blob;
  expect(blob).toBeInstanceOf(Blob);
  return blob.text();
}

describe('support snapshot redaction', () => {
  beforeEach(() => {
    jest.mocked(saveAs).mockClear();
  });

  it('receives the executed query and series names on the parsed query response', () => {
    const data = panelDataFromQueryResponse();
    const encoded = JSON.stringify(data.series.map((frame) => dataFrameToJSON(frame)));
    expect(encoded).toContain('ExecutedQueryToken');
    expect(encoded).toContain(SERIES_NAME);
    expect(encoded).toContain(DISPLAY_NAME_FROM_DS);
    expect(encoded).toContain('CustomMetaToken');
  });

  describe.each([
    { label: 'labels', opts: { labels: true } },
    { label: 'field names', opts: { names: true } },
    { label: 'string values', opts: { values: true } },
    { label: 'labels, field names, and string values', opts: { labels: true, names: true, values: true } },
  ])('when $label is on', ({ opts }) => {
    it('clears frame metadata and letter-replaces frame and display names', () => {
      const data = panelDataFromQueryResponse();
      const frames = randomizeData(
        [...data.series, ...data.annotations].map((frame) => dataFrameToJSON(frame)),
        opts
      );
      expectRedactedFrames(frames, opts);
    });

    it('keeps those values out of the scene snapshot copied to GitHub or downloaded', async () => {
      const service = await sceneService(opts);
      await service.buildDebugDashboard();

      const frames = snapshotFrames(service.state.snapshot);
      expectRedactedFrames(frames, opts);
      expectSharedTextHidesSensitiveData(service.state.snapshotText);
      expectSharedTextHidesSensitiveData(service.onGetMarkdownForClipboard());

      service.onDownloadDashboard();
      expectSharedTextHidesSensitiveData(await downloadedText());
    });

    it('keeps those values out of the legacy dashboard snapshot copied to GitHub or downloaded', async () => {
      const service = legacyService(opts);
      await service.buildDebugDashboard();

      const frames = snapshotFrames(service.state.snapshot);
      expectRedactedFrames(frames, opts);
      expectSharedTextHidesSensitiveData(service.state.snapshotText);
      expectSharedTextHidesSensitiveData(service.onGetMarkdownForClipboard());

      service.onDownloadDashboard();
      expectSharedTextHidesSensitiveData(await downloadedText());
    });
  });

  it('leaves the executed query in the snapshot when every redaction switch is off', async () => {
    const service = await sceneService({});
    await service.buildDebugDashboard();
    expect(service.state.snapshotText).toContain('ExecutedQueryToken');
    expect(service.state.snapshotText).toContain(SERIES_NAME);
  });
});

async function sceneService(opts: Randomize): Promise<SupportSnapshotService> {
  const data = panelDataFromQueryResponse();
  const menu = new VizPanelMenu({ $behaviors: [panelMenuBehavior] });
  const panel = new VizPanel({
    title: 'Panel A',
    pluginId: 'timeseries',
    key: 'panel-12',
    menu,
    titleItems: [new VizPanelLinks({ menu: new VizPanelLinksMenu({}) })],
    $data: new SceneQueryRunner({
      data,
      datasource: { uid: 'cloudwatch-uid', type: 'cloudwatch' },
      queries: [{ refId: 'A' }],
    }),
  });

  new DashboardScene({
    title: 'My dashboard',
    uid: 'dash-1',
    $timeRange: new SceneTimeRange({ from: 'now-5m', to: 'now' }),
    meta: { canEdit: true, isEmbedded: false },
    body: DefaultGridLayoutManager.fromVizPanels([panel]),
  });

  await new Promise((resolve) => setTimeout(resolve, 1));

  const service = new SupportSnapshotService(panel);
  enable(service, opts);
  return service;
}

function legacyService(opts: Randomize): LegacySupportSnapshotService {
  const panel = new PanelModel({ title: 'Panel A', type: 'timeseries' });
  panel.getQueryRunner().setLastResult(panelDataFromQueryResponse());
  panel.getQueryRunner().resendLastResult();
  const service = new LegacySupportSnapshotService(panel);
  enable(service, opts);
  return service;
}

function enable(service: { onToggleRandomize: (key: keyof Randomize) => void }, opts: Randomize) {
  (['labels', 'names', 'values'] as const).forEach((key) => {
    if (opts[key]) {
      service.onToggleRandomize(key);
    }
  });
}
