import { type Action, ActionType, HttpRequestMethod as ActionHttpMethod } from '@grafana/data';
import { config, setTemplateSrv } from '@grafana/runtime';
import { SceneGridLayout, SceneTimeRange, VizPanel } from '@grafana/scenes';
import { TextDimensionMode, TooltipDisplayMode } from '@grafana/schema';
import { type PanelKind } from '@grafana/schema/apis/dashboard.grafana.app/v2';
import { parseInitFromOptions } from 'app/core/utils/fetch';
import { buildActionRequest } from 'app/features/actions/utils';
import { type CanvasElementOptions } from 'app/features/canvas/element';
import { buttonItem } from 'app/features/canvas/elements/button';
import { getTimeRange } from 'app/features/dashboard/utils/timeRange';
import { type DimensionContext } from 'app/features/dimensions/context';
import { getTextDimensionFromData, getColorDimensionFromData } from 'app/features/dimensions/utils';
import { TemplateSrv } from 'app/features/templating/template_srv';
import { type APIEditorConfig } from 'app/plugins/panel/canvas/editor/element/APIEditor';
import { getRequest } from 'app/plugins/panel/canvas/editor/element/utils';
import { HttpRequestMethod, type Options as CanvasOptions } from 'app/plugins/panel/canvas/panelcfg.gen';

import { DashboardScene } from '../scene/DashboardScene';
import { DashboardGridItem } from '../scene/layout-default/DashboardGridItem';
import { DefaultGridLayoutManager } from '../scene/layout-default/DefaultGridLayoutManager';

import { buildVizPanel } from './layoutSerializers/utils';
import {
  trimDashboardForSnapshot as trimDashboardForSnapshotV1,
  transformSceneToSaveModel,
} from './transformSceneToSaveModel';
import {
  trimDashboardForSnapshot as trimDashboardForSnapshotV2,
  transformSceneToSaveModelSchemaV2,
} from './transformSceneToSaveModelSchemaV2';

const SAVED_BUTTON_PATH = '/api/org/users';
const NESTED_BUTTON_PATH = '/api/org/invites';
const ACTION_PATH = '/api/annotations';
const INFINITY_PATH = '/api/admin/users';
const HEADER_NAME = 'X-Custom-Action';
const HEADER_VALUE = 'placeholder-header-value';
const NESTED_HEADER_VALUE = 'placeholder-nested-header-value';
const ACTION_HEADER_VALUE = 'placeholder-action-header';
const INFINITY_HEADER_VALUE = 'placeholder-infinity-header';
const BODY_MARKER = 'placeholder-body-marker';
const NESTED_BODY_MARKER = 'placeholder-nested-body-marker';
const ACTION_BODY_MARKER = 'placeholder-action-body';
const INFINITY_BODY_MARKER = 'placeholder-infinity-body';
const QUERY_VALUE = 'placeholder-query-value';
const ACTION_QUERY_VALUE = 'placeholder-action-query';
const INFINITY_QUERY_VALUE = 'placeholder-infinity-query';

interface CanvasElement {
  name: string;
  type: string;
  config?: {
    text?: { mode: TextDimensionMode; fixed?: string };
    api?: APIEditorConfig;
  };
  elements?: CanvasElement[];
  actions?: Action[];
}

const dimensionContext: DimensionContext = {
  getText: (text) => getTextDimensionFromData(undefined, text),
  getColor: (color) => getColorDimensionFromData(undefined, color),
  getScale: () => {
    throw new Error('scale dimension is not part of this button');
  },
  getScalar: () => {
    throw new Error('scalar dimension is not part of this button');
  },
  getResource: () => {
    throw new Error('resource dimension is not part of this button');
  },
  getDirection: () => {
    throw new Error('direction dimension is not part of this button');
  },
  getPanelData: () => undefined,
};

function buttonApi(endpoint: string, headerValue: string, bodyMarker: string): APIEditorConfig {
  return {
    endpoint,
    method: HttpRequestMethod.POST,
    data: `{"marker":"${bodyMarker}"}`,
    contentType: 'application/json',
    queryParams: [['marker', QUERY_VALUE]],
    headerParams: [[HEADER_NAME, headerValue]],
  };
}

function canvasOptions(): CanvasOptions {
  const rootButton: CanvasElement = {
    name: 'Confirm',
    type: 'button',
    config: {
      text: { mode: TextDimensionMode.Fixed, fixed: 'Confirm' },
      api: buttonApi(SAVED_BUTTON_PATH, HEADER_VALUE, BODY_MARKER),
    },
  };
  const nestedButton: CanvasElement = {
    name: 'Invite',
    type: 'button',
    config: {
      text: { mode: TextDimensionMode.Fixed, fixed: 'Invite' },
      api: buttonApi(NESTED_BUTTON_PATH, NESTED_HEADER_VALUE, NESTED_BODY_MARKER),
    },
  };
  const frame: CanvasElement = {
    name: 'Group',
    type: 'frame',
    elements: [nestedButton],
  };
  const actionElement: CanvasElement = {
    name: 'Status',
    type: 'rectangle',
    config: {
      text: { mode: TextDimensionMode.Fixed, fixed: 'Status' },
    },
    actions: [
      {
        type: ActionType.Fetch,
        title: 'Notify',
        fetch: {
          method: ActionHttpMethod.POST,
          url: ACTION_PATH,
          body: `{"marker":"${ACTION_BODY_MARKER}"}`,
          headers: [[HEADER_NAME, ACTION_HEADER_VALUE]],
          queryParams: [['marker', ACTION_QUERY_VALUE]],
        },
      },
      {
        type: ActionType.Infinity,
        title: 'Proxy',
        infinity: {
          method: ActionHttpMethod.POST,
          url: INFINITY_PATH,
          datasourceUid: 'infinity-uid',
          body: `{"marker":"${INFINITY_BODY_MARKER}"}`,
          headers: [[HEADER_NAME, INFINITY_HEADER_VALUE]],
          queryParams: [['marker', INFINITY_QUERY_VALUE]],
        },
      },
    ],
  };

  return {
    inlineEditing: false,
    panZoom: false,
    showAdvancedTypes: true,
    zoomToContent: false,
    tooltip: { mode: TooltipDisplayMode.Single },
    root: {
      name: 'Root',
      type: 'frame',
      elements: [rootButton, frame, actionElement] as CanvasOptions['root']['elements'],
    },
  };
}

function walkElements(elements: CanvasElement[] | undefined, found: CanvasElement[] = []): CanvasElement[] {
  for (const element of elements ?? []) {
    found.push(element);
    if (element.type === 'frame') {
      walkElements(element.elements, found);
    }
  }
  return found;
}

function canvasFromOptions(options: unknown): CanvasElement[] {
  const root = (options as CanvasOptions | undefined)?.root;
  return walkElements(root?.elements as CanvasElement[] | undefined);
}

function clickRequest(element: CanvasElement) {
  const prepared = buttonItem.prepareData(dimensionContext, element as CanvasElementOptions);
  if (!prepared.api?.endpoint) {
    return null;
  }

  const request = getRequest(prepared.api);
  const init = parseInitFromOptions(request);
  return {
    url: request.url,
    method: request.method,
    credentials: init.credentials,
    header: request.headers?.[HEADER_NAME],
    body: request.data,
  };
}

function actionRequest(action: Action) {
  const request = buildActionRequest(action, (value) => value ?? '');
  const init = parseInitFromOptions(request);
  return {
    url: request.url,
    method: request.method,
    credentials: init.credentials,
    header: request.headers?.[HEADER_NAME],
    body: request.data,
  };
}

function publishedClicks(options: unknown) {
  const elements = canvasFromOptions(options);
  return {
    labels: elements
      .filter((element) => element.type === 'button')
      .map((element) => buttonItem.prepareData(dimensionContext, element as CanvasElementOptions).text),
    clicks: elements.filter((element) => element.type === 'button').map(clickRequest),
    actions: elements.flatMap((element) => element.actions ?? []).map(actionRequest),
    statusLabel: elements
      .filter((element) => element.type === 'rectangle')
      .map((element) => element.config?.text?.fixed),
  };
}

function expectNoSavedApiCall(options: unknown) {
  const published = publishedClicks(options);
  const raw = JSON.stringify(options);

  expect({
    labels: published.labels,
    statusLabel: published.statusLabel,
    clicks: published.clicks,
    actions: published.actions,
  }).toEqual({
    labels: ['Confirm', 'Invite'],
    statusLabel: ['Status'],
    clicks: [null, null],
    actions: [],
  });
  expect(raw).toContain('Confirm');
  expect(raw).toContain('Status');
  expect(raw).not.toContain(HEADER_VALUE);
  expect(raw).not.toContain(NESTED_HEADER_VALUE);
  expect(raw).not.toContain(ACTION_HEADER_VALUE);
  expect(raw).not.toContain(INFINITY_HEADER_VALUE);
  expect(raw).not.toContain(BODY_MARKER);
  expect(raw).not.toContain(NESTED_BODY_MARKER);
  expect(raw).not.toContain(ACTION_BODY_MARKER);
  expect(raw).not.toContain(INFINITY_BODY_MARKER);
  expect(raw).not.toContain(QUERY_VALUE);
  expect(raw).not.toContain(ACTION_QUERY_VALUE);
  expect(raw).not.toContain(INFINITY_QUERY_VALUE);
  expect(raw).not.toContain(SAVED_BUTTON_PATH);
  expect(raw).not.toContain(NESTED_BUTTON_PATH);
  expect(raw).not.toContain(ACTION_PATH);
  expect(raw).not.toContain(INFINITY_PATH);
}

describe('schema snapshot canvas API actions', () => {
  const originalAppUrl = config.appUrl;
  const originalAppSubUrl = config.appSubUrl;

  beforeAll(() => {
    setTemplateSrv(new TemplateSrv());
    config.appUrl = 'http://localhost:3000/';
    config.appSubUrl = '';
  });

  afterAll(() => {
    config.appUrl = originalAppUrl;
    config.appSubUrl = originalAppSubUrl;
  });

  function sceneWithCanvas() {
    const canvasPanel = new VizPanel({
      key: 'panel-1',
      pluginId: 'canvas',
      title: 'Canvas',
      options: canvasOptions(),
    });
    const textPanel = new VizPanel({
      key: 'panel-2',
      pluginId: 'text',
      title: 'Notes',
      options: { mode: 'markdown', content: 'visible note' },
    });
    const scene = new DashboardScene({
      title: 'Canvas snapshot',
      uid: 'canvas-snap',
      $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
      body: new DefaultGridLayoutManager({
        grid: new SceneGridLayout({
          children: [
            new DashboardGridItem({ key: 'grid-item-1', body: canvasPanel }),
            new DashboardGridItem({ key: 'grid-item-2', body: textPanel }),
          ],
        }),
      }),
    });

    return { scene, canvasPanel };
  }

  function v2Options(
    specElements: Record<string, { kind: string; spec?: { vizConfig?: { spec?: { options?: unknown } } } }>
  ) {
    return Object.values(specElements)
      .filter((element): element is PanelKind => element.kind === 'Panel')
      .map((element) => buildVizPanel(element).state.options);
  }

  it('drops canvas API actions from a schema v2 dashboard snapshot and keeps the button label', () => {
    const { scene } = sceneWithCanvas();
    const saveModel = transformSceneToSaveModelSchemaV2(scene, true);
    const trimmed = trimDashboardForSnapshotV2('Snap title', getTimeRange({ from: 'now-6h', to: 'now' }), saveModel);

    const options = v2Options(trimmed.elements);
    expect(options).toHaveLength(2);
    const canvas = options.find((panelOptions) => JSON.stringify(panelOptions).includes('Confirm'));
    expect(canvas).toBeDefined();
    expectNoSavedApiCall(canvas);
    expect(options.some((panelOptions) => JSON.stringify(panelOptions).includes('visible note'))).toBe(true);
  });

  it('drops canvas API actions from a schema v2 single-panel snapshot', () => {
    const { scene, canvasPanel } = sceneWithCanvas();
    const saveModel = transformSceneToSaveModelSchemaV2(scene, true);
    const trimmed = trimDashboardForSnapshotV2(
      'Snap title',
      getTimeRange({ from: 'now-6h', to: 'now' }),
      saveModel,
      canvasPanel
    );

    const options = v2Options(trimmed.elements);
    expect(options).toHaveLength(1);
    expectNoSavedApiCall(options[0]);
  });

  it('drops canvas API actions from a schema v1 dashboard snapshot and keeps the button label', () => {
    const { scene } = sceneWithCanvas();
    const saveModel = transformSceneToSaveModel(scene, true);
    const trimmed = trimDashboardForSnapshotV1('Snap title', getTimeRange({ from: 'now-6h', to: 'now' }), saveModel);

    const canvasPanels = (trimmed.panels ?? []).filter((panel) => panel.type === 'canvas');
    expect(canvasPanels).toHaveLength(1);
    expectNoSavedApiCall(canvasPanels[0].options);
    expect(JSON.stringify(trimmed.panels)).toContain('visible note');
  });

  it('drops canvas API actions from a schema v1 single-panel snapshot', () => {
    const { scene, canvasPanel } = sceneWithCanvas();
    const saveModel = transformSceneToSaveModel(scene, true);
    const trimmed = trimDashboardForSnapshotV1(
      'Snap title',
      getTimeRange({ from: 'now-6h', to: 'now' }),
      saveModel,
      canvasPanel
    );

    expect(trimmed.panels).toHaveLength(1);
    expect(trimmed.panels?.[0].type).toBe('canvas');
    expectNoSavedApiCall(trimmed.panels?.[0].options);
  });
});
