import {
  DataTransformerID,
  FieldType,
  getDefaultTimeRange,
  LoadingState,
  toDataFrame,
  ValueMatcherID,
  type DataTransformerConfig,
  type PanelData,
} from '@grafana/data';
import { FilterByValueMatch, FilterByValueType, type FilterByValueTransformerOptions } from '@grafana/data/internal';
import { getPanelPlugin } from '@grafana/data/test';
import { setPluginImportUtils } from '@grafana/runtime';
import {
  LocalValueVariable,
  SceneDataTransformer,
  SceneGridLayout,
  SceneQueryRunner,
  SceneVariableSet,
  VizPanel,
} from '@grafana/scenes';
import { type Dashboard, type Panel, type RowPanel } from '@grafana/schema';
import {
  getDashboardSnapshotSrv,
  type DashboardSnapshotSrv,
  type SnapshotCreateResponse,
} from 'app/features/dashboard/services/SnapshotSrv';

import { type Spec as DashboardV2Spec } from '../../../../../packages/grafana-schema/src/schema/dashboard/v2';
import { DashboardScene } from '../scene/DashboardScene';
import { DashboardGridItem } from '../scene/layout-default/DashboardGridItem';
import { DefaultGridLayoutManager } from '../scene/layout-default/DefaultGridLayoutManager';
import { transformSceneToSaveModel, trimDashboardForSnapshot } from '../serialization/transformSceneToSaveModel';
import {
  transformSceneToSaveModelSchemaV2,
  trimDashboardForSnapshot as trimDashboardForSnapshotV2,
} from '../serialization/transformSceneToSaveModelSchemaV2';

import { ShareSnapshotTab } from './ShareSnapshotTab';

setPluginImportUtils({
  importPanelPlugin: () => Promise.resolve(getPanelPlugin({})),
  getPanelPluginFromCache: () => undefined,
});

jest.mock('app/features/dashboard/services/SnapshotSrv', () => ({
  getDashboardSnapshotSrv: jest.fn(),
}));

jest.mock('app/store/store', () => ({
  ...jest.requireActual('app/store/store'),
  dispatch: jest.fn(),
}));

// Literals that exist only in transformation options. They are not query results and are not
// names or values of the frozen series a snapshot is allowed to keep.
const FILTER_SECRET = 'hidden-filter-value-9f3c';
const EXPRESSION_SECRET = 'hidden-calc-expression-9f3c';
const FIELD_SECRET = 'hidden-field-name-9f3c';
const QUERY_EXPR = 'hidden_metric_query_9f3c';
const VISIBLE_SERIES = 'visible-load';

function hiddenTransformations(): DataTransformerConfig[] {
  const filter: DataTransformerConfig<FilterByValueTransformerOptions> = {
    id: DataTransformerID.filterByValue,
    options: {
      filters: [
        {
          fieldName: 'customer',
          config: { id: ValueMatcherID.regex, options: { value: FILTER_SECRET } },
        },
      ],
      type: FilterByValueType.exclude,
      match: FilterByValueMatch.all,
    },
  };

  return [
    filter,
    {
      id: DataTransformerID.calculateField,
      options: {
        mode: 'binary',
        binary: { left: 'load', operator: '*', right: EXPRESSION_SECRET },
        alias: 'scaled',
      },
    },
    {
      id: DataTransformerID.organize,
      options: {
        excludeByName: { [FIELD_SECRET]: true },
        includeByName: {},
        indexByName: {},
        renameByName: {},
      },
    },
  ];
}

function seriesData(): PanelData {
  return {
    state: LoadingState.Done,
    timeRange: getDefaultTimeRange(),
    series: [
      toDataFrame({
        refId: 'A',
        fields: [
          { name: 'time', type: FieldType.time, values: [1_700_000_000_000] },
          { name: 'load', type: FieldType.string, values: [VISIBLE_SERIES] },
        ],
      }),
    ],
  };
}

function panelWithHiddenTransform(key: string, repeatValue?: string, repeatSourceKey?: string): VizPanel {
  const data = seriesData();
  return new VizPanel({
    key,
    pluginId: 'timeseries',
    title: 'Load',
    repeatSourceKey,
    $variables: repeatValue
      ? new SceneVariableSet({
          variables: [new LocalValueVariable({ name: 'server', value: repeatValue, text: repeatValue })],
        })
      : undefined,
    $data: new SceneDataTransformer({
      transformations: hiddenTransformations(),
      // Same visible rows the viewer is supposed to see. The secrets above are not in either copy.
      data,
      $data: new SceneQueryRunner({
        datasource: { type: 'prometheus', uid: 'prom' },
        queries: [{ refId: 'A', expr: QUERY_EXPR }],
        data,
      }),
    }),
  });
}

function gridScene(children: DashboardGridItem[], serializerVersion: 'v1' | 'v2' = 'v1'): DashboardScene {
  return new DashboardScene(
    {
      title: 'Shared load',
      uid: 'dash-load',
      body: new DefaultGridLayoutManager({
        grid: new SceneGridLayout({ children }),
      }),
    },
    serializerVersion
  );
}

function singlePanelScene(serializerVersion: 'v1' | 'v2' = 'v1'): DashboardScene {
  return gridScene(
    [
      new DashboardGridItem({
        key: 'grid-item-1',
        x: 0,
        y: 0,
        width: 12,
        height: 8,
        body: panelWithHiddenTransform('panel-1'),
      }),
    ],
    serializerVersion
  );
}

// A repeater overwrites an empty transformation list with the live panel's transformations.
function repeatedPanelScene(serializerVersion: 'v1' | 'v2' = 'v1'): DashboardScene {
  return gridScene(
    [
      new DashboardGridItem({
        key: 'grid-item-1',
        x: 0,
        y: 0,
        width: 24,
        height: 8,
        itemHeight: 8,
        variableName: 'server',
        body: panelWithHiddenTransform('panel-1', 'web-1'),
        repeatedPanels: [panelWithHiddenTransform('panel-1-copy', 'web-2', 'panel-1')],
      }),
    ],
    serializerVersion
  );
}

function encoded(value: unknown): string {
  return JSON.stringify(value);
}

function expectSnapshotKeepsVisibleSeriesOnly(published: unknown) {
  const body = encoded(published);
  expect(body).not.toContain(FILTER_SECRET);
  expect(body).not.toContain(EXPRESSION_SECRET);
  expect(body).not.toContain(FIELD_SECRET);
  expect(body).not.toContain(QUERY_EXPR);
  expect(body).toContain(VISIBLE_SERIES);
}

function expectDashboardStillPersistsTransformations(saved: unknown) {
  const body = encoded(saved);
  expect(body).toContain(FILTER_SECRET);
  expect(body).toContain(EXPRESSION_SECRET);
  expect(body).toContain(FIELD_SECRET);
  expect(body).toContain(QUERY_EXPR);
}

describe('snapshot publication omits transformation options', () => {
  describe('classic dashboard model', () => {
    it('keeps filter values, calculation operands, and hidden field names on a normal save', () => {
      expectDashboardStillPersistsTransformations(transformSceneToSaveModel(singlePanelScene(), false));
    });

    it('drops them from a snapshot while keeping the frozen series', () => {
      const scene = singlePanelScene();
      const snapshot = trimDashboardForSnapshot(
        'Shared load',
        scene.state.$timeRange!.state.value,
        transformSceneToSaveModel(scene, true)
      );

      expectSnapshotKeepsVisibleSeriesOnly(snapshot);
    });

    it('drops them from each repeated panel in a snapshot', () => {
      const scene = repeatedPanelScene();
      const snapshot = trimDashboardForSnapshot(
        'Shared load',
        scene.state.$timeRange!.state.value,
        transformSceneToSaveModel(scene, true)
      );

      expectSnapshotKeepsVisibleSeriesOnly(snapshot);
      expect(snapshot.panels?.length).toBeGreaterThan(1);
    });

    it('removes a transformation list that is already on the snapshot model', () => {
      const scene = singlePanelScene();
      const snapshot = transformSceneToSaveModel(scene, true);
      for (const panel of snapshot.panels ?? []) {
        if (panel.type !== 'row') {
          (panel as Panel).transformations = hiddenTransformations();
        }
      }

      const trimmed = trimDashboardForSnapshot('Shared load', scene.state.$timeRange!.state.value, snapshot);

      expectSnapshotKeepsVisibleSeriesOnly(trimmed);
    });

    it('removes transformation lists from panels nested in a collapsed row', () => {
      const scene = singlePanelScene();
      const snapshot = transformSceneToSaveModel(scene, true);
      const [panel] = snapshot.panels as Panel[];
      const collapsedRow: RowPanel = {
        id: 99,
        type: 'row',
        title: 'Collapsed',
        collapsed: true,
        gridPos: { x: 0, y: 8, w: 24, h: 1 },
        panels: [{ ...panel, id: 100, transformations: hiddenTransformations() }],
      };
      snapshot.panels = [panel, collapsedRow];

      const trimmed = trimDashboardForSnapshot('Shared load', scene.state.$timeRange!.state.value, snapshot);

      expectSnapshotKeepsVisibleSeriesOnly(trimmed);
    });
  });

  describe('schema v2 dashboard model', () => {
    it('keeps filter values, calculation operands, and hidden field names on a normal save', () => {
      expectDashboardStillPersistsTransformations(transformSceneToSaveModelSchemaV2(singlePanelScene('v2'), false));
    });

    it('drops them from a snapshot while keeping the frozen series', () => {
      const scene = singlePanelScene('v2');
      const snapshot = trimDashboardForSnapshotV2(
        'Shared load',
        scene.state.$timeRange!.state.value,
        transformSceneToSaveModelSchemaV2(scene, true)
      );

      expectSnapshotKeepsVisibleSeriesOnly(snapshot);
    });

    it('drops them from each repeated panel in a snapshot', () => {
      const scene = repeatedPanelScene('v2');
      const snapshot = trimDashboardForSnapshotV2(
        'Shared load',
        scene.state.$timeRange!.state.value,
        transformSceneToSaveModelSchemaV2(scene, true)
      );

      expectSnapshotKeepsVisibleSeriesOnly(snapshot);
      expect(Object.keys(snapshot.elements).length).toBeGreaterThan(1);
    });

    it('removes a transformation list that is already on the snapshot model', () => {
      const scene = singlePanelScene('v2');
      const snapshot = transformSceneToSaveModelSchemaV2(scene, true);
      reinjectV2Transformations(snapshot);

      const trimmed = trimDashboardForSnapshotV2('Shared load', scene.state.$timeRange!.state.value, snapshot);

      expectSnapshotKeepsVisibleSeriesOnly(trimmed);
    });
  });

  describe('share dialog publish', () => {
    let createSnapshot: jest.Mock<Promise<SnapshotCreateResponse>>;

    beforeEach(() => {
      createSnapshot = jest
        .fn()
        .mockResolvedValue({ key: 'snap-key', url: '/dashboard/snapshot/snap-key', deleteUrl: '' });
      jest.mocked(getDashboardSnapshotSrv).mockReturnValue(snapshotService(createSnapshot));
    });

    it.each([
      { version: 'v1' as const, apiVersion: undefined, external: false },
      { version: 'v1' as const, apiVersion: undefined, external: true },
      { version: 'v2' as const, apiVersion: 'dashboard.grafana.app/v2beta1', external: false },
      { version: 'v2' as const, apiVersion: 'dashboard.grafana.app/v2beta1', external: true },
    ])(
      'publishes a $version snapshot (external=$external) without transformation options',
      async ({ version, apiVersion, external }) => {
        const scene = repeatedPanelScene(version);
        if (apiVersion) {
          scene.serializer.apiVersion = apiVersion;
        }
        const tab = new ShareSnapshotTab({ dashboardRef: scene.getRef() });
        scene.setState({ overlay: tab });

        await tab.onSnapshotCreate(external);

        expect(createSnapshot).toHaveBeenCalledTimes(1);
        const command = createSnapshot.mock.calls[0][0] as {
          dashboard: Dashboard | DashboardV2Spec;
          external: boolean;
        };
        expect(command.external).toBe(external);
        expectSnapshotKeepsVisibleSeriesOnly(command.dashboard);
      }
    );
  });
});

function reinjectV2Transformations(snapshot: DashboardV2Spec) {
  for (const element of Object.values(snapshot.elements)) {
    if (element.kind !== 'Panel') {
      continue;
    }
    element.spec.data.spec.transformations = [
      {
        kind: 'Transformation',
        group: DataTransformerID.filterByValue,
        spec: {
          options: {
            filters: [
              { fieldName: 'customer', config: { id: ValueMatcherID.regex, options: { value: FILTER_SECRET } } },
            ],
          },
        },
      },
      {
        kind: 'Transformation',
        group: DataTransformerID.calculateField,
        spec: { options: { binary: { left: 'load', operator: '*', right: EXPRESSION_SECRET } } },
      },
      {
        kind: 'Transformation',
        group: DataTransformerID.organize,
        spec: { options: { excludeByName: { [FIELD_SECRET]: true } } },
      },
    ];
  }
}

function snapshotService(create: jest.Mock<Promise<SnapshotCreateResponse>>): DashboardSnapshotSrv {
  return {
    create,
    getSnapshots: jest.fn(),
    getSharingOptions: jest.fn().mockResolvedValue({}),
    deleteSnapshot: jest.fn(),
    getSnapshot: jest.fn(),
  };
}
