import { renderHook, waitFor } from '@testing-library/react';

import {
  FieldType,
  type DataFrame,
  type DataTransformerConfig,
  type DataTransformerInfo,
  type PanelData,
  LoadingState,
  getDefaultTimeRange,
  standardTransformers,
  standardTransformersRegistry,
  toDataFrame,
} from '@grafana/data';
import { locationService } from '@grafana/runtime';
import {
  SceneFlexLayout,
  SceneDataNode,
  SceneDataTransformer,
  type SceneObject,
  SceneVariableSet,
  TextBoxVariable,
  UrlSyncManager,
} from '@grafana/scenes';

import 'app/features/templating/template_srv';

import { useFrameReplay } from './useTransformedFrames';

/**
 * A text box value is taken from the page address (`var-fmt`) with no option list to reject it.
 * Glob formatting, used when interpolation is given no format, inserts that string unchanged.
 *
 * The breakout closes the string that holds `$fmt`, then repeats `id` and `options`. It reopens one
 * object so the braces that follow `$fmt` in the serialized document still balance. A value that
 * only closes braces leaves the document invalid, and the editor then keeps the stored config.
 */
const ROW_BREAKOUT =
  'x"}},{"id":"filterByValue","options":{"filters":[{"fieldName":"name","config":{"id":"regex","options":{"value":"^keep$"}}}],"type":"include","match":"any"}},{"id":"formatTime","options":{"timeField":"time","timezone":"utc","outputFormat":"y';

const FRAME_BREAKOUT =
  'x"}},{"id":"organize","options":{},"filter":{"id":"byName","options":"/^gone$/"}},{"id":"formatTime","options":{"timeField":"time","timezone":"utc","outputFormat":"y';

const ROOT_BREAKOUT =
  'series","id":"filterByValue","options":{"filters":[{"fieldName":"name","config":{"id":"regex","options":{"value":"^keep$"}}}],"type":"include","match":"any"},"z":"';

const timeFormatWithVariable: DataTransformerConfig = {
  id: 'formatTime',
  options: { timeField: 'time', timezone: 'utc', outputFormat: '$fmt' },
};

const followingOrganize: DataTransformerConfig = {
  id: 'organize',
  options: { excludeByName: {} },
};

const timeFormatWithRootVariable: DataTransformerConfig = {
  id: 'formatTime',
  options: { timeField: 'time', outputFormat: 'YYYY' },
  topic: '$fmt' as DataTransformerConfig['topic'],
};

const renameWithVariable: DataTransformerConfig = {
  id: 'organize',
  options: { renameByName: { name: '$fmt' } },
};

function registerTransformers() {
  const toItem = (transformer: DataTransformerInfo) => ({
    id: transformer.id,
    name: transformer.name,
    transformation: () => Promise.resolve(transformer),
    editor: () => null,
    imageDark: '',
    imageLight: '',
  });

  try {
    standardTransformersRegistry.setInit(() => [
      toItem(standardTransformers.formatTimeTransformer),
      toItem(standardTransformers.organizeFieldsTransformer),
      toItem(standardTransformers.filterByValueTransformer),
    ]);
  } catch {
    // The app registry is already initialized in this worker.
  }
}

function seriesFrame(): DataFrame {
  return toDataFrame({
    name: 'series',
    fields: [
      { name: 'time', type: FieldType.time, values: [1_700_000_000_000, 1_700_000_060_000] },
      { name: 'name', type: FieldType.string, values: ['keep', 'drop'] },
    ],
  });
}

function panelData(): PanelData {
  return { state: LoadingState.Done, series: [seriesFrame()], timeRange: getDefaultTimeRange() };
}

function nameValues(frame: DataFrame | undefined): string[] {
  const field = frame?.fields.find((item) => item.name === 'name');
  if (!field) {
    return [];
  }
  return Array.isArray(field.values) ? [...field.values] : [...field.values];
}

function sceneWithVariable(transformations: DataTransformerConfig[]) {
  const variable = new TextBoxVariable({ name: 'fmt', value: 'YYYY' });
  const transformer = new SceneDataTransformer({
    $data: new SceneDataNode({ data: panelData() }),
    transformations,
  });
  const scene = new SceneFlexLayout({
    $variables: new SceneVariableSet({ variables: [variable] }),
    $data: transformer,
    children: [],
  });
  return { variable, transformer, scene };
}

function sceneForAddress(value: string) {
  const variable = new TextBoxVariable({ name: 'fmt', value: 'YYYY' });
  const scene = new SceneFlexLayout({
    $variables: new SceneVariableSet({ variables: [variable] }),
    children: [],
  });
  return { variable, scene };
}

/**
 * Same order as a dashboard page: the address is applied before the scene activates, which is when
 * `UrlSyncManager.initSync` runs from `UrlSyncContextProvider`.
 */
function applyAddress(scene: SceneObject, value: string): UrlSyncManager {
  locationService.replace({
    pathname: '/d/dash',
    search: `?${new URLSearchParams({ 'var-fmt': value }).toString()}`,
  });
  const urlSync = new UrlSyncManager({ updateUrlOnInit: true, createBrowserHistorySteps: true });
  urlSync.initSync(scene);
  return urlSync;
}

describe('transformation variable substitution', () => {
  const cleanups: Array<() => void> = [];

  beforeAll(() => {
    registerTransformers();
  });

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
    locationService.replace({ pathname: '/', search: '' });
    delete window.__grafanaSceneContext;
  });

  it('substitutes a text box value into the string it was stored in', async () => {
    const { variable, transformer, scene } = sceneWithVariable([renameWithVariable]);
    let result: PanelData | undefined;
    const sub = transformer.subscribeToState((state) => {
      if (state.data) {
        result = state.data;
      }
    });
    cleanups.push(() => sub.unsubscribe());
    const urlSync = applyAddress(scene, 'YYYY-MM-DD');
    cleanups.push(() => urlSync.cleanUp(scene));
    const deactivate = scene.activate();
    cleanups.push(deactivate);

    expect(variable.state.value).toBe('YYYY-MM-DD');

    await waitFor(() => {
      expect(result?.state).toBe(LoadingState.Done);
    });

    const nameField = result?.series[0]?.fields.find((field) => field.name === 'name');
    expect(nameField?.config?.displayName).toBe('YYYY-MM-DD');
    expect(nameValues(result?.series[0])).toEqual(['keep', 'drop']);
  });

  it('does not run an injected value filter when a later transformation follows a time format', async () => {
    const { variable, transformer, scene } = sceneWithVariable([timeFormatWithVariable, followingOrganize]);
    let result: PanelData | undefined;
    const sub = transformer.subscribeToState((state) => {
      if (state.data) {
        result = state.data;
      }
    });
    cleanups.push(() => sub.unsubscribe());
    const urlSync = applyAddress(scene, ROW_BREAKOUT);
    cleanups.push(() => urlSync.cleanUp(scene));
    const deactivate = scene.activate();
    cleanups.push(deactivate);

    expect(variable.state.value).toBe(ROW_BREAKOUT);

    await waitFor(() => {
      expect(result?.series).toBeDefined();
    });

    expect(result?.series.map((frame) => frame.name)).toEqual(['series']);
    expect(nameValues(result?.series[0])).toEqual(['keep', 'drop']);
  });

  it('does not compile an injected frame-name expression when a later transformation follows a time format', async () => {
    const tested: string[] = [];
    const originalTest = RegExp.prototype.test;
    RegExp.prototype.test = function (this: RegExp, value: string) {
      tested.push(this.toString());
      return originalTest.call(this, value);
    };
    cleanups.push(() => {
      RegExp.prototype.test = originalTest;
    });

    const { transformer, scene } = sceneWithVariable([timeFormatWithVariable, followingOrganize]);
    let result: PanelData | undefined;
    const sub = transformer.subscribeToState((state) => {
      if (state.data) {
        result = state.data;
      }
    });
    cleanups.push(() => sub.unsubscribe());
    const urlSync = applyAddress(scene, FRAME_BREAKOUT);
    cleanups.push(() => urlSync.cleanUp(scene));
    const deactivate = scene.activate();
    cleanups.push(deactivate);

    await waitFor(() => {
      expect(result?.state).toBe(LoadingState.Done);
    });

    // `byName` compiles the pattern with stringToJsRegex and tests it against the frame name.
    // Non-matching frames are added back after the transformation, so the series still looks intact.
    expect(tested).not.toContain('/^gone$/');
    expect(result?.series.map((frame) => frame.name)).toEqual(['series']);
    expect(nameValues(result?.series[0])).toEqual(['keep', 'drop']);
  });

  it('does not let the editor replay replace the transformation from a root-level string', async () => {
    const { variable, scene } = sceneForAddress(ROOT_BREAKOUT);
    const urlSync = applyAddress(scene, ROOT_BREAKOUT);
    cleanups.push(() => urlSync.cleanUp(scene));
    const deactivate = scene.activate();
    cleanups.push(deactivate);
    window.__grafanaSceneContext = scene;

    expect(variable.state.value).toBe(ROOT_BREAKOUT);

    const { result } = renderHook(() => useFrameReplay([timeFormatWithRootVariable], [seriesFrame()]));

    await waitFor(() => {
      expect(result.current.settled.length).toBeGreaterThan(0);
    });

    const ran = result.current.configs[0];
    expect(typeof ran === 'object' && 'id' in ran ? ran.id : '').toBe('formatTime');
    expect(result.current.settled.map((frame) => frame.name)).toEqual(['series']);
    expect(nameValues(result.current.settled[0])).toEqual(['keep', 'drop']);
  });

  it('does not let the editor replay turn a time format into a value filter', async () => {
    const { scene } = sceneForAddress(ROW_BREAKOUT);
    const urlSync = applyAddress(scene, ROW_BREAKOUT);
    cleanups.push(() => urlSync.cleanUp(scene));
    const deactivate = scene.activate();
    cleanups.push(deactivate);
    window.__grafanaSceneContext = scene;
    // A breakout that does not survive JSON.parse is reported and the stored config is kept.
    const consoleError = jest.spyOn(console, 'error').mockImplementation(() => {});
    cleanups.push(() => consoleError.mockRestore());

    const { result } = renderHook(() =>
      useFrameReplay([timeFormatWithVariable, followingOrganize], [seriesFrame()])
    );

    await waitFor(() => {
      expect(result.current.settled.length).toBeGreaterThan(0);
    });

    const ids = result.current.configs.map((config) => (typeof config === 'object' && 'id' in config ? config.id : ''));
    expect(ids).toEqual(['formatTime', 'organize']);
    expect(nameValues(result.current.settled[0])).toEqual(['keep', 'drop']);
  });
});
