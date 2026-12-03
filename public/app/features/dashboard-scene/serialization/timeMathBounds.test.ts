import { SceneTimeRange } from '@grafana/scenes';
import { defaultDashboard, defaultTimePickerConfig } from '@grafana/schema';

import { transformSaveModelToScene } from './transformSaveModelToScene';
import { buildSceneTimeRange } from './shared/timeSettings';
import { validateDashboardSchemaV2 } from './transformSceneToSaveModelSchemaV2';

const ADDITION_CHAIN = '+1s'.repeat(32);
const SUBTRACTION_CHAIN = '-1s'.repeat(32);

function loadV1Scene(time: { from: string; to: string }, nowDelay?: string) {
  return transformSaveModelToScene({
    dashboard: {
      ...defaultDashboard,
      title: 'time bounds',
      uid: 'time-bounds',
      schemaVersion: 42,
      time,
      timepicker: { ...defaultTimePickerConfig, nowDelay },
    },
    meta: {},
  });
}

describe('dashboard time strings passed to the scene', () => {
  it('does not apply a long from chain while building a v1 dashboard scene', () => {
    const scene = loadV1Scene({ from: 'now' + ADDITION_CHAIN, to: 'now' });
    const from = scene.state.$timeRange.state.value.from.valueOf();
    const ageMs = Date.now() - from;

    expect(scene.state.$timeRange.state.from).toBe('now-6h');
    expect(ageMs).toBeGreaterThan(5.5 * 60 * 60 * 1000);
    expect(ageMs).toBeLessThan(6.5 * 60 * 60 * 1000);
  });

  it('does not apply a long to chain while building a v1 dashboard scene', () => {
    const scene = loadV1Scene({ from: 'now-6h', to: 'now' + SUBTRACTION_CHAIN });
    const to = scene.state.$timeRange.state.value.to.valueOf();

    expect(scene.state.$timeRange.state.to).toBe('now');
    expect(Math.abs(to - Date.now())).toBeLessThan(5000);
  });

  it('does not apply a now-delay chain when the saved end is now', () => {
    const scene = loadV1Scene({ from: 'now-6h', to: 'now' }, '1s' + ADDITION_CHAIN);
    const to = scene.state.$timeRange.state.value.to;

    if (to) {
      expect(Math.abs(to.valueOf() - Date.now())).toBeLessThan(5000);
    } else {
      expect(to).toBeUndefined();
    }
  });

  it('does not apply a long from chain or now delay from a v2 time settings spec', () => {
    const timeRange = buildSceneTimeRange({
      from: 'now' + ADDITION_CHAIN,
      to: 'now',
      timezone: 'utc',
      autoRefresh: '',
      autoRefreshIntervals: ['5s'],
      hideTimepicker: false,
      fiscalYearStartMonth: 0,
      nowDelay: '1s' + ADDITION_CHAIN,
    });

    expect(timeRange.state.from).toBe('now-6h');
    const to = timeRange.state.value.to;
    if (to) {
      expect(Math.abs(to.valueOf() - Date.now())).toBeLessThan(5000);
    } else {
      expect(to).toBeUndefined();
    }
  });

  it('does not apply a from chain supplied on the dashboard URL', () => {
    const timeRange = new SceneTimeRange({ from: 'now-6h', to: 'now' });

    timeRange.updateFromUrl({ from: 'now' + ADDITION_CHAIN, to: 'now' });

    expect(timeRange.state.from).toBe('now-6h');
    expect(Math.abs(timeRange.state.value.from.valueOf() - (Date.now() - 6 * 60 * 60 * 1000))).toBeLessThan(5000);
  });
});

describe('validateDashboardSchemaV2 time strings', () => {
  const validDashboard = {
    title: 'Test Dashboard',
    timeSettings: {
      from: 'now-1h',
      to: 'now',
      autoRefresh: '5s',
      hideTimepicker: false,
      timezone: 'UTC',
      autoRefreshIntervals: ['5s', '10s', '30s'],
      quickRanges: [],
      weekStart: 'monday',
      nowDelay: '1m',
      fiscalYearStartMonth: 1,
    },
    variables: [],
    elements: {},
    annotations: [],
    layout: {
      kind: 'GridLayout',
      spec: {
        items: [],
      },
    },
  };

  it('rejects a from value that is a chain of offsets', () => {
    expect(() =>
      validateDashboardSchemaV2({
        ...validDashboard,
        timeSettings: { ...validDashboard.timeSettings, from: 'now' + ADDITION_CHAIN },
      })
    ).toThrow();
  });

  it('rejects a to value that is a chain of offsets', () => {
    expect(() =>
      validateDashboardSchemaV2({
        ...validDashboard,
        timeSettings: { ...validDashboard.timeSettings, to: 'now' + SUBTRACTION_CHAIN },
      })
    ).toThrow();
  });

  it('rejects a now delay that is more than one span', () => {
    expect(() =>
      validateDashboardSchemaV2({
        ...validDashboard,
        timeSettings: { ...validDashboard.timeSettings, nowDelay: '1s+1s' },
      })
    ).toThrow();
  });
});
