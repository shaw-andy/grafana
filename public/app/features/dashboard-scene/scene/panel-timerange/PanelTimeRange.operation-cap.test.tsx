import { advanceTo, clear } from 'jest-date-mock';

import { dateTime } from '@grafana/data';
import { SceneCanvasText, SceneFlexItem, SceneFlexLayout, SceneTimeRange } from '@grafana/scenes';

import { activateFullSceneTree } from '../../utils/test-utils';

import { PanelTimeRange } from './PanelTimeRange';

const FAKE_NOW = '2019-02-11T19:00:00.000Z';
const PARENT_FROM = '2019-02-11T13:00:00.000Z';
const CHAIN = '1s' + '+1s'.repeat(31);

describe('PanelTimeRange operation cap', () => {
  beforeAll(() => {
    advanceTo(dateTime(FAKE_NOW).toDate());
  });

  afterAll(() => {
    clear();
  });

  it('still applies a single time override', () => {
    const panelTime = new PanelTimeRange({ timeFrom: '2h' });

    buildAndActivateSceneFor(panelTime);

    expect(panelTime.state.value.from.toISOString()).toBe('2019-02-11T17:00:00.000Z');
    expect(panelTime.state.value.to.toISOString()).toBe(FAKE_NOW);
    expect(panelTime.state.timeInfo).toBe('Last 2 hours');
  });

  it('treats a time override made of many offsets as invalid', () => {
    const panelTime = new PanelTimeRange({ timeFrom: CHAIN });

    expect(() => buildAndActivateSceneFor(panelTime)).not.toThrow();
    expect(panelTime.state.timeInfo).toBe('invalid time override');
    expect(panelTime.state.value.from.toISOString()).toBe(PARENT_FROM);
    expect(panelTime.state.value.to.toISOString()).toBe(FAKE_NOW);
  });

  it('treats a relative time shift made of many offsets as invalid', () => {
    const panelTime = new PanelTimeRange({ timeShift: CHAIN });

    expect(() => buildAndActivateSceneFor(panelTime)).not.toThrow();
    expect(panelTime.state.timeInfo).toBe('invalid timeshift');
    expect(panelTime.state.value.from.toISOString()).toBe(PARENT_FROM);
    expect(panelTime.state.value.to.toISOString()).toBe(FAKE_NOW);
  });

  it('treats an absolute time shift made of many offsets as invalid', () => {
    const panelTime = new PanelTimeRange({ timeShift: CHAIN });

    expect(() => buildAbsoluteSceneFor(panelTime)).not.toThrow();
    expect(panelTime.state.timeInfo).toBe('invalid timeshift');
    expect(panelTime.state.value.from.toISOString()).toBe(PARENT_FROM);
    expect(panelTime.state.value.to.toISOString()).toBe(FAKE_NOW);
  });

  it('does not apply a many-offset shift when the panel range is edited', () => {
    const panelTime = new PanelTimeRange({ timeShift: CHAIN });
    const sceneTimeRange = buildAndActivateSceneFor(panelTime);
    const nextFrom = dateTime(PARENT_FROM);
    const nextTo = dateTime(FAKE_NOW);

    panelTime.onTimeRangeChange({
      from: nextFrom,
      to: nextTo,
      raw: { from: nextFrom, to: nextTo },
    });

    expect(sceneTimeRange.state.value.from.toISOString()).toBe(PARENT_FROM);
    expect(sceneTimeRange.state.value.to.toISOString()).toBe(FAKE_NOW);
  });
});

function buildAndActivateSceneFor(panelTime: PanelTimeRange) {
  const panel = new SceneCanvasText({ text: 'Hello', $timeRange: panelTime });
  const sceneTimeRange = new SceneTimeRange({ from: 'now-6h', to: 'now' });
  const scene = new SceneFlexLayout({
    $timeRange: sceneTimeRange,
    children: [new SceneFlexItem({ body: panel })],
  });
  activateFullSceneTree(scene);
  return sceneTimeRange;
}

function buildAbsoluteSceneFor(panelTime: PanelTimeRange) {
  const panel = new SceneCanvasText({ text: 'Hello', $timeRange: panelTime });
  const sceneTimeRange = new SceneTimeRange({ from: PARENT_FROM, to: FAKE_NOW });
  const scene = new SceneFlexLayout({
    $timeRange: sceneTimeRange,
    children: [new SceneFlexItem({ body: panel })],
  });
  activateFullSceneTree(scene);
  return sceneTimeRange;
}
