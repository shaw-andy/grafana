import { assertDashboardIsSafe, getUnsafeDashboardReason } from './dashboardSafety';

const timeseries = { id: 1, type: 'timeseries', title: 'CPU', options: { legend: { showLegend: true } } };
const htmlGraphics = { id: 2, type: 'gapit-htmlgraphics-panel', title: 'Graphic', options: { html: '<div></div>' } };
const scriptedText = { id: 3, type: 'text', title: 'Notes', options: { content: '<img src=x onerror=alert(1)>' } };

describe('getUnsafeDashboardReason', () => {
  beforeEach(() => {
    jest.spyOn(console, 'warn').mockImplementation(() => {});
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('accepts a dashboard without unsafe panels', () => {
    expect(getUnsafeDashboardReason({ title: 'Safe', panels: [timeseries] })).toBeUndefined();
  });

  it('refuses unsafe panel types at the top level', () => {
    expect(getUnsafeDashboardReason({ panels: [timeseries, htmlGraphics] })).toMatch(/panel type/);
  });

  it('refuses unsafe panel types inside a collapsed row', () => {
    const row = { id: 10, type: 'row', collapsed: true, panels: [htmlGraphics] };
    expect(getUnsafeDashboardReason({ panels: [row] })).toMatch(/panel type/);
  });

  it('refuses unsafe panel types inside legacy rows', () => {
    expect(getUnsafeDashboardReason({ rows: [{ panels: [htmlGraphics] }] })).toMatch(/panel type/);
  });

  it('refuses unsafe panel types referenced outside a panel type field', () => {
    const v2Like = { elements: { 'panel-1': { spec: { vizConfig: { group: 'volkovlabs-echarts-panel' } } } } };
    expect(getUnsafeDashboardReason(v2Like)).toMatch(/panel type/);
  });

  it('refuses script in the options of a panel type that is not on the list', () => {
    expect(getUnsafeDashboardReason({ panels: [scriptedText] })).toMatch(/JavaScript code/);
  });

  it('refuses script hidden in a panel nested in a row without options', () => {
    const row = { id: 10, type: 'row', collapsed: true, panels: [scriptedText] };
    expect(getUnsafeDashboardReason({ panels: [row] })).toMatch(/JavaScript code/);
  });

  it('refuses script hooks in a panel inside legacy rows', () => {
    const panel = { id: 4, type: 'custom-panel', options: { onRender: 'doSomething()' } };
    expect(getUnsafeDashboardReason({ rows: [{ panels: [panel] }] })).toMatch(/JavaScript code/);
  });

  it('refuses values that are not dashboard objects', () => {
    expect(getUnsafeDashboardReason(null)).toBeDefined();
  });

  it('assertDashboardIsSafe throws for an unsafe dashboard and names it', () => {
    expect(() => assertDashboardIsSafe({ panels: [htmlGraphics] }, '1001')).toThrow(/Community dashboard 1001/);
    expect(() => assertDashboardIsSafe({ panels: [timeseries] }, '1001')).not.toThrow();
  });
});
