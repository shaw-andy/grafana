import { dateTime, makeTimeRange } from '@grafana/data';
import { VizPanel } from '@grafana/scenes';
import { type Spec as DashboardV2Spec } from '@grafana/schema/apis/dashboard.grafana.app/v2';

import { getVizPanelKeyForPanelId } from '../utils/utils-panels';

import { removeLinksForSnapshot } from './removeLinksForSnapshot';
import { trimDashboardForSnapshot as trimDashboardForSnapshotV2 } from './transformSceneToSaveModelSchemaV2';

const SESSION_URLS = ['/logout', '/profile/switch-org/'];

function expectNoSessionUrls(value: unknown) {
  const serialized = JSON.stringify(value);
  for (const url of SESSION_URLS) {
    expect(serialized).not.toContain(url);
  }
}

function panelElement(id: number) {
  return {
    kind: 'Panel',
    spec: {
      id,
      title: `Panel ${id}`,
      description: '',
      links: [{ title: 'Header', url: '/logout' }],
      data: {
        kind: 'QueryGroup',
        spec: {
          queries: [
            {
              kind: 'PanelQuery',
              spec: {
                refId: 'A',
                hidden: false,
                query: {
                  kind: 'DataQuery',
                  group: 'grafana',
                  version: 'v0',
                  spec: {
                    snapshot: [{ schema: { fields: [{ name: 'Value', config: { links: [{ url: '/logout' }] } }] } }],
                  },
                },
              },
            },
          ],
          transformations: [],
          queryOptions: {},
        },
      },
      vizConfig: {
        kind: 'VizConfig',
        group: 'canvas',
        version: '',
        spec: {
          options: { root: { elements: [{ name: 'el', links: [{ url: '/profile/switch-org/2' }] }] } },
          fieldConfig: {
            defaults: { links: [{ title: 'Details', url: '/logout' }], unit: 'short' },
            overrides: [
              {
                matcher: { id: 'byName', options: 'Value' },
                properties: [{ id: 'links', value: [{ title: 'Org', url: '/profile/switch-org/2' }] }],
              },
            ],
          },
        },
      },
    },
  };
}

describe('removeLinksForSnapshot', () => {
  it('empties links in field config, override properties, panel options and data frames without mutating input', () => {
    const element = panelElement(1);
    const original = JSON.stringify(element);

    const result = removeLinksForSnapshot(element);

    expectNoSessionUrls(result);
    expect(result.spec.vizConfig.spec.fieldConfig.defaults.unit).toBe('short');
    expect(result.spec.vizConfig.spec.fieldConfig.overrides[0].properties[0]).toEqual({ id: 'links', value: [] });
    expect(JSON.stringify(element)).toBe(original);
  });
});

describe('trimDashboardForSnapshot (schema v2)', () => {
  const timeRange = makeTimeRange(dateTime('2023-01-01T14:00:00.000Z'), dateTime('2023-01-01T20:00:00.000Z'));

  function dashboard() {
    // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
    return {
      title: 'Dashboard',
      links: [],
      timeSettings: { from: 'now-6h', to: 'now' },
      elements: { 'panel-1': panelElement(1), 'panel-2': panelElement(2) },
      layout: { kind: 'GridLayout', spec: { items: [] } },
    } as unknown as DashboardV2Spec;
  }

  it('removes header and data links from every panel element', () => {
    const result = trimDashboardForSnapshotV2('Snap', timeRange, dashboard());

    expect(Object.keys(result.elements)).toHaveLength(2);
    expectNoSessionUrls(result.elements);
  });

  it('removes header and data links when snapshotting a single panel', () => {
    const panel = new VizPanel({ key: getVizPanelKeyForPanelId(2) });

    const result = trimDashboardForSnapshotV2('Snap', timeRange, dashboard(), panel);

    expect(Object.keys(result.elements)).toEqual(['panel-2']);
    expectNoSessionUrls(result.elements);
  });
});
