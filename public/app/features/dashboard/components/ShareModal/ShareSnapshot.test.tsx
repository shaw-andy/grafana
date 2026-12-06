import { VariableHide, VariableRefresh } from '@grafana/data';
import {
  getDashboardSnapshotSrv,
  type DashboardSnapshotSrv,
  type SnapshotCreateResponse,
} from 'app/features/dashboard/services/SnapshotSrv';
import { type DashboardModel } from 'app/features/dashboard/state/DashboardModel';
import { createDashboardModelFixture } from 'app/features/dashboard/state/__fixtures__/dashboardFixtures';
import { variableAdapters } from 'app/features/variables/adapters';
import { createConstantVariableAdapter } from 'app/features/variables/constant/adapter';
import { createQueryVariableAdapter } from 'app/features/variables/query/adapter';
import {
  createConstantVariable,
  createQueryVariable,
  createTextBoxVariable,
} from 'app/features/variables/state/__tests__/fixtures';
import { createTextBoxVariableAdapter } from 'app/features/variables/textbox/adapter';

import { ShareSnapshot } from './ShareSnapshot';

jest.mock('app/features/dashboard/services/SnapshotSrv', () => ({
  getDashboardSnapshotSrv: jest.fn(),
}));

variableAdapters.setInit(() => [
  createQueryVariableAdapter(),
  createConstantVariableAdapter(),
  createTextBoxVariableAdapter(),
]);

const CONSTANT_VALUE_PLACEHOLDER = 'CONSTANT_VALUE_PLACEHOLDER';
const TEXTBOX_VALUE_PLACEHOLDER = 'TEXTBOX_VALUE_PLACEHOLDER';
const QUERY_DEFINITION = 'metric_query_for_server';
const QUERY_SELECTION = 'QUERY_SELECTION_web_1';

describe('ShareSnapshot', () => {
  let createSnapshot: jest.Mock<Promise<SnapshotCreateResponse>>;

  beforeEach(() => {
    createSnapshot = jest.fn().mockResolvedValue({ key: 'abc', url: '/dashboard/snapshot/abc', deleteUrl: '/delete' });
    jest.mocked(getDashboardSnapshotSrv).mockReturnValue(buildSnapshotSrv(createSnapshot));
  });

  it.each([
    { external: false, panel: false },
    { external: true, panel: false },
    { external: false, panel: true },
  ])('leaves constant and text box values out of the posted dashboard when external=$external panel=$panel', async ({
    external,
    panel,
  }) => {
    const dashboard = buildDashboard();
    const share = new ShareSnapshot({
      dashboard,
      panel: panel ? dashboard.panels[0] : undefined,
    });
    // saveSnapshot updates the dialog after the snapshot service accepts the payload.
    // These tests call it without mounting the dialog, and only the posted dashboard matters.
    jest.spyOn(share, 'setState').mockImplementation(() => {});

    await share.saveSnapshot(dashboard, external);

    const publishedDashboard = createSnapshot.mock.calls[0][0].dashboard;
    expect(createSnapshot.mock.calls[0][0].external).toBe(external);
    const published = JSON.stringify(publishedDashboard);
    expect(published).not.toContain(CONSTANT_VALUE_PLACEHOLDER);
    expect(published).not.toContain(TEXTBOX_VALUE_PLACEHOLDER);
    expect(published).toContain(QUERY_SELECTION);
  });
});

function buildDashboard(): DashboardModel {
  const variables = [
    createConstantVariable({
      name: 'apiToken',
      query: CONSTANT_VALUE_PLACEHOLDER,
      current: { text: CONSTANT_VALUE_PLACEHOLDER, value: CONSTANT_VALUE_PLACEHOLDER, selected: true },
      options: [{ text: CONSTANT_VALUE_PLACEHOLDER, value: CONSTANT_VALUE_PLACEHOLDER, selected: true }],
      hide: VariableHide.hideVariable,
    }),
    createTextBoxVariable({
      name: 'box',
      query: TEXTBOX_VALUE_PLACEHOLDER,
      originalQuery: TEXTBOX_VALUE_PLACEHOLDER,
      current: { text: TEXTBOX_VALUE_PLACEHOLDER, value: TEXTBOX_VALUE_PLACEHOLDER, selected: true },
      options: [{ text: TEXTBOX_VALUE_PLACEHOLDER, value: TEXTBOX_VALUE_PLACEHOLDER, selected: true }],
    }),
    createQueryVariable({
      name: 'server',
      query: QUERY_DEFINITION,
      definition: QUERY_DEFINITION,
      refresh: VariableRefresh.onDashboardLoad,
      current: { text: QUERY_SELECTION, value: QUERY_SELECTION, selected: true },
      options: [{ text: QUERY_SELECTION, value: QUERY_SELECTION, selected: true }],
    }),
  ];

  return createDashboardModelFixture(
    {
      title: 'my dashboard',
      uid: 'dash-1',
      schemaVersion: 42,
      panels: [
        {
          id: 1,
          type: 'text',
          title: 'Panel',
          gridPos: { x: 0, y: 0, h: 8, w: 12 },
          targets: [{ refId: 'A', expr: 'up' }],
        },
      ],
    },
    undefined,
    () => variables
  );
}

function buildSnapshotSrv(create: jest.Mock<Promise<SnapshotCreateResponse>>): DashboardSnapshotSrv {
  return {
    create,
    getSnapshots: jest.fn(),
    getSharingOptions: jest.fn().mockResolvedValue({}),
    deleteSnapshot: jest.fn(),
    getSnapshot: jest.fn(),
  };
}
