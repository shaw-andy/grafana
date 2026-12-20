import { HttpResponse, http } from 'msw';
import { Route, Routes } from 'react-router-dom-v5-compat';
import { render, screen } from 'test/test-utils';

import { type DataQuery } from '@grafana/data';
import { DataSourceWithBackend, setPluginLinksHook } from '@grafana/runtime';
import { setDataSourcePluginImporter } from '@grafana/runtime/internal';
import { contextSrv } from 'app/core/services/context_srv';
import { ExpressionDatasourceUID } from 'app/features/expressions/types';
import { AccessControlAction } from 'app/types/accessControl';

import { getAlertingRoutes } from '../../routes';
import { setupMswServer } from '../mockApi';
import { grantUserPermissions, mockDataSource } from '../mocks';
import { setupDataSources } from '../testSetup/datasources';

import RuleEditor from './RuleEditor';

jest.mock('app/core/components/AppChrome/AppChromeUpdate', () => ({
  AppChromeUpdate: ({ actions }: { actions: React.ReactNode }) => <div>{actions}</div>,
}));

jest.setTimeout(60 * 1000);

const server = setupMswServer();

const ATTACKER_DATASOURCE_UID = 'attacker-chosen-datasource';
const ATTACKER_EXPR = 'attacker_controlled_metric';
const ATTACKER_RULE_NAME = 'link-supplied rule';

const dataSource = mockDataSource({
  type: 'prometheus',
  name: 'Prom',
  uid: ATTACKER_DATASOURCE_UID,
  isDefault: true,
});

setupDataSources(dataSource);
setPluginLinksHook(() => ({ links: [], isLoading: false }));

// Same gate as Prometheus filterQuery in @grafana/prometheus 13.1.14
// (dist/esm/datasource.mjs): a query with expr and without hide is executed.
class PrometheusQueryDataSource extends DataSourceWithBackend<DataQuery & { hide?: boolean; expr?: string }> {
  filterQuery(query: DataQuery & { hide?: boolean; expr?: string }) {
    if (query.hide || !query.expr) {
      return false;
    }
    return true;
  }
}

setDataSourcePluginImporter(async () => ({
  DataSourceClass: PrometheusQueryDataSource,
  components: {},
}));

interface EvalBody {
  data?: Array<{ datasourceUid?: string; model?: { expr?: string; expression?: string } }>;
  condition?: string;
}

/**
 * Poll until `assertAbsent` would have failed if the forbidden outcome arrived.
 * Resolving immediately on a still-empty list would pass before the mount effect posts.
 */
async function expectAbsentFor(assertAbsent: () => void, durationMs: number) {
  const started = Date.now();
  while (Date.now() - started < durationMs) {
    assertAbsent();
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

function attackerSuppliedDefaults(): string {
  return JSON.stringify({
    name: ATTACKER_RULE_NAME,
    queries: [
      {
        refId: 'A',
        queryType: '',
        datasourceUid: ATTACKER_DATASOURCE_UID,
        relativeTimeRange: { from: 600, to: 0 },
        model: {
          refId: 'A',
          expr: ATTACKER_EXPR,
          datasource: { type: 'prometheus', uid: ATTACKER_DATASOURCE_UID },
        },
      },
      {
        refId: 'B',
        queryType: '',
        datasourceUid: ExpressionDatasourceUID,
        model: {
          refId: 'B',
          type: 'reduce',
          expression: 'A',
          reducer: 'last',
          datasource: { type: ExpressionDatasourceUID, uid: ExpressionDatasourceUID },
        },
      },
    ],
  });
}

function renderNewRuleFromDefaults(defaults: string) {
  const search = new URLSearchParams({ defaults });
  return render(
    <Routes>
      <Route path="/alerting/new/:type" element={<RuleEditor />} />
    </Routes>,
    { historyOptions: { initialEntries: [`/alerting/new/alerting?${search.toString()}`] } }
  );
}

describe('new alert rule defaults parameter', () => {
  const evalRequests: EvalBody[] = [];

  beforeEach(() => {
    evalRequests.length = 0;
    contextSrv.isSignedIn = true;
    contextSrv.isEditor = true;
    contextSrv.hasEditPermissionInFolders = true;
    grantUserPermissions([
      AccessControlAction.AlertingRuleRead,
      AccessControlAction.AlertingRuleCreate,
      AccessControlAction.AlertingRuleUpdate,
      AccessControlAction.DataSourcesRead,
      AccessControlAction.FoldersRead,
    ]);

    server.use(
      http.post('/api/v1/eval', async ({ request }) => {
        evalRequests.push((await request.json()) as EvalBody);
        return HttpResponse.json({ results: {} });
      })
    );
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('does not evaluate datasource queries supplied in the defaults query parameter when the new rule page loads', async () => {
    const newRuleRoute = getAlertingRoutes().find((route) => route.path === '/alerting/new/:type?');
    expect(newRuleRoute?.roles).toBeDefined();

    const previousPermissions = contextSrv.user.permissions;
    contextSrv.user.permissions = {
      [AccessControlAction.AlertingRuleCreate]: true,
    };
    expect(newRuleRoute!.roles!()).toEqual([]);

    contextSrv.user.permissions = {
      [AccessControlAction.AlertingRuleRead]: true,
    };
    expect(newRuleRoute!.roles!()).toEqual(['Reject']);
    contextSrv.user.permissions = previousPermissions;

    renderNewRuleFromDefaults(attackerSuppliedDefaults());

    expect(await screen.findByRole('textbox', { name: 'name' })).toHaveValue(ATTACKER_RULE_NAME);

    await expectAbsentFor(() => {
      const ranAttackerQuery = evalRequests.some((body) =>
        body.data?.some(
          (query) => query.datasourceUid === ATTACKER_DATASOURCE_UID && query.model?.expr === ATTACKER_EXPR
        )
      );
      expect(ranAttackerQuery).toBe(false);
    }, 3000);
  });
});
