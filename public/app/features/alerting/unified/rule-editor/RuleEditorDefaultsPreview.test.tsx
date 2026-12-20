import { HttpResponse, http } from 'msw';
import { Route, Routes } from 'react-router-dom-v5-compat';
import { act, render, screen, waitFor } from 'test/test-utils';

import { type DataQuery } from '@grafana/data';
import { selectors } from '@grafana/e2e-selectors';
import { DataSourceWithBackend, setPluginLinksHook } from '@grafana/runtime';
import { setDataSourcePluginImporter } from '@grafana/runtime/internal';
import { contextSrv } from 'app/core/services/context_srv';
import { ExpressionDatasourceUID } from 'app/features/expressions/types';
import { AccessControlAction } from 'app/types/accessControl';

import { setupMswServer } from '../mockApi';
import { grantUserPermissions, mockDataSource } from '../mocks';
import { setupDataSources } from '../testSetup/datasources';

import RuleEditor from './RuleEditor';

jest.mock('app/core/components/AppChrome/AppChromeUpdate', () => ({
  AppChromeUpdate: ({ actions }: { actions: React.ReactNode }) => <div>{actions}</div>,
}));

jest.setTimeout(60 * 1000);

const server = setupMswServer();

const DATASOURCE_UID = 'url-supplied-datasource';
const LINK_EXPR = 'link_supplied_metric';
const LINK_RULE_NAME = 'link-supplied rule';

setupDataSources(mockDataSource({ type: 'prometheus', name: 'Prom', uid: DATASOURCE_UID, isDefault: true }));
setPluginLinksHook(() => ({ links: [], isLoading: false }));

// Mirrors Prometheus filterQuery: a visible query with an expression is sent to the backend.
class PrometheusLikeDataSource extends DataSourceWithBackend<DataQuery & { hide?: boolean; expr?: string }> {
  filterQuery(query: DataQuery & { hide?: boolean; expr?: string }) {
    return !query.hide && Boolean(query.expr);
  }
}

setDataSourcePluginImporter(
  jest.fn().mockImplementation(() => Promise.resolve({ DataSourceClass: PrometheusLikeDataSource, components: {} }))
);

interface EvalBody {
  data?: Array<{ datasourceUid?: string; model?: { expr?: string } }>;
  condition?: string;
}

const dataQuery = {
  refId: 'A',
  queryType: '',
  datasourceUid: DATASOURCE_UID,
  relativeTimeRange: { from: 600, to: 0 },
  model: { refId: 'A', expr: LINK_EXPR, datasource: { type: 'prometheus', uid: DATASOURCE_UID } },
};

const reduceExpression = {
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
};

function renderNewRule(routeType: string, defaults: object) {
  const search = new URLSearchParams({ defaults: JSON.stringify(defaults) });
  return render(
    <Routes>
      <Route path="/alerting/new/:type" element={<RuleEditor />} />
    </Routes>,
    { historyOptions: { initialEntries: [`/alerting/new/${routeType}?${search.toString()}`] } }
  );
}

function ranLinkQuery(evalRequests: EvalBody[]) {
  return evalRequests.some((body) =>
    body.data?.some((query) => query.datasourceUid === DATASOURCE_UID && query.model?.expr === LINK_EXPR)
  );
}

async function letPageSettle() {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 1500));
  });
}

describe('new alert rule from the defaults query parameter', () => {
  const evalRequests: EvalBody[] = [];

  beforeEach(() => {
    evalRequests.length = 0;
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

  it.each([
    {
      scenario: 'the condition is omitted',
      routeType: 'alerting',
      defaults: { queries: [dataQuery, reduceExpression] },
    },
    {
      scenario: 'the condition does not match any query',
      routeType: 'alerting',
      defaults: { condition: 'Z', queries: [dataQuery, reduceExpression] },
    },
    {
      scenario: 'advanced mode is requested',
      routeType: 'alerting',
      defaults: {
        queries: [dataQuery, reduceExpression],
        editorSettings: { simplifiedQueryEditor: false, simplifiedNotificationEditor: true },
      },
    },
    {
      scenario: 'a grafana recording rule is requested',
      routeType: 'grafana-recording',
      defaults: { queries: [dataQuery] },
    },
  ])('does not evaluate link-supplied queries on load when $scenario', async ({ routeType, defaults }) => {
    renderNewRule(routeType, { name: LINK_RULE_NAME, ...defaults });

    expect(await screen.findByRole('textbox', { name: 'name' })).toHaveValue(LINK_RULE_NAME);
    await letPageSettle();

    expect(ranLinkQuery(evalRequests)).toBe(false);
  });

  it('evaluates the queries, with the last query picked as condition, once the user asks for a preview', async () => {
    const { user } = renderNewRule('alerting', { name: LINK_RULE_NAME, queries: [dataQuery, reduceExpression] });

    expect(await screen.findByRole('textbox', { name: 'name' })).toHaveValue(LINK_RULE_NAME);
    await letPageSettle();
    expect(evalRequests).toHaveLength(0);

    await user.click(screen.getByTestId(selectors.components.AlertRules.previewButton));

    await waitFor(() => expect(ranLinkQuery(evalRequests)).toBe(true));
    expect(evalRequests[0].condition).toBe('B');
  });
});
