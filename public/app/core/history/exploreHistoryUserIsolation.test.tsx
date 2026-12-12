import 'fake-indexeddb/auto';

import { cleanup, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { openDB } from 'idb';
import { render } from 'test/test-utils';

import { type DataQuery, type DataSourceApi, type HistoryItem, store } from '@grafana/data';
import { config } from '@grafana/runtime';
import { FlagKeys } from '@grafana/runtime/internal';
import { getDataSourceInstance, getDataSourceInstanceSettings } from '@grafana/runtime/unstable';
import { setTestFlags } from '@grafana/test-utils/unstable';
import { ProfileButton } from 'app/core/components/AppChrome/TopBar/ProfileButton';
import { contextSrv } from 'app/core/services/context_srv';
import { createQueryText, getRichHistory } from 'app/core/utils/richHistory';
import { SortOrder } from 'app/core/utils/richHistoryTypes';
import { addHistoryItem } from 'app/features/explore/state/history';
import { loadAndInitDatasource } from 'app/features/explore/state/utils';
import { MIXED_DATASOURCE_NAME } from 'app/plugins/datasource/mixed/MixedDataSource';
import { type StoreState } from 'app/types/store';

import { RICH_HISTORY_KEY } from './RichHistoryLocalStorage';

/**
 * These tests are the spec for Explore history isolation. They fail while queries saved
 * for one signed-in user are still readable by the next user of the same browser.
 */

const LOKI_UID = 'loki-uid';
const LOKI_NAME = 'Loki';
const LOKI_META_ID = 'loki';
const MIXED_UID = 'mixed-uid';
const INDEXED_DB_NAME = 'grafana-query-history';

const USER_A = { id: 11, uid: 'user-a' };
const USER_B = { id: 22, uid: 'user-b' };

// Obvious placeholder. This stands in for text a person typed into a query, including a filter.
const USER_A_EXPR = '{namespace="payments"} |= "placeholder-not-a-secret"';
const USER_B_EXPR = '{namespace="billing"}';
const MIXED_EXPR = '{namespace="payments", source="mixed"} |= "placeholder-not-a-secret"';
const LEGACY_EXPR = '{legacy="leftover"}';

jest.mock('@grafana/runtime/unstable', () => ({
  ...jest.requireActual('@grafana/runtime/unstable'),
  getDataSourceInstance: jest.fn(),
  getDataSourceInstanceSettings: jest.fn(),
}));

jest.mock('app/features/plugins/extensions/usePluginComponents', () => ({
  ...jest.requireActual('app/features/plugins/extensions/usePluginComponents'),
  usePluginComponents: () => ({ isLoading: false, components: [] }),
}));

const mockGetDataSourceInstance = jest.mocked(getDataSourceInstance);
const mockGetDataSourceInstanceSettings = jest.mocked(getDataSourceInstanceSettings);

function datasourceSettings(ref?: string | { uid?: string }) {
  const uid = typeof ref === 'object' ? ref?.uid : undefined;
  const name = typeof ref === 'string' ? ref : undefined;
  if (!ref || uid === LOKI_UID || name === LOKI_NAME) {
    return { uid: LOKI_UID, name: LOKI_NAME, meta: { id: LOKI_META_ID } };
  }
  if (uid === MIXED_UID || name === MIXED_DATASOURCE_NAME) {
    return { uid: MIXED_UID, name: MIXED_DATASOURCE_NAME, meta: { id: 'mixed', mixed: true } };
  }
  return undefined;
}

function signInAs(user: { id: number; uid: string }) {
  contextSrv.user.id = user.id;
  contextSrv.user.uid = user.uid;
  contextSrv.user.isSignedIn = true;
  contextSrv.isSignedIn = true;

  const bootUser = {
    ...(config.bootData?.user ?? {}),
    id: user.id,
    uid: user.uid,
    isSignedIn: true,
  };
  if (config.bootData) {
    config.bootData.user = bootUser;
  } else {
    config.bootData = { user: bootUser, settings: {}, navTree: [] } as typeof config.bootData;
  }
}

/**
 * Ends the session the way the product does from the client.
 * backend_srv calls contextSrv.setLoggedOut(), and the profile menu navigates to /logout.
 * Neither path may leave the previous user's queries readable by the next user.
 */
async function signOut() {
  cleanup();
  const reload = jest.fn();
  const location = window.location;
  Object.defineProperty(window, 'location', {
    configurable: true,
    value: {
      ...location,
      href: location.href,
      origin: location.origin,
      reload,
    },
  });
  try {
    contextSrv.setLoggedOut();
  } finally {
    Object.defineProperty(window, 'location', { configurable: true, value: location });
  }

  const user = userEvent.setup();
  render(
    <ProfileButton
      profileNode={{ id: 'profile', text: 'Test User', url: '/profile', children: [] }}
      onToggleKioskMode={jest.fn()}
    />
  );
  await user.click(screen.getByRole('button', { name: /profile/i }));
  const signOutItem = await screen.findByRole('menuitem', { name: /sign out/i });
  signOutItem.addEventListener('click', (event) => event.preventDefault());
  await user.click(signOutItem);
}

async function saveExploreQuery(datasourceUid: string, datasourceName: string, queries: DataQuery[]) {
  // handleHistory always dispatches this local write, including when server-side query history is on.
  const hideErrors = config.queryHistoryEnabled;
  await addHistoryItem(
    true,
    datasourceUid,
    datasourceName,
    queries,
    hideErrors
  )(
    jest.fn(),
    () =>
      ({
        explore: {
          richHistoryStorageFull: false,
          richHistoryLimitExceededWarningShown: false,
        },
      }) as StoreState,
    undefined
  );
}

function expressionsFromAutocomplete(history: Array<HistoryItem<DataQuery>>): string[] {
  return history.map((item) => {
    const query = item.query as DataQuery & { expr?: string };
    return query.expr ?? '';
  });
}

async function autocompleteExpressions(): Promise<string[]> {
  const { history } = await loadAndInitDatasource(1, { uid: LOKI_UID });
  return expressionsFromAutocomplete(history);
}

async function historyPanelQueries(): Promise<DataQuery[]> {
  const results = await getRichHistory({
    search: '',
    sortOrder: SortOrder.Descending,
    datasourceFilters: [LOKI_NAME, MIXED_DATASOURCE_NAME],
    starred: false,
  });
  return results.richHistory.flatMap((entry) => entry.queries);
}

function queryExpressions(queries: DataQuery[]): string[] {
  return queries.map((query) => ('expr' in query && typeof query.expr === 'string' ? query.expr : ''));
}

function historyPanelShows(queries: DataQuery[], marker: string): boolean {
  // RecentQueriesList renders createQueryText for each stored query.
  return queries.some((query) => createQueryText(query).includes(marker));
}

async function clearIndexedDBQueries() {
  const existing = (await indexedDB.databases()).some((db) => db.name === INDEXED_DB_NAME);
  if (!existing) {
    return;
  }
  const db = await openDB(INDEXED_DB_NAME);
  try {
    if (db.objectStoreNames.contains('queries')) {
      await db.clear('queries');
    }
  } finally {
    db.close();
  }
}

describe('Explore history is not shared between users of the same browser', () => {
  const originalQueryHistoryEnabled = config.queryHistoryEnabled;

  beforeEach(async () => {
    window.localStorage.clear();
    await clearIndexedDBQueries();
    setTestFlags({ [FlagKeys.QueryHistoryLocalOnly]: false });
    config.queryHistoryEnabled = true;
    config.auth.disableSignoutMenu = false;

    mockGetDataSourceInstance.mockImplementation(async (ref?: string | { uid?: string }) => {
      const settings = datasourceSettings(ref);
      if (!settings) {
        throw new Error('datasource not found');
      }
      return {
        ...settings,
        init: jest.fn(),
      } as unknown as DataSourceApi;
    });
    mockGetDataSourceInstanceSettings.mockImplementation(async (ref?: string | { uid?: string }) => {
      return datasourceSettings(ref);
    });
  });

  afterEach(() => {
    cleanup();
    config.queryHistoryEnabled = originalQueryHistoryEnabled;
    setTestFlags({});
  });

  it('does not offer the previous user queries in autocomplete after sign-out when server history is on', async () => {
    config.queryHistoryEnabled = true;
    signInAs(USER_A);
    await saveExploreQuery(LOKI_UID, LOKI_NAME, [{ refId: 'A', expr: USER_A_EXPR }]);
    await saveExploreQuery(MIXED_UID, MIXED_DATASOURCE_NAME, [
      { refId: 'A', expr: MIXED_EXPR, datasource: { uid: LOKI_UID, type: 'loki' } },
    ]);

    const saved = await autocompleteExpressions();
    expect(saved).toEqual(expect.arrayContaining([USER_A_EXPR, MIXED_EXPR]));

    await signOut();
    signInAs(USER_B);

    const leaked = await autocompleteExpressions();
    expect(leaked).not.toContain(USER_A_EXPR);
    expect(leaked).not.toContain(MIXED_EXPR);

    await saveExploreQuery(LOKI_UID, LOKI_NAME, [{ refId: 'A', expr: USER_B_EXPR }]);
    const secondUser = await autocompleteExpressions();
    expect(secondUser).toContain(USER_B_EXPR);
    expect(secondUser).not.toContain(USER_A_EXPR);
    expect(secondUser).not.toContain(MIXED_EXPR);
  });

  it('does not list the previous user queries in the history panel when server history is off', async () => {
    config.queryHistoryEnabled = false;
    signInAs(USER_A);
    await saveExploreQuery(LOKI_UID, LOKI_NAME, [{ refId: 'A', expr: USER_A_EXPR }]);

    const saved = await historyPanelQueries();
    expect(queryExpressions(saved)).toContain(USER_A_EXPR);
    expect(historyPanelShows(saved, 'placeholder-not-a-secret')).toBe(true);

    await signOut();
    signInAs(USER_B);

    const leaked = await historyPanelQueries();
    expect(queryExpressions(leaked)).not.toContain(USER_A_EXPR);
    expect(historyPanelShows(leaked, 'placeholder-not-a-secret')).toBe(false);

    await saveExploreQuery(LOKI_UID, LOKI_NAME, [{ refId: 'A', expr: USER_B_EXPR }]);
    const secondUser = await historyPanelQueries();
    expect(queryExpressions(secondUser)).toContain(USER_B_EXPR);
    expect(queryExpressions(secondUser)).not.toContain(USER_A_EXPR);
  });

  it('does not read a leftover per-datasource history entry into another user autocomplete', async () => {
    config.queryHistoryEnabled = true;
    signInAs(USER_A);
    store.setObject(`grafana.explore.history.${LOKI_META_ID}`, [
      { ts: 1, query: { refId: 'A', expr: LEGACY_EXPR } },
    ]);

    await signOut();
    signInAs(USER_B);

    const leaked = await autocompleteExpressions();
    expect(leaked).not.toContain(LEGACY_EXPR);
  });

  it('does not share IndexedDB query history when local-only history is on', async () => {
    config.queryHistoryEnabled = false;
    setTestFlags({ [FlagKeys.QueryHistoryLocalOnly]: true });
    signInAs(USER_A);
    await saveExploreQuery(LOKI_UID, LOKI_NAME, [{ refId: 'A', expr: USER_A_EXPR }]);

    const savedAutocomplete = await autocompleteExpressions();
    expect(savedAutocomplete).toContain(USER_A_EXPR);
    // The local-only flag writes IndexedDB, not the shared localStorage rich-history key.
    expect(store.getObject(RICH_HISTORY_KEY, [])).toEqual([]);
    const savedPanel = await historyPanelQueries();
    expect(queryExpressions(savedPanel)).toContain(USER_A_EXPR);
    expect(historyPanelShows(savedPanel, 'placeholder-not-a-secret')).toBe(true);

    await signOut();
    signInAs(USER_B);

    const leakedAutocomplete = await autocompleteExpressions();
    expect(leakedAutocomplete).not.toContain(USER_A_EXPR);
    const leakedPanel = await historyPanelQueries();
    expect(queryExpressions(leakedPanel)).not.toContain(USER_A_EXPR);
    expect(historyPanelShows(leakedPanel, 'placeholder-not-a-secret')).toBe(false);

    await saveExploreQuery(LOKI_UID, LOKI_NAME, [{ refId: 'A', expr: USER_B_EXPR }]);
    const secondUser = await autocompleteExpressions();
    expect(secondUser).toContain(USER_B_EXPR);
    expect(secondUser).not.toContain(USER_A_EXPR);
  });
});
