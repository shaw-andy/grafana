import { contextSrv } from 'app/core/services/context_srv';

import { clearAllFilterDefaults, getStoredFilterDefaults, storeFilterDefaults } from './filterDefaults';

const ALICE = { userId: 41, orgId: 3 };
const BOB = { userId: 42, orgId: 3 };

function signInAs({ userId, orgId }: { userId: number; orgId: number }) {
  contextSrv.user.id = userId;
  contextSrv.user.orgId = orgId;
}

describe('filterDefaults', () => {
  beforeEach(() => {
    localStorage.clear();
    signInAs(ALICE);
  });

  it('returns empty object when nothing is stored', () => {
    expect(getStoredFilterDefaults('recent')).toEqual({});
  });

  it('stores and retrieves filter defaults', () => {
    storeFilterDefaults('recent', { searchQuery: 'hello', rememberFilters: true });
    expect(getStoredFilterDefaults('recent')).toEqual({ searchQuery: 'hello', rememberFilters: true });
  });

  it('uses namespace to separate keys', () => {
    storeFilterDefaults('recent', { searchQuery: 'a' });
    storeFilterDefaults('saved', { searchQuery: 'b' });
    expect(getStoredFilterDefaults('recent')).toEqual({ searchQuery: 'a' });
    expect(getStoredFilterDefaults('saved')).toEqual({ searchQuery: 'b' });
  });

  it('clears stored defaults when empty object is stored', () => {
    storeFilterDefaults('recent', { searchQuery: 'hello' });
    storeFilterDefaults('recent', {});
    expect(getStoredFilterDefaults('recent')).toEqual({});
  });

  it('handles corrupted JSON gracefully', () => {
    localStorage.setItem('grafana.recentQueries.filterDefaults.recent.3.41', 'not-json');
    expect(getStoredFilterDefaults('recent')).toEqual({});
  });

  it('does not return filters stored by another user', () => {
    storeFilterDefaults('recent', { searchQuery: 'alice-query', rememberFilters: true });
    signInAs(BOB);
    expect(getStoredFilterDefaults('recent')).toEqual({});
  });

  it('does not return filters stored by the same user in another organization', () => {
    storeFilterDefaults('recent', { searchQuery: 'org-3-query', rememberFilters: true });
    signInAs({ userId: ALICE.userId, orgId: 4 });
    expect(getStoredFilterDefaults('recent')).toEqual({});
  });

  it('ignores and removes an entry whose recorded owner does not match the current user', () => {
    const bobKey = 'grafana.recentQueries.filterDefaults.recent.3.42';
    localStorage.setItem(
      bobKey,
      JSON.stringify({ ...ALICE, filters: { searchQuery: 'alice-query', rememberFilters: true } })
    );
    signInAs(BOB);
    expect(getStoredFilterDefaults('recent')).toEqual({});
    expect(localStorage.getItem(bobKey)).toBeNull();
  });

  it('ignores and removes an unscoped entry left by an older version', () => {
    const legacyKey = 'grafana.recentQueries.filterDefaults.recent';
    localStorage.setItem(legacyKey, JSON.stringify({ searchQuery: 'old-query', rememberFilters: true }));
    expect(getStoredFilterDefaults('recent')).toEqual({});
    expect(localStorage.getItem(legacyKey)).toBeNull();
  });

  it('writes to the owner passed in rather than the currently signed-in user', () => {
    storeFilterDefaults('recent', { searchQuery: 'alice-query', rememberFilters: true }, ALICE);
    signInAs(BOB);
    expect(getStoredFilterDefaults('recent')).toEqual({});
    expect(getStoredFilterDefaults('recent', ALICE)).toEqual({ searchQuery: 'alice-query', rememberFilters: true });
  });

  it('removes every stored filter entry and leaves unrelated keys alone', () => {
    storeFilterDefaults('recent', { searchQuery: 'alice-query' });
    signInAs(BOB);
    storeFilterDefaults('recent', { searchQuery: 'bob-query' });
    localStorage.setItem('grafana.recentQueries.filterDefaults.recent', '{}');
    localStorage.setItem('grafana.explore.richHistory.unrelated', 'keep');

    clearAllFilterDefaults();

    expect(Object.keys(localStorage).filter((key) => key.startsWith('grafana.recentQueries'))).toEqual([]);
    expect(localStorage.getItem('grafana.explore.richHistory.unrelated')).toBe('keep');
    expect(getStoredFilterDefaults('recent')).toEqual({});
    signInAs(ALICE);
    expect(getStoredFilterDefaults('recent')).toEqual({});
  });
});
