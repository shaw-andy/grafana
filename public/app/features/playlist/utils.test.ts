import { act, getWrapper, renderHook } from 'test/test-utils';

import { setTestFlags } from '@grafana/test-utils/unstable';
import { contextSrv } from 'app/core/services/context_srv';
import { AccessControlAction } from 'app/types/accessControl';

import { type DashboardQueryResult, type SearchQuery } from '../search/service/types';

import { type PlaylistItemUI } from './types';
import {
  loadDashboards,
  MAX_CONCURRENT_PLAYLIST_SEARCHES,
  PLAYLIST_UIDS_PER_SEARCH,
  useCanWritePlaylists,
} from './utils';

const mockSearch = jest.fn();

jest.mock('app/features/search/service/searcher', () => ({
  getGrafanaSearcher: () => ({ search: mockSearch }),
}));

jest.mock('app/core/services/context_srv', () => ({
  ...jest.requireActual('app/core/services/context_srv'),
  contextSrv: {
    ...jest.requireActual('app/core/services/context_srv').contextSrv,
    hasPermission: jest.fn(),
    isEditor: false,
  },
}));

const renderUseCanWritePlaylists = () => renderHook(() => useCanWritePlaylists(), { wrapper: getWrapper({}) });

describe('useCanWritePlaylists', () => {
  beforeEach(() => {
    jest.mocked(contextSrv.hasPermission).mockReturnValue(false);
    (contextSrv as jest.Mocked<typeof contextSrv>).isEditor = false;
    setTestFlags({ playlistsRBAC: false });
  });

  afterEach(async () => {
    // Wrap in act() — setTestFlags fires OpenFeature events that trigger state updates
    // while the previous test's hook is still mounted (RTL cleanup runs afterward).
    await act(async () => {
      setTestFlags({});
    });
  });

  describe('with playlistsRBAC toggle off (legacy)', () => {
    it('returns true when user is an editor', () => {
      (contextSrv as jest.Mocked<typeof contextSrv>).isEditor = true;
      const { result } = renderUseCanWritePlaylists();
      expect(result.current).toBe(true);
    });

    it('returns false when user is not an editor', () => {
      const { result } = renderUseCanWritePlaylists();
      expect(result.current).toBe(false);
    });
  });

  describe('with playlistsRBAC toggle on', () => {
    beforeEach(() => {
      setTestFlags({ playlistsRBAC: true });
    });

    it('returns true when user has playlists:write', () => {
      jest
        .mocked(contextSrv.hasPermission)
        .mockImplementation((action) => action === AccessControlAction.PlaylistsWrite);
      const { result } = renderUseCanWritePlaylists();
      expect(result.current).toBe(true);
    });

    it('returns false when user lacks playlists:write, even if isEditor', () => {
      (contextSrv as jest.Mocked<typeof contextSrv>).isEditor = true;
      const { result } = renderUseCanWritePlaylists();
      expect(result.current).toBe(false);
    });
  });
});

describe('loadDashboards', () => {
  const dashboard = (uid: string) => ({ uid, url: `/d/${uid}` }) as DashboardQueryResult;

  beforeEach(() => {
    mockSearch.mockReset();
  });

  it('looks up dashboard_by_uid items in batched searches sized to the uids they name', async () => {
    mockSearch.mockImplementation(async (query: SearchQuery) => ({
      view: (query.uid ?? []).filter((uid) => uid !== 'missing').map(dashboard),
    }));
    const uids = Array.from({ length: PLAYLIST_UIDS_PER_SEARCH + 20 }, (_, i) => `uid-${i}`);
    const items: PlaylistItemUI[] = [...uids, 'uid-0', 'missing'].map((value) => ({ type: 'dashboard_by_uid', value }));

    const result = await loadDashboards(items);

    expect(mockSearch).toHaveBeenCalledTimes(2);
    for (const [query] of mockSearch.mock.calls) {
      expect(query.limit).toBe(query.uid.length);
    }
    expect(mockSearch.mock.calls.flatMap(([query]) => query.uid)).toEqual([...uids, 'missing']);
    expect(result.map((item) => item.dashboards?.map((d) => d.uid))).toEqual([
      ...uids.map((uid) => [uid]),
      ['uid-0'],
      [],
    ]);
  });

  it('caps how many dashboard_by_tag searches run at once', async () => {
    let inFlight = 0;
    let maxInFlight = 0;
    mockSearch.mockImplementation(async (query: SearchQuery) => {
      inFlight++;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise((resolve) => setTimeout(resolve, 0));
      inFlight--;
      return { view: [dashboard(`${query.tags![0]}-dash`)] };
    });
    const tags = Array.from({ length: 40 }, (_, i) => `tag-${i}`);

    const result = await loadDashboards(tags.map((value) => ({ type: 'dashboard_by_tag', value })));

    expect(maxInFlight).toBe(MAX_CONCURRENT_PLAYLIST_SEARCHES);
    expect(mockSearch.mock.calls.map(([query]) => query.tags)).toEqual(tags.map((tag) => [tag]));
    expect(result.map((item) => item.dashboards?.[0].uid)).toEqual(tags.map((tag) => `${tag}-dash`));
  });
});
