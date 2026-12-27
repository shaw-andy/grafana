import { useFlagPlaylistsRBAC } from '@grafana/runtime/internal';
import { AccessControlAction } from 'app/types/accessControl';

import { type Playlist } from '../../api/clients/playlist/v1';
import { contextSrv } from '../../core/services/context_srv';
import { getGrafanaSearcher } from '../search/service/searcher';
import { type DashboardQueryResult, type SearchQuery } from '../search/service/types';

import { type PlaylistItemUI } from './types';

export function useCanWritePlaylists(): boolean {
  const enabled = useFlagPlaylistsRBAC();
  return enabled ? contextSrv.hasPermission(AccessControlAction.PlaylistsWrite) : contextSrv.isEditor;
}

/** Upper bound on playlist dashboard searches in flight at once. */
export const MAX_CONCURRENT_PLAYLIST_SEARCHES = 4;
/** Dashboard uids looked up per search request; keeps the request URL a reasonable length. */
export const PLAYLIST_UIDS_PER_SEARCH = 100;
const DASHBOARDS_PER_TAG = 1000;

async function runWithConcurrency<T>(tasks: Array<() => Promise<T>>, limit: number): Promise<Array<T | undefined>> {
  const results: Array<T | undefined> = new Array(tasks.length);
  let next = 0;
  const worker = async () => {
    while (next < tasks.length) {
      const index = next++;
      try {
        results[index] = await tasks[index]();
      } catch {
        results[index] = undefined;
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, tasks.length) }, worker));
  return results;
}

/** Returns a copy with the dashboards loaded */
export async function loadDashboards(items: PlaylistItemUI[]): Promise<PlaylistItemUI[]> {
  if (!items?.length) {
    return [];
  }

  const uids = new Set<string>();
  const tags = new Set<string>();
  for (const item of items) {
    switch (item.type) {
      case 'dashboard_by_id':
        throw new Error('invalid item (with id)');

      case 'dashboard_by_uid':
        uids.add(item.value);
        break;

      case 'dashboard_by_tag':
        tags.add(item.value);
        break;
    }
  }

  const searcher = getGrafanaSearcher();
  const search = (query: SearchQuery) => async () =>
    (await searcher.search({ query: '*', kind: ['dashboard'], ...query })).view.map((v) => ({ ...v }));

  const uidBatches: string[][] = [];
  const uniqueUids = [...uids];
  for (let i = 0; i < uniqueUids.length; i += PLAYLIST_UIDS_PER_SEARCH) {
    uidBatches.push(uniqueUids.slice(i, i + PLAYLIST_UIDS_PER_SEARCH));
  }
  const uniqueTags = [...tags];

  const results = await runWithConcurrency(
    [
      ...uidBatches.map((batch) => search({ uid: batch, limit: batch.length })),
      ...uniqueTags.map((tag) => search({ tags: [tag], limit: DASHBOARDS_PER_TAG })),
    ],
    MAX_CONCURRENT_PLAYLIST_SEARCHES
  );

  const byUid = new Map<string, DashboardQueryResult>();
  for (const dashboards of results.slice(0, uidBatches.length)) {
    for (const dashboard of dashboards ?? []) {
      byUid.set(dashboard.uid, dashboard);
    }
  }
  const byTag = new Map<string, DashboardQueryResult[]>();
  uniqueTags.forEach((tag, i) => byTag.set(tag, results[uidBatches.length + i] ?? []));

  return items.map((item) => {
    if (item.type === 'dashboard_by_uid') {
      const dashboard = byUid.get(item.value);
      return { ...item, dashboards: dashboard ? [{ ...dashboard }] : [] };
    }
    return { ...item, dashboards: (byTag.get(item.value) ?? []).map((v) => ({ ...v })) };
  });
}

export function getDefaultPlaylist(): Playlist {
  return {
    apiVersion: 'playlist.grafana.app/v1',
    kind: 'Playlist',
    spec: {
      items: [],
      interval: '5m',
      title: '',
    },
    metadata: {
      name: '',
    },
    status: {},
  };
}

export function searchPlaylists(playlists: Playlist[], query?: string): Playlist[] {
  if (!query?.length) {
    return playlists;
  }
  query = query.toLowerCase();
  return playlists.filter((v) => v.spec?.title.toLowerCase().includes(query!));
}
