import { type DashboardViewItem } from 'app/features/search/types';
import { configureStore } from 'app/store/configureStore';
import { useSelector } from 'app/types/store';

import { fullyLoadedViewItemCollection } from '../fixtures/state.fixtures';
import { type BrowseDashboardsState } from '../types';

import { useBrowseLoadingStatus, useFlatTreeState } from './hooks';

jest.mock('app/types/store', () => {
  const original = jest.requireActual('app/types/store');
  return {
    ...original,
    useSelector: jest.fn(),
  };
});

function createInitialState(partial: Partial<BrowseDashboardsState>): BrowseDashboardsState {
  return {
    rootItems: undefined,
    childrenByParentUID: {},
    openFolders: {},
    selectedItems: {
      $all: false,
      dashboard: {},
      folder: {},
      panel: {},
    },

    ...partial,
  };
}

describe('browse-dashboards state hooks', () => {
  const folderUID = 'abc-123';

  function mockState(browseState: BrowseDashboardsState) {
    const wholeState = configureStore().getState();
    wholeState.browseDashboards = browseState;

    jest.mocked(useSelector).mockImplementationOnce((callback) => {
      return callback(wholeState);
    });
  }

  describe('useBrowseLoadingStatus', () => {
    it('returns loading when root view is loading', () => {
      mockState(createInitialState({ rootItems: undefined }));

      const status = useBrowseLoadingStatus(undefined);
      expect(status).toEqual('pending');
    });

    it('returns loading when folder view is loading', () => {
      mockState(createInitialState({ childrenByParentUID: {} }));

      const status = useBrowseLoadingStatus(folderUID);
      expect(status).toEqual('pending');
    });

    it('returns fulfilled when root view is finished loading', () => {
      mockState(createInitialState({ rootItems: fullyLoadedViewItemCollection([]) }));

      const status = useBrowseLoadingStatus(undefined);
      expect(status).toEqual('fulfilled');
    });

    it('returns fulfilled when folder view is finished loading', () => {
      mockState(
        createInitialState({
          childrenByParentUID: {
            [folderUID]: fullyLoadedViewItemCollection([]),
          },
        })
      );

      const status = useBrowseLoadingStatus(folderUID);
      expect(status).toEqual('fulfilled');
    });
  });

  describe('useFlatTreeState', () => {
    it('renders a nested folder that is not part of a cycle', () => {
      const folderA: DashboardViewItem = { kind: 'folder', uid: 'folder-a', title: 'Folder A' };
      const folderB: DashboardViewItem = { kind: 'folder', uid: 'folder-b', title: 'Folder B' };
      const dashboard: DashboardViewItem = { kind: 'dashboard', uid: 'dash-1', title: 'Dash' };

      mockState(
        createInitialState({
          rootItems: fullyLoadedViewItemCollection([folderA]),
          childrenByParentUID: {
            'folder-a': fullyLoadedViewItemCollection([folderB]),
            'folder-b': fullyLoadedViewItemCollection([dashboard]),
          },
          openFolders: { 'folder-a': true, 'folder-b': true },
        })
      );

      const tree = useFlatTreeState(undefined);

      expect(tree.map(({ item, level }) => `${level}:${item.kind}:${item.uid}`)).toEqual([
        '0:folder:folder-a',
        '1:folder:folder-b',
        '2:dashboard:dash-1',
      ]);
    });

    it('draws each folder once per branch when two expanded folders are parents of each other', () => {
      const folderA: DashboardViewItem = { kind: 'folder', uid: 'folder-a', title: 'Folder A' };
      const folderB: DashboardViewItem = { kind: 'folder', uid: 'folder-b', title: 'Folder B' };

      mockState(
        createInitialState({
          rootItems: fullyLoadedViewItemCollection([folderA, folderB]),
          childrenByParentUID: {
            'folder-a': fullyLoadedViewItemCollection([folderB]),
            'folder-b': fullyLoadedViewItemCollection([folderA]),
          },
          openFolders: { 'folder-a': true, 'folder-b': true },
        })
      );

      const tree = useFlatTreeState(undefined);

      // Root lists both folders. Each is expanded, so the other is drawn as its child,
      // and the walk stops instead of entering a folder uid that is already on the branch.
      expect(tree.map(({ item, level }) => `${level}:${item.kind}:${item.uid}`)).toEqual([
        '0:folder:folder-a',
        '1:folder:folder-b',
        '0:folder:folder-b',
        '1:folder:folder-a',
      ]);
    });

    it('draws a three-folder cycle once per branch', () => {
      const folderA: DashboardViewItem = { kind: 'folder', uid: 'folder-a', title: 'Folder A' };
      const folderB: DashboardViewItem = { kind: 'folder', uid: 'folder-b', title: 'Folder B' };
      const folderC: DashboardViewItem = { kind: 'folder', uid: 'folder-c', title: 'Folder C' };

      mockState(
        createInitialState({
          rootItems: fullyLoadedViewItemCollection([folderA]),
          childrenByParentUID: {
            'folder-a': fullyLoadedViewItemCollection([folderB]),
            'folder-b': fullyLoadedViewItemCollection([folderC]),
            'folder-c': fullyLoadedViewItemCollection([folderA]),
          },
          openFolders: { 'folder-a': true, 'folder-b': true, 'folder-c': true },
        })
      );

      const tree = useFlatTreeState(undefined);

      expect(tree.map(({ item, level }) => `${level}:${item.kind}:${item.uid}`)).toEqual([
        '0:folder:folder-a',
        '1:folder:folder-b',
        '2:folder:folder-c',
      ]);
    });

    it('does not draw the open folder again inside itself', () => {
      const folderA: DashboardViewItem = { kind: 'folder', uid: 'folder-a', title: 'Folder A' };
      const folderB: DashboardViewItem = { kind: 'folder', uid: 'folder-b', title: 'Folder B' };
      const dashboard: DashboardViewItem = { kind: 'dashboard', uid: 'dash-1', title: 'Dash' };

      mockState(
        createInitialState({
          rootItems: fullyLoadedViewItemCollection([]),
          childrenByParentUID: {
            'folder-a': fullyLoadedViewItemCollection([dashboard, folderB]),
            'folder-b': fullyLoadedViewItemCollection([folderA]),
          },
          openFolders: { 'folder-a': true, 'folder-b': true },
        })
      );

      // Viewing folder A: its children are listed at level 0, and A is already the page folder.
      const tree = useFlatTreeState('folder-a');

      expect(tree.map(({ item, level }) => `${level}:${item.kind}:${item.uid}`)).toEqual([
        '0:dashboard:dash-1',
        '0:folder:folder-b',
      ]);
    });

    it('renders a dashboard whose UID matches its parent folder', () => {
      const folder: DashboardViewItem = { kind: 'folder', uid: 'same-uid', title: 'Folder' };
      const dashboard: DashboardViewItem = {
        kind: 'dashboard',
        uid: 'same-uid',
        title: 'Dashboard',
        parentUID: 'same-uid',
      };

      mockState(
        createInitialState({
          rootItems: fullyLoadedViewItemCollection([folder]),
          childrenByParentUID: { 'same-uid': fullyLoadedViewItemCollection([dashboard]) },
          openFolders: { 'same-uid': true },
        })
      );

      const tree = useFlatTreeState(undefined);

      expect(tree.map(({ item, level }) => `${level}:${item.kind}:${item.uid}`)).toEqual([
        '0:folder:same-uid',
        '1:dashboard:same-uid',
      ]);
    });
  });
});
