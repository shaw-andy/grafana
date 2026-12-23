import { type UrlQueryMap, urlUtil } from '@grafana/data';
import { config, locationService } from '@grafana/runtime';
import { sceneUtils } from '@grafana/scenes';
import { contextSrv } from 'app/core/services/context_srv';

import { type DashboardScene } from '../scene/DashboardScene';

export const PRESERVED_SCENE_STATE_KEY = `grafana.dashboard.preservedUrlFiltersState`;

// Preserved state holds variable values (text boxes, ad hoc filters) and must never be read by
// another account that signs in on the same browser tab, so the key is bound to the current user.
export function getPreservedSceneStateKey() {
  const { uid, id } = contextSrv.user;
  return `${PRESERVED_SCENE_STATE_KEY}.${uid || id}`;
}

/**
 * Removes preserved dashboard state from session storage, except for the entry under `keepKey`.
 * Also removes entries written under the legacy key that was not scoped to a user.
 */
export function clearPreservedDashboardState(keepKey?: string) {
  for (let i = window.sessionStorage.length - 1; i >= 0; i--) {
    const key = window.sessionStorage.key(i);
    if (key && key !== keepKey && key.startsWith(PRESERVED_SCENE_STATE_KEY)) {
      window.sessionStorage.removeItem(key);
    }
  }
}

// TODO - deal with all this complexity, more details here https://github.com/grafana/grafana/pull/104780
export function restoreDashboardStateFromLocalStorage(dashboard: DashboardScene) {
  const storageKey = getPreservedSceneStateKey();
  clearPreservedDashboardState(storageKey);
  const preservedUrlState = window.sessionStorage.getItem(storageKey);

  if (preservedUrlState) {
    const preservedQueryParams = new URLSearchParams(preservedUrlState);
    const currentQueryParams = locationService.getSearch();
    const cleanedQueryParams = new URLSearchParams();

    // iterate over preserved query params and append them to current query params if they don't already exist
    preservedQueryParams.forEach((value, key) => {
      // if somehow there are keys set with no values, we append new key-value pairs,
      // but need to clean empty ones after this loop so we don't lose any values
      if (!currentQueryParams.has(key) || currentQueryParams.get(key) === '') {
        currentQueryParams.append(key, value);
      }
    });

    // remove empty values
    currentQueryParams.forEach((value, key) => {
      if (value !== '') {
        cleanedQueryParams.append(key, value);
      }
    });

    const validVariableUrlKeys = getValidVariableUrlKeys(dashboard);

    for (const key of Array.from(cleanedQueryParams.keys())) {
      // preserve non-variable query params, i.e. time range
      if (!key.startsWith('var-')) {
        continue;
      }

      // Remove params for variable keys that are not present on the target dashboard scene tree.
      // This is collision-aware and preserves suffixed keys like var-x-2.
      if (!validVariableUrlKeys.has(key)) {
        cleanedQueryParams.delete(key);
      }
    }

    const finalParams = cleanedQueryParams.toString();
    if (finalParams) {
      locationService.replace({ search: finalParams });
    }
  }
}

function getValidVariableUrlKeys(root: DashboardScene): Set<string> {
  const sceneUrlState = sceneUtils.getUrlState(root);
  const variableKeys = Object.keys(sceneUrlState).filter((key) => key.startsWith('var-'));
  return new Set(variableKeys);
}

/**
 * Scenes behavior that will capture currently selected variables and time range and save them to local storage, so that they can be applied when the next dashboard is loaded.
 */
export function preserveDashboardSceneStateInLocalStorage(search: URLSearchParams, uid?: string) {
  if (!config.featureToggles.preserveDashboardStateWhenNavigating) {
    return;
  }

  // Skipping saving state for default home dashboard
  if (!uid) {
    return;
  }

  const queryParams: Record<string, string> = {};
  search.forEach((value, key) => {
    queryParams[key] = value;
  });

  const urlStates: UrlQueryMap = Object.fromEntries(
    Object.entries(queryParams).filter(
      ([key]) => key.startsWith('var-') || key === 'from' || key === 'to' || key === 'timezone'
    )
  );

  const nonEmptyUrlStates = Object.fromEntries(
    Object.entries(urlStates).filter(([key, value]) => !(Array.isArray(value) && value.length === 0))
  );

  const storageKey = getPreservedSceneStateKey();
  clearPreservedDashboardState(storageKey);

  // If there's anything to preserve, save it to local storage
  if (Object.keys(nonEmptyUrlStates).length > 0) {
    window.sessionStorage.setItem(storageKey, urlUtil.renderUrl('', nonEmptyUrlStates));
  } else {
    window.sessionStorage.removeItem(storageKey);
  }
}
