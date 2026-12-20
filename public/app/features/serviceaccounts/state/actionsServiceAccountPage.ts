import { PathValidationError } from '@grafana/data';
import { getBackendSrv, locationService } from '@grafana/runtime';
import { accessControlQueryParam } from 'app/core/utils/accessControl';
import { type ServiceAccountDTO } from 'app/types/serviceaccount';
import { type ThunkResult } from 'app/types/store';

import { type ServiceAccountToken } from '../components/CreateTokenModal';

import {
  serviceAccountFetchBegin,
  serviceAccountFetchEnd,
  serviceAccountLoaded,
  serviceAccountTokensLoaded,
} from './reducers';

const BASE_URL = `/api/serviceaccounts`;

// The uid can come straight from the page address, so each segment is encoded to keep it inside
// /api/serviceaccounts. Dot-only segments are refused because browsers resolve them even when encoded.
function serviceAccountUrl(saUid: string, ...rest: Array<string | number>): string {
  const segments = [saUid, ...rest].map(String);
  if (segments.some((segment) => segment === '.' || segment === '..')) {
    throw new PathValidationError();
  }
  return [BASE_URL, ...segments.map(encodeURIComponent)].join('/');
}

export function loadServiceAccount(saUid: string): ThunkResult<void> {
  return async (dispatch) => {
    dispatch(serviceAccountFetchBegin());
    try {
      const response = await getBackendSrv().get(serviceAccountUrl(saUid), accessControlQueryParam());
      dispatch(serviceAccountLoaded(response));
    } catch (error) {
      console.error(error);
    } finally {
      dispatch(serviceAccountFetchEnd());
    }
  };
}

export function updateServiceAccount(serviceAccount: ServiceAccountDTO): ThunkResult<void> {
  return async (dispatch) => {
    await getBackendSrv().patch(`${serviceAccountUrl(serviceAccount.uid)}?accesscontrol=true`, {
      ...serviceAccount,
    });
    dispatch(loadServiceAccount(serviceAccount.uid));
  };
}

export function deleteServiceAccount(serviceAccountUid: string): ThunkResult<void> {
  return async () => {
    await getBackendSrv().delete(serviceAccountUrl(serviceAccountUid));
    locationService.push('/org/serviceaccounts');
  };
}

export function createServiceAccountToken(
  saUid: string,
  token: ServiceAccountToken,
  onTokenCreated: (key: string) => void
): ThunkResult<void> {
  return async (dispatch) => {
    const result = await getBackendSrv().post(serviceAccountUrl(saUid, 'tokens'), token);
    onTokenCreated(result.key);
    dispatch(loadServiceAccountTokens(saUid));
  };
}

export function deleteServiceAccountToken(saUid: string, id: number): ThunkResult<void> {
  return async (dispatch) => {
    await getBackendSrv().delete(serviceAccountUrl(saUid, 'tokens', id));
    dispatch(loadServiceAccountTokens(saUid));
  };
}

export function loadServiceAccountTokens(saUid: string): ThunkResult<void> {
  return async (dispatch) => {
    try {
      const response = await getBackendSrv().get(serviceAccountUrl(saUid, 'tokens'));
      dispatch(serviceAccountTokensLoaded(response));
    } catch (error) {
      console.error(error);
    }
  };
}
