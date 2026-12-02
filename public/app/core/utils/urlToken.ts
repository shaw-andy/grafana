import { locationService } from '@grafana/runtime';

const URL_TOKEN_PARAM = 'auth_token';

let cachedToken = '';

export const loadUrlToken = (): string | null => {
  const params = new URLSearchParams(window.location.search);

  const token = params.get(URL_TOKEN_PARAM);
  if (token !== null && token !== '') {
    cachedToken = token;
    return token;
  }

  return cachedToken;
};

/**
 * Caches the JWT URL login token and removes it from the address bar. Analytics SDKs and Faro read
 * the browser URL themselves, so this must run before any of them is initialized.
 */
export const removeUrlTokenFromLocation = () => {
  loadUrlToken();

  const location = locationService.getLocation();
  const params = new URLSearchParams(location.search);
  if (!params.has(URL_TOKEN_PARAM)) {
    return;
  }

  params.delete(URL_TOKEN_PARAM);
  const search = params.toString();
  locationService.replace({
    pathname: location.pathname,
    search: search ? `?${search}` : '',
    hash: location.hash,
    state: location.state,
  });
};
