let cachedToken = '';

// JWT URL login reads this query param as a login credential, so it must never be copied into a shared link.
const URL_LOGIN_PARAM = 'auth_token';

export function removeUrlLoginParam(url: string): string {
  const hashIndex = url.indexOf('#');
  const hash = hashIndex === -1 ? '' : url.slice(hashIndex);
  const withoutHash = hashIndex === -1 ? url : url.slice(0, hashIndex);

  const queryIndex = withoutHash.indexOf('?');
  if (queryIndex === -1) {
    return url;
  }

  const params = new URLSearchParams(withoutHash.slice(queryIndex + 1));
  if (!params.has(URL_LOGIN_PARAM)) {
    return url;
  }
  params.delete(URL_LOGIN_PARAM);

  const base = withoutHash.slice(0, queryIndex);
  const query = params.toString();
  return `${base}${query ? `?${query}` : ''}${hash}`;
}

export const loadUrlToken = (): string | null => {
  const params = new URLSearchParams(window.location.search);

  const token = params.get(URL_LOGIN_PARAM);
  if (token !== null && token !== '') {
    cachedToken = token;
    return token;
  }

  return cachedToken;
};
