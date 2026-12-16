const AUTH_TOKEN_PARAM = 'auth_token';

let cachedToken = '';

export const loadUrlToken = (): string | null => {
  const params = new URLSearchParams(window.location.search);

  const token = params.get(AUTH_TOKEN_PARAM);
  if (token !== null && token !== '') {
    cachedToken = token;
    return token;
  }

  return cachedToken;
};

/**
 * Removes the URL login token from a URL or path so it is never stored in or copied into shareable links.
 * The rest of the URL is left untouched when the token is not present.
 */
export function removeUrlToken(url: string): string {
  const hashStart = url.indexOf('#');
  const beforeHash = hashStart === -1 ? url : url.substring(0, hashStart);
  const hash = hashStart === -1 ? '' : url.substring(hashStart);

  const queryStart = beforeHash.indexOf('?');
  if (queryStart === -1) {
    return url;
  }

  const params = new URLSearchParams(beforeHash.substring(queryStart + 1));
  if (!params.has(AUTH_TOKEN_PARAM)) {
    return url;
  }

  params.delete(AUTH_TOKEN_PARAM);
  const query = params.toString();
  return `${beforeHash.substring(0, queryStart)}${query ? `?${query}` : ''}${hash}`;
}
