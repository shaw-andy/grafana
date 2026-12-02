import { locationService } from '@grafana/runtime';
import { markAsUrlRewrite } from 'app/core/navigation/urlRewrite';

export const AUTH_TOKEN_PARAM = 'auth_token';

// Shorter values cannot be a signed JWT, and replacing them literally would mangle unrelated text.
const MIN_LITERAL_REDACTION_LENGTH = 16;
const REDACTED = '[redacted]';

// Matches one query parameter inside free text (URLs in log messages, stack frames, page meta).
// `?` is excluded from values so a URL nested in another parameter's value is still matched.
const QUERY_PARAM_REGEX = /(^|[?&#\s])([^?&#=\s"'<>]+)=[^?&#\s"'<>]*/g;
// The same for a URL that was percent-encoded into another parameter, such as the login
// page's redirectTo, which the server builds from the raw request URI.
const ENCODED_QUERY_PARAM_REGEX =
  /(%3F|%26|%23)((?:[^%?&#=\s"'<>]|%(?!3D|26|3F|23)[0-9A-F]{2})+)%3D(?:[^%?&#\s"'<>]|%(?!26|3F|23)[0-9A-F]{2})*/gi;

let cachedToken = '';

function decodeParamName(name: string): string {
  try {
    return decodeURIComponent(name.replace(/\+/g, ' '));
  } catch {
    return name;
  }
}

// Compares decoded names because both URLSearchParams and the server's JWT URL login decode them.
function isAuthTokenParamName(name: string): boolean {
  return decodeParamName(name) === AUTH_TOKEN_PARAM;
}

function removeParamsFromText(
  value: string,
  regex: RegExp,
  separator: string,
  cleanup: RegExp,
  isTokenName: (name: string) => boolean
): string {
  let removed = false;
  const result = value.replace(regex, (match, delimiter: string, name: string) => {
    if (!isTokenName(name)) {
      return match;
    }
    removed = true;
    return delimiter.toUpperCase() === separator ? '' : delimiter;
  });
  return removed ? result.replace(cleanup, '$1') : result;
}

/**
 * Removes every auth_token parameter from a location search string while leaving the other
 * parameters byte-for-byte unchanged.
 */
export function removeAuthTokenParam(search: string): string {
  if (!search) {
    return search;
  }

  const query = search.startsWith('?') ? search.slice(1) : search;
  if (query === '') {
    return search;
  }

  const parts = query.split('&');
  const kept = parts.filter((part) => !isAuthTokenParamName(part.split('=', 1)[0]));
  if (kept.length === parts.length) {
    return search;
  }

  return kept.length > 0 ? `?${kept.join('&')}` : '';
}

/**
 * Removes the auth_token parameter, and any literal copy of the URL login token, from text that
 * leaves the browser (telemetry, logs, crash reports).
 */
export function redactUrlToken(value: string): string {
  if (!value) {
    return value;
  }

  let redacted = value;

  if (redacted.includes('=')) {
    redacted = removeParamsFromText(redacted, QUERY_PARAM_REGEX, '&', /([?#])&/g, isAuthTokenParamName);
  }
  if (redacted.includes('%')) {
    redacted = removeParamsFromText(redacted, ENCODED_QUERY_PARAM_REGEX, '%26', /(%3F|%23)%26/gi, (name) =>
      isAuthTokenParamName(decodeParamName(name))
    );
  }

  const token = cachedToken || new URLSearchParams(window.location.search).get(AUTH_TOKEN_PARAM) || '';
  if (token.length >= MIN_LITERAL_REDACTION_LENGTH && redacted.includes(token)) {
    redacted = redacted.split(token).join(REDACTED);
  }

  return redacted;
}

export function redactUrlTokenFromUrl(url: string): string {
  try {
    const parsed = new URL(url);
    parsed.search = removeAuthTokenParam(parsed.search);
    return redactUrlToken(parsed.toString());
  } catch {
    return redactUrlToken(url);
  }
}

/**
 * Removes auth_token from the browser address. Both the history wrapper and the window are
 * updated: the wrapper caches its location and rebuilds query strings from it (`partial`), so
 * cleaning only `window.history` would let the next navigation write the token back.
 */
function removeUrlTokenFromAddress() {
  if (removeAuthTokenParam(window.location.search) === window.location.search) {
    return;
  }

  const location = locationService.getLocation();
  const search = removeAuthTokenParam(location.search);
  if (search !== location.search) {
    locationService.replace(markAsUrlRewrite({ ...location, search }));
  }

  const windowSearch = removeAuthTokenParam(window.location.search);
  if (windowSearch !== window.location.search) {
    window.history.replaceState(
      window.history.state,
      '',
      `${window.location.pathname}${windowSearch}${window.location.hash}`
    );
  }
}

/**
 * Returns the JWT URL login token, reading it from the address the first time and then removing
 * it from the address so it is not copied into links, history, or telemetry.
 */
export const loadUrlToken = (): string | null => {
  const token = new URLSearchParams(window.location.search).get(AUTH_TOKEN_PARAM);
  if (token !== null && token !== '') {
    cachedToken = token;
  }

  removeUrlTokenFromAddress();

  return cachedToken;
};

export const hasUrlToken = (): boolean => cachedToken !== '';
