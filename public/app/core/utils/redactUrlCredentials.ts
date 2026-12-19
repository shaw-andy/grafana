// Query parameters whose values are credentials, such as the auth_token used by JWT URL login.
// Names are compared after URL decoding and lowercasing.
const SENSITIVE_QUERY_PARAMS = new Set([
  'auth_token',
  'access_token',
  'id_token',
  'refresh_token',
  'token',
  'api_key',
  'apikey',
  'password',
]);

const QUERY_PARAM_PATTERN = /([?&#;])([^=&#;?\s"'<>]+)=([^&#\s"<>]*)/g;

function isSensitiveQueryParam(name: string): boolean {
  let decoded = name;
  try {
    decoded = decodeURIComponent(name.replace(/\+/g, ' '));
  } catch {}
  return SENSITIVE_QUERY_PARAMS.has(decoded.trim().toLowerCase());
}

/**
 * Replaces the values of credential query parameters in any URL found in `value`,
 * so telemetry that carries page addresses does not leak a URL login token.
 */
export function redactUrlCredentials(value: string): string {
  if (!value.includes('=')) {
    return value;
  }
  return value.replace(QUERY_PARAM_PATTERN, (match, separator: string, name: string) =>
    isSensitiveQueryParam(name) ? `${separator}${name}=REDACTED` : match
  );
}
