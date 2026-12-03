const SHORT_LINK_SEGMENT = 'goto';
const MAX_DECODE_PASSES = 5;

// Browsers drop tabs and newlines anywhere in a URL before resolving it, so ".\t." would still act as "..".
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/;

/**
 * A scope node redirect path is only followed when it is an app-relative path that the router can handle
 * client-side. Parent-directory segments (plain or percent-encoded), backslashes and short links are refused
 * because they can turn the redirect into a full document request to an arbitrary server endpoint.
 */
export function isSafeScopeRedirectPath(path: unknown): path is string {
  if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//')) {
    return false;
  }

  if (CONTROL_CHARACTERS.test(path) || path.includes('\\')) {
    return false;
  }

  let pathname = path.split(/[?#]/, 1)[0];
  for (let pass = 0; ; pass++) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(pathname);
    } catch {
      return false;
    }
    if (decoded === pathname) {
      break;
    }
    if (pass === MAX_DECODE_PASSES) {
      return false;
    }
    pathname = decoded;
  }

  if (pathname.startsWith('//') || pathname.includes('\\') || CONTROL_CHARACTERS.test(pathname)) {
    return false;
  }

  const segments = pathname.split('/');
  if (segments.some((segment) => segment === '.' || segment === '..')) {
    return false;
  }

  return segments[1]?.toLowerCase() !== SHORT_LINK_SEGMENT;
}
