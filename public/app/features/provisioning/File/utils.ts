export function isFileHistorySupported(repoType?: string | null): boolean {
  const supportedRepoTypes = new Set(['github', 'githubEnterprise', 'gitlab', 'bitbucket']);
  return !!repoType && supportedRepoTypes.has(repoType);
}

function isDotSegment(segment: string): boolean {
  return segment === '.' || segment === '..';
}

/**
 * Encodes a value that must stay a single URL path segment.
 * Returns undefined for empty or dot segments, which the browser would resolve against the current URL.
 */
export function encodePathSegment(segment: string): string | undefined {
  if (!segment || isDotSegment(segment)) {
    return undefined;
  }
  return encodeURIComponent(segment);
}

/**
 * Encodes each segment of a repository file path.
 * Returns undefined when any segment is a dot segment, so the path cannot climb out of where it is appended.
 */
export function encodeFilePath(path: string): string | undefined {
  const segments = path.split('/');
  if (segments.some(isDotSegment)) {
    return undefined;
  }
  return segments.map(encodeURIComponent).join('/');
}
