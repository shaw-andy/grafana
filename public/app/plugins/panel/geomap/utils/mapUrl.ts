const ABSOLUTE_URL = /^[a-z][a-z\d+.\-]*:/i;
const TEMPLATE_RANGE = /\{([a-z])-([a-z])\}|\{(\d+)-(\d+)\}/;
const TEMPLATE_PLACEHOLDER = /\{[^}]*\}/g;
const PLACEHOLDER_TOKEN = 'mapurlplaceholder';

function documentBase(): string {
  return document.baseURI || window.location.href;
}

function parse(url: string): URL | undefined {
  try {
    return new URL(url, documentBase());
  } catch {
    return undefined;
  }
}

/**
 * Map files are fetched with the viewer's session cookie whenever they resolve to this Grafana origin,
 * and many Grafana routes change state on a plain GET (logout, organization switch). Saved layer
 * addresses therefore only reach another origin over http(s), or a file below `localBase`.
 */
export function resolveMapLayerUrl(rawUrl: string, localBase?: string): string | undefined {
  const raw = rawUrl.trim();
  if (!raw) {
    return undefined;
  }

  if (ABSOLUTE_URL.test(raw)) {
    const url = parse(raw);
    if (!url || (url.protocol !== 'http:' && url.protocol !== 'https:')) {
      return undefined;
    }
    return url.origin === window.location.origin ? undefined : url.href;
  }

  if (localBase === undefined || /\.\.|%2e|\\/i.test(raw)) {
    return undefined;
  }
  const base = parse(localBase);
  const url = parse(`${localBase}${raw}`);
  if (!base || !url || url.origin !== base.origin || !url.href.startsWith(base.href)) {
    return undefined;
  }
  return url.href;
}

/** Bundled GeoJSON files live below the frontend public path, which saved addresses may omit. */
export function resolveGeoJSONUrl(rawUrl: string): string | undefined {
  return resolveMapLayerUrl(rawUrl.trim().replace(/^public\//, ''), window.__grafana_public_path__ || 'public/');
}

const MAX_RANGE_EXPANSION = 64;

function expandTemplateRanges(template: string): string[] | undefined {
  const match = TEMPLATE_RANGE.exec(template);
  if (!match) {
    return [template];
  }
  const values: string[] = [];
  if (match[1] !== undefined) {
    for (let c = match[1].charCodeAt(0); c <= match[2].charCodeAt(0); c++) {
      values.push(String.fromCharCode(c));
    }
  } else {
    const start = parseInt(match[3], 10);
    const stop = parseInt(match[4], 10);
    if (stop - start >= MAX_RANGE_EXPANSION) {
      return undefined;
    }
    for (let n = start; n <= stop; n++) {
      values.push(String(n));
    }
  }
  const expanded: string[] = [];
  for (const value of values) {
    const next = expandTemplateRanges(template.replace(match[0], value));
    if (!next || expanded.length + next.length > MAX_RANGE_EXPANSION) {
      return undefined;
    }
    expanded.push(...next);
  }
  return expanded;
}

/**
 * Tile templates are expanded by OpenLayers after this check, so every subdomain range is expanded
 * here and tile coordinates may only appear in the path or query, where they cannot change the origin.
 */
export function isAllowedTileUrlTemplate(template: string): boolean {
  const expanded = expandTemplateRanges(template.trim());
  if (!expanded?.length) {
    return false;
  }
  return expanded.every((candidate) => {
    const probe = candidate.replace(TEMPLATE_PLACEHOLDER, PLACEHOLDER_TOKEN);
    if (!ABSOLUTE_URL.test(probe)) {
      return false;
    }
    const url = parse(probe);
    if (!url || resolveMapLayerUrl(probe) === undefined) {
      return false;
    }
    return ![url.protocol, url.username, url.password, url.host].some((part) =>
      part.toLowerCase().includes(PLACEHOLDER_TOKEN)
    );
  });
}
