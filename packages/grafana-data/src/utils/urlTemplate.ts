import { VariableFormatID } from '@grafana/schema';

import { DataLinkBuiltInVars } from './dataLinks';

export type UrlTemplateInterpolator = (target: string, format?: string) => string;

const BLOCKED_URL = 'about:blank';

const VARIABLE_REGEX =
  /\$(\w+)|\[\[(\w+?)(?::(\w+))?\]\]|\${(\w+)((?:\.[^:^{}\[\]]+|\["[^"]*"\]|\['[^']*'\]|\[[^\]"']*\])*)(?::([^}]+))?}/g;

// Formats that already percent-encode every value they emit, so their output can be placed in a query string as is.
const QUERY_SAFE_FORMATS = new Set<string>([
  VariableFormatID.PercentEncode,
  VariableFormatID.QueryParam,
  'customqueryparam',
]);

const RESOLVE_BASE = 'http://url-template.invalid/';

type Position = 'prefix' | 'path' | 'query';

interface VariableReference {
  match: string;
  name: string;
  fieldPath: string;
  format?: string;
}

/**
 * Interpolates the template variables in a URL template so that a variable value can only fill the part of the URL it
 * was written into.
 *
 * Values in the query string or fragment are percent-encoded as a single component, whatever format the template asks
 * for. Values in the path cannot start a query string or fragment, add dot segments, or move the URL to another origin.
 * A value placed before any literal path keeps its formatted value, as it is meant to supply the start of the URL, but
 * no value may add an orgId parameter to a URL on the current origin. When a value would break those rules the URL is
 * replaced by about:blank.
 */
export function interpolateUrlTemplate(
  template: string,
  interpolate: UrlTemplateInterpolator,
  defaultFormat?: string
): string {
  if (!template || !/\$|\[\[/.test(template)) {
    return interpolate(template ?? '', defaultFormat);
  }

  // `skeleton` drops every variable value, `structure` replaces each with a placeholder that cannot change the URL.
  let result = '';
  let skeleton = '';
  let structure = '';
  let literal = '';
  let lastIndex = 0;
  let hasPrefixReference = false;

  for (const match of template.matchAll(new RegExp(VARIABLE_REGEX))) {
    const literalPart = template.slice(lastIndex, match.index);
    literal += literalPart;
    result += literalPart;
    skeleton += literalPart;
    structure += literalPart;
    lastIndex = match.index + match[0].length;

    const reference: VariableReference = {
      match: match[0],
      name: match[1] || match[2] || match[4],
      fieldPath: match[5] ?? '',
      format: match[3] || match[6],
    };

    if (isUrlMacro(reference)) {
      const value = interpolate(reference.match, defaultFormat);
      result += value;
      skeleton += value;
      structure += value;
      continue;
    }

    const position = getPosition(literal);
    if (position === 'prefix') {
      hasPrefixReference = true;
    }

    result += interpolateReference(reference, position, interpolate, defaultFormat);
    structure += 'x';
  }

  const rest = template.slice(lastIndex);
  result += rest;
  skeleton += rest;
  structure += rest;

  if (!hasPrefixReference && !keepsStructure(result, structure)) {
    return BLOCKED_URL;
  }

  if (addsOrgId(result, skeleton)) {
    return BLOCKED_URL;
  }

  return result;
}

function isUrlMacro({ name, fieldPath }: VariableReference): boolean {
  return (
    name === DataLinkBuiltInVars.includeVars ||
    name === DataLinkBuiltInVars.keepTime ||
    (name === '__url' && fieldPath === '.params')
  );
}

function getPosition(literal: string): Position {
  if (/[?#]/.test(literal)) {
    return 'query';
  }
  if (literal === '' || /^[a-z][a-z\d+.-]*:\/\/[^/\\]*$/i.test(literal)) {
    return 'prefix';
  }
  return 'path';
}

function interpolateReference(
  reference: VariableReference,
  position: Position,
  interpolate: UrlTemplateInterpolator,
  defaultFormat?: string
): string {
  const { match, name, fieldPath, format } = reference;

  if (position === 'query') {
    const formatId = format?.split(':')[0];

    if (formatId && QUERY_SAFE_FORMATS.has(formatId)) {
      return interpolate(match);
    }

    if (!formatId || formatId === VariableFormatID.UriEncode) {
      // The format is written into the expression because some callers do not pass the format argument through.
      const expression = `\${${name}${fieldPath}:${VariableFormatID.PercentEncode}}`;
      const value = interpolate(expression);
      return value === expression ? match : value;
    }

    const value = interpolate(match);
    return value === match ? match : encodeURIComponent(value);
  }

  const value = interpolate(match, defaultFormat);
  if (position === 'prefix' || value === match) {
    return value;
  }

  return value.replace(/[?#\\]/g, (char) => encodeURIComponent(char));
}

function parseUrl(url: string, base: string): URL | undefined {
  try {
    return new URL(url, base);
  } catch {
    return undefined;
  }
}

function countDotSegments(url: string): number {
  const path = url
    .replace(/^[a-z][a-z\d+.-]*:/i, '')
    .replace(/^[\/\\]{2}[^\/\\?#]*/, '')
    .split(/[?#]/)[0];

  return path.split(/[\/\\]/).filter((segment) => {
    const decoded = segment.replace(/%2e/gi, '.');
    return decoded === '.' || decoded === '..';
  }).length;
}

function keepsStructure(result: string, structure: string): boolean {
  const resultUrl = parseUrl(result, RESOLVE_BASE);
  const structureUrl = parseUrl(structure, RESOLVE_BASE);
  if (!resultUrl || !structureUrl || resultUrl.origin !== structureUrl.origin) {
    return false;
  }

  return countDotSegments(result) <= countDotSegments(structure);
}

function addsOrgId(result: string, skeleton: string): boolean {
  if (typeof window === 'undefined') {
    return false;
  }

  const resultUrl = parseUrl(result, window.location.href);
  if (!resultUrl || resultUrl.origin !== window.location.origin) {
    return false;
  }

  const orgIds = resultUrl.searchParams.getAll('orgId');
  if (orgIds.length === 0) {
    return false;
  }

  const allowed = parseUrl(skeleton, window.location.href)?.searchParams.getAll('orgId') ?? [];

  // An empty orgId in the template means the template itself asks a variable to choose the organization.
  return orgIds.length > allowed.length || orgIds.some((orgId, i) => allowed[i] !== '' && allowed[i] !== orgId);
}
