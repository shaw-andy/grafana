import { VariableFormatID } from '@grafana/schema';

import { type ScopedVars } from '../types/ScopedVars';
import { type Field } from '../types/dataFrame';
import { type DataLink, type InternalDataLink, type LinkModel } from '../types/dataLink';
import { type SplitOpen, type ExplorePanelsState } from '../types/explore';
import { type InterpolateFunction } from '../types/panel';
import { type DataQuery } from '../types/query';
import { type TimeRange } from '../types/time';

import { locationUtil } from './location';
import { serializeStateToUrlParam, toURLRange } from './url';

export const DataLinkBuiltInVars = {
  keepTime: '__url_time_range',
  timeRangeFrom: '__from',
  timeRangeTo: '__to',
  includeVars: '__all_variables',
  seriesName: '__series.name',
  fieldName: '__field.name',
  fieldDisplayName: '__field.displayName',
  valueTime: '__value.time',
  valueNumeric: '__value.numeric',
  valueText: '__value.text',
  valueRaw: '__value.raw',
  // name of the calculation represented by the value
  valueCalc: '__value.calc',
};

// Same syntax the template service and scenes interpolate: $var, [[var:fmt]] and ${var.path:fmt}
const VARIABLE_REGEX = /\$(\w+)|\[\[(\w+?)(?::(\w+))?\]\]|\${(\w+)(?:\.([^:^\}]+))?(?::([^\}]+))?}/g;
// Browsers drop tabs and newlines from URLs, treat "\" as "/" and decode "%2e" when resolving dot segments.
const IGNORED_URL_CHARS = /[\t\n\r]/g;
const PATH_SEPARATOR = /([\\/])/;
const DOT_SEGMENT = /^(?:\.|%2e){1,2}$/i;

function splitAtQuery(url: string): [string, string] {
  const end = url.search(/[?#]/);
  return end === -1 ? [url, ''] : [url.slice(0, end), url.slice(end)];
}

function countDotSegments(url: string): number {
  const [path] = splitAtQuery(url.replace(IGNORED_URL_CHARS, ''));
  return path.split(PATH_SEPARATOR).filter((segment) => DOT_SEGMENT.test(segment)).length;
}

function changesPathStructure(value: string, isWholeUrl: boolean): boolean {
  return (!isWholeUrl && /[?#]/.test(value)) || countDotSegments(value) > 0;
}

function interpolateVariableInUrl(
  variable: string,
  urlBefore: string,
  replaceVariables: InterpolateFunction,
  scopedVars?: ScopedVars
): string {
  const context = urlBefore.replace(IGNORED_URL_CHARS, '');

  if (context.includes('#')) {
    return replaceVariables(variable, scopedVars, VariableFormatID.UriEncode);
  }

  // Query keys and values are percent-encoded so a value cannot add or override parameters.
  if (context.includes('?')) {
    return replaceVariables(variable, scopedVars, VariableFormatID.PercentEncode);
  }

  // Path values keep "/" so they can hold paths, and a value that starts the URL can hold a whole URL.
  // Values that would add "." / ".." segments, or start a query or fragment inside a written path,
  // are percent-encoded so they cannot move the link outside the path the author wrote.
  const value = replaceVariables(variable, scopedVars, VariableFormatID.UriEncode);
  return changesPathStructure(value, context.length === 0)
    ? replaceVariables(variable, scopedVars, VariableFormatID.PercentEncode)
    : value;
}

/**
 * Percent-encoding does not stop a value of "." or ".." (or two adjacent values) from forming a dot segment,
 * so dot segments added by interpolation are double-encoded to keep the browser from resolving them.
 */
function neutralizeAddedDotSegments(template: string, interpolated: string): string {
  if (countDotSegments(interpolated) <= countDotSegments(template)) {
    return interpolated;
  }

  const [path, rest] = splitAtQuery(interpolated.replace(IGNORED_URL_CHARS, ''));
  const safePath = path
    .split(PATH_SEPARATOR)
    .map((segment) => (DOT_SEGMENT.test(segment) ? segment.replace(/%2e/gi, '.').replace(/\./g, '%252E') : segment))
    .join('');

  return safePath + rest;
}

/**
 * Interpolates variables into a link URL, encoding each value for the part of the URL it lands in
 * so that variable values cannot change the path, query parameters or target the link author wrote.
 *
 * @internal
 */
export function interpolateDataLinkUrl(
  url: string,
  replaceVariables: InterpolateFunction,
  scopedVars?: ScopedVars
): string {
  const variables = Array.from(url.matchAll(VARIABLE_REGEX));
  if (variables.length === 0) {
    return replaceVariables(url, scopedVars, VariableFormatID.UriEncode);
  }

  let interpolated = '';
  let lastIndex = 0;

  for (const match of variables) {
    interpolated += url.slice(lastIndex, match.index);
    interpolated += interpolateVariableInUrl(match[0], interpolated, replaceVariables, scopedVars);
    lastIndex = match.index + match[0].length;
  }
  interpolated += url.slice(lastIndex);

  return neutralizeAddedDotSegments(url, interpolated);
}

// We inject these because we cannot import them directly as they reside inside grafana main package.
export type LinkToExploreOptions = {
  link: DataLink;
  scopedVars: ScopedVars;
  range?: TimeRange;
  field: Field;
  internalLink: InternalDataLink;
  onClickFn?: SplitOpen;
  replaceVariables: InterpolateFunction;
};

export function mapInternalLinkToExplore(options: LinkToExploreOptions): LinkModel<Field> {
  const { onClickFn, replaceVariables, link, scopedVars, range, field, internalLink } = options;

  const query =
    typeof link.internal?.query === 'function'
      ? link.internal.query({ replaceVariables, scopedVars })
      : internalLink.query;

  // datasource ref is optional in a query object, but Explore relies on it being defined for some
  // functionalities, e.g., changing query filters directly from visualizations, so we need to put
  // it here if it's missing. See also #112945
  if (query && typeof query === 'object' && !query.datasource?.uid && internalLink.datasourceUid) {
    query.datasource = query.datasource || {};
    query.datasource.uid = internalLink.datasourceUid;
  }

  const interpolatedQuery = interpolateObject(query, scopedVars, replaceVariables);
  const interpolatedPanelsState = interpolateObject(link.internal?.panelsState, scopedVars, replaceVariables);
  const interpolatedCorrelationData = interpolateObject(link.meta?.correlationData, scopedVars, replaceVariables);
  const title = link.title ? link.title : internalLink.datasourceName;

  const interpolatedParams = interpolatedQuery
    ? {
        query: interpolatedQuery,
        ...(range && { timeRange: range }),
      }
    : undefined;

  return {
    title: replaceVariables(title, scopedVars),
    // In this case this is meant to be internal link (opens split view by default) the href will also points
    // to explore but this way you can open it in new tab.
    href: generateInternalHref(internalLink.datasourceUid, interpolatedQuery, range, interpolatedPanelsState),
    onClick: onClickFn
      ? (event) => {
          // Explore data links can be displayed not only in DataLinkButton but it can be used by the consumer in
          // other way, for example MenuItem. We want to provide the URL (for opening in the new tab as well as
          // the onClick to open the split view).
          if (event.preventDefault) {
            event.preventDefault();
          }

          const query = interpolatedParams?.query ?? interpolatedQuery;
          onClickFn({
            datasourceUid: query?.datasource?.uid ?? internalLink.datasourceUid,
            queries: query ? [query] : [],
            panelsState: interpolatedPanelsState,
            correlationHelperData: interpolatedCorrelationData,
            range: interpolatedParams?.timeRange ?? range,
          });
        }
      : undefined,
    target: link?.targetBlank ? '_blank' : '_self',
    origin: field,
    ...(interpolatedParams && { interpolatedParams }),
  };
}

/**
 * Generates href for internal derived field link.
 */
function generateInternalHref<T extends DataQuery>(
  datasourceUid: string,
  query: T,
  range?: TimeRange,
  panelsState?: ExplorePanelsState
): string {
  return locationUtil.assureBaseUrl(
    `/explore?left=${encodeURIComponent(
      serializeStateToUrlParam({
        // @deprecated mapInternalLinkToExplore required passing range. Some consumers to generate the URL
        // with defaults pass range as `{} as any`. This is why we need to check for `range?.raw` not just
        // `range ? ...` here. This behavior will be marked as deprecated in #72498
        ...(range?.raw ? { range: toURLRange(range.raw) } : {}),
        datasource: datasourceUid,
        queries: [query],
        panelsState: panelsState,
      })
    )}`
  );
}

function interpolateObject<T>(
  obj: T | undefined,
  scopedVars: ScopedVars,
  replaceVariables: InterpolateFunction
): T | undefined {
  if (!obj) {
    return obj;
  }
  if (typeof obj === 'string') {
    // @ts-ignore this is complaining we are returning string, but we are checking if obj is a string so should be fine.
    return replaceVariables(obj, scopedVars);
  }
  const copy = JSON.parse(JSON.stringify(obj));
  return interpolateObjectRecursive(copy, scopedVars, replaceVariables);
}

function interpolateObjectRecursive<T extends Object>(
  obj: T,
  scopedVars: ScopedVars,
  replaceVariables: InterpolateFunction
): T {
  for (const k of Object.keys(obj)) {
    // Honestly not sure how to type this to make TS happy.
    // @ts-ignore
    if (typeof obj[k] === 'string') {
      // @ts-ignore
      obj[k] = replaceVariables(obj[k], scopedVars);
      // @ts-ignore
    } else if (typeof obj[k] === 'object' && obj[k] !== null) {
      // @ts-ignore
      obj[k] = interpolateObjectRecursive(obj[k], scopedVars, replaceVariables);
    }
  }
  return obj;
}
