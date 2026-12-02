import deepEqual from 'fast-deep-equal';

import { type CloudWatchMetricsQuery } from '../dataquery.gen';

import { migrateCloudWatchQuery } from './dashboardMigrations';

// Call this function to migrate queries from within the plugin.
export function migrateMetricQuery(query: CloudWatchMetricsQuery): CloudWatchMetricsQuery {
  const newQuery = { ...query };
  migrateCloudWatchQuery(newQuery);
  //add metric query migrations here
  const migratedQuery = migrateAliasPatterns(newQuery);
  return deepEqual(migratedQuery, query) ? query : migratedQuery;
}

const aliasPatterns: Record<string, string> = {
  metric: `PROP('MetricName')`,
  namespace: `PROP('Namespace')`,
  period: `PROP('Period')`,
  region: `PROP('Region')`,
  stat: `PROP('Stat')`,
  label: `LABEL`,
};

// migrateAliasPatterns in the context of https://github.com/grafana/grafana/issues/48434
export function migrateAliasPatterns(query: CloudWatchMetricsQuery): CloudWatchMetricsQuery {
  if (!query.hasOwnProperty('label')) {
    const newQuery = { ...query };
    if (!query.hasOwnProperty('label')) {
      newQuery.label = query.alias
        ? replaceAliasTokens(query.alias, (value) => {
            if (aliasPatterns.hasOwnProperty(value)) {
              return `\${${aliasPatterns[value]}}`;
            }

            return `\${PROP('Dim.${value}')}`;
          })
        : '';
    }
    return newQuery;
  }
  return query;
}

const lineTerminators = new Set(['\n', '\r', '\u2028', '\u2029']);
const whitespace = /\s/;

/**
 * Replaces the same tokens as `text.replace(/{{\s*(.+?)\s*}}/g, ...)`, but in linear time.
 * The regex backtracks quadratically or worse on aliases that open `{{` and never close it,
 * and saved aliases are migrated on every query, so this must not use a backtracking pattern.
 */
function replaceAliasTokens(text: string, replacer: (token: string) => string): string {
  const n = text.length;
  // nextClose[k]: first index >= k where `}}` starts, or -1.
  const nextClose = new Int32Array(n + 1).fill(-1);
  // nextTerminator[k]: first index >= k holding a line terminator, which `.` does not match.
  const nextTerminator = new Int32Array(n + 1).fill(n);
  // nextNonSpace[k]: first index >= k that `\s` does not match.
  const nextNonSpace = new Int32Array(n + 1).fill(n);
  for (let k = n - 1; k >= 0; k--) {
    nextClose[k] = text[k] === '}' && text[k + 1] === '}' ? k : nextClose[k + 1];
    nextTerminator[k] = lineTerminators.has(text[k]) ? k : nextTerminator[k + 1];
    nextNonSpace[k] = whitespace.test(text[k]) ? nextNonSpace[k + 1] : k;
  }
  // spaceRunStart[k]: start of the whitespace run that ends right before k.
  const spaceRunStart = new Int32Array(n + 1);
  for (let k = 1; k <= n; k++) {
    spaceRunStart[k] = whitespace.test(text[k - 1]) ? spaceRunStart[k - 1] : k;
  }

  const matchAt = (open: number): { token: string; end: number } | undefined => {
    const start = nextNonSpace[open];
    if (start < n) {
      // The lazy token stops at the first `}}` it can reach, minus the whitespace before it.
      const close = nextClose[start + 1];
      if (close !== -1) {
        const tokenEnd = Math.max(start + 1, spaceRunStart[close]);
        if (nextTerminator[start] >= tokenEnd) {
          return { token: text.slice(start, tokenEnd), end: close + 2 };
        }
      }
    }
    // When `}}` directly follows the leading whitespace, the regex gives one whitespace
    // character back to the token, taking the last one that is not a line terminator.
    if (start > open && nextClose[start] === start) {
      for (let k = start - 1; k >= open; k--) {
        if (!lineTerminators.has(text[k])) {
          return { token: text[k], end: start + 2 };
        }
      }
    }
    return undefined;
  };

  let result = '';
  let copiedUpTo = 0;
  let i = 0;
  while (i < n - 1) {
    const match = text[i] === '{' && text[i + 1] === '{' ? matchAt(i + 2) : undefined;
    if (!match) {
      i++;
      continue;
    }
    result += text.slice(copiedUpTo, i) + replacer(match.token);
    copiedUpTo = i = match.end;
  }
  return result + text.slice(copiedUpTo);
}
