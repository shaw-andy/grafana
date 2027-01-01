import { last } from 'lodash';

import { type GraphiteParserError } from './types';

/**
 * Graphite-web before v1.6 returns HTTP 500 with full stack traces in an HTML page
 * when a query fails. It results in massive error alerts with HTML tags in the UI.
 * This function removes all HTML tags and keeps only the last line from the stack
 * trace which should be the most meaningful.
 */
export function reduceError(error: any) {
  if (error && error.status === 500 && error.data?.message?.startsWith('<body')) {
    // Remove all HTML tags and take the last line from the stack trace
    const newMessage = last<string>(
      error.data.message
        .replace(/(<([^>]+)>)/gi, '')
        .trim()
        .split(/\n/)
    )!.replace(/u?&#[^;]+;/g, '');
    error.data.message = `Graphite encountered an unexpected error while handling your request. ${newMessage}`;
  }
  return error;
}

export function isGraphiteParserError(e: unknown): e is GraphiteParserError {
  return typeof e === 'object' && e !== null && 'message' in e && 'pos' in e;
}

/**
 * Splits a tag_values() argument list on commas, keeping commas inside `{...}` alternations
 * such as `server=~{a,b}` as part of the expression. A comma is kept when the nearest brace
 * after it is a closing one, scanning right to left so the work stays linear in the input size.
 */
export function splitTagValuesParams(params: string): string[] {
  const parts: string[] = [];
  let insideBraces = false;
  let end = params.length;
  for (let i = params.length - 1; i >= 0; i--) {
    const char = params[i];
    if (char === '}') {
      insideBraces = true;
    } else if (char === '{') {
      insideBraces = false;
    } else if (char === ',' && !insideBraces) {
      parts.push(params.slice(i + 1, end));
      end = i;
    }
  }
  parts.push(params.slice(0, end));
  return parts.reverse();
}

export const arrayMove = <T>(array: T[], fromIndex: number, toIndex: number): T[] => {
  array.splice(toIndex, 0, array.splice(fromIndex, 1)[0]);
  return array;
};
