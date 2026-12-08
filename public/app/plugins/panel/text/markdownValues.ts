import { generateUUID, textUtil, type InterpolateFunction, type ScopedVars } from '@grafana/data';

import { TextMode } from './panelcfg.gen';

// The scenes interpolator's variable pattern. Groups 3 and 6 hold an explicit format.
const VARIABLE_EXPRESSION =
  /\$(\w+)|\[\[(\w+?)(?::(\w+))?\]\]|\${(\w+)((?:\.[^:^{}\[\]]+|\["[^"]*"\]|\['[^']*'\]|\[[^\]"']*\])*)(?::([^}]+))?}/g;

// Brackets and `!` build links, images and reference definitions; a backslash could undo the
// escaping of the character after it; a line break could start a new block.
const MARKDOWN_SYNTAX = /[\\!\[\]\r\n]/g;

/** Unknown modes render as markdown too. */
export function rendersMarkdown(mode?: TextMode): boolean {
  return mode !== TextMode.HTML && mode !== TextMode.Code;
}

/**
 * Character references display as the character but are never markdown or HTML syntax, so a
 * value cannot add an image, link or tag to the saved markdown around it.
 */
export function escapeMarkdownValue(value: string): string {
  return textUtil.escapeHtml(value).replace(MARKDOWN_SYNTAX, (char) => `&#${char.charCodeAt(0)};`);
}

// The `html` format, with markdown syntax escaped as well.
function formatAsMarkdownText(value: unknown): string {
  return escapeMarkdownValue(Array.isArray(value) ? value.join(', ') : String(value));
}

/**
 * Interpolates variables so that their values stay text once the result is parsed as markdown.
 * An explicit format such as `${var:raw}` replaces the format argument, so those expressions are
 * wrapped in markers before interpolation and their output is escaped afterwards.
 */
export function interpolateMarkdownValues(
  content: string,
  replaceVariables: InterpolateFunction,
  scopedVars?: ScopedVars
): string {
  // Random, so a value cannot close its own marker early.
  const nonce = generateUUID().replace(/-/g, '');
  const start = `\uE000${nonce}`;
  const end = `${nonce}\uE001`;

  const marked = content.replace(
    VARIABLE_EXPRESSION,
    (expression, _var1, _var2, format2, _var3, _fieldPath, format3) =>
      format2 || format3 ? `${start}${expression}${end}` : expression
  );

  return replaceVariables(marked, scopedVars, formatAsMarkdownText)
    .replace(new RegExp(`${start}([\\s\\S]*?)${end}`, 'g'), (_region, value: string) => escapeMarkdownValue(value))
    .replaceAll(start, '')
    .replaceAll(end, '');
}
