import { Marked, marked, type MarkedOptions, type Token } from 'marked';
import { mangle } from 'marked-mangle';

import { isSameOriginUrl, sanitizeQueryDataContent, sanitizeTextPanelContent } from './sanitize';

let hasInitialized = false;

export interface RenderMarkdownOptions {
  noSanitize?: boolean;
  breaks?: boolean;
  /**
   * For markdown written into query data rather than by the dashboard author. Images, media and
   * CSS images on Grafana's own origin are not loaded, because that request carries the viewer's
   * session. A markdown image there is shown as its source text.
   */
  fromQueryData?: boolean;
}

const markdownOptions = {
  pedantic: false,
  gfm: true,
  breaks: false,
} satisfies MarkedOptions;

// The text renderer escapes `text` unless the token has child tokens to render instead.
function showSameOriginImageAsText(token: Token) {
  if (token.type === 'image' && isSameOriginUrl(token.href)) {
    Object.assign(token, { type: 'text', text: token.raw, tokens: undefined });
  }
}

const queryDataMarked = new Marked({ ...markdownOptions }, mangle(), { walkTokens: showSameOriginImageAsText });

export function renderMarkdown(str?: string, options?: RenderMarkdownOptions): string {
  if (!hasInitialized) {
    marked.use(mangle());
    marked.setOptions({ ...markdownOptions });
    hasInitialized = true;
  }

  let opts = undefined;
  if (options?.breaks) {
    opts = {
      ...markdownOptions,
      breaks: true,
    };
  }
  const html = options?.fromQueryData ? queryDataMarked.parse(str || '', opts) : marked(str || '', opts);

  // `marked()` returns a promise if using any extensions that require async processing.
  // we don't use any async extensions, but there is no way for typescript to know this, so we need to check the type.
  if (typeof html !== 'string') {
    throw new Error('Failed to process markdown synchronously.');
  }

  if (options?.noSanitize) {
    return html;
  }

  return options?.fromQueryData ? sanitizeQueryDataContent(html) : sanitizeTextPanelContent(html);
}

export function renderTextPanelMarkdown(str?: string, options?: RenderMarkdownOptions): string {
  if (!hasInitialized) {
    marked.use(mangle());
    marked.setOptions({ ...markdownOptions });
    hasInitialized = true;
  }

  const html = marked(str || '');

  // `marked()` returns a promise if using any extensions that require async processing.
  // we don't use any async extensions, but there is no way for typescript to know this, so we need to check the type.
  if (typeof html !== 'string') {
    throw new Error('Failed to process markdown synchronously.');
  }

  if (options?.noSanitize) {
    return html;
  }

  return sanitizeTextPanelContent(html);
}
