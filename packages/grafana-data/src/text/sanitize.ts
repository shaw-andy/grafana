import { sanitizeUrl as braintreeSanitizeUrl } from '@braintree/sanitize-url';
import DOMPurify from 'dompurify';
import * as xss from 'xss';

const XSSWL = Object.keys(xss.whiteList).reduce<xss.IWhiteList>((acc, element) => {
  acc[element] = xss.whiteList[element]?.concat(['class', 'style']);
  return acc;
}, {});

// Add iframe tags to XSSWL.
// We don't allow the sandbox attribute, since it can be overridden, instead we add it below.
XSSWL.iframe = ['src', 'width', 'height'];

// Allow button elements with safe presentational attributes.
// Event handlers (onclick etc.) are stripped by the xss library automatically.
XSSWL.button = ['class', 'style', 'type', 'disabled'];

const sanitizeTextPanelWhitelist = new xss.FilterXSS({
  // Add sandbox attribute to iframe tags if an attribute is allowed.
  onTagAttr(tag, name, value, isWhiteAttr) {
    if (tag === 'iframe') {
      return isWhiteAttr
        ? ` ${name}="${xss.escapeAttrValue(sanitizeUrl(value))}" sandbox credentialless referrerpolicy=no-referrer`
        : '';
    }
    return;
  },
  onTag(tag, html, options) {
    if (html === '<input disabled="" type="checkbox">' || html === '<input checked="" disabled="" type="checkbox">') {
      return html;
    }
    return;
  },
  whiteList: XSSWL,
  css: {
    whiteList: {
      ...xss.getDefaultCSSWhiteList(),
      'flex-direction': true,
      'flex-wrap': true,
      'flex-basis': true,
      'flex-grow': true,
      'flex-shrink': true,
      'flex-flow': true,
      gap: true,
      order: true,
      'justify-content': true,
      'justify-items': true,
      'justify-self': true,
      'align-items': true,
      'align-content': true,
      'align-self': true,
    },
  },
});

/**
 * Return a sanitized string that is going to be rendered in the browser to prevent XSS attacks.
 * Note that sanitized tags will be removed, such as "<script>".
 * We don't allow form or input elements.
 */
export function sanitize(unsanitizedString: string): string {
  try {
    DOMPurify.addHook('afterSanitizeAttributes', (node) => {
      if (node.tagName === 'A' && node.getAttribute('target') === '_blank') {
        node.setAttribute('rel', 'noopener noreferrer');
      }
    });

    return DOMPurify.sanitize(unsanitizedString, {
      USE_PROFILES: { html: true },
      FORBID_TAGS: ['form', 'input'],
      ADD_ATTR: ['target'],
    });
  } catch (error) {
    console.error('String could not be sanitized', unsanitizedString);
    return escapeHtml(unsanitizedString);
  } finally {
    DOMPurify.removeHook('afterSanitizeAttributes');
  }
}

function sanitizeTrustedTypesRSS(unsanitizedString: string): TrustedHTML {
  return DOMPurify.sanitize(unsanitizedString, {
    RETURN_TRUSTED_TYPE: true,
    ADD_ATTR: ['xmlns:atom', 'version', 'property', 'content'],
    ADD_TAGS: ['rss', 'meta', 'channel', 'title', 'link', 'description', 'atom:link', 'item', 'pubDate', 'guid'],
    PARSER_MEDIA_TYPE: 'application/xhtml+xml',
  });
}

function sanitizeTrustedTypes(unsanitizedString: string): TrustedHTML {
  return DOMPurify.sanitize(unsanitizedString, { RETURN_TRUSTED_TYPE: true });
}

/**
 * Returns string safe from XSS attacks to be used in the Text panel plugin.
 *
 * Even though we allow the style-attribute, there's still default filtering applied to it
 * Info: https://github.com/leizongmin/js-xss#customize-css-filter
 * Whitelist: https://github.com/leizongmin/js-css-filter/blob/master/lib/default.js
 */
export function sanitizeTextPanelContent(unsanitizedString: string): string {
  try {
    return sanitizeTextPanelWhitelist.process(unsanitizedString);
  } catch (error) {
    console.error('String could not be sanitized', unsanitizedString);
    return 'Text string could not be sanitized';
  }
}

// CSS functions and at-rules, other than url(), that make the browser fetch an address.
const CSS_FETCH_PATTERN = /@import|image-set\(|image\(|cross-fade\(|src\(/;
const CSS_URL_PATTERN = /url\(/g;
const CSS_FRAGMENT_URL_ARGUMENT = /^[\t\n ]*['"]?[\x00-\x20]*#/;

// CSS escapes (e.g. "\75 rl(") are resolved by the browser before it recognises url() or @import.
function decodeCssEscapes(css: string): string {
  return css
    .replace(/\r\n?|\f/g, '\n')
    .replace(/\\(?:([0-9a-fA-F]{1,6})[\t\n ]?|(\n)|([\s\S]))/g, (_match, hex, newline, char) => {
      if (hex) {
        const codePoint = parseInt(hex, 16);
        const invalid = codePoint === 0 || codePoint > 0x10ffff || (codePoint >= 0xd800 && codePoint <= 0xdfff);
        return invalid ? '\ufffd' : String.fromCodePoint(codePoint);
      }
      return newline ? '' : char;
    });
}

// True when CSS could load anything other than an element of the same SVG (url(#id)).
function cssReferencesExternalResource(css: string): boolean {
  const decoded = decodeCssEscapes(css).toLowerCase();
  if (CSS_FETCH_PATTERN.test(decoded)) {
    return true;
  }
  for (const match of decoded.matchAll(CSS_URL_PATTERN)) {
    if (!CSS_FRAGMENT_URL_ARGUMENT.test(decoded.slice(match.index + match[0].length))) {
      return true;
    }
  }
  return false;
}

// Outside of <a>, an SVG href is fetched as soon as the markup is inserted, with the viewer's cookies.
function isAllowedSvgReference(tagName: string, url: string): boolean {
  const trimmed = url.replace(/^[\x00-\x20]+/, '');
  if (tagName === 'image') {
    return /^data:image\//i.test(trimmed);
  }
  return trimmed.startsWith('#');
}

let svgPurifier: ReturnType<typeof DOMPurify> | undefined;

function getSvgPurifier() {
  if (!svgPurifier) {
    svgPurifier = DOMPurify(window);
    svgPurifier.addHook('uponSanitizeElement', (node, data) => {
      if (data.tagName === 'style') {
        // Collapse to a single text node so the CSS checked here is exactly the CSS that is kept.
        const css = node.textContent ?? '';
        node.textContent = cssReferencesExternalResource(css) ? '' : css;
      }
    });
    svgPurifier.addHook('uponSanitizeAttribute', (node, data) => {
      const tagName = node.nodeName.toLowerCase();
      if (data.attrName === 'href' || data.attrName === 'xlink:href') {
        if (tagName !== 'a' && !isAllowedSvgReference(tagName, data.attrValue)) {
          data.keepAttr = false;
        }
        return;
      }
      // style and presentation attributes (fill, filter, mask, cursor, ...) are parsed as CSS.
      if (cssReferencesExternalResource(data.attrValue)) {
        data.keepAttr = false;
      }
    });
  }
  return svgPurifier;
}

// Returns sanitized SVG, free from XSS attacks and from references to external resources
// (CSS url()/@import, image hrefs), to be used when rendering SVG content.
function sanitizeSVGContent(unsanitizedString: string): string {
  return getSvgPurifier().sanitize(unsanitizedString, { USE_PROFILES: { svg: true, svgFilters: true } });
}

// Return a sanitized URL, free from XSS attacks, such as javascript:alert(1)
export function sanitizeUrl(url: string): string {
  return braintreeSanitizeUrl(url);
}

// Returns true if the string contains ANSI color codes.
function hasAnsiCodes(input: string): boolean {
  return /\u001b\[\d{1,2}m/.test(input);
}

// Returns a string with HTML entities escaped.
function escapeHtml(str: string): string {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/'/g, '&#39;')
    .replace(/"/g, '&quot;');
}

export class PathValidationError extends Error {
  constructor(message = 'Invalid request path') {
    super(message);
    this.name = 'PathValidationError';
    // Maintains proper stack trace for where error was thrown (only available on V8)
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, PathValidationError);
    }
  }
}

/**
 * Validates a path or URL, protecting against path traversal attacks.
 * Returns the original input if safe, or throw an error
 */
export function validatePath<OriginalPath extends string>(path: OriginalPath): OriginalPath {
  try {
    let decoded: string = path;
    while (true) {
      const nextDecode = decodeURIComponent(decoded);
      if (nextDecode === decoded) {
        break; // String is fully decoded.
      }
      decoded = nextDecode;
    }

    // Validate the entire decoded string for traversal attempts
    // This prevents attacks that use query separators to hide traversal payloads
    if (/\.\.|\/\\|[\t\n\r]/.test(decoded)) {
      throw new PathValidationError();
    }

    // Return the original path (not the decoded version) to preserve the full URL
    return path;
  } catch (err) {
    // Rethrow the original PathValidationError to preserve the stack trace
    if (err instanceof PathValidationError) {
      throw err;
    }

    // A decoding error can happen with malformed URIs (e.g., % not followed by hex).
    // These are suspicious, so we treat them as traversal attempts.
    throw new PathValidationError('Error validating request path');
  }
}

export const textUtil = {
  escapeHtml,
  hasAnsiCodes,
  sanitize,
  sanitizeTextPanelContent,
  sanitizeUrl,
  sanitizeSVGContent,
  sanitizeTrustedTypes,
  sanitizeTrustedTypesRSS,
};
