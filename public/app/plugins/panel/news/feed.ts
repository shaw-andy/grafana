import { parseAtomFeed } from './atom';
import { parseRSSFeed } from './rss';

// The feed URL is user-editable panel config, so it must never be able to target
// Grafana's own routes with the viewer's session (e.g. logout or org switch).
export function getExternalFeedUrl(url: string): string {
  let parsed: URL;
  try {
    // No base URL: relative and scheme-relative addresses are rejected.
    parsed = new URL(url.trim());
  } catch {
    throw new Error('Feed URL must be an absolute http or https URL');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Feed URL must be an absolute http or https URL');
  }

  if (parsed.origin === window.location.origin) {
    throw new Error('Feed URL must not point to this Grafana server');
  }

  return parsed.href;
}

async function fetchFeedText(url: string) {
  const rsp = await fetch(getExternalFeedUrl(url), { credentials: 'omit' });
  const txt = await rsp.text();
  return txt;
}

function isAtomFeed(txt: string) {
  const domParser = new DOMParser();
  const doc = domParser.parseFromString(txt, 'text/xml');
  return doc.querySelector('feed') !== null;
}

export function getProperty(node: Element, property: string): string {
  const propNode = node.querySelector(property);
  return propNode?.textContent ?? '';
}

export async function loadFeed(url: string) {
  const res = await fetchFeedText(url);
  const parsedFeed = isAtomFeed(res) ? parseAtomFeed(res) : parseRSSFeed(res);
  return parsedFeed;
}
