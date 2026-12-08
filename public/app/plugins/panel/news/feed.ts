import { parseAtomFeed } from './atom';
import { MAX_FEED_BYTES, MAX_FEED_ITEMS } from './constants';
import { parseRSSFeed } from './rss';

export class FeedLimitError extends Error {
  constructor() {
    super('Feed limit exceeded');
    this.name = 'FeedLimitError';
  }
}

async function fetchFeedText(url: string) {
  const rsp = await fetch(url);

  const declaredLength = Number(rsp.headers.get('Content-Length'));
  if (declaredLength > MAX_FEED_BYTES) {
    rsp.body?.cancel().catch(() => {});
    throw new FeedLimitError();
  }

  if (!rsp.body) {
    return '';
  }

  // Content-Length can be absent or wrong, so count the bytes actually received.
  const reader = rsp.body.getReader();
  let ended = false;
  reader.closed.then(
    () => (ended = true),
    () => {}
  );
  const decoder = new TextDecoder();
  let received = 0;
  let txt = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    received += value.byteLength;
    // Another read to look for the end of the body would pull data past the limit, so a
    // body that reaches the limit is only accepted if the stream has already ended.
    if (received > MAX_FEED_BYTES || (received === MAX_FEED_BYTES && !ended)) {
      reader.cancel().catch(() => {});
      throw new FeedLimitError();
    }
    txt += decoder.decode(value, { stream: true });
  }
  return txt + decoder.decode();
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

export function getFeedItemNodes(doc: Document, selector: string): Element[] {
  const nodes = doc.querySelectorAll(selector);
  if (nodes.length > MAX_FEED_ITEMS) {
    throw new FeedLimitError();
  }
  return Array.from(nodes);
}

export async function loadFeed(url: string) {
  const res = await fetchFeedText(url);
  const parsedFeed = isAtomFeed(res) ? parseAtomFeed(res) : parseRSSFeed(res);
  return parsedFeed;
}
