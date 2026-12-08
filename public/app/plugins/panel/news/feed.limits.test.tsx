import fs from 'fs';
import { render, screen } from 'test/test-utils';

import { EventBusSrv } from '@grafana/data';
import { NewsCard } from 'app/features/home/AlertsIncidents/NewsCard';

import { getPanelProps } from '../test-utils';

import { NewsPanel } from './NewsPanel';
import { parseAtomFeed } from './atom';
import { DEFAULT_FEED_URL } from './constants';
import { loadFeed } from './feed';
import { defaultOptions, type Options } from './panelcfg.gen';
import { parseRSSFeed } from './rss';

// Security contract for the news feed reader. A saved feed URL is fetched in the
// viewer's browser; these bounds are what a fix has to enforce.
const FEED_BYTE_LIMIT = 2 * 1024 * 1024;
const FEED_ITEM_LIMIT = 100;
const CHUNK_BYTES = 8 * 1024;
const OVERSHOOT_BYTES = 256 * 1024;
const LIMIT_ERROR = 'Feed limit exceeded';

const RSS_URL = 'https://feeds.example.test/rss.xml';
const ATOM_URL = 'https://feeds.example.test/atom.xml';

interface NodeRealm {
  Response: typeof Response;
  ReadableStream: typeof ReadableStream;
}

function nodeRealm(): NodeRealm {
  // Jest's jsdom global installs whatwg-fetch 3.6.20. That Response has no body
  // stream: it stringifies a ReadableStream and text() returns the whole value.
  // Browsers expose response.body and text() consumes that stream. Node's own
  // Response, from the realm jsdom replaced, is the implementation under test.
  const realmOf = fs.constructor.constructor as (code: string) => () => NodeRealm;
  // eslint-disable-next-line no-new-func
  return realmOf('return this')();
}

const node = nodeRealm();

function rssItems(count: number): string {
  const items = Array.from({ length: count }, (_, index) => {
    return `<item><title>Item ${index}</title><link>https://example.test/i/${index}</link><pubDate>Thu, 10 Feb 2022 16:00:17 +0000</pubDate><description>Body ${index}</description></item>`;
  }).join('');
  return `<?xml version="1.0"?><rss version="2.0"><channel><title>Feed</title>${items}</channel></rss>`;
}

function atomEntries(count: number): string {
  const entries = Array.from({ length: count }, (_, index) => {
    return `<entry><title>Entry ${index}</title><link href="https://example.test/e/${index}"/><published>2022-02-12T08:00:00+00:00</published><content>Body ${index}</content></entry>`;
  }).join('');
  return `<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Feed title</title>${entries}</feed>`;
}

function documentOfByteLength(kind: 'rss' | 'atom', byteLength: number): string {
  const prefix =
    kind === 'rss'
      ? `<?xml version="1.0"?><rss version="2.0"><channel><item><title>Sized</title><link>https://example.test/sized</link><pubDate>Thu, 10 Feb 2022 16:00:17 +0000</pubDate><description>`
      : `<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Feed title</title><entry><title>Sized entry</title><link href="https://example.test/sized"/><published>2022-02-12T08:00:00+00:00</published><content>`;
  const suffix = kind === 'rss' ? `</description></item></channel></rss>` : `</content></entry></feed>`;
  const pad = byteLength - prefix.length - suffix.length;
  if (pad < 1) {
    throw new Error(`byte length ${byteLength} is too small`);
  }
  const document = prefix + 'x'.repeat(pad) + suffix;
  if (new TextEncoder().encode(document).byteLength !== byteLength) {
    throw new Error(`expected ${byteLength} bytes, built ${document.length}`);
  }
  return document;
}

interface TrackedBody {
  response: Response;
  totalBytes: number;
  bytesPulled: () => number;
}

function trackedResponse(body: string, headers?: Record<string, string>): TrackedBody {
  const encoded = new TextEncoder().encode(body);
  let pulled = 0;
  const stream = new node.ReadableStream<Uint8Array>({
    pull(controller) {
      if (pulled >= encoded.byteLength) {
        controller.close();
        return;
      }
      const end = Math.min(pulled + CHUNK_BYTES, encoded.byteLength);
      controller.enqueue(encoded.slice(pulled, end));
      pulled = end;
    },
  });
  return {
    response: new node.Response(stream, {
      status: 200,
      headers: { 'Content-Type': 'application/xml', ...headers },
    }),
    totalBytes: encoded.byteLength,
    bytesPulled: () => pulled,
  };
}

function stringResponse(body: string): Response {
  return new node.Response(body, {
    status: 200,
    headers: { 'Content-Type': 'application/xml' },
  });
}

function installFetch(responseFor: (url: string) => Response) {
  const fetchMock = jest.fn(async (input: RequestInfo | URL) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    return responseFor(url);
  });
  global.fetch = fetchMock as typeof fetch;
  return fetchMock;
}

const originalFetch = global.fetch;

afterEach(() => {
  global.fetch = originalFetch;
});

describe('news feed size limits', () => {
  it('parses an RSS feed of 100 items', () => {
    const feed = parseRSSFeed(rssItems(FEED_ITEM_LIMIT));

    expect(feed.items).toHaveLength(100);
    expect(feed.items[0]).toMatchObject({ title: 'Item 0', content: 'Body 0' });
    expect(feed.items[99]).toMatchObject({ title: 'Item 99', link: 'https://example.test/i/99' });
  });

  it('rejects an RSS feed with 101 items', () => {
    expect(() => parseRSSFeed(rssItems(FEED_ITEM_LIMIT + 1))).toThrow(LIMIT_ERROR);
  });

  it('parses an Atom feed of 100 entries', () => {
    const feed = parseAtomFeed(atomEntries(FEED_ITEM_LIMIT));

    expect(feed.items).toHaveLength(100);
    expect(feed.items[0]).toMatchObject({ title: 'Entry 0', content: 'Body 0' });
    expect(feed.items[99]).toMatchObject({
      title: 'Entry 99',
      link: 'https://example.test/e/99',
    });
  });

  it('rejects an Atom feed with 101 entries', () => {
    expect(() => parseAtomFeed(atomEntries(FEED_ITEM_LIMIT + 1))).toThrow(LIMIT_ERROR);
  });

  it.each([
    ['RSS', RSS_URL, 'rss'],
    ['Atom', ATOM_URL, 'atom'],
  ] as const)('loads a %s document of exactly 2 MiB', async (_label, url, kind) => {
    const body = documentOfByteLength(kind, FEED_BYTE_LIMIT);
    const fetchMock = installFetch((requestUrl) => {
      expect(requestUrl).toBe(url);
      return stringResponse(body);
    });

    const feed = await loadFeed(url);

    expect(fetchMock).toHaveBeenCalledWith(url);
    expect(feed.items).toHaveLength(1);
    expect(feed.items[0].title).toBe(kind === 'rss' ? 'Sized' : 'Sized entry');
  });

  it.each([
    ['RSS', RSS_URL, 'rss'],
    ['Atom', ATOM_URL, 'atom'],
  ] as const)('stops reading a %s response larger than 2 MiB and reports the feed limit', async (_label, url, kind) => {
    const tracked = trackedResponse(documentOfByteLength(kind, FEED_BYTE_LIMIT + OVERSHOOT_BYTES));
    installFetch(() => tracked.response);

    let caught: unknown;
    try {
      await loadFeed(url);
    } catch (err) {
      caught = err;
    }

    expect(tracked.bytesPulled()).toBeLessThanOrEqual(FEED_BYTE_LIMIT + CHUNK_BYTES);
    expect(tracked.bytesPulled()).toBeLessThan(tracked.totalBytes);
    expect(caught).toEqual(expect.objectContaining({ message: LIMIT_ERROR }));
  });

  it('stops reading when Content-Length is smaller than the RSS body', async () => {
    const tracked = trackedResponse(documentOfByteLength('rss', FEED_BYTE_LIMIT + OVERSHOOT_BYTES), {
      'Content-Length': '128',
    });
    installFetch(() => tracked.response);

    let caught: unknown;
    try {
      await loadFeed(RSS_URL);
    } catch (err) {
      caught = err;
    }

    expect(tracked.bytesPulled()).toBeLessThanOrEqual(FEED_BYTE_LIMIT + CHUNK_BYTES);
    expect(tracked.bytesPulled()).toBeLessThan(tracked.totalBytes);
    expect(caught).toEqual(expect.objectContaining({ message: LIMIT_ERROR }));
  });

  it.each([
    ['RSS', RSS_URL, rssItems],
    ['Atom', ATOM_URL, atomEntries],
  ] as const)('loads %s with 100 items and rejects 101 through loadFeed', async (_label, url, build) => {
    installFetch(() => stringResponse(build(FEED_ITEM_LIMIT)));
    const feed = await loadFeed(url);
    expect(feed.items).toHaveLength(100);
    expect(feed.items[0].title).toBe(_label === 'RSS' ? 'Item 0' : 'Entry 0');

    installFetch(() => stringResponse(build(FEED_ITEM_LIMIT + 1)));
    await expect(loadFeed(url)).rejects.toThrow(LIMIT_ERROR);
  });
});

function renderNewsPanel(feedUrl: string) {
  const props = getPanelProps<Options>(
    { ...defaultOptions, feedUrl, showImage: false },
    { eventBus: new EventBusSrv() }
  );
  return render(<NewsPanel {...props} />);
}

describe('NewsPanel feed limits', () => {
  it('renders a feed that stays within the item limit', async () => {
    installFetch((url) => {
      expect(url).toBe(RSS_URL);
      return stringResponse(rssItems(1));
    });

    renderNewsPanel(RSS_URL);

    expect(await screen.findByRole('link', { name: 'Item 0' })).toHaveAttribute('href', 'https://example.test/i/0');
    expect(screen.getAllByRole('article')).toHaveLength(1);
  });

  it('shows the load error instead of one article per item when the feed has 101 items', async () => {
    installFetch(() => stringResponse(rssItems(FEED_ITEM_LIMIT + 1)));

    renderNewsPanel(RSS_URL);

    expect(await screen.findByText('Error loading RSS feed')).toBeInTheDocument();
    expect(screen.queryAllByRole('article')).toHaveLength(0);
  });

  it('shows the load error when the RSS body is larger than 2 MiB', async () => {
    const tracked = trackedResponse(documentOfByteLength('rss', FEED_BYTE_LIMIT + OVERSHOOT_BYTES));
    installFetch(() => tracked.response);

    renderNewsPanel(RSS_URL);

    expect(await screen.findByText('Error loading RSS feed')).toBeInTheDocument();
    expect(screen.queryAllByRole('article')).toHaveLength(0);
    expect(tracked.bytesPulled()).toBeLessThanOrEqual(FEED_BYTE_LIMIT + CHUNK_BYTES);
    expect(tracked.bytesPulled()).toBeLessThan(tracked.totalBytes);
  });
});

describe('NewsCard feed limits', () => {
  it('renders a blog post from a feed within the limit', async () => {
    installFetch((url) => {
      expect(url).toBe(DEFAULT_FEED_URL);
      return stringResponse(rssItems(1));
    });

    render(<NewsCard />);

    expect(await screen.findByRole('link', { name: 'Item 0' })).toBeInTheDocument();
  });

  it('shows the blog error instead of every entry when the default feed has 101 items', async () => {
    installFetch((url) => {
      expect(url).toBe(DEFAULT_FEED_URL);
      return stringResponse(rssItems(FEED_ITEM_LIMIT + 1));
    });

    render(<NewsCard />);

    expect(await screen.findByText('Could not load recent blog posts')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Item 0' })).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Item 100' })).not.toBeInTheDocument();
  });
});
