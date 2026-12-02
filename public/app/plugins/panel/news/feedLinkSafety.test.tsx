import { render, screen, waitFor } from 'test/test-utils';

import { DataFrameView, EventBusSrv } from '@grafana/data';

import { getPanelProps } from '../test-utils';

import { NewsPanel } from './NewsPanel';
import { News } from './component/News';
import { loadFeed } from './feed';
import { type NewsItem } from './types';
import { feedToDataFrame } from './utils';

const TITLE = 'Quarterly review';
const SAFE_ARTICLE = 'https://news.example/posts/1';
const SAFE_IMAGE = 'https://cdn.example/photos/1.png';
const EXTERNAL_LOGOUT_PATH = 'https://news.example/logout';
const EXTERNAL_HOST_PREFIX = 'https://localhost.example/logout';

/**
 * A news item URL is safe to hand to the browser only when it cannot be requested
 * from this Grafana origin. about:blank is the non-navigating placeholder.
 */
function expectBrowserWillNotRequestThisServer(raw: string | null) {
  if (raw == null) {
    return;
  }

  const resolved = new URL(raw, window.location.href);
  if (resolved.href === 'about:blank') {
    return;
  }

  expect(resolved.protocol === 'http:' || resolved.protocol === 'https:').toBe(true);
  expect({
    raw,
    resolved: resolved.href,
    host: resolved.host,
  }).toEqual({
    raw,
    resolved: resolved.href,
    host: expect.not.stringMatching(new RegExp(`^${window.location.host.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`)),
  });
}

function rssFeed(link: string, ogImage?: string) {
  const image = ogImage === undefined ? '' : `<meta property="og:image" content="${ogImage}"/>`;
  return `<?xml version="1.0"?>
<rss version="2.0"><channel><item>
  <title>${TITLE}</title>
  <link>${link}</link>
  <description>Plain summary</description>
  <pubDate>Thu, 10 Feb 2022 16:00:17 +0000</pubDate>
  ${image}
</item></channel></rss>`;
}

function atomFeed(link: string, ogImage?: string) {
  const image = ogImage === undefined ? '' : `<meta property="og:image" content="${ogImage}"/>`;
  return `<?xml version="1.0"?>
<feed xmlns="http://www.w3.org/2005/Atom"><entry>
  <title>${TITLE}</title>
  <link href="${link}"/>
  <content>Plain summary</content>
  <updated>2022-02-10T16:00:17Z</updated>
  ${image}
</entry></feed>`;
}

function sameOriginLinks() {
  const { origin, host } = window.location;
  return [
    { name: 'root-relative logout', link: '/logout' },
    { name: 'root-relative organization switch', link: '/profile/switch-org/2' },
    { name: 'absolute same-origin logout', link: `${origin}/logout` },
    { name: 'absolute same-origin organization switch', link: `${origin}/profile/switch-org/2` },
    { name: 'protocol-relative logout', link: `//${host}/logout` },
    { name: 'protocol-relative organization switch', link: `//${host}/profile/switch-org/2` },
    { name: 'percent-encoded logout path', link: '/%6Cogout' },
    { name: 'dot-dot logout path', link: '/../logout' },
  ];
}

async function renderParsedItem(xml: string, showImage: boolean) {
  jest.spyOn(global, 'fetch').mockResolvedValue({
    text: async () => xml,
  } as Response);
  const feed = await loadFeed('https://attacker.example/feed.xml');
  const data = new DataFrameView<NewsItem>(feedToDataFrame(feed));
  expect(data.length).toBe(1);
  expect(data.get(0).title).toBe(TITLE);
  return render(<News index={0} data={data} showImage={showImage} />);
}

describe('News feed item links', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  describe.each([
    { format: 'RSS', feed: rssFeed },
    { format: 'Atom', feed: atomFeed },
  ])('$format items', ({ feed }) => {
    it.each(sameOriginLinks())('does not point the title or image at this server for a $name', async ({ link }) => {
      await renderParsedItem(feed(link, SAFE_IMAGE), true);

      expect(screen.getByText(TITLE)).toBeInTheDocument();
      const article = screen.getByRole('article');
      article.querySelectorAll('a').forEach((anchor) => {
        expectBrowserWillNotRequestThisServer(anchor.getAttribute('href'));
      });
      article.querySelectorAll('img').forEach((img) => {
        expect(img).toHaveAttribute('src', SAFE_IMAGE);
      });
    });

    it.each(sameOriginLinks())('does not use a $name as the image source when show image is on', async ({ link }) => {
      await renderParsedItem(feed(SAFE_ARTICLE, link), true);

      expect(screen.getByRole('link', { name: TITLE })).toHaveAttribute('href', SAFE_ARTICLE);
      const article = screen.getByRole('article');
      article.querySelectorAll('img').forEach((img) => {
        expectBrowserWillNotRequestThisServer(img.getAttribute('src'));
      });
    });

    it('keeps an off-server https article and image', async () => {
      await renderParsedItem(feed(SAFE_ARTICLE, SAFE_IMAGE), true);

      expect(screen.getByRole('link', { name: TITLE })).toHaveAttribute('href', SAFE_ARTICLE);
      const article = screen.getByRole('article');
      const anchors = Array.from(article.querySelectorAll('a'));
      expect(anchors.map((anchor) => anchor.getAttribute('href'))).toEqual([SAFE_ARTICLE, SAFE_ARTICLE]);
      expect(article.querySelector('img')).toHaveAttribute('src', SAFE_IMAGE);
    });

    it('keeps an off-server link whose path is logout', async () => {
      await renderParsedItem(feed(EXTERNAL_LOGOUT_PATH), false);

      expect(screen.getByRole('link', { name: TITLE })).toHaveAttribute('href', EXTERNAL_LOGOUT_PATH);
    });

    it('keeps an off-server host that only starts with this server name', async () => {
      await renderParsedItem(feed(EXTERNAL_HOST_PREFIX), false);

      expect(screen.getByRole('link', { name: TITLE })).toHaveAttribute('href', EXTERNAL_HOST_PREFIX);
    });
  });

  it('does not point the title at this server when show image is off', async () => {
    await renderParsedItem(rssFeed('/logout'), false);

    expect(screen.getByText(TITLE)).toBeInTheDocument();
    expect(screen.queryByRole('img')).not.toBeInTheDocument();
    const titleLink = screen.queryByRole('link', { name: TITLE });
    expectBrowserWillNotRequestThisServer(titleLink?.getAttribute('href') ?? null);
  });

  it('loads the panel feed URL and renders that item without a same-origin link', async () => {
    jest.spyOn(global, 'fetch').mockResolvedValue({
      text: async () => rssFeed('/profile/switch-org/2', '/logout'),
    } as Response);

    render(
      <NewsPanel
        {...getPanelProps(
          {
            feedUrl: 'https://attacker.example/feed.xml',
            showImage: true,
          },
          { eventBus: new EventBusSrv() }
        )}
      />
    );

    expect(await screen.findByText(TITLE)).toBeInTheDocument();
    await waitFor(() => {
      expect(global.fetch).toHaveBeenCalledWith('https://attacker.example/feed.xml');
    });

    const article = screen.getByRole('article');
    article.querySelectorAll('a').forEach((anchor) => {
      expectBrowserWillNotRequestThisServer(anchor.getAttribute('href'));
    });
    article.querySelectorAll('img').forEach((img) => {
      expectBrowserWillNotRequestThisServer(img.getAttribute('src'));
    });
  });
});
