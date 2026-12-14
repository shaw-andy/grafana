import { render, waitFor } from 'test/test-utils';

import { EventBusSrv } from '@grafana/data';

import { getPanelProps } from '../test-utils';

import { NewsPanel } from './NewsPanel';
import { type Options, defaultOptions } from './panelcfg.gen';
import { plugin } from './module';

const FEED_URL = 'https://attacker.example/feed';

const SUBRESOURCES = 'img, source, video, audio, track, iframe, object, embed, image';

/**
 * URLs the browser will request while painting the panel, resolved the same way the document does.
 * Anchor hrefs are omitted: they are not requested until a viewer activates them.
 */
function subresourceUrls(root: ParentNode): string[] {
  const urls: string[] = [];
  root.querySelectorAll(SUBRESOURCES).forEach((el) => {
    for (const name of ['src', 'href', 'poster', 'data']) {
      const raw = el.getAttribute(name);
      if (raw) {
        urls.push(new URL(raw, window.location.href).href);
      }
    }
    const srcset = el.getAttribute('srcset');
    if (srcset) {
      for (const part of srcset.split(',')) {
        const candidate = part.trim().split(/\s+/)[0];
        if (candidate) {
          urls.push(new URL(candidate, window.location.href).href);
        }
      }
    }
  });
  return urls;
}

function sameOriginSubresources(root: ParentNode): string[] {
  return subresourceUrls(root).filter((url) => new URL(url).origin === window.location.origin);
}

function escapeXml(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
}

function rssFeed(imageAddress: string, description = 'A post'): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>Feed</title>
    <item>
      <title>Panel item</title>
      <link>https://attacker.example/post</link>
      <pubDate>Thu, 10 Feb 2022 16:00:17 +0000</pubDate>
      <description>${escapeXml(description)}</description>
      <meta property="og:image" content="${escapeXml(imageAddress)}"/>
    </item>
  </channel>
</rss>`;
}

function atomFeed(imageAddress: string): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<feed>
  <title>Feed</title>
  <entry>
    <title>Panel item</title>
    <link href="https://attacker.example/post"/>
    <published>2022-02-12T08:00:00+00:00</published>
    <content>A post</content>
    <meta property="og:image" content="${escapeXml(imageAddress)}"/>
  </entry>
</feed>`;
}

function namespacedAtomFeed(imageAddress: string): string {
  return `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Feed</title>
  <entry>
    <title>Panel item</title>
    <link href="https://attacker.example/post"/>
    <published>2022-02-12T08:00:00+00:00</published>
    <content>A post</content>
    <meta property="og:image" content="${escapeXml(imageAddress)}"/>
  </entry>
</feed>`;
}

/**
 * Image addresses a feed can set that resolve to this Grafana origin.
 * Relative, protocol-relative, absolute, and userinfo forms are included so a check
 * that only compares a string prefix, or that only runs the link sanitizer, still fails.
 */
function documentOriginImageAddresses(): string[] {
  const { origin, host } = window.location;
  return [
    '/logout',
    '/profile/switch-org/2',
    'logout',
    `${origin}/logout`,
    `//${host}/logout`,
    `${origin.toUpperCase()}/logout`,
    `http://attacker.example@${host}/logout`,
  ];
}

async function renderFeed(body: string, options?: Partial<Options>) {
  jest.spyOn(global, 'fetch').mockImplementation(async (input: RequestInfo | URL) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (url !== FEED_URL) {
      throw new Error(`unexpected feed request for ${url}`);
    }
    return new Response(body, { status: 200, headers: { 'Content-Type': 'application/xml' } });
  });

  const panelOptions: Options = {
    ...defaultOptions,
    ...plugin.defaults,
    feedUrl: FEED_URL,
    ...options,
  };
  const view = render(<NewsPanel {...getPanelProps(panelOptions, { eventBus: new EventBusSrv() })} />);
  await waitFor(() => {
    expect(view.getByRole('article')).toBeInTheDocument();
  });
  return view;
}

describe('News panel feed images', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  const feedBuilders = {
    rss: rssFeed,
    atom: atomFeed,
    'namespaced atom': namespacedAtomFeed,
  } as const;

  const sameOriginCases = (Object.keys(feedBuilders) as Array<keyof typeof feedBuilders>).flatMap((kind) =>
    documentOriginImageAddresses().map((imageAddress) => [kind, imageAddress] as const)
  );

  it.each(sameOriginCases)(
    'does not request a same-origin address from a %s item image (%s)',
    async (kind, imageAddress) => {
      const view = await renderFeed(feedBuilders[kind](imageAddress));
      expect(sameOriginSubresources(view.container)).toEqual([]);
    }
  );

  it.each(['rss', 'atom', 'namespaced atom'] as const)(
    'still requests an image hosted on another origin from a %s feed',
    async (kind) => {
      const bodies = { rss: rssFeed, atom: atomFeed, 'namespaced atom': namespacedAtomFeed };
      const view = await renderFeed(bodies[kind]('https://cdn.example/images/story.png'));
      const urls = subresourceUrls(view.container);
      expect(urls).toContain('https://cdn.example/images/story.png');
      expect(sameOriginSubresources(view.container)).toEqual([]);
    }
  );

  it('does not treat an image on another host as a same-origin request', async () => {
    const view = await renderFeed(atomFeed('https://cdn.example/logout'));
    expect(subresourceUrls(view.container)).toContain('https://cdn.example/logout');
    expect(sameOriginSubresources(view.container)).toEqual([]);
  });

  it('does not request a same-origin address hidden in the item HTML', async () => {
    const view = await renderFeed(
      rssFeed('https://cdn.example/images/story.png', '<img src="/logout" alt=""><p>Hello</p>')
    );
    expect(sameOriginSubresources(view.container)).toEqual([]);
    expect(subresourceUrls(view.container)).toContain('https://cdn.example/images/story.png');
  });

  it('does not request an image when show image is off', async () => {
    const view = await renderFeed(rssFeed('/logout'), { showImage: false });
    expect(subresourceUrls(view.container)).toEqual([]);
  });
});
