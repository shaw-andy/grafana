import fs from 'fs';

import { loadFeed } from './feed';

describe('loadFeed', () => {
  let fetchMock: jest.Mock;
  const originalFetch = global.fetch;

  beforeEach(() => {
    const rssFile = fs.readFileSync(`${__dirname}/fixtures/rss.xml`, 'utf8');
    fetchMock = jest.fn().mockResolvedValue({ text: () => Promise.resolve(rssFile) });
    global.fetch = fetchMock;
  });

  afterEach(() => {
    global.fetch = originalFetch;
  });

  it('fetches an external feed without sending credentials', async () => {
    const feed = await loadFeed('https://example.com/rss');

    expect(feed.items[0].title).toBe('A fake item');
    expect(fetchMock).toHaveBeenCalledWith('https://example.com/rss', { credentials: 'omit' });
  });

  it.each([
    ['relative path', '/logout'],
    ['relative path with query', '/logout?continue=/'],
    ['scheme-relative URL to this server', `//${window.location.host}/logout`],
    ['absolute URL to this server', `${window.location.origin}/profile/switch-org/2`],
    ['upper-case scheme to this server', `HTTP://${window.location.host}/logout`],
    ['non-http scheme', 'javascript:alert(1)'],
  ])('rejects a %s without fetching it', async (_, url) => {
    await expect(loadFeed(url)).rejects.toThrow();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
