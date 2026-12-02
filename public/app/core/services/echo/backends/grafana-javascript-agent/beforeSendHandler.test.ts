import { type TransportItem, TransportItemType } from '@grafana/faro-core';

import { beforeSendHandler } from './beforeSendHandler';

const getTransportationItem = (userAgent: string | undefined): TransportItem => ({
  meta: { browser: { userAgent } },
  payload: {},
  type: TransportItemType.LOG,
});

const CREDENTIAL = 'placeholder-token';
const PAGE_WITH_CREDENTIAL = `http://localhost:3000/d/abc?orgId=1&auth_token=${CREDENTIAL}&from=now-1h`;
const BROWSER_USER_AGENT =
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

describe('beforeSendHandler', () => {
  beforeEach(() => {
    jest.spyOn(console, 'warn').mockImplementation(() => {});
  });

  describe('auth_token redaction', () => {
    it('strips the query parameter from the page URL when the bot filter is off', () => {
      const item = getTransportationItem(BROWSER_USER_AGENT);
      item.meta.page = { url: PAGE_WITH_CREDENTIAL, id: 'page-1' };

      const result = beforeSendHandler(false, item);

      expect(result).not.toBeNull();
      expect(result?.type).toBe(TransportItemType.LOG);
      expect(JSON.stringify(result)).not.toContain(CREDENTIAL);
      expect(JSON.stringify(result)).not.toContain('auth_token');
      expect(result?.meta.page?.url).toContain('/d/abc');
      expect(result?.meta.page?.id).toBe('page-1');
    });

    it('strips the query parameter from the page URL for a normal browser when the bot filter is on', () => {
      const item = getTransportationItem(BROWSER_USER_AGENT);
      item.meta.page = { url: PAGE_WITH_CREDENTIAL };

      const result = beforeSendHandler(true, item);

      expect(result).not.toBeNull();
      expect(JSON.stringify(result)).not.toContain(CREDENTIAL);
      expect(result?.meta.page?.url).toContain('/d/abc');
    });

    it('strips the query parameter from a log context that carries the page address', () => {
      const item = getTransportationItem(BROWSER_USER_AGENT);
      item.meta.page = { url: PAGE_WITH_CREDENTIAL };
      item.payload = {
        message: 'browser crash detected',
        context: { crash_app_url: PAGE_WITH_CREDENTIAL },
      };

      const result = beforeSendHandler(false, item);

      expect(result).not.toBeNull();
      expect(result?.payload).toEqual(
        expect.objectContaining({
          message: 'browser crash detected',
        })
      );
      expect(JSON.stringify(result)).not.toContain(CREDENTIAL);
      expect(JSON.stringify(result)).not.toContain('auth_token');
    });

    it('strips the query parameter from an exception frame whose filename is the page address', () => {
      const item = getTransportationItem(BROWSER_USER_AGENT);
      item.type = TransportItemType.EXCEPTION;
      item.meta.page = { url: PAGE_WITH_CREDENTIAL };
      item.payload = {
        type: 'Error',
        value: 'panel failed',
        stacktrace: { frames: [{ filename: PAGE_WITH_CREDENTIAL, function: '?' }] },
      };

      const result = beforeSendHandler(false, item);

      expect(result).not.toBeNull();
      expect(result?.payload).toEqual(
        expect.objectContaining({
          value: 'panel failed',
        })
      );
      expect(JSON.stringify(result)).not.toContain(CREDENTIAL);
      expect(JSON.stringify(result)).not.toContain('auth_token');
    });
  });

  describe('when botFilterEnabled is false', () => {
    it('should return item', () => {
      const botUserAgent = 'Googlebot/2.1 (+http://www.google.com/bot.html)';
      const item = getTransportationItem(botUserAgent);
      expect(beforeSendHandler(false, item)).toBe(item);
    });
  });

  describe('when botFilterEnabled is true', () => {
    const userUserAgents = [
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36',
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
      'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15',
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0',
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:120.0) Gecko/20100101 Firefox/120.0',
    ];
    const invalidUserAgents = ['', ' ', undefined, null, 0, 1, {}, [], () => {}];
    const maliciousUserAgents = userUserAgents.map((ua) => ua + 'a'.repeat(600));

    it.each(userUserAgents)('should return item for bot user agent: %s', (userAgent) => {
      const item = getTransportationItem(userAgent);
      expect(beforeSendHandler(true, item)).toBe(item);
    });

    it.each([
      ...invalidUserAgents,
      ...maliciousUserAgents,
      'Googlebot/2.1 (+http://www.google.com/bot.html)',
      'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)',
      'Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp)',
      'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)',
      'Twitterbot/1.0',
      'Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)',
      'Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)',
      'Mozilla/5.0 (compatible; DuckDuckBot-Https/1.1; https://duckduckgo.com/duckduckbot)',
      'Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)',
      'Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)',
      'Mozilla/5.0 (compatible; NOTgooglebot/2.1)',
      'Mozilla/5.0 (compatible; googlebotbypass/2.1)',
      'Mozilla/5.0 (compatible; notbingbot/2.0; +http://www.bing.com/notbingbot.htm)',
    ])('should return null for bot user agent: %s', (userAgent) => {
      const item = getTransportationItem(userAgent as string);
      expect(beforeSendHandler(true, item)).toBe(null);
    });
  });
});
