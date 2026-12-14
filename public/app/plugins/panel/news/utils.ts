import { FieldType, type DataFrame, dateTime, textUtil } from '@grafana/data';
import { config } from '@grafana/runtime';

import { type Feed } from './types';

// Trailing dots are dropped so "host." and "host" compare as the same server.
function normalizedOrigin(url: URL): string {
  return `${url.protocol}//${url.hostname.replace(/\.+$/, '')}:${url.port}`;
}

function originOf(url: string | undefined): string | undefined {
  if (!url) {
    return undefined;
  }
  try {
    return normalizedOrigin(new URL(url, window.location.href));
  } catch {
    return undefined;
  }
}

/**
 * Feed images are loaded by the viewer's browser with their Grafana session cookie, so an image
 * address pointing at Grafana itself would let a feed trigger state-changing GET requests (e.g. logout).
 * Only http(s) images on another origin are allowed; the normalized URL that was checked is returned.
 */
export function getExternalImageUrl(imageUrl: string | null | undefined): string | undefined {
  if (!imageUrl) {
    return undefined;
  }

  const sanitized = textUtil.sanitizeUrl(imageUrl);
  let parsed: URL;
  try {
    parsed = new URL(sanitized, window.location.href);
  } catch {
    return undefined;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return undefined;
  }

  const grafanaOrigins = [originOf(window.location.href), originOf(config.appUrl)];
  if (grafanaOrigins.includes(normalizedOrigin(parsed))) {
    return undefined;
  }

  return parsed.href;
}

export function feedToDataFrame(feed: Feed): DataFrame {
  const date: number[] = [];
  const title: string[] = [];
  const link: string[] = [];
  const content: string[] = [];
  const ogImage: Array<string | undefined | null> = [];

  for (const item of feed.items) {
    const val = dateTime(item.pubDate);

    try {
      date.push(val.valueOf());
      title.push(item.title);
      link.push(item.link);
      ogImage.push(item.ogImage);

      if (item.content) {
        const body = item.content.replace(/<\/?[^>]+(>|$)/g, '');
        content.push(body);
      }
    } catch (err) {
      console.warn('Error reading news item:', err, item);
    }
  }

  return {
    fields: [
      { name: 'date', type: FieldType.time, config: { displayName: 'Date' }, values: date },
      { name: 'title', type: FieldType.string, config: {}, values: title },
      { name: 'link', type: FieldType.string, config: {}, values: link },
      { name: 'content', type: FieldType.string, config: {}, values: content },
      { name: 'ogImage', type: FieldType.string, config: {}, values: ogImage },
    ],
    length: date.length,
  };
}
