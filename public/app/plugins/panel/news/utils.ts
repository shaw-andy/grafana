import { FieldType, type DataFrame, dateTime } from '@grafana/data';
import { config } from '@grafana/runtime';

import { type Feed } from './types';

function normalizeHostname(hostname: string): string {
  return hostname.toLowerCase().replace(/\.+$/, '');
}

function getGrafanaHostnames(): Set<string> {
  const hostnames = new Set([normalizeHostname(window.location.hostname)]);
  try {
    hostnames.add(normalizeHostname(new URL(config.appUrl).hostname));
  } catch {}
  return hostnames;
}

/**
 * Feed content is attacker-controllable, so its URLs must never resolve to Grafana itself:
 * a same-origin link or image could hit endpoints like /logout with the viewer's session.
 * Only absolute http(s) URLs on another host are allowed, and the parsed href is returned
 * so the value that was checked is exactly the value rendered.
 */
export function getExternalFeedUrl(raw: string | null | undefined): string | undefined {
  if (!raw) {
    return undefined;
  }

  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    return undefined;
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return undefined;
  }

  const hostname = normalizeHostname(url.hostname);
  if (!hostname || getGrafanaHostnames().has(hostname)) {
    return undefined;
  }

  return url.href;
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
