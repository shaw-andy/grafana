export const DEFAULT_FEED_URL = 'https://grafana.com/blog/news.xml';

// Feeds are fetched and parsed in the viewer's browser from a URL anyone with edit
// rights can set, so both the download and the rendered item count must be bounded.
export const MAX_FEED_BYTES = 2 * 1024 * 1024;
export const MAX_FEED_ITEMS = 100;
