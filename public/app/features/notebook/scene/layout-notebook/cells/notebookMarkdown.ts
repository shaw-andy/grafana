import DOMPurify from 'dompurify';

import { renderTextPanelMarkdown } from '@grafana/data';

// A notebook is written by one user and read by others, so its rendered markdown must not make the
// reader's browser fetch anything on its own. Any image, media, frame, or CSS url() aimed at this
// server is sent with the reader's session cookie (e.g. logout or org switch). Addresses on other
// hosts are dropped as well, because they can redirect back to this server.
const RESOURCE_LOADING_TAGS = [
  'img',
  'picture',
  'source',
  'track',
  'audio',
  'video',
  'iframe',
  'frame',
  'frameset',
  'embed',
  'object',
  'image',
  'feimage',
  'link',
  'style',
  'svg',
  'math',
];

const RESOURCE_LOADING_ATTRS = ['style', 'src', 'srcset', 'poster', 'background', 'data', 'ping', 'xlink:href'];

export function renderNotebookMarkdown(text?: string): string {
  const html = renderTextPanelMarkdown(text);
  if (!html) {
    return html;
  }

  return DOMPurify.sanitize(html, {
    USE_PROFILES: { html: true },
    FORBID_TAGS: RESOURCE_LOADING_TAGS,
    FORBID_ATTR: RESOURCE_LOADING_ATTRS,
    ADD_ATTR: ['target'],
  });
}
