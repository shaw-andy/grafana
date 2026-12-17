import {
  NOTEBOOK_PAGE,
  NOTEBOOK_SUBPATH_PAGE,
  sessionStateChangingMedia,
} from '../../../../public/test/notebookSessionMedia';

import { renderMarkdown, renderTextPanelMarkdown } from './markdown';
import { sanitizeTextPanelContent } from './sanitize';

describe('Markdown wrapper', () => {
  it('should be able to handle undefined value', () => {
    const str = renderMarkdown(undefined);
    expect(str).toBe('');
  });

  it('should sanitize by default', () => {
    const str = renderMarkdown('<script>alert()</script>');
    expect(str).toBe('&lt;script&gt;alert()&lt;/script&gt;');
  });

  it('should only escape (and not remove) code blocks inside markdown', () => {
    const inlineCodeBlock = renderMarkdown('This is a piece of code block: `<script>alert()</script>`');
    expect(inlineCodeBlock.trim()).toBe(
      '<p>This is a piece of code block: <code>&lt;script&gt;alert()&lt;/script&gt;</code></p>'
    );

    const multilineCodeBlock = renderMarkdown('This is a piece of code block: ```<script>alert()</script>```');
    expect(multilineCodeBlock.trim()).toBe(
      '<p>This is a piece of code block: <code>&lt;script&gt;alert()&lt;/script&gt;</code></p>'
    );
  });

  it('should allow markdown todo checkbox inputs', () => {
    const str = renderTextPanelMarkdown(`- [ ] unchecked
- [x] checked`);
    expect(str).toMatch(/<input disabled(="")? type="checkbox">/);
    expect(str).toMatch(/<input checked(="")? disabled(="")? type="checkbox">/);
  });

  it('should sanitize arbitrary input elements', () => {
    const str = renderTextPanelMarkdown(`<input>
      <input type="text">
      <input disabled="" type="radio">
      <input disabled="" type="checkbox" class="some-class">
      <input checked="" disabled="" type="checkbox" class="some-class">`);
    expect(str).not.toMatch(/<input/);
  });

  it('should sanitize content in text panel by default', () => {
    const str = renderTextPanelMarkdown('<script>alert()</script>');
    expect(str).toBe('&lt;script&gt;alert()&lt;/script&gt;');
  });
});

describe('notebook markdown media requests', () => {
  const renderedBy = (input: string) => ({
    renderTextPanelMarkdown: renderTextPanelMarkdown(input),
    sanitizeTextPanelContent: sanitizeTextPanelContent(input),
  });

  // Raw HTML is what the notebook cell sanitizes. Markdown image syntax is only
  // turned into an element by the markdown renderer the cell calls.
  const htmlCases: Array<[string, string, string]> = [
    ['image to logout', '<img alt="x" src="/logout">', NOTEBOOK_PAGE],
    ['image to organization switch', '<img alt="x" src="/profile/switch-org/2">', NOTEBOOK_PAGE],
    ['audio to logout', '<audio src="/logout"></audio>', NOTEBOOK_PAGE],
    ['video to organization switch', '<video src="/profile/switch-org/2"></video>', NOTEBOOK_PAGE],
    ['video poster to logout', '<video poster="/logout"></video>', NOTEBOOK_PAGE],
    ['protocol-relative logout', '<img alt="x" src="//grafana.example/logout">', NOTEBOOK_PAGE],
    ['parent-relative logout', '<img alt="x" src="../logout">', NOTEBOOK_PAGE],
    ['absolute same-origin logout', '<img alt="x" src="https://grafana.example/logout">', NOTEBOOK_PAGE],
    ['subpath logout', '<img alt="x" src="/grafana/logout">', NOTEBOOK_SUBPATH_PAGE],
    ['subpath organization switch', '<img alt="x" src="/grafana/profile/switch-org/2">', NOTEBOOK_SUBPATH_PAGE],
  ];

  it.each(htmlCases)('does not keep a credentialed %s', (_name, input, page) => {
    for (const html of Object.values(renderedBy(input))) {
      expect(sessionStateChangingMedia(html, page)).toEqual([]);
    }
  });

  it.each([
    ['markdown image to logout', '![x](/logout)', NOTEBOOK_PAGE],
    ['markdown image to organization switch', '![x](/profile/switch-org/2)', NOTEBOOK_PAGE],
    ['markdown image to a protocol-relative logout', '![x](//grafana.example/logout)', NOTEBOOK_PAGE],
    ['markdown image one level above the notebook', '![x](../logout)', NOTEBOOK_PAGE],
  ])('does not keep a credentialed %s', (_name, input, page) => {
    expect(sessionStateChangingMedia(renderTextPanelMarkdown(input), page)).toEqual([]);
  });

  it('still treats an image on another host as not a session request', () => {
    const html = renderTextPanelMarkdown('![x](https://cdn.example/pic.png)');
    expect(sessionStateChangingMedia(html, NOTEBOOK_PAGE)).toEqual([]);
  });
});
