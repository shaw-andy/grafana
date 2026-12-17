import { renderNotebookMarkdown } from './notebookMarkdown';

function parse(html: string) {
  return new DOMParser().parseFromString(html, 'text/html');
}

function resourceRequests(html: string): string[] {
  const doc = parse(html);
  const found: string[] = [];
  doc
    .querySelectorAll(
      'img, picture, source, track, audio, video, iframe, embed, object, link, style, svg, meta, base, input[type="image"]'
    )
    .forEach((el) => {
      found.push(el.tagName.toLowerCase());
    });
  doc.querySelectorAll('[src], [srcset], [poster], [style], [background], [data]').forEach((el) => {
    found.push(`${el.tagName.toLowerCase()} attribute`);
  });
  return found;
}

describe('renderNotebookMarkdown', () => {
  it.each([
    ['markdown image to logout', '![x](/logout)'],
    ['markdown image to organization switch', '![x](/profile/switch-org/2)'],
    ['protocol-relative markdown image', '![x](//grafana.example/logout)'],
    ['parent-relative markdown image', '![x](../logout)'],
    ['reference-style markdown image', '![x][logout]\n\n[logout]: /logout'],
    ['image on another host, which could redirect back', '![x](https://cdn.example/pic.png)'],
    ['absolute same-origin image', `<img alt="x" src="${window.location.origin}/logout">`],
    ['subpath image', '<img alt="x" src="/grafana/logout">'],
    ['image with uppercase tag', '<IMG SRC="/logout">'],
    ['image srcset', '<img alt="x" srcset="/logout 1x">'],
    ['audio', '<audio src="/logout"></audio>'],
    ['audio source', '<audio><source src="/logout"></audio>'],
    ['video', '<video src="/profile/switch-org/2"></video>'],
    ['video poster', '<video poster="/logout"></video>'],
    ['iframe', '<iframe src="/logout"></iframe>'],
    ['inline background image', '<span style="background-image: url(/logout)">x</span>'],
    ['escaped inline background image', '<div style="background:u\\72l(/logout)">x</div>'],
    ['list style image', '<ul style="list-style-image: url(/profile/switch-org/2)"><li>x</li></ul>'],
    ['border image', '<p style="border-image: url(/logout) 30">x</p>'],
    ['table background', '<table background="/logout"><tr><td>x</td></tr></table>'],
    ['image input', '<input type="image" src="/logout">'],
    ['object', '<object data="/logout"></object>'],
    ['meta refresh', '<meta http-equiv="refresh" content="0;url=/logout">'],
    ['link prefetch', '<link rel="prefetch" href="/logout">'],
    ['svg image', '<svg><image href="/logout"></image></svg>'],
  ])('does not make the reader request a %s', (_name, input) => {
    expect(resourceRequests(renderNotebookMarkdown(input))).toEqual([]);
  });

  it('keeps ordinary markdown, links and task lists', () => {
    const doc = parse(
      renderNotebookMarkdown(
        '# Title\n\nSome **bold** text and a [link](https://grafana.com).\n\n- [x] done\n- [ ] todo'
      )
    );

    expect(doc.querySelector('h1')?.textContent).toBe('Title');
    expect(doc.querySelector('strong')?.textContent).toBe('bold');
    expect(doc.querySelector('a')?.getAttribute('href')).toBe('https://grafana.com');
    expect(doc.querySelectorAll('input[type="checkbox"]')).toHaveLength(2);
  });

  it('still strips script', () => {
    expect(renderNotebookMarkdown('<script>alert(1)</script>')).not.toContain('<script');
  });

  it('renders nothing for empty text', () => {
    expect(renderNotebookMarkdown('')).toBe('');
    expect(renderNotebookMarkdown(undefined)).toBe('');
  });
});
