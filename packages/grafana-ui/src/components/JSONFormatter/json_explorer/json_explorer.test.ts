import { JsonExplorer } from './json_explorer';

describe('JsonExplorer', () => {
  const sameHostUrls = [
    `${window.location.origin}/logout`,
    `${window.location.origin}/profile/switch-org/2?orgId=2`,
    'http:/logout',
  ];

  function buildTree(json: object) {
    return new JsonExplorer(json, Infinity, { animateOpen: false, animateClose: false }).render();
  }

  it('renders strings with links to other hosts as links', () => {
    const root = buildTree({ docs: 'https://example.com/docs' });

    const links = root.querySelectorAll('a.json-formatter-url');
    expect(links).toHaveLength(1);
    expect(links[0]).toHaveAttribute('href', 'https://example.com/docs');
    expect(links[0]).toHaveTextContent('"https://example.com/docs"');
  });

  it('renders addresses on the current host as plain text', () => {
    const root = buildTree({ values: sameHostUrls });

    expect(root.querySelectorAll('a[href]')).toHaveLength(0);
    for (const url of sameHostUrls) {
      expect(root).toHaveTextContent(`"${url}"`);
    }
  });
});
