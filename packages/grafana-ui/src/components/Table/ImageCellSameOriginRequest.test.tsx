import { type ComponentType, type ReactElement } from 'react';
import { render } from '@testing-library/react';

import { applyFieldOverrides, createTheme, FieldType, toDataFrame } from '@grafana/data';
import { mockClientSize } from '@grafana/test-utils';

import { type TableStyles } from './TableRT/styles';
import { TableNG } from './TableNG/TableNG';
import { TableCellDisplayMode } from './types';
import { getColumns } from './utils';

// The dashboard URL the browser resolves relative image addresses against.
const DASHBOARD_PATH = '/d/uid/slug';

// GET routes that change the caller's session when the browser fetches them with the session cookie.
const SESSION_CHANGING_PATH = /^\/logout\/?$|^\/profile\/switch-org\/[^/]+\/?$/;

beforeAll(() => {
  mockClientSize({ width: 800, height: 600 });
});

beforeEach(() => {
  window.history.pushState({}, '', DASHBOARD_PATH);
});

function withFieldOverrides(frame: ReturnType<typeof toDataFrame>) {
  return applyFieldOverrides({
    data: [frame],
    fieldConfig: { defaults: {}, overrides: [] },
    replaceVariables: (value) => value,
    timeZone: 'utc',
    theme: createTheme(),
  })[0];
}

function imageFrame(cellValue: string, cellConfig: Record<string, unknown>) {
  return withFieldOverrides(
    toDataFrame({
      name: 'Images',
      fields: [
        {
          name: 'Picture',
          type: FieldType.string,
          values: [cellValue],
          config: { custom: cellConfig },
        },
      ],
    })
  );
}

function resolvesToSessionChangingRoute(raw: string): boolean {
  let url: URL;
  try {
    url = new URL(raw, window.location.href);
  } catch {
    return false;
  }
  if (url.origin !== window.location.origin) {
    return false;
  }
  return SESSION_CHANGING_PATH.test(url.pathname);
}

/**
 * Addresses the browser would fetch while painting the table, before any click.
 * Image addresses are read back from the DOM property so resolution matches the document URL.
 */
function subresourceRequestUrls(container: ParentNode): string[] {
  const urls: string[] = [];
  container.querySelectorAll('img, video, audio, source, iframe, embed, object, track, image, use').forEach((el) => {
    if (el instanceof HTMLImageElement && el.getAttribute('src') != null) {
      urls.push(el.src);
    }
    for (const name of ['src', 'srcset', 'poster', 'data', 'href']) {
      if (el instanceof HTMLImageElement && name === 'src') {
        continue;
      }
      const raw = el.getAttribute(name);
      if (raw == null || raw === '') {
        continue;
      }
      if (name === 'srcset') {
        for (const part of raw.split(',')) {
          const candidate = part.trim().split(/\s+/)[0];
          if (candidate) {
            urls.push(new URL(candidate, window.location.href).href);
          }
        }
        continue;
      }
      urls.push(new URL(raw, window.location.href).href);
    }
  });

  container.querySelectorAll<HTMLElement>('[style]').forEach((el) => {
    const style = el.getAttribute('style') ?? '';
    const re = /url\(\s*(['"]?)(.*?)\1\s*\)/g;
    for (let match = re.exec(style); match != null; match = re.exec(style)) {
      urls.push(new URL(match[2], window.location.href).href);
    }
  });

  return urls;
}

function renderAndCollect(ui: ReactElement) {
  const assigned: string[] = [];
  const desc = Object.getOwnPropertyDescriptor(HTMLImageElement.prototype, 'src');
  const canWrap = desc?.set != null && desc.configurable;
  if (canWrap) {
    Object.defineProperty(HTMLImageElement.prototype, 'src', {
      configurable: true,
      enumerable: desc.enumerable,
      get: desc.get,
      set(value: string) {
        assigned.push(String(value));
        desc.set!.call(this, value);
      },
    });
  }

  try {
    const view = render(ui);
    const urls = [
      ...assigned.map((value) => new URL(value, window.location.href).href),
      ...subresourceRequestUrls(view.container),
    ];
    return { ...view, urls };
  } finally {
    if (canWrap && desc) {
      Object.defineProperty(HTMLImageElement.prototype, 'src', desc);
    }
  }
}

function expectNoSessionChangingFetch(urls: string[]) {
  expect(urls.filter(resolvesToSessionChangingRoute)).toEqual([]);
}

function renderLegacyImageCell(cellValue: string) {
  const frame = imageFrame(cellValue, { cellOptions: { type: TableCellDisplayMode.Image } });
  const columns = getColumns(frame, 800, 150, false);
  const Cell = columns[0].Cell as ComponentType<{
    cell: { value: unknown };
    field: (typeof frame.fields)[number];
    tableStyles: TableStyles;
    row: { index: number };
    cellProps: Record<string, unknown>;
    frame: typeof frame;
  }>;
  const tableStyles = {
    cellHeight: 36,
    imageCell: 'image-cell',
    cellContainer: 'cell-container',
  } as TableStyles;

  return renderAndCollect(
    <Cell
      cell={{ value: frame.fields[0].values[0] }}
      field={frame.fields[0]}
      tableStyles={tableStyles}
      row={{ index: 0 }}
      cellProps={{ style: {} }}
      frame={frame}
    />
  );
}

const sessionChangingValues = [
  '/logout',
  '/logout?continue=1',
  '/logout/',
  '../../logout',
  '/profile/switch-org/2',
];

function sameOriginLogout(): string {
  return `${window.location.origin}/logout`;
}

function protocolRelativeLogout(): string {
  return `//${window.location.host}/logout`;
}

describe('table image cells do not fetch same-origin session routes', () => {
  describe('TableNG cellOptions image', () => {
    it.each(sessionChangingValues)('does not request %s', (cellValue) => {
      const frame = imageFrame(cellValue, { cellOptions: { type: TableCellDisplayMode.Image } });
      const { urls } = renderAndCollect(<TableNG data={frame} width={800} height={600} />);
      expectNoSessionChangingFetch(urls);
    });

    it('does not request an absolute same-origin logout URL', () => {
      const frame = imageFrame(sameOriginLogout(), { cellOptions: { type: TableCellDisplayMode.Image } });
      const { urls } = renderAndCollect(<TableNG data={frame} width={800} height={600} />);
      expectNoSessionChangingFetch(urls);
    });

    it('does not request a protocol-relative logout URL', () => {
      const frame = imageFrame(protocolRelativeLogout(), { cellOptions: { type: TableCellDisplayMode.Image } });
      const { urls } = renderAndCollect(<TableNG data={frame} width={800} height={600} />);
      expectNoSessionChangingFetch(urls);
    });

    it('still requests an image hosted on another origin', () => {
      const frame = imageFrame('https://images.example/icon.png', {
        cellOptions: { type: TableCellDisplayMode.Image },
      });
      const { urls } = renderAndCollect(<TableNG data={frame} width={800} height={600} />);
      expect(urls).toContain('https://images.example/icon.png');
      expectNoSessionChangingFetch(urls);
    });
  });

  describe('TableNG legacy displayMode image', () => {
    it.each(sessionChangingValues)('does not request %s', (cellValue) => {
      const frame = imageFrame(cellValue, { displayMode: TableCellDisplayMode.Image });
      const { urls } = renderAndCollect(<TableNG data={frame} width={800} height={600} />);
      expectNoSessionChangingFetch(urls);
    });
  });

  describe('legacy table cellOptions image', () => {
    it.each(sessionChangingValues)('does not request %s', (cellValue) => {
      const { urls } = renderLegacyImageCell(cellValue);
      expectNoSessionChangingFetch(urls);
    });

    it('does not request an absolute same-origin logout URL', () => {
      const { urls } = renderLegacyImageCell(sameOriginLogout());
      expectNoSessionChangingFetch(urls);
    });

    it('does not request a protocol-relative logout URL', () => {
      const { urls } = renderLegacyImageCell(protocolRelativeLogout());
      expectNoSessionChangingFetch(urls);
    });

    it('still requests an image hosted on another origin', () => {
      const { urls } = renderLegacyImageCell('https://images.example/icon.png');
      expect(urls).toContain('https://images.example/icon.png');
      expectNoSessionChangingFetch(urls);
    });
  });
});
