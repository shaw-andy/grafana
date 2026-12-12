import { render, waitFor } from '@testing-library/react';
import { type ReactElement } from 'react';

import {
  createDataFrame,
  FieldType,
  getDisplayProcessor,
  MappingType,
  type PanelData,
  createTheme,
  textUtil,
} from '@grafana/data';
import { ResourceDimensionMode } from '@grafana/schema';
import { iconItem, type IconConfig } from 'app/features/canvas/elements/icon';
import { type DimensionContext } from 'app/features/dimensions/context';
import { getResourceDimensionFromData } from 'app/features/dimensions/utils';

import { cacheStore } from 'react-inlinesvg';

import { SanitizedSVG } from './SanitizedSVG';

const theme = createTheme();

interface SvgSource {
  src: string;
  raw: string;
  marker: string;
}

function svgDocument(marker: string, extraBytes = 128): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><title>${marker}</title><circle cx="12" cy="12" r="10"/><!--${'x'.repeat(extraBytes)}--></svg>`;
}

function styledSvgDocument(marker: string): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><title>${marker}</title><style type="text/css">.st0{fill:#112233;}</style><circle cx="12" cy="12" r="10" class="st0"/><!--${marker}--></svg>`;
}

function httpSources(label: string, count: number, extraBytes = 128): SvgSource[] {
  return Array.from({ length: count }, (_, index) => {
    const marker = `${label}-${index}`;
    const raw = svgDocument(marker, index === 0 ? Math.max(extraBytes, 48 * 1024) : extraBytes);
    return {
      marker,
      raw,
      src: `https://icons.example/${label}/${index}.svg`,
    };
  });
}

function installFetch(sources: SvgSource[]) {
  const bodies = new Map(sources.map((source) => [source.src, source.raw]));
  const fetchSvg: typeof fetch = async (input) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const body = bodies.get(url);
    if (body === undefined) {
      return new Response('missing', { status: 404, headers: { 'content-type': 'text/plain' } });
    }
    // react-inlinesvg rejects anything other than image/svg+xml or text/plain.
    return new Response(body, { status: 200, headers: { 'content-type': 'image/svg+xml' } });
  };
  window.fetch = fetchSvg;
}

function sanitizerCallsFor(raw: string): number {
  const spy = textUtil.sanitizeSVGContent as unknown as jest.Mock;
  return spy.mock.calls.filter((args) => args[0] === raw).length;
}

function dimensionContext(data: PanelData): DimensionContext {
  return {
    getColor: () => ({ value: () => '#111111', get: () => '#111111' }),
    getScale: () => {
      throw new Error('scale is not used by the icon element');
    },
    getScalar: () => {
      throw new Error('scalar is not used by the icon element');
    },
    getText: () => {
      throw new Error('text is not used by the icon element');
    },
    getDirection: () => {
      throw new Error('direction is not used by the icon element');
    },
    getResource: (resource) => getResourceDimensionFromData(data, resource),
    getPanelData: () => data,
  };
}

function panelDataForField(value: string): PanelData {
  const frame = createDataFrame({
    fields: [{ name: 'icon', type: FieldType.string, values: [value], config: {} }],
  });
  frame.fields[0].display = getDisplayProcessor({ field: frame.fields[0], theme });
  return { series: [frame] } as PanelData;
}

function iconElement(mode: ResourceDimensionMode, value: string): ReactElement {
  const data = panelDataForField(value);
  const config: IconConfig = {
    path: mode === ResourceDimensionMode.Fixed ? { mode, fixed: value, field: '' } : { mode, field: 'icon', fixed: '' },
    fill: { fixed: '#111111' },
  };
  const prepared = iconItem.prepareData!(dimensionContext(data), {
    name: 'Icon',
    type: 'icon',
    config,
  });
  if (prepared.path !== value) {
    throw new Error(`icon source was rewritten from the editor-controlled value to ${prepared.path}`);
  }
  const Display = iconItem.display;
  return <Display config={config} data={prepared} />;
}

async function showUntilPainted(element: ReactElement, marker: string, view?: ReturnType<typeof render>) {
  const rendered = view ? (view.rerender(element), view) : render(element);
  await waitFor(() => {
    expect(rendered.container.querySelector('svg title')?.textContent).toBe(marker);
  });
  return rendered;
}

/**
 * Documents the viewer is no longer showing must not stay in the session.
 * The current icon may still be cached. Remembering every earlier body is the leak.
 */
function expectEarlierDocumentsReleased(sources: SvgSource[], rawFor: (source: SvgSource) => string) {
  const earlier = sources.slice(0, -1);
  for (const source of earlier) {
    if (source.src.startsWith('https://')) {
      expect(cacheStore.getContent(source.src)).not.toBe(rawFor(source));
    }
  }
}

async function expectEarlierDocumentsResanitized(sources: SvgSource[], show: (source: SvgSource) => Promise<void>) {
  for (const source of sources.slice(0, -1)) {
    const before = sanitizerCallsFor(source.raw);
    await show(source);
    expect(sanitizerCallsFor(source.raw)).toBeGreaterThan(before);
  }
}

describe('SVG session cache', () => {
  beforeEach(() => {
    jest.spyOn(textUtil, 'sanitizeSVGContent');
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('does not keep every SVG body fetched for a canvas icon when the field changes', async () => {
    const sources = httpSources('field-refresh', 4);
    installFetch(sources);
    const view = await showUntilPainted(iconElement(ResourceDimensionMode.Field, sources[0].src), sources[0].marker);
    expect(sanitizerCallsFor(sources[0].raw)).toBeGreaterThan(0);

    for (const source of sources.slice(1)) {
      await showUntilPainted(iconElement(ResourceDimensionMode.Field, source.src), source.marker, view);
    }

    expectEarlierDocumentsReleased(sources, (source) => source.raw);
    await expectEarlierDocumentsResanitized(sources, async (source) => {
      await showUntilPainted(iconElement(ResourceDimensionMode.Field, source.src), source.marker, view);
    });
    view.unmount();
  });

  it('does not keep a fixed icon address cached after the viewer leaves the dashboard', async () => {
    const sources = httpSources('fixed-leave', 3);
    installFetch(sources);

    for (const source of sources) {
      const view = await showUntilPainted(iconElement(ResourceDimensionMode.Fixed, source.src), source.marker);
      expect(sanitizerCallsFor(source.raw)).toBeGreaterThan(0);
      view.unmount();
    }

    for (const source of sources) {
      expect(cacheStore.getContent(source.src)).not.toBe(source.raw);
    }
    const beforeRevisit = sanitizerCallsFor(sources[0].raw);
    const revisit = await showUntilPainted(iconElement(ResourceDimensionMode.Fixed, sources[0].src), sources[0].marker);
    expect(sanitizerCallsFor(sources[0].raw)).toBeGreaterThan(beforeRevisit);
    revisit.unmount();
  });

  it('does not keep inline SVG field values cached after the icon is replaced', async () => {
    const sources: SvgSource[] = ['inline-a', 'inline-b', 'inline-c'].map((marker) => {
      const raw = svgDocument(marker, marker === 'inline-a' ? 48 * 1024 : 256);
      return { marker, raw, src: raw };
    });
    const view = await showUntilPainted(iconElement(ResourceDimensionMode.Field, sources[0].src), sources[0].marker);
    expect(sanitizerCallsFor(sources[0].raw)).toBeGreaterThan(0);

    for (const source of sources.slice(1)) {
      await showUntilPainted(iconElement(ResourceDimensionMode.Field, source.src), source.marker, view);
    }

    await expectEarlierDocumentsResanitized(sources, async (source) => {
      await showUntilPainted(iconElement(ResourceDimensionMode.Field, source.src), source.marker, view);
    });
    view.unmount();
  });

  it('does not keep mapped icon URLs cached for the session', async () => {
    const mapped = httpSources('mapped', 3, 1024);
    installFetch(mapped);

    const showMapped = async (source: SvgSource, view?: ReturnType<typeof render>) => {
      const data = panelDataForField(source.src);
      const config: IconConfig = {
        path: { mode: ResourceDimensionMode.Mapping, field: 'icon', fixed: '' },
        fill: { fixed: '#111111' },
      };
      const prepared = iconItem.prepareData!(dimensionContext(data), { name: 'Icon', type: 'icon', config });
      expect(prepared.path).toBe(source.src);
      const Display = iconItem.display;
      return showUntilPainted(<Display config={config} data={prepared} />, source.marker, view);
    };

    let view = await showMapped(mapped[0]);
    for (const source of mapped.slice(1)) {
      view = await showMapped(source, view);
    }
    expectEarlierDocumentsReleased(mapped, (source) => source.raw);
    await expectEarlierDocumentsResanitized(mapped, async (source) => {
      view = await showMapped(source, view);
    });
    view.unmount();
  });

  it('does not keep a value-mapping icon cached after the viewer leaves it', async () => {
    const iconUrl = 'https://icons.example/value-map/status.svg';
    const raw = svgDocument('value-map', 4096);
    installFetch([{ src: iconUrl, raw, marker: 'value-map' }]);
    const frame = createDataFrame({
      fields: [
        {
          name: 'icon',
          type: FieldType.string,
          values: ['down'],
          config: {
            mappings: [
              {
                type: MappingType.ValueToText,
                options: { down: { text: 'Down', icon: iconUrl } },
              },
            ],
          },
        },
      ],
    });
    frame.fields[0].display = getDisplayProcessor({ field: frame.fields[0], theme });
    const config: IconConfig = {
      path: { mode: ResourceDimensionMode.Field, field: 'icon', fixed: '' },
      fill: { fixed: '#111111' },
    };
    const prepared = iconItem.prepareData!(dimensionContext({ series: [frame] } as PanelData), {
      name: 'Icon',
      type: 'icon',
      config,
    });
    expect(prepared.path).toBe(iconUrl);
    const Display = iconItem.display;
    const mappedView = await showUntilPainted(<Display config={config} data={prepared} />, 'value-map');
    expect(sanitizerCallsFor(raw)).toBeGreaterThan(0);
    mappedView.unmount();
    expect(cacheStore.getContent(iconUrl)).not.toBe(raw);

    const beforeRevisit = sanitizerCallsFor(raw);
    const again = await showUntilPainted(<Display config={config} data={prepared} />, 'value-map');
    expect(sanitizerCallsFor(raw)).toBeGreaterThan(beforeRevisit);
    again.unmount();
  });

  it('does not keep documents sanitized with style cleanup after the icon changes', async () => {
    const sources: SvgSource[] = ['style-a', 'style-b', 'style-c'].map((marker, index) => {
      const raw = styledSvgDocument(marker);
      return { marker, raw, src: `https://icons.example/styled/${index}.svg` };
    });
    installFetch(sources);
    const view = await showUntilPainted(<SanitizedSVG src={sources[0].src} cleanStyle />, sources[0].marker);
    expect(sanitizerCallsFor(sources[0].raw)).toBeGreaterThan(0);
    for (const source of sources.slice(1)) {
      await showUntilPainted(<SanitizedSVG src={source.src} cleanStyle />, source.marker, view);
    }
    expectEarlierDocumentsReleased(sources, (source) => source.raw);
    await expectEarlierDocumentsResanitized(sources, async (source) => {
      await showUntilPainted(<SanitizedSVG src={source.src} cleanStyle />, source.marker, view);
    });
    view.unmount();
  });
});
