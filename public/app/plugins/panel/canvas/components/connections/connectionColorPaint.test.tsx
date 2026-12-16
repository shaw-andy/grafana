import { render, waitFor } from '@testing-library/react';
import type { ComponentType } from 'react';

import { FieldColorModeId, FieldType, type PanelData, toDataFrame } from '@grafana/data';
import { ConnectionDirection, DirectionDimensionMode, ResourceDimensionMode } from '@grafana/schema';
import { ConnectionPath, type CanvasConnection, type CanvasElementItem } from 'app/features/canvas/element';
import { cloudItem } from 'app/features/canvas/elements/cloud';
import { ellipseItem } from 'app/features/canvas/elements/ellipse';
import { iconItem } from 'app/features/canvas/elements/icon';
import { parallelogramItem } from 'app/features/canvas/elements/parallelogram';
import { serverItem } from 'app/features/canvas/elements/server/server';
import { triangleItem } from 'app/features/canvas/elements/triangle';
import type { DimensionContext } from 'app/features/dimensions/context';
import {
  getColorDimensionFromData,
  getDirectionDimensionFromData,
  getResourceDimensionFromData,
  getScalarDimensionFromData,
  getScaleDimensionFromData,
  getTextDimensionFromData,
} from 'app/features/dimensions/utils';
import type { ElementState } from 'app/features/canvas/runtime/element';
import type { Scene } from 'app/features/canvas/runtime/scene';

import type { ConnectionState } from '../../types';
import { getConnections } from '../../utils';

import { ConnectionSVG } from './ConnectionSVG';
import { ConnectionSVG as ConnectionSVGPanZoom } from './ConnectionSVG2';

/**
 * A CSS paint the browser will request. Fragment references such as url(#marker)
 * stay inside the document and are not requests. Chrome issues a same-origin GET,
 * including the session cookie, for every other url() used as an SVG stroke or fill.
 */
function isFetchablePaint(value: string): boolean {
  return /url\s*\(\s*(['"])?(?!#)/i.test(value);
}

function fetchablePaints(root: ParentNode): string[] {
  const found: string[] = [];
  const consider = (value: string | null | undefined) => {
    if (value && isFetchablePaint(value)) {
      found.push(value);
    }
  };

  root.querySelectorAll<HTMLElement | SVGElement>('*').forEach((el) => {
    consider(el.getAttribute('stroke'));
    consider(el.getAttribute('fill'));
    consider(el.getAttribute('style'));
  });
  root.querySelectorAll('style').forEach((style) => consider(style.textContent));
  return found;
}

function stylesheetPaints(): string[] {
  const found: string[] = [];
  for (const sheet of document.styleSheets) {
    let rules: CSSRuleList;
    try {
      rules = sheet.cssRules;
    } catch {
      continue;
    }
    for (const rule of rules) {
      if (isFetchablePaint(rule.cssText)) {
        found.push(rule.cssText);
      }
    }
  }
  return found;
}

function paintsInDocument(): string[] {
  return [...fetchablePaints(document.body), ...fetchablePaints(document.head), ...stylesheetPaints()];
}

function connectionStroke(container: HTMLElement): string | null {
  const painted = [...container.querySelectorAll('line, path')].find((node) => {
    const marker = `${node.getAttribute('marker-end') ?? ''}${node.getAttribute('marker-start') ?? ''}`;
    return marker.includes('connectionHead');
  });
  return painted?.getAttribute('stroke') ?? null;
}

function connectionArrowFill(container: HTMLElement): string | null {
  const marker = [...container.querySelectorAll('marker')].find((node) => node.id.startsWith('connectionHead'));
  return marker?.querySelector('polygon')?.getAttribute('fill') ?? null;
}

const logoutFixed = { fixed: 'url(/logout)' };
const logoutQuoted = { fixed: 'url("/logout")' };
const logoutAbsolute = { fixed: 'url(http://127.0.0.1/logout)' };

function dimensionContext(scene: { data?: PanelData }): DimensionContext {
  return {
    getColor: (color) => getColorDimensionFromData(scene.data, color),
    getScale: (scale) => getScaleDimensionFromData(scene.data, scale),
    getScalar: (scalar) => getScalarDimensionFromData(scene.data, scalar),
    getText: (text) => getTextDimensionFromData(scene.data, text),
    getResource: (resource) => getResourceDimensionFromData(scene.data, resource),
    getDirection: (direction) => getDirectionDimensionFromData(scene.data, direction),
    getPanelData: () => scene.data,
  };
}

function rect(): DOMRect {
  return {
    x: 10,
    y: 20,
    left: 10,
    top: 20,
    width: 80,
    height: 40,
    right: 90,
    bottom: 60,
    toJSON: () => {},
  };
}

function element(name: string, connections: CanvasConnection[] = []): ElementState {
  const div = document.createElement('div');
  div.getBoundingClientRect = () => rect();
  div.style.width = '80px';
  div.style.height = '40px';
  const parent = document.createElement('div');
  parent.appendChild(div);

  return {
    getName: () => name,
    div,
    options: {
      name,
      type: 'rectangle',
      connections,
    },
    onChange: jest.fn(),
  } as unknown as ElementState;
}

function connectionScene(state: ConnectionState[], data?: PanelData): Scene {
  const holder: { data?: PanelData } = { data };
  const div = document.createElement('div');
  div.getBoundingClientRect = () => rect();
  const scene = {
    data,
    div,
    viewportDiv: div,
    scale: 1,
    isEditingEnabled: false,
    context: dimensionContext(holder),
    panel: {
      context: {
        instanceState: {
          selectedConnection: state[0],
        },
      },
    },
    connections: {
      state,
      select: jest.fn(),
      updateState: jest.fn(),
    },
    selecto: undefined,
    save: jest.fn(),
  };

  // getColor reads the scene's current data, including a field color set later.
  holder.data = scene.data;
  scene.context = dimensionContext(scene);
  return scene as unknown as Scene;
}

function connectionState(
  source: ElementState,
  target: ElementState,
  info: CanvasConnection,
  index: number
): ConnectionState {
  return {
    index,
    source,
    target,
    info,
    vertices: info.vertices,
    sourceOriginal: info.sourceOriginal ?? { x: 10, y: 20 },
    targetOriginal: info.targetOriginal ?? { x: 200, y: 80 },
  };
}

function renderConnections(scene: Scene, Renderer: ComponentType<{ scene: Scene } & Record<string, (el: never) => void>>) {
  return render(
    <Renderer
      scene={scene}
      setSVGRef={jest.fn()}
      setLineRef={jest.fn()}
      setSVGVertexRef={jest.fn()}
      setVertexPathRef={jest.fn()}
      setVertexRef={jest.fn()}
      setConnectionsSVGRef={jest.fn()}
    />
  );
}

describe('canvas connection colors are not fetched as SVG paint', () => {
  const renderers: Array<[string, typeof ConnectionSVG]> = [
    ['connection lines', ConnectionSVG],
    ['pan and zoom connection lines', ConnectionSVGPanZoom],
  ];

  it.each(renderers)('%s keep a hex color on the stroke and arrowhead', (_name, Renderer) => {
    const info: CanvasConnection = {
      source: { x: 0, y: 0 },
      target: { x: 1, y: 0 },
      path: ConnectionPath.Straight,
      color: { fixed: '#112233' },
      direction: { mode: DirectionDimensionMode.Fixed, fixed: ConnectionDirection.Forward },
      targetName: 'target',
    };
    const source = element('source', [info]);
    const target = element('target');
    const state = connectionState(source, target, info, 0);
    const scene = connectionScene([state]);

    const { container } = renderConnections(scene, Renderer);

    expect(connectionStroke(container)).toBe('#112233');
    expect(connectionArrowFill(container)).toBe('#112233');
    expect(paintsInDocument()).toEqual([]);
  });

  it.each(renderers)('%s keep rgb and rgba colors', (_name, Renderer) => {
    const colors = ['rgb(10, 20, 30)', 'rgba(10, 20, 30, 0.4)'];
    colors.forEach((fixed) => {
      const info: CanvasConnection = {
        source: { x: 0, y: 0 },
        target: { x: 1, y: 0 },
        path: ConnectionPath.Straight,
        color: { fixed },
        targetName: 'target',
      };
      const source = element('source', [info]);
      const target = element('target');
      const scene = connectionScene([connectionState(source, target, info, 0)]);
      const { container, unmount } = renderConnections(scene, Renderer);
      expect(connectionStroke(container)).toBe(fixed);
      expect(connectionArrowFill(container)).toBe(fixed);
      unmount();
    });
  });

  it.each(renderers)(
    '%s do not paint a saved connection color the browser would request',
    (_name, Renderer) => {
      const straight: CanvasConnection = {
        source: { x: 0, y: 0 },
        target: { x: 1, y: 0 },
        path: ConnectionPath.Straight,
        color: logoutFixed,
        targetName: 'target',
        sourceOriginal: { x: 10, y: 20 },
        targetOriginal: { x: 180, y: 90 },
      };
      const bent: CanvasConnection = {
        ...straight,
        color: logoutQuoted,
        vertices: [{ x: 0.5, y: 0.2 }],
      };
      const source = element('source', [straight, bent]);
      const target = element('target');
      const scene = connectionScene([
        connectionState(source, target, straight, 0),
        connectionState(source, target, bent, 1),
      ]);

      renderConnections(scene, Renderer);

      expect(paintsInDocument()).toEqual([]);
    }
  );

  it('does not paint a connection color stored as a legacy string', () => {
    const raw = 'url(/logout)';
    const legacy = {
      source: { x: 0, y: 0 },
      target: { x: 1, y: 0 },
      path: ConnectionPath.Straight,
      color: raw,
      targetName: 'target',
    } as unknown as CanvasConnection;
    const source = element('source', [legacy]);
    const target = element('target');
    const byName = new Map<string, ElementState>([
      ['source', source],
      ['target', target],
    ]);
    const loaded = getConnections(byName);
    const scene = connectionScene(loaded);

    renderConnections(scene, ConnectionSVG);
    renderConnections(scene, ConnectionSVGPanZoom);

    expect(paintsInDocument()).toEqual([]);
  });

  it.each(renderers)(
    '%s do not paint a connection color that comes from a field fixed color',
    (_name, Renderer) => {
      const frame = toDataFrame({
        fields: [
          {
            name: 'status',
            type: FieldType.number,
            values: [1],
            config: {
              color: { mode: FieldColorModeId.Fixed, fixedColor: 'url(/logout)' },
            },
          },
        ],
      });
      const info: CanvasConnection = {
        source: { x: 0, y: 0 },
        target: { x: 1, y: 0 },
        path: ConnectionPath.Straight,
        // The fixed fallback is a real color. The field value is the logout url.
        color: { field: 'status', fixed: '#112233' },
        targetName: 'target',
      };
      const source = element('source', [info]);
      const target = element('target');
      const scene = connectionScene([connectionState(source, target, info, 0)], {
        series: [frame],
      } as PanelData);

      renderConnections(scene, Renderer);

      expect(paintsInDocument()).toEqual([]);
    }
  );
});

describe('canvas shape colors are not fetched as SVG paint', () => {
  const shapes: Array<[string, CanvasElementItem]> = [
    ['ellipse', ellipseItem],
    ['triangle', triangleItem],
    ['parallelogram', parallelogramItem],
    ['cloud', cloudItem],
  ];

  function shapeOptions(color: { fixed: string }) {
    return {
      name: 'shape',
      type: 'shape',
      background: { color },
      border: { color, width: 4 },
      config: {},
    };
  }

  it.each(shapes)('%s fill and border do not request a saved color', (_name, item) => {
    const context = dimensionContext({});
    const data = item.prepareData!(context, shapeOptions(logoutFixed));
    const Display = item.display;
    render(<Display config={{}} data={data} />);

    expect(paintsInDocument()).toEqual([]);
  });

  it('server status and bulb colors do not request a saved color', () => {
    const context = dimensionContext({});
    const data = serverItem.prepareData!(context, {
      name: 'server',
      type: 'server',
      config: {
        type: 'Single',
        statusColor: logoutAbsolute,
        bulbColor: logoutQuoted,
      },
    });
    const Display = serverItem.display;
    render(<Display config={{ type: 'Single' }} data={data} />);

    expect(paintsInDocument()).toEqual([]);
  });

  it('icon fill and stroke do not request a saved color', async () => {
    const svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><path d="M0 0h10v10z"/></svg>';
    const fetchMock = jest.spyOn(global, 'fetch').mockResolvedValue({
      ok: true,
      status: 200,
      text: async () => svg,
    } as Response);

    try {
      const context = dimensionContext({});
      const data = iconItem.prepareData!(context, {
        name: 'icon',
        type: 'icon',
        config: {
          path: { mode: ResourceDimensionMode.Fixed, fixed: 'img/icons/unicons/question-circle.svg' },
          fill: logoutFixed,
          stroke: { color: logoutQuoted, width: 2 },
        },
      });
      const Display = iconItem.display;
      render(<Display config={{}} data={data} />);

      await waitFor(() => {
        const painted = document.querySelector('svg[style]');
        expect(painted).not.toBeNull();
        expect(isFetchablePaint(painted?.getAttribute('style') ?? '')).toBe(false);
      });
    } finally {
      fetchMock.mockRestore();
    }
  });
});
