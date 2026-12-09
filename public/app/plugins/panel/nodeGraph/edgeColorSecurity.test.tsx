import { render, screen, waitFor } from '@testing-library/react';

import { createDataFrame, createTheme, FieldColorModeId, FieldType, type DataFrame } from '@grafana/data';

import { Edge, defaultEdgeColor } from './Edge';
import { Legend } from './Legend';
import { Node } from './Node';
import { NodeGraph } from './NodeGraph';
import { type Options } from './panelcfg.gen';
import { type EdgeDatumLayout, type NodeDatum } from './types';
import { getNodeGraphDataFrames, processNodes } from './utils';

const theme = createTheme();

// Query colors that are paints, paths, or schemes. Each one must be dropped.
const rejectedEdgeColors = [
  'url(/logout)',
  'url("/logout")',
  "url('/logout')",
  'URL(/logout)',
  'url( /logout )',
  'url(/?orgId=2)',
  '/logout',
  'https://example.com/paint.svg',
  'red url(/logout)',
];

const acceptedEdgeColors = ['#336699', 'rgb(10, 20, 30)', 'rgba(10, 20, 30, 0.5)', 'red'];

function edgesFrame(color: string, highlighted = false): DataFrame {
  return createDataFrame({
    name: 'edges',
    refId: 'edges',
    fields: [
      { name: 'id', type: FieldType.string, values: ['a--b'] },
      { name: 'source', type: FieldType.string, values: ['a'] },
      { name: 'target', type: FieldType.string, values: ['b'] },
      { name: 'color', type: FieldType.string, values: [color] },
      { name: 'highlighted', type: FieldType.boolean, values: [highlighted] },
    ],
  });
}

function nodesFrame(color?: string): DataFrame {
  return createDataFrame({
    name: 'nodes',
    refId: 'nodes',
    fields: [
      { name: 'id', type: FieldType.string, values: ['a', 'b'] },
      { name: 'title', type: FieldType.string, values: ['alpha', 'beta'] },
      { name: 'fixedX', type: FieldType.number, values: [0, 200] },
      { name: 'fixedY', type: FieldType.number, values: [0, 0] },
      ...(color === undefined ? [] : [{ name: 'color', type: FieldType.string, values: [color, color] }]),
    ],
  });
}

function layoutEdge(color: string, highlighted = false): EdgeDatumLayout {
  const processed = processNodes(nodesFrame(), edgesFrame(color, highlighted));
  const edge = processed.edges[0];
  const source = processed.nodes.find((node) => node.id === 'a')!;
  const target = processed.nodes.find((node) => node.id === 'b')!;
  return {
    ...edge,
    source: { ...source, x: 0, y: 0 },
    target: { ...target, x: 200, y: 0 },
  };
}

function renderEdge(color: string, highlighted = false) {
  return render(
    <svg>
      <Edge
        edge={layoutEdge(color, highlighted)}
        hovering={false}
        svgIdNamespace="edge-color"
        onClick={() => {}}
        onMouseEnter={() => {}}
        onMouseLeave={() => {}}
      />
    </svg>
  );
}

function visibleStroke(container: HTMLElement): string | null {
  const line = container.querySelector('line:not([stroke="transparent"])');
  return line?.getAttribute('stroke') ?? null;
}

function markerFills(container: HTMLElement): Array<string | null> {
  return [...container.querySelectorAll('marker path')].map((path) => path.getAttribute('fill'));
}

function expectRejectedEdgePaint(container: HTMLElement) {
  expect(visibleStroke(container)).toBe(defaultEdgeColor);
  expect(markerFills(container)).toEqual([defaultEdgeColor, defaultEdgeColor]);
}

function expectAcceptedEdgePaint(container: HTMLElement, color: string) {
  const allowed = color === 'red' ? ['red', theme.visualization.getColorByName('red')] : [color];
  expect(allowed).toContain(visibleStroke(container));
  for (const fill of markerFills(container)) {
    expect(allowed).toContain(fill);
  }
}

describe('node graph paint colors', () => {
  describe('edge color from the query', () => {
    it.each(rejectedEdgeColors)('drops %s from the stroke and both arrow marker fills', (color) => {
      const { container } = renderEdge(color);
      expectRejectedEdgePaint(container);
    });

    it.each(rejectedEdgeColors)('drops %s when the edge is highlighted', (color) => {
      const { container } = renderEdge(color, true);
      expectRejectedEdgePaint(container);
    });

    it.each(acceptedEdgeColors)('keeps safe color %s on the stroke and both arrow marker fills', (color) => {
      const { container } = renderEdge(color);
      expectAcceptedEdgePaint(container, color);
    });

    it('renders a query color of url(/logout) through the panel as the default edge color', async () => {
      const { container } = render(
        <NodeGraph dataFrames={[nodesFrame(), edgesFrame('url(/logout)')]} getLinks={() => []} />
      );

      await waitFor(() => {
        expect(container.querySelector('line:not([stroke="transparent"])')).not.toBeNull();
      });
      expectRejectedEdgePaint(container);
    });
  });

  describe('node color from the query', () => {
    it('does not paint a node circle with a url color', () => {
      const processed = processNodes(nodesFrame('url(/logout)'), undefined);
      const node = { ...processed.nodes[0], x: 10, y: 10 };
      const { container } = render(
        <svg>
          <Node node={node} hovering="default" onClick={() => {}} onMouseEnter={() => {}} onMouseLeave={() => {}} />
        </svg>
      );

      const strokes = [...container.querySelectorAll('[stroke]')].map((el) => el.getAttribute('stroke'));
      expect(strokes.length).toBeGreaterThan(0);
      for (const stroke of strokes) {
        expect(stroke).not.toMatch(/url\(/i);
        expect(stroke).not.toContain('/');
        expect(stroke).not.toContain(':');
      }
    });

    it('does not paint a node from a color field whose fixed color is a url', () => {
      const frame = createDataFrame({
        name: 'nodes',
        refId: 'nodes',
        fields: [
          { name: 'id', type: FieldType.string, values: ['n'] },
          { name: 'title', type: FieldType.string, values: ['n'] },
          {
            name: 'color',
            type: FieldType.string,
            values: ['url(/logout)'],
            config: { color: { mode: FieldColorModeId.Fixed, fixedColor: 'url(/logout)' } },
          },
        ],
      });
      const processed = processNodes(frame, undefined);
      const node = { ...processed.nodes[0], x: 10, y: 10 };
      const { container } = render(
        <svg>
          <Node node={node} hovering="default" onClick={() => {}} onMouseEnter={() => {}} onMouseLeave={() => {}} />
        </svg>
      );

      const strokes = [...container.querySelectorAll('[stroke]')].map((el) => el.getAttribute('stroke'));
      expect(strokes.length).toBeGreaterThan(0);
      for (const stroke of strokes) {
        expect(stroke).not.toMatch(/url\(/i);
        expect(stroke).not.toContain('logout');
      }
    });

    it('does not paint an arc from a fixed color that is a url', () => {
      const node = {
        id: 'n',
        title: 'n',
        subTitle: '',
        dataFrameRowIndex: 0,
        incoming: 0,
        x: 10,
        y: 10,
        highlighted: false,
        arcSections: [
          {
            name: 'arc__errors',
            type: FieldType.number,
            values: [1],
            config: { color: { mode: FieldColorModeId.Fixed, fixedColor: 'url(/logout)' } },
          },
        ],
      } as NodeDatum;

      const { container } = render(
        <svg>
          <Node node={node} hovering="default" onClick={() => {}} onMouseEnter={() => {}} onMouseLeave={() => {}} />
        </svg>
      );

      const strokes = [...container.querySelectorAll('[stroke]')].map((el) => el.getAttribute('stroke'));
      expect(strokes.length).toBeGreaterThan(0);
      for (const stroke of strokes) {
        expect(stroke).not.toMatch(/url\(/i);
        expect(stroke).not.toContain('logout');
      }
    });

    it('does not apply a panel arc color that is a url', () => {
      const frame = createDataFrame({
        name: 'nodes',
        refId: 'nodes',
        fields: [
          { name: 'id', type: FieldType.string, values: ['n'] },
          { name: 'title', type: FieldType.string, values: ['n'] },
          { name: 'arc__errors', type: FieldType.number, values: [1] },
        ],
      });
      const options = {
        nodes: { arcs: [{ field: 'arc__errors', color: 'url(/logout)' }] },
      } as Options;
      const [withArcColor] = getNodeGraphDataFrames([frame], options);
      const processed = processNodes(withArcColor, undefined);
      const node = { ...processed.nodes[0], x: 10, y: 10 };

      const { container } = render(
        <svg>
          <Node node={node} hovering="default" onClick={() => {}} onMouseEnter={() => {}} onMouseLeave={() => {}} />
        </svg>
      );

      const strokes = [...container.querySelectorAll('[stroke]')].map((el) => el.getAttribute('stroke'));
      expect(strokes.length).toBeGreaterThan(0);
      for (const stroke of strokes) {
        expect(stroke).not.toMatch(/url\(/i);
        expect(stroke).not.toContain('logout');
      }
    });
  });

  describe('legend swatch', () => {
    it('does not use a url fixed color as the swatch background', () => {
      const nodes = [
        {
          id: 'nodeId',
          title: 'node',
          subTitle: '',
          dataFrameRowIndex: 0,
          incoming: 0,
          highlighted: false,
          arcSections: [
            {
              name: 'arc__errors',
              type: FieldType.number,
              values: [1],
              config: {
                displayName: 'error',
                color: { mode: FieldColorModeId.Fixed, fixedColor: 'url(/logout)' },
              },
            },
          ],
        },
      ] as NodeDatum[];

      render(<Legend nodes={nodes} onSort={() => {}} sortable={false} />);

      const item = screen.getByTestId(/VizLegend series error/);
      const background = (item.firstChild as HTMLDivElement).style.getPropertyValue('background');
      expect(background).not.toMatch(/url\(/i);
      expect(background).not.toContain('/');
      expect(background).not.toContain('logout');
    });
  });
});
