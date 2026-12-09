import { render, screen } from '@testing-library/react';

import { createDataFrame, FieldColorModeId, FieldType, type DataFrame, type Field } from '@grafana/data';

import { Edge } from './Edge';
import { Legend } from './Legend';
import { Node } from './Node';
import { type EdgeDatumLayout, type NodeDatum } from './types';
import { getGraphFrame, getNodeGraphDataFrames, processNodes } from './utils';

/**
 * Paint values that a browser will request, with the viewer's cookies, when they are used as an
 * SVG stroke or fill or as a CSS background. The node ring, edge, and legend must not emit these.
 */
const UNSAFE_PAINTS = [
  'url(/logout)',
  "url('/logout')",
  'url("/logout")',
  'URL(/logout)',
  'url( /logout )',
  'url(/logout) #ff0000',
  'url(/?orgId=2)',
  'url(/d/abc?orgId=2)',
  'url(/profile/switch-org/2)',
];

const SAFE_PAINT =
  /^(#[0-9a-fA-F]{3,8}|rgba?\(\s*\d{1,3}\s*,\s*\d{1,3}\s*,\s*\d{1,3}(?:\s*,\s*(?:0|1|0?\.\d+))?\s*\)|[a-zA-Z]+)$/;

function positionedNodeFields(): Field[] {
  return [
    { name: 'id', type: FieldType.string, values: ['n1'], config: {} },
    { name: 'title', type: FieldType.string, values: ['node'], config: {} },
    { name: 'fixedX', type: FieldType.number, values: [10], config: {} },
    { name: 'fixedY', type: FieldType.number, values: [20], config: {} },
  ];
}

function nodesFrame(fields: Field[]): DataFrame {
  return createDataFrame({ refId: 'nodes', name: 'nodes', fields });
}

function processedNodes(frame: DataFrame, options?: Parameters<typeof getNodeGraphDataFrames>[1]): NodeDatum[] {
  const frames = getNodeGraphDataFrames([frame], options);
  const { nodes } = getGraphFrame(frames);
  return processNodes(nodes[0], undefined).nodes;
}

function renderNode(node: NodeDatum) {
  return render(
    <svg>
      <Node node={node} hovering="default" onMouseEnter={() => {}} onMouseLeave={() => {}} onClick={() => {}} />
    </svg>
  );
}

function svgPaints(container: HTMLElement): string[] {
  const values: string[] = [];
  container.querySelectorAll('circle, path, line').forEach((el) => {
    for (const attr of ['stroke', 'fill']) {
      const value = el.getAttribute(attr);
      if (value && value !== 'none' && value !== 'transparent') {
        values.push(value);
      }
    }
  });
  return values;
}

function expectOnlySafePaints(values: string[]) {
  expect(values.length).toBeGreaterThan(0);
  for (const value of values) {
    expect(value).toMatch(SAFE_PAINT);
  }
}

describe('node graph paint strings', () => {
  describe('node color field', () => {
    it.each(UNSAFE_PAINTS)('does not paint the ring with %s from a color column', (paint) => {
      const [node] = processedNodes(
        nodesFrame([
          ...positionedNodeFields(),
          { name: 'color', type: FieldType.string, values: [paint], config: {} },
        ])
      );

      const { container } = renderNode(node);
      expectOnlySafePaints(svgPaints(container));
    });

    it.each(UNSAFE_PAINTS)('does not paint the ring with %s from a fixed color config', (paint) => {
      const [node] = processedNodes(
        nodesFrame([
          ...positionedNodeFields(),
          {
            name: 'color',
            type: FieldType.string,
            values: ['#111111'],
            config: { color: { mode: FieldColorModeId.Fixed, fixedColor: paint } },
          },
        ])
      );

      const { container } = renderNode(node);
      expectOnlySafePaints(svgPaints(container));
    });

    it('keeps a hex node color', () => {
      const [node] = processedNodes(
        nodesFrame([
          ...positionedNodeFields(),
          { name: 'color', type: FieldType.string, values: ['#00ff00'], config: {} },
        ])
      );

      const { container } = renderNode(node);
      const paints = svgPaints(container);
      expectOnlySafePaints(paints);
      expect(paints).toContain('#00ff00');
    });

    it('keeps an rgb node color', () => {
      const [node] = processedNodes(
        nodesFrame([
          ...positionedNodeFields(),
          { name: 'color', type: FieldType.string, values: ['rgb(10, 20, 30)'], config: {} },
        ])
      );

      const { container } = renderNode(node);
      const paints = svgPaints(container);
      expectOnlySafePaints(paints);
      expect(paints).toContain('rgb(10, 20, 30)');
    });

    it('keeps an rgba node color', () => {
      const [node] = processedNodes(
        nodesFrame([
          ...positionedNodeFields(),
          { name: 'color', type: FieldType.string, values: ['rgba(10, 20, 30, 0.4)'], config: {} },
        ])
      );

      const { container } = renderNode(node);
      const paints = svgPaints(container);
      expectOnlySafePaints(paints);
      expect(paints).toContain('rgba(10, 20, 30, 0.4)');
    });

    it('keeps a theme color name on the node color field', () => {
      const [node] = processedNodes(
        nodesFrame([...positionedNodeFields(), { name: 'color', type: FieldType.string, values: ['red'], config: {} }])
      );

      const { container } = renderNode(node);
      const paints = svgPaints(container);
      expectOnlySafePaints(paints);
      expect(paints).toContain('red');
    });
  });

  describe('arc colors from panel options', () => {
    function arcNode(paint: string, fraction: number) {
      const [node] = processedNodes(
        nodesFrame([
          ...positionedNodeFields(),
          { name: 'arc__load', type: FieldType.number, values: [fraction], config: {} },
        ]),
        { nodes: { arcs: [{ field: 'arc__load', color: paint }] } }
      );
      return node;
    }

    it.each(UNSAFE_PAINTS)('does not paint a full ring with %s', (paint) => {
      const { container } = renderNode(arcNode(paint, 1));
      expectOnlySafePaints(svgPaints(container));
    });

    it.each(UNSAFE_PAINTS)('does not paint an arc segment with %s', (paint) => {
      const { container } = renderNode(arcNode(paint, 0.25));
      expectOnlySafePaints(svgPaints(container));
    });

    it('resolves the theme color name red for an arc', () => {
      const { container } = renderNode(arcNode('red', 1));
      const paints = svgPaints(container);
      expectOnlySafePaints(paints);
      expect(paints).toContain('#F2495C');
    });

    it('keeps a hex arc color', () => {
      const { container } = renderNode(arcNode('#00ff00', 0.25));
      const paints = svgPaints(container);
      expectOnlySafePaints(paints);
      expect(paints).toContain('#00ff00');
    });

    it('keeps an rgb arc color', () => {
      const { container } = renderNode(arcNode('rgb(10, 20, 30)', 1));
      const paints = svgPaints(container);
      expectOnlySafePaints(paints);
      expect(paints).toContain('rgb(10, 20, 30)');
    });
  });

  describe('edge color field', () => {
    function renderEdge(color: string) {
      const nodes = createDataFrame({
        refId: 'nodes',
        name: 'nodes',
        fields: [
          { name: 'id', type: FieldType.string, values: ['n1', 'n2'], config: {} },
          { name: 'title', type: FieldType.string, values: ['a', 'b'], config: {} },
          { name: 'fixedX', type: FieldType.number, values: [0, 80], config: {} },
          { name: 'fixedY', type: FieldType.number, values: [0, 0], config: {} },
        ],
      });
      const edges = createDataFrame({
        refId: 'edges',
        name: 'edges',
        fields: [
          { name: 'id', type: FieldType.string, values: ['e1'], config: {} },
          { name: 'source', type: FieldType.string, values: ['n1'], config: {} },
          { name: 'target', type: FieldType.string, values: ['n2'], config: {} },
          { name: 'color', type: FieldType.string, values: [color], config: {} },
        ],
      });
      const frames = getNodeGraphDataFrames([nodes, edges]);
      const graph = getGraphFrame(frames);
      const processed = processNodes(graph.nodes[0], graph.edges[0]);
      const byId = Object.fromEntries(processed.nodes.map((node) => [node.id, node]));
      const edge = processed.edges[0];
      const layout: EdgeDatumLayout = {
        ...edge,
        source: byId[String(edge.source)],
        target: byId[String(edge.target)],
      };

      return render(
        <svg>
          <Edge
            edge={layout}
            hovering={false}
            svgIdNamespace="paint"
            onClick={() => {}}
            onMouseEnter={() => {}}
            onMouseLeave={() => {}}
          />
        </svg>
      );
    }

    it.each(UNSAFE_PAINTS)('does not paint the edge or its arrow with %s', (paint) => {
      const { container } = renderEdge(paint);
      expectOnlySafePaints(svgPaints(container));
    });

    it('keeps a hex edge color on the line and the arrow', () => {
      const { container } = renderEdge('#00ff00');
      const paints = svgPaints(container);
      expectOnlySafePaints(paints);
      expect(paints).toContain('#00ff00');
    });
  });

  describe('legend swatch', () => {
    function renderLegend(paint: string) {
      const [node] = processedNodes(
        nodesFrame([
          ...positionedNodeFields(),
          { name: 'arc__load', type: FieldType.number, values: [1], config: { displayName: 'load' } },
        ]),
        { nodes: { arcs: [{ field: 'arc__load', color: paint }] } }
      );

      return render(<Legend nodes={[node]} onSort={() => {}} sortable={false} />);
    }

    it.each(UNSAFE_PAINTS)('does not use %s as a legend swatch background', (paint) => {
      const { container } = renderLegend(paint);
      const icons = screen.getAllByTestId('series-icon');
      expect(icons.length).toBeGreaterThan(0);
      for (const icon of icons) {
        const background = `${icon.style.background} ${icon.style.backgroundImage} ${icon.style.backgroundColor}`;
        expect(background).not.toMatch(/url\s*\(/i);
        expect(background).toMatch(/rgb|#[0-9a-fA-F]{3,8}/);
      }
      expect(container.innerHTML).not.toMatch(/url\s*\(/i);
    });

    it('resolves the theme color name red for a legend swatch', () => {
      renderLegend('red');
      const backgrounds = screen.getAllByTestId('series-icon').map((icon) => icon.style.background);
      expect(backgrounds).toContain('rgb(242, 73, 92)');
    });
  });
});
