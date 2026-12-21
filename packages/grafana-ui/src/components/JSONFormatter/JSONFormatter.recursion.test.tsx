import { render } from '@testing-library/react';
import { type ComponentType } from 'react';
import { drainAnimationFrames } from 'test/animationFrameQueue';
import {
  childLabels,
  levelPath,
  nestAtDepth,
  openNode,
  rowAtPath,
  WIDE_NODE_SIZE,
  wideFieldObject,
} from 'test/jsonFormatterDom';

type FormatterProps = { json: object; open?: number };
type Explorer = new (json: object, open?: number) => { render: () => HTMLDivElement };

// Loaded in beforeAll so the animation-frame queue is installed first.
let JSONFormatter!: ComponentType<FormatterProps>;
let JsonExplorer!: Explorer;

beforeAll(async () => {
  Error.stackTraceLimit = 50;
  ({ JSONFormatter } = await import('./JSONFormatter'));
  ({ JsonExplorer } = await import('./json_explorer/json_explorer'));
});

function expectEveryField(labels: string[]) {
  expect(labels).toHaveLength(WIDE_NODE_SIZE);
  expect(labels[0]).toBe('field-0:');
  expect(labels[10]).toBe('field-10:');
  expect(labels[WIDE_NODE_SIZE - 1]).toBe(`field-${WIDE_NODE_SIZE - 1}:`);
}

describe('JSONFormatter', () => {
  it('renders every field when a viewer opens a closed object with thousands of fields', () => {
    // Default open is 3. The object sits past that, and past the inspector expand-all depth.
    const json = nestAtDepth(30, wideFieldObject());
    const { container } = render(<JSONFormatter json={json} />);

    const wideRow = rowAtPath(container, levelPath(30));
    const children = openNode(wideRow);

    expectEveryField(childLabels(children));
  });
});

describe('JsonExplorer', () => {
  it('removes every field when a viewer closes an object with thousands of fields', () => {
    const explorer = new JsonExplorer(wideFieldObject(), 1);
    const view = explorer.render();
    document.body.appendChild(view);

    try {
      const children = view.querySelector(':scope > .json-formatter-children');
      expect(children).toBeInstanceOf(HTMLElement);
      expect(children?.childElementCount).toBe(WIDE_NODE_SIZE);

      const toggler = view.querySelector(':scope > a.json-formatter-toggler-link');
      expect(toggler).toBeInstanceOf(HTMLElement);
      (toggler as HTMLElement).click();
      drainAnimationFrames();

      expect(children?.childElementCount).toBe(0);
    } finally {
      view.remove();
    }
  });
});
