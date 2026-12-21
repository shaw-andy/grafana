import { drainAnimationFrames } from 'test/animationFrameQueue';

/**
 * Past the point where both animated open and animated close overflow the call stack.
 * Animated removal of a flat list overflows later than animated open, so this covers both.
 */
export const WIDE_NODE_SIZE = 12000;

const ROW = 'json-formatter-row';
const OPEN = 'json-formatter-open';
const CHILDREN = 'json-formatter-children';
const TOGGLER = 'json-formatter-toggler-link';
const KEY = 'json-formatter-key';

export function wideFieldObject(size = WIDE_NODE_SIZE): Record<string, number> {
  const fields: Record<string, number> = {};
  for (let index = 0; index < size; index++) {
    fields[`field-${index}`] = index;
  }
  return fields;
}

export function wideSampleArray(size = WIDE_NODE_SIZE): number[] {
  const samples = new Array<number>(size);
  for (let index = 0; index < size; index++) {
    samples[index] = index;
  }
  return samples;
}

/**
 * Wrap `value` so it is the node at `depth` (the root is depth 0).
 * Depth 0 returns `value` itself.
 */
export function nestAtDepth(depth: number, value: unknown): unknown {
  let node = value;
  for (let index = 0; index < depth; index++) {
    node = { level: node };
  }
  return node;
}

export function levelPath(depth: number): string[] {
  return Array.from({ length: depth }, () => 'level:');
}

function childrenElement(row: HTMLElement): HTMLElement {
  const children = row.querySelector(`:scope > .${CHILDREN}`);
  if (!(children instanceof HTMLElement)) {
    throw new Error('JSON node is missing its children container');
  }
  return children;
}

function rowKey(row: HTMLElement): string {
  return row.querySelector(`:scope > a.${TOGGLER} > .${KEY}`)?.textContent ?? '';
}

function directChildRow(children: HTMLElement, label: string): HTMLElement {
  for (const child of Array.from(children.children)) {
    if (child instanceof HTMLElement && child.classList.contains(ROW) && rowKey(child) === label) {
      return child;
    }
  }
  const found = Array.from(children.children)
    .filter((child): child is HTMLElement => child instanceof HTMLElement)
    .map(rowKey)
    .join(', ');
  throw new Error(`expected a child labeled ${label}, found: ${found || '(none)'}`);
}

function togglerOf(row: HTMLElement): HTMLElement {
  const toggler = row.querySelector(`:scope > a.${TOGGLER}`);
  if (!(toggler instanceof HTMLElement)) {
    throw new Error(`missing toggler for ${rowKey(row) || 'root'}`);
  }
  return toggler;
}

function ensureOpen(row: HTMLElement): HTMLElement {
  if (!row.classList.contains(OPEN)) {
    togglerOf(row).click();
    drainAnimationFrames();
  }
  return row;
}

/** Follow labels from the rendered formatter. The last label is returned still closed when it started closed. */
export function rowAtPath(container: ParentNode, labels: string[]): HTMLElement {
  const root = container.querySelector(`.${ROW}`);
  if (!(root instanceof HTMLElement)) {
    throw new Error('JSON formatter did not render');
  }
  let children = childrenElement(root);
  let row = root;
  for (let index = 0; index < labels.length; index++) {
    row = directChildRow(children, labels[index]);
    if (index < labels.length - 1) {
      children = childrenElement(ensureOpen(row));
    }
  }
  return row;
}

/**
 * Open `row` the way a viewer does.
 * When the product already rendered it open, close it first so the next open goes through the click path.
 */
export function openNode(row: HTMLElement): HTMLElement {
  const toggler = togglerOf(row);
  if (row.classList.contains(OPEN)) {
    toggler.click();
    drainAnimationFrames();
  }
  toggler.click();
  drainAnimationFrames();
  return childrenElement(row);
}

export function childLabels(children: HTMLElement): string[] {
  return Array.from(children.children).map((child) => {
    if (!(child instanceof HTMLElement)) {
      return '';
    }
    return rowKey(child);
  });
}
