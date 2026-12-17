export interface TreeNode {
  name: string;
  children: TreeNode[];
}

/*
 *  Builds a nested tree like
 *  [
 *    {
 *      name: 'A',
 *      children: [
 *        { name: 'AA', children: [] },
 *        { name: 'AB', children: [] },
 *      ]
 *    }
 *  ]
 */
function buildMetricTree(parent: string, depth: number): TreeNode[] {
  const chars = ['A', 'B', 'C', 'D', 'E', 'F', 'G', 'H'];
  const children: TreeNode[] = [];

  if (depth > 5) {
    return [];
  }

  for (const letter of chars) {
    const nodeName = `${parent}${letter}`;
    children.push({
      name: nodeName,
      children: buildMetricTree(nodeName, depth + 1),
    });
  }

  return children;
}

export const MAX_QUERY_SEGMENTS = 12;
export const MAX_GLOB_ALTERNATIVES = 32;

// Case-insensitive glob match where `*` matches any run of characters. Everything else is literal.
function globMatch(pattern: string, name: string): boolean {
  const p = pattern.toLowerCase();
  const n = name.toLowerCase();
  let pi = 0;
  let ni = 0;
  let starPi = -1;
  let starNi = 0;

  while (ni < n.length) {
    if (pi < p.length && p[pi] === '*') {
      starPi = pi++;
      starNi = ni;
    } else if (pi < p.length && p[pi] === n[ni]) {
      pi++;
      ni++;
    } else if (starPi !== -1) {
      pi = starPi + 1;
      ni = ++starNi;
    } else {
      return false;
    }
  }

  while (pi < p.length && p[pi] === '*') {
    pi++;
  }
  return pi === p.length;
}

function parseSegment(segment: string): { wildcards: string[]; literals: Set<string> } {
  const alternatives = segment.startsWith('{') ? segment.replace(/\{|\}/g, '').split(',') : [segment];
  if (alternatives.length > MAX_GLOB_ALTERNATIVES) {
    throw new Error(`Metric query segments can have at most ${MAX_GLOB_ALTERNATIVES} alternatives`);
  }

  const unique = new Set(alternatives);
  const wildcards: string[] = [];
  const literals = new Set<string>();
  for (const alternative of unique) {
    if (alternative.includes('*')) {
      wildcards.push(alternative);
    } else {
      literals.add(alternative);
    }
  }
  return { wildcards, literals };
}

// Walks the query one segment at a time over a deduplicated set of nodes, so matching several
// alternatives on the same node never multiplies the work done for later segments.
// A wildcard match keeps the node for the next segment; a literal match moves on to its children.
function queryTree(children: TreeNode[], query: string[]): TreeNode[] {
  let current = children;

  for (const segment of query) {
    if (segment === '*') {
      return current;
    }

    const { wildcards, literals } = parseSegment(segment);
    const next = new Set<TreeNode>();

    for (const node of current) {
      if (wildcards.some((pattern) => globMatch(pattern, node.name))) {
        next.add(node);
      }
      if (literals.has(node.name)) {
        for (const child of node.children) {
          next.add(child);
        }
      }
    }

    current = Array.from(next);
  }

  return current;
}

export function queryMetricTree(query: string): TreeNode[] {
  if (query.indexOf('value') === 0) {
    return [{ name: query, children: [] }];
  }

  const segments = query.split('.');
  if (segments.length > MAX_QUERY_SEGMENTS) {
    throw new Error(`Metric queries can have at most ${MAX_QUERY_SEGMENTS} segments`);
  }

  const children = buildMetricTree('', 0);
  return queryTree(children, segments);
}
