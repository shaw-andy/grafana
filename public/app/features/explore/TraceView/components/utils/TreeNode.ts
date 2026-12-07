// Copyright (c) 2017 Uber Technologies, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License

export default class TreeNode<TValue> {
  value: TValue;
  children: Array<TreeNode<TValue>>;

  static iterFunction<TValue>(
    fn: ((value: TValue, node: TreeNode<TValue>, depth: number) => TreeNode<TValue> | null) | Function,
    depth = 0
  ) {
    return (node: TreeNode<TValue>) => fn(node.value, node, depth);
  }

  static searchFunction<TValue>(search: Function | TreeNode<TValue>) {
    if (typeof search === 'function') {
      return search;
    }

    return (value: TValue, node: TreeNode<TValue>) => (search instanceof TreeNode ? node === search : value === search);
  }

  constructor(value: TValue, children: Array<TreeNode<TValue>> = []) {
    this.value = value;
    this.children = children;
  }

  get depth(): number {
    const depths = new Map<TreeNode<TValue>, number>();
    const depthOf = (node: TreeNode<TValue>): number => {
      const known = depths.get(node);
      if (known !== undefined) {
        return known;
      }
      // Placeholder while the node is in progress, so a child linking back to it ends the recursion.
      depths.set(node, 0);
      const depth = node.children.reduce((max, child) => Math.max(depthOf(child) + 1, max), 1);
      depths.set(node, depth);
      return depth;
    };
    return depthOf(this);
  }

  get size() {
    let i = 0;
    this.walk(() => i++);
    return i;
  }

  addChild(child: TreeNode<TValue> | TValue) {
    this.children.push(child instanceof TreeNode ? child : new TreeNode(child));
    return this;
  }

  find(search: Function | TreeNode<TValue>): TreeNode<TValue> | null {
    const searchFn = TreeNode.iterFunction(TreeNode.searchFunction(search));
    const visited = new Set<TreeNode<TValue>>();
    const findNode = (node: TreeNode<TValue>): TreeNode<TValue> | null => {
      if (visited.has(node)) {
        return null;
      }
      visited.add(node);
      if (searchFn(node)) {
        return node;
      }
      for (let i = 0; i < node.children.length; i++) {
        const result = findNode(node.children[i]);
        if (result) {
          return result;
        }
      }
      return null;
    };
    return findNode(this);
  }

  getPath(search: Function | TreeNode<TValue>) {
    const searchFn = TreeNode.iterFunction(TreeNode.searchFunction(search));
    const visited = new Set<TreeNode<TValue>>();

    const findPath = (
      currentNode: TreeNode<TValue>,
      currentPath: Array<TreeNode<TValue>>
    ): Array<TreeNode<TValue>> | null => {
      if (visited.has(currentNode)) {
        return null;
      }
      visited.add(currentNode);
      // skip if we already found the result
      const attempt = currentPath.concat([currentNode]);
      // base case: return the array when there is a match
      if (searchFn(currentNode)) {
        return attempt;
      }
      for (let i = 0; i < currentNode.children.length; i++) {
        const child = currentNode.children[i];
        const match = findPath(child, attempt);
        if (match) {
          return match;
        }
      }
      return null;
    };

    return findPath(this, []);
  }

  walk(fn: (spanID: TValue, node: TreeNode<TValue>, depth: number) => void, startDepth = 0) {
    type StackEntry = {
      node: TreeNode<TValue>;
      depth: number;
    };
    const nodeStack: StackEntry[] = [];
    // Nodes are recorded when queued so a node reachable more than once (or from itself) is visited once.
    const queued = new Set<TreeNode<TValue>>([this]);
    let actualDepth = startDepth;
    nodeStack.push({ node: this, depth: actualDepth });
    while (nodeStack.length) {
      const entry: StackEntry = nodeStack[nodeStack.length - 1];
      nodeStack.pop();
      const { node, depth } = entry;
      fn(node.value, node, depth);
      actualDepth = depth + 1;
      let i = node.children.length - 1;
      while (i >= 0) {
        const child = node.children[i];
        if (!queued.has(child)) {
          queued.add(child);
          nodeStack.push({ node: child, depth: actualDepth });
        }
        i--;
      }
    }
  }

  paths(fn: (pathIds: TValue[]) => void) {
    type StackEntry = {
      node: TreeNode<TValue>;
      childIndex: number;
    };
    const stack: StackEntry[] = [];
    const visited = new Set<TreeNode<TValue>>([this]);
    stack.push({ node: this, childIndex: 0 });
    const paths: TValue[] = [];
    while (stack.length) {
      const { node, childIndex } = stack[stack.length - 1];
      if (node.children.length >= childIndex + 1) {
        stack[stack.length - 1].childIndex++;
        const child = node.children[childIndex];
        if (!visited.has(child)) {
          visited.add(child);
          stack.push({ node: child, childIndex: 0 });
        }
      } else {
        if (node.children.length === 0) {
          const path = stack.map((item) => item.node.value);
          fn(path);
        }
        stack.pop();
      }
    }
    return paths;
  }
}
