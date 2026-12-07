/**
 * Loads the trace transform from source and runs one case from stdin.
 * Kept as a child process so a non-terminating tree walk can be killed
 * without stalling the Jest worker that is waiting on it.
 */
const fs = require('fs');
const Module = require('module');
const path = require('path');
const ts = require('typescript');

// transformDataFrames imports DataFrameView from @grafana/data. Load that class
// from the package source; the package bundle is not required for this path.
const dataFrameViewPath = path.join(
  __dirname,
  '../../../../../../../packages/grafana-data/src/dataframe/DataFrameView.ts'
);

const origResolve = Module._resolveFilename;
Module._resolveFilename = function (request, parent, isMain, options) {
  if (request === '@grafana/data') {
    return dataFrameViewPath;
  }
  const suffix = request.startsWith('.') ? ['', '.ts', '.tsx', '.js', '.jsx'] : [''];
  let last;
  for (const ext of suffix) {
    try {
      return origResolve.call(this, request + ext, parent, isMain, options);
    } catch (err) {
      last = err;
      if (!err || err.code !== 'MODULE_NOT_FOUND') {
        throw err;
      }
    }
  }
  throw last;
};

function compile(mod, filename) {
  const source = fs.readFileSync(filename, 'utf8');
  const output = ts.transpileModule(source, {
    compilerOptions: {
      esModuleInterop: true,
      jsx: ts.JsxEmit.React,
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
    },
    fileName: filename,
  }).outputText;
  mod._compile(output, filename);
}

Module._extensions['.ts'] = compile;
Module._extensions['.tsx'] = compile;

function readStdin() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    process.stdin.on('data', (chunk) => chunks.push(chunk));
    process.stdin.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    process.stdin.on('error', reject);
  });
}

function summary(trace) {
  return {
    spanIDs: trace.spans.map((span) => span.spanID),
    operationNames: trace.spans.map((span) => span.operationName),
    childSpanIds: trace.spans.map((span) => span.childSpanIds),
  };
}

async function main() {
  const raw = await readStdin();
  const request = JSON.parse(raw);
  const transformPath = path.join(__dirname, 'transform-trace-data.tsx');
  const framesPath = path.join(__dirname, '../../utils/transform.ts');
  const treePath = path.join(__dirname, '../selectors/trace.ts');
  const treeNodePath = path.join(__dirname, '../utils/TreeNode.ts');

  if (request.kind === 'transformTraceData') {
    const transformTraceData = require(transformPath).default;
    const trace = transformTraceData(request.trace);
    process.stdout.write(JSON.stringify({ trace: trace ? summary(trace) : null }));
    return;
  }

  if (request.kind === 'transformDataFrames') {
    const { transformDataFrames } = require(framesPath);
    const trace = transformDataFrames(request.frame);
    process.stdout.write(JSON.stringify({ trace: trace ? summary(trace) : null }));
    return;
  }

  if (request.kind === 'treeWalk') {
    const { getTraceSpanIdsAsTree } = require(treePath);
    const root = getTraceSpanIdsAsTree(request.trace);
    const values = [];
    root.walk((value) => {
      values.push(value);
    });
    process.stdout.write(JSON.stringify({ values }));
    return;
  }

  if (request.kind === 'walk') {
    const TreeNode = require(treeNodePath).default;
    const root = new TreeNode('__root__');
    if (request.shape === 'self') {
      const node = new TreeNode('span-a');
      node.children.push(node);
      root.children.push(node);
    } else if (request.shape === 'pair') {
      const a = new TreeNode('span-a');
      const b = new TreeNode('span-b');
      a.children.push(b);
      b.children.push(a);
      root.children.push(a);
    } else {
      throw new Error(`unknown walk shape ${request.shape}`);
    }
    const values = [];
    root.walk((value) => {
      values.push(value);
    });
    process.stdout.write(JSON.stringify({ values }));
    return;
  }

  throw new Error(`unknown kind ${request.kind}`);
}

main().catch((err) => {
  process.stderr.write(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
