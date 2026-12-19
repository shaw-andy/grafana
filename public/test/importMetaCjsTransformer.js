const { createTransformer } = require('ts-jest').default;

// Jest runs the suite as CommonJS. `import.meta.url` in crash detection's worker
// constructors is only evaluated when a worker is created, but it still has to parse.
const tsJest = createTransformer();

function rewrite(source) {
  return source.replace(/import\.meta\.url/g, 'globalThis.document.baseURI');
}

module.exports = {
  process(sourceText, sourcePath, transformOptions) {
    return tsJest.process(rewrite(sourceText), sourcePath, transformOptions);
  },
  getCacheKey(sourceText, sourcePath, transformOptions) {
    return tsJest.getCacheKey(rewrite(sourceText), sourcePath, transformOptions);
  },
};
