const path = require('node:path');

const rootDir = path.resolve(__dirname, '../../../../..');
const base = require(path.join(rootDir, 'jest.config.js'));

// The root Jest config redirects react-inlinesvg to a stub that never fetches
// or sanitizes. These tests have to run the published package.
module.exports = {
  ...base,
  rootDir,
  moduleNameMapper: {
    ...base.moduleNameMapper,
    'react-inlinesvg': path.join(rootDir, 'node_modules/react-inlinesvg/dist/index.cjs'),
  },
};
