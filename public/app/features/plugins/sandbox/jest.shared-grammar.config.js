const path = require('path');

// The root Jest config mocks the sandbox membrane and boots jsdom, which cannot
// run this browser test. This config only runs the grammar XSS spec.
module.exports = {
  rootDir: path.resolve(__dirname, '../../../../..'),
  testEnvironment: 'node',
  testMatch: ['<rootDir>/public/app/features/plugins/sandbox/sharedGrammarXss.spec.ts'],
  transform: {
    '^.+\\.tsx?$': 'ts-jest',
  },
};
