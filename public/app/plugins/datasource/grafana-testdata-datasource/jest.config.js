import defaultConfig from '@grafana/plugin-configs/jest/jest.config.js';
import { grafanaESModules, nodeModulesToTransform } from '@grafana/plugin-configs/jest/utils.js';

// datasource.ts pulls in node graph helpers that import d3-random, which is ESM-only.
// Without this, tests that load the datasource cannot start.
const transformIgnorePatterns = [nodeModulesToTransform([...grafanaESModules, 'd3-random'])];

export default {
  ...defaultConfig,
  transformIgnorePatterns,
};
