import { spawnSync } from 'node:child_process';
import path from 'node:path';

describe('sandboxed plugin host module loader', () => {
  jest.setTimeout(120000);

  it('does not evaluate module-loader scripts in the Grafana page', () => {
    const runner = path.join(__dirname, 'sandboxHostLoaderEscape.run.cjs');
    const repoRoot = path.join(__dirname, '../../../../..');
    const result = spawnSync(process.execPath, [runner], {
      cwd: repoRoot,
      encoding: 'utf8',
      timeout: 110000,
    });
    const output = `${result.stdout || ''}\n${result.stderr || ''}`;
    if (result.status !== 0) {
      throw new Error(output);
    }
  });
});
