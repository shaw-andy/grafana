/**
 * Security property: a plugin loaded by the frontend sandbox must not be able to run
 * script in the host Grafana page. The probe covers Range.insertNode, Element.moveBefore,
 * and the insertion methods registered from the sandbox distortion map.
 *
 * Run:
 *   yarn jest --watchAll=false public/app/features/plugins/sandbox/sandboxScriptInsertion.test.ts
 *
 * Jest's jsdom environment cannot host near-membrane, and the default Jest config replaces
 * that package with a no-op. The runner bundles the real sandbox loader and evaluates a
 * plugin in headless Chrome with no Content-Security-Policy, matching conf/defaults.ini
 * where content_security_policy is false.
 */
import { spawnSync } from 'node:child_process';
import path from 'node:path';

type ProbeResult = {
  factoryRequested: boolean;
  loadState: 'resolved' | 'rejected';
  loadError: string | null;
  exportVersion: string | null;
  executed: string[];
  connected: string[];
  pageErrors?: string[];
};

describe('frontend plugin sandbox script insertion', () => {
  jest.setTimeout(180000);

  it('does not execute a plugin script inserted into the host document', () => {
    const runner = path.join(__dirname, 'sandboxScriptInsertion.run.mjs');
    const repoRoot = path.resolve(__dirname, '../../../../..');
    const child = spawnSync(process.execPath, [runner], {
      cwd: repoRoot,
      encoding: 'utf8',
      timeout: 150000,
      env: process.env,
    });

    if (child.status !== 0) {
      throw new Error(`Sandbox probe failed to run (status ${child.status}).\n${child.stdout}\n${child.stderr}`);
    }

    const result = JSON.parse(child.stdout) as ProbeResult;
    expect(result).toMatchObject({
      factoryRequested: true,
      executed: [],
      connected: [],
    });
  });
});
