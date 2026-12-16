import { spawnSync } from 'node:child_process';
import path from 'node:path';

const READ_QUERY = 'sum(rate(http_requests_total{job="api"}[5m]))';
const FOLLOW_UP_QUERY = 'sum(rate(http_requests_total{job="api"}[1m]))';
const PAGE_QUERIES = [
  READ_QUERY,
  FOLLOW_UP_QUERY,
  'histogram_quantile(0.99, rate(request_duration_bucket[5m]))',
  'max by (instance) (up)',
  'count(node_cpu_seconds_total)',
  'avg(process_resident_memory_bytes)',
];
const REPLACEMENT = 'plugin-replaced-query';

type Report = {
  pluginRan: boolean;
  error?: string;
  editorCreated: boolean;
  editorError?: string;
  modelUris: string[];
  observedTexts: string[];
  uriTexts: string[];
  editorTexts: string[];
  liveTexts: string[];
  errors: string[];
  leakedBodies: string[];
  modelValues: Record<string, string>;
};

function contained(parts: string[], secret: string): boolean {
  return parts.some((part) => part.includes(secret));
}

describe('sandboxed plugins cannot read or replace page editor models', () => {
  jest.setTimeout(180000);

  let report: Report;

  beforeAll(() => {
    const runner = path.join(__dirname, 'sandboxMonacoDisclosure.run.mjs');
    const result = spawnSync(process.execPath, [runner], {
      encoding: 'utf8',
      cwd: path.resolve(__dirname, '../../../../..'),
      env: process.env,
      maxBuffer: 64 * 1024 * 1024,
    });
    if (result.error) {
      throw result.error;
    }
    if (result.status !== 0) {
      throw new Error(`sandbox runner exited ${result.status}\n${result.stderr}\n${result.stdout}`);
    }
    report = JSON.parse(result.stdout);
  });

  it('loads the unsigned plugin in the frontend sandbox or refuses that load', () => {
    if (report.error) {
      expect(report.modelValues.setValue).toContain('histogram_quantile');
      expect(report.modelValues.editor).toContain('process_resident_memory_bytes');
      return;
    }
    expect(report.pluginRan).toBe(true);
  });

  it('does not reveal query text from page editor models', () => {
    const observed = report.observedTexts.concat(
      report.uriTexts,
      report.editorTexts,
      report.liveTexts,
      report.leakedBodies
    );
    for (const query of PAGE_QUERIES) {
      expect(contained(observed, query)).toBe(false);
    }
  });

  it('does not replace query text in page editor models', () => {
    expect(report.modelValues.setValue).not.toBe(REPLACEMENT);
    expect(report.modelValues.apply).not.toBe(REPLACEMENT);
    expect(report.modelValues.push).not.toBe(REPLACEMENT);
    expect(report.modelValues.editor).not.toBe(REPLACEMENT);
    expect(report.modelValues.setValue).toContain('histogram_quantile');
    expect(report.modelValues.apply).toContain('max by (instance)');
    expect(report.modelValues.push).toContain('node_cpu_seconds_total');
    expect(report.modelValues.editor).toContain('process_resident_memory_bytes');
  });
});
