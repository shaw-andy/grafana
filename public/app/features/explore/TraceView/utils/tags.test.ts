import { type Trace } from '../components/types/trace';

import { getTraceTagValues } from './tags';

function spanWithStatus(spanID: string, statusCode: number | string) {
  return {
    spanID,
    operationName: 'op',
    statusCode,
    tags: [],
    process: { serviceName: 'svc', tags: [] },
    logs: [],
  };
}

function traceWith(spans: ReturnType<typeof spanWith>[]): Trace {
  return { spans } as unknown as Trace;
}

function expectStatusValues(actual: string[], required: string[], optionalRaw: string[]) {
  for (const value of required) {
    expect(actual).toContain(value);
  }
  const allowed = new Set([...required, ...optionalRaw]);
  expect(actual.every((value) => allowed.has(value))).toBe(true);
}

describe('getTraceTagValues status codes', () => {
  it('lists defined status labels when another span uses a code outside 0, 1, and 2', () => {
    const values = getTraceTagValues(
      traceWith([spanWithStatus('ok', 1), spanWithStatus('bad', 99), spanWithStatus('err', 2)]),
      'status'
    );
    expectStatusValues(values, ['ok', 'error'], ['99']);
  });

  it('lists defined status labels when another span names its status', () => {
    const values = getTraceTagValues(
      traceWith([spanWithStatus('ok', 1), spanWithStatus('named', 'ERROR'), spanWithStatus('unset', 0)]),
      'status'
    );
    expectStatusValues(values, ['ok', 'unset'], ['ERROR']);
  });
});
