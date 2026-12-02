import { createDataFrame } from '@grafana/data';

import { createNodeGraphFrames, makeSpanMap } from './createNodeGraphFrames';

/**
 * Span ids are used as property names on a shared map. These names are special
 * in ordinary JavaScript objects: reading them returns a built-in object, and
 * writing them can change that built-in. The helper must keep the span record
 * off Object.prototype and off Object, including when a fix checks the key and
 * then writes it with another lookup.
 */
const dangerousIds = ['__proto__', 'constructor'] as const;

function traceFrame(spanID: string, parentSpanID = '') {
  return createDataFrame({
    fields: [
      { name: 'traceID', values: ['04450900759028499335'] },
      { name: 'spanID', values: [spanID] },
      { name: 'parentSpanID', values: [parentSpanID] },
      { name: 'operationName', values: ['store.validateQueryTimeRange'] },
      { name: 'serviceName', values: ['loki-all'] },
      { name: 'startTime', values: [1619712655875.4539] },
      { name: 'duration', values: [14.984] },
    ],
  });
}

function spansById(rows: Array<{ id: string; parentIds: string[]; marker: string }>) {
  return makeSpanMap((index) => {
    const row = rows[index];
    if (!row) {
      return undefined;
    }
    return {
      span: { marker: row.marker },
      id: row.id,
      parentIds: row.parentIds,
    };
  });
}

function clearSharedWrites() {
  delete (Object.prototype as { span?: unknown }).span;
  delete (Object.prototype as { children?: unknown }).children;
  delete (Object as { span?: unknown }).span;
  delete (Object as { children?: unknown }).children;
}

function expectNoSharedWrites(map?: object) {
  expect(Object.getOwnPropertyDescriptor(Object.prototype, 'span')).toBeUndefined();
  expect(Object.getOwnPropertyDescriptor(Object.prototype, 'children')).toBeUndefined();
  expect(Object.getOwnPropertyDescriptor(Object, 'span')).toBeUndefined();
  expect(Object.getOwnPropertyDescriptor(Object, 'children')).toBeUndefined();

  const inherited: string[] = [];
  for (const key in {}) {
    inherited.push(key);
  }
  expect(inherited).toEqual([]);

  const fresh = {};
  expect((fresh as { span?: unknown }).span).toBeUndefined();
  expect((fresh as { constructor: { span?: unknown } }).constructor.span).toBeUndefined();

  if (!map || map instanceof Map) {
    return;
  }

  // Assigning through ['__proto__'] replaces this object's prototype with the
  // span record even after an ownership check. A Map, a null-prototype object,
  // or an ordinary object that never writes that key does not.
  const proto = Object.getPrototypeOf(map);
  expect(proto === Object.prototype || proto === null).toBe(true);
}

describe('span ids are not written onto shared objects', () => {
  afterEach(() => {
    clearSharedWrites();
  });

  it.each(dangerousIds)('createNodeGraphFrames does not publish a %s span onto a shared object', (spanID) => {
    let thrown: unknown;
    try {
      createNodeGraphFrames(traceFrame(spanID, 'parent-span'));
    } catch (error) {
      thrown = error;
    }
    try {
      expectNoSharedWrites();
      expect(thrown).toBeUndefined();
    } finally {
      clearSharedWrites();
    }
  });

  it.each(dangerousIds)('createNodeGraphFrames does not publish a span whose parent id is %s', (parentSpanID) => {
    let thrown: unknown;
    try {
      createNodeGraphFrames(traceFrame('child-span', parentSpanID));
    } catch (error) {
      thrown = error;
    }
    try {
      expectNoSharedWrites();
      expect(thrown).toBeUndefined();
    } finally {
      clearSharedWrites();
    }
  });

  it.each(dangerousIds)('makeSpanMap does not publish a %s span onto a shared object', (id) => {
    let thrown: unknown;
    let map: object | undefined;
    try {
      map = spansById([
        { id, parentIds: ['parent-span'], marker: 'attacker-span' },
        { id: 'parent-span', parentIds: [], marker: 'parent' },
      ]);
    } catch (error) {
      thrown = error;
    }
    try {
      expectNoSharedWrites(map);
      expect(thrown).toBeUndefined();
      if (map && !(map instanceof Map)) {
        expect(Object.hasOwn(map, 'parent-span')).toBe(true);
      }
    } finally {
      clearSharedWrites();
    }
  });

  it.each(dangerousIds)('makeSpanMap does not publish a span whose parent id is %s', (parentId) => {
    let thrown: unknown;
    let map: object | undefined;
    try {
      map = spansById([{ id: 'child-span', parentIds: [parentId], marker: 'child' }]);
    } catch (error) {
      thrown = error;
    }
    try {
      expectNoSharedWrites(map);
      expect(thrown).toBeUndefined();
    } finally {
      clearSharedWrites();
    }
  });
});
