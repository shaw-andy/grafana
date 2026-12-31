import { sortedDeepCloneWithoutNulls } from './object';

describe('objects', () => {
  const value = {
    hello: null,
    world: {
      deeper: 10,
      foo: null,
      arr: [null, 1, 'hello'],
      value: -Infinity,
    },
    bar: undefined,
    simple: 'A',
  };

  it('returns a clean copy', () => {
    const copy = sortedDeepCloneWithoutNulls(value);
    expect(copy).toMatchObject({
      world: {
        deeper: 10,
        arr: [null, 1, 'hello'],
        value: -Infinity,
      },
      simple: 'A',
    });
    expect(value.hello).toBeNull();
    expect(value.world.foo).toBeNull();
    expect(value.bar).toBeUndefined();
  });

  it('returns a clean copy with Infinity converted to 0', () => {
    const copy = sortedDeepCloneWithoutNulls(value, true);
    expect(copy).toMatchObject({
      world: {
        deeper: 10,
        arr: [null, 1, 'hello'],
        value: 0,
      },
      simple: 'A',
    });
    expect(value.hello).toBeNull();
    expect(value.world.foo).toBeNull();
    expect(value.bar).toBeUndefined();
  });

  it('clones deeply nested objects without exhausting the call stack', () => {
    let nested: Record<string, unknown> = { leaf: 'value', empty: null };
    for (let index = 0; index < 10000; index++) {
      nested = { level: nested, skipped: null };
    }

    let copy = sortedDeepCloneWithoutNulls(nested);
    let depth = 0;
    while ('level' in copy) {
      expect(copy).not.toHaveProperty('skipped');
      copy = copy.level as Record<string, unknown>;
      depth++;
    }

    expect(depth).toBe(10000);
    expect(copy).toEqual({ leaf: 'value' });
  });

  it('sorts object keys and keeps array order', () => {
    const copy = sortedDeepCloneWithoutNulls({ b: [3, { z: 1, a: 2 }], a: 'first' });

    expect(JSON.stringify(copy)).toBe('{"a":"first","b":[3,{"a":2,"z":1}]}');
  });
});
