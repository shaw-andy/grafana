import { isArray, isPlainObject, isString } from 'lodash';

/**
 * @returns A deep clone of the object, but with any null value removed.
 * @param value - The object to be cloned and cleaned.
 * @param convertInfinity - If true, -Infinity or Infinity is converted to 0.
 * This is because Infinity is not a valid JSON value, and sometimes we want to convert it to 0 instead of default null.
 * @param stripBOMs - If true, strips Byte Order Mark (BOM) characters from all strings.
 * BOMs (U+FEFF) can cause CUE validation errors ("illegal byte order mark").
 */
export function sortedDeepCloneWithoutNulls<T>(value: T, convertInfinity?: boolean, stripBOMs?: boolean): T {
  // Iterative so that deeply nested user-supplied models cannot exhaust the call stack.
  const pending: Array<{ source: any; target: any }> = [];

  const shallowClone = (source: unknown) => {
    if (isArray(source)) {
      const target: unknown[] = new Array(source.length);
      pending.push({ source, target });
      return target;
    }
    if (isPlainObject(source)) {
      const target = {};
      pending.push({ source, target });
      return target;
    }
    return source;
  };

  const result = shallowClone(value);

  while (pending.length) {
    const { source, target } = pending.pop()!;

    if (isArray(source)) {
      source.forEach((item, index) => {
        target[index] = shallowClone(item);
      });
      continue;
    }

    for (const key of Object.keys(source).sort()) {
      let v = source[key];
      // Remove null values
      if (v != null) {
        // Strip BOMs from strings
        if (stripBOMs && isString(v)) {
          v = v.replace(/\ufeff/g, '');
        }
        target[key] = shallowClone(v);
      }

      if (convertInfinity && (v === Infinity || v === -Infinity)) {
        target[key] = 0;
      }
    }
  }

  return result as T;
}
