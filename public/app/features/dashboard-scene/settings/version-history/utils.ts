import { compare, type Operation } from 'fast-json-patch';
// @ts-ignore
import jsonMap from 'json-source-map';
import { flow, get, isArray, isEmpty, last, sortBy, tail, toNumber, isNaN } from 'lodash';

export type Diff = {
  op: 'add' | 'replace' | 'remove' | 'copy' | 'test' | '_get' | 'move';
  value: unknown;
  originalValue: unknown;
  path: string[];
  startLineNumber: number;
  endLineNumber: number;
};

export type Diffs = {
  [key: string]: Diff[];
};

type JSONValue = string | Object;

export const jsonDiff = (lhs: JSONValue, rhs: JSONValue): Diffs => {
  const diffs = compare(lhs, rhs);
  const lhsMap = jsonMap.stringify(lhs, null, 2);
  const rhsMap = jsonMap.stringify(rhs, null, 2);

  const getDiffInformation = (diffs: Operation[]): Diff[] => {
    return diffs.map((diff) => {
      let originalValue = undefined;
      let value = undefined;
      let startLineNumber = 0;
      let endLineNumber = 0;

      const path = tail(diff.path.split('/'));

      if (diff.op === 'replace' && rhsMap.pointers[diff.path]) {
        originalValue = get(lhs, path);
        value = diff.value;
        startLineNumber = rhsMap.pointers[diff.path].value.line;
        endLineNumber = rhsMap.pointers[diff.path].valueEnd.line;
      }
      if (diff.op === 'add' && rhsMap.pointers[diff.path]) {
        value = diff.value;
        startLineNumber = rhsMap.pointers[diff.path].value.line;
        endLineNumber = rhsMap.pointers[diff.path].valueEnd.line;
      }
      if (diff.op === 'remove' && lhsMap.pointers[diff.path]) {
        originalValue = get(lhs, path);
        startLineNumber = lhsMap.pointers[diff.path].value.line;
        endLineNumber = lhsMap.pointers[diff.path].valueEnd.line;
      }

      return {
        op: diff.op,
        value,
        path,
        originalValue,
        startLineNumber,
        endLineNumber,
      };
    });
  };

  const sortByLineNumber = (diffs: Diff[]) => sortBy(diffs, 'startLineNumber');
  // Keys come from user-controlled JSON, so names such as `__proto__` or `toString`
  // must not resolve to Object.prototype members.
  const groupByPath = (diffs: Diff[]): Diffs => {
    const groups = new Map<string, Diff[]>();
    for (const value of diffs) {
      const groupKey: string = value.path[0];
      const group = groups.get(groupKey);
      if (group) {
        group.push(value);
      } else {
        groups.set(groupKey, [value]);
      }
    }

    // defineProperty creates an own data property even for `__proto__`, where assignment would invoke the setter.
    const result: Diffs = {};
    for (const [groupKey, group] of groups) {
      Object.defineProperty(result, groupKey, { value: group, enumerable: true, writable: true, configurable: true });
    }
    return result;
  };

  return flow([getDiffInformation, sortByLineNumber, groupByPath])(diffs);
};

export const getDiffText = (diff: Diff, showProp = true) => {
  const prop = last(diff.path)!;
  const propIsNumeric = isNumeric(prop);
  const val = diff.op === 'remove' ? diff.originalValue : diff.value;
  let text = getDiffOperationText(diff.op);

  if (showProp) {
    if (propIsNumeric) {
      text += ` item ${prop}`;
    } else {
      if (isArray(val) && !isEmpty(val)) {
        text += ` ${val.length} ${prop}`;
      } else {
        text += ` ${prop}`;
      }
    }
  }

  return text;
};

const isNumeric = (value: string) => !isNaN(toNumber(value));

export const getDiffOperationText = (operation: string): string => {
  if (operation === 'add') {
    return 'added';
  }
  if (operation === 'remove') {
    return 'deleted';
  }
  return 'changed';
};
