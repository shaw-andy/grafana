// The MIT License (MIT)
//
// Copyright (c) 2014 Mathias Buus
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
// THE SOFTWARE.

const INDENT = '    ';

// Rendering recurses once per nesting level, so span attributes must not be able to pick the depth.
export const MAX_JSON_MARKUP_DEPTH = 100;
export const MAX_JSON_MARKUP_CONTAINERS = 10000;
export const TRUNCATED_JSON_MARKUP = '…';

function isContainer(doc) {
  return doc !== null && typeof doc === 'object' && type(doc) !== 'date';
}

function childValues(doc) {
  return Array.isArray(doc) ? doc : Object.values(doc);
}

// Iterative so that the check itself cannot overflow the stack on hostile input.
export function exceedsJsonMarkupLimits(doc) {
  const stack = [[doc, 0]];
  let containers = 0;
  while (stack.length) {
    const [value, depth] = stack.pop();
    if (!isContainer(value)) {
      continue;
    }
    containers++;
    if (depth >= MAX_JSON_MARKUP_DEPTH || containers > MAX_JSON_MARKUP_CONTAINERS) {
      return true;
    }
    for (const child of childValues(value)) {
      stack.push([child, depth + 1]);
    }
  }
  return false;
}

function inlineRule(objRule) {
  let str = '';
  objRule &&
    Object.keys(objRule).forEach(function (rule) {
      str += rule + ':' + objRule[rule] + ';';
    });
  return str;
}

function Stylize(styleFile) {
  function styleClass(cssClass) {
    return 'class="' + cssClass + '"';
  }

  function styleInline(cssClass) {
    return 'style="' + inlineRule(styleFile['.' + cssClass]) + '"';
  }

  if (!styleFile) {
    return styleClass;
  }
  return styleInline;
}

function type(doc) {
  if (doc === null) {
    return 'null';
  }
  if (Array.isArray(doc)) {
    return 'array';
  }
  if (typeof doc === 'string' && /^https?:/.test(doc)) {
    return 'link';
  }
  if (typeof doc === 'object' && typeof doc.toISOString === 'function') {
    return 'date';
  }

  return typeof doc;
}

function escape(str) {
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

export default function jsonMarkup(doc, styleFile) {
  let indent = '';
  let depth = 0;
  let containers = 0;
  const style = Stylize(styleFile);

  function visitContainer(list, start, end, fn) {
    containers++;
    if (depth >= MAX_JSON_MARKUP_DEPTH || containers > MAX_JSON_MARKUP_CONTAINERS) {
      return list.length ? start + TRUNCATED_JSON_MARKUP + end : start + ' ' + end;
    }
    depth++;
    try {
      return forEach(list, start, end, fn);
    } finally {
      depth--;
    }
  }

  let forEach = function (list, start, end, fn) {
    if (!list.length) {
      return start + ' ' + end;
    }

    let out = start + '\n';

    indent += INDENT;
    list.forEach(function (key, i) {
      out += indent + fn(key) + (i < list.length - 1 ? ',' : '') + '\n';
    });
    indent = indent.slice(0, -INDENT.length);

    return out + indent + end;
  };

  function visit(obj) {
    if (obj === undefined) {
      return '';
    }

    // Quote only nested JSON strings; top-level attribute values render as plain text
    function wrapString(value) {
      return indent ? '"' + value + '"' : value;
    }

    switch (type(obj)) {
      case 'boolean':
        return '<span ' + style('json-markup-bool') + '>' + obj + '</span>';

      case 'number':
        return '<span ' + style('json-markup-number') + '>' + obj + '</span>';

      case 'date':
        return '<span class="json-markup-string">' + wrapString(escape(obj.toISOString())) + '</span>';

      case 'null':
        return '<span ' + style('json-markup-null') + '>null</span>';

      case 'string':
        return (
          '<span ' +
          style('json-markup-string') +
          '>' +
          wrapString(escape(obj.replace(/\n/g, '\n' + indent))) +
          '</span>'
        );

      case 'link':
        return (
          '<span ' +
          style('json-markup-string') +
          '>' +
          wrapString('<a href="' + encodeURI(obj) + '">' + escape(obj) + '</a>') +
          '</span>'
        );

      case 'array':
        return visitContainer(obj, '[', ']', visit);

      case 'object':
        const keys = Object.keys(obj).filter(function (key) {
          return obj[key] !== undefined;
        });

        return visitContainer(keys, '{', '}', function (key) {
          return '<span ' + style('json-markup-key') + '>"' + escape(key) + '":</span> ' + visit(obj[key]);
        });
    }

    return '';
  }

  return '<div ' + style('json-markup') + '>' + visit(doc) + '</div>';
}
