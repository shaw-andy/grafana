import { render } from '@testing-library/react';

import { applyFieldOverrides, createTheme, FieldType, toDataFrame } from '@grafana/data';
import { mockClientSize } from '@grafana/test-utils';

import { TableNG } from './TableNG';
import { parseStyleJson } from './utils';

beforeAll(() => {
  mockClientSize({ width: 800, height: 600 });
});

const SAFE_STYLE = {
  color: '#ff00aa',
  backgroundColor: 'rgb(1, 2, 3)',
  textAlign: 'right',
} as const;

// A hidden column is still on the row. Its JSON is what "Styling from field" paints.
const LOGOUT_STYLE = JSON.stringify({
  color: 'red',
  backgroundColor: '#112233',
  textAlign: 'right',
  background: 'url(/logout)',
  backgroundImage: 'url("/logout")',
  listStyleImage: 'url(/logout)',
  cursor: 'url(/logout), auto',
});

type StyleDecl = CSSStyleDeclaration & {
  _setProperty: (name: string, value: string | null, priority?: string | null) => void;
};

describe('table cell style JSON', () => {
  it('returns only a single safe color, background color, or alignment', () => {
    expect(
      parseStyleJson(
        JSON.stringify({
          ...SAFE_STYLE,
          backgroundColor: 'rgba(0, 0, 0, 0.5)',
        })
      )
    ).toEqual({
      color: '#ff00aa',
      backgroundColor: 'rgba(0, 0, 0, 0.5)',
      textAlign: 'right',
    });

    expect(parseStyleJson(JSON.stringify({ color: 'rgb(1, 2, 3)', textAlign: 'center' }))).toEqual({
      color: 'rgb(1, 2, 3)',
      textAlign: 'center',
    });
    expect(parseStyleJson(JSON.stringify({ color: 'hsl(120, 100%, 50%)', textAlign: 'center' }))).toEqual({
      color: 'hsl(120, 100%, 50%)',
      textAlign: 'center',
    });
    expect(parseStyleJson(JSON.stringify({ backgroundColor: 'hsla(120, 100%, 50%, 0.4)' }))).toEqual({
      backgroundColor: 'hsla(120, 100%, 50%, 0.4)',
    });
    expect(parseStyleJson(JSON.stringify({ color: 'rebeccapurple', textAlign: 'left' }))).toEqual({
      color: 'rebeccapurple',
      textAlign: 'left',
    });
    expect(parseStyleJson(JSON.stringify({ color: '  #abc  ', textAlign: 'end' }))).toEqual({
      color: '#abc',
      textAlign: 'end',
    });
    expect(parseStyleJson('{"color":"#abcd","backgroundColor":"#aabbccdd","textAlign":"justify"}')).toEqual({
      color: '#abcd',
      backgroundColor: '#aabbccdd',
      textAlign: 'justify',
    });
    expect(parseStyleJson('{"textAlign":"start","color":"transparent"}')).toEqual({
      textAlign: 'start',
      color: 'transparent',
    });
  });

  it('drops url-bearing properties, unknown keys, and unsafe values, and keeps the safe ones', () => {
    expect(
      parseStyleJson(
        JSON.stringify({
          color: 'red',
          textAlign: 'left',
          background: 'url(/logout)',
          backgroundImage: 'url("/logout")',
          'background-image': 'url(/logout)',
          listStyleImage: 'url(/logout)',
          cursor: 'url(/logout), auto',
          borderImage: 'url(/logout)',
          maskImage: 'url(/logout)',
          WebkitMaskImage: 'url(/logout)',
          fontSize: '12px',
          opacity: '0.2',
          notARealStyle: 'someValue',
        })
      )
    ).toEqual({ color: 'red', textAlign: 'left' });

    // A backslash is not a color or alignment. Dropping only values that contain "url(" would keep this.
    expect(parseStyleJson(JSON.stringify({ color: '#fff', backgroundImage: '\\75 rl(/logout)' }))).toEqual({
      color: '#fff',
    });
    expect(parseStyleJson('{"background":"url(/logout)"}') ?? {}).toEqual({});
    expect(parseStyleJson('{"color":"red; background: url(/logout)"}') ?? {}).toEqual({});
    expect(parseStyleJson('{"color":"url(/logout)"}') ?? {}).toEqual({});
    expect(parseStyleJson('{"color":"expression(alert(1))"}') ?? {}).toEqual({});
    expect(parseStyleJson('{"backgroundColor":"rgb(1, 2, 3, url(/logout))"}') ?? {}).toEqual({});
    expect(parseStyleJson('{"backgroundColor":"image-set(url(/logout) 1x)"}') ?? {}).toEqual({});
    expect(parseStyleJson('{"textAlign":"left; background: url(/logout)"}') ?? {}).toEqual({});
    expect(parseStyleJson('{"textAlign":"url(/logout)"}') ?? {}).toEqual({});
    expect(parseStyleJson('{"color":"\\\\75 rl(/logout)"}') ?? {}).toEqual({});
    expect(parseStyleJson('{"notARealStyle":"someValue","fontSize":"12px"}') ?? {}).toEqual({});
  });

  describe('painted cell', () => {
    const writes: string[] = [];
    let originalSetProperty: StyleDecl['_setProperty'];

    beforeEach(() => {
      writes.length = 0;
      const proto = CSSStyleDeclaration.prototype as StyleDecl;
      if (typeof proto._setProperty !== 'function') {
        throw new Error('CSSStyleDeclaration._setProperty is missing; the style spy cannot see assignments');
      }
      originalSetProperty = proto._setProperty;
      proto._setProperty = function (this: CSSStyleDeclaration, name, value, priority) {
        if (value != null && value !== '') {
          writes.push(`${name}:${value}`);
        }
        return originalSetProperty.call(this, name, value, priority);
      };
    });

    afterEach(() => {
      (CSSStyleDeclaration.prototype as StyleDecl)._setProperty = originalSetProperty;
    });

    it('does not assign a CSS url from a hidden style field when the cell is painted', () => {
      const frame = applyFieldOverrides({
        data: [
          toDataFrame({
            name: 'styled',
            fields: [
              { name: 'Status', type: FieldType.string, values: ['up'] },
              { name: 'Host', type: FieldType.string, values: ['web'] },
              {
                name: 'css',
                type: FieldType.string,
                values: [LOGOUT_STYLE],
                config: { custom: { hideFrom: { viz: true } } },
              },
            ],
          }),
        ],
        fieldConfig: { defaults: {}, overrides: [] },
        replaceVariables: (value) => value,
        theme: createTheme(),
      })[0];

      // applyFieldOverrides copies config but does not know the table's custom styleField option.
      // The panel test covers that copy. Here the field already carries the option the renderer reads.
      const status = frame.fields.find((field) => field.name === 'Status');
      if (!status) {
        throw new Error('missing Status field');
      }
      status.config.custom = { ...status.config.custom, styleField: 'css' };

      const { container } = render(<TableNG data={frame} width={800} height={600} enableVirtualization={false} />);
      const cells = Array.from(container.querySelectorAll<HTMLElement>('[role="gridcell"]'));
      const painted = cells.map((cell) => cell.style.cssText);
      const statusCell = cells.find((cell) => cell.textContent?.includes('up'));

      expect(statusCell).toBeDefined();
      expect(statusCell!.style.cssText).toMatch(/text-align:\s*right/i);
      expect(statusCell!.style.cssText).toMatch(/red|#ff0000|rgb\(\s*255\s*,\s*0\s*,\s*0\s*\)/i);
      expect(statusCell!.style.cssText).toMatch(/#112233|rgb\(\s*17\s*,\s*34\s*,\s*51\s*\)/i);
      expect(painted.join('\n')).not.toMatch(/url\s*\(/i);
      expect(painted.join('\n')).not.toMatch(/logout/i);
      expect(writes.filter((value) => /url\s*\(|logout/i.test(value))).toEqual([]);
    });
  });
});
