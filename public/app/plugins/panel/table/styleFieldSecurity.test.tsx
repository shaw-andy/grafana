import { render } from '@testing-library/react';

import {
  applyFieldOverrides,
  createTheme,
  FieldType,
  standardEditorsRegistry,
  standardFieldConfigEditorRegistry,
  toDataFrame,
} from '@grafana/data';
import { mockClientSize } from '@grafana/test-utils';
import { TableNG } from '@grafana/ui/unstable';
import { getAllOptionEditors, getAllStandardFieldConfigs } from 'app/core/components/OptionsUI/registry';

import { plugin } from './module';

standardEditorsRegistry.setInit(getAllOptionEditors);
standardFieldConfigEditorRegistry.setInit(getAllStandardFieldConfigs);

beforeAll(() => {
  mockClientSize({ width: 800, height: 600 });
});

const LOGOUT_STYLE = JSON.stringify({
  color: 'red',
  backgroundColor: '#112233',
  textAlign: 'right',
  background: 'url(/logout)',
  backgroundImage: 'url("/logout")',
  listStyleImage: 'url(/logout)',
  cursor: 'url(/logout), auto',
});

function frameWithStyleColumn() {
  return toDataFrame({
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
  });
}

type StyleDecl = CSSStyleDeclaration & {
  _setProperty: (name: string, value: string | null, priority?: string | null) => void;
};

describe('table Styling from field', () => {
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

  it('applies a saved per-column styleField override without painting a CSS url', () => {
    const [frame] = applyFieldOverrides({
      data: [frameWithStyleColumn()],
      fieldConfig: {
        defaults: {},
        overrides: [
          {
            matcher: { id: 'byName', options: 'Status' },
            properties: [{ id: 'custom.styleField', value: 'css' }],
          },
        ],
      },
      fieldConfigRegistry: plugin.fieldConfigRegistry,
      replaceVariables: (value) => value,
      theme: createTheme(),
    });

    const status = frame.fields.find((field) => field.name === 'Status');
    expect(status?.config.custom?.styleField).toBe('css');

    const { container } = render(<TableNG data={frame} width={800} height={600} enableVirtualization={false} />);
    const cells = Array.from(container.querySelectorAll<HTMLElement>('[role="gridcell"]'));
    const statusCell = cells.find((cell) => cell.textContent?.includes('up'));
    const hostCell = cells.find((cell) => cell.textContent?.includes('web'));

    expect(statusCell).toBeDefined();
    expect(hostCell).toBeDefined();
    expect(statusCell!.style.cssText).toMatch(/text-align:\s*right/i);
    expect(statusCell!.style.cssText).toMatch(/red|#ff0000|rgb\(\s*255\s*,\s*0\s*,\s*0\s*\)/i);
    expect(statusCell!.style.cssText).toMatch(/#112233|rgb\(\s*17\s*,\s*34\s*,\s*51\s*\)/i);
    expect(statusCell!.style.cssText).not.toMatch(/url\s*\(|logout/i);
    expect(hostCell!.style.cssText).not.toMatch(/url\s*\(|logout/i);
    expect(writes.filter((value) => /url\s*\(|logout/i.test(value))).toEqual([]);
  });

  it('applies a saved default styleField without painting a CSS url', () => {
    const [frame] = applyFieldOverrides({
      data: [frameWithStyleColumn()],
      fieldConfig: {
        defaults: { custom: { styleField: 'css' } },
        overrides: [],
      },
      fieldConfigRegistry: plugin.fieldConfigRegistry,
      replaceVariables: (value) => value,
      theme: createTheme(),
    });

    expect(frame.fields.find((field) => field.name === 'Status')?.config.custom?.styleField).toBe('css');
    expect(frame.fields.find((field) => field.name === 'Host')?.config.custom?.styleField).toBe('css');

    const { container } = render(<TableNG data={frame} width={800} height={600} enableVirtualization={false} />);
    const painted = Array.from(container.querySelectorAll<HTMLElement>('[role="gridcell"]')).map(
      (cell) => cell.style.cssText
    );

    expect(painted.some((cssText) => /text-align:\s*right/i.test(cssText))).toBe(true);
    expect(painted.join('\n')).not.toMatch(/url\s*\(|logout/i);
    expect(writes.filter((value) => /url\s*\(|logout/i.test(value))).toEqual([]);
  });
});
