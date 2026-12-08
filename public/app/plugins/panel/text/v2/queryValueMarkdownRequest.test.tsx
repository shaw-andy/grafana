import { render, screen } from '@testing-library/react';
import { initTemplateSrv } from 'test/helpers/initTemplateSrv';

import { createTheme, FieldType, getDisplayProcessor, type InterpolateFunction, toDataFrame } from '@grafana/data';
import { FlagKeys } from '@grafana/runtime/internal';
import { setTestFlags } from '@grafana/test-utils/unstable';

import { MarkdownCell } from '../../../../../../packages/grafana-ui/src/components/Table/TableNG/Cells/MarkdownCell';
import { RenderMode, TextMode } from '../panelcfg.gen';
import { TextPanel } from '../v1/TextPanel';

import { interpolateTemplate, renderContent } from './renderContent';
import { createData, createProps, renderPanel } from './test-utils';
import { transformContent } from './utils';

/**
 * Saved markdown stays markdown. A query value substituted into it must stay text,
 * so a markdown image in that value cannot make the viewer request the address.
 */
const LEGEND = '![legend](https://example.com/legend.png)';
const LEGEND_URL = 'https://example.com/legend.png';
const LOGOUT_IMAGE = '![csrf-probe](/logout)';
const SWITCH_ORG_IMAGE = '![csrf-probe](/profile/switch-org/2)';
const RAW_LOGOUT_IMAGE = '<img alt="csrf-probe" src="/logout">';
const REFERENCE_LOGOUT_IMAGE = '![csrf-probe][csrfref]\n\n[csrfref]: /logout';

const ATTACK_PATHS = ['/logout', '/profile/switch-org/'];

type ValueSource = 'value' | 'label' | 'frame';

function templateAround(expression: string): string {
  return `${LEGEND}\n\nBefore\n\n${expression}`;
}

function replaceVariables(): InterpolateFunction {
  const templateSrv = initTemplateSrv('hello', []);
  return (target, scopedVars, format) => templateSrv.replace(target, scopedVars, format);
}

function replaceQueryVariable(value: string): InterpolateFunction {
  const templateSrv = initTemplateSrv('hello', [
    { type: 'query', name: 'message', current: { value, text: value } },
  ]);
  return (target, scopedVars, format) => templateSrv.replace(target, scopedVars, format);
}

function seriesFor(payload: string, source: ValueSource) {
  const frame = toDataFrame({
    name: source === 'frame' ? payload : 'logs',
    refId: 'A',
    fields: [
      { name: 'time', type: FieldType.time, values: [0] },
      { name: 'message', type: FieldType.string, values: [source === 'value' ? payload : 'plain'] },
    ],
  });
  const field = frame.fields[1];
  if (source === 'label') {
    field.labels = { note: payload };
  }
  field.display = getDisplayProcessor({ field, theme: createTheme() });
  return [frame];
}

function renderMarkdown(content: string, payload: string, source: ValueSource, renderMode: RenderMode) {
  const template = {
    content,
    series: seriesFor(payload, source),
    renderMode,
    mode: TextMode.Markdown,
    format: 'html' as const,
  };
  const interpolate = replaceVariables();
  const panelHtml = renderContent(template, interpolate, false);
  const previewHtml = transformContent(TextMode.Markdown, interpolateTemplate(template, interpolate), false);

  // The viewer and the edit preview call these two steps separately. They have to agree.
  expect(previewHtml).toBe(panelHtml);
  return panelHtml;
}

function automaticRequestValues(root: ParentNode): string[] {
  const values: string[] = [];
  const take = (element: Element, name: string) => {
    const value = element.getAttribute(name);
    if (value) {
      values.push(value);
    }
  };

  root.querySelectorAll('img, video, audio, source, iframe, embed, track, input').forEach((element) => {
    take(element, 'src');
    take(element, 'srcset');
    take(element, 'poster');
  });
  root.querySelectorAll('object').forEach((element) => take(element, 'data'));
  root.querySelectorAll('link, image, use').forEach((element) => {
    take(element, 'href');
    take(element, 'xlink:href');
  });
  root.querySelectorAll('[style]').forEach((element) => take(element, 'style'));
  return values;
}

function assertQueryValueIsText(html: string, payload: string) {
  const doc = new DOMParser().parseFromString(html, 'text/html');
  const text = doc.body.textContent ?? '';

  const attackPath = ATTACK_PATHS.find((path) => payload.includes(path));
  if (!attackPath) {
    throw new Error('payload has no attack path');
  }
  // The value was substituted. The assertions below require it to be text, not a request.
  expect(html).toContain(attackPath);

  expect(text).toContain('Before');
  expect(text).toContain(payload);

  const urls = automaticRequestValues(doc);
  expect(urls).toContain(LEGEND_URL);
  expect(urls.some((url) => ATTACK_PATHS.some((path) => url.includes(path)))).toBe(false);
}

describe('query values parsed as markdown', () => {
  beforeEach(() => {
    setTestFlags({ [FlagKeys.TextNewFeatures]: true });
  });

  afterAll(() => {
    setTestFlags({});
  });

  describe('text panel', () => {
    it.each<[string, string, string, RenderMode, ValueSource]>([
      ['reduced ${__value.text}', '${__value.text}', LOGOUT_IMAGE, RenderMode.Once, 'value'],
      ['reduced ${__value}', '${__value}', SWITCH_ORG_IMAGE, RenderMode.Once, 'value'],
      ['per-row ${__value.text}', '${__value.text}', LOGOUT_IMAGE, RenderMode.PerRow, 'value'],
      ['per-row ${__data.fields.message}', '${__data.fields.message}', SWITCH_ORG_IMAGE, RenderMode.PerRow, 'value'],
      ['per-row ${__field.labels.note}', '${__field.labels.note}', LOGOUT_IMAGE, RenderMode.PerRow, 'label'],
      ['per-row ${__series.name}', '${__series.name}', SWITCH_ORG_IMAGE, RenderMode.PerRow, 'frame'],
      ['handlebars field per row', '{{message}}', LOGOUT_IMAGE, RenderMode.PerRow, 'value'],
      ['handlebars formatted field per row', '{{fmt.message}}', SWITCH_ORG_IMAGE, RenderMode.PerRow, 'value'],
      ['handlebars unescaped field per row', '{{{message}}}', RAW_LOGOUT_IMAGE, RenderMode.PerRow, 'value'],
      ['handlebars each row', '{{#each data}}{{message}}{{/each}}', LOGOUT_IMAGE, RenderMode.Once, 'value'],
      [
        'handlebars each unescaped field',
        '{{#each data}}{{{message}}}{{/each}}',
        RAW_LOGOUT_IMAGE,
        RenderMode.Once,
        'value',
      ],
      ['reference image in the value', '${__value.text}', REFERENCE_LOGOUT_IMAGE, RenderMode.Once, 'value'],
    ])('%s stays text and does not request the address', (_name, expression, payload, renderMode, source) => {
      assertQueryValueIsText(renderMarkdown(templateAround(expression), payload, source, renderMode), payload);
    });

    it('substitutes the reduced value when text.newFeatures is off', () => {
      setTestFlags({ [FlagKeys.TextNewFeatures]: false });

      assertQueryValueIsText(
        renderMarkdown(templateAround('${__value.text}'), LOGOUT_IMAGE, 'value', RenderMode.Once),
        LOGOUT_IMAGE
      );
    });

    it('uses the latest non-time value, not an earlier row', () => {
      const frame = toDataFrame({
        name: 'logs',
        refId: 'A',
        fields: [
          { name: 'time', type: FieldType.time, values: [0, 1] },
          { name: 'message', type: FieldType.string, values: ['plain', LOGOUT_IMAGE] },
        ],
      });
      frame.fields[1].display = getDisplayProcessor({ field: frame.fields[1], theme: createTheme() });
      const template = {
        content: templateAround('${__value.text}'),
        series: [frame],
        renderMode: RenderMode.Once,
        mode: TextMode.Markdown,
        format: 'html' as const,
      };

      assertQueryValueIsText(renderContent(template, replaceVariables(), false), LOGOUT_IMAGE);
    });

    it('shows an html-mode value as text without requesting it', () => {
      const html = renderContent(
        {
          content: templateAround('${__value.text}'),
          series: seriesFor(LOGOUT_IMAGE, 'value'),
          renderMode: RenderMode.Once,
          mode: TextMode.HTML,
          format: 'html',
        },
        replaceVariables(),
        false
      );
      const doc = new DOMParser().parseFromString(html, 'text/html');

      expect(doc.body.textContent).toContain(LOGOUT_IMAGE);
      expect(automaticRequestValues(doc).some((url) => url.includes('/logout'))).toBe(false);
    });

    it('inserts the viewer html without a logout image', () => {
      renderPanel(
        createProps(replaceVariables(), {
          data: createData(seriesFor(LOGOUT_IMAGE, 'value')),
          options: {
            content: templateAround('${__value.text}'),
            mode: TextMode.Markdown,
            renderMode: RenderMode.Once,
          },
        })
      );

      const inserted = screen.getByTestId('TextNGPanel-converted-content');
      expect(inserted.textContent).toContain(LOGOUT_IMAGE);
      expect(automaticRequestValues(inserted).some((url) => url.includes('/logout'))).toBe(false);
      expect(inserted.querySelector('img[src="https://example.com/legend.png"]')).not.toBeNull();
    });
  });

  describe('original text panel', () => {
    it('renders a query variable as text instead of requesting /logout', () => {
      render(
        <TextPanel
          {...createProps(replaceQueryVariable(LOGOUT_IMAGE), {
            options: { content: templateAround('${message}'), mode: TextMode.Markdown },
          })}
        />
      );

      const inserted = screen.getByTestId('TextPanel-converted-content');
      expect(inserted.innerHTML).toContain('/logout');
      expect(inserted.textContent).toContain(LOGOUT_IMAGE);
      expect(automaticRequestValues(inserted).some((url) => url.includes('/logout'))).toBe(false);
      expect(inserted.querySelector('img[src="https://example.com/legend.png"]')).not.toBeNull();
    });
  });

  describe('table markdown cell', () => {
    it('renders a query value as text instead of requesting /logout', () => {
      const frame = toDataFrame({
        fields: [{ name: 'message', type: FieldType.string, values: [LOGOUT_IMAGE] }],
      });
      const field = frame.fields[0];
      field.display = getDisplayProcessor({ field, theme: createTheme() });

      render(<MarkdownCell field={field} rowIdx={0} disableSanitizeHtml={false} />);

      expect(screen.getByText(LOGOUT_IMAGE, { exact: false })).toBeInTheDocument();
      expect(automaticRequestValues(document.body).some((url) => url.includes('/logout'))).toBe(false);
    });
  });
});
