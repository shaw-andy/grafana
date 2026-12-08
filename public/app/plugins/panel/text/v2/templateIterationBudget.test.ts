import { initTemplateSrv } from 'test/helpers/initTemplateSrv';

import { type DataFrame, FieldType, type InterpolateFunction, toDataFrame } from '@grafana/data';
import { FlagKeys } from '@grafana/runtime/internal';
import { setTestFlags } from '@grafana/test-utils/unstable';

import { RenderMode, TextMode } from '../panelcfg.gen';

import { catchTemplateError, interpolateTemplate, renderContent } from './renderContent';

/**
 * Wall-clock budget for one render. Nested `each` / `split` run to completion before
 * MAX_RENDERED_CHARS is applied, so a length check stays green while the loops run.
 * A fix has to stop the walk itself; the bound is far above a capped render and far
 * below an uncapped nested walk.
 */
const RENDER_BUDGET_MS = 1000;

/** One `each` over a few hundred characters is ordinary template use and must finish. */
const BENIGN_SPLIT_WIDTH = 300;

/** Three nested splits of this width are 300^3 iterations, past both render caps. */
const EXPLOSIVE_SPLIT_WIDTH = 300;
const EXPLOSIVE_SPLIT_LEVELS = 3;
const EXPLOSIVE_SPLIT_EXPANSION = 27_000_000;

/** Four nested walks of this many rows stay under MAX_RENDERED_ROWS and still explode. */
const EXPLOSIVE_ROW_COUNT = 80;
const EXPLOSIVE_ROW_LEVELS = 4;
const EXPLOSIVE_ROW_EXPANSION = 40_960_000;

/** Three nested walks of a multi-value variable. 280^3 iterations. */
const EXPLOSIVE_VARIABLE_WIDTH = 280;
const EXPLOSIVE_VARIABLE_EXPANSION = 21_952_000;

beforeEach(() => {
  setTestFlags({ [FlagKeys.TextNewFeatures]: true });
});

afterAll(() => {
  setTestFlags({});
});

function createReplaceVariables(variables: unknown[] = []): InterpolateFunction {
  const templateSrv = initTemplateSrv('hello', variables);
  return (target, scopedVars, format) => templateSrv.replace(target, scopedVars, format);
}

function splitEach(levels: number, width: number, body: string): string {
  const chunk = 'a'.repeat(width);
  const open = Array.from({ length: levels }, () => `{{#each (split "${chunk}" "")}}`).join('');

  return `${open}${body}${'{{/each}}'.repeat(levels)}`;
}

function rowEach(levels: number, body: string): string {
  const open = '{{#each data}}' + '{{#each @root.data}}'.repeat(levels - 1);

  return `${open}${body}${'{{/each}}'.repeat(levels)}`;
}

function numberedFrame(rowCount: number): DataFrame {
  return toDataFrame({
    fields: [{ name: 'n', type: FieldType.number, values: Array.from({ length: rowCount }, (_, index) => index) }],
  });
}

function customVariable(name: string, values: string[]) {
  return {
    type: 'custom',
    name,
    current: { value: values, text: values },
    options: values.map((value) => ({ value, text: value, selected: true })),
    multi: true,
  };
}

function expectWithinBudget(render: () => string, fullExpansion: number) {
  const started = performance.now();
  const outcome = catchTemplateError(render);
  const elapsed = performance.now() - started;

  expect(elapsed).toBeLessThan(RENDER_BUDGET_MS);

  if (outcome.error) {
    expect(outcome.content).toBe('');
    expect(outcome.error.length).toBeGreaterThan(0);
    return;
  }

  // Shorter than the uncapped expansion. The time bound is what catches a render
  // that builds the whole string and only then applies MAX_RENDERED_CHARS.
  expect(outcome.content.length).toBeLessThan(fullExpansion);
}

describe('template iteration budget', () => {
  describe('templates that stay within a small walk', () => {
    it('splits an empty separator into characters', () => {
      expect(
        interpolateTemplate(
          { content: '{{#each (split "ab" "")}}[{{this}}]{{/each}}', mode: TextMode.Markdown },
          createReplaceVariables()
        )
      ).toBe('[a][b]');
    });

    it('expands one each over a few hundred characters', () => {
      const content = splitEach(1, BENIGN_SPLIT_WIDTH, 'x');

      expect(interpolateTemplate({ content, mode: TextMode.Markdown }, createReplaceVariables())).toBe(
        'x'.repeat(BENIGN_SPLIT_WIDTH)
      );
    });

    it('expands a two-level nest that is still a few hundred steps', () => {
      const content = splitEach(2, 15, 'x');

      expect(interpolateTemplate({ content, mode: TextMode.Markdown }, createReplaceVariables())).toBe('x'.repeat(225));
    });

    it('nests each over the root row list', () => {
      const content = '{{#each data}}[{{#each @root.data}}{{n}}{{/each}}]{{/each}}';
      const series = [numberedFrame(2)];

      expect(
        interpolateTemplate(
          { content, mode: TextMode.Markdown, series, renderMode: RenderMode.Once },
          createReplaceVariables()
        )
      ).toBe('[01][01]');
    });
  });

  describe('nested each and split', () => {
    const content = splitEach(EXPLOSIVE_SPLIT_LEVELS, EXPLOSIVE_SPLIT_WIDTH, 'x');

    it('stops a once-mode markdown template before the nested splits finish', () => {
      expectWithinBudget(
        () =>
          interpolateTemplate(
            { content, mode: TextMode.Markdown, renderMode: RenderMode.Once },
            createReplaceVariables()
          ),
        EXPLOSIVE_SPLIT_EXPANSION
      );
    });

    it('stops a once-mode HTML template before the nested splits finish', () => {
      expectWithinBudget(
        () =>
          renderContent({ content, mode: TextMode.HTML, renderMode: RenderMode.Once }, createReplaceVariables(), false),
        EXPLOSIVE_SPLIT_EXPANSION
      );
    });

    it('stops the panel markdown render before the nested splits finish', () => {
      expectWithinBudget(
        () =>
          renderContent(
            { content, mode: TextMode.Markdown, renderMode: RenderMode.Once },
            createReplaceVariables(),
            false
          ),
        EXPLOSIVE_SPLIT_EXPANSION
      );
    });

    it('stops a per-row render before the nested splits in that row finish', () => {
      expectWithinBudget(
        () =>
          renderContent(
            {
              content,
              mode: TextMode.Markdown,
              renderMode: RenderMode.PerRow,
              series: [numberedFrame(1)],
            },
            createReplaceVariables(),
            false
          ),
        EXPLOSIVE_SPLIT_EXPANSION
      );
    });
  });

  describe('nested each over query rows', () => {
    it('stops even though the frame is under the row cap', () => {
      const content = rowEach(EXPLOSIVE_ROW_LEVELS, 'x');

      expectWithinBudget(
        () =>
          interpolateTemplate(
            {
              content,
              mode: TextMode.Markdown,
              renderMode: RenderMode.Once,
              series: [numberedFrame(EXPLOSIVE_ROW_COUNT)],
            },
            createReplaceVariables()
          ),
        EXPLOSIVE_ROW_EXPANSION
      );
    });
  });

  describe('nested each over a template variable', () => {
    it('stops when each walks a multi-value variable more than once', () => {
      const values = Array.from({ length: EXPLOSIVE_VARIABLE_WIDTH }, () => 'a');
      const replaceVariables = createReplaceVariables([customVariable('bucket', values)]);
      const content =
        '{{#each (variable "bucket")}}{{#each (variable "bucket")}}{{#each (variable "bucket")}}x{{/each}}{{/each}}{{/each}}';

      expectWithinBudget(
        () => interpolateTemplate({ content, mode: TextMode.Markdown, renderMode: RenderMode.Once }, replaceVariables),
        EXPLOSIVE_VARIABLE_EXPANSION
      );
    });
  });
});
