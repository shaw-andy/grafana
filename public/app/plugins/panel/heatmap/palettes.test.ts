import { spawn } from 'node:child_process';
import path from 'node:path';

import { createTheme, FieldType, PanelOptionsEditorBuilder, standardEditorsRegistry, toDataFrame } from '@grafana/data';
import { getAllOptionEditors } from 'app/core/components/OptionsUI/registry';

import { plugin } from './module';
import { HeatmapColorMode, HeatmapColorScale, type HeatmapColorOptions } from './panelcfg.gen';
import { quantizeScheme } from './palettes';
import { defaultOptions } from './types';

// Endpoints of a Spectral / dark-orange palette are identical for every step count.
// The second stop is what changes between the documented 2, 64, and 128 counts.
const SCHEME_2_SECOND = '#9e0142';
const SCHEME_64_SECOND = '#5758a6';
const SCHEME_128_SECOND = '#5b53a4';
const OPACITY_LINEAR_2_SECOND = '#fa6300ff';
const OPACITY_LINEAR_64_SECOND = '#fa630004';
const OPACITY_LINEAR_128_SECOND = '#fa630002';
const OPACITY_EXPONENTIAL_128_SECOND = '#fa630017';

const theme = createTheme();

standardEditorsRegistry.setInit(getAllOptionEditors);

function colorOptions(
  steps: number | undefined,
  mode: HeatmapColorMode,
  scale: HeatmapColorScale = HeatmapColorScale.Linear
): HeatmapColorOptions {
  const options: HeatmapColorOptions = {
    mode,
    scheme: 'Spectral',
    fill: 'dark-orange',
    scale,
    exponent: 0.5,
    reverse: false,
    steps: steps ?? 0,
  };
  if (steps === undefined) {
    delete (options as { steps?: number }).steps;
  }
  return options;
}

interface PaletteSummary {
  length: number;
  first: string | null;
  second: string | null;
  last: string | null;
}

// quantizeScheme's loop is synchronous. Once `steps` is at least 2^53, `i++` stops
// changing `i` while `i <= steps` stays true, so a timer in this process can never fire.
function runQuantize(rawStepsJson: string, mode: HeatmapColorMode, scale: HeatmapColorScale): Promise<PaletteSummary> {
  const launcher = path.join(__dirname, 'palettes.hang.launcher.cjs');
  const repoRoot = path.resolve(__dirname, '../../../../../');

  return new Promise((resolve, reject) => {
    let settled = false;
    let stdout = '';
    let stderr = '';
    const child = spawn(process.execPath, [launcher, rawStepsJson, mode, scale], {
      cwd: repoRoot,
    });
    const finish = (settle: () => void) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      settle();
    };
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      finish(() => {
        reject(new Error(`palette loop did not finish within 2s (steps=${rawStepsJson}, mode=${mode})`));
      });
    }, 2000);

    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString();
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    child.on('close', () => {
      finish(() => {
        if (!stdout.trim()) {
          reject(new Error(`palette runner produced no palette: ${stderr}`));
          return;
        }
        resolve(JSON.parse(stdout) as PaletteSummary);
      });
    });
  });
}

describe('quantizeScheme step bounds', () => {
  it.each([
    {
      label: 'scheme',
      mode: HeatmapColorMode.Scheme,
      scale: HeatmapColorScale.Linear,
      steps: 2,
      second: SCHEME_2_SECOND,
    },
    {
      label: 'scheme',
      mode: HeatmapColorMode.Scheme,
      scale: HeatmapColorScale.Linear,
      steps: 64,
      second: SCHEME_64_SECOND,
    },
    {
      label: 'scheme',
      mode: HeatmapColorMode.Scheme,
      scale: HeatmapColorScale.Linear,
      steps: 128,
      second: SCHEME_128_SECOND,
    },
    {
      label: 'opacity linear',
      mode: HeatmapColorMode.Opacity,
      scale: HeatmapColorScale.Linear,
      steps: 2,
      second: OPACITY_LINEAR_2_SECOND,
    },
    {
      label: 'opacity linear',
      mode: HeatmapColorMode.Opacity,
      scale: HeatmapColorScale.Linear,
      steps: 64,
      second: OPACITY_LINEAR_64_SECOND,
    },
    {
      label: 'opacity linear',
      mode: HeatmapColorMode.Opacity,
      scale: HeatmapColorScale.Linear,
      steps: 128,
      second: OPACITY_LINEAR_128_SECOND,
    },
  ])('$label palette for $steps steps uses that many colors', ({ mode, scale, steps, second }) => {
    const palette = quantizeScheme(colorOptions(steps, mode, scale), theme);

    expect(palette).toHaveLength(steps);
    expect(palette[1]).toBe(second);
  });

  it('uses the 64-step default when steps is omitted', () => {
    const palette = quantizeScheme(colorOptions(undefined, HeatmapColorMode.Scheme), theme);

    expect(palette).toHaveLength(64);
    expect(palette[1]).toBe(SCHEME_64_SECOND);
  });

  it.each([
    { steps: 129, second: SCHEME_128_SECOND },
    { steps: 129.2, second: SCHEME_128_SECOND },
    { steps: 10000, second: SCHEME_128_SECOND },
    { steps: JSON.parse('100000') as number, second: SCHEME_128_SECOND },
  ])('scheme palette is the 128-step scale when stored steps are $steps', ({ steps, second }) => {
    const palette = quantizeScheme(colorOptions(steps, HeatmapColorMode.Scheme), theme);

    expect(palette).toHaveLength(128);
    expect(palette[0]).toBe('#5e4fa2');
    expect(palette[1]).toBe(second);
    expect(palette[127]).toBe('#9e0142');
  });

  it.each([
    {
      scale: HeatmapColorScale.Linear,
      steps: 10000,
      second: OPACITY_LINEAR_128_SECOND,
    },
    {
      scale: HeatmapColorScale.Exponential,
      steps: 10000,
      second: OPACITY_EXPONENTIAL_128_SECOND,
    },
    {
      scale: HeatmapColorScale.Linear,
      steps: JSON.parse('100000') as number,
      second: OPACITY_LINEAR_128_SECOND,
    },
  ])('opacity $scale palette is the 128-step scale when stored steps are $steps', ({ scale, steps, second }) => {
    const palette = quantizeScheme(colorOptions(steps, HeatmapColorMode.Opacity, scale), theme);

    expect(palette).toHaveLength(128);
    expect(palette[0]).toBe('#fa630000');
    expect(palette[1]).toBe(second);
    expect(palette[127]).toBe('#fa6300ff');
  });

  it.each([
    { steps: 0, mode: HeatmapColorMode.Scheme, second: SCHEME_2_SECOND, first: '#5e4fa2' },
    { steps: 1, mode: HeatmapColorMode.Scheme, second: SCHEME_2_SECOND, first: '#5e4fa2' },
    { steps: 1.9, mode: HeatmapColorMode.Scheme, second: SCHEME_2_SECOND, first: '#5e4fa2' },
    { steps: -8, mode: HeatmapColorMode.Scheme, second: SCHEME_2_SECOND, first: '#5e4fa2' },
    { steps: 1, mode: HeatmapColorMode.Opacity, second: OPACITY_LINEAR_2_SECOND, first: '#fa630000' },
  ])('clamps $mode steps $steps up to the 2-color palette', ({ steps, mode, second, first }) => {
    const palette = quantizeScheme(colorOptions(steps, mode), theme);

    expect(palette).toHaveLength(2);
    expect(palette[0]).toBe(first);
    expect(palette[1]).toBe(second);
  });

  it.each([
    { steps: Number.NaN, mode: HeatmapColorMode.Scheme, second: SCHEME_64_SECOND },
    { steps: Number.NEGATIVE_INFINITY, mode: HeatmapColorMode.Scheme, second: SCHEME_64_SECOND },
    { steps: Number.NaN, mode: HeatmapColorMode.Opacity, second: OPACITY_LINEAR_64_SECOND },
    { steps: Number.NEGATIVE_INFINITY, mode: HeatmapColorMode.Opacity, second: OPACITY_LINEAR_64_SECOND },
  ])('uses the default 64-color palette when $mode steps is $steps', ({ steps, mode, second }) => {
    const palette = quantizeScheme(colorOptions(steps, mode), theme);

    expect(palette).toHaveLength(64);
    expect(palette[1]).toBe(second);
  });

  it.each([
    {
      label: 'scheme',
      raw: '9007199254740994',
      mode: HeatmapColorMode.Scheme,
      scale: HeatmapColorScale.Linear,
      length: 128,
      second: SCHEME_128_SECOND,
    },
    {
      label: 'scheme',
      raw: '1e20',
      mode: HeatmapColorMode.Scheme,
      scale: HeatmapColorScale.Linear,
      length: 128,
      second: SCHEME_128_SECOND,
    },
    {
      label: 'scheme',
      raw: '1e309',
      mode: HeatmapColorMode.Scheme,
      scale: HeatmapColorScale.Linear,
      length: 64,
      second: SCHEME_64_SECOND,
    },
    {
      label: 'opacity',
      raw: '9007199254740994',
      mode: HeatmapColorMode.Opacity,
      scale: HeatmapColorScale.Linear,
      length: 128,
      second: OPACITY_LINEAR_128_SECOND,
    },
    {
      label: 'opacity',
      raw: '1e20',
      mode: HeatmapColorMode.Opacity,
      scale: HeatmapColorScale.Exponential,
      length: 128,
      second: OPACITY_EXPONENTIAL_128_SECOND,
    },
    {
      label: 'opacity',
      raw: '1e309',
      mode: HeatmapColorMode.Opacity,
      scale: HeatmapColorScale.Linear,
      length: 64,
      second: OPACITY_LINEAR_64_SECOND,
    },
  ])(
    '$label palette finishes for a stored steps value of $raw',
    async ({ raw, mode, scale, length, second }) => {
      const palette = await runQuantize(raw, mode, scale);

      expect(palette.length).toBe(length);
      expect(palette.second).toBe(second);
    },
    10000
  );

  it('worker runs the real 128-step scheme palette', async () => {
    const palette = await runQuantize('128', HeatmapColorMode.Scheme, HeatmapColorScale.Linear);

    expect(palette.length).toBe(128);
    expect(palette.first).toBe('#5e4fa2');
    expect(palette.second).toBe(SCHEME_128_SECOND);
    expect(palette.last).toBe('#9e0142');
  });
});

describe('heatmap options editor', () => {
  const frame = toDataFrame({
    fields: [
      { name: 'time', type: FieldType.time, values: [1, 2] },
      { name: 'A', type: FieldType.number, values: [1, 2] },
    ],
  });

  function editorFor(mode: HeatmapColorMode, scale: HeatmapColorScale) {
    const builder = new PanelOptionsEditorBuilder();
    const options = {
      ...defaultOptions,
      color: colorOptions(10000, mode, scale),
    };
    plugin.getPanelOptionsSupplier()(builder, { data: [frame], options });
    return builder;
  }

  it('documents the step slider as 2 through 128', () => {
    const slider = editorFor(HeatmapColorMode.Scheme, HeatmapColorScale.Linear)
      .getItems()
      .find((item) => item.path === 'color.steps');

    expect(slider?.settings).toEqual({ min: 2, max: 128, step: 1 });
  });

  it.each([
    {
      label: 'scheme',
      mode: HeatmapColorMode.Scheme,
      scale: HeatmapColorScale.Linear,
      second: SCHEME_128_SECOND,
    },
    {
      label: 'opacity',
      mode: HeatmapColorMode.Opacity,
      scale: HeatmapColorScale.Linear,
      second: OPACITY_LINEAR_128_SECOND,
    },
  ])('builds the 128-color $label scale while declaring options for 10000 stored steps', ({ mode, scale, second }) => {
    const palettes = require('./palettes');
    const spy = jest.spyOn(palettes, 'quantizeScheme');
    try {
      editorFor(mode, scale);

      expect(spy.mock.calls[0][0]).toMatchObject({ mode, scale, steps: 10000 });
      expect(spy.mock.results[0].value).toHaveLength(128);
      expect(spy.mock.results[0].value[1]).toBe(second);
    } finally {
      spy.mockRestore();
    }
  });

  it.each([
    {
      label: 'scheme',
      mode: HeatmapColorMode.Scheme,
      scale: HeatmapColorScale.Linear,
      second: SCHEME_128_SECOND,
    },
    {
      label: 'opacity',
      mode: HeatmapColorMode.Opacity,
      scale: HeatmapColorScale.Linear,
      second: OPACITY_LINEAR_128_SECOND,
    },
  ])('builds the 128-color $label preview for 10000 stored steps', ({ mode, scale, second }) => {
    const builder = editorFor(mode, scale);
    const scaleEditor = builder.getItems().find((item) => item.id === '__scale__');
    const palettes = require('./palettes');
    const spy = jest.spyOn(palettes, 'quantizeScheme');
    try {
      expect(scaleEditor).toBeDefined();
      scaleEditor!.editor({} as never);

      expect(spy.mock.calls[0][0]).toMatchObject({ mode, scale, steps: 10000 });
      expect(spy.mock.results[0].value).toHaveLength(128);
      expect(spy.mock.results[0].value[1]).toBe(second);
    } finally {
      spy.mockRestore();
    }
  });
});
