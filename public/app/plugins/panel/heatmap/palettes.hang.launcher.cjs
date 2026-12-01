const Module = require('node:module');
const path = require('node:path');

const esbuild = require('esbuild');

const repoRoot = path.resolve(__dirname, '../../../../../');
const steps = JSON.parse(process.argv[2]);
const mode = process.argv[3];
const scale = process.argv[4];

const built = esbuild.buildSync({
  absWorkingDir: repoRoot,
  stdin: {
    contents: `
      import { createTheme } from '@grafana/data';
      import { quantizeScheme } from './palettes';

      export function run(steps, mode, scale) {
        const palette = quantizeScheme(
          {
            mode,
            scheme: 'Spectral',
            fill: 'dark-orange',
            scale,
            exponent: 0.5,
            reverse: false,
            steps,
          },
          createTheme()
        );
        return {
          length: palette.length,
          first: palette[0] ?? null,
          second: palette[1] ?? null,
          last: palette[palette.length - 1] ?? null,
        };
      }
    `,
    resolveDir: __dirname,
    sourcefile: 'palettes.hang.entry.ts',
    loader: 'ts',
  },
  bundle: true,
  write: false,
  format: 'cjs',
  platform: 'node',
  conditions: ['@grafana-app/source', 'browser', 'require', 'import', 'default'],
  logLevel: 'silent',
});

const filename = path.join(__dirname, 'palettes.hang.entry.cjs');
const compiled = new Module(filename);
compiled.filename = filename;
compiled.paths = Module._nodeModulePaths(repoRoot);
compiled._compile(built.outputFiles[0].text, filename);

process.stdout.write(JSON.stringify(compiled.exports.run(steps, mode, scale)));
