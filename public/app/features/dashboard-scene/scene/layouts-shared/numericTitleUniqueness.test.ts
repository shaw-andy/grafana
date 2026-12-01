import { spawn } from 'child_process';
import path from 'path';

import { type Spec as DashboardV2Spec } from '@grafana/schema/apis/dashboard.grafana.app/v2';

import { deserializeRowsLayout } from '../../serialization/layoutSerializers/RowsLayoutSerializer';
import { deserializeTabsLayout } from '../../serialization/layoutSerializers/TabsLayoutSerializer';
import { DashboardScene } from '../DashboardScene';
import { RowItem } from '../layout-rows/RowItem';
import { RowsLayoutManager } from '../layout-rows/RowsLayoutManager';
import { TabItem } from '../layout-tabs/TabItem';
import { TabsLayoutManager } from '../layout-tabs/TabsLayoutManager';

import { deduplicateTitles, generateUniqueTitle } from './utils';

// DashboardSidebar.handleEditAction applies an edit by calling perform() on the same turn the
// action is published. These operations compute the next title inside that callback (ungroup) or
// immediately before publishing it (duplicate, paste, add). Apply perform here so the assertion
// sees the layout the editor would see.
jest.mock('../../actions/utils/edit', () => ({
  edit: jest.fn(({ perform }: { perform: () => void }) => {
    perform();
  }),
}));

// 2^53. IEEE-754 doubles can represent this integer, and the next integer is rounded back to it.
const TITLE_AT_MAX_INCREMENT = '9007199254740992';
// 2^53 - 1. Adding one still produces a different integer.
const TITLE_AT_MAX_SAFE = '9007199254740991';
// 2^53 + 1. Parsed with parseInt it collapses to 2^53.
const TITLE_ONE_PAST_MAX_INCREMENT = '9007199254740993';

const EXERCISE = process.env.NUMERIC_TITLE_EXERCISE === '1';
const EXERCISE_CASE = process.env.NUMERIC_TITLE_CASE;

type Layout = DashboardV2Spec['layout'];

function emptyGrid(): Layout {
  return { kind: 'GridLayout', spec: { items: [] } };
}

function rowsLayout(rows: Array<{ title: string; layout: Layout }>): Layout {
  return {
    kind: 'RowsLayout',
    spec: {
      rows: rows.map((row) => ({
        kind: 'RowsLayoutRow' as const,
        spec: { title: row.title, layout: row.layout },
      })),
    },
  };
}

function tabsLayout(tabs: Array<{ title: string; layout: Layout }>): Layout {
  return {
    kind: 'TabsLayout',
    spec: {
      tabs: tabs.map((tab) => ({
        kind: 'TabsLayoutTab' as const,
        spec: { title: tab.title, layout: tab.layout },
      })),
    },
  };
}

function loadRows(layout: Layout): { scene: DashboardScene; rows: RowsLayoutManager } {
  const rows = deserializeRowsLayout(layout, {}, false);
  const scene = new DashboardScene({ body: rows });
  return { scene, rows };
}

function loadTabs(layout: Layout): { scene: DashboardScene; tabs: TabsLayoutManager } {
  const tabs = deserializeTabsLayout(layout, {}, false);
  const scene = new DashboardScene({ body: tabs });
  return { scene, tabs };
}

function expectDistinctTitles(titles: Array<string | undefined>, count: number) {
  expect(titles).toHaveLength(count);
  for (const title of titles) {
    expect(typeof title).toBe('string');
    expect(title!.length).toBeGreaterThan(0);
  }
  expect(new Set(titles).size).toBe(count);
}

function exercise(name: string, fn: () => void) {
  const selected = !EXERCISE_CASE || EXERCISE_CASE === name;
  (selected ? it : it.skip)(name, fn);
}

if (EXERCISE) {
  describe('numeric titles that JavaScript cannot increment', () => {
    exercise('generateUniqueTitle leaves 2^53 unused', () => {
      const used = new Set([TITLE_AT_MAX_INCREMENT]);
      const next = generateUniqueTitle(TITLE_AT_MAX_INCREMENT, used);
      expect(used.has(next)).toBe(false);
    });

    exercise('generateUniqueTitle leaves a prefixed 2^53 title unused', () => {
      const title = `Section ${TITLE_AT_MAX_INCREMENT}`;
      const used = new Set([title]);
      const next = generateUniqueTitle(title, used);
      expect(used.has(next)).toBe(false);
    });

    exercise('generateUniqueTitle leaves a title unused when 2^53 and the previous integer are taken', () => {
      const used = new Set([TITLE_AT_MAX_SAFE, TITLE_AT_MAX_INCREMENT]);
      const next = generateUniqueTitle(TITLE_AT_MAX_SAFE, used);
      expect(used.has(next)).toBe(false);
    });

    exercise('generateUniqueTitle leaves a title unused when 2^53+1 rounds onto a taken title', () => {
      const used = new Set([TITLE_ONE_PAST_MAX_INCREMENT, TITLE_AT_MAX_INCREMENT]);
      const next = generateUniqueTitle(TITLE_ONE_PAST_MAX_INCREMENT, used);
      expect(used.has(next)).toBe(false);
    });

    exercise('deduplicateTitles separates two rows saved with the same 2^53 title', () => {
      const { rows } = loadRows(
        rowsLayout([
          { title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() },
          { title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() },
        ])
      );
      deduplicateTitles(rows.state.rows);
      expectDistinctTitles(
        rows.state.rows.map((row) => row.state.title),
        2
      );
    });

    exercise('deduplicateTitles separates two tabs saved with the same 2^53 title', () => {
      const { tabs } = loadTabs(
        tabsLayout([
          { title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() },
          { title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() },
        ])
      );
      deduplicateTitles(tabs.state.tabs);
      expectDistinctTitles(
        tabs.state.tabs.map((tab) => tab.state.title),
        2
      );
    });

    exercise('duplicating a saved row titled 2^53 adds a row with a different title', () => {
      const { rows } = loadRows(rowsLayout([{ title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() }]));
      rows.state.rows[0].onDuplicate();
      expectDistinctTitles(
        rows.state.rows.map((row) => row.state.title),
        2
      );
    });

    exercise('duplicating a saved tab titled 2^53 adds a tab with a different title', () => {
      const { tabs } = loadTabs(tabsLayout([{ title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() }]));
      tabs.state.tabs[0].onDuplicate();
      expectDistinctTitles(
        tabs.state.tabs.map((tab) => tab.state.title),
        2
      );
    });

    exercise('adding a row whose saved title is already 2^53 assigns a different title', () => {
      const { rows } = loadRows(rowsLayout([{ title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() }]));
      const added = rows.addNewRow(new RowItem({ title: TITLE_AT_MAX_INCREMENT }));
      expectDistinctTitles(
        rows.state.rows.map((row) => row.state.title),
        2
      );
      expect(rows.state.rows).toContain(added);
    });

    exercise('adding a tab whose saved title is already 2^53 assigns a different title', () => {
      const { tabs } = loadTabs(tabsLayout([{ title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() }]));
      const added = tabs.addNewTab(new TabItem({ title: TITLE_AT_MAX_INCREMENT }));
      expectDistinctTitles(
        tabs.state.tabs.map((tab) => tab.state.title),
        2
      );
      expect(tabs.state.tabs).toContain(added);
    });

    exercise('pasting a saved row titled 2^53 onto a layout that already has that title finishes', () => {
      const { rows } = loadRows(rowsLayout([{ title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() }]));
      rows.state.rows[0].onCopy();
      rows.pasteRow();
      expectDistinctTitles(
        rows.state.rows.map((row) => row.state.title),
        2
      );
    });

    exercise('pasting a saved tab titled 2^53 onto a layout that already has that title finishes', () => {
      const { tabs } = loadTabs(tabsLayout([{ title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() }]));
      tabs.state.tabs[0].onCopy();
      tabs.pasteTab();
      expectDistinctTitles(
        tabs.state.tabs.map((tab) => tab.state.title),
        2
      );
    });

    exercise('ungrouping nested rows that share a 2^53 title finishes with distinct row titles', () => {
      const { rows } = loadRows(
        rowsLayout([
          {
            title: 'Outer A',
            layout: rowsLayout([{ title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() }]),
          },
          {
            title: 'Outer B',
            layout: rowsLayout([{ title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() }]),
          },
        ])
      );
      rows.ungroupRows();
      expectDistinctTitles(
        rows.state.rows.map((row) => row.state.title),
        2
      );
    });

    exercise('ungrouping nested tabs that share a 2^53 title into rows finishes with distinct tab titles', () => {
      const { scene, rows } = loadRows(
        rowsLayout([
          {
            title: 'Outer A',
            layout: tabsLayout([{ title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() }]),
          },
          {
            title: 'Outer B',
            layout: tabsLayout([{ title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() }]),
          },
        ])
      );
      rows.ungroupRows();
      const body = scene.state.body;
      expect(body).toBeInstanceOf(TabsLayoutManager);
      expectDistinctTitles(
        (body as TabsLayoutManager).state.tabs.map((tab) => tab.state.title),
        2
      );
    });

    exercise('ungrouping nested rows inside tabs that share a 2^53 title finishes with distinct row titles', () => {
      const { scene, tabs } = loadTabs(
        tabsLayout([
          {
            title: 'Outer A',
            layout: rowsLayout([{ title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() }]),
          },
          {
            title: 'Outer B',
            layout: rowsLayout([{ title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() }]),
          },
        ])
      );
      tabs.ungroupTabs();
      const body = scene.state.body;
      expect(body).toBeInstanceOf(RowsLayoutManager);
      expectDistinctTitles(
        (body as RowsLayoutManager).state.rows.map((row) => row.state.title),
        2
      );
    });

    exercise('ungrouping nested tabs that share a 2^53 title finishes with distinct tab titles', () => {
      const { tabs } = loadTabs(
        tabsLayout([
          {
            title: 'Outer A',
            layout: tabsLayout([{ title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() }]),
          },
          {
            title: 'Outer B',
            layout: tabsLayout([{ title: TITLE_AT_MAX_INCREMENT, layout: emptyGrid() }]),
          },
        ])
      );
      tabs.ungroupTabs();
      expectDistinctTitles(
        tabs.state.tabs.map((tab) => tab.state.title),
        2
      );
    });
  });
} else {
  describe('numeric title uniqueness', () => {
    it('increments a trailing number that JavaScript can still represent', () => {
      expect(generateUniqueTitle('Row 2', new Set(['Row 2']))).toBe('Row 3');
      expect(generateUniqueTitle(TITLE_AT_MAX_SAFE, new Set([TITLE_AT_MAX_SAFE]))).toBe(TITLE_AT_MAX_INCREMENT);
    });

    it('duplicates a saved row by appending the next small number', () => {
      const { rows } = loadRows(rowsLayout([{ title: 'Row 2', layout: emptyGrid() }]));
      rows.state.rows[0].onDuplicate();
      expect(rows.state.rows.map((row) => row.state.title)).toEqual(['Row 2', 'Row 3']);
    });

    it('ungroups nested rows that share a short title into distinct titles', () => {
      const { rows } = loadRows(
        rowsLayout([
          { title: 'Outer A', layout: rowsLayout([{ title: 'Overview', layout: emptyGrid() }]) },
          { title: 'Outer B', layout: rowsLayout([{ title: 'Overview', layout: emptyGrid() }]) },
        ])
      );
      rows.ungroupRows();
      expect(rows.state.rows.map((row) => row.state.title)).toEqual(['Overview', 'Overview 1']);
    });

    it('finishes duplicate, paste, add, and ungroup when a saved title is at least 2^53', async () => {
      const repoRoot = path.resolve(__dirname, '../../../../../../');
      const jestBin = path.join(repoRoot, 'node_modules/jest/bin/jest.js');
      const testFile = path.join(
        repoRoot,
        'public/app/features/dashboard-scene/scene/layouts-shared/numericTitleUniqueness.test.ts'
      );
      const result = await runExercises(repoRoot, jestBin, testFile);
      if (result.code !== 0) {
        throw new Error(
          `A layout title operation did not finish (code=${String(result.code)} signal=${String(result.signal)}).\n` +
            `${tail(result.stdout)}\n${tail(result.stderr)}`
        );
      }
    }, 300000);
  });
}

// The uniqueness loop is synchronous. Jest's own timer cannot fire until it returns, so a separate
// process has to be killed if the operation never comes back.
function runExercises(
  repoRoot: string,
  jestBin: string,
  testFile: string
): Promise<{ code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }> {
  const env = { ...process.env, NUMERIC_TITLE_EXERCISE: '1' };
  delete env.NUMERIC_TITLE_CASE;

  return new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      [jestBin, testFile, '--watchAll=false', '--runInBand', '--forceExit', '--verbose'],
      { cwd: repoRoot, env, detached: true, stdio: ['ignore', 'pipe', 'pipe'] }
    );

    let stdout = '';
    let stderr = '';
    child.stdout?.on('data', (chunk: Buffer) => {
      stdout = clip(stdout + chunk.toString());
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      stderr = clip(stderr + chunk.toString());
    });
    child.on('error', reject);

    const timer = setTimeout(() => {
      killProcessGroup(child.pid);
    }, 240000);

    child.on('exit', (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr });
    });
  });
}

function killProcessGroup(pid: number | undefined) {
  if (!pid) {
    return;
  }
  try {
    process.kill(-pid, 'SIGKILL');
  } catch {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      // The child already exited.
    }
  }
}

function clip(text: string): string {
  const max = 80_000;
  return text.length > max ? text.slice(text.length - max) : text;
}

function tail(text: string): string {
  return text.split('\n').slice(-50).join('\n');
}
