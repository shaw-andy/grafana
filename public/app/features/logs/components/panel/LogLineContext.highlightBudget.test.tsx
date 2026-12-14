import Prism from 'prismjs';
import { render, screen, userEvent } from 'test/test-utils';

import { CoreApp, createDataFrame, FieldType, LogsDedupStrategy, LogsSortOrder, store } from '@grafana/data';
import { setTestFlags } from '@grafana/test-utils/unstable';
import { SETTING_KEY_ROOT } from 'app/features/explore/Logs/utils/logs';

import { dataFrameToLogsModel } from '../../logsModel';

import { LogLineContext } from './LogLineContext';
import { LogListContextProvider, useLogListContext } from './LogListContext';

jest.mock('@grafana/assistant', () => ({
  ...jest.requireActual('@grafana/assistant'),
  useAssistant: jest.fn().mockReturnValue({
    isLoading: false,
    isAvailable: true,
    openAssistant: jest.fn(),
  }),
}));

const SYNTAX_KEY = `${SETTING_KEY_ROOT}.syntaxHighlighting`;

/**
 * Quote runs are matched by the log string grammar, so highlighting turns each
 * pair into its own DOM node. The log list refuses lines of this size.
 */
const TOKEN_DENSE_LINE = '"'.repeat(20002);
const STALLING_LINE = '"'.repeat(100000);
const SHORT_LINE = '"ok" GET /api';

function labels(count: number): Record<string, string> {
  const result: Record<string, string> = {};
  for (let i = 0; i < count; i++) {
    result[`field_${i}`] = 'v';
  }
  return result;
}

/** A log row the way Explore and dashboard logs build one from a query frame. */
function logFromQuery(body: string, labelMap?: Record<string, string>) {
  const frame = createDataFrame({
    refId: 'A',
    fields: [
      { name: 'Time', type: FieldType.time, values: [1_700_000_000_000] },
      { name: 'Line', type: FieldType.string, values: [body], labels: labelMap },
    ],
  });
  const row = dataFrameToLogsModel([frame]).rows[0];
  if (!row) {
    throw new Error('expected a log row from the query frame');
  }
  return row;
}

function prismSawTextAtLeast(
  length: number,
  tokenize: jest.SpiedFunction<typeof Prism.tokenize>,
  highlight: jest.SpiedFunction<typeof Prism.highlight>
) {
  return [...tokenize.mock.calls, ...highlight.mock.calls].some(
    (call) => typeof call[0] === 'string' && call[0].length >= length
  );
}

function HighlightFlag() {
  const { syntaxHighlighting } = useLogListContext();
  return <span>{syntaxHighlighting ? 'highlight-on' : 'highlight-off'}</span>;
}

async function openReferencedLine(log: ReturnType<typeof logFromQuery>, storageKey?: string) {
  const getRowContext = jest.fn().mockResolvedValue({ data: [] });
  render(
    <LogLineContext
      log={log}
      open
      onClose={() => {}}
      getRowContext={getRowContext}
      logOptionsStorageKey={storageKey}
      timeZone="UTC"
      sortOrder={LogsSortOrder.Descending}
    />
  );
  const started = performance.now();
  await userEvent.click(screen.getByText('Referenced log line'));
  return performance.now() - started;
}

describe('Log context highlight budget', () => {
  let tokenize: jest.SpiedFunction<typeof Prism.tokenize>;
  let highlight: jest.SpiedFunction<typeof Prism.highlight>;

  beforeEach(() => {
    setTestFlags({});
    store.delete(SYNTAX_KEY);
    tokenize = jest.spyOn(Prism, 'tokenize');
    highlight = jest.spyOn(Prism, 'highlight');
  });

  afterEach(() => {
    tokenize.mockRestore();
    highlight.mockRestore();
    store.delete(SYNTAX_KEY);
  });

  test('the log list turns highlighting off for the same over-budget line', () => {
    const log = logFromQuery(TOKEN_DENSE_LINE, { app: 'api' });
    render(
      <LogListContextProvider
        app={CoreApp.Unknown}
        containerElement={document.createElement('div')}
        dedupStrategy={LogsDedupStrategy.none}
        displayedFields={[]}
        logs={[log]}
        showControls
        showLevel
        showTime={false}
        sortOrder={LogsSortOrder.Descending}
        syntaxHighlighting
      >
        <HighlightFlag />
      </LogListContextProvider>
    );
    expect(screen.getByText('highlight-off')).toBeInTheDocument();
  });

  test.each([
    ['explore preference defaulting to on', SETTING_KEY_ROOT],
    ['no saved preference', undefined],
  ])(
    'expanding the referenced line does not tokenize a token-dense over-budget log (%s)',
    async (_label, storageKey) => {
      const log = logFromQuery(TOKEN_DENSE_LINE, { app: 'api' });
      await openReferencedLine(log, storageKey);

      expect(document.querySelectorAll('.token').length).toBeLessThan(TOKEN_DENSE_LINE.length / 100);
      expect(prismSawTextAtLeast(TOKEN_DENSE_LINE.length, tokenize, highlight)).toBe(false);
      expect(document.body.textContent).toContain(TOKEN_DENSE_LINE.slice(0, 8));
    }
  );

  test('expanding a longer referenced line returns without stalling', async () => {
    const log = logFromQuery(STALLING_LINE, { app: 'api' });
    const elapsed = await openReferencedLine(log, SETTING_KEY_ROOT);

    expect(elapsed).toBeLessThan(1000);
    expect(document.querySelectorAll('.token').length).toBeLessThan(STALLING_LINE.length / 100);
    expect(prismSawTextAtLeast(STALLING_LINE.length, tokenize, highlight)).toBe(false);
  }, 30000);

  test('expanding the referenced line does not tokenize a log with too many labels', async () => {
    const body = 'referenced-label-budget';
    const log = logFromQuery(body, labels(101));
    await openReferencedLine(log, SETTING_KEY_ROOT);

    expect(prismSawTextAtLeast(body.length, tokenize, highlight)).toBe(false);
    expect(document.body.textContent).toContain(body);
  });

  test('expanding the referenced line does not tokenize a log over the combined length and label budget', async () => {
    const body = '"'.repeat(10001);
    const log = logFromQuery(body, labels(100));
    await openReferencedLine(log, SETTING_KEY_ROOT);

    expect(document.querySelectorAll('.token').length).toBeLessThan(body.length / 100);
    expect(prismSawTextAtLeast(body.length, tokenize, highlight)).toBe(false);
    expect(document.body.textContent).toContain(body.slice(0, 8));
  });

  test('still highlights a short referenced line when the preference is on', async () => {
    const log = logFromQuery(SHORT_LINE, { app: 'api' });
    await openReferencedLine(log, SETTING_KEY_ROOT);

    expect(prismSawTextAtLeast(SHORT_LINE.length, tokenize, highlight)).toBe(true);
    expect(document.querySelectorAll('.token').length).toBeGreaterThan(0);
    expect(document.body.textContent).toContain(SHORT_LINE);
  });

  test('does not highlight the referenced line when the viewer turned highlighting off', async () => {
    store.set(SYNTAX_KEY, false);
    const log = logFromQuery(TOKEN_DENSE_LINE, { app: 'api' });
    await openReferencedLine(log, SETTING_KEY_ROOT);

    expect(document.querySelectorAll('.token').length).toBe(0);
    expect(prismSawTextAtLeast(TOKEN_DENSE_LINE.length, tokenize, highlight)).toBe(false);
  });
});
