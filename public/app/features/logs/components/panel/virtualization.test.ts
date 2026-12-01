import { createTheme, LogLevel, LogsSortOrder } from '@grafana/data';

import { LOG_LINE_BODY_FIELD_NAME } from '../fieldSelector/logFields';
import { createLogLine } from '../mocks/logRow';

import { type LogListModel, type PreProcessOptions } from './processing';
import { getScrollbarWidth, LogLineVirtualization, getLogLineSize, type DisplayOptions } from './virtualization';

describe('Virtualization', () => {
  let log: LogListModel, container: HTMLDivElement;

  let virtualization = new LogLineVirtualization(createTheme(), 'default');

  const PADDING_BOTTOM = 6;
  const LINE_HEIGHT = virtualization.getLineHeight();
  const SINGLE_LINE_HEIGHT = LINE_HEIGHT + PADDING_BOTTOM;
  const TWO_LINES_HEIGHT = 2 * LINE_HEIGHT + PADDING_BOTTOM;
  const THREE_LINES_HEIGHT = 3 * LINE_HEIGHT + PADDING_BOTTOM;
  let LETTER_WIDTH: number;
  let CONTAINER_SIZE = 200;
  let TWO_LINES_OF_CHARACTERS: number;

  const defaultOptions: DisplayOptions = {
    wrap: false,
    showTime: false,
    showDuplicates: false,
    hasLogsWithErrors: false,
    hasSampledLogs: false,
  };

  const preProcessOptions: PreProcessOptions = {
    escape: false,
    order: LogsSortOrder.Descending,
    timeZone: 'browser',
    virtualization,
    wrapLogMessage: true,
  };

  beforeEach(() => {
    log = createLogLine({ labels: { place: 'luna' }, entry: `log message 1` }, preProcessOptions);
    container = document.createElement('div');
    jest.spyOn(container, 'clientWidth', 'get').mockReturnValue(CONTAINER_SIZE);
    LETTER_WIDTH = virtualization.measureTextWidth('e');
    TWO_LINES_OF_CHARACTERS = (CONTAINER_SIZE / LETTER_WIDTH) * 1.5;
  });

  describe('getLogLineSize', () => {
    test('Returns the a single line if the display mode is unwrapped', () => {
      const size = getLogLineSize(virtualization, [log], container, [], { ...defaultOptions, showTime: true }, 0);
      expect(size).toBe(SINGLE_LINE_HEIGHT);
    });

    test('Returns the a single line plus the display mode is unwrapped', () => {
      const size = getLogLineSize(virtualization, [log], container, [], { ...defaultOptions, showTime: true }, 0);
      expect(size).toBe(SINGLE_LINE_HEIGHT);
    });

    test('Should not throw when an undefined index is passed', () => {
      const size = getLogLineSize(
        virtualization,
        [log],
        container,
        [],
        { ...defaultOptions, showTime: true },
        1 // Index out of bounds
      );
      expect(size).toBe(SINGLE_LINE_HEIGHT);
    });

    test('Returns the a single line if the line is not loaded yet', () => {
      const logs = [log];
      const size = getLogLineSize(
        virtualization,
        logs,
        container,
        [],
        { ...defaultOptions, wrap: true, showTime: true },
        logs.length + 1
      );
      expect(size).toBe(SINGLE_LINE_HEIGHT);
    });

    test('Returns the size of a truncated long line', () => {
      // Very small container
      log.collapsed = true;
      jest.spyOn(container, 'clientWidth', 'get').mockReturnValue(10);
      const size = getLogLineSize(
        virtualization,
        [log],
        container,
        [],
        { ...defaultOptions, wrap: true, showTime: true },
        0
      );
      expect(size).toBe((virtualization.getTruncationLineCount() + 1) * LINE_HEIGHT);
    });

    test.each([true, false])('Measures a log line with controls %s and displayed time %s', (showTime: boolean) => {
      const size = getLogLineSize(virtualization, [log], container, [], { ...defaultOptions, wrap: true, showTime }, 0);
      expect(size).toBe(SINGLE_LINE_HEIGHT);
    });

    test('Measures a multi-line log line with no displayed time', () => {
      log = createLogLine(
        {
          labels: { place: 'luna' },
          entry: new Array(TWO_LINES_OF_CHARACTERS).fill('e').join(''),
          logLevel: undefined,
        },
        preProcessOptions
      );

      const size = getLogLineSize(virtualization, [log], container, [], { ...defaultOptions, wrap: true }, 0);
      expect(size).toBe(TWO_LINES_HEIGHT);
    });

    test('Measures a multi-line log line with level, controls, and displayed time', () => {
      log = createLogLine(
        { labels: { place: 'luna' }, entry: new Array(TWO_LINES_OF_CHARACTERS).fill('e').join('') },
        preProcessOptions
      );

      const size = getLogLineSize(
        virtualization,
        [log],
        container,
        [],
        { ...defaultOptions, wrap: true, showTime: true },
        0
      );
      // Two lines for the log and one extra for level and time
      expect(size).toBe(THREE_LINES_HEIGHT);
    });

    test('Measures a multi-line log line with displayed fields', () => {
      log = createLogLine(
        {
          labels: { place: 'very very long value for the displayed field that causes a new line' },
          entry: new Array(TWO_LINES_OF_CHARACTERS).fill('e').join(''),
          logLevel: undefined,
        },
        preProcessOptions
      );

      const size = getLogLineSize(
        virtualization,
        [log],
        container,
        ['place', LOG_LINE_BODY_FIELD_NAME],
        { ...defaultOptions, wrap: true },
        0
      );
      // Two lines for the log and one extra for the displayed fields
      expect(size).toBe(THREE_LINES_HEIGHT);
    });

    test('Measures displayed fields in a log line with level, controls, and displayed time', () => {
      log = createLogLine(
        { labels: { place: 'luna' }, entry: new Array(TWO_LINES_OF_CHARACTERS).fill('e').join('') },
        preProcessOptions
      );

      const size = getLogLineSize(
        virtualization,
        [log],
        container,
        ['place'],
        { ...defaultOptions, wrap: true, showTime: true },
        0
      );
      // Only renders a short displayed field, so a single line
      expect(size).toBe(SINGLE_LINE_HEIGHT);
    });

    test('Measures a multi-line log line with duplicates', () => {
      log = createLogLine(
        { labels: { place: 'luna' }, entry: new Array(TWO_LINES_OF_CHARACTERS).fill('e').join('') },
        preProcessOptions
      );
      log.duplicates = 1;

      const size = getLogLineSize(
        virtualization,
        [log],
        container,
        [],
        { ...defaultOptions, wrap: true, showDuplicates: true },
        0
      );
      // Two lines for the log and one extra for duplicates
      expect(size).toBe(THREE_LINES_HEIGHT);
    });

    test('Measures a multi-line log line with errors', () => {
      log = createLogLine(
        { labels: { place: 'luna' }, entry: new Array(TWO_LINES_OF_CHARACTERS).fill('e').join('') },
        preProcessOptions
      );

      const size = getLogLineSize(
        virtualization,
        [log],
        container,
        [],
        { ...defaultOptions, wrap: true, hasLogsWithErrors: true },
        0
      );
      // Two lines for the log and one extra for the error icon
      expect(size).toBe(THREE_LINES_HEIGHT);
    });

    test('Measures a multi-line sampled log line', () => {
      log = createLogLine(
        { labels: { place: 'luna' }, entry: new Array(TWO_LINES_OF_CHARACTERS).fill('e').join('') },
        preProcessOptions
      );

      const size = getLogLineSize(
        virtualization,
        [log],
        container,
        [],
        { ...defaultOptions, wrap: true, hasSampledLogs: true },
        0
      );
      // Two lines for the log and one extra for the sampled icon
      expect(size).toBe(THREE_LINES_HEIGHT);
    });

    test('Adds an extra line for the expand/collapse controls if present', () => {
      jest.spyOn(log, 'updateCollapsedState').mockImplementation(() => undefined);
      log.collapsed = false;
      const size = getLogLineSize(virtualization, [log], container, [], { ...defaultOptions, wrap: true }, 0);
      expect(size).toBe(TWO_LINES_HEIGHT);
    });
  });

  describe('calculateFieldDimensions', () => {
    test('Measures displayed fields including the log line body', () => {
      expect(
        virtualization.calculateFieldDimensions([log], ['place', LOG_LINE_BODY_FIELD_NAME], 'ms', undefined, true)
      ).toEqual([
        {
          field: 'timestamp',
          internal: true,
          width: 23,
        },
        {
          field: 'level',
          internal: true,
          width: 4,
        },
        {
          field: 'place',
          width: 4,
        },
        {
          field: '___LOG_LINE_BODY___',
          width: 13,
        },
      ]);
    });

    test('Measures nanosecond timestamps', () => {
      expect(virtualization.calculateFieldDimensions([log], [], 'ns', undefined, true)).toEqual([
        {
          field: 'timestamp',
          internal: true,
          width: 29,
        },
        {
          field: 'level',
          internal: true,
          width: 4,
        },
      ]);
    });

    test('Skips timestamp if not passed', () => {
      expect(virtualization.calculateFieldDimensions([log], [], undefined, undefined, true)).toEqual([
        {
          field: 'level',
          internal: true,
          width: 4,
        },
      ]);
    });

    test('Omits level dimension when showLevel is false', () => {
      expect(virtualization.calculateFieldDimensions([log], [], undefined, undefined, false)).toEqual([]);
    });
  });

  describe('With small font size', () => {
    const virtualization = new LogLineVirtualization(createTheme(), 'small');

    beforeEach(() => {
      LETTER_WIDTH = virtualization.measureTextWidth('e');
      TWO_LINES_OF_CHARACTERS = (CONTAINER_SIZE / LETTER_WIDTH) * 1.5;
    });

    test('Measures a multi-line log line with displayed fields', () => {
      const SMALL_LINE_HEIGHT = virtualization.getLineHeight();
      const SMALL_THREE_LINES_HEIGHT = 3 * SMALL_LINE_HEIGHT + PADDING_BOTTOM;

      log = createLogLine(
        {
          labels: { place: 'very very long value for the displayed field that causes a new line' },
          entry: new Array(TWO_LINES_OF_CHARACTERS).fill('e').join(''),
          logLevel: undefined,
        },
        preProcessOptions
      );

      const size = getLogLineSize(
        virtualization,
        [log],
        container,
        ['place', LOG_LINE_BODY_FIELD_NAME],
        { ...defaultOptions, wrap: true },
        0
      );
      // Two lines for the log and one extra for the displayed fields
      expect(size).toBe(SMALL_THREE_LINES_HEIGHT);
    });
  });
});

describe('Wrapped log lines narrower than one character', () => {
  // Menu icon reserved by getLogContainerWidth before the column gaps are applied.
  const LOG_LINE_MENU_ICON_WIDTH = 24;
  const MEASUREMENT_LIMIT = 500;

  const virtualization = new LogLineVirtualization(createTheme(), 'default');
  const SINGLE_LINE_HEIGHT = virtualization.getLineHeight() + virtualization.getPaddingBottom();
  const preProcessOptions: PreProcessOptions = {
    escape: false,
    order: LogsSortOrder.Descending,
    timeZone: 'browser',
    virtualization,
    wrapLogMessage: true,
  };

  let container: HTMLDivElement;

  beforeEach(() => {
    container = document.createElement('div');
  });

  function setContentWidth(content: number) {
    jest
      .spyOn(container, 'clientWidth', 'get')
      .mockReturnValue(content + getScrollbarWidth() + LOG_LINE_MENU_ICON_WIDTH);
  }

  function expectSingleLine(measure: () => number) {
    let measurements = 0;
    const original = virtualization.measureTextWidth.bind(virtualization);
    const spy = jest.spyOn(virtualization, 'measureTextWidth').mockImplementation((text: string) => {
      measurements += 1;
      if (measurements > MEASUREMENT_LIMIT) {
        throw new Error('wrap measurement did not finish');
      }
      return original(text);
    });
    try {
      expect(measure()).toBe(SINGLE_LINE_HEIGHT);
    } finally {
      spy.mockRestore();
    }
  }

  describe('measureTextHeight', () => {
    test('returns one line when the width left for the text is negative', () => {
      expectSingleLine(() => virtualization.measureTextHeight('log line', 8, 16).height);
    });

    test('returns one line when the width left for the text is zero', () => {
      expectSingleLine(() => virtualization.measureTextHeight('log line', 8, 8).height);
    });

    test('returns one line when the width left for the text equals one character', () => {
      const charWidth = virtualization.measureTextWidth('e');
      expectSingleLine(() => virtualization.measureTextHeight('log line', charWidth * 4, charWidth * 3).height);
    });

    test('returns one line when the width left for the text is below one character', () => {
      const charWidth = virtualization.measureTextWidth('e');
      expectSingleLine(() => virtualization.measureTextHeight('log line', charWidth, charWidth / 2).height);
    });

    test('returns one line when every hard-wrapped segment is narrower than one character', () => {
      expectSingleLine(() => virtualization.measureTextHeight('one\ntwo', 8, 8).height);
    });

    test('returns one line when a whitespace line never fits', () => {
      expectSingleLine(() => virtualization.measureTextHeight('   ', 4, 4).height);
    });
  });

  describe('getLogLineSize', () => {
    const columnCases: Array<{
      name: string;
      options: DisplayOptions;
      logLevel?: LogLevel;
      displayedFields?: string[];
    }> = [
      {
        name: 'time and level columns',
        options: { wrap: true, showTime: true, showDuplicates: false },
      },
      {
        name: 'the level column',
        options: { wrap: true, showTime: false, showDuplicates: false },
      },
      {
        name: 'the duplicate column',
        options: { wrap: true, showTime: false, showDuplicates: true },
      },
      {
        name: 'the error column',
        options: { wrap: true, showTime: false, showDuplicates: false, hasLogsWithErrors: true },
      },
      {
        name: 'the sampled-log column',
        options: { wrap: true, showTime: false, showDuplicates: false, hasSampledLogs: true },
      },
      {
        name: 'no reserved columns',
        options: { wrap: true, showTime: false, showDuplicates: false },
        logLevel: LogLevel.unspecified,
      },
    ];

    test.each(columnCases)(
      'returns one line for a short log beside $name',
      ({ options, logLevel, displayedFields }) => {
        const log = createLogLine({ entry: 'x', logLevel, labels: { place: 'ab' } }, preProcessOptions);
        const charWidth = virtualization.measureTextWidth('e');
        setContentWidth(charWidth / 2);
        expect(log.body.length).toBeLessThan(virtualization.getTruncationLength(container));

        expectSingleLine(() => getLogLineSize(virtualization, [log], container, displayedFields ?? [], options, 0));
      }
    );

    test('returns one line for a displayed field when the list cannot fit a character', () => {
      const log = createLogLine({ entry: 'ignored body', labels: { place: 'ab' } }, preProcessOptions);
      const charWidth = virtualization.measureTextWidth('e');
      setContentWidth(charWidth / 2);
      expect('ab'.length).toBeLessThan(virtualization.getTruncationLength(container));

      expectSingleLine(() =>
        getLogLineSize(
          virtualization,
          [log],
          container,
          ['place'],
          { wrap: true, showTime: true, showDuplicates: false },
          0
        )
      );
    });

    test('returns one line when a newline-separated log cannot fit a character', () => {
      const log = createLogLine({ entry: 'aa\nbb' }, preProcessOptions);
      const charWidth = virtualization.measureTextWidth('e');
      setContentWidth(charWidth / 2);
      expect(log.body.length).toBeLessThan(virtualization.getTruncationLength(container));

      expectSingleLine(() =>
        getLogLineSize(virtualization, [log], container, [], { wrap: true, showTime: true, showDuplicates: false }, 0)
      );
    });

    test('returns one line for a log that is still under the collapse limit', () => {
      const log = createLogLine({ entry: 'abcd' }, preProcessOptions);
      const charWidth = virtualization.measureTextWidth('e');
      setContentWidth(charWidth / 2);
      expect(log.collapsed).toBeUndefined();
      expect(log.body.length).toBeLessThan(virtualization.getTruncationLength(container));

      expectSingleLine(() =>
        getLogLineSize(
          virtualization,
          [log],
          container,
          [],
          {
            wrap: true,
            showTime: true,
            showDuplicates: true,
            hasLogsWithErrors: true,
            hasSampledLogs: true,
          },
          0
        )
      );
      expect(log.collapsed).not.toBe(true);
    });
  });
});
