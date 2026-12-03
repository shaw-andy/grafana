import { act, render, renderHook, screen } from '@testing-library/react';
import { lastValueFrom } from 'rxjs';

import { type DataQueryRequest, type DataSourceInstanceSettings } from '@grafana/data';
import { setTemplateSrv, type TemplateSrv } from '@grafana/runtime';
import {
  TestDataQueryType,
  type TestDataDataQuery,
} from 'app/plugins/datasource/grafana-testdata-datasource/dataquery';
import { TestDataDataSource } from 'app/plugins/datasource/grafana-testdata-datasource/datasource';

import { useChildrenState } from '../../useChildrenState';
import { transformDataFrames } from '../../utils/transform';
import ScrollManager from '../ScrollManager';
import SpanTreeOffset from '../TraceTimelineViewer/SpanTreeOffset';
import { type TraceSpan, type TraceSpanReference } from '../types/trace';

import spanAncestorIds from './span-ancestor-ids';

// A same-thread loop never reaches a timer, so bound property reads on the span the
// walk is following. The cap is above any acyclic walk in these cases and below a cycle.
const WALK_STEP_BUDGET = 64;

function boundSpan(span: TraceSpan, budget: { left: number }, seen = new WeakMap<TraceSpan, TraceSpan>()): TraceSpan {
  const existing = seen.get(span);
  if (existing) {
    return existing;
  }
  const proxy = new Proxy(span, {
    get(target, prop, receiver) {
      if (prop === 'spanID' || prop === 'references') {
        budget.left -= 1;
        if (budget.left < 0) {
          throw new Error(`ancestor walk did not stop at span ${target.spanID}`);
        }
      }
      const value = Reflect.get(target, prop, receiver);
      if (prop === 'references' && Array.isArray(value)) {
        return value.map((ref: TraceSpanReference) => {
          if (ref?.span) {
            return { ...ref, span: boundSpan(ref.span, budget, seen) };
          }
          return ref;
        });
      }
      return value;
    },
  });
  seen.set(span, proxy);
  return proxy;
}

function ancestorIdsOf(span: TraceSpan): string[] {
  return spanAncestorIds(boundSpan(span, { left: WALK_STEP_BUDGET }));
}

type RowReference = { refType: 'CHILD_OF' | 'FOLLOWS_FROM'; spanID: string; traceID: string };

function spanRow(options: { spanID: string; startTime: number; parentSpanID?: string; references?: RowReference[] }) {
  return {
    traceID: 'Trace-1',
    spanID: options.spanID,
    parentSpanID: options.parentSpanID ?? '',
    operationName: options.spanID,
    serviceName: 'browser',
    serviceTags: [] as Array<{ key: string; value: string }>,
    startTime: options.startTime,
    duration: 1,
    references: options.references ?? [],
    tags: [] as Array<{ key: string; value: string }>,
    logs: [] as unknown[],
  };
}

describe('cyclic parent links in a stored TestData trace', () => {
  let datasource: TestDataDataSource;

  beforeAll(() => {
    setTemplateSrv({
      replace: (target?: string) => target ?? '',
    } as unknown as TemplateSrv);
    datasource = new TestDataDataSource({
      uid: 'testdata',
      type: 'grafana-testdata-datasource',
      name: 'TestData',
      jsonData: {},
      access: 'proxy',
      readOnly: false,
      meta: { id: 'grafana-testdata-datasource' },
    } as DataSourceInstanceSettings);
  });

  async function traceFromRawFrame(rows: Array<ReturnType<typeof spanRow>>) {
    const fieldNames = Object.keys(rows[0]);
    const rawFrameContent = JSON.stringify([
      {
        fields: fieldNames.map((name) => ({
          name,
          values: rows.map((row) => row[name as keyof typeof row]),
        })),
      },
    ]);
    const response = await lastValueFrom(
      datasource.query({
        targets: [
          {
            refId: 'A',
            scenarioId: TestDataQueryType.RawFrame,
            rawFrameContent,
          },
        ],
        scopedVars: {},
      } as DataQueryRequest<TestDataDataQuery>)
    );
    const trace = transformDataFrames(response.data[0]);
    expect(trace).not.toBeNull();
    return trace!;
  }

  function linkSummary(span: TraceSpan) {
    return span.references.map((ref) => [ref.refType, ref.spanID, ref.span?.spanID ?? null]);
  }

  it('keeps a later parent link when the parent span id is not in the trace', async () => {
    const trace = await traceFromRawFrame([
      spanRow({
        spanID: 'span-a',
        startTime: 1,
        parentSpanID: 'missing-a',
        references: [{ refType: 'CHILD_OF', spanID: 'span-b', traceID: 'Trace-1' }],
      }),
      spanRow({
        spanID: 'span-b',
        startTime: 2,
        parentSpanID: 'missing-b',
        references: [{ refType: 'CHILD_OF', spanID: 'span-a', traceID: 'Trace-1' }],
      }),
    ]);

    const spanA = trace.spans.find((span) => span.spanID === 'span-a')!;
    const spanB = trace.spans.find((span) => span.spanID === 'span-b')!;
    expect(linkSummary(spanA)).toEqual([
      ['CHILD_OF', 'missing-a', null],
      ['CHILD_OF', 'span-b', 'span-b'],
    ]);
    expect(linkSummary(spanB)).toEqual([
      ['CHILD_OF', 'missing-b', null],
      ['CHILD_OF', 'span-a', 'span-a'],
    ]);
  });

  it('stops a mutual CHILD_OF cycle at the span the walk started from and returns the other span', async () => {
    const trace = await traceFromRawFrame([
      spanRow({
        spanID: 'span-a',
        startTime: 1,
        parentSpanID: 'missing-a',
        references: [{ refType: 'CHILD_OF', spanID: 'span-b', traceID: 'Trace-1' }],
      }),
      spanRow({
        spanID: 'span-b',
        startTime: 2,
        parentSpanID: 'missing-b',
        references: [{ refType: 'CHILD_OF', spanID: 'span-a', traceID: 'Trace-1' }],
      }),
    ]);
    const spanA = trace.spans.find((span) => span.spanID === 'span-a')!;
    const spanB = trace.spans.find((span) => span.spanID === 'span-b')!;

    expect(ancestorIdsOf(spanA)).toEqual(['span-b']);
    expect(ancestorIdsOf(spanB)).toEqual(['span-a']);
  });

  it('stops a mutual FOLLOWS_FROM cycle the same way', async () => {
    const trace = await traceFromRawFrame([
      spanRow({
        spanID: 'span-a',
        startTime: 1,
        parentSpanID: 'missing-a',
        references: [{ refType: 'FOLLOWS_FROM', spanID: 'span-b', traceID: 'Trace-1' }],
      }),
      spanRow({
        spanID: 'span-b',
        startTime: 2,
        parentSpanID: 'missing-b',
        references: [{ refType: 'FOLLOWS_FROM', spanID: 'span-a', traceID: 'Trace-1' }],
      }),
    ]);
    const spanA = trace.spans.find((span) => span.spanID === 'span-a')!;
    const spanB = trace.spans.find((span) => span.spanID === 'span-b')!;

    expect(ancestorIdsOf(spanA)).toEqual(['span-b']);
    expect(ancestorIdsOf(spanB)).toEqual(['span-a']);
  });

  it('returns the ancestor ids collected before a repeated span id', async () => {
    const trace = await traceFromRawFrame([
      spanRow({
        spanID: 'span-a',
        startTime: 1,
        parentSpanID: 'missing-a',
        references: [{ refType: 'CHILD_OF', spanID: 'span-b', traceID: 'Trace-1' }],
      }),
      spanRow({
        spanID: 'span-b',
        startTime: 2,
        parentSpanID: 'missing-b',
        references: [{ refType: 'CHILD_OF', spanID: 'span-c', traceID: 'Trace-1' }],
      }),
      spanRow({
        spanID: 'span-c',
        startTime: 3,
        parentSpanID: 'missing-c',
        references: [{ refType: 'CHILD_OF', spanID: 'span-b', traceID: 'Trace-1' }],
      }),
    ]);
    const span = (id: string) => trace.spans.find((candidate) => candidate.spanID === id)!;

    expect(ancestorIdsOf(span('span-a'))).toEqual(['span-b', 'span-c']);
    expect(ancestorIdsOf(span('span-b'))).toEqual(['span-c']);
    expect(ancestorIdsOf(span('span-c'))).toEqual(['span-b']);
  });

  it('returns no ancestor ids when the only parent link points at the span itself', async () => {
    const trace = await traceFromRawFrame([
      spanRow({
        spanID: 'span-a',
        startTime: 1,
        parentSpanID: 'missing-a',
        references: [{ refType: 'CHILD_OF', spanID: 'span-a', traceID: 'Trace-1' }],
      }),
    ]);

    expect(ancestorIdsOf(trace.spans[0])).toEqual([]);
  });

  it('still returns every ancestor when the parent links do not repeat', async () => {
    const trace = await traceFromRawFrame([
      spanRow({ spanID: 'span-c', startTime: 1 }),
      spanRow({ spanID: 'span-b', startTime: 2, parentSpanID: 'span-c' }),
      spanRow({ spanID: 'span-a', startTime: 3, parentSpanID: 'span-b' }),
    ]);
    const span = (id: string) => trace.spans.find((candidate) => candidate.spanID === id)!;

    expect(ancestorIdsOf(span('span-a'))).toEqual(['span-b', 'span-c']);
    expect(ancestorIdsOf(span('span-b'))).toEqual(['span-c']);
    expect(ancestorIdsOf(span('span-c'))).toEqual([]);
  });

  it('revealSpan expands the ancestors collected before the cycle and leaves other collapses', async () => {
    const trace = await traceFromRawFrame([
      spanRow({
        spanID: 'span-a',
        startTime: 1,
        parentSpanID: 'missing-a',
        references: [{ refType: 'CHILD_OF', spanID: 'span-b', traceID: 'Trace-1' }],
      }),
      spanRow({
        spanID: 'span-b',
        startTime: 2,
        parentSpanID: 'missing-b',
        references: [{ refType: 'CHILD_OF', spanID: 'span-a', traceID: 'Trace-1' }],
      }),
    ]);
    const spanA = trace.spans.find((span) => span.spanID === 'span-a')!;
    const { result } = renderHook(() => useChildrenState());
    act(() => result.current.childrenToggle('span-b'));
    act(() => result.current.childrenToggle('unrelated'));

    act(() => result.current.revealSpan(boundSpan(spanA, { left: WALK_STEP_BUDGET })));

    expect(result.current.childrenHiddenIDs.has('span-b')).toBe(false);
    expect(result.current.childrenHiddenIDs.has('unrelated')).toBe(true);
  });

  it('draws one indent guide for the other span and the trace root when parents cycle', async () => {
    const trace = await traceFromRawFrame([
      spanRow({
        spanID: 'span-a',
        startTime: 1,
        parentSpanID: 'missing-a',
        references: [{ refType: 'CHILD_OF', spanID: 'span-b', traceID: 'Trace-1' }],
      }),
      spanRow({
        spanID: 'span-b',
        startTime: 2,
        parentSpanID: 'missing-b',
        references: [{ refType: 'CHILD_OF', spanID: 'span-a', traceID: 'Trace-1' }],
      }),
    ]);
    const spanA = trace.spans.find((span) => span.spanID === 'span-a')!;

    render(
      <SpanTreeOffset
        span={boundSpan(spanA, { left: WALK_STEP_BUDGET })}
        hoverIndentGuideIds={new Set()}
        addHoverIndentGuideId={jest.fn()}
        removeHoverIndentGuideId={jest.fn()}
        visibleSpanIds={['span-a', 'span-b']}
      />
    );

    const guideIds = screen
      .getAllByTestId('SpanTreeOffset--indentGuide')
      .map((guide) => guide.getAttribute('data-ancestor-id'));
    expect(guideIds).toEqual(['root', 'span-b']);
  });

  it('scrolls to the next span when collapsed ids do not cut the parent cycle', async () => {
    const trace = await traceFromRawFrame([
      spanRow({
        spanID: 'span-a',
        startTime: 1,
        parentSpanID: 'missing-a',
        references: [{ refType: 'CHILD_OF', spanID: 'span-b', traceID: 'Trace-1' }],
      }),
      spanRow({
        spanID: 'span-b',
        startTime: 2,
        parentSpanID: 'missing-b',
        references: [{ refType: 'CHILD_OF', spanID: 'span-a', traceID: 'Trace-1' }],
      }),
    ]);
    const budget = { left: WALK_STEP_BUDGET };
    const scrollTo = jest.fn();
    const manager = new ScrollManager(
      { ...trace, spans: trace.spans.map((span) => boundSpan(span, budget)) },
      { scrollBy: jest.fn(), scrollTo }
    );
    manager.setAccessors({
      getViewRange: () => [0, 1],
      getSearchedSpanIDs: () => null,
      getCollapsedChildren: () => new Set(['not-in-this-trace']),
      getViewHeight: () => 4,
      getBottomRowIndexVisible: () => 0,
      getTopRowIndexVisible: () => 0,
      getRowPosition: () => ({ y: 10, height: 20 }),
      mapRowIndexToSpanIndex: (rowIndex) => rowIndex,
      mapSpanIndexToRowIndex: (spanIndex) => spanIndex,
    });

    manager.scrollToFirstVisibleSpan();

    // Row 1, height 20, y 10, view height 4: 10 + 20 - 4 + 0.5 * 4.
    expect(scrollTo).toHaveBeenCalledWith(28);
  });
});
