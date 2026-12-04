// Copyright (c) 2017 Uber Technologies, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
import { render, screen } from '@testing-library/react';

import { createDataFrame } from '@grafana/data';

import { transformDataFrames } from '../../utils/transform';
import memoizedTraceCriticalPath from '../CriticalPath';
import getChildOfSpans from '../CriticalPath/utils/getChildOfSpans';
import { type Trace, type TraceSpan } from '../types/trace';

import SpanTreeOffset from './SpanTreeOffset';
import VirtualizedTraceView, { type VirtualizedTraceViewProps } from './VirtualizedTraceView';

jest.mock('./SpanTreeOffset');

// A parent-child chain of this length overflows the descendant walk in renderSpanBarRow
// (one recursive call per span, plus the forEach frame). Shorter chains still draw.
const LONG_CHAIN = 10000;
const SHORT_CHAIN = 4;

function chainFrame(spanCount: number, followsFromLink: boolean) {
  const traceID = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const spanIDs = Array.from({ length: spanCount }, (_, index) => `s${index}`);
  const startTime = 1_700_000_000_000;
  const parentSpanID = spanIDs.map((_, index) => {
    if (index === 0) {
      return '';
    }
    // The follows-from span is linked only through the references field, so that
    // reference stays references[0] and is not turned into a CHILD_OF parent.
    if (followsFromLink && index === 1) {
      return '';
    }
    return spanIDs[index - 1];
  });
  const references = spanIDs.map((_, index) => {
    if (followsFromLink && index === 1) {
      return [{ traceID, spanID: spanIDs[0] }];
    }
    return [];
  });

  return createDataFrame({
    meta: { preferredVisualisationType: 'trace' },
    fields: [
      { name: 'traceID', values: spanIDs.map(() => traceID) },
      { name: 'spanID', values: spanIDs },
      { name: 'parentSpanID', values: parentSpanID },
      { name: 'operationName', values: spanIDs.map((_, index) => `op-${index}`) },
      { name: 'serviceName', values: spanIDs.map(() => 'checkout') },
      { name: 'serviceTags', values: spanIDs.map(() => []) },
      { name: 'startTime', values: spanIDs.map((_, index) => startTime + index) },
      // Each parent outlasts its child so critical-path sections are non-empty and
      // sanitizeOverFlowingChildren keeps the chain.
      { name: 'duration', values: spanIDs.map((_, index) => (spanCount - index) * 10) },
      { name: 'tags', values: spanIDs.map(() => []) },
      { name: 'logs', values: spanIDs.map(() => []) },
      { name: 'references', values: references },
    ],
  });
}

function traceFromChain(spanCount: number, followsFromLink = false): Trace {
  const trace = transformDataFrames(chainFrame(spanCount, followsFromLink));
  if (!trace) {
    throw new Error('transformDataFrames returned null for a chain trace');
  }
  return trace;
}

function spanMapOf(trace: Trace): Map<string, TraceSpan> {
  return trace.spans.reduce((map, span) => {
    map.set(span.spanID, span);
    return map;
  }, new Map<string, TraceSpan>());
}

function renderWaterfall(trace: Trace, childrenHiddenIDs: Set<string>, leafSpanID: string) {
  const leaf = trace.spans.find((span) => span.spanID === leafSpanID);
  if (!leaf) {
    throw new Error(`missing ${leafSpanID}`);
  }
  const props = {
    childrenHiddenIDs,
    childrenToggle: jest.fn(),
    currentViewRangeTime: [0, 1],
    detailLogItemToggle: jest.fn(),
    detailLogsToggle: jest.fn(),
    detailProcessToggle: jest.fn(),
    detailStates: new Map(),
    detailTagsToggle: jest.fn(),
    detailToggle: jest.fn(),
    findMatchesIDs: null,
    setSpanNameColumnWidth: jest.fn(),
    spanNameColumnWidth: 0.5,
    trace,
    showSpanFilterMatchesOnly: false,
    criticalPath: [
      {
        spanId: leaf.spanID,
        section_start: leaf.startTime,
        section_end: leaf.startTime + leaf.duration,
      },
    ],
  } as unknown as VirtualizedTraceViewProps;
  return render(<VirtualizedTraceView {...props} />);
}

beforeEach(() => {
  jest.mocked(SpanTreeOffset).mockReturnValue(<div />);
});

describe('trace waterfall descendant walk', () => {
  it('draws a collapsed root critical-path segment from a short descendant chain', () => {
    const trace = traceFromChain(SHORT_CHAIN);
    const leafID = `s${SHORT_CHAIN - 1}`;
    expect(trace.spans[0].childSpanIds).toEqual(['s1']);
    expect(trace.spans[SHORT_CHAIN - 2].childSpanIds).toEqual([leafID]);

    renderWaterfall(trace, new Set([trace.spans[0].spanID]), leafID);

    expect(screen.getByText('op-0')).toBeInTheDocument();
    expect(screen.queryByText(`op-${SHORT_CHAIN - 1}`)).not.toBeInTheDocument();
    expect(screen.getByTestId('SpanBar--criticalPath')).toBeInTheDocument();
  });

  it('draws a collapsed root critical-path segment from a 10000 span parent-child chain', () => {
    const trace = traceFromChain(LONG_CHAIN);
    const leafID = `s${LONG_CHAIN - 1}`;
    expect(trace.spans).toHaveLength(LONG_CHAIN);
    expect(trace.spans[0].spanID).toBe('s0');
    expect(trace.spans[0].childSpanIds).toEqual(['s1']);
    expect(trace.spans[LONG_CHAIN - 2].childSpanIds).toEqual([leafID]);
    expect(trace.spans[LONG_CHAIN - 1].childSpanIds).toEqual([]);

    renderWaterfall(trace, new Set(['s0']), leafID);

    // The leaf row is collapsed away. The marker is drawn on the root only when the
    // root's descendant walk still reaches the leaf.
    expect(screen.getByText('op-0')).toBeInTheDocument();
    expect(screen.queryByText(`op-${LONG_CHAIN - 1}`)).not.toBeInTheDocument();
    expect(screen.getByTestId('SpanBar--criticalPath')).toBeInTheDocument();
  });
});

describe('FOLLOWS_FROM descendant removal', () => {
  it('removes a short CHILD_OF chain hanging off a FOLLOWS_FROM span', () => {
    const trace = traceFromChain(SHORT_CHAIN, true);
    expect(trace.spans[1].references[0].refType).toBe('FOLLOWS_FROM');
    expect(trace.spans[1].references[0].spanID).toBe('s0');
    expect(trace.spans[2].references[0].refType).toBe('CHILD_OF');
    expect(trace.spans[1].childSpanIds).toEqual(['s2']);

    const result = getChildOfSpans(spanMapOf(trace));

    expect(result.has('s0')).toBe(true);
    expect(result.has('s1')).toBe(false);
    expect(result.has('s2')).toBe(false);
    expect(result.has('s3')).toBe(false);
  });

  it('removes a 10000 span CHILD_OF chain hanging off a FOLLOWS_FROM span', () => {
    const trace = traceFromChain(LONG_CHAIN, true);
    const leafID = `s${LONG_CHAIN - 1}`;
    expect(trace.spans).toHaveLength(LONG_CHAIN);
    expect(trace.spans[1].references[0].refType).toBe('FOLLOWS_FROM');
    expect(trace.spans[1].childSpanIds).toEqual(['s2']);
    expect(trace.spans[LONG_CHAIN - 2].childSpanIds).toEqual([leafID]);

    const result = getChildOfSpans(spanMapOf(trace));

    expect(result.has('s0')).toBe(true);
    expect(result.has('s1')).toBe(false);
    expect(result.has(leafID)).toBe(false);
  });
});

describe('critical path on a parent-child chain', () => {
  it('includes the leaf of a short chain', () => {
    const trace = traceFromChain(SHORT_CHAIN);
    const criticalPath = memoizedTraceCriticalPath(trace);
    expect(criticalPath.some((section) => section.spanId === 's0')).toBe(true);
    expect(criticalPath.some((section) => section.spanId === `s${SHORT_CHAIN - 1}`)).toBe(true);
  });

  it('includes the leaf of a 10000 span chain', () => {
    const trace = traceFromChain(LONG_CHAIN);
    const leafID = `s${LONG_CHAIN - 1}`;

    const criticalPath = memoizedTraceCriticalPath(trace);

    expect(criticalPath.some((section) => section.spanId === 's0')).toBe(true);
    expect(criticalPath.some((section) => section.spanId === leafID)).toBe(true);
  });
});
