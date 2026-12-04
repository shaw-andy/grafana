// Copyright (c) 2023 The Jaeger Authors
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

import memoizeOne from 'memoize-one';

import { type TraceSpan, type CriticalPathSection, type Trace } from '../types/trace';

import findLastFinishingChildSpan from './utils/findLastFinishingChildSpan';
import getChildOfSpans from './utils/getChildOfSpans';
import sanitizeOverFlowingChildren from './utils/sanitizeOverFlowingChildren';

/**
 * Computes the critical path sections of a Jaeger trace.
 * The algorithm begins with the top-level span and iterates through the last finishing children (LFCs).
 * It descends into each LFC span to compute its critical path.
 * When a span has no further LFC, the algorithm walks back to its parent and picks another child that
 * finished just before the LFC's start.
 * The walk is iterative because span chains come from trace data and can be deeper than the call stack.
 * @param spanMap - A map associating span IDs with spans.
 * @param rootSpanId - The ID of the span to start from.
 * @param criticalPath - An array of critical path sections.
 * @returns - An array of critical path sections for the trace.
 * @example -
 * |-------------spanA--------------|
 *    |--spanB--|    |--spanC--|
 * The LFC of spanA is spanC, as it finishes last among its child spans.
 * After descending into the LFC, for spanC there is no LFC, so the algorithm walks backward.
 * At this point, it uses returningChildStartTime (startTime of spanC) to select another child that finished
 * immediately before the LFC's start.
 */
const computeCriticalPath = (
  spanMap: Map<string, TraceSpan>,
  rootSpanId: string,
  criticalPath: CriticalPathSection[]
): CriticalPathSection[] => {
  let spanId: string | undefined = rootSpanId;
  let returningChildStartTime: number | undefined;
  // A well-formed walk crosses each parent/child edge at most once in each direction. Malformed
  // timings (e.g. negative durations) can make it revisit the same child forever, so stop there.
  const maxSteps = 2 * spanMap.size + 1;

  for (let step = 0; spanId !== undefined && step < maxSteps; step++) {
    const currentSpan = spanMap.get(spanId);
    if (!currentSpan) {
      break;
    }

    const lastFinishingChildSpan = findLastFinishingChildSpan(spanMap, currentSpan, returningChildStartTime);
    let spanCriticalSection: CriticalPathSection;

    if (lastFinishingChildSpan) {
      spanCriticalSection = {
        spanId: currentSpan.spanID,
        section_start: lastFinishingChildSpan.startTime + lastFinishingChildSpan.duration,
        section_end: returningChildStartTime || currentSpan.startTime + currentSpan.duration,
      };
      if (spanCriticalSection.section_start !== spanCriticalSection.section_end) {
        criticalPath.push(spanCriticalSection);
      }
      // Now focus shifts to the lastFinishingChildSpan of current span
      spanId = lastFinishingChildSpan.spanID;
      returningChildStartTime = undefined;
    } else {
      // If there is no last finishing child then total section upto startTime of span is on critical path
      spanCriticalSection = {
        spanId: currentSpan.spanID,
        section_start: currentSpan.startTime,
        section_end: returningChildStartTime || currentSpan.startTime + currentSpan.duration,
      };
      if (spanCriticalSection.section_start !== spanCriticalSection.section_end) {
        criticalPath.push(spanCriticalSection);
      }
      // Now as there are no lfc's focus shifts to parent span from startTime of span
      // walk backwards to one level depth to parent span
      // provide span's startTime as returningChildStartTime
      spanId = currentSpan.references.find((reference) => reference.refType === 'CHILD_OF')?.spanID;
      returningChildStartTime = currentSpan.startTime;
    }
  }
  return criticalPath;
};

function criticalPathForTrace(trace: Trace) {
  let criticalPath: CriticalPathSection[] = [];
  // As spans are already sorted based on startTime first span is always rootSpan
  const rootSpanId = trace?.spans[0].spanID;
  // If there is root span then algorithm implements
  if (rootSpanId) {
    const spanMap = trace.spans.reduce((map, span) => {
      map.set(span.spanID, span);
      return map;
    }, new Map<string, TraceSpan>());
    try {
      const refinedSpanMap = getChildOfSpans(spanMap);
      const sanitizedSpanMap = sanitizeOverFlowingChildren(refinedSpanMap);
      criticalPath = computeCriticalPath(sanitizedSpanMap, rootSpanId, criticalPath);
    } catch (error) {
      /* eslint-disable no-console */
      console.log('error while computing critical path for a trace', error);
    }
  }
  return criticalPath;
}

const memoizedTraceCriticalPath = memoizeOne(criticalPathForTrace);

export default memoizedTraceCriticalPath;
