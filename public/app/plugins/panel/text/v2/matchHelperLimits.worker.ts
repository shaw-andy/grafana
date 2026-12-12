import { parentPort, workerData } from 'node:worker_threads';

import { FieldType, type InterpolateFunction, toDataFrame } from '@grafana/data';
import { FlagKeys } from '@grafana/runtime/internal';
import { setTestFlags } from '@grafana/test-utils/unstable';

import { type RenderMode, type TextMode } from '../panelcfg.gen';

import { interpolateTemplate, renderContent, type TextTemplate } from './renderContent';

interface WorkerRequest {
  api: 'interpolateTemplate' | 'renderContent';
  content: string;
  mode: TextMode;
  renderMode?: RenderMode;
  flagsOn: boolean;
  /** When set, the pattern and subject come from the row instead of the template text. */
  row?: { value: string; pattern: string };
}

function readRequest(data: unknown): WorkerRequest {
  if (typeof data !== 'object' || data === null) {
    throw new Error('missing worker request');
  }

  if (!('api' in data) || (data.api !== 'renderContent' && data.api !== 'interpolateTemplate')) {
    throw new Error('worker request api must be renderContent or interpolateTemplate');
  }
  if (!('content' in data) || typeof data.content !== 'string') {
    throw new Error('worker request content must be a string');
  }
  if (!('mode' in data) || (data.mode !== 'code' && data.mode !== 'html' && data.mode !== 'markdown')) {
    throw new Error('worker request mode must be a text panel mode');
  }
  if (!('flagsOn' in data) || typeof data.flagsOn !== 'boolean') {
    throw new Error('worker request flagsOn must be a boolean');
  }

  let renderMode: RenderMode | undefined;
  if ('renderMode' in data && data.renderMode !== undefined) {
    if (data.renderMode !== 'once' && data.renderMode !== 'perRow') {
      throw new Error('worker request renderMode must be once or perRow');
    }
    renderMode = data.renderMode;
  }

  let row: WorkerRequest['row'];
  if ('row' in data && data.row !== undefined) {
    if (
      typeof data.row !== 'object' ||
      data.row === null ||
      !('value' in data.row) ||
      typeof data.row.value !== 'string' ||
      !('pattern' in data.row) ||
      typeof data.row.pattern !== 'string'
    ) {
      throw new Error('worker request row must carry string value and pattern');
    }
    row = { value: data.row.value, pattern: data.row.pattern };
  }

  return {
    api: data.api,
    content: data.content,
    mode: data.mode,
    renderMode,
    flagsOn: data.flagsOn,
    row,
  };
}

const request = readRequest(workerData);

// Same shape the panel passes through: a string in, a string out. Variable
// replacement runs after the template, so it does not rewrite the match arguments.
const replaceVariables: InterpolateFunction = (value) => String(value ?? '');

setTestFlags({ [FlagKeys.TextNewFeatures]: request.flagsOn });

const series = request.row
  ? [
      toDataFrame({
        fields: [
          { name: 'value', type: FieldType.string, values: [request.row.value] },
          { name: 'pattern', type: FieldType.string, values: [request.row.pattern] },
        ],
      }),
    ]
  : [];

const template: TextTemplate = {
  content: request.content,
  mode: request.mode,
  series,
  renderMode: request.renderMode,
};

parentPort?.postMessage({ phase: 'start' });

try {
  const output =
    request.api === 'renderContent'
      ? renderContent(template, replaceVariables, false)
      : interpolateTemplate(template, replaceVariables);

  parentPort?.postMessage({ phase: 'done', output });
} catch (error) {
  parentPort?.postMessage({
    phase: 'done',
    error: error instanceof Error ? error.message : String(error),
  });
}
