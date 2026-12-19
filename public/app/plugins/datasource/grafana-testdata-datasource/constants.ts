import {
  type CSVWave,
  type ExemplarLabel,
  type PulseWaveQuery,
  type TestDataDataQuery,
  TestDataQueryType,
} from './dataquery';

export const defaultPulseQuery: PulseWaveQuery = {
  timeStep: 60,
  onCount: 3,
  onValue: 2,
  offCount: 3,
  offValue: 1,
};

export const defaultCSVWaveQuery: CSVWave[] = [
  {
    timeStep: 60,
    valuesCSV: '0,0,2,2,1,1',
  },
];

export const defaultExemplarLabels: ExemplarLabel[] = [
  {
    name: 'traceID',
    length: 16,
  },
];

export const defaultQuery: TestDataDataQuery = {
  scenarioId: TestDataQueryType.RandomWalk,
  refId: '',
};

// Annotation events are generated in the viewer's browser, so the saved count must be bounded.
// Matches the backend's cap on the same `lines` field for the logs scenario.
export const MAX_ANNOTATION_COUNT = 10000;

export function clampAnnotationCount(count: unknown): number {
  const value = Math.floor(Number(count));
  if (!Number.isFinite(value) || value <= 0) {
    return 0;
  }
  return Math.min(value, MAX_ANNOTATION_COUNT);
}

// @todo export from logs model
export const DATAPLANE_LABEL_TYPES_NAME = 'labelTypes';
