import { locationSearchToObject } from '@grafana/runtime';

import { parseURL } from './parseURL';

// Avoids errors caused by circular dependencies
jest.mock('app/features/live/dashboard/dashboardWatcher', () => ({
  ignoreNextSave: jest.fn(),
}));

function expectUsablePanes(params: ReturnType<typeof locationSearchToObject>) {
  const [urlState] = parseURL(params);

  expect(urlState).toEqual(
    expect.objectContaining({
      panes: expect.any(Object),
    })
  );

  const panes = Object.values(urlState.panes);
  expect(panes.length).toBeGreaterThan(0);
  for (const pane of panes) {
    expect(Array.isArray(pane.queries)).toBe(true);
    expect(pane.queries.every((query) => query !== null && typeof query === 'object')).toBe(true);
    expect(pane.range).toEqual({
      from: expect.any(String),
      to: expect.any(String),
    });
  }
}

describe('parseURL', () => {
  it.each(['2', '99'])('returns panes when schemaVersion %s is past the known parser list', (schemaVersion) => {
    expectUsablePanes(locationSearchToObject(`schemaVersion=${schemaVersion}`));
  });

  it.each(['-1', '1.5', 'abc'])('returns panes when schemaVersion %s is not a valid version', (schemaVersion) => {
    expectUsablePanes(locationSearchToObject(`schemaVersion=${schemaVersion}`));
  });

  it('returns panes when schemaVersion is a number past the known parser list', () => {
    expectUsablePanes({ schemaVersion: 2 });
  });

  it('returns panes when a legacy left URL contains a non-object segment', () => {
    expectUsablePanes(
      locationSearchToObject(`left=${encodeURIComponent('["now-1h","now","Local",{"expr":"metric"},null]')}`)
    );
  });
});
