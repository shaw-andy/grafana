import { of } from 'rxjs';
import { createFetchResponse } from 'test/helpers/createFetchResponse';

import { GRAFANA_RULES_SOURCE_NAME } from '../utils/datasource';

import { MAX_GRAFANA_ALERTS_PER_RULE, fetchRules, paramsWithMatcherAndState } from './prometheus';

const fetchMock = jest.fn();

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getBackendSrv: () => ({
    fetch: fetchMock,
  }),
}));

const matcher = [{ name: 'severity', isRegex: false, isEqual: true, value: 'critical' }];
const matcherToJson = matcher.map((m) => JSON.stringify(m));
const matchers = [...matcher, { name: 'label1', isRegex: false, isEqual: true, value: 'hello there' }];
const matchersToJson = matchers.map((m) => JSON.stringify(m));

describe('paramsWithMatcherAndState method', () => {
  it('Should return same params object with no changes if there are no states nor matchers', () => {
    const params: Record<string, string | string[]> = { hello: 'there', bye: 'bye' };
    expect(paramsWithMatcherAndState(params)).toStrictEqual(params);
  });
  it('Should return params object with state if there are states and no matchers', () => {
    const params: Record<string, string | string[]> = { hello: 'there', bye: 'bye' };
    const state: string[] = ['firing', 'pending'];
    expect(paramsWithMatcherAndState(params, state)).toStrictEqual({ ...params, state: state });
  });
  it('Should return params object with state if there are matchers and no states', () => {
    const params: Record<string, string | string[]> = { hello: 'there', bye: 'bye' };
    expect(paramsWithMatcherAndState(params, undefined, matcher)).toStrictEqual({
      ...params,
      matcher: matcherToJson,
    });
    expect(paramsWithMatcherAndState(params, undefined, matchers)).toStrictEqual({
      ...params,
      matcher: matchersToJson,
    });
  });
  it('Should return params object with stateand matchers if there are states and matchers', () => {
    const params: Record<string, string | string[]> = { hello: 'there', bye: 'bye' };
    const state: string[] = ['firing', 'pending'];
    expect(paramsWithMatcherAndState(params, state, matchers)).toStrictEqual({
      ...params,
      state: state,
      matcher: matchersToJson,
    });
  });
});

describe('fetchRules', () => {
  beforeEach(() => {
    fetchMock.mockReset();
    fetchMock.mockImplementation(() => of(createFetchResponse({ data: { groups: [] } })));
  });

  it.each([
    [undefined, String(MAX_GRAFANA_ALERTS_PER_RULE)],
    [0, '0'],
    [16, '16'],
    [-1, String(MAX_GRAFANA_ALERTS_PER_RULE)],
    [MAX_GRAFANA_ALERTS_PER_RULE + 1, String(MAX_GRAFANA_ALERTS_PER_RULE)],
  ])('sends limit_alerts=%s as %s for Grafana managed rules', async (limitAlerts, expected) => {
    await fetchRules(GRAFANA_RULES_SOURCE_NAME, undefined, limitAlerts);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][0].params.limit_alerts).toBe(expected);
  });

  it('follows groupNextToken until every group is fetched', async () => {
    fetchMock
      .mockImplementationOnce(() =>
        of(
          createFetchResponse({
            data: { groups: [{ name: 'group-1', file: 'folder', rules: [] }], groupNextToken: 'next' },
          })
        )
      )
      .mockImplementationOnce(() =>
        of(createFetchResponse({ data: { groups: [{ name: 'group-2', file: 'folder', rules: [] }] } }))
      );

    const namespaces = await fetchRules(GRAFANA_RULES_SOURCE_NAME);

    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[0][0].params.group_next_token).toBeUndefined();
    expect(fetchMock.mock.calls[1][0].params.group_next_token).toBe('next');
    expect(namespaces[0].groups.map((group) => group.name)).toEqual(['group-1', 'group-2']);
  });
});
