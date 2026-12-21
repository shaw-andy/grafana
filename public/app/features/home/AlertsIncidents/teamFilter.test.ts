import {
  ALL_TEAMS,
  alertsTeamFilterStorageKey,
  clearTeamFilterStorage,
  explicitTeam,
  incidentsTeamFilterStorageKey,
  resolveTeamScope,
} from './teamFilter';

describe('resolveTeamScope', () => {
  it.each([
    { selection: '', expected: { kind: 'default' } },
    { selection: ALL_TEAMS, expected: { kind: 'all' } },
    { selection: 'platform', expected: { kind: 'team', team: 'platform' } },
  ])('resolves "$selection" to $expected.kind', ({ selection, expected }) => {
    expect(resolveTeamScope(selection)).toEqual(expected);
  });
});

describe('explicitTeam', () => {
  it('returns the team name only for an explicit team pick', () => {
    expect(explicitTeam('platform')).toBe('platform');
    expect(explicitTeam(ALL_TEAMS)).toBeUndefined();
    expect(explicitTeam('')).toBeUndefined();
  });
});

describe('team filter storage', () => {
  afterEach(() => window.localStorage.clear());

  it('keys each view by org and user', () => {
    const keys = [
      alertsTeamFilterStorageKey({ orgId: 1, userId: 2 }),
      alertsTeamFilterStorageKey({ orgId: 1, userId: 3 }),
      alertsTeamFilterStorageKey({ orgId: 4, userId: 2 }),
      incidentsTeamFilterStorageKey({ orgId: 1, userId: 2 }),
    ];
    expect(new Set(keys).size).toBe(keys.length);
  });

  it('clears every stored team filter, including legacy unscoped keys, and leaves other storage alone', () => {
    window.localStorage.setItem(alertsTeamFilterStorageKey({ orgId: 1, userId: 2 }), 'platform');
    window.localStorage.setItem(incidentsTeamFilterStorageKey({ orgId: 3, userId: 4 }), 'payments');
    window.localStorage.setItem('grafana.home.alerts.teamFilter', 'legacy-alerts');
    window.localStorage.setItem('grafana.home.incidents.teamFilter', 'legacy-incidents');
    window.localStorage.setItem('grafana.unrelated', 'kept');

    clearTeamFilterStorage();

    expect(Object.keys(window.localStorage)).toEqual(['grafana.unrelated']);
  });
});
