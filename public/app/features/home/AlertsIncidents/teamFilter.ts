import { store } from '@grafana/data';
import { ALL_VARIABLE_VALUE } from 'app/features/variables/constants';

/**
 * A homepage team filter selection. The alerts and incidents views each keep their own,
 * because their option lists differ (alert label values vs. incident field values).
 * '' is the default scope ("your teams" for alerts, everything for incidents);
 * ALL_TEAMS is an explicit org-wide pick (alerts only); anything else is a team name.
 * A plain string so localStorage and the Combobox can hold it as-is.
 */
export type TeamSelection = string;

/** Sentinel for an explicit "All teams" pick; never a real team name. */
export const ALL_TEAMS = ALL_VARIABLE_VALUE;

const ALERTS_TEAM_FILTER_STORAGE_PREFIX = 'grafana.home.alerts.teamFilter';
const INCIDENTS_TEAM_FILTER_STORAGE_PREFIX = 'grafana.home.incidents.teamFilter';

interface StorageScope {
  orgId: number;
  userId: number;
}

// Browser storage outlives sign-out and org switches, so a selection is only ever read back
// by the same user in the same org: team names are org data, and a foreign pick would also
// silently hide the current org's alerts and incidents.
export const alertsTeamFilterStorageKey = ({ orgId, userId }: StorageScope) =>
  `${ALERTS_TEAM_FILTER_STORAGE_PREFIX}.${orgId}.${userId}`;
export const incidentsTeamFilterStorageKey = ({ orgId, userId }: StorageScope) =>
  `${INCIDENTS_TEAM_FILTER_STORAGE_PREFIX}.${orgId}.${userId}`;

/** Drops every stored homepage team filter in this browser, including pre-scoping (unscoped) keys. */
export function clearTeamFilterStorage() {
  for (const prefix of [ALERTS_TEAM_FILTER_STORAGE_PREFIX, INCIDENTS_TEAM_FILTER_STORAGE_PREFIX]) {
    for (const suffix of Object.keys(store.all(prefix))) {
      store.delete(prefix + suffix);
    }
  }
}

export type TeamScope = { kind: 'default' } | { kind: 'all' } | { kind: 'team'; team: string };

export function resolveTeamScope(selection: TeamSelection): TeamScope {
  if (selection === ALL_TEAMS) {
    return { kind: 'all' };
  }
  if (selection) {
    return { kind: 'team', team: selection };
  }
  return { kind: 'default' };
}

/** The team the user explicitly picked, or undefined for the default and "All teams" scopes. */
export function explicitTeam(selection: TeamSelection): string | undefined {
  const scope = resolveTeamScope(selection);
  return scope.kind === 'team' ? scope.team : undefined;
}
