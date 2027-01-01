import { produce } from 'immer';
import { lastValueFrom } from 'rxjs';

import { getBackendSrv } from '@grafana/runtime';
import { logInfo } from 'app/features/alerting/unified/Analytics';
import { type Matcher } from 'app/plugins/datasource/alertmanager/types';
import { type RuleIdentifier, type RuleNamespace } from 'app/types/unified-alerting';
import {
  PromAlertingRuleState,
  type PromRuleGroupDTO,
  PromRuleType,
  type PromRulesResponse,
} from 'app/types/unified-alerting-dto';

import { GRAFANA_RULES_SOURCE_NAME, getDatasourceAPIUid } from '../utils/datasource';
import { isCloudRuleIdentifier, isPrometheusRuleIdentifier } from '../utils/rules';

export interface FetchPromRulesFilter {
  dashboardUID?: string;
  panelId?: number;
}

// Matches the backend cap on alert instances per rule for Grafana-managed rules.
export const MAX_GRAFANA_ALERTS_PER_RULE = 1000;

/**
 * Returns the limit_alerts value to send for Grafana-managed rules.
 * 0 omits instances; a missing or out-of-range value requests the maximum allowed.
 */
export function getGrafanaLimitAlertsParam(limitAlerts?: number): string {
  if (limitAlerts === undefined || limitAlerts < 0 || limitAlerts > MAX_GRAFANA_ALERTS_PER_RULE) {
    return String(MAX_GRAFANA_ALERTS_PER_RULE);
  }
  return String(Math.floor(limitAlerts));
}

interface PrometheusDataSourceConfig {
  dataSourceName: string;
  limitAlerts?: number;
  identifier?: RuleIdentifier;
}

function prometheusUrlBuilder(dataSourceConfig: PrometheusDataSourceConfig) {
  const { dataSourceName, limitAlerts, identifier } = dataSourceConfig;

  return {
    rules: (filter?: FetchPromRulesFilter, state?: string[], matcher?: Matcher[]) => {
      const searchParams = new URLSearchParams();

      // Grafana-managed rules always get an explicit limit on the number of alert instances
      // because the response is large otherwise and we don't show all of them in the UI anyway.
      if (dataSourceName === GRAFANA_RULES_SOURCE_NAME) {
        searchParams.set('limit_alerts', getGrafanaLimitAlertsParam(limitAlerts));
      }

      if (identifier && (isPrometheusRuleIdentifier(identifier) || isCloudRuleIdentifier(identifier))) {
        searchParams.set('file', identifier.namespace);
        searchParams.set('rule_group', identifier.groupName);
      }

      const filterParams = getRulesFilterSearchParams(filter);

      const params = { ...filterParams, ...Object.fromEntries(searchParams) };
      return {
        url: `/api/prometheus/${getDatasourceAPIUid(dataSourceName)}/api/v1/rules`,
        params: paramsWithMatcherAndState(params, state, matcher),
      };
    },
  };
}

export function getRulesFilterSearchParams(filter?: FetchPromRulesFilter): Record<string, string> {
  const filterParams: Record<string, string> = {};

  if (filter?.dashboardUID) {
    filterParams.dashboard_uid = filter.dashboardUID;
    if (filter?.panelId) {
      filterParams.panel_id = String(filter.panelId);
    }
  }

  return filterParams;
}

export function paramsWithMatcherAndState(
  params: Record<string, string | string[]>,
  state?: string[],
  matchers?: Matcher[]
) {
  let paramsResult = { ...params };

  if (state?.length) {
    paramsResult = { ...paramsResult, state };
  }

  if (matchers?.length) {
    const matcherToJsonString: string[] = matchers.map((m) => JSON.stringify(m));
    paramsResult = {
      ...paramsResult,
      matcher: matcherToJsonString,
    };
  }

  return paramsResult;
}

export function normalizeRuleGroup(group: PromRuleGroupDTO): PromRuleGroupDTO {
  return produce(group, (draft) => {
    draft.rules.forEach((rule) => {
      rule.query = rule.query || '';
      if (rule.type === PromRuleType.Alerting) {
        // There's a possibility that a custom/unexpected datasource might response with
        // `type: alerting` but no state
        // In this case, we fall back to `Inactive` state so that elsewhere in the UI we don't fail/have to handle the edge case
        // and log a message so we can identify how frequently this might be happening
        if (!rule.state) {
          logInfo('prom rule with type=alerting is missing a state', { ruleName: rule.name });
          rule.state = PromAlertingRuleState.Inactive;
        }
      }
    });
  });
}

export const groupRulesByFileName = (groups: PromRuleGroupDTO[], dataSourceName: string) => {
  const normalizedGroups = groups.map(normalizeRuleGroup);

  const nsMap: { [key: string]: RuleNamespace } = {};
  normalizedGroups.forEach((group) => {
    if (!nsMap[group.file]) {
      nsMap[group.file] = {
        dataSourceName,
        name: group.file,
        groups: [group],
      };
    } else {
      nsMap[group.file].groups.push(group);
    }
  });

  return Object.values(nsMap);
};

export async function fetchRules(
  dataSourceName: string,
  filter?: FetchPromRulesFilter,
  limitAlerts?: number,
  matcher?: Matcher[],
  state?: string[],
  identifier?: RuleIdentifier
): Promise<RuleNamespace[]> {
  if (filter?.dashboardUID && dataSourceName !== GRAFANA_RULES_SOURCE_NAME) {
    throw new Error('Filtering by dashboard UID is only supported for Grafana Managed rules.');
  }

  const { url, params } = prometheusUrlBuilder({ dataSourceName, limitAlerts, identifier }).rules(
    filter,
    state,
    matcher
  );

  const groups = await fetchAllRuleGroupPages(async (groupNextToken) => {
    // adding state param here instead of adding it in prometheusUrlBuilder, for being a possible multiple query param
    const response = await lastValueFrom(
      getBackendSrv().fetch<PromRulesResponse>({
        url,
        params: groupNextToken ? { ...params, group_next_token: groupNextToken } : params,
        showErrorAlert: false,
        showSuccessAlert: false,
      })
    ).catch((e) => {
      if ('status' in e && e.status === 404) {
        throw new Error('404 from rule state endpoint. Perhaps ruler API is not enabled?');
      }
      throw e;
    });
    return response.data.data;
  });

  return groupRulesByFileName(groups, dataSourceName);
}

/**
 * The Grafana rules endpoint returns a bounded page of groups when no limit is requested,
 * so callers that need every group follow groupNextToken until it is empty.
 */
export async function fetchAllRuleGroupPages(
  fetchPage: (groupNextToken?: string) => Promise<PromRulesResponse['data']>
): Promise<PromRuleGroupDTO[]> {
  const groups: PromRuleGroupDTO[] = [];
  const seenTokens = new Set<string>();
  let token: string | undefined;

  do {
    const page = await fetchPage(token);
    groups.push(...page.groups);
    token = page.groupNextToken;
    if (token && seenTokens.has(token)) {
      break;
    }
    if (token) {
      seenTokens.add(token);
    }
  } while (token);

  return groups;
}
