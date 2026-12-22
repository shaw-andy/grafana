import { renderHook, type RenderHookResult } from '@testing-library/react';

import {
  RestrictedGrafanaApisContextProvider,
  type RestrictedGrafanaApisContextType,
  useRestrictedGrafanaApis,
} from './RestrictedGrafanaApis';

// Mock schema for testing
const mockAlertRuleFormSchema = {
  parse: jest.fn((data: unknown) => data),
  safeParse: jest.fn((data: unknown) => ({ success: true, data })),
};

const mockDashboardMutationAPI = {
  execute: jest.fn(async () => ({ success: true, changes: [] })),
  getPayloadSchema: jest.fn(() => null),
  getAvailableCommands: jest.fn(() => []),
};

describe('RestrictedGrafanaApis', () => {
  const apis: RestrictedGrafanaApisContextType = {
    alertingAlertRuleFormSchema: mockAlertRuleFormSchema,
    dashboardMutationAPI: mockDashboardMutationAPI,
  };

  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('should share an API if the plugin is allowed', () => {
    const { result } = renderHook(() => useRestrictedGrafanaApis(), {
      wrapper: ({ children }: { children: React.ReactNode }) => (
        <RestrictedGrafanaApisContextProvider
          apis={apis}
          pluginId={'grafana-test-app'}
          apiAllowList={{ alertingAlertRuleFormSchema: ['grafana-test-app'] }}
        >
          {children}
        </RestrictedGrafanaApisContextProvider>
      ),
    });

    expect(result.current.alertingAlertRuleFormSchema).toEqual(apis.alertingAlertRuleFormSchema);
    expect(Object.keys(result.current)).toEqual(['alertingAlertRuleFormSchema']);
  });

  it('should share an API if the plugin is allowed using a regexp', () => {
    const { result } = renderHook(() => useRestrictedGrafanaApis(), {
      wrapper: ({ children }: { children: React.ReactNode }) => (
        <RestrictedGrafanaApisContextProvider
          apis={apis}
          pluginId={'grafana-test-app'}
          apiAllowList={{ alertingAlertRuleFormSchema: [/^grafana-/] }}
        >
          {children}
        </RestrictedGrafanaApisContextProvider>
      ),
    });

    expect(result.current.alertingAlertRuleFormSchema).toEqual(apis.alertingAlertRuleFormSchema);
    expect(Object.keys(result.current)).toEqual(['alertingAlertRuleFormSchema']);
  });

  it('should not share an API if the plugin is not directly allowed and no allow regexp matches it', () => {
    const { result } = renderHook(() => useRestrictedGrafanaApis(), {
      wrapper: ({ children }: { children: React.ReactNode }) => (
        <RestrictedGrafanaApisContextProvider
          apis={apis}
          pluginId={'myorg-test-app'}
          apiAllowList={{ alertingAlertRuleFormSchema: [/^grafana-/] }}
        >
          {children}
        </RestrictedGrafanaApisContextProvider>
      ),
    });

    expect(result.current.alertingAlertRuleFormSchema).not.toBeDefined();
  });

  // Ideally the `allowList` and the `blockList` are not used together
  it('should share an API if the plugin is both allowed and blocked (allow-list takes precendence)', () => {
    const { result } = renderHook(() => useRestrictedGrafanaApis(), {
      wrapper: ({ children }: { children: React.ReactNode }) => (
        <RestrictedGrafanaApisContextProvider
          apis={apis}
          pluginId={'grafana-test-app'}
          apiAllowList={{ alertingAlertRuleFormSchema: ['grafana-test-app'] }}
          apiBlockList={{ alertingAlertRuleFormSchema: ['grafana-test-app'] }}
        >
          {children}
        </RestrictedGrafanaApisContextProvider>
      ),
    });

    expect(result.current.alertingAlertRuleFormSchema).toEqual(apis.alertingAlertRuleFormSchema);
    expect(Object.keys(result.current)).toEqual(['alertingAlertRuleFormSchema']);
  });

  it('should share an API with allowed plugins (testing multiple plugins)', () => {
    let result: RenderHookResult<RestrictedGrafanaApisContextType, unknown>;

    // 1. First app
    result = renderHook(() => useRestrictedGrafanaApis(), {
      wrapper: ({ children }: { children: React.ReactNode }) => (
        <RestrictedGrafanaApisContextProvider
          apis={apis}
          pluginId={'grafana-test-app'}
          apiAllowList={{ alertingAlertRuleFormSchema: ['grafana-test-app', 'grafana-assistant-app'] }}
        >
          {children}
        </RestrictedGrafanaApisContextProvider>
      ),
    });
    expect(result.result.current.alertingAlertRuleFormSchema).toEqual(apis.alertingAlertRuleFormSchema);

    // 2. Second app
    result = renderHook(() => useRestrictedGrafanaApis(), {
      wrapper: ({ children }: { children: React.ReactNode }) => (
        <RestrictedGrafanaApisContextProvider
          apis={apis}
          pluginId={'grafana-assistant-app'}
          apiAllowList={{ alertingAlertRuleFormSchema: ['grafana-test-app', 'grafana-assistant-app'] }}
        >
          {children}
        </RestrictedGrafanaApisContextProvider>
      ),
    });
    expect(result.result.current.alertingAlertRuleFormSchema).toEqual(apis.alertingAlertRuleFormSchema);
  });

  it('should not share APIs with plugins that are not allowed', () => {
    const { result } = renderHook(() => useRestrictedGrafanaApis(), {
      wrapper: ({ children }: { children: React.ReactNode }) => (
        <RestrictedGrafanaApisContextProvider
          apis={apis}
          pluginId={'grafana-restricted-app'}
          apiAllowList={{ alertingAlertRuleFormSchema: ['grafana-authorised-app'] }}
        >
          {children}
        </RestrictedGrafanaApisContextProvider>
      ),
    });

    expect(result.current.alertingAlertRuleFormSchema).not.toBeDefined();
  });

  it('should not share APIs with anyone if both the allowList and the blockList are empty', () => {
    let result: RenderHookResult<RestrictedGrafanaApisContextType, unknown>;

    result = renderHook(() => useRestrictedGrafanaApis(), {
      wrapper: ({ children }: { children: React.ReactNode }) => (
        <RestrictedGrafanaApisContextProvider
          apis={apis}
          pluginId={'grafana-test-app'}
          apiAllowList={{ alertingAlertRuleFormSchema: [] }}
        >
          {children}
        </RestrictedGrafanaApisContextProvider>
      ),
    });
    expect(result.result.current.alertingAlertRuleFormSchema).not.toBeDefined();

    result = renderHook(() => useRestrictedGrafanaApis(), {
      wrapper: ({ children }: { children: React.ReactNode }) => (
        <RestrictedGrafanaApisContextProvider apis={apis} pluginId={'grafana-test-app'}>
          {children}
        </RestrictedGrafanaApisContextProvider>
      ),
    });
    expect(result.result.current.alertingAlertRuleFormSchema).not.toBeDefined();
  });

  it('should not share APIs with blocked plugins', () => {
    const { result } = renderHook(() => useRestrictedGrafanaApis(), {
      wrapper: ({ children }: { children: React.ReactNode }) => (
        <RestrictedGrafanaApisContextProvider
          apis={apis}
          pluginId={'grafana-test-app'}
          apiBlockList={{ alertingAlertRuleFormSchema: ['grafana-test-app'] }}
        >
          {children}
        </RestrictedGrafanaApisContextProvider>
      ),
    });
    expect(result.current.alertingAlertRuleFormSchema).not.toBeDefined();
  });

  it('should not share APIs with plugins that match any block list regexes', () => {
    const { result } = renderHook(() => useRestrictedGrafanaApis(), {
      wrapper: ({ children }: { children: React.ReactNode }) => (
        <RestrictedGrafanaApisContextProvider
          apis={apis}
          pluginId={'myorg-test-app'}
          apiBlockList={{ alertingAlertRuleFormSchema: [/^myorg-/] }}
        >
          {children}
        </RestrictedGrafanaApisContextProvider>
      ),
    });
    expect(result.current.alertingAlertRuleFormSchema).not.toBeDefined();
  });

  describe('string patterns (as loaded from the server config)', () => {
    const renderForPlugin = (
      pluginId: string,
      lists: Pick<React.ComponentProps<typeof RestrictedGrafanaApisContextProvider>, 'apiAllowList' | 'apiBlockList'>
    ) =>
      renderHook(() => useRestrictedGrafanaApis(), {
        wrapper: ({ children }: { children: React.ReactNode }) => (
          <RestrictedGrafanaApisContextProvider apis={apis} pluginId={pluginId} {...lists}>
            {children}
          </RestrictedGrafanaApisContextProvider>
        ),
      }).result.current;

    it.each(['untrusted-evil-app', 'experimental-widgets'])(
      'does not share an API with %s when a block-list string pattern matches it',
      (pluginId) => {
        const result = renderForPlugin(pluginId, {
          apiAllowList: {},
          apiBlockList: { dashboardMutationAPI: ['untrusted-.*', 'experimental-.*'] },
        });

        expect(result.dashboardMutationAPI).not.toBeDefined();
      }
    );

    it('shares an API with a plugin that no block-list string pattern matches', () => {
      const result = renderForPlugin('kept-app', {
        apiAllowList: {},
        apiBlockList: { dashboardMutationAPI: ['untrusted-.*', 'experimental-.*'] },
      });

      expect(result.dashboardMutationAPI).toEqual(apis.dashboardMutationAPI);
    });

    it('matches block-list string patterns against the whole plugin ID', () => {
      const result = renderForPlugin('my-untrusted-app', {
        apiBlockList: { dashboardMutationAPI: ['untrusted-.*'] },
      });

      expect(result.dashboardMutationAPI).toEqual(apis.dashboardMutationAPI);
    });

    it('does not share an API with anyone when a block-list entry is not a valid pattern', () => {
      const result = renderForPlugin('kept-app', {
        apiBlockList: { dashboardMutationAPI: ['untrusted-(.*'] },
      });

      expect(result.dashboardMutationAPI).not.toBeDefined();
    });

    it('shares an API with a plugin that matches an allow-list string pattern', () => {
      const result = renderForPlugin('grafana-test-app', {
        apiAllowList: { alertingAlertRuleFormSchema: ['grafana-.*'] },
      });

      expect(result.alertingAlertRuleFormSchema).toEqual(apis.alertingAlertRuleFormSchema);
    });

    it.each(['evil-grafana-assistant-app', 'grafana-assistant-app-evil'])(
      'does not treat an exact allow-list ID as a substring match for %s',
      (pluginId) => {
        const result = renderForPlugin(pluginId, {
          apiAllowList: { dashboardMutationAPI: ['grafana-assistant-app'] },
        });

        expect(result.dashboardMutationAPI).not.toBeDefined();
      }
    );

    it('blocks consistently with a global block-list RegExp', () => {
      const blockList = { dashboardMutationAPI: [/^untrusted-/g] };

      expect(renderForPlugin('untrusted-evil-app', { apiBlockList: blockList }).dashboardMutationAPI).not.toBeDefined();
      expect(renderForPlugin('untrusted-evil-app', { apiBlockList: blockList }).dashboardMutationAPI).not.toBeDefined();
    });
  });
});
