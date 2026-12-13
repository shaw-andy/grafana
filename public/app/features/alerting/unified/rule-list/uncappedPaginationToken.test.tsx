import { HttpResponse, http } from 'msw';
import { act, render, screen, waitFor } from 'test/test-utils';

import { setPluginComponentsHook, setPluginLinksHook, setReturnToPreviousHook } from '@grafana/runtime';
import server from '@grafana/test-utils/server';
import { AccessControlAction } from 'app/types/accessControl';

import { setupMswServer } from '../mockApi';
import { grantUserPermissions, mockDataSource } from '../mocks';
import { setupDataSources } from '../testSetup/datasources';

import { RuleSource } from '../search/rulesSearchParser';

import { FilterView } from './FilterView';
import { GroupedView } from './GroupedView';

jest.mock('@grafana/assistant', () => ({
  useAssistant: () => ({ isAvailable: false, openAssistant: jest.fn() }),
}));

setPluginLinksHook(() => ({ links: [], isLoading: false }));
setPluginComponentsHook(() => ({ components: [], isLoading: false }));
setReturnToPreviousHook(() => () => {});

grantUserPermissions([AccessControlAction.AlertingRuleExternalRead]);
setupMswServer();

const HOSTILE_NAME = 'Hostile Prometheus';
const HOSTILE_UID = 'prometheus';

/**
 * Cutoff for the test harness only. A rules API that returns no groups must not keep the
 * alert rules page requesting for as long as it stays open. Stopping on an empty page, on a
 * repeated continuation token, or on a page cap below this cutoff all satisfy the assertion.
 * The harness answers with an error at the cutoff so a non-terminating client cannot hang the run.
 */
const EMPTY_PAGE_REQUEST_CUTOFF = 100;

interface HostileRulesProbe {
  requests: () => number;
  sentTokens: () => Array<string | null>;
  issuedTokens: () => string[];
}

function installHostileRulesApi(): HostileRulesProbe {
  let requests = 0;
  const sentTokens: Array<string | null> = [];
  const issuedTokens: string[] = [];

  server.use(
    http.get(`/api/prometheus/${HOSTILE_UID}/api/v1/rules`, ({ request }) => {
      requests += 1;
      const sent = new URL(request.url).searchParams.get('group_next_token');
      sentTokens.push(sent);

      if (requests >= EMPTY_PAGE_REQUEST_CUTOFF) {
        return HttpResponse.json(
          { status: 'error', errorType: 'unavailable', error: 'pagination cutoff' },
          { status: 500 }
        );
      }

      const issued = `continuation-${requests}`;
      issuedTokens.push(issued);
      return HttpResponse.json({
        status: 'success',
        data: { groups: [], groupNextToken: issued },
      });
    })
  );

  return {
    requests: () => requests,
    sentTokens: () => sentTokens,
    issuedTokens: () => issuedTokens,
  };
}

function installHostileDataSource() {
  setupDataSources(
    mockDataSource({
      name: HOSTILE_NAME,
      uid: HOSTILE_UID,
      type: 'prometheus',
      access: 'proxy',
      jsonData: { manageAlerts: true },
    })
  );
}

function expectFiniteEmptyPageFollow(probe: HostileRulesProbe) {
  const requests = probe.requests();
  expect(requests).toBeGreaterThan(0);
  expect(requests).toBeLessThan(EMPTY_PAGE_REQUEST_CUTOFF);

  const sentTokens = probe.sentTokens();
  const issuedTokens = probe.issuedTokens();
  expect(sentTokens[0]).toBeNull();
  if (sentTokens.length > 1) {
    expect(sentTokens[1]).toBe(issuedTokens[0]);
  }
  sentTokens.slice(1).forEach((sent, index) => {
    expect(sent).toBe(issuedTokens[index]);
  });
}

const intersection = installControllableIntersectionObserver();

describe('alert rule list pagination', () => {
  beforeEach(() => {
    installHostileDataSource();
  });

  it('stops requesting rules when a Prometheus data source returns no groups and a new continuation token', async () => {
    const probe = installHostileRulesApi();

    render(<GroupedView />);

    const section = await screen.findByRole('listitem', { name: new RegExp(HOSTILE_NAME) });
    await waitFor(() => {
      expect(probe.requests()).toBeGreaterThan(0);
      expect(screen.queryByTestId(`ds-loading-indicator-${HOSTILE_UID}`)).not.toBeInTheDocument();
      expect(section).toHaveTextContent(/No rules found|Error/i);
    });

    expectFiniteEmptyPageFollow(probe);
  });

  it('stops the filtered rule list when a Prometheus data source returns no groups and a new continuation token', async () => {
    const probe = installHostileRulesApi();

    render(
      <FilterView
        filterState={{
          dataSourceNames: [HOSTILE_NAME],
          freeFormWords: [],
          labels: [],
          ruleSource: RuleSource.DataSource,
        }}
      />
    );

    const loadMore = await screen.findByTestId('load-more-helper');
    act(() => {
      intersection.enterNode(loadMore);
    });

    await waitFor(() => {
      expect(probe.requests()).toBeGreaterThan(0);
      expect(screen.getByText(/No matching rules found/i)).toBeInTheDocument();
    });

    expectFiniteEmptyPageFollow(probe);
  });
});

function installControllableIntersectionObserver() {
  type Registration = {
    callback: IntersectionObserverCallback;
    observer: IntersectionObserver;
    elements: Set<Element>;
  };
  const registrations: Registration[] = [];

  global.IntersectionObserver = jest.fn().mockImplementation((callback: IntersectionObserverCallback) => {
    const registration: Registration = {
      callback,
      observer: null as unknown as IntersectionObserver,
      elements: new Set(),
    };
    const observer: IntersectionObserver = {
      root: null,
      rootMargin: '',
      scrollMargin: '',
      thresholds: [],
      observe: (element: Element) => {
        registration.elements.add(element);
      },
      unobserve: (element: Element) => {
        registration.elements.delete(element);
      },
      disconnect: () => {
        registration.elements.clear();
      },
      takeRecords: () => [],
    };
    registration.observer = observer;
    registrations.push(registration);
    return observer;
  }) as unknown as typeof IntersectionObserver;

  const fire = (element: Element, isIntersecting: boolean) => {
    for (const reg of registrations) {
      if (!reg.elements.has(element)) {
        continue;
      }
      const rect = element.getBoundingClientRect();
      const entry: IntersectionObserverEntry = {
        target: element,
        isIntersecting,
        intersectionRatio: isIntersecting ? 1 : 0,
        boundingClientRect: rect,
        intersectionRect: rect,
        rootBounds: null,
        time: performance.now(),
      };
      reg.callback([entry], reg.observer);
    }
  };

  return {
    enterNode: (element: Element) => fire(element, true),
  };
}
