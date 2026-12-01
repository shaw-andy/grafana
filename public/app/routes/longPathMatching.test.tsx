import { act, renderHook } from '@testing-library/react';
import { type Location } from 'history';
import { Route, Routes } from 'react-router-dom-v5-compat';
import { getWrapper, render, screen } from 'test/test-utils';

import { FlagKeys } from '@grafana/runtime/internal';
import { setTestFlags } from '@grafana/test-utils/unstable';

import { useMTFallback } from '../core/navigation/mtFallback';
import { buildProxyContext } from '../features/alerting/unified/plugin-proxy/resolve';

// A long run of slashes that does not end the path. React Router 6.30.6 strips a matched
// pathname with /(.)\/+$/, and that expression is quadratic on this shape. A path made only of
// slashes returns immediately, so it does not show the bug.
const SLASH_RUN = 40_000;
const MATCH_BUDGET_MS = 250;

function slashRunThen(tail: string): string {
  return `${'/'.repeat(SLASH_RUN)}${tail}`;
}

function splatRoutes() {
  return (
    <Routes>
      <Route path="/dashboard/assistant-preview/*" element={<div>assistant</div>} />
      <Route path="/explore/metrics/*" element={<div>metrics</div>} />
      <Route path="/goto/*" element={<div>goto</div>} />
      <Route path="/connections/*" element={<div>connections</div>} />
      <Route path="/alerting/notifications/templates/*" element={<div>templates</div>} />
      <Route path="/a/:pluginId/*" element={<div>plugin</div>} />
      <Route path="/*" element={<div>not-found</div>} />
    </Routes>
  );
}

describe('route matching on a long path', () => {
  it.each([
    ['/' + slashRunThen('x'), 'not-found'],
    ['/dashboard/assistant-preview/' + slashRunThen('x'), 'assistant'],
    ['/explore/metrics/' + slashRunThen('x'), 'metrics'],
    ['/goto/' + slashRunThen('x'), 'goto'],
    ['/connections/' + slashRunThen('x'), 'connections'],
    ['/alerting/notifications/templates/' + slashRunThen('x'), 'templates'],
    ['/a/some-plugin/' + slashRunThen('x'), 'plugin'],
  ])('resolves %s through the declarative router within the time budget', (pathname, marker) => {
    const started = performance.now();
    render(splatRoutes(), { historyOptions: { initialEntries: [pathname] } });
    const elapsedMs = performance.now() - started;

    expect(screen.getByText(marker)).toBeInTheDocument();
    expect(elapsedMs).toBeLessThan(MATCH_BUDGET_MS);
  });

  it('still resolves a short path to the catch-all', () => {
    const started = performance.now();
    render(splatRoutes(), { historyOptions: { initialEntries: ['/not/a/registered/page'] } });
    const elapsedMs = performance.now() - started;

    expect(screen.getByText('not-found')).toBeInTheDocument();
    expect(elapsedMs).toBeLessThan(MATCH_BUDGET_MS);
  });
});

describe('alerting plugin proxy matching on a long path', () => {
  it('reads the template splat from a long path within the time budget', () => {
    const pathname = '/alerting/notifications/templates/' + slashRunThen('x');

    const started = performance.now();
    const context = buildProxyContext('/alerting/notifications/templates/*', pathname, '');
    const elapsedMs = performance.now() - started;

    expect(context.pathname).toBe(pathname);
    expect(context.params['*']).toBe(slashRunThen('x'));
    expect(elapsedMs).toBeLessThan(MATCH_BUDGET_MS);
  });
});

function locationFor(pathname: string): Location {
  return { pathname, search: '', hash: '', state: undefined };
}

describe('multi-tenant fallback matching on a long path', () => {
  afterEach(async () => {
    await act(async () => {
      setTestFlags({});
    });
  });

  it.each([
    ['/dashboards/' + slashRunThen('x'), '/dashboards/*'],
    ['/a/grafana-metricsdrilldown-app/' + slashRunThen('x'), '/a/grafana-metricsdrilldown-app/*'],
  ])('treats %s as allow-listed within the time budget', async (pathname) => {
    await act(async () => {
      setTestFlags({
        [FlagKeys.GrafanaMtFallback]: {
          allowList: ['/', '/dashboards/*', '/a/grafana-metricsdrilldown-app/*'],
        },
      });
    });

    const started = performance.now();
    const { result } = renderHook(() => useMTFallback(locationFor(pathname)), { wrapper: getWrapper({}) });
    const elapsedMs = performance.now() - started;

    expect(result.current).toBe(false);
    expect(elapsedMs).toBeLessThan(MATCH_BUDGET_MS);
  });
});
