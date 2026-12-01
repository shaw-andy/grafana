import { render } from '@testing-library/react';
import { createMemoryHistory } from 'history';
// eslint-disable-next-line no-restricted-imports
import { Router } from 'react-router-dom';
import { CompatRouter, Route, Routes, useParams } from 'react-router-dom-v5-compat';

import { HistoryWrapper } from '@grafana/runtime';
import { buildProxyContext } from 'app/features/alerting/unified/plugin-proxy/resolve';

// A non-terminal slash run of this length makes the vulnerable trailing-slash
// replace in matchPath take seconds. The same input stays well under the size
// the HTTP server will still hand to the index page.
const SLASHES = 50_000;
const MATCH_BUDGET_MS = 400;

function craftedPath(prefix: string): string {
  return `${prefix}${'/'.repeat(SLASHES)}x`;
}

function Splat() {
  const params = useParams();
  return <pre>{params['*'] ?? ''}</pre>;
}

function renderThroughAppRouter(pathname: string) {
  const history = new HistoryWrapper(createMemoryHistory({ initialEntries: [pathname] }));
  const started = performance.now();
  const view = render(
    <Router history={history}>
      <CompatRouter>
        <Routes>
          <Route path="/goto/*" element={<Splat />} />
          <Route path="/dashboard/assistant-preview/*" element={<Splat />} />
          <Route path="/alerting/notifications/templates/*" element={<Splat />} />
          <Route path="/*" element={<Splat />} />
        </Routes>
      </CompatRouter>
    </Router>
  );
  return { history, view, elapsedMs: performance.now() - started };
}

describe('route matching of a long non-terminal slash run', () => {
  // The vulnerable matcher is quadratic, so this case takes seconds and must be allowed to finish
  // for the timing assertion to report the real elapsed time.
  jest.setTimeout(20_000);

  it('matches the catch-all splat through CompatRouter within the budget', () => {
    const pathname = craftedPath('/');
    const { history, view, elapsedMs } = renderThroughAppRouter(pathname);

    expect(history.location.pathname).toBe(pathname);
    expect(view.container.querySelector('pre')?.textContent).toBe(`${'/'.repeat(SLASHES)}x`);
    expect(elapsedMs).toBeLessThan(MATCH_BUDGET_MS);
  });

  it('matches the /goto splat through CompatRouter within the budget', () => {
    const pathname = craftedPath('/goto');
    const { history, view, elapsedMs } = renderThroughAppRouter(pathname);

    expect(history.location.pathname).toBe(pathname);
    expect(view.container.querySelector('pre')?.textContent).toBe(`${'/'.repeat(SLASHES - 1)}x`);
    expect(elapsedMs).toBeLessThan(MATCH_BUDGET_MS);
  });

  it('matches the alerting template splat through buildProxyContext within the budget', () => {
    const pathname = craftedPath('/alerting/notifications/templates');
    const started = performance.now();
    const context = buildProxyContext('/alerting/notifications/templates/*', pathname, '');
    const elapsedMs = performance.now() - started;

    expect(context.pathname).toBe(pathname);
    expect(context.params['*']).toBe(`${'/'.repeat(SLASHES - 1)}x`);
    expect(elapsedMs).toBeLessThan(MATCH_BUDGET_MS);
  });
});
