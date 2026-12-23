import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { seedDataSources } from 'test/helpers/seedDataSources';
import { render } from 'test/test-utils';

import { type DataSourceInstanceSettings, type DataSourcePluginMeta } from '@grafana/data';
import { config } from '@grafana/runtime';
import { ProfileButton } from 'app/core/components/AppChrome/TopBar/ProfileButton';
import { contextSrv } from 'app/core/services/context_srv';

import { RecentQueriesModal } from './RecentQueriesModal';

jest.mock('app/core/utils/richHistory', () => ({
  ...jest.requireActual('app/core/utils/richHistory'),
  getRichHistory: jest.fn(),
  getRichHistorySettings: jest.fn(),
  updateStarredInRichHistory: jest.fn(),
}));

jest.mock('app/plugins/panel/news/feed', () => ({
  ...jest.requireActual('app/plugins/panel/news/feed'),
  loadFeed: jest.fn().mockResolvedValue({ items: [] }),
}));

const { getRichHistory, getRichHistorySettings } = jest.requireMock('app/core/utils/richHistory');

const PREVIOUS_USER = { id: 41, orgId: 3, login: 'alice' };
const NEXT_USER = { id: 42, orgId: 3, login: 'bob' };
const SEARCH = 'payments_http_requests_total{namespace="billing"}';
const DATASOURCE = 'payments-prometheus';

function signInAs(user: { id: number; orgId: number; login: string }) {
  const signedIn = {
    ...config.bootData.user,
    isSignedIn: true,
    id: user.id,
    orgId: user.orgId,
    login: user.login,
    email: `${user.login}@example.com`,
    name: user.login,
  };
  config.bootData.user = signedIn;
  Object.assign(contextSrv.user, signedIn);
  contextSrv.isSignedIn = true;
}

function seedPaymentsDatasource() {
  const meta = {
    id: 'prometheus',
    name: 'Prometheus',
    type: 'datasource',
    module: '',
    baseUrl: '',
    metrics: true,
  } as DataSourcePluginMeta;
  const settings = {
    uid: 'pay-prom',
    name: DATASOURCE,
    type: 'prometheus',
    meta,
    access: 'proxy',
    jsonData: {},
    readOnly: false,
  } as DataSourceInstanceSettings;
  seedDataSources([{ settings }], { legacySrv: 'none' });
}

async function openRecentQueries() {
  const view = render(<RecentQueriesModal isOpen={true} onClose={() => {}} onSelectQuery={() => {}} />);
  const filters = await screen.findByRole('region', { name: 'Filters' });
  await waitFor(() => expect(within(filters).getByRole('textbox', { name: 'Search' })).toBeEnabled());
  return view;
}

describe('recent query filter disclosure across sign-out', () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    getRichHistorySettings.mockResolvedValue({
      retentionPeriod: 14,
      starredTabAsFirstTab: false,
      activeDatasourcesOnly: false,
    });
    getRichHistory.mockResolvedValue({ richHistory: [], total: 0 });
    HTMLCanvasElement.prototype.getContext = jest.fn().mockReturnValue({
      measureText: jest.fn().mockReturnValue({ width: 100 }),
      font: '',
    }) as unknown as typeof HTMLCanvasElement.prototype.getContext;
    config.auth.disableSignoutMenu = false;
    seedPaymentsDatasource();
    signInAs(PREVIOUS_USER);
  });

  afterEach(() => {
    localStorage.clear();
    sessionStorage.clear();
  });

  it('does not restore a previous account search, data source, or sort after that account signs out', async () => {
    const user = userEvent.setup();
    const firstVisit = await openRecentQueries();
    const filters = () => screen.getByRole('region', { name: 'Filters' });

    const search = within(filters()).getByRole('textbox', { name: 'Search' });
    await user.click(search);
    await user.paste(SEARCH);
    await waitFor(() => expect(search).toHaveValue(SEARCH));

    const datasource = within(filters()).getByRole('combobox', { name: 'Data source name' });
    await user.click(datasource);
    await user.keyboard(DATASOURCE);
    await user.keyboard('{Enter}');
    await waitFor(() => expect(within(filters()).getByText(DATASOURCE)).toBeInTheDocument());

    const sort = within(filters()).getByRole('combobox', { name: 'Sort' });
    await user.click(sort);
    await user.click(await screen.findByRole('option', { name: 'Sort Oldest' }));
    await waitFor(() => expect(within(filters()).getByText('Sort Oldest')).toBeInTheDocument());

    await user.click(within(filters()).getByRole('switch', { name: 'Remember filters' }));
    await waitFor(() => expect(within(filters()).getByRole('switch', { name: 'Remember filters' })).toBeChecked());

    firstVisit.rerender(<RecentQueriesModal isOpen={false} onClose={() => {}} onSelectQuery={() => {}} />);
    firstVisit.unmount();

    const sameAccount = await openRecentQueries();
    const restored = screen.getByRole('region', { name: 'Filters' });
    expect(within(restored).getByRole('textbox', { name: 'Search' })).toHaveValue(SEARCH);
    expect(within(restored).getByText(DATASOURCE)).toBeInTheDocument();
    expect(within(restored).getByText('Sort Oldest')).toBeInTheDocument();
    expect(within(restored).getByRole('switch', { name: 'Remember filters' })).toBeChecked();
    sameAccount.rerender(<RecentQueriesModal isOpen={false} onClose={() => {}} onSelectQuery={() => {}} />);
    sameAccount.unmount();

    // jsdom cannot follow the sign-out link. Cancel only the browser navigation so the menu item's
    // own click handler still runs; do not touch local storage here.
    const cancelLogoutNavigation = (event: Event) => {
      const target = event.target;
      if (!(target instanceof Element)) {
        return;
      }
      const anchor = target.closest('a');
      if (anchor?.getAttribute('href')?.includes('/logout')) {
        event.preventDefault();
      }
    };
    document.addEventListener('click', cancelLogoutNavigation, true);

    const profile = render(
      <ProfileButton
        profileNode={{ id: 'profile', text: PREVIOUS_USER.login, url: '/profile', children: [] }}
        onToggleKioskMode={() => {}}
      />
    );
    await user.click(screen.getByRole('button', { name: /profile/i }));
    const signOut = await screen.findByRole('menuitem', { name: /sign out/i });
    expect(signOut).toHaveAttribute('href', expect.stringMatching(/\/logout$/));
    await user.click(signOut);
    document.removeEventListener('click', cancelLogoutNavigation, true);
    profile.unmount();
    expect(Object.keys(localStorage).filter((key) => key.startsWith('grafana.recentQueries'))).toEqual([]);

    signInAs(NEXT_USER);
    await openRecentQueries();
    const nextFilters = screen.getByRole('region', { name: 'Filters' });

    expect(within(nextFilters).getByRole('textbox', { name: 'Search' })).toHaveValue('');
    expect(within(nextFilters).queryByText(SEARCH)).not.toBeInTheDocument();
    expect(within(nextFilters).queryByText(DATASOURCE)).not.toBeInTheDocument();
    expect(within(nextFilters).queryByText('Sort Oldest')).not.toBeInTheDocument();
    expect(within(nextFilters).getByText('Sort Newest')).toBeInTheDocument();
    expect(within(nextFilters).getByRole('switch', { name: 'Remember filters' })).not.toBeChecked();
  });

  it('does not restore a previous account search when the session ends without using Sign out', async () => {
    const user = userEvent.setup();
    const firstVisit = await openRecentQueries();
    const filters = () => screen.getByRole('region', { name: 'Filters' });

    const search = within(filters()).getByRole('textbox', { name: 'Search' });
    await user.click(search);
    await user.paste(SEARCH);
    await waitFor(() => expect(search).toHaveValue(SEARCH));
    await user.click(within(filters()).getByRole('switch', { name: 'Remember filters' }));
    await waitFor(() => expect(within(filters()).getByRole('switch', { name: 'Remember filters' })).toBeChecked());

    firstVisit.rerender(<RecentQueriesModal isOpen={false} onClose={() => {}} onSelectQuery={() => {}} />);
    firstVisit.unmount();

    signInAs(NEXT_USER);
    const nextVisit = await openRecentQueries();
    const nextFilters = screen.getByRole('region', { name: 'Filters' });
    expect(within(nextFilters).getByRole('textbox', { name: 'Search' })).toHaveValue('');
    expect(within(nextFilters).getByRole('switch', { name: 'Remember filters' })).not.toBeChecked();
    nextVisit.unmount();

    signInAs(PREVIOUS_USER);
    await openRecentQueries();
    expect(
      within(screen.getByRole('region', { name: 'Filters' })).getByRole('textbox', { name: 'Search' })
    ).toHaveValue(SEARCH);
  });
});
