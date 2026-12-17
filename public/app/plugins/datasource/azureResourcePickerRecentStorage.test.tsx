import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { omit } from 'lodash';

import { selectors as e2eSelectors } from '@grafana/e2e-selectors';
import { config } from '@grafana/runtime';
import { ProfileButton } from 'app/core/components/AppChrome/TopBar/ProfileButton';
import { contextSrv } from 'app/core/services/context_srv';

import ResourcePicker from './azuremonitor/components/ResourcePicker/ResourcePicker';
import { ResourceRowType } from './azuremonitor/components/ResourcePicker/types';
import type Datasource from './azuremonitor/datasource';
import createMockDatasource, {
  createMockLocations,
  createMockMetricsNamespaces,
} from './azuremonitor/mocks/datasource';
import { createMockInstanceSetttings } from './azuremonitor/mocks/instanceSettings';
import {
  createMockResourceGroupsBySubscription,
  createMockSubscriptions,
  mockResourcesByResourceGroup,
  mockSearchResults,
} from './azuremonitor/mocks/resourcePickerRows';
import { type DeepPartial } from './azuremonitor/mocks/utils';
import ResourcePickerData from './azuremonitor/resourcePicker/resourcePickerData';

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getTemplateSrv: () => ({
    replace: (val: string) => val,
  }),
}));

jest.mock('app/features/plugins/extensions/usePluginComponents', () => ({
  ...jest.requireActual('app/features/plugins/extensions/usePluginComponents'),
  usePluginComponents: () => ({ isLoading: false, components: [] }),
}));

const APPLIED_RESOURCE_NAME = 'web-server';
const APPLIED_RESOURCE_GROUP = 'dev-3';
const APPLIED_RESOURCE_TYPE = 'Microsoft.Compute/virtualMachines';
const APPLIED_RESOURCE_LOCATION = 'northeurope';
const APPLIED_SUBSCRIPTION_ID = 'def-456';
const APPLIED_RESOURCE_URI =
  '/subscriptions/def-456/resourceGroups/dev-3/providers/Microsoft.Compute/virtualMachines/web-server';

const FIRST_ACCOUNT = { id: 41, uid: 'account-previous', orgId: 7 };
const OTHER_ACCOUNT = { id: 88, uid: 'account-next', orgId: 19 };
const OTHER_ORG = { id: FIRST_ACCOUNT.id, uid: FIRST_ACCOUNT.uid, orgId: 23 };

function signInAs(account: { id: number; uid: string; orgId: number }) {
  config.bootData.user.isSignedIn = true;
  config.bootData.user.id = account.id;
  config.bootData.user.uid = account.uid;
  config.bootData.user.orgId = account.orgId;
  contextSrv.user.isSignedIn = true;
  contextSrv.user.id = account.id;
  contextSrv.user.uid = account.uid;
  contextSrv.user.orgId = account.orgId;
  contextSrv.isSignedIn = true;
}

function createMockResourcePickerData() {
  const mockDatasource = createMockDatasource();
  const mockResourcePicker = new ResourcePickerData(
    createMockInstanceSetttings(),
    mockDatasource.azureMonitorDatasource,
    mockDatasource.azureResourceGraphDatasource
  );

  const mockFunctions = omit(
    {
      getSubscriptions: jest.fn().mockResolvedValue(createMockSubscriptions()),
      getResourceGroupsBySubscriptionId: jest.fn().mockResolvedValue(createMockResourceGroupsBySubscription()),
      getResourcesForResourceGroup: jest.fn().mockResolvedValue(mockResourcesByResourceGroup()),
      getResourceURIFromWorkspace: jest.fn().mockReturnValue(''),
      getResourceURIDisplayProperties: jest.fn().mockResolvedValue({}),
      search: jest.fn().mockResolvedValue(mockSearchResults()),
    },
    []
  );

  return Object.assign(mockResourcePicker, mockFunctions);
}

function pickerProps(onApply: jest.Mock) {
  const resourcePickerData = createMockResourcePickerData();
  const datasource = createMockDatasource({
    resourcePickerData,
    getSubscriptions: jest
      .fn()
      .mockResolvedValue(createMockSubscriptions().map((sub) => ({ text: sub.name, value: sub.id }))),
    getLocations: jest.fn().mockResolvedValue(createMockLocations()),
    getMetricNamespaces: jest.fn().mockResolvedValue(createMockMetricsNamespaces()),
  } as DeepPartial<Datasource>);

  return {
    resources: [] as string[],
    resourcePickerData,
    datasource,
    onCancel: jest.fn(),
    onApply,
    selectableEntryTypes: [
      ResourceRowType.Subscription,
      ResourceRowType.ResourceGroup,
      ResourceRowType.Resource,
      ResourceRowType.Variable,
    ],
    queryType: 'metrics' as const,
    disableRow: jest.fn(),
    renderAdvanced: jest.fn(),
  };
}

async function applyResource(onApply: jest.Mock) {
  const user = userEvent.setup();
  const view = render(<ResourcePicker {...pickerProps(onApply)} />);

  const subscriptionButton = await screen.findByRole('button', { name: 'Expand Primary Subscription' });
  await user.click(subscriptionButton);
  const resourceGroupButton = await screen.findByRole('button', { name: 'Expand A Great Resource Group' });
  await user.click(resourceGroupButton);
  const checkbox = await screen.findByLabelText(APPLIED_RESOURCE_NAME);
  await user.click(checkbox);
  expect(checkbox).toBeChecked();
  await user.click(screen.getByRole('button', { name: 'Apply' }));

  await waitFor(() => {
    expect(onApply).toHaveBeenCalledWith([
      expect.objectContaining({
        resourceName: APPLIED_RESOURCE_NAME,
        resourceGroup: APPLIED_RESOURCE_GROUP,
        subscription: APPLIED_SUBSCRIPTION_ID,
        region: APPLIED_RESOURCE_LOCATION,
      }),
    ]);
  });

  view.unmount();
}

async function signOutThroughProfileMenu() {
  const user = userEvent.setup();
  const view = render(
    <ProfileButton
      profileNode={{ id: 'profile', text: 'Previous account', url: '/profile', children: [] }}
      onToggleKioskMode={jest.fn()}
    />
  );

  await user.click(screen.getByRole('button', { name: /profile/i }));
  const signOut = await screen.findByRole('menuitem', { name: /sign out/i });
  expect(signOut).toHaveAttribute('href', `${config.appSubUrl}/logout`);
  // Stay in jsdom: the product sign-out control is a same-origin navigation, which does not
  // clear local storage unless the control itself removes the entry first.
  signOut.addEventListener('click', (event) => event.preventDefault(), { capture: true });
  await user.click(signOut);
  view.unmount();
}

async function expectRecentTabHidesAppliedResource() {
  const user = userEvent.setup();
  render(<ResourcePicker {...pickerProps(jest.fn())} />);

  const recent = await screen.findByTestId(e2eSelectors.components.Tab.title('Recent'));
  await user.click(recent);

  await waitFor(() => {
    expect(screen.queryByText('Primary Subscription')).not.toBeInTheDocument();
  });

  expect(screen.queryByText(APPLIED_RESOURCE_NAME)).not.toBeInTheDocument();
  expect(screen.queryByText(APPLIED_RESOURCE_GROUP)).not.toBeInTheDocument();
  expect(screen.queryByText(APPLIED_RESOURCE_TYPE)).not.toBeInTheDocument();
  expect(screen.queryByText(APPLIED_RESOURCE_LOCATION)).not.toBeInTheDocument();
  expect(document.body.innerHTML).not.toContain(APPLIED_RESOURCE_URI);
  expect(document.body.innerHTML).not.toContain(APPLIED_SUBSCRIPTION_ID);
}

describe('Azure Monitor recent resources stay with the account that applied them', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.HTMLElement.prototype.scrollIntoView = jest.fn();
    config.featureToggles.azureResourcePickerUpdates = true;
    config.appSubUrl = '';
    config.newsFeedEnabled = false;
    if (!config.auth) {
      config.auth = {} as typeof config.auth;
    }
    config.auth.disableSignoutMenu = false;
    signInAs(FIRST_ACCOUNT);
  });

  it('does not show a previous account recent resource after sign-out', async () => {
    const onApply = jest.fn();
    await applyResource(onApply);
    await signOutThroughProfileMenu();
    signInAs(OTHER_ACCOUNT);

    await expectRecentTabHidesAppliedResource();
  });

  it('does not show recent resources saved under a different organization', async () => {
    const onApply = jest.fn();
    await applyResource(onApply);
    signInAs(OTHER_ORG);

    await expectRecentTabHidesAppliedResource();
  });
});
