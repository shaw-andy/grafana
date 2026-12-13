import { render } from '@testing-library/react';
import { TestProvider } from 'test/helpers/TestProvider';
import { anchorsRequestingSessionLogout, sameOriginLogout } from 'test/helpers/sessionLogoutHref';

import { locationService } from '@grafana/runtime';

import {
  type ProvisionedFolderFormDataResult,
  useProvisionedFolderFormData,
} from '../../hooks/useProvisionedFolderFormData';

import { NewProvisionedFolderForm } from './NewProvisionedFolderForm';

jest.mock('../../hooks/useProvisionedFolderFormData', () => ({
  useProvisionedFolderFormData: jest.fn(),
}));

const mockFormData = jest.mocked(useProvisionedFolderFormData);

const loadedForm: ProvisionedFolderFormDataResult = {
  repository: {
    name: 'test-repo',
    title: 'Test Repository',
    type: 'github',
    workflows: ['write', 'branch'],
    target: 'folder',
  },
  isReadOnlyRepo: false,
  folder: {
    metadata: {
      annotations: {
        'grafana.app/sourcePath': 'dashboards',
      },
    },
    spec: {
      title: '',
    },
  },
  canPushToConfiguredBranch: true,
  initialValues: {
    title: '',
    comment: '',
    ref: 'folder/test-timestamp',
    repo: 'test-repo',
    path: '/dashboards',
    workflow: 'write',
  },
  isLoading: false,
  isMissingRepo: false,
};

describe('New provisioned folder form does not request session logout', () => {
  beforeEach(() => {
    mockFormData.mockReturnValue(loadedForm);
    jest.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    locationService.push('/dashboards');
    jest.restoreAllMocks();
  });

  it('does not link a same-origin logout pull_request_url from the create-folder form', async () => {
    const search = new URLSearchParams({ pull_request_url: sameOriginLogout() });
    locationService.push(`/dashboards?${search.toString()}`);

    const { container } = render(
      <TestProvider>
        <NewProvisionedFolderForm onDismiss={() => undefined} />
      </TestProvider>
    );

    expect(anchorsRequestingSessionLogout(container)).toEqual([]);
  });
});
