import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { AccessControlAction } from 'app/types/accessControl';

import { Permissions } from './Permissions';
import { type ResourcePermission } from './types';

const backend = {
  get: jest.fn(),
  post: jest.fn(),
};

jest.mock('app/core/services/backend_srv', () => ({
  getBackendSrv: () => ({
    get: (...args: unknown[]) => backend.get(...args),
    post: (...args: unknown[]) => backend.post(...args),
  }),
}));

const description = {
  permissions: ['View', 'Edit', 'Admin'],
  assignments: { users: true, teams: true, serviceAccounts: true, builtInRoles: true },
};

function permission(overrides: Partial<ResourcePermission>): ResourcePermission {
  return {
    id: 1,
    isManaged: true,
    isInherited: false,
    isServiceAccount: false,
    actions: [AccessControlAction.DashboardsRead],
    permission: 'View',
    userAvatarUrl: '/avatar/user',
    teamAvatarUrl: '/avatar/team',
    ...overrides,
  };
}

describe('Permissions', () => {
  beforeEach(() => {
    backend.get.mockReset();
    backend.post.mockReset();
    backend.post.mockResolvedValue(undefined);
  });

  it.each(['__proto__', 'constructor'] as const)(
    'renders user, service account, and team grants named %s from the permissions response',
    async (name) => {
      const grants = [
        permission({
          id: 1,
          userId: 42,
          userUid: 'user-42',
          userLogin: name,
          permission: 'Admin',
          actions: [AccessControlAction.DashboardsRead, AccessControlAction.DashboardsWrite],
        }),
        permission({
          id: 2,
          userId: 77,
          userUid: 'sa-77',
          userLogin: name,
          isServiceAccount: true,
          permission: 'Edit',
          actions: [AccessControlAction.DashboardsRead, AccessControlAction.DashboardsWrite],
        }),
        permission({
          id: 3,
          teamId: 5,
          teamUid: 'team-5',
          team: name,
          permission: 'View',
          actions: [AccessControlAction.DashboardsRead],
        }),
      ];
      backend.get.mockImplementation((url: string) => {
        if (url.endsWith('/description')) {
          return Promise.resolve(description);
        }
        return Promise.resolve(grants);
      });

      render(<Permissions resource="dashboards" resourceId="dash-1" canSetPermissions />);

      const removeButtons = await screen.findAllByRole('button', { name: `Remove permission for ${name}` });
      expect(removeButtons).toHaveLength(3);
      expect(screen.getAllByText(name).length).toBeGreaterThanOrEqual(3);
      const tables = screen.getAllByRole('table');
      expect(tables).toHaveLength(3);
      expect(within(tables[0]).getAllByText('Admin').length).toBeGreaterThan(0);
      expect(within(tables[1]).getAllByText('Edit').length).toBeGreaterThan(0);
      expect(within(tables[2]).getAllByText('View').length).toBeGreaterThan(0);

      await userEvent.click(removeButtons[0]);
      expect(backend.post).toHaveBeenCalledWith(
        '/api/access-control/dashboards/dash-1/users/user-42',
        { permission: '' },
        { params: undefined }
      );
    }
  );
});
