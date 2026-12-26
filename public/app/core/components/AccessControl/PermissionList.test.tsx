import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { AccessControlAction } from 'app/types/accessControl';

import { PermissionList } from './PermissionList';
import { type ResourcePermission } from './types';

const permissionLevels = ['View', 'Edit', 'Admin'];
const inheritedNames = ['__proto__', 'constructor'] as const;

function grant(overrides: Partial<ResourcePermission>): ResourcePermission {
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

function renderList(compareKey: 'userLogin' | 'team' | 'builtInRole', items: ResourcePermission[]) {
  const onRemove = jest.fn();
  const onChange = jest.fn();
  render(
    <PermissionList
      title="Permissions"
      compareKey={compareKey}
      items={items}
      permissionLevels={permissionLevels}
      canSet
      onRemove={onRemove}
      onChange={onChange}
    />
  );
  return { onRemove, onChange };
}

describe('PermissionList', () => {
  it.each(inheritedNames)('shows a user grant whose login is %s so it can be removed', async (login) => {
    const item = grant({
      id: 11,
      userId: 42,
      userUid: 'user-42',
      userLogin: login,
      permission: 'Admin',
      actions: [AccessControlAction.DashboardsRead, AccessControlAction.DashboardsWrite],
    });
    const { onRemove } = renderList('userLogin', [item]);

    expect(screen.getByText(login)).toBeInTheDocument();
    expect(screen.getByText('Admin')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: `Remove permission for ${login}` }));
    expect(onRemove).toHaveBeenCalledWith(
      expect.objectContaining({ userId: 42, userLogin: login, permission: 'Admin' })
    );
  });

  it.each(inheritedNames)('shows a team grant whose name is %s', async (team) => {
    const item = grant({
      id: 12,
      teamId: 7,
      teamUid: 'team-7',
      team,
      permission: 'Edit',
      actions: [AccessControlAction.DashboardsRead, AccessControlAction.DashboardsWrite],
    });
    const { onRemove } = renderList('team', [item]);

    expect(screen.getByText(team)).toBeInTheDocument();
    expect(screen.getByText('Edit')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: `Remove permission for ${team}` }));
    expect(onRemove).toHaveBeenCalledWith(expect.objectContaining({ teamId: 7, team, permission: 'Edit' }));
  });

  it.each(inheritedNames)('shows a built-in role grant whose name is %s', async (builtInRole) => {
    renderList('builtInRole', [
      grant({
        id: 13,
        builtInRole,
        permission: 'View',
        actions: [AccessControlAction.DashboardsRead],
      }),
    ]);

    expect(screen.getByText(builtInRole)).toBeInTheDocument();
    expect(screen.getByText('View')).toBeInTheDocument();
  });

  it.each(inheritedNames)(
    'keeps the %s grant with more actions when the same subject is listed twice',
    async (login) => {
      const narrow = grant({
        id: 1,
        userId: 42,
        userUid: 'user-42',
        userLogin: login,
        permission: 'View',
        actions: [AccessControlAction.DashboardsRead],
      });
      const broad = grant({
        id: 2,
        userId: 42,
        userUid: 'user-42',
        userLogin: login,
        permission: 'Admin',
        actions: [
          AccessControlAction.DashboardsRead,
          AccessControlAction.DashboardsWrite,
          AccessControlAction.DashboardsDelete,
        ],
      });
      const { onRemove } = renderList('userLogin', [narrow, broad]);

      expect(screen.getByText('Admin')).toBeInTheDocument();
      expect(screen.queryByText('View')).not.toBeInTheDocument();
      await userEvent.click(screen.getByRole('button', { name: `Remove permission for ${login}` }));
      expect(onRemove).toHaveBeenCalledWith(expect.objectContaining({ id: 2, permission: 'Admin' }));
    }
  );

  it.each(inheritedNames)('still shows other grants when a %s login is in the same list', async (login) => {
    renderList('userLogin', [
      grant({
        id: 21,
        userId: 42,
        userLogin: login,
        permission: 'Admin',
        actions: [AccessControlAction.DashboardsRead, AccessControlAction.DashboardsWrite],
      }),
      grant({
        id: 22,
        userId: 9,
        userLogin: 'ordinary-user',
        permission: 'View',
        actions: [AccessControlAction.DashboardsRead],
      }),
    ]);

    expect(screen.getByText(login)).toBeInTheDocument();
    expect(screen.getByText('ordinary-user')).toBeInTheDocument();
    expect(screen.getByText('Admin')).toBeInTheDocument();
    expect(screen.getByText('View')).toBeInTheDocument();
  });
});
