import { render, screen } from 'test/test-utils';

import { type Variable, type VariableSpec } from 'app/api/clients/dashboard/v2beta1';
import { contextSrv } from 'app/core/services/context_srv';
import { AnnoKeyFolder } from 'app/features/apiserver/types';
import { AccessControlAction } from 'app/types/accessControl';

import { VariableEditorView } from './VariableEditorView';

jest.mock('app/core/components/Select/FolderPicker', () => ({
  FolderPicker: () => <div data-testid="folder-picker" />,
}));

jest.mock('app/features/dashboard-scene/settings/variables/VariableEditorForm', () => ({
  VariableEditorForm: () => <div data-testid="variable-editor-form" />,
}));

jest.mock('app/api/clients/folder/v1beta1/hooks', () => ({
  useGetFolderQueryFacade: (uid?: string) => ({
    data: uid ? { uid, canEdit: true } : undefined,
  }),
}));

const collisionCheckMock = jest.fn((_logicalName: string, _folderUid: string | undefined) => ({
  isChecking: false,
  collisionError: undefined,
}));

jest.mock('./useVariableNameCollisionCheck', () => ({
  useVariableNameCollisionCheck: (logicalName: string, folderUid: string | undefined) =>
    collisionCheckMock(logicalName, folderUid),
}));

const customSpec = {
  kind: 'CustomVariable',
  spec: { name: 'env', query: 'dev,prod' },
} as unknown as VariableSpec;

const folderVariable: Variable = {
  metadata: {
    name: 'env--folder-a',
    annotations: { [AnnoKeyFolder]: 'folder-a' },
  },
  spec: customSpec,
};

const globalVariable: Variable = {
  metadata: { name: 'env' },
  spec: customSpec,
};

const globalFolderHelp =
  'Scope the variable to a folder, or choose the root Dashboards folder to make it global (available to all dashboards)';
const folderOnlyHelp = 'Scope the variable to a folder you can edit';

describe('VariableEditorView delete action', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('enables Delete when the user has variables:delete and can edit the source folder', async () => {
    jest.spyOn(contextSrv, 'hasRole').mockReturnValue(false);
    jest.spyOn(contextSrv, 'hasPermission').mockReturnValue(true);

    render(<VariableEditorView source={folderVariable} onBack={jest.fn()} />);

    expect(await screen.findByRole('button', { name: 'Delete' })).toBeEnabled();
  });

  it('disables Delete when the user can write but lacks variables:delete', async () => {
    jest.spyOn(contextSrv, 'hasRole').mockReturnValue(false);
    jest
      .spyOn(contextSrv, 'hasPermission')
      .mockImplementation((action) => action !== AccessControlAction.VariablesDelete);

    render(<VariableEditorView source={folderVariable} onBack={jest.fn()} />);

    expect(await screen.findByRole('button', { name: 'Delete' })).toBeDisabled();
  });

  it('keeps Save enabled for an in-place edit when the user cannot delete', async () => {
    jest.spyOn(contextSrv, 'hasRole').mockReturnValue(false);
    jest
      .spyOn(contextSrv, 'hasPermission')
      .mockImplementation((action) => action !== AccessControlAction.VariablesDelete);

    render(<VariableEditorView source={folderVariable} onBack={jest.fn()} />);

    expect(await screen.findByRole('button', { name: 'Save' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Delete' })).toBeDisabled();
  });
});

describe('VariableEditorView folder help', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('describes root when inspecting a global variable without root rights', async () => {
    jest.spyOn(contextSrv, 'hasRole').mockReturnValue(false);
    jest.spyOn(contextSrv, 'hasPermission').mockReturnValue(true);

    render(<VariableEditorView source={globalVariable} onBack={jest.fn()} />);

    expect(await screen.findByText(globalFolderHelp)).toBeInTheDocument();
    expect(screen.queryByText(folderOnlyHelp)).not.toBeInTheDocument();
  });

  it('does not mention root when inspecting a folder-scoped variable without root rights', async () => {
    jest.spyOn(contextSrv, 'hasRole').mockReturnValue(false);
    jest.spyOn(contextSrv, 'hasPermission').mockReturnValue(true);

    render(<VariableEditorView source={folderVariable} onBack={jest.fn()} />);

    expect(await screen.findByText(folderOnlyHelp)).toBeInTheDocument();
    expect(screen.queryByText(globalFolderHelp)).not.toBeInTheDocument();
  });
});

describe('VariableEditorView folder from the URL', () => {
  beforeEach(() => {
    collisionCheckMock.mockClear();
    jest.spyOn(contextSrv, 'hasRole').mockReturnValue(false);
    jest.spyOn(contextSrv, 'hasPermission').mockReturnValue(true);
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  function renderNewVariable(folderUid: string) {
    render(<VariableEditorView onBack={jest.fn()} />, {
      historyOptions: {
        initialEntries: [`/dashboards/variables/new?folderUid=${encodeURIComponent(folderUid)}`],
      },
    });
  }

  it('preselects a folder passed as ?folderUid=', async () => {
    renderNewVariable('folder-a');

    expect(await screen.findByRole('button', { name: 'Save' })).toBeEnabled();
    expect(collisionCheckMock).toHaveBeenLastCalledWith('query0', 'folder-a');
  });

  it.each(['../../logout', '../../profile/switch-org/2', 'folder-a/../../logout'])(
    'ignores ?folderUid=%s since it is not a folder UID',
    async (folderUid) => {
      renderNewVariable(folderUid);

      expect(await screen.findByRole('button', { name: 'Save' })).toBeDisabled();
      expect(collisionCheckMock).toHaveBeenCalled();
      expect(collisionCheckMock.mock.calls.every(([, scope]) => scope === undefined)).toBe(true);
    }
  );
});
