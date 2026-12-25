import { configureStore } from 'app/store/configureStore';

import { loadProviders } from './actions';

const getMock = jest.fn(() => Promise.resolve([]));

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getBackendSrv: () => ({ get: getMock }),
}));

describe('loadProviders', () => {
  beforeEach(() => getMock.mockClear());

  it('requests all providers when no provider is given', async () => {
    await configureStore().dispatch(loadProviders());

    expect(getMock).toHaveBeenCalledWith('/api/v1/sso-settings', undefined, undefined, { validatePath: true });
  });

  it('requests a known provider with path validation', async () => {
    getMock.mockResolvedValueOnce({ provider: 'github', settings: {} } as never);
    await configureStore().dispatch(loadProviders('github'));

    expect(getMock).toHaveBeenCalledWith('/api/v1/sso-settings/github', undefined, undefined, { validatePath: true });
  });

  it.each(['../../../logout', '../../../profile/switch-org/2', '..', 'constructor'])(
    'rejects unknown provider id %s without sending a request',
    async (provider) => {
      await expect(configureStore().dispatch(loadProviders(provider))).rejects.toThrow(
        'Unsupported authentication provider'
      );
      expect(getMock).not.toHaveBeenCalled();
    }
  );
});
