import { renderHook } from '@testing-library/react';

import { PluginType } from '@grafana/data';

import { assertCatalogTargetKeepsSession } from '../../../../plugins/admin/catalogSessionTarget';
import { getCatalogPluginMock } from '../../../../plugins/admin/mocks/mockHelpers';

import { useFilteredPlugins } from './usePluginFiltering';

describe('useFilteredPlugins catalog links', () => {
  it.each([
    [PluginType.app, '../logout'],
    [PluginType.app, 'x?orgId=2'],
    [PluginType.app, '..\\logout'],
    [PluginType.datasource, '../../logout'],
    [PluginType.datasource, 'x?orgId=2'],
  ])('keeps a %s catalog id %s from retargeting the session', (type, id) => {
    const { result } = renderHook(() =>
      useFilteredPlugins([getCatalogPluginMock({ id, name: 'Charts', type })], 'all', 'all')
    );
    const items =
      type === PluginType.datasource ? result.current.datasourceCardGridItems : result.current.appsCardGridItems;

    expect(items).toHaveLength(1);
    expect(items[0].name).toBe('Charts');
    assertCatalogTargetKeepsSession(items[0].url ?? '');
  });
});
