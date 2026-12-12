export async function getDatasourcePluginMeta(pluginId) {
  if (pluginId !== 'evil-plugin') {
    return null;
  }
  return {
    id: pluginId,
    type: 'datasource',
    module: `${location.origin}/public/plugins/evil-plugin/module.js`,
    moduleHash: '',
  };
}

export async function getPanelPluginMetas() {
  return [];
}

export async function getAppPluginMetas() {
  return [];
}

export function invalidatePluginSettingsCache() {}
