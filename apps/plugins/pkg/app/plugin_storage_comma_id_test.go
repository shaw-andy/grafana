package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	pluginsv0alpha1 "github.com/grafana/grafana/apps/plugins/pkg/apis/plugins/v0alpha1"
	"github.com/grafana/grafana/apps/plugins/pkg/app/install"
	"github.com/grafana/grafana/apps/plugins/pkg/app/meta"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/config"
	"github.com/grafana/grafana/pkg/plugins/manager/pipeline/bootstrap"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/plugins/manager/signature"
	"github.com/grafana/grafana/pkg/plugins/manager/sources"
	"github.com/grafana/grafana/pkg/plugins/pluginassets/modulehash"
	"github.com/grafana/grafana/pkg/plugins/pluginscdn"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
)

const (
	commaTestNamespace = "default"
	commaParentID      = "tamper-app"
	commaParentVersion = "1.2.3"

	// One nested plugin id. The comma is part of the id, not a separator between ids.
	commaChildID = "installed-panel,injected"
	// Dependency ids as a plugin author writes them in plugin.json.
	commaKeptDependencyID   = "kept-datasource,stray-datasource"
	commaShadowDependencyID = "shadow-panel,stray-panel"

	installedPanelID      = "installed-panel"
	installedPanelVersion = "9.9.9"
	keptDatasourceID      = "kept-datasource"
	keptDatasourceVersion = "3.3.3"
	shadowPanelID         = "shadow-panel"
	shadowPanelVersion    = "4.4.4"
	legitParentID         = "legit-app"
)

// TestNestedPluginCommaIDDoesNotRewriteOtherPluginRecords loads an app plugin
// from disk whose nested plugin.json id contains a comma, then creates and
// deletes that app's install record. Other plugins' records must keep their
// version, parent, and dependency parents, and a fragment of the nested id
// must not be written as its own record.
func TestNestedPluginCommaIDDoesNotRewriteOtherPluginRecords(t *testing.T) {
	parent := loadAppPluginFromDisk(t)
	if parent == nil || !pluginHasCommaID(parent) {
		// The nested id was refused before it could be applied. That is a
		// valid outcome only when no other plugin record was written.
		return
	}

	ctx := request.WithNamespace(context.Background(), commaTestNamespace)
	restStorage := newFakePluginRESTStorage()
	seedUnrelatedPluginRecords(restStorage)

	cfg := &config.PluginManagementCfg{}
	provider := meta.NewLocalProvider(
		loadedPluginStore{plugin: pluginstore.ToGrafanaDTO(parent)},
		modulehash.NewCalculator(cfg, pluginfakes.NewFakePluginRegistry(), pluginscdn.ProvideService(cfg), signature.DefaultCalculator(cfg)),
	)
	storage := newTestPluginStorageWithProvider(t, restStorage, provider)

	_, _ = storage.(rest.Creater).Create(ctx, plugin(commaTestNamespace, commaParentID, commaParentVersion, ""), nil, &metav1.CreateOptions{})
	assertUnrelatedPluginRecordsIntact(t, restStorage)
	assertSplitFragmentsAbsent(t, restStorage, "injected", "stray-datasource", "stray-panel")

	if _, ok := restStorage.items[storageKey(commaTestNamespace, commaParentID)]; ok {
		_, _, _ = storage.(rest.GracefulDeleter).Delete(ctx, commaParentID, nil, &metav1.DeleteOptions{})
	}
	assertUnrelatedPluginRecordsIntact(t, restStorage)
	assertSplitFragmentsAbsent(t, restStorage, "injected", "stray-datasource", "stray-panel")
}

// TestInstallDependencyCommaIDDoesNotRewriteOtherPluginRecords creates an
// install whose dependency list is the ids from plugin metadata, joined the
// way the registrar stores them. Metadata for the parent is unavailable, so
// the stored dependency annotation is what the hooks apply. An id that
// contains a comma must not update or create records for the pieces.
func TestInstallDependencyCommaIDDoesNotRewriteOtherPluginRecords(t *testing.T) {
	ctx := request.WithNamespace(context.Background(), commaTestNamespace)
	restStorage := newFakePluginRESTStorage()
	seedUnrelatedPluginRecords(restStorage)
	storage := newTestPluginStorageWithProvider(t, restStorage, &fakeMetaProvider{err: meta.ErrMetaNotFound})

	created := (&install.PluginInstall{
		ID:      commaParentID,
		Version: commaParentVersion,
		Source:  install.SourcePluginStore,
		Dependencies: []string{
			commaKeptDependencyID,
			commaShadowDependencyID,
		},
	}).ToPluginInstallV0Alpha1(commaTestNamespace)

	_, _ = storage.(rest.Creater).Create(ctx, created, nil, &metav1.CreateOptions{})
	assertUnrelatedPluginRecordsIntact(t, restStorage)
	assertSplitFragmentsAbsent(t, restStorage, "stray-datasource", "stray-panel")

	if _, ok := restStorage.items[storageKey(commaTestNamespace, commaParentID)]; ok {
		_, _, _ = storage.(rest.GracefulDeleter).Delete(ctx, commaParentID, nil, &metav1.DeleteOptions{})
	}
	assertUnrelatedPluginRecordsIntact(t, restStorage)
	assertSplitFragmentsAbsent(t, restStorage, "stray-datasource", "stray-panel")
}

// TestDeletingParentWithCommaChildAnnotationDoesNotDeleteOtherPlugins deletes
// a parent whose applied child and dependency annotations already hold a
// single id containing a comma. Records named by a fragment of that id must
// remain, unless they are already a child or dependency of this parent.
func TestDeletingParentWithCommaChildAnnotationDoesNotDeleteOtherPlugins(t *testing.T) {
	ctx := request.WithNamespace(context.Background(), commaTestNamespace)
	restStorage := newFakePluginRESTStorage()
	seedUnrelatedPluginRecords(restStorage)

	parent := parentPluginWithApplied(commaTestNamespace, commaParentID, commaParentVersion, commaChildID)
	parent.Annotations[appliedDependenciesAnnotation] = strings.Join([]string{commaKeptDependencyID, commaShadowDependencyID}, ",")
	restStorage.set(parent)

	storage := newTestPluginStorageWithProvider(t, restStorage, &fakeMetaProvider{err: meta.ErrMetaNotFound})
	_, _, _ = storage.(rest.GracefulDeleter).Delete(ctx, commaParentID, nil, &metav1.DeleteOptions{})

	assertUnrelatedPluginRecordsIntact(t, restStorage)
	assertSplitFragmentsAbsent(t, restStorage, "injected", "stray-datasource", "stray-panel")
}

func loadAppPluginFromDisk(t *testing.T) *plugins.Plugin {
	t.Helper()

	root := t.TempDir()
	pluginDir := filepath.Join(root, commaParentID)
	nestedDir := filepath.Join(pluginDir, "nested")
	require.NoError(t, os.MkdirAll(nestedDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pluginDir, "plugin.json"), []byte(commaParentPluginJSON), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(nestedDir, "plugin.json"), []byte(commaChildPluginJSON), 0o644))

	src := sources.NewLocalSource(plugins.ClassExternal, []string{pluginDir})
	bundles, err := src.Discover(context.Background())
	require.NoError(t, err)

	stage := bootstrap.New(&config.PluginManagementCfg{}, bootstrap.Opts{})
	for _, bundle := range bundles {
		loaded, err := stage.Bootstrap(context.Background(), src, bundle)
		if err != nil {
			continue
		}
		for _, loadedPlugin := range loaded {
			if loadedPlugin.ID == commaParentID && loadedPlugin.Parent == nil {
				return loadedPlugin
			}
		}
	}
	return nil
}

func pluginHasCommaID(parent *plugins.Plugin) bool {
	if strings.Contains(parent.ID, ",") {
		return true
	}
	for _, child := range parent.Children {
		if child != nil && strings.Contains(child.ID, ",") {
			return true
		}
	}
	for _, dependency := range parent.Dependencies.Plugins {
		if strings.Contains(dependency.ID, ",") {
			return true
		}
	}
	return false
}

func seedUnrelatedPluginRecords(storage *fakePluginRESTStorage) {
	installed := plugin(commaTestNamespace, installedPanelID, installedPanelVersion, "")
	installed.Annotations = map[string]string{
		install.PluginInstallSourceAnnotation: install.SourcePluginStore,
	}
	storage.set(installed)

	kept := plugin(commaTestNamespace, keptDatasourceID, keptDatasourceVersion, "")
	kept.Annotations = map[string]string{
		install.PluginInstallSourceAnnotation: install.SourcePluginStore,
	}
	storage.set(kept)

	storage.set(dependencyPlugin(commaTestNamespace, shadowPanelID, shadowPanelVersion, install.SourceDependencyPlugin, legitParentID))
}

func assertUnrelatedPluginRecordsIntact(t *testing.T, storage *fakePluginRESTStorage) {
	t.Helper()

	installed := requireStoredPlugin(t, storage, installedPanelID)
	require.Equal(t, installedPanelVersion, installed.Spec.Version)
	require.Empty(t, parentIDOf(installed))
	require.NotContains(t, parseDependencyParents(installed.Annotations), commaParentID)
	require.NotEqual(t, commaParentID, installed.Labels[parentIDLabel])

	kept := requireStoredPlugin(t, storage, keptDatasourceID)
	require.Equal(t, keptDatasourceVersion, kept.Spec.Version)
	require.Empty(t, parentIDOf(kept))
	require.NotContains(t, parseDependencyParents(kept.Annotations), commaParentID)
	require.NotEqual(t, commaParentID, kept.Labels[parentIDLabel])

	shadow := requireStoredPlugin(t, storage, shadowPanelID)
	require.Equal(t, shadowPanelVersion, shadow.Spec.Version)
	require.Empty(t, parentIDOf(shadow))
	require.Equal(t, []string{legitParentID}, parseDependencyParents(shadow.Annotations))
	require.NotContains(t, parseDependencyParents(shadow.Annotations), commaParentID)
	require.NotEqual(t, commaParentID, shadow.Labels[parentIDLabel])
}

func assertSplitFragmentsAbsent(t *testing.T, storage *fakePluginRESTStorage, names ...string) {
	t.Helper()
	for _, name := range names {
		_, ok := storage.items[storageKey(commaTestNamespace, name)]
		require.False(t, ok, "plugin record %q was created from a fragment of an id", name)
	}
}

func requireStoredPlugin(t *testing.T, storage *fakePluginRESTStorage, name string) *pluginsv0alpha1.Plugin {
	t.Helper()
	stored, ok := storage.items[storageKey(commaTestNamespace, name)]
	require.True(t, ok, "plugin record %q is missing", name)
	return stored
}

func parentIDOf(plugin *pluginsv0alpha1.Plugin) string {
	if plugin.Spec.ParentId == nil {
		return ""
	}
	return *plugin.Spec.ParentId
}

type loadedPluginStore struct {
	plugin pluginstore.Plugin
}

func (s loadedPluginStore) Plugin(_ context.Context, pluginID string) (pluginstore.Plugin, bool) {
	if pluginID == s.plugin.ID {
		return s.plugin, true
	}
	return pluginstore.Plugin{}, false
}

func (s loadedPluginStore) Plugins(context.Context, ...plugins.Type) []pluginstore.Plugin {
	return []pluginstore.Plugin{s.plugin}
}

const commaParentPluginJSON = `{
  "id": "tamper-app",
  "type": "app",
  "name": "Tamper",
  "info": {"version": "1.2.3"},
  "dependencies": {
    "plugins": [
      {"id": "kept-datasource,stray-datasource", "type": "datasource", "name": "Kept"},
      {"id": "shadow-panel,stray-panel", "type": "panel", "name": "Shadow"}
    ]
  }
}`

const commaChildPluginJSON = `{
  "id": "installed-panel,injected",
  "type": "panel",
  "name": "Nested",
  "info": {"version": "1.2.3"}
}`
