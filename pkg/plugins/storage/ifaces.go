package storage

import (
	"archive/zip"
	"context"
)

type ZipExtractor interface {
	// Extract unpacks rc into a staging directory that plugins are not loaded from, and returns it only if
	// it holds plugin pluginID at version (when set). Nothing is installed until the result is passed to
	// Install, or removed with Discard.
	Extract(ctx context.Context, pluginID, version string, destDir DirNameGeneratorFunc, rc *zip.ReadCloser) (*ExtractedPluginArchive, error)
	// Install moves an archive returned by Extract into its plugin directory, replacing what is there, and
	// updates its Path.
	Install(ctx context.Context, archive *ExtractedPluginArchive) error
	// Discard removes an archive returned by Extract that will not be installed.
	Discard(ctx context.Context, archive *ExtractedPluginArchive) error
}

type DirNameGeneratorFunc = func(pluginID string) string
