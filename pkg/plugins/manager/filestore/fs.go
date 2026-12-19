package filestore

import (
	"context"
	"io"
	"io/fs"

	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/log"
	"github.com/grafana/grafana/pkg/plugins/manager/registry"
)

// MaxFileSize is the largest plugin file File will read into memory. Plugin files can be
// arbitrarily large (for example backend executables), and each in-flight caller holds its own copy.
const MaxFileSize = 10 << 20

type Service struct {
	pluginRegistry registry.Service
	log            log.Logger
}

func ProvideService(pluginRegistry registry.Service) *Service {
	return &Service{
		pluginRegistry: pluginRegistry,
		log:            log.New("plugin.fs"),
	}
}

func (s *Service) Open(ctx context.Context, pluginID, pluginVersion, filename string) (fs.File, error) {
	p, exists := s.pluginRegistry.Plugin(ctx, pluginID, pluginVersion)
	if !exists {
		return nil, plugins.ErrPluginNotInstalled
	}
	return p.File(filename)
}

func (s *Service) File(ctx context.Context, pluginID, pluginVersion, filename string) (*plugins.File, error) {
	f, err := s.Open(ctx, pluginID, pluginVersion, filename)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := f.Close(); err != nil {
			s.log.Error("Could not close plugin file", "pluginId", pluginID, "file", filename)
		}
	}()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() > MaxFileSize {
		return nil, plugins.ErrFileTooLarge
	}

	// The size reported by Stat is not trusted: the file may grow, or not be a regular file.
	b, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxFileSize {
		return nil, plugins.ErrFileTooLarge
	}

	return &plugins.File{
		Content: b,
		ModTime: fi.ModTime(),
	}, nil
}
