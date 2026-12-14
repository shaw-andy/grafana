package storage

import "fmt"

type ErrPermissionDenied struct {
	Path string
}

func (e ErrPermissionDenied) Error() string {
	return fmt.Sprintf("could not create %q, permission denied, make sure you have write access to plugin dir", e.Path)
}

type ErrInvalidPluginDirName struct {
	Name string
}

func (e ErrInvalidPluginDirName) Error() string {
	return fmt.Sprintf("invalid plugin directory name %q, it must be a single path element inside the plugins directory", e.Name)
}

type ExtractedPluginArchive struct {
	ID           string
	Version      string
	Dependencies []*Dependency
	Path         string
}

type Dependency struct {
	ID string
}
