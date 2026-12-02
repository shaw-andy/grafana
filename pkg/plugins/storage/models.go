package storage

import "fmt"

type ErrPermissionDenied struct {
	Path string
}

func (e ErrPermissionDenied) Error() string {
	return fmt.Sprintf("could not create %q, permission denied, make sure you have write access to plugin dir", e.Path)
}

type ErrPluginIdentityMismatch struct {
	Field    string
	Expected string
	Got      string
}

func (e ErrPluginIdentityMismatch) Error() string {
	return fmt.Sprintf("plugin archive %s mismatch: expected %q, got %q", e.Field, e.Expected, e.Got)
}

type ExtractedPluginArchive struct {
	ID           string
	Version      string
	Dependencies []*Dependency
	Path         string

	installDir string
}

func (a *ExtractedPluginArchive) staged() bool {
	return a.installDir != "" && a.Path != a.installDir
}

type Dependency struct {
	ID string
}
