package local

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

var (
	// ErrOutsideRoot is returned when a path, after following symbolic links, is not inside the root directory.
	ErrOutsideRoot = errors.New("path resolves outside the root directory")
	// ErrNotRegularFile is returned for devices, fifos, sockets and other files that must not be read.
	ErrNotRegularFile = errors.New("not a regular file")
	// ErrFileTooLarge is returned when a file is larger than the allowed number of bytes.
	ErrFileTooLarge = errors.New("file exceeds the maximum allowed size")
)

// OpenInRoot opens name for reading. name is either relative to dir or an absolute path under dir.
// Symbolic links are followed only while they stay inside dir, and only regular files and
// directories are opened. The returned FileInfo describes the opened file, so callers must act on
// the returned file instead of looking name up again.
func OpenInRoot(dir, name string) (*os.File, fs.FileInfo, error) {
	if dir == "" {
		return nil, nil, ErrOutsideRoot
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, nil, err
	}
	if !filepath.IsAbs(name) {
		name = filepath.Join(dir, name)
	}

	// os.Root refuses absolute symbolic links even when they point back inside the root, so the
	// link is resolved here and the result is opened relative to the root. os.Root still confines
	// the open itself, so a link that changes after this resolution cannot lead outside dir.
	realPath, err := filepath.EvalSymlinks(name)
	if err != nil {
		return nil, nil, err
	}
	rel, err := filepath.Rel(realDir, realPath)
	if err != nil || !filepath.IsLocal(rel) {
		return nil, nil, ErrOutsideRoot
	}

	root, err := os.OpenRoot(realDir)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = root.Close() }()

	// Checked before opening because opening a fifo blocks and opening a device can have side effects.
	info, err := root.Stat(rel)
	if err != nil {
		return nil, nil, err
	}
	if !isRegularOrDir(info) {
		return nil, nil, ErrNotRegularFile
	}

	f, err := root.OpenFile(rel, os.O_RDONLY|openNonBlocking, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err = f.Stat()
	if err == nil && !isRegularOrDir(info) {
		err = ErrNotRegularFile
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

// ReadFileInRoot reads the regular file name under dir as described by OpenInRoot.
// It never holds more than maxBytes of the file in memory; maxBytes <= 0 means no limit.
func ReadFileInRoot(dir, name string, maxBytes int64) ([]byte, fs.FileInfo, error) {
	f, info, err := OpenInRoot(dir, name)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()

	if !info.Mode().IsRegular() {
		return nil, nil, ErrNotRegularFile
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, nil, ErrFileTooLarge
	}
	data, err := readLimited(f, maxBytes)
	if err != nil {
		return nil, nil, err
	}
	return data, info, nil
}

func readLimited(r io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return io.ReadAll(r)
	}
	// The file can grow after it was stat'ed, so the read itself is bounded too.
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrFileTooLarge
	}
	return data, nil
}

func isRegularOrDir(info fs.FileInfo) bool {
	return info.Mode().IsRegular() || info.IsDir()
}
