package local

import (
	"context"
	"path"

	// Git still uses sha1 for the most part: https://git-scm.com/docs/hash-function-transition
	//nolint:gosec
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/safepath"
)

type LocalFolderResolver struct {
	PermittedPrefixes []string
	HomePath          string
}

type InvalidLocalFolderError struct {
	Path           string
	AdditionalInfo string
}

var (
	_ error               = (*InvalidLocalFolderError)(nil)
	_ apierrors.APIStatus = (*InvalidLocalFolderError)(nil)
)

func (e *InvalidLocalFolderError) Error() string {
	return fmt.Sprintf("the path given ('%s') is invalid for a local repository (%s)", e.Path, e.AdditionalInfo)
}

func (e *InvalidLocalFolderError) Status() metav1.Status {
	return metav1.Status{
		Status:  metav1.StatusFailure,
		Code:    http.StatusBadRequest,
		Reason:  metav1.StatusReasonBadRequest,
		Message: e.Error(),
	}
}

func (r *LocalFolderResolver) LocalPath(p string) (string, error) {
	if len(r.PermittedPrefixes) == 0 {
		return "", &InvalidLocalFolderError{p, "no permitted prefixes were configured"}
	}

	originalPath := p
	if !path.IsAbs(p) {
		p = safepath.Join(r.HomePath, p)
	} else {
		p = safepath.Clean(p)
	}

	for _, permitted := range r.PermittedPrefixes {
		if safepath.InDir(p, permitted) {
			return p, nil
		}
	}
	return "", &InvalidLocalFolderError{originalPath, "the path matches no permitted prefix"}
}

var (
	_ repository.Repository = (*localRepository)(nil)
	_ repository.Writer     = (*localRepository)(nil)
	_ repository.Reader     = (*localRepository)(nil)
)

type localRepository struct {
	config   *provisioning.Repository
	resolver *LocalFolderResolver
	metrics  *repository.OperationRecorder

	// validated path that can be read if not empty
	path     string
	maxBytes atomic.Int64
}

func NewRepository(config *provisioning.Repository, resolver *LocalFolderResolver, metrics *repository.OperationMetrics) *localRepository {
	r := &localRepository{
		config:   config,
		resolver: resolver,
		metrics:  metrics.Recorder(config.Spec.Type),
	}

	if config.Spec.Local != nil {
		r.path, _ = resolver.LocalPath(config.Spec.Local.Path)
		if r.path != "" && !safepath.IsDir(r.path) {
			r.path += "/"
		}

		for i, permitted := range r.resolver.PermittedPrefixes {
			r.resolver.PermittedPrefixes[i] = safepath.Clean(permitted)
		}
	}

	return r
}

func (r *localRepository) Config() *provisioning.Repository {
	return r.config
}

// Test implements provisioning.Repository.
// NOTE: Validate has been called (and passed) before this function should be called
func (r *localRepository) Test(ctx context.Context) (*provisioning.TestResults, error) {
	path := field.NewPath("spec", "local", "path")
	if r.config.Spec.Local.Path == "" {
		return repository.FromFieldError(field.Required(path, "no path is configured")), nil
	}

	_, err := r.resolver.LocalPath(r.config.Spec.Local.Path)
	if err != nil {
		return repository.FromFieldError(field.Invalid(path, r.config.Spec.Local.Path, err.Error())), nil
	}

	_, err = os.Stat(r.path)
	if errors.Is(err, os.ErrNotExist) {
		return repository.FromFieldError(field.NotFound(path, r.config.Spec.Local.Path)), nil
	}

	return &provisioning.TestResults{
		Code:    http.StatusOK,
		Success: true,
	}, nil
}

// Test implements provisioning.Repository.
func (r *localRepository) validateRequest(ref string) error {
	if ref != "" {
		return apierrors.NewBadRequest("local repository does not support ref")
	}

	return nil
}

// resolvePath joins the repository root with a relative path and ensures the
// result stays within the root. It blocks path traversal (e.g. "../") that can
// be introduced by unsanitized resource or folder titles during export.
func (r *localRepository) resolvePath(p string) (string, error) {
	// Normalize OS-specific separators and collapse the path first, so a
	// Windows-style traversal like "..\..\etc" is resolved here instead of
	// surviving the join and being interpreted by the filesystem. safepath.Clean
	// drops the trailing slash, so restore the directory marker that Create and
	// Write rely on to choose between MkdirAll and WriteFile.
	clean := safepath.Clean(p)
	if clean != "" && safepath.IsDir(p) {
		clean += "/"
	}

	full := safepath.Join(r.path, clean)
	if !safepath.InDir(safepath.EnsureTrailingSlash(full), safepath.EnsureTrailingSlash(r.path)) {
		return "", apierrors.NewBadRequest(fmt.Sprintf("the path '%s' escapes the repository root", p))
	}
	return full, nil
}

// openRoot opens the repository folder and returns p relative to it. All file
// access must go through the returned root: it resolves symlinks against the
// open folder and refuses any path that ends up outside it, so a link placed
// in the folder, or swapped in while the request runs, cannot redirect a read
// or write to another file.
func (r *localRepository) openRoot(p string) (*os.Root, string, error) {
	if _, err := r.resolvePath(p); err != nil {
		return nil, "", err
	}

	root, err := os.OpenRoot(r.path)
	if err != nil {
		return nil, "", fmt.Errorf("open repository folder: %w", err)
	}

	return root, rootRelative(p), nil
}

func rootRelative(p string) string {
	rel := strings.TrimLeft(safepath.Clean(p), "/")
	if rel == "" {
		return "."
	}
	return rel
}

// ReadResource implements provisioning.Repository.
func (r *localRepository) Read(ctx context.Context, filePath string, ref string) (out *repository.FileInfo, err error) {
	start := time.Now()
	defer func() { r.metrics.Read(start, out, err) }()

	if err := r.validateRequest(ref); err != nil {
		return nil, err
	}

	root, rel, err := r.openRoot(filePath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	file, err := root.Open(rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil, repository.ErrFileNotFound
	} else if err != nil {
		return nil, fmt.Errorf("open file: %w", err)
	}
	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat file: %w", err)
	}

	if info.IsDir() {
		return &repository.FileInfo{
			Path: filePath,
			Modified: &metav1.Time{
				Time: info.ModTime(),
			},
		}, nil
	}

	if max := r.maxBytes.Load(); max > 0 && info.Size() > max {
		return nil, apierrors.NewRequestEntityTooLargeError(
			fmt.Sprintf("file %q is %d bytes; max allowed is %d bytes", filePath, info.Size(), max),
		)
	}

	data, err := io.ReadAll(file)
	if err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}

	//nolint:gosec
	sum := sha1.Sum(data)

	return &repository.FileInfo{
		Path: filePath,
		Data: data,
		Hash: hex.EncodeToString(sum[:]),
		Modified: &metav1.Time{
			Time: info.ModTime(),
		},
	}, nil
}

func (r *localRepository) WithMaxFileSize(maxBytes int64) {
	r.maxBytes.Store(maxBytes)
}

// ReadResource implements provisioning.Repository.
func (r *localRepository) ReadTree(ctx context.Context, ref string) (tree []repository.FileTreeEntry, err error) {
	start := time.Now()
	defer func() { r.metrics.List(start, err) }()

	if err := r.validateRequest(ref); err != nil {
		return nil, err
	}

	// Return an empty list when folder does not exist
	root, err := os.OpenRoot(r.path)
	if errors.Is(err, fs.ErrNotExist) {
		return []repository.FileTreeEntry{}, nil
	} else if err != nil {
		return nil, fmt.Errorf("open repository folder: %w", err)
	}
	defer func() { _ = root.Close() }()

	entries := make([]repository.FileTreeEntry, 0, 100)
	err = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == "." {
			return nil // skip the root file
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		entry := repository.FileTreeEntry{
			Path: path,
			Size: info.Size(),
		}

		if !d.IsDir() {
			entry.Blob = true
			entry.Hash, _, err = calculateFileHash(root, path)
			if err != nil {
				return fmt.Errorf("read and calculate hash of path %s: %w", path, err)
			}
		} else {
			// ensure trailing slash for directories
			entry.Path = entry.Path + "/"
		}
		entries = append(entries, entry)
		return nil
	})

	return entries, err
}

func calculateFileHash(root *os.Root, path string) (string, int64, error) {
	file, err := root.Open(path)
	if err != nil {
		return "", 0, fmt.Errorf("open file: %w", err)
	}
	defer func() { _ = file.Close() }()

	// TODO: Define what hashing algorithm we want to use for the entire repository. Maybe a config option?
	hasher := sha1.New()
	// TODO: context-aware io.Copy? Is that even possible with a reasonable impl?
	size, err := io.Copy(hasher, file)
	if err != nil {
		return "", 0, fmt.Errorf("copy file: %w", err)
	}
	// NOTE: EncodeToString (& hex.Encode for that matter) return lower-case hex.
	return hex.EncodeToString(hasher.Sum(nil)), size, nil
}

func (r *localRepository) Create(ctx context.Context, filepath string, ref string, data []byte, comment string) (err error) {
	start := time.Now()
	defer func() { r.metrics.Write(start, len(data), err) }()

	if err := r.validateRequest(ref); err != nil {
		return err
	}

	root, rel, err := r.openRoot(filepath)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	_, err = root.Stat(rel)
	if !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return apierrors.NewInternalError(fmt.Errorf("failed to check if file exists: %w", err))
		}
		return apierrors.NewAlreadyExists(schema.GroupResource{}, filepath)
	}

	if safepath.IsDir(filepath) {
		if data != nil {
			return apierrors.NewBadRequest("data cannot be provided for a directory")
		}

		if err := root.MkdirAll(rel, 0700); err != nil {
			return apierrors.NewInternalError(fmt.Errorf("failed to create path: %w", err))
		}

		return nil
	}

	if err := root.MkdirAll(path.Dir(rel), 0700); err != nil {
		return apierrors.NewInternalError(fmt.Errorf("failed to create path: %w", err))
	}

	file, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return apierrors.NewAlreadyExists(schema.GroupResource{}, filepath)
	} else if err != nil {
		return err
	}
	_, err = file.Write(data)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	return err
}

func (r *localRepository) Update(ctx context.Context, path string, ref string, data []byte, comment string) (err error) {
	start := time.Now()
	defer func() { r.metrics.Write(start, len(data), err) }()

	if err := r.validateRequest(ref); err != nil {
		return err
	}

	root, rel, err := r.openRoot(path)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	if safepath.IsDir(path) {
		return apierrors.NewBadRequest("cannot update a directory")
	}

	f, err := root.Stat(rel)
	if errors.Is(err, os.ErrNotExist) {
		return repository.ErrFileNotFound
	} else if err != nil {
		return fmt.Errorf("stat file: %w", err)
	}
	if f.IsDir() {
		return apierrors.NewBadRequest("path exists but it is a directory")
	}

	return root.WriteFile(rel, data, 0600)
}

func (r *localRepository) Write(ctx context.Context, fpath, ref string, data []byte, comment string) (err error) {
	start := time.Now()
	defer func() { r.metrics.Write(start, len(data), err) }()

	if err := r.validateRequest(ref); err != nil {
		return err
	}

	root, rel, err := r.openRoot(fpath)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	if safepath.IsDir(fpath) {
		return root.MkdirAll(rel, 0700)
	}

	if err := root.MkdirAll(path.Dir(rel), 0700); err != nil {
		return apierrors.NewInternalError(fmt.Errorf("failed to create path: %w", err))
	}

	return root.WriteFile(rel, data, 0600)
}

func (r *localRepository) Delete(ctx context.Context, path string, ref string, comment string) (err error) {
	start := time.Now()
	defer func() { r.metrics.Delete(start, err) }()

	if err := r.validateRequest(ref); err != nil {
		return err
	}

	root, rel, err := r.openRoot(path)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	if safepath.IsDir(path) {
		// if it is a folder, delete all of its contents
		err = root.RemoveAll(rel)
	} else {
		err = root.Remove(rel)
	}
	if err != nil {
		if os.IsNotExist(err) {
			return repository.ErrFileNotFound
		}
		return err
	}

	return nil
}

func (r *localRepository) Move(ctx context.Context, oldPath, newPath, ref, comment string) (err error) {
	start := time.Now()
	defer func() { r.metrics.Move(start, err) }()

	if err := r.validateRequest(ref); err != nil {
		return err
	}

	if _, err := r.resolvePath(newPath); err != nil {
		return err
	}
	root, oldRel, err := r.openRoot(oldPath)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	newRel := rootRelative(newPath)

	// Check if source exists
	sourceInfo, err := root.Stat(oldRel)
	if errors.Is(err, os.ErrNotExist) {
		return repository.ErrFileNotFound
	} else if err != nil {
		return fmt.Errorf("check source: %w", err)
	}

	// Check if destination already exists
	if _, err := root.Stat(newRel); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return fmt.Errorf("check destination: %w", err)
		}
		return repository.ErrFileAlreadyExists
	}

	// Validate move types
	sourceIsDir := sourceInfo.IsDir()
	targetIsDir := safepath.IsDir(newPath)

	if sourceIsDir != targetIsDir {
		return apierrors.NewBadRequest("cannot move between file and directory types")
	}

	// Create the parent of the destination, but not the destination itself:
	// Rename creates it.
	if err := root.MkdirAll(path.Dir(newRel), 0700); err != nil {
		return fmt.Errorf("create destination directory: %w", err)
	}

	// Move the file or directory
	if err := root.Rename(oldRel, newRel); err != nil {
		return fmt.Errorf("move: %w", err)
	}

	return nil
}
