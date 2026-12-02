package resources

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
)

// ReadFileOnRef reads the file at path the way a write to ref finds it.
// Staged repositories that implement repository.BaseReader read it from the
// commit their push is applied to. A branch that does not exist yet is created
// from the configured branch, so the configured-branch file is returned for it.
func ReadFileOnRef(ctx context.Context, repo repository.Reader, path, ref string) (*repository.FileInfo, error) {
	if base, ok := repo.(repository.BaseReader); ok {
		return base.ReadBase(ctx, path)
	}

	info, err := repo.Read(ctx, path, ref)
	if ref != "" && errors.Is(err, repository.ErrRefNotFound) {
		return repo.Read(ctx, path, "")
	}
	return info, err
}

// RequireFileContent refuses a staged write when the file at path on ref is
// not the content that was authorized.
func RequireFileContent(ctx context.Context, repo repository.Reader, path, ref string, authorized []byte) error {
	current, err := ReadFileOnRef(ctx, repo, path, ref)
	if err != nil {
		return fmt.Errorf("read %q before writing: %w", path, err)
	}
	if !bytes.Equal(current.Data, authorized) {
		return fileChangedError(path)
	}
	return nil
}

// RequireFileResource refuses a staged write when the file at path on ref does
// not hold a resource of the given group and kind. A non-empty name must match
// as well.
func RequireFileResource(ctx context.Context, repo repository.Reader, path, ref string, gk schema.GroupKind, name string) error {
	current, err := ReadFileOnRef(ctx, repo, path, ref)
	if err != nil {
		return fmt.Errorf("read %q before writing: %w", path, err)
	}
	obj, gvk, _, err := ParseFileResource(ctx, current)
	if err != nil {
		return fmt.Errorf("parse %q before writing: %w", path, err)
	}
	if gvk.GroupKind() != gk || (name != "" && obj.GetName() != name) {
		return fileChangedError(path)
	}
	return nil
}

// FileResourceKind returns the group and kind of the resource stored at path on ref.
func FileResourceKind(ctx context.Context, repo repository.Reader, path, ref string) (schema.GroupKind, error) {
	info, err := repo.Read(ctx, path, ref)
	if err != nil {
		return schema.GroupKind{}, fmt.Errorf("read %q: %w", path, err)
	}
	_, gvk, _, err := ParseFileResource(ctx, info)
	if err != nil {
		return schema.GroupKind{}, fmt.Errorf("parse %q: %w", path, err)
	}
	return gvk.GroupKind(), nil
}

func fileChangedError(path string) error {
	return apierrors.NewConflict(
		provisioning.RepositoryResourceInfo.GroupResource(),
		path,
		errors.New("the file on the target branch is not the resource that was authorized"),
	)
}
