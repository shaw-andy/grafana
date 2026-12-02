package jobs

import (
	"context"
	"errors"
	"fmt"

	"k8s.io/apimachinery/pkg/runtime/schema"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/safepath"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
)

// RequireAuthorizedBranchFiles refuses a job's staged writes to a branch other
// than the configured one when a file there is not what the job was authorized
// for at creation. Resource references were authorized by name, so the file
// must hold that resource. Paths were authorized for the kind of the
// configured-branch file at the same path, so the file must be of that kind.
// Folders are authorized from the configured branch on purpose and are not
// checked.
func RequireAuthorizedBranchFiles(ctx context.Context, rw repository.ReaderWriter, ref string, paths []string, resourcesByPath map[string]provisioning.ResourceRef) error {
	if ref == "" || ref == rw.Config().Branch() {
		return nil
	}

	for _, path := range paths {
		if safepath.IsDir(path) {
			continue
		}

		var err error
		if res, ok := resourcesByPath[path]; ok {
			err = resources.RequireFileResource(ctx, rw, path, ref, schema.GroupKind{Group: res.Group, Kind: res.Kind}, res.Name)
		} else {
			var gk schema.GroupKind
			gk, err = resources.FileResourceKind(ctx, rw, path, "")
			if err != nil {
				return fmt.Errorf("resolve authorized kind for %q: %w", path, err)
			}
			err = resources.RequireFileResource(ctx, rw, path, ref, gk, "")
		}

		// A file missing on the branch is reported by the write itself.
		if err != nil && !errors.Is(err, repository.ErrFileNotFound) {
			return err
		}
	}
	return nil
}
