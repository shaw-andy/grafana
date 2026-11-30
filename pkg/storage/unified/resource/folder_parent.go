package resource

import (
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

const (
	folderGroup    = "folder.grafana.app"
	folderResource = "folders"
)

// FolderParentChange returns the parent folder an event places a folder under,
// when the event creates a folder inside another folder or moves a folder to a
// different parent.
func FolderParentChange(event WriteEvent) (string, bool) {
	if event.Key == nil || event.Key.Group != folderGroup || event.Key.Resource != folderResource || event.Object == nil {
		return "", false
	}
	parent := event.Object.GetFolder()
	if parent == "" {
		return "", false
	}
	switch event.Type {
	case resourcepb.WatchEvent_ADDED:
		return parent, true
	case resourcepb.WatchEvent_MODIFIED:
		return parent, event.ObjectOld == nil || event.ObjectOld.GetFolder() != parent
	default:
		return "", false
	}
}

// FolderParentLookup returns the stored parent of a folder. found is false when
// the folder does not exist.
type FolderParentLookup func(name string) (parent string, found bool, err error)

// CheckFolderParentChain walks the stored ancestors of parent and rejects the
// write when the chain reaches key's folder again or repeats any folder.
// Admission checks the same chain before the write, but two writes admitted
// concurrently can each pass and together persist a cycle, so storage must
// re-check the chain inside the same serialized section that commits the write.
func CheckFolderParentChain(key *resourcepb.ResourceKey, parent string, lookup FolderParentLookup) error {
	visited := map[string]bool{key.Name: true}
	for current := parent; current != ""; {
		if visited[current] {
			return apierrors.NewBadRequest(fmt.Sprintf("folder %q cannot be placed under %q: circular folder reference", key.Name, parent))
		}
		visited[current] = true

		next, found, err := lookup(current)
		if err != nil {
			return fmt.Errorf("read parent folder %q: %w", current, err)
		}
		if !found {
			return nil
		}
		current = next
	}
	return nil
}
