package provisioning

import (
	"context"

	metainternalversion "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	grafanaregistry "github.com/grafana/grafana/pkg/apiserver/registry/generic"
)

// urlRedactingRepositoryStore strips credentials embedded in repository URLs from
// objects returned to users. Admission rejects such URLs, but objects stored before
// that check may still carry them, and repositories are readable by Viewers.
// Service identities (Git Sync itself) still receive the stored value.
type urlRedactingRepositoryStore struct {
	*grafanaregistry.VersionedStore
}

func (s *urlRedactingRepositoryStore) Get(ctx context.Context, name string, options *metav1.GetOptions) (runtime.Object, error) {
	obj, err := s.VersionedStore.Get(ctx, name, options)
	if err != nil || identity.IsServiceIdentity(ctx) {
		return obj, err
	}
	return redactRepositoryURLsInObject(obj), nil
}

func (s *urlRedactingRepositoryStore) List(ctx context.Context, options *metainternalversion.ListOptions) (runtime.Object, error) {
	obj, err := s.VersionedStore.List(ctx, options)
	if err != nil || identity.IsServiceIdentity(ctx) {
		return obj, err
	}
	return redactRepositoryURLsInObject(obj), nil
}

func (s *urlRedactingRepositoryStore) Watch(ctx context.Context, options *metainternalversion.ListOptions) (watch.Interface, error) {
	w, err := s.VersionedStore.Watch(ctx, options)
	if err != nil || identity.IsServiceIdentity(ctx) {
		return w, err
	}
	return watch.Filter(w, func(e watch.Event) (watch.Event, bool) {
		e.Object = redactRepositoryURLsInObject(e.Object)
		return e, true
	}), nil
}

// redactRepositoryURLsInObject copies before modifying, because objects returned by
// storage may be shared with caches and other watchers.
func redactRepositoryURLsInObject(obj runtime.Object) runtime.Object {
	switch v := obj.(type) {
	case *provisioning.Repository:
		redacted := v.DeepCopy()
		if repository.RedactRepositoryURLs(redacted) {
			return redacted
		}
		return v
	case *provisioning.RepositoryList:
		var out *provisioning.RepositoryList
		for i := range v.Items {
			item := v.Items[i].DeepCopy()
			if !repository.RedactRepositoryURLs(item) {
				continue
			}
			if out == nil {
				out = v.DeepCopy()
			}
			out.Items[i] = *item
		}
		if out != nil {
			return out
		}
		return v
	default:
		return obj
	}
}
