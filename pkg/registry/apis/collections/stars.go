package collections

import (
	"context"
	"fmt"

	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	authlib "github.com/grafana/authlib/types"
	collections "github.com/grafana/grafana/apps/collections/pkg/apis/collections/v1alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
)

var _ grafanarest.Storage = (*starStorage)(nil)

type starStorage struct {
	grafanarest.Storage
}

// When using list, we really just want to get the value for the single caller.
// The authorizer allows any signed-in caller to list without a name and unified
// storage does not filter stars per owner, so only access policies, which are
// authorized on their own token permissions, may see the underlying list.
func (s *starStorage) List(ctx context.Context, options *internalversion.ListOptions) (runtime.Object, error) {
	user, err := identity.GetRequester(ctx)
	if err != nil {
		return nil, err
	}

	switch user.GetIdentityType() {
	case authlib.TypeAccessPolicy:
		return s.Storage.List(ctx, options)

	case authlib.TypeUser, authlib.TypeServiceAccount, authlib.TypeAPIKey:
		stars := &collections.StarsList{}
		if user.GetIdentifier() == "" {
			return stars, nil
		}
		obj, _ := s.Get(ctx, "user-"+user.GetIdentifier(), &v1.GetOptions{})
		if obj != nil {
			s, ok := obj.(*collections.Stars)
			if !ok {
				return nil, fmt.Errorf("expected star object")
			}
			stars.Items = []collections.Stars{*s}
		}
		return stars, nil

	default:
		return s.NewList(), nil
	}
}
