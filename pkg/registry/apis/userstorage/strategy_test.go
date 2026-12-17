package userstorage

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apis/userstorage/v0alpha1"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func TestValidate(t *testing.T) {
	tests := []struct {
		name        string
		requesterID string
		objectName  string
		expectError bool
	}{
		{
			name:        "valid userstorage object",
			requesterID: "123",
			objectName:  "basic-panel:123",
			expectError: false,
		},
		{
			name:        "invalid userstorage object",
			requesterID: "123",
			objectName:  "basic-panel:456",
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requester := &identity.StaticRequester{Type: "user", UserUID: tt.requesterID}
			obj := &v0alpha1.UserStorage{
				ObjectMeta: v1.ObjectMeta{
					Name: tt.objectName,
				},
			}
			ctx := identity.WithRequester(context.Background(), requester)

			strategy := newStrategy(nil, schema.GroupVersion{}, prometheus.DefaultRegisterer)
			errs := strategy.Validate(ctx, obj)

			if tt.expectError {
				assert.NotEmpty(t, errs)
			} else {
				assert.Empty(t, errs)
			}
		})
	}
}

func TestValidateSizeLimits(t *testing.T) {
	requester := &identity.StaticRequester{Type: "user", UserUID: "123"}
	ctx := identity.WithRequester(context.Background(), requester)
	strategy := newStrategy(nil, schema.GroupVersion{}, prometheus.DefaultRegisterer)

	newObj := func(data map[string]string) *v0alpha1.UserStorage {
		return &v0alpha1.UserStorage{
			ObjectMeta: v1.ObjectMeta{Name: "basic-panel:123"},
			Spec:       v0alpha1.UserStorageSpec{Data: data},
		}
	}
	tooManyKeys := map[string]string{}
	for i := 0; i <= MaxDataKeys; i++ {
		tooManyKeys[fmt.Sprintf("key-%d", i)] = "v"
	}

	tests := []struct {
		name        string
		data        map[string]string
		expectError bool
	}{
		{name: "small object", data: map[string]string{"key": "value"}},
		{name: "object over the size limit", data: map[string]string{"key": strings.Repeat("a", MaxObjectSizeBytes)}, expectError: true},
		{name: "too many keys", data: tooManyKeys, expectError: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obj := newObj(tt.data)
			createErrs := strategy.Validate(ctx, obj)
			updateErrs := strategy.ValidateUpdate(ctx, obj, newObj(nil))
			if tt.expectError {
				assert.NotEmpty(t, createErrs)
				assert.NotEmpty(t, updateErrs)
			} else {
				assert.Empty(t, createErrs)
				assert.Empty(t, updateErrs)
			}
		})
	}
}

func TestPrepareSetsOwnerLabel(t *testing.T) {
	strategy := newStrategy(nil, schema.GroupVersion{}, prometheus.DefaultRegisterer)
	obj := &v0alpha1.UserStorage{
		ObjectMeta: v1.ObjectMeta{Name: "basic-panel:123", Labels: map[string]string{ownerLabel: "456"}},
	}
	strategy.PrepareForCreate(context.Background(), obj)
	assert.Equal(t, "123", obj.Labels[ownerLabel])

	obj.Labels[ownerLabel] = "456"
	strategy.PrepareForUpdate(context.Background(), obj, obj.DeepCopy())
	assert.Equal(t, "123", obj.Labels[ownerLabel])
}
