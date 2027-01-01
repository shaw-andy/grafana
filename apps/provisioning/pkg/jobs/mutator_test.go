package jobs

import (
	"context"
	"maps"
	"testing"

	authlib "github.com/grafana/authlib/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/admission"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
)

func TestAdmissionMutator_Mutate(t *testing.T) {
	userRequester := &identity.StaticRequester{
		Type:    authlib.TypeUser,
		Name:    "Test User",
		Email:   "test@example.com",
		UserUID: "abc123",
	}

	tests := []struct {
		name        string
		operation   admission.Operation
		requester   identity.Requester
		enabled     bool
		annotations map[string]string
		expected    map[string]string
	}{
		{
			name:      "user with attribution enabled sets author annotations",
			operation: admission.Create,
			requester: userRequester,
			enabled:   true,
			expected: map[string]string{
				AnnoAuthor:       "Test User",
				AnnoAuthorEmail:  "test@example.com",
				AnnoAuthorID:     "user:abc123",
				AnnoAuthorOrigin: "Grafana",
			},
		},
		{
			name:        "client-supplied annotations are overwritten by the requester",
			operation:   admission.Create,
			requester:   userRequester,
			enabled:     true,
			annotations: map[string]string{AnnoAuthor: "Spoofed", AnnoAuthorEmail: "spoof@evil.com"},
			expected: map[string]string{
				AnnoAuthor:       "Test User",
				AnnoAuthorEmail:  "test@example.com",
				AnnoAuthorID:     "user:abc123",
				AnnoAuthorOrigin: "Grafana",
			},
		},
		{
			name:        "attribution disabled strips client-supplied annotations",
			operation:   admission.Create,
			requester:   userRequester,
			enabled:     false,
			annotations: map[string]string{AnnoAuthor: "Spoofed", AnnoAuthorEmail: "spoof@evil.com"},
			expected:    map[string]string{},
		},
		{
			name:      "service identity strips client-supplied annotations",
			operation: admission.Create,
			requester: &identity.StaticRequester{
				Type: authlib.TypeAccessPolicy,
				Name: "provisioning",
			},
			enabled:     true,
			annotations: map[string]string{AnnoAuthor: "Spoofed"},
			expected:    map[string]string{},
		},
		{
			name:        "user cannot spoof the author id and origin",
			operation:   admission.Create,
			requester:   userRequester,
			enabled:     true,
			annotations: map[string]string{AnnoAuthorID: "user:someone-else", AnnoAuthorOrigin: "GitHub"},
			expected: map[string]string{
				AnnoAuthor:       "Test User",
				AnnoAuthorEmail:  "test@example.com",
				AnnoAuthorID:     "user:abc123",
				AnnoAuthorOrigin: "Grafana",
			},
		},
		{
			name:      "user whose token carries the provisioning audience is still attributed",
			operation: admission.Create,
			requester: fakeProvisioningAuthInfo{
				StaticRequester: userRequester,
				audience:        []string{"provisioning.grafana.app"},
			},
			enabled:     true,
			annotations: map[string]string{AnnoAuthor: "Spoofed", AnnoAuthorOrigin: "GitHub"},
			expected: map[string]string{
				AnnoAuthor:       "Test User",
				AnnoAuthorEmail:  "test@example.com",
				AnnoAuthorID:     "user:abc123",
				AnnoAuthorOrigin: "Grafana",
			},
		},
		{
			name:      "provisioning service identity keeps webhook attribution but not email",
			operation: admission.Create,
			requester: &identity.StaticRequester{
				Type:    authlib.TypeAccessPolicy,
				UserUID: "provisioning",
			},
			enabled: true,
			annotations: map[string]string{
				AnnoAuthor:       "grot",
				AnnoAuthorEmail:  "spoof@evil.com",
				AnnoAuthorID:     "123",
				AnnoAuthorOrigin: "GitHub",
			},
			expected: map[string]string{
				AnnoAuthor:       "grot",
				AnnoAuthorID:     "123",
				AnnoAuthorOrigin: "GitHub",
			},
		},
		{
			name:      "attribution disabled strips webhook attribution from the provisioning service identity",
			operation: admission.Create,
			requester: &identity.StaticRequester{
				Type:    authlib.TypeAccessPolicy,
				UserUID: "provisioning",
			},
			enabled: false,
			annotations: map[string]string{
				AnnoAuthor:       "grot",
				AnnoAuthorID:     "123",
				AnnoAuthorOrigin: "github",
			},
			expected: map[string]string{},
		},
		{
			name:      "provisioning service identity without attribution records Grafana as the origin",
			operation: admission.Create,
			requester: &identity.StaticRequester{
				Type:    authlib.TypeAccessPolicy,
				UserUID: "provisioning",
			},
			enabled:  true,
			expected: map[string]string{AnnoAuthorOrigin: "Grafana"},
		},
		{
			name:        "non-create operation is left untouched",
			operation:   admission.Update,
			requester:   userRequester,
			enabled:     true,
			annotations: map[string]string{AnnoAuthor: "Existing"},
			expected:    map[string]string{AnnoAuthor: "Existing"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.requester != nil {
				ctx = identity.WithRequester(ctx, tt.requester)
			}

			job := &provisioning.Job{
				ObjectMeta: metav1.ObjectMeta{Annotations: tt.annotations},
			}
			attrs := admission.NewAttributesRecord(
				job, nil,
				schema.GroupVersionKind{},
				"default", "test-job",
				provisioning.JobResourceInfo.GroupVersionResource(),
				"", tt.operation, nil, false, nil,
			)

			mutator := NewAdmissionMutator(func(context.Context) bool { return tt.enabled })
			require.NoError(t, mutator.Mutate(ctx, attrs, nil))

			// The mutator only ever touches the attribution annotations; assert
			// on exactly those to confirm none are left stray.
			got := map[string]string{}
			for _, k := range []string{AnnoAuthor, AnnoAuthorEmail, AnnoAuthorID, AnnoAuthorOrigin} {
				if v, ok := job.Annotations[k]; ok {
					got[k] = v
				}
			}
			assert.Equal(t, tt.expected, got)
		})
	}
}

func TestAdmissionMutator_Mutate_RejectsNonJob(t *testing.T) {
	attrs := admission.NewAttributesRecord(
		&provisioning.Repository{}, nil,
		schema.GroupVersionKind{},
		"default", "test",
		provisioning.JobResourceInfo.GroupVersionResource(),
		"", admission.Create, nil, false, nil,
	)
	mutator := NewAdmissionMutator(func(context.Context) bool { return true })
	require.Error(t, mutator.Mutate(context.Background(), attrs, nil))
}

func TestAdmissionMutator_ClaimLabels(t *testing.T) {
	userCtx := identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:    authlib.TypeUser,
		Name:    "Test User",
		UserUID: "abc123",
	})
	serviceCtx, _, err := identity.WithProvisioningIdentity(context.Background(), "default")
	require.NoError(t, err)
	audienceUserCtx := identity.WithRequester(context.Background(), fakeProvisioningAuthInfo{
		StaticRequester: &identity.StaticRequester{Type: authlib.TypeUser, UserUID: "abc123"},
		audience:        []string{"provisioning.grafana.app"},
	})

	workerClaim := map[string]string{LabelJobClaim: "1700000000000", LabelJobClaimOwner: "worker"}
	clientClaim := map[string]string{LabelJobClaim: "a", LabelJobClaimOwner: "client"}

	tests := []struct {
		name      string
		ctx       context.Context
		operation admission.Operation
		labels    map[string]string
		oldLabels map[string]string
		expected  map[string]string
	}{
		{
			name:      "user create drops claim labels",
			ctx:       userCtx,
			operation: admission.Create,
			labels:    map[string]string{LabelJobClaim: "a", LabelJobClaimOwner: "client", "other": "kept"},
			expected:  map[string]string{"other": "kept"},
		},
		{
			name:      "user with provisioning audience cannot set claim labels",
			ctx:       audienceUserCtx,
			operation: admission.Create,
			labels:    clientClaim,
			expected:  map[string]string{},
		},
		{
			name:      "request without identity cannot set claim labels",
			ctx:       context.Background(),
			operation: admission.Create,
			labels:    clientClaim,
			expected:  map[string]string{},
		},
		{
			name:      "user update cannot add a claim",
			ctx:       userCtx,
			operation: admission.Update,
			labels:    clientClaim,
			oldLabels: map[string]string{},
			expected:  map[string]string{},
		},
		{
			name:      "user update keeps the worker claim",
			ctx:       userCtx,
			operation: admission.Update,
			labels:    clientClaim,
			oldLabels: workerClaim,
			expected:  workerClaim,
		},
		{
			name:      "user update cannot remove the worker claim",
			ctx:       userCtx,
			operation: admission.Update,
			labels:    nil,
			oldLabels: workerClaim,
			expected:  workerClaim,
		},
		{
			name:      "provisioning service can claim",
			ctx:       serviceCtx,
			operation: admission.Update,
			labels:    workerClaim,
			oldLabels: map[string]string{},
			expected:  workerClaim,
		},
		{
			name:      "provisioning service can release a claim",
			ctx:       serviceCtx,
			operation: admission.Update,
			labels:    map[string]string{},
			oldLabels: workerClaim,
			expected:  map[string]string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			job := &provisioning.Job{ObjectMeta: metav1.ObjectMeta{Labels: maps.Clone(tt.labels)}}
			var old runtime.Object
			if tt.operation == admission.Update {
				old = &provisioning.Job{ObjectMeta: metav1.ObjectMeta{Labels: maps.Clone(tt.oldLabels)}}
			}
			attrs := admission.NewAttributesRecord(
				job, old,
				schema.GroupVersionKind{},
				"default", "test-job",
				provisioning.JobResourceInfo.GroupVersionResource(),
				"", tt.operation, nil, false, nil,
			)

			mutator := NewAdmissionMutator(func(context.Context) bool { return true })
			require.NoError(t, mutator.Mutate(tt.ctx, attrs, nil))

			got := map[string]string{}
			maps.Copy(got, job.Labels)
			assert.Equal(t, tt.expected, got)
		})
	}
}
