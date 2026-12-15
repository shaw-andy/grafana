package iam

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/admission"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"

	"github.com/grafana/authlib/types"
	iamv0alpha1 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/registry/apis/iam/legacy"
	"github.com/grafana/grafana/pkg/registry/apis/iam/team"
	teamsvc "github.com/grafana/grafana/pkg/services/team"
	"github.com/grafana/grafana/pkg/setting"
)

// TestProvisionedTeamDeleteHonorsSCIMGroupSync is the Kubernetes team delete
// admission path. The legacy team API rejects deletion of a provisioned team
// when auth.scim group_sync_enabled is set. The same caller and the same
// setting must be rejected here, and the team row must still be present.
func TestProvisionedTeamDeleteHonorsSCIMGroupSync(t *testing.T) {
	t.Run("scim enabled rejects deletion of a provisioned team", func(t *testing.T) {
		rec := newDeleteRecordingStore(true)
		err := attemptTeamDelete(t, true, rec)
		require.Error(t, err)
		require.Empty(t, rec.deletes)
	})

	t.Run("scim disabled does not reject deletion only because the team is provisioned", func(t *testing.T) {
		rec := newDeleteRecordingStore(true)
		err := attemptTeamDelete(t, false, rec)
		require.NoError(t, err)
		require.Len(t, rec.deletes, 1)
		require.Equal(t, "synced-team", rec.deletes[0].UID)
	})

	t.Run("scim enabled still allows deletion of a team that is not provisioned", func(t *testing.T) {
		rec := newDeleteRecordingStore(false)
		err := attemptTeamDelete(t, true, rec)
		require.NoError(t, err)
		require.Len(t, rec.deletes, 1)
	})
}

func attemptTeamDelete(t *testing.T, groupSync bool, rec *deleteRecordingStore) error {
	t.Helper()
	cfg := setting.NewCfg()
	section, err := cfg.Raw.NewSection("auth.scim")
	require.NoError(t, err)
	_, err = section.NewKey("group_sync_enabled", boolKey(groupSync))
	require.NoError(t, err)
	provider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)

	builder := &IdentityAccessManagementAPIBuilder{cfgProvider: provider}
	obj := provisionedTeamObject(rec.team)
	ctx := identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:      types.TypeUser,
		UserID:    3,
		UserUID:   "team-admin",
		OrgID:     1,
		Namespace: "default",
	})
	ctx = genericapirequest.WithNamespace(ctx, "default")

	info := iamv0alpha1.TeamResourceInfo
	admissionErr := builder.Validate(ctx, admission.NewAttributesRecord(
		nil,
		obj,
		info.GroupVersionKind(),
		"default",
		obj.Name,
		info.GroupVersionResource(),
		"",
		admission.Delete,
		&metav1.DeleteOptions{},
		false,
		nil,
	), nil)
	if admissionErr != nil {
		return admissionErr
	}

	store := team.NewLegacyStore(rec, nil, noop.NewTracerProvider().Tracer("test"), legacy.NoopExternalGroupReconciler{})
	_, _, storeErr := store.Delete(ctx, obj.Name, func(ctx context.Context, deleted runtime.Object) error {
		return team.ValidateOnDelete(ctx, nil, deleted.(*iamv0alpha1.Team))
	}, &metav1.DeleteOptions{})
	return storeErr
}

func provisionedTeamObject(stored teamsvc.Team) *iamv0alpha1.Team {
	return &iamv0alpha1.Team{
		ObjectMeta: metav1.ObjectMeta{Name: stored.UID, Namespace: "default"},
		Spec: iamv0alpha1.TeamSpec{
			Title:       stored.Name,
			Email:       stored.Email,
			Provisioned: stored.IsProvisioned,
			ExternalUID: stored.ExternalUID,
		},
	}
}

func boolKey(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func newDeleteRecordingStore(provisioned bool) *deleteRecordingStore {
	now := time.Unix(1_700_000_000, 0).UTC()
	externalUID := ""
	if provisioned {
		externalUID = "idp-group-1"
	}
	return &deleteRecordingStore{
		team: teamsvc.Team{
			ID:            7,
			UID:           "synced-team",
			OrgID:         1,
			Name:          "IdP Group",
			Email:         "group@example.com",
			ExternalUID:   externalUID,
			IsProvisioned: provisioned,
			Created:       now,
			Updated:       now,
		},
	}
}

type deleteRecordingStore struct {
	legacy.LegacyIdentityStore
	team    teamsvc.Team
	deletes []legacy.DeleteTeamCommand
}

func (s *deleteRecordingStore) ListTeams(context.Context, types.NamespaceInfo, legacy.ListTeamQuery) (*legacy.ListTeamResult, error) {
	return &legacy.ListTeamResult{Teams: []teamsvc.Team{s.team}}, nil
}

func (s *deleteRecordingStore) ListTeamBindings(context.Context, types.NamespaceInfo, legacy.ListTeamBindingsQuery) (*legacy.ListTeamBindingsResult, error) {
	return &legacy.ListTeamBindingsResult{}, nil
}

func (s *deleteRecordingStore) DeleteTeam(_ context.Context, _ types.NamespaceInfo, cmd legacy.DeleteTeamCommand) error {
	s.deletes = append(s.deletes, cmd)
	return nil
}
