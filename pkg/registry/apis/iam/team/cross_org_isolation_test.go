package team

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	claims "github.com/grafana/authlib/types"
	iamv0alpha1 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/registry/apis/iam/legacy"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/storage/legacysql"
)

const (
	crossOrgAttackerOrg int64 = 1
	crossOrgVictimOrg   int64 = 2
	crossOrgSharedUID         = "sharedteamuid"
	crossOrgOtherUID          = "othervictimuid"
)

// storedTeam is a row of the legacy team table. Assertions read this table
// directly so an org-scoped SELECT cannot hide a write that matched another
// organization's row with the same uid.
type storedTeam struct {
	ID            int64     `xorm:"id"`
	UID           string    `xorm:"uid"`
	OrgID         int64     `xorm:"org_id"`
	Name          string    `xorm:"name"`
	Email         string    `xorm:"email"`
	ExternalUID   string    `xorm:"external_uid"`
	IsProvisioned bool      `xorm:"is_provisioned"`
	Updated       time.Time `xorm:"updated"`
}

func TestCrossOrgTeamUpdateDoesNotRewriteOtherOrganization(t *testing.T) {
	// Timestamps differ, and the update omits resourceVersion. The API handler
	// forwards that decoded object, and an empty resourceVersion leaves the
	// updated-time predicate off.
	sqlStore, store, attacker, victim := seedCrossOrgTeams(t, false)

	updated, _, err := store.Update(
		orgContext(attacker.OrgID),
		attacker.UID,
		rest.DefaultUpdatedObjectInfo(crossOrgUpdateObject(attacker, "")),
		nil,
		nil,
		false,
		&metav1.UpdateOptions{},
	)
	require.NoError(t, err)
	require.NotNil(t, updated)

	assertAttackerRewritten(t, sqlStore, attacker)
	assertVictimUnchanged(t, sqlStore, victim)
}

func TestCrossOrgTeamUpdateWithSharedTimestampDoesNotRewriteOtherOrganization(t *testing.T) {
	// Both rows share `updated`, so a predicate on uid plus that timestamp
	// still matches the other organization. The resourceVersion is the value
	// Get returns for the authorized team.
	sqlStore, store, attacker, victim := seedCrossOrgTeams(t, true)
	rv := strconv.FormatInt(attacker.Updated.UnixMilli(), 10)
	require.Equal(t, attacker.Updated.UnixMilli(), victim.Updated.UnixMilli())

	updated, _, err := store.Update(
		orgContext(attacker.OrgID),
		attacker.UID,
		rest.DefaultUpdatedObjectInfo(crossOrgUpdateObject(attacker, rv)),
		nil,
		nil,
		false,
		&metav1.UpdateOptions{},
	)
	require.NoError(t, err)
	require.NotNil(t, updated)

	assertAttackerRewritten(t, sqlStore, attacker)
	assertVictimUnchanged(t, sqlStore, victim)
}

func TestCrossOrgTeamUpdateWithoutResourceVersionAndSharedTimestampDoesNotRewriteOtherOrganization(t *testing.T) {
	// Same shared timestamp, but the request omits resourceVersion. Re-reading
	// the authorized row and gating only on its updated time still matches
	// every team with this uid.
	sqlStore, store, attacker, victim := seedCrossOrgTeams(t, true)
	require.Equal(t, attacker.Updated.UnixMilli(), victim.Updated.UnixMilli())

	updated, _, err := store.Update(
		orgContext(attacker.OrgID),
		attacker.UID,
		rest.DefaultUpdatedObjectInfo(crossOrgUpdateObject(attacker, "")),
		nil,
		nil,
		false,
		&metav1.UpdateOptions{},
	)
	require.NoError(t, err)
	require.NotNil(t, updated)

	assertAttackerRewritten(t, sqlStore, attacker)
	assertVictimUnchanged(t, sqlStore, victim)
}

func TestCrossOrgTeamDeleteDoesNotDeleteOtherOrganization(t *testing.T) {
	sqlStore, store, attacker, victim := seedCrossOrgTeams(t, false)

	_, _, err := store.Delete(orgContext(attacker.OrgID), attacker.UID, nil, &metav1.DeleteOptions{})
	require.NoError(t, err)

	require.Equal(t, 0, countTeams(t, sqlStore, attacker.OrgID, attacker.UID))
	assertVictimUnchanged(t, sqlStore, victim)
}

func seedCrossOrgTeams(t *testing.T, shareUpdated bool) (*sqlstore.SQLStore, *LegacyStore, storedTeam, storedTeam) {
	t.Helper()

	sqlStore := sqlstore.NewTestStore(t)
	identity := legacy.NewLegacySQLStores(legacysql.NewDatabaseProvider(sqlStore))
	store := NewLegacyStore(identity, nil, noop.NewTracerProvider().Tracer("test"), legacy.NoopExternalGroupReconciler{})

	ctx := context.Background()
	_, err := identity.CreateTeam(ctx, orgNamespace(t, crossOrgVictimOrg), legacy.CreateTeamCommand{
		UID:         crossOrgSharedUID,
		Name:        "Kept Name",
		Email:       "kept@example.com",
		ExternalUID: "kept-ext",
	})
	require.NoError(t, err)

	_, err = identity.CreateTeam(ctx, orgNamespace(t, crossOrgAttackerOrg), legacy.CreateTeamCommand{
		UID:   crossOrgSharedUID,
		Name:  "Attacker Name",
		Email: "attacker@example.com",
	})
	require.NoError(t, err)

	// A second team in the victim organization must survive too. Its uid is
	// not shared, so a statement that matches every team row fails this check.
	_, err = identity.CreateTeam(ctx, orgNamespace(t, crossOrgVictimOrg), legacy.CreateTeamCommand{
		UID:   crossOrgOtherUID,
		Name:  "Other Victim",
		Email: "other@example.com",
	})
	require.NoError(t, err)

	if shareUpdated {
		// Force one updated value onto every row with the shared uid. The
		// optional updated-time check then cannot tell the organizations apart.
		const shared = "2024-06-01 12:00:00.123"
		require.NoError(t, sqlStore.WithDbSession(ctx, func(sess *sqlstore.DBSession) error {
			_, execErr := sess.Exec("UPDATE team SET updated = ? WHERE uid = ?", shared, crossOrgSharedUID)
			return execErr
		}))
	}

	attacker := mustStoredTeam(t, sqlStore, crossOrgAttackerOrg, crossOrgSharedUID)
	victim := mustStoredTeam(t, sqlStore, crossOrgVictimOrg, crossOrgSharedUID)
	require.NotEqual(t, attacker.ID, victim.ID)
	return sqlStore, store, attacker, victim
}

func crossOrgUpdateObject(attacker storedTeam, resourceVersion string) *iamv0alpha1.Team {
	return &iamv0alpha1.Team{
		ObjectMeta: metav1.ObjectMeta{
			Name:            attacker.UID,
			Namespace:       claims.OrgNamespaceFormatter(attacker.OrgID),
			ResourceVersion: resourceVersion,
		},
		Spec: iamv0alpha1.TeamSpec{
			Title:       "Taken Over",
			Email:       "taken@example.com",
			Provisioned: true,
			ExternalUID: "taken-ext",
		},
	}
}

func assertAttackerRewritten(t *testing.T, sqlStore *sqlstore.SQLStore, attacker storedTeam) {
	t.Helper()
	got := mustStoredTeam(t, sqlStore, attacker.OrgID, attacker.UID)
	require.Equal(t, attacker.ID, got.ID)
	require.Equal(t, "Taken Over", got.Name)
	require.Equal(t, "taken@example.com", got.Email)
	require.True(t, got.IsProvisioned)
	require.Equal(t, "taken-ext", got.ExternalUID)
}

func assertVictimUnchanged(t *testing.T, sqlStore *sqlstore.SQLStore, victim storedTeam) {
	t.Helper()
	got := mustStoredTeam(t, sqlStore, victim.OrgID, victim.UID)
	other := mustStoredTeam(t, sqlStore, crossOrgVictimOrg, crossOrgOtherUID)

	require.Equal(t, victim.ID, got.ID)
	require.Equal(t, victim.Name, got.Name)
	require.Equal(t, victim.Email, got.Email)
	require.Equal(t, victim.IsProvisioned, got.IsProvisioned)
	require.Equal(t, victim.ExternalUID, got.ExternalUID)
	require.Equal(t, "Other Victim", other.Name)
	require.Equal(t, "other@example.com", other.Email)
}

func orgContext(orgID int64) context.Context {
	return k8srequest.WithNamespace(context.Background(), claims.OrgNamespaceFormatter(orgID))
}

func orgNamespace(t *testing.T, orgID int64) claims.NamespaceInfo {
	t.Helper()
	info, err := claims.ParseNamespace(claims.OrgNamespaceFormatter(orgID))
	require.NoError(t, err)
	return info
}

func mustStoredTeam(t *testing.T, sqlStore *sqlstore.SQLStore, orgID int64, uid string) storedTeam {
	t.Helper()
	var row storedTeam
	err := sqlStore.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		found, getErr := sess.Table("team").Where("org_id = ? AND uid = ?", orgID, uid).Get(&row)
		if getErr != nil {
			return getErr
		}
		if !found {
			return errTeamRowMissing
		}
		return nil
	})
	require.NoError(t, err)
	return row
}

func countTeams(t *testing.T, sqlStore *sqlstore.SQLStore, orgID int64, uid string) int {
	t.Helper()
	var n int64
	require.NoError(t, sqlStore.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		count, err := sess.Table("team").Where("org_id = ? AND uid = ?", orgID, uid).Count()
		n = count
		return err
	}))
	return int(n)
}

var errTeamRowMissing = errors.New("team row not found")
