package team

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	claims "github.com/grafana/authlib/types"
	iamv0alpha1 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/registry/apis/iam/legacy"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	teamsvc "github.com/grafana/grafana/pkg/services/team"
	"github.com/grafana/grafana/pkg/storage/legacysql"
)

// sharedTeamUID is a caller-chosen resource name. Team uids are unique only
// together with org_id, and this value is also a valid Kubernetes name, so
// one organization can store it while another organization already has it.
const sharedTeamUID = "a1b2c3victim"

const (
	victimOrgID   int64 = 2
	attackerOrgID int64 = 3
)

// These tests exercise LegacyStore create/delete/update, the storage the
// Kubernetes team API uses while team writes still go to the legacy team
// table. The authorized object is the team in the caller's organization.
// A write that also changes a team in another organization fails the test,
// including when that other row shares the uid and the resource version the
// caller sent.
func TestCrossOrgTeamDeleteLeavesOtherOrganization(t *testing.T) {
	t.Parallel()

	ctx, store, ident, sqlStore := newCrossOrgTeamHarness(t)
	victim, attacker := seedSameUIDTeams(t, ctx, ident)

	_, _, err := store.Delete(orgContext(ctx, attackerOrgID), sharedTeamUID, nil, &metav1.DeleteOptions{})
	require.NoError(t, err)

	remaining := teamsWithUID(t, ctx, sqlStore, sharedTeamUID)
	require.Len(t, remaining, 1, "delete in the caller's organization removed another organization's team with the same uid")
	require.Equal(t, victimOrgID, remaining[0].OrgID)
	require.Equal(t, victim.ID, remaining[0].ID)
	require.Equal(t, "Victim Team", remaining[0].Name)
	require.Equal(t, "victim@example.com", remaining[0].Email)
	require.Equal(t, int64(1), memberCount(t, ctx, sqlStore, victimOrgID, victim.ID), "victim membership was removed")
	require.Equal(t, int64(0), memberCount(t, ctx, sqlStore, attackerOrgID, attacker.ID), "caller membership was left behind")
	require.Zero(t, len(teamsInOrg(t, ctx, sqlStore, attackerOrgID, sharedTeamUID)), "caller's own team was not deleted")
}

func TestCrossOrgTeamUpdateWithoutResourceVersionLeavesOtherOrganization(t *testing.T) {
	t.Parallel()

	ctx, store, ident, sqlStore := newCrossOrgTeamHarness(t)
	victim, attacker := seedSameUIDTeams(t, ctx, ident)

	_, _, err := store.Update(
		orgContext(ctx, attackerOrgID),
		sharedTeamUID,
		teamUpdate{title: "Attacker renamed", email: "attacker-renamed@example.com"},
		nil,
		nil,
		false,
		&metav1.UpdateOptions{},
	)
	require.NoError(t, err)

	assertVictimUnchanged(t, ctx, sqlStore, victim)
	attackerRow := mustTeam(t, ctx, sqlStore, attackerOrgID, attacker.ID)
	require.Equal(t, "Attacker renamed", attackerRow.Name)
	require.Equal(t, "attacker-renamed@example.com", attackerRow.Email)
}

func TestCrossOrgTeamUpdateWithSharedResourceVersionLeavesOtherOrganization(t *testing.T) {
	t.Parallel()

	ctx, store, ident, sqlStore := newCrossOrgTeamHarness(t)
	victim, attacker := seedSameUIDTeams(t, ctx, ident)

	// Both rows share the updated timestamp the caller sends as resourceVersion.
	// A predicate of uid plus that timestamp still matches the other organization.
	shared := time.Date(2020, 6, 1, 12, 0, 0, 456*int(time.Millisecond), time.UTC)
	setTeamUpdated(t, ctx, sqlStore, sharedTeamUID, shared)

	_, _, err := store.Update(
		orgContext(ctx, attackerOrgID),
		sharedTeamUID,
		teamUpdate{
			title:           "Attacker renamed",
			email:           "attacker-renamed@example.com",
			resourceVersion: strconv.FormatInt(shared.UnixMilli(), 10),
		},
		nil,
		nil,
		false,
		&metav1.UpdateOptions{},
	)
	require.NoError(t, err)

	assertVictimUnchanged(t, ctx, sqlStore, victim)
	attackerRow := mustTeam(t, ctx, sqlStore, attackerOrgID, attacker.ID)
	require.Equal(t, "Attacker renamed", attackerRow.Name)
	require.Equal(t, "attacker-renamed@example.com", attackerRow.Email)
	require.Equal(t, int64(1), memberCount(t, ctx, sqlStore, victimOrgID, victim.ID))
	require.Equal(t, int64(1), memberCount(t, ctx, sqlStore, attackerOrgID, attacker.ID))
}

type teamUpdate struct {
	title           string
	email           string
	resourceVersion string
}

func (u teamUpdate) Preconditions() *metav1.Preconditions { return nil }

func (u teamUpdate) UpdatedObject(_ context.Context, old runtime.Object) (runtime.Object, error) {
	existing, ok := old.(*iamv0alpha1.Team)
	if !ok {
		return nil, fmt.Errorf("expected Team object, got %T", old)
	}
	updated := existing.DeepCopy()
	updated.Spec.Title = u.title
	updated.Spec.Email = u.email
	updated.ResourceVersion = u.resourceVersion
	return updated, nil
}

func newCrossOrgTeamHarness(t *testing.T) (context.Context, *LegacyStore, legacy.LegacyIdentityStore, *sqlstore.SQLStore) {
	t.Helper()

	sqlStore := db.NewTestStore(t)
	ident := legacy.NewLegacySQLStores(legacysql.NewDatabaseProvider(sqlStore))
	store := NewLegacyStore(ident, nil, noop.NewTracerProvider().Tracer("test"), nil)
	return t.Context(), store, ident, sqlStore
}

func seedSameUIDTeams(t *testing.T, ctx context.Context, ident legacy.LegacyIdentityStore) (victim, attacker teamsvc.Team) {
	t.Helper()

	victimRes, err := ident.CreateTeam(orgContext(ctx, victimOrgID), claims.NamespaceInfo{OrgID: victimOrgID}, legacy.CreateTeamCommand{
		UID:   sharedTeamUID,
		Name:  "Victim Team",
		Email: "victim@example.com",
	})
	require.NoError(t, err)
	attackerRes, err := ident.CreateTeam(orgContext(ctx, attackerOrgID), claims.NamespaceInfo{OrgID: attackerOrgID}, legacy.CreateTeamCommand{
		UID:   sharedTeamUID,
		Name:  "Attacker Team",
		Email: "attacker@example.com",
	})
	require.NoError(t, err, "same uid must be creatable in a second organization")

	require.NotEqual(t, victimRes.Team.ID, attackerRes.Team.ID)

	_, err = ident.CreateTeamMember(orgContext(ctx, victimOrgID), claims.NamespaceInfo{OrgID: victimOrgID}, legacy.CreateTeamMemberCommand{
		UID:        "victim-member",
		TeamID:     victimRes.Team.ID,
		TeamUID:    sharedTeamUID,
		UserID:     21,
		Permission: teamsvc.PermissionTypeMember,
	})
	require.NoError(t, err)
	_, err = ident.CreateTeamMember(orgContext(ctx, attackerOrgID), claims.NamespaceInfo{OrgID: attackerOrgID}, legacy.CreateTeamMemberCommand{
		UID:        "attacker-member",
		TeamID:     attackerRes.Team.ID,
		TeamUID:    sharedTeamUID,
		UserID:     31,
		Permission: teamsvc.PermissionTypeMember,
	})
	require.NoError(t, err)

	return victimRes.Team, attackerRes.Team
}

func orgContext(ctx context.Context, orgID int64) context.Context {
	return k8srequest.WithNamespace(ctx, claims.OrgNamespaceFormatter(orgID))
}

type storedTeam struct {
	ID    int64  `xorm:"id"`
	OrgID int64  `xorm:"org_id"`
	UID   string `xorm:"uid"`
	Name  string `xorm:"name"`
	Email string `xorm:"email"`
}

func teamsWithUID(t *testing.T, ctx context.Context, sqlStore *sqlstore.SQLStore, uid string) []storedTeam {
	t.Helper()

	var rows []storedTeam
	err := sqlStore.WithDbSession(ctx, func(sess *sqlstore.DBSession) error {
		return sess.Table("team").Where("uid = ?", uid).OrderBy("id").Find(&rows)
	})
	require.NoError(t, err)
	return rows
}

func teamsInOrg(t *testing.T, ctx context.Context, sqlStore *sqlstore.SQLStore, orgID int64, uid string) []storedTeam {
	t.Helper()

	var rows []storedTeam
	err := sqlStore.WithDbSession(ctx, func(sess *sqlstore.DBSession) error {
		return sess.Table("team").Where("org_id = ? AND uid = ?", orgID, uid).Find(&rows)
	})
	require.NoError(t, err)
	return rows
}

func mustTeam(t *testing.T, ctx context.Context, sqlStore *sqlstore.SQLStore, orgID, id int64) storedTeam {
	t.Helper()

	var row storedTeam
	var found bool
	err := sqlStore.WithDbSession(ctx, func(sess *sqlstore.DBSession) error {
		ok, err := sess.Table("team").Where("org_id = ? AND id = ?", orgID, id).Get(&row)
		found = ok
		return err
	})
	require.NoError(t, err)
	require.True(t, found, "team id %d in org %d", id, orgID)
	return row
}

func memberCount(t *testing.T, ctx context.Context, sqlStore *sqlstore.SQLStore, orgID, teamID int64) int64 {
	t.Helper()

	var n int64
	err := sqlStore.WithDbSession(ctx, func(sess *sqlstore.DBSession) error {
		count, err := sess.Table("team_member").Where("org_id = ? AND team_id = ?", orgID, teamID).Count()
		n = count
		return err
	})
	require.NoError(t, err)
	return n
}

func setTeamUpdated(t *testing.T, ctx context.Context, sqlStore *sqlstore.SQLStore, uid string, updated time.Time) {
	t.Helper()

	wire, err := legacysql.NewDBTime(updated).Value()
	require.NoError(t, err)
	err = sqlStore.WithDbSession(ctx, func(sess *sqlstore.DBSession) error {
		_, err := sess.Exec("UPDATE team SET updated = ? WHERE uid = ?", wire, uid)
		return err
	})
	require.NoError(t, err)
}

func assertVictimUnchanged(t *testing.T, ctx context.Context, sqlStore *sqlstore.SQLStore, victim teamsvc.Team) {
	t.Helper()

	row := mustTeam(t, ctx, sqlStore, victimOrgID, victim.ID)
	require.Equal(t, sharedTeamUID, row.UID)
	require.Equal(t, "Victim Team", row.Name, "update in the caller's organization changed another organization's team")
	require.Equal(t, "victim@example.com", row.Email, "update in the caller's organization changed another organization's team")
	require.Equal(t, int64(1), memberCount(t, ctx, sqlStore, victimOrgID, victim.ID))
}

// Ensure the test double satisfies the storage interface the API calls.
var _ rest.GracefulDeleter = (*LegacyStore)(nil)
var _ rest.Updater = (*LegacyStore)(nil)
