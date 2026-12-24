package tempuserimpl

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	tempuser "github.com/grafana/grafana/pkg/services/temp_user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/tests/testsuite"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

func TestIntegrationTempUserCommandsAndQueries(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	var store *xormStore
	var tempUser *tempuser.TempUser
	var err error
	cmd := tempuser.CreateTempUserCommand{
		OrgID:  2256,
		Name:   "hello",
		Code:   "asd",
		Email:  "e@as.co",
		Status: tempuser.TmpUserInvitePending,
	}
	setup := func(t *testing.T) {
		db, cfg := db.InitTestDBWithCfg(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
		store = &xormStore{db: db, cfg: cfg}
		tempUser, err = store.CreateTempUser(context.Background(), &cmd)
		require.Nil(t, err)
	}

	t.Run("Can create multiple temp users", func(t *testing.T) {
		setup(t)
		created, err := store.CreateTempUser(context.Background(), &cmd)
		require.Nil(t, err)
		require.Equal(t, int64(2), created.ID)
	})

	t.Run("Should be able to get temp users by org id", func(t *testing.T) {
		setup(t)
		query := tempuser.GetTempUsersQuery{OrgID: 2256, Status: tempuser.TmpUserInvitePending}
		queryResult, err := store.GetTempUsersQuery(context.Background(), &query)

		require.Nil(t, err)
		require.Equal(t, 1, len(queryResult))
	})

	t.Run("Should be able to get temp users by email", func(t *testing.T) {
		setup(t)
		query := tempuser.GetTempUsersQuery{Email: "e@as.co", Status: tempuser.TmpUserInvitePending}
		queryResult, err := store.GetTempUsersQuery(context.Background(), &query)

		require.Nil(t, err)
		require.Equal(t, 1, len(queryResult))
	})

	t.Run("Should be able to get temp users by email - case insensitive", func(t *testing.T) {
		setup(t)
		query := tempuser.GetTempUsersQuery{Email: "E@as.co", Status: tempuser.TmpUserInvitePending}
		queryResult, err := store.GetTempUsersQuery(context.Background(), &query)

		require.Nil(t, err)
		require.Equal(t, 1, len(queryResult))
	})

	t.Run("Should be able to get temp users by code", func(t *testing.T) {
		setup(t)
		query := tempuser.GetTempUserByCodeQuery{Code: "asd"}
		queryResult, err := store.GetTempUserByCode(context.Background(), &query)

		require.Nil(t, err)
		require.Equal(t, "hello", queryResult.Name)
	})

	t.Run("Should be able update status", func(t *testing.T) {
		setup(t)
		cmd2 := tempuser.UpdateTempUserStatusCommand{Code: "asd", Status: tempuser.TmpUserRevoked}
		err := store.UpdateTempUserStatus(context.Background(), &cmd2)
		require.Nil(t, err)
	})

	t.Run("Should be able update email sent and email sent on", func(t *testing.T) {
		setup(t)
		cmd2 := tempuser.UpdateTempUserWithEmailSentCommand{Code: tempUser.Code}
		err := store.UpdateTempUserWithEmailSent(context.Background(), &cmd2)
		require.Nil(t, err)

		query := tempuser.GetTempUsersQuery{OrgID: 2256, Status: tempuser.TmpUserInvitePending}
		queryResult, err := store.GetTempUsersQuery(context.Background(), &query)

		require.Nil(t, err)
		require.True(t, queryResult[0].EmailSent)
		require.False(t, queryResult[0].EmailSentOn.UTC().Before(queryResult[0].Created.UTC()))
	})

	t.Run("Should be able expire all pending verifications from a user", func(t *testing.T) {
		userID := int64(99)
		verifications := 5
		cmd := tempuser.CreateTempUserCommand{
			OrgID:           -1,
			Name:            "email-update",
			Code:            "asd",
			Email:           "e@as.co",
			Status:          tempuser.TmpUserEmailUpdateStarted,
			InvitedByUserID: userID,
		}
		db, cfg := db.InitTestDBWithCfg(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
		store = &xormStore{db: db, cfg: cfg}

		for range verifications {
			tempUser, err = store.CreateTempUser(context.Background(), &cmd)
			require.Nil(t, err)
		}

		cmd2 := tempuser.ExpirePreviousVerificationsCommand{InvitedByUserID: userID}
		err := store.ExpirePreviousVerifications(context.Background(), &cmd2)
		require.Nil(t, err)
		require.Equal(t, int64(verifications), cmd2.NumExpired)
	})

	t.Run("Should be able expire temp user related to org invite", func(t *testing.T) {
		setup(t)
		createdAt := time.Unix(tempUser.Created, 0)
		cmd2 := tempuser.ExpireTempUsersCommand{OlderThan: createdAt.Add(1 * time.Second)}
		err := store.ExpireOldUserInvites(context.Background(), &cmd2)
		require.Nil(t, err)
		require.Equal(t, int64(1), cmd2.NumExpired)

		t.Run("Should do nothing when no temp users to expire", func(t *testing.T) {
			createdAt := time.Unix(tempUser.Created, 0)
			cmd2 := tempuser.ExpireTempUsersCommand{OlderThan: createdAt.Add(1 * time.Second)}
			err := store.ExpireOldUserInvites(context.Background(), &cmd2)
			require.Nil(t, err)
			require.Equal(t, int64(0), cmd2.NumExpired)
		})
	})

	t.Run("Should be able expire temp user related to email verification", func(t *testing.T) {
		cmd := tempuser.CreateTempUserCommand{
			OrgID:           2256,
			Name:            "email-update",
			Code:            "asd",
			Email:           "e@as.co",
			Status:          tempuser.TmpUserEmailUpdateStarted,
			InvitedByUserID: 99,
		}
		db, cfg := db.InitTestDBWithCfg(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
		store = &xormStore{db: db, cfg: cfg}

		tempUser, err = store.CreateTempUser(context.Background(), &cmd)
		require.Nil(t, err)

		createdAt := time.Unix(tempUser.Created, 0)
		cmd2 := tempuser.ExpireTempUsersCommand{OlderThan: createdAt.Add(1 * time.Second)}
		err := store.ExpireOldVerifications(context.Background(), &cmd2)
		require.Nil(t, err)
		require.Equal(t, int64(1), cmd2.NumExpired)

		t.Run("Should do nothing when no temp users to expire", func(t *testing.T) {
			createdAt := time.Unix(tempUser.Created, 0)
			cmd2 := tempuser.ExpireTempUsersCommand{OlderThan: createdAt.Add(1 * time.Second)}
			err := store.ExpireOldVerifications(context.Background(), &cmd2)
			require.Nil(t, err)
			require.Equal(t, int64(0), cmd2.NumExpired)
		})
	})
}

func TestIntegrationTempUserSignUps(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	const lifetime = 24 * time.Hour

	setup := func(t *testing.T) *xormStore {
		cfg := setting.NewCfg()
		cfg.UserInviteMaxLifetime = lifetime
		return &xormStore{db: db.NewTestStore(t, db.WithCfg(cfg)), cfg: cfg}
	}

	signUp := func(email, code string) *tempuser.CreateTempUserCommand {
		return &tempuser.CreateTempUserCommand{OrgID: -1, Email: email, Code: code, Status: tempuser.TmpUserSignUpStarted}
	}

	countByEmail := func(t *testing.T, store *xormStore, email string) int64 {
		var n int64
		err := store.db.WithDbSession(context.Background(), func(sess *db.Session) error {
			var err error
			n, err = sess.Where("LOWER(email) = LOWER(?)", email).Count(&tempuser.TempUser{})
			return err
		})
		require.NoError(t, err)
		return n
	}

	backdate := func(t *testing.T, store *xormStore, code string, created time.Time) {
		err := store.db.WithDbSession(context.Background(), func(sess *db.Session) error {
			_, err := sess.Exec("UPDATE temp_user SET created = ? WHERE code = ?", created.Unix(), code)
			return err
		})
		require.NoError(t, err)
	}

	t.Run("Should store only one pending signup per mailbox", func(t *testing.T) {
		store := setup(t)

		_, err := store.CreateSignUp(context.Background(), signUp("user@example.com", "code-1"))
		require.NoError(t, err)

		for i, email := range []string{"user@example.com", "User@Example.com", "user+alias@example.com"} {
			_, err := store.CreateSignUp(context.Background(), signUp(email, fmt.Sprintf("dup-%d", i)))
			require.ErrorIs(t, err, tempuser.ErrSignUpAlreadyPending, email)
		}
		require.Equal(t, int64(1), countByEmail(t, store, "user@example.com"))
		require.Zero(t, countByEmail(t, store, "user+alias@example.com"))

		_, err = store.CreateSignUp(context.Background(), signUp("other@example.com", "code-2"))
		require.NoError(t, err)
	})

	t.Run("Should allow a new signup once the pending one is older than the invite lifetime", func(t *testing.T) {
		store := setup(t)

		_, err := store.CreateSignUp(context.Background(), signUp("user@example.com", "old-code"))
		require.NoError(t, err)
		backdate(t, store, "old-code", time.Now().Add(-(lifetime + time.Hour)))

		_, err = store.CreateSignUp(context.Background(), signUp("user@example.com", "new-code"))
		require.NoError(t, err)
	})

	t.Run("Should delete stale signups and expire stale invites", func(t *testing.T) {
		store := setup(t)
		stale := time.Now().Add(-(lifetime + time.Hour))

		_, err := store.CreateSignUp(context.Background(), signUp("stale@example.com", "stale-signup"))
		require.NoError(t, err)
		_, err = store.CreateSignUp(context.Background(), signUp("recent@example.com", "recent-signup"))
		require.NoError(t, err)
		_, err = store.CreateTempUser(context.Background(), &tempuser.CreateTempUserCommand{
			OrgID: 1, Email: "invitee@example.com", Code: "stale-invite", Status: tempuser.TmpUserInvitePending,
		})
		require.NoError(t, err)
		backdate(t, store, "stale-signup", stale)
		backdate(t, store, "stale-invite", stale)

		cmd := tempuser.ExpireTempUsersCommand{OlderThan: time.Now().Add(-lifetime)}
		require.NoError(t, store.ExpireOldUserInvites(context.Background(), &cmd))
		require.Equal(t, int64(2), cmd.NumExpired)

		require.Zero(t, countByEmail(t, store, "stale@example.com"))

		pending, err := store.GetTempUsersQuery(context.Background(), &tempuser.GetTempUsersQuery{Email: "recent@example.com", Status: tempuser.TmpUserSignUpStarted})
		require.NoError(t, err)
		require.Len(t, pending, 1)

		invite, err := store.GetTempUserByCode(context.Background(), &tempuser.GetTempUserByCodeQuery{Code: "stale-invite"})
		require.NoError(t, err)
		require.Equal(t, tempuser.TmpUserExpired, invite.Status)
	})
}
