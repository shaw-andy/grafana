package store

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func TestIntegration_GetUserVisibleNamespaces(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	sqlStore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	cfg := setting.NewCfg()
	folderService := foldertest.NewFakeService()
	b := &fakeBus{}
	logger := log.New("test-dbstore")
	store := createTestStore(sqlStore, folderService, logger, cfg.UnifiedAlerting, b)

	admin := &user.SignedInUser{
		UserID:         1,
		OrgID:          1,
		OrgRole:        org.RoleAdmin,
		IsGrafanaAdmin: true,
	}

	folders := []*folder.Folder{
		{UID: uuid.NewString(), Title: "folder1", ParentUID: "", OrgID: 1},
		{UID: uuid.NewString(), Title: "folder2", ParentUID: "", OrgID: 1},
		{UID: uuid.NewString(), Title: "nested/folder", ParentUID: "", OrgID: 1},
	}

	for _, f := range folders {
		folderService.AddFolder(f)
	}

	t.Run("returns all folders", func(t *testing.T) {
		namespaces, err := store.GetUserVisibleNamespaces(context.Background(), 1, admin)
		require.NoError(t, err)
		require.Len(t, namespaces, len(folders))
	})

	t.Run("returns empty list for a non existing org", func(t *testing.T) {
		emptyOrgID := int64(999)
		namespaces, err := store.GetUserVisibleNamespaces(context.Background(), emptyOrgID, admin)
		require.NoError(t, err)
		require.Empty(t, namespaces)
	})
}

func TestGetNamespaceByUID(t *testing.T) {
	store := DBstore{FolderService: foldertest.NewFakeService()}

	for _, uid := range []string{folder.LegacyRootFolderUID, folder.GeneralFolderUID} { //nolint:staticcheck
		t.Run("rejects root folder UID "+uid, func(t *testing.T) {
			_, err := store.GetNamespaceByUID(context.Background(), uid, 1, nil)
			require.ErrorIs(t, err, folder.ErrInvalidUID)
		})
	}
}

func TestGetNamespaceByTitle(t *testing.T) {
	folderService := foldertest.NewFakeService()
	folderService.ExpectedError = dashboards.ErrFolderNotFound
	store := DBstore{
		FolderService: folderService,
	}
	_, err := store.GetNamespaceByTitle(context.Background(), "Test Folder", 1, nil, folder.LegacyRootFolderUID) //nolint:staticcheck
	require.Error(t, err)
	require.ErrorIs(t, err, dashboards.ErrFolderNotFound)

	// note: most tests are in /pkg/tests/api/alerting/api_namespace_test.go
}

func TestGetOrCreateNamespaceByTitle(t *testing.T) {
	store := DBstore{}
	_, created, err := store.GetOrCreateNamespaceByTitle(context.Background(), "", 1, nil, folder.LegacyRootFolderUID) //nolint:staticcheck
	require.False(t, created)
	require.Error(t, err)
	require.Contains(t, err.Error(), "title is empty")

	// note: most tests are in /pkg/tests/api/alerting/api_namespace_test.go
}

type recordingCreateFolderService struct {
	*foldertest.FakeService
	created   []*folder.CreateFolderCommand
	createErr error
}

func (s *recordingCreateFolderService) Create(_ context.Context, cmd *folder.CreateFolderCommand) (*folder.Folder, error) {
	s.created = append(s.created, cmd)
	if s.createErr != nil {
		return nil, s.createErr
	}
	f := &folder.Folder{UID: cmd.UID, Title: cmd.Title, OrgID: cmd.OrgID, ParentUID: cmd.ParentUID}
	s.AddFolder(f)
	return f, nil
}

func TestGetOrCreateNamespaceByUID(t *testing.T) {
	const orgID int64 = 1
	const title = "Sync root"
	ctx := context.Background()

	t.Run("does not return a same-title folder with another UID", func(t *testing.T) {
		svc := &recordingCreateFolderService{FakeService: foldertest.NewFakeService()}
		svc.AddFolder(&folder.Folder{UID: "0sync", Title: title, OrgID: orgID})
		store := DBstore{FolderService: svc}

		f, created, err := store.GetOrCreateNamespaceByUID(ctx, "sync-root", title, orgID, nil, "")
		require.NoError(t, err)
		require.True(t, created)
		require.Equal(t, "sync-root", f.UID)
		require.Len(t, svc.created, 1)
		require.Equal(t, "sync-root", svc.created[0].UID)
		require.Equal(t, title, svc.created[0].Title)
	})

	t.Run("returns the existing folder with the UID", func(t *testing.T) {
		svc := &recordingCreateFolderService{FakeService: foldertest.NewFakeService()}
		svc.AddFolder(&folder.Folder{UID: "0sync", Title: title, OrgID: orgID})
		svc.AddFolder(&folder.Folder{UID: "sync-root", Title: "renamed", OrgID: orgID})
		store := DBstore{FolderService: svc}

		f, created, err := store.GetOrCreateNamespaceByUID(ctx, "sync-root", title, orgID, nil, "")
		require.NoError(t, err)
		require.False(t, created)
		require.Equal(t, "sync-root", f.UID)
		require.Empty(t, svc.created)
	})

	t.Run("fails when the UID is taken outside the parent", func(t *testing.T) {
		svc := &recordingCreateFolderService{FakeService: foldertest.NewFakeService(), createErr: folder.ErrNameExists.Errorf("a folder with that uid already exists")}
		svc.AddFolder(&folder.Folder{UID: "sync-root", Title: title, OrgID: orgID, ParentUID: "elsewhere"})
		store := DBstore{FolderService: svc}

		_, created, err := store.GetOrCreateNamespaceByUID(ctx, "sync-root", title, orgID, nil, "")
		require.Error(t, err)
		require.False(t, created)
	})

	t.Run("rejects an empty uid or title", func(t *testing.T) {
		store := DBstore{}
		_, _, err := store.GetOrCreateNamespaceByUID(ctx, "", title, orgID, nil, "")
		require.ErrorContains(t, err, "uid is empty")
		_, _, err = store.GetOrCreateNamespaceByUID(ctx, "sync-root", "", orgID, nil, "")
		require.ErrorContains(t, err, "title is empty")
	})
}

func TestGenerateAlertingFolderUID(t *testing.T) {
	const orgID int64 = 1

	t.Run("should generate deterministic UIDs for same inputs", func(t *testing.T) {
		title := "Test Folder"
		parentUID := "parent123"

		uid1, err := generateAlertingFolderUID(title, parentUID, orgID)
		require.NoError(t, err)
		require.True(t, util.IsValidShortUID(uid1), "Generated UID should be valid")

		uid2, err := generateAlertingFolderUID(title, parentUID, orgID)
		require.NoError(t, err)
		require.True(t, util.IsValidShortUID(uid2), "Generated UID should be valid")

		require.Equal(t, uid1, uid2, "UIDs should be identical for same inputs")
		require.True(t, strings.HasPrefix(uid1, "alerting-"), "UID should have alerting prefix")
	})

	t.Run("should generate different UIDs for different inputs", func(t *testing.T) {
		uid1, err := generateAlertingFolderUID("Folder1", "parent1", orgID)
		require.NoError(t, err)
		require.True(t, util.IsValidShortUID(uid1), "Generated UID should be valid")

		uid2, err := generateAlertingFolderUID("Folder2", "parent1", orgID)
		require.NoError(t, err)
		require.True(t, util.IsValidShortUID(uid2), "Generated UID should be valid")

		uid3, err := generateAlertingFolderUID("Folder1", "parent2", orgID)
		require.NoError(t, err)
		require.True(t, util.IsValidShortUID(uid3), "Generated UID should be valid")

		require.NotEqual(t, uid1, uid2, "UIDs should differ for different titles")
		require.NotEqual(t, uid1, uid3, "UIDs should differ for different parent UIDs")
	})

	t.Run("should handle special characters in folder titles", func(t *testing.T) {
		specialTitles := []string{
			"folder/with/slashes",
			"folder with spaces",
			"folder-with-dashes",
			"folder_with_underscores",
			"folder.with.dots",
			"!@#$%^&*()",
		}

		for _, title := range specialTitles {
			t.Run(title, func(t *testing.T) {
				uid, err := generateAlertingFolderUID(title, "parent123", orgID)
				require.NoError(t, err)
				require.True(t, util.IsValidShortUID(uid), "Generated UID should be valid")
			})
		}
	})
}
