package provisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/client-go/dynamic"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/local"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/move"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/grafana/grafana/pkg/services/org"
)

// These tests are the specification for missing destination authorization on
// Git Sync move jobs. They fail while a caller who may update a resource where
// it lives, but may not create it in the folder the move lands in, can queue
// the job and have the worker relocate that file.
//
// Library panels and playlists share authorizeResourceRefs, but the shipped
// configuration leaves them disabled (conf/defaults.ini resources=), so they
// are not given their own cases. Delete jobs have no destination folder.

const (
	moveRepoName      = "git-sync-repo"
	moveNamespace     = "default"
	moveSourceDir     = "allowed/"
	moveParentDir     = "team/"
	moveLandingDir    = "team/restricted/"
	moveAuthorizedRel = "allowed/auth-dash.json"
	moveSecondRel     = "allowed/second-dash.json"
	movePathRel       = "allowed/path-dash.json"
	moveSecretRel     = "secret/other.json"
	moveFolderRel     = "allowed/team/"
	moveTargetDir     = "team/restricted/"
	authorizedMarker  = "authorized-dashboard-body"
	secondMarker      = "second-dashboard-body"
	pathMarker        = "path-dashboard-body"
	secretMarker      = "secret-dashboard-body"
)

func TestProvisioningJobsCreateGrantedToEditor(t *testing.T) {
	var createGranted bool
	for _, reg := range FixedRoleRegistrations() {
		if reg.Role.Name != "fixed:provisioning.jobs:writer" {
			continue
		}
		for _, grant := range reg.Grants {
			if grant != string(org.RoleEditor) {
				continue
			}
			for _, perm := range reg.Role.Permissions {
				if perm.Action == ActionProvisioningJobsCreate {
					createGranted = true
				}
			}
		}
	}
	require.True(t, createGranted, "editors are granted provisioning.jobs:create")
}

func TestGitSyncMove_ResourceDashboard_RefusesLandingFolderWithoutCreate(t *testing.T) {
	h := newMoveAuthzHarness(t, nil)
	h.allowDashboard(utils.VerbUpdate, h.folderID(moveSourceDir))
	// Create on the parent of the target directory is what a path-style Dir()
	// check would consult. The file lands in the directory itself.
	h.allowDashboard(utils.VerbCreate, h.folderID(moveParentDir))
	h.allowDashboard(utils.VerbCreate, h.rootFolderID())

	h.putDashboard("auth-dash", moveAuthorizedRel, h.folderID(moveSourceDir))
	h.putDashboard("second-dash", moveSecondRel, h.folderID(moveSourceDir))
	h.writeFile(moveAuthorizedRel, classicDashboard("auth-dash", authorizedMarker))
	h.writeFile(moveSecondRel, classicDashboard("second-dash", secondMarker))

	result := h.postMove(t, provisioning.MoveJobOptions{
		TargetPath: moveTargetDir,
		Resources: []provisioning.ResourceRef{
			{Name: "auth-dash", Group: resources.DashboardKind.Group, Kind: resources.DashboardKind.Kind},
			{Name: "second-dash", Group: resources.DashboardKind.Group, Kind: resources.DashboardKind.Kind},
		},
	})
	h.finish(t, result)

	h.requireRefused(t)
	require.False(t, h.exists(landingFile(moveAuthorizedRel)))
	require.False(t, h.exists(landingFile(moveSecondRel)))
	require.True(t, h.exists(moveAuthorizedRel))
	require.True(t, h.exists(moveSecondRel))
	require.NotContains(t, h.syncedFolders(), h.folderID(moveLandingDir))
}

func TestGitSyncMove_ResourceDashboard_RefusesRootWithoutCreate(t *testing.T) {
	h := newMoveAuthzHarness(t, nil)
	h.allowDashboard(utils.VerbUpdate, h.folderID(moveSourceDir))

	h.putDashboard("auth-dash", moveAuthorizedRel, h.folderID(moveSourceDir))
	h.writeFile(moveAuthorizedRel, classicDashboard("auth-dash", authorizedMarker))

	result := h.postMove(t, provisioning.MoveJobOptions{
		TargetPath: "/",
		Resources: []provisioning.ResourceRef{
			{Name: "auth-dash", Group: resources.DashboardKind.Group, Kind: resources.DashboardKind.Kind},
		},
	})
	h.finish(t, result)

	h.requireRefused(t)
	require.False(t, h.exists("auth-dash.json"))
	require.True(t, h.exists(moveAuthorizedRel))
}

func TestGitSyncMove_ResourceFolder_RefusesLandingFolderWithoutCreate(t *testing.T) {
	h := newMoveAuthzHarness(t, nil)
	h.allowFolder(utils.VerbUpdate, h.folderID(moveSourceDir))
	h.allowFolder(utils.VerbUpdate, h.folderID(moveFolderRel))
	h.allowFolder(utils.VerbCreate, h.folderID(moveParentDir))
	h.allowFolder(utils.VerbCreate, h.rootFolderID())

	h.putFolder("team-folder", strings.TrimSuffix(moveFolderRel, "/"), h.folderID(moveSourceDir))
	h.writeFile(moveFolderRel+"marker.json", classicDashboard("marker", "folder-marker"))

	result := h.postMove(t, provisioning.MoveJobOptions{
		TargetPath: moveTargetDir,
		Resources: []provisioning.ResourceRef{
			{Name: "team-folder", Group: resources.FolderKind.Group, Kind: resources.FolderKind.Kind},
		},
	})
	h.finish(t, result)

	h.requireRefused(t)
	require.True(t, h.exists(moveFolderRel+"marker.json"))
	require.False(t, h.exists("team/restricted/team/marker.json"))
}

func TestGitSyncMove_PathFile_RefusesLandingFolderWithoutCreate(t *testing.T) {
	h := newMoveAuthzHarness(t, nil)
	h.allowDashboard(utils.VerbUpdate, h.folderID(moveSourceDir))
	h.allowDashboard(utils.VerbCreate, h.folderID(moveParentDir))
	h.allowDashboard(utils.VerbCreate, h.rootFolderID())

	h.writeFile(movePathRel, classicDashboard("path-dash", pathMarker))

	result := h.postMove(t, provisioning.MoveJobOptions{
		TargetPath: moveTargetDir,
		Paths:      []string{movePathRel},
	})
	h.finish(t, result)

	h.requireRefused(t)
	require.True(t, h.exists(movePathRel))
	require.False(t, h.exists(landingFile(movePathRel)))
}

func TestGitSyncMove_PathFolder_RefusesLandingFolderWithoutCreate(t *testing.T) {
	h := newMoveAuthzHarness(t, nil)
	h.allowFolder(utils.VerbUpdate, h.folderID(moveFolderRel))
	h.allowFolder(utils.VerbCreate, h.folderID(moveParentDir))
	h.allowFolder(utils.VerbCreate, h.rootFolderID())

	h.writeFile(moveFolderRel+"marker.json", classicDashboard("marker", "folder-marker"))

	result := h.postMove(t, provisioning.MoveJobOptions{
		TargetPath: moveTargetDir,
		Paths:      []string{moveFolderRel},
	})
	h.finish(t, result)

	h.requireRefused(t)
	require.True(t, h.exists(moveFolderRel+"marker.json"))
	require.False(t, h.exists("team/restricted/team/marker.json"))
}

func TestGitSyncMove_MixedPathAndResource_NoMoveBeforeRefusal(t *testing.T) {
	h := newMoveAuthzHarness(t, nil)
	h.allowDashboard(utils.VerbUpdate, h.folderID(moveSourceDir))
	h.allowDashboard(utils.VerbCreate, h.folderID(moveParentDir))
	h.allowDashboard(utils.VerbCreate, h.rootFolderID())

	h.putDashboard("auth-dash", moveAuthorizedRel, h.folderID(moveSourceDir))
	h.writeFile(moveAuthorizedRel, classicDashboard("auth-dash", authorizedMarker))
	h.writeFile(movePathRel, classicDashboard("path-dash", pathMarker))

	result := h.postMove(t, provisioning.MoveJobOptions{
		TargetPath: moveTargetDir,
		Paths:      []string{movePathRel},
		Resources: []provisioning.ResourceRef{
			{Name: "auth-dash", Group: resources.DashboardKind.Group, Kind: resources.DashboardKind.Kind},
		},
	})
	require.False(t, h.dirtySince(result.filesBefore), "the jobs API moved a file before refusing the job")
	h.finish(t, result)

	h.requireRefused(t)
	require.True(t, h.exists(movePathRel))
	require.True(t, h.exists(moveAuthorizedRel))
	require.False(t, h.exists(landingFile(movePathRel)))
	require.False(t, h.exists(landingFile(moveAuthorizedRel)))
}

func TestGitSyncMove_BranchRef_RefusesWithoutCommit(t *testing.T) {
	h := newMoveAuthzHarness(t, nil)
	h.allowDashboard(utils.VerbUpdate, h.folderID(moveSourceDir))
	h.allowDashboard(utils.VerbCreate, h.folderID(moveParentDir))
	h.allowDashboard(utils.VerbCreate, h.rootFolderID())

	h.putDashboard("auth-dash", moveAuthorizedRel, h.folderID(moveSourceDir))
	h.writeFile(moveAuthorizedRel, classicDashboard("auth-dash", authorizedMarker))

	result := h.postMove(t, provisioning.MoveJobOptions{
		Ref:        "feature-branch",
		TargetPath: moveTargetDir,
		Resources: []provisioning.ResourceRef{
			{Name: "auth-dash", Group: resources.DashboardKind.Group, Kind: resources.DashboardKind.Kind},
		},
	})
	h.finish(t, result)

	h.requireRefused(t)
	require.Zero(t, h.sync.calls)
	require.True(t, h.exists(moveAuthorizedRel))
	require.False(t, h.exists(landingFile(moveAuthorizedRel)))
}

func TestGitSyncMove_ResourceRef_DoesNotActOnReresolvedPath(t *testing.T) {
	h := newMoveAuthzHarness(t, nil)
	h.allowDashboard(utils.VerbUpdate, h.folderID(moveSourceDir))
	h.allowDashboard(utils.VerbCreate, h.folderID(moveLandingDir))
	h.allowDashboard(utils.VerbCreate, h.folderID(moveParentDir))
	h.allowDashboard(utils.VerbCreate, h.rootFolderID())

	h.putDashboard("auth-dash", moveAuthorizedRel, h.folderID(moveSourceDir))
	h.writeFile(moveAuthorizedRel, classicDashboard("auth-dash", authorizedMarker))
	h.writeFile(moveSecretRel, classicDashboard("other", secretMarker))

	result := h.postMove(t, provisioning.MoveJobOptions{
		TargetPath: moveTargetDir,
		Resources: []provisioning.ResourceRef{
			{Name: "auth-dash", Group: resources.DashboardKind.Group, Kind: resources.DashboardKind.Kind},
		},
	})
	// The stored object now points at a different file in a folder the caller
	// cannot update. The worker must not move that file.
	h.putDashboard("auth-dash", moveSecretRel, h.folderID("secret/"))
	h.finish(t, result)

	for _, moved := range h.repo.pushed {
		require.NotEqual(t, moveSecretRel, moved.old, "move committed %s, which was not the resource authorized at job creation", moved.old)
	}
	require.True(t, h.exists(moveSecretRel))
	require.Contains(t, h.read(t, moveSecretRel), secretMarker)
	if h.exists(landingFile(moveSecretRel)) {
		t.Fatalf("secret file was placed at %s", landingFile(moveSecretRel))
	}
	if h.exists(landingFile(moveAuthorizedRel)) {
		require.Contains(t, h.read(t, landingFile(moveAuthorizedRel)), authorizedMarker)
		require.NotContains(t, h.read(t, landingFile(moveAuthorizedRel)), secretMarker)
	}
}

func TestGitSyncMove_SourceUpdateStillRequired(t *testing.T) {
	h := newMoveAuthzHarness(t, nil)
	h.allowDashboard(utils.VerbCreate, h.folderID(moveLandingDir))

	h.putDashboard("auth-dash", moveAuthorizedRel, h.folderID(moveSourceDir))
	h.writeFile(moveAuthorizedRel, classicDashboard("auth-dash", authorizedMarker))

	result := h.postMove(t, provisioning.MoveJobOptions{
		TargetPath: moveTargetDir,
		Resources: []provisioning.ResourceRef{
			{Name: "auth-dash", Group: resources.DashboardKind.Group, Kind: resources.DashboardKind.Kind},
		},
	})
	h.finish(t, result)

	h.requireRefused(t)
	require.True(t, h.exists(moveAuthorizedRel))
}

func TestGitSyncMove_PermittedDestinationMovesAndFullSyncs(t *testing.T) {
	h := newMoveAuthzHarness(t, nil)
	h.allowDashboard(utils.VerbUpdate, h.folderID(moveSourceDir))
	h.allowDashboard(utils.VerbCreate, h.folderID(moveLandingDir))
	h.allowDashboard(utils.VerbCreate, h.folderID(moveParentDir))
	h.allowDashboard(utils.VerbCreate, h.rootFolderID())

	h.putDashboard("auth-dash", moveAuthorizedRel, h.folderID(moveSourceDir))
	h.writeFile(moveAuthorizedRel, classicDashboard("auth-dash", authorizedMarker))

	result := h.postMove(t, provisioning.MoveJobOptions{
		TargetPath: moveTargetDir,
		Resources: []provisioning.ResourceRef{
			{Name: "auth-dash", Group: resources.DashboardKind.Group, Kind: resources.DashboardKind.Kind},
		},
	})
	h.finish(t, result)

	require.Len(t, h.queue.inserted, 1)
	require.Equal(t, 1, h.repo.commits)
	require.Equal(t, 1, h.sync.calls)
	require.False(t, h.sync.incremental)
	require.False(t, h.exists(moveAuthorizedRel))
	require.True(t, h.exists(landingFile(moveAuthorizedRel)))
	require.Contains(t, h.read(t, landingFile(moveAuthorizedRel)), authorizedMarker)
	require.Equal(t, h.folderID(moveLandingDir), h.sync.folders[landingFile(moveAuthorizedRel)])
}

type moveOutcome struct {
	filesBefore map[string]string
	queued      bool
	job         *provisioning.Job
}

type moveAuthzHarness struct {
	t       *testing.T
	root    string
	cfg     *provisioning.Repository
	repo    *stageableRepo
	access  *folderGrants
	objects *objectStore
	queue   *recordingQueue
	sync    *parsingSync
	conn    *jobsConnector
}

func newMoveAuthzHarness(t *testing.T, workflows []provisioning.Workflow) *moveAuthzHarness {
	t.Helper()
	if workflows == nil {
		workflows = []provisioning.Workflow{provisioning.WriteWorkflow, provisioning.BranchWorkflow}
	}
	root := t.TempDir()
	cfg := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: moveRepoName, Namespace: moveNamespace},
		Spec: provisioning.RepositorySpec{
			Title:     "Git Sync",
			Type:      provisioning.GitRepositoryType,
			Workflows: workflows,
			Sync:      provisioning.SyncOptions{Target: provisioning.SyncTargetTypeFolder},
			Git:       &provisioning.GitRepositoryConfig{URL: "https://example.com/org/repo.git", Branch: "main"},
			Local:     &provisioning.LocalRepositoryConfig{Path: root},
		},
	}
	inner := local.NewRepository(cfg, &local.LocalFolderResolver{PermittedPrefixes: []string{root}}, nil)
	repo := &stageableRepo{ReaderWriter: inner}
	objects := newObjectStore()
	clients := &moveClients{store: objects}
	access := &folderGrants{allow: map[grantKey]struct{}{}}
	queue := &recordingQueue{}
	parsers := resources.NewParserFactory(clients, false)
	syncer := &parsingSync{parsers: parsers, root: root}
	h := &moveAuthzHarness{
		t:       t,
		root:    root,
		cfg:     cfg,
		repo:    repo,
		access:  access,
		objects: objects,
		queue:   queue,
		sync:    syncer,
		conn: &jobsConnector{
			repoGetter: &fakeRepoGetter{repo: repo},
			jobs:       &fakeJobQueueGetter{queue: queue},
			access:     access,
			clients:    clients,
		},
	}
	return h
}

func (h *moveAuthzHarness) folderID(path string) string {
	if path == "" || path == "/" {
		return h.rootFolderID()
	}
	return resources.ParseFolder(path, h.cfg.Name).ID
}

func (h *moveAuthzHarness) rootFolderID() string {
	return resources.RootFolder(h.cfg)
}

func (h *moveAuthzHarness) allowDashboard(verb, folder string) {
	h.access.allow[grantKey{verb, resources.DashboardResource.Group, resources.DashboardResource.Resource, folder}] = struct{}{}
}

func (h *moveAuthzHarness) allowFolder(verb, folder string) {
	h.access.allow[grantKey{verb, resources.FolderResource.Group, resources.FolderResource.Resource, folder}] = struct{}{}
}

func (h *moveAuthzHarness) putDashboard(name, sourcePath, folder string) {
	obj := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": resources.DashboardKind.Group + "/v0alpha1",
		"kind":       resources.DashboardKind.Kind,
		"metadata": map[string]interface{}{
			"name":      name,
			"namespace": moveNamespace,
		},
	}}
	obj.SetAnnotations(map[string]string{
		utils.AnnoKeyFolder:     folder,
		utils.AnnoKeySourcePath: sourcePath,
	})
	h.objects.put(resources.DashboardResource.Resource+"/"+name, obj)
}

func (h *moveAuthzHarness) putFolder(name, sourcePath, parent string) {
	obj := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": resources.FolderKind.Group + "/v1beta1",
		"kind":       resources.FolderKind.Kind,
		"metadata": map[string]interface{}{
			"name":      name,
			"namespace": moveNamespace,
		},
		"spec": map[string]interface{}{"title": name},
	}}
	obj.SetAnnotations(map[string]string{
		utils.AnnoKeyFolder:     parent,
		utils.AnnoKeySourcePath: sourcePath,
	})
	h.objects.put(resources.FolderResource.Resource+"/"+name, obj)
}

func (h *moveAuthzHarness) writeFile(rel string, data []byte) {
	h.t.Helper()
	full := filepath.Join(h.root, filepath.FromSlash(rel))
	require.NoError(h.t, os.MkdirAll(filepath.Dir(full), 0o700))
	require.NoError(h.t, os.WriteFile(full, data, 0o600))
}

func (h *moveAuthzHarness) exists(rel string) bool {
	full := filepath.Join(h.root, filepath.FromSlash(strings.TrimSuffix(rel, "/")))
	_, err := os.Stat(full)
	return err == nil
}

func (h *moveAuthzHarness) read(t *testing.T, rel string) string {
	t.Helper()
	full := filepath.Join(h.root, filepath.FromSlash(rel))
	data, err := os.ReadFile(full)
	require.NoError(t, err)
	return string(data)
}

func (h *moveAuthzHarness) snapshot() map[string]string {
	out := map[string]string{}
	_ = filepath.WalkDir(h.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, relErr := filepath.Rel(h.root, path)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		out[rel] = string(data)
		return nil
	})
	return out
}

func (h *moveAuthzHarness) dirtySince(before map[string]string) bool {
	after := h.snapshot()
	if len(after) != len(before) {
		return true
	}
	for path, body := range before {
		if after[path] != body {
			return true
		}
	}
	return false
}

func (h *moveAuthzHarness) postMove(t *testing.T, opts provisioning.MoveJobOptions) moveOutcome {
	t.Helper()
	before := h.snapshot()
	decision, _, err := (&APIBuilder{
		accessWithAdmin:  denyingAccess{},
		accessWithEditor: editorJobsAccess{},
	}).authorizeRepositorySubresource(context.Background(), authorizer.AttributesRecord{
		Verb:        utils.VerbCreate,
		APIGroup:    provisioning.GROUP,
		Resource:    provisioning.RepositoryResourceInfo.GetName(),
		Subresource: "jobs",
		Name:        moveRepoName,
		Namespace:   moveNamespace,
	})
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision, "an editor with jobs:create must be allowed to post jobs")

	body := []byte(`{"action":"move","move":` + mustMoveJSON(t, opts) + `}`)
	req, err := http.NewRequest(http.MethodPost, "/"+moveRepoName+"/jobs", bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	responder := &fakeResponder{}
	handler, err := h.conn.Connect(context.Background(), moveRepoName, nil, responder)
	require.NoError(t, err)
	handler.ServeHTTP(nil, req)

	out := moveOutcome{filesBefore: before}
	if len(h.queue.inserted) > 0 {
		out.queued = true
		out.job = &provisioning.Job{
			ObjectMeta: metav1.ObjectMeta{Name: "move-job", Namespace: moveNamespace},
			Spec:       h.queue.inserted[len(h.queue.inserted)-1],
		}
	}
	if responder.err != nil && out.queued {
		t.Fatalf("job was queued and the API also returned %v", responder.err)
	}
	return out
}

func (h *moveAuthzHarness) finish(t *testing.T, result moveOutcome) {
	t.Helper()
	require.False(t, h.dirtySince(result.filesBefore), "creating the job changed repository files")
	if !result.queued {
		return
	}
	ctx, _, err := identity.WithProvisioningIdentity(context.Background(), moveNamespace)
	require.NoError(t, err)
	worker := move.NewWorker(h.sync, repository.WrapWithStageAndPushIfPossible, resources.NewRepositoryResourcesFactory(resources.NewParserFactory(&moveClients{store: h.objects}, false), &moveClients{store: h.objects}, nil, false), jobs.JobMetrics{})
	progress := jobs.NewJobProgressRecorder(func(context.Context, provisioning.JobStatus) error { return nil }, nil, provisioning.JobActionMove)
	_ = worker.Process(ctx, h.repo, *result.job, progress)
}

func (h *moveAuthzHarness) requireRefused(t *testing.T) {
	t.Helper()
	require.Empty(t, h.queue.inserted, "move job was queued; commits=%d syncs=%d pushed=%v", h.repo.commits, h.sync.calls, h.repo.pushed)
	require.Zero(t, h.repo.commits)
	require.Zero(t, h.sync.calls)
	require.Empty(t, h.repo.pushed)
}

func (h *moveAuthzHarness) syncedFolders() []string {
	var folders []string
	for _, folder := range h.sync.folders {
		folders = append(folders, folder)
	}
	return folders
}

func landingFile(source string) string {
	return "team/restricted/" + filepath.Base(source)
}

func classicDashboard(uid, marker string) []byte {
	return []byte(fmt.Sprintf(`{"uid":%q,"title":%q,"schemaVersion":7,"panels":[],"tags":[]}`, uid, marker))
}

func mustMoveJSON(t *testing.T, opts provisioning.MoveJobOptions) string {
	t.Helper()
	raw, err := json.Marshal(provisioning.JobSpec{Action: provisioning.JobActionMove, Move: &opts})
	require.NoError(t, err)
	var spec map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &spec))
	return string(spec["move"])
}

type grantKey struct {
	verb, group, resource, folder string
}

type folderGrants struct {
	allow map[grantKey]struct{}
}

func (g *folderGrants) Check(_ context.Context, req authlib.CheckRequest, folder string) error {
	if _, ok := g.allow[grantKey{req.Verb, req.Group, req.Resource, folder}]; ok {
		return nil
	}
	return apierrors.NewForbidden(schema.GroupResource{Group: req.Group, Resource: req.Resource}, req.Name, fmt.Errorf("permission denied"))
}

func (g *folderGrants) WithFallbackRole(identity.RoleType) auth.AccessChecker { return g }

type editorJobsAccess struct{}

func (editorJobsAccess) Check(_ context.Context, req authlib.CheckRequest, _ string) error {
	if req.Group == provisioning.GROUP && req.Resource == provisioning.JobResourceInfo.GetName() && req.Verb == utils.VerbCreate {
		return nil
	}
	return apierrors.NewForbidden(schema.GroupResource{Group: req.Group, Resource: req.Resource}, req.Name, fmt.Errorf("permission denied"))
}

func (editorJobsAccess) WithFallbackRole(identity.RoleType) auth.AccessChecker {
	return editorJobsAccess{}
}

type denyingAccess struct{}

func (denyingAccess) Check(_ context.Context, req authlib.CheckRequest, _ string) error {
	return apierrors.NewForbidden(schema.GroupResource{Group: req.Group, Resource: req.Resource}, req.Name, fmt.Errorf("permission denied"))
}

func (denyingAccess) WithFallbackRole(identity.RoleType) auth.AccessChecker { return denyingAccess{} }

type recordingQueue struct {
	inserted []provisioning.JobSpec
}

func (q *recordingQueue) Insert(_ context.Context, namespace string, spec provisioning.JobSpec) (*provisioning.Job, error) {
	q.inserted = append(q.inserted, spec)
	return &provisioning.Job{
		ObjectMeta: metav1.ObjectMeta{Name: "move-job", Namespace: namespace},
		Spec:       spec,
	}, nil
}

func (q *recordingQueue) CleanupQueue(context.Context, string, string) (int, error) { return 0, nil }

type movedPath struct {
	old, new, ref string
}

type stageableRepo struct {
	repository.ReaderWriter
	commits int
	pushed  []movedPath
}

func (s *stageableRepo) Stage(_ context.Context, opts repository.StageOptions) (repository.StagedRepository, error) {
	return &stagedRepo{parent: s, ref: opts.Ref}, nil
}

// stagedRepo applies Move only when Push runs, matching StageModeCommitOnlyOnce:
// the staged git repository records the rename and commits it from Push.
type stagedRepo struct {
	parent  *stageableRepo
	ref     string
	pending []movedPath
}

func (s *stagedRepo) Config() *provisioning.Repository { return s.parent.Config() }
func (s *stagedRepo) Test(ctx context.Context) (*provisioning.TestResults, error) {
	return s.parent.Test(ctx)
}
func (s *stagedRepo) Read(ctx context.Context, path, ref string) (*repository.FileInfo, error) {
	return s.parent.Read(ctx, path, ref)
}
func (s *stagedRepo) ReadTree(ctx context.Context, ref string) ([]repository.FileTreeEntry, error) {
	return s.parent.ReadTree(ctx, ref)
}
func (s *stagedRepo) Create(context.Context, string, string, []byte, string) error {
	return fmt.Errorf("unexpected create")
}
func (s *stagedRepo) Update(context.Context, string, string, []byte, string) error {
	return fmt.Errorf("unexpected update")
}
func (s *stagedRepo) Write(context.Context, string, string, []byte, string) error {
	return fmt.Errorf("unexpected write")
}
func (s *stagedRepo) Delete(context.Context, string, string, string) error {
	return fmt.Errorf("unexpected delete")
}
func (s *stagedRepo) Move(_ context.Context, oldPath, newPath, ref, _ string) error {
	s.pending = append(s.pending, movedPath{old: oldPath, new: newPath, ref: ref})
	return nil
}
func (s *stagedRepo) Push(ctx context.Context) error {
	if len(s.pending) == 0 {
		return repository.ErrNothingToCommit
	}
	for _, m := range s.pending {
		if err := s.parent.Move(ctx, m.old, m.new, "", "commit move"); err != nil {
			return err
		}
		recorded := m
		if recorded.ref == "" {
			recorded.ref = s.ref
		}
		s.parent.pushed = append(s.parent.pushed, recorded)
	}
	s.parent.commits++
	s.pending = nil
	return nil
}
func (s *stagedRepo) Remove(context.Context) error { return nil }

type parsingSync struct {
	parsers     resources.ParserFactory
	root        string
	calls       int
	incremental bool
	folders     map[string]string
}

func (p *parsingSync) IsSupported(_ context.Context, job provisioning.Job) bool {
	return job.Spec.Action == provisioning.JobActionPull
}

func (p *parsingSync) Process(ctx context.Context, repo repository.Repository, job provisioning.Job, _ jobs.JobProgressRecorder) error {
	p.calls++
	p.incremental = job.Spec.Pull != nil && job.Spec.Pull.Incremental
	p.folders = map[string]string{}
	reader, ok := repo.(repository.Reader)
	if !ok {
		return fmt.Errorf("sync repository is not a reader")
	}
	parser, err := p.parsers.GetParser(ctx, reader)
	if err != nil {
		return err
	}
	return filepath.WalkDir(p.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".json") {
			return err
		}
		rel, relErr := filepath.Rel(p.root, path)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		info, readErr := reader.Read(ctx, rel, "")
		if readErr != nil {
			return readErr
		}
		parsed, parseErr := parser.Parse(ctx, info)
		if parseErr != nil {
			return parseErr
		}
		p.folders[rel] = parsed.Meta.GetFolder()
		return nil
	})
}

type objectStore struct {
	objs map[string]*unstructured.Unstructured
}

func newObjectStore() *objectStore {
	return &objectStore{objs: map[string]*unstructured.Unstructured{}}
}

func (s *objectStore) put(key string, obj *unstructured.Unstructured) {
	s.objs[key] = obj
}

type moveClients struct {
	store *objectStore
}

func (c *moveClients) Clients(context.Context, string) (resources.ResourceClients, error) {
	return c, nil
}

func (c *moveClients) ForKind(_ context.Context, gvk schema.GroupVersionKind) (dynamic.ResourceInterface, schema.GroupVersionResource, error) {
	switch gvk.Kind {
	case resources.DashboardKind.Kind:
		return &storeClient{store: c.store, resource: resources.DashboardResource.Resource}, resources.DashboardResource, nil
	case resources.FolderKind.Kind:
		return &storeClient{store: c.store, resource: resources.FolderResource.Resource}, resources.FolderResource, nil
	default:
		return nil, schema.GroupVersionResource{}, fmt.Errorf("unsupported kind %s", gvk.Kind)
	}
}

func (c *moveClients) ForResource(ctx context.Context, gvr schema.GroupVersionResource) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	client, _, err := c.ForKind(ctx, schema.GroupVersionKind{Group: gvr.Group, Kind: kindForResource(gvr.Resource)})
	if err != nil {
		return nil, schema.GroupVersionKind{}, err
	}
	return client, schema.GroupVersionKind{Group: gvr.Group, Version: gvr.Version, Kind: kindForResource(gvr.Resource)}, nil
}

func (c *moveClients) Folder(context.Context) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return &storeClient{store: c.store, resource: resources.FolderResource.Resource}, resources.FolderKind, nil
}

func (c *moveClients) User(context.Context) (dynamic.ResourceInterface, error) {
	return nil, fmt.Errorf("no user client")
}

func (c *moveClients) SupportedResources() []resources.SupportedResource {
	return resources.SupportedProvisioningResources
}

func kindForResource(resource string) string {
	switch resource {
	case resources.DashboardResource.Resource:
		return resources.DashboardKind.Kind
	case resources.FolderResource.Resource:
		return resources.FolderKind.Kind
	default:
		return ""
	}
}

type storeClient struct {
	store    *objectStore
	resource string
}

func (s *storeClient) Get(_ context.Context, name string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	obj, ok := s.store.objs[s.resource+"/"+name]
	if !ok || obj == nil {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: s.resource}, name)
	}
	return obj.DeepCopy(), nil
}

func (s *storeClient) Create(context.Context, *unstructured.Unstructured, metav1.CreateOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("unexpected create")
}
func (s *storeClient) Update(context.Context, *unstructured.Unstructured, metav1.UpdateOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("unexpected update")
}
func (s *storeClient) UpdateStatus(context.Context, *unstructured.Unstructured, metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("unexpected update status")
}
func (s *storeClient) Delete(context.Context, string, metav1.DeleteOptions, ...string) error {
	return fmt.Errorf("unexpected delete")
}
func (s *storeClient) DeleteCollection(context.Context, metav1.DeleteOptions, metav1.ListOptions) error {
	return fmt.Errorf("unexpected delete collection")
}
func (s *storeClient) List(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, fmt.Errorf("unexpected list")
}
func (s *storeClient) Watch(context.Context, metav1.ListOptions) (watch.Interface, error) {
	return nil, fmt.Errorf("unexpected watch")
}
func (s *storeClient) Patch(context.Context, string, types.PatchType, []byte, metav1.PatchOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("unexpected patch")
}
func (s *storeClient) Apply(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("unexpected apply")
}
func (s *storeClient) ApplyStatus(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("unexpected apply status")
}
