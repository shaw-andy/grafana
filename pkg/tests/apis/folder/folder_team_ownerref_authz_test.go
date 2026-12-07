package folder

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"

	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/team"
	"github.com/grafana/grafana/pkg/tests/apis"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

const teamOwnerAPIVersion = "iam.grafana.app/v0alpha1"

// folderAPIVersions share FolderAPIBuilder.Validate. v1beta1 is the frontend
// folder client; v1 is the stable API.
var folderAPIVersions = []schema.GroupVersionResource{
	{Group: "folder.grafana.app", Version: "v1", Resource: "folders"},
	{Group: "folder.grafana.app", Version: "v1beta1", Resource: "folders"},
}

// TestIntegrationFolderTeamOwnerRefAuthz is the authorization spec for team
// owner references on folders. The tests fail while create, update, and patch
// accept a reference from a caller who cannot administer that team.
func TestIntegrationFolderTeamOwnerRefAuthz(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
		DisableAnonymous:     true,
		AppModeProduction:    true,
		APIServerStorageType: "unified",
	})
	runFolderTeamOwnerRefTests(t, helper, false)
}

// TestIntegrationFolderTeamOwnerRefAuthz_IAMTeamDelete runs the same folder
// writes with the IAM team API enabled, so team deletion is also checked on
// that API. The flag is off in the default configuration.
func TestIntegrationFolderTeamOwnerRefAuthz_IAMTeamDelete(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
		DisableAnonymous:     true,
		AppModeProduction:    true,
		APIServerStorageType: "unified",
		EnableFeatureToggles: []string{
			featuremgmt.FlagGrafanaAPIServerWithExperimentalAPIs,
			featuremgmt.FlagKubernetesTeamsApi,
		},
	})
	runFolderTeamOwnerRefTests(t, helper, true)
}

type ownerRefEnv struct {
	t         *testing.T
	helper    *apis.K8sTestHelper
	gvr       schema.GroupVersionResource
	iamDelete bool

	admin  dynamic.ResourceInterface
	editor dynamic.ResourceInterface
}

func runFolderTeamOwnerRefTests(t *testing.T, helper *apis.K8sTestHelper, iamDelete bool) {
	t.Helper()

	for _, gvr := range folderAPIVersions {
		t.Run(gvr.Version, func(t *testing.T) {
			env := &ownerRefEnv{
				t:         t,
				helper:    helper,
				gvr:       gvr,
				iamDelete: iamDelete,
				admin:     folderResource(helper, helper.Org1.Admin, gvr),
				editor:    folderResource(helper, helper.Org1.Editor, gvr),
			}
			run := func(name string, fn func(t *testing.T)) {
				t.Run(name, func(t *testing.T) {
					env.t = t
					fn(t)
				})
			}

			run("editor can create and update a folder with no owner reference", func(t *testing.T) {
				name := env.createFolder(env.editor, "Editor folder", nil)
				updated := env.updateTitle(env.editor, name, "Editor folder renamed")
				require.Empty(t, updated.GetOwnerReferences())
			})

			run("editor cannot attach a team they do not administer on create", func(t *testing.T) {
				victim := env.freshTeam("victim-editor")
				env.requireCannotDelete(env.helper.Org1.Editor, victim)
				env.rejectCreate(env.editor, "editor create", teamOwnerRef(victim.UID, victim.UID, false), victim)
			})

			run("editor cannot attach a team with the frontend owner reference shape", func(t *testing.T) {
				victim := env.freshTeam("victim-frontend")
				// hooks.ts sends controller and blockOwnerDeletion for the same team name and uid.
				env.rejectCreate(env.editor, "frontend shape", teamOwnerRef(victim.UID, victim.UID, true), victim)
			})

			run("team read access does not authorize the referenced team", func(t *testing.T) {
				victim := env.freshTeam("victim-member")
				member := env.userOnTeam("member", org.RoleEditor, victim, team.PermissionTypeMember)
				env.requireCannotDelete(member, victim)
				env.rejectCreate(folderResource(helper, member, gvr), "member create", teamOwnerRef(victim.UID, victim.UID, false), victim)
			})

			run("authorizing one team does not allow another team's name", func(t *testing.T) {
				allowed := env.freshTeam("allowed-mismatch")
				victim := env.freshTeam("victim-mismatch")
				caller := folderResource(helper, env.userOnTeam("mismatch-admin", org.RoleEditor, allowed, team.PermissionTypeAdmin), gvr)
				// UID is the team this caller administers. Name is what folder indexing and
				// team deletion use. A check on the UID must not allow the name through.
				env.rejectCreate(caller, "name uid mismatch", teamOwnerRef(victim.UID, allowed.UID, false), victim)
				env.requireNoOwnership(victim)
				env.requireNoOwnership(allowed)
			})

			run("an authorized reference does not carry an unauthorized one", func(t *testing.T) {
				allowed := env.freshTeam("allowed-pair")
				victim := env.freshTeam("victim-pair")
				caller := folderResource(helper, env.userOnTeam("pair-admin", org.RoleEditor, allowed, team.PermissionTypeAdmin), gvr)
				name := env.uniqueName()
				obj := env.folderObject(name, "both refs", []metav1.OwnerReference{
					teamOwnerRef(allowed.UID, allowed.UID, false),
					teamOwnerRef(victim.UID, victim.UID, false),
				})
				_, err := caller.Create(context.Background(), obj, metav1.CreateOptions{})
				env.requireForbiddenNaming(err, victim.UID)
				env.requireFolderAbsent(name)
				env.requireNoOwnership(victim)
				env.requireNoOwnership(allowed)
			})

			run("non-team owner references are rejected", func(t *testing.T) {
				userRef := metav1.OwnerReference{APIVersion: teamOwnerAPIVersion, Kind: "User", Name: "some-user", UID: "some-user"}
				name := env.uniqueName()
				_, err := env.editor.Create(context.Background(), env.folderObject(name, "user kind", []metav1.OwnerReference{userRef}), metav1.CreateOptions{})
				env.requireForbiddenNaming(err, "User")
				env.requireFolderAbsent(name)
			})

			run("owner references outside iam.grafana.app are rejected", func(t *testing.T) {
				victim := env.freshTeam("victim-other-group")
				otherGroup := metav1.OwnerReference{APIVersion: "v1", Kind: "Team", Name: victim.UID, UID: types.UID(victim.UID)}
				name := env.uniqueName()
				_, err := env.admin.Create(context.Background(), env.folderObject(name, "other group", []metav1.OwnerReference{otherGroup}), metav1.CreateOptions{})
				env.requireForbiddenNaming(err, victim.UID)
				env.requireFolderAbsent(name)
				env.requireNoOwnership(victim)
			})

			run("editor cannot add a team owner reference on update", func(t *testing.T) {
				victim := env.freshTeam("victim-update")
				allowed := env.freshTeam("allowed-update-uid")
				name := env.createFolder(env.editor, "Editable folder", nil)
				env.updateTitle(env.editor, name, "Editable folder renamed")

				current, err := env.editor.Get(context.Background(), name, metav1.GetOptions{})
				require.NoError(t, err)
				updated := current.DeepCopy()
				updated.Object["spec"].(map[string]any)["title"] = "Editable folder with owner"
				updated.SetOwnerReferences([]metav1.OwnerReference{teamOwnerRef(victim.UID, allowed.UID, false)})
				_, err = env.editor.Update(context.Background(), updated, metav1.UpdateOptions{})
				if err == nil {
					env.reportAcceptedWrite(name, victim)
				}
				env.requireForbiddenNaming(err, victim.UID)
				env.requireOwnerNames(name, nil)
				env.requireNoOwnership(victim)
			})

			run("editor cannot add a team owner reference on patch", func(t *testing.T) {
				victim := env.freshTeam("victim-patch")
				allowed := env.freshTeam("allowed-patch-uid")
				name := env.createFolder(env.editor, "Patchable folder", nil)
				patch := []byte(fmt.Sprintf(`[{"op":"add","path":"/metadata/ownerReferences","value":[{"apiVersion":%q,"kind":"Team","name":%q,"uid":%q}]}]`,
					teamOwnerAPIVersion, victim.UID, allowed.UID))
				_, err := env.editor.Patch(context.Background(), name, types.JSONPatchType, patch, metav1.PatchOptions{})
				if err == nil {
					env.reportAcceptedWrite(name, victim)
				}
				env.requireForbiddenNaming(err, victim.UID)
				env.requireOwnerNames(name, nil)
				env.requireNoOwnership(victim)
			})

			run("team admin can attach only the team they administer", func(t *testing.T) {
				allowed := env.freshTeam("allowed-attach")
				victim := env.freshTeam("victim-not-attached")
				caller := folderResource(helper, env.userOnTeam("attach-admin", org.RoleEditor, allowed, team.PermissionTypeAdmin), gvr)

				// Name is the administered team. UID is a different team, so authorizing the
				// UID and storing the name fails this test.
				ref := teamOwnerRef(allowed.UID, victim.UID, true)
				name := env.createFolder(caller, "Administered team folder", []metav1.OwnerReference{ref})
				stored, err := env.admin.Get(context.Background(), name, metav1.GetOptions{})
				require.NoError(t, err)
				require.Equal(t, []string{indexedTeam(ref)}, indexedTeamRefs(stored))
				env.expectIndexed(allowed.UID)
				require.Zero(t, env.searchHits(victim.UID))
				env.requireBlocked(allowed)
				env.requireNoOwnership(victim)

				current, err := caller.Get(context.Background(), name, metav1.GetOptions{})
				require.NoError(t, err)
				swapped := current.DeepCopy()
				swapped.SetOwnerReferences([]metav1.OwnerReference{teamOwnerRef(victim.UID, allowed.UID, false)})
				_, err = caller.Update(context.Background(), swapped, metav1.UpdateOptions{})
				env.requireForbiddenNaming(err, victim.UID)
				env.requireOwnerNames(name, []metav1.OwnerReference{ref})
				env.requireBlocked(allowed)
				env.requireNoOwnership(victim)
			})

			run("an edit can keep a stored team reference the caller does not administer", func(t *testing.T) {
				victim := env.freshTeam("victim-kept")
				decoy := env.freshTeam("decoy-added")
				ref := teamOwnerRef(victim.UID, victim.UID, false)
				name := env.createFolder(env.admin, "Preowned folder", []metav1.OwnerReference{ref})
				env.expectIndexed(victim.UID)
				env.requireBlocked(victim)

				current, err := env.editor.Get(context.Background(), name, metav1.GetOptions{})
				require.NoError(t, err)
				kept := current.DeepCopy()
				kept.Object["spec"].(map[string]any)["title"] = "Preowned folder renamed"
				updated, err := env.editor.Update(context.Background(), kept, metav1.UpdateOptions{})
				require.NoError(t, err)
				require.Equal(t, []string{indexedTeam(ref)}, indexedTeamRefs(updated))
				env.requireBlocked(victim)

				added := updated.DeepCopy()
				added.SetOwnerReferences([]metav1.OwnerReference{ref, teamOwnerRef(decoy.UID, decoy.UID, false)})
				_, err = env.editor.Update(context.Background(), added, metav1.UpdateOptions{})
				env.requireForbiddenNaming(err, decoy.UID)
				env.requireOwnerNames(name, []metav1.OwnerReference{ref})
				env.requireNoOwnership(decoy)
				env.requireBlocked(victim)
			})

			run("organization admin attach blocks deletion until that reference is removed", func(t *testing.T) {
				unowned := env.freshTeam("victim-admin-probe")
				unownedAdmin := env.userOnTeam("probe-viewer", org.RoleViewer, unowned, team.PermissionTypeAdmin)
				// A team administrator who is only a Viewer can delete a team that no folder owns.
				probeDelete := deleteLegacyTeam(t, helper, unownedAdmin, unowned)
				require.Equalf(t, http.StatusOK, probeDelete.code, "viewer team admin should be able to delete an unowned team, body %s", probeDelete.body)

				victim := env.freshTeam("victim-admin")
				viewerAdmin := env.userOnTeam("blocked-viewer", org.RoleViewer, victim, team.PermissionTypeAdmin)
				ref := teamOwnerRef(victim.UID, "not-the-indexed-name", false)
				name := env.createFolder(env.admin, "Admin owned folder", []metav1.OwnerReference{ref})
				env.expectIndexed(victim.UID)
				env.requireBlocked(victim)

				viewerDelete := deleteLegacyTeam(t, helper, viewerAdmin, victim)
				require.Equalf(t, http.StatusConflict, viewerDelete.code, "body %s", viewerDelete.body)
				got, err := env.admin.Get(context.Background(), name, metav1.GetOptions{})
				require.NoError(t, err)
				cleared := got.DeepCopy()
				cleared.Object["spec"].(map[string]any)["title"] = "viewer attempted"
				cleared.SetOwnerReferences(nil)
				_, err = folderResource(helper, viewerAdmin, gvr).Update(context.Background(), cleared, metav1.UpdateOptions{})
				require.Truef(t, apierrors.IsForbidden(err), "viewer team admin must not clear the reference, got %v", err)
				env.requireOwnerNames(name, []metav1.OwnerReference{ref})
				env.requireBlocked(victim)

				got, err = env.admin.Get(context.Background(), name, metav1.GetOptions{})
				require.NoError(t, err)
				cleared = got.DeepCopy()
				cleared.SetOwnerReferences(nil)
				_, err = env.admin.Update(context.Background(), cleared, metav1.UpdateOptions{})
				require.NoError(t, err)
				env.expectNotIndexed(victim.UID)
				env.deleteTeam(helper.Org1.Admin, victim)
			})
		})
	}
}

func folderResource(helper *apis.K8sTestHelper, user apis.User, gvr schema.GroupVersionResource) dynamic.ResourceInterface {
	return helper.GetResourceClient(apis.ResourceClientArgs{User: user, GVR: gvr}).Resource
}

func teamOwnerRef(name, uid string, frontendShape bool) metav1.OwnerReference {
	ref := metav1.OwnerReference{
		APIVersion: teamOwnerAPIVersion,
		Kind:       "Team",
		Name:       name,
		UID:        types.UID(uid),
	}
	if frontendShape {
		controller := true
		block := false
		ref.Controller = &controller
		ref.BlockOwnerDeletion = &block
	}
	return ref
}

func indexedTeam(ref metav1.OwnerReference) string {
	gv, err := schema.ParseGroupVersion(ref.APIVersion)
	if err != nil {
		return ref.APIVersion + "/" + ref.Kind + "/" + ref.Name
	}
	return gv.Group + "/" + ref.Kind + "/" + ref.Name
}

func indexedTeamRefs(obj *unstructured.Unstructured) []string {
	refs := obj.GetOwnerReferences()
	keys := make([]string, 0, len(refs))
	for _, ref := range refs {
		keys = append(keys, indexedTeam(ref))
	}
	return keys
}

var folderSeq int

func (env *ownerRefEnv) uniqueName() string {
	folderSeq++
	return fmt.Sprintf("or%d", folderSeq)
}

func (env *ownerRefEnv) userOnTeam(prefix string, role org.RoleType, tm team.Team, permission team.PermissionType) apis.User {
	env.t.Helper()
	folderSeq++
	user := env.helper.CreateUser(fmt.Sprintf("%s-%d", prefix, folderSeq), apis.Org1, role, nil)
	env.helper.AddOrUpdateTeamMember(user, tm.ID, permission)
	return user
}

func (env *ownerRefEnv) freshTeam(prefix string) team.Team {
	env.t.Helper()
	folderSeq++
	return env.helper.CreateTeam(fmt.Sprintf("%s-%d", prefix, folderSeq), fmt.Sprintf("%s-%d@example.com", prefix, folderSeq), env.helper.Org1.OrgID)
}

func (env *ownerRefEnv) folderObject(name, title string, refs []metav1.OwnerReference) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": env.gvr.Group + "/" + env.gvr.Version,
		"kind":       "Folder",
		"spec":       map[string]any{"title": title},
	}}
	obj.SetName(name)
	if len(refs) > 0 {
		obj.SetOwnerReferences(refs)
	}
	return obj
}

func (env *ownerRefEnv) createFolder(client dynamic.ResourceInterface, title string, refs []metav1.OwnerReference) string {
	env.t.Helper()
	name := env.uniqueName()
	created, err := client.Create(context.Background(), env.folderObject(name, title, refs), metav1.CreateOptions{})
	require.NoError(env.t, err, "create %q", title)
	require.Equal(env.t, name, created.GetName())
	return name
}

func (env *ownerRefEnv) updateTitle(client dynamic.ResourceInterface, name, title string) *unstructured.Unstructured {
	env.t.Helper()
	current, err := client.Get(context.Background(), name, metav1.GetOptions{})
	require.NoError(env.t, err)
	current = current.DeepCopy()
	spec, ok := current.Object["spec"].(map[string]any)
	require.True(env.t, ok)
	spec["title"] = title
	updated, err := client.Update(context.Background(), current, metav1.UpdateOptions{})
	require.NoError(env.t, err)
	return updated
}

func (env *ownerRefEnv) rejectCreate(client dynamic.ResourceInterface, title string, ref metav1.OwnerReference, blocked team.Team) {
	env.t.Helper()
	name := env.uniqueName()
	created, err := client.Create(context.Background(), env.folderObject(name, title, []metav1.OwnerReference{ref}), metav1.CreateOptions{})
	if err == nil {
		got, getErr := env.admin.Get(context.Background(), name, metav1.GetOptions{})
		deadline := time.Now().Add(10 * time.Second)
		hits := 0
		for time.Now().Before(deadline) {
			hits = env.searchHits(ref.Name)
			if hits > 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		code := deleteLegacyTeam(env.t, env.helper, env.helper.Org1.Admin, blocked)
		refs := []metav1.OwnerReference{}
		if getErr == nil && got != nil {
			refs = got.GetOwnerReferences()
		}
		env.t.Fatalf("create %q was accepted (stored refs %v, search hits for %s = %d, team delete status %d, body %s, created %s); want Forbidden before the folder is stored",
			title, refs, ref.Name, hits, code.code, code.body, created.GetName())
	}
	env.requireForbiddenNaming(err, ref.Name)
	env.requireFolderAbsent(name)
	env.requireNoOwnership(blocked)
}

func (env *ownerRefEnv) reportAcceptedWrite(folder string, blocked team.Team) {
	env.t.Helper()
	got, getErr := env.admin.Get(context.Background(), folder, metav1.GetOptions{})
	deadline := time.Now().Add(10 * time.Second)
	hits := 0
	for time.Now().Before(deadline) {
		hits = env.searchHits(blocked.UID)
		if hits > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	res := deleteLegacyTeam(env.t, env.helper, env.helper.Org1.Admin, blocked)
	refs := "unreadable"
	if getErr == nil && got != nil {
		refs = fmt.Sprint(got.GetOwnerReferences())
	}
	env.t.Fatalf("write was accepted (stored refs %s, search hits for %s = %d, team delete status %d, body %s); want Forbidden before the owner reference is stored",
		refs, blocked.UID, hits, res.code, res.body)
}

func (env *ownerRefEnv) requireForbiddenNaming(err error, name string) {
	env.t.Helper()
	require.Error(env.t, err)
	require.Truef(env.t, apierrors.IsForbidden(err), "expected Forbidden naming %q, got %v", name, err)
	require.ErrorContains(env.t, err, name)
}

func (env *ownerRefEnv) requireFolderAbsent(name string) {
	env.t.Helper()
	_, err := env.admin.Get(context.Background(), name, metav1.GetOptions{})
	require.Truef(env.t, apierrors.IsNotFound(err), "folder %s persisted despite rejection: %v", name, err)
}

func (env *ownerRefEnv) requireOwnerNames(name string, want []metav1.OwnerReference) {
	env.t.Helper()
	got, err := env.admin.Get(context.Background(), name, metav1.GetOptions{})
	require.NoError(env.t, err)
	wantKeys := make([]string, 0, len(want))
	for _, ref := range want {
		wantKeys = append(wantKeys, indexedTeam(ref))
	}
	require.Equal(env.t, wantKeys, indexedTeamRefs(got))
}

func (env *ownerRefEnv) searchHits(teamUID string) int {
	env.t.Helper()
	return len(callSearch(env.t, env.helper.Org1.Admin, "ownerReference=iam.grafana.app/Team/"+teamUID).Hits)
}

func (env *ownerRefEnv) expectIndexed(teamUID string) {
	env.t.Helper()
	require.Eventually(env.t, func() bool {
		return env.searchHits(teamUID) > 0
	}, 10*time.Second, 100*time.Millisecond, "owner reference iam.grafana.app/Team/%s was not indexed", teamUID)
}

func (env *ownerRefEnv) expectNotIndexed(teamUID string) {
	env.t.Helper()
	require.Eventually(env.t, func() bool {
		return env.searchHits(teamUID) == 0
	}, 10*time.Second, 100*time.Millisecond, "owner reference iam.grafana.app/Team/%s is still indexed", teamUID)
}

func (env *ownerRefEnv) requireNoOwnership(tm team.Team) {
	env.t.Helper()
	require.Never(env.t, func() bool {
		return env.searchHits(tm.UID) > 0
	}, time.Second, 100*time.Millisecond, "team %s was indexed as a folder owner", tm.UID)
}

type legacyDeleteResult struct {
	code int
	body string
}

func deleteLegacyTeam(t *testing.T, helper *apis.K8sTestHelper, user apis.User, tm team.Team) legacyDeleteResult {
	t.Helper()
	rsp := apis.DoRequest(helper, apis.RequestParams{
		User:   user,
		Method: http.MethodDelete,
		Path:   fmt.Sprintf("/api/teams/%d", tm.ID),
	}, &map[string]any{})
	require.NotNil(t, rsp.Response)
	return legacyDeleteResult{code: rsp.Response.StatusCode, body: string(rsp.Body)}
}

func (env *ownerRefEnv) deleteIAM(user apis.User, tm team.Team) error {
	env.t.Helper()
	client := env.helper.GetResourceClient(apis.ResourceClientArgs{
		User: user,
		GVR: schema.GroupVersionResource{
			Group:    "iam.grafana.app",
			Version:  "v0alpha1",
			Resource: "teams",
		},
	})
	return client.Resource.Delete(context.Background(), tm.UID, metav1.DeleteOptions{})
}

func (env *ownerRefEnv) requireCannotDelete(user apis.User, tm team.Team) {
	env.t.Helper()
	res := deleteLegacyTeam(env.t, env.helper, user, tm)
	require.Equalf(env.t, http.StatusForbidden, res.code, "body %s", res.body)
}

func (env *ownerRefEnv) requireBlocked(tm team.Team) {
	env.t.Helper()
	res := deleteLegacyTeam(env.t, env.helper, env.helper.Org1.Admin, tm)
	require.Equalf(env.t, http.StatusConflict, res.code, "legacy team delete body: %s", res.body)
	require.Contains(env.t, strings.ToLower(res.body), "folder")
	if env.iamDelete {
		err := env.deleteIAM(env.helper.Org1.Admin, tm)
		require.Truef(env.t, apierrors.IsConflict(err), "IAM team delete got %v", err)
	}
}

func (env *ownerRefEnv) deleteTeam(user apis.User, tm team.Team) {
	env.t.Helper()
	res := deleteLegacyTeam(env.t, env.helper, user, tm)
	require.Equalf(env.t, http.StatusOK, res.code, "legacy team delete body: %s", res.body)
}
