package provisioning

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/grafana/nanogit"
	"github.com/grafana/nanogit/mocks"
	"github.com/grafana/nanogit/protocol"
	"github.com/grafana/nanogit/protocol/hash"
	"github.com/open-feature/go-sdk/openfeature"
	"github.com/open-feature/go-sdk/openfeature/memprovider"
	"github.com/stretchr/testify/require"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/client-go/dynamic"

	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioningapi "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	appjobs "github.com/grafana/grafana/apps/provisioning/pkg/jobs"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/delete"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/export"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/fixfoldermetadata"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/migrate"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/move"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
)

// The signed-in editor is Ada. A different person named in a caller-supplied
// Grafana-saved-by line must not be the identity that lands in the commit.
const (
	authenticSavedBy = "Grafana-saved-by: Ada Lovelace (ada)"
	forgedSavedBy    = "Grafana-saved-by: Eve Attacker"
	saveSubject      = "Save dashboard: Latency"
)

func TestFilesAPICommitAttributesSignedInUser(t *testing.T) {
	// provisioning.userAttribution defaults off. The git author stays the Grafana
	// bot, so the trailer is the only user identity operators see.
	require.NoError(t, openfeature.SetProviderAndWait(openfeature.NoopProvider{}))
	t.Cleanup(func() { _ = openfeature.SetProviderAndWait(openfeature.NoopProvider{}) })

	forgedWithSubject := saveSubject + "\n\n" + forgedSavedBy

	t.Run("put update", func(t *testing.T) {
		for _, message := range []string{
			forgedWithSubject,
			forgedSavedBy,
			saveSubject + "\n\ngrafana-saved-by: Eve Attacker",
			saveSubject + "\n" + forgedSavedBy + "\n\n" + "GRAFANA-SAVED-BY: Eve Attacker",
			saveSubject + "\n\n" + forgedSavedBy + "\r",
			saveSubject,
		} {
			t.Run(message, func(t *testing.T) {
				committed := commitFromFilesRequest(t, http.MethodPut, "dashboards/latency.json", url.Values{
					"message":    {message},
					"skipDryRun": {"true"},
				}, `{"kind":"Dashboard"}`)
				assertAuthenticSavedBy(t, committed)
				if strings.Contains(message, saveSubject) {
					require.Contains(t, committed, saveSubject)
				}
			})
		}
	})

	t.Run("post create", func(t *testing.T) {
		message := commitFromFilesRequest(t, http.MethodPost, "dashboards/latency.json", url.Values{
			"message":    {forgedWithSubject},
			"skipDryRun": {"true"},
		}, `{"kind":"Dashboard"}`)
		assertAuthenticSavedBy(t, message)
		require.Contains(t, message, saveSubject)
	})

	t.Run("delete file", func(t *testing.T) {
		message := commitFromFilesRequest(t, http.MethodDelete, "dashboards/latency.json", url.Values{
			"message":    {forgedWithSubject},
			"skipDryRun": {"true"},
		}, "")
		assertAuthenticSavedBy(t, message)
		require.Contains(t, message, saveSubject)
	})

	t.Run("post folder", func(t *testing.T) {
		message := commitFromFilesRequest(t, http.MethodPost, "team/", url.Values{
			"message": {forgedWithSubject},
		}, "")
		assertAuthenticSavedBy(t, message)
		require.Contains(t, message, saveSubject)
	})

	t.Run("move file", func(t *testing.T) {
		message := commitFromFilesRequest(t, http.MethodPost, "archive/latency.json", url.Values{
			"message":      {forgedWithSubject},
			"skipDryRun":   {"true"},
			"originalPath": {"dashboards/latency.json"},
		}, `{"kind":"Dashboard"}`)
		assertAuthenticSavedBy(t, message)
		require.Contains(t, message, saveSubject)
	})

	t.Run("move directory on another branch", func(t *testing.T) {
		message := commitFromFilesRequest(t, http.MethodPost, "archive/team/", url.Values{
			"message":      {forgedWithSubject},
			"ref":          {"feature-branch"},
			"originalPath": {"team/"},
		}, "")
		assertAuthenticSavedBy(t, message)
		require.Contains(t, message, saveSubject)
	})
}

func TestFilesAPICommitAttributesSignedInUserWhenAuthorFlagOn(t *testing.T) {
	// The git-author flag records the user on the commit object. The caller can
	// still plant a Grafana-saved-by line, and that line is what this checks.
	flag := featuremgmt.FlagProvisioningUserAttribution
	require.NoError(t, openfeature.SetProviderAndWait(memprovider.NewInMemoryProvider(map[string]memprovider.InMemoryFlag{
		flag: {Key: flag, DefaultVariant: "on", Variants: map[string]any{"on": true}},
	})))
	t.Cleanup(func() { _ = openfeature.SetProviderAndWait(openfeature.NoopProvider{}) })

	message := commitFromFilesRequest(t, http.MethodPut, "dashboards/latency.json", url.Values{
		"message":    {saveSubject + "\n\n" + forgedSavedBy},
		"skipDryRun": {"true"},
	}, `{"kind":"Dashboard"}`)
	assertAuthenticSavedBy(t, message)
	require.Contains(t, message, saveSubject)
}

func TestJobCommitsAttributeAdmittingUser(t *testing.T) {
	// Job workers run later, without the creating request's user on the context.
	// Admission is where that user is known. The flag that sets the git author
	// stays off, matching the default.
	forged := saveSubject + "\n\n" + forgedSavedBy

	t.Run("delete", func(t *testing.T) {
		repo, writer := newGitRepo(t)
		job := admitJob(t, provisioningapi.Job{
			Spec: provisioningapi.JobSpec{
				Action:  provisioningapi.JobActionDelete,
				Message: forged,
				Delete: &provisioningapi.DeleteJobOptions{
					Ref:   "main",
					Paths: []string{"dashboards/latency.json"},
				},
			},
		})
		worker := delete.NewWorker(nil, repository.WrapWithStageAndPushIfPossible, nil, jobs.JobMetrics{})
		require.NoError(t, worker.Process(context.Background(), repo, job, quietProgress{}))
		assertEveryCommit(t, writer, saveSubject)
	})

	t.Run("move", func(t *testing.T) {
		repo, writer := newGitRepo(t)
		job := admitJob(t, provisioningapi.Job{
			Spec: provisioningapi.JobSpec{
				Action:  provisioningapi.JobActionMove,
				Message: forged,
				Move: &provisioningapi.MoveJobOptions{
					Ref:        "main",
					Paths:      []string{"dashboards/latency.json"},
					TargetPath: "archive/",
				},
			},
		})
		worker := move.NewWorker(nil, repository.WrapWithStageAndPushIfPossible, nil, jobs.JobMetrics{})
		require.NoError(t, worker.Process(context.Background(), repo, job, quietProgress{}))
		assertEveryCommit(t, writer, saveSubject)
	})

	t.Run("fix folder metadata", func(t *testing.T) {
		repo, writer := newGitRepo(t)
		job := admitJob(t, provisioningapi.Job{
			Spec: provisioningapi.JobSpec{
				Action:            provisioningapi.JobActionFixFolderMetadata,
				Message:           forged,
				FixFolderMetadata: &provisioningapi.FixFolderMetadataJobOptions{},
			},
		})
		worker := fixfoldermetadata.NewWorker(staticClientFactory{})
		require.NoError(t, worker.Process(context.Background(), repo, job, quietProgress{}))
		assertEveryCommit(t, writer, saveSubject)
	})

	t.Run("export", func(t *testing.T) {
		enableExportFlag(t)
		repo, writer := newGitRepo(t)
		factory := &stashResourcesFactory{}
		worker := export.NewExportWorker(staticClientFactory{}, factory, nil, func(ctx context.Context, _ string, _ provisioningapi.ExportJobOptions, _ resources.ResourceClients, _ resources.RepositoryResources, _ jobs.JobProgressRecorder) error {
			return factory.rw.Create(ctx, "dashboards/latency.json", "feature-branch", []byte("{}\n"), "per-file")
		}, repository.WrapWithStageAndPushIfPossible, jobs.JobMetrics{})
		job := admitJob(t, provisioningapi.Job{
			Spec: provisioningapi.JobSpec{
				Action:  provisioningapi.JobActionPush,
				Message: forged,
				Push:    &provisioningapi.ExportJobOptions{Branch: "feature-branch"},
			},
		})
		require.NoError(t, worker.Process(context.Background(), repo, job, quietProgress{}))
		assertEveryCommit(t, writer, saveSubject)
	})

	t.Run("migrate", func(t *testing.T) {
		enableExportFlag(t)
		repo, writer := newGitRepo(t)
		factory := &stashResourcesFactory{}
		exportWorker := export.NewExportWorker(staticClientFactory{}, factory, nil, func(ctx context.Context, _ string, _ provisioningapi.ExportJobOptions, _ resources.ResourceClients, _ resources.RepositoryResources, _ jobs.JobProgressRecorder) error {
			return factory.rw.Create(ctx, "dashboards/latency.json", "feature-branch", []byte("{}\n"), "per-file")
		}, repository.WrapWithStageAndPushIfPossible, jobs.JobMetrics{})
		worker := migrate.NewMigrationWorker(migrate.NewUnifiedStorageMigrator(nil, exportWorker, nil))
		job := admitJob(t, provisioningapi.Job{
			Spec: provisioningapi.JobSpec{
				Action:  provisioningapi.JobActionMigrate,
				Message: forged,
				Migrate: &provisioningapi.MigrateJobOptions{
					Branch:               "feature-branch",
					SkipResourceDeletion: true,
				},
			},
		})
		require.NoError(t, worker.Process(context.Background(), repo, job, quietProgress{}))
		assertEveryCommit(t, writer, saveSubject)
	})
}

func enableExportFlag(t *testing.T) {
	t.Helper()
	flag := featuremgmt.FlagProvisioningExport
	require.NoError(t, openfeature.SetProviderAndWait(memprovider.NewInMemoryProvider(map[string]memprovider.InMemoryFlag{
		flag: {Key: flag, DefaultVariant: "on", Variants: map[string]any{"on": true}},
	})))
	t.Cleanup(func() { _ = openfeature.SetProviderAndWait(openfeature.NoopProvider{}) })
}

type stashResourcesFactory struct {
	rw repository.ReaderWriter
}

func (f *stashResourcesFactory) Client(_ context.Context, rw repository.ReaderWriter, _ ...resources.RepositoryResourcesOption) (resources.RepositoryResources, error) {
	f.rw = rw
	return nil, nil
}

func commitFromFilesRequest(t *testing.T, method, filePath string, query url.Values, body string) string {
	t.Helper()
	repo, writer := newGitRepo(t)
	connector := &filesConnector{
		getter:  &fakeRepoGetter{repo: repo},
		parsers: staticParserFactory{},
		clients: staticClientFactory{},
		access:  allowAccess{},
	}
	req := httptest.NewRequest(method, "/repo/files/"+filePath+"?"+query.Encode(), strings.NewReader(body))
	responder := &fakeResponder{}
	connector.handleRequest(editorContext(), "repo", req, responder, logging.DefaultLogger)
	require.NoError(t, responder.err)
	return assertEveryCommit(t, writer, "")
}

func assertEveryCommit(t *testing.T, writer *mocks.FakeStagedWriter, subject string) string {
	t.Helper()
	count := writer.CommitCallCount()
	require.Greater(t, count, 0, "git writer was not asked to commit")
	var last string
	for i := 0; i < count; i++ {
		_, message, author, committer := writer.CommitArgsForCall(i)
		last = commitObjectMessage(t, message, author, committer)
		assertAuthenticSavedBy(t, last)
		if subject != "" {
			require.Contains(t, last, subject)
		}
	}
	return last
}

func assertAuthenticSavedBy(t *testing.T, message string) {
	t.Helper()
	var trailers []string
	for _, line := range strings.Split(message, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(trimmed), "grafana-saved-by:") {
			trailers = append(trailers, trimmed)
		}
	}
	require.Equal(t, []string{authenticSavedBy}, trailers, "commit message:\n%s", message)
}

// commitObjectMessage applies the commit-object encoding nanogit v1.6.0 uses
// (protocol.PackfileCommit.Build writes the message after the header's blank line).
func commitObjectMessage(t *testing.T, message string, author nanogit.Author, committer nanogit.Committer) string {
	t.Helper()
	raw := (&protocol.PackfileCommit{
		Author:    gitIdentity(author.Name, author.Email, author.Time.Unix(), author.Time.Format("-0700")),
		Committer: gitIdentity(committer.Name, committer.Email, committer.Time.Unix(), committer.Time.Format("-0700")),
		Message:   message,
	}).Build()
	_, after, ok := bytes.Cut(raw, []byte("\n\n"))
	require.True(t, ok, "commit object has no message separator: %q", raw)
	require.Equal(t, message, string(after), "nanogit stores the commit message unchanged")
	return string(after)
}

func gitIdentity(name, email string, timestamp int64, timezone string) *protocol.Identity {
	return &protocol.Identity{Name: name, Email: email, Timestamp: timestamp, Timezone: timezone}
}

func editorContext() context.Context {
	return identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    7,
		UserUID:   "ada",
		OrgID:     1,
		OrgRole:   identity.RoleEditor,
		Login:     "ada",
		Name:      "Ada Lovelace",
		Email:     "ada@example.com",
		Namespace: "stacks-123",
	})
}

func admitJob(t *testing.T, job provisioningapi.Job) provisioningapi.Job {
	t.Helper()
	if job.Annotations == nil {
		job.Annotations = map[string]string{}
	}
	// A caller may also try to name the git author. Admission must not keep that.
	job.Annotations[appjobs.AnnoAuthor] = "Eve Attacker"
	job.Annotations[appjobs.AnnoAuthorEmail] = "eve@example.com"
	attrs := admission.NewAttributesRecord(
		&job, nil,
		schema.GroupVersionKind{},
		"stacks-123", "save-job",
		provisioningapi.JobResourceInfo.GroupVersionResource(),
		"", admission.Create, nil, false, nil,
	)
	mutator := appjobs.NewAdmissionMutator(func(context.Context) bool { return false })
	require.NoError(t, mutator.Mutate(editorContext(), attrs, nil))
	return job
}

func newGitRepo(t *testing.T) (git.GitRepository, *mocks.FakeStagedWriter) {
	t.Helper()
	cfg := &provisioningapi.Repository{
		Spec: provisioningapi.RepositorySpec{
			Title:     "Repo",
			Type:      provisioningapi.GitRepositoryType,
			Git:       &provisioningapi.GitRepositoryConfig{Branch: "main", URL: "http://git.example.com/owner/repo.git"},
			Sync:      provisioningapi.SyncOptions{Enabled: false},
			Workflows: []provisioningapi.Workflow{provisioningapi.WriteWorkflow, provisioningapi.BranchWorkflow},
		},
	}
	cfg.Name = "repo"
	cfg.Namespace = "stacks-123"
	repo, err := git.NewRepository(context.Background(), cfg, git.RepositoryConfig{
		URL:    "http://git.example.com/owner/repo.git",
		Branch: "main",
	}, nil, nil)
	require.NoError(t, err)

	refHash, err := hash.FromHex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	require.NoError(t, err)
	writer := &mocks.FakeStagedWriter{}
	writer.CreateBlobReturns(refHash, nil)
	writer.UpdateBlobReturns(refHash, nil)
	writer.DeleteBlobReturns(refHash, nil)
	writer.MoveBlobReturns(refHash, nil)
	writer.MoveTreeReturns(refHash, nil)
	writer.DeleteTreeReturns(refHash, nil)
	writer.PushReturns(nil)
	writer.CommitReturns(&nanogit.Commit{}, nil)

	client := &mocks.FakeClient{}
	client.GetRefReturns(nanogit.Ref{Name: "refs/heads/main", Hash: refHash}, nil)
	client.NewStagedWriterReturns(writer, nil)
	client.GetCommitReturns(&nanogit.Commit{Hash: refHash, Tree: refHash}, nil)
	client.GetBlobByPathReturns(&nanogit.Blob{Hash: refHash, Content: []byte("{\"kind\":\"Dashboard\"}\n")}, nil)
	client.GetFlatTreeReturns(&nanogit.FlatTree{Entries: []nanogit.FlatTreeEntry{{
		Path: "team",
		Name: "team",
		Type: protocol.ObjectTypeTree,
		Hash: refHash,
	}}}, nil)
	setNanogitClient(t, repo, client)
	return repo, writer
}

func setNanogitClient(t *testing.T, repo git.GitRepository, client nanogit.Client) {
	t.Helper()
	field := reflect.ValueOf(repo).Elem().FieldByName("client")
	require.True(t, field.IsValid(), "git repository has no client field")
	reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Set(reflect.ValueOf(client))
}

type staticParserFactory struct{}

func (staticParserFactory) GetParser(context.Context, repository.Reader) (resources.Parser, error) {
	return dashboardParser{}, nil
}

type dashboardParser struct{}

func (dashboardParser) Parse(_ context.Context, info *repository.FileInfo) (*resources.ParsedResource, error) {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "dashboard.grafana.app/v1",
		"kind":       "Dashboard",
		"metadata": map[string]any{
			"name":      "latency",
			"namespace": "stacks-123",
		},
		"spec": map[string]any{"title": "Latency"},
	}}
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return nil, err
	}
	return &resources.ParsedResource{
		Info:   info,
		Obj:    obj,
		Meta:   meta,
		Action: provisioningapi.ResourceActionUpdate,
	}, nil
}

type staticClientFactory struct{}

func (staticClientFactory) Clients(context.Context, string) (resources.ResourceClients, error) {
	return staticResourceClients{}, nil
}

type staticResourceClients struct {
	resources.ResourceClients
}

func (staticResourceClients) Folder(context.Context) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return nil, schema.GroupVersionKind{Group: "folder.grafana.app", Version: "v1beta1", Kind: "Folder"}, nil
}

// allowAccess satisfies the files connector. These tests reach the commit
// because an editor who can already write the file is the attacker. The
// access check is not what binds the name in the commit message.
type allowAccess struct{}

func (allowAccess) Check(context.Context, authlib.CheckRequest, string) error { return nil }
func (allowAccess) WithFallbackRole(identity.RoleType) auth.AccessChecker     { return allowAccess{} }

type quietProgress struct{}

func (quietProgress) Started() time.Time                                   { return time.Time{} }
func (quietProgress) Record(context.Context, jobs.JobResourceResult)       {}
func (quietProgress) RecordDryRun(context.Context, jobs.JobResourceResult) {}
func (quietProgress) ResetResults(bool)                                    {}
func (quietProgress) SetFinalMessage(context.Context, string)              {}
func (quietProgress) SetMessage(context.Context, string)                   {}
func (quietProgress) SetTotal(context.Context, int)                        {}
func (quietProgress) SetVariance(string)                                   {}
func (quietProgress) Variance() string                                     { return "" }
func (quietProgress) TooManyErrors() error                                 { return nil }
func (quietProgress) StrictMaxErrors(int)                                  {}
func (quietProgress) SetRefURLs(context.Context, *provisioningapi.RepositoryURLs) {
}
func (quietProgress) Complete(context.Context, error) provisioningapi.JobStatus {
	return provisioningapi.JobStatus{}
}
func (quietProgress) ResultReasons() []string                { return nil }
func (quietProgress) HasDirPathFailedCreation(string) bool   { return false }
func (quietProgress) HasDirPathFailedDeletion(string) bool   { return false }
func (quietProgress) HasChildPathFailedCreation(string) bool { return false }
func (quietProgress) HasChildPathFailedUpdate(string) bool   { return false }
