package provisioning

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/logging"
	dashboard "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioningapi "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

func TestCheckQuota(t *testing.T) {
	tests := []struct {
		name       string
		conditions []metav1.Condition
		isCreate   bool
		expectErr  bool
	}{
		{
			name:       "no conditions allows create",
			conditions: nil,
			isCreate:   true,
			expectErr:  false,
		},
		{
			name:       "no conditions allows update",
			conditions: nil,
			isCreate:   false,
			expectErr:  false,
		},
		{
			name: "unlimited quota allows create",
			conditions: []metav1.Condition{
				{
					Type:   provisioningapi.ConditionTypeResourceQuota,
					Status: metav1.ConditionTrue,
					Reason: provisioningapi.ReasonQuotaUnlimited,
				},
			},
			isCreate:  true,
			expectErr: false,
		},
		{
			name: "unlimited quota allows update",
			conditions: []metav1.Condition{
				{
					Type:   provisioningapi.ConditionTypeResourceQuota,
					Status: metav1.ConditionTrue,
					Reason: provisioningapi.ReasonQuotaUnlimited,
				},
			},
			isCreate:  false,
			expectErr: false,
		},
		{
			name: "within quota allows create",
			conditions: []metav1.Condition{
				{
					Type:   provisioningapi.ConditionTypeResourceQuota,
					Status: metav1.ConditionTrue,
					Reason: provisioningapi.ReasonWithinQuota,
				},
			},
			isCreate:  true,
			expectErr: false,
		},
		{
			name: "within quota allows update",
			conditions: []metav1.Condition{
				{
					Type:   provisioningapi.ConditionTypeResourceQuota,
					Status: metav1.ConditionTrue,
					Reason: provisioningapi.ReasonWithinQuota,
				},
			},
			isCreate:  false,
			expectErr: false,
		},
		{
			name: "quota reached blocks create",
			conditions: []metav1.Condition{
				{
					Type:   provisioningapi.ConditionTypeResourceQuota,
					Status: metav1.ConditionTrue,
					Reason: provisioningapi.ReasonQuotaReached,
				},
			},
			isCreate:  true,
			expectErr: true,
		},
		{
			name: "quota reached allows update",
			conditions: []metav1.Condition{
				{
					Type:   provisioningapi.ConditionTypeResourceQuota,
					Status: metav1.ConditionTrue,
					Reason: provisioningapi.ReasonQuotaReached,
				},
			},
			isCreate:  false,
			expectErr: false,
		},
		{
			name: "quota exceeded blocks create",
			conditions: []metav1.Condition{
				{
					Type:   provisioningapi.ConditionTypeResourceQuota,
					Status: metav1.ConditionFalse,
					Reason: provisioningapi.ReasonQuotaExceeded,
				},
			},
			isCreate:  true,
			expectErr: true,
		},
		{
			name: "quota exceeded blocks update",
			conditions: []metav1.Condition{
				{
					Type:   provisioningapi.ConditionTypeResourceQuota,
					Status: metav1.ConditionFalse,
					Reason: provisioningapi.ReasonQuotaExceeded,
				},
			},
			isCreate:  false,
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := repository.NewMockRepository(t)
			repo.On("Config").Return(&provisioningapi.Repository{
				Status: provisioningapi.RepositoryStatus{
					Conditions: tt.conditions,
				},
			})

			err := checkQuota(repo, tt.isCreate)

			if tt.expectErr {
				require.Error(t, err)
				assert.True(t, apierrors.IsForbidden(err), "error should be Forbidden, got: %v", err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// A missing ref surfaces from the git layer as ErrRefNotFound wrapped by fmt.Errorf
// (a *fmt.wrapError, not an APIStatus). The directory-listing handler must unwrap it so
// the client gets a 404 instead of a 500 + UnhandledError log.
func TestHandleDirectoryListing_RefNotFoundMapsTo404(t *testing.T) {
	mockAccess := auth.NewMockAccessChecker(t)
	mockAccess.EXPECT().Check(mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()

	wrappedErr := fmt.Errorf("ref not found: %s: %w", "refs/heads/test-panel", repository.ErrRefNotFound)
	mockReadWriter := repository.NewMockReaderWriter(t)
	mockReadWriter.EXPECT().ReadTree(mock.Anything, "test-panel").Return([]repository.FileTreeEntry(nil), wrappedErr)

	connector := &filesConnector{access: mockAccess}
	responder := &fakeResponder{}

	connector.handleDirectoryListing(
		context.Background(),
		"test-repo",
		resources.DualWriteOptions{Path: "", Ref: "test-panel"},
		mockReadWriter,
		responder,
	)

	require.Error(t, responder.err)
	// The responder must receive a concrete *StatusError (an APIStatus), not a wrapped
	// error — the apiserver's ErrorToAPIStatus maps via a non-unwrapping type assertion,
	// so a wrapped error becomes 500 + UnhandledError. A deliberate type assertion (not
	// errors.As) is what mirrors that behavior here; errors.As would unwrap and pass even
	// for the wrapped error that causes the 500.
	//nolint:errorlint // intentional: assert the concrete type the responder receives, matching the apiserver's non-unwrapping mapping
	statusErr, ok := responder.err.(*apierrors.StatusError)
	require.True(t, ok, "responder must receive a *StatusError, got %T", responder.err)
	require.True(t, apierrors.IsNotFound(statusErr), "expected a 404 NotFound, got %#v", statusErr)
}

func TestHandleMethodRequest_FolderMetadataGuard(t *testing.T) {
	tests := []struct {
		name            string
		method          string
		path            string
		flagEnabled     bool
		expectForbidden bool
	}{
		{
			name:            "POST _folder.json flag on",
			method:          http.MethodPost,
			path:            "folder/_folder.json",
			flagEnabled:     true,
			expectForbidden: true,
		},
		{
			name:            "PUT _folder.json flag on",
			method:          http.MethodPut,
			path:            "folder/_folder.json",
			flagEnabled:     true,
			expectForbidden: true,
		},
		{
			name:            "DELETE _folder.json flag on",
			method:          http.MethodDelete,
			path:            "folder/_folder.json",
			flagEnabled:     true,
			expectForbidden: true,
		},
		{
			name:            "GET _folder.json flag on",
			method:          http.MethodGet,
			path:            "folder/_folder.json",
			flagEnabled:     true,
			expectForbidden: false,
		},
		{
			name:            "POST _folder.json flag off",
			method:          http.MethodPost,
			path:            "folder/_folder.json",
			flagEnabled:     false,
			expectForbidden: false,
		},
		{
			name:            "POST regular file flag on",
			method:          http.MethodPost,
			path:            "folder/dashboard.json",
			flagEnabled:     true,
			expectForbidden: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			connector := &filesConnector{folderMetadataEnabled: tc.flagEnabled}
			req := httptest.NewRequest(tc.method, "/", nil)
			opts := resources.DualWriteOptions{Path: tc.path}

			if tc.expectForbidden {
				_, err := connector.handleMethodRequest(context.Background(), req, opts, false, nil, nil, nil)
				require.Error(t, err)
				assert.True(t, apierrors.IsForbidden(err))
			} else {
				// Guard does not fire; code proceeds past it and panics on nil dualReadWriter.
				// This is intentional: we only test the guard logic here, not the downstream handlers.
				require.Panics(t, func() {
					//nolint:errcheck
					_, _ = connector.handleMethodRequest(context.Background(), req, opts, false, nil, nil, nil)
				}, "guard must not intercept; code should proceed past the guard")
			}
		})
	}
}

func TestHandlePut_DirectoryRouting(t *testing.T) {
	tests := []struct {
		name                   string
		path                   string
		isDir                  bool
		folderMetadataEnabled  bool
		expectMethodNotAllowed bool
	}{
		{
			name:                  "directory with flag on routes to folder metadata update",
			path:                  "myfolder/",
			isDir:                 true,
			folderMetadataEnabled: true,
		},
		{
			name:                   "directory with flag off returns method not supported",
			path:                   "myfolder/",
			isDir:                  true,
			folderMetadataEnabled:  false,
			expectMethodNotAllowed: true,
		},
		{
			name:                  "file path with flag on routes to normal update",
			path:                  "myfolder/dashboard.json",
			isDir:                 false,
			folderMetadataEnabled: true,
		},
		{
			name:                  "file path with flag off routes to normal update",
			path:                  "myfolder/dashboard.json",
			isDir:                 false,
			folderMetadataEnabled: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			connector := &filesConnector{folderMetadataEnabled: tc.folderMetadataEnabled}
			body := strings.NewReader(`{"spec":{"title":"Test"}}`)
			req := httptest.NewRequest(http.MethodPut, "/", body)
			opts := resources.DualWriteOptions{Path: tc.path}

			if tc.expectMethodNotAllowed {
				_, err := connector.handlePut(context.Background(), req, opts, tc.isDir, nil)
				require.Error(t, err)
				assert.True(t, apierrors.IsMethodNotSupported(err), "expected MethodNotSupported, got: %v", err)
				return
			}

			// Non-error cases proceed into the handler which dereferences the nil
			// dualReadWriter. The panic confirms the routing decision was correct.
			require.Panics(t, func() {
				//nolint:errcheck
				_, _ = connector.handlePut(context.Background(), req, opts, tc.isDir, nil)
			}, "should proceed past routing and panic on nil dualReadWriter")
		})
	}
}

func TestHandleMethodRequest_PutDirectoryRouting(t *testing.T) {
	t.Run("PUT to directory with flag on passes guard and reaches handlePut", func(t *testing.T) {
		connector := &filesConnector{folderMetadataEnabled: true}
		body := strings.NewReader(`{"spec":{"title":"Test"}}`)
		req := httptest.NewRequest(http.MethodPut, "/", body)
		opts := resources.DualWriteOptions{Path: "myfolder/"}

		require.Panics(t, func() {
			//nolint:errcheck
			_, _ = connector.handleMethodRequest(context.Background(), req, opts, true, nil, nil, nil)
		})
	})

	t.Run("PUT to directory with flag off returns method not supported", func(t *testing.T) {
		connector := &filesConnector{folderMetadataEnabled: false}
		body := strings.NewReader(`{"spec":{"title":"Test"}}`)
		req := httptest.NewRequest(http.MethodPut, "/", body)
		opts := resources.DualWriteOptions{Path: "myfolder/"}

		_, err := connector.handleMethodRequest(context.Background(), req, opts, true, nil, nil, nil)
		require.Error(t, err)
		assert.True(t, apierrors.IsMethodNotSupported(err))
	})

	t.Run("PUT to folder path without flag is method not supported", func(t *testing.T) {
		connector := &filesConnector{folderMetadataEnabled: false}
		body := strings.NewReader(`{"spec":{"title":"Test"}}`)
		req := httptest.NewRequest(http.MethodPut, "/", body)
		opts := resources.DualWriteOptions{Path: "nested/folder/"}

		_, err := connector.handlePut(context.Background(), req, opts, true, nil)
		require.Error(t, err)
		assert.True(t, apierrors.IsMethodNotSupported(err), "expected MethodNotSupported, got: %v", err)
	})
}

func TestParseRequestOptionsPathValidation(t *testing.T) {
	tests := []struct {
		name        string
		method      string
		path        string
		wantErr     bool
		errContains string
	}{
		{
			name:   "GET json file allowed",
			method: http.MethodGet,
			path:   "dashboard.json",
		},
		{
			name:   "GET yaml file allowed",
			method: http.MethodGet,
			path:   "dashboard.yaml",
		},
		{
			name:   "GET yml file allowed",
			method: http.MethodGet,
			path:   "dashboard.yml",
		},
		{
			name:   "GET markdown file allowed",
			method: http.MethodGet,
			path:   "README.md",
		},
		{
			name:   "GET nested markdown file allowed",
			method: http.MethodGet,
			path:   "folder/subfolder/README.md",
		},
		{
			name:        "GET txt file not allowed",
			method:      http.MethodGet,
			path:        "file.txt",
			wantErr:     true,
			errContains: "unsupported file extension",
		},
		{
			name:   "POST json file allowed",
			method: http.MethodPost,
			path:   "dashboard.json",
		},
		{
			name:        "POST markdown file not allowed",
			method:      http.MethodPost,
			path:        "README.md",
			wantErr:     true,
			errContains: "unsupported file extension",
		},
		{
			name:        "PUT markdown file not allowed",
			method:      http.MethodPut,
			path:        "README.md",
			wantErr:     true,
			errContains: "unsupported file extension",
		},
		{
			name:        "DELETE markdown file not allowed",
			method:      http.MethodDelete,
			path:        "README.md",
			wantErr:     true,
			errContains: "unsupported file extension",
		},
		{
			name:   "GET directory allowed",
			method: http.MethodGet,
			path:   "dashboards/",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockRepo := repository.NewMockRepository(t)
			mockRepo.On("Config").Return(&provisioningapi.Repository{
				Spec: provisioningapi.RepositorySpec{
					Title: "test-repo",
				},
			}).Maybe()

			connector := &filesConnector{}
			r := httptest.NewRequest(tt.method, "/test-repo/files/"+tt.path, nil)

			opts, err := connector.parseRequestOptions(r, "test-repo", mockRepo)

			if tt.wantErr {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.errContains)
			} else {
				require.NoError(t, err)
				require.Equal(t, tt.path, opts.Path)
			}
		})
	}
}

// TestParseRequestOptionsPathWithSpace verifies the /files endpoint accepts a
// path whose folder segment contains a space (e.g. a folder titled "My Group").
// The apiserver decodes %20 into r.URL.Path before we extract the file path, and
// IsSafe explicitly allows spaces, so the path is served as-is.
func TestParseRequestOptionsPathWithSpace(t *testing.T) {
	mockRepo := repository.NewMockRepository(t)
	mockRepo.On("Config").Return(&provisioningapi.Repository{
		Spec: provisioningapi.RepositorySpec{
			Title: "test-repo",
		},
	}).Maybe()

	connector := &filesConnector{}
	// The space is percent-encoded on the wire; the server decodes it into URL.Path.
	r := httptest.NewRequest(http.MethodGet, "/test-repo/files/My%20Group/dashboard.json", nil)

	opts, err := connector.parseRequestOptions(r, "test-repo", mockRepo)
	require.NoError(t, err)
	require.Equal(t, "My Group/dashboard.json", opts.Path)
}

func TestParseRequestOptionsRefValidation(t *testing.T) {
	tests := []struct {
		name    string
		ref     string
		wantErr bool
	}{
		{name: "empty ref is allowed", ref: ""},
		{name: "valid branch name", ref: "main"},
		{name: "valid branch with slash", ref: "feature/my-branch"},
		{name: "valid short commit SHA", ref: "abc1234"},
		{name: "valid full commit SHA", ref: "abcdef0123456789abcdef0123456789abcdef01"},
		{name: "invalid ref with semicolon", ref: "main; rm -rf /", wantErr: true},
		{name: "invalid ref with space", ref: "main branch", wantErr: true},
		{name: "invalid ref with backtick", ref: "main`whoami`", wantErr: true},
		{name: "invalid ref with double dots", ref: "feature/..bad", wantErr: true},
		{name: "invalid ref with newline", ref: "main\nfoo", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockRepo := repository.NewMockRepository(t)
			mockRepo.On("Config").Return(&provisioningapi.Repository{
				Spec: provisioningapi.RepositorySpec{
					Title: "test-repo",
				},
			}).Maybe()

			connector := &filesConnector{}
			r := httptest.NewRequest(http.MethodGet, "/test-repo/files/dashboard.json", nil)
			if tt.ref != "" {
				q := r.URL.Query()
				q.Set("ref", tt.ref)
				r.URL.RawQuery = q.Encode()
			}

			_, err := connector.parseRequestOptions(r, "test-repo", mockRepo)

			if tt.wantErr {
				require.Error(t, err)
				require.ErrorIs(t, err, repository.ErrInvalidRef)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestHandleGetRawFile(t *testing.T) {
	tests := []struct {
		name           string
		path           string
		fileContent    string
		readError      error
		wantErr        bool
		errContains    string
		expectedResult string
	}{
		{
			name:           "successful readme read",
			path:           "README.md",
			fileContent:    "# Hello World\n\nThis is a test.",
			expectedResult: "# Hello World\n\nThis is a test.",
		},
		{
			name:           "nested readme read",
			path:           "folder/README.md",
			fileContent:    "# Folder Readme",
			expectedResult: "# Folder Readme",
		},
		{
			name:        "file not found",
			path:        "README.md",
			readError:   repository.ErrFileNotFound,
			wantErr:     true,
			errContains: "not found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockReadWriter := repository.NewMockReaderWriter(t)
			mockAccess := auth.NewMockAccessChecker(t)
			mockAccess.EXPECT().Check(mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()

			repo := &provisioningapi.Repository{
				ObjectMeta: metav1.ObjectMeta{Name: "test-repo"},
				Spec: provisioningapi.RepositorySpec{
					Sync: provisioningapi.SyncOptions{Target: provisioningapi.SyncTargetTypeFolder},
				},
			}
			mockReadWriter.EXPECT().Config().Return(repo).Maybe()
			authorizer := resources.NewAuthorizer(repo, mockReadWriter, mockAccess, resources.NewMockResourceClients(t), false)

			if tt.readError != nil {
				mockReadWriter.EXPECT().Read(mock.Anything, tt.path, "").Return(nil, tt.readError)
			} else {
				mockReadWriter.EXPECT().Read(mock.Anything, tt.path, "").Return(&repository.FileInfo{
					Path: tt.path,
					Data: []byte(tt.fileContent),
					Ref:  "main",
					Hash: "abc123",
				}, nil)
			}

			connector := &filesConnector{access: mockAccess}

			opts := resources.DualWriteOptions{Path: tt.path}

			result, err := connector.handleGetRawFile(context.Background(), opts, mockReadWriter, authorizer)

			if tt.wantErr {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.errContains)
			} else {
				require.NoError(t, err)
				require.NotNil(t, result)
				require.Equal(t, tt.path, result.Path)

				content, ok := result.Resource.File.Object["content"]
				require.True(t, ok, "content field should exist")
				require.Equal(t, tt.expectedResult, content)
			}
		})
	}
}

func TestHandleGetRawFile_FolderScopedAuth(t *testing.T) {
	t.Run("denies the read when the user lacks folder read permission", func(t *testing.T) {
		mockReadWriter := repository.NewMockReaderWriter(t)
		mockAccess := auth.NewMockAccessChecker(t)

		repo := &provisioningapi.Repository{
			ObjectMeta: metav1.ObjectMeta{Name: "test-repo"},
			Spec: provisioningapi.RepositorySpec{
				Sync: provisioningapi.SyncOptions{Target: provisioningapi.SyncTargetTypeFolder},
			},
		}
		mockReadWriter.EXPECT().Config().Return(repo).Maybe()

		// Folder check is denied — readWriter.Read on the file must never be called.
		mockAccess.EXPECT().
			Check(mock.Anything, mock.Anything, mock.Anything).
			Return(apierrors.NewForbidden(provisioningapi.RepositoryResourceInfo.GroupResource(), "team-a", errors.New("denied")))

		authorizer := resources.NewAuthorizer(repo, mockReadWriter, mockAccess, resources.NewMockResourceClients(t), false)
		connector := &filesConnector{access: mockAccess}

		_, err := connector.handleGetRawFile(
			context.Background(),
			resources.DualWriteOptions{Path: "team-a/README.md"},
			mockReadWriter,
			authorizer,
		)

		require.Error(t, err)
		require.True(t, apierrors.IsForbidden(err), "expected Forbidden, got %v", err)
	})
}

func TestIsRawFileIntegration(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		expected bool
	}{
		{
			name:     "README.md is raw",
			path:     "README.md",
			expected: true,
		},
		{
			name:     "nested README.md is raw",
			path:     "folder/subfolder/README.md",
			expected: true,
		},
		{
			name:     "dashboard.json is not raw",
			path:     "dashboard.json",
			expected: false,
		},
		{
			name:     "dashboard.yaml is not raw",
			path:     "dashboard.yaml",
			expected: false,
		},
		{
			name:     "directory is not raw",
			path:     "folder/",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.expected, resources.IsRawFile(tt.path))
		})
	}
}

const (
	otherFolderUID  = "other-team-folder"
	otherManagerID  = "other-repo"
	savedDashName   = "team-dash"
	savedDashPath   = "restricted/team-dash.json"
	moveSourcePath  = "allowed/source.json"
	filesTestRepoID = "my-repo"
)

func TestFilesSave_AuthorizesStoredDashboardBeforeDryRun(t *testing.T) {
	unmanaged := storedTeamDashboard(otherFolderUID, "")
	managedByOther := storedTeamDashboard(otherFolderUID, otherManagerID)

	ops := []struct {
		name   string
		method string
		ref    string
		move   bool
		branch bool
	}{
		{name: "create", method: http.MethodPost},
		{name: "update", method: http.MethodPut},
		{name: "create on branch", method: http.MethodPost, ref: "feature-x", branch: true},
		{name: "move", method: http.MethodPost, move: true},
	}

	for _, op := range ops {
		t.Run(op.name, func(t *testing.T) {
			messages := make([]string, 0, 3)
			for _, stored := range []*unstructured.Unstructured{nil, unmanaged, managedByOther} {
				res := saveFile(t, saveFileRequest{method: op.method, ref: op.ref, move: op.move, branch: op.branch, stored: stored})

				require.Error(t, res.responder.err)
				require.True(t, apierrors.IsForbidden(res.responder.err), "expected Forbidden, got %v", res.responder.err)
				require.Empty(t, res.writes)
				msg := res.responder.err.Error()
				require.NotContains(t, msg, otherManagerID)
				require.NotContains(t, msg, otherFolderUID)
				require.NotContains(t, msg, "already exists")
				messages = append(messages, msg)
			}
			require.Equal(t, messages[0], messages[1], "free and unmanaged names must be indistinguishable")
			require.Equal(t, messages[0], messages[2], "free and foreign-managed names must be indistinguishable")
		})
	}

	t.Run("destination allowed but stored dashboard folder denied", func(t *testing.T) {
		for _, stored := range []*unstructured.Unstructured{unmanaged, managedByOther} {
			res := saveFile(t, saveFileRequest{method: http.MethodPost, stored: stored, allowDestination: true})

			require.True(t, apierrors.IsForbidden(res.responder.err), "expected Forbidden, got %v", res.responder.err)
			require.Empty(t, res.writes)
			require.NotContains(t, res.responder.err.Error(), otherManagerID)
			require.NotContains(t, res.responder.err.Error(), "not managed")
		}
	})

	t.Run("stored dashboard is looked up once and that object is written", func(t *testing.T) {
		destFolder := resources.ParseFolder("restricted", filesTestRepoID).ID
		res := saveFile(t, saveFileRequest{
			method:           http.MethodPost,
			stored:           storedTeamDashboard(destFolder, filesTestRepoID),
			later:            managedByOther,
			allowDestination: true,
			syncDisabled:     true,
		})

		require.NoError(t, res.responder.err)
		require.Equal(t, 1, res.client.gets)
		require.Equal(t, []string{"create:" + savedDashPath}, res.writes)
	})

	t.Run("repository without write workflow does not look the name up", func(t *testing.T) {
		res := saveFile(t, saveFileRequest{method: http.MethodPost, stored: managedByOther, readOnly: true})

		require.Error(t, res.responder.err)
		require.Empty(t, res.writes)
		require.Zero(t, res.client.gets)
	})
}

type saveFileRequest struct {
	method           string
	ref              string
	move             bool
	branch           bool
	readOnly         bool
	allowDestination bool
	syncDisabled     bool
	// stored is what the first provisioning-identity lookup of savedDashName
	// returns (nil means the name is free); later is returned by any lookup after it.
	stored *unstructured.Unstructured
	later  *unstructured.Unstructured
}

type saveFileResult struct {
	responder *fakeResponder
	client    *dashboardLookupClient
	writes    []string
}

func saveFile(t *testing.T, req saveFileRequest) saveFileResult {
	t.Helper()

	cfg := &provisioningapi.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: filesTestRepoID, Namespace: "default"},
		Spec: provisioningapi.RepositorySpec{
			Type:      provisioningapi.LocalRepositoryType,
			Workflows: []provisioningapi.Workflow{provisioningapi.WriteWorkflow},
			Sync:      provisioningapi.SyncOptions{Target: provisioningapi.SyncTargetTypeFolder, Enabled: !req.syncDisabled},
		},
	}
	if req.branch {
		cfg.Spec.Type = provisioningapi.GitHubRepositoryType
		cfg.Spec.Workflows = []provisioningapi.Workflow{provisioningapi.BranchWorkflow}
		cfg.Spec.GitHub = &provisioningapi.GitHubRepositoryConfig{Branch: "main"}
	}
	if req.readOnly {
		cfg.Spec.Workflows = nil
	}

	var writes []string
	rw := repository.NewMockReaderWriter(t)
	rw.EXPECT().Config().Return(cfg).Maybe()
	rw.EXPECT().Read(mock.Anything, moveSourcePath, "").
		Return(&repository.FileInfo{Path: moveSourcePath, Data: []byte(dashboardYAML("source-dash"))}, nil).Maybe()
	rw.EXPECT().Create(mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, path, _ string, _ []byte, _ string) error {
			writes = append(writes, "create:"+path)
			return nil
		}).Maybe()
	rw.EXPECT().Update(mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, path, _ string, _ []byte, _ string) error {
			writes = append(writes, "update:"+path)
			return nil
		}).Maybe()
	rw.EXPECT().Delete(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, path, _, _ string) error {
			writes = append(writes, "delete:"+path)
			return nil
		}).Maybe()
	rw.EXPECT().Move(mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, from, to, _, _ string) error {
			writes = append(writes, "move:"+from+"->"+to)
			return nil
		}).Maybe()

	client := &dashboardLookupClient{stored: req.stored, later: req.later}
	clients := resources.NewMockResourceClients(t)
	clients.EXPECT().ForKind(mock.Anything, mock.Anything).
		Return(client, dashboard.DashboardResourceInfo.GroupVersionResource(), nil).Maybe()
	clients.EXPECT().SupportedResources().Return(resources.SupportedProvisioningResources).Maybe()
	clients.EXPECT().Folder(mock.Anything).Return(client, resources.FolderKind, nil).Maybe()
	factory := resources.NewMockClientFactory(t)
	factory.EXPECT().Clients(mock.Anything, "default").Return(clients, nil).Maybe()

	destFolder := resources.ParseFolder("restricted", filesTestRepoID).ID
	sourceFolder := resources.ParseFolder("allowed", filesTestRepoID).ID
	access := auth.NewMockAccessChecker(t)
	access.EXPECT().Check(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, check authlib.CheckRequest, folder string) error {
			if folder == sourceFolder || (req.allowDestination && folder == destFolder) {
				return nil
			}
			return apierrors.NewForbidden(schema.GroupResource{Group: check.Group, Resource: check.Resource}, check.Name, errors.New("permission denied"))
		}).Maybe()

	connector := NewFilesConnector(&fakeRepoGetter{repo: rw}, resources.NewParserFactory(factory, false), factory, access, false, 0)

	target := "/" + filesTestRepoID + "/files/" + savedDashPath + "?"
	if req.ref != "" {
		target += "ref=" + req.ref + "&"
	}
	if req.move {
		target += "originalPath=" + moveSourcePath
	}
	httpReq := httptest.NewRequest(req.method, target, strings.NewReader(dashboardYAML(savedDashName)))
	httpReq = httpReq.WithContext(identity.WithRequester(httpReq.Context(), &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserUID:   "viewer",
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: "default",
	}))

	responder := &fakeResponder{}
	connector.handleRequest(httpReq.Context(), filesTestRepoID, httpReq, responder, logging.DefaultLogger)
	return saveFileResult{responder: responder, client: client, writes: writes}
}

func dashboardYAML(name string) string {
	return "apiVersion: dashboard.grafana.app/v0alpha1\nkind: Dashboard\nmetadata:\n  name: " + name + "\nspec:\n  title: Test\n"
}

func storedTeamDashboard(folder, manager string) *unstructured.Unstructured {
	annotations := map[string]any{utils.AnnoKeyFolder: folder}
	if manager != "" {
		annotations[utils.AnnoKeyManagerKind] = string(utils.ManagerKindRepo)
		annotations[utils.AnnoKeyManagerIdentity] = manager
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": dashboard.APIVERSION,
		"kind":       "Dashboard",
		"metadata":   map[string]any{"name": savedDashName, "namespace": "default", "annotations": annotations},
		"spec":       map[string]any{"title": "Stored"},
	}}
}

// dashboardLookupClient serves savedDashName only to the provisioning identity,
// which can read every dashboard; requests for any other name get NotFound.
type dashboardLookupClient struct {
	dynamic.ResourceInterface
	stored *unstructured.Unstructured
	later  *unstructured.Unstructured
	gets   int
}

func (c *dashboardLookupClient) Get(ctx context.Context, name string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	c.gets++
	requester, err := identity.GetRequester(ctx)
	if err != nil || !identity.IsProvisioningServiceIdentity(requester) || name != savedDashName {
		return nil, apierrors.NewNotFound(dashboard.DashboardResourceInfo.GroupResource(), name)
	}
	obj := c.stored
	if c.gets > 1 && c.later != nil {
		obj = c.later
	}
	if obj == nil {
		return nil, apierrors.NewNotFound(dashboard.DashboardResourceInfo.GroupResource(), name)
	}
	return obj.DeepCopy(), nil
}

func (c *dashboardLookupClient) Create(_ context.Context, obj *unstructured.Unstructured, _ metav1.CreateOptions, _ ...string) (*unstructured.Unstructured, error) {
	return obj.DeepCopy(), nil
}

func (c *dashboardLookupClient) Update(_ context.Context, obj *unstructured.Unstructured, _ metav1.UpdateOptions, _ ...string) (*unstructured.Unstructured, error) {
	return obj.DeepCopy(), nil
}
