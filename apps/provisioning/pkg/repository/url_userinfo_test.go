package repository

import (
	"context"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation/field"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
)

const (
	userinfoPlaceholderSecret = "placeholder-secret"
	userinfoURL               = "https://placeholder-user:" + userinfoPlaceholderSecret + "@example.com/org/repo.git"
	userinfoUserOnlyURL       = "https://placeholder-user@example.com/org/repo.git"
	userinfoStrippedURL       = "https://example.com/org/repo.git"
)

func TestRedactURLUserinfo(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty", in: "", want: ""},
		{name: "no userinfo", in: userinfoStrippedURL, want: userinfoStrippedURL},
		{name: "user and password", in: userinfoURL, want: userinfoStrippedURL},
		{name: "user only", in: userinfoUserOnlyURL, want: userinfoStrippedURL},
		{name: "http scheme", in: "http://placeholder-user:" + userinfoPlaceholderSecret + "@example.com/repo", want: "http://example.com/repo"},
		{name: "unparsable", in: "https://placeholder-user:" + userinfoPlaceholderSecret + "@exa mple.com/%zz", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, RedactURLUserinfo(tt.in))
		})
	}
}

func TestRedactRepositoryURLs(t *testing.T) {
	repo := &provisioning.Repository{
		Spec: provisioning.RepositorySpec{
			Git:              &provisioning.GitRepositoryConfig{URL: userinfoURL},
			GitHub:           &provisioning.GitHubRepositoryConfig{URL: userinfoURL},
			GitHubEnterprise: &provisioning.GitHubEnterpriseRepositoryConfig{URL: userinfoURL, ServerURL: userinfoURL},
			Bitbucket:        &provisioning.BitbucketRepositoryConfig{URL: userinfoURL},
			GitLab:           &provisioning.GitLabRepositoryConfig{URL: userinfoURL},
			Webhook:          &provisioning.WebhookConfig{BaseURL: userinfoURL},
		},
	}
	require.True(t, RedactRepositoryURLs(repo))
	for _, f := range repositoryURLFields(repo) {
		require.Equal(t, userinfoStrippedURL, *f.value, f.path.String())
	}
	require.False(t, RedactRepositoryURLs(repo), "already redacted")
}

func TestValidator_RejectsURLUserinfo(t *testing.T) {
	newRepo := func(spec provisioning.RepositorySpec) *provisioning.Repository {
		spec.Title = "Test Repo"
		return &provisioning.Repository{
			ObjectMeta: metav1.ObjectMeta{Name: "test-repo", Finalizers: []string{RemoveOrphanResourcesFinalizer}},
			Spec:       spec,
		}
	}
	tests := []struct {
		name  string
		repo  *provisioning.Repository
		field string
	}{
		{
			name:  "git url",
			repo:  newRepo(provisioning.RepositorySpec{Type: provisioning.GitRepositoryType, Git: &provisioning.GitRepositoryConfig{URL: userinfoURL}}),
			field: "spec.git.url",
		},
		{
			name:  "git url with user only",
			repo:  newRepo(provisioning.RepositorySpec{Type: provisioning.GitRepositoryType, Git: &provisioning.GitRepositoryConfig{URL: userinfoUserOnlyURL}}),
			field: "spec.git.url",
		},
		{
			name:  "github url",
			repo:  newRepo(provisioning.RepositorySpec{Type: provisioning.GitHubRepositoryType, GitHub: &provisioning.GitHubRepositoryConfig{URL: userinfoURL}}),
			field: "spec.github.url",
		},
		{
			name: "github enterprise server url",
			repo: newRepo(provisioning.RepositorySpec{Type: provisioning.GitHubEnterpriseRepositoryType, GitHubEnterprise: &provisioning.GitHubEnterpriseRepositoryConfig{
				URL: userinfoStrippedURL, ServerURL: userinfoURL,
			}}),
			field: "spec.githubEnterprise.serverUrl",
		},
	}

	mockFactory := NewMockFactory(t)
	mockFactory.EXPECT().Validate(mock.Anything, mock.Anything).Return(field.ErrorList{}).Maybe()
	validator := NewValidator(false, mockFactory)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := validator.Validate(context.Background(), tt.repo)
			require.Len(t, errs, 1)
			require.Equal(t, tt.field, errs[0].Field)
			require.NotContains(t, errs[0].Error(), userinfoPlaceholderSecret)
		})
	}

	t.Run("url without userinfo is not rejected for userinfo", func(t *testing.T) {
		repo := newRepo(provisioning.RepositorySpec{Type: provisioning.GitRepositoryType, Git: &provisioning.GitRepositoryConfig{URL: userinfoStrippedURL}})
		require.Empty(t, validateURLUserinfo(repo))
	})
}
