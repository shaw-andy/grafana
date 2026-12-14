package provisioning

import (
	"testing"

	"github.com/stretchr/testify/require"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
)

func TestRedactRepositoryURLsInObject(t *testing.T) {
	const (
		withUserinfo = "https://placeholder-user:placeholder-secret@example.com/org/repo.git"
		stripped     = "https://example.com/org/repo.git"
	)

	t.Run("single repository is copied before redaction", func(t *testing.T) {
		repo := &provisioning.Repository{Spec: provisioning.RepositorySpec{Git: &provisioning.GitRepositoryConfig{URL: withUserinfo}}}
		out := redactRepositoryURLsInObject(repo).(*provisioning.Repository)
		require.Equal(t, stripped, out.Spec.Git.URL)
		require.Equal(t, withUserinfo, repo.Spec.Git.URL, "the storage object must not be mutated")
	})

	t.Run("list items are copied before redaction", func(t *testing.T) {
		list := &provisioning.RepositoryList{Items: []provisioning.Repository{
			{Spec: provisioning.RepositorySpec{Git: &provisioning.GitRepositoryConfig{URL: stripped}}},
			{Spec: provisioning.RepositorySpec{GitHub: &provisioning.GitHubRepositoryConfig{URL: withUserinfo}}},
		}}
		out := redactRepositoryURLsInObject(list).(*provisioning.RepositoryList)
		require.Equal(t, stripped, out.Items[0].Spec.Git.URL)
		require.Equal(t, stripped, out.Items[1].Spec.GitHub.URL)
		require.Equal(t, withUserinfo, list.Items[1].Spec.GitHub.URL, "the storage object must not be mutated")
	})

	t.Run("objects without userinfo are returned as is", func(t *testing.T) {
		repo := &provisioning.Repository{Spec: provisioning.RepositorySpec{Git: &provisioning.GitRepositoryConfig{URL: stripped}}}
		require.Same(t, repo, redactRepositoryURLsInObject(repo))
	})
}
