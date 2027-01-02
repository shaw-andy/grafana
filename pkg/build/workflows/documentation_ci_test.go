package workflows

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

var commitSHA = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

type workflow struct {
	Permissions any            `yaml:"permissions"`
	Jobs        map[string]job `yaml:"jobs"`
}

type job struct {
	Permissions any    `yaml:"permissions"`
	Steps       []step `yaml:"steps"`
}

type step struct {
	Uses string `yaml:"uses"`
}

func TestDocumentationCIPinsActionsThatReceivePullRequestWrite(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)
	body, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "..", ".github", "workflows", "documentation-ci.yml"))
	require.NoError(t, err)

	require.Empty(t, unpinnedActionsWithPullRequestWrite(t, body))
}

func TestUnpinnedActionsWithPullRequestWrite(t *testing.T) {
	const tmpl = `
permissions: {}
jobs:
  vale:
    permissions:
      contents: read
      pull-requests: PERMISSION
    steps:
      - uses: ./.github/actions/local
      - uses: grafana/writers-toolkit/vale-action@REF
`
	render := func(permission, ref string) []byte {
		return []byte(strings.NewReplacer("PERMISSION", permission, "REF", ref).Replace(tmpl))
	}

	t.Run("commit pin with write is allowed", func(t *testing.T) {
		require.Empty(t, unpinnedActionsWithPullRequestWrite(t, render("write", "67d43d461804a3413c2e11fd7899ff01e05b2563")))
	})

	t.Run("tag with read is allowed", func(t *testing.T) {
		require.Empty(t, unpinnedActionsWithPullRequestWrite(t, render("read", "vale-action/v2")))
	})

	t.Run("tag with write is reported", func(t *testing.T) {
		require.Equal(t,
			[]string{"vale: grafana/writers-toolkit/vale-action@vale-action/v2"},
			unpinnedActionsWithPullRequestWrite(t, render("write", "vale-action/v2")))
	})

	t.Run("short SHA with write is reported", func(t *testing.T) {
		require.Len(t, unpinnedActionsWithPullRequestWrite(t, render("write", "67d43d4")), 1)
	})

	t.Run("write inherited from workflow permissions is reported", func(t *testing.T) {
		body := []byte(`
permissions: write-all
jobs:
  vale:
    steps:
      - uses: grafana/writers-toolkit/vale-action@vale-action/v2
`)
		require.Len(t, unpinnedActionsWithPullRequestWrite(t, body), 1)
	})

	t.Run("missing permissions fall back to the default token and are reported", func(t *testing.T) {
		body := []byte(`
jobs:
  vale:
    steps:
      - uses: grafana/writers-toolkit/vale-action@vale-action/v2
`)
		require.Len(t, unpinnedActionsWithPullRequestWrite(t, body), 1)
	})
}

// unpinnedActionsWithPullRequestWrite lists remote actions referenced by a
// movable ref in jobs whose token can update pull requests. Actions read the
// job token through github.token even when it is not passed as an input, so
// only a full commit SHA keeps that token in reviewed code.
func unpinnedActionsWithPullRequestWrite(t *testing.T, body []byte) []string {
	t.Helper()
	var wf workflow
	require.NoError(t, yaml.Unmarshal(body, &wf))

	var found []string
	for name, j := range wf.Jobs {
		perms := j.Permissions
		if perms == nil {
			perms = wf.Permissions
		}
		if !grantsPullRequestWrite(perms) {
			continue
		}
		for _, s := range j.Steps {
			if s.Uses == "" || strings.HasPrefix(s.Uses, "./") || strings.HasPrefix(s.Uses, "docker://") {
				continue
			}
			_, ref, _ := strings.Cut(s.Uses, "@")
			if !commitSHA.MatchString(ref) {
				found = append(found, name+": "+s.Uses)
			}
		}
	}
	return found
}

func grantsPullRequestWrite(perms any) bool {
	switch p := perms.(type) {
	case nil:
		// Without a permissions block the job gets the repository default token, which can be writable.
		return true
	case string:
		return p == "write-all"
	case map[string]any:
		return p["pull-requests"] == "write"
	default:
		return false
	}
}
