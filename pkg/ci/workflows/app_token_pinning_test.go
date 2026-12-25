package workflows

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

type workflow struct {
	Jobs map[string]struct {
		Steps []step `yaml:"steps"`
	} `yaml:"jobs"`
}

type step struct {
	ID   string            `yaml:"id"`
	Uses string            `yaml:"uses"`
	With map[string]string `yaml:"with"`
	Env  map[string]string `yaml:"env"`
}

var fullCommitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// A GitHub App installation token must only be handed to actions pinned to a
// full commit SHA. A branch or tag ref is resolved when the job runs, so a
// later push to that ref would run with the token.
func TestAppTokenOnlyPassedToPinnedActions(t *testing.T) {
	tests := []struct {
		workflow string
		job      string
	}{
		{workflow: "issue-opened.yml", job: "main"},
	}

	for _, tt := range tests {
		t.Run(tt.workflow+"/"+tt.job, func(t *testing.T) {
			wf := loadWorkflow(t, tt.workflow)
			job, ok := wf.Jobs[tt.job]
			require.True(t, ok, "job %q not found", tt.job)

			tokenRefs := appTokenOutputs(job.Steps)
			require.NotEmpty(t, tokenRefs, "job %q no longer creates a GitHub App token", tt.job)

			for _, s := range job.Steps {
				if !isRemoteAction(s.Uses) || !receivesAny(s, tokenRefs) {
					continue
				}
				_, ref, _ := strings.Cut(s.Uses, "@")
				require.Regexp(t, fullCommitSHA, ref, "%s receives a GitHub App token but is not pinned to a commit SHA", s.Uses)
			}
		})
	}
}

func TestAppTokenOutputsDetectsUnpinnedConsumer(t *testing.T) {
	steps := []step{
		{ID: "token", Uses: "grafana/shared-workflows/actions/create-github-app-token@46f48da11e78ebdba7a8747ae456b11062fac83e"},
		{Uses: "grafana/grafana-github-actions/commands@main", With: map[string]string{"token": "${{ steps.token.outputs.token }}"}},
		{Uses: "./.github/actions/local", With: map[string]string{"token": "${{ steps.token.outputs.token }}"}},
		{Uses: "actions/checkout@main"},
		{Uses: "grafana/grafana-github-actions/commands@main", Env: map[string]string{"GH_TOKEN": "${{ steps['token'].outputs.token }}"}},
	}

	refs := appTokenOutputs(steps)
	require.Equal(t, []string{"steps.token.outputs.token"}, refs)
	require.True(t, isRemoteAction(steps[1].Uses) && receivesAny(steps[1], refs))
	require.False(t, isRemoteAction(steps[2].Uses))
	require.False(t, receivesAny(steps[3], refs))
	require.True(t, receivesAny(steps[4], refs))
}

func appTokenOutputs(steps []step) []string {
	var refs []string
	for _, s := range steps {
		if s.ID != "" && strings.Contains(s.Uses, "/create-github-app-token@") {
			refs = append(refs, "steps."+s.ID+".outputs.token")
		}
	}
	return refs
}

func isRemoteAction(uses string) bool {
	return uses != "" && !strings.HasPrefix(uses, "./") && !strings.HasPrefix(uses, "docker://")
}

// expressionNormalizer rewrites property dereferences like steps['id'] to steps.id.
var expressionNormalizer = strings.NewReplacer(" ", "", "['", ".", "']", "", `["`, ".", `"]`, "")

func receivesAny(s step, refs []string) bool {
	for _, values := range []map[string]string{s.With, s.Env} {
		for _, v := range values {
			v = expressionNormalizer.Replace(v)
			for _, ref := range refs {
				if strings.Contains(v, ref) {
					return true
				}
			}
		}
	}
	return false
}

func loadWorkflow(t *testing.T, name string) workflow {
	t.Helper()
	raw, err := fs.ReadFile(os.DirFS("../../../.github/workflows"), name)
	require.NoError(t, err)

	var wf workflow
	require.NoError(t, yaml.Unmarshal(raw, &wf))
	return wf
}
