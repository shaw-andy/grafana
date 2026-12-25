package issueopened

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

type workflow struct {
	Jobs map[string]workflowJob `yaml:"jobs"`
}

type workflowJob struct {
	If    string         `yaml:"if"`
	Steps []workflowStep `yaml:"steps"`
}

type workflowStep struct {
	Name string `yaml:"name"`
	Uses string `yaml:"uses"`
}

var commitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Jobs that load the auto-triager Vault secrets hand them, together with a
// GitHub App token, to other actions. A tag or branch can be moved to code
// that reads those values, so every action in such a job must be referenced
// by commit.
func TestIssueOpenedJobsWithVaultSecretsPinActionsToCommits(t *testing.T) {
	wf := loadIssueOpenedWorkflow(t)

	var checked []string
	for name, job := range wf.Jobs {
		if !loadsVaultSecrets(job) {
			continue
		}
		checked = append(checked, name)
		for _, step := range job.Steps {
			if step.Uses == "" || strings.HasPrefix(step.Uses, "./") {
				continue
			}
			_, ref, ok := strings.Cut(step.Uses, "@")
			require.True(t, ok, "job %q step %q: missing ref in %q", name, step.Name, step.Uses)
			require.Regexp(t, commitSHA, ref, "job %q step %q must pin %q to a commit SHA", name, step.Name, step.Uses)
		}
	}
	require.ElementsMatch(t, []string{"auto-triage", "backfill-triage"}, checked)
}

func TestIssueOpenedBackfillOnlyRunsOnManualDispatchInGrafanaRepo(t *testing.T) {
	wf := loadIssueOpenedWorkflow(t)

	list, ok := wf.Jobs["list-unlabeled-issues"]
	require.True(t, ok)
	require.Contains(t, list.If, "github.repository == 'grafana/grafana'")
	require.Contains(t, list.If, "github.event_name == 'workflow_dispatch'")
}

func loadsVaultSecrets(job workflowJob) bool {
	for _, step := range job.Steps {
		if strings.HasPrefix(step.Uses, "grafana/shared-workflows/actions/get-vault-secrets@") {
			return true
		}
	}
	return false
}

func loadIssueOpenedWorkflow(t *testing.T) workflow {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "workflows", "issue-opened.yml"))
	require.NoError(t, err)
	var wf workflow
	require.NoError(t, yaml.Unmarshal(body, &wf))
	return wf
}
