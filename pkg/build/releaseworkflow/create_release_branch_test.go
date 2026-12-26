package releaseworkflow

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const writerApp = "grafana-writer"

var commitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

type workflow struct {
	Jobs map[string]struct {
		Steps []step `yaml:"steps"`
	} `yaml:"jobs"`
}

type compositeAction struct {
	Runs struct {
		Steps []step `yaml:"steps"`
	} `yaml:"runs"`
}

type step struct {
	ID   string            `yaml:"id"`
	Name string            `yaml:"name"`
	Uses string            `yaml:"uses"`
	With map[string]string `yaml:"with"`
	Env  map[string]string `yaml:"env"`
}

func TestCreateReleaseBranchWriterJobsOnlyRunPinnedActions(t *testing.T) {
	root := repoRoot(t)
	wf := loadWorkflow(t, root)

	for job, tokenStep := range writerTokenJobs(t, root) {
		for _, s := range wf.Jobs[job].Steps {
			for _, uses := range remoteActions(t, root, s) {
				_, ref, _ := strings.Cut(uses, "@")
				if !commitSHA.MatchString(ref) {
					t.Errorf("job %s runs %s while holding the %s token from step %q; pin it to a full commit SHA", job, uses, writerApp, tokenStep)
				}
			}
		}
	}
}

func TestCreateReleaseBranchCheckoutDoesNotReceiveWriterToken(t *testing.T) {
	root := repoRoot(t)
	wf := loadWorkflow(t, root)

	for job, tokenStep := range writerTokenJobs(t, root) {
		tokenExpr := regexp.MustCompile(`steps\.` + regexp.QuoteMeta(tokenStep) + `\.outputs\.token\b`)
		for _, s := range wf.Jobs[job].Steps {
			if !strings.HasPrefix(s.Uses, "actions/checkout@") {
				continue
			}
			for key, value := range s.With {
				if tokenExpr.MatchString(value) {
					t.Errorf("job %s passes the %s token to checkout input %q", job, writerApp, key)
				}
			}
			for key, value := range s.Env {
				if tokenExpr.MatchString(value) {
					t.Errorf("job %s passes the %s token to checkout env %q", job, writerApp, key)
				}
			}
			if s.With["persist-credentials"] != "false" {
				t.Errorf("job %s checkout must set persist-credentials: false", job)
			}
		}
	}
}

// writerTokenJobs maps each job that mints a grafana-writer token to the id of the minting step.
func writerTokenJobs(t *testing.T, root string) map[string]string {
	t.Helper()
	jobs := map[string]string{}
	for name, job := range loadWorkflow(t, root).Jobs {
		for _, s := range job.Steps {
			if strings.Contains(s.Uses, "create-github-app-token") && s.With["github_app"] == writerApp {
				jobs[name] = s.ID
			}
		}
	}
	if len(jobs) == 0 {
		t.Fatalf("no job in create-release-branch.yml mints a %s token", writerApp)
	}
	return jobs
}

// remoteActions returns the repository actions a step runs, expanding local composite actions.
func remoteActions(t *testing.T, root string, s step) []string {
	t.Helper()
	switch {
	case s.Uses == "", strings.HasPrefix(s.Uses, "docker://"):
		return nil
	case strings.HasPrefix(s.Uses, "./"):
		raw, err := os.ReadFile(filepath.Join(root, s.Uses, "action.yml")) //nolint:gosec // G304: path comes from a local action in the repo workflow
		if err != nil {
			t.Fatalf("read local action %s: %v", s.Uses, err)
		}
		var action compositeAction
		if err := yaml.Unmarshal(raw, &action); err != nil {
			t.Fatalf("parse local action %s: %v", s.Uses, err)
		}
		var uses []string
		for _, inner := range action.Runs.Steps {
			uses = append(uses, remoteActions(t, root, inner)...)
		}
		return uses
	default:
		return []string{s.Uses}
	}
}

func loadWorkflow(t *testing.T, root string) workflow {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "create-release-branch.yml")) //nolint:gosec // G304: fixed path inside the repo
	if err != nil {
		t.Fatalf("read workflow: %v", err)
	}
	var wf workflow
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatalf("parse workflow: %v", err)
	}
	return wf
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate test file")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "..")
}
