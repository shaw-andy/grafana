package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	stepStart          = regexp.MustCompile(`^(\s*)- `)
	pullRequestTrigger = regexp.MustCompile(`(?m)^  pull_request:|^on:.*\bpull_request\b[^_]`)
)

type workflowStep struct {
	text string
}

func (s workflowStep) has(sub string) bool { return strings.Contains(s.text, sub) }

// jobSteps splits every `steps:` list in a workflow into its step blocks.
func jobSteps(raw string) [][]workflowStep {
	lines := strings.Split(raw, "\n")
	var jobs [][]workflowStep
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed != "steps:" {
			continue
		}
		base := len(lines[i]) - len(strings.TrimLeft(lines[i], " "))
		var steps []workflowStep
		stepIndent := -1
		j := i + 1
		for ; j < len(lines); j++ {
			l := lines[j]
			if strings.TrimSpace(l) == "" {
				continue
			}
			ind := len(l) - len(strings.TrimLeft(l, " "))
			isStep := stepStart.MatchString(l)
			if ind < base || (ind == base && !isStep && !strings.HasPrefix(strings.TrimSpace(l), "#")) {
				break
			}
			if isStep && (stepIndent == -1 || ind == stepIndent) {
				stepIndent = ind
				steps = append(steps, workflowStep{text: l + "\n"})
				continue
			}
			if len(steps) > 0 {
				steps[len(steps)-1].text += l + "\n"
			}
		}
		jobs = append(jobs, steps)
		i = j - 1
	}
	return jobs
}

func readWorkflows(t *testing.T) map[string]string {
	t.Helper()
	root := repoRootForIsolation(t)
	dir := filepath.Join(root, ".github", "workflows")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		if e.IsDir() || !(strings.HasSuffix(e.Name(), ".yml") || strings.HasSuffix(e.Name(), ".yaml")) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = string(b)
	}
	return out
}

func repoRootForIsolation(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, ".github", "workflows")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("repository root not found")
		}
		dir = parent
	}
}

// In pull_request jobs that mint an app installation token, a pull request
// must not be able to run code before or while the token is in use: no
// workspace action from the pull request may run before the token step, and
// any workspace action that receives the token must be loaded from a checkout
// of the base commit.
func TestPullRequestJobsKeepAppTokenAwayFromPullRequestCode(t *testing.T) {
	checked := 0
	for name, raw := range readWorkflows(t) {
		if !pullRequestTrigger.MatchString(raw) || !strings.Contains(raw, "create-github-app-token") {
			continue
		}
		for _, steps := range jobSteps(raw) {
			tokenAt := -1
			for i, s := range steps {
				if s.has("create-github-app-token") {
					tokenAt = i
					break
				}
			}
			if tokenAt < 0 {
				continue
			}
			trustedCheckout := false
			for i, s := range steps {
				uses := ""
				for _, l := range strings.Split(s.text, "\n") {
					l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "- "))
					if strings.HasPrefix(l, "uses:") {
						uses = strings.TrimSpace(strings.TrimPrefix(l, "uses:"))
					}
				}
				if strings.HasPrefix(uses, "actions/checkout@") && s.has("github.event.pull_request.base.sha") && s.has("path: .trusted-actions") {
					trustedCheckout = true
				}
				if !strings.HasPrefix(uses, "./") {
					continue
				}
				if i < tokenAt {
					t.Errorf("%s: workspace action %s runs before the app token is minted", name, uses)
				}
				if s.has(".outputs.token") {
					checked++
					if !strings.HasPrefix(uses, "./.trusted-actions/") || !trustedCheckout {
						t.Errorf("%s: workspace action %s receives the app token but is not loaded from the base commit", name, uses)
					}
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("expected at least one token-bearing workspace action")
	}
}

// The module-owner reviewer job must run modowners from the base commit, never
// the pull request's copy, while the automation token is in its environment.
func TestModownersReviewerRunsBaseCommitProgram(t *testing.T) {
	raw := readWorkflows(t)["modowners-reviewers.yml"]
	for _, steps := range jobSteps(raw) {
		for _, s := range steps {
			if strings.HasPrefix(strings.TrimSpace(strings.SplitN(s.text, "\n", 2)[0]), "- uses: ./") || s.has("uses: ./") {
				t.Errorf("reviewer job loads a workspace action from the pull request:\n%s", s.text)
			}
			if !s.has("GH_TOKEN") {
				continue
			}
			for _, l := range strings.Split(s.text, "\n") {
				if strings.Contains(l, "scripts/modowners") && !strings.Contains(l, "_modowners_base/scripts/modowners") {
					t.Errorf("token-bearing step runs the pull request's modowners: %s", strings.TrimSpace(l))
				}
			}
		}
	}
}

// setup-enterprise must not leave the token in the clone's git config or in
// the environment of the step that runs build.sh against the pull request.
func TestSetupEnterpriseScopesToken(t *testing.T) {
	root := repoRootForIsolation(t)
	b, err := os.ReadFile(filepath.Join(root, ".github", "actions", "setup-enterprise", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range jobSteps(string(b)) {
		for _, st := range s {
			if st.has("x-access-token:${") || st.has("@github.com/grafana/grafana-enterprise") {
				t.Errorf("token is embedded in the clone URL:\n%s", st.text)
			}
			if st.has("inputs.token") && st.has("build.sh") {
				t.Errorf("build.sh runs in the step that holds the token:\n%s", st.text)
			}
		}
	}
}
