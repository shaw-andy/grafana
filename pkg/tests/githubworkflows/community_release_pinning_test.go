package githubworkflows_test

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

var fullCommitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Every action in a job that handles the forum bot key must be a local action
// or pinned to a full commit SHA, so that updating a branch or tag in the
// action's repository cannot change the code that receives the key.
func TestCommunityReleaseForumKeyActionsArePinned(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test file")
	}
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", ".github", "workflows", "community-release.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var doc struct {
		Jobs map[string]struct {
			Steps []struct {
				Uses string         `yaml:"uses"`
				With map[string]any `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}

	checked := 0
	for jobName, job := range doc.Jobs {
		if !strings.Contains(string(mustMarshal(t, job.Steps)), "GRAFANABOT_FORUM_KEY") {
			continue
		}
		for _, step := range job.Steps {
			uses := strings.TrimSpace(step.Uses)
			if uses == "" || strings.HasPrefix(uses, "./") {
				continue
			}
			checked++
			at := strings.LastIndex(uses, "@")
			if at < 0 || !fullCommitSHA.MatchString(uses[at+1:]) {
				t.Errorf("job %q: %s is not pinned to a full commit SHA", jobName, uses)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no remote actions found in a job that handles GRAFANABOT_FORUM_KEY")
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	out, err := yaml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
