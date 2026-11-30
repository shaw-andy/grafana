package rejectghsecrets

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// These tests run the "Grep for secrets accesses" step from
// .github/workflows/reject-gh-secrets.yml. The workflow does not set a shell,
// so the step is executed the way GitHub runs an unspecified Linux shell:
// bash -e, without pipefail. Each case is the repository's workflow files plus
// one added workflow. A rejection is a non-zero status from that step.

func TestRejectGitHubSecrets(t *testing.T) {
	script := grepStepScript(t)

	cases := []struct {
		name   string
		file   string
		body   string
		reject bool
	}{
		{
			name:   "clean_tree_passes",
			reject: false,
		},
		{
			name:   "dot_form_rejected",
			file:   "zz-added.yml",
			body:   workflow("LEAK: ${{ secrets.SOME_SECRET }}"),
			reject: true,
		},
		{
			name:   "dot_form_with_other_token_text_rejected",
			file:   "zz-added.yml",
			body:   workflow("LEAK: ${{ secrets.NOT_THE_GITHUB_TOKEN }}"),
			reject: true,
		},
		{
			name:   "bracket_single_quote_rejected",
			file:   "zz-added.yml",
			body:   workflow("LEAK: ${{ secrets['SOME_SECRET'] }}"),
			reject: true,
		},
		{
			name:   "bracket_beside_workflow_token_rejected",
			file:   "zz-added.yml",
			body:   workflow("LEAK: ${{ secrets['SOME_SECRET'] }}${{ secrets.GITHUB_TOKEN }}"),
			reject: true,
		},
		{
			name:   "same_line_as_workflow_token_rejected",
			file:   "zz-added.yml",
			body:   workflow("LEAK: ${{ secrets.SOME_SECRET }}${{ secrets.GITHUB_TOKEN }}"),
			reject: true,
		},
		{
			name:   "token_name_prefix_rejected",
			file:   "zz-added.yml",
			body:   workflow("LEAK: ${{ secrets.GITHUB_TOKEN_BACKUP }}"),
			reject: true,
		},
		{
			name: "dot_form_split_across_lines_rejected",
			file: "zz-added.yml",
			body: workflow(`LEAK: ${{
            secrets.SOME_SECRET }}`),
			reject: true,
		},
		{
			name: "bracket_form_split_across_lines_rejected",
			file: "zz-added.yml",
			body: workflow(`LEAK: |-
            ${{ secrets[
              'SOME_SECRET'
            ] }}`),
			reject: true,
		},
		{
			name:   "yaml_extension_dot_form_rejected",
			file:   "zz-added.yaml",
			body:   workflow("LEAK: ${{ secrets.SOME_SECRET }}"),
			reject: true,
		},
		{
			name:   "tojson_secrets_rejected",
			file:   "zz-added.yml",
			body:   workflow("LEAK: ${{ toJSON(secrets) }}"),
			reject: true,
		},
		{
			name:   "computed_index_rejected",
			file:   "zz-added.yml",
			body:   workflow("LEAK: ${{ secrets[format('{0}', 'SOME_SECRET')] }}"),
			reject: true,
		},
		{
			name:   "workflow_token_only_allowed",
			file:   "zz-added.yml",
			body:   workflow("TOKEN: ${{ secrets.GITHUB_TOKEN }}"),
			reject: false,
		},
		{
			name:   "workflow_token_bracket_allowed",
			file:   "zz-added.yml",
			body:   workflow("TOKEN: ${{ secrets['GITHUB_TOKEN'] }}"),
			reject: false,
		},
		{
			name:   "nolint_same_line_allowed",
			file:   "zz-added.yml",
			body:   workflow("LEAK: ${{ secrets.SOME_SECRET }} # nolint:reject-gh-secrets"),
			reject: false,
		},
		{
			name:   "nolint_bracket_same_line_allowed",
			file:   "zz-added.yml",
			body:   workflow("LEAK: ${{ secrets['SOME_SECRET'] }} # nolint:reject-gh-secrets"),
			reject: false,
		},
		{
			name: "nolint_other_line_rejected",
			file: "zz-added.yml",
			body: workflow(`# nolint:reject-gh-secrets
          LEAK: ${{ secrets.SOME_SECRET }}`),
			reject: true,
		},
		{
			name: "nolint_does_not_cover_next_secret",
			file: "zz-added.yml",
			body: workflow(`ALLOWED: ${{ secrets.SOME_SECRET }} # nolint:reject-gh-secrets
          LEAK: ${{ secrets.OTHER_SECRET }}`),
			reject: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			extra := map[string]string{}
			if tc.file != "" {
				extra[tc.file] = tc.body
			}
			status, output := runCheck(t, script, extra)
			rejected := status != 0
			if rejected != tc.reject {
				t.Fatalf("reject=%v, got status %d\n%s", tc.reject, status, output)
			}
		})
	}
}

func workflow(envBody string) string {
	return "name: added\non:\n  push:\n    branches: [main]\npermissions: {}\njobs:\n  read:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          " + envBody + "\n        run: echo placeholder\n"
}

func grepStepScript(t *testing.T) string {
	t.Helper()
	path := filepath.Join(repoRoot(t), ".github", "workflows", "reject-gh-secrets.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	jobs, _ := doc["jobs"].(map[string]any)
	job, _ := jobs["reject-gh-secrets"].(map[string]any)
	steps, _ := job["steps"].([]any)
	for _, raw := range steps {
		step, _ := raw.(map[string]any)
		if step["name"] != "Grep for secrets accesses" {
			continue
		}
		script, _ := step["run"].(string)
		if strings.TrimSpace(script) == "" {
			t.Fatal("grep step has an empty run script")
		}
		return script
	}
	t.Fatal("workflow is missing the Grep for secrets accesses step")
	return ""
}

func runCheck(t *testing.T, script string, extra map[string]string) (int, string) {
	t.Helper()
	root := t.TempDir()
	dest := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(repoRoot(t), ".github", "workflows")
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
			continue
		}
		contents, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dest, name), contents, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range extra {
		if err := os.WriteFile(filepath.Join(dest, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cmd := exec.Command("bash", "-e", "-c", script)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), string(out)
	}
	t.Fatal(err)
	return -1, string(out)
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test file")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}
