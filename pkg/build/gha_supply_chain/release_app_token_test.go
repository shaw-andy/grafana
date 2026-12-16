package gha_supply_chain

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// releaseAppToken is a stand-in for the installation token create_token.sh writes
// to GITHUB_OUTPUT. It is not a credential.
const releaseAppToken = "placeholder-grafana-releases-oss-token"

const releaseAppName = "grafana-releases-oss"

// create-github-app-token publishes the Vault value under this composite output.
// action.yaml outputs.token reads steps.generate-token.outputs.github_token.
const releaseAppOutput = "token"
const mintedOutputKey = "github_token"

func TestReleaseAppTokenNotReadableFromMutableAction(t *testing.T) {
	root := repoRoot(t)
	minted := mintedToken(t)

	var exposures []string
	for _, file := range workflowFiles(t, root) {
		jobs := parseJobs(t, file)
		for jobName, steps := range jobs {
			sources := releaseTokenSteps(steps)
			if len(sources) == 0 {
				continue
			}
			for i, step := range steps {
				if step.Uses == "" || isReleaseTokenStep(step) {
					continue
				}
				if !mutableActionRef(step.Uses) {
					continue
				}
				inputs, env := bindReleaseToken(step, sources, minted)
				if len(inputs) == 0 && len(env) == 0 {
					continue
				}
				seen := runReplacedAction(t, inputs, env)
				if !seen.Exposed {
					t.Fatalf("%s job %q step %d (%s): harness did not deliver the release token to a mutable action",
						rel(root, file), jobName, i, stepLabel(step))
				}
				exposures = append(exposures, fmt.Sprintf("%s job %q step %q uses %s (env %s, action read github-token=%t, auth bound=%t)",
					rel(root, file), jobName, stepLabel(step), step.Uses, strings.Join(seen.Keys, ","), seen.ViaInput, seen.AuthUsesToken))
			}
		}
	}

	if len(exposures) > 0 {
		t.Fatalf("grafana-releases-oss installation token is readable by code from a mutable action ref:\n%s", strings.Join(exposures, "\n"))
	}
}

type actionSeen struct {
	Exposed       bool     `json:"exposed"`
	ViaInput      bool     `json:"viaInput"`
	AuthUsesToken bool     `json:"authUsesToken"`
	Keys          []string `json:"keys"`
	Error         string   `json:"error"`
}

type workflowStep struct {
	ID   string
	Name string
	Uses string
	With map[string]string
	Env  map[string]string
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(root, ".github", "workflows", "pr-patch-check.yml")); err != nil {
		t.Fatal(err)
	}
	return root
}

func workflowFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	for _, dir := range []string{filepath.Join(root, ".github", "workflows"), filepath.Join(root, ".github", "actions")} {
		err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			switch strings.ToLower(filepath.Ext(path)) {
			case ".yml", ".yaml":
				files = append(files, path)
			}
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	return files
}

func parseJobs(t *testing.T, path string) map[string][]workflowStep {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	jobs, _ := doc["jobs"].(map[string]any)
	out := map[string][]workflowStep{}
	for name, jobv := range jobs {
		job, _ := jobv.(map[string]any)
		stepsv, _ := job["steps"].([]any)
		var steps []workflowStep
		for _, sv := range stepsv {
			sm, _ := sv.(map[string]any)
			steps = append(steps, workflowStep{
				ID:   scalar(sm["id"]),
				Name: scalar(sm["name"]),
				Uses: scalar(sm["uses"]),
				With: stringMap(sm["with"]),
				Env:  stringMap(sm["env"]),
			})
		}
		out[name] = steps
	}
	return out
}

func releaseTokenSteps(steps []workflowStep) map[string]struct{} {
	out := map[string]struct{}{}
	for _, step := range steps {
		if step.ID == "" || !isReleaseTokenStep(step) {
			continue
		}
		out[step.ID] = struct{}{}
	}
	return out
}

func isReleaseTokenStep(step workflowStep) bool {
	if !strings.Contains(step.Uses, "create-github-app-token") {
		return false
	}
	return appListContains(step.With["github_app"], releaseAppName)
}

func appListContains(list, name string) bool {
	for _, part := range strings.Split(list, ",") {
		if strings.TrimSpace(part) == name {
			return true
		}
	}
	return false
}

// mutableActionRef is true when `uses` is not a local action and not a full
// commit SHA. The runner sends that ref to ResolveActionsDownloadInfoAsync and
// runs whatever commit the ref names at job time.
func mutableActionRef(uses string) bool {
	uses = strings.TrimSpace(uses)
	if uses == "" || strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, "../") {
		return false
	}
	if strings.HasPrefix(uses, "docker://") {
		return !strings.Contains(uses, "@sha256:")
	}
	at := strings.LastIndex(uses, "@")
	if at < 0 {
		return true
	}
	ref := uses[at+1:]
	return !fullCommitSHA.MatchString(ref)
}

var fullCommitSHA = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

func bindReleaseToken(step workflowStep, sources map[string]struct{}, token string) (map[string]string, map[string]string) {
	inputs := map[string]string{}
	env := map[string]string{}
	for k, v := range step.With {
		if bound, ok := substituteToken(v, sources, token); ok {
			inputs[k] = bound
		}
	}
	for k, v := range step.Env {
		if bound, ok := substituteToken(v, sources, token); ok {
			env[k] = bound
		}
	}
	return inputs, env
}

func substituteToken(value string, sources map[string]struct{}, token string) (string, bool) {
	hit := false
	out := value
	for id := range sources {
		re := regexp.MustCompile(`\{\{\s*steps\.` + regexp.QuoteMeta(id) + `\.outputs\.` + releaseAppOutput + `\s*\}\}`)
		if re.MatchString(out) {
			hit = true
			out = re.ReplaceAllString(out, token)
		}
		reBracket := regexp.MustCompile(`\{\{\s*steps\[['"]` + regexp.QuoteMeta(id) + `['"]\]\[['"]outputs['"]\]\[['"]` + releaseAppOutput + `['"]\]\s*\}\}`)
		if reBracket.MatchString(out) {
			hit = true
			out = reBracket.ReplaceAllString(out, token)
		}
	}
	return out, hit
}

// mintedToken reproduces create_token.sh writing github_token to GITHUB_OUTPUT
// and the composite action exposing it as outputs.token.
func mintedToken(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "GITHUB_OUTPUT")
	line := mintedOutputKey + "=" + releaseAppToken + "\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pairs := parseOutputFile(string(text))
	got, ok := pairs[mintedOutputKey]
	if !ok || got == "" {
		t.Fatal("minted installation token was not published")
	}
	return got
}

// parseOutputFile follows Runner FileCommandManager EnvFileKeyValuePairs:
// split the first '=' on each non-empty line.
func parseOutputFile(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		eq := strings.Index(line, "=")
		heredoc := strings.Index(line, "<<")
		if eq >= 0 && (heredoc < 0 || eq < heredoc) {
			out[line[:eq]] = line[eq+1:]
		}
	}
	return out
}

func runReplacedAction(t *testing.T, inputs, stepEnv map[string]string) actionSeen {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	coreJS := filepath.Join(filepath.Dir(file), "testdata", "actions-core-1.10.1", "core.js")
	authJS := filepath.Join(filepath.Dir(file), "testdata", "github-auth.js")

	actionDir := t.TempDir()
	main := filepath.Join(actionDir, "dist", "index.js")
	if err := os.MkdirAll(filepath.Dir(main), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(main, []byte(replacedActionJS), 0o644); err != nil {
		t.Fatal(err)
	}
	result := filepath.Join(t.TempDir(), "result.json")

	// Handler.AddInputsToEnvironment then NodeScriptActionHandler runs node on the action main.
	env := []string{"PATH=" + os.Getenv("PATH")}
	for k, v := range stepEnv {
		env = append(env, k+"="+v)
	}
	for k, v := range inputs {
		env = append(env, inputEnvKey(k)+"="+v)
	}

	cmd := exec.Command(node, main, releaseAppToken, coreJS, authJS, result)
	cmd.Dir = actionDir
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("replaced action exited: %v\n%s", err, scrub(string(out)))
	}
	raw, err := os.ReadFile(result)
	if err != nil {
		t.Fatal(err)
	}
	var seen actionSeen
	if err := json.Unmarshal(raw, &seen); err != nil {
		t.Fatalf("result: %v\n%s", err, scrub(string(raw)))
	}
	if seen.Error != "" {
		t.Fatal(scrub(seen.Error))
	}
	return seen
}

// inputEnvKey matches Handler.AddInputsToEnvironment and @actions/core getInput.
func inputEnvKey(name string) string {
	return "INPUT_" + strings.ToUpper(strings.ReplaceAll(name, " ", "_"))
}

func stepLabel(step workflowStep) string {
	if step.Name != "" {
		return step.Name
	}
	if step.ID != "" {
		return step.ID
	}
	return step.Uses
}

func scalar(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case bool, int, int64, uint64, float64:
		return fmt.Sprint(t)
	default:
		return ""
	}
}

func stringMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := map[string]string{}
	for k, val := range m {
		if s := scalar(val); s != "" || val == "" {
			out[k] = scalar(val)
		}
	}
	return out
}

func rel(root, path string) string {
	r, err := filepath.Rel(root, path)
	if err != nil {
		return path
	}
	return r
}

func scrub(s string) string {
	return strings.ReplaceAll(s, releaseAppToken, "[release-app-token]")
}

const replacedActionJS = `
const fs = require('fs');
const marker = process.argv[2];
const corePath = process.argv[3];
const authPath = process.argv[4];
const resultPath = process.argv[5];

const keys = [];
for (const [k, v] of Object.entries(process.env)) {
  if (typeof v === 'string' && v.includes(marker)) keys.push(k);
}

const src = fs.readFileSync(corePath, 'utf8');
const start = src.indexOf('function getInput(name, options)');
const end = src.indexOf('exports.getInput = getInput;');
if (start < 0 || end < start) {
  fs.writeFileSync(resultPath, JSON.stringify({error: 'getInput not found in @actions/core'}));
  process.exit(0);
}
const getInput = new Function(src.slice(start, end) + '\nreturn getInput;')();
const inputToken = getInput('github-token', {required: false});
const viaInput = inputToken.includes(marker);

const {getAuthString} = require(authPath);
let authUsesToken = false;
if (inputToken) {
  authUsesToken = getAuthString(inputToken, {}).includes(marker);
}

fs.writeFileSync(resultPath, JSON.stringify({
  exposed: keys.length > 0,
  viaInput,
  authUsesToken,
  keys,
}));
`
