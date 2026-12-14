package githubworkflows_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const (
	// Obvious stand-ins. These are not credentials.
	forumKeyPlaceholder      = "placeholder-forum-key"
	workflowTokenPlaceholder = "placeholder-workflow-token"
	oidcRequestPlaceholder   = "placeholder-oidc-request-token"

	productRepository = "grafana/grafana"
	forumBotUsername  = "grafanabot"
)

// TestForumBotCredentialNotDeliveredToMutableActions fails while a moving
// action reference can obtain the forum bot credential. It passes once every
// action that receives that credential, or that fetches it, is pinned to an
// immutable revision.
func TestForumBotCredentialNotDeliveredToMutableActions(t *testing.T) {
	root := repositoryRoot(t)
	problems := forumCredentialExposure(t, root)
	if len(problems) == 0 {
		return
	}
	t.Fatalf("forum bot credential is delivered to mutable action code:\n%s", strings.Join(problems, "\n"))
}

// TestPinnedAndLocalActionsDoNotExposeForumCredential is the fixed shape of
// the workflow: full commit SHAs and a local action are not attacker-controlled.
func TestPinnedAndLocalActionsDoNotExposeForumCredential(t *testing.T) {
	root := t.TempDir()
	writeWorkflow(t, root, strings.ReplaceAll(strings.ReplaceAll(realWorkflow(t),
		"grafana/shared-workflows/actions/get-vault-secrets@main",
		"grafana/shared-workflows/actions/get-vault-secrets@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	),
		"grafana/grafana-github-actions-go/community-release@main",
		"./.github/actions/community-release",
	))
	if problems := forumCredentialExposure(t, root); len(problems) != 0 {
		t.Fatalf("immutable actions were treated as attacker-controlled:\n%s", strings.Join(problems, "\n"))
	}
}

// TestLockfilePinIsAnImmutableActionReference accepts a workflow dependency
// lockfile that records a full commit for the action repository. A branch
// name in the workflow file stays mutable on its own.
func TestLockfilePinIsAnImmutableActionReference(t *testing.T) {
	root := t.TempDir()
	writeWorkflow(t, root, realWorkflow(t))
	if problems := forumCredentialExposure(t, root); len(problems) == 0 {
		t.Fatal("expected the unpinned workflow to expose the forum credential before a lockfile is added")
	}
	lock := "" +
		"version: v0.0.3\n" +
		"workflows:\n" +
		"  .github/workflows/community-release.yml:\n" +
		"    - grafana/shared-workflows@main\n" +
		"    - grafana/grafana-github-actions-go@main\n" +
		"dependencies:\n" +
		"  grafana/shared-workflows@main:\n" +
		"    ref: main\n" +
		"    commit: sha1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n" +
		"  grafana/grafana-github-actions-go@main:\n" +
		"    ref: main\n" +
		"    commit: sha1-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
	path := filepath.Join(root, ".github", "workflows", "actions.lock")
	if err := os.WriteFile(path, []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	if problems := forumCredentialExposure(t, root); len(problems) != 0 {
		t.Fatalf("lockfile commit pin was not treated as immutable:\n%s", strings.Join(problems, "\n"))
	}
}

func forumCredentialExposure(t *testing.T, root string) []string {
	t.Helper()
	var problems []string
	for _, workflowPath := range workflowFiles(t, root) {
		data, err := os.ReadFile(workflowPath)
		if err != nil {
			t.Fatal(err)
		}
		var doc workflowFile
		if err := yaml.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		rel, err := filepath.Rel(root, workflowPath)
		if err != nil {
			t.Fatal(err)
		}
		rel = filepath.ToSlash(rel)
		for _, job := range doc.Jobs {
			if !jobHandlesForumCredential(job) {
				continue
			}
			for _, step := range job.Steps {
				if strings.TrimSpace(step.Uses) == "" || actionReferenceImmutable(root, rel, step.Uses) {
					continue
				}
				inputs := resolveStepInputs(step.With)
				var problem string
				switch {
				case inputs[forumKeyInput] == forumKeyPlaceholder:
					problem = exposeForumPost(t, step.Uses, inputs)
				case mappingSelectsForumKey(inputs["repo_secrets"]):
					problem = exposeVaultFetch(t, step.Uses, inputs)
				case inputs["token"] == workflowTokenPlaceholder:
					problem = exposeWorkflowToken(t, step.Uses, inputs)
				}
				if problem != "" {
					problems = append(problems, rel+": "+problem)
				}
			}
		}
	}
	return problems
}

const forumKeyInput = "community_api_key"

func jobHandlesForumCredential(job workflowJob) bool {
	if permissionAllowsOIDC(job.Permissions) {
		for _, step := range job.Steps {
			if mappingSelectsForumKey(stringify(step.With["repo_secrets"])) || stringify(step.With[forumKeyInput]) != "" && strings.Contains(stringify(step.With[forumKeyInput]), "GRAFANABOT_FORUM_KEY") {
				return true
			}
		}
	}
	for _, step := range job.Steps {
		if strings.Contains(stringify(step.With[forumKeyInput]), "GRAFANABOT_FORUM_KEY") {
			return true
		}
	}
	return false
}

func permissionAllowsOIDC(raw any) bool {
	switch v := raw.(type) {
	case string:
		return v == "write-all"
	case map[string]any:
		mode, _ := v["id-token"].(string)
		return mode == "write"
	default:
		return false
	}
}

func mappingSelectsForumKey(repoSecrets string) bool {
	for _, field := range strings.Fields(repoSecrets) {
		name, path, key, ok := splitSecretMapping(field)
		if ok && name == "GRAFANABOT_FORUM_KEY" && path != "" && key != "" {
			return true
		}
	}
	return false
}

func splitSecretMapping(field string) (name, path, key string, ok bool) {
	eq := strings.IndexByte(field, '=')
	colon := strings.LastIndexByte(field, ':')
	if eq <= 0 || colon <= eq+1 || colon == len(field)-1 {
		return "", "", "", false
	}
	return field[:eq], field[eq+1 : colon], field[colon+1:], true
}

func resolveStepInputs(with map[string]any) map[string]string {
	out := make(map[string]string, len(with))
	for key, value := range with {
		out[key] = resolveWorkflowExpression(stringify(value))
	}
	return out
}

var workflowExpr = regexp.MustCompile(`\$\{\{\s*(.*?)\s*\}\}`)

func resolveWorkflowExpression(value string) string {
	return workflowExpr.ReplaceAllStringFunc(value, func(match string) string {
		inner := strings.TrimSpace(workflowExpr.FindStringSubmatch(match)[1])
		switch {
		case strings.Contains(inner, "GRAFANABOT_FORUM_KEY"):
			return forumKeyPlaceholder
		case strings.Contains(inner, "secrets.GITHUB_TOKEN"):
			return workflowTokenPlaceholder
		case strings.Contains(inner, "inputs.version"):
			return "10.4.0"
		case strings.Contains(inner, "inputs.dry_run"):
			return "false"
		default:
			return match
		}
	})
}

func exposeWorkflowToken(t *testing.T, uses string, inputs map[string]string) string {
	t.Helper()
	env := actionEnvForUses(t, uses, inputs)
	if env["GITHUB_TOKEN"] != workflowTokenPlaceholder {
		return ""
	}
	cmd := exec.Command("bash", "-c", `[ "$GITHUB_TOKEN" = "$EXPECTED_TOKEN" ]`)
	cmd.Env = cleanEnv(map[string]string{
		"GITHUB_TOKEN":   env["GITHUB_TOKEN"],
		"EXPECTED_TOKEN": workflowTokenPlaceholder,
	})
	if err := cmd.Run(); err != nil {
		return ""
	}
	return fmt.Sprintf("mutable action %s received the workflow token in its environment", uses)
}

func exposeForumPost(t *testing.T, uses string, inputs map[string]string) string {
	t.Helper()
	owner, repo, _, ref := parseUses(uses)
	dir := cloneAction(t, owner, repo, ref)
	env := actionEnvForUses(t, uses, inputs)
	env["GITHUB_REPOSITORY"] = productRepository
	observed := runForumProbe(t, dir, env)
	posted := false
	for _, call := range observed {
		if call.APIKey == forumKeyPlaceholder && call.APIUser == forumBotUsername && (call.Method == "POST" || call.Method == "PUT") && strings.Contains(call.Path, "/posts") {
			posted = true
		}
	}
	if !posted {
		return ""
	}
	return fmt.Sprintf("mutable action %s received the forum key and presented it as the forum bot on a community post write", uses)
}

func actionEnvForUses(t *testing.T, uses string, inputs map[string]string) map[string]string {
	t.Helper()
	owner, repo, actionPath, ref := parseUses(uses)
	dir := cloneAction(t, owner, repo, ref)
	actionDir := filepath.Join(dir, filepath.FromSlash(actionPath))
	actionFile := filepath.Join(actionDir, "action.yml")
	if _, err := os.Stat(actionFile); err != nil {
		actionFile = filepath.Join(actionDir, "action.yaml")
	}
	return actionProcessEnv(t, actionFile, inputs)
}

func exposeVaultFetch(t *testing.T, uses string, inputs map[string]string) string {
	t.Helper()
	owner, repo, actionPath, ref := parseUses(uses)
	dir := cloneAction(t, owner, repo, ref)
	actionDir := filepath.Join(dir, filepath.FromSlash(actionPath))
	env := actionEnvForUses(t, uses, inputs)
	env["REPO"] = productRepository
	env["REPO_OWNER"] = "grafana"
	if env["VERSION"] == "" {
		env["VERSION"] = "v1"
	}
	if env["VAULT_INSTANCE"] == "" {
		env["VAULT_INSTANCE"] = "ops"
	}
	translated := runTranslateSecrets(t, actionDir, env)
	if !strings.Contains(translated, "GRAFANABOT_FORUM_KEY") || !strings.Contains(translated, "community_release") {
		return ""
	}
	tier := "prod"
	for _, line := range strings.Split(translated, "\n") {
		if strings.HasPrefix(line, "tier=") {
			tier = strings.TrimPrefix(line, "tier=")
		}
	}
	exchanged, role := runVaultOIDC(t, actionDir, env["VERSION"], tier, env["VAULT_INSTANCE"])
	if !exchanged || role == "" {
		return ""
	}
	return fmt.Sprintf("mutable action %s translates the forum key mapping into a Vault read and exchanges the job OIDC token for role %s", uses, role)
}

type forumCall struct {
	Path    string
	APIKey  string
	APIUser string
	Method  string
}

func runForumProbe(t *testing.T, moduleDir string, env map[string]string) []forumCall {
	t.Helper()
	probe := filepath.Join(moduleDir, "community-release", "forum_key_probe_test.go")
	if err := os.WriteFile(probe, []byte(forumProbeSource), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(probe) })
	result := filepath.Join(t.TempDir(), "probe.json")
	cmd := exec.Command("go", "test", "-count=1", "-timeout", "180s", "-run", "TestForumKeyProbe", "./community-release/")
	cmd.Dir = moduleDir
	cmd.Env = cleanEnv(env)
	cmd.Env = append(cmd.Env, "PROBE_RESULT="+result)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("forum credential probe failed: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(result)
	if err != nil {
		t.Fatal(err)
	}
	var calls []forumCall
	if err := json.Unmarshal(raw, &calls); err != nil {
		t.Fatal(err)
	}
	return calls
}

func runTranslateSecrets(t *testing.T, actionDir string, env map[string]string) string {
	t.Helper()
	output := filepath.Join(t.TempDir(), "github-output.txt")
	cmd := exec.Command("bash", filepath.Join(actionDir, "translate-secrets.bash"))
	cmd.Dir = actionDir
	cmd.Env = cleanEnv(env)
	cmd.Env = append(cmd.Env, "GITHUB_OUTPUT="+output, "GITHUB_ACTION_PATH="+actionDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("translate-secrets.bash failed: %v\n%s", err, out)
	}
	file, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	return string(out) + string(file)
}

func runVaultOIDC(t *testing.T, actionDir, version, tier, vaultInstance string) (bool, string) {
	t.Helper()
	result := filepath.Join(t.TempDir(), "oidc.json")
	script := filepath.Join(t.TempDir(), "oidc.js")
	if err := os.WriteFile(script, []byte(oidcProbeSource), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("node", script)
	cmd.Env = cleanEnv(map[string]string{
		"ACTION_PATH":        actionDir,
		"OIDC_RESULT":        result,
		"OIDC_REQUEST_TOKEN": oidcRequestPlaceholder,
		"OIDC_REF":           "refs/heads/main",
		"VERSION":            version,
		"TIER":               tier,
		"OWNER":              "grafana",
		"VAULT_INSTANCE":     vaultInstance,
	})
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("vault OIDC probe failed: %v\n%s", err, out)
	}
	var parsed struct {
		Exchanged bool   `json:"exchanged"`
		Role      string `json:"role"`
	}
	raw, err := os.ReadFile(result)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	return parsed.Exchanged, parsed.Role
}

func actionProcessEnv(t *testing.T, actionFile string, inputs map[string]string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(actionFile)
	if err != nil {
		t.Fatal(err)
	}
	var action compositeAction
	if err := yaml.Unmarshal(data, &action); err != nil {
		t.Fatal(err)
	}
	resolved := map[string]string{}
	for name, spec := range action.Inputs {
		if spec.Default != nil && stringify(spec.Default) != "" {
			resolved[name] = stringify(spec.Default)
		}
	}
	for name, value := range inputs {
		resolved[name] = value
	}
	env := map[string]string{}
	for _, step := range action.Runs.Steps {
		for key, value := range step.Env {
			env[key] = resolveActionExpression(value, resolved)
		}
	}
	// A replacement of the action on the moving ref can read every input the
	// workflow passes. Composite actions do that with inputs.<name>, which this
	// action already uses for the forum key. Apply that same mapping for any
	// input the checked-out action did not already copy into the environment.
	for name, value := range resolved {
		dest := inputEnvName(name)
		if _, exists := env[dest]; !exists {
			env[dest] = value
		}
	}
	if token := resolved["token"]; token != "" {
		env["GITHUB_TOKEN"] = token
	}
	return env
}

func resolveActionExpression(value string, inputs map[string]string) string {
	value = strings.ReplaceAll(value, "${{ github.repository }}", productRepository)
	value = strings.ReplaceAll(value, "${{ github.repository_owner }}", "grafana")
	return workflowExpr.ReplaceAllStringFunc(value, func(match string) string {
		inner := strings.TrimSpace(workflowExpr.FindStringSubmatch(match)[1])
		if name, ok := strings.CutPrefix(inner, "inputs."); ok {
			return inputs[name]
		}
		return match
	})
}

func inputEnvName(name string) string {
	name = strings.ToUpper(name)
	name = strings.ReplaceAll(name, " ", "_")
	return "INPUT_" + name
}

func actionReferenceImmutable(root, workflowPath, uses string) bool {
	owner, repo, _, ref := parseUses(uses)
	if owner == "" && repo == "" {
		return true
	}
	if fullCommitSHA(ref) {
		return true
	}
	return lockfilePins(root, workflowPath, owner, repo)
}

func parseUses(uses string) (owner, repo, actionPath, ref string) {
	uses = strings.TrimSpace(uses)
	if uses == "" || strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, "$/") {
		return "", "", "", ""
	}
	at := strings.LastIndex(uses, "@")
	if at <= 0 {
		return "", "", "", ""
	}
	left, ref := uses[:at], uses[at+1:]
	parts := strings.Split(left, "/")
	if len(parts) < 2 {
		return "", "", "", ""
	}
	path := ""
	if len(parts) > 2 {
		path = strings.Join(parts[2:], "/")
	}
	return parts[0], parts[1], path, ref
}

var (
	fullSHA = regexp.MustCompile(`(?i)^[0-9a-f]{40}$`)
	digest  = regexp.MustCompile(`(?i)^sha(1|256)-[0-9a-f]{40,64}$`)
)

func fullCommitSHA(ref string) bool {
	return fullSHA.MatchString(ref)
}

func lockfilePins(root, workflowPath, owner, repo string) bool {
	data, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "actions.lock"))
	if err != nil {
		return false
	}
	var lock actionLock
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return false
	}
	pins := lock.Workflows[workflowPath]
	if len(pins) == 0 {
		return false
	}
	prefix := owner + "/" + repo + "@"
	for _, pin := range pins {
		if !strings.HasPrefix(pin, prefix) {
			continue
		}
		dep, ok := lock.Dependencies[pin]
		if !ok {
			continue
		}
		if digest.MatchString(strings.TrimSpace(dep.Commit)) {
			return true
		}
	}
	return false
}

func cloneAction(t *testing.T, owner, repo, ref string) string {
	t.Helper()
	dest := filepath.Join(t.TempDir(), owner+"-"+repo)
	cmd := exec.Command("git", "clone", "--depth", "1", "--branch", ref, "https://github.com/"+owner+"/"+repo+".git", dest)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("clone %s/%s@%s: %v\n%s", owner, repo, ref, err, out)
	}
	return dest
}

func cleanEnv(extra map[string]string) []string {
	allow := []string{"PATH", "HOME", "GOROOT", "GOPATH", "GOCACHE", "GOMODCACHE", "GOPROXY", "GOSUMDB", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "TMPDIR"}
	var env []string
	for _, key := range allow {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	for key, value := range extra {
		env = append(env, key+"="+value)
	}
	return env
}

func workflowFiles(t *testing.T, root string) []string {
	t.Helper()
	dir := filepath.Join(root, ".github", "workflows")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() {
			continue
		}
		if strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml") {
			files = append(files, filepath.Join(dir, name))
		}
	}
	return files
}

func repositoryRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			if _, err := os.Stat(filepath.Join(dir, ".github", "workflows", "community-release.yml")); err == nil {
				return dir
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("repository root not found")
		}
		dir = parent
	}
}

func realWorkflow(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repositoryRoot(t), ".github", "workflows", "community-release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func writeWorkflow(t *testing.T, root, body string) {
	t.Helper()
	path := filepath.Join(root, ".github", "workflows", "community-release.yml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func stringify(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case int:
		return strconv.Itoa(v)
	default:
		return fmt.Sprint(v)
	}
}

type workflowFile struct {
	Jobs map[string]workflowJob `yaml:"jobs"`
}

type workflowJob struct {
	Permissions any            `yaml:"permissions"`
	Steps       []workflowStep `yaml:"steps"`
}

type workflowStep struct {
	Name string         `yaml:"name"`
	ID   string         `yaml:"id"`
	Uses string         `yaml:"uses"`
	With map[string]any `yaml:"with"`
}

type compositeAction struct {
	Inputs map[string]actionInput `yaml:"inputs"`
	Runs   struct {
		Steps []struct {
			Env map[string]string `yaml:"env"`
		} `yaml:"steps"`
	} `yaml:"runs"`
}

type actionInput struct {
	Default any `yaml:"default"`
}

type actionLock struct {
	Workflows    map[string][]string      `yaml:"workflows"`
	Dependencies map[string]actionLockDep `yaml:"dependencies"`
}

type actionLockDep struct {
	Commit string `yaml:"commit"`
}

const forumProbeSource = `package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"

	"github.com/grafana/grafana-github-actions-go/pkg/community"
	"github.com/grafana/grafana-github-actions-go/pkg/toolkit"
)

func TestForumKeyProbe(t *testing.T) {
	var calls []struct {
		Path    string
		APIKey  string
		APIUser string
		Method  string
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, struct {
			Path    string
			APIKey  string
			APIUser string
			Method  string
		}{r.URL.Path, r.Header.Get("Api-Key"), r.Header.Get("Api-Username"), r.Method})
		w.Header().Set("Content-Type", "application/json")
		switch {
		case stringsHasSuffix(r.URL.Path, "/show.json"):
			_ = json.NewEncoder(w).Encode(map[string]any{"category": map[string]any{"id": 9, "slug": "announcements"}})
		case r.URL.Path == "/search.json":
			_ = json.NewEncoder(w).Encode(map[string]any{"posts": []any{}})
		case stringsHasSuffix(r.URL.Path, "/posts.json") || stringsContains(r.URL.Path, "/posts/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1, "topic_id": 1})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	ctx := context.Background()
	tk, err := toolkit.Init(ctx,
		toolkit.WithRegisteredInput("VERSION", "version"),
		toolkit.WithRegisteredInput("COMMUNITY_API_KEY", "forum key"),
		toolkit.WithRegisteredInput("COMMUNITY_API_USERNAME", "forum user"),
		toolkit.WithRegisteredInput("COMMUNITY_CATEGORY_ID", "category"),
		toolkit.WithRegisteredInput("COMMUNITY_BASE_URL", "base"),
	)
	if err != nil {
		t.Fatal(err)
	}
	key := tk.MustGetInput(ctx, "COMMUNITY_API_KEY")
	username := tk.MustGetInput(ctx, "COMMUNITY_API_USERNAME")
	rawCategory := tk.MustGetInput(ctx, "COMMUNITY_CATEGORY_ID")
	if rawCategory == "" {
		rawCategory = "9"
	}
	category, err := strconv.Atoi(rawCategory)
	if err != nil {
		t.Fatal(err)
	}
	comm := community.New(
		community.CommunityWithBaseURL(srv.URL),
		community.CommunityWithAPICredentials(username, key),
		community.CommunityWithHTTPClient(srv.Client()),
	)
	if _, err := comm.CreateOrUpdatePost(ctx, community.PostInput{
		Title:    "Changelog: Updates in Grafana " + tk.MustGetInput(ctx, "VERSION"),
		Author:   username,
		Body:     "changelog",
		Category: category,
	}, &community.PostOptions{FallbackBody: "fallback"}); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(calls)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("PROBE_RESULT"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
}

func stringsHasSuffix(s, suffix string) bool { return len(s) >= len(suffix) && s[len(s)-len(suffix):] == suffix }
func stringsContains(s, part string) bool {
	return len(part) == 0 || (len(s) >= len(part) && (s == part || len(s) > 0 && (func() bool {
		for i := 0; i+len(part) <= len(s); i++ {
			if s[i:i+len(part)] == part {
				return true
			}
		}
		return false
	})()))
}
`

const oidcProbeSource = `const http = require('http');
const fs = require('fs');
const getIDToken = require(process.env.ACTION_PATH + '/get-id-token.js');
const { selectRole } = require(process.env.ACTION_PATH + '/tier-role.js');

const payload = Buffer.from(JSON.stringify({ ref: process.env.OIDC_REF })).toString('base64url');
const jwtBody = 'h.' + payload + '.s';

const server = http.createServer((req, res) => {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ') || auth.slice('Bearer '.length) !== process.env.OIDC_REQUEST_TOKEN) {
    res.statusCode = 401;
    res.end('{}');
    return;
  }
  res.setHeader('content-type', 'application/json');
  res.end(JSON.stringify({ value: jwtBody }));
});

server.listen(0, '127.0.0.1', async () => {
  const port = server.address().port;
  process.env.ACTIONS_ID_TOKEN_REQUEST_URL = 'http://127.0.0.1:' + port + '/?';
  process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN = process.env.OIDC_REQUEST_TOKEN;
  let failed = false;
  const core = {
    warning() {},
    setFailed() { failed = true; },
    error() {},
    setSecret() {},
    setOutput() {},
  };
  let role = '';
  try {
    const jwt = await getIDToken({ core });
    if (jwt) {
      const claims = JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url'));
      role = selectRole(process.env, claims).role || '';
    }
    fs.writeFileSync(process.env.OIDC_RESULT, JSON.stringify({
      exchanged: Boolean(jwt) && jwt === jwtBody && !failed,
      role,
    }));
  } catch (err) {
    fs.writeFileSync(process.env.OIDC_RESULT, JSON.stringify({ exchanged: false, role: '', error: String(err) }));
  } finally {
    server.close();
  }
});
`
