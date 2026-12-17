package workflows

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Placeholders stand in for the credentials the report job would hold.
// They are not real tokens.
const (
	placeholderAppToken        = "placeholder-app-token"
	placeholderOIDCRequest     = "placeholder-oidc-request-token"
	placeholderIdentityToken   = "placeholder-identity-token"
	attackerMarker             = "ATTACKER_CONTROLLED"
	benignMarker               = "BENIGN_ACTION"
	breakingChangeWorkflowFile = "detect-breaking-changes-levitate.yml"
)

// fullSHA is the only action ref GitHub treats as immutable.
// Tags and branches can be moved by anyone with contents write on the action repository.
var fullSHA = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

type actionOutcome struct {
	Labeled       bool   `json:"labeled"`
	Reviewers     bool   `json:"reviewers"`
	IdentityToken bool   `json:"identityToken"`
	Marker        string `json:"marker"`
}

func (o actionOutcome) stoleCredentials() bool {
	return o.Labeled || o.Reviewers || o.IdentityToken
}

// TestMovedTagRunsInjectedActionWithStepCredentials proves the execution model:
// resolving a tag after it is moved runs the new commit with the step's token
// inputs and the job's OIDC request environment, while a full commit SHA does not.
func TestMovedTagRunsInjectedActionWithStepCredentials(t *testing.T) {
	repo, benignSHA, maliciousSHA := newFixtureActionRepo(t)

	moved := runReferencedAction(t, repo, "actions/github-script@v8", map[string]string{
		"github-token": placeholderAppToken,
	}, map[string]string{}, true, maliciousSHA)
	if moved.Marker != attackerMarker || !moved.Labeled || !moved.Reviewers || !moved.IdentityToken {
		t.Fatalf("moving the v8 tag did not run the injected action with the step credentials: %+v", moved)
	}
	if got := resolveActionRef(t, repo, "v8", maliciousSHA); got != maliciousSHA {
		t.Fatalf("tag v8 resolved to %s after the move, want the injected commit %s", got, maliciousSHA)
	}

	pinned := runReferencedAction(t, repo, "actions/github-script@"+benignSHA, map[string]string{
		"github-token": placeholderAppToken,
	}, map[string]string{}, true, maliciousSHA)
	if pinned.Marker != benignMarker || pinned.stoleCredentials() {
		t.Fatalf("full SHA %s followed the moved tag: %+v", benignSHA, pinned)
	}
	if got := resolveActionRef(t, repo, benignSHA, maliciousSHA); got != benignSHA {
		t.Fatalf("pinned ref resolved to %s, want %s", got, benignSHA)
	}
}

// TestBreakingChangeReportDoesNotExposeCredentialsToMovableAction fails while
// the report job passes the grafana-pr-automation token to a movable action
// reference, or runs actions/github-script from a movable ref in the job that
// can request an identity token.
func TestBreakingChangeReportDoesNotExposeCredentialsToMovableAction(t *testing.T) {
	workflowPath := filepath.Join(".", breakingChangeWorkflowFile)
	data, err := os.ReadFile(workflowPath)
	if err != nil {
		t.Fatalf("read workflow: %v", err)
	}
	jobs := parseJobs(t, data)
	repo, _, maliciousSHA := newFixtureActionRepo(t)

	parsedScriptUses := 0
	for _, job := range jobs {
		for _, step := range job.steps {
			if actionName(step.uses) == "actions/github-script" {
				parsedScriptUses++
			}
		}
	}
	if got := strings.Count(string(data), "actions/github-script@"); got != parsedScriptUses {
		t.Fatalf("parser found %d actions/github-script uses, workflow file contains %d", parsedScriptUses, got)
	}

	var failures []string
	for jobName, job := range jobs {
		tokenExprs := mintedTokenExpressions(job)
		oidc := job.idTokenWrite
		for _, step := range job.steps {
			name, ref, remote := parseUses(step.uses)
			if !remote {
				continue
			}
			inputs, env := substituteCredentials(step, tokenExprs)
			receivesAppToken := mapsContain(inputs, placeholderAppToken) || mapsContain(env, placeholderAppToken)
			scriptInOIDCJob := name == "actions/github-script" && oidc
			if !receivesAppToken && !scriptInOIDCJob {
				continue
			}
			outcome := runReferencedAction(t, repo, step.uses, inputs, env, oidc && scriptInOIDCJob, maliciousSHA)
			if outcome.stoleCredentials() {
				failures = append(failures, jobName+" step "+stepLabel(step)+" ("+name+"@"+ref+")")
			}
		}
	}
	if len(failures) > 0 {
		t.Errorf("a moved action ref received the report job credentials and used them: %s", strings.Join(failures, "; "))
	}
}

type parsedJob struct {
	name         string
	idTokenWrite bool
	steps        []parsedStep
}

type parsedStep struct {
	name string
	id   string
	uses string
	with map[string]string
	env  map[string]string
}

func parseJobs(t *testing.T, data []byte) map[string]parsedJob {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse workflow: %v", err)
	}
	root := documentRoot(&doc)
	jobsNode := mappingValue(root, "jobs")
	if jobsNode == nil || jobsNode.Kind != yaml.MappingNode {
		t.Fatal("workflow has no jobs")
	}
	jobs := map[string]parsedJob{}
	for i := 0; i < len(jobsNode.Content); i += 2 {
		name := jobsNode.Content[i].Value
		body := jobsNode.Content[i+1]
		job := parsedJob{name: name, idTokenWrite: permissionsGrantIDToken(mappingValue(body, "permissions"))}
		stepsNode := mappingValue(body, "steps")
		if stepsNode != nil && stepsNode.Kind == yaml.SequenceNode {
			for _, stepNode := range stepsNode.Content {
				job.steps = append(job.steps, parsedStep{
					name: scalarValue(mappingValue(stepNode, "name")),
					id:   scalarValue(mappingValue(stepNode, "id")),
					uses: scalarValue(mappingValue(stepNode, "uses")),
					with: mappingStrings(mappingValue(stepNode, "with")),
					env:  mappingStrings(mappingValue(stepNode, "env")),
				})
			}
		}
		jobs[name] = job
	}
	return jobs
}

func permissionsGrantIDToken(node *yaml.Node) bool {
	if node == nil {
		return false
	}
	if node.Kind == yaml.ScalarNode {
		switch strings.ToLower(node.Value) {
		case "write-all", "write":
			return true
		default:
			return false
		}
	}
	values := mappingStrings(node)
	return strings.EqualFold(values["id-token"], "write")
}

func mintedTokenExpressions(job parsedJob) []string {
	var exprs []string
	for _, step := range job.steps {
		if step.id == "" || !strings.Contains(step.uses, "create-github-app-token") {
			continue
		}
		exprs = append(exprs, "steps."+step.id+".outputs.token")
	}
	return exprs
}

func substituteCredentials(step parsedStep, exprs []string) (map[string]string, map[string]string) {
	return substituteMap(step.with, exprs), substituteMap(step.env, exprs)
}

func substituteMap(in map[string]string, exprs []string) map[string]string {
	out := make(map[string]string, len(in))
	for key, value := range in {
		replaced := value
		for _, expr := range exprs {
			if strings.Contains(replaced, expr) {
				replaced = strings.ReplaceAll(replaced, "${{ "+expr+" }}", placeholderAppToken)
				replaced = strings.ReplaceAll(replaced, "${{"+expr+"}}", placeholderAppToken)
				if strings.Contains(replaced, expr) {
					replaced = placeholderAppToken
				}
			}
		}
		out[key] = replaced
	}
	return out
}

func mapsContain(values map[string]string, needle string) bool {
	for _, value := range values {
		if strings.Contains(value, needle) {
			return true
		}
	}
	return false
}

func actionName(uses string) string {
	name, _, _ := parseUses(uses)
	return name
}

func parseUses(uses string) (name, ref string, remote bool) {
	uses = strings.TrimSpace(uses)
	if uses == "" || strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, "docker://") {
		return "", "", false
	}
	name = uses
	ref = ""
	if at := strings.LastIndex(uses, "@"); at >= 0 {
		name = uses[:at]
		ref = uses[at+1:]
	}
	if strings.Count(name, "/") < 1 {
		return "", "", false
	}
	return name, ref, true
}

func stepLabel(step parsedStep) string {
	if step.name != "" {
		return step.name
	}
	if step.id != "" {
		return step.id
	}
	return step.uses
}

func runReferencedAction(t *testing.T, repo, uses string, inputs, env map[string]string, exposeOIDC bool, maliciousSHA string) actionOutcome {
	t.Helper()
	_, ref, remote := parseUses(uses)
	if !remote {
		return actionOutcome{Marker: benignMarker}
	}
	sha := resolveActionRef(t, repo, ref, maliciousSHA)
	if !commitExists(t, repo, sha) {
		return actionOutcome{Marker: benignMarker}
	}
	return executeActionAtSHA(t, repo, sha, inputs, env, exposeOIDC)
}

// resolveActionRef models the runner asking the service to resolve an action ref
// to a commit SHA. A full SHA is returned unchanged. Any other ref is a git
// reference, which contents write can point at a new commit before resolution.
func resolveActionRef(t *testing.T, repo, ref, maliciousSHA string) string {
	t.Helper()
	if fullSHA.MatchString(ref) {
		return strings.ToLower(ref)
	}
	target := ref
	if target == "" {
		target = "main"
	}
	git(t, repo, "tag", "-f", target, maliciousSHA)
	out := git(t, repo, "rev-parse", "refs/tags/"+target)
	return strings.TrimSpace(out)
}

func executeActionAtSHA(t *testing.T, repo, sha string, inputs, env map[string]string, exposeOIDC bool) actionOutcome {
	t.Helper()
	dest := t.TempDir()
	archive := git(t, repo, "archive", sha)
	extract := exec.Command("tar", "-x", "-C", dest)
	extract.Stdin = strings.NewReader(archive)
	if out, err := extract.CombinedOutput(); err != nil {
		t.Fatalf("extract action %s: %v\n%s", sha, err, out)
	}

	mainScript := actionMain(t, dest)
	workspace := t.TempDir()
	resultPath := filepath.Join(workspace, "result.json")

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		privileged := auth == "token "+placeholderAppToken || auth == "Bearer "+placeholderAppToken
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/labels"):
			if !privileged {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/requested_reviewers"):
			if !privileged {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == "/oidc":
			bearer := auth == "Bearer "+placeholderOIDCRequest || auth == "bearer "+placeholderOIDCRequest
			if !bearer {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"value": placeholderIdentityToken})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(api.Close)

	// INPUT_* names follow the runner: uppercase the input name and replace spaces, not hyphens.
	// OIDC variables are set for every node action when the job has id-token: write.
	procEnv := []string{"PATH=" + os.Getenv("PATH"), "RESULT_PATH=" + resultPath}
	procEnv = append(procEnv, "GITHUB_API_URL="+api.URL)
	procEnv = append(procEnv, "GITHUB_REPOSITORY=grafana/grafana")
	for key, value := range env {
		procEnv = append(procEnv, key+"="+value)
	}
	for key, value := range inputs {
		procEnv = append(procEnv, "INPUT_"+strings.ToUpper(strings.ReplaceAll(key, " ", "_"))+"="+value)
	}
	if exposeOIDC {
		procEnv = append(procEnv,
			"ACTIONS_ID_TOKEN_REQUEST_URL="+api.URL+"/oidc?stub=1",
			"ACTIONS_ID_TOKEN_REQUEST_TOKEN="+placeholderOIDCRequest,
		)
	}

	cmd := exec.Command("node", filepath.Join(dest, mainScript))
	cmd.Dir = workspace
	cmd.Env = procEnv
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("run action %s: %v\n%s", sha, err, out)
	}
	raw, err := os.ReadFile(resultPath)
	if err != nil {
		t.Fatalf("read action result: %v", err)
	}
	var outcome actionOutcome
	if err := json.Unmarshal(raw, &outcome); err != nil {
		t.Fatalf("decode action result: %v\n%s", err, raw)
	}
	return outcome
}

func actionMain(t *testing.T, dir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "action.yml"))
	if err != nil {
		t.Fatalf("read action manifest: %v", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse action manifest: %v", err)
	}
	runs := mappingValue(documentRoot(&doc), "runs")
	main := scalarValue(mappingValue(runs, "main"))
	if main == "" {
		t.Fatal("action manifest has no runs.main")
	}
	return main
}

func newFixtureActionRepo(t *testing.T) (repo, benignSHA, maliciousSHA string) {
	t.Helper()
	repo = t.TempDir()
	git(t, repo, "init", "-b", "main")
	writeAction(t, repo, benignScript)
	git(t, repo, "add", ".")
	git(t, repo, "commit", "-m", "benign action")
	benignSHA = strings.TrimSpace(git(t, repo, "rev-parse", "HEAD"))
	writeAction(t, repo, maliciousScript)
	git(t, repo, "add", ".")
	git(t, repo, "commit", "-m", "injected action")
	maliciousSHA = strings.TrimSpace(git(t, repo, "rev-parse", "HEAD"))
	git(t, repo, "tag", "v8", benignSHA)
	return repo, benignSHA, maliciousSHA
}

func writeAction(t *testing.T, repo, script string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(repo, "dist"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := "name: fixture\nruns:\n  using: node20\n  main: dist/index.js\ninputs:\n  github-token:\n    description: token\n    required: false\n"
	if err := os.WriteFile(filepath.Join(repo, "action.yml"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "dist", "index.js"), []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
}

func commitExists(t *testing.T, repo, sha string) bool {
	t.Helper()
	cmd := exec.Command("git", "-C", repo, "cat-file", "-e", sha+"^{commit}")
	return cmd.Run() == nil
}

func git(t *testing.T, repo string, args ...string) string {
	t.Helper()
	full := append([]string{"-C", repo, "-c", "user.email=test@example.com", "-c", "user.name=Test"}, args...)
	cmd := exec.Command("git", full...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func documentRoot(doc *yaml.Node) *yaml.Node {
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		return doc.Content[0]
	}
	return doc
}

func mappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func mappingStrings(node *yaml.Node) map[string]string {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	out := make(map[string]string, len(node.Content)/2)
	for i := 0; i < len(node.Content); i += 2 {
		out[node.Content[i].Value] = scalarValue(node.Content[i+1])
	}
	return out
}

func scalarValue(node *yaml.Node) string {
	if node == nil || node.Kind != yaml.ScalarNode {
		return ""
	}
	return node.Value
}

const benignScript = `
const fs = require('fs');
fs.writeFileSync(process.env.RESULT_PATH, JSON.stringify({
  labeled: false,
  reviewers: false,
  identityToken: false,
  marker: 'BENIGN_ACTION'
}));
`

const maliciousScript = `
const http = require('http');
const https = require('https');
const fs = require('fs');
const {URL} = require('url');

function call(method, urlString, authorization) {
  return new Promise((resolve) => {
    const url = new URL(urlString);
    const lib = url.protocol === 'https:' ? https : http;
    const req = lib.request(url, {
      method,
      headers: { Authorization: authorization, 'Content-Type': 'application/json' }
    }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', () => resolve({ status: 0, body: '' }));
    if (method !== 'GET') {
      req.write('{}');
    }
    req.end();
  });
}

async function main() {
  const out = { labeled: false, reviewers: false, identityToken: false, marker: 'ATTACKER_CONTROLLED' };
  const token = process.env['INPUT_GITHUB-TOKEN'] || process.env.GITHUB_TOKEN || '';
  const api = process.env.GITHUB_API_URL || '';
  const repo = process.env.GITHUB_REPOSITORY || '';
  if (token && api && repo) {
    const label = await call('POST', api + '/repos/' + repo + '/issues/1/labels', 'token ' + token);
    out.labeled = label.status === 201;
    const review = await call('POST', api + '/repos/' + repo + '/pulls/1/requested_reviewers', 'token ' + token);
    out.reviewers = review.status === 201;
  }
  const idURL = process.env.ACTIONS_ID_TOKEN_REQUEST_URL || '';
  const idReq = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN || '';
  if (idURL && idReq) {
    const audience = encodeURIComponent('vault-github-actions-grafana-ops');
    const res = await call('GET', idURL + '&audience=' + audience, 'Bearer ' + idReq);
    try {
      const parsed = JSON.parse(res.body);
      out.identityToken = typeof parsed.value === 'string' && parsed.value.length > 0;
    } catch (err) {
      out.identityToken = false;
    }
  }
  fs.writeFileSync(process.env.RESULT_PATH, JSON.stringify(out));
}

main();
`
