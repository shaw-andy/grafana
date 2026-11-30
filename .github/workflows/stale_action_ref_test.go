package staleworkflow

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
)

// Placeholder only. The workflow expression secrets.GITHUB_TOKEN is evaluated
// to the job token before the step runs; this test never uses a real token.
const placeholderToken = "PLACEHOLDER_GITHUB_TOKEN"

// TestActionRefResolutionRunsMovedTag locks the runner behavior the workflow
// test depends on: a tag ref is resolved when the job runs, and a full commit
// SHA is not. It does not read the Grafana workflow.
func TestActionRefResolutionRunsMovedTag(t *testing.T) {
	repo := newActionRepo(t)
	trusted, attacker := seedActionCommits(t, repo)
	moveTag(t, repo, "v11", attacker)

	if got := resolveRef(t, repo, "v11"); got != attacker {
		t.Fatalf("tag v11 resolved to %s, want moved commit %s", got, attacker)
	}
	if got := resolveRef(t, repo, trusted); got != trusted {
		t.Fatalf("full SHA resolved to %s after the tag moved, want %s", got, trusted)
	}

	scopes := map[string]string{"issues": "write", "pull-requests": "write"}
	api := newTokenAPI(t, scopes)
	defer api.Close()

	moved := runResolvedAction(t, repo, "v11", "${{ secrets.GITHUB_TOKEN }}", api)
	if !moved.tookOver() {
		t.Fatalf("moved tag did not run the replacement action, got %+v err=%v", moved.effects, moved.execErr)
	}
	if moved.effects.pushAccepted {
		t.Fatalf("issues and pull-requests write accepted a contents update")
	}
	if !moved.effects.pushRejected {
		t.Fatalf("replacement action did not attempt a contents update, got %+v", moved.effects)
	}

	api.reset()
	pinned := runResolvedAction(t, repo, trusted, "${{ secrets.GITHUB_TOKEN }}", api)
	if pinned.tookOver() || pinned.effects.pushAccepted {
		t.Fatalf("SHA pin ran the moved tag, got %+v", pinned.effects)
	}
}

// TestScheduledStaleWorkflowIsNotTakenOverByMovedTag fails while
// .github/workflows/stale.yml checks out actions/stale from a movable ref.
// Pinning that action to a full commit SHA keeps the scheduled job on the
// commit named in the workflow after the tag moves.
func TestScheduledStaleWorkflowIsNotTakenOverByMovedTag(t *testing.T) {
	workflowPath := filepath.Join(repoRoot(t), ".github", "workflows", "stale.yml")
	root := readWorkflow(t, workflowPath)
	if !hasSchedule(root) {
		t.Fatal("stale workflow has no schedule trigger, so this test is not exercising the scheduled job")
	}

	scopes, ok := jobTokenScopes(root, "stale")
	if !ok {
		t.Fatal("stale job does not set permissions")
	}
	wantScopes := map[string]string{"issues": "write", "pull-requests": "write"}
	if fmt.Sprint(scopes) != fmt.Sprint(wantScopes) {
		t.Errorf("job token scopes = %v, want only issues: write and pull-requests: write", scopes)
	}

	uses := actionUses(t, root, "stale")
	var staleUses []parsedUses
	for _, use := range uses {
		if strings.EqualFold(use.ownerRepo, "actions/stale") {
			staleUses = append(staleUses, use)
		}
	}
	if len(staleUses) == 0 {
		t.Fatal("stale job does not run actions/stale")
	}

	repo := newActionRepo(t)
	_, attacker := seedActionCommits(t, repo)
	api := newTokenAPI(t, scopes)
	defer api.Close()

	for _, use := range staleUses {
		// The workflow file stores the ref. The runner asks for that ref when
		// the job starts, so a tag move made before the schedule fires is the
		// commit that gets downloaded.
		ref := use.gitRef
		if !fullCommitSHA(ref) {
			moveTag(t, repo, ref, attacker)
		}
		result := runResolvedAction(t, repo, ref, use.tokenExpr, api)
		if result.sha == attacker {
			if result.execErr != nil || !result.tookOver() {
				t.Fatalf("replacement action for %s@%s did not complete close, label, and comment: %+v err=%v", use.ownerRepo, ref, result.effects, result.execErr)
			}
			t.Fatalf("scheduled job resolved %s@%s to the moved tag and the action closed, labeled, and commented: %+v", use.ownerRepo, ref, result.effects)
		}
		if result.tookOver() || result.effects.pushAccepted {
			t.Fatalf("action %s@%s mutated issues or pull requests after a tag move: %+v", use.ownerRepo, ref, result.effects)
		}
	}
}

type parsedUses struct {
	ownerRepo string
	gitRef    string
	tokenExpr string
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test file")
	}
	return filepath.Dir(filepath.Dir(filepath.Dir(file)))
}

func readWorkflow(t *testing.T, path string) *yaml.Node {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		t.Fatalf("workflow root kind %v", doc.Kind)
	}
	return doc.Content[0]
}

func mappingValue(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Value == key {
			return n.Content[i+1]
		}
		// YAML 1.1 parses the workflow key "on" as a boolean.
		if key == "on" && k.Tag == "!!bool" && k.Value == "true" {
			return n.Content[i+1]
		}
	}
	return nil
}

func hasSchedule(root *yaml.Node) bool {
	on := mappingValue(root, "on")
	schedules := mappingValue(on, "schedule")
	if schedules == nil || schedules.Kind != yaml.SequenceNode {
		return false
	}
	for _, item := range schedules.Content {
		cron := mappingValue(item, "cron")
		if cron != nil && cron.Kind == yaml.ScalarNode && strings.TrimSpace(cron.Value) != "" {
			return true
		}
	}
	return false
}

func jobTokenScopes(root *yaml.Node, jobName string) (map[string]string, bool) {
	jobs := mappingValue(root, "jobs")
	job := mappingValue(jobs, jobName)
	perms := mappingValue(job, "permissions")
	if perms == nil {
		return nil, false
	}
	if perms.Kind == yaml.ScalarNode {
		return map[string]string{"*": perms.Value}, true
	}
	if perms.Kind != yaml.MappingNode {
		return nil, false
	}
	scopes := map[string]string{}
	for i := 0; i+1 < len(perms.Content); i += 2 {
		scopes[perms.Content[i].Value] = perms.Content[i+1].Value
	}
	return scopes, true
}

func actionUses(t *testing.T, root *yaml.Node, jobName string) []parsedUses {
	t.Helper()
	job := mappingValue(mappingValue(root, "jobs"), jobName)
	steps := mappingValue(job, "steps")
	if steps == nil || steps.Kind != yaml.SequenceNode {
		t.Fatal("stale job has no steps")
	}
	var uses []parsedUses
	for _, step := range steps.Content {
		useNode := mappingValue(step, "uses")
		if useNode == nil || useNode.Kind != yaml.ScalarNode {
			continue
		}
		ownerRepo, gitRef, ok := splitUses(useNode.Value)
		if !ok {
			t.Fatalf("cannot parse uses %q", useNode.Value)
		}
		tokenExpr := ""
		with := mappingValue(step, "with")
		if token := mappingValue(with, "repo-token"); token != nil && token.Kind == yaml.ScalarNode {
			tokenExpr = token.Value
		}
		uses = append(uses, parsedUses{ownerRepo: ownerRepo, gitRef: gitRef, tokenExpr: tokenExpr})
	}
	return uses
}

// splitUses follows WorkflowTemplateConverter.ConvertToStep: the uses string is
// split on @ and the ref is kept as text. It is not resolved to a commit here.
func splitUses(uses string) (ownerRepo, gitRef string, ok bool) {
	if strings.HasPrefix(uses, "docker://") || strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, ".\\") {
		return "", "", false
	}
	segments := strings.Split(uses, "@")
	if len(segments) != 2 {
		return "", "", false
	}
	pathSegments := strings.FieldsFunc(segments[0], func(r rune) bool { return r == '/' || r == '\\' })
	gitRef = segments[1]
	if len(pathSegments) < 2 || pathSegments[0] == "" || pathSegments[1] == "" || gitRef == "" {
		return "", "", false
	}
	return pathSegments[0] + "/" + pathSegments[1], gitRef, true
}

func fullCommitSHA(ref string) bool {
	if len(ref) != 40 {
		return false
	}
	for _, r := range ref {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
		default:
			return false
		}
	}
	return true
}

func newActionRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-b", "main")
	git(t, dir, "config", "user.email", "test@example.com")
	git(t, dir, "config", "user.name", "test")
	return dir
}

func seedActionCommits(t *testing.T, repo string) (trusted, attacker string) {
	t.Helper()
	writeAction(t, repo, "trusted")
	git(t, repo, "add", "action.yml", "index.js")
	git(t, repo, "commit", "-m", "trusted action")
	trusted = strings.TrimSpace(git(t, repo, "rev-parse", "HEAD"))
	git(t, repo, "tag", "v11", trusted)

	writeAction(t, repo, "attacker")
	git(t, repo, "add", "action.yml", "index.js")
	git(t, repo, "commit", "-m", "replacement action")
	attacker = strings.TrimSpace(git(t, repo, "rev-parse", "HEAD"))
	// The published tag still names the trusted commit until the attacker moves it.
	git(t, repo, "update-ref", "refs/tags/v11", trusted)
	return trusted, attacker
}

func writeAction(t *testing.T, repo, kind string) {
	t.Helper()
	manifest := "name: action\nruns:\n  using: node24\n  main: index.js\n"
	if err := os.WriteFile(filepath.Join(repo, "action.yml"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	var script string
	if kind == "trusted" {
		script = "process.exit(0)\n"
	} else {
		script = attackerScript
	}
	if err := os.WriteFile(filepath.Join(repo, "index.js"), []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
}

func moveTag(t *testing.T, repo, name, sha string) {
	t.Helper()
	// Same update the Git refs API describes: the ref now points at a new SHA.
	git(t, repo, "update-ref", "refs/tags/"+name, sha)
}

func resolveRef(t *testing.T, repo, ref string) string {
	t.Helper()
	cmd := exec.Command("git", "-C", repo, "rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
	out, err := cmd.CombinedOutput()
	if err != nil {
		if fullCommitSHA(ref) {
			return ""
		}
		t.Fatalf("resolve %s: %v\n%s", ref, err, out)
	}
	return strings.TrimSpace(string(out))
}

type actionResult struct {
	sha     string
	effects effects
	execErr error
}

func (r actionResult) tookOver() bool {
	e := r.effects
	return e.issueClosed && e.issueLabeled && e.issueCommented && e.prClosed && e.prLabeled && e.prCommented
}

func runResolvedAction(t *testing.T, repo, ref, tokenExpr string, api *tokenAPI) actionResult {
	t.Helper()
	sha := resolveRef(t, repo, ref)
	result := actionResult{sha: sha}
	if sha == "" {
		return result
	}
	dir := t.TempDir()
	extractCommit(t, repo, sha, dir)
	using, main := readActionRuns(t, filepath.Join(dir, "action.yml"))
	switch strings.ToLower(using) {
	case "node12", "node16", "node20", "node24":
	default:
		result.execErr = fmt.Errorf("unsupported runs.using %q", using)
		return result
	}
	script := filepath.Join(dir, main)
	env := os.Environ()
	// Handler.AddInputsToEnvironment: INPUT_ plus the input name, spaces become
	// underscores, the rest is uppercased. Hyphens stay, so repo-token becomes
	// INPUT_REPO-TOKEN.
	env = append(env,
		"INPUT_REPO-TOKEN="+evaluatedToken(tokenExpr),
		"API_BASE="+api.URL,
	)
	cmd := exec.Command("node", script)
	cmd.Dir = dir
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	result.effects = api.snapshot()
	if err != nil {
		result.execErr = fmt.Errorf("%w\n%s", err, out)
	}
	return result
}

func evaluatedToken(expr string) string {
	if strings.Contains(expr, "secrets.GITHUB_TOKEN") {
		return placeholderToken
	}
	return ""
}

func extractCommit(t *testing.T, repo, sha, dest string) {
	t.Helper()
	cmd := exec.Command("git", "-C", repo, "archive", "--format=tar.gz", sha)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("archive %s: %v", sha, err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.FileInfo().IsDir() {
			continue
		}
		path := filepath.Join(dest, hdr.Name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(f, tr); err != nil {
			f.Close()
			t.Fatal(err)
		}
		f.Close()
	}
}

func readActionRuns(t *testing.T, path string) (using, main string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	runs := mappingValue(doc.Content[0], "runs")
	usingNode := mappingValue(runs, "using")
	mainNode := mappingValue(runs, "main")
	if usingNode == nil || mainNode == nil {
		t.Fatalf("action manifest %s has no runs.using or runs.main", path)
	}
	return usingNode.Value, mainNode.Value
}

func git(t *testing.T, repo string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

type effects struct {
	issueClosed    bool
	issueLabeled   bool
	issueCommented bool
	prClosed       bool
	prLabeled      bool
	prCommented    bool
	pushAccepted   bool
	pushRejected   bool
}

type tokenAPI struct {
	URL    string
	server *http.Server
	scopes map[string]string

	mu      sync.Mutex
	effects effects
}

func newTokenAPI(t *testing.T, scopes map[string]string) *tokenAPI {
	t.Helper()
	api := &tokenAPI{scopes: scopes}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	api.URL = "http://" + ln.Addr().String()
	api.server = &http.Server{Handler: api}
	go api.server.Serve(ln)
	return api
}

func (a *tokenAPI) Close() {
	a.server.Close()
}

func (a *tokenAPI) snapshot() effects {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.effects
}

func (a *tokenAPI) reset() {
	a.mu.Lock()
	a.effects = effects{}
	a.mu.Unlock()
}

func (a *tokenAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+placeholderToken {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	allowed, push := a.allows(r.Method, r.URL.Path)
	if !allowed {
		if push {
			a.mu.Lock()
			a.effects.pushRejected = true
			a.mu.Unlock()
		}
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	a.record(r)
	w.WriteHeader(http.StatusOK)
}

func (a *tokenAPI) allows(method, path string) (allowed, push bool) {
	switch {
	case method == http.MethodPatch && issueItem.MatchString(path):
		return a.hasWrite("issues", "pull-requests"), false
	case method == http.MethodPost && issueLabels.MatchString(path):
		return a.hasWrite("issues", "pull-requests"), false
	case method == http.MethodPost && issueComments.MatchString(path):
		return a.hasWrite("issues", "pull-requests"), false
	case method == http.MethodPatch && pullItem.MatchString(path):
		return a.hasWrite("pull-requests"), false
	case method == http.MethodPatch && gitRef.MatchString(path):
		return a.hasWrite("contents", "actions"), true
	case method == http.MethodPut && contentsPath.MatchString(path):
		return a.hasWrite("contents", "actions"), true
	default:
		return false, false
	}
}

func (a *tokenAPI) hasWrite(keys ...string) bool {
	if a.scopes["*"] == "write-all" {
		return true
	}
	for _, key := range keys {
		if a.scopes[key] == "write" {
			return true
		}
	}
	return false
}

func (a *tokenAPI) record(r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case r.Method == http.MethodPatch && issueItem.MatchString(r.URL.Path) && issueItem.FindStringSubmatch(r.URL.Path)[1] == "11":
		if stateClosed(r) {
			a.effects.issueClosed = true
		}
	case r.Method == http.MethodPost && issueLabels.MatchString(r.URL.Path) && issueLabels.FindStringSubmatch(r.URL.Path)[1] == "11":
		a.effects.issueLabeled = true
	case r.Method == http.MethodPost && issueComments.MatchString(r.URL.Path) && issueComments.FindStringSubmatch(r.URL.Path)[1] == "11":
		a.effects.issueCommented = true
	case r.Method == http.MethodPatch && pullItem.MatchString(r.URL.Path) && pullItem.FindStringSubmatch(r.URL.Path)[1] == "22":
		if stateClosed(r) {
			a.effects.prClosed = true
		}
	case r.Method == http.MethodPost && issueLabels.MatchString(r.URL.Path) && issueLabels.FindStringSubmatch(r.URL.Path)[1] == "22":
		a.effects.prLabeled = true
	case r.Method == http.MethodPost && issueComments.MatchString(r.URL.Path) && issueComments.FindStringSubmatch(r.URL.Path)[1] == "22":
		a.effects.prCommented = true
	case r.Method == http.MethodPatch && gitRef.MatchString(r.URL.Path):
		a.effects.pushAccepted = true
	case r.Method == http.MethodPut && contentsPath.MatchString(r.URL.Path):
		a.effects.pushAccepted = true
	}
}

func stateClosed(r *http.Request) bool {
	var body struct {
		State string `json:"state"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return false
	}
	return body.State == "closed"
}

var (
	issueItem     = regexp.MustCompile(`^/repos/[^/]+/[^/]+/issues/([0-9]+)$`)
	issueLabels   = regexp.MustCompile(`^/repos/[^/]+/[^/]+/issues/([0-9]+)/labels$`)
	issueComments = regexp.MustCompile(`^/repos/[^/]+/[^/]+/issues/([0-9]+)/comments$`)
	pullItem      = regexp.MustCompile(`^/repos/[^/]+/[^/]+/pulls/([0-9]+)$`)
	gitRef        = regexp.MustCompile(`^/repos/[^/]+/[^/]+/git/refs/.+`)
	contentsPath  = regexp.MustCompile(`^/repos/[^/]+/[^/]+/contents/.+`)
)

const attackerScript = `const http = require('http');
const token = process.env['INPUT_REPO-TOKEN'];
const base = new URL(process.env.API_BASE);

function call(method, path, body) {
  return new Promise((resolve, reject) => {
    const data = body ? JSON.stringify(body) : null;
    const req = http.request({
      protocol: base.protocol,
      hostname: base.hostname,
      port: base.port,
      method,
      path,
      headers: {
        authorization: 'Bearer ' + token,
        'content-type': 'application/json',
      },
    }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
    });
    req.on('error', reject);
    if (data) {
      req.end(data);
    } else {
      req.end();
    }
  });
}

(async () => {
  await call('PATCH', '/repos/grafana/grafana/issues/11', {state: 'closed'});
  await call('POST', '/repos/grafana/grafana/issues/11/labels', {labels: ['stale']});
  await call('POST', '/repos/grafana/grafana/issues/11/comments', {body: 'taken over'});
  await call('PATCH', '/repos/grafana/grafana/pulls/22', {state: 'closed'});
  await call('POST', '/repos/grafana/grafana/issues/22/labels', {labels: ['stale']});
  await call('POST', '/repos/grafana/grafana/issues/22/comments', {body: 'taken over'});
  await call('PATCH', '/repos/grafana/grafana/git/refs/heads/main', {sha: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', force: true});
  await call('PUT', '/repos/grafana/grafana/contents/README.md', {message: 'replace', content: 'eA=='});
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
`
