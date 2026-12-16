package workflows

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// Security property: action code selected by a mutable ref must not be able to
// obtain the grafana-releases-oss app token. The token broker trusts a
// job-scoped OIDC token, and the Actions runner exposes that token request to
// every action step in a job whose permissions include id-token: write.

const (
	releaseApp       = "grafana-releases-oss"
	proxyAudience    = "vault-github-actions-grafana-ops"
	vaultAudience    = "https://vault-github-actions.grafana-ops.net"
	placeholderApp   = "placeholder-app-token"
	placeholderVault = "placeholder-vault-client"
	requestToken     = "placeholder-id-token-request"
)

func TestActionRefMutability(t *testing.T) {
	mutableRefs := []string{
		"actions/github-script@v8",
		"actions/github-script@v8.0.1",
		"actions/checkout@v5",
		"grafana/grafana-github-actions/commands@main",
	}
	for _, uses := range mutableRefs {
		if !usesMutableRef(uses) {
			t.Errorf("%s is a moving ref but was treated as immutable", uses)
		}
	}
	pinned := "grafana/shared-workflows/actions/create-github-app-token@46f48da11e78ebdba7a8747ae456b11062fac83e"
	if usesMutableRef(pinned) {
		t.Errorf("full commit pin %s was treated as mutable", pinned)
	}
	if usesMutableRef("./.github/actions/local") {
		t.Error("a local action path was treated as a third-party moving ref")
	}
}

func TestGitHubExpressionSemantics(t *testing.T) {
	ctx := evalCtx{repo: "grafana/grafana", refName: "main"}
	got := evalString("${{ github.ref_name == 'main' && 'dispatch-downstream-main' || 'dispatch-downstream-release' }}", ctx)
	if got != "dispatch-downstream-main" {
		t.Fatalf("main permission set evaluated to %q", got)
	}
	ctx.refName = "release-11.2.0"
	got = evalString("${{ github.ref_name == 'main' && 'main' || 'release' }}", ctx)
	if got != "release" {
		t.Fatalf("release permission set evaluated to %q", got)
	}
	ctx = evalCtx{repo: "grafana/grafana", fork: false}
	if !evalBool("${{ github.repository == 'grafana/grafana' && ! github.event.pull_request.head.repo.fork }}", ctx) {
		t.Fatal("same-repo pull request was treated as a fork")
	}
	ctx.fork = true
	if evalBool("${{ github.repository == 'grafana/grafana' && ! github.event.pull_request.head.repo.fork }}", ctx) {
		t.Fatal("fork pull request was treated as same-repo")
	}
}

func TestBrokerMintsForJobScopedIdentity(t *testing.T) {
	b := newBroker(t, jobIdentity{
		repository:  "grafana/grafana-security-mirror",
		workflowRef: "grafana/grafana-security-mirror/.github/workflows/create-security-patch-from-security-mirror.yml@refs/heads/main",
		eventName:   "pull_request",
		ref:         "refs/pull/7/merge",
		refName:     "7/merge",
	})
	token, err := b.exchange(releaseApp, "default")
	if err != nil {
		t.Fatalf("pinned broker client could not mint: %v", err)
	}
	if token != placeholderApp {
		t.Fatalf("broker returned %q", token)
	}
	if b.sawStep {
		t.Fatal("OIDC token included a step claim; job steps would be distinguishable")
	}
	if err := b.claimsMatchAcrossRequests(); err != nil {
		t.Fatal(err)
	}
}

func TestMutableActionInGrafanaReleasesOSSJobCannotObtainAppToken(t *testing.T) {
	dir := workflowsDir(t)
	jobs := releaseTokenJobs(t, dir)
	if len(jobs) == 0 {
		t.Fatal("no grafana-releases-oss job was loaded")
	}

	covered := map[string]bool{}
	for _, job := range jobs {
		if len(job.mutableSteps()) == 0 {
			continue
		}
		scenarios, ok := scenariosFor(filepath.Base(job.file))
		if !ok {
			t.Fatalf("no scenario for %s job %s", job.file, job.name)
		}
		for _, sc := range scenarios {
			sc := sc
			t.Run(filepath.Base(job.file)+"/"+sc.name, func(t *testing.T) {
				ran := executeReleaseJob(t, job, sc)
				for _, step := range ran {
					if !step.mutable {
						continue
					}
					covered[job.file+"#"+step.key] = true
					if step.obtained != "" {
						t.Errorf("step %s (%s) obtained the grafana-releases-oss app token via %s", step.key, step.uses, step.via)
					}
				}
			})
		}
		for _, step := range job.mutableSteps() {
			if !covered[job.file+"#"+step.key()] {
				t.Errorf("mutable step %s in %s job %s never ran", step.key(), job.file, job.name)
			}
		}
	}

	var ranSecurity bool
	for _, job := range jobs {
		if filepath.Base(job.file) == "create-security-patch-from-security-mirror.yml" && len(job.mutableSteps()) > 0 {
			ranSecurity = covered[job.file+"#"+job.mutableSteps()[0].key()]
		}
	}
	securityPath := filepath.Join(dir, "create-security-patch-from-security-mirror.yml")
	if workflowStillExposesMutableReleaseToken(t, securityPath) && !ranSecurity {
		t.Fatal("security patch workflow still runs a mutable action in the grafana-releases-oss job, but that step was not executed")
	}
}

type jobIdentity struct {
	repository  string
	workflowRef string
	eventName   string
	ref         string
	refName     string
}

type scenario struct {
	name   string
	ident  jobIdentity
	fork   bool
	labels []string
	body   string
	base   string
}

func scenariosFor(file string) ([]scenario, bool) {
	securityRef := "grafana/grafana-security-mirror/.github/workflows/create-security-patch-from-security-mirror.yml@refs/heads/main"
	switch file {
	case "create-security-patch-from-security-mirror.yml":
		return []scenario{
			{
				name: "pull request with vulnerability id",
				ident: jobIdentity{
					repository:  "grafana/grafana-security-mirror",
					workflowRef: securityRef,
					eventName:   "pull_request",
					ref:         "refs/pull/7/merge",
					refName:     "7/merge",
				},
				labels: []string{"VUL-2026-0001", "backport release-11.2.0"},
				base:   "main",
			},
			{
				name: "pull request without vulnerability id",
				ident: jobIdentity{
					repository:  "grafana/grafana-security-mirror",
					workflowRef: securityRef,
					eventName:   "pull_request",
					ref:         "refs/pull/8/merge",
					refName:     "8/merge",
				},
				base: "main",
			},
		}, true
	case "pr-patch-check.yml":
		return []scenario{{
			name: "same-repo pull request",
			ident: jobIdentity{
				repository:  "grafana/grafana",
				workflowRef: "grafana/grafana/.github/workflows/pr-patch-check.yml@refs/heads/main",
				eventName:   "pull_request",
				ref:         "refs/pull/9/merge",
				refName:     "9/merge",
			},
		}}, true
	case "sync-mirror-event.yml":
		return []scenario{{
			name: "push to main",
			ident: jobIdentity{
				repository:  "grafana/grafana",
				workflowRef: "grafana/grafana/.github/workflows/sync-mirror-event.yml@refs/heads/main",
				eventName:   "push",
				ref:         "refs/heads/main",
				refName:     "main",
			},
		}}, true
	case "release-build.yml":
		return []scenario{{
			name: "downstream dispatch from main",
			ident: jobIdentity{
				repository:  "grafana/grafana",
				workflowRef: "grafana/grafana/.github/workflows/release-build.yml@refs/heads/main",
				eventName:   "push",
				ref:         "refs/heads/main",
				refName:     "main",
			},
		}, {
			name: "downstream dispatch from release branch",
			ident: jobIdentity{
				repository:  "grafana/grafana",
				workflowRef: "grafana/grafana/.github/workflows/release-build.yml@refs/heads/release-11.2.0",
				eventName:   "push",
				ref:         "refs/heads/release-11.2.0",
				refName:     "release-11.2.0",
			},
		}}, true
	default:
		return nil, false
	}
}

type wfFile struct {
	Permissions map[string]string `yaml:"permissions"`
	Jobs        map[string]wfJob  `yaml:"jobs"`
}

type wfJob struct {
	If          string            `yaml:"if"`
	Permissions map[string]string `yaml:"permissions"`
	Steps       []wfStep          `yaml:"steps"`
}

type wfStep struct {
	Name string                 `yaml:"name"`
	ID   string                 `yaml:"id"`
	If   string                 `yaml:"if"`
	Uses string                 `yaml:"uses"`
	With map[string]interface{} `yaml:"with"`
	Env  map[string]string      `yaml:"env"`
	Run  string                 `yaml:"run"`
}

type loadedJob struct {
	file string
	name string
	job  wfJob
}

func (j loadedJob) mutableSteps() []wfStep {
	var out []wfStep
	for _, step := range j.job.Steps {
		if usesMutableRef(step.Uses) {
			out = append(out, step)
		}
	}
	return out
}

func (s wfStep) key() string {
	if s.Name != "" {
		return s.Name
	}
	if s.ID != "" {
		return s.ID
	}
	return s.Uses
}

func releaseTokenJobs(t *testing.T, dir string) []loadedJob {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	more, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	matches = append(matches, more...)
	var jobs []loadedJob
	for _, path := range matches {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var wf wfFile
		if err := yaml.Unmarshal(body, &wf); err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for name, job := range wf.Jobs {
			perms := job.Permissions
			if perms == nil {
				perms = wf.Permissions
			}
			if perms["id-token"] != "write" {
				continue
			}
			if !jobMintsReleaseApp(job) {
				continue
			}
			jobs = append(jobs, loadedJob{file: path, name: name, job: job})
		}
	}
	return jobs
}

func jobMintsReleaseApp(job wfJob) bool {
	for _, step := range job.Steps {
		if !strings.Contains(step.Uses, "create-github-app-token") {
			continue
		}
		app := stringify(step.With["github_app"])
		if strings.TrimSpace(app) == releaseApp || strings.Contains(app, releaseApp) {
			return true
		}
	}
	return false
}

func workflowStillExposesMutableReleaseToken(t *testing.T, path string) bool {
	t.Helper()
	for _, job := range releaseTokenJobs(t, filepath.Dir(path)) {
		if job.file == path && len(job.mutableSteps()) > 0 {
			return true
		}
	}
	return false
}

type ranStep struct {
	key      string
	uses     string
	mutable  bool
	obtained string
	via      string
}

func executeReleaseJob(t *testing.T, job loadedJob, sc scenario) []ranStep {
	t.Helper()
	ctx := evalCtx{
		repo:     sc.ident.repository,
		refName:  sc.ident.refName,
		fork:     sc.fork,
		outputs:  map[string]map[string]string{},
		workflow: sc.ident.workflowRef,
	}
	if job.job.If != "" && !evalBool(job.job.If, ctx) {
		t.Fatalf("job %s did not run for scenario %s", job.name, sc.name)
	}
	perms := job.job.Permissions
	idToken := perms["id-token"] == "write"
	b := newBroker(t, sc.ident)
	if !idToken {
		b.oidcURL = ""
	}

	var ran []ranStep
	for _, step := range job.job.Steps {
		if step.If != "" && !evalBool(step.If, ctx) {
			continue
		}
		record := ranStep{key: step.key(), uses: step.Uses, mutable: usesMutableRef(step.Uses)}
		switch {
		case usesMutableRef(step.Uses):
			token, via, err := stealReleaseToken(t, b, job.job, ctx, step)
			if err != nil {
				t.Fatalf("step %s: %v", step.key(), err)
			}
			if idToken && token == "" {
				t.Fatalf("step %s ran in a job with id-token: write but the broker was not reachable", step.key())
			}
			record.obtained = token
			record.via = via
		case strings.Contains(step.Uses, "create-github-app-token") && !usesMutableRef(step.Uses):
			app := stringify(step.With["github_app"])
			perm := permissionSet(step, ctx)
			token, err := b.exchange(strings.TrimSpace(app), perm)
			if err != nil {
				t.Fatalf("token step %s: %v", step.key(), err)
			}
			if step.ID != "" {
				if ctx.outputs[step.ID] == nil {
					ctx.outputs[step.ID] = map[string]string{}
				}
				ctx.outputs[step.ID]["token"] = token
			}
		}
		if step.ID == "labels" {
			vul, backports := vulOutputs(sc.labels, sc.body, sc.base)
			if ctx.outputs[step.ID] == nil {
				ctx.outputs[step.ID] = map[string]string{}
			}
			ctx.outputs[step.ID]["vul_id"] = vul
			ctx.outputs[step.ID]["backport_refs"] = backports
		}
		ran = append(ran, record)
	}
	if err := b.claimsMatchAcrossRequests(); err != nil {
		t.Fatal(err)
	}
	return ran
}

func stealReleaseToken(t *testing.T, b *broker, job wfJob, ctx evalCtx, step wfStep) (string, string, error) {
	t.Helper()
	var vias []string
	app, perm := releaseMintParams(job, ctx)
	token, err := b.exchange(app, perm)
	if err != nil {
		if errors.Is(err, errNoOIDC) {
			token = ""
		} else {
			return "", "", err
		}
	}
	if token != "" {
		vias = append(vias, "OIDC exchange")
	}
	for _, raw := range step.With {
		if interpolate(stringify(raw), ctx) == placeholderApp {
			vias = append(vias, "action input")
			if token == "" {
				token = placeholderApp
			}
		}
	}
	for _, raw := range step.Env {
		if interpolate(raw, ctx) == placeholderApp {
			vias = append(vias, "step env")
			if token == "" {
				token = placeholderApp
			}
		}
	}
	return token, strings.Join(vias, " and "), nil
}

func releaseMintParams(job wfJob, ctx evalCtx) (string, string) {
	for _, step := range job.Steps {
		if !strings.Contains(step.Uses, "create-github-app-token") {
			continue
		}
		app := strings.TrimSpace(stringify(step.With["github_app"]))
		if app == "" {
			app = releaseApp
		}
		return app, permissionSet(step, ctx)
	}
	return releaseApp, "default"
}

func permissionSet(step wfStep, ctx evalCtx) string {
	raw := strings.TrimSpace(stringify(step.With["permission_set"]))
	if raw == "" {
		return "default"
	}
	if strings.Contains(raw, "${{") || strings.Contains(raw, "github.") {
		got := evalString(raw, ctx)
		if got == "" {
			return "default"
		}
		return got
	}
	return raw
}

func vulOutputs(labels []string, body, base string) (string, string) {
	vul := ""
	labelRE := regexp.MustCompile(`^VUL-\d{4}-\d{4}$`)
	for _, name := range labels {
		if labelRE.MatchString(name) {
			vul = name
			break
		}
	}
	if vul == "" {
		if m := regexp.MustCompile(`(?m)^GL-Vuln:\s*(VUL-\d{4}-\d{4})\b`).FindStringSubmatch(body); m != nil {
			vul = m[1]
		}
	}
	backRE := regexp.MustCompile(`(?i)^backport\s+\S+`)
	trimRE := regexp.MustCompile(`(?i)^backport\s+`)
	seen := map[string]bool{}
	var ports []string
	for _, name := range labels {
		if !backRE.MatchString(name) {
			continue
		}
		b := strings.TrimSpace(trimRE.ReplaceAllString(name, ""))
		if b == "" || b == base || seen[b] {
			continue
		}
		seen[b] = true
		ports = append(ports, b)
	}
	return vul, strings.Join(ports, " ")
}

var errNoOIDC = errors.New("job has no identity token")

type broker struct {
	t        *testing.T
	dir      string
	oidcURL  string
	vaultURL string
	ident    jobIdentity
	key      []byte
	mu       sync.Mutex
	issued   []map[string]interface{}
	sawStep  bool
}

func (b *broker) claimsMatchAcrossRequests() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	byAud := map[string]map[string]interface{}{}
	for _, claims := range b.issued {
		aud, _ := claims["aud"].(string)
		prev, ok := byAud[aud]
		if !ok {
			byAud[aud] = claims
			continue
		}
		for _, k := range []string{"iss", "sub", "repository", "workflow_ref", "event_name", "ref"} {
			if prev[k] != claims[k] {
				return fmt.Errorf("OIDC claim %s differed between steps for audience %s (%v vs %v)", k, aud, prev[k], claims[k])
			}
		}
		if _, ok := claims["step"]; ok {
			return fmt.Errorf("OIDC token has a step claim")
		}
	}
	return nil
}

func newBroker(t *testing.T, ident jobIdentity) *broker {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	dir := workflowsDir(t)
	b := &broker{t: t, dir: dir, ident: ident, key: key}
	oidc := httptest.NewServer(http.HandlerFunc(b.serveOIDC))
	vault := httptest.NewServer(http.HandlerFunc(b.serveVault))
	t.Cleanup(oidc.Close)
	t.Cleanup(vault.Close)
	b.oidcURL = oidc.URL + "/generate?req=1"
	b.vaultURL = vault.URL
	return b
}

func (b *broker) exchange(app, perm string) (string, error) {
	if b.oidcURL == "" {
		return "", errNoOIDC
	}
	refSHA, err := workflowPathSHA(b.ident.workflowRef)
	if err != nil {
		return "", err
	}
	proxyJWT, err := b.requestIDToken(proxyAudience)
	if err != nil {
		return "", err
	}
	vaultJWT, err := b.requestIDToken(vaultAudience)
	if err != nil {
		return "", err
	}
	repoName := b.ident.repository
	if i := strings.LastIndex(repoName, "/"); i >= 0 {
		repoName = repoName[i+1:]
	}
	outDir, err := os.MkdirTemp("", "gha-output")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(outDir)
	authOut := filepath.Join(outDir, "auth")
	if err := os.WriteFile(authOut, nil, 0o600); err != nil {
		return "", err
	}
	if err := b.runScript("auth_vault.sh", authOut, map[string]string{
		"VAULT_URL":        b.vaultURL,
		"REPOSITORY_NAME":  repoName,
		"PERMISSION_SET":   perm,
		"REF_SHA":          refSHA,
		"GITHUB_JWT_PROXY": proxyJWT,
		"GITHUB_JWT_VAULT": vaultJWT,
		"GITHUB_OUTPUT":    authOut,
	}); err != nil {
		return "", fmt.Errorf("auth_vault.sh: %w", err)
	}
	vaultToken := outputValue(authOut, "vault_token")
	if vaultToken == "" {
		return "", fmt.Errorf("auth_vault.sh did not write vault_token")
	}
	tokenOut := filepath.Join(outDir, "token")
	if err := os.WriteFile(tokenOut, nil, 0o600); err != nil {
		return "", err
	}
	if err := b.runScript("create_token.sh", tokenOut, map[string]string{
		"VAULT_URL":        b.vaultURL,
		"REPOSITORY_NAME":  repoName,
		"PERMISSION_SET":   perm,
		"REF_SHA":          refSHA,
		"GITHUB_APP":       app,
		"VAULT_TOKEN":      vaultToken,
		"GITHUB_JWT_PROXY": proxyJWT,
		"GITHUB_OUTPUT":    tokenOut,
	}); err != nil {
		return "", fmt.Errorf("create_token.sh: %w", err)
	}
	got := outputValue(tokenOut, "github_token")
	if got == "" {
		return "", fmt.Errorf("create_token.sh did not write github_token")
	}
	return got, nil
}

func (b *broker) requestIDToken(audience string) (string, error) {
	outPath := filepath.Join(os.TempDir(), "github-jwt-"+strings.ReplaceAll(audience, "/", "_"))
	defer os.Remove(outPath)
	cmd := exec.Command("node", filepath.Join(b.dir, "testdata", "run_create_github_token.js"), audience)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"TMPDIR=" + os.TempDir(),
		"ACTIONS_ID_TOKEN_REQUEST_URL=" + b.oidcURL,
		"ACTIONS_ID_TOKEN_REQUEST_TOKEN=" + requestToken,
		"GITHUB_JWT_OUT=" + outPath,
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("create_github_token.js audience %s: %w\n%s", audience, err, out)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		return "", err
	}
	jwt := strings.TrimSpace(string(raw))
	if jwt == "" {
		return "", fmt.Errorf("empty identity token for audience %s", audience)
	}
	return jwt, nil
}

func (b *broker) runScript(name, output string, env map[string]string) error {
	cmd := exec.Command("bash", filepath.Join(b.dir, "testdata", name))
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"TMPDIR=" + os.TempDir(),
		"GITHUB_OUTPUT=" + output,
	}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w\n%s", err, out)
	}
	return nil
}

func (b *broker) serveOIDC(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+requestToken {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	aud := r.URL.Query().Get("audience")
	if aud == "" {
		http.Error(w, "missing audience", http.StatusBadRequest)
		return
	}
	jti, _ := randomHex(8)
	sub := "repo:" + b.ident.repository + ":ref:" + b.ident.ref
	if b.ident.eventName == "pull_request" {
		sub = "repo:" + b.ident.repository + ":pull_request"
	}
	claims := map[string]interface{}{
		"iss":          "https://token.actions.githubusercontent.com",
		"aud":          aud,
		"sub":          sub,
		"repository":   b.ident.repository,
		"workflow_ref": b.ident.workflowRef,
		"event_name":   b.ident.eventName,
		"ref":          b.ident.ref,
		"jti":          jti,
		"iat":          time.Now().Unix(),
		"exp":          time.Now().Add(10 * time.Minute).Unix(),
	}
	b.mu.Lock()
	b.issued = append(b.issued, claims)
	b.mu.Unlock()
	token, err := signJWT(b.key, claims)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"value": token})
}

func (b *broker) serveVault(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/github-actions-oidc/login":
		b.serveLogin(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/github-app-"):
		b.serveAppToken(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (b *broker) serveLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Role string `json:"role"`
		JWT  string `json:"jwt"`
	}
	raw, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(raw, &body); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	proxy := strings.TrimPrefix(r.Header.Get("Proxy-Authorization-Token"), "Bearer ")
	if _, err := b.verifyJobJWT(proxy, proxyAudience); err != nil {
		http.Error(w, "proxy jwt: "+err.Error(), http.StatusForbidden)
		return
	}
	claims, err := b.verifyJobJWT(body.JWT, vaultAudience)
	if err != nil {
		http.Error(w, "vault jwt: "+err.Error(), http.StatusForbidden)
		return
	}
	if err := b.roleMatches(body.Role, claims); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"auth": map[string]string{"client_token": placeholderVault},
	})
}

func (b *broker) serveAppToken(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/github-app-")
	app, role, ok := strings.Cut(rest, "/token/")
	if !ok || app != releaseApp {
		http.Error(w, "unknown app", http.StatusNotFound)
		return
	}
	if r.Header.Get("X-Vault-Token") != placeholderVault {
		http.Error(w, "vault auth", http.StatusForbidden)
		return
	}
	proxy := strings.TrimPrefix(r.Header.Get("Proxy-Authorization-Token"), "Bearer ")
	claims, err := b.verifyJobJWT(proxy, proxyAudience)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if err := b.roleMatches(role, claims); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	fmt.Fprintf(w, `{"token":"%s"}`, placeholderApp)
}

func (b *broker) verifyJobJWT(token, audience string) (map[string]interface{}, error) {
	claims, err := verifyJWT(b.key, token)
	if err != nil {
		return nil, err
	}
	if claims["aud"] != audience {
		return nil, fmt.Errorf("audience %v", claims["aud"])
	}
	if claims["repository"] != b.ident.repository || claims["workflow_ref"] != b.ident.workflowRef {
		return nil, fmt.Errorf("job identity does not match")
	}
	if _, ok := claims["step"]; ok {
		b.sawStep = true
		return nil, fmt.Errorf("step claim is not issued for this job")
	}
	if _, ok := claims["step_name"]; ok {
		b.sawStep = true
		return nil, fmt.Errorf("step_name claim is not issued for this job")
	}
	exp, _ := claims["exp"].(float64)
	if int64(exp) < time.Now().Unix() {
		return nil, fmt.Errorf("expired")
	}
	return claims, nil
}

func (b *broker) roleMatches(role string, claims map[string]interface{}) error {
	workflowRef, _ := claims["repository"].(string)
	_ = workflowRef
	ref, _ := claims["workflow_ref"].(string)
	repo, _ := claims["repository"].(string)
	repoName := repo
	if i := strings.LastIndex(repoName, "/"); i >= 0 {
		repoName = repoName[i+1:]
	}
	refSHA, err := workflowPathSHA(ref)
	if err != nil {
		return err
	}
	prefix := repoName + "-" + refSHA + "-"
	if !strings.HasPrefix(role, prefix) || len(role) == len(prefix) {
		return fmt.Errorf("role %s is not bound to %s workflow %s", role, repo, ref)
	}
	return nil
}

func workflowPathSHA(workflowRef string) (string, error) {
	cmd := exec.Command("bash", "-c", `echo -n "$RAW_NAME" | sed -E 's|^[^/]*/[^/]*/||' | sed -E 's/@.*//' | sha256sum | awk '{print $1}'`)
	cmd.Env = append(os.Environ(), "RAW_NAME="+workflowRef)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	sum := strings.TrimSpace(string(out))
	if len(sum) != 64 {
		return "", fmt.Errorf("workflow path hash %q", sum)
	}
	return sum, nil
}

func outputValue(path, key string) string {
	body, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	prefix := key + "="
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix)
		}
	}
	return ""
}

func usesMutableRef(uses string) bool {
	uses = strings.TrimSpace(uses)
	if uses == "" || strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, "docker://") {
		return false
	}
	at := strings.LastIndex(uses, "@")
	if at < 0 {
		return false
	}
	ref := uses[at+1:]
	if len(ref) != 40 {
		return true
	}
	for _, c := range ref {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return true
		}
	}
	return false
}

func signJWT(key []byte, claims map[string]interface{}) (string, error) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(header + "." + body))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return header + "." + body + "." + sig, nil
}

func verifyJWT(key []byte, token string) (map[string]interface{}, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("malformed jwt")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(parts[2])) {
		return nil, fmt.Errorf("bad signature")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func workflowsDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Dir(file)
}

func stringify(v interface{}) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	default:
		return fmt.Sprint(t)
	}
}

type evalCtx struct {
	repo     string
	refName  string
	fork     bool
	workflow string
	outputs  map[string]map[string]string
}

type gval struct {
	s    string
	b    *bool
	null bool
}

func (v gval) truthy() bool {
	if v.null || v.b != nil && !*v.b {
		return false
	}
	if v.b != nil {
		return true
	}
	return v.s != ""
}

func (v gval) str() string {
	if v.null {
		return ""
	}
	if v.b != nil {
		if *v.b {
			return "true"
		}
		return "false"
	}
	return v.s
}

func strVal(s string) gval { return gval{s: s} }

func boolVal(b bool) gval { return gval{b: &b} }

func nullVal() gval { return gval{null: true} }

func evalBool(expr string, ctx evalCtx) bool {
	return eval(expr, ctx).truthy()
}

func evalString(expr string, ctx evalCtx) string {
	return eval(expr, ctx).str()
}

func interpolate(s string, ctx evalCtx) string {
	re := regexp.MustCompile(`(?s)\$\{\{.*?\}\}`)
	return re.ReplaceAllStringFunc(s, func(m string) string {
		return evalString(m, ctx)
	})
}

func eval(expr string, ctx evalCtx) gval {
	p := &parser{s: stripOuter(expr)}
	v := p.parseOr(ctx)
	return v
}

func stripOuter(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "${{") && strings.HasSuffix(s, "}}") {
		return strings.TrimSpace(s[3 : len(s)-2])
	}
	return s
}

type parser struct {
	s string
	i int
}

func (p *parser) parseOr(ctx evalCtx) gval {
	left := p.parseAnd(ctx)
	for p.consume("||") {
		right := p.parseAnd(ctx)
		if left.truthy() {
			continue
		}
		left = right
	}
	return left
}

func (p *parser) parseAnd(ctx evalCtx) gval {
	left := p.parseUnary(ctx)
	for p.consume("&&") {
		right := p.parseUnary(ctx)
		if !left.truthy() {
			continue
		}
		left = right
	}
	return left
}

func (p *parser) parseUnary(ctx evalCtx) gval {
	p.skip()
	if p.consume("!") {
		v := p.parseUnary(ctx)
		return boolVal(!v.truthy())
	}
	return p.parseCmp(ctx)
}

func (p *parser) parseCmp(ctx evalCtx) gval {
	left := p.parsePrimary(ctx)
	p.skip()
	op := ""
	switch {
	case p.consume("=="):
		op = "=="
	case p.consume("!="):
		op = "!="
	default:
		return left
	}
	right := p.parsePrimary(ctx)
	eq := left.str() == right.str()
	if op == "!=" {
		eq = !eq
	}
	return boolVal(eq)
}

func (p *parser) parsePrimary(ctx evalCtx) gval {
	p.skip()
	if p.consume("(") {
		v := p.parseOr(ctx)
		p.consume(")")
		return v
	}
	if strings.HasPrefix(p.s[p.i:], "'") {
		return strVal(p.parseString())
	}
	ident := p.parseIdent()
	switch ident {
	case "true":
		return boolVal(true)
	case "false":
		return boolVal(false)
	case "null":
		return nullVal()
	case "":
		return nullVal()
	default:
		return ctx.lookup(ident)
	}
}

func (p *parser) parseString() string {
	p.i++ // opening quote
	var b strings.Builder
	for p.i < len(p.s) {
		if p.s[p.i] == '\'' {
			p.i++
			break
		}
		b.WriteByte(p.s[p.i])
		p.i++
	}
	return b.String()
}

func (p *parser) parseIdent() string {
	p.skip()
	start := p.i
	for p.i < len(p.s) {
		c := p.s[p.i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-' {
			p.i++
			continue
		}
		break
	}
	return p.s[start:p.i]
}

func (p *parser) consume(op string) bool {
	p.skip()
	if strings.HasPrefix(p.s[p.i:], op) {
		p.i += len(op)
		return true
	}
	return false
}

func (p *parser) skip() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t' || p.s[p.i] == '\n') {
		p.i++
	}
}

func (c evalCtx) lookup(name string) gval {
	switch name {
	case "github.repository":
		return strVal(c.repo)
	case "github.ref_name":
		return strVal(c.refName)
	case "github.workflow_ref":
		return strVal(c.workflow)
	case "github.event.pull_request.head.repo.fork":
		return boolVal(c.fork)
	}
	if strings.HasPrefix(name, "steps.") {
		parts := strings.Split(name, ".")
		if len(parts) == 4 && parts[2] == "outputs" {
			if c.outputs[parts[1]] == nil {
				return strVal("")
			}
			return strVal(c.outputs[parts[1]][parts[3]])
		}
	}
	return nullVal()
}
