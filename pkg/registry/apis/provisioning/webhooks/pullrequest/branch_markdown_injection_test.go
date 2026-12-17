package pullrequest

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"unicode"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/github"
	"github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
)

// placeholderWebhookSecret is an obvious placeholder for the HMAC key the
// GitHub webhook verifier requires. It is not a real credential.
const placeholderWebhookSecret = "webhook-secret"

const (
	gitSyncRepoURL  = "https://github.com/acme/dashboards"
	attackerHost    = "www.evil.example"
	proseMarker     = "zzinjected"
	linkBreakBranch = "x)(www.evil.example"
	proseBranch     = "x)_zzinjected_"
)

// TestGitSyncPullRequestCommentDoesNotInjectBranchRef posts the Git Sync pull
// request comment for a same-repository branch whose name is a legal git ref
// and would break out of a Markdown link destination. The comment Grafana
// hands to GitHub must not gain a link to that branch author's host, or show
// the branch text as comment prose outside a link destination.
func TestGitSyncPullRequestCommentDoesNotInjectBranchRef(t *testing.T) {
	// The scanner below is the stand-in for cmark-gfm's inline link and
	// autolink rules. It has to recognize the breakout on its own, or this
	// test would go green while the comment was still injectable.
	breakout := "[source](https://github.com/acme/dashboards/blob/" + linkBreakBranch + "/dash.json)"
	hrefs, _ := gfmHrefsAndProse(breakout)
	require.True(t, hrefsIncludeHost(hrefs, attackerHost), "markdown scanner missed the branch-name breakout: %q", hrefs)

	for _, tc := range []struct {
		name      string
		branch    string
		dashboard bool
		wantProse bool
	}{
		{name: "dashboard title link", branch: linkBreakBranch, dashboard: true},
		{name: "table source link", branch: linkBreakBranch, dashboard: false},
		{name: "table source link extra text", branch: proseBranch, dashboard: false, wantProse: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := verifiedPullRequestEvent(t, tc.branch)
			require.Equal(t, tc.branch, event.SourceRef)
			require.NotNil(t, event.IsFork)
			require.False(t, *event.IsFork)
			require.Equal(t, "main", event.Branch)

			comment := renderPullRequestComment(t, event.SourceRef, tc.dashboard)
			marker := ""
			if tc.wantProse {
				marker = proseMarker
			}
			assertCommentDoesNotInjectBranch(t, comment, marker)
		})
	}
}

func verifiedPullRequestEvent(t *testing.T, branch string) repository.WebhookEvent {
	t.Helper()
	payload := fmt.Sprintf(`{
		"action": "opened",
		"pull_request": {
			"html_url": "https://github.com/acme/dashboards/pull/7",
			"number": 7,
			"head": {
				"ref": %q,
				"sha": "0123456789abcdef0123456789abcdef01234567",
				"repo": {"id": 42, "html_url": "https://github.com/acme/dashboards"}
			},
			"base": {"ref": "main", "repo": {"id": 42}}
		},
		"repository": {"id": 42, "full_name": "acme/dashboards"}
	}`, branch)

	hooks := github.NewGithubWebhookRepository(nil, "https://grafana.example/webhook", v0alpha1.RawSecureValue(placeholderWebhookSecret))
	req, err := http.NewRequest(http.MethodPost, "/webhook", strings.NewReader(payload))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Event", "pull_request")
	mac := hmac.New(sha256.New, []byte(placeholderWebhookSecret))
	_, _ = mac.Write([]byte(payload))
	req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))

	verified, err := hooks.VerifyRequest(req)
	require.NoError(t, err)
	event, err := hooks.ProcessRequest(context.Background(), verified)
	require.NoError(t, err)
	require.Equal(t, repository.WebhookEventPullRequest, event.Type)
	require.Equal(t, repository.PullRequestActionOpened, event.Action)
	return event
}

func renderPullRequestComment(t *testing.T, branch string, dashboard bool) string {
	t.Helper()
	cfg := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: "dashboards", Namespace: "default"},
		Spec: provisioning.RepositorySpec{
			Type:  provisioning.GitHubRepositoryType,
			Title: "Dashboards",
			GitHub: &provisioning.GitHubRepositoryConfig{
				URL:    gitSyncRepoURL,
				Branch: "main",
			},
		},
	}
	gitRepo := git.NewMockGitRepository(t)
	gitRepo.EXPECT().URL().Return(gitSyncRepoURL).Maybe()
	ghRepo, err := github.NewRepository(context.Background(), cfg, gitRepo, github.ProvideFactory(), v0alpha1.RawSecureValue(""))
	require.NoError(t, err)

	reader := &branchRefRepo{cfg: cfg, urls: ghRepo}
	parser := resources.NewMockParser(t)
	if dashboard {
		obj := &unstructured.Unstructured{Object: map[string]interface{}{
			"apiVersion": "dashboard.grafana.app/v1",
			"kind":       dashboardKind,
			"metadata":   map[string]interface{}{"name": "overview"},
			"spec":       map[string]interface{}{"title": "Overview"},
		}}
		meta, err := utils.MetaAccessor(obj)
		require.NoError(t, err)
		parser.EXPECT().Parse(mock.Anything, mock.Anything).Return(&resources.ParsedResource{
			Info:           &repository.FileInfo{Path: "dash.json", Ref: branch},
			GVK:            schema.GroupVersionKind{Kind: dashboardKind},
			Obj:            obj,
			Meta:           meta,
			DryRunResponse: obj,
			Repo:           provisioning.ResourceRepositoryInfo{Namespace: "default", Name: "dashboards"},
		}, nil)
	} else {
		parser.EXPECT().Parse(mock.Anything, mock.Anything).Return(nil, fmt.Errorf("not a resource"))
	}
	factory := resources.NewMockParserFactory(t)
	factory.EXPECT().GetParser(mock.Anything, mock.Anything).Return(parser, nil)

	renderer := NewMockScreenshotRenderer(t)
	renderer.EXPECT().IsAvailable(mock.Anything).Return(false)
	progress := jobs.NewMockJobProgressRecorder(t)
	progress.EXPECT().SetTotal(mock.Anything, mock.Anything).Return().Maybe()
	progress.EXPECT().SetMessage(mock.Anything, mock.Anything).Return().Maybe()
	progress.EXPECT().RecordDryRun(mock.Anything, mock.Anything).Return().Maybe()

	urls := URLProvider{
		Internal: func(context.Context, string) string { return "https://grafana.example/" },
		Public:   func(context.Context, string) string { return "https://grafana.example/" },
	}
	evaluator := NewEvaluator(renderer, factory, urls, prometheus.NewRegistry()).(*evaluator)
	info, err := evaluator.Evaluate(context.Background(), reader, provisioning.PullRequestJobOptions{
		Ref: branch,
		PR:  7,
		URL: "https://github.com/acme/dashboards/pull/7",
	}, []repository.VersionedFileChange{{
		Action: repository.FileActionCreated,
		Path:   "dash.json",
		Ref:    branch,
	}}, progress)
	require.NoError(t, err)
	require.NotEmpty(t, info.Changes)
	require.NotEmpty(t, info.Changes[0].SourceURL)

	commenter := NewCommenter(false, urls).(*commenter)
	comment, err := commenter.generateComment(context.Background(), info)
	require.NoError(t, err)
	return comment
}

// branchRefRepo is the repository the pull request evaluator reads. Read keeps
// the requested ref on the file, which is what gitRepository.Read stores for a
// blob, and ResourceURLs is the real GitHub URL builder.
type branchRefRepo struct {
	cfg  *provisioning.Repository
	urls repository.RepositoryWithURLs
}

func (r *branchRefRepo) Config() *provisioning.Repository { return r.cfg }

func (r *branchRefRepo) Test(context.Context) (*provisioning.TestResults, error) {
	return nil, nil
}

func (r *branchRefRepo) Read(_ context.Context, path, ref string) (*repository.FileInfo, error) {
	if ref == "" {
		return nil, repository.ErrFileNotFound
	}
	return &repository.FileInfo{Path: path, Ref: ref, Data: []byte("{}\n")}, nil
}

func (r *branchRefRepo) ReadTree(context.Context, string) ([]repository.FileTreeEntry, error) {
	return nil, nil
}

func (r *branchRefRepo) ResourceURLs(ctx context.Context, file *repository.FileInfo) (*provisioning.RepositoryURLs, error) {
	return r.urls.ResourceURLs(ctx, file)
}

func (r *branchRefRepo) RefURLs(ctx context.Context, ref string) (*provisioning.RepositoryURLs, error) {
	return r.urls.RefURLs(ctx, ref)
}

func assertCommentDoesNotInjectBranch(t *testing.T, comment, marker string) {
	t.Helper()
	hrefs, prose := gfmHrefsAndProse(comment)
	for _, href := range hrefs {
		host := hrefHost(href)
		if host == attackerHost || strings.HasSuffix(host, ".evil.example") {
			t.Fatalf("pull request comment links to %s via %s\ncomment:\n%s", host, href, comment)
		}
	}
	if marker != "" && strings.Contains(prose, marker) {
		t.Fatalf("branch text %q is visible outside link destinations\nprose:\n%s\ncomment:\n%s", marker, prose, comment)
	}
}

func hrefsIncludeHost(hrefs []string, host string) bool {
	for _, href := range hrefs {
		if hrefHost(href) == host {
			return true
		}
	}
	return false
}

func hrefHost(href string) string {
	raw := href
	if strings.HasPrefix(raw, "www.") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// gfmHrefsAndProse collects inline link destinations and autolinks the way
// cmark-gfm closes a destination at an unmatched ")" and recognizes www.
// autolinks after "(", then returns the comment text that is not inside those
// destinations. Callers use it to see what a reviewer can click or read.
func gfmHrefsAndProse(src string) ([]string, string) {
	n := len(src)
	mask := make([]bool, n)
	var hrefs []string
	for i := 0; i < n-1; i++ {
		if src[i] != ']' || src[i+1] != '(' {
			continue
		}
		destStart := i + 2
		if destStart >= n {
			break
		}
		var contentStart, contentEnd, closeAt int
		if src[destStart] == '<' {
			rel := strings.IndexByte(src[destStart+1:], '>')
			if rel < 0 {
				continue
			}
			contentStart = destStart + 1
			contentEnd = destStart + 1 + rel
			closeAt = contentEnd + 1
			if closeAt >= n || src[closeAt] != ')' {
				continue
			}
		} else {
			closeAt = scanLinkClose(src, destStart)
			if closeAt < 0 {
				continue
			}
			contentStart = destStart
			contentEnd = closeAt
		}
		hrefs = append(hrefs, src[contentStart:contentEnd])
		for k := contentStart; k < contentEnd; k++ {
			mask[k] = true
		}
		i = closeAt
	}
	for i := 0; i < n; i++ {
		if mask[i] {
			continue
		}
		if src[i] == '<' {
			if end, href, ok := scanAngleAutolink(src, i); ok {
				hrefs = append(hrefs, href)
				for k := i; k < end; k++ {
					mask[k] = true
				}
				i = end - 1
			}
			continue
		}
		if i+4 <= n && src[i:i+4] == "www." && autolinkPrevOK(src, i) {
			if end, ok := scanExtendedWWW(src, i); ok {
				hrefs = append(hrefs, "http://"+src[i:end])
				for k := i; k < end && k < n; k++ {
					mask[k] = true
				}
				i = end - 1
			}
		}
	}
	var b strings.Builder
	for i := 0; i < n; i++ {
		if !mask[i] {
			b.WriteByte(src[i])
		}
	}
	return hrefs, b.String()
}

func autolinkPrevOK(src string, i int) bool {
	if i == 0 {
		return true
	}
	switch src[i-1] {
	case ' ', '\n', '\t', '\r', '*', '_', '~', '(':
		return true
	default:
		return false
	}
}

func scanLinkClose(s string, offset int) int {
	nb := 0
	for i := offset; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && unicode.IsPunct(rune(s[i+1])) {
			i++
			continue
		}
		switch s[i] {
		case '(':
			nb++
			if nb > 32 {
				return -1
			}
		case ')':
			if nb == 0 {
				return i
			}
			nb--
		case ' ', '\n', '\t', '\r':
			return -1
		}
	}
	return -1
}

func scanAngleAutolink(s string, i int) (int, string, bool) {
	j := i + 1
	if j >= len(s) || !isAlpha(s[j]) {
		return 0, "", false
	}
	scheme := 0
	for j < len(s) && scheme < 32 && (isAlpha(s[j]) || isDigit(s[j]) || s[j] == '+' || s[j] == '.' || s[j] == '-') {
		j++
		scheme++
	}
	if scheme < 2 || j >= len(s) || s[j] != ':' {
		return 0, "", false
	}
	j++
	start := i + 1
	for j < len(s) {
		c := s[j]
		if c == '>' {
			return j + 1, s[start:j], true
		}
		if c == ' ' || c == '\n' || c == '<' || c < 0x20 {
			return 0, "", false
		}
		j++
	}
	return 0, "", false
}

func scanExtendedWWW(s string, i int) (int, bool) {
	dom, ok := validDomain(s[i+4:])
	if !ok {
		return 0, false
	}
	end := i + 4 + dom
	for end < len(s) {
		c := s[end]
		if c == ' ' || c == '\n' || c == '\t' || c == '\r' || c == '<' {
			break
		}
		end++
	}
	text := trimAutolinkTail(s[i:end])
	if !strings.HasPrefix(text, "www.") {
		return 0, false
	}
	return i + len(text), true
}

func trimAutolinkTail(s string) string {
	punct := "?!,.:*_~"
	for {
		trimmed := strings.TrimRight(s, punct)
		if strings.HasSuffix(trimmed, ")") {
			opens, closes := 0, 0
			for _, c := range trimmed {
				switch c {
				case '(':
					opens++
				case ')':
					closes++
				}
			}
			if closes > opens {
				s = trimmed[:len(trimmed)-1]
				continue
			}
		}
		return trimmed
	}
}

func validDomain(s string) (int, bool) {
	i := 0
	var segs []string
	for i < len(s) {
		start := i
		for i < len(s) && (isAlnum(s[i]) || s[i] == '_' || s[i] == '-') {
			i++
		}
		if i == start {
			return 0, false
		}
		segs = append(segs, s[start:i])
		if i < len(s) && s[i] == '.' {
			i++
			if i >= len(s) {
				return 0, false
			}
			continue
		}
		break
	}
	if len(segs) < 2 {
		return 0, false
	}
	for _, seg := range segs[len(segs)-2:] {
		if strings.Contains(seg, "_") {
			return 0, false
		}
	}
	return i, true
}

func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlnum(c byte) bool { return isAlpha(c) || isDigit(c) }
