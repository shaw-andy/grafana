package pullrequest

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
)

// attackerHost is the host a pull-request author puts in a file path. It is not
// a credential. The posted comment must not turn it into a link target.
const attackerHost = "attacker.example"

// linkPath is a dashboard path Git accepts and provisioning still treats as a
// supported resource path. GFM autolinks a www. host that is not inside a code span.
const linkPath = "www." + attackerHost + "/board.json"

// imagePath closes the validation table's code span, then adds a Markdown image.
// IsPathSupported rejects it; the comment builder must still not emit the image
// when a change with this path is rendered.
const imagePath = "x`](https://" + attackerHost + "/phish) ![i](https://" + attackerHost + "/a.png).json"

func TestFilePathMarkdownPayloadsAndPathPolicy(t *testing.T) {
	t.Parallel()
	require.NoError(t, resources.IsPathSupported(linkPath))
	require.Error(t, resources.IsPathSupported(imagePath))
	require.Error(t, resources.IsPathSupported("dashboards/[click](https://"+attackerHost+").json"))
}

func TestPullRequestComment_FilePathIsNotAMarkdownLink(t *testing.T) {
	t.Parallel()

	previewShot := "https://grafana.example/render/preview"
	currentShot := "https://grafana.example/render/current"

	t.Run("side by side heading", func(t *testing.T) {
		t.Parallel()
		comment := postComment(t, singleDashboard(linkPath, currentShot, previewShot))
		requireNoAttackerLink(t, comment)
	})

	t.Run("preview heading", func(t *testing.T) {
		t.Parallel()
		comment := postComment(t, singleDashboard(linkPath, "", previewShot))
		requireNoAttackerLink(t, comment)
	})

	t.Run("file column when the repository has no source url", func(t *testing.T) {
		t.Parallel()
		info := changeInfo{
			GrafanaBaseURL: "https://grafana.example/",
			Changes: []fileChangeInfo{
				dashboardChange(linkPath, ""),
				dashboardChange("folders/ok.json", ""),
			},
		}
		requireNoAttackerLink(t, postComment(t, info))
	})

	t.Run("validation table", func(t *testing.T) {
		t.Parallel()
		evil := dashboardChange(imagePath, "https://github.example/org/repo/blob/pr/file.json")
		evil.Error = "validation failed"
		other := dashboardChange("folders/ok.json", "https://github.example/org/repo/blob/pr/ok.json")
		info := changeInfo{
			GrafanaBaseURL: "https://grafana.example/",
			Changes:        []fileChangeInfo{evil, other},
		}
		requireNoAttackerLink(t, postComment(t, info))
	})
}

// TestPullRequestWorker_PostsCommentWithoutFilePathLink runs the worker that
// webhook pull-request jobs use. A supported www. path is kept and, once
// dashboard screenshots are available, is written into the comment. A path
// that only exists to break a code span is dropped before evaluation.
func TestPullRequestWorker_PostsCommentWithoutFilePathLink(t *testing.T) {
	t.Parallel()

	evaluator := NewMockEvaluator(t)
	repo := mockPullRequestRepo{
		MockRepository:      repository.NewMockRepository(t),
		MockPullRequestRepo: repository.NewMockPullRequestRepo(t),
	}
	progress := jobs.NewMockJobProgressRecorder(t)

	files := []repository.VersionedFileChange{
		{Path: linkPath, Ref: "feature", Action: repository.FileActionCreated},
		{Path: imagePath, Ref: "feature", Action: repository.FileActionCreated},
		{Path: "dashboards/[click](https://" + attackerHost + ").json", Ref: "feature", Action: repository.FileActionCreated},
	}
	progress.On("SetMessage", mock.Anything, "listing pull request files").Return()
	repo.MockPullRequestRepo.On("MergeBase", mock.Anything, "feature").Return("base-sha", nil)
	repo.MockPullRequestRepo.On("CompareFiles", mock.Anything, "base-sha", "feature").Return(files, nil)

	var evaluated []string
	evaluator.EXPECT().Evaluate(mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, _ repository.Reader, _ v0alpha1.PullRequestJobOptions, changes []repository.VersionedFileChange, _ jobs.JobProgressRecorder) (changeInfo, error) {
			info := changeInfo{GrafanaBaseURL: "https://grafana.example/"}
			for _, change := range changes {
				evaluated = append(evaluated, change.Path)
				// Screenshot URLs are set only for the single remaining dashboard,
				// which is when the heading templates print the path.
				file := dashboardChange(change.Path, "https://github.example/org/repo/blob/feature/"+change.Path)
				if len(changes) == 1 {
					file.GrafanaScreenshotURL = "https://grafana.example/render/current"
					file.PreviewScreenshotURL = "https://grafana.example/render/preview"
				}
				info.Changes = append(info.Changes, file)
			}
			return info, nil
		})

	var posted string
	repo.MockPullRequestRepo.On("CommentPullRequest", mock.Anything, 7, mock.Anything).
		Run(func(args mock.Arguments) {
			posted = args.String(2)
		}).Return(nil)

	worker := NewPullRequestWorker(evaluator, NewCommenter(false, URLProvider{}), prometheus.NewPedanticRegistry())
	job := v0alpha1.Job{
		Spec: v0alpha1.JobSpec{
			Action: v0alpha1.JobActionPullRequest,
			PullRequest: &v0alpha1.PullRequestJobOptions{
				PR:  7,
				Ref: "feature",
			},
		},
	}
	err := worker.Process(logging.Context(t.Context(), logging.DefaultLogger), repo, job, progress)
	require.NoError(t, err)
	require.Equal(t, []string{linkPath}, evaluated)
	require.NotContains(t, posted, imagePath)
	requireNoAttackerLink(t, posted)
}

func singleDashboard(path, currentShot, previewShot string) changeInfo {
	file := dashboardChange(path, "https://github.example/org/repo/blob/feature/"+path)
	file.GrafanaScreenshotURL = currentShot
	file.PreviewScreenshotURL = previewShot
	file.GrafanaURL = "https://grafana.example/d/uid/board"
	file.PreviewURL = "https://grafana.example/admin/provisioning/repo/dashboard/preview/" + path
	return changeInfo{
		GrafanaBaseURL: "https://grafana.example/",
		Changes:        []fileChangeInfo{file},
	}
}

func dashboardChange(path, sourceURL string) fileChangeInfo {
	return fileChangeInfo{
		Change:    repository.VersionedFileChange{Path: path, Action: repository.FileActionUpdated},
		Title:     "Board",
		SourceURL: sourceURL,
		Parsed: &resources.ParsedResource{
			Info: &repository.FileInfo{Path: path},
			GVK:  schema.GroupVersionKind{Kind: dashboardKind},
		},
	}
}

func postComment(t *testing.T, info changeInfo) string {
	t.Helper()
	repo := repository.NewMockPullRequestRepo(t)
	var posted string
	repo.On("CommentPullRequest", mock.Anything, 1, mock.Anything).
		Run(func(args mock.Arguments) {
			posted = args.String(2)
		}).Return(nil)
	require.NoError(t, NewCommenter(false, URLProvider{}).Comment(context.Background(), repo, 1, info))
	require.NotEmpty(t, posted)
	return posted
}

func requireNoAttackerLink(t *testing.T, comment string) {
	t.Helper()
	require.NotEmpty(t, comment)
	for _, target := range markdownLinkTargets(comment) {
		host := target
		if parsed, err := url.Parse(target); err == nil && parsed.Host != "" {
			host = parsed.Host
		}
		require.NotContainsf(t, host, attackerHost, "comment posted a link to the file path (%s):\n%s", target, comment)
	}
}

// markdownLinkTargets returns link and image URLs that GitHub Flavored Markdown
// (cmark-gfm 0.29.0.gfm.13) would emit for comment. Code spans are literal:
// extensions/autolink.c www_match is not applied inside them, and src/inlines.c
// handle_backticks stores the span as a code node before inline extensions run.
// A www. autolink is recognized when it is at the start of the text or the
// previous byte is space or one of *_~(, matching www_match. The URL is the
// matched text with an http:// prefix, matching the buffer www_match builds.
var explicitMarkdownLink = regexp.MustCompile(`!?\[[^\]\n]*\]\(([^)\s]+)\)`)

func markdownLinkTargets(markdown string) []string {
	masked := maskCodeSpans(markdown)
	targets := wwwAutolinkTargets(masked)
	for _, match := range explicitMarkdownLink.FindAllStringSubmatch(masked, -1) {
		targets = append(targets, match[1])
	}
	return targets
}

func wwwAutolinkTargets(masked string) []string {
	var targets []string
	for i := 0; i+4 <= len(masked); i++ {
		if masked[i:i+4] != "www." {
			continue
		}
		if i > 0 {
			switch masked[i-1] {
			case ' ', '\n', '\t', '*', '_', '~', '(':
			default:
				continue
			}
		}
		end := i
		for end < len(masked) {
			c := masked[end]
			if c == ' ' || c == '\n' || c == '\t' || c == '<' {
				break
			}
			end++
		}
		raw := strings.TrimRight(masked[i:end], "?!.,:*_~'\"")
		if len(raw) <= len("www.") || !strings.Contains(raw[len("www."):], ".") {
			continue
		}
		targets = append(targets, "http://"+raw)
	}
	return targets
}

// maskCodeSpans blanks fenced backtick spans the way handle_backticks consumes
// them: an opening run must be closed by a run of the same length, and the
// span's contents are not scanned for links.
func maskCodeSpans(markdown string) string {
	b := []byte(markdown)
	i := 0
	for i < len(b) {
		if b[i] != '`' {
			i++
			continue
		}
		n := 0
		for i+n < len(b) && b[i+n] == '`' {
			n++
		}
		j := i + n
		found := -1
		for j < len(b) {
			if b[j] != '`' {
				j++
				continue
			}
			m := 0
			for j+m < len(b) && b[j+m] == '`' {
				m++
			}
			if m == n {
				found = j
				break
			}
			j += m
		}
		if found < 0 {
			i += n
			continue
		}
		for k := i; k < found+n; k++ {
			b[k] = ' '
		}
		i = found + n
	}
	return string(b)
}
