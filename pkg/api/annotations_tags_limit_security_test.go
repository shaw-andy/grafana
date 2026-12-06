package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/annotations"
	annotationac "github.com/grafana/grafana/pkg/services/annotations/accesscontrol"
	"github.com/grafana/grafana/pkg/services/annotations/annotationsimpl"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/tag/tagimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/xorm/core"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// legacyTagPageMax matches the annotation tags route: one request must not be
// able to make the legacy tags query return more rows than this.
const legacyTagPageMax int64 = 100

func TestLegacyAnnotationTagsLimitIsCapped(t *testing.T) {
	sqlStore := db.NewTestStore(t)
	capture := &legacySQLCapture{}
	sqlStore.GetEngine().SetLogger(capture)

	cfg := setting.NewCfg()
	cfg.AnnotationMaximumTagsLength = 500
	xormStore := annotationsimpl.NewXormStore(cfg, log.NewNopLogger(), sqlStore, tagimpl.ProvideService(sqlStore), nil)
	repo := &legacyTagRepo{
		inner: annotationsimpl.NewRepositoryImpl(noopLegacyTagAuthz{}, featuremgmt.WithFeatures(), xormStore, xormStore),
	}

	const orgID int64 = 1
	for i := 0; i < int(legacyTagPageMax)+1; i++ {
		require.NoError(t, xormStore.Add(context.Background(), &annotations.Item{
			OrgID:  orgID,
			UserID: 1,
			Text:   "tag row",
			Epoch:  1_000,
			Tags:   []string{fmt.Sprintf("tag-%03d", i)},
		}))
	}
	require.NoError(t, xormStore.Add(context.Background(), &annotations.Item{
		OrgID:  2,
		UserID: 1,
		Text:   "other org",
		Epoch:  1_000,
		Tags:   []string{"zzz-other-org"},
	}))

	viewer := []accesscontrol.Permission{{
		Action: accesscontrol.ActionAnnotationsRead,
		Scope:  accesscontrol.ScopeAnnotationsTypeOrganization,
	}}

	t.Run("limit within the maximum is honored", func(t *testing.T) {
		capture.reset()
		repo.limits = nil
		code, body := getAnnotationTags(t, repo, viewer, "/api/annotations/tags?limit=2")
		require.Equal(t, http.StatusOK, code)
		require.Len(t, body, 2)
		requireLegacyLimitsCapped(t, repo.limits)
		requireLegacyTagSQLCapped(t, capture.snapshot(), orgID)
		requireNoLegacyTag(t, body, "zzz-other-org")
	})

	for _, limit := range []string{"101", "5000", "10000000000"} {
		t.Run("limit "+limit+" is capped before the repository", func(t *testing.T) {
			capture.reset()
			repo.limits = nil
			code, body := getAnnotationTags(t, repo, viewer, "/api/annotations/tags?limit="+limit)
			if code == http.StatusBadRequest {
				require.Empty(t, repo.limits, "the repository ran before the oversized limit was rejected")
				requireNoLegacyTagSQL(t, capture.snapshot())
				return
			}
			require.Equal(t, http.StatusOK, code)
			require.NotEmpty(t, repo.limits, "tags were returned without querying the repository")
			requireLegacyTagSQLCapped(t, capture.snapshot(), orgID)
			requireLegacyLimitsCapped(t, repo.limits)
			require.LessOrEqual(t, len(body), int(legacyTagPageMax))
			requireNoLegacyTag(t, body, "zzz-other-org")
		})
	}

	t.Run("caller without annotation read does not query tags", func(t *testing.T) {
		capture.reset()
		repo.limits = nil
		code, _ := getAnnotationTags(t, repo, nil, "/api/annotations/tags?limit=5000")
		require.Equal(t, http.StatusForbidden, code)
		require.Empty(t, repo.limits, "tags were queried before the read check denied the caller")
		requireNoLegacyTagSQL(t, capture.snapshot())
	})
}

func getAnnotationTags(t *testing.T, repo annotations.Repository, permissions []accesscontrol.Permission, path string) (int, []annotations.TagsDTO) {
	t.Helper()
	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = setting.NewCfg()
		hs.annotationsRepo = repo
		hs.Features = featuremgmt.WithFeatures()
		hs.AccessControl = acimpl.ProvideAccessControl(featuremgmt.WithFeatures())
	})

	req := webtest.RequestWithSignedInUser(
		server.NewRequest(http.MethodGet, path, nil),
		authedUserWithPermissions(1, 1, permissions),
	)
	res, err := server.SendJSON(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()

	raw, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	if res.StatusCode != http.StatusOK {
		return res.StatusCode, nil
	}

	var payload annotations.GetAnnotationTagsResponse
	require.NoErrorf(t, json.Unmarshal(raw, &payload), "body %s", raw)
	tags := make([]annotations.TagsDTO, 0, len(payload.Result.Tags))
	for _, tag := range payload.Result.Tags {
		if tag != nil {
			tags = append(tags, *tag)
		}
	}
	return res.StatusCode, tags
}

func requireNoLegacyTag(t *testing.T, tags []annotations.TagsDTO, name string) {
	t.Helper()
	for _, tag := range tags {
		require.NotEqual(t, name, tag.Tag)
	}
}

func requireLegacyLimitsCapped(t *testing.T, limits []int64) {
	t.Helper()
	for _, limit := range limits {
		require.LessOrEqualf(t, limit, legacyTagPageMax, "legacy tags handler passed limit %d to the repository", limit)
		require.Positive(t, limit)
	}
}

type legacyTagRepo struct {
	inner  annotations.Repository
	limits []int64
}

func (r *legacyTagRepo) Save(ctx context.Context, item *annotations.Item) error {
	return r.inner.Save(ctx, item)
}
func (r *legacyTagRepo) SaveMany(ctx context.Context, items []annotations.Item) error {
	return r.inner.SaveMany(ctx, items)
}
func (r *legacyTagRepo) Update(ctx context.Context, item *annotations.Item) error {
	return r.inner.Update(ctx, item)
}
func (r *legacyTagRepo) Find(ctx context.Context, query *annotations.ItemQuery) ([]*annotations.ItemDTO, error) {
	return r.inner.Find(ctx, query)
}
func (r *legacyTagRepo) Delete(ctx context.Context, params *annotations.DeleteParams) error {
	return r.inner.Delete(ctx, params)
}
func (r *legacyTagRepo) FindTags(ctx context.Context, query *annotations.TagsQuery) (annotations.FindTagsResult, error) {
	if query != nil {
		r.limits = append(r.limits, query.Limit)
	}
	return r.inner.FindTags(ctx, query)
}

type noopLegacyTagAuthz struct{}

func (noopLegacyTagAuthz) Authorize(context.Context, annotations.ItemQuery) (*annotationac.AccessResources, error) {
	return nil, fmt.Errorf("tag listing must not authorize individual annotations")
}

type legacySQLCapture struct {
	mu    sync.Mutex
	lines []string
}

func (c *legacySQLCapture) Debug(...any)           {}
func (c *legacySQLCapture) Debugf(string, ...any)  {}
func (c *legacySQLCapture) Error(...any)           {}
func (c *legacySQLCapture) Errorf(string, ...any)  {}
func (c *legacySQLCapture) Info(...any)            {}
func (c *legacySQLCapture) Warn(...any)            {}
func (c *legacySQLCapture) Warnf(string, ...any)   {}
func (c *legacySQLCapture) Level() core.LogLevel   { return core.LOG_INFO }
func (c *legacySQLCapture) SetLevel(core.LogLevel) {}
func (c *legacySQLCapture) ShowSQL(...bool)        {}
func (c *legacySQLCapture) IsShowSQL() bool        { return true }
func (c *legacySQLCapture) Infof(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lines = append(c.lines, fmt.Sprintf(format, args...))
}
func (c *legacySQLCapture) reset() {
	c.mu.Lock()
	c.lines = nil
	c.mu.Unlock()
}
func (c *legacySQLCapture) snapshot() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.lines))
	copy(out, c.lines)
	return out
}

var (
	legacyLimitPattern = regexp.MustCompile(`(?i)\bLIMIT\s+(\d+)`)
	legacyOrgPattern   = regexp.MustCompile(`interface \{\}{(-?\d+),`)
)

func legacyTagQueryLines(lines []string) []string {
	var matched []string
	for _, line := range lines {
		if strings.Contains(line, "annotation_tag") && strings.Contains(strings.ToUpper(line), "GROUP BY") {
			matched = append(matched, line)
		}
	}
	return matched
}

func requireNoLegacyTagSQL(t *testing.T, lines []string) {
	t.Helper()
	require.Emptyf(t, legacyTagQueryLines(lines), "tag query ran before the request was refused: %v", lines)
}

func requireLegacyTagSQLCapped(t *testing.T, lines []string, orgID int64) {
	t.Helper()
	queries := legacyTagQueryLines(lines)
	require.NotEmptyf(t, queries, "expected the legacy tag query, logs: %v", lines)
	for _, query := range queries {
		match := legacyLimitPattern.FindStringSubmatch(query)
		require.NotEmptyf(t, match, "tag query has no SQL limit: %s", query)
		limit, err := strconv.ParseInt(match[1], 10, 64)
		require.NoError(t, err)
		require.LessOrEqualf(t, limit, legacyTagPageMax, "SQL limit %d in %s", limit, query)

		orgMatch := legacyOrgPattern.FindStringSubmatch(query)
		require.NotEmptyf(t, orgMatch, "tag query did not record the organization argument: %s", query)
		gotOrg, err := strconv.ParseInt(orgMatch[1], 10, 64)
		require.NoError(t, err)
		require.Equalf(t, orgID, gotOrg, "tag query organization does not match the signed-in user: %s", query)
	}
}
