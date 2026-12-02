package common

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
)

// pageByID is the legacy list cursor used by ListTeams, queryUsers, and
// ListServiceAccounts: rows with id >= continue, ordered by id, limited to
// one more than the requested page. The extra row is dropped and its id is
// the continue token. A continue of 0 is the first page, matching the SQL
// templates, which omit the id predicate when the token is unset.
func pageByID(ids []int64, p Pagination) (kept []int64, cont int64) {
	limit := p.Limit
	if limit < 1 {
		limit = DefaultListLimit
	}
	limit++
	matched := make([]int64, 0, limit)
	for _, id := range ids {
		if p.Continue != 0 && id < p.Continue {
			continue
		}
		matched = append(matched, id)
		if int64(len(matched)) >= limit {
			break
		}
	}
	if len(matched) > int(limit)-1 {
		cont = matched[len(matched)-1]
		matched = matched[:len(matched)-1]
	}
	return matched, cont
}

type cursorLog struct {
	counts map[int64]int
	calls  int
}

func (c *cursorLog) use(cont int64) error {
	if c.counts == nil {
		c.counts = map[int64]int{}
	}
	c.calls++
	c.counts[cont]++
	if c.counts[cont] > 1 {
		return fmt.Errorf("continue token %d was queried again", cont)
	}
	if c.calls > 6 {
		return fmt.Errorf("list issued %d queries", c.calls)
	}
	return nil
}

func itemsClient() authlib.AccessClient {
	ac := acimpl.ProvideAccessControl(featuremgmt.WithFeatures())
	return accesscontrol.NewLegacyAccessClient(ac, accesscontrol.ResourceAuthorizerOptions{
		Resource: "items",
		Attr:     "uid",
		Mapping:  map[string]string{utils.VerbList: "items:read"},
	})
}

func TestListDoesNotReuseHiddenContinueToken(t *testing.T) {
	resource := utils.NewResourceInfo("", "", "items", "", "", nil, nil, utils.TableColumns{})
	// A signed-in caller who can read one row and not the others. The list
	// filter checks the row name against this scope.
	ctx := newContext("stacks-1", newIdent(accesscontrol.Permission{Action: "items:read", Scope: "items:uid:visible"}))
	client := itemsClient()

	t.Run("hidden page with no further rows stops", func(t *testing.T) {
		log := &cursorLog{}
		rows := []int64{10, 20}
		names := map[int64]string{10: "hidden-a", 20: "hidden-b"}

		res, err := List(ctx, resource, client, Pagination{Limit: 1}, func(_ context.Context, _ authlib.NamespaceInfo, p Pagination) (*ListResponse[item], error) {
			if err := log.use(p.Continue); err != nil {
				return nil, err
			}
			kept, cont := pageByID(rows, p)
			items := make([]item, 0, len(kept))
			for _, id := range kept {
				items = append(items, item{id: names[id]})
			}
			return &ListResponse[item]{Items: items, Continue: cont}, nil
		})
		require.NoError(t, err)
		require.Empty(t, res.Items)
		require.Zero(t, res.Continue)
		require.Equal(t, 2, log.calls)
	})

	t.Run("visible row after hidden pages is returned", func(t *testing.T) {
		log := &cursorLog{}
		rows := []int64{10, 20, 30}
		names := map[int64]string{10: "hidden-a", 20: "hidden-b", 30: "visible"}

		res, err := List(ctx, resource, client, Pagination{Limit: 1}, func(_ context.Context, _ authlib.NamespaceInfo, p Pagination) (*ListResponse[item], error) {
			if err := log.use(p.Continue); err != nil {
				return nil, err
			}
			kept, cont := pageByID(rows, p)
			items := make([]item, 0, len(kept))
			for _, id := range kept {
				items = append(items, item{id: names[id]})
			}
			return &ListResponse[item]{Items: items, Continue: cont}, nil
		})
		require.NoError(t, err)
		require.Len(t, res.Items, 1)
		require.Equal(t, "visible", res.Items[0].GetName())
		require.Zero(t, res.Continue)
		require.Equal(t, 3, log.calls)
	})

	t.Run("limit greater than one still advances past a hidden page", func(t *testing.T) {
		log := &cursorLog{}
		rows := []int64{10, 20, 30}
		names := map[int64]string{10: "hidden-a", 20: "hidden-b", 30: "visible"}

		res, err := List(ctx, resource, client, Pagination{Limit: 2}, func(_ context.Context, _ authlib.NamespaceInfo, p Pagination) (*ListResponse[item], error) {
			if err := log.use(p.Continue); err != nil {
				return nil, err
			}
			kept, cont := pageByID(rows, p)
			items := make([]item, 0, len(kept))
			for _, id := range kept {
				items = append(items, item{id: names[id]})
			}
			return &ListResponse[item]{Items: items, Continue: cont}, nil
		})
		require.NoError(t, err)
		require.Len(t, res.Items, 1)
		require.Equal(t, "visible", res.Items[0].GetName())
		require.Zero(t, res.Continue)
	})

	t.Run("follow-up token that does not advance is returned once", func(t *testing.T) {
		log := &cursorLog{}
		res, err := List(ctx, resource, client, Pagination{Limit: 1}, func(_ context.Context, _ authlib.NamespaceInfo, p Pagination) (*ListResponse[item], error) {
			if err := log.use(p.Continue); err != nil {
				return nil, err
			}
			// The page after the first one reports the same token it was queried with.
			return &ListResponse[item]{Items: []item{{id: "hidden-a"}}, Continue: 5}, nil
		})
		require.NoError(t, err)
		require.Empty(t, res.Items)
		require.Equal(t, int64(5), res.Continue)
		require.Equal(t, 2, log.calls)
	})

	t.Run("a full page of allowed rows is not fetched again", func(t *testing.T) {
		log := &cursorLog{}
		rows := []int64{10, 20}
		names := map[int64]string{10: "visible", 20: "hidden-b"}

		res, err := List(ctx, resource, client, Pagination{Limit: 1}, func(_ context.Context, _ authlib.NamespaceInfo, p Pagination) (*ListResponse[item], error) {
			if err := log.use(p.Continue); err != nil {
				return nil, err
			}
			kept, cont := pageByID(rows, p)
			items := make([]item, 0, len(kept))
			for _, id := range kept {
				items = append(items, item{id: names[id]})
			}
			return &ListResponse[item]{Items: items, Continue: cont}, nil
		})
		require.NoError(t, err)
		require.Len(t, res.Items, 1)
		require.Equal(t, "visible", res.Items[0].GetName())
		require.Equal(t, int64(20), res.Continue)
		require.Equal(t, 1, log.calls)
	})
}
