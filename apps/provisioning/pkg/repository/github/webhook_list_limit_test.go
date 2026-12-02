package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// webhookURL is the payload URL CreateWebhook asks the provider to register.
// Listed hooks deliberately use a different URL so adoption cannot finish by
// matching one of them.
const webhookURL = "https://grafana.example/apis/provisioning.grafana.app/v0alpha1/namespaces/default/repositories/repo/webhook"

// endlessHookList is a stand-in for a repository host the caller controls.
// Creating a hook is answered with the same 422 body GitHub uses when the
// payload URL already exists, and every hook list page carries a rel="next"
// link whose page number never ends. Hook URLs do not match webhookURL.
//
// Pagination is the Link header go-github parses in Response.populatePageValues
// (github.com/google/go-github/v82 v82.0.0, github/github.go). The request path
// is the /api/v3 prefix WithEnterpriseURLs adds for a non-github.com host
// (github/github.go WithEnterpriseURLs).
type endlessHookList struct {
	server    *httptest.Server
	listCalls atomic.Int32
	postCalls atomic.Int32
}

func newEndlessHookList(hooksPerPage int) *endlessHookList {
	h := &endlessHookList{}
	h.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v3/repos/owner/repo/hooks" {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodPost:
			h.postCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message": "Validation Failed",
				"errors": []map[string]string{{
					"resource": "Hook",
					"code":     "custom",
					"message":  "Hook already exists on this repository",
				}},
			})
		case http.MethodGet:
			n := h.listCalls.Add(1)
			page := 1
			if _, err := fmt.Sscan(r.URL.Query().Get("page"), &page); err != nil || page < 1 {
				page = 1
			}
			next := page + 1
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Link", fmt.Sprintf(
				`<%s/api/v3/repos/owner/repo/hooks?page=%d&per_page=100>; rel="next"`,
				h.server.URL, next,
			))
			hooks := make([]map[string]any, hooksPerPage)
			for i := range hooks {
				hooks[i] = map[string]any{
					"id": int64(n)*1000 + int64(i) + 1,
					"config": map[string]string{
						"url": "https://not-the-grafana-webhook.example/hook",
					},
				}
			}
			_ = json.NewEncoder(w).Encode(hooks)
		default:
			http.NotFound(w, r)
		}
	}))
	return h
}

func (h *endlessHookList) close() { h.server.Close() }

// maxHookListRequests is the most ListHooks calls CreateWebhook may make when
// every page contains a single non-matching hook. paginatedList stops once the
// accumulated count is greater than its max, so a cap of maxWebhooks items
// costs one extra request. A page cap must be at least this tight: maxWebhooks
// is already the limit this package declares for hooks on one repository.
func maxHookListRequests() int32 {
	return int32(maxWebhooks) + 1
}

// TestCreateWebhook_EndlessHookListStops covers adoptExistingWebhook, the only
// GitHub list on the repository worker that follows NextPage with no page or
// item limit. CreateWebhook is what both webhookOnCreate and the missing-ID
// branch of webhookOnUpdate call.
//
// Loops that already stop on an item count are not this bug, and are not what
// a repository reconcile runs: ListRepositories (connection listing), Commits
// (history API), and ListPullRequestFiles (pull request jobs) go through
// paginatedList or the maxRepositories check. Those still follow an empty page
// whose NextPage never clears; that is a separate hole and is not asserted here.
func TestCreateWebhook_EndlessHookListStops(t *testing.T) {
	tests := []struct {
		name         string
		hooksPerPage int
		maxListCalls int32
	}{
		{
			name:         "one non-matching hook per page",
			hooksPerPage: 1,
			maxListCalls: maxHookListRequests(),
		},
		{
			name:         "full page of non-matching hooks",
			hooksPerPage: 100,
			// One page already holds maxWebhooks items; the next page must not be fetched
			// once the cap has been passed. Allow the same single extra request the
			// one-item case allows, which is still far below an unbounded walk.
			maxListCalls: maxHookListRequests(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host := newEndlessHookList(tt.hooksPerPage)
			t.Cleanup(host.close)

			// The repository URL's host is the API host. WithCustomServerURL points the
			// real go-github client there, the same way a saved GitHub repository URL does.
			factory := ProvideFactory()
			client, err := factory.New("owner", "repo", "placeholder-token", WithCustomServerURL(host.server.URL+"/owner/repo"))
			require.NoError(t, err)

			done := make(chan error, 1)
			go func() {
				_, callErr := client.CreateWebhook(t.Context(), webhookURL, []string{"push"}, "placeholder-secret")
				done <- callErr
			}()

			select {
			case err := <-done:
				require.Error(t, err, "a hook list whose next page never ends must return an error")
				require.NotErrorIs(t, err, context.Canceled)
				require.NotErrorIs(t, err, context.DeadlineExceeded)
				require.Equal(t, int32(1), host.postCalls.Load(), "adoption runs only after the create call reports the hook already exists")
				require.GreaterOrEqual(t, host.listCalls.Load(), int32(1), "the already-exists response must be followed by a hook list")
				require.LessOrEqual(t, host.listCalls.Load(), tt.maxListCalls,
					"hook listing must stop at maxWebhooks (%d) items; got %d ListHooks calls", maxWebhooks, host.listCalls.Load())
			case <-time.After(3 * time.Second):
				t.Fatalf("CreateWebhook was still listing hooks after 3s (%d ListHooks calls); the adoption loop has no limit", host.listCalls.Load())
			}
		})
	}
}
