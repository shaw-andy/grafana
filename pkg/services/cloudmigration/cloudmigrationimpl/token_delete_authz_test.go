package cloudmigrationimpl

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/authapi"
	"github.com/grafana/grafana/pkg/services/cloudmigration"
	"github.com/grafana/grafana/pkg/services/cloudmigration/api"
	"github.com/grafana/grafana/pkg/services/gcom"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// cloudCredentialPlaceholder is the credential the instance sends to the auth API.
// It is an obvious placeholder, not a real credential.
const cloudCredentialPlaceholder = "placeholder"

const (
	testStackID = "12345"
	testRegion  = "prod-us-east-0"

	migrationTokenID = "migtoken-1111-4111-8111-111111111111"
	foreignTokenID   = "othertok-2222-4222-8222-222222222222"
	// fortyCharTokenID is a hyphenated 40-character id, the longest ValidateUID accepts.
	fortyCharTokenID = "abcdefghij-abcdefghij-abcdefghij-abcdefg"
	rotatedTokenID   = "migtoken-3333-4333-8333-333333333333"

	migrationPolicyID = "policy-1111-4111-8111-111111111111"
	foreignPolicyID   = "policy-2222-4222-8222-222222222222"
)

func TestCloudMigrationDeleteToken_rejectsUnrelatedTokenID(t *testing.T) {
	h := newTokenDeleteHarness(t, false)

	for _, id := range []string{foreignTokenID, fortyCharTokenID} {
		t.Run(id, func(t *testing.T) {
			before := h.snapshot()
			res := h.deleteViaHTTP(t, id, userWithOnlyMigratePermission())
			require.NotEqualf(t, http.StatusNoContent, res.StatusCode, "status %d after deleting %s", res.StatusCode, id)
			require.Equal(t, before, h.snapshot(), "delete of %s changed a token that was not authorized", id)
		})
	}
}

func TestCloudMigrationDeleteToken_deletesMigrationTokenOnlyWhenRegionAndPolicyMatch(t *testing.T) {
	h := newTokenDeleteHarness(t, false)

	res := h.deleteViaHTTP(t, migrationTokenID, userWithOnlyMigratePermission())
	require.Equal(t, http.StatusNoContent, res.StatusCode)
	require.NotContains(t, h.tokenIDs(), migrationTokenID)
	require.Contains(t, h.tokenIDs(), foreignTokenID)
	require.Contains(t, h.tokenIDs(), fortyCharTokenID)

	deletes := h.successfulDeletes()
	require.Len(t, deletes, 1)
	got := deletes[0]
	require.Equal(t, migrationTokenID, got.TokenID)
	require.Equal(t, testRegion, got.Region)
	require.Truef(t,
		got.AccessPolicyID == migrationPolicyID || got.AccessPolicyName == h.policyName,
		"delete must name the migration access policy, got accessPolicyId=%q accessPolicyName=%q",
		got.AccessPolicyID, got.AccessPolicyName,
	)
	require.Equal(t, "Bearer "+cloudCredentialPlaceholder, got.Authorization)
}

func TestCloudMigrationDeleteToken_secondLookupMustNotDeleteADifferentToken(t *testing.T) {
	// The first list of the migration token still returns migrationTokenID.
	// Before that response is returned to the caller, the auth API rotates the
	// migration token to rotatedTokenID and leaves migrationTokenID assigned to
	// a different integration. A delete issued for the id from the first lookup
	// must not remove the rotated migration token, the reassigned id, or any
	// unrelated token. The auth API enforces that by honoring region and access
	// policy: a constrained delete removes a token only when that id is still
	// the migration token. An unconstrained delete removes whatever id is in the
	// path, which is the behavior DeleteToken's HTTP client treats as success.
	h := newTokenDeleteHarness(t, true)

	err := h.svc.DeleteToken(context.Background(), migrationTokenID)
	require.Error(t, err)
	require.Contains(t, h.tokenIDs(), migrationTokenID)
	require.Contains(t, h.tokenIDs(), rotatedTokenID)
	require.Contains(t, h.tokenIDs(), foreignTokenID)
	require.Contains(t, h.tokenIDs(), fortyCharTokenID)
	for _, del := range h.successfulDeletes() {
		require.NotEqual(t, rotatedTokenID, del.TokenID)
		require.NotEqual(t, foreignTokenID, del.TokenID)
		require.NotEqual(t, fortyCharTokenID, del.TokenID)
		require.NotEqual(t, migrationTokenID, del.TokenID)
	}
}

func TestCloudMigrationDeleteToken_deniesCallerWithoutMigratePermission(t *testing.T) {
	h := newTokenDeleteHarness(t, false)
	before := h.snapshot()

	res := h.deleteViaHTTP(t, migrationTokenID, &user.SignedInUser{
		OrgID:          1,
		OrgRole:        org.RoleAdmin,
		IsGrafanaAdmin: true,
		Permissions:    map[int64]map[string][]string{1: {}},
	})
	require.Equal(t, http.StatusForbidden, res.StatusCode)
	require.Equal(t, before, h.snapshot())
	require.Empty(t, h.successfulDeletes())
}

func TestCloudMigrationDeleteToken_rejectsInvalidUIDWithoutDelete(t *testing.T) {
	h := newTokenDeleteHarness(t, false)
	before := h.snapshot()

	res := h.deleteViaHTTP(t, "***************", userWithOnlyMigratePermission())
	require.Equal(t, http.StatusBadRequest, res.StatusCode)
	require.Equal(t, before, h.snapshot())
	require.Empty(t, h.successfulDeletes())

	tooLong := "abcdefghijabcdefghijabcdefghijabcdefghijX"
	require.Len(t, tooLong, 41)
	res = h.deleteViaHTTP(t, tooLong, userWithOnlyMigratePermission())
	require.Equal(t, http.StatusBadRequest, res.StatusCode)
	require.Equal(t, before, h.snapshot())
	require.Empty(t, h.successfulDeletes())
}

func userWithOnlyMigratePermission() *user.SignedInUser {
	return &user.SignedInUser{
		OrgID:   1,
		OrgRole: org.RoleViewer,
		Permissions: map[int64]map[string][]string{
			1: {cloudmigration.ActionMigrate: nil},
		},
	}
}

type recordedDelete struct {
	TokenID          string
	Region           string
	AccessPolicyID   string
	AccessPolicyName string
	Authorization    string
	Status           int
}

type cloudToken struct {
	ID             string
	Name           string
	DisplayName    string
	AccessPolicyID string
	PolicyName     string
}

type tokenDeleteHarness struct {
	svc        *Service
	policyName string
	tokenName  string
	api        *authTokenAPI
}

func newTokenDeleteHarness(t *testing.T, rotateOnList bool) *tokenDeleteHarness {
	t.Helper()

	policyName := fmt.Sprintf("%s-%s", cloudMigrationAccessPolicyNamePrefix, testStackID)
	tokenName := fmt.Sprintf("%s-%s", cloudMigrationTokenNamePrefix, testStackID)
	require.Len(t, fortyCharTokenID, 40)
	require.LessOrEqual(t, len(migrationTokenID), 40)
	require.LessOrEqual(t, len(foreignTokenID), 40)

	apiSrv := &authTokenAPI{
		tokens: map[string]cloudToken{
			migrationTokenID: {
				ID:             migrationTokenID,
				Name:           tokenName,
				DisplayName:    "migration",
				AccessPolicyID: migrationPolicyID,
				PolicyName:     policyName,
			},
			foreignTokenID: {
				ID:             foreignTokenID,
				Name:           "other-integration",
				DisplayName:    "other",
				AccessPolicyID: foreignPolicyID,
				PolicyName:     "other-integration-policy",
			},
			fortyCharTokenID: {
				ID:             fortyCharTokenID,
				Name:           "forty-char-integration",
				DisplayName:    "forty",
				AccessPolicyID: foreignPolicyID,
				PolicyName:     "other-integration-policy",
			},
		},
		region:       testRegion,
		migrationID:  migrationTokenID,
		rotatedID:    rotatedTokenID,
		policyName:   policyName,
		policyID:     migrationPolicyID,
		tokenName:    tokenName,
		credential:   cloudCredentialPlaceholder,
		rotateOnList: rotateOnList,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/tokens", apiSrv.listTokens)
	mux.HandleFunc("DELETE /v1/tokens/{id}", apiSrv.deleteToken)
	authSrv := httptest.NewServer(mux)
	t.Cleanup(authSrv.Close)

	gcomSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+cloudCredentialPlaceholder {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(gcom.Instance{
			ID:          12345,
			Slug:        "stubinstance",
			RegionSlug:  testRegion,
			ClusterSlug: "stub-cluster",
			OrgId:       7,
			Status:      "active",
		}))
	}))
	t.Cleanup(gcomSrv.Close)

	cfg := setting.NewCfg()
	cfg.StackID = testStackID
	cfg.Slug = "stubinstance"
	cfg.CloudMigration.FetchInstanceTimeout = 5 * time.Second
	cfg.CloudMigration.ListTokensTimeout = 5 * time.Second
	cfg.CloudMigration.FetchAccessPolicyTimeout = 5 * time.Second
	cfg.CloudMigration.DeleteTokenTimeout = 5 * time.Second
	cfg.CloudMigration.CreateTokenTimeout = 5 * time.Second
	cfg.CloudMigration.CreateAccessPolicyTimeout = 5 * time.Second
	cfg.CloudMigration.DeleteAccessPolicyTimeout = 5 * time.Second

	httpClient := &http.Client{Timeout: 5 * time.Second}
	svc := &Service{
		log:            log.New("cloudmigration.test"),
		cfg:            cfg,
		tracer:         tracing.InitializeTracerForTest(),
		metrics:        newMetrics(),
		gcomService:    gcom.New(gcom.Config{ApiURL: gcomSrv.URL, Token: cloudCredentialPlaceholder}, httpClient),
		authApiService: authapi.New(authapi.Config{ApiURL: authSrv.URL, Token: cloudCredentialPlaceholder}, httpClient),
	}

	return &tokenDeleteHarness{svc: svc, policyName: policyName, tokenName: tokenName, api: apiSrv}
}

func (h *tokenDeleteHarness) deleteViaHTTP(t *testing.T, uid string, usr *user.SignedInUser) *http.Response {
	t.Helper()

	rr := routing.NewRouteRegister()
	api.RegisterApi(rr, h.svc, h.svc.tracer, acimpl.ProvideAccessControlTest(), nil)
	server := webtest.NewServer(t, rr)

	req := server.NewRequest(http.MethodDelete, "/api/cloudmigration/token/"+uid, nil)
	webtest.RequestWithSignedInUser(req, usr)
	res, err := server.Send(req)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = res.Body.Close()
	})
	return res
}

func (h *tokenDeleteHarness) tokenIDs() map[string]cloudToken {
	h.api.mu.Lock()
	defer h.api.mu.Unlock()
	out := make(map[string]cloudToken, len(h.api.tokens))
	for id, tok := range h.api.tokens {
		out[id] = tok
	}
	return out
}

func (h *tokenDeleteHarness) snapshot() map[string]string {
	tokens := h.tokenIDs()
	out := make(map[string]string, len(tokens))
	for id, tok := range tokens {
		out[id] = tok.Name + "|" + tok.AccessPolicyID
	}
	return out
}

func (h *tokenDeleteHarness) successfulDeletes() []recordedDelete {
	h.api.mu.Lock()
	defer h.api.mu.Unlock()
	var out []recordedDelete
	for _, del := range h.api.deletes {
		if del.Status == http.StatusNoContent || del.Status == http.StatusOK {
			out = append(out, del)
		}
	}
	return out
}

// authTokenAPI is a stand-in for the auth API spoken by AuthApiClient.
// List responses use the {"data":[...]} shape ListTokens decodes.
// DELETE /v1/tokens/{id} with no region and no access policy removes that id,
// which is what a 204 from AuthApiClient.DeleteToken means.
// DELETE with the instance region and the migration access policy removes the
// id only when it is still the migration token.
type authTokenAPI struct {
	mu           sync.Mutex
	tokens       map[string]cloudToken
	region       string
	migrationID  string
	rotatedID    string
	policyName   string
	policyID     string
	tokenName    string
	credential   string
	rotateOnList bool
	rotated      bool
	deletes      []recordedDelete
}

func (s *authTokenAPI) listTokens(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+s.credential {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	policyName := r.URL.Query().Get("accessPolicyName")
	name := r.URL.Query().Get("name")
	type view struct {
		ID             string `json:"id"`
		AccessPolicyID string `json:"accessPolicyId"`
		Name           string `json:"name"`
		DisplayName    string `json:"displayName"`
	}
	data := make([]view, 0)
	for _, tok := range s.tokens {
		if policyName != "" && tok.PolicyName != policyName {
			continue
		}
		if name != "" && tok.Name != name {
			continue
		}
		data = append(data, view{
			ID:             tok.ID,
			AccessPolicyID: tok.AccessPolicyID,
			Name:           tok.Name,
			DisplayName:    tok.DisplayName,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(struct {
		Data []view `json:"data"`
	}{Data: data}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// Rotate only after the body that still names the previous migration token
	// has been written, so the caller's lookup and the later delete disagree.
	if s.rotateOnList && !s.rotated && policyName == s.policyName && name == s.tokenName {
		s.rotateLocked()
	}
}

func (s *authTokenAPI) rotateLocked() {
	current, ok := s.tokens[s.migrationID]
	if !ok {
		return
	}
	s.tokens[current.ID] = cloudToken{
		ID:             current.ID,
		Name:           "reassigned-integration",
		DisplayName:    "reassigned",
		AccessPolicyID: foreignPolicyID,
		PolicyName:     "other-integration-policy",
	}
	s.tokens[s.rotatedID] = cloudToken{
		ID:             s.rotatedID,
		Name:           s.tokenName,
		DisplayName:    "migration",
		AccessPolicyID: s.policyID,
		PolicyName:     s.policyName,
	}
	s.migrationID = s.rotatedID
	s.rotated = true
}

func (s *authTokenAPI) deleteToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec := recordedDelete{
		TokenID:          id,
		Region:           r.URL.Query().Get("region"),
		AccessPolicyID:   r.URL.Query().Get("accessPolicyId"),
		AccessPolicyName: r.URL.Query().Get("accessPolicyName"),
		Authorization:    r.Header.Get("Authorization"),
	}

	if rec.Authorization != "Bearer "+s.credential {
		rec.Status = http.StatusUnauthorized
		s.recordDelete(rec)
		http.Error(w, "unauthorized", rec.Status)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	constrained := rec.Region == s.region && (rec.AccessPolicyID == s.policyID || (rec.AccessPolicyName != "" && rec.AccessPolicyName == s.policyName))
	if constrained && id != s.migrationID {
		rec.Status = http.StatusNotFound
		s.deletes = append(s.deletes, rec)
		http.Error(w, "not found", rec.Status)
		return
	}
	if _, ok := s.tokens[id]; !ok {
		rec.Status = http.StatusNotFound
		s.deletes = append(s.deletes, rec)
		http.Error(w, "not found", rec.Status)
		return
	}
	delete(s.tokens, id)
	rec.Status = http.StatusNoContent
	s.deletes = append(s.deletes, rec)
	w.WriteHeader(rec.Status)
}

func (s *authTokenAPI) recordDelete(rec recordedDelete) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deletes = append(s.deletes, rec)
}
