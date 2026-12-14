package authnimpl

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	grpcAuth "github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/auth"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"gopkg.in/ini.v1"

	claims "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/components/satokengen"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	accesscontrolmock "github.com/grafana/grafana/pkg/services/accesscontrol/mock"
	"github.com/grafana/grafana/pkg/services/apikey"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	grpccontext "github.com/grafana/grafana/pkg/services/grpcserver/context"
	"github.com/grafana/grafana/pkg/services/grpcserver/interceptors"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

// placeholderBearer is not a credential. It stands in for caller-supplied
// material that fails token decoding and must still stay out of logs.
const placeholderBearer = "placeholder-bearer"

func TestGRPCAuthFailureDoesNotWriteBearerToken(t *testing.T) {
	t.Cleanup(func() { _ = log.Close() })

	serviceAccountID := int64(42)
	now := time.Now()

	validToken := func(t *testing.T) satokengen.KeyGenResult {
		t.Helper()
		key, err := satokengen.New("sa")
		require.NoError(t, err)
		return key
	}

	t.Run("non-admin service account is rejected and the bearer is not logged", func(t *testing.T) {
		key := validToken(t)
		keys := hashKeyedAPIKeys{byHash: map[string]*apikey.APIKey{
			key.HashedKey: serviceAccountKey(7, serviceAccountID, key.HashedKey, &now),
		}}
		users := &scriptedUserService{signedIn: editorUser(serviceAccountID)}

		// The same bearer is refused by gRPC because the account is not an org admin,
		// and accepted by the HTTP authenticator with that account's own role.
		identity := authenticateHTTP(t, &keys, users, key.ClientSecret)
		require.Equal(t, claims.TypeServiceAccount, identity.GetIdentityType())
		internalID, err := identity.GetInternalID()
		require.NoError(t, err)
		require.Equal(t, serviceAccountID, internalID)
		require.Equal(t, org.RoleEditor, identity.GetOrgRole())
		require.False(t, identity.GetOrgRole().Includes(org.RoleAdmin))
		require.False(t, identity.IsDisabled)

		logs := authenticateAndReadLogs(t, &keys, users, key.ClientSecret)
		requireBearerOmitted(t, "auth log", logs, key.ClientSecret)
	})

	t.Run("admin account is rejected when user lookup fails and the bearer is not logged", func(t *testing.T) {
		key := validToken(t)
		keys := hashKeyedAPIKeys{byHash: map[string]*apikey.APIKey{
			key.HashedKey: serviceAccountKey(8, serviceAccountID, key.HashedKey, &now),
		}}
		users := &scriptedUserService{err: errors.New("lookup failed")}
		logs := authenticateAndReadLogs(t, &keys, users, key.ClientSecret)
		requireBearerOmitted(t, "auth log", logs, key.ClientSecret)
	})

	t.Run("disabled admin account is rejected and the bearer is not logged", func(t *testing.T) {
		key := validToken(t)
		keys := hashKeyedAPIKeys{byHash: map[string]*apikey.APIKey{
			key.HashedKey: serviceAccountKey(9, serviceAccountID, key.HashedKey, &now),
		}}
		signedIn := editorUser(serviceAccountID)
		signedIn.OrgRole = org.RoleAdmin
		signedIn.IsDisabled = true
		logs := authenticateAndReadLogs(t, &keys, &scriptedUserService{signedIn: signedIn}, key.ClientSecret)
		requireBearerOmitted(t, "auth log", logs, key.ClientSecret)
	})

	t.Run("missing service account on the key is rejected and the bearer is not logged", func(t *testing.T) {
		key := validToken(t)
		stored := serviceAccountKey(10, serviceAccountID, key.HashedKey, &now)
		stored.ServiceAccountId = nil
		keys := hashKeyedAPIKeys{byHash: map[string]*apikey.APIKey{key.HashedKey: stored}}
		logs := authenticateAndReadLogs(t, &keys, &scriptedUserService{signedIn: editorUser(serviceAccountID)}, key.ClientSecret)
		requireBearerOmitted(t, "auth log", logs, key.ClientSecret)
	})

	t.Run("key lookup error is rejected and the bearer is not logged", func(t *testing.T) {
		key := validToken(t)
		keys := hashKeyedAPIKeys{err: errors.New("store unavailable")}
		logs := authenticateAndReadLogs(t, &keys, &scriptedUserService{signedIn: editorUser(serviceAccountID)}, key.ClientSecret)
		requireBearerOmitted(t, "auth log", logs, key.ClientSecret)
	})

	t.Run("absent signed-in user is rejected and the bearer is not logged", func(t *testing.T) {
		key := validToken(t)
		keys := hashKeyedAPIKeys{byHash: map[string]*apikey.APIKey{
			key.HashedKey: serviceAccountKey(11, serviceAccountID, key.HashedKey, &now),
		}}
		logs := authenticateAndReadLogs(t, &keys, &scriptedUserService{}, key.ClientSecret)
		requireBearerOmitted(t, "auth log", logs, key.ClientSecret)
	})

	t.Run("undecodable bearer is rejected and the presented value is not logged", func(t *testing.T) {
		keys := hashKeyedAPIKeys{byHash: map[string]*apikey.APIKey{}}
		logs := authenticateAndReadLogs(t, &keys, &scriptedUserService{}, placeholderBearer)
		requireBearerOmitted(t, "auth log", logs, placeholderBearer)
	})
}

func authenticateAndReadLogs(t *testing.T, keys apikey.Service, users user.Service, bearer string) string {
	t.Helper()
	path := configureFileLog(t)
	log.New("grpc-server-authenticator").Warn("credential-log-canary")

	authenticator := interceptors.ProvideAuthenticator(keys, users, accesscontrolmock.New(), grpccontext.ProvideContextHandler(tracing.InitializeTracerForTest()))
	ctx := incomingBearerContext(bearer)
	rejectOnAllAuthEntries(t, authenticator, ctx)

	logs := readLogFile(t, path)
	require.Contains(t, logs, "credential-log-canary")
	return logs
}

func rejectOnAllAuthEntries(t *testing.T, authenticator interceptors.Authenticator, ctx context.Context) {
	t.Helper()

	_, err := grpcAuth.UnaryServerInterceptor(authenticator.Authenticate)(ctx, struct{}{}, &grpc.UnaryServerInfo{FullMethod: "/test.Service/Call"}, func(context.Context, any) (any, error) {
		t.Fatal("unary handler ran after authentication failed")
		return nil, nil
	})
	require.Error(t, err)
	requireBearerOmitted(t, "unary status", err.Error(), bearerFromContext(ctx))

	err = grpcAuth.StreamServerInterceptor(authenticator.Authenticate)(nil, ctxOnlyStream{ctx: ctx}, &grpc.StreamServerInfo{FullMethod: "/test.Service/Stream"}, func(any, grpc.ServerStream) error {
		t.Fatal("stream handler ran after authentication failed")
		return nil
	})
	require.Error(t, err)
	requireBearerOmitted(t, "stream status", err.Error(), bearerFromContext(ctx))

	_, err = interceptors.NewServiceAuth(authenticator).AuthFuncOverride(ctx, "/test.Service/Call")
	require.Error(t, err)
	requireBearerOmitted(t, "service auth status", err.Error(), bearerFromContext(ctx))
}

func authenticateHTTP(t *testing.T, keys apikey.Service, users user.Service, bearer string) *authn.Identity {
	t.Helper()
	tracer := tracing.InitializeTracerForTest()
	cfg := setting.NewCfg()
	svc := ProvideService(cfg, tracer, nil, nopUsageStats{}, prometheus.NewRegistry(), nil)
	svc.RegisterClient(clients.ProvideAPIKey(keys, tracer))
	userSync := sync.ProvideUserSync(users, nil, nil, nil, tracer, featuremgmt.WithFeatures(), cfg, nil)
	svc.RegisterPostAuthHook(userSync.FetchSyncedUserHook, 100)

	req := httptest.NewRequest(http.MethodGet, "/api/dashboards/uid/example", nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	identity, err := svc.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
	require.NoError(t, err)
	require.NotNil(t, identity)
	return identity
}

func configureFileLog(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "grafana.log")
	iniFile := ini.Empty()
	logSection, err := iniFile.NewSection("log")
	require.NoError(t, err)
	_, err = logSection.NewKey("level", "info")
	require.NoError(t, err)
	fileSection, err := iniFile.NewSection("log.file")
	require.NoError(t, err)
	_, err = fileSection.NewKey("level", "info")
	require.NoError(t, err)
	_, err = fileSection.NewKey("format", "text")
	require.NoError(t, err)
	_, err = fileSection.NewKey("file_name", path)
	require.NoError(t, err)
	_, err = fileSection.NewKey("log_rotate", "false")
	require.NoError(t, err)
	require.NoError(t, log.ReadLoggingConfig([]string{"file"}, dir, iniFile))
	return path
}

func readLogFile(t *testing.T, path string) string {
	t.Helper()
	// FileLogWriter.Write sends each record to the file before returning.
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(body)
}

func requireBearerOmitted(t *testing.T, label, text, bearer string) {
	t.Helper()
	if bearer != "" && strings.Contains(text, bearer) {
		t.Fatalf("%s contains the caller bearer token", label)
	}
}

func incomingBearerContext(bearer string) context.Context {
	md := metadata.Pairs("authorization", "Bearer "+bearer)
	return metadata.NewIncomingContext(context.Background(), md)
}

func bearerFromContext(ctx context.Context) string {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ""
	}
	values := md.Get("authorization")
	if len(values) != 1 {
		return ""
	}
	return strings.TrimPrefix(values[0], "Bearer ")
}

func serviceAccountKey(id, serviceAccountID int64, hashedKey string, lastUsed *time.Time) *apikey.APIKey {
	return &apikey.APIKey{
		ID:               id,
		OrgID:            1,
		Key:              hashedKey,
		ServiceAccountId: &serviceAccountID,
		LastUsedAt:       lastUsed,
	}
}

func editorUser(id int64) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:      id,
		OrgID:       1,
		OrgRole:     org.RoleEditor,
		Permissions: map[int64]map[string][]string{},
	}
}

// hashKeyedAPIKeys resolves a key only when the presented hash matches, matching
// the production lookup in apikeyimpl.sqlStore.GetAPIKeyByHash.
type hashKeyedAPIKeys struct {
	apikey.Service
	byHash map[string]*apikey.APIKey
	err    error
}

func (s *hashKeyedAPIKeys) GetAPIKeyByHash(_ context.Context, hash string) (*apikey.APIKey, error) {
	if s.err != nil {
		return nil, s.err
	}
	key, ok := s.byHash[hash]
	if !ok || key == nil {
		return nil, apikey.ErrInvalid
	}
	return key, nil
}

func (s *hashKeyedAPIKeys) UpdateAPIKeyLastUsedDate(context.Context, int64) error {
	return nil
}

type scriptedUserService struct {
	user.Service
	signedIn *user.SignedInUser
	err      error
}

func (s *scriptedUserService) GetSignedInUser(context.Context, *user.GetSignedInUserQuery) (*user.SignedInUser, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.signedIn, nil
}

type ctxOnlyStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s ctxOnlyStream) Context() context.Context { return s.ctx }

type nopUsageStats struct{}

func (nopUsageStats) GetUsageReport(context.Context) (usagestats.Report, error) {
	return usagestats.Report{}, nil
}
func (nopUsageStats) RegisterMetricsFunc(usagestats.MetricsFunc)                   {}
func (nopUsageStats) RegisterSendReportCallback(usagestats.SendReportCallbackFunc) {}
func (nopUsageStats) SetReadyToReport(context.Context)                             {}
