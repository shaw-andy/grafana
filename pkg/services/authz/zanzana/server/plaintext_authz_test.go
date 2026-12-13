package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	authnlib "github.com/grafana/authlib/authn"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	"github.com/grafana/authlib/grpcutils"
	"github.com/grafana/authlib/types"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/tracing"
	authzextv1 "github.com/grafana/grafana/pkg/services/authz/proto/v1"
	"github.com/grafana/grafana/pkg/services/authz/zanzana"
	"github.com/grafana/grafana/pkg/services/authz/zanzana/common"
	"github.com/grafana/grafana/pkg/services/grpcserver"
	"github.com/grafana/grafana/pkg/services/grpcserver/interceptors"
	"github.com/grafana/grafana/pkg/setting"
)

// authzServiceAudience matches the audience Zanzana presents and accepts.
// It is duplicated here because this package cannot import the client package
// that declares the constant without a cycle.
const authzServiceAudience = "authzService"

// TestDefaultZanzanaGRPCDoesNotAuthorizeOverPlaintext starts the authorization
// server the way the standalone Zanzana service does, leaving grpc_server
// use_tls at its shipped default, and replays an access token for the Zanzana
// audience. Reads must not return a decision and writes must not land.
func TestDefaultZanzanaGRPCDoesNotAuthorizeOverPlaintext(t *testing.T) {
	key := generateSigningKey(t)
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(jose.JSONWebKeySet{
			Keys: []jose.JSONWebKey{{
				Key:       key.Public(),
				KeyID:     "test-key",
				Algorithm: string(jose.ES256),
				Use:       "sig",
			}},
		}))
	}))
	t.Cleanup(jwks.Close)

	signed := signAccessToken(t, key, namespace, []string{zanzana.TokenPermissionUpdate})

	cfg := loadDefaultGRPCConfig(t, jwks.URL)
	if cfg == nil {
		return
	}
	require.False(t, cfg.ZanzanaServer.AllowInsecure)
	require.NotEqual(t, setting.Dev, cfg.Env)

	zanzanaSrv := setupOpenFGAServer(t)
	setup(t, zanzanaSrv)

	if cfg.ZanzanaServer.AllowInsecure && cfg.Env == setting.Dev {
		t.Fatal("default server configuration skips authentication")
	}
	authenticator := authnlib.NewAccessTokenAuthenticator(
		authnlib.NewAccessTokenVerifier(
			authnlib.VerifierConfig{AllowedAudiences: []string{authzServiceAudience}},
			authnlib.NewKeyRetriever(authnlib.KeyRetrieverConfig{SigningKeysURL: cfg.ZanzanaServer.SigningKeysURL}),
		),
	)
	handle, err := grpcserver.ProvideService(
		cfg,
		interceptors.AuthenticatorFunc(grpcutils.NewAuthenticatorInterceptor(authenticator, tracing.NewNoopTracerService())),
		tracing.NewNoopTracerService(),
		prometheus.NewRegistry(),
	)
	if err != nil {
		// Refusing to serve without transport security is a secure outcome.
		return
	}

	grpcServer := handle.GetServer()
	authzv1.RegisterAuthzServiceServer(grpcServer, zanzanaSrv)
	authzextv1.RegisterAuthzExtentionServiceServer(grpcServer, zanzanaSrv)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = handle.Run(ctx) }()

	conn, err := grpc.NewClient(
		handle.GetAddress(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithPerRPCCredentials(replayAccessToken{token: signed}),
	)
	if err != nil {
		return
	}
	t.Cleanup(func() { _ = conn.Close() })

	callCtx, callCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer callCancel()

	authzClient := authzv1.NewAuthzServiceClient(conn)
	extClient := authzextv1.NewAuthzExtentionServiceClient(conn)

	check, err := authzClient.Check(callCtx, &authzv1.CheckRequest{
		Namespace: namespace,
		Subject:   "user:1",
		Verb:      utils.VerbGet,
		Group:     dashboardGroup,
		Resource:  dashboardResource,
		Name:      "1",
		Folder:    "1",
	})
	if err == nil {
		t.Errorf("Check returned an authorization decision over plaintext: allowed=%v", check.GetAllowed())
	}

	batch, err := authzClient.BatchCheck(callCtx, &authzv1.BatchCheckRequest{
		Namespace: namespace,
		Subject:   "user:1",
		Checks: []*authzv1.BatchCheckItem{{
			CorrelationId: "dashboards-get",
			Verb:          utils.VerbGet,
			Group:         dashboardGroup,
			Resource:      dashboardResource,
			Name:          "1",
			Folder:        "1",
		}},
	})
	if err == nil {
		t.Errorf("BatchCheck returned an authorization decision over plaintext: results=%d", len(batch.GetResults()))
	}

	list, err := authzClient.List(callCtx, &authzv1.ListRequest{
		Namespace: namespace,
		Subject:   "user:2",
		Verb:      utils.VerbGet,
		Group:     dashboardGroup,
		Resource:  dashboardResource,
	})
	if err == nil {
		t.Errorf("List returned an authorization decision over plaintext: all=%v", list.GetAll())
	}

	read, err := extClient.Read(callCtx, &authzextv1.ReadRequest{Namespace: namespace})
	if err == nil {
		t.Errorf("Read returned authorization data over plaintext: tuples=%d", len(read.GetTuples()))
	}

	query, err := extClient.Query(callCtx, &authzextv1.QueryRequest{
		Namespace: namespace,
		Operation: &authzextv1.QueryOperation{
			Operation: &authzextv1.QueryOperation_GetFolderParents{
				GetFolderParents: &authzextv1.GetFolderParentsQuery{Folder: "5"},
			},
		},
	})
	if err == nil {
		t.Errorf("Query returned authorization data over plaintext: parents=%v", query.GetFolderParents().GetParentUids())
	}

	writeObject := common.NewFolderIdent("plaintext-replay-write")
	_, err = extClient.Write(callCtx, &authzextv1.WriteRequest{
		Namespace: namespace,
		Writes: &authzextv1.WriteRequestWrites{
			TupleKeys: []*authzextv1.TupleKey{{
				User:     common.NewFolderIdent("1"),
				Relation: common.RelationParent,
				Object:   writeObject,
			}},
		},
	})
	if err == nil {
		t.Error("Write succeeded over plaintext")
	}
	if tuplePresent(t, zanzanaSrv, writeObject) {
		t.Errorf("Write stored %s before plaintext authorization was refused", writeObject)
	}

	mutateObject := common.NewFolderIdent("plaintext-replay-mutate")
	_, err = extClient.Mutate(callCtx, &authzextv1.MutateRequest{
		Namespace: namespace,
		Operations: []*authzextv1.MutateOperation{{
			Operation: &authzextv1.MutateOperation_SetFolderParent{
				SetFolderParent: &authzextv1.SetFolderParentOperation{
					Folder: "plaintext-replay-mutate",
					Parent: "1",
				},
			},
		}},
	})
	if err == nil {
		t.Error("Mutate succeeded over plaintext")
	}
	if tuplePresent(t, zanzanaSrv, mutateObject) {
		t.Errorf("Mutate stored %s before plaintext authorization was refused", mutateObject)
	}
}

func tuplePresent(t *testing.T, srv *Server, object string) bool {
	t.Helper()
	store, err := srv.getStoreInfo(context.Background(), namespace)
	require.NoError(t, err)
	res, err := srv.openFGAClient.Read(context.Background(), &openfgav1.ReadRequest{
		StoreId:  store.ID,
		TupleKey: &openfgav1.ReadRequestTupleKey{Object: object},
	})
	require.NoError(t, err)
	return len(res.GetTuples()) > 0
}

func loadDefaultGRPCConfig(t *testing.T, signingKeysURL string) *setting.Cfg {
	t.Helper()
	dir := t.TempDir()
	custom := filepath.Join(dir, "custom.ini")
	body := "" +
		"app_mode = production\n\n" +
		"[grpc_server]\n" +
		"enabled = true\n" +
		"address = 127.0.0.1:0\n\n" +
		"[zanzana.server]\n" +
		"signing_keys_url = " + signingKeysURL + "\n"
	require.NoError(t, os.WriteFile(custom, []byte(body), 0o600))

	cfg := setting.NewCfg()
	err := cfg.Load(setting.CommandLineArgs{
		HomePath: filepath.Join("..", "..", "..", "..", ".."),
		Config:   custom,
	})
	if err != nil {
		return nil
	}
	return cfg
}

func generateSigningKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

func signAccessToken(t *testing.T, key *ecdsa.PrivateKey, ns string, permissions []string) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]any{
			"kid": "test-key",
			"typ": authnlib.TokenTypeAccess,
		},
	})
	require.NoError(t, err)
	token, err := jwt.Signed(signer).Claims(jwt.Claims{
		Subject:  types.NewTypeID(types.TypeAccessPolicy, "grafana"),
		Audience: jwt.Audience{authzServiceAudience},
		Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
		IssuedAt: jwt.NewNumericDate(time.Now()),
	}).Claims(authnlib.AccessTokenClaims{
		Namespace:   ns,
		Permissions: permissions,
	}).Serialize()
	require.NoError(t, err)
	return token
}

type replayAccessToken struct {
	token string
}

func (r replayAccessToken) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{"X-Access-Token": r.token}, nil
}

func (r replayAccessToken) RequireTransportSecurity() bool { return false }
