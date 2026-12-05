package manager

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/serverlock"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry"
	"github.com/grafana/grafana/pkg/registry/backgroundsvcs/adapter"
	"github.com/grafana/grafana/pkg/services/apikey"
	"github.com/grafana/grafana/pkg/services/serviceaccounts"
	"github.com/grafana/grafana/pkg/services/serviceaccounts/secretscan"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
)

func TestUnknownHashDoesNotCrashBackgroundService(t *testing.T) {
	if os.Getenv("GRAFANA_SECRETSCAN_CHILD") == "1" {
		runUnknownHashBackgroundChild(t)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestUnknownHashDoesNotCrashBackgroundService$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), "GRAFANA_SECRETSCAN_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("background service process exited: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "secretscan child finished without panic") {
		t.Fatalf("background service did not finish the scan path:\n%s", out)
	}
}

type backgroundRegistry struct {
	services []registry.BackgroundService
}

func (r backgroundRegistry) GetServices() []registry.BackgroundService {
	return r.services
}

type backgroundTokenRetriever struct {
	mu      sync.Mutex
	revokes [][3]int64
}

func (r *backgroundTokenRetriever) ListTokens(context.Context, *serviceaccounts.GetSATokensQuery) ([]apikey.APIKey, error) {
	serviceAccountID := int64(42)
	return []apikey.APIKey{{
		ID:               11,
		OrgID:            3,
		Name:             "batch-token",
		Key:              "sent-hash",
		ServiceAccountId: &serviceAccountID,
	}}, nil
}

func (r *backgroundTokenRetriever) RevokeServiceAccountToken(_ context.Context, orgID, serviceAccountID, tokenID int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.revokes = append(r.revokes, [3]int64{orgID, serviceAccountID, tokenID})
	return nil
}

func runUnknownHashBackgroundChild(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.URL.Path != "/tokens" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Hashes []string `json:"hashes"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(req.Hashes) != 1 || req.Hashes[0] != "sent-hash" {
			http.Error(w, "unexpected hashes", http.StatusBadRequest)
			return
		}
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"type":"grafana_service_account_token","hash":"unsent-hash","url":"https://example.invalid/leak","reported_at":"2020-01-02T03:04:05Z"}]`))
	}))
	defer server.Close()

	cfg := setting.NewCfg()
	section := cfg.Raw.Section("secretscan")
	section.Key("base_url").SetValue(server.URL)
	section.Key("revoke").SetValue("true")

	retriever := &backgroundTokenRetriever{}
	scanService, err := secretscan.NewService(retriever, cfg)
	require.NoError(t, err)

	sa := &ServiceAccountsService{
		cfg:                cfg,
		store:              &FakeServiceAccountStore{ExpectedStats: &serviceaccounts.Stats{}},
		log:                log.NewNopLogger(),
		backgroundLog:      log.NewNopLogger(),
		secretScanService:  scanService,
		serverLock:         lockThatFails(),
		secretScanEnabled:  true,
		secretScanInterval: time.Hour,
	}

	serviceName := reflect.TypeOf(sa).String()
	reg := backgroundRegistry{services: []registry.BackgroundService{sa}}
	managerAdapter := adapter.NewManagerAdapter(reg).WithDependencies(map[string][]string{
		adapter.Core:               {},
		serviceName:                {adapter.Core},
		adapter.BackgroundServices: {adapter.Core, serviceName},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- managerAdapter.Run(ctx)
	}()

	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) && hits.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	require.NotZero(t, hits.Load(), "secret scan request was not sent")
	require.Empty(t, retriever.revokes)

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(20 * time.Second):
		t.Fatal("background service did not stop")
	}
	t.Log("secretscan child finished without panic")
}

func lockThatFails() *serverlock.ServerLockService {
	lock := &serverlock.ServerLockService{}
	setUnexported(lock, "sql", legacysql.LegacyDatabaseProvider(func(context.Context) (*legacysql.LegacyDatabaseHelper, error) {
		return nil, errors.New("no database")
	}))
	setUnexported(lock, "tracer", tracing.NewNoopTracerService())
	setUnexported(lock, "log", log.NewNopLogger())
	return lock
}

func setUnexported(target any, name string, value any) {
	field := reflect.ValueOf(target).Elem().FieldByName(name)
	reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Set(reflect.ValueOf(value))
}
