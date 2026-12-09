package github

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
)

// maxSilentRemoteWait is how long a GitHub call may block after the remote
// accepts the connection and then sends nothing. The shipped client has no
// overall deadline and the default transport waits forever for response
// headers, so these tests fail until both are bounded.
const maxSilentRemoteWait = 5 * time.Second

func TestGitHubGetDefaultBranchBoundedWhenRemoteNeverResponds(t *testing.T) {
	for _, tc := range []struct {
		name  string
		token common.RawSecureValue
	}{
		{name: "no token"},
		{name: "token", token: common.RawSecureValue("placeholder")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearProxyEnv(t)
			remote := startSilentServer(t, nil)
			repo := newHungGitHubRepo(t, remote.URL, "", tc.token, nil)

			err := callUntil(t, remote.requested, func() error {
				_, err := repo.GetDefaultBranch(context.Background())
				return err
			})
			require.Error(t, err)
			require.Truef(t, isDeadline(err), "metadata call returned without a deadline: %v", err)
		})
	}
}

func TestGitHubRepositoryTestBoundedWhenBranchEmptyAndRemoteNeverResponds(t *testing.T) {
	clearProxyEnv(t)
	remote := startSilentServer(t, nil)
	repo := newHungGitHubRepo(t, remote.URL, "", "", nil)

	err := callUntil(t, remote.requested, func() error {
		results, err := repo.Test(context.Background())
		if err != nil {
			return err
		}
		if results == nil || results.Success || len(results.Errors) == 0 {
			return errors.New("empty-branch test succeeded against a remote that never answers")
		}
		return errors.New(results.Errors[0].Detail)
	})
	require.Error(t, err)
	require.Truef(t, isDeadline(err), "repository test returned without a deadline: %v", err)
}

func TestGitHubBranchProtectionBoundedWhenRemoteNeverResponds(t *testing.T) {
	clearProxyEnv(t)
	remote := startSilentServer(t, nil)
	gitRepo := git.NewMockGitRepository(t)
	gitRepo.EXPECT().URL().Return(remote.URL).Maybe()
	gitRepo.EXPECT().Test(mock.Anything).Return(&provisioning.TestResults{
		Success: true,
		Code:    http.StatusOK,
	}, nil)
	repo := newHungGitHubRepo(t, remote.URL, "main", "", gitRepo)
	repo.config.Spec.Workflows = []provisioning.Workflow{provisioning.WriteWorkflow}

	err := callUntil(t, remote.requested, func() error {
		results, callErr := repo.Test(context.Background())
		if callErr != nil {
			return callErr
		}
		if results == nil || results.Success || len(results.Errors) == 0 {
			return errors.New("branch protection test succeeded against a remote that never answers")
		}
		return errors.New(results.Errors[0].Detail)
	})
	require.Error(t, err)
	require.Truef(t, isDeadline(err), "branch protection call returned without a deadline: %v", err)
}

func TestGitHubGetDefaultBranchBoundedWhenHTTPSRemoteNeverResponds(t *testing.T) {
	if os.Getenv("GRAFANA_GITSYNC_TIMEOUT_CHILD") == "1" {
		clearProxyEnv(t)
		cert, err := tls.LoadX509KeyPair(os.Getenv("GITSYNC_CERT"), os.Getenv("GITSYNC_KEY"))
		require.NoError(t, err)
		remote := startSilentServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		repo := newHungGitHubRepo(t, remote.URL, "", "", nil)
		err = callUntil(t, remote.requested, func() error {
			_, err := repo.GetDefaultBranch(context.Background())
			return err
		})
		require.Error(t, err)
		require.Truef(t, isDeadline(err), "metadata call returned without a deadline after the TLS handshake: %v", err)
		return
	}

	dir := t.TempDir()
	caPEM, certPEM, keyPEM := newServerCert(t)
	caPath := dir + "/ca.pem"
	certPath := dir + "/cert.pem"
	keyPath := dir + "/key.pem"
	require.NoError(t, os.WriteFile(caPath, caPEM, 0o600))
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))

	cmd := exec.Command(os.Args[0], "-test.run=^TestGitHubGetDefaultBranchBoundedWhenHTTPSRemoteNeverResponds$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(),
		"GRAFANA_GITSYNC_TIMEOUT_CHILD=1",
		"SSL_CERT_FILE="+caPath,
		"GITSYNC_CERT="+certPath,
		"GITSYNC_KEY="+keyPath,
		"HTTP_PROXY=",
		"HTTPS_PROXY=",
		"ALL_PROXY=",
		"NO_PROXY=127.0.0.1",
	)
	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "https client was not bounded:\n%s", out)
}

type silentRemote struct {
	URL       string
	requested chan struct{}
}

func startSilentServer(t *testing.T, tlsConfig *tls.Config) *silentRemote {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var listener net.Listener = ln
	scheme := "http"
	if tlsConfig != nil {
		listener = tls.NewListener(ln, tlsConfig)
		scheme = "https"
	}

	remote := &silentRemote{
		URL:       scheme + "://" + ln.Addr().String() + "/owner/repo",
		requested: make(chan struct{}),
	}
	var requestOnce sync.Once
	var mu sync.Mutex
	var conns []net.Conn

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			go func(conn net.Conn) {
				buf := make([]byte, 1)
				if _, err := conn.Read(buf); err == nil {
					requestOnce.Do(func() { close(remote.requested) })
				}
				_, _ = readUntilClosed(conn)
			}(conn)
		}
	}()

	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
	})
	return remote
}

func readUntilClosed(conn net.Conn) (int, error) {
	buf := make([]byte, 1024)
	total := 0
	for {
		n, err := conn.Read(buf)
		total += n
		if err != nil {
			return total, err
		}
	}
}

func newHungGitHubRepo(t *testing.T, repoURL, branch string, token common.RawSecureValue, gitRepo git.GitRepository) *githubRepository {
	t.Helper()
	if gitRepo == nil {
		mockRepo := git.NewMockGitRepository(t)
		mockRepo.EXPECT().URL().Return(repoURL).Maybe()
		gitRepo = mockRepo
	}
	cfg := &provisioning.Repository{
		Spec: provisioning.RepositorySpec{
			Type: provisioning.GitHubRepositoryType,
			GitHub: &provisioning.GitHubRepositoryConfig{
				URL:    repoURL,
				Branch: branch,
			},
		},
	}
	repo, err := NewRepository(context.Background(), cfg, gitRepo, ProvideFactory(), token)
	require.NoError(t, err)
	ghRepo, ok := repo.(*githubRepository)
	require.True(t, ok)
	return ghRepo
}

func callUntil(t *testing.T, requested <-chan struct{}, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		done <- fn()
	}()
	select {
	case <-requested:
	case err := <-done:
		t.Fatalf("call returned before the remote saw a request: %v", err)
	case <-time.After(maxSilentRemoteWait):
		t.Fatal("client never sent a request to the remote that accepts connections and does not answer")
	}
	select {
	case err := <-done:
		return err
	case <-time.After(maxSilentRemoteWait):
		t.Fatal("call was still blocked after the remote accepted the request and sent no response")
	}
	return nil
}

func isDeadline(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	// Repository.Test turns the client error into a result string. The call has
	// already had to reach the silent remote, so the text is only how we tell a
	// deadline apart from a fast rejection.
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline")
}

func clearProxyEnv(t *testing.T) {
	t.Helper()
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("ALL_PROXY", "")
	t.Setenv("NO_PROXY", "127.0.0.1")
}

func newServerCert(t *testing.T) (caPEM, certPEM, keyPEM []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "git-sync-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	require.NoError(t, err)
	serverKeyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: serverKeyDER})
}
