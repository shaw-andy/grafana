//go:build linux

package dashboards

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/setting"
)

// maxProvisionedDashboardBytes is the most readDashboardFromFile may pull into
// memory before it parses. 5 MiB matches the default [provisioning] max_file_size.
const maxProvisionedDashboardBytes = 5 * 1024 * 1024

const (
	outsideMarker = "OUTSIDE-FILE-MARKER"
	insideMarker  = "INSIDE-FILE-MARKER"
)

func TestDashboardFileProvisioningDoesNotImportSymlinkOutsideRoot(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "other-org.json")
	writeDashboardFile(t, secret, "Other org", "other-org", outsideMarker)
	require.NoError(t, os.Symlink(secret, filepath.Join(root, "stolen.json")))

	cap := mustProvision(t, root, false)
	require.Falsef(t, captureHasMarker(cap, outsideMarker), "symlink target outside %s was imported: %+v", root, encodedDashboards(t, cap))
	assertFileUnchanged(t, secret, dashboardJSON("Other org", "other-org", outsideMarker))
}

func TestDashboardFileProvisioningDoesNotImportRelativeSymlinkOutsideRoot(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "prov")
	outside := filepath.Join(parent, "outside")
	require.NoError(t, os.MkdirAll(root, 0o750))
	require.NoError(t, os.MkdirAll(outside, 0o750))
	secret := filepath.Join(outside, "secret.json")
	writeDashboardFile(t, secret, "Other org", "rel-org", outsideMarker)
	// Link text stays relative. The kernel resolves it outside root on open.
	require.NoError(t, os.Symlink(filepath.Join("..", "outside", "secret.json"), filepath.Join(root, "stolen.json")))

	cap := mustProvision(t, root, false)
	require.Falsef(t, captureHasMarker(cap, outsideMarker), "relative symlink was imported: %+v", encodedDashboards(t, cap))
}

func TestDashboardFileProvisioningRejectsSiblingPrefixEscape(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "prov")
	sibling := filepath.Join(parent, "prov-secret")
	require.NoError(t, os.MkdirAll(root, 0o750))
	require.NoError(t, os.MkdirAll(sibling, 0o750))
	secret := filepath.Join(sibling, "secret.json")
	writeDashboardFile(t, secret, "Sibling", "sib", outsideMarker)
	require.NoError(t, os.Symlink(secret, filepath.Join(root, "stolen.json")))

	cap := mustProvision(t, root, false)
	require.Falsef(t, captureHasMarker(cap, outsideMarker), "path under %s was treated as inside %s", sibling, root)
}

func TestDashboardFileProvisioningNestedSymlinkHasNoSideEffects(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.json")
	writeDashboardFile(t, secret, "Nested", "nested-secret", outsideMarker)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "team"), 0o750))
	require.NoError(t, os.Symlink(secret, filepath.Join(root, "team", "stolen.json")))

	cap := mustProvision(t, root, true)
	require.Falsef(t, captureHasMarker(cap, outsideMarker), "nested symlink was imported")
	require.Zero(t, cap.folders, "provisioning created a folder for a file it must refuse")
	require.Empty(t, cap.dashboards)
}

func TestDashboardFileProvisioningKeepsSymlinkInsideRoot(t *testing.T) {
	root := t.TempDir()
	writeDashboardFile(t, filepath.Join(root, "dashboard.json"), "Inside", "inside", insideMarker)
	require.NoError(t, os.Symlink("dashboard.json", filepath.Join(root, "alias.json")))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "sub"), 0o750))
	require.NoError(t, os.Symlink(filepath.Join("..", "dashboard.json"), filepath.Join(root, "sub", "rel.json")))
	absInside, err := filepath.Abs(filepath.Join(root, "dashboard.json"))
	require.NoError(t, err)
	require.NoError(t, os.Symlink(absInside, filepath.Join(root, "abs.json")))

	cap := mustProvision(t, root, false)
	require.Truef(t, captureHasMarker(cap, insideMarker), "symlink whose real path stays inside %s was skipped", root)
	for _, name := range []string{"alias.json", "rel.json", "abs.json"} {
		require.Truef(t, captureHasExternalID(cap, name), "symlink %s was not provisioned from %s", name, root)
	}
}

func TestDashboardFileProvisioningCapsReadSize(t *testing.T) {
	root := t.TempDir()
	// One mebibyte past the cap, so directory reads cannot hide a full slurp.
	payload := oversizedDashboard(maxProvisionedDashboardBytes + (1 << 20))
	require.NoError(t, os.WriteFile(filepath.Join(root, "big.json"), payload, 0o640))

	before := readRChar(t)
	cap := mustProvision(t, root, false)
	delta := readRChar(t) - before

	require.Falsef(t, captureHasMarker(cap, "oversized-dashboard"), "dashboard larger than the read cap was imported")
	require.LessOrEqualf(t, delta, uint64(maxProvisionedDashboardBytes)+(256<<10),
		"read %d bytes; cap is %d", delta, maxProvisionedDashboardBytes)
}

func TestDashboardFileProvisioningDoesNotBlockOnNonRegularSymlink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	fifo := filepath.Join(outside, "pipe")
	require.NoError(t, unix.Mkfifo(fifo, 0o640))
	require.NoError(t, os.Symlink(fifo, filepath.Join(root, "stolen.json")))

	reader, svcCap, err := newProvisioningReader(root, false)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() {
		done <- reader.walkDisk(context.Background())
	}()

	select {
	case err := <-done:
		require.NoError(t, err)
		require.Empty(t, svcCap.dashboards)
	case <-time.After(2 * time.Second):
		t.Fatal("read of a symlink to a fifo did not finish")
	}
}

func TestDashboardFileProvisioningDoesNotReadDeviceSymlink(t *testing.T) {
	if os.Getenv("GRAFANA_PROV_DEVICE_CHILD") == "1" {
		root := t.TempDir()
		require.NoError(t, os.Symlink("/dev/zero", filepath.Join(root, "stolen.json")))
		finished := make(chan struct{})
		go func() {
			select {
			case <-finished:
			case <-time.After(500 * time.Millisecond):
				os.Exit(3)
			}
		}()
		cap, err := runProvisioning(root, false)
		close(finished)
		require.NoError(t, err)
		require.Empty(t, cap.dashboards)
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestDashboardFileProvisioningDoesNotReadDeviceSymlink$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), "GRAFANA_PROV_DEVICE_CHILD=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		t.Fatalf("symlink to /dev/zero was read (child exit %d)\n%s\n%s", exitErr.ExitCode(), stdout.String(), stderr.String())
	}
	require.NoError(t, err, "child stdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
}

type saveCapture struct {
	dashboards  []*dashboards.SaveDashboardDTO
	externalIDs []string
	folders     int
}

func mustProvision(t *testing.T, root string, fromStructure bool) *saveCapture {
	t.Helper()
	cap, err := runProvisioning(root, fromStructure)
	require.NoError(t, err)
	return cap
}

func runProvisioning(root string, fromStructure bool) (*saveCapture, error) {
	reader, cap, err := newProvisioningReader(root, fromStructure)
	if err != nil {
		return cap, err
	}
	if err := reader.walkDisk(context.Background()); err != nil {
		return cap, err
	}
	return cap, nil
}

func newProvisioningReader(root string, fromStructure bool) (*FileReader, *saveCapture, error) {
	cap := &saveCapture{}
	svc := &dashboards.FakeDashboardProvisioning{}
	svc.On("GetProvisionedDashboardData", mock.Anything, mock.Anything).Return(nil, nil).Once()
	svc.On("SaveProvisionedDashboard", mock.Anything, mock.Anything, mock.Anything).
		Return(&dashboards.Dashboard{ID: 1, UID: "saved"}, nil).
		Run(func(args mock.Arguments) {
			cap.dashboards = append(cap.dashboards, args.Get(1).(*dashboards.SaveDashboardDTO))
			if prov, ok := args.Get(2).(*dashboards.DashboardProvisioning); ok && prov != nil {
				cap.externalIDs = append(cap.externalIDs, prov.ExternalID)
			}
		}).Maybe()
	svc.On("SaveFolderForProvisionedDashboards", mock.Anything, mock.Anything, mock.Anything).
		Return(&folder.Folder{ID: 1, UID: "fld"}, nil).
		Run(func(_ mock.Arguments) { cap.folders++ }).Maybe()

	cfg := &config{
		Name:    "symlink-escape",
		Type:    "file",
		OrgID:   1,
		Options: map[string]any{"path": root},
	}
	var folderSvc folder.Service
	if fromStructure {
		cfg.Options["foldersFromFilesStructure"] = true
		fakeFolder := foldertest.NewFakeService()
		fakeFolder.ExpectedError = dashboards.ErrFolderNotFound
		folderSvc = fakeFolder
	}
	reader, err := NewDashboardFileReader(cfg, log.New("test-logger"), svc, &fakeDashboardStore{}, folderSvc, setting.NewCfg())
	return reader, cap, err
}

func writeDashboardFile(t *testing.T, path, title, uid, marker string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, dashboardJSON(title, uid, marker), 0o640))
}

func dashboardJSON(title, uid, marker string) []byte {
	return []byte(fmt.Sprintf(`{"title":%q,"uid":%q,"tags":[%q]}`, title, uid, marker))
}

func oversizedDashboard(size int) []byte {
	prefix := []byte(`{"title":"Big","uid":"bigdash","tags":["oversized-dashboard"],"pad":"`)
	suffix := []byte(`"}`)
	pad := size - len(prefix) - len(suffix)
	if pad < 1 {
		pad = 1
	}
	buf := make([]byte, 0, len(prefix)+pad+len(suffix))
	buf = append(buf, prefix...)
	buf = append(buf, bytes.Repeat([]byte("a"), pad)...)
	buf = append(buf, suffix...)
	return buf
}

func captureHasExternalID(cap *saveCapture, name string) bool {
	for _, id := range cap.externalIDs {
		if filepath.Base(id) == name {
			return true
		}
	}
	return false
}

func captureHasMarker(cap *saveCapture, marker string) bool {
	for _, raw := range encodedDashboards(nil, cap) {
		if strings.Contains(raw, marker) {
			return true
		}
	}
	return false
}

func encodedDashboards(t *testing.T, cap *saveCapture) []string {
	out := make([]string, 0, len(cap.dashboards))
	for _, dto := range cap.dashboards {
		if dto == nil || dto.Dashboard == nil || dto.Dashboard.Data == nil {
			continue
		}
		raw, err := dto.Dashboard.Data.Encode()
		if err != nil {
			if t != nil {
				t.Helper()
				require.NoError(t, err)
			}
			continue
		}
		out = append(out, string(raw))
	}
	return out
}

func assertFileUnchanged(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func readRChar(t *testing.T) uint64 {
	t.Helper()
	data, err := os.ReadFile("/proc/self/io")
	require.NoError(t, err)
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "rchar:") {
			continue
		}
		fields := strings.Fields(line)
		require.Len(t, fields, 2)
		n, err := strconv.ParseUint(fields[1], 10, 64)
		require.NoError(t, err)
		return n
	}
	t.Fatal("rchar missing from /proc/self/io")
	return 0
}
