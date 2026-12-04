package cleanup

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/setting"
)

func TestCleanUpTmpFolderKeepsFilesInsideTempDataLifetime(t *testing.T) {
	dir := t.TempDir()
	fresh := filepath.Join(dir, "fresh.png")
	expired := filepath.Join(dir, "expired.png")
	require.NoError(t, os.WriteFile(fresh, []byte("fresh"), 0o600))
	require.NoError(t, os.WriteFile(expired, []byte("expired"), 0o600))

	expiredAt := time.Now().Add(-25 * time.Hour)
	require.NoError(t, os.Chtimes(expired, expiredAt, expiredAt))

	srv := &CleanUpService{
		log: log.New("cleanup-test"),
		Cfg: &setting.Cfg{TempDataLifetime: 24 * time.Hour},
	}
	srv.cleanUpTmpFolder(context.Background(), dir)

	_, err := os.Stat(fresh)
	require.NoError(t, err, "rendered file newer than temp_data_lifetime was deleted")
	_, err = os.Stat(expired)
	require.ErrorIs(t, err, os.ErrNotExist)
}
