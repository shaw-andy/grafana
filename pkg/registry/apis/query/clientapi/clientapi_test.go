package clientapi

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/setting"
)

func TestGetMathExpressionMemoryLimit(t *testing.T) {
	t.Run("unset limit falls back to the default instead of disabling the check", func(t *testing.T) {
		require.Equal(t, setting.DefaultMathExpressionMemoryLimit, InstanceConfigurationSettings{}.GetMathExpressionMemoryLimit())
	})

	t.Run("configured limit is used", func(t *testing.T) {
		limit := int64(1 << 20)
		require.Equal(t, limit, InstanceConfigurationSettings{MathExpressionMemoryLimit: &limit}.GetMathExpressionMemoryLimit())
	})
}
