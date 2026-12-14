package grpctransport

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIsLoopbackTarget(t *testing.T) {
	t.Parallel()

	loopback := []string{
		"localhost:10000",
		"LOCALHOST:10000",
		"localhost",
		"127.0.0.1:10000",
		"127.5.6.7:10000",
		"[::1]:10000",
		"dns:///localhost:10000",
		"dns:///127.0.0.1:10000",
		"dns://8.8.8.8/localhost:10000",
		"dns:localhost:10000",
		"passthrough:///127.0.0.1:10000",
		"unix:///var/run/secrets.sock",
		"unix:secrets.sock",
		"unix-abstract:secrets",
	}
	for _, target := range loopback {
		require.True(t, IsLoopbackTarget(target), target)
	}

	remote := []string{
		"",
		"secrets.example.com:443",
		"10.0.0.5:10000",
		"0.0.0.0:10000",
		"[::]:10000",
		"[2001:db8::1]:10000",
		"127.1:10000",
		"2130706433:10000",
		"localhost.example.com:10000",
		"127.0.0.1.example.com:10000",
		"dns:///secrets.example.com:443",
		"dns://127.0.0.1/secrets.example.com:443",
		"passthrough:///10.0.0.5:10000",
		"xds:///localhost:10000",
		"http://localhost:10000",
	}
	for _, target := range remote {
		require.False(t, IsLoopbackTarget(target), target)
	}
}

func TestCheckPlaintextAllowed(t *testing.T) {
	t.Parallel()

	require.NoError(t, CheckPlaintextAllowed("secrets.example.com:443", true))
	require.NoError(t, CheckPlaintextAllowed("127.0.0.1:10000", false))
	require.ErrorContains(t, CheckPlaintextAllowed("secrets.example.com:443", false), "grpc_server_use_tls must be enabled")
}
