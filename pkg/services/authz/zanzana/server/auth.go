package server

import (
	"context"
	"slices"

	claims "github.com/grafana/authlib/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/authz/zanzana"
	"github.com/grafana/grafana/pkg/setting"
)

// inprocAuthType is the AuthType of the peer that grpchan's inprocgrpc channel
// attaches to calls, as used by embedded mode.
const inprocAuthType = "inproc"

func authorize(ctx context.Context, namespace string, cfg setting.ZanzanaServerSettings) error {
	logger := log.New("zanzana.server.auth")
	if cfg.AllowInsecure {
		logger.Debug("AllowInsecure=true; skipping authorization check")
		return nil
	}
	if err := requireTransportSecurity(ctx); err != nil {
		return err
	}
	c, ok := claims.AuthInfoFrom(ctx)
	if !ok {
		return status.Errorf(codes.Unauthenticated, "unauthenticated")
	}
	if c.GetNamespace() == "" || namespace == "" {
		return status.Errorf(codes.Unauthenticated, "unauthenticated")
	}
	if !claims.NamespaceMatches(c.GetNamespace(), namespace) {
		return status.Errorf(codes.PermissionDenied, "token namespace %s does not match request namespace", c.GetNamespace())
	}
	return nil
}

// requireTransportSecurity rejects requests received over a network connection
// without TLS: their access token could have been read off the wire and replayed.
// In-process calls and direct calls (no gRPC peer) never cross the network.
func requireTransportSecurity(ctx context.Context) error {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil
	}
	if p.AuthInfo != nil && p.AuthInfo.AuthType() == inprocAuthType {
		return nil
	}
	if _, ok := p.AuthInfo.(credentials.TLSInfo); ok {
		return nil
	}
	return status.Errorf(codes.Unauthenticated, "zanzana requires a TLS connection")
}

func authorizeWrite(ctx context.Context, namespace string, ss setting.ZanzanaServerSettings) error {
	if err := authorize(ctx, namespace, ss); err != nil {
		return err
	}

	c, ok := claims.AuthInfoFrom(ctx)
	if !ok {
		return status.Errorf(codes.Unauthenticated, "unauthenticated")
	}

	if !slices.Contains(c.GetTokenPermissions(), zanzana.TokenPermissionUpdate) {
		return status.Errorf(codes.PermissionDenied, "missing token permission %s", zanzana.TokenPermissionUpdate)
	}

	return nil
}
