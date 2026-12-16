package api

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/ldap"
	"github.com/grafana/grafana/pkg/services/ldap/multildap"
	"github.com/grafana/grafana/pkg/services/ldap/service"
	"github.com/grafana/grafana/pkg/services/supportbundles"
)

func TestSupportBundleCollector_DoesNotModifyLiveConfig(t *testing.T) {
	pingResult = []*multildap.ServerStatus{{Host: "127.0.0.1", Port: 389, Available: true}}

	isAdmin := true
	liveServer := &ldap.ServerConfig{
		Host:           "127.0.0.1",
		Port:           389,
		BindDN:         "cn=admin,dc=example,dc=org",
		BindPassword:   "placeholder-bind-secret",
		ClientKey:      "/path/to/placeholder-client.key",
		ClientKeyValue: "placeholder-client-key-value",
		SearchFilter:   "(uid=%s)",
		SearchBaseDNs:  []string{"dc=example,dc=org"},
		Attr:           ldap.AttributeMap{Username: "uid"},
		Groups:         []*ldap.GroupToOrgRole{{GroupDN: "cn=admins", OrgId: 1, IsGrafanaAdmin: &isAdmin}},
	}
	liveConfig := &ldap.ServersConfig{Servers: []*ldap.ServerConfig{liveServer}}
	want := *liveServer

	s, _ := setupAPITest(t, func(a *Service) {
		a.ldapService = &service.LDAPFakeService{
			ExpectedClient:  &LDAPMock{},
			ExpectedConfig:  liveConfig,
			ExpectedEnabled: true,
		}
	})

	var item *supportbundles.SupportItem
	for range 2 {
		var err error
		item, err = s.supportBundleCollector(context.Background())
		require.NoError(t, err)

		require.Same(t, liveServer, liveConfig.Servers[0])
		require.Equal(t, want, *liveServer)
		require.True(t, *liveServer.Groups[0].IsGrafanaAdmin)
	}

	bundle := string(item.FileBytes)
	require.NotContains(t, bundle, "placeholder-bind-secret")
	require.NotContains(t, bundle, "placeholder-client.key")
	require.NotContains(t, bundle, "placeholder-client-key-value")
	require.Contains(t, bundle, `bind_password = "********"`)
	require.Contains(t, bundle, `client_key = "********"`)
	require.Contains(t, bundle, "cn=admins")
}
