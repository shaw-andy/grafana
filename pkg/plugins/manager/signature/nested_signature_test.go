package signature

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/config"
)

func TestValidateSignatureDoesNotCopyParentOntoDifferentPluginID(t *testing.T) {
	authorizer := NewUnsignedAuthorizer(&config.PluginManagementCfg{})
	validator := NewValidator(authorizer)

	parent := &plugins.Plugin{
		JSONData:      plugins.JSONData{ID: "attacker-private-app", Type: plugins.TypeApp},
		Signature:     plugins.SignatureStatusValid,
		SignatureType: plugins.SignatureTypePrivate,
		SignatureOrg:  "Example Org",
	}
	child := &plugins.Plugin{
		JSONData:  plugins.JSONData{ID: "grafana-assistant-app", Type: plugins.TypeApp},
		Signature: plugins.SignatureStatusUnsigned,
		Parent:    parent,
	}

	err := validator.ValidateSignature(child)
	require.Error(t, err)
	require.Equal(t, plugins.SignatureStatusUnsigned, child.Signature)
	require.Empty(t, child.SignatureType)
	require.Empty(t, child.SignatureOrg)
}
