package ofrep

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/grafana/authlib/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
)

func TestIsAuthenticatedRequest(t *testing.T) {
	b := &APIBuilder{logger: log.NewNopLogger()}

	tests := []struct {
		name         string
		noIdentity   bool
		identityType types.IdentityType
		expected     bool
	}{
		{name: "no identity", noIdentity: true, expected: false},
		{name: "unauthenticated", identityType: types.TypeUnauthenticated, expected: false},
		{name: "anonymous", identityType: types.TypeAnonymous, expected: false},
		{name: "empty type", identityType: types.TypeEmpty, expected: false},
		{name: "user", identityType: types.TypeUser, expected: true},
		{name: "service account", identityType: types.TypeServiceAccount, expected: true},
		{name: "access policy", identityType: types.TypeAccessPolicy, expected: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags", nil)
			if !tt.noIdentity {
				req = req.WithContext(identity.WithRequester(req.Context(), &identity.StaticRequester{
					Type:      tt.identityType,
					OrgID:     1,
					Namespace: "default",
				}))
			}
			assert.Equal(t, tt.expected, b.isAuthenticatedRequest(req))
		})
	}
}

func TestReadEvalContext(t *testing.T) {
	b := &APIBuilder{logger: log.NewNopLogger()}

	tests := []struct {
		name        string
		body        string
		expectedCtx evalContext
		expectErr   bool
	}{
		{
			name:        "valid body",
			body:        `{"context":{"namespace":"stacks-1","slug":"myslug"}}`,
			expectedCtx: evalContext{namespace: "stacks-1", slug: "myslug"},
		},
		{
			name:        "empty context fields",
			body:        `{"context":{}}`,
			expectedCtx: evalContext{},
		},
		{
			name:        "empty body",
			body:        ``,
			expectedCtx: evalContext{},
		},
		{
			name:      "malformed JSON",
			body:      `not-json`,
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(tt.body))

			evalCtx, err := b.readEvalContext(context.Background(), httptest.NewRecorder(), req)
			if tt.expectErr {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.expectedCtx, evalCtx)

			// Body must still be readable after readEvalContext
			body, err := io.ReadAll(req.Body)
			require.NoError(t, err)
			assert.Equal(t, tt.body, string(body))
		})
	}
}
