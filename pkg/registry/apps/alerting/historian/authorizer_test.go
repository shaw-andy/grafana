package historian

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apiserver/pkg/authorization/authorizer"
)

func TestAuthorizer(t *testing.T) {
	authz := (&AppInstaller{}).GetAuthorizer()

	attrs := func(verb, resource, name, subresource string) authorizer.AttributesRecord {
		return authorizer.AttributesRecord{
			Verb:            verb,
			APIGroup:        "historian.alerting.grafana.app",
			APIVersion:      "v0alpha1",
			Namespace:       "default",
			Resource:        resource,
			Name:            name,
			Subresource:     subresource,
			ResourceRequest: true,
		}
	}

	t.Run("allows the custom query routes", func(t *testing.T) {
		for _, a := range []authorizer.AttributesRecord{
			attrs("get", "alertstate", "history", ""),
			attrs("create", "notification", "query", ""),
			attrs("create", "notifications", "queryalerts", ""),
		} {
			decision, _, err := authz.Authorize(context.Background(), a)
			require.NoError(t, err)
			require.Equal(t, authorizer.DecisionAllow, decision, "%s %s/%s", a.Verb, a.Resource, a.Name)
		}
	})

	t.Run("denies every verb on dummys", func(t *testing.T) {
		for _, verb := range []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"} {
			for _, name := range []string{"", "some-dummy"} {
				decision, _, err := authz.Authorize(context.Background(), attrs(verb, "dummys", name, ""))
				require.NoError(t, err)
				require.Equal(t, authorizer.DecisionDeny, decision, "%s dummys/%s", verb, name)
			}
			decision, _, err := authz.Authorize(context.Background(), attrs(verb, "dummys", "some-dummy", "status"))
			require.NoError(t, err)
			require.Equal(t, authorizer.DecisionDeny, decision, "%s dummys/some-dummy/status", verb)
		}
	})

	t.Run("denies other verbs, names and subresources on the custom route paths", func(t *testing.T) {
		for _, a := range []authorizer.AttributesRecord{
			attrs("create", "alertstate", "history", ""),
			attrs("delete", "alertstate", "history", ""),
			attrs("list", "alertstate", "", ""),
			attrs("get", "alertstate", "other", ""),
			attrs("get", "alertstate", "history", "status"),
			attrs("update", "notification", "query", ""),
			attrs("create", "notification", "other", ""),
			attrs("create", "notifications", "queryalerts", "status"),
			attrs("create", "notifications", "", ""),
		} {
			decision, _, err := authz.Authorize(context.Background(), a)
			require.NoError(t, err)
			require.Equal(t, authorizer.DecisionDeny, decision, "%s %s/%s/%s", a.Verb, a.Resource, a.Name, a.Subresource)
		}
	})

	t.Run("denies unknown resources", func(t *testing.T) {
		decision, _, err := authz.Authorize(context.Background(), attrs("create", "anything", "x", ""))
		require.NoError(t, err)
		require.Equal(t, authorizer.DecisionDeny, decision)
	})

	t.Run("has no opinion on non-resource requests", func(t *testing.T) {
		decision, _, err := authz.Authorize(context.Background(), authorizer.AttributesRecord{Verb: "get", Path: "/apis/historian.alerting.grafana.app/v0alpha1"})
		require.NoError(t, err)
		require.Equal(t, authorizer.DecisionNoOpinion, decision)
	})
}
