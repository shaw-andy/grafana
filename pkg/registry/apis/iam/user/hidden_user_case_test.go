package user

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	iamv0 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/configprovider"
	settingsvc "github.com/grafana/grafana/pkg/services/setting"
	"github.com/grafana/grafana/pkg/setting"
)

// TestStoreWrapper_configuredSpellingHidesStoredLogin checks the Kubernetes user
// store. The hidden_users value keeps the spelling an administrator typed. The
// user object's login is the normalized login stored for that account. Another
// caller must not receive the account. The account itself still can.
func TestStoreWrapper_configuredSpellingHidesStoredLogin(t *testing.T) {
	const configured = "CaseHidden, OtherBot"
	storedHidden := strings.ToLower("CaseHidden")
	storedOther := strings.ToLower("OtherBot")

	hidden := &iamv0.User{
		ObjectMeta: metav1.ObjectMeta{Name: storedHidden},
		Spec: iamv0.UserSpec{
			Login: storedHidden,
			Email: "casehidden@example.com",
			Title: "Hidden Person",
			Role:  "Admin",
		},
	}
	other := &iamv0.User{
		ObjectMeta: metav1.ObjectMeta{Name: storedOther},
		Spec: iamv0.UserSpec{
			Login: storedOther,
			Email: "otherbot@example.com",
			Title: "Other Bot",
			Role:  "Editor",
		},
	}
	visible := &iamv0.User{
		ObjectMeta: metav1.ObjectMeta{Name: "plainviewer"},
		Spec: iamv0.UserSpec{
			Login: "plainviewer",
			Email: "plainviewer@example.com",
			Title: "Plain Viewer",
			Role:  "Viewer",
		},
	}

	t.Run("multi-tenant setting value", func(t *testing.T) {
		wrapper := NewStoreWrapper(nil, &fakeSettingService{
			settings: []*settingsvc.Setting{{
				Section: "users",
				Key:     "hidden_users",
				Value:   configured,
			}},
		})
		assertHiddenUserStore(t, wrapper, hidden, other, visible, storedHidden)
	})

	t.Run("single-tenant configuration", func(t *testing.T) {
		cfg, err := setting.NewCfgFromBytes([]byte("[users]\nhidden_users = " + configured + "\n"))
		require.NoError(t, err)
		provider, err := configprovider.ProvideService(cfg)
		require.NoError(t, err)
		wrapper := NewStoreWrapper(provider, nil)
		assertHiddenUserStore(t, wrapper, hidden, other, visible, storedHidden)
	})
}

func assertHiddenUserStore(t *testing.T, wrapper *StoreWrapper, hidden, other, visible *iamv0.User, storedHidden string) {
	t.Helper()
	ctx := withAuthInfo(context.Background(), "org-admin")

	err := wrapper.AfterGet(ctx, hidden)
	require.Error(t, err)
	require.True(t, apierrors.IsNotFound(err))

	err = wrapper.AfterGet(ctx, visible)
	require.NoError(t, err)

	self := withAuthInfo(context.Background(), storedHidden)
	require.NoError(t, wrapper.AfterGet(self, hidden))

	list := &iamv0.UserList{Items: []iamv0.User{*visible, *hidden, *other}}
	filtered, err := wrapper.FilterList(ctx, list)
	require.NoError(t, err)
	got := filtered.(*iamv0.UserList)
	require.Len(t, got.Items, 1)
	require.Equal(t, visible.Spec.Login, got.Items[0].Spec.Login)
	for _, item := range got.Items {
		require.NotEqual(t, hidden.Spec.Login, item.Spec.Login)
		require.NotEqual(t, hidden.Spec.Email, item.Spec.Email)
		require.NotEqual(t, other.Spec.Login, item.Spec.Login)
		require.NotEqual(t, other.Spec.Email, item.Spec.Email)
	}

	selfList := &iamv0.UserList{Items: []iamv0.User{*visible, *hidden, *other}}
	filtered, err = wrapper.FilterList(self, selfList)
	require.NoError(t, err)
	logins := userLogins(filtered.(*iamv0.UserList))
	require.ElementsMatch(t, []string{visible.Spec.Login, hidden.Spec.Login}, logins)
}

func userLogins(list *iamv0.UserList) []string {
	logins := make([]string, len(list.Items))
	for i, item := range list.Items {
		logins[i] = item.Spec.Login
	}
	return logins
}
