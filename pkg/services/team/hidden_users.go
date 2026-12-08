package team

import "github.com/grafana/grafana/pkg/apimachinery/identity"

// HiddenLoginsForRequester returns the hidden_users logins that must be left out of
// member counts shown to signedInUser. Grafana server admins see every member, and a
// hidden user always sees themselves.
func HiddenLoginsForRequester(signedInUser identity.Requester, hiddenUsers map[string]struct{}) map[string]struct{} {
	filtered := make(map[string]struct{}, len(hiddenUsers))
	if signedInUser == nil || signedInUser.IsNil() || signedInUser.GetIsGrafanaAdmin() {
		return filtered
	}

	for login := range hiddenUsers {
		if login == signedInUser.GetLogin() {
			continue
		}
		filtered[login] = struct{}{}
	}
	return filtered
}
