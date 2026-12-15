package display

import (
	"context"
	"errors"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
)

// HiddenUsersFunc returns the set of logins configured in users.hidden_users.
type HiddenUsersFunc func(ctx context.Context) (map[string]struct{}, error)

var errMissingHiddenFilter = errors.New("display: missing hidden user filter")

type hiddenFilterKey struct{}

// hiddenFilter withholds identities whose login is in users.hidden_users from
// callers that are not Grafana server admins, matching user search. It also
// records what it withheld so that later resolvers do not resolve the same key.
type hiddenFilter struct {
	logins       map[string]struct{}
	withheldUIDs map[string]struct{}
	withheldIDs  map[int64]struct{}
}

func newHiddenFilter(ctx context.Context, hiddenUsers HiddenUsersFunc) (*hiddenFilter, error) {
	f := &hiddenFilter{
		withheldUIDs: map[string]struct{}{},
		withheldIDs:  map[int64]struct{}{},
	}
	if identity.IsServiceIdentity(ctx) {
		return f, nil
	}

	authInfo, ok := authlib.AuthInfoFrom(ctx)
	if !ok {
		return nil, errors.New("display: missing auth info")
	}
	if requester, ok := authInfo.(identity.Requester); ok && requester.GetIsGrafanaAdmin() {
		return f, nil
	}

	if hiddenUsers == nil {
		return nil, errors.New("display: hidden users source is not configured")
	}
	hidden, err := hiddenUsers(ctx)
	if err != nil {
		return nil, err
	}
	self := authInfo.GetUsername()
	for login := range hidden {
		if login != "" && login != self {
			if f.logins == nil {
				f.logins = make(map[string]struct{}, len(hidden))
			}
			f.logins[login] = struct{}{}
		}
	}
	return f, nil
}

func withHiddenFilter(ctx context.Context, f *hiddenFilter) context.Context {
	return context.WithValue(ctx, hiddenFilterKey{}, f)
}

func hiddenFilterFrom(ctx context.Context) (*hiddenFilter, error) {
	f, ok := ctx.Value(hiddenFilterKey{}).(*hiddenFilter)
	if !ok || f == nil {
		return nil, errMissingHiddenFilter
	}
	return f, nil
}

// withhold reports whether the identity must be left out of the response, and
// records it when it is.
func (f *hiddenFilter) withhold(login, uid string, internalID int64) bool {
	hidden := false
	if login != "" {
		_, hidden = f.logins[login]
	}
	if !hidden {
		if _, ok := f.withheldUIDs[uid]; ok && uid != "" {
			hidden = true
		} else if _, ok := f.withheldIDs[internalID]; ok && internalID != 0 {
			hidden = true
		}
	}
	if hidden {
		if uid != "" {
			f.withheldUIDs[uid] = struct{}{}
		}
		if internalID != 0 {
			f.withheldIDs[internalID] = struct{}{}
		}
	}
	return hidden
}

// isWithheld reports whether a request key refers to an identity that was withheld.
func (f *hiddenFilter) isWithheld(rawKey string) bool {
	if len(f.withheldUIDs) == 0 && len(f.withheldIDs) == 0 {
		return false
	}
	keys := parseKeys([]string{rawKey})
	for _, uid := range keys.uids {
		if _, ok := f.withheldUIDs[uid]; ok {
			return true
		}
	}
	for _, id := range keys.ids {
		if _, ok := f.withheldIDs[id]; ok {
			return true
		}
	}
	return false
}
