package accesscontrol

import (
	"bytes"
	"encoding/base64"
	"encoding/gob"
	"fmt"
	"hash/fnv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/grafana/grafana/pkg/infra/log"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
)

func (s *SearchOptions) HashString() (string, error) {
	if s == nil {
		return "", nil
	}
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(s); err != nil {
		return "", err
	}
	h := fnv.New64a()
	_, err := h.Write(buf.Bytes())
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}

func GetSearchPermissionCacheKey(log log.Logger, user identity.Requester, searchOptions SearchOptions) (string, error) {
	searchHash, err := searchOptions.HashString()
	if err != nil {
		return "", err
	}
	key := fmt.Sprintf("rbac-permissions-%s-%s", user.GetCacheKey(), searchHash)
	return key, nil
}

func GetUserDirectPermissionCacheKey(user identity.Requester) string {
	return fmt.Sprintf("rbac-permissions-direct-%s", user.GetCacheKey())
}

func GetZanzanaUserPermissionCacheKey(user identity.Requester) string {
	return fmt.Sprintf("rbac-zanzana-permissions-%s", user.GetCacheKey())
}

func GetBasicRolePermissionCacheKey(role string, orgID int64) string {
	roleKey := strings.ReplaceAll(role, " ", "_")
	roleKey = strings.ToLower(roleKey)
	return fmt.Sprintf("rbac-permissions-basic-role-%d-%s", orgID, roleKey)
}

func GetTeamPermissionCacheKey(teamID int64, orgID int64) string {
	return fmt.Sprintf("rbac-permissions-team-%d-%d", orgID, teamID)
}

// permissionCacheGenerations holds an *atomic.Uint64 per organization ID.
// It is process-wide because the code that deletes permission rows does not
// always have access to the service owning the permission cache.
var permissionCacheGenerations sync.Map

// PermissionCacheGeneration returns the current permission cache generation of
// an organization. Cached permissions must be stored together with the
// generation read before loading them, and must not be served once the
// generation has moved on.
func PermissionCacheGeneration(orgID int64) uint64 {
	if gen, ok := permissionCacheGenerations.Load(orgID); ok {
		return gen.(*atomic.Uint64).Load()
	}
	return 0
}

// InvalidateOrgPermissionCache marks every cached user, team and basic role
// permission set of an organization as stale. A resource permission can reach
// a user through any of those, so all of them must go when permission rows are
// deleted. Callers that delete inside a transaction must also call it after the
// commit, otherwise a load racing the commit can cache the deleted rows under
// the new generation.
func InvalidateOrgPermissionCache(orgID int64) {
	gen, _ := permissionCacheGenerations.LoadOrStore(orgID, new(atomic.Uint64))
	gen.(*atomic.Uint64).Add(1)
}
