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

// basicRoleCacheGenerations maps an org ID to an *atomic.Uint64 that is part of
// every basic role permission cache key for that org. It is process-wide because
// the writers of managed basic role permissions do not all hold a reference to
// the access control service or its cache.
var basicRoleCacheGenerations sync.Map

// InvalidateBasicRolePermissionCache makes every cached basic role permission
// list of the org unreachable. Call it after the write has been committed: a
// reader can only build the new key after the bump, so it reloads committed data,
// while a concurrent reader that loaded the old data stores it under the old key.
func InvalidateBasicRolePermissionCache(orgID int64) {
	gen, _ := basicRoleCacheGenerations.LoadOrStore(orgID, new(atomic.Uint64))
	gen.(*atomic.Uint64).Add(1)
}

func basicRoleCacheGeneration(orgID int64) uint64 {
	if gen, ok := basicRoleCacheGenerations.Load(orgID); ok {
		return gen.(*atomic.Uint64).Load()
	}
	return 0
}

func GetBasicRolePermissionCacheKey(role string, orgID int64) string {
	roleKey := strings.ReplaceAll(role, " ", "_")
	roleKey = strings.ToLower(roleKey)
	return fmt.Sprintf("rbac-permissions-basic-role-%d-%d-%s", orgID, basicRoleCacheGeneration(orgID), roleKey)
}

func GetTeamPermissionCacheKey(teamID int64, orgID int64) string {
	return fmt.Sprintf("rbac-permissions-team-%d-%d", orgID, teamID)
}
