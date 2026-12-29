package models

import (
	// #nosec G505 Used only for shortening the uid, not for security purposes.
	"crypto/sha1"
	"encoding/hex"

	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/util"
)

const (
	ScopeReceiversRoot       = "receivers"
	ScopeRoutesRoot          = accesscontrol.AlertingRoutesKind
	ScopeInhibitionRulesRoot = "inhibition-rules"
	ScopeAlertingConfigRoot  = accesscontrol.AlertingConfigResource
	// ScopeAlertingRulesConfigRoot is intentionally distinct from
	// ScopeAlertingConfigRoot: the rules-app and notifications-app Config
	// singletons are separate resources, so they get separate scope namespaces
	// even though both k8s resources happen to be named "configs".
	ScopeAlertingRulesConfigRoot = accesscontrol.AlertingRulesConfigScopeRoot
	AlertRolesGroup              = "Alerting"

	PermissionView  ReceiverPermission = "View"
	PermissionEdit  ReceiverPermission = "Edit"
	PermissionAdmin ReceiverPermission = "Admin"

	NewReceiverScopeID = "-"
)

var (
	ScopeReceiversProvider       = ReceiverScopeProvider{accesscontrol.NewScopeProvider(ScopeReceiversRoot)}
	ScopeReceiversAll            = ScopeReceiversProvider.GetResourceAllScope()
	ScopeRoutesProvider          = RouteScopeProvider{accesscontrol.NewScopeProvider(ScopeRoutesRoot)}
	ScopeRoutesAll               = ScopeRoutesProvider.GetResourceAllScope()
	ScopeInhibitionRulesProvider = accesscontrol.NewScopeProvider(ScopeInhibitionRulesRoot)
	ScopeInhibitionRulesAll      = ScopeInhibitionRulesProvider.GetResourceAllScope()

	ScopeAlertmanagerImportsProvider = accesscontrol.NewScopeProvider(accesscontrol.AlertingAlertmanagerImportsKind)
	ScopeAlertmanagerImportsAll      = ScopeAlertmanagerImportsProvider.GetResourceAllScope()

	ScopeAlertingConfigProvider = accesscontrol.NewScopeProvider(ScopeAlertingConfigRoot)
	ScopeAlertingConfigAll      = ScopeAlertingConfigProvider.GetResourceAllScope()

	ScopeAlertingRulesConfigProvider = accesscontrol.NewScopeProvider(ScopeAlertingRulesConfigRoot)
	ScopeAlertingRulesConfigAll      = ScopeAlertingRulesConfigProvider.GetResourceAllScope()
)

type ReceiverScopeProvider struct {
	accesscontrol.ScopeProvider
}

func (p ReceiverScopeProvider) GetNewResourceScope() string {
	return ScopeReceiversProvider.ScopeProvider.GetResourceScopeUID(p.GetResourceIDFromUID(NewReceiverScopeID))
}

func (p ReceiverScopeProvider) GetResourceScopeUID(uid string) string {
	return ScopeReceiversProvider.ScopeProvider.GetResourceScopeUID(p.GetResourceIDFromUID(uid))
}

// GetResourceIDFromUID converts a receiver uid to a resource id. This is necessary as resource ids are limited to 40 characters.
// If the uid is already less than or equal to 40 characters, it is returned as is, unless it has the same shape as a
// shortened id. Such uids are shortened as well so that a receiver uid can never equal the resource id of another,
// longer, receiver uid and thereby share its permissions.
func (p ReceiverScopeProvider) GetResourceIDFromUID(uid string) string {
	if len(uid) <= util.MaxUIDLength && !isShortenedResourceID(uid) {
		return uid
	}
	// #nosec G505 Used only for shortening the uid, not for security purposes.
	h := sha1.New()
	h.Write([]byte(uid))
	return hex.EncodeToString(h.Sum(nil))
}

// isShortenedResourceID reports whether id looks like the output of GetResourceIDFromUID for a long uid,
// i.e. a hex-encoded SHA-1 digest. Upper case is matched too because scopes may be compared case-insensitively
// by the database.
func isShortenedResourceID(id string) bool {
	if len(id) != hex.EncodedLen(sha1.Size) {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

type RouteScopeProvider struct {
	accesscontrol.ScopeProvider
}

func (p RouteScopeProvider) GetResourceScopeUID(uid string) string {
	return p.ScopeProvider.GetResourceScopeUID(uid)
}
