package orgchannel

import (
	"fmt"
	"strconv"
	"strings"

	authlib "github.com/grafana/authlib/types"
)

// Requester is the subset of identity.Requester needed to resolve a Live namespace.
type Requester interface {
	GetNamespace() string
	GetOrgID() int64
}

// LiveNamespace returns the namespace Live uses to scope channels, managed streams,
// frame caches and pipeline rules for a requester in orgID.
// When a stack id is configured every org is mapped to the same stack namespace,
// so the k8s namespace is only used when it resolves to the requester's own org;
// otherwise the org namespace is used so orgs never share Live state.
func LiveNamespace(k8sNamespace string, orgID int64) string {
	info, err := authlib.ParseNamespace(k8sNamespace)
	if err == nil && info.OrgID > 0 && info.OrgID == orgID {
		return k8sNamespace
	}
	return authlib.OrgNamespaceFormatter(orgID)
}

// LiveNamespaceFor returns LiveNamespace for a requester.
func LiveNamespaceFor(u Requester) string {
	return LiveNamespace(u.GetNamespace(), u.GetOrgID())
}

// Prefix the k8s namespace to the channel.
func PrependK8sNamespace(ns string, channel string) string {
	return ns + "/" + channel
}

// StripK8sNamespace strips k8s namespace from the full channel ID.
// We use the k8s namespace for multi-tenancy across orgs and stacks.
// For backwards compatibility, bare numeric org IDs (e.g. "1") are also accepted.
func StripK8sNamespace(channel string) (authlib.NamespaceInfo, string, error) {
	parts := strings.SplitN(channel, "/", 2)
	if len(parts) != 2 {
		return authlib.NamespaceInfo{}, "", fmt.Errorf("malformed channel: %s", channel)
	}
	ns, err := authlib.ParseNamespace(parts[0])
	if err == nil && ns.OrgID < 1 {
		// Legacy format: bare numeric org ID. Normalize to canonical k8s namespace.
		orgID, numErr := strconv.ParseInt(parts[0], 10, 64)
		if numErr == nil && orgID > 0 {
			ns.OrgID = orgID
			if orgID == 1 {
				ns.Value = "default"
			} else {
				ns.Value = fmt.Sprintf("org-%d", orgID)
			}
			return ns, parts[1], nil
		}
		return ns, "", fmt.Errorf("namespace does not reference a valid org ID: %s", parts[0])
	}
	return ns, parts[1], err
}
