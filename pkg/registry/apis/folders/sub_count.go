package folders

import (
	"context"
	"net/http"
	"strings"
	"sync"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/registry/rest"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/logging"
	folders "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/apiserver/endpoints/request"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// countedKinds is the explicit "group/resource" list passed to GetStats.
// Without it, the search server enumerates every kind in the namespace first
// (very expensive on KV-backed storage). Each consumer of this stats response
// (e.g. the browse-dashboards UI, validateOnDelete) keeps its own allow-list
// of which of these kinds it actually uses, so adding a kind here does not by
// itself change behavior anywhere else.
var countedKinds = []string{
	"folder.grafana.app/folders",
	"dashboard.grafana.app/dashboards",
	"dashboard.grafana.app/variables",
	"dashboard.grafana.app/librarypanels",
	"rules.alerting.grafana.app/alertrules",
	"rules.alerting.grafana.app/recordingrules",
}

// legacyStatsKinds maps the rows the legacy SQL stats getter appends under the
// "sql-fallback" group (regardless of the requested kinds) to the counted kind
// whose read permission covers them.
var legacyStatsKinds = map[string]string{
	"alertrules":       "rules.alerting.grafana.app/alertrules",
	"recordingrules":   "rules.alerting.grafana.app/recordingrules",
	"library_elements": "dashboard.grafana.app/librarypanels",
}

var countKindMapper = sync.OnceValue(rbac.NewMapperRegistry)

type subCountREST struct {
	getter   rest.Getter
	searcher resourcepb.ResourceIndexClient
	// accessClient decides which kinds the caller may list in the folder. When nil,
	// the requester's own permissions are evaluated instead.
	accessClient authlib.AccessClient
}

var (
	_ = rest.Connecter(&subCountREST{})
	_ = rest.StorageMetadata(&subCountREST{})
)

func (r *subCountREST) New() runtime.Object {
	return &folders.DescendantCounts{}
}

func (r *subCountREST) Destroy() {
}

func (r *subCountREST) ConnectMethods() []string {
	return []string{"GET"}
}

func (r *subCountREST) ProducesMIMETypes(verb string) []string {
	return nil
}

func (r *subCountREST) ProducesObject(verb string) interface{} {
	return &folders.DescendantCounts{}
}

func (r *subCountREST) NewConnectOptions() (runtime.Object, bool, string) {
	return nil, false, ""
}

func (r *subCountREST) Connect(ctx context.Context, name string, opts runtime.Object, responder rest.Responder) (http.Handler, error) {
	obj, err := r.getter.Get(ctx, name, &v1.GetOptions{})
	if err != nil {
		return nil, err
	}
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return nil, err
	}
	folderUID := meta.GetName()
	if folderUID != name {
		return nil, apierrors.NewNotFound(folders.FolderResourceInfo.GroupResource(), name)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ns, err := request.NamespaceInfoFrom(ctx, true)
		if err != nil {
			responder.Error(err)
			return
		}
		user, err := identity.GetRequester(ctx)
		if err != nil {
			responder.Error(err)
			return
		}

		// The index counts every document in the folder, so only kinds the caller
		// may list there are requested and returned.
		kinds, err := r.listableKinds(ctx, user, ns.Value, folderUID)
		if err != nil {
			logging.FromContext(ctx).Error("Failed to authorize folder descendant counts", "namespace", ns.Value, "folder", folderUID, "error", err)
			responder.Error(err)
			return
		}

		rsp := &folders.DescendantCounts{Counts: []folders.ResourceStats{}}
		if len(kinds) == 0 {
			responder.Object(200, rsp)
			return
		}

		stats, err := r.searcher.GetStats(ctx, &resourcepb.ResourceStatsRequest{
			Namespace: ns.Value,
			Kinds:     kinds,
			Folder:    []string{folderUID},
		})
		if err := resource.StatusErrorFromResponse(stats.GetError(), err); err != nil {
			logging.FromContext(ctx).Error("Failed to get folder descendant counts", "namespace", ns.Value, "folder", folderUID, "error", err)
			responder.Error(err)
			return
		}

		allowed := make(map[string]bool, len(kinds))
		for _, k := range kinds {
			allowed[k] = true
		}
		for _, v := range stats.Stats {
			if v == nil || !allowed[statsKind(v)] {
				continue
			}
			rsp.Counts = append(rsp.Counts, folders.ResourceStats{
				Group:    v.Group,
				Resource: v.Resource,
				Count:    v.Count,
			})
		}
		responder.Object(200, rsp)
	}), nil
}

// statsKind returns the counted kind a stats row belongs to, or "" when the row
// is not one of them.
func statsKind(v *resourcepb.ResourceStatsResponse_Stats) string {
	if v.Group == "sql-fallback" {
		return legacyStatsKinds[v.Resource]
	}
	return v.Group + "/" + v.Resource
}

func (r *subCountREST) listableKinds(ctx context.Context, user identity.Requester, namespace, folderUID string) ([]string, error) {
	out := make([]string, 0, len(countedKinds))
	for _, kind := range countedKinds {
		group, res, _ := strings.Cut(kind, "/")
		ok, err := r.canList(ctx, user, namespace, folderUID, group, res)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, kind)
		}
	}
	return out, nil
}

func (r *subCountREST) canList(ctx context.Context, user identity.Requester, namespace, folderUID, group, res string) (bool, error) {
	if r.accessClient != nil {
		// One homogeneous Check per kind: a mixed-resource BatchCheck is routed back to RBAC
		// in Zanzana rollout mode.
		resp, err := r.accessClient.Check(ctx, user, authlib.CheckRequest{
			Namespace: namespace,
			Verb:      utils.VerbList,
			Group:     group,
			Resource:  res,
		}, folderUID)
		if err != nil {
			return false, err
		}
		return resp.Allowed, nil
	}
	return canListFromPermissions(user, folderUID, group, res), nil
}

// canListFromPermissions allows a kind when the requester holds its read action, or an
// action set bundling it, on this folder or on every object of that kind.
func canListFromPermissions(user identity.Requester, folderUID, group, res string) bool {
	m, ok := countKindMapper().Get(group, res, "")
	if !ok || !m.HasFolderSupport() {
		return false
	}
	action, ok := m.Action(utils.VerbList)
	if !ok {
		return false
	}
	scopes := []string{folder.ScopeFoldersProvider.GetResourceScopeUID(folderUID), m.Scope("*")}
	evals := []accesscontrol.Evaluator{accesscontrol.EvalPermission(action, scopes...)}
	for _, set := range m.ActionSets(utils.VerbList) {
		evals = append(evals, accesscontrol.EvalPermission(set, scopes...))
	}
	return accesscontrol.EvalAny(evals...).Evaluate(user.GetPermissions())
}
