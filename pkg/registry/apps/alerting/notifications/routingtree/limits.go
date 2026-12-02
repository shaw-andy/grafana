package routingtree

import (
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	model "github.com/grafana/grafana/apps/alerting/notifications/pkg/apis/alertingnotifications/v1beta1"
	v1 "github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage/v1"
)

// Conversion and every client that renders a policy tree walk it recursively, so the shape of a tree
// must be bounded before any of that runs. Depth counts the nested routes below the tree defaults.
const (
	maxRouteTreeDepth  = 20
	maxRouteTreeRoutes = 2000
)

var errRouteTreeTooDeep = fmt.Errorf("routing tree exceeds the maximum nesting depth of %d", maxRouteTreeDepth)

// checkRouteTreeShape walks the tree without recursion and stops at the first level deeper than
// maxRouteTreeDepth, or as soon as more than maxRoutes routes were seen. A negative maxRoutes
// disables the route count limit.
func checkRouteTreeShape[T any](routes []T, children func(T) []T, maxRoutes int) error {
	type level struct {
		routes []T
		depth  int
	}
	pending := []level{{routes: routes, depth: 1}}
	total := 0
	for len(pending) > 0 {
		cur := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if len(cur.routes) == 0 {
			continue
		}
		if cur.depth > maxRouteTreeDepth {
			return errRouteTreeTooDeep
		}
		total += len(cur.routes)
		if maxRoutes >= 0 && total > maxRoutes {
			return fmt.Errorf("routing tree has too many routes: the maximum is %d", maxRoutes)
		}
		for _, r := range cur.routes {
			if sub := children(r); len(sub) > 0 {
				pending = append(pending, level{routes: sub, depth: cur.depth + 1})
			}
		}
	}
	return nil
}

func validateRoutingTreeShape(obj *model.RoutingTree) error {
	err := checkRouteTreeShape(obj.Spec.Routes, func(r model.RoutingTreeRoute) []model.RoutingTreeRoute {
		return r.Routes
	}, maxRouteTreeRoutes)
	if err != nil {
		return apierrors.NewBadRequest(err.Error())
	}
	return nil
}

// checkStoredRouteDepth only bounds depth: trees saved through other APIs may legitimately hold more
// routes than this API accepts, and their size does not grow the cost of walking them per route.
func checkStoredRouteDepth(routes []*v1.Route) error {
	return checkRouteTreeShape(routes, func(r *v1.Route) []*v1.Route {
		if r == nil {
			return nil
		}
		return r.Routes
	}, -1)
}
