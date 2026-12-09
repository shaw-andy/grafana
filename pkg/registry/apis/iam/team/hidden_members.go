package team

import (
	"context"
	"fmt"

	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/registry/rest"

	iamv0alpha1 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
)

// HiddenUserUIDResolver returns the UID of the user with the given login, or
// ok=false when no such user exists.
type HiddenUserUIDResolver func(ctx context.Context, login string) (uid string, ok bool, err error)

// HiddenMembersFilter withholds team memberships of logins listed in
// hidden_users, with the same rule as the legacy team members route: Grafana
// server administrators and the hidden user itself still see the membership.
type HiddenMembersFilter struct {
	hiddenUsers func() map[string]struct{}
	resolveUID  HiddenUserUIDResolver
}

func NewHiddenMembersFilter(hiddenUsers func() map[string]struct{}, resolveUID HiddenUserUIDResolver) *HiddenMembersFilter {
	return &HiddenMembersFilter{hiddenUsers: hiddenUsers, resolveUID: resolveUID}
}

// hiddenUIDs returns the member UIDs the caller in ctx must not see. A nil map
// means nothing is hidden from this caller.
func (f *HiddenMembersFilter) hiddenUIDs(ctx context.Context) (map[string]struct{}, error) {
	if f == nil || f.hiddenUsers == nil {
		return nil, nil
	}
	logins := f.hiddenUsers()
	if len(logins) == 0 {
		return nil, nil
	}

	callerLogin := ""
	if requester, err := identity.GetRequester(ctx); err == nil && requester != nil {
		if requester.GetIsGrafanaAdmin() {
			return nil, nil
		}
		callerLogin = requester.GetLogin()
	}

	hidden := make(map[string]struct{}, len(logins))
	for login := range logins {
		if login == "" || login == callerLogin {
			continue
		}
		uid, ok, err := f.resolveUID(ctx, login)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve hidden user: %w", err)
		}
		if ok && uid != "" {
			hidden[uid] = struct{}{}
		}
	}
	if len(hidden) == 0 {
		return nil, nil
	}
	return hidden, nil
}

func hasHiddenMember(t *iamv0alpha1.Team, hidden map[string]struct{}) bool {
	for _, m := range t.Spec.Members {
		if _, ok := hidden[m.Name]; ok {
			return true
		}
	}
	return false
}

// withoutHiddenMembers returns obj with hidden members removed. The input is
// never mutated, because stores and watch caches may share it with other callers.
func withoutHiddenMembers(obj runtime.Object, hidden map[string]struct{}) runtime.Object {
	if len(hidden) == 0 || obj == nil {
		return obj
	}
	switch o := obj.(type) {
	case *iamv0alpha1.Team:
		if !hasHiddenMember(o, hidden) {
			return o
		}
		out := o.DeepCopy()
		out.Spec.Members = visibleMembers(o.Spec.Members, hidden)
		return out
	case *iamv0alpha1.TeamList:
		changed := false
		for i := range o.Items {
			if hasHiddenMember(&o.Items[i], hidden) {
				changed = true
				break
			}
		}
		if !changed {
			return o
		}
		out := o.DeepCopy()
		for i := range out.Items {
			out.Items[i].Spec.Members = visibleMembers(o.Items[i].Spec.Members, hidden)
		}
		return out
	default:
		return obj
	}
}

func visibleMembers(members []iamv0alpha1.TeamTeamMember, hidden map[string]struct{}) []iamv0alpha1.TeamTeamMember {
	out := make([]iamv0alpha1.TeamTeamMember, 0, len(members))
	for _, m := range members {
		if _, ok := hidden[m.Name]; ok {
			continue
		}
		out = append(out, m)
	}
	return out
}

// NewHiddenMembersStorage wraps team storage so that every object it returns
// has hidden members removed for the calling identity, and so that an update
// built from that filtered view keeps the hidden memberships it never saw.
func NewHiddenMembersStorage(inner grafanarest.Storage, filter *HiddenMembersFilter) grafanarest.Storage {
	base := &hiddenMembersStorage{Storage: inner, filter: filter}
	watcher, isWatcher := inner.(rest.Watcher)
	deleter, isDeleter := inner.(rest.CollectionDeleter)
	w := hiddenMembersWatcher{inner: watcher, filter: filter}
	d := hiddenMembersCollectionDeleter{inner: deleter, filter: filter}
	switch {
	case isWatcher && isDeleter:
		return &struct {
			*hiddenMembersStorage
			hiddenMembersWatcher
			hiddenMembersCollectionDeleter
		}{base, w, d}
	case isWatcher:
		return &struct {
			*hiddenMembersStorage
			hiddenMembersWatcher
		}{base, w}
	case isDeleter:
		return &struct {
			*hiddenMembersStorage
			hiddenMembersCollectionDeleter
		}{base, d}
	default:
		return base
	}
}

type hiddenMembersStorage struct {
	grafanarest.Storage
	filter *HiddenMembersFilter
}

func (s *hiddenMembersStorage) Get(ctx context.Context, name string, options *metav1.GetOptions) (runtime.Object, error) {
	hidden, err := s.filter.hiddenUIDs(ctx)
	if err != nil {
		return nil, err
	}
	obj, err := s.Storage.Get(ctx, name, options)
	if err != nil {
		return obj, err
	}
	return withoutHiddenMembers(obj, hidden), nil
}

func (s *hiddenMembersStorage) List(ctx context.Context, options *internalversion.ListOptions) (runtime.Object, error) {
	hidden, err := s.filter.hiddenUIDs(ctx)
	if err != nil {
		return nil, err
	}
	obj, err := s.Storage.List(ctx, options)
	if err != nil {
		return obj, err
	}
	return withoutHiddenMembers(obj, hidden), nil
}

func (s *hiddenMembersStorage) Create(ctx context.Context, obj runtime.Object, createValidation rest.ValidateObjectFunc, options *metav1.CreateOptions) (runtime.Object, error) {
	hidden, err := s.filter.hiddenUIDs(ctx)
	if err != nil {
		return nil, err
	}
	out, err := s.Storage.Create(ctx, obj, createValidation, options)
	if err != nil {
		return out, err
	}
	return withoutHiddenMembers(out, hidden), nil
}

func (s *hiddenMembersStorage) Update(ctx context.Context, name string, objInfo rest.UpdatedObjectInfo, createValidation rest.ValidateObjectFunc, updateValidation rest.ValidateObjectUpdateFunc, forceAllowCreate bool, options *metav1.UpdateOptions) (runtime.Object, bool, error) {
	hidden, err := s.filter.hiddenUIDs(ctx)
	if err != nil {
		return nil, false, err
	}
	if len(hidden) > 0 {
		objInfo = &hiddenMembersUpdatedObjectInfo{UpdatedObjectInfo: objInfo, hidden: hidden}
	}
	out, created, err := s.Storage.Update(ctx, name, objInfo, createValidation, updateValidation, forceAllowCreate, options)
	if err != nil {
		return withoutHiddenMembers(out, hidden), created, err
	}
	return withoutHiddenMembers(out, hidden), created, nil
}

func (s *hiddenMembersStorage) Delete(ctx context.Context, name string, deleteValidation rest.ValidateObjectFunc, options *metav1.DeleteOptions) (runtime.Object, bool, error) {
	hidden, err := s.filter.hiddenUIDs(ctx)
	if err != nil {
		return nil, false, err
	}
	out, deleted, err := s.Storage.Delete(ctx, name, deleteValidation, options)
	if err != nil {
		return withoutHiddenMembers(out, hidden), deleted, err
	}
	return withoutHiddenMembers(out, hidden), deleted, nil
}

// hiddenMembersUpdatedObjectInfo shows the caller's update the filtered
// object, then puts back any hidden membership the caller could not see, so
// the filter never turns into a delete.
type hiddenMembersUpdatedObjectInfo struct {
	rest.UpdatedObjectInfo
	hidden map[string]struct{}
}

func (i *hiddenMembersUpdatedObjectInfo) UpdatedObject(ctx context.Context, oldObj runtime.Object) (runtime.Object, error) {
	oldTeam, ok := oldObj.(*iamv0alpha1.Team)
	if !ok {
		return i.UpdatedObjectInfo.UpdatedObject(ctx, oldObj)
	}
	newObj, err := i.UpdatedObjectInfo.UpdatedObject(ctx, withoutHiddenMembers(oldTeam, i.hidden))
	if err != nil {
		return newObj, err
	}
	newTeam, ok := newObj.(*iamv0alpha1.Team)
	if !ok {
		return newObj, nil
	}
	present := make(map[string]struct{}, len(newTeam.Spec.Members))
	for _, m := range newTeam.Spec.Members {
		present[m.Name] = struct{}{}
	}
	for _, m := range oldTeam.Spec.Members {
		if _, isHidden := i.hidden[m.Name]; !isHidden {
			continue
		}
		if _, ok := present[m.Name]; ok {
			continue
		}
		newTeam.Spec.Members = append(newTeam.Spec.Members, m)
	}
	return newTeam, nil
}

type hiddenMembersWatcher struct {
	inner  rest.Watcher
	filter *HiddenMembersFilter
}

func (w hiddenMembersWatcher) Watch(ctx context.Context, options *internalversion.ListOptions) (watch.Interface, error) {
	hidden, err := w.filter.hiddenUIDs(ctx)
	if err != nil {
		return nil, err
	}
	wi, err := w.inner.Watch(ctx, options)
	if err != nil || len(hidden) == 0 {
		return wi, err
	}
	return watch.Filter(wi, func(e watch.Event) (watch.Event, bool) {
		e.Object = withoutHiddenMembers(e.Object, hidden)
		return e, true
	}), nil
}

type hiddenMembersCollectionDeleter struct {
	inner  rest.CollectionDeleter
	filter *HiddenMembersFilter
}

func (d hiddenMembersCollectionDeleter) DeleteCollection(ctx context.Context, deleteValidation rest.ValidateObjectFunc, options *metav1.DeleteOptions, listOptions *internalversion.ListOptions) (runtime.Object, error) {
	hidden, err := d.filter.hiddenUIDs(ctx)
	if err != nil {
		return nil, err
	}
	out, err := d.inner.DeleteCollection(ctx, deleteValidation, options, listOptions)
	if err != nil {
		return out, err
	}
	return withoutHiddenMembers(out, hidden), nil
}
