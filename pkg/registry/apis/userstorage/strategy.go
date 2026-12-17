package userstorage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	userstorage "github.com/grafana/grafana/pkg/apis/userstorage/v0alpha1"
	grafanaregistry "github.com/grafana/grafana/pkg/apiserver/registry/generic"
	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/apiserver/pkg/registry/rest"
)

var (
	// Target for user storage size < 3MB
	userstorageSize = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "userstorage",
		Name:      "object_size_bytes",
		Help:      "Histogram of user storage object sizes in bytes, broken down by service name",
		Buckets:   prometheus.ExponentialBucketsRange(1024, 8*1024*1024, 8), // From 1 KB to 8 MB
	}, []string{"service"})
)

const (
	// MaxObjectSizeBytes is the largest JSON-encoded user storage object that is accepted.
	MaxObjectSizeBytes = 1024 * 1024
	// MaxDataKeys is the largest number of entries accepted in spec.data.
	MaxDataKeys = 1000
	// MaxObjectsPerUser is the largest number of user storage objects (one per service) a user may own in a namespace.
	MaxObjectsPerUser = 50

	// ownerLabel is set by the server on every object so objects can be counted per user.
	ownerLabel = "userstorage.grafana.app/owner"
)

type genericStrategy interface {
	rest.RESTCreateStrategy
	rest.RESTUpdateStrategy
}

type userstorageStrategy struct {
	genericStrategy

	registerer prometheus.Registerer
}

var once sync.Once

func newStrategy(typer runtime.ObjectTyper, gv schema.GroupVersion, registerer prometheus.Registerer) *userstorageStrategy {
	once.Do(func() {
		if registerer != nil {
			registerer.MustRegister(
				userstorageSize,
			)
		}
	})
	genericStrategy := grafanaregistry.NewStrategy(typer, gv)
	return &userstorageStrategy{genericStrategy, registerer}
}

func compareResourceNameAndUserUID(name string, u identity.Requester) bool {
	parsedName, err := parseName(name)
	if err != nil {
		return false
	}

	// u.GetUID() returns user:<user_uid> so we need to remove the user: prefix
	userUID := strings.Split(u.GetUID(), ":")
	if len(userUID) != 2 {
		return false
	}

	return parsedName.UID == userUID[1]
}

func registerSize(obj runtime.Object) {
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return
	}

	parsedName, err := parseName(meta.GetName())
	if err != nil {
		return
	}

	b := new(bytes.Buffer)
	if err := json.NewEncoder(b).Encode(obj); err != nil {
		return
	}
	userstorageSize.WithLabelValues(parsedName.Service).Observe(float64(b.Len()))
}

// Validate ensures that when creating a userstorage object, the name matches the user id.
func (g *userstorageStrategy) Validate(ctx context.Context, obj runtime.Object) field.ErrorList {
	u, err := identity.GetRequester(ctx)
	if err != nil {
		return field.ErrorList{field.InternalError(nil, fmt.Errorf("failed to get requester: %v", err))}
	}

	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return field.ErrorList{field.InternalError(nil, fmt.Errorf("failed to get meta accessor: %v", err))}
	}

	nameMatch := compareResourceNameAndUserUID(meta.GetName(), u)
	if !nameMatch {
		return field.ErrorList{field.Forbidden(field.NewPath("metadata").Child("name"), "name must match service:user_uid")}
	}

	if errs := validateSize(obj); len(errs) > 0 {
		return errs
	}

	registerSize(obj)
	return field.ErrorList{}
}

func (g *userstorageStrategy) ValidateUpdate(ctx context.Context, obj, old runtime.Object) field.ErrorList {
	if errs := validateSize(obj); len(errs) > 0 {
		return errs
	}

	registerSize(obj)
	return field.ErrorList{}
}

func (g *userstorageStrategy) PrepareForCreate(ctx context.Context, obj runtime.Object) {
	g.genericStrategy.PrepareForCreate(ctx, obj)
	setOwnerLabel(obj)
}

func (g *userstorageStrategy) PrepareForUpdate(ctx context.Context, obj, old runtime.Object) {
	g.genericStrategy.PrepareForUpdate(ctx, obj, old)
	setOwnerLabel(obj)
}

func validateSize(obj runtime.Object) field.ErrorList {
	us, ok := obj.(*userstorage.UserStorage)
	if !ok {
		return field.ErrorList{field.InternalError(nil, fmt.Errorf("expected UserStorage, got %T", obj))}
	}

	if len(us.Spec.Data) > MaxDataKeys {
		return field.ErrorList{field.TooMany(field.NewPath("spec", "data"), len(us.Spec.Data), MaxDataKeys)}
	}

	raw, err := json.Marshal(obj)
	if err != nil {
		return field.ErrorList{field.InternalError(nil, fmt.Errorf("failed to encode object: %v", err))}
	}
	if len(raw) > MaxObjectSizeBytes {
		return field.ErrorList{field.TooLong(field.NewPath("spec", "data"), "", MaxObjectSizeBytes)}
	}
	return nil
}

// ownerLabelValue maps a user UID to a valid label value. UIDs that are not valid label values are hashed.
func ownerLabelValue(uid string) string {
	if len(validation.IsValidLabelValue(uid)) == 0 {
		return uid
	}
	sum := sha256.Sum256([]byte(uid))
	return hex.EncodeToString(sum[:])[:40]
}

func setOwnerLabel(obj runtime.Object) {
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return
	}
	parsedName, err := parseName(meta.GetName())
	if err != nil {
		return
	}
	labels := meta.GetLabels()
	if labels == nil {
		labels = map[string]string{}
	}
	labels[ownerLabel] = ownerLabelValue(parsedName.UID)
	meta.SetLabels(labels)
}

type storageObjectName struct {
	Service string
	UID     string
}

func parseName(name string) (*storageObjectName, error) {
	vals := strings.Split(name, ":")
	if len(vals) != 2 {
		return nil, errors.New("name must be in the format <service>:<user_uid>")
	}

	return &storageObjectName{
		Service: vals[0],
		UID:     vals[1],
	}, nil
}
