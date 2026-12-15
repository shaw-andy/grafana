package service

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	data "github.com/grafana/grafana-plugin-sdk-go/experimental/apis/datasource/v0alpha1"
	"golang.org/x/sync/singleflight"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/datasources"
)

// LegacyDataSourceRetriever supports finding a reference to datasources using the name or internal ID
type LegacyDataSourceLookup interface {
	// Find the UID from either the name or internal id
	// NOTE the orgID will be fetched from the context
	GetDataSourceFromDeprecatedFields(ctx context.Context, name string, id int64) (*data.DataSourceRef, error)
}

var (
	_ DataSourceRetriever    = (*Service)(nil)
	_ LegacyDataSourceLookup = (*cachingLegacyDataSourceLookup)(nil)
	_ LegacyDataSourceLookup = (*NoopLegacyDataSourcLookup)(nil)
)

// NoopLegacyDataSourceRetriever does not even try to lookup, it returns a raw reference
type NoopLegacyDataSourcLookup struct {
	Ref *data.DataSourceRef
}

func (s *NoopLegacyDataSourcLookup) GetDataSourceFromDeprecatedFields(ctx context.Context, name string, id int64) (*data.DataSourceRef, error) {
	return s.Ref, nil
}

const (
	legacyLookupHitTTL      = time.Minute
	legacyLookupMissTTL     = 10 * time.Second
	legacyLookupMaxCacheLen = 10000
)

type cachingLegacyDataSourceLookup struct {
	retriever DataSourceRetriever
	cache     map[string]cachedValue
	cacheMu   sync.Mutex
	group     singleflight.Group
	maxLen    int
	now       func() time.Time
	log       log.Logger
}

type cachedValue struct {
	ref     *data.DataSourceRef
	err     error
	expires time.Time
}

func ProvideLegacyDataSourceLookup(p *Service) LegacyDataSourceLookup {
	return &cachingLegacyDataSourceLookup{
		retriever: p,
		cache:     make(map[string]cachedValue),
		maxLen:    legacyLookupMaxCacheLen,
		now:       time.Now,
		log:       log.New("legacy-datasource-lookup"),
	}
}

func (s *cachingLegacyDataSourceLookup) GetDataSourceFromDeprecatedFields(ctx context.Context, name string, id int64) (*data.DataSourceRef, error) {
	if id == 0 && name == "" {
		s.log.Debug("missing id and name in GetDataSourceFromDeprecatedFields")
		return nil, fmt.Errorf("either name or ID must be set")
	}
	user, err := identity.GetRequester(ctx)
	if err != nil {
		s.log.Error("failed to get user from context after getRequester", "error", err)
		return nil, err
	}
	orgID := user.GetOrgID()
	key := fmt.Sprintf("%d/%s/%d", orgID, name, id)

	if v, ok := s.getCached(key); ok {
		return v.ref, v.err
	}

	// The database read happens outside cacheMu so that lookups for different
	// keys never wait on each other; concurrent lookups for the same key share
	// one read. The read is detached from the caller's cancellation because its
	// result is shared with other waiters.
	res, _, _ := s.group.Do(key, func() (any, error) {
		if v, ok := s.getCached(key); ok {
			return v, nil
		}
		v := s.fetch(context.WithoutCancel(ctx), orgID, name, id)
		if v.err == nil || errors.Is(v.err, datasources.ErrDataSourceNotFound) {
			s.setCached(key, v)
		}
		return v, nil
	})
	v := res.(cachedValue)
	return v.ref, v.err
}

func (s *cachingLegacyDataSourceLookup) fetch(ctx context.Context, orgID int64, name string, id int64) cachedValue {
	ds, err := s.retriever.GetDataSource(ctx, &datasources.GetDataSourceQuery{
		OrgID: orgID,
		Name:  name,
		ID:    id,
	})
	if errors.Is(err, datasources.ErrDataSourceNotFound) && name != "" {
		ds, err = s.retriever.GetDataSource(ctx, &datasources.GetDataSourceQuery{
			OrgID: orgID,
			UID:   name, // Sometimes name is actually the UID :(
		})
	}
	if err != nil {
		if errors.Is(err, datasources.ErrDataSourceNotFound) {
			s.log.Debug("datasource not found", "name", name, "id", id)
		} else {
			s.log.Error("failed to get datasource from retriever", "error", err)
		}
	}
	v := cachedValue{err: err}
	if ds != nil {
		v.ref = &data.DataSourceRef{Type: ds.Type, UID: ds.UID}
	}
	return v
}

func (s *cachingLegacyDataSourceLookup) getCached(key string) (cachedValue, bool) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	v, ok := s.cache[key]
	if !ok {
		return cachedValue{}, false
	}
	if !s.now().Before(v.expires) {
		delete(s.cache, key)
		return cachedValue{}, false
	}
	return v, true
}

func (s *cachingLegacyDataSourceLookup) setCached(key string, v cachedValue) {
	now := s.now()
	if v.err != nil {
		v.expires = now.Add(legacyLookupMissTTL)
	} else {
		v.expires = now.Add(legacyLookupHitTTL)
	}

	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if _, exists := s.cache[key]; !exists && s.maxLen > 0 && len(s.cache) >= s.maxLen {
		s.evictOneLocked(now)
	}
	s.cache[key] = v
}

// evictOneLocked removes a single entry, preferring an expired one among a
// small sample, so insertion stays constant time when the cache is full.
func (s *cachingLegacyDataSourceLookup) evictOneLocked(now time.Time) {
	const sample = 16
	var victim string
	i := 0
	for k, v := range s.cache {
		if victim == "" {
			victim = k
		}
		if !now.Before(v.expires) {
			victim = k
			break
		}
		i++
		if i >= sample {
			break
		}
	}
	delete(s.cache, victim)
}
