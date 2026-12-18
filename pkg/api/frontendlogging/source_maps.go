package frontendlogging

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	sourcemap "github.com/go-sourcemap/sourcemap"
	"golang.org/x/sync/singleflight"

	"github.com/grafana/grafana/pkg/api/webassets"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/setting"
)

var logger = log.New("frontendlogging")

type sourceMapLocation struct {
	dir      string
	path     string
	pluginID string
}

type sourceMap struct {
	consumer *sourcemap.Consumer
	pluginID string
}

type ReadSourceMapFn func(dir string, path string) ([]byte, error)

func ReadSourceMapFromFS(dir string, path string) ([]byte, error) {
	file, err := http.Dir(dir).Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := file.Close(); err != nil {
			logger.Error("Failed to close source map file", "err", err)
		}
	}()
	return io.ReadAll(file)
}

const (
	// Stack frame filenames come from unauthenticated clients, so every input
	// that ends up in memory or on the filesystem path is bounded.
	maxSourceURLLength  = 2048
	maxCachedSourceMaps = 512
	maxCachedMisses     = 1024
)

// SourceMapStore caches parsed source maps keyed by their location on disk,
// never by the client-supplied URL, so that varying hosts or query strings
// cannot grow the cache or multiply parsed copies of the same map.
type SourceMapStore struct {
	sync.Mutex
	cache         map[string]*sourceMap
	misses        map[string]struct{}
	loads         singleflight.Group
	cfg           *setting.Cfg
	readSourceMap ReadSourceMapFn
	routeResolver plugins.StaticRouteResolver
}

func NewSourceMapStore(cfg *setting.Cfg, routeResolver plugins.StaticRouteResolver, readSourceMap ReadSourceMapFn) *SourceMapStore {
	return &SourceMapStore{
		cache:         make(map[string]*sourceMap),
		misses:        make(map[string]struct{}),
		cfg:           cfg,
		routeResolver: routeResolver,
		readSourceMap: readSourceMap,
	}
}

/* guessSourceMapLocation will attempt to guess location of a source map on fs.
 * it does not read the source file or make any web requests,
 * just assumes that a [source filename].map file might exist in the same dir as the source file
 * and only considers sources coming from grafana core or plugins`
 */
func (store *SourceMapStore) guessSourceMapLocation(ctx context.Context, sourceURL string) (*sourceMapLocation, error) {
	u, err := url.Parse(sourceURL)
	if err != nil {
		return nil, err
	}

	// determine if source comes from grafana core, locally or CDN, look in public build dir on fs
	if strings.HasPrefix(u.Path, "/public/build/") || (store.cfg.CDNRootURL != nil &&
		strings.HasPrefix(sourceURL, store.cfg.CDNRootURL.String()) && strings.Contains(u.Path, "/public/build/")) {
		// The remainder carries the rspack/ segment for rspack assets, so one
		// directory resolves both bundlers.
		pathParts := strings.SplitN(u.Path, "/public/build/", 2)
		if len(pathParts) == 2 {
			return &sourceMapLocation{
				dir:      store.cfg.StaticRootPath,
				path:     filepath.Join(webassets.BuildDir, pathParts[1]+".map"),
				pluginID: "",
			}, nil
		}
		// if source comes from a plugin, look in plugin dir
	} else if strings.HasPrefix(u.Path, "/public/plugins/") {
		for _, route := range store.routeResolver.Routes(ctx) {
			pluginPrefix := filepath.Join("/public/plugins/", route.PluginID)
			if strings.HasPrefix(u.Path, pluginPrefix) {
				return &sourceMapLocation{
					dir:      route.Directory,
					path:     u.Path[len(pluginPrefix):] + ".map",
					pluginID: route.PluginID,
				}, nil
			}
		}
	}
	return nil, nil
}

func (store *SourceMapStore) getSourceMap(ctx context.Context, sourceURL string) (*sourceMap, error) {
	if len(sourceURL) > maxSourceURLLength {
		return nil, nil
	}
	sourceMapLocation, err := store.guessSourceMapLocation(ctx, sourceURL)
	if err != nil {
		return nil, err
	}
	if sourceMapLocation == nil {
		return nil, nil
	}
	path := strings.ReplaceAll(sourceMapLocation.path, "../", "") // just in case
	key := sourceMapLocation.dir + "\x00" + path

	if smap, found := store.lookup(key); found {
		return smap, nil
	}

	// The store lock is never held while reading or parsing, so a slow or
	// large file only delays callers that need that same map.
	result := store.loads.DoChan(key, func() (any, error) {
		if smap, found := store.lookup(key); found {
			return smap, nil
		}
		content, err := store.readSourceMap(sourceMapLocation.dir, path)
		if err != nil {
			if os.IsNotExist(err) {
				store.addMiss(key)
				return (*sourceMap)(nil), nil
			}
			return nil, err
		}
		// Relative sources in the map resolve against the URL that first loaded it.
		consumer, err := sourcemap.Parse(sourceURL+".map", content)
		if err != nil {
			return nil, err
		}
		smap := &sourceMap{
			consumer: consumer,
			pluginID: sourceMapLocation.pluginID,
		}
		store.add(key, smap)
		return smap, nil
	})

	select {
	case res := <-result:
		if res.Err != nil {
			return nil, res.Err
		}
		smap, _ := res.Val.(*sourceMap)
		return smap, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (store *SourceMapStore) lookup(key string) (*sourceMap, bool) {
	store.Lock()
	defer store.Unlock()
	if smap, ok := store.cache[key]; ok {
		return smap, true
	}
	if _, ok := store.misses[key]; ok {
		return nil, true
	}
	return nil, false
}

func (store *SourceMapStore) add(key string, smap *sourceMap) {
	store.Lock()
	defer store.Unlock()
	if _, ok := store.cache[key]; !ok && len(store.cache) >= maxCachedSourceMaps {
		evictOne(store.cache)
	}
	store.cache[key] = smap
}

func (store *SourceMapStore) addMiss(key string) {
	store.Lock()
	defer store.Unlock()
	if _, ok := store.misses[key]; !ok && len(store.misses) >= maxCachedMisses {
		evictOne(store.misses)
	}
	store.misses[key] = struct{}{}
}

// evictOne drops an arbitrary entry; map iteration order is randomized.
func evictOne[V any](m map[string]V) {
	for k := range m {
		delete(m, k)
		return
	}
}

func (store *SourceMapStore) resolveSourceLocation(ctx context.Context, frame Frame) (*Frame, error) {
	smap, err := store.getSourceMap(ctx, frame.Filename)
	if err != nil {
		return nil, err
	}
	if smap == nil {
		return nil, nil
	}
	file, function, line, col, ok := smap.consumer.Source(frame.Lineno, frame.Colno)
	if !ok {
		return nil, nil
	}
	// unfortunately in many cases go-sourcemap fails to determine the original function name.
	// not a big issue as long as file, line and column are correct
	if len(function) == 0 {
		function = "?"
	}
	module := "core"
	if len(smap.pluginID) > 0 {
		module = smap.pluginID
	}
	return &Frame{
		Filename: file,
		Lineno:   line,
		Colno:    col,
		Function: function,
		Module:   module,
	}, nil
}
