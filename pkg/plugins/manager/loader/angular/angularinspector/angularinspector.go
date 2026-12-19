package angularinspector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"

	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/log"
	"github.com/grafana/grafana/pkg/plugins/manager/loader/angular/angulardetector"
)

// Inspector can inspect a plugin and determine if it's an Angular plugin or not.
type Inspector interface {
	// Inspect takes a plugin and checks if the plugin is using Angular.
	Inspect(ctx context.Context, p *plugins.Plugin) (bool, error)
}

// PatternsListInspector is an Inspector that matches a plugin's module.js against all the patterns returned by
// the detectorsProvider, in sequence.
type PatternsListInspector struct {
	log log.Logger

	// DetectorsProvider returns the detectors that will be used by Inspect.
	DetectorsProvider angulardetector.DetectorsProvider
}

func NewPatternListInspector(detectorsProvider angulardetector.DetectorsProvider) *PatternsListInspector {
	return &PatternsListInspector{
		log:               log.New("plugins.validator.angular.patterns"),
		DetectorsProvider: detectorsProvider,
	}
}

func (i *PatternsListInspector) Inspect(ctx context.Context, p *plugins.Plugin) (isAngular bool, err error) {
	// CDN plugins are ignored because they should not be using Angular
	if p.FS.Type().CDN() {
		return false, nil
	}

	f, err := p.FS.Open("module.js")
	if err != nil {
		if errors.Is(err, plugins.ErrFileNotExist) {
			// We may not have a module.js for some backend plugins, so ignore the error if module.js does not exist
			return false, nil
		}
		return false, err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close module.js: %w", closeErr)
		}
	}()
	detectors := i.DetectorsProvider.ProvideDetectors(ctx)

	// module.js is scanned in windows of bounded size so a large file is never held in memory.
	// Consecutive windows share moduleJSScanOverlap bytes, so a match no longer than that
	// which straddles a window boundary is still found.
	buf := make([]byte, moduleJSScanChunkSize+moduleJSScanOverlap)
	kept := 0
	for first := true; ; first = false {
		n, readErr := io.ReadFull(f, buf[kept:])
		if n > 0 || first {
			window := buf[:kept+n]
			for _, d := range detectors {
				if d.DetectAngular(window) {
					i.log.Debug("Angular detected", "pluginId", p.ID, "version", p.Info.Version, "detector", d.String())
					return true, nil
				}
			}
			kept = min(len(window), moduleJSScanOverlap)
			copy(buf, window[len(window)-kept:])
		}
		if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
			return false, nil
		}
		if readErr != nil {
			return false, fmt.Errorf("module.js read: %w", readErr)
		}
	}
}

const (
	moduleJSScanChunkSize = 1 << 20
	moduleJSScanOverlap   = 64 << 10
)

// defaultDetectors contains all the detectors to detect Angular plugins.
// They are executed in the specified order.
var defaultDetectors = []angulardetector.AngularDetector{
	&angulardetector.ContainsBytesDetector{Pattern: []byte("PanelCtrl")},
	&angulardetector.ContainsBytesDetector{Pattern: []byte("ConfigCtrl")},
	&angulardetector.ContainsBytesDetector{Pattern: []byte("app/plugins/sdk")},
	&angulardetector.ContainsBytesDetector{Pattern: []byte("angular.isNumber(")},
	&angulardetector.ContainsBytesDetector{Pattern: []byte("ctrl.annotation")},

	&angulardetector.RegexDetector{Regex: regexp.MustCompile(`["']QueryCtrl["']`)},
}

// NewDefaultStaticDetectorsProvider returns a new StaticDetectorsProvider with the default (static, hardcoded) angular
// detection patterns (defaultDetectors)
func NewDefaultStaticDetectorsProvider() angulardetector.DetectorsProvider {
	return &angulardetector.StaticDetectorsProvider{Detectors: defaultDetectors}
}

// NewStaticInspector returns the default Inspector, which is a PatternsListInspector that only uses the
// static (hardcoded) angular detection patterns.
func NewStaticInspector() Inspector {
	return NewPatternListInspector(NewDefaultStaticDetectorsProvider())
}
