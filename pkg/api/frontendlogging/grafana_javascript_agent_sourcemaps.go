package frontendlogging

import "context"

// maxResolvedFramesPerRequest bounds the source map lookups a single log
// request can trigger. Frames beyond it are logged as received.
const maxResolvedFramesPerRequest = 200

// TransformException will attempt to resolve all modified source locations in the stacktrace with original source locations
func TransformException(ctx context.Context, ex *Exception, store *SourceMapStore) *Exception {
	budget := maxResolvedFramesPerRequest
	return transformException(ctx, ex, store, &budget)
}

// TransformExceptions resolves the stacktraces of every exception in one request,
// sharing a single frame budget across them.
func TransformExceptions(ctx context.Context, exceptions []Exception, store *SourceMapStore) []*Exception {
	budget := maxResolvedFramesPerRequest
	transformed := make([]*Exception, len(exceptions))
	for i := range exceptions {
		transformed[i] = transformException(ctx, &exceptions[i], store, &budget)
	}
	return transformed
}

func transformException(ctx context.Context, ex *Exception, store *SourceMapStore, budget *int) *Exception {
	if ex.Stacktrace == nil {
		return ex
	}
	frames := make([]Frame, 0, len(ex.Stacktrace.Frames))

	for _, frame := range ex.Stacktrace.Frames {
		if *budget <= 0 {
			frames = append(frames, frame)
			continue
		}
		*budget--
		mappedFrame, err := store.resolveSourceLocation(ctx, frame)
		if err != nil {
			frames = append(frames, frame)
		} else if mappedFrame != nil {
			frames = append(frames, *mappedFrame)
		} else {
			frames = append(frames, frame)
		}
	}

	return &Exception{
		Type:       ex.Type,
		Value:      ex.Value,
		Stacktrace: &Stacktrace{Frames: frames},
		Timestamp:  ex.Timestamp,
	}
}
