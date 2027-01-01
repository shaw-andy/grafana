package query

import (
	"errors"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana/pkg/apimachinery/errutil"
)

var QueryError = errutil.BadRequest("query.error").MustTemplate(
	"failed to execute query [{{ .Public.refId }}]: {{ .Error }}",
	errutil.WithPublic(
		"failed to execute query [{{ .Public.refId }}]: {{ .Public.error }}",
	))

func MakeQueryError(refID, err error) error {
	var pErr error
	// See if this is grafana error, if so, grab public message
	if utilErr, ok := errors.AsType[errutil.Error](err); ok {
		pErr = utilErr.Public()
	} else {
		pErr = err
	}

	data := errutil.TemplateData{
		Public: map[string]any{
			"refId": refID,
			"error": pErr.Error(),
		},
		Error: err,
	}

	return QueryError.Build(data)
}

func MakePublicQueryError(refID, err string) error {
	data := errutil.TemplateData{
		Public: map[string]any{
			"refId": refID,
			"error": err,
		},
	}
	return QueryError.Build(data)
}

// publicErrorMessage returns the public form of a Grafana error. The log message
// can carry wrapped plugin or transport details and must not reach the caller.
func publicErrorMessage(err error) string {
	if utilErr, ok := errors.AsType[errutil.Error](err); ok {
		return utilErr.Public().Error()
	}
	return err.Error()
}

func withPublicErrors(responses backend.Responses) {
	for refID, res := range responses {
		if res.Error != nil {
			res.Error = errors.New(publicErrorMessage(res.Error))
			responses[refID] = res
		}
	}
}

type ErrorWithRefID struct {
	err   error
	refId string
}

func (ewr ErrorWithRefID) Error() string {
	return ewr.err.Error()
}

func NewErrorWithRefID(refId string, err error) error {
	ewr := ErrorWithRefID{
		err:   err,
		refId: refId,
	}
	return ewr
}
