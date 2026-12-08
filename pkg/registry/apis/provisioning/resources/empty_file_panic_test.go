package resources

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
)

// utf8BOM is the UTF-8 byte-order mark (U+FEFF). StripBOMFromBytes removes it
// and leaves an empty body when the file contains nothing else.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

func emptyBodies() map[string][]byte {
	return map[string][]byte{
		"nil":       nil,
		"empty":     {},
		"bom":       utf8BOM,
		"doubleBOM": append(append([]byte{}, utf8BOM...), utf8BOM...),
	}
}

// TestEmptyAndBOMOnlyFilesAreValidationErrors is the spec for parsing repository
// files that the Kubernetes decoder rejects and the classic parser then indexes.
// An empty body, or a body that is only a byte-order mark, must come back as a
// validation error. Indexing the first byte of that body panics.
func TestEmptyAndBOMOnlyFilesAreValidationErrors(t *testing.T) {
	ctx := context.Background()

	for name, body := range emptyBodies() {
		t.Run("ReadClassicResource/"+name, func(t *testing.T) {
			obj, gvk, _, err := ReadClassicResource(ctx, &repository.FileInfo{Path: "dash.json", Data: body})
			require.Error(t, err)
			require.Nil(t, obj)
			require.Nil(t, gvk)
		})

		t.Run("ParseFileResource/"+name, func(t *testing.T) {
			obj, gvk, _, err := ParseFileResource(ctx, &repository.FileInfo{Path: "dash.json", Data: body})
			require.Error(t, err)
			var validationErr *ResourceValidationError
			require.ErrorAs(t, err, &validationErr)
			require.Nil(t, obj)
			require.Nil(t, gvk)
		})
	}

	paths := []string{"folder/dash.json", "folder/dash.yaml", "folder/dash.yml"}
	for _, path := range paths {
		for name, body := range emptyBodies() {
			t.Run("parser/"+path+"/"+name, func(t *testing.T) {
				parsed, err := (&parser{}).Parse(ctx, &repository.FileInfo{Path: path, Data: body})
				require.Error(t, err)
				var validationErr *ResourceValidationError
				require.ErrorAs(t, err, &validationErr)
				require.Nil(t, parsed)
			})
		}
	}
}

// emptyFileReader is the repository a Git Sync job reads. It returns the
// attacker-controlled bytes for every path and records writes so a parse
// failure cannot land a file first.
type emptyFileReader struct {
	data   []byte
	writes int
	cfg    *provisioning.Repository
}

func (r *emptyFileReader) Config() *provisioning.Repository { return r.cfg }
func (r *emptyFileReader) Test(context.Context) (*provisioning.TestResults, error) {
	return nil, nil
}
func (r *emptyFileReader) Read(_ context.Context, path, ref string) (*repository.FileInfo, error) {
	return &repository.FileInfo{Path: path, Ref: ref, Data: append([]byte{}, r.data...)}, nil
}
func (r *emptyFileReader) ReadTree(context.Context, string) ([]repository.FileTreeEntry, error) {
	return nil, nil
}
func (r *emptyFileReader) Create(context.Context, string, string, []byte, string) error {
	r.writes++
	return nil
}
func (r *emptyFileReader) Update(context.Context, string, string, []byte, string) error {
	r.writes++
	return nil
}
func (r *emptyFileReader) Write(context.Context, string, string, []byte, string) error {
	r.writes++
	return nil
}
func (r *emptyFileReader) Delete(context.Context, string, string, string) error {
	r.writes++
	return nil
}
func (r *emptyFileReader) Move(context.Context, string, string, string, string) error {
	r.writes++
	return nil
}

// TestAuthorizerEmptyFileIsValidationError covers the files API authorizer,
// which reads the same repository bytes and calls ParseFileResource before it
// checks access. A zero-byte .json must be an error, and it must not write.
func TestAuthorizerEmptyFileIsValidationError(t *testing.T) {
	reader := &emptyFileReader{data: nil}
	authorizer := &ProvisioningAuthorizer{reader: reader}
	_, err := authorizer.resolveFileGVR(context.Background(), "folder/empty.json")
	require.Error(t, err)
	require.Zero(t, reader.writes)
}
