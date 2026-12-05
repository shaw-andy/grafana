package librarypanels

import (
	"errors"

	"github.com/grafana/grafana/pkg/apimachinery/errutil"
)

var (
	// errLibraryPanelHeaderUIDMissing is an error for when a library panel header is missing the uid property.
	errLibraryPanelHeaderUIDMissing = errors.New("library panel header is missing required property uid")
	// errLibraryPanelHeaderNameMissing is an error for when a library panel header is missing the name property.
	errLibraryPanelHeaderNameMissing = errors.New("library panel header is missing required property name")
	// ErrLibraryPanelUIDInOtherFolder is returned when an imported dashboard references a library panel uid
	// that already belongs to a library panel outside the folder the dashboard is imported into.
	ErrLibraryPanelUIDInOtherFolder = errutil.Conflict("librarypanels.import.uidInOtherFolder").MustTemplate(
		"library panel uid {{ .Public.uid }} already exists in folder {{ .Public.folderUid }}",
		errutil.WithPublic("A library panel with uid {{ .Public.uid }} already exists in another folder. Import the dashboard into that folder or change the library panel uid."),
	)
)
