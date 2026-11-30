package repository

import (
	"regexp"
	"strings"
)

// SavedByTrailerKey is the git trailer that names the Grafana user who saved a change.
const SavedByTrailerKey = "Grafana-saved-by"

// Git accepts whitespace between a trailer key and its separator, and treats a
// lone carriage return as part of the line, so both are matched here.
var savedByLine = regexp.MustCompile(`(?i)^[ \t\v\f]*` + regexp.QuoteMeta(SavedByTrailerKey) + `[ \t\v\f]*:`)

var lineBreaks = regexp.MustCompile(`[\r\n]+`)

// SavedByValue formats the trailer value for a user, preferring "Name (login)".
// It returns an empty string when neither is set.
func SavedByValue(name, login string) string {
	name = singleLine(name)
	login = singleLine(login)
	switch {
	case name != "" && login != "" && name != login:
		return name + " (" + login + ")"
	case name != "":
		return name
	default:
		return login
	}
}

// StripSavedByTrailers removes every Grafana-saved-by line from message. The
// trailer is only ever written by the server from the authenticated identity,
// so any copy supplied by a caller is discarded.
func StripSavedByTrailers(message string) string {
	normalized := strings.ReplaceAll(message, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	lines := strings.Split(normalized, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if !savedByLine.MatchString(line) {
			kept = append(kept, line)
		}
	}
	if len(kept) == len(lines) {
		return message
	}
	return strings.Join(kept, "\n")
}

// WithSavedByTrailer strips caller-supplied Grafana-saved-by lines from message
// and, when savedBy is not empty, appends a single trailer naming savedBy.
func WithSavedByTrailer(message, savedBy string) string {
	message = StripSavedByTrailers(message)
	savedBy = singleLine(savedBy)
	if savedBy == "" {
		return message
	}
	trailer := SavedByTrailerKey + ": " + savedBy
	message = strings.TrimRight(message, " \t\r\n")
	if strings.TrimSpace(message) == "" {
		return trailer
	}
	return message + "\n\n" + trailer
}

func singleLine(value string) string {
	return strings.TrimSpace(lineBreaks.ReplaceAllString(value, " "))
}
