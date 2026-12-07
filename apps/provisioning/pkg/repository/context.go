package repository

import (
	"context"
	"strings"
	"time"
	"unicode"
)

// When writing values from history, we want the metadata to match Legacy grafana SQL
type CommitSignature struct {
	// Name represents a person name. It is an arbitrary string.
	Name string
	// Email is an email, but it cannot be assumed to be well-formed.
	Email string
	// When is the timestamp of the signature.
	When time.Time
}

// IsValidSignatureField reports whether value can be written as the name or
// email of a git author or committer. Git writes an identity as a single
// "Name <email>" header line, so a line break or an angle bracket in either
// part would let the value end the identity early and write another one.
func IsValidSignatureField(value string) bool {
	return !strings.ContainsFunc(value, func(r rune) bool {
		return r == '<' || r == '>' || unicode.IsControl(r)
	})
}

// SignatureFieldOr returns value when it is set and valid as a signature
// field, and fallback otherwise. Invalid values are dropped rather than
// stripped, because removing the forbidden characters can still leave text
// that names a different identity.
func SignatureFieldOr(value, fallback string) string {
	if value == "" || !IsValidSignatureField(value) {
		return fallback
	}
	return value
}

type ctxAuthorKey struct{}

func WithAuthorSignature(ctx context.Context, sig CommitSignature) context.Context {
	return context.WithValue(ctx, ctxAuthorKey{}, sig)
}

func GetAuthorSignature(ctx context.Context) *CommitSignature {
	u, ok := ctx.Value(ctxAuthorKey{}).(CommitSignature)
	if ok {
		copy := u
		return &copy
	}
	return nil
}
