package repository

import (
	"net/url"

	"k8s.io/apimachinery/pkg/util/validation/field"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
)

type repositoryURLField struct {
	path  *field.Path
	value *string
}

// repositoryURLFields returns every user-supplied URL on the repository spec,
// regardless of the repository type, so stale config for another type is covered too.
func repositoryURLFields(r *provisioning.Repository) []repositoryURLField {
	spec := field.NewPath("spec")
	var fields []repositoryURLField
	if r.Spec.GitHub != nil {
		fields = append(fields, repositoryURLField{spec.Child("github", "url"), &r.Spec.GitHub.URL})
	}
	if r.Spec.GitHubEnterprise != nil {
		fields = append(fields,
			repositoryURLField{spec.Child("githubEnterprise", "url"), &r.Spec.GitHubEnterprise.URL},
			repositoryURLField{spec.Child("githubEnterprise", "serverUrl"), &r.Spec.GitHubEnterprise.ServerURL},
		)
	}
	if r.Spec.Git != nil {
		fields = append(fields, repositoryURLField{spec.Child("git", "url"), &r.Spec.Git.URL})
	}
	if r.Spec.Bitbucket != nil {
		fields = append(fields, repositoryURLField{spec.Child("bitbucket", "url"), &r.Spec.Bitbucket.URL})
	}
	if r.Spec.GitLab != nil {
		fields = append(fields, repositoryURLField{spec.Child("gitlab", "url"), &r.Spec.GitLab.URL})
	}
	if r.Spec.Webhook != nil {
		fields = append(fields, repositoryURLField{spec.Child("webhook", "baseUrl"), &r.Spec.Webhook.BaseURL})
	}
	return fields
}

// HasURLUserinfo reports whether rawURL carries a username or password.
func HasURLUserinfo(rawURL string) bool {
	if rawURL == "" {
		return false
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		// An unparsable URL cannot be redacted safely, so treat it as carrying credentials.
		return true
	}
	return parsed.User != nil
}

// RedactURLUserinfo removes any username or password from rawURL. A URL that
// cannot be parsed is returned empty, because its credentials cannot be located.
func RedactURLUserinfo(rawURL string) string {
	if !HasURLUserinfo(rawURL) {
		return rawURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	parsed.User = nil
	return parsed.String()
}

// RedactRepositoryURLs strips userinfo from every URL on the repository spec in place.
// It reports whether anything changed.
func RedactRepositoryURLs(r *provisioning.Repository) bool {
	changed := false
	for _, f := range repositoryURLFields(r) {
		if HasURLUserinfo(*f.value) {
			*f.value = RedactURLUserinfo(*f.value)
			changed = true
		}
	}
	return changed
}

// validateURLUserinfo rejects URLs with embedded credentials. The rejected value
// is redacted so the error does not echo the credential back.
func validateURLUserinfo(r *provisioning.Repository) field.ErrorList {
	var list field.ErrorList
	for _, f := range repositoryURLFields(r) {
		if HasURLUserinfo(*f.value) {
			list = append(list, field.Invalid(f.path, RedactURLUserinfo(*f.value),
				"URL must not contain a username or password; put the credential in secure.token or use a connection"))
		}
	}
	return list
}
