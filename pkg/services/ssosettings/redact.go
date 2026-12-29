package ssosettings

import (
	"regexp"
	"strings"
)

// urlAuthorityStart matches the start of a URL authority, at the start of the input or after
// whitespace. Browsers accept any number of "/" or "\" after a special scheme such as https,
// so those forms are matched too.
var urlAuthorityStart = regexp.MustCompile(`(?:^|\s)(?:(?i:https?|wss?|ftp):[/\\]*|[A-Za-z][A-Za-z0-9+.\-]*:[/\\]+|[/\\]{2,})`)

// StripURLUserinfo removes the userinfo (user[:password]@) of every URL in value and reports
// whether anything was removed. It scans the raw string rather than using url.Parse so that
// malformed URLs and space-separated URL lists (e.g. LDAP hosts) are stripped too, and the
// rest of the value is kept byte for byte. An authority ends at the first "/", "\", "?" or
// "#" and its userinfo ends at the last "@", as in net/url and browsers.
func StripURLUserinfo(value string) (string, bool) {
	var out strings.Builder
	stripped := false
	pos := 0
	for pos < len(value) {
		loc := urlAuthorityStart.FindStringIndex(value[pos:])
		if loc == nil {
			break
		}
		authStart := pos + loc[1]
		authEnd := len(value)
		if i := strings.IndexAny(value[authStart:], `/\?#`); i >= 0 {
			authEnd = authStart + i
		}
		out.WriteString(value[pos:authStart])
		authority := value[authStart:authEnd]
		if at := strings.LastIndex(authority, "@"); at >= 0 {
			authority = authority[at+1:]
			stripped = true
		}
		out.WriteString(authority)
		pos = authEnd
	}
	if !stripped {
		return value, false
	}
	out.WriteString(value[pos:])
	return out.String(), true
}

// RestoreURLUserinfo returns stored when value equals stored with its userinfo stripped, so a
// redacted URL that a client sends back unchanged keeps its stored credentials.
func RestoreURLUserinfo(value, stored string) (string, bool) {
	redacted, ok := StripURLUserinfo(stored)
	if !ok || redacted != value {
		return value, false
	}
	return stored, true
}
