package serviceaccounts

import (
	"fmt"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// generateLogin makes a generated string to have a ID for the service account across orgs and it's name
// this causes you to create a service account with the same name in different orgs
// not the same name in the same org
// -- WARNING:
// -- if you change this function you need to change the ExtSvcLoginPrefix as well
// -- to make sure they are not considered as regular service accounts
func GenerateLogin(prefix string, orgId int64, name string) string {
	generatedLogin := fmt.Sprintf("%v-%v-%v", prefix, orgId, strings.ToLower(name))
	// in case the name has multiple spaces or dashes in the prefix or otherwise, replace them with a single dash
	generatedLogin = strings.Replace(generatedLogin, "--", "-", 1)
	return strings.ReplaceAll(generatedLogin, " ", "-")
}

func ExtSvcLoginPrefix(orgID int64) string {
	return fmt.Sprintf("%s%d-%s", ServiceAccountPrefix, orgID, ExtSvcPrefix)
}

func IsExternalServiceAccount(login string) bool {
	parts := strings.SplitAfter(login, "-")
	if len(parts) < 4 {
		return false
	}

	return parts[0] == ServiceAccountPrefix && parts[2] == ExtSvcPrefix
}

// IsReservedName reports whether a service account with this name would use a
// name or a login reserved for external service accounts.
func IsReservedName(name string) bool {
	folded := foldForComparison(name)
	if strings.HasPrefix(folded, strings.TrimSuffix(ExtSvcPrefix, "-")) {
		return true
	}

	// The org ID only changes the part of the login that comes before the name.
	const orgID = 1
	for _, login := range []string{
		GenerateLogin(ServiceAccountPrefix, orgID, name),
		GenerateLogin(ServiceAccountPrefix, orgID, folded),
	} {
		if strings.HasPrefix(foldForComparison(login), ExtSvcLoginPrefix(orgID)) {
			return true
		}
	}
	return false
}

// foldForComparison drops the differences that case and accent insensitive
// database collations ignore when they compare names and logins.
func foldForComparison(s string) string {
	var b strings.Builder
	for _, r := range norm.NFKD.String(s) {
		if unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf, unicode.Cc) {
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}
