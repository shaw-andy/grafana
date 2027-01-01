package serviceaccounts

import (
	"fmt"
	"strings"
	"unicode"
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

// IsGeneratedLogin reports whether login has the shape produced by GenerateLogin for service accounts
// ("sa-<orgID>-<name>" or "sa-autogen-<orgID>-<name>"). Regular users must not hold such logins,
// otherwise they would block the creation of the matching service account.
func IsGeneratedLogin(login string) bool {
	parts := strings.SplitN(strings.TrimSpace(login), "-", 4)
	if len(parts) < 3 || !strings.EqualFold(parts[0], strings.TrimSuffix(ServiceAccountPrefix, "-")) {
		return false
	}
	orgID := parts[1]
	if strings.EqualFold(orgID, "autogen") {
		if len(parts) < 4 {
			return false
		}
		orgID = parts[2]
	}
	if orgID == "" {
		return false
	}
	for _, r := range orgID {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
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
