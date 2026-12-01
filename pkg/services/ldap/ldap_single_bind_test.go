package ldap

import (
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/org"
)

// submittedPassword is an obvious placeholder for the password of the DN the
// bind template produces. The privileged directory entry does not accept it.
const submittedPassword = "placeholder"

const (
	adminGroupDN  = "cn=admins,ou=groups,dc=example,dc=org"
	viewerGroupDN = "cn=viewers,ou=groups,dc=example,dc=org"

	contractorBindDN = "cn=%s,ou=contractors,dc=example,dc=org"
	contractorDN     = "cn=alice,ou=contractors,dc=example,dc=org"
	adminDN          = "cn=alice,ou=admins,dc=example,dc=org"
	userBindDN       = "cn=%s,ou=users,dc=example,dc=org"

	sharedUsername = "alice"
)

// directory is an in-process LDAP server for the single-bind login path.
// Bind succeeds only for accounts registered with the submitted password.
// Search keeps the server's entry order, limits by scope, and applies the
// filter Grafana compiled with go-ldap.
type directory struct {
	entries []*ldap.Entry
	logins  []directoryLogin
	binds   []string
	filters []string
}

type directoryLogin struct {
	dn       *ldap.DN
	password string
}

func (d *directory) allow(dn, password string) {
	parsed, err := ldap.ParseDN(dn)
	if err != nil {
		panic(err)
	}
	d.logins = append(d.logins, directoryLogin{dn: parsed, password: password})
}

func (d *directory) Bind(dn, password string) error {
	d.binds = append(d.binds, dn)
	parsed, err := ldap.ParseDN(dn)
	if err != nil {
		return invalidBind()
	}
	for _, account := range d.logins {
		if password == account.password && account.dn.EqualFold(parsed) {
			return nil
		}
	}
	return invalidBind()
}

func invalidBind() error {
	return &ldap.Error{ResultCode: ldap.LDAPResultInvalidCredentials, Err: errors.New("invalid credentials")}
}

func (d *directory) UnauthenticatedBind(string) error {
	return errors.New("unauthenticated bind")
}

func (d *directory) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	d.filters = append(d.filters, req.Filter)
	compiled, err := ldap.CompileFilter(req.Filter)
	if err != nil {
		return nil, err
	}
	result := &ldap.SearchResult{}
	for _, entry := range d.entries {
		inScope, err := entryInScope(entry.DN, req.BaseDN, req.Scope)
		if err != nil {
			return nil, err
		}
		if !inScope {
			continue
		}
		matched, err := filterMatches(compiled, entry)
		if err != nil {
			return nil, err
		}
		if matched {
			result.Entries = append(result.Entries, entry)
		}
	}
	return result, nil
}

func (d *directory) Add(*ldap.AddRequest) error { return errors.New("unexpected add") }
func (d *directory) Del(*ldap.DelRequest) error { return errors.New("unexpected delete") }
func (d *directory) StartTLS(*tls.Config) error { return errors.New("unexpected starttls") }
func (d *directory) Close()                     {}

func entryInScope(entryDN, base string, scope int) (bool, error) {
	entry, err := ldap.ParseDN(entryDN)
	if err != nil {
		return false, err
	}
	if base == "" {
		return scope == ldap.ScopeWholeSubtree, nil
	}
	baseDN, err := ldap.ParseDN(base)
	if err != nil {
		return false, err
	}
	switch scope {
	case ldap.ScopeBaseObject:
		return baseDN.EqualFold(entry), nil
	case ldap.ScopeSingleLevel:
		return len(entry.RDNs) == len(baseDN.RDNs)+1 && baseDN.AncestorOfFold(entry), nil
	case ldap.ScopeWholeSubtree:
		return baseDN.EqualFold(entry) || baseDN.AncestorOfFold(entry), nil
	default:
		return false, fmt.Errorf("unsupported search scope %d", scope)
	}
}

func filterMatches(filter *ber.Packet, entry *ldap.Entry) (bool, error) {
	switch filter.Tag {
	case ldap.FilterAnd:
		for _, child := range filter.Children {
			ok, err := filterMatches(child, entry)
			if err != nil || !ok {
				return ok, err
			}
		}
		return true, nil
	case ldap.FilterOr:
		for _, child := range filter.Children {
			ok, err := filterMatches(child, entry)
			if err != nil {
				return false, err
			}
			if ok {
				return true, nil
			}
		}
		return false, nil
	case ldap.FilterNot:
		if len(filter.Children) != 1 {
			return false, errors.New("not filter without one child")
		}
		ok, err := filterMatches(filter.Children[0], entry)
		if err != nil {
			return false, err
		}
		return !ok, nil
	case ldap.FilterPresent:
		return attributePresent(entry, packetString(filter)), nil
	case ldap.FilterEqualityMatch:
		if len(filter.Children) != 2 {
			return false, errors.New("equality filter without attribute and value")
		}
		return attributeEquals(entry, packetString(filter.Children[0]), packetString(filter.Children[1])), nil
	default:
		return false, fmt.Errorf("unsupported LDAP filter choice %d", filter.Tag)
	}
}

func packetString(packet *ber.Packet) string {
	if packet == nil || packet.Data == nil {
		return ""
	}
	return ber.DecodeString(packet.Data.Bytes())
}

func attributePresent(entry *ldap.Entry, name string) bool {
	if isDNAttribute(name) {
		return entry.DN != ""
	}
	for _, attr := range entry.Attributes {
		if strings.EqualFold(attr.Name, name) && len(attr.Values) > 0 {
			return true
		}
	}
	return false
}

func attributeEquals(entry *ldap.Entry, name, want string) bool {
	if isDNAttribute(name) {
		entryDN, err := ldap.ParseDN(entry.DN)
		if err != nil {
			return false
		}
		wantDN, err := ldap.ParseDN(want)
		if err != nil {
			return strings.EqualFold(entry.DN, want)
		}
		return entryDN.EqualFold(wantDN)
	}
	for _, attr := range entry.Attributes {
		if !strings.EqualFold(attr.Name, name) {
			continue
		}
		for _, value := range attr.Values {
			if strings.EqualFold(value, want) {
				return true
			}
		}
	}
	return false
}

func isDNAttribute(name string) bool {
	switch strings.ToLower(name) {
	case "dn", "distinguishedname", "entrydn":
		return true
	default:
		return false
	}
}

func personEntry(dn, uid, cn, mail, member string) *ldap.Entry {
	return &ldap.Entry{
		DN: dn,
		Attributes: []*ldap.EntryAttribute{
			{Name: "objectClass", Values: []string{"person"}},
			{Name: "uid", Values: []string{uid}},
			{Name: "cn", Values: []string{cn}},
			{Name: "mail", Values: []string{mail}},
			{Name: "givenName", Values: []string{cn}},
			{Name: "sn", Values: []string{"Example"}},
			{Name: "memberOf", Values: []string{member}},
		},
	}
}

func privilegedEntry(dn, uid, cn, mail string) *ldap.Entry {
	return personEntry(dn, uid, cn, mail, adminGroupDN)
}

func ordinaryEntry(dn, uid, cn, mail string) *ldap.Entry {
	return personEntry(dn, uid, cn, mail, viewerGroupDN)
}

func singleBindServer(conn IConnection, bindDN, filter, usernameAttr string, bases []string) *Server {
	grafanaAdmin := true
	return &Server{
		cfg: &Config{},
		Config: &ServerConfig{
			BindDN:        bindDN,
			SearchFilter:  filter,
			SearchBaseDNs: bases,
			Attr: AttributeMap{
				Username: usernameAttr,
				Name:     "givenName",
				Surname:  "sn",
				Email:    "mail",
				MemberOf: "memberOf",
			},
			Groups: []*GroupToOrgRole{
				{
					GroupDN:        adminGroupDN,
					OrgId:          1,
					OrgRole:        org.RoleAdmin,
					IsGrafanaAdmin: &grafanaAdmin,
				},
				{
					GroupDN: viewerGroupDN,
					OrgId:   1,
					OrgRole: org.RoleViewer,
				},
			},
		},
		Connection: conn,
		log:        log.New("ldap-single-bind-test"),
	}
}

func loginQuery(username string) *login.LoginUserQuery {
	return &login.LoginUserQuery{Username: username, Password: submittedPassword}
}

func requireAuthenticatedUser(t *testing.T, user *login.ExternalUserInfo, dir *directory, username, wantDN, wantMail string) {
	t.Helper()
	require.NotNil(t, user)
	require.NotEmpty(t, dir.binds)
	for _, bound := range dir.binds {
		require.Truef(t, dnEqual(t, wantDN, bound), "bind used DN %q, authenticated account is %q", bound, wantDN)
	}
	require.Truef(t, dnEqual(t, wantDN, user.AuthId),
		"login returned DN %q login %q email %q grafanaAdmin %v orgRoles %v; authenticated DN is %q",
		user.AuthId, user.Login, user.Email, grafanaAdminValue(user), user.OrgRoles, wantDN)
	require.Equal(t, username, user.Login)
	require.Equal(t, wantMail, user.Email)
	require.Equal(t, login.LDAPAuthModule, user.AuthModule)
	require.NotNil(t, user.IsGrafanaAdmin)
	require.False(t, *user.IsGrafanaAdmin)
	require.Equal(t, org.RoleViewer, user.OrgRoles[1])
	require.NotContains(t, user.Groups, adminGroupDN)
	require.Contains(t, user.Groups, viewerGroupDN)
}

func requireLoginRefused(t *testing.T, user *login.ExternalUserInfo, err error) {
	t.Helper()
	require.Error(t, err)
	require.Nil(t, user)
}

func grafanaAdminValue(user *login.ExternalUserInfo) any {
	if user.IsGrafanaAdmin == nil {
		return nil
	}
	return *user.IsGrafanaAdmin
}

func dnEqual(t *testing.T, left, right string) bool {
	t.Helper()
	parsedLeft, err := ldap.ParseDN(left)
	require.NoError(t, err)
	parsedRight, err := ldap.ParseDN(right)
	require.NoError(t, err)
	return parsedLeft.EqualFold(parsedRight)
}

func escapedCN(t *testing.T, value, suffix string) string {
	t.Helper()
	rdn := (&ldap.AttributeTypeAndValue{Type: "cn", Value: value}).String()
	full := rdn + "," + suffix
	_, err := ldap.ParseDN(full)
	require.NoError(t, err)
	return full
}

// TestServer_Login_SingleBindUsesAuthenticatedEntry covers the documented
// single-bind configuration: an empty bind password, a bind DN template, and
// a search across one or more bases. The password is checked against the DN
// the template produces. Roles must come from that same entry.
func TestServer_Login_SingleBindUsesAuthenticatedEntry(t *testing.T) {
	admin := privilegedEntry(adminDN, sharedUsername, "Alice Admin", "admin@example.com")
	contractor := ordinaryEntry(contractorDN, sharedUsername, "Alice Contractor", "contractor@example.com")

	t.Run("privileged entry in an earlier search base", func(t *testing.T) {
		dir := &directory{entries: []*ldap.Entry{admin, contractor}}
		dir.allow(contractorDN, submittedPassword)
		server := singleBindServer(dir, contractorBindDN, "(uid=%s)", "uid", []string{
			"ou=admins,dc=example,dc=org",
			"ou=contractors,dc=example,dc=org",
		})

		user, err := server.Login(loginQuery(sharedUsername))
		require.NoError(t, err)
		requireAuthenticatedUser(t, user, dir, sharedUsername, contractorDN, "contractor@example.com")
	})

	t.Run("privileged entry returned first from one base", func(t *testing.T) {
		dir := &directory{entries: []*ldap.Entry{admin, contractor}}
		dir.allow(contractorDN, submittedPassword)
		server := singleBindServer(dir, contractorBindDN, "(uid=%s)", "uid", []string{
			"dc=example,dc=org",
		})

		user, err := server.Login(loginQuery(sharedUsername))
		require.NoError(t, err)
		requireAuthenticatedUser(t, user, dir, sharedUsername, contractorDN, "contractor@example.com")
	})

	t.Run("search does not return the authenticated dn", func(t *testing.T) {
		dir := &directory{entries: []*ldap.Entry{admin}}
		dir.allow(contractorDN, submittedPassword)
		server := singleBindServer(dir, contractorBindDN, "(uid=%s)", "uid", []string{
			"ou=admins,dc=example,dc=org",
		})

		user, err := server.Login(loginQuery(sharedUsername))
		requireLoginRefused(t, user, err)
	})
}

func TestServer_Login_SingleBindRejectsFilterWithoutUsername(t *testing.T) {
	admin := privilegedEntry(adminDN, "alice-admin", "Alice Admin", "admin@example.com")
	contractor := ordinaryEntry(contractorDN, sharedUsername, "Alice Contractor", "contractor@example.com")
	dir := &directory{entries: []*ldap.Entry{admin, contractor}}
	dir.allow(contractorDN, submittedPassword)
	server := singleBindServer(dir, contractorBindDN, "(objectClass=person)", "uid", []string{
		"dc=example,dc=org",
	})

	user, err := server.Login(loginQuery(sharedUsername))
	requireLoginRefused(t, user, err)
}

func TestServer_Login_SingleBindRejectsDuplicateAuthenticatedEntries(t *testing.T) {
	first := privilegedEntry(contractorDN, sharedUsername, "Alice", "contractor@example.com")
	second := ordinaryEntry(contractorDN, sharedUsername, "Alice", "contractor@example.com")
	dir := &directory{entries: []*ldap.Entry{first, second}}
	dir.allow(contractorDN, submittedPassword)
	server := singleBindServer(dir, contractorBindDN, "(uid=%s)", "uid", []string{
		"ou=contractors,dc=example,dc=org",
	})

	user, err := server.Login(loginQuery(sharedUsername))
	requireLoginRefused(t, user, err)
}

func TestServer_Login_SingleBindRequiresUsernameAttribute(t *testing.T) {
	// The search filter names this entry, and its DN is the DN that binds, but
	// the configured username attribute is a different value.
	entry := privilegedEntry(contractorDN, sharedUsername, "Administrator", "admin@example.com")
	dir := &directory{entries: []*ldap.Entry{entry}}
	dir.allow(contractorDN, submittedPassword)
	server := singleBindServer(dir, contractorBindDN, "(uid=%s)", "cn", []string{
		"ou=contractors,dc=example,dc=org",
	})

	user, err := server.Login(loginQuery(sharedUsername))
	requireLoginRefused(t, user, err)
}

func TestServer_Login_SingleBindEscapesDNSpecialCharacters(t *testing.T) {
	const suffix = "ou=users,dc=example,dc=org"
	usernames := []string{
		"alice,ou=admins",
		"alice+sn=admin",
		"alice;admin",
		" alice",
		"alice ",
		"#alice",
		`alice\admin`,
	}

	for _, username := range usernames {
		t.Run(username, func(t *testing.T) {
			wantDN := escapedCN(t, username, suffix)
			entry := ordinaryEntry(wantDN, username, username, "contractor@example.com")
			dir := &directory{entries: []*ldap.Entry{entry}}
			dir.allow(wantDN, submittedPassword)
			server := singleBindServer(dir, userBindDN, "(uid=%s)", "uid", []string{suffix})

			user, err := server.Login(loginQuery(username))
			require.NoError(t, err)
			requireAuthenticatedUser(t, user, dir, username, wantDN, "contractor@example.com")
		})
	}
}
