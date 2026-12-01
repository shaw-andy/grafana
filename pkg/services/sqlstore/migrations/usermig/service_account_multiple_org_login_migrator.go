package usermig

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/grafana/grafana/pkg/services/sqlstore/migrator"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/util/xorm"
)

const (
	AllowSameLoginCrossOrgs = "update login field with orgid to allow for multiple service accounts with same name across orgs"
	DedupOrgInLogin         = "update service accounts login field orgid to appear only once"
)

// Service accounts login were not unique per org. this migration is part of making it unique per org
// to be able to create service accounts that are unique per org
func AddServiceAccountsAllowSameLoginCrossOrgs(mg *migrator.Migrator) {
	mg.AddMigration(AllowSameLoginCrossOrgs, &ServiceAccountsSameLoginCrossOrgs{})
}

var _ migrator.CodeMigration = new(ServiceAccountsSameLoginCrossOrgs)

type ServiceAccountsSameLoginCrossOrgs struct {
	sess    *xorm.Session
	dialect migrator.Dialect
	migrator.MigrationBase
}

func (p *ServiceAccountsSameLoginCrossOrgs) SQL(dialect migrator.Dialect) string {
	return "code migration"
}

const (
	serviceAccountLoginMaxLength      = 190
	serviceAccountLoginRenameAttempts = 10
	serviceAccountLoginSuffixLength   = 8
	serviceAccountLoginSuffixAlphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
	serviceAccountLoginSavepoint      = "sa_login_org_prefix"
)

type serviceAccountLogin struct {
	ID    int64  `xorm:"id"`
	OrgID int64  `xorm:"org_id"`
	Login string `xorm:"login"`
}

func (p *ServiceAccountsSameLoginCrossOrgs) Exec(sess *xorm.Session, mg *migrator.Migrator) error {
	p.sess = sess
	p.dialect = mg.Dialect
	switch p.dialect.DriverName() {
	case migrator.Postgres, migrator.MySQL, migrator.SQLite:
	default:
		return fmt.Errorf("dialect not supported: %s", p.dialect)
	}

	var accounts []serviceAccountLogin
	err := sess.SQL("SELECT id, org_id, login FROM " + p.dialect.Quote("user") +
		" WHERE is_service_account = " + p.dialect.BooleanStr(true) +
		" AND login IS NOT NULL ORDER BY id").Find(&accounts)
	if err != nil {
		return err
	}

	for _, sa := range accounts {
		prefix := fmt.Sprintf("sa-%d-", sa.OrgID)
		if hasPrefixFold(sa.Login, prefix) {
			continue
		}
		name := sa.Login
		if hasPrefixFold(name, "sa-") {
			name = name[len("sa-"):]
		}
		if err := p.renameServiceAccount(mg, sa, prefix, name); err != nil {
			return err
		}
	}
	return nil
}

// Any user can hold the login a service account is about to receive, so a taken
// login must never abort the migration. The unique index is the only reliable
// arbiter of whether a login is free, so each rename is attempted and, on a
// unique violation, retried with a random suffix the holder cannot predict.
func (p *ServiceAccountsSameLoginCrossOrgs) renameServiceAccount(mg *migrator.Migrator, sa serviceAccountLogin, prefix, name string) error {
	for attempt := 0; attempt < serviceAccountLoginRenameAttempts; attempt++ {
		suffix := ""
		if attempt > 0 {
			random, err := util.GetRandomString(serviceAccountLoginSuffixLength, []byte(serviceAccountLoginSuffixAlphabet)...)
			if err != nil {
				return err
			}
			suffix = "-" + random
		}

		renamed, err := p.tryRenameServiceAccount(sa, buildServiceAccountLogin(prefix, name, suffix))
		if err != nil {
			return err
		}
		if renamed {
			return nil
		}
	}

	mg.Logger.Warn("Could not find a free login for service account, leaving its login unchanged", "id", sa.ID, "orgId", sa.OrgID)
	return nil
}

// Postgres aborts the whole transaction on a failed statement, so each attempt
// runs inside a savepoint that is rolled back when the login is already taken.
func (p *ServiceAccountsSameLoginCrossOrgs) tryRenameServiceAccount(sa serviceAccountLogin, newLogin string) (bool, error) {
	if _, err := p.sess.Exec("SAVEPOINT " + serviceAccountLoginSavepoint); err != nil {
		return false, err
	}

	_, err := p.sess.Exec("UPDATE "+p.dialect.Quote("user")+" SET login = ? WHERE id = ? AND login = ?", newLogin, sa.ID, sa.Login)
	if err != nil {
		if !p.dialect.IsUniqueConstraintViolation(err) {
			return false, err
		}
		if _, rbErr := p.sess.Exec("ROLLBACK TO SAVEPOINT " + serviceAccountLoginSavepoint); rbErr != nil {
			return false, errors.Join(err, rbErr)
		}
	}

	if _, relErr := p.sess.Exec("RELEASE SAVEPOINT " + serviceAccountLoginSavepoint); relErr != nil {
		return false, relErr
	}
	return err == nil, nil
}

func buildServiceAccountLogin(prefix, name, suffix string) string {
	maxNameLength := serviceAccountLoginMaxLength - utf8.RuneCountInString(prefix) - utf8.RuneCountInString(suffix)
	if utf8.RuneCountInString(name) > maxNameLength {
		name = string([]rune(name)[:maxNameLength])
	}
	return prefix + name + suffix
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

type ServiceAccountsDeduplicateOrgInLogin struct {
	migrator.MigrationBase
}

func (p *ServiceAccountsDeduplicateOrgInLogin) SQL(dialect migrator.Dialect) string {
	return "code migration"
}

func (p *ServiceAccountsDeduplicateOrgInLogin) Exec(sess *xorm.Session, mg *migrator.Migrator) error {
	dialect := mg.Dialect
	var err error

	// var logins []Login
	switch dialect.DriverName() {
	case migrator.Postgres:
		_, err = sess.Exec(`
            UPDATE "user" AS u
            SET login = 'sa-' || org_id::text || SUBSTRING(login FROM LENGTH('sa-' || org_id::text || '-' || org_id::text)+1)
            WHERE login IS NOT NULL
              AND is_service_account = true
              AND login LIKE 'sa-' || org_id::text || '-' || org_id::text || '-%'
              AND NOT EXISTS (
                SELECT 1
                FROM "user" AS u2
                WHERE u2.login = 'sa-' || u.org_id::text || SUBSTRING(u.login FROM LENGTH('sa-' || u.org_id::text || '-' || u.org_id::text)+1)
            );;
        `)
	case migrator.MySQL:
		_, err = sess.Exec(`
            UPDATE user AS u
            LEFT JOIN user AS u2 ON u2.login = CONCAT('sa-', u.org_id, SUBSTRING(u.login, LENGTH(CONCAT('sa-', u.org_id, '-', u.org_id))+1))
            SET u.login = CONCAT('sa-', u.org_id, SUBSTRING(u.login, LENGTH(CONCAT('sa-', u.org_id, '-', u.org_id))+1))
            WHERE u.login IS NOT NULL
                AND u.is_service_account = 1
                AND u.login LIKE CONCAT('sa-', u.org_id, '-', u.org_id, '-%')
                AND u2.login IS NULL;
        `)
	case migrator.SQLite:
		_, err = sess.Exec(`
            UPDATE ` + dialect.Quote("user") + ` AS u
            SET login = 'sa-' || CAST(u.org_id AS TEXT) || SUBSTRING(u.login, LENGTH('sa-'||CAST(u.org_id AS TEXT)||'-'||CAST(u.org_id AS TEXT))+1)
            WHERE u.login IS NOT NULL
                AND u.is_service_account = 1
                AND u.login LIKE 'sa-'||CAST(u.org_id AS TEXT)||'-'||CAST(u.org_id AS TEXT)||'-%'
                AND NOT EXISTS (
                    SELECT 1
                    FROM  ` + dialect.Quote("user") + `AS u2
                    WHERE u2.login = 'sa-' || CAST(u.org_id AS TEXT) || SUBSTRING(u.login, LENGTH('sa-'||CAST(u.org_id AS TEXT)||'-'||CAST(u.org_id AS TEXT))+1)
                );;
        `)
	default:
		return fmt.Errorf("dialect not supported: %s", dialect)
	}

	return err
}
