package ngalert

import (
	"context"

	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/quota"
	"github.com/grafana/grafana/pkg/setting"
)

type RuleUsageReader interface {
	Count(ctx context.Context, orgID int64) (int64, error)
}

// DeletedRuleUsageReader is implemented by rule usage readers that also keep deleted rules for restore.
type DeletedRuleUsageReader interface {
	CountDeletedRules(ctx context.Context, orgID int64) (int64, error)
}

func RegisterQuotas(cfg *setting.Cfg, qs quota.Service, rules RuleUsageReader) error {
	defaultLimits, err := readQuotaConfig(cfg)
	if err != nil {
		return err
	}
	// Retained deleted rules keep their full definition, so they get their own target with the same
	// limits as live rules. Otherwise create-and-delete could grow stored rules past the quota.
	if _, ok := rules.(DeletedRuleUsageReader); ok {
		if err := addDeletedRuleQuotaConfig(cfg, defaultLimits); err != nil {
			return err
		}
	}

	return qs.RegisterQuotaReporter(&quota.NewUsageReporter{
		TargetSrv:     models.QuotaTargetSrv,
		DefaultLimits: defaultLimits,
		Reporter:      UsageReporter(rules),
	})
}

func UsageReporter(rules RuleUsageReader) quota.UsageReporterFunc {
	return func(ctx context.Context, scopeParams *quota.ScopeParameters) (*quota.Map, error) {
		u := &quota.Map{}

		var orgID int64 = 0
		if scopeParams != nil {
			orgID = scopeParams.OrgID
		}

		if err := reportUsage(ctx, u, models.QuotaTarget, orgID, rules.Count); err != nil {
			return u, err
		}

		if deleted, ok := rules.(DeletedRuleUsageReader); ok {
			if err := reportUsage(ctx, u, models.QuotaTargetDeleted, orgID, deleted.CountDeletedRules); err != nil {
				return u, err
			}
		}

		return u, nil
	}
}

func reportUsage(ctx context.Context, u *quota.Map, target quota.Target, orgID int64, count func(context.Context, int64) (int64, error)) error {
	orgUsage, err := count(ctx, orgID)
	if err != nil {
		return err
	}
	orgTag, err := quota.NewTag(models.QuotaTargetSrv, target, quota.OrgScope)
	if err != nil {
		return err
	}
	u.Set(orgTag, orgUsage)

	globalUsage, err := count(ctx, 0)
	if err != nil {
		return err
	}
	globalTag, err := quota.NewTag(models.QuotaTargetSrv, target, quota.GlobalScope)
	if err != nil {
		return err
	}
	u.Set(globalTag, globalUsage)
	return nil
}

func readQuotaConfig(cfg *setting.Cfg) (*quota.Map, error) {
	limits := &quota.Map{}

	if cfg == nil {
		return limits, nil
	}

	globalQuotaTag, err := quota.NewTag(models.QuotaTargetSrv, models.QuotaTarget, quota.GlobalScope)
	if err != nil {
		return limits, err
	}
	orgQuotaTag, err := quota.NewTag(models.QuotaTargetSrv, models.QuotaTarget, quota.OrgScope)
	if err != nil {
		return limits, err
	}

	limits.Set(globalQuotaTag, cfg.Quota.Global.AlertRule)
	limits.Set(orgQuotaTag, cfg.Quota.Org.AlertRule)
	return limits, nil
}

func addDeletedRuleQuotaConfig(cfg *setting.Cfg, limits *quota.Map) error {
	if cfg == nil {
		return nil
	}
	globalTag, err := quota.NewTag(models.QuotaTargetSrv, models.QuotaTargetDeleted, quota.GlobalScope)
	if err != nil {
		return err
	}
	orgTag, err := quota.NewTag(models.QuotaTargetSrv, models.QuotaTargetDeleted, quota.OrgScope)
	if err != nil {
		return err
	}
	limits.Set(globalTag, cfg.Quota.Global.AlertRule)
	limits.Set(orgTag, cfg.Quota.Org.AlertRule)
	return nil
}
