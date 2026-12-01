package notifier

import (
	"context"
	"fmt"

	alertingNotify "github.com/grafana/alerting/notify"
	v2 "github.com/prometheus/alertmanager/api/v2"
)

func (am *alertmanager) ListSilences(_ context.Context, filter []string) (alertingNotify.GettableSilences, error) {
	return am.Base.ListSilences(filter)
}

func (am *alertmanager) GetSilence(_ context.Context, silenceID string) (alertingNotify.GettableSilence, error) {
	return am.Base.GetSilence(silenceID)
}

func (am *alertmanager) CreateSilence(_ context.Context, ps *alertingNotify.PostableSilence) (string, error) {
	if err := am.checkSilenceSize(ps); err != nil {
		return "", err
	}
	return am.Base.UpsertSilence(ps)
}

// checkSilenceSize rejects oversized silences before they reach the Alertmanager. Upsert stores a silence whose ID
// is unknown, for example one garbage-collected after it was looked up, without applying the configured size limit.
func (am *alertmanager) checkSilenceSize(ps *alertingNotify.PostableSilence) error {
	if am.maxSilenceSizeBytes <= 0 {
		return nil
	}
	sil, err := v2.PostableSilenceToProto(ps)
	if err != nil {
		return fmt.Errorf("%s: failed to convert API silence to internal silence: %w", alertingNotify.ErrCreateSilenceBadPayload.Error(), err)
	}
	if n := sil.Size(); n > am.maxSilenceSizeBytes {
		return fmt.Errorf("silence exceeded maximum size: %d bytes (limit: %d bytes): %w", n, am.maxSilenceSizeBytes, alertingNotify.ErrCreateSilenceBadPayload)
	}
	return nil
}

func (am *alertmanager) DeleteSilence(_ context.Context, silenceID string) error {
	return am.Base.DeleteSilence(silenceID)
}
