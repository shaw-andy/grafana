package secretscan

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/apikey"
	"github.com/grafana/grafana/pkg/services/serviceaccounts"
	"github.com/grafana/grafana/pkg/setting"
)

const defaultURL = "https://secret-scanning.grafana.net"

var ErrUnknownLeakHash = errors.New("secretscan returned an unknown token hash")

type Checker interface {
	CheckTokens(ctx context.Context) error
}

type CheckerClient interface {
	CheckTokens(ctx context.Context, keyHashes []string) ([]Token, error)
}

type WebHookClient interface {
	Notify(ctx context.Context, token *Token, tokenName string, revoked bool) error
}

type SATokenRetriever interface {
	ListTokens(ctx context.Context, query *serviceaccounts.GetSATokensQuery) ([]apikey.APIKey, error)
	RevokeServiceAccountToken(ctx context.Context, orgID, serviceAccountID, tokenID int64) error
}

// Secret Scan Service is grafana's service for checking leaked keys.
type Service struct {
	store         SATokenRetriever
	client        CheckerClient
	webHookClient WebHookClient
	logger        log.Logger
	webHookNotify bool
	revoke        bool // whether to revoke leaked tokens
}

func NewService(store SATokenRetriever, cfg *setting.Cfg) (*Service, error) {
	secretscanBaseURL := cfg.SectionWithEnvOverrides("secretscan").Key("base_url").MustString(defaultURL)
	// URL to send outgoing webhook when a token is leaked.
	oncallURL := cfg.SectionWithEnvOverrides("secretscan").Key("oncall_url").MustString("")
	revoke := cfg.SectionWithEnvOverrides("secretscan").Key("revoke").MustBool(true)

	client, err := newClient(secretscanBaseURL, cfg.BuildVersion, cfg.Env == setting.Dev)
	if err != nil {
		return nil, fmt.Errorf("failed to create secretscan client: %w", err)
	}

	var webHookClient WebHookClient
	if oncallURL != "" {
		var errWebhook error
		webHookClient, errWebhook = newWebHookClient(oncallURL, cfg.BuildVersion, cfg.Env == setting.Dev)
		if errWebhook != nil {
			return nil, fmt.Errorf("failed to create secretscan webhook client: %w", errWebhook)
		}
	}

	return &Service{
		store:         store,
		client:        client,
		webHookClient: webHookClient,
		logger:        log.New("secretscan"),
		webHookNotify: oncallURL != "",
		revoke:        revoke,
	}, nil
}

func (s *Service) RetrieveActiveTokens(ctx context.Context) ([]apikey.APIKey, error) {
	saTokens, err := s.store.ListTokens(ctx, &serviceaccounts.GetSATokensQuery{})
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve service account tokens: %w", err)
	}

	return saTokens, nil
}

// hasExpired returns true if the token has expired.
// Duplicate to SA API. Remerge.
func hasExpired(expiration *int64) bool {
	if expiration == nil {
		return false
	}

	v := time.Unix(*expiration, 0)

	return (v).Before(time.Now())
}

// CheckTokens checks for leaked tokens.
func (s *Service) CheckTokens(ctx context.Context) error {
	// Retrieve all active tokens from the database.
	tokens, err := s.RetrieveActiveTokens(ctx)
	if err != nil {
		return fmt.Errorf("failed to retrieve tokens for checking: %w", err)
	}

	hashes, hashMap := s.filterCheckableTokens(tokens)
	if len(hashes) == 0 {
		s.logger.Debug("No active tokens to check")

		return nil
	}

	// Check if any leaked tokens exist.
	secretscanTokens, err := s.client.CheckTokens(ctx, hashes)
	if err != nil {
		return fmt.Errorf("failed to check tokens: %w", err)
	}

	// The whole response is rejected before acting on any of it: a hash we did not upload
	// means the response cannot be trusted, so none of its entries may revoke a token.
	leaks := make([]leak, 0, len(secretscanTokens))
	for _, secretscanToken := range secretscanTokens {
		leakedToken, ok := hashMap[secretscanToken.Hash]
		if !ok {
			return fmt.Errorf("%w: response contains a hash that was not part of the request", ErrUnknownLeakHash)
		}

		leaks = append(leaks, leak{report: secretscanToken, token: leakedToken})
	}

	// Revoke leaked tokens.
	// Could be done in bulk but we don't expect more than 1 or 2 tokens to be leaked per check.
	for i := range leaks {
		s.handleLeak(ctx, &leaks[i].report, leaks[i].token)
	}

	return nil
}

type leak struct {
	report Token
	token  apikey.APIKey
}

func (s *Service) handleLeak(ctx context.Context, secretscanToken *Token, leakedToken apikey.APIKey) {
	if leakedToken.ServiceAccountId == nil {
		s.logger.Error("Found leaked token without a service account. Revoke manually.",
			"url", secretscanToken.URL, "reported_at", secretscanToken.ReportedAt,
			"token_id", leakedToken.ID, "token", leakedToken.Name, "org", leakedToken.OrgID)

		if s.webHookNotify {
			if err := s.webHookClient.Notify(ctx, secretscanToken, leakedToken.Name, false); err != nil {
				s.logger.Warn("Failed to call token leak webhook", "error", err)
			}
		}

		return
	}

	serviceAccountID := *leakedToken.ServiceAccountId

	if s.revoke {
		if err := s.store.RevokeServiceAccountToken(
			ctx, leakedToken.OrgID, serviceAccountID, leakedToken.ID); err != nil {
			s.logger.Error("Failed to delete leaked token. Revoke manually.",
				"error", err, "url", secretscanToken.URL, "reported_at", secretscanToken.ReportedAt,
				"token_id", leakedToken.ID, "token", leakedToken.Name, "org", leakedToken.OrgID,
				"serviceAccount", serviceAccountID)
		}
	}

	if s.webHookNotify {
		if err := s.webHookClient.Notify(ctx, secretscanToken, leakedToken.Name, s.revoke); err != nil {
			s.logger.Warn("Failed to call token leak webhook", "error", err)
		}
	}

	s.logger.Warn("Found leaked token",
		"url", secretscanToken.URL, "reported_at", secretscanToken.ReportedAt,
		"token_id", leakedToken.ID, "token", leakedToken.Name, "org", leakedToken.OrgID,
		"serviceAccount", serviceAccountID, "revoked", s.revoke)
}

// filterCheckableTokens returns a list of tokens that can be checked and a map of tokens to their hashes.
func (*Service) filterCheckableTokens(tokens []apikey.APIKey) ([]string, map[string]apikey.APIKey) {
	hashes := make([]string, 0, len(tokens))
	hashMap := make(map[string]apikey.APIKey)

	for _, token := range tokens {
		if token.Key == "" || hasExpired(token.Expires) || (token.IsRevoked != nil && *token.IsRevoked) {
			continue
		}

		hashes = append(hashes, token.Key)
		hashMap[token.Key] = token
	}

	return hashes, hashMap
}
