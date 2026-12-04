package extras

import (
	"github.com/prometheus/client_golang/prometheus"

	apisprovisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/connection"
	ghconnection "github.com/grafana/grafana/apps/provisioning/pkg/connection/github"
	"github.com/grafana/grafana/apps/provisioning/pkg/connection/githuboauth"
	"github.com/grafana/grafana/apps/provisioning/pkg/quotas"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/github"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/local"
	"github.com/grafana/grafana/apps/secret/pkg/decrypt"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/webhooks"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/webhooks/pullrequest"
	"github.com/grafana/grafana/pkg/setting"
)

// HACK: This is a hack so that wire can uniquely identify dependencies
func ProvideProvisioningExtraAPIs(webhook *webhooks.WebhookExtraBuilder) []provisioning.ExtraBuilder {
	return []provisioning.ExtraBuilder{
		webhook.ExtraBuilder,
	}
}

// ProvideGithubRepositoryFactory returns a GitHub client factory whose clients may only
// connect to loopback, private, link-local or unspecified addresses listed in
// [provisioning] allowed_git_urls.
func ProvideGithubRepositoryFactory(cfg *setting.Cfg) *github.Factory {
	return github.NewFactory(allowedGitURLs(cfg))
}

// allowedGitURLs returns an empty allowlist for an invalid allowed_git_urls value, so
// requests stay restricted; the provisioning API builder rejects that value at startup.
func allowedGitURLs(cfg *setting.Cfg) repository.Allowlist {
	allowlist, err := repository.NewAllowlist(cfg.SectionWithEnvOverrides("provisioning").Key("allowed_git_urls").Strings(","))
	if err != nil {
		return repository.Allowlist{}
	}
	return allowlist
}

func ProvideProvisioningOSSRepositoryExtras(
	cfg *setting.Cfg,
	decryptSvc decrypt.DecryptService,
	ghFactory *github.Factory,
	webhooksBuilder *webhooks.WebhookExtraBuilder,
	reg prometheus.Registerer,
) []repository.Extra {
	decrypter := repository.ProvideDecrypter(decryptSvc, repository.RegisterDecryptMetrics(reg))
	operationMetrics := repository.RegisterOperationMetrics(reg)
	clientMetrics := git.RegisterClientMetrics(reg)
	resources.RegisterFolderMetadataMetrics(reg)
	// http:// URLs with a token are only allowed in development or when explicitly opted in,
	// since the token would otherwise travel in cleartext.
	allowInsecure := cfg.Env == setting.Dev || cfg.ProvisioningAllowInsecure
	return []repository.Extra{
		local.Extra(
			cfg.HomePath,
			cfg.PermittedProvisioningPaths,
			operationMetrics,
		),
		git.Extra(decrypter, allowInsecure, operationMetrics, clientMetrics, git.WithAllowlist(allowedGitURLs(cfg))),
		github.Extra(
			decrypter,
			ghFactory,
			webhooksBuilder,
			allowInsecure,
			operationMetrics,
			clientMetrics,
		),
	}
}

func ProvideProvisioningOSSConnectionExtras(
	_ *setting.Cfg,
	decryptSvc decrypt.DecryptService,
	ghFactory ghconnection.GithubFactory,
	ghRepoFactory *github.Factory,
	reg prometheus.Registerer,
) []connection.Extra {
	decrypter := connection.ProvideDecrypter(decryptSvc, connection.RegisterDecryptMetrics(reg))
	return []connection.Extra{
		ghconnection.Extra(decrypter, ghFactory),
		githuboauth.Extra(decrypter, ghRepoFactory),
	}
}

func ProvideExtraWorkers(pullRequestWorker *pullrequest.PullRequestWorker) []jobs.Worker {
	return []jobs.Worker{pullRequestWorker}
}

func ProvideFactoryFromConfig(cfg *setting.Cfg, tracer tracing.Tracer, extras []repository.Extra) (repository.Factory, error) {
	types := cfg.ProvisioningRepositoryTypes
	if len(types) == 0 {
		// Enforcing default repository values if settings are not set
		types = []string{"git", "github", "local"}
	}
	enabledTypes := make(map[apisprovisioning.RepositoryType]struct{}, len(types))
	for _, e := range types {
		enabledTypes[apisprovisioning.RepositoryType(e)] = struct{}{}
	}

	return repository.ProvideFactory(enabledTypes, extras, tracer)
}

func ProvideQuotaGetter(cfg *setting.Cfg) quotas.QuotaGetter {
	return quotas.NewFixedQuotaGetter(apisprovisioning.QuotaStatus{
		MaxResourcesPerRepository: cfg.ProvisioningMaxResourcesPerRepository,
		MaxRepositories:           cfg.ProvisioningMaxRepositories,
	})
}

func ProvideConnectionFactoryFromConfig(cfg *setting.Cfg, tracer tracing.Tracer, extras []connection.Extra) (connection.Factory, error) {
	types := cfg.ProvisioningConnectionTypes
	if len(types) == 0 {
		// Enforcing default connection values if settings are not set
		types = []string{string(apisprovisioning.GithubConnectionType)}
	}

	return connection.ProvideFactory(connection.ToConnectionTypes(types), extras, tracer)
}
