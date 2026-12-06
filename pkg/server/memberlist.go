package server

import (
	"errors"
	"net"

	"github.com/grafana/dskit/dns"
	"github.com/grafana/dskit/flagext"
	"github.com/grafana/dskit/kv"
	"github.com/grafana/dskit/kv/codec"
	"github.com/grafana/dskit/kv/memberlist"
	"github.com/grafana/dskit/ring"
	"github.com/grafana/dskit/services"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/setting"
)

func (ms *ModuleServer) initMemberlistKV() (services.Service, error) {
	// The ring is the only consumer of the gossip KV, and it only runs with sharding enabled.
	if !ms.cfg.EnableSharding {
		return nil, nil
	}

	if err := validateMemberlistConfig(ms.cfg); err != nil {
		return nil, err
	}

	logger := log.New("memberlist")

	dnsProviderReg := prometheus.WrapRegistererWithPrefix(
		"grafana",
		prometheus.WrapRegistererWith(
			prometheus.Labels{"component": "memberlist"},
			ms.registerer,
		),
	)

	// zero is used because maxIdleConnections is ignored for GolangResolverType
	dnsProvider := dns.NewProvider(dns.GolangResolverType, 0, logger, dnsProviderReg)

	KVStore := kv.Config{Store: "memberlist"}

	memberlistKVsvc := memberlist.NewKVInitService(toMemberlistConfig(ms.cfg), logger, dnsProvider, ms.registerer)
	KVStore.MemberlistKV = memberlistKVsvc.GetMemberlistKV

	ms.MemberlistKVConfig = KVStore

	ms.httpServerRouter.Path("/memberlist").Methods("GET", "POST").Handler(memberlistKVsvc)

	return memberlistKVsvc, nil
}

// memberlistLoopbackOnly reports whether the gossip listener is reachable only from this host.
// An unset bind address makes dskit listen on every interface.
func memberlistLoopbackOnly(cfg *setting.Cfg) bool {
	ip := net.ParseIP(cfg.MemberlistBindAddr)
	return ip != nil && ip.IsLoopback()
}

// memberlistTLSEnabled reports whether the gossip transport must use TLS. Memberlist has no
// member credential: the cluster label is the only thing an inbound peer is checked against,
// so it must not travel in cleartext on any listener reachable from other hosts.
func memberlistTLSEnabled(cfg *setting.Cfg) bool {
	return !memberlistLoopbackOnly(cfg) || cfg.MemberlistTLSCertPath != "" || cfg.MemberlistTLSKeyPath != ""
}

func validateMemberlistConfig(cfg *setting.Cfg) error {
	var errs []error
	if !memberlistLoopbackOnly(cfg) {
		if cfg.MemberlistClusterLabel == "" {
			errs = append(errs, errors.New("memberlist_cluster_label must be set to a value shared only by the cluster members when memberlist_bind_addr is not a loopback address"))
		}
		if cfg.MemberlistClusterLabelVerificationDisabled {
			errs = append(errs, errors.New("memberlist_cluster_label_verification_disabled cannot be enabled when memberlist_bind_addr is not a loopback address"))
		}
	}
	if memberlistTLSEnabled(cfg) && (cfg.MemberlistTLSCertPath == "" || cfg.MemberlistTLSKeyPath == "") {
		errs = append(errs, errors.New("memberlist_tls_cert_path and memberlist_tls_key_path must both be set: memberlist uses TLS whenever memberlist_bind_addr is not a loopback address or a certificate is configured"))
	}
	return errors.Join(errs...)
}

func toMemberlistConfig(cfg *setting.Cfg) *memberlist.KVConfig {
	memberlistKVcfg := &memberlist.KVConfig{}
	flagext.DefaultValues(memberlistKVcfg)
	memberlistKVcfg.Codecs = []codec.Codec{
		ring.GetCodec(),
	}
	memberlistKVcfg.ClusterLabel = cfg.MemberlistClusterLabel
	memberlistKVcfg.ClusterLabelVerificationDisabled = cfg.MemberlistClusterLabelVerificationDisabled
	if cfg.MemberlistBindAddr != "" {
		memberlistKVcfg.TCPTransport.BindAddrs = []string{cfg.MemberlistBindAddr}
	}
	if cfg.MemberlistAdvertiseAddr != "" {
		memberlistKVcfg.AdvertiseAddr = cfg.MemberlistAdvertiseAddr
	}
	memberlistKVcfg.AdvertisePort = cfg.MemberlistAdvertisePort
	memberlistKVcfg.TCPTransport.BindPort = cfg.MemberlistAdvertisePort
	memberlistKVcfg.TCPTransport.TLSEnabled = memberlistTLSEnabled(cfg)
	memberlistKVcfg.TCPTransport.TLS.CertPath = cfg.MemberlistTLSCertPath
	memberlistKVcfg.TCPTransport.TLS.KeyPath = cfg.MemberlistTLSKeyPath
	memberlistKVcfg.TCPTransport.TLS.CAPath = cfg.MemberlistTLSCAPath
	memberlistKVcfg.TCPTransport.TLS.ServerName = cfg.MemberlistTLSServerName
	memberlistKVcfg.JoinMembers = []string{cfg.MemberlistJoinMember}

	return memberlistKVcfg
}
