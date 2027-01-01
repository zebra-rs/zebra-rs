use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::str::FromStr;

use ipnet::{Ipv4Net, Ipv6Net};
use isis_packet::{IsLevel, Nsap};
use strum_macros::{Display, EnumString};

use crate::config::{Args, ConfigOp};
use crate::spf;
use crate::spf::TilfaComputeModeConfig;

use super::Isis;
use super::ifsm::has_level;
use super::inst::Message;
use super::link::Afis;
use super::{Level, link};

use isis_packet::IsisLspId;

/// IS-IS Multi-Topology identifier (RFC 5120). The wire encoding is a
/// 12-bit MT ID; we model only the topologies we actually compute SPF
/// for. Multicast variants (MT 3, MT 4) parse on the wire but don't
/// surface here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, EnumString, Display)]
pub enum MtId {
    /// MT 0 — IPv4 unicast (the legacy "standard" topology). When no
    /// MT TLV is present in an LSP, RFC 5120 §3.4 says everything
    /// implicitly belongs here.
    #[strum(serialize = "standard")]
    Standard,
    /// MT 2 — IPv6 unicast.
    #[strum(serialize = "ipv6-unicast")]
    Ipv6Unicast,
}

/// `router isis metric-style`: which reachability TLVs this router sends
/// and computes from.
///
/// The old-style TLVs (IS Reachability 2, IP Internal Reachability 128,
/// IP External Reachability 130) carry a six-bit metric; the wide ones
/// (22, 135) a 24- and a 32-bit one, and sub-TLVs. A router in
/// `transition` sends both and computes from both (RFC 3787 section 5),
/// which is what lets a domain move from one style to the other one
/// router at a time.
///
/// What a router sends and what it computes from are two questions, and
/// the two one-way styles answer them apart: `narrow-transition` and
/// `wide-transition` send one style and compute from both. A domain
/// moved through them — every router to `narrow-transition`, then each
/// to `wide-transition`, then each to `wide` — has no router that sends
/// both styles, and no LSP that says everything twice.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, EnumString, Display)]
pub enum MetricStyle {
    /// TLVs 22 and 135 only. The default.
    #[default]
    #[strum(serialize = "wide")]
    Wide,
    /// TLVs 2, 128 and 130 only.
    #[strum(serialize = "narrow")]
    Narrow,
    /// Both styles, sent and used.
    #[strum(serialize = "transition")]
    Transition,
    /// TLVs 2, 128 and 130 sent; both styles used.
    #[strum(serialize = "narrow-transition")]
    NarrowTransition,
    /// TLVs 22 and 135 sent; both styles used.
    #[strum(serialize = "wide-transition")]
    WideTransition,
}

impl MetricStyle {
    /// The largest metric an old-style TLV carries.
    pub const NARROW_MAX: u32 = isis_packet::NARROW_METRIC_MAX as u32;

    /// TLVs 22 and 135 are sent.
    pub fn sends_wide(self) -> bool {
        matches!(
            self,
            MetricStyle::Wide | MetricStyle::Transition | MetricStyle::WideTransition
        )
    }

    /// TLVs 2, 128 and 130 are sent.
    pub fn sends_narrow(self) -> bool {
        matches!(
            self,
            MetricStyle::Narrow | MetricStyle::Transition | MetricStyle::NarrowTransition
        )
    }

    /// TLVs 22 and 135 are computed from: by every style but `narrow`.
    pub fn uses_wide(self) -> bool {
        self != MetricStyle::Narrow
    }

    /// TLVs 2, 128 and 130 are computed from: by every style but `wide`.
    pub fn uses_narrow(self) -> bool {
        self != MetricStyle::Wide
    }

    /// The longest path taken for one, if there is a limit: MaxPathMetric
    /// of ISO 10589, for a router that computes from narrow metrics
    /// alone. What costs more is unreachable.
    pub fn max_path_metric(self) -> Option<u32> {
        (self == MetricStyle::Narrow).then_some(1023)
    }

    /// The metric a configured one is advertised at. A router that
    /// sends an old-style TLV has six bits for it, and says the same in
    /// every TLV it sends: a link or a prefix whose two metrics differ
    /// costs one thing to a router reading narrow metrics and another
    /// to one reading wide (RFC 3787 section 5.1).
    pub fn advertised(self, metric: u32) -> u32 {
        if self.sends_narrow() {
            metric.min(Self::NARROW_MAX)
        } else {
            metric
        }
    }
}

impl MtId {
    /// 12-bit wire identifier per RFC 5120 §7.2 / §7.3.
    pub fn wire_id(self) -> u16 {
        match self {
            Self::Standard => 0,
            Self::Ipv6Unicast => 2,
        }
    }
}

impl Isis {
    pub fn callback_build(&mut self) {
        self.callback_add("/router/isis/net", config_net);
        self.callback_add("/router/isis/is-type", config_is_type);
        self.callback_add("/router/isis/metric-style", config_metric_style);
        self.callback_add("/router/isis/hostname", config_hostname);
        self.callback_add("/router/isis/area-proxy", config_area_proxy);
        self.callback_add(
            "/router/isis/area-proxy/proxy-system-id",
            config_area_proxy_sys_id,
        );
        self.callback_add(
            "/router/isis/area-proxy/priority",
            config_area_proxy_priority,
        );
        self.callback_add(
            "/router/isis/area-proxy/hostname",
            config_area_proxy_hostname,
        );
        self.callback_add(
            "/router/isis/area-proxy/area-sid/prefix",
            config_area_proxy_area_sid_prefix,
        );
        self.callback_add(
            "/router/isis/area-proxy/area-sid/index",
            config_area_proxy_area_sid_index,
        );
        // Authentication storage. The runtime sign/verify paths
        // read these for Hello/SNP and LSP.
        self.callback_add("/router/isis/area-password", config_area_password);
        self.callback_add(
            "/router/isis/area-password/password",
            config_area_password_password,
        );
        self.callback_add(
            "/router/isis/area-password/auth-type",
            config_area_password_auth_type,
        );
        self.callback_add(
            "/router/isis/area-password/key-id",
            config_area_password_key_id,
        );
        self.callback_add(
            "/router/isis/area-password/send-only",
            config_area_password_send_only,
        );
        self.callback_add(
            "/router/isis/area-password/key-chain",
            config_area_password_key_chain,
        );
        self.callback_add("/router/isis/domain-password", config_domain_password);
        self.callback_add(
            "/router/isis/domain-password/password",
            config_domain_password_password,
        );
        self.callback_add(
            "/router/isis/domain-password/auth-type",
            config_domain_password_auth_type,
        );
        self.callback_add(
            "/router/isis/domain-password/key-id",
            config_domain_password_key_id,
        );
        self.callback_add(
            "/router/isis/domain-password/send-only",
            config_domain_password_send_only,
        );
        self.callback_add(
            "/router/isis/domain-password/key-chain",
            config_domain_password_key_chain,
        );
        self.callback_add("/router/isis/timers/hold-time", config_hold_time);
        self.callback_add(
            "/router/isis/timers/lsp-refresh-interval",
            config_lsp_refresh_interval,
        );
        self.callback_add(
            "/router/isis/timers/min-lsp-arrival-time",
            config_min_lsp_arrival_time,
        );
        self.callback_add(
            "/router/isis/spf-interval/initial-wait",
            config_spf_initial_wait,
        );
        self.callback_add(
            "/router/isis/spf-interval/secondary-wait",
            config_spf_secondary_wait,
        );
        self.callback_add(
            "/router/isis/spf-interval/maximum-wait",
            config_spf_maximum_wait,
        );
        self.callback_add(
            "/router/isis/lsp-gen-interval/initial-wait",
            config_lsp_gen_initial_wait,
        );
        self.callback_add(
            "/router/isis/lsp-gen-interval/secondary-wait",
            config_lsp_gen_secondary_wait,
        );
        self.callback_add(
            "/router/isis/lsp-gen-interval/maximum-wait",
            config_lsp_gen_maximum_wait,
        );
        self.callback_add("/router/isis/lsp-mtu-size", config_lsp_mtu_size);
        self.callback_add("/router/isis/lsp-mtu", config_lsp_mtu);
        self.callback_add("/router/isis/te-router-id", config_te_router_id);
        self.callback_add("/router/isis/segment-routing/mpls", config_sr_mpls_enable);
        self.callback_add(
            "/router/isis/segment-routing/mpls/no-local-prefix-sid",
            config_sr_no_local_prefix_sid,
        );
        self.callback_add("/router/isis/segment-routing/srv6", config_sr_srv6_enable);
        self.callback_add(
            "/router/isis/segment-routing/srv6/locator",
            config_sr_srv6_locator,
        );
        self.callback_add("/router/isis/fast-reroute/ti-lfa", config_ti_lfa);
        self.callback_add(
            "/router/isis/fast-reroute/micro-loop-avoidance",
            config_microloop_avoidance,
        );
        self.callback_add(
            "/router/isis/fast-reroute/micro-loop-avoidance/rib-update-delay",
            config_microloop_rib_update_delay,
        );
        self.callback_add(
            "/router/isis/fast-reroute/ti-lfa/compute-mode/serial",
            config_ti_lfa_compute_mode_serial,
        );
        self.callback_add(
            "/router/isis/fast-reroute/ti-lfa/compute-mode/conservative",
            config_ti_lfa_compute_mode_conservative,
        );
        self.callback_add(
            "/router/isis/fast-reroute/ti-lfa/compute-mode/aggressive",
            config_ti_lfa_compute_mode_aggressive,
        );
        self.callback_add(
            "/router/isis/fast-reroute/ti-lfa/compute-mode/sharding",
            config_ti_lfa_compute_mode_sharding,
        );
        self.callback_add(
            "/router/isis/fast-reroute/ti-lfa/compute-mode/sharding/shards",
            config_ti_lfa_compute_shards,
        );
        self.callback_add(
            "/router/isis/fast-reroute/backup-as-primary",
            config_fast_reroute_backup_as_primary,
        );
        self.callback_add(
            "/router/isis/graceful-restart/helper-enabled",
            config_gr_helper_enabled,
        );
        self.callback_add(
            "/router/isis/graceful-restart/restarter-enabled",
            config_gr_restarter_enabled,
        );
        self.callback_add("/router/isis/multi-topology", config_mt);
        self.callback_add("/router/isis/afi-safi/network", config_network);

        // Per-AFI redistribution. One presence-container callback per
        // source plus one callback per modifier leaf — each is a thin
        // wrapper around `redist_set_presence` / `redist_with` carrying
        // the source enum as a const argument.
        self.callback_add(
            "/router/isis/afi-safi/redistribute/connected",
            config_redistribute_connected,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/connected/policy",
            config_redistribute_connected_policy,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/connected/metric",
            config_redistribute_connected_metric,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/connected/level",
            config_redistribute_connected_level,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/connected/metric-type",
            config_redistribute_connected_metric_type,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/static",
            config_redistribute_static,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/static/policy",
            config_redistribute_static_policy,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/static/metric",
            config_redistribute_static_metric,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/static/level",
            config_redistribute_static_level,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/static/metric-type",
            config_redistribute_static_metric_type,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/bgp",
            config_redistribute_bgp,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/bgp/policy",
            config_redistribute_bgp_policy,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/bgp/metric",
            config_redistribute_bgp_metric,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/bgp/level",
            config_redistribute_bgp_level,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/bgp/metric-type",
            config_redistribute_bgp_metric_type,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/dhcp",
            config_redistribute_dhcp,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/dhcp/policy",
            config_redistribute_dhcp_policy,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/dhcp/metric",
            config_redistribute_dhcp_metric,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/dhcp/level",
            config_redistribute_dhcp_level,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/dhcp/metric-type",
            config_redistribute_dhcp_metric_type,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/ospf",
            config_redistribute_ospf,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/ospf/policy",
            config_redistribute_ospf_policy,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/ospf/metric",
            config_redistribute_ospf_metric,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/ospf/level",
            config_redistribute_ospf_level,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/ospf/metric-type",
            config_redistribute_ospf_metric_type,
        );
        self.callback_add(
            "/router/isis/afi-safi/redistribute/ospf/match/type",
            config_redistribute_ospf_match_type,
        );
        self.callback_add(
            "/router/isis/interface/multi-topology/metric",
            link::config_mt_metric,
        );
        self.callback_add("/router/isis/interface/priority", link::config_priority);
        self.callback_add(
            "/router/isis/interface/circuit-type",
            link::config_circuit_type,
        );
        self.callback_add(
            "/router/isis/interface/network-type",
            link::config_network_type,
        );
        self.callback_add("/router/isis/interface/passive", link::config_passive);
        self.callback_add(
            "/router/isis/interface/area-proxy",
            link::config_area_proxy_circuit,
        );
        self.callback_add(
            "/router/isis/interface/hello/interval",
            link::config_hello_interval,
        );
        self.callback_add(
            "/router/isis/interface/hello/multiplier",
            link::config_hello_multiplier,
        );
        self.callback_add(
            "/router/isis/interface/csnp-interval",
            link::config_csnp_interval,
        );
        self.callback_add(
            "/router/isis/interface/psnp-interval",
            link::config_psnp_interval,
        );
        self.callback_add(
            "/router/isis/interface/hello/padding",
            link::config_hello_padding,
        );
        self.callback_add(
            "/router/isis/interface/hello/padding-size",
            link::config_hello_padding_size,
        );
        self.callback_add(
            "/router/isis/interface/ipv4/enabled",
            link::config_ipv4_enable,
        );
        // Per-interface BFD attachment.
        self.callback_add(
            "/router/isis/interface/bfd/enabled",
            link::config_bfd_enable,
        );
        self.callback_add(
            "/router/isis/interface/bfd/echo-mode",
            link::config_bfd_echo_mode,
        );
        self.callback_add(
            "/router/isis/interface/bfd/echo-transmit-interval",
            link::config_bfd_echo_transmit_interval,
        );
        self.callback_add(
            "/router/isis/interface/bfd/echo-receive-interval",
            link::config_bfd_echo_receive_interval,
        );
        self.callback_add(
            "/router/isis/interface/bfd/detect-offload",
            link::config_bfd_detect_offload,
        );
        // Instance-level `router isis { bfd { ... } }` defaults.
        self.callback_add("/router/isis/bfd/enabled", link::config_isis_bfd_enable);
        self.callback_add(
            "/router/isis/bfd/echo-mode",
            link::config_isis_bfd_echo_mode,
        );
        self.callback_add(
            "/router/isis/bfd/echo-transmit-interval",
            link::config_isis_bfd_echo_transmit_interval,
        );
        self.callback_add(
            "/router/isis/bfd/echo-receive-interval",
            link::config_isis_bfd_echo_receive_interval,
        );
        self.callback_add(
            "/router/isis/bfd/detect-offload",
            link::config_isis_bfd_detect_offload,
        );
        // Per-interface hello-authentication.
        self.callback_add(
            "/router/isis/interface/hello-authentication",
            link::config_hello_auth,
        );
        self.callback_add(
            "/router/isis/interface/hello-authentication/password",
            link::config_hello_auth_password,
        );
        self.callback_add(
            "/router/isis/interface/hello-authentication/auth-type",
            link::config_hello_auth_type,
        );
        self.callback_add(
            "/router/isis/interface/hello-authentication/key-id",
            link::config_hello_auth_key_id,
        );
        self.callback_add(
            "/router/isis/interface/hello-authentication/send-only",
            link::config_hello_auth_send_only,
        );
        self.callback_add(
            "/router/isis/interface/hello-authentication/key-chain",
            link::config_hello_auth_key_chain,
        );
        self.callback_add(
            "/router/isis/interface/ipv4/prefix-sid/index",
            link::config_ipv4_prefix_sid_index,
        );
        self.callback_add(
            "/router/isis/interface/ipv4/prefix-sid/no-php",
            link::config_ipv4_prefix_sid_no_php,
        );
        self.callback_add("/router/isis/interface/metric", link::config_metric);
        self.callback_add("/router/isis/interface/srlg", link::config_srlg);
        self.callback_add("/router/isis/interface/affinity", link::config_affinity);
        self.callback_add(
            "/router/isis/interface/te-metric/unidirectional-delay",
            link::config_te_unidirectional_delay,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/min-delay",
            link::config_te_min_delay,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/max-delay",
            link::config_te_max_delay,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/delay-variation",
            link::config_te_delay_variation,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/loss",
            link::config_te_loss,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/measurement/enabled",
            link::config_te_measurement_enable,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/measurement/interval",
            link::config_te_measurement_interval,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/measurement/damping-period",
            link::config_te_measurement_damping_period,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/measurement/anomaly-threshold",
            link::config_te_measurement_anomaly_threshold,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/measurement/reuse-threshold",
            link::config_te_measurement_reuse_threshold,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/measurement/loss/enabled",
            link::config_te_measurement_loss_enabled,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/measurement/loss/interval",
            link::config_te_measurement_loss_interval,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/measurement/loss/threshold",
            link::config_te_measurement_loss_threshold,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/measurement/loss/minimum-change",
            link::config_te_measurement_loss_minimum_change,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/measurement/loss/accelerated-threshold",
            link::config_te_measurement_loss_accelerated_threshold,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/measurement/loss/integrity",
            link::config_te_measurement_loss_integrity,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/measurement/loss/anomaly-threshold",
            link::config_te_measurement_loss_anomaly_threshold,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/measurement/loss/reuse-threshold",
            link::config_te_measurement_loss_reuse_threshold,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/measurement/loss/peer-reflector",
            link::config_te_measurement_loss_peer_reflector,
        );
        self.callback_add(
            "/router/isis/interface/te-metric/measurement/reflector",
            link::config_te_measurement_reflector,
        );
        self.callback_add(
            "/router/isis/interface/ipv4/flex-algo-prefix-sid",
            link::config_ipv4_flex_algo_prefix_sid,
        );
        self.callback_add(
            "/router/isis/interface/ipv4/flex-algo-prefix-sid/index",
            link::config_ipv4_flex_algo_prefix_sid_index,
        );
        self.callback_add(
            "/router/isis/segment-routing/srv6/flex-algo-locator/locator",
            config_sr_srv6_flex_algo_locator,
        );
        self.callback_add(
            "/router/isis/interface/ipv6/enabled",
            link::config_ipv6_enable,
        );
        self.callback_add("/router/isis/distribute/rib", config_distribute_rib);

        super::flex_algo::callback_register(self);
        super::affinity_map::callback_register(self);
        super::egress_protection::callback_register(self);
    }
}

pub struct IsisDistribute {
    pub rib: bool,
}

impl Default for IsisDistribute {
    fn default() -> Self {
        Self { rib: true }
    }
}

pub struct IsisConfig {
    pub net: Nsap,
    pub hostname: Option<String>,
    /// `system hostname`, as the RIB reports it
    /// (`RibRx::HostnameUpdate`): what [`Self::hostname`] falls back to
    /// when `router isis hostname` is not set, ahead of the OS host name.
    pub system_hostname: Option<String>,
    pub is_type: Option<IsLevel>,

    /// `/router/isis/metric-style`; `None` is [`MetricStyle::Wide`].
    pub metric_style: Option<MetricStyle>,

    /// Set when /router/isis/area-proxy is committed (the presence
    /// container): this router participates in RFC 9666 Area Proxy and
    /// advertises the Area Proxy TLV in its L2 LSP fragment 0.
    pub area_proxy: bool,

    /// `/router/isis/area-proxy/proxy-system-id`. Configuring it makes
    /// this router an Area Leader candidate; the winner originates the
    /// Proxy LSP under this system ID. Every candidate in the area
    /// SHOULD carry the same value (RFC 9666 §4.4.1).
    pub area_proxy_sys_id: Option<isis_packet::IsisSysId>,

    /// `/router/isis/area-proxy/priority` — RFC 9667 Area Leader
    /// election priority; None ⇒ DEFAULT_AREA_PROXY_PRIORITY.
    pub area_proxy_priority: Option<u8>,

    /// `/router/isis/area-proxy/hostname` — Dynamic Hostname (TLV 137)
    /// the Area Leader advertises in the Proxy LSP (RFC 9666 §5.3.7
    /// RECOMMENDED). Preconfigure the same value on every candidate so
    /// a leadership change keeps the proxy's name stable.
    pub area_proxy_hostname: Option<String>,

    /// `/router/isis/area-proxy/area-sid/{prefix,index}` — the RFC 9666
    /// §4.3.2 anycast Area SID. The leader distributes it in the Area
    /// Proxy TLV and advertises it as a Node SID in the Proxy LSP;
    /// Inside Edge Routers install a pop for SRGB-start + index.
    /// Preconfigure identically on every candidate.
    pub area_proxy_area_sid_prefix: Option<Ipv4Net>,
    pub area_proxy_area_sid_index: Option<u32>,
    pub refresh_time: Option<u16>,
    pub hold_time: Option<u16>,
    pub min_lsp_arrival_time: Option<u32>,
    pub spf_initial_wait: Option<u32>,
    pub spf_secondary_wait: Option<u32>,
    pub spf_maximum_wait: Option<u32>,
    pub lsp_gen_initial_wait: Option<u32>,
    pub lsp_gen_secondary_wait: Option<u32>,
    pub lsp_gen_maximum_wait: Option<u32>,

    /// Originating LSP Buffer Size (ISO 10589 §7.2.5.1
    /// `originatingLSPBufferSize`, advertised in TLV 14 per RFC 1195).
    /// Caps the byte length of every self-originated LSP PDU and
    /// drives the send-side packer's fragment boundary. Default
    /// 1492 — the universally-accepted IS-IS PDU size.
    pub lsp_mtu_size: Option<u16>,

    /// Maximum byte size of an LSP PDU transmitted on an interface
    /// (`/router/isis/lsp-mtu`). IS-IS LSPs are flooded as a single
    /// link-layer frame and are never fragmented at the link layer, so
    /// when `lsp_mtu` exceeds an interface's MTU the LSP cannot fit on
    /// the wire — the send path drops it (with a warning) for that
    /// interface. Default 1497 (fits standard 1500-byte Ethernet);
    /// raise it on jumbo-frame domains.
    pub lsp_mtu: Option<u16>,
    pub te_router_id: Option<Ipv4Addr>,
    pub rib_router_id: Option<Ipv4Addr>,
    pub enable: Afis<usize>,
    pub distribute: IsisDistribute,

    /// Set when /router/isis/segment-routing/mpls is committed (the
    /// presence-marked YANG container). Drives whether IS-IS originates
    /// SR-MPLS Capability sub-TLVs and subscribes to the canonical
    /// "default" block under /segment-routing/block.
    pub sr_mpls_enabled: bool,

    /// Suppress installing the local (self-originated) Prefix-SID label
    /// into the MPLS LFIB (`/router/isis/segment-routing/mpls/
    /// no-local-prefix-sid`, type empty). Default false — by default the
    /// local node-SID is installed as a pop entry, matching IOS-XR /
    /// SR-OS. When set (leaf present), only remote prefix-SIDs and
    /// adjacency-SIDs are installed. Only takes effect while
    /// `sr_mpls_enabled` is set.
    pub sr_no_local_prefix_sid: bool,

    /// Set when /router/isis/segment-routing/srv6 is committed.
    pub sr_srv6_enabled: bool,

    /// Optional name of a locator defined under the global
    /// /segment-routing/locator list. Held as a string so the IS-IS
    /// config can be staged before the global locator is committed.
    pub sr_srv6_locator: Option<String>,

    /// Per-Flex-Algorithm SRv6 locator bindings, from the YANG list at
    /// /router/isis/segment-routing/srv6/flex-algo-locator[algo=N].
    /// Each entry binds an algorithm (128..=255) to a /segment-routing/
    /// locator name; the LSP-emit follow-up will originate a SRv6
    /// Locator TLV 27 with Algorithm=N (RFC 9352 §7.1) for each entry.
    /// Names, not leafrefs — staged the same way as `sr_srv6_locator`.
    pub sr_srv6_flex_algo_locators: BTreeMap<u8, String>,

    /// Set when /router/isis/fast-reroute/ti-lfa is committed (the
    /// presence-marked YANG container). Gates the per-destination
    /// `tilfa_repair_path` calls in `compute_spf` and the
    /// Adj-SID B-flag (RFC 8667 §2.2.1) emitted in TLV 22 sub-TLVs.
    pub ti_lfa_enabled: bool,

    /// RFC 8333-style local convergence delay. When enabled, a local
    /// failure that successfully activates a pre-installed TI-LFA repair
    /// retains eligible native routes until `microloop_rib_update_delay_ms`.
    pub microloop_avoidance_enabled: bool,

    /// Fixed native RIB publication hold, in milliseconds. The deadline is
    /// snapshotted when a hold starts and is never extended by later SPF
    /// results. Default 5000 ms.
    pub microloop_rib_update_delay_ms: u32,

    /// Set when /router/isis/fast-reroute/backup-as-primary is
    /// committed. Inverts the primary/backup metric-sort offset used
    /// by `make_rib_entry`: the TI-LFA repair installs at
    /// `route.metric` (sorted first) and the SPF primary installs at
    /// `route.metric + BACKUP_METRIC_OFFSET`. Lets operators force
    /// traffic onto the repair path for protection validation
    /// without rewiring the topology. No effect when `ti_lfa_enabled`
    /// is false (no repair gets stamped in the first place).
    pub fast_reroute_backup_as_primary: bool,

    /// /router/isis/fast-reroute/ti-lfa/compute-mode — how the
    /// per-destination TI-LFA computation is scheduled (serial
    /// default; conservative/aggressive/sharding fan out on the rayon
    /// pool). Selected by one keyword per mode under the `mode` choice.
    /// Kept as the payload-free YANG mirror; the shard count joins in
    /// [`Self::tilfa_compute_mode`]. Results are identical across modes
    /// — only CPU scheduling differs.
    pub ti_lfa_compute_mode: TilfaComputeModeConfig,

    /// /router/isis/fast-reroute/ti-lfa/compute-mode/sharding/shards —
    /// the operator's hard upper bound on TI-LFA parallelism, consulted
    /// only when `compute-mode sharding` is set. Default 8, matching
    /// the YANG default.
    pub ti_lfa_compute_shards: u16,

    /// Mirror SID egress node/link protection entries, from the YANG
    /// list at /router/isis/egress-protection/protect[protected-locator].
    /// Each entry names a protected egress (PEA) this node backs up
    /// (draft-ietf-rtgwg-srv6-egress-protection). Config + state only
    /// in this phase; origination / dataplane / PLR repair consume it
    /// later. See [`super::egress_protection`].
    pub egress_protections: super::egress_protection::MirrorProtectMap,
    /// Node-protection stale-route retention hold-down, in seconds
    /// (`router isis egress-protection hold-down`). `None`/`0` ⇒ the
    /// retained backup floats indefinitely; otherwise it is withdrawn this
    /// long after the protected egress's node fails. See
    /// [`super::egress_protection`].
    pub egress_protection_holddown: Option<u32>,

    /// Instance-level BFD defaults (`router isis { bfd {} }`), inherited by
    /// every interface and overridden per interface (see
    /// [`super::link::LinkBfdConfig::resolve`]).
    pub bfd: super::link::LinkBfdConfig,

    /// True when `/router/isis/multi-topology` carries an MT id.
    /// Drives whether IS-IS originates TLV 229 and the per-MT reach
    /// TLVs.
    pub mt_enabled: bool,

    /// The MT ids the operator turned on. Today the YANG only allows
    /// `ipv6-unicast`, so this set is either `{}` (off) or
    /// `{Ipv6Unicast}` (on); the BTreeSet shape is kept so adding
    /// future MTs (multicast variants, geo-redundancy, ...) doesn't
    /// reshape the runtime checks that read it.
    pub mt_topologies: BTreeSet<MtId>,

    /// Operator-configured IPv4 prefixes to advertise unconditionally
    /// in every self-originated LSP, BGP-style. Populated from
    /// `/router/isis/afi-safi[name=ipv4]/network`. Emitted as TLV 135
    /// entries with metric 0 (receivers add their own IS-reach metric).
    pub networks_v4: BTreeSet<Ipv4Net>,

    /// IPv6 sibling of `networks_v4`. Emitted as TLV 236 in legacy
    /// mode, TLV 237 when MT 2 is enabled — see `lsp_generate`.
    pub networks_v6: BTreeSet<Ipv6Net>,

    /// Per-AFI redistribution configuration. Populated by the
    /// `/router/isis/afi-safi/redistribute/<source>...` callbacks; one
    /// entry per (AFI, source) pair, holding the modifiers (policy,
    /// metric, level, metric-type, optional OSPF source-match).
    /// `lsp_generate` reads it with the routes the RIB delivered.
    pub redistribute: BTreeMap<(IsisRedistAfi, IsisRedistSource), IsisRedistribute>,

    /// Authentication for L1 self-originated LSPs and L1 SNPs
    /// (ISO 10589 §9.5 / RFC 5304 / RFC 5310). Active iff
    /// `password.is_some()`.
    pub area_password: IsisAuthConfig,

    /// Authentication for L2 self-originated LSPs and L2 SNPs.
    /// Same shape and lifecycle as `area_password`.
    pub domain_password: IsisAuthConfig,

    /// RFC 5306 Graceful Restart helper-side enable
    /// (`/router/isis/graceful-restart/helper-enabled`). Defaults to
    /// true — helper behavior is transparent to peers that don't
    /// speak GR and lossless to peers that do, so out-of-the-box on
    /// matches FRR / IOS. When false, the IIH receive path treats
    /// every Restart TLV as ignorable: hold timer always refreshes,
    /// no RA in outbound IIH, no §3.2(b) CSNP kick. Observation
    /// still feeds `show isis graceful-restart` so operators can see
    /// what the peer sent.
    pub gr_helper_enabled: bool,

    /// RFC 5306 Graceful Restart restarter-side enable
    /// (`/router/isis/graceful-restart/restarter-enabled`). Defaults
    /// to **false** — advertising restarter capability without
    /// wiring the exit path would tear down routes on every restart
    /// while still claiming GR to peers. Gates
    /// `clear isis graceful-restart begin` and the IIH+RR
    /// origination.
    pub gr_restarter_enabled: bool,
}

/// AFI key for the redistribute map. Mirrors the
/// `enum { ipv4; ipv6; }` in YANG. Kept local to `config.rs` so the
/// existing `link::Afi` (which lacks the trait derives we need for
/// `BTreeMap` keys) stays untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IsisRedistAfi {
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IsisRedistSource {
    Connected,
    Static,
    Bgp,
    Ospf,
    /// The routes of a DHCP lease, whichever program's client has it.
    Dhcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsisRedistLevel {
    L1,
    L2,
    L1L2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsisRedistMetricType {
    Internal,
    External,
    RibAsInternal,
    RibAsExternal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IsisRedistOspfMatch {
    Internal,
    External,
    NssaExternal,
}

#[derive(Debug, Default, Clone)]
pub struct IsisRedistribute {
    /// The RIB was asked for the routes of the source. Not so for a row a
    /// leaf made ahead of its container.
    pub subscribed: bool,
    /// The policy the routes are run through, by name, and its definition
    /// once the policy task has answered. A name without a definition
    /// denies every route.
    pub policy: Option<String>,
    pub policy_list: Option<crate::policy::PolicyList>,
    pub metric: Option<u32>,
    pub level: Option<IsisRedistLevel>,
    pub metric_type: Option<IsisRedistMetricType>,
    /// Populated only when source == Ospf. Empty set means "no filter".
    pub ospf_match: BTreeSet<IsisRedistOspfMatch>,
}

impl IsisRedistribute {
    /// The metric to advertise `prefix` with, `metric` unless the policy
    /// sets another; `None` when the policy denies the prefix.
    pub fn policy_metric(&self, prefix: ipnet::IpNet, metric: u32) -> Option<u32> {
        if self.policy.is_none() {
            return Some(metric);
        }
        crate::policy::redist_policy_eval(self.policy_list.as_ref()?, prefix, metric)
    }
}

/// IS-IS Authentication algorithm selector. Maps to the TLV-10
/// Authentication Type byte (1 / 54 / 3) plus, for generic-crypto,
/// a digest-length selector that drives both the wire format
/// (RFC 5310 §3.1) and the HMAC primitive (sha1 / sha2 family).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, EnumString, Display)]
pub enum IsisAuthType {
    #[default]
    #[strum(serialize = "text")]
    Text,
    #[strum(serialize = "md5")]
    Md5,
    #[strum(serialize = "hmac-sha-1")]
    HmacSha1,
    #[strum(serialize = "hmac-sha-256")]
    HmacSha256,
    #[strum(serialize = "hmac-sha-384")]
    HmacSha384,
    #[strum(serialize = "hmac-sha-512")]
    HmacSha512,
}

impl IsisAuthType {
    /// True for the RFC 5310 algorithms — the wire shape carries a
    /// 2-byte Key ID prefix between Auth-Type and the digest, and
    /// the HMAC is computed over the PDU with the digest area
    /// filled with Apad (not zero, as RFC 5304 specifies for MD5).
    pub fn is_generic_crypto(self) -> bool {
        matches!(
            self,
            Self::HmacSha1 | Self::HmacSha256 | Self::HmacSha384 | Self::HmacSha512
        )
    }

    /// Length of the HMAC digest in octets, per RFC 5310 §3.1.
    /// `Text` and `Md5` aren't generic-crypto, so they return 0 /
    /// the MD5 digest size respectively — callers normally check
    /// `is_generic_crypto` first.
    pub fn digest_len(self) -> usize {
        use isis_packet::*;
        match self {
            Self::Text => 0,
            Self::Md5 => ISIS_AUTH_HMAC_MD5_LEN,
            Self::HmacSha1 => ISIS_AUTH_HMAC_SHA1_LEN,
            Self::HmacSha256 => ISIS_AUTH_HMAC_SHA256_LEN,
            Self::HmacSha384 => ISIS_AUTH_HMAC_SHA384_LEN,
            Self::HmacSha512 => ISIS_AUTH_HMAC_SHA512_LEN,
        }
    }
}

/// Shared shape for all three IS-IS auth scopes: instance-level
/// area-password (L1 LSPs+SNPs), domain-password (L2 LSPs+SNPs), and
/// per-interface hello-authentication (IIH/CSNP/PSNP). A scope is
/// active iff `password.is_some()` — the YANG layer makes `password`
/// mandatory inside the (presence) container, so an active scope
/// always has a key.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IsisAuthConfig {
    pub password: Option<String>,
    pub auth_type: IsisAuthType,
    /// RFC 5310 §3.1 Key Identifier — emitted on the wire as the
    /// 2-byte prefix on the TLV-10 value for the generic-crypto
    /// auth-types. Ignored for `Text` and `Md5`. YANG default is 1.
    pub key_id: u16,
    /// RFC 5304 §1 rollover hatch: sign on send, accept-any on
    /// receive. Used to drain peers from no-auth → auth without
    /// breaking adjacencies mid-rollout.
    pub send_only: bool,
    /// Name of a key-chain under `/key-chains/key-chain <name>`.
    /// Only consulted when `password` is unset (inline cleartext
    /// wins so simple-password operators don't accidentally pick
    /// up chain-resolved bytes on the wire). The chain's active
    /// key supplies the on-wire `(auth_type, key_id, material)`
    /// at sign / verify time.
    pub key_chain: Option<String>,
}

impl IsisAuthConfig {
    /// YANG default for the `key-id` leaf when no value has been set
    /// (or when the auth-type doesn't carry one on the wire).
    pub const DEFAULT_KEY_ID: u16 = 1;

    /// Effective Key ID — `key_id` if non-zero (operator-set), else
    /// the YANG default. Callers should use this when stamping or
    /// matching the wire value.
    pub fn effective_key_id(&self) -> u16 {
        if self.key_id == 0 {
            Self::DEFAULT_KEY_ID
        } else {
            self.key_id
        }
    }
}

impl Default for IsisConfig {
    // Manual rather than derived because `gr_helper_enabled` defaults
    // to `true` (matches the YANG default for
    // `/router/isis/graceful-restart/helper-enabled` and FRR's
    // out-of-the-box behavior). Every other field still takes
    // `Default::default()` so adding a new field here is the same
    // boilerplate as adding it to the derive.
    fn default() -> Self {
        Self {
            bfd: Default::default(),
            net: Default::default(),
            hostname: Default::default(),
            system_hostname: Default::default(),
            is_type: Default::default(),
            metric_style: Default::default(),
            area_proxy: false,
            area_proxy_sys_id: Default::default(),
            area_proxy_priority: Default::default(),
            area_proxy_hostname: Default::default(),
            area_proxy_area_sid_prefix: Default::default(),
            area_proxy_area_sid_index: Default::default(),
            refresh_time: Default::default(),
            hold_time: Default::default(),
            min_lsp_arrival_time: Default::default(),
            spf_initial_wait: Default::default(),
            spf_secondary_wait: Default::default(),
            spf_maximum_wait: Default::default(),
            lsp_gen_initial_wait: Default::default(),
            lsp_gen_secondary_wait: Default::default(),
            lsp_gen_maximum_wait: Default::default(),
            lsp_mtu_size: Default::default(),
            lsp_mtu: Default::default(),
            te_router_id: Default::default(),
            rib_router_id: Default::default(),
            enable: Default::default(),
            distribute: Default::default(),
            sr_mpls_enabled: Default::default(),
            sr_no_local_prefix_sid: false,
            sr_srv6_enabled: Default::default(),
            sr_srv6_locator: Default::default(),
            sr_srv6_flex_algo_locators: Default::default(),
            ti_lfa_enabled: Default::default(),
            microloop_avoidance_enabled: false,
            microloop_rib_update_delay_ms: 5000,
            fast_reroute_backup_as_primary: Default::default(),
            ti_lfa_compute_mode: Default::default(),
            // Matches the YANG `default 8` on the sharding `shards` leaf.
            ti_lfa_compute_shards: 8,
            egress_protections: Default::default(),
            egress_protection_holddown: None,
            mt_enabled: Default::default(),
            mt_topologies: Default::default(),
            networks_v4: Default::default(),
            networks_v6: Default::default(),
            redistribute: Default::default(),
            area_password: Default::default(),
            domain_password: Default::default(),
            gr_helper_enabled: true,
            gr_restarter_enabled: false,
        }
    }
}

impl IsisConfig {
    /// Whether IPv6 is routed in MT 2 (IPv6 unicast).
    pub fn mt2_enabled(&self) -> bool {
        self.mt_enabled && self.mt_topologies.contains(&MtId::Ipv6Unicast)
    }

    const DEFAULT_REFRESH_TIME: u16 = 15 * 60;
    const DEFAULT_HOLD_TIME: u16 = 1200;
    // IOS-XR-style SPF exponential-backoff defaults (in milliseconds).
    const DEFAULT_SPF_INITIAL_WAIT_MS: u32 = 50;
    const DEFAULT_SPF_SECONDARY_WAIT_MS: u32 = 200;
    const DEFAULT_SPF_MAXIMUM_WAIT_MS: u32 = 5000;
    // LSP-generation exponential-backoff defaults (milliseconds): IOS
    // XR's `lsp-gen-interval`, 50 / 200 / 5000, the same as its and our
    // `spf-interval`. The second LSP of a burst waits 200 ms, and the
    // waits double from there up to five seconds. Releases up to v26.12.2
    // had classic IOS's 5000 ms secondary wait, which kept the routes
    // that wait on our own LSP five seconds behind its SPF.
    const DEFAULT_LSP_GEN_INITIAL_WAIT_MS: u32 = 50;
    const DEFAULT_LSP_GEN_SECONDARY_WAIT_MS: u32 = 200;
    const DEFAULT_LSP_GEN_MAXIMUM_WAIT_MS: u32 = 5000;
    /// ISO 10589 §7.2.5.1: the originatingLSPBufferSize every IS-IS
    /// implementation is required to accept. Larger values are valid
    /// on links where every peer agrees, but 1492 is the safe default.
    pub const DEFAULT_LSP_MTU_SIZE: u16 = 1492;
    /// Default transmit-side LSP MTU. 1497 fits a standard 1500-byte
    /// Ethernet frame, so the over-MTU drop check stays inert on normal
    /// links; operators raise it on jumbo-frame domains.
    pub const DEFAULT_LSP_MTU: u16 = 1497;

    /// RFC 9667 leaves the Area Leader priority default unspecified;
    /// 64 mirrors the IS-IS DIS priority default.
    const DEFAULT_AREA_PROXY_PRIORITY: u8 = 64;

    pub fn is_type(&self) -> IsLevel {
        self.is_type.unwrap_or(IsLevel::L1L2)
    }

    pub fn metric_style(&self) -> MetricStyle {
        self.metric_style.unwrap_or_default()
    }

    pub fn area_proxy_priority(&self) -> u8 {
        self.area_proxy_priority
            .unwrap_or(Self::DEFAULT_AREA_PROXY_PRIORITY)
    }

    /// Area Leader candidacy (RFC 9667): participation plus a
    /// configured proxy-system-id — a candidate must be able to
    /// originate the Proxy LSP if it wins.
    pub fn area_proxy_candidate(&self) -> bool {
        self.area_proxy && self.area_proxy_sys_id.is_some()
    }

    /// Combine the selected `compute-mode` and the shard count into the
    /// scheduler-facing [`spf::TilfaComputeMode`], snapshotted into
    /// `SpfInput` at graph-build time (the count only matters for
    /// sharding).
    pub fn tilfa_compute_mode(&self) -> spf::TilfaComputeMode {
        self.ti_lfa_compute_mode
            .with_shards(self.ti_lfa_compute_shards)
    }

    /// Resolve the hostname to advertise in TLV 137. `router isis
    /// hostname` wins, then `system hostname`, the router's name for
    /// everything that has none of its own; otherwise we fall back to
    /// the OS hostname. If none is available we return None and the
    /// caller should skip emitting the hostname TLV (RFC 5301 leaves the
    /// TLV optional).
    pub fn hostname(&self) -> Option<String> {
        if let Some(name) = self.hostname.as_ref().or(self.system_hostname.as_ref()) {
            return Some(name.clone());
        }
        hostname::get()
            .ok()
            .and_then(|s| s.into_string().ok())
            .filter(|s| !s.is_empty())
    }

    pub fn refresh_time(&self) -> u16 {
        self.refresh_time.unwrap_or(Self::DEFAULT_REFRESH_TIME)
    }

    pub fn hold_time(&self) -> u16 {
        self.hold_time.unwrap_or(Self::DEFAULT_HOLD_TIME)
    }

    /// The least time, in milliseconds, between two versions of one LSP
    /// that are both taken from a neighbour, when one is configured.
    ///
    /// There is none by default. A router whose LSP has just been sent
    /// to a new neighbour builds the version that lists that neighbour
    /// `lsp-gen-interval initial-wait` later, 50 ms by default, and a
    /// window longer than that drops it. IOS XR, the one implementation
    /// with such a limit for IS-IS (`min-lsp-arrivaltime`), leaves it off
    /// until it is configured.
    pub fn min_lsp_arrival_time(&self) -> Option<u32> {
        self.min_lsp_arrival_time
    }

    pub fn spf_initial_wait(&self) -> u32 {
        self.spf_initial_wait
            .unwrap_or(Self::DEFAULT_SPF_INITIAL_WAIT_MS)
    }

    pub fn spf_secondary_wait(&self) -> u32 {
        self.spf_secondary_wait
            .unwrap_or(Self::DEFAULT_SPF_SECONDARY_WAIT_MS)
    }

    pub fn spf_maximum_wait(&self) -> u32 {
        self.spf_maximum_wait
            .unwrap_or(Self::DEFAULT_SPF_MAXIMUM_WAIT_MS)
    }

    pub fn lsp_gen_initial_wait(&self) -> u32 {
        self.lsp_gen_initial_wait
            .unwrap_or(Self::DEFAULT_LSP_GEN_INITIAL_WAIT_MS)
    }

    pub fn lsp_gen_secondary_wait(&self) -> u32 {
        self.lsp_gen_secondary_wait
            .unwrap_or(Self::DEFAULT_LSP_GEN_SECONDARY_WAIT_MS)
    }

    pub fn lsp_gen_maximum_wait(&self) -> u32 {
        self.lsp_gen_maximum_wait
            .unwrap_or(Self::DEFAULT_LSP_GEN_MAXIMUM_WAIT_MS)
    }

    pub fn lsp_mtu_size(&self) -> u16 {
        self.lsp_mtu_size.unwrap_or(Self::DEFAULT_LSP_MTU_SIZE)
    }

    pub fn lsp_mtu(&self) -> u16 {
        self.lsp_mtu.unwrap_or(Self::DEFAULT_LSP_MTU)
    }

    /// True when either SR dataplane is enabled. Used to gate emission
    /// of the TE Router ID TLV (it's only meaningful in an SR domain).
    pub fn sr_enabled(&self) -> bool {
        self.sr_mpls_enabled || self.sr_srv6_enabled
    }
}

fn config_net(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let nsap = args.string()?.parse::<Nsap>().unwrap();

    let prev = isis.config.net.sys_id();
    if op.is_set() {
        isis.lsp_map.get_mut(&Level::L1).get_sys(&nsap.sys_id());
        isis.lsp_map.get_mut(&Level::L2).get_sys(&nsap.sys_id());
        isis.config.net = nsap;
    } else {
        isis.config.net = Nsap::default();
    }

    // No identity, no wire: `hello_send` stays silent while the sys-id
    // is empty (pre-NET), and an already-armed hello timer only fires
    // into that gate. When the identity lands (or changes), kick an
    // immediate Hello on every enabled circuit so peers learn the real
    // system-id without waiting out a hello interval. Deliberately not
    // `kick_hello_all_links`: that helper covers every kernel link, and
    // `hello_originate` would arm periodic timers on circuits that are
    // not IS-IS-enabled. A NET delete sends nothing — the gate goes
    // silent and peers age the adjacency out via their hold timers.
    let curr = isis.config.net.sys_id();
    if curr != prev && !curr.is_empty() {
        for (ifindex, link) in isis.links.iter() {
            if link.config.enabled() {
                let _ = isis.tx.send(Message::Ifsm(
                    super::ifsm::IfsmEvent::HelloOriginate,
                    *ifindex,
                    None,
                ));
            }
        }
    }

    Some(())
}

/// `/router/isis/metric-style` — which reachability TLVs this router
/// sends and computes from.
///
/// A change is a change of what this router says and of what it reads:
/// its router LSPs and the pseudonode LSPs of the LANs it is the DIS of
/// are built again, every router's IPv4 prefixes are read again from the
/// LSPs already here, and SPF runs on the neighbours the new style reads.
///
/// That SPF is the one the new router LSP asks for when it is installed.
/// None is asked for here: it would run inside the commit, on a router LSP
/// that does not list our neighbours in the TLVs the new style reads, and
/// give up every route.
fn config_metric_style(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let prev = isis.config.metric_style();
    if op.is_set() {
        let style = args.string()?.parse::<MetricStyle>().ok()?;
        isis.config.metric_style = Some(style);
    } else {
        isis.config.metric_style = None;
    }
    if isis.config.metric_style() == prev {
        return Some(());
    }

    for level in [Level::L1, Level::L2] {
        super::lsdb::rebuild_reach_v4(&mut isis.top(), level);
        if !has_level(isis.config.is_type(), level) {
            continue;
        }
        originate_own_lsps(isis, level);
    }
    Some(())
}

/// Have the router LSP of `level` built again, and the pseudonode LSPs of
/// the LANs this router is the DIS of.
pub(super) fn originate_own_lsps(isis: &Isis, level: Level) {
    let _ = isis.tx.send(Message::LspOriginate(level, None));
    for (_, link) in isis.links.iter() {
        if *link.state.dis_status.get(&level) == link::DisStatus::Myself
            && let Some((neighbor_id, _)) = link.state.adj.get(&level)
        {
            let _ = isis
                .tx
                .send(Message::DisOriginate(level, *neighbor_id, None));
        }
    }
}

fn config_is_type(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let prev = isis.config.is_type();
    if op.is_set() {
        let is_type = args.string()?.parse::<IsLevel>().ok()?;
        isis.config.is_type = Some(is_type);
    } else {
        isis.config.is_type = None;
    }
    let curr = isis.config.is_type();
    if prev == curr {
        return Some(());
    }

    // Re-derive each circuit's operational level from the new instance
    // is-type and bring its per-level Hello timers in line. `set_level`
    // only flips a field; the Hello timer is armed per level at
    // `ifsm::start`, so a circuit that newly gains a level must arm that
    // level's timer (otherwise its Hellos never start and the adjacency
    // can't form — most visibly on a broadcast circuit, where each level
    // has its own Hello PDU), and one that loses a level must drop it.
    //
    // We deliberately leave the LSDB `adj` entry of a lost level intact:
    // the self-LSP purge below has to flood over that adjacency before it
    // ages out, and the receive-side `has_level` gate (see `packet.rs`)
    // retires the now-mismatched adjacency on its own hold timer.
    let ifindexes: Vec<u32> = isis.links.iter().map(|(ifindex, _)| *ifindex).collect();
    for ifindex in ifindexes {
        let Some(mut top) = isis.link_top(ifindex) else {
            continue;
        };
        let old_level = top.state.level();
        let new_level = link::config_level_common(curr, top.config.circuit_type());
        top.state.set_level(new_level);
        for level in [Level::L1, Level::L2] {
            match (has_level(old_level, level), has_level(new_level, level)) {
                (false, true) => super::ifsm::hello_originate(&mut top, level),
                (true, false) => {
                    *top.timer.hello.get_mut(&level) = None;
                    *top.state.hello.get_mut(&level) = None;
                }
                _ => {}
            }
        }
    }

    // The set of levels this instance participates in just changed, so
    // the self-originated LSP set has to follow:
    //
    //  * A level we now participate in but didn't before (e.g. promoting
    //    level-2-only -> level-1-2 gains L1) must originate a self-LSP.
    //    No other trigger fires on its own — adjacencies don't form until
    //    the circuit starts emitting that level's Hellos — so without this
    //    the new level's LSDB would hold no self-LSP at all.
    //
    //    The same goes for the pseudonode LSP of a LAN this router is
    //    still the designated router of at that level. It is one when
    //    the level was away for less than the hold time: the adjacencies
    //    were kept (see above), no election ran, and an election is the
    //    only other thing that asks for that LSP. Its purge went out
    //    when the level was lost, so the level would have no path across
    //    the LAN.
    //
    //  * A level we no longer participate in (e.g. demoting level-1-2 ->
    //    level-2-only drops L1) must purge our self-originated LSP(s)
    //    (router fragments and any pseudonode LSPs we own) so peers in
    //    that level flush them promptly rather than holding stale
    //    reachability until MaxAge expires.
    let self_sys = isis.config.net.sys_id();
    for level in [Level::L1, Level::L2] {
        let was = has_level(prev, level);
        let now = has_level(curr, level);
        if now && !was {
            let _ = isis.tx.send(Message::LspOriginate(level, None));
            for (_, link) in isis.links.iter() {
                if *link.state.dis_status.get(&level) == link::DisStatus::Myself
                    && let Some((neighbor_id, _)) = link.state.adj.get(&level)
                {
                    let _ = isis
                        .tx
                        .send(Message::DisOriginate(level, *neighbor_id, None));
                }
            }
        } else if was && !now {
            let purge_ids: Vec<IsisLspId> = isis
                .lsdb
                .get(&level)
                .iter()
                .filter(|(id, lsa)| lsa.originated && id.sys_id() == self_sys)
                .map(|(id, _)| *id)
                .collect();
            for lsp_id in purge_ids {
                let _ = isis.tx.send(Message::LspPurge(level, lsp_id));
            }
        }
    }

    Some(())
}

fn config_hostname(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let hostname = args.string()?;

    if op == ConfigOp::Set {
        isis.config.hostname = Some(hostname);
    } else {
        isis.config.hostname = None;
    }
    hostname_refresh(isis);

    Some(())
}

/// The hostname to advertise may have changed: `router isis hostname`,
/// `system hostname`, or the OS name under both. Re-originate the self LSP
/// at each level whose LSP carries another name (or none), so that the new
/// one propagates without waiting for the refresh timer. Levels with no
/// self LSP yet are still pre-NET — origination will pick the new value
/// naturally on first emission.
///
/// The comparison is with what the LSP was built with, not with what the
/// config resolved to a moment ago: the OS name is read when it is asked
/// for, so a renamed system resolves to the new name before and after.
pub(super) fn hostname_refresh(isis: &mut Isis) {
    let wanted = isis.config.hostname();
    let sys_id = isis.config.net.sys_id();
    let key = IsisLspId::new(sys_id, 0, 0);
    for level in [Level::L1, Level::L2] {
        if isis.lsdb.get(&level).get(&key).is_none() {
            continue;
        }
        let advertised = isis
            .hostname
            .get(&level)
            .get(&sys_id)
            .map(|(name, _)| name.as_str());
        if advertised != wanted.as_deref() {
            let _ = isis.tx.send(Message::LspOriginate(level, None));
        }
    }
}

/// Shared tail of the three area-proxy callbacks: recompute the
/// election/readiness state from the new config, then re-originate the
/// self LSP at any level that has one — the Area Leader sub-TLV (L1)
/// and the Area Proxy TLV (L2) both live in fragment 0.
fn area_proxy_config_changed(isis: &mut Isis) -> Option<()> {
    super::area_proxy::refresh(isis);
    let key = IsisLspId::new(isis.config.net.sys_id(), 0, 0);
    for level in [Level::L1, Level::L2] {
        if isis.lsdb.get(&level).get(&key).is_some() {
            let _ = isis.tx.send(Message::LspOriginate(level, None));
        }
    }
    Some(())
}

/// `/router/isis/area-proxy` — presence container enabling RFC 9666
/// Area Proxy participation.
fn config_area_proxy(isis: &mut Isis, _args: Args, op: ConfigOp) -> Option<()> {
    isis.config.area_proxy = op.is_set();
    area_proxy_config_changed(isis)
}

fn config_area_proxy_sys_id(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let sys_id = args.string()?;
    isis.config.area_proxy_sys_id = if op == ConfigOp::Set {
        Some(isis_packet::IsisSysId::from_str(&sys_id).ok()?)
    } else {
        None
    };
    area_proxy_config_changed(isis)
}

fn config_area_proxy_priority(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let priority = args.u8()?;
    isis.config.area_proxy_priority = if op == ConfigOp::Set {
        Some(priority)
    } else {
        None
    };
    area_proxy_config_changed(isis)
}

fn config_area_proxy_hostname(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let hostname = args.string()?;
    isis.config.area_proxy_hostname = if op == ConfigOp::Set {
        Some(hostname)
    } else {
        None
    };
    area_proxy_config_changed(isis)
}

fn config_area_proxy_area_sid_prefix(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let prefix = args.v4net()?;
    isis.config.area_proxy_area_sid_prefix = if op == ConfigOp::Set {
        Some(prefix)
    } else {
        None
    };
    area_proxy_config_changed(isis)
}

fn config_area_proxy_area_sid_index(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let index = args.u32()?;
    isis.config.area_proxy_area_sid_index = if op == ConfigOp::Set {
        Some(index)
    } else {
        None
    };
    area_proxy_config_changed(isis)
}

/// Reset an IsisAuthConfig to its YANG-default state. Used by the
/// presence-container delete callbacks when the whole auth scope is
/// removed, so we don't leave stale auth-type / key-id / send-only
/// behind a vanished password.
pub fn auth_reset(cfg: &mut IsisAuthConfig) {
    cfg.password = None;
    cfg.auth_type = IsisAuthType::default();
    cfg.key_id = 0;
    cfg.send_only = false;
    cfg.key_chain = None;
}

pub fn auth_set_key_id(cfg: &mut IsisAuthConfig, args: &mut Args, op: ConfigOp) -> Option<()> {
    cfg.key_id = if op.is_set() { args.u16()? } else { 0 };
    Some(())
}

pub fn auth_set_password(cfg: &mut IsisAuthConfig, args: &mut Args, op: ConfigOp) -> Option<()> {
    let pw = args.string()?;
    cfg.password = op.is_set().then_some(pw);
    Some(())
}

pub fn auth_set_type(cfg: &mut IsisAuthConfig, args: &mut Args, op: ConfigOp) -> Option<()> {
    if op.is_set() {
        cfg.auth_type = IsisAuthType::from_str(&args.string()?).ok()?;
    } else {
        cfg.auth_type = IsisAuthType::default();
    }
    Some(())
}

pub fn auth_set_send_only(cfg: &mut IsisAuthConfig, args: &mut Args, op: ConfigOp) -> Option<()> {
    cfg.send_only = op.is_set() && args.boolean()?;
    Some(())
}

/// Send Unregister(prior) + Register(new) against the policy actor
/// when the configured chain name for an IsisAuthConfig scope changes.
/// Mirrors BGP's `policy_attach_msgs`. Always-Unregister-before-
/// Register avoids the watcher-leak that would otherwise occur on a
/// rename.
///
/// `proto` is the instance's proto label: the policy actor answers the
/// client that has the name, and the instance of a VRF is not "isis".
pub(crate) fn auth_key_chain_attach_msgs(
    policy_tx: &tokio::sync::mpsc::UnboundedSender<crate::policy::Message>,
    proto: &str,
    ident: usize,
    scope: crate::policy::KeyChainScope,
    prior: Option<String>,
    new: Option<String>,
) {
    if prior == new {
        return;
    }
    let policy_type = crate::policy::PolicyType::KeyChain(scope);
    if let Some(prior_name) = prior {
        let _ = policy_tx.send(crate::policy::Message::Unregister {
            proto: proto.to_string(),
            name: prior_name,
            ident,
            policy_type,
        });
    }
    if let Some(new_name) = new {
        let _ = policy_tx.send(crate::policy::Message::Register {
            proto: proto.to_string(),
            name: new_name,
            ident,
            policy_type,
        });
    }
}

/// Mutate `cfg.key_chain` and fire the matching Register / Unregister
/// against `policy_tx`. The area/domain scopes use the constant
/// `ident` (only one chain ever attaches per scope on a given IS-IS
/// instance); the per-interface scope passes the link's ifindex.
pub(crate) fn auth_set_key_chain(
    cfg: &mut IsisAuthConfig,
    args: &mut Args,
    op: ConfigOp,
    policy_tx: &tokio::sync::mpsc::UnboundedSender<crate::policy::Message>,
    proto: &str,
    ident: usize,
    scope: crate::policy::KeyChainScope,
) -> Option<()> {
    let prior = cfg.key_chain.clone();
    let new = if op.is_set() {
        Some(args.string()?)
    } else {
        None
    };
    cfg.key_chain = new.clone();
    auth_key_chain_attach_msgs(policy_tx, proto, ident, scope, prior, new);
    Some(())
}

fn config_area_password(isis: &mut Isis, _args: Args, op: ConfigOp) -> Option<()> {
    if !op.is_set() {
        auth_reset(&mut isis.config.area_password);
    }
    Some(())
}

fn config_area_password_password(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    auth_set_password(&mut isis.config.area_password, &mut args, op)
}

fn config_area_password_auth_type(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    auth_set_type(&mut isis.config.area_password, &mut args, op)
}

fn config_area_password_key_id(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    auth_set_key_id(&mut isis.config.area_password, &mut args, op)
}

fn config_area_password_send_only(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    auth_set_send_only(&mut isis.config.area_password, &mut args, op)
}

fn config_area_password_key_chain(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    auth_set_key_chain(
        &mut isis.config.area_password,
        &mut args,
        op,
        &isis.policy_tx,
        &isis.proto_label,
        0,
        crate::policy::KeyChainScope::IsisAreaPw,
    )
}

fn config_domain_password(isis: &mut Isis, _args: Args, op: ConfigOp) -> Option<()> {
    if !op.is_set() {
        auth_reset(&mut isis.config.domain_password);
    }
    Some(())
}

fn config_domain_password_password(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    auth_set_password(&mut isis.config.domain_password, &mut args, op)
}

fn config_domain_password_auth_type(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    auth_set_type(&mut isis.config.domain_password, &mut args, op)
}

fn config_domain_password_key_id(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    auth_set_key_id(&mut isis.config.domain_password, &mut args, op)
}

fn config_domain_password_key_chain(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    auth_set_key_chain(
        &mut isis.config.domain_password,
        &mut args,
        op,
        &isis.policy_tx,
        &isis.proto_label,
        0,
        crate::policy::KeyChainScope::IsisDomainPw,
    )
}

fn config_domain_password_send_only(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    auth_set_send_only(&mut isis.config.domain_password, &mut args, op)
}

fn config_hold_time(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let hold_time = args.u16()?;

    if op == ConfigOp::Set {
        isis.config.hold_time = Some(hold_time);
    } else {
        isis.config.hold_time = None;
    }
    Some(())
}

fn config_lsp_refresh_interval(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let refresh_time = args.u16()?;

    if op == ConfigOp::Set {
        isis.config.refresh_time = Some(refresh_time);
    } else {
        isis.config.refresh_time = None;
    }
    Some(())
}

fn config_min_lsp_arrival_time(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let ms = args.u32()?;

    if op == ConfigOp::Set {
        isis.config.min_lsp_arrival_time = Some(ms);
    } else {
        isis.config.min_lsp_arrival_time = None;
    }
    Some(())
}

fn config_spf_initial_wait(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let ms = args.u32()?;
    isis.config.spf_initial_wait = if op == ConfigOp::Set { Some(ms) } else { None };
    Some(())
}

fn config_spf_secondary_wait(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let ms = args.u32()?;
    isis.config.spf_secondary_wait = if op == ConfigOp::Set { Some(ms) } else { None };
    Some(())
}

fn config_spf_maximum_wait(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let ms = args.u32()?;
    isis.config.spf_maximum_wait = if op == ConfigOp::Set { Some(ms) } else { None };
    Some(())
}

fn config_lsp_gen_initial_wait(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let ms = args.u32()?;
    isis.config.lsp_gen_initial_wait = if op == ConfigOp::Set { Some(ms) } else { None };
    Some(())
}

fn config_lsp_gen_secondary_wait(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let ms = args.u32()?;
    isis.config.lsp_gen_secondary_wait = if op == ConfigOp::Set { Some(ms) } else { None };
    Some(())
}

fn config_lsp_gen_maximum_wait(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let ms = args.u32()?;
    isis.config.lsp_gen_maximum_wait = if op == ConfigOp::Set { Some(ms) } else { None };
    Some(())
}

fn config_lsp_mtu_size(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let size = args.u16()?;

    if op == ConfigOp::Set {
        isis.config.lsp_mtu_size = Some(size);
    } else {
        isis.config.lsp_mtu_size = None;
    }

    // Re-originate so the new buffer size lands in TLV 14 and (once
    // the packer is wired up) so the new fragment boundary takes
    // effect immediately rather than waiting for the next natural
    // origination trigger.
    for level in [Level::L1, Level::L2] {
        if has_level(isis.config.is_type(), level) {
            let _ = isis.tx.send(Message::LspOriginate(level, None));
        }
    }
    Some(())
}

/// `/router/isis/lsp-mtu` — the maximum LSP PDU size this router will
/// transmit on an interface. The flood (SRM) send path compares this
/// against each interface's MTU; an LSP that would exceed the link MTU
/// is dropped rather than emitted, since IS-IS PDUs are never
/// fragmented at the link layer. The check lives in
/// `flood::srm_advertise` and reads the value per send.
fn config_lsp_mtu(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let size = args.u16()?;
    isis.config.lsp_mtu = if op == ConfigOp::Set {
        Some(size)
    } else {
        None
    };

    // Re-originate so the new transmit cap takes effect on the existing
    // self-LSPs immediately. Lowering lsp-mtu back under an interface's
    // MTU must re-flood any LSP the over-MTU value had been dropping on
    // send (`flood::srm_advertise` clears the SRM flags on drop, so the
    // peer never sees those LSPs until origination re-marks them).
    // Without this trigger the recovery only happens at the next natural
    // origination (periodic refresh, minutes away). Raising lsp-mtu has
    // no harmful effect here — the regenerated LSP is simply dropped on
    // send again while the value exceeds the link MTU.
    for level in [Level::L1, Level::L2] {
        if has_level(isis.config.is_type(), level) {
            let _ = isis.tx.send(Message::LspOriginate(level, None));
        }
    }
    Some(())
}

// Set/cleared by the presence of the YANG container itself, not by any
// child leaf. libyang invokes the callback at the container path with no
// extra args when the container is committed (set) or removed (delete).
fn config_sr_mpls_enable(isis: &mut Isis, _args: Args, op: ConfigOp) -> Option<()> {
    isis.config.sr_mpls_enabled = op.is_set();
    // The adjacency-SID label pool is derived from the watched block's
    // SRLB and managed by `reconcile_local_pool`. On enable the pool
    // can only materialize once the RIB hands us a block snapshot via
    // `RibSrRx::Block` (handled inside `process_sr_rx`); on disable the
    // reconcile here drops the pool immediately.
    isis.reconcile_block_watch();
    isis.reconcile_local_pool();
    // Toggling SR-MPLS changes what we install in the MPLS LFIB, but
    // neither handler above schedules SPF. Recompute both levels so
    // `apply_spf_result` reconciles the per-level ILM — in particular,
    // disabling withdraws every adjacency-/prefix-SID entry (the self
    // Prefix-SID is already handled by `update_self_sid_ilm` at
    // CommitEnd, but the remote prefix-SID and adjacency-SID entries
    // are only reconciled on an SPF pass).
    let _ = isis.tx.send(Message::SpfCalc(Level::L1));
    let _ = isis.tx.send(Message::SpfCalc(Level::L2));
    Some(())
}

/// `/router/isis/segment-routing/mpls/no-local-prefix-sid` (type empty).
/// When present, suppresses installation of the local (self-originated)
/// Prefix-SID label into the MPLS LFIB; absent (default) installs it.
/// The install itself is recomputed on the next reconcile
/// (`update_self_sid_ilm`), which CommitEnd already drives, so no
/// explicit reconcile is needed here.
fn config_sr_no_local_prefix_sid(isis: &mut Isis, _args: Args, op: ConfigOp) -> Option<()> {
    isis.config.sr_no_local_prefix_sid = op.is_set();
    Some(())
}

fn config_sr_srv6_enable(isis: &mut Isis, _args: Args, op: ConfigOp) -> Option<()> {
    if op.is_set() {
        isis.config.sr_srv6_enabled = true;
    } else {
        isis.config.sr_srv6_enabled = false;
        isis.config.sr_srv6_locator = None;
    }
    isis.reconcile_locator_watch();
    Some(())
}

fn config_sr_srv6_locator(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    if op.is_set() {
        let name = args.string()?;
        isis.config.sr_srv6_locator = Some(name);
    } else {
        isis.config.sr_srv6_locator = None;
    }
    isis.reconcile_locator_watch();
    Some(())
}

// `/router/isis/segment-routing/srv6/flex-algo-locator[algo=N]/locator`
// — bind a /segment-routing/locator name to algorithm N for SRv6
// origination. `reconcile_locator_watch` folds the per-algo names into
// the SR-watch set (alongside the algo-0 `sr_srv6_locator`) and
// allocates the per-algo node (End) SID; the LSP emit turns each
// resolved entry into an SRv6 Locator TLV 27 with Algorithm=N
// (RFC 9352 §7.1).
fn config_sr_srv6_flex_algo_locator(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let algo = args.u8()?;
    if !(128..=255).contains(&algo) {
        return None;
    }
    if op.is_set() {
        let name = args.string()?;
        isis.config.sr_srv6_flex_algo_locators.insert(algo, name);
    } else {
        isis.config.sr_srv6_flex_algo_locators.remove(&algo);
    }
    // Subscribe to / drop the per-algo locator on the RIB SR channel and
    // (de)allocate its node SID. The resolved snapshot arrives on
    // `sr_rx` and re-originates the LSP carrying the per-algo Locator
    // TLV with Algorithm=N.
    isis.reconcile_locator_watch();
    Some(())
}

fn config_ti_lfa(isis: &mut Isis, _args: Args, op: ConfigOp) -> Option<()> {
    let prev = isis.config.ti_lfa_enabled;
    isis.config.ti_lfa_enabled = op.is_set();
    if isis.config.ti_lfa_enabled == prev {
        return Some(());
    }
    if !isis.config.ti_lfa_enabled {
        isis.microloop_abort_all();
    }
    // Re-originate the self LSP so the Adj-SID B-flag (RFC 8667 §2.2.1)
    // reflects the new state at LSP-generation time. has_level() inside
    // process_lsp_originate filters out the wrong level for
    // level-1-only / level-2-only instances, so sending both
    // unconditionally is safe.
    let _ = isis.tx.send(Message::LspOriginate(Level::L1, None));
    let _ = isis.tx.send(Message::LspOriginate(Level::L2, None));
    // Recompute SPF so the RIB picks up repair paths (on enable) or
    // drops them (on disable) for every prefix in this instance.
    let _ = isis.tx.send(Message::SpfCalc(Level::L1));
    let _ = isis.tx.send(Message::SpfCalc(Level::L2));
    Some(())
}

fn config_microloop_avoidance(isis: &mut Isis, _args: Args, op: ConfigOp) -> Option<()> {
    let enabled = op.is_set();
    if isis.config.microloop_avoidance_enabled == enabled {
        return Some(());
    }
    if !enabled {
        // Publish any pending desired snapshot before disabling the gate;
        // dropping the Timer alone would strand the old route cache.
        isis.microloop_abort_all();
    }
    isis.config.microloop_avoidance_enabled = enabled;
    Some(())
}

fn config_microloop_rib_update_delay(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let delay = if op.is_set() { args.u32()? } else { 5000 };
    if isis.config.microloop_rib_update_delay_ms == delay {
        return Some(());
    }
    // An active hold owns a fixed deadline. Treat changing its policy as
    // an operator abort, publish now, and apply the new delay next event.
    isis.microloop_abort_all();
    isis.config.microloop_rib_update_delay_ms = delay;
    Some(())
}

/// Re-run SPF on both levels iff the *effective* TI-LFA scheduling
/// mode (mode + shard count, [`IsisConfig::tilfa_compute_mode`])
/// changed from `prev`. Results are identical across modes, so nothing
/// advertised changes — no LSP re-origination; the SPF re-run only
/// makes the new schedule observable in `show isis spf` stats.
fn ti_lfa_recompute_if_changed(isis: &mut Isis, prev: spf::TilfaComputeMode) {
    if isis.config.tilfa_compute_mode() == prev {
        return;
    }
    let _ = isis.tx.send(Message::SpfCalc(Level::L1));
    let _ = isis.tx.send(Message::SpfCalc(Level::L2));
}

/// Set the payload-free `compute-mode` selector and re-run SPF on an
/// effective-mode change. Shared by the per-case callbacks below.
fn apply_ti_lfa_compute_mode(isis: &mut Isis, mode: TilfaComputeModeConfig) {
    let prev = isis.config.tilfa_compute_mode();
    isis.config.ti_lfa_compute_mode = mode;
    ti_lfa_recompute_if_changed(isis, prev);
}

/// Body shared by the `serial` / `conservative` / `aggressive`
/// `compute-mode` cases (each an empty leaf under the `mode` choice).
/// Setting the case selects `mode`; deleting it reverts to the default
/// mode — but only when *this* case is the active one. A case switch
/// commits as delete(old case) + set(new case) (the candidate store
/// auto-clears sibling choice cases, RFC 7950 §7.9.3), and the guard
/// makes the delete order-independent: arriving after the set, it is a
/// no-op rather than clobbering the newer selection.
fn config_ti_lfa_compute_mode_case(
    isis: &mut Isis,
    op: ConfigOp,
    mode: TilfaComputeModeConfig,
) -> Option<()> {
    if op.is_set() {
        apply_ti_lfa_compute_mode(isis, mode);
    } else if isis.config.ti_lfa_compute_mode == mode {
        apply_ti_lfa_compute_mode(isis, TilfaComputeModeConfig::default());
    }
    Some(())
}

/// `/router/isis/fast-reroute/ti-lfa/compute-mode/serial`.
fn config_ti_lfa_compute_mode_serial(isis: &mut Isis, _args: Args, op: ConfigOp) -> Option<()> {
    config_ti_lfa_compute_mode_case(isis, op, TilfaComputeModeConfig::Serial)
}

/// `/router/isis/fast-reroute/ti-lfa/compute-mode/conservative`.
fn config_ti_lfa_compute_mode_conservative(
    isis: &mut Isis,
    _args: Args,
    op: ConfigOp,
) -> Option<()> {
    config_ti_lfa_compute_mode_case(isis, op, TilfaComputeModeConfig::Conservative)
}

/// `/router/isis/fast-reroute/ti-lfa/compute-mode/aggressive`.
fn config_ti_lfa_compute_mode_aggressive(isis: &mut Isis, _args: Args, op: ConfigOp) -> Option<()> {
    config_ti_lfa_compute_mode_case(isis, op, TilfaComputeModeConfig::Aggressive)
}

/// `/router/isis/fast-reroute/ti-lfa/compute-mode/sharding` — the
/// presence container for the sharding case. Bare `sharding` selects
/// the mode with the default shard count; the `shards` child overrides
/// the count. Deleting the container drops the whole sharding subtree,
/// so reset the count here too (regardless of whether the child
/// `shards` delete also fires) and revert the mode when sharding is the
/// active case.
fn config_ti_lfa_compute_mode_sharding(isis: &mut Isis, _args: Args, op: ConfigOp) -> Option<()> {
    if op.is_set() {
        apply_ti_lfa_compute_mode(isis, TilfaComputeModeConfig::Sharding);
    } else {
        let prev = isis.config.tilfa_compute_mode();
        // Matches the YANG `default 8` on the `shards` leaf.
        isis.config.ti_lfa_compute_shards = 8;
        if isis.config.ti_lfa_compute_mode == TilfaComputeModeConfig::Sharding {
            isis.config.ti_lfa_compute_mode = TilfaComputeModeConfig::default();
        }
        ti_lfa_recompute_if_changed(isis, prev);
    }
    Some(())
}

/// `/router/isis/fast-reroute/ti-lfa/compute-mode/sharding/shards`.
/// Upper bound on TI-LFA parallelism; consulted only when sharding is
/// the active mode (the effective-mode comparison keeps the SPF re-run
/// suppressed otherwise). A bare-`sharding` reset of the count lands on
/// the YANG default 8.
fn config_ti_lfa_compute_shards(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let prev = isis.config.tilfa_compute_mode();
    isis.config.ti_lfa_compute_shards = if op.is_set() { args.u16()? } else { 8 };
    ti_lfa_recompute_if_changed(isis, prev);
    Some(())
}

fn config_fast_reroute_backup_as_primary(isis: &mut Isis, _args: Args, op: ConfigOp) -> Option<()> {
    let prev = isis.config.fast_reroute_backup_as_primary;
    isis.config.fast_reroute_backup_as_primary = op.is_set();
    if isis.config.fast_reroute_backup_as_primary == prev {
        return Some(());
    }
    if isis.config.fast_reroute_backup_as_primary {
        isis.microloop_abort_all();
    }
    // Re-run SPF so the RIB rebuilds with the inverted primary/backup
    // metric ordering. No LSP re-origination needed — the swap is a
    // local install-side decision and doesn't change anything we
    // advertise.
    let _ = isis.tx.send(Message::SpfCalc(Level::L1));
    let _ = isis.tx.send(Message::SpfCalc(Level::L2));
    Some(())
}

/// `/router/isis/graceful-restart/helper-enabled`. Gates the
/// helper-mode behavior wired in Phases 3a/3b: hold-timer-refresh
/// suppression on retransmitted RR, RA reply in outbound IIH, and the
/// §3.2(b) CSNP+SRM kick. On disable, the IIH receive path keeps
/// observing Restart TLVs for `show isis graceful-restart` so the
/// signaling stays diagnosable, but no adjacency-state side effect
/// occurs.
fn config_gr_helper_enabled(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let value = if op.is_set() { args.boolean()? } else { true };
    isis.config.gr_helper_enabled = value;
    Some(())
}

/// `/router/isis/graceful-restart/restarter-enabled`. Gates
/// `clear isis graceful-restart begin` and the IIH+RR origination.
/// On disable while restarting, the restart state is cleared and
/// the next periodic Hello goes out with RR=0 (same effect as
/// `clear isis graceful-restart abort`).
fn config_gr_restarter_enabled(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let value = if op.is_set() { args.boolean()? } else { false };
    if !value && isis.restarting.is_some() {
        // Toggling the knob off mid-restart unwinds the staging.
        isis.restarting = None;
    }
    isis.config.gr_restarter_enabled = value;
    Some(())
}

// Single-leaf callback. The YANG narrowed `multi-topology` from a
// container-with-list to a single enum leaf because the only MT every
// real-world IS-IS deployment turns on is MT 2 (IPv6 unicast); the
// classic dual-flavour matrix never landed in any operator's running
// config. Set with `ipv6-unicast` flips MT on for that topology;
// delete clears both the flag and the set.
/// A change asks for the router LSP, which says what topologies this router
/// is in. Nothing else would until the next refresh. The SPF that computes
/// the IPv6 routes in one topology or the other comes with that LSP, as in
/// `config_metric_style`: before it, this router has no link in MT 2.
fn config_mt(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let prev = (isis.config.mt_enabled, isis.config.mt_topologies.clone());
    if op.is_set() {
        let id_str = args.string()?;
        let id = MtId::from_str(&id_str).ok()?;
        isis.config.mt_enabled = true;
        isis.config.mt_topologies.clear();
        isis.config.mt_topologies.insert(id);
    } else {
        isis.config.mt_enabled = false;
        isis.config.mt_topologies.clear();
    }
    if (isis.config.mt_enabled, &isis.config.mt_topologies) == (prev.0, &prev.1) {
        return Some(());
    }

    for level in [Level::L1, Level::L2] {
        if has_level(isis.config.is_type(), level) {
            let _ = isis.tx.send(Message::LspOriginate(level, None));
        }
    }
    Some(())
}

/// `/router/isis/afi-safi[name=ipv4|ipv6]/network[prefix=...]`.
///
/// Mirrors BGP's `network` statement: configured prefixes are
/// advertised in every self-originated LSP independently of any
/// interface address. Family validation happens here (v4 prefix under
/// afi-safi=ipv4, v6 under ipv6); a mismatch returns None so libyang
/// surfaces it as a commit failure.
fn config_network(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi = args.string()?;
    match afi.as_str() {
        "ipv4" => {
            let network = args.v4net()?;
            if op.is_set() {
                isis.config.networks_v4.insert(network);
            } else {
                isis.config.networks_v4.remove(&network);
            }
        }
        "ipv6" => {
            let network = args.v6net()?;
            if op.is_set() {
                isis.config.networks_v6.insert(network);
            } else {
                isis.config.networks_v6.remove(&network);
            }
        }
        _ => return None,
    }
    // Re-originate both levels so the change reaches peers without
    // waiting for the refresh timer. `process_lsp_originate` filters
    // out the level that doesn't apply on single-level instances.
    let _ = isis.tx.send(Message::LspOriginate(Level::L1, None));
    let _ = isis.tx.send(Message::LspOriginate(Level::L2, None));
    Some(())
}

// ---- redistribute -----------------------------------------------------
//
// One presence-container callback per source (creates/removes the
// (AFI, source) entry) plus one callback per modifier leaf (mutates
// the entry's field). The two helpers below carry the dispatch.

fn parse_redist_afi(s: &str) -> Option<IsisRedistAfi> {
    match s {
        "ipv4" => Some(IsisRedistAfi::Ipv4),
        "ipv6" => Some(IsisRedistAfi::Ipv6),
        _ => None,
    }
}

fn notify_lsp_reorigination(isis: &Isis) {
    let _ = isis.tx.send(Message::LspOriginate(Level::L1, None));
    let _ = isis.tx.send(Message::LspOriginate(Level::L2, None));
}

/// Translate the YANG-side `IsisRedistAfi` into the wire-side
/// `rib::RedistAfi`. Two enums with identical variants — separate
/// types because the YANG one is config-tree-local while the wire
/// one lives in the rib crate.
fn wire_afi(afi: IsisRedistAfi) -> crate::rib::RedistAfi {
    match afi {
        IsisRedistAfi::Ipv4 => crate::rib::RedistAfi::Ipv4,
        IsisRedistAfi::Ipv6 => crate::rib::RedistAfi::Ipv6,
    }
}

/// Map the YANG redistribute source to the RIB-side rtype identifier
/// for the filter on RedistAdd / RedistUpdate.
fn wire_rtype(src: IsisRedistSource) -> crate::rib::RibType {
    match src {
        IsisRedistSource::Connected => crate::rib::RibType::Connected,
        IsisRedistSource::Static => crate::rib::RibType::Static,
        IsisRedistSource::Bgp => crate::rib::RibType::Bgp,
        IsisRedistSource::Ospf => crate::rib::RibType::Ospf,
        // The RIB sends those of zebra-rs's own client (`DhcpClient`)
        // under this type too.
        IsisRedistSource::Dhcp => crate::rib::RibType::Dhcp,
    }
}

/// Compute the wire-level subtype filter from the IS-IS `IsisRedistribute`
/// entry. OSPF source carries an `ospf_match` set with the coarse-grained
/// `{internal, external, nssa-external}` flags from the YANG; expand each
/// to the matching `RibSubType` variants. Non-OSPF sources have no
/// subtype dimension, so always wildcard (empty).
fn wire_subtypes(
    src: IsisRedistSource,
    entry: &IsisRedistribute,
) -> std::collections::BTreeSet<crate::rib::RibSubType> {
    use crate::rib::RibSubType;
    let mut out = std::collections::BTreeSet::new();
    if src != IsisRedistSource::Ospf || entry.ospf_match.is_empty() {
        return out; // wildcard
    }
    for m in &entry.ospf_match {
        match m {
            // OSPF "internal" = intra-area + inter-area routes
            // (the non-external bucket the RIB sees).
            IsisRedistOspfMatch::Internal => {
                out.insert(RibSubType::Default);
                out.insert(RibSubType::OspfIa);
            }
            IsisRedistOspfMatch::External => {
                out.insert(RibSubType::OspfExternal1);
                out.insert(RibSubType::OspfExternal2);
            }
            IsisRedistOspfMatch::NssaExternal => {
                out.insert(RibSubType::OspfNssa1);
                out.insert(RibSubType::OspfNssa2);
            }
        }
    }
    out
}

/// Send the RIB the appropriate Redist message for the current state
/// of `(afi, src)`:
///   - presence container removed (no entry) → RedistDel
///   - entry present, first time the filter shows up → caller passes
///     `first_time = true` and we send RedistAdd
///   - entry present, subsequent subtype change → RedistUpdate
fn send_redist(isis: &Isis, afi: IsisRedistAfi, src: IsisRedistSource, first_time: bool) {
    let wire_afi = wire_afi(afi);
    let rtype = wire_rtype(src);
    // Use this instance's proto label, not the literal "isis": a per-VRF
    // instance registers as "isis:vrf:<name>", and the RIB routes the
    // redistribute subscription by the proto string in the message. With
    // the literal, a VRF child's subscription resolved to the default
    // instance — so per-VRF redistribute never delivered. Mirrors the
    // equivalent OSPF fix.
    let proto = isis.proto_label.clone();
    let msg = match isis.config.redistribute.get(&(afi, src)) {
        None => crate::rib::Message::RedistDel {
            proto,
            afi: wire_afi,
            rtype,
        },
        Some(entry) if first_time => crate::rib::Message::RedistAdd {
            proto,
            afi: wire_afi,
            rtype,
            subtypes: wire_subtypes(src, entry),
        },
        Some(entry) => crate::rib::Message::RedistUpdate {
            proto,
            afi: wire_afi,
            rtype,
            subtypes: wire_subtypes(src, entry),
        },
    };
    let _ = isis.ctx.rib.send(msg);
}

fn redist_set_presence(
    isis: &mut Isis,
    mut args: Args,
    op: ConfigOp,
    src: IsisRedistSource,
) -> Option<()> {
    let afi = parse_redist_afi(&args.string()?)?;
    let mut first_time = false;
    if op.is_set() {
        let row = isis.config.redistribute.entry((afi, src)).or_default();
        first_time = !std::mem::replace(&mut row.subscribed, true);
    } else {
        let Some(row) = isis.config.redistribute.remove(&(afi, src)) else {
            return Some(());
        };
        redist_policy_attach(isis, afi, src, row.policy, None);
        if !row.subscribed {
            return Some(());
        }
        // The RedistDel below stops future RIB updates for this
        // (afi, src), but the RIB does not replay withdrawals for routes
        // it already delivered. Purge the cached entries here so a later
        // re-add of the presence container doesn't resurface stale routes
        // before the RIB re-walks. The builder's config gate masks them
        // from the LSP today, but the cache would otherwise drift.
        let rtype = wire_rtype(src);
        match afi {
            IsisRedistAfi::Ipv4 => isis.redist_v4.retain(|(rt, _), _| *rt != rtype),
            IsisRedistAfi::Ipv6 => isis.redist_v6.retain(|(rt, _), _| *rt != rtype),
        }
    }
    send_redist(isis, afi, src, first_time);
    notify_lsp_reorigination(isis);
    Some(())
}

/// Mutate a single field on the (AFI, source) entry. The leaf's value
/// is read inside the closure so the per-leaf callbacks stay one-liners.
/// `subtype_relevant = true` means the mutation may have changed the
/// wire-level subtype set (only the `ospf_match` callback today),
/// triggering a RedistUpdate to RIB; other modifier leaves stay
/// consumer-side and don't need to flip the RIB filter.
fn redist_with<F>(
    isis: &mut Isis,
    mut args: Args,
    op: ConfigOp,
    src: IsisRedistSource,
    subtype_relevant: bool,
    f: F,
) -> Option<()>
where
    F: FnOnce(&mut IsisRedistribute, &mut Args, ConfigOp) -> Option<()>,
{
    let afi = parse_redist_afi(&args.string()?)?;
    let entry = if op.is_set() {
        isis.config.redistribute.entry((afi, src)).or_default()
    } else {
        // A commit deletes the container before its leaves. The row went
        // with it, and a leaf must not bring it back: the source would
        // not be asked for again when it is configured anew.
        let Some(entry) = isis.config.redistribute.get_mut(&(afi, src)) else {
            return Some(());
        };
        entry
    };
    f(entry, &mut args, op)?;
    if subtype_relevant && entry.subscribed {
        send_redist(isis, afi, src, /* first_time = */ false);
    }
    notify_lsp_reorigination(isis);
    Some(())
}

fn set_metric(e: &mut IsisRedistribute, a: &mut Args, op: ConfigOp) -> Option<()> {
    e.metric = if op.is_set() { Some(a.u32()?) } else { None };
    Some(())
}
fn set_level(e: &mut IsisRedistribute, a: &mut Args, op: ConfigOp) -> Option<()> {
    if op.is_set() {
        e.level = Some(match a.string()?.as_str() {
            "level-1" => IsisRedistLevel::L1,
            "level-2" => IsisRedistLevel::L2,
            "level-1-2" => IsisRedistLevel::L1L2,
            _ => return None,
        });
    } else {
        e.level = None;
    }
    Some(())
}
fn set_metric_type(e: &mut IsisRedistribute, a: &mut Args, op: ConfigOp) -> Option<()> {
    if op.is_set() {
        e.metric_type = Some(match a.string()?.as_str() {
            "internal" => IsisRedistMetricType::Internal,
            "external" => IsisRedistMetricType::External,
            "rib-metric-as-internal" => IsisRedistMetricType::RibAsInternal,
            "rib-metric-as-external" => IsisRedistMetricType::RibAsExternal,
            _ => return None,
        });
    } else {
        e.metric_type = None;
    }
    Some(())
}
fn set_ospf_match(e: &mut IsisRedistribute, a: &mut Args, op: ConfigOp) -> Option<()> {
    let v = match a.string()?.as_str() {
        "internal" => IsisRedistOspfMatch::Internal,
        "external" => IsisRedistOspfMatch::External,
        "nssa-external" => IsisRedistOspfMatch::NssaExternal,
        _ => return None,
    };
    if op.is_set() {
        e.ospf_match.insert(v);
    } else {
        e.ospf_match.remove(&v);
    }
    Some(())
}

/// The policy watch `ident` of a `redistribute` row: one per row, so that
/// two rows bound to one name each hear of it, and unbinding one leaves
/// the other's watch.
pub(super) fn redist_policy_ident(afi: IsisRedistAfi, src: IsisRedistSource) -> usize {
    (afi as usize) << 8 | src as usize
}

/// Tell the policy task that a row is bound to `new` in place of `prior`.
fn redist_policy_attach(
    isis: &Isis,
    afi: IsisRedistAfi,
    src: IsisRedistSource,
    prior: Option<String>,
    new: Option<String>,
) {
    use crate::policy::{Message as PolicyMsg, PolicyType};
    let ident = redist_policy_ident(afi, src);
    if let Some(name) = prior {
        let _ = isis.policy_tx.send(PolicyMsg::Unregister {
            proto: isis.proto_label.clone(),
            name,
            ident,
            policy_type: PolicyType::Redistribute,
        });
    }
    if let Some(name) = new {
        let _ = isis.policy_tx.send(PolicyMsg::Register {
            proto: isis.proto_label.clone(),
            name,
            ident,
            policy_type: PolicyType::Redistribute,
        });
    }
}

/// `redistribute <source> policy <name>`: the policy the routes of the
/// source are run through before they are advertised. The policy task
/// answers with the definition, now and at every change of it
/// (`Isis::redist_policy_update`).
fn redist_policy(
    isis: &mut Isis,
    mut args: Args,
    op: ConfigOp,
    src: IsisRedistSource,
) -> Option<()> {
    let afi = parse_redist_afi(&args.string()?)?;
    let new = if op.is_set() {
        Some(args.string()?)
    } else {
        None
    };
    let row = if op.is_set() {
        isis.config.redistribute.entry((afi, src)).or_default()
    } else {
        // Unbound with its container already.
        let Some(row) = isis.config.redistribute.get_mut(&(afi, src)) else {
            return Some(());
        };
        row
    };
    if row.policy == new {
        return Some(());
    }
    let prior = std::mem::replace(&mut row.policy, new.clone());
    row.policy_list = None;
    redist_policy_attach(isis, afi, src, prior, new);
    // The answer is there before the LSP is built: that waits for the end
    // of the commit and for the LSP generation interval.
    notify_lsp_reorigination(isis);
    Some(())
}

// Per-source presence + modifier wrappers. Each is a one-liner that
// pins the IsisRedistSource for the path libyang dispatches on.
fn config_redistribute_connected(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_set_presence(isis, args, op, IsisRedistSource::Connected)
}
fn config_redistribute_connected_policy(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_policy(isis, args, op, IsisRedistSource::Connected)
}
fn config_redistribute_connected_metric(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_with(
        isis,
        args,
        op,
        IsisRedistSource::Connected,
        false,
        set_metric,
    )
}
fn config_redistribute_connected_level(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_with(
        isis,
        args,
        op,
        IsisRedistSource::Connected,
        false,
        set_level,
    )
}
fn config_redistribute_connected_metric_type(
    isis: &mut Isis,
    args: Args,
    op: ConfigOp,
) -> Option<()> {
    redist_with(
        isis,
        args,
        op,
        IsisRedistSource::Connected,
        false,
        set_metric_type,
    )
}

fn config_redistribute_static(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_set_presence(isis, args, op, IsisRedistSource::Static)
}
fn config_redistribute_static_policy(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_policy(isis, args, op, IsisRedistSource::Static)
}
fn config_redistribute_static_metric(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_with(isis, args, op, IsisRedistSource::Static, false, set_metric)
}
fn config_redistribute_static_level(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_with(isis, args, op, IsisRedistSource::Static, false, set_level)
}
fn config_redistribute_static_metric_type(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_with(
        isis,
        args,
        op,
        IsisRedistSource::Static,
        false,
        set_metric_type,
    )
}

fn config_redistribute_bgp(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_set_presence(isis, args, op, IsisRedistSource::Bgp)
}
fn config_redistribute_bgp_policy(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_policy(isis, args, op, IsisRedistSource::Bgp)
}
fn config_redistribute_bgp_metric(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_with(isis, args, op, IsisRedistSource::Bgp, false, set_metric)
}
fn config_redistribute_bgp_level(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_with(isis, args, op, IsisRedistSource::Bgp, false, set_level)
}
fn config_redistribute_bgp_metric_type(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_with(
        isis,
        args,
        op,
        IsisRedistSource::Bgp,
        false,
        set_metric_type,
    )
}

fn config_redistribute_dhcp(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_set_presence(isis, args, op, IsisRedistSource::Dhcp)
}
fn config_redistribute_dhcp_policy(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_policy(isis, args, op, IsisRedistSource::Dhcp)
}
fn config_redistribute_dhcp_metric(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_with(isis, args, op, IsisRedistSource::Dhcp, false, set_metric)
}
fn config_redistribute_dhcp_level(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_with(isis, args, op, IsisRedistSource::Dhcp, false, set_level)
}
fn config_redistribute_dhcp_metric_type(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_with(
        isis,
        args,
        op,
        IsisRedistSource::Dhcp,
        false,
        set_metric_type,
    )
}

fn config_redistribute_ospf(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_set_presence(isis, args, op, IsisRedistSource::Ospf)
}
fn config_redistribute_ospf_policy(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_policy(isis, args, op, IsisRedistSource::Ospf)
}
fn config_redistribute_ospf_metric(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_with(isis, args, op, IsisRedistSource::Ospf, false, set_metric)
}
fn config_redistribute_ospf_level(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_with(isis, args, op, IsisRedistSource::Ospf, false, set_level)
}
fn config_redistribute_ospf_metric_type(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_with(
        isis,
        args,
        op,
        IsisRedistSource::Ospf,
        false,
        set_metric_type,
    )
}
// `match { type … }` is the one leaf whose change actually flips the
// wire-level subtype filter — pass `subtype_relevant: true` so the
// callback emits a `RedistUpdate` to RIB.
fn config_redistribute_ospf_match_type(isis: &mut Isis, args: Args, op: ConfigOp) -> Option<()> {
    redist_with(isis, args, op, IsisRedistSource::Ospf, true, set_ospf_match)
}

fn config_te_router_id(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let te_router_id = args.v4addr()?;

    // The LSP carries the EFFECTIVE router-id — configured
    // te-router-id first, RIB-derived second (TLV 134 and the
    // Router Capability TLV both resolve `te_router_id.or(
    // rib_router_id)` at build time). Compare that, not the raw
    // leaf, so configuring the value the RIB already supplies (or
    // deleting an override that matches it) doesn't churn the LSP.
    let prev = isis.config.te_router_id.or(isis.config.rib_router_id);
    if op == ConfigOp::Set {
        isis.config.te_router_id = Some(te_router_id);
    } else {
        isis.config.te_router_id = None;
    }
    let curr = isis.config.te_router_id.or(isis.config.rib_router_id);

    if prev == curr {
        return Some(());
    }

    // Re-originate self LSP at any level that has one so the new
    // router-id (or its fallback) propagates without waiting for the
    // refresh timer — same pattern as `config_hostname`. Levels with
    // no self LSP yet pick the value up naturally on first emission.
    let key = IsisLspId::new(isis.config.net.sys_id(), 0, 0);
    for level in [Level::L1, Level::L2] {
        if isis.lsdb.get(&level).get(&key).is_some() {
            let _ = isis.tx.send(Message::LspOriginate(level, None));
        }
    }

    Some(())
}

pub(super) fn config_distribute_rib(isis: &mut Isis, mut args: Args, op: ConfigOp) -> Option<()> {
    let enable = args.boolean()?;

    // A distribution-policy change invalidates the publication contract of
    // an active hold. Release under the old policy before flipping it.
    isis.microloop_abort_all();

    // Not set is the default: distributed.
    let on = !op.is_set() || enable;
    if isis.config.distribute.rib != on {
        isis.config.distribute.rib = on;
        // The RIB follows at once, not at the next route that changes.
        super::rib::distribute_rib_changed(&mut isis.top(), on);
    }

    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With no `lsp-gen-interval` configured, the LSPs of a burst wait
    /// 50 ms, 200 ms, and then twice the wait before up to five seconds.
    /// Releases up to v26.12.2 went from 50 ms straight to five seconds.
    #[test]
    fn lsp_gen_interval_defaults_ramp_from_200_ms() {
        let config = IsisConfig::default();
        let mut throttle = crate::throttle::Throttle::default();
        let mut waits = Vec::new();
        for _ in 0..8 {
            waits.push(throttle.schedule(
                config.lsp_gen_initial_wait(),
                config.lsp_gen_secondary_wait(),
                config.lsp_gen_maximum_wait(),
            ));
            throttle.mark_run();
        }
        assert_eq!(waits, [50, 200, 400, 800, 1600, 3200, 5000, 5000]);
    }

    #[test]
    fn auth_type_parses_yang_enum_names() {
        // The enum values the YANG schema admits — the FromStr impl
        // gates what the auth-type leaf callback will accept,
        // including the RFC 5310 SHA family.
        assert_eq!(IsisAuthType::from_str("text"), Ok(IsisAuthType::Text));
        assert_eq!(IsisAuthType::from_str("md5"), Ok(IsisAuthType::Md5));
        assert_eq!(
            IsisAuthType::from_str("hmac-sha-1"),
            Ok(IsisAuthType::HmacSha1)
        );
        assert_eq!(
            IsisAuthType::from_str("hmac-sha-256"),
            Ok(IsisAuthType::HmacSha256)
        );
        assert_eq!(
            IsisAuthType::from_str("hmac-sha-512"),
            Ok(IsisAuthType::HmacSha512)
        );
        assert!(IsisAuthType::from_str("hmac-sha-1024").is_err());
    }

    #[test]
    fn auth_reset_returns_defaults() {
        // Auth runtime short-circuits on `password.is_none()`. The
        // presence-container delete path goes through auth_reset, so
        // a stale auth-type or send-only must not survive a password
        // removal — verified here so the contract is locked.
        let mut cfg = IsisAuthConfig {
            password: Some("secret".into()),
            auth_type: IsisAuthType::Md5,
            key_id: 7,
            send_only: true,
            key_chain: Some("ringA".into()),
        };
        auth_reset(&mut cfg);
        assert_eq!(cfg, IsisAuthConfig::default());
        assert!(cfg.password.is_none());
        assert_eq!(cfg.auth_type, IsisAuthType::Text);
        assert_eq!(cfg.key_id, 0);
        assert!(!cfg.send_only);
    }

    #[test]
    fn effective_key_id_falls_back_to_default() {
        let mut cfg = IsisAuthConfig::default();
        assert_eq!(cfg.effective_key_id(), 1);
        cfg.key_id = 42;
        assert_eq!(cfg.effective_key_id(), 42);
    }

    #[test]
    fn auth_type_includes_generic_crypto() {
        assert!(IsisAuthType::HmacSha1.is_generic_crypto());
        assert!(IsisAuthType::HmacSha256.is_generic_crypto());
        assert!(IsisAuthType::HmacSha512.is_generic_crypto());
        assert!(!IsisAuthType::Text.is_generic_crypto());
        assert!(!IsisAuthType::Md5.is_generic_crypto());

        // Digest lengths per RFC 5310 §3.1.
        assert_eq!(IsisAuthType::HmacSha1.digest_len(), 20);
        assert_eq!(IsisAuthType::HmacSha256.digest_len(), 32);
        assert_eq!(IsisAuthType::HmacSha384.digest_len(), 48);
        assert_eq!(IsisAuthType::HmacSha512.digest_len(), 64);
        assert_eq!(IsisAuthType::Md5.digest_len(), 16);
    }
}

#[cfg(test)]
mod system_hostname_tests {
    //! `system hostname` as the name IS-IS advertises when it has none of
    //! its own (docs/design/system-hostname.md §7).
    use super::*;
    use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
    use crate::isis::lsdb::Lsa;
    use crate::rib::api::RibRx;
    use isis_packet::IsisLsp;
    use std::collections::VecDeque;

    fn os_name() -> Option<String> {
        hostname::get()
            .ok()
            .and_then(|s| s.into_string().ok())
            .filter(|s| !s.is_empty())
    }

    /// The levels whose self LSP was asked to be regenerated since the
    /// last call.
    fn regenerated(isis: &mut Isis) -> Vec<Level> {
        std::iter::from_fn(|| isis.rx.try_recv().ok())
            .filter_map(|msg| match msg {
                Message::LspOriginate(level, _) => Some(level),
                _ => None,
            })
            .collect()
    }

    /// Give `isis` a self LSP at `level` built with `hostname`, as an
    /// origination leaves it.
    fn originated(isis: &mut Isis, level: Level, hostname: Option<&str>) {
        let sys_id = isis.config.net.sys_id();
        let lsp = IsisLsp {
            lsp_id: IsisLspId::new(sys_id, 0, 0),
            hold_time: 1200,
            ..Default::default()
        };
        let mut lsa = Lsa::new(lsp);
        lsa.originated = true;
        isis.lsdb.get_mut(&level).map.insert(lsa.lsp.lsp_id, lsa);
        match hostname {
            Some(name) => {
                isis.hostname
                    .get_mut(&level)
                    .insert_originate(sys_id, name.to_string());
            }
            None => {
                isis.hostname.get_mut(&level).remove(&sys_id);
            }
        }
    }

    fn told(isis: &mut Isis, hostname: Option<&str>) {
        isis.process_rib_msg(RibRx::HostnameUpdate(hostname.map(str::to_string)));
    }

    #[test]
    fn router_isis_hostname_wins_then_system_hostname_then_the_os_name() {
        let mut config = IsisConfig::default();
        assert_eq!(config.hostname(), os_name());
        config.system_hostname = Some("r1".to_string());
        assert_eq!(config.hostname().as_deref(), Some("r1"));
        config.hostname = Some("isis-r1".to_string());
        assert_eq!(config.hostname().as_deref(), Some("isis-r1"));
        config.system_hostname = None;
        assert_eq!(config.hostname().as_deref(), Some("isis-r1"));
    }

    /// `system hostname` set, changed and deleted: each time the self LSP
    /// is regenerated at the levels that have one, and only while it
    /// carries another name.
    #[tokio::test]
    async fn a_system_hostname_regenerates_the_lsp_that_carries_another_name() {
        let mut isis = fresh_isis();
        // A level-2 LSP built before any name was configured: with the OS
        // name. No level-1 LSP.
        originated(&mut isis, Level::L2, os_name().as_deref());
        regenerated(&mut isis);

        told(&mut isis, Some("r1"));
        assert_eq!(isis.config.hostname().as_deref(), Some("r1"));
        assert_eq!(regenerated(&mut isis), [Level::L2]);

        // The LSP is rebuilt; told the same name again, nothing to do.
        originated(&mut isis, Level::L2, Some("r1"));
        told(&mut isis, Some("r1"));
        assert_eq!(regenerated(&mut isis), []);

        told(&mut isis, Some("r2"));
        assert_eq!(regenerated(&mut isis), [Level::L2]);
        originated(&mut isis, Level::L2, Some("r2"));

        // Deleted: back to the OS name.
        told(&mut isis, None);
        assert_eq!(isis.config.hostname(), os_name());
        assert_eq!(regenerated(&mut isis), [Level::L2]);
    }

    /// `router isis hostname` is IS-IS's own: the system hostname comes
    /// and goes under it without touching the LSP, and takes over when it
    /// is deleted.
    #[tokio::test]
    async fn router_isis_hostname_is_not_replaced_by_the_system_hostname() {
        let mut isis = fresh_isis();
        isis.config.hostname = Some("isis-r1".to_string());
        originated(&mut isis, Level::L1, Some("isis-r1"));
        originated(&mut isis, Level::L2, Some("isis-r1"));
        regenerated(&mut isis);

        told(&mut isis, Some("r1"));
        told(&mut isis, None);
        told(&mut isis, Some("r1"));
        assert_eq!(regenerated(&mut isis), []);

        let args = Args(VecDeque::from(["isis-r1".to_string()]));
        config_hostname(&mut isis, args, ConfigOp::Delete).unwrap();
        assert_eq!(isis.config.hostname().as_deref(), Some("r1"));
        assert_eq!(regenerated(&mut isis), [Level::L1, Level::L2]);
    }

    /// With neither name configured the LSP carries the OS name. When the
    /// system is renamed (`--feature insomnia`), the RIB says so by
    /// sending the system hostname again, unchanged: the LSP is compared
    /// with the name to advertise now, not the stored value with the new
    /// one, and regenerated.
    #[tokio::test]
    async fn a_renamed_system_regenerates_an_lsp_that_carries_the_os_name() {
        let mut isis = fresh_isis();
        // What the system was called when the LSP was built.
        originated(&mut isis, Level::L2, Some("the-name-before"));
        regenerated(&mut isis);

        told(&mut isis, None);
        assert_eq!(regenerated(&mut isis), [Level::L2]);

        // Nothing to regenerate when the LSP has today's name.
        originated(&mut isis, Level::L2, os_name().as_deref());
        told(&mut isis, None);
        assert_eq!(regenerated(&mut isis), []);
    }
}

#[cfg(test)]
mod metric_style_tests {
    use super::*;
    use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
    use crate::isis::link::{DisStatus, IsisLink, LinkConfig, LinkState, LinkTimer};
    use crate::isis::lsdb::Lsa;
    use isis_packet::{
        IsisLsp, IsisNeighborId, IsisSysId, IsisTlv, IsisTlvIpIntReach, IsisTlvIpReachEntry,
    };
    use std::collections::VecDeque;

    fn set(isis: &mut Isis, style: &str, op: ConfigOp) {
        let args = Args(VecDeque::from([style.to_string()]));
        config_metric_style(isis, args, op).unwrap();
    }

    /// `wide` is what a router with no `metric-style` does, and the
    /// five values are the five spellings.
    #[test]
    fn the_default_is_wide() {
        assert_eq!(IsisConfig::default().metric_style(), MetricStyle::Wide);
        for (name, style) in [
            ("wide", MetricStyle::Wide),
            ("narrow", MetricStyle::Narrow),
            ("transition", MetricStyle::Transition),
            ("narrow-transition", MetricStyle::NarrowTransition),
            ("wide-transition", MetricStyle::WideTransition),
        ] {
            assert_eq!(name.parse::<MetricStyle>(), Ok(style));
            assert_eq!(style.to_string(), name);
        }
        // Only a style that sends an old-style TLV has six bits for a metric.
        assert_eq!(MetricStyle::Wide.advertised(100), 100);
        assert_eq!(MetricStyle::Narrow.advertised(100), 63);
        assert_eq!(MetricStyle::Transition.advertised(100), 63);
        assert_eq!(MetricStyle::NarrowTransition.advertised(100), 63);
        assert_eq!(MetricStyle::WideTransition.advertised(100), 100);
        assert_eq!(MetricStyle::Narrow.advertised(63), 63);
    }

    /// What a style sends and what it computes from are two questions.
    /// The one-way styles send one style and compute from both, and
    /// only a router that computes from narrow metrics alone has a
    /// MaxPathMetric.
    #[test]
    fn a_style_says_what_is_sent_and_what_is_computed_from() {
        use MetricStyle::*;
        // (style, sends wide, sends narrow, computes from wide, from narrow)
        for (style, sends_wide, sends_narrow, uses_wide, uses_narrow) in [
            (Wide, true, false, true, false),
            (Narrow, false, true, false, true),
            (Transition, true, true, true, true),
            (NarrowTransition, false, true, true, true),
            (WideTransition, true, false, true, true),
        ] {
            assert_eq!(
                (
                    style.sends_wide(),
                    style.sends_narrow(),
                    style.uses_wide(),
                    style.uses_narrow()
                ),
                (sends_wide, sends_narrow, uses_wide, uses_narrow),
                "{style}"
            );
            assert_eq!(
                style.max_path_metric(),
                (style == Narrow).then_some(1023),
                "{style}"
            );
        }
    }

    /// A change of metric style changes what this router says and what
    /// it reads, and nothing else would make it do either: its router
    /// LSP and the pseudonode LSP of the LAN it is the DIS of are built
    /// again, SPF runs, and the prefixes of the LSPs already here are
    /// read again — here one in an old-style TLV, which is no prefix
    /// under `wide` and is one under `narrow`. Setting the style it
    /// already has does nothing.
    #[tokio::test]
    async fn a_change_of_metric_style_is_said_and_read_at_once() {
        let mut isis = fresh_isis();
        let peer = IsisSysId {
            id: [0, 0, 0, 0, 0, 9],
        };
        let lsp = IsisLsp {
            lsp_id: IsisLspId::new(peer, 0, 0),
            hold_time: 1200,
            tlvs: vec![IsisTlv::IpIntReach(IsisTlvIpIntReach {
                entries: vec![IsisTlvIpReachEntry::new(
                    "192.0.2.0/24".parse().unwrap(),
                    20,
                )],
            })],
            ..Default::default()
        };
        isis.lsdb
            .get_mut(&Level::L2)
            .map
            .insert(lsp.lsp_id, Lsa::new(lsp));

        let pseudonode = IsisNeighborId::from_sys_id(&isis.config.net.sys_id(), 1);
        let (ptx, prx) = tokio::sync::mpsc::unbounded_channel();
        Box::leak(Box::new(prx));
        let mut link = IsisLink {
            ifindex: 7,
            ptx,
            _read_task: crate::context::Task::spawn(async {}),
            flags: netlink_packet_route::link::LinkFlags::empty(),
            circuit_id: 1,
            config: LinkConfig::default(),
            state: LinkState::default(),
            timer: LinkTimer::default(),
        };
        *link.state.adj.get_mut(&Level::L2) = Some((pseudonode, None));
        *link.state.dis_status.get_mut(&Level::L2) = DisStatus::Myself;
        isis.links.insert(7, link);

        // What the change asked for: (router LSPs, pseudonode LSPs, SPF runs).
        // No SPF: it comes with the router LSP, when that is installed.
        fn asked(isis: &mut Isis) -> (Vec<Level>, Vec<(Level, IsisNeighborId)>, Vec<Level>) {
            let (mut lsps, mut pseudonodes, mut spfs) = (Vec::new(), Vec::new(), Vec::new());
            while let Ok(msg) = isis.rx.try_recv() {
                match msg {
                    Message::LspOriginate(level, _) => lsps.push(level),
                    Message::DisOriginate(level, id, _) => pseudonodes.push((level, id)),
                    Message::SpfCalc(level) => spfs.push(level),
                    _ => {}
                }
            }
            (lsps, pseudonodes, spfs)
        }
        let read = |isis: &Isis| -> Vec<String> {
            isis.reach_map
                .get(&Level::L2)
                .get(&link::Afi::Ip)
                .get(&peer)
                .map(|entries| entries.iter().map(|e| e.prefix.to_string()).collect())
                .unwrap_or_default()
        };
        asked(&mut isis);
        let both = vec![Level::L1, Level::L2];

        set(&mut isis, "narrow", ConfigOp::Set);
        assert_eq!(isis.config.metric_style(), MetricStyle::Narrow);
        assert_eq!(
            asked(&mut isis),
            (both.clone(), vec![(Level::L2, pseudonode)], vec![])
        );
        assert_eq!(read(&isis), ["192.0.2.0/24"]);

        set(&mut isis, "narrow", ConfigOp::Set);
        assert_eq!(asked(&mut isis), (vec![], vec![], vec![]));

        set(&mut isis, "narrow", ConfigOp::Delete);
        assert_eq!(isis.config.metric_style(), MetricStyle::Wide);
        assert_eq!(
            asked(&mut isis),
            (both, vec![(Level::L2, pseudonode)], vec![])
        );
        assert_eq!(read(&isis), Vec::<String>::new());

        set(&mut isis, "wide", ConfigOp::Set);
        assert_eq!(asked(&mut isis), (vec![], vec![], vec![]));
    }
}

#[cfg(test)]
mod is_type_tests {
    use super::*;
    use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
    use crate::isis::link::{DisStatus, IsisLink, LinkConfig, LinkState, LinkTimer};
    use isis_packet::IsisNeighborId;
    use std::collections::VecDeque;

    /// A LAN circuit of `isis` on which it is the designated router at
    /// `levels`, with `pseudonode` as the LAN's ID there.
    fn a_lan_it_is_dis_of(isis: &mut Isis, ifindex: u32, circuit_id: u8, levels: &[Level]) {
        let pseudonode = IsisNeighborId::from_sys_id(&isis.config.net.sys_id(), circuit_id);
        let (ptx, prx) = tokio::sync::mpsc::unbounded_channel();
        Box::leak(Box::new(prx));
        let mut link = IsisLink {
            ifindex,
            ptx,
            _read_task: crate::context::Task::spawn(async {}),
            flags: netlink_packet_route::link::LinkFlags::empty(),
            circuit_id,
            config: LinkConfig::default(),
            state: LinkState::default(),
            timer: LinkTimer::default(),
        };
        for level in levels {
            *link.state.adj.get_mut(level) = Some((pseudonode, None));
            *link.state.dis_status.get_mut(level) = DisStatus::Myself;
        }
        isis.links.insert(ifindex, link);
    }

    /// `is-type` gives a level back before any adjacency of that level
    /// was given up: the router is the designated router of its LANs
    /// still, and no election will run. So the pseudonode LSPs it purged
    /// when it lost the level are asked for with its own LSP, for the
    /// level it has again and for the LANs it is the designated router
    /// of at that level, and for nothing else.
    #[tokio::test]
    async fn a_level_given_back_brings_the_pseudonode_lsps_back() {
        let mut isis = fresh_isis();
        let sys_id = isis.config.net.sys_id();
        let lan = |circuit_id| IsisNeighborId::from_sys_id(&sys_id, circuit_id);
        a_lan_it_is_dis_of(&mut isis, 7, 1, &[Level::L1, Level::L2]);
        a_lan_it_is_dis_of(&mut isis, 8, 2, &[Level::L2]);
        a_lan_it_is_dis_of(&mut isis, 9, 3, &[Level::L1]);
        // On this one another router is: the LAN has an ID and it is
        // not this router's to originate.
        a_lan_it_is_dis_of(&mut isis, 10, 4, &[Level::L1]);
        let other = isis.links.get_mut(&10).unwrap();
        *other.state.dis_status.get_mut(&Level::L1) = DisStatus::Other;

        // What the change asked for: (router LSPs, pseudonode LSPs).
        fn asked(isis: &mut Isis) -> (Vec<Level>, Vec<(Level, IsisNeighborId)>) {
            let (mut lsps, mut pseudonodes) = (Vec::new(), Vec::new());
            while let Ok(msg) = isis.rx.try_recv() {
                match msg {
                    Message::LspOriginate(level, _) => lsps.push(level),
                    Message::DisOriginate(level, id, _) => pseudonodes.push((level, id)),
                    _ => {}
                }
            }
            pseudonodes.sort_by_key(|(_, id)| *id);
            (lsps, pseudonodes)
        }
        let is_type = |isis: &mut Isis, is_type: &str| {
            let args = Args(VecDeque::from([is_type.to_string()]));
            config_is_type(isis, args, ConfigOp::Set).unwrap();
        };
        is_type(&mut isis, "level-1-2");
        asked(&mut isis);

        // A level that is lost asks for no LSP.
        is_type(&mut isis, "level-2-only");
        assert_eq!(asked(&mut isis), (vec![], vec![]));

        is_type(&mut isis, "level-1-2");
        assert_eq!(
            asked(&mut isis),
            (
                vec![Level::L1],
                vec![(Level::L1, lan(1)), (Level::L1, lan(3))]
            )
        );

        // The same level again changes nothing.
        is_type(&mut isis, "level-1-2");
        assert_eq!(asked(&mut isis), (vec![], vec![]));

        is_type(&mut isis, "level-1");
        assert_eq!(asked(&mut isis), (vec![], vec![]));
        is_type(&mut isis, "level-1-2");
        assert_eq!(
            asked(&mut isis),
            (
                vec![Level::L2],
                vec![(Level::L2, lan(1)), (Level::L2, lan(2))]
            )
        );
    }
}

#[cfg(test)]
mod min_lsp_arrival_time_tests {
    use super::*;
    use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
    use std::collections::VecDeque;

    fn configure(isis: &mut Isis, ms: &str, op: ConfigOp) {
        let args = Args(VecDeque::from([ms.to_string()]));
        config_min_lsp_arrival_time(isis, args, op).unwrap();
    }

    /// There is no limit until one is configured, and none again once
    /// it is deleted.
    #[tokio::test]
    async fn there_is_no_limit_unless_one_is_configured() {
        assert_eq!(IsisConfig::default().min_lsp_arrival_time(), None);

        let mut isis = fresh_isis();
        assert_eq!(isis.config.min_lsp_arrival_time(), None);
        configure(&mut isis, "200", ConfigOp::Set);
        assert_eq!(isis.config.min_lsp_arrival_time(), Some(200));
        configure(&mut isis, "200", ConfigOp::Delete);
        assert_eq!(isis.config.min_lsp_arrival_time(), None);
    }
}

#[cfg(test)]
#[path = "tests/multi_topology_config.rs"]
mod multi_topology_config_tests;

#[cfg(test)]
#[path = "tests/redistribute_policy.rs"]
mod redistribute_policy_tests;

#[cfg(test)]
#[path = "tests/redistribute_dhcp.rs"]
mod redistribute_dhcp_tests;

#[cfg(test)]
#[path = "tests/vrf_key_chain.rs"]
mod vrf_key_chain_tests;
