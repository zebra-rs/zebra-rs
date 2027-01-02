# ── Per-worktree toolchain staging ───────────────────────────────────────
#
# A BDD run must exercise THIS worktree's binaries and YANG schemas. Left to
# themselves the daemon and CLIs resolve host-global paths (/usr/bin/zebra-rs,
# /usr/bin/vtyctl, /usr/bin/pfcp-inject, /usr/share/zebra-rs/yang), which
# `make install` overwrites — so two worktrees clobber each other and a run
# silently tests whichever one installed last.
#
# `stage` builds this worktree and copies the result into `.stage/`, mirroring
# the /usr layout. The harness picks it up automatically (see
# bdd/src/toolchain.rs) and reads nothing under /usr. Every test target below
# runs `stage` first, so it is impossible to test a stale binary through make.
#
# Copies, not symlinks into target/: cargo rewrites target/<profile>/zebra-rs
# in place, so a rebuild during a run would otherwise swap the binary out from
# under it.
#
# PROFILE=debug builds faster and is fine for control-plane features; the
# default matches `make install` (release), which the timing-sensitive
# convergence scenarios expect.
PROFILE ?= release
CARGO_PROFILE_FLAG := $(if $(filter release,$(PROFILE)),--release,)
TARGET_DIR ?= $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),../target)
STAGE := .stage
# Package name == binary name for all four; each crate has a single bin.
STAGE_BINS := zebra-rs vtyctl vtyhelper pfcp-inject

# Every cucumber invocation goes through this, so staging can never be
# skipped by running a target directly.
CUCUMBER = $(MAKE) --no-print-directory stage && cargo test --test cucumber

.DEFAULT_GOAL := all

# Populates a scratch directory and renames it into place, so an interrupted
# stage never leaves a half-filled .stage behind — the harness refuses to run
# against one rather than silently falling back to /usr.
.PHONY: stage
stage:
	cargo build $(CARGO_PROFILE_FLAG) $(addprefix -p ,$(STAGE_BINS))
	@rm -rf $(STAGE).tmp
	@mkdir -p $(STAGE).tmp/bin $(STAGE).tmp/share/zebra-rs/yang
	@install -m 0755 $(addprefix $(TARGET_DIR)/$(PROFILE)/,$(STAGE_BINS)) $(STAGE).tmp/bin/
	@install -m 0644 ../zebra-rs/yang/*.yang $(STAGE).tmp/share/zebra-rs/yang/
	@rm -rf $(STAGE)
	@mv $(STAGE).tmp $(STAGE)
	@echo "[staged $(PROFILE) toolchain in $(CURDIR)/$(STAGE)]"

# Drop the staged toolchain; subsequent runs fall back to the host-global
# /usr layout (i.e. pre-staging behavior).
.PHONY: unstage
unstage:
	rm -rf $(STAGE) $(STAGE).tmp

# fd.io VPP is an optional prerequisite. The cradle
# engine is a dependency of zebra-rs: its features carry no tag of their own
# and `all` runs them wherever it is run. VPP is not, and few hosts have it,
# so the features tagged @vpp (bdd/src/vpp.rs) join `all` only where the
# harness would find a VPP to run (bdd/src/toolchain.rs): $ZEBRA_VPP_BIN,
# else /usr/bin/vpp. Their own targets run them regardless, and fail at the
# first VPP step with the names of the variables.
VPP_BIN := $(or $(strip $(ZEBRA_VPP_BIN)),/usr/bin/vpp)
# The features tagged @vpp_cradle need more than a VPP: its cradle plugin,
# through which zebra-rs programs the FIB (Phase 2 of
# docs/design/vpp-zebra-rs-plan.md). fd.io's VPP has no such plugin, so they
# join `all` only where the plugin is: in $ZEBRA_VPP_PLUGIN_PATH, else where
# the packages put the plugins.
VPP_PLUGIN_DIR := $(or $(strip $(ZEBRA_VPP_PLUGIN_PATH)),/usr/lib/$(shell uname -m)-linux-gnu/vpp_plugins)
VPP_FILTER := $(if $(wildcard $(VPP_BIN)),$(if $(wildcard $(VPP_PLUGIN_DIR)/cradle_plugin.so),,not @vpp_cradle),not @vpp)
# Only the SNMP feature needs the Net-SNMP daemons and client tools.
SNMP_TOOLS := snmpd snmptrapd snmpget openssl python3
SNMP_MISSING := $(foreach tool,$(SNMP_TOOLS),$(if $(shell command -v $(tool)),,$(tool)))
SNMP_FILTER := $(if $(strip $(SNMP_MISSING)),not @bgp_snmp)
FILTER := $(VPP_FILTER) $(if $(and $(VPP_FILTER),$(SNMP_FILTER)),and) $(SNMP_FILTER)
ALL_TAGS := $(if $(strip $(FILTER)),--tags "$(strip $(FILTER))")

.PHONY: bgp_snmp
bgp_snmp:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_snmp"

all:
	rm -rf allure-results
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=32 $(ALL_TAGS)

ibgp:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_basic_ibgp"

ebgp:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_basic_ebgp"

rr:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_basic_rr"

# `monitor bgp`: a monitor opens a trace gate for as long as it runs,
# with no config change and nothing in the log (rib/monitor.rs).
bgp_monitor_trace:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_monitor_trace"

# `monitor rib …` / `monitor fib …`: a monitor opens a RIB or FIB trace gate
# for as long as it runs, with nothing in the log.
rib_monitor_trace:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@rib_monitor_trace"

# `monitor isis …`: a monitor opens an IS-IS trace gate for as long as it runs,
# with nothing in the log.
isis_monitor_trace:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_monitor_trace"

# `monitor ospf …` / `monitor ospfv3 …`: a monitor opens an OSPF trace gate of
# its version for as long as it runs, with nothing in the log.
ospf_monitor_trace:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospf_monitor_trace"

bgp_multipath:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_multipath"

# eBGP between loopbacks the IGP carries too: the loopback route BGP has,
# whose next hop is that loopback, moves with the IGP and back.
bgp_loopback_igp_move:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_loopback_igp_move"

# Two routes of one neighbor, each with a next hop in the other one.
bgp_mutual_nexthop:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mutual_nexthop"

bgp_promoted_repair:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_promoted_repair"

bgp_vrf_far_next_hop:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_far_next_hop"

bgp_vrf_ce_own_loopback:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_ce_own_loopback"

bgp_recursive_nexthop:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_recursive_nexthop"

bgp_unnumbered_multipath:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_unnumbered_multipath"

bgp_unnumbered_multipath_sharded:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_unnumbered_multipath_sharded"

bgp_adv_interval_zero:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_adv_interval_zero"

bgp_adv_interval_zero_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_adv_interval_zero_v6"

bgp_adv_interval_zero_vrf:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_adv_interval_zero_vrf"

bgp_vrf_self_network:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_self_network"

bgp_vrf_ce_import_fallback:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_ce_import_fallback"

# IPv4 unicast announced inside MP_REACH_NLRI (RFC 4760 §3) by a scripted
# speaker (tests/scripts/bgp_mp_reach_send.py) — zebra-rs/FRR/GoBGP all
# emit traditional NLRI, so only the script can produce this encoding.
bgp_mp_reach_ipv4:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mp_reach_ipv4"

# EVPN route reflector keeps a received Type-5's ESI and Gateway IP (RFC
# 9136 §3.1/§3.2) — scripted speaker (tests/scripts/bgp_evpn_type5_send.py),
# since zebra-rs only originates interface-less Type-5 routes.
bgp_evpn_type5_overlay_index:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_type5_overlay_index"

# LOCAL_PREF arriving over an eBGP session must be discarded (RFC 4271
# §5.1.5); no router emits it on eBGP, so a scripted speaker
# (tests/scripts/bgp_ebgp_local_pref_send.py) plays the sender.
bgp_ebgp_local_pref_ignore:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_ebgp_local_pref_ignore"

# IPv6 twin: the same LOCAL_PREF injection over an IPv6 session, routes
# carried in MP_REACH_NLRI (AFI=2/SAFI=1).
bgp_ebgp_local_pref_ignore_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_ebgp_local_pref_ignore_v6"

# Listen-range (dynamic) neighbors: materialization, slot accounting and
# the eBGP typing of the accepted peer (group remote-as vs local AS).
bgp_dynamic_neighbors:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_dynamic_neighbors"

# RFC 4456 §6 reflection matrix: a client's route must reach the
# reflector's NON-client iBGP peers too (and a non-client's route must not
# reach another non-client). IPv4 and IPv6 twins.
bgp_rr_client_to_nonclient:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_rr_client_to_nonclient"

bgp_rr_client_to_nonclient_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_rr_client_to_nonclient_v6"

# Per-neighbor `afi-safi ipv4|ipv6 next-hop-self` / `next-hop-unchanged`
# must be part of the update-group signature: two neighbors that differ
# only in the knob must not share one memoized canonical UPDATE. IPv4 and
# IPv6 twins (the knob placement is mirrored between them).
bgp_update_group_next_hop_knobs:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_update_group_next_hop_knobs"

bgp_update_group_next_hop_knobs_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_update_group_next_hop_knobs_v6"

# Binding / unbinding `afi-safi ipv4|ipv6 policy out` on an Established
# neighbor must re-form its update-group (the policy name is a signature
# field), or its group-mates share its memoized outcome. IPv4 binds on the
# canonical (lower-index) member, IPv6 on the other one.
bgp_update_group_live_policy_out:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_update_group_live_policy_out"

bgp_update_group_live_policy_out_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_update_group_live_policy_out_v6"

# A per-peer withdraw toward the member the new best was learned from must
# not pop the group's pending advertisement queued for its group-mates.
# IPv4 is the control (guarded already), IPv6 the gate.
bgp_update_group_source_withdraw:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_update_group_source_withdraw"

bgp_update_group_source_withdraw_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_update_group_source_withdraw_v6"

# Two AddPath labeled-unicast peers holding the same prefix must settle: the
# LU AddPath fan-out must not re-send an unchanged candidate on every event.
bgp_lu_addpath_resend:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_lu_addpath_resend"

bgp_lu_addpath_resend_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_lu_addpath_resend_v6"

bgp_redistribute_kernel:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_redistribute_kernel"

bgp_addpath_local_routes:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_addpath_local_routes"

bgp_redistribute_route_change:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_redistribute_route_change"

bgp_redistribute_source_change:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_redistribute_source_change"

# An IPv4 route out of an interface is a kernel (or DHCP) route, and still
# resolves the next hops on its link.
kernel_route_scope_link:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@kernel_route_scope_link"

kernel_route_link_gone:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@kernel_route_link_gone"

kernel_route_nexthop_object:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@kernel_route_nexthop_object"

bgp_redistribute_kernel_restart:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_redistribute_kernel_restart"

bgp_redistribute_dhcp:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_redistribute_dhcp"

bgp_vrf_redistribute_dhcp:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_redistribute_dhcp"

bgp_vrf_redistribute_to_ce:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_redistribute_to_ce"

ospfv2_link_state_id:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospfv2_link_state_id"

ospfv2_redistribute_source_change:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospfv2_redistribute_source_change"

ospfv3_redistribute_source_change:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospfv3_redistribute_source_change"

ospfv2_redistribute_kernel:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospfv2_redistribute_kernel"

ospfv3_redistribute_kernel:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospfv3_redistribute_kernel"

ospfv2_redistribute_dhcp:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospfv2_redistribute_dhcp"

ospfv3_redistribute_dhcp:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospfv3_redistribute_dhcp"

isis_redist_policy:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_redist_policy"

isis_redistribute_dhcp:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_redistribute_dhcp"

bgp_srv6_redistribute:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_srv6_redistribute"

bgp_srv6_vpn_transposition:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_srv6_vpn_transposition"

# BGP service SIDs of a `behavior replace` locator have no argument length
# (RFC 9252 3.2.1), and a received SID that wrongly has one is refused.
bgp_srv6_replace_locator:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_srv6_replace_locator"

bgp_evpn_srv6_transposition:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_srv6_transposition"

# MUP controller end-to-end: PFCP session -> ST route origination ->
# peer receive. Needs the `pfcp-inject` binary on the host PATH
# (cargo build --release -p pfcp-inject; copy to /usr/bin).
bgp_mup_e2e:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mup_e2e"

# MUP mixed-AFI: IPv6 UE with an IPv4 GTP endpoint, originated by the MUP-C
# with no SRv6 locator and parsed by the peer. Needs `pfcp-inject` on the
# host PATH (cargo build --release -p pfcp-inject; copy to /usr/bin).
bgp_mup_mixed_afi:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mup_mixed_afi"

# MUP segment DSD: a PE with `encapsulation srv6` VRF + `afi-safi mup
# segment direct` carves a per-VRF End.DT46 SID, installs the seg6local
# decap, and originates a Direct Segment Discovery (DSD) route the peer
# receives. Needs root netns (kernel VRF + seg6local).
bgp_mup_segment_dsd:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mup_segment_dsd"

# MUP segment ISD: a PE with `encapsulation srv6` VRF + `afi-safi mup
# segment interwork prefix <p>` carves a per-VRF End.DT46 SID, installs the
# seg6local decap, and originates an Interwork Segment Discovery (ISD) route
# under the configured prefix, received by the peer. Needs root netns
# (kernel VRF + seg6local).
bgp_mup_isd:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mup_isd"

# MUP SID-less segments: a GTP-only PE (dataplane gtp, no SRv6 locator or
# encapsulation) originates DSD/ISD routes without an SRv6 L3 Service
# Prefix-SID, next-hop = the mup-c controller address; the peer receives
# them as bare correlation objects. Needs root netns (kernel VRFs).
bgp_mup_sidless_segment:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mup_sidless_segment"

# MUP SRGW composite: a dataplane-gtp VRF whose segments are REMOTE steers
# via SRv6 — the ST1 UE prefix H.Encaps toward a received ISD, and default
# routes toward a received DSD for GTP-decapped uplink traffic. Needs
# pfcp-inject on PATH + root netns (kernel VRF + seg6 + IS-IS SRv6).
bgp_mup_srgw_gtp:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mup_srgw_gtp"

# MUP ST1->ISD encap: one interwork node originates a local ISD (`segment
# interwork prefix <p>`) and, via its MUP-C, an ST1 whose UE is inside <p>.
# The ST1 resolves to the local End.DT46 segment and an oif-only recursive
# seg6 H.Encaps route for the UE is installed into the VRF table. Needs
# `pfcp-inject` on the host PATH + root netns (kernel VRF + seg6).
bgp_mup_st1_isd:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mup_st1_isd"

# MUP ST2->DSD encap: an interwork node imports an ST2 + a *remote* DSD into
# a forwarding VRF, resolves them by Direct-segment id, and installs the ST2
# endpoint encap toward the DSD's End.DT46 SID resolved through the IS-IS
# SRv6 underlay. Needs `pfcp-inject` on the host PATH + root netns.
bgp_mup_st2_dsd_fib:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mup_st2_dsd_fib"

# MUP End.DT46 dataplane forwarding: two collocated UPF+interwork nodes each
# originate an ST2 (endpoint = a host behind it) + a DSD from a PFCP session,
# import the other's, and install the ST2->DSD encap. A bidirectional ceA<->ceB
# ping then traverses the MUP End.DT46 datapath both ways (real traffic, the
# forwarding counterpart of bgp_mup_st2_dsd_fib). Needs `pfcp-inject` on the
# host PATH + root netns (kernel VRF + seg6 + IS-IS SRv6 underlay).
bgp_mup_forwarding:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mup_forwarding"

# MUP ST2: the MUP-C learns a PFCP decapsulation session (Network Instance
# `core`) and originates a Type-2 Session-Transformed route carrying the
# core endpoint + GTP TEID and the Direct segment id (MUP Extended
# Community), received by the peer. Needs `pfcp-inject` on the host PATH
# (cargo build --release -p pfcp-inject; copy to /usr/bin).
bgp_mup_st2_base:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mup_st2_base"

# MUP interwork: a combined UPF+controller (z1) originates a DSD (End.DT46
# + Direct-segment id) and an ST2 (same id) from a PFCP session; the
# interwork node (z2, `afi-safi mup segment interwork`) resolves the ST2 to
# z1's End.DT46 Direct segment by the MUP Extended Community. Needs
# `pfcp-inject` on the host PATH and root netns (kernel VRF + seg6local).
bgp_mup_interwork:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mup_interwork"

# MUP Direct segment in the N6 VRF (the book ch-02-35 two-VRF example): the
# ST2 originates from the RAN-facing N3 VRF (rd 65000:100), the DSD from
# the internet-facing N6 VRF (rd 65000:200), and the interwork node (z2)
# resolves the ST2 to the N6 Direct segment purely by the shared
# Direct-segment id 1:2 — across VRFs and RDs, keeping post-decap uplink
# lookups out of the RAN table. Needs `pfcp-inject` on the host PATH and
# root netns (kernel VRF + seg6local).
bgp_mup_direct_segment_n6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mup_direct_segment_n6"

# MUP dual-ST: two VRFs (st1 downlink + st2 uplink) bind the same Network
# Instance, so one PFCP session originates BOTH Session-Transformed routes
# (Type-1 + Type-2), received by the peer. Needs `pfcp-inject` on the host
# PATH (cargo build --release -p pfcp-inject; copy to /usr/bin).
bgp_mup_dual_st:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mup_dual_st"

# MUP cross-VRF import: a PE originates an ISD route in one VRF (rd 65501:20)
# and imports it into a DIFFERENT VRF (rd 65501:10) purely by route-target,
# proving per-VRF MUP import is RT-matched (like VPNv4/v6), not RD-matched.
# Needs root netns (kernel VRF + seg6local for the End.DT46 install).
bgp_mup_vrf_import:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mup_vrf_import"

# MUP dynamic export RT: a controller ST2 is originated with no export
# route-target, then `set vrf mobile-up mup route-target export 100:10` is
# applied at runtime — the already-originated ST2 must be re-stamped with
# rt:100:10 and re-advertised so the peer's per-VRF view (imports 100:10)
# populates. Needs `pfcp-inject` on the host PATH and root netns (kernel VRF
# for the export-RT to flow through the RIB Vrf row).
bgp_mup_dynamic_rt:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mup_dynamic_rt"

# MUP peer-down withdraw: z1 originates an ISD carrying rt 65501:10 that z2
# imports into VRF N3 (rd 65501:99) by route-target. When z1 is stopped, z2's
# peer-down cleanup must withdraw the ISD from BOTH its main MUP Loc-RIB and
# N3's RT-imported copy — the regression test for the leaked per-VRF copy.
bgp_mup_peerdown:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_mup_peerdown"

rib_static_ipv6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@rib_static_ipv6"

# A static route with nexthops at different metrics: the members that
# resolve are in the kernel, through link flaps, a gateway that stops
# resolving and a backup that is down at commit.
static_floating:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@static_floating"

# A route the RIB replaces goes into the kernel before the old one leaves,
# so the prefix always has a route.
rib_route_replace_in_place:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@rib_route_replace_in_place"

rib_route_replace_in_place_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@rib_route_replace_in_place_v6"

static_srv6_nht:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@static_srv6_nht"

bgp_srv6_nht:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_srv6_nht"

# A protocol taken out of the configuration closes its sockets, and those of
# the BFD and STAMP instances it ran with.
protocol_removal_sockets:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@protocol_removal_sockets"

# Run all IS-IS tests.
isis:
	rm -rf allure-results
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=20 --tags "@isis"

isis_lan_dis_reelection:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_lan_dis_reelection"

# "No identity, no wire": an enabled circuit without a configured NET
# must stay Hello-silent (no 0000.0000.0000 impostor neighbor on the
# peer) and come up promptly once the NET lands.
isis_no_net_gate:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_no_net_gate"

# A DIS that loses its circuit must purge the pseudonode LSP it originated
# rather than leave it to age out over MaxAge (~20 min). Slow by nature:
# the purged copy has to outlive ZeroAgeLifetime (60s) before eviction.
isis_lan_dis_pseudonode_purge:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_lan_dis_pseudonode_purge"

isis_topology_output:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_topology_output"

# P2P circuits send LSPs/CSNPs/PSNPs to AllISs, not the neighbour's MAC:
# hardware NOSes that trap IS-IS by group DMAC drop unicast IS-IS frames.
isis_p2p_allis:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_p2p_allis"

# Run all BFD tests.
bfd:
	rm -rf allure-results
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=20 --tags "@bfd"

isis_ipv6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_ipv6"

isis_interface_metric:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_interface_metric"

isis_multi_topology:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_multi_topology"

isis_tilfa_srv6_mt2:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_tilfa_srv6_mt2"

isis_flex_srv6_mt2:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_flex_srv6_mt2"

isis_srv6_base:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_srv6_base"

isis_srv6_large_lan:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_srv6_large_lan"

isis_fragmentation_ipv6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_fragmentation_ipv6"

isis_fragmentation_ipv4:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_fragmentation_ipv4"

isis_l1p2p:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_l1p2p"

isis_tilfa:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_tilfa"

isis_tilfa_split_beyond_first_hop:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_tilfa_split_beyond_first_hop"

isis_tilfa_remote_parallel_links:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_tilfa_remote_parallel_links"

isis_srmpls:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_srmpls"

# Live dataplane switchover: SR-MPLS -> SRv6 classic -> SRv6 uSID ->
# SR-MPLS on the RFC 9855 playset topology, each phase applied as a
# whole-config replace (vtyctl apply -f). ~10 namespaces, several
# convergence waits — give it a few minutes.
isis_sr_switchover:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_sr_switchover"

isis_sr_dataplane_choice:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_sr_dataplane_choice"

ospfv3_sr_dataplane_choice:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospfv3_sr_dataplane_choice"

system_hostname:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@system_hostname"

system_hostname_os:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@system_hostname_os"

system_hostname_protocols:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@system_hostname_protocols"

isis_l1l2:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_l1l2"

# RFC 9666 Area Proxy: an L1 area elects an Area Leader, originates one
# Proxy LSP for the whole area, and hides its topology from the L2
# backbone. Includes a leader-failover scenario that waits out the dead
# leader's adjacency hold time.
isis_area_proxy:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_area_proxy"

# RFC 9666 Area Proxy + Segment Routing: merged SRGB and copied
# Prefix-SIDs in the Proxy LSP, and the anycast Area SID terminated
# with a label pop at the Inside Edge Router.
isis_area_proxy_sr:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_area_proxy_sr"

# RFC 3787 section 4: an overloaded router stays reachable and carries no
# transit. The bit comes from a graceful restart that runs out of time.
isis_overload:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_overload"

# The same inside an RFC 9666 area: the Proxy LSP drops what is behind the
# overloaded router and keeps the rest.
isis_area_proxy_overload:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_area_proxy_overload"

# After a graceful restart, called off or gone through, the router computes
# routes again, and an Area Proxy edge has its backbone adjacency back.
isis_gr_resume:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_gr_resume"

# Area Proxy with the overload bit and a link drained by metric 16777215 at
# once: an overloaded edge stays in the Proxy LSP beside a drained one, and
# two overloaded edges are in it together only if they reach each other.
isis_drain_overload_edge:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_drain_overload_edge"

isis_drain_overload_split:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_drain_overload_split"

tilfa_bfd:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@tilfa_bfd"

ospfv2_bfd_frr:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospfv2_bfd_frr"

ospfv3_bfd_frr:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospfv3_bfd_frr"

# OSPFv2 sibling of ecmp_bfd_evict: proves the evicted leg comes BACK.
# OSPF has no BFD-up event (the down path unsubscribes), so the restore
# rides the adjacency re-forming in bfd_reconcile_nbr.
ospf_ecmp_bfd_evict:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospf_ecmp_bfd_evict"

ecmp_bfd_evict:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ecmp_bfd_evict"

isis_redist:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_redist"

isis_hello_auth_keychain:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_hello_auth_keychain"

key_chain_lifetime:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@key_chain_lifetime"

isis_vrf_keychain:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_vrf_keychain"

isis_passive:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_passive"

isis_vrf_late_enslave:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_vrf_late_enslave"

vrf_phantom_instance:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@vrf_phantom_instance"

interface_vrf_binding:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@interface_vrf_binding"

vrf_connected_route:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@vrf_connected_route"

l3vpn_dual_ce:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@l3vpn_dual_ce"

bgp_vrf_runtime_neighbor:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_runtime_neighbor"

bgp_vrf_neighbor_afi_policy:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_neighbor_afi_policy"

bgp_vrf_neighbor_as_path:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_neighbor_as_path"

bgp_tcp_ao_rollover:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_tcp_ao_rollover"

bgp_vrf_neighbor_auth:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_neighbor_auth"

bgp_vrf_neighbor_next_hop:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_neighbor_next_hop"

bgp_vrf_neighbors_multihop:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_neighbors_multihop"

bgp_vrf_neighbor_enforce_first_as:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_neighbor_enforce_first_as"

bgp_vrf_neighbor_rr_client:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_neighbor_rr_client"

bgp_vrf_neighbor_show:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_neighbor_show"

bgp_vrf_neighbor_add_path:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_neighbor_add_path"

bgp_vrf_redistribute:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_redistribute"

bgp_vrf_ospf_redist:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_ospf_redist"

isis_afi_enable:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_afi_enable"

isis_endx_ipv6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_endx_ipv6"

# IS-IS BFD over IPv6. The `_echo` targets exercise the Echo scenarios, which
# require the cradle engine (`/usr/bin/cradle`, from the cradle-rs package) for
# the IPv6 Echo dataplane and XDP-capable namespaces; the plain targets run only
# the no-echo scenario.
isis_bfd_ipv6_p2p:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_bfd_ipv6_p2p and not @bfd_echo"

isis_bfd_ipv6_p2p_echo:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_bfd_ipv6_p2p and @bfd_echo"

isis_bfd_ipv6_lan:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_bfd_ipv6_lan and not @bfd_echo"

isis_bfd_ipv6_lan_echo:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_bfd_ipv6_lan and @bfd_echo"

# IS-IS BFD over IPv4. The `_echo` targets exercise the Echo scenarios, which
# require the cradle engine (`/usr/bin/cradle`, from the cradle-rs package) for
# the Echo dataplane and XDP-capable namespaces; the plain targets run only the
# no-echo scenario.
isis_bfd_ipv4_p2p:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_bfd_ipv4_p2p and not @bfd_echo"

isis_bfd_ipv4_p2p_echo:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_bfd_ipv4_p2p and @bfd_echo"

isis_bfd_ipv4_p2p_autoattach:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_bfd_ipv4_p2p and @bfd_autoattach"

isis_bfd_ipv4_lan:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_bfd_ipv4_lan and not @bfd_echo"

isis_bfd_ipv4_lan_echo:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@isis_bfd_ipv4_lan and @bfd_echo"

ospf_clear_neighbor:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospf_clear_neighbor"

ospfv2_nssa_base:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospfv2_nssa_base"

ospfv2_stub_base:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospfv2_stub_base"

ospfv3_nssa:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospfv3_nssa"

bgp_peer_down_cleanup:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_peer_down_cleanup"

bgp_ipv6_over_v4_session:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_ipv6_over_v4_session"

ospfv2_tilfa:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospfv2_tilfa"

ospfv3_tilfa:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ospfv3_tilfa"

te_metric_static:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@te_metric_static"

bgp_ls_te_metric:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_ls_te_metric"

stamp_te_metric:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@stamp_te_metric"

stamp_v6_te_metric:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@stamp_v6_te_metric"

stamp_loss:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@stamp_loss"

bgp_evpn_capability:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_capability"

bgp_evpn_es:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_es"

# The per-ES Ethernet A-D routes carry the route targets of the segment's EVIs
# (RFC 7432 8.2.1.1), so that FRR activates the PE on the segment.
bgp_evpn_per_es_ad_rt:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_per_es_ad_rt"

bgp_evpn_single_active:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_single_active"

bgp_evpn_single_active_remote:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_single_active_remote"

bgp_evpn_single_active_no_forwarder:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_single_active_no_forwarder"

bgp_evpn_single_active_conflict:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_single_active_conflict"

bgp_evpn_fast_recovery:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_fast_recovery"

bgp_vrf_evpn_type5:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_evpn_type5"

# One PE's prefix imported as both VPNv4 and EVPN Type-5 under one RD:
# withdrawing either copy must leave the other in the VRF.
bgp_vrf_vpn_evpn_same_rd:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_vpn_evpn_same_rd"

# A VRF never re-exports an imported route: a PE that stops originating a
# prefix stops exporting it, and a prefix no PE originates leaves the VPN.
bgp_vrf_import_no_reexport:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_import_no_reexport"

# An inter-as-hybrid VRF re-exports an imported route with this PE's
# forwarding attributes, not the origin's SRv6 SID / Router's MAC /
# encapsulation — scripted Type-5 speaker (tests/scripts/bgp_evpn_type5_send.py).
bgp_vrf_hybrid_reexport_attrs:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_hybrid_reexport_attrs"

# `router bgp vrf X gateway-pe`: one VRF between an EVPN VXLAN fabric and an
# SRv6 L3VPN core (RFC 10039). Kernel dataplane only.
bgp_vrf_gateway_pe:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_gateway_pe"

# A gateway whose fabric and core have one route reflector: its routes do not
# have the reflection path of those they came from. Kernel dataplane only.
bgp_vrf_gateway_rr:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_gateway_rr"

# Two `inter-as-hybrid` ASBRs of one AS behind a route reflector: a route its
# origin withdraws does not stay on the copies they have of each other.
bgp_vrf_hybrid_rr:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_hybrid_rr"

# An `inter-as-hybrid` ASBR that is the route reflector of its PEs: they have
# each other's routes, and not the copies it makes for the other AS.
bgp_vrf_hybrid_reflector:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_hybrid_reflector"

bgp_vrf_hybrid_type5:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_hybrid_type5"

bgp_vrf_hybrid_both_tables:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_hybrid_both_tables"

# Two gateways of one fabric and a third behind the core, with `domain-id`: a
# route that comes back is found by its D-PATH. Kernel dataplane only.
bgp_vrf_gateway_d_path:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_gateway_d_path"

# D-PATH (RFC 10039): relayed with EVPN and VPN routes, never sent to a CE, and
# a withdrawal on an IPv4 route. Scripted speakers.
bgp_d_path:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_d_path"

# `router bgp afi-safi X network P wait-for evpn`: a prefix announced only
# while a session has delivered the EVPN routes.
bgp_network_wait_for:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_network_wait_for"

# `router bgp vrf X afi-safi {ipv4|ipv6|evpn} policy`: what a VRF imports and
# exports. Two gateways of a VXLAN fabric. Kernel dataplane only.
bgp_vrf_policy:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_policy"

# A VRF's tables end in an unreachable default, and its SRv6 routes still
# forward. Kernel dataplane only.
bgp_vrf_srv6_throw:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_srv6_throw"

# `router bgp vrf X segment-routing srv6 function`: two PEs that share a
# locator give a VRF the same End.DT46 SID. Kernel dataplane only.
bgp_vrf_srv6_function:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_srv6_function"

bgp_vrf_follow_change:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_follow_change"

bgp_vrf_same_rd_pes:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_same_rd_pes"

# SRv6 VPNv4/VPNv6 routes over unnumbered sessions, relayed by two exits.
# Kernel dataplane only.
bgp_unnumbered_srv6_vpn:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_unnumbered_srv6_vpn"

bgp_evpn_outpolicy_undef:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_outpolicy_undef"

# `default-encapsulation vxlan`: an EVPN route without the Encapsulation
# community, from a scripted speaker.
bgp_evpn_default_encapsulation:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_default_encapsulation"

# `set ext-community` replace on an EVPN route keeps the Encapsulation and
# EVPN communities.
bgp_evpn_set_ext_community:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_set_ext_community"

bgp_route_map_match:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_route_map_match"

bgp_policy_dynamic_update:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_policy_dynamic_update"

bgp_table_map:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_table_map"

bgp_v6_table_map:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_v6_table_map"

bgp_community:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_community"

bgp_neighbor_group:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_neighbor_group"

bgp_unnumbered_neighbor:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_unnumbered_neighbor"

bgp_unnumbered_sharded:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_unnumbered_sharded"

bgp_unnumbered_remote_as_external:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_unnumbered_remote_as_external"

dhcp_client:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@dhcp_client"

dhcp_client_dual_wan:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@dhcp_client_dual_wan"

dhcp_client_vrf:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@dhcp_client_vrf"

dhcp_client_dns:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@dhcp_client_dns"

dhcpv6_client:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@dhcpv6_client"

dhcpv6_client_pd:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@dhcpv6_client_pd"

dhcpv6_client_pd_lan:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@dhcpv6_client_pd_lan"

ra_prefix:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ra_prefix"

static_unreachable:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@static_unreachable"

vrf_delete_routes:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@vrf_delete_routes"

dhcpv6_client_dns:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@dhcpv6_client_dns"

ra_host:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ra_host"

ra_host_dns:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@ra_host_dns"

nd_show:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@nd_show"

nd_vrf_move:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@nd_vrf_move"

# Requires /usr/bin/cradle (the cradle-rs engine binary) — see the
# feature header for the install one-liner.
cradle_spawn:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@cradle_spawn"

# zebra-rs as the control plane of stock fd.io VPP (Phase 0 of
# docs/design/vpp-zebra-rs-plan.md): one VPP per router namespace, linux-cp
# taps for zebra-rs, linux-nl mirroring the kernel into VPP's FIB.
# Requires VPP v26.06 or later with the linux_cp, linux_nl, memif, tap, ping,
# osi and ppp plugins: the packaged /usr/bin/vpp, or a build tree named by
#   ZEBRA_VPP_BIN=<build>/bin/vpp ZEBRA_VPP_PLUGIN_PATH=<build>/lib/<arch>/vpp_plugins
# (vppctl is taken from the directory of vpp). See the feature header.
vpp_baseline:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@vpp_baseline"

# zebra-rs programs VPP's FIB through the cradle plugin of VPP (Phase 2 of
# docs/design/vpp-zebra-rs-plan.md): the routers of vpp_baseline, with linux-nl
# no longer mirroring routes. Requires a VPP built from the tree that has
# src/plugins/cradle, named as for vpp_baseline:
#   ZEBRA_VPP_BIN=<build>/bin/vpp ZEBRA_VPP_PLUGIN_PATH=<build>/lib/<arch>/vpp_plugins
vpp_cradle:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@vpp_cradle"

# EVPN BUM over SRv6 P2MP, cradle-engine mode. Requires /usr/bin/cradle.
bgp_evpn_srv6_p2mp:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_srv6_p2mp"

# EVPN VPWS multihoming: Type-1 under the segment ESI, DF-elected P/B.
bgp_evpn_vpws_multihoming:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_vpws_multihoming"

# EVPN df-election startup-delay: a booting PE withholds its ES routes and
# stays out of the election until the timer fires. Waits out a 50s hold, so
# this target runs longer than most.
bgp_evpn_vpws_startup_delay:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_vpws_startup_delay"

# EVPN VPWS over VXLAN (RFC 8365 §6): Type-1 with the VNI in the label
# field + VXLAN Encapsulation EC, mixed-encap migration. Signalling only.
bgp_evpn_vpws_vxlan:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_vpws_vxlan"

# EVPN VPWS multihoming over VXLAN: P/B failover re-binds VTEP and VNI
# (per-PE downstream-assigned labels). Signalling only.
bgp_evpn_vpws_vxlan_multihoming:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_vpws_vxlan_multihoming"

# EVPN VPWS over MPLS (RFC 8365 §5.1.3): Type-1 with a per-service label
# from the dynamic block and NO Encapsulation EC. Signalling only.
bgp_evpn_vpws_mpls:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_vpws_mpls"

# EVPN Type-5 over SRv6 (End.DT46) with CE-to-CE forwarding. Kernel
# dataplane only — no cradle engine needed.
bgp_evpn_srv6_type5:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_srv6_type5"

# EVPN Type-2 / Type-3 over SRv6 (End.DT2U / End.DT2M) signalling — the
# `afi-safi evpn encapsulation srv6` leaf. Control-plane only, so no
# cradle engine needed (the L2 datapath for those SIDs is the tee).
bgp_evpn_srv6_macip:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_srv6_macip"

# EVPN E-Tree (RFC 8317) leaf ACs: the commit-time cradle requirement, the
# roles in the managed cradle engine (also across a respawn), local leaf
# isolation, and the Type-2 leaf flag reaching the remote engine's FDB.
# Needs zebra-rs's `--feature etree` and a cradle with SetEtreeRole (1.1.4).
bgp_evpn_etree:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_etree"

# EVPN-over-SRv6 L2 service SIDs follow the locator lifecycle: routes
# originated before the locator resolves, a prefix move, and withdrawal.
bgp_evpn_srv6_sid_lifecycle:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_srv6_sid_lifecycle"

# EVPN-over-SRv6 through a route reflector: the L2 Service TLV must
# survive reflection (the RR and the far PE carve no SID of their own).
bgp_evpn_srv6_rr:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_srv6_rr"

# L2 (End.DT2U/DT2M) and L3 (End.DT46) EVPN-over-SRv6 on one PE, both
# carving from the same locator's SID pool.
bgp_evpn_srv6_irb:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_srv6_irb"

# A node's own MAC addresses (the bridge's and its ports', the kernel's
# `permanent` FDB rows) are never originated as Type-2 routes, and a
# peer's Type-2 for one of them never touches the local row (#2362).
bgp_evpn_local_mac:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_local_mac"

# Review finding #7: EVPN AddPath members must receive every candidate and
# have a superseded path-id withdrawn on a flip (IPv4 / IPv6 Type-5 twins).
bgp_evpn_addpath_flip:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_addpath_flip"

bgp_evpn_addpath_flip_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_addpath_flip_v6"

bgp_interas_option_c:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_interas_option_c"

bgp_interas_option_a:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_interas_option_a"

bgp_interas_option_b:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_interas_option_b"

bgp_vpnv4_rr_transit_label:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vpnv4_rr_transit_label"

# Review finding #8: the VPNv6 twin — a next-hop-self transit must advertise
# its own label and hold a swap ILM behind it.
bgp_vpnv6_rr_transit_label:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vpnv6_rr_transit_label"

bgp_vpnv6_transit_label_at_receive:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vpnv6_transit_label_at_receive"

# Review finding #9: LLGR stale rows must expire per family (VPNv6 / EVPN twins).
bgp_vpnv6_llgr_stale_expiry:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vpnv6_llgr_stale_expiry"

bgp_evpn_llgr_stale_expiry:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_evpn_llgr_stale_expiry"

# Review finding #15: a prefix withdrawn after an attribute change inside one
# MRAI window must not be re-announced at the flush (IPv4 / IPv6 twins).
bgp_update_group_cache_desync:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_update_group_cache_desync"

bgp_update_group_cache_desync_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_update_group_cache_desync_v6"

# Review finding #11: ORIGINATOR_ID / CLUSTER_LIST received from an eBGP peer
# are discarded on ingest, well-formed or not (IPv4 / IPv6 twins).
bgp_ebgp_rr_attr_discard:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_ebgp_rr_attr_discard"

bgp_ebgp_rr_attr_discard_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_ebgp_rr_attr_discard_v6"

# An edited set reaches the callers of a policy that uses it, and
# `set ext-community` / `set large-community`.
bgp_policy_set_update:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_policy_set_update"

# A `match` on a named set that is deleted from a policy is no longer in force.
bgp_policy_match_removed:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_policy_match_removed"

# An outbound policy runs before remove-private-as, as-override and the
# prepend of the local AS, as on FRR.
bgp_out_policy_as_path:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_out_policy_as_path"

# Review finding #12: enforce-first-as judges the AS_PATH the neighbor sent,
# not the local-as ingress prepend; a failing route is treat-as-withdraw
# (IPv4 / IPv6 twins).
bgp_enforce_first_as_local_as:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_enforce_first_as_local_as"

bgp_enforce_first_as_local_as_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_enforce_first_as_local_as_v6"

# Found while fixing review finding #12: an UPDATE rejected by an inbound
# loop check still withdraws the neighbor's earlier path (IPv4 / IPv6 twins).
bgp_inbound_loop_withdraw:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_inbound_loop_withdraw"

bgp_inbound_loop_withdraw_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_inbound_loop_withdraw_v6"

# A Clos whose spines share an AS: the looped copy of a leaf route a leaf
# sends back to a spine must not make it reinstall and re-send its best.
bgp_clos_looped_update_quiet:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_clos_looped_update_quiet"

# At N>1 a redistributed IPv4 route lives in the pool: a neighbor that comes
# up later learns it, and it outranks a peer's path for the same prefix.
bgp_shard_redistribute_v4:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_shard_redistribute_v4"

# Review finding #14: with maximum-paths above 1 a neighbor is sent the best
# path, not a multipath member (IPv4 / IPv6 twins).
bgp_multipath_advertise_winner:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_multipath_advertise_winner"

bgp_multipath_advertise_winner_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_multipath_advertise_winner_v6"

# Review finding #20: a labeled-unicast neighbor that comes up late is dumped
# the best path, not the newest candidate (IPv4 / IPv6 twins).
bgp_lu_session_up_winner:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_lu_session_up_winner"

bgp_lu_session_up_winner_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_lu_session_up_winner_v6"

# Review finding #10: the best path does not depend on candidate order with
# MED in play; an unchanged re-advertisement does not move it (IPv4 / IPv6).
bgp_med_order_independent:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_med_order_independent"

bgp_med_order_independent_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_med_order_independent_v6"

# router bgp bestpath always-compare-med / med missing-as-worst, set and
# deleted at runtime (IPv4 / IPv6 twins).
bgp_med_knobs:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_med_knobs"

bgp_med_knobs_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_med_knobs_v6"

# Review finding #16: an AddPath neighbor's outbound policy applies on the
# route-change path too (IPv6 gate; IPv4 twin as the control).
bgp_addpath_policy_out:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_addpath_policy_out"

bgp_addpath_policy_out_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_addpath_policy_out_v6"

# Review findings #17 / #18: an AddPath path the egress refuses is withdrawn
# by its path-id; the outbound re-sync reconciles every path-id (IPv4 gates,
# IPv6 twins as controls).
bgp_addpath_refused_withdraw:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_addpath_refused_withdraw"

bgp_addpath_refused_withdraw_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_addpath_refused_withdraw_v6"

bgp_addpath_soft_out:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_addpath_soft_out"

bgp_addpath_soft_out_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_addpath_soft_out_v6"

# Review finding #23: an AddPath neighbor follows the next-hop's
# reachability — N=1 IPv4 / IPv6 and a sharded-RIB IPv4 run.
bgp_addpath_nht:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_addpath_nht"

bgp_addpath_nht_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_addpath_nht_v6"

bgp_shard_addpath_nht:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_shard_addpath_nht"

# Review finding #24: a route-target change takes effect on the routes
# already held (import and export, IPv4 / IPv6).
bgp_vrf_rt_change:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_rt_change"

bgp_vrf_local_import:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_local_import"

bgp_vrf_rt_change_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_rt_change_v6"

# Review finding #19: RT Constraint membership that changes mid-session
# takes effect (IPv4 / IPv6).
bgp_rtc_mid_session:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_rtc_mid_session"

# Review finding #27: Flowspec and SR Policy egress pass the shared gates
# (communities, AS_PATH, session-up dump, a withdraw for a neighbor the new
# best no longer reaches) — IPv4 / IPv6 twins of each.
bgp_flowspec_egress:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_flowspec_egress"

bgp_flowspec_egress_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_flowspec_egress_v6"

bgp_sr_policy_egress:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_sr_policy_egress"

bgp_sr_policy_egress_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_sr_policy_egress_v6"

# Review finding #29: an unnumbered neighbor gets the IPv4 routes it was
# skipped for while our link-local was unknown (IPv4 unicast only).
bgp_unnumbered_link_local_gap:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_unnumbered_link_local_gap"

bgp_fib_pending_sharded_dump:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_fib_pending_sharded_dump"

bgp_rtc_mid_session_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_rtc_mid_session_v6"

# Review finding #22: the group egress engine (ZEBRA_BGP_EGRESS_GROUP_TASK=1)
# withdraws a route whose next-hop stopped resolving from the first
# configured neighbor too (IPv4 unicast only — the engine's family).
bgp_group_egress_nht_withdraw:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_group_egress_nht_withdraw"

# Review finding #25: with the per-peer egress task at N=1 a route a late
# peer learned from the session-up dump is withdrawn (IPv4 unicast only).
bgp_peer_egress_sync_withdraw:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_peer_egress_sync_withdraw"

# Review finding #21 (the router-id item): a BGP router-id change —
# configured or `system router-id` — resets the sessions so each neighbor
# learns the new identifier (IPv4 / IPv6).
bgp_router_id_change:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_router_id_change"

bgp_router_id_change_v6:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_router_id_change_v6"

bgp_lu_rr_transit_label:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_lu_rr_transit_label"

bgp_lu_dynamic_transit_review:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_lu_dynamic_transit_review"

bgp_interas_option_ab:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_interas_option_ab"

bgp_port:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_port"

bgp_ip_transparent:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_ip_transparent"

bgp_update_source_interface:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_update_source_interface"

bgp_vrf_update_source_interface:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_vrf_update_source_interface"

bgp_local_as:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_local_as"

bgp_update_error_notification:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_update_error_notification"

bgp_unknown_attr_transitive:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_unknown_attr_transitive"

# A gateway resolves through the route the RIB prefers at its prefix,
# not the first in stored order: after a flap the connected route is
# back behind the route that covered its subnet in the outage.
rib_resolve_preferred_route:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@rib_resolve_preferred_route"

# Fast external failover: a direct single-hop eBGP session must be reset
# the moment its veth link goes down (both ends — carrier drops on both),
# recover on link-up without waiting out connect-retry, and survive the
# same link cut when `fast-external-failover false` is set.
bgp_fast_external_failover:
	mkdir -p allure-results
	$(CUCUMBER) -- --concurrency=1 --tags "@bgp_fast_external_failover"

generate:
	rm -rf allure-report
	allure generate

open:
	rm -rf allure-report
	allure generate
	allure open

FEATURE_FILES := $(wildcard tests/features/*.feature)
DOC_FILES     := $(patsubst tests/features/%.feature,docs/%.md,$(FEATURE_FILES))

# Every page under docs/ is generated from a feature, so a page with
# no feature behind it is stale: `make docs` can neither refresh it nor
# notice it has gone wrong. Fail rather than leave one sitting there
# looking as maintained as the rest.
docs: $(DOC_FILES)
	@orphans=$$(for d in docs/*.md; do \
	    [ -e "$$d" ] || continue; \
	    b=$$(basename "$$d" .md); \
	    [ -f "tests/features/$$b.feature" ] || echo "  $$d"; \
	done); \
	if [ -n "$$orphans" ]; then \
	    echo "error: docs/ pages with no tests/features/<name>.feature:"; \
	    echo "$$orphans"; \
	    echo "delete them, or restore the feature they document."; \
	    exit 1; \
	fi

docs/%.md: tests/features/%.feature docs/feature2md.sh FORCE
	docs/feature2md.sh $< $@

FORCE:

.PHONY: bgp_vrf_gateway_d_path bgp_policy_set_update bgp_policy_match_removed bgp_out_policy_as_path bgp_evpn_per_es_ad_rt bgp_srv6_replace_locator bgp_loopback_igp_move bgp_mutual_nexthop bgp_promoted_repair bgp_vrf_far_next_hop bgp_vrf_ce_own_loopback rib_resolve_preferred_route bgp_monitor_trace ospf_monitor_trace isis_monitor_trace rib_monitor_trace ospf_ecmp_bfd_evict ecmp_bfd_evict ospfv2_bfd_frr ospfv3_bfd_frr tilfa_bfd all run ibgp ebgp rr rib_static_ipv6 static_floating rib_route_replace_in_place rib_route_replace_in_place_v6 static_srv6_nht bgp_srv6_nht isis_ipv6 isis_srv6_base isis_tilfa_srv6_mt2 isis_flex_srv6_mt2 isis_fragmentation_ipv6 isis_fragmentation_ipv4 isis_l1p2p isis_tilfa isis_srmpls isis_sr_switchover isis_sr_dataplane_choice ospfv3_sr_dataplane_choice system_hostname system_hostname_os system_hostname_protocols protocol_removal_sockets isis_l1l2 isis_area_proxy isis_area_proxy_sr isis_overload isis_area_proxy_overload isis_gr_resume isis_drain_overload_edge isis_drain_overload_split isis_redist isis_redist_policy isis_redistribute_dhcp isis_hello_auth_keychain isis_vrf_keychain key_chain_lifetime isis_passive isis_afi_enable isis_endx_ipv6 isis_bfd_ipv6_p2p isis_bfd_ipv6_p2p_echo isis_bfd_ipv6_lan isis_bfd_ipv6_lan_echo isis_bfd_ipv4_p2p isis_bfd_ipv4_p2p_echo isis_bfd_ipv4_lan isis_bfd_ipv4_lan_echo ospf_clear_neighbor ospfv2_nssa_base ospfv2_stub_base ospfv2_tilfa ospfv3_nssa ospfv3_tilfa stamp_te_metric stamp_v6_te_metric stamp_loss bgp_ls_te_metric te_metric_static bgp_peer_down_cleanup bgp_ipv6_over_v4_session bgp_evpn_capability bgp_vrf_evpn_type5 bgp_vrf_vpn_evpn_same_rd bgp_vrf_import_no_reexport bgp_vrf_hybrid_reexport_attrs bgp_vrf_gateway_pe bgp_vrf_gateway_rr bgp_vrf_hybrid_rr bgp_vrf_hybrid_reflector bgp_vrf_hybrid_type5 bgp_vrf_hybrid_both_tables bgp_d_path bgp_network_wait_for bgp_vrf_policy bgp_vrf_srv6_function bgp_vrf_srv6_throw bgp_vrf_follow_change bgp_vrf_same_rd_pes bgp_unnumbered_srv6_vpn bgp_evpn_outpolicy_undef bgp_evpn_default_encapsulation bgp_evpn_set_ext_community bgp_route_map_match bgp_policy_dynamic_update bgp_table_map bgp_v6_table_map bgp_community bgp_neighbor_group bgp_unnumbered_neighbor bgp_unnumbered_sharded bgp_unnumbered_remote_as_external bgp_unnumbered_multipath bgp_unnumbered_multipath_sharded dhcp_client dhcp_client_dual_wan dhcp_client_vrf dhcp_client_dns dhcpv6_client dhcpv6_client_dns dhcpv6_client_pd dhcpv6_client_pd_lan ra_prefix static_unreachable vrf_delete_routes ra_host ra_host_dns nd_show nd_vrf_move cradle_spawn bgp_evpn_srv6_p2mp bgp_evpn_srv6_type5 bgp_evpn_srv6_macip bgp_evpn_etree bgp_evpn_srv6_sid_lifecycle bgp_evpn_srv6_rr bgp_evpn_srv6_irb bgp_interas_option_c bgp_interas_option_a bgp_interas_option_b bgp_interas_option_ab bgp_vpnv4_rr_transit_label bgp_vpnv6_rr_transit_label bgp_vpnv6_transit_label_at_receive bgp_lu_rr_transit_label bgp_lu_dynamic_transit_review bgp_port bgp_ip_transparent bgp_update_source_interface bgp_vrf_update_source_interface bgp_local_as bgp_unknown_attr_transitive bgp_update_error_notification bgp_fast_external_failover bgp_mp_reach_ipv4 bgp_evpn_type5_overlay_index bgp_ebgp_local_pref_ignore bgp_ebgp_local_pref_ignore_v6 bgp_dynamic_neighbors bgp_rr_client_to_nonclient bgp_rr_client_to_nonclient_v6 bgp_update_group_next_hop_knobs bgp_update_group_next_hop_knobs_v6 bgp_update_group_live_policy_out bgp_update_group_live_policy_out_v6 bgp_update_group_source_withdraw bgp_update_group_source_withdraw_v6 bgp_lu_addpath_resend bgp_lu_addpath_resend_v6 l3vpn_dual_ce bgp_vrf_runtime_neighbor bgp_vrf_neighbor_afi_policy bgp_vrf_neighbor_as_path bgp_tcp_ao_rollover bgp_vrf_neighbor_auth bgp_vrf_neighbor_next_hop bgp_vrf_neighbors_multihop bgp_vrf_neighbor_enforce_first_as bgp_vrf_neighbor_rr_client bgp_vrf_neighbor_show bgp_vrf_neighbor_add_path bgp_evpn_vpws_multihoming bgp_evpn_vpws_startup_delay bgp_evpn_vpws_vxlan bgp_evpn_vpws_vxlan_multihoming bgp_evpn_vpws_mpls bgp_evpn_local_mac bgp_evpn_addpath_flip bgp_evpn_addpath_flip_v6 bgp_vpnv6_llgr_stale_expiry bgp_evpn_llgr_stale_expiry bgp_update_group_cache_desync bgp_update_group_cache_desync_v6 bgp_ebgp_rr_attr_discard bgp_ebgp_rr_attr_discard_v6 bgp_enforce_first_as_local_as bgp_enforce_first_as_local_as_v6 bgp_inbound_loop_withdraw bgp_inbound_loop_withdraw_v6 bgp_clos_looped_update_quiet bgp_shard_redistribute_v4 bgp_redistribute_kernel bgp_redistribute_route_change bgp_redistribute_source_change kernel_route_scope_link kernel_route_link_gone kernel_route_nexthop_object bgp_redistribute_kernel_restart bgp_redistribute_dhcp bgp_vrf_redistribute_dhcp bgp_vrf_redistribute_to_ce ospfv2_redistribute_kernel ospfv3_redistribute_kernel ospfv2_redistribute_dhcp ospfv3_redistribute_dhcp ospfv2_link_state_id ospfv2_redistribute_source_change ospfv3_redistribute_source_change bgp_multipath_advertise_winner bgp_multipath_advertise_winner_v6 bgp_lu_session_up_winner bgp_lu_session_up_winner_v6 bgp_med_order_independent bgp_med_order_independent_v6 bgp_med_knobs bgp_med_knobs_v6 bgp_addpath_policy_out bgp_addpath_policy_out_v6 bgp_addpath_refused_withdraw bgp_addpath_refused_withdraw_v6 bgp_addpath_local_routes bgp_addpath_soft_out bgp_addpath_soft_out_v6 bgp_addpath_nht bgp_addpath_nht_v6 bgp_shard_addpath_nht bgp_vrf_rt_change bgp_vrf_rt_change_v6 bgp_vrf_local_import bgp_rtc_mid_session bgp_rtc_mid_session_v6 bgp_router_id_change bgp_router_id_change_v6 bgp_group_egress_nht_withdraw bgp_peer_egress_sync_withdraw bgp_flowspec_egress bgp_flowspec_egress_v6 bgp_sr_policy_egress bgp_sr_policy_egress_v6 bgp_unnumbered_link_local_gap bgp_fib_pending_sharded_dump bgp_recursive_nexthop bgp_vrf_ce_import_fallback vpp_baseline vpp_cradle generate open docs FORCE
