# Appendix B: Supported RFCs and Internet-Drafts

This appendix lists the IETF standards that zebra-rs implements, grouped by
protocol area. Each entry names the document and gives a one-line summary of
what it specifies and how zebra-rs uses it. Foundational specifications that
several areas build on (Segment Routing architecture, TI-LFA, IGP Flexible
Algorithm, GTSM) are repeated in each relevant table so that every table reads
as a self-contained inventory.

Documents marked as an *Internet-Draft* were work-in-progress at the time of
implementation; the corresponding features track the referenced draft revision.

## BGP

| RFC / Internet-Draft | Description |
| --- | --- |
| RFC 4271 | A Border Gateway Protocol 4 (BGP-4) — the base path-vector protocol, FSM, and UPDATE processing. |
| RFC 4760 | Multiprotocol Extensions for BGP-4 (MP-BGP) — the MP_REACH / MP_UNREACH carriers for every AFI/SAFI. |
| RFC 2545 | Use of BGP-4 Multiprotocol Extensions for IPv6 inter-domain routing. |
| RFC 6793 | BGP support for four-octet (32-bit) Autonomous System numbers. |
| RFC 5396 | Textual Representation of Autonomous System (AS) Numbers — AS-path patterns are matched against asplain; `show bgp` prints a four-octet AS number as asdot. |
| RFC 5492 | Capabilities Advertisement with BGP-4 — OPEN-message capability negotiation. |
| RFC 2918 | Route Refresh Capability for BGP-4. |
| RFC 7313 | Enhanced Route Refresh (Begin/End-of-RIB markers for graceful soft-reconfiguration). |
| RFC 7911 | Advertisement of Multiple Paths in BGP (Add-Path). |
| RFC 8654 | Extended Message support for BGP (messages larger than 4096 octets). |
| RFC 4724 | Graceful Restart Mechanism for BGP (End-of-RIB signalling). |
| RFC 9494 | Long-Lived Graceful Restart for BGP (LLGR_STALE / NO_LLGR communities). |
| RFC 1997 | BGP Communities Attribute — including enforced NO_EXPORT and NO_ADVERTISE semantics. |
| RFC 8092 | BGP Large Communities Attribute. |
| RFC 4360 | BGP Extended Communities Attribute. |
| RFC 9012 | Tunnel Encapsulation Attribute, including the Color extended community. |
| RFC 7311 | The Accumulated IGP Metric Attribute for BGP (AIGP). |
| RFC 7606 | Revised Error Handling for BGP UPDATE messages (treat-as-withdraw / attribute discard). |
| RFC 9774 | Deprecation of AS_SET and AS_CONFED_SET in BGP (`as-sets-withdraw`, on by default). |
| RFC 9234 | Route Leak Prevention and Detection Using Roles in UPDATE and OPEN Messages — `otc-local-role`, the BGP Role capability and the Only-to-Customer attribute. |
| RFC 4456 | BGP Route Reflection — an alternative to full IBGP mesh. |
| RFC 6811 | BGP Prefix Origin Validation — every IPv4 and IPv6 unicast route received from a neighbor, in the default instance and in every VRF, and every labeled-unicast route (`label-v4`, `label-v6`) of the default instance, is given the state `valid`, `invalid` or `not-found` from the VRPs of `rpki cache` and `rpki static`. Policy alone acts on it (`match rpki`); it is not a step of best-path selection. See [RPKI Origin Validation](ch-02-51-bgp-rpki.md). |
| RFC 8210 | The Resource Public Key Infrastructure (RPKI) to Router Protocol, Version 1 — the client side, over TCP, optionally in a VRF and under TCP-AO: Reset and Serial Query, Serial Notify, the Refresh / Retry / Expire intervals, the Session ID rules, Error Reports. Router Key PDUs (BGPsec) are read and passed over. SSH and TLS transports are not offered. |
| RFC 6810 | The RPKI to Router Protocol (version 0) — what a session comes down to with a cache that speaks no higher version. |
| draft-ietf-sidrops-8210bis | The RPKI to Router Protocol, Version 2 (revision 31) — the version a session with a cache is opened in; with a cache that does not speak it the session comes down to version 1 or 0. The ASPA PDU: the ASPA records of a cache are learned, united with those of the other caches and of `rpki aspa`, and shown (`show rpki aspa`). The error codes of version 2, and its rule that a fatal error drops the cache's data at once. The order of the payload PDUs is not checked, and no Error Report is sent for a stalled transport. |
| draft-ietf-sidrops-aspa-verification | BGP AS_PATH Verification Based on Autonomous System Provider Authorization (ASPA) Objects (revision 33) — the AS_PATH of every IPv4 and IPv6 unicast route received from an eBGP neighbor that has an `otc-local-role`, in the default instance and in every VRF, is verified against the ASPA records of `rpki cache` and `rpki aspa`: the upstream procedure for a neighbor that is a customer, a peer, a route server or a route server's client, the downstream one for a provider. The outcome is `valid`, `invalid` or `unknown`, and policy alone acts on it (`match aspa`): an invalid route is not made ineligible without one, where the draft recommends that (§5.7). A change of the records is applied to the routes already received (§5.8), without a Route Refresh. A neighbor without a role is not verified, and there is no setting for a neighbor whose relationship differs by prefix (§6.4). See [Verifying the AS_PATH](ch-02-51-bgp-rpki.md#verifying-the-as_path). |
| RFC 8481 | Clarifications to BGP Origin Validation Based on RPKI — the state is set on received eBGP and iBGP routes alike and on the IPv4 and IPv6 unicast routes the router originates itself (`network`, redistribution; section 4: their origin is the router's own AS), in the default instance and in every VRF, and on the labeled-unicast ones of the default instance, and no policy is applied by default. |
| RFC 8097 | BGP Prefix Origin Validation State Extended Community — decoded and shown (`rpki-state:valid`, `not-found`, `invalid`); by default dropped from an eBGP neighbor, kept once from an iBGP one (the greatest state; a value above 2 discarded and logged), and not sent to an eBGP neighbor. With `rpki accept-state-community` on a neighbor, a router without VRPs of its own takes the state of the neighbor's routes from it, and keeps it from an eBGP neighbor; with `rpki send-state-community`, the IPv4 and IPv6 unicast routes sent to the neighbor carry the router's state of them. See [The validation state community](ch-02-51-bgp-rpki.md#the-validation-state-community). |
| RFC 8893 | Resource Public Key Infrastructure (RPKI) Origin Validation for BGP Export — toward an eBGP neighbor whose `local-as … replace-as`, `remove-private-as` or `as-override` changes the last AS of the path it is sent, an outbound `match rpki` of IPv4 or IPv6 unicast reads the state of the effective origin AS, in the default instance and in every VRF; a change of VRPs is sent again to such a neighbor. Confederations are not offered. The announcements not sent because they are invalid are not listed (section 4). See [The state as the neighbor gets it](ch-02-51-bgp-rpki.md#the-state-as-the-neighbor-gets-it). |
| RFC 9324 | Policy Based on the RPKI without Route Refresh — a change of VRPs is applied to the routes already received from the Adj-RIB-In, which is kept for every neighbor; no Route Refresh is sent. |
| RFC 2741 | AgentX subagent over a local Unix socket for [BGP monitoring](ch-02-52-bgp-snmp.md). |
| RFC 4273 | Read-only BGP4-MIB scalars and all 24 IPv4 peer columns in the default instance and selected VRF contexts, with optional default-instance establishment and backward transition notifications. |
| RFC 1657 | Optional [legacy BGP notification format](ch-02-52-bgp-snmp.md#enable-traps). |
| RFC 7854 | BGP Monitoring Protocol (BMP) — the session to a monitoring station (`router bgp bmp target`): Initiation, Termination, and for the neighbors of the default instance and of each VRF that names the target (`router bgp vrf <name> bmp target`: peer type 1 with the VRF's route distinguisher, or type 2 with its kernel table for a VRF without one) Peer Up, Peer Down and Route Monitoring for their Adj-RIBs-In of IPv4 and IPv6 unicast, labeled unicast (`afi-safi label-v4`, `label-v6`: each route with its label, RFC 8277) VPN (`afi-safi vpnv4`, `vpnv6`: each route under its route distinguisher and with its label, RFC 4364, RFC 4659) EVPN (`afi-safi evpn`: each route under its route distinguisher with the NLRI of its route type, RFC 7432), MUP (`afi-safi mup`: IPv4 MUP and IPv6 MUP, each route under its route distinguisher with the NLRI of its route type, draft-ietf-bess-mup-safi), Flow Specification (`afi-safi flowspec-ipv4`, `flowspec-ipv6`: each flow specification as its components, with no next hop, valid or not, RFC 8955, RFC 8956) and BGP Link-State (`afi-safi link-state`: each node, link and prefix with its BGP-LS Attribute, RFC 9552), before inbound policy (`afi-safi … adj-rib-in-pre`) and after it (`adj-rib-in-post`, L flag); Route Monitoring for the Loc-RIB of the default instance (RFC 9069), at every `router bgp sharding rib-sharding` count. Statistics Reports every `stats-interval`: per neighbor the UPDATEs refused for a loop (3, 4, 5) or treated as withdrawn (11, 12) and the routes in its Adj-RIBs-In (7, and 9 per address family); the other statistics are not kept. What each neighbor is sent is RFC 8671, below. Route target membership (RFC 4684) and SR Policy (RFC 9830) are not reported: the router keeps no route of them that could be sent as it came. Route Mirroring is not sent. |
| RFC 8671 | Support for Adj-RIB-Out in BMP — `bmp target … afi-safi <family> adj-rib-out-post`: what each neighbor is sent of the family, after outbound policy, for every family a target can be shown (unicast, labeled unicast, VPN, EVPN, MUP, Flow Specification, BGP Link-State) — of the default instance and of each VRF that names the target (`router bgp vrf <name> bmp target`), under the neighbor's per-peer header with the O and the L flag: sent whole when the session opens, each neighbor and family closed by an End-of-RIB, and then as the neighbor's table changes; a route with its path identifier where the session sends them (RFC 7911), an IPv4 route to a neighbor on an interface with its IPv6 next hop (RFC 8950), a labeled or a VPN route with the label it goes out under. Statistics Reports count the routes a neighbor is sent (17 per address family, and 15 in all). Not reported: route target membership and SR Policy, the Adj-RIB-Out before policy (and statistics 14, 16), and the Admin Label TLV. With an egress task (`sharding peer-sharding`, or the per-group one) the task that holds the IPv4 unicast Adj-RIB-Out reports it. |
| RFC 9069 | Support for Local RIB in BMP — `bmp target … afi-safi <ipv4\|ipv6\|label-v4\|label-v6\|vpnv4\|vpnv6\|evpn\|mup\|flowspec-ipv4\|flowspec-ipv6\|link-state> loc-rib`: the selected path per prefix, a labeled one with the label it was learned with (implicit null when originated), a VPN one per route distinguisher with the label it was learned with (the VRF's label for a route a VRF exports), an EVPN one per route distinguisher and route type, a MUP one per route distinguisher and route type in the Loc-RIB of its address family (a Type 1 Session Transformed route with the tunnel of its session), a flow specification once whatever the path identifiers it is held under, a Link-State object with its BGP-LS Attribute (one the router originates from IS-IS with the next hop `0.0.0.0`), the routes the router originates included, announced as a peer of type 3, sent whole when the session opens and then as it changes, and counted in its own Statistics Report (8, and 10 per family monitored). The default instance's table is named `global`; that of each VRF that names the target (`router bgp vrf <name> bmp target`) goes under the VRF's name and the peer distinguisher of the VRF's neighbors, with the unicast families alone. Unfiltered (F flag clear). |
| RFC 7947 | Internet Exchange BGP Route Server — `route-server-client` (transparent AS_PATH and next-hop toward clients; path hiding via ADD-PATH). |
| RFC 2385 | Protection of BGP Sessions via the TCP MD5 Signature Option. |
| RFC 5925 | The TCP Authentication Option (TCP-AO). |
| RFC 5926 | Cryptographic Algorithms for the TCP Authentication Option. |
| RFC 5082 | The Generalized TTL Security Mechanism (GTSM) — eBGP multihop / ttl-security. |
| RFC 7705 | Autonomous System Migration mechanisms and their effect on AS_PATH (local-as). |
| RFC 6996 | Autonomous System (AS) Reservation for Private Use (remove-private-as range). |
| RFC 8950 | Advertising IPv4 NLRI with an IPv6 Next Hop (updates RFC 5549) — used for IPv6 unnumbered peering. |
| RFC 9830 | Advertising Segment Routing Policies in BGP (SR Policy, SAFI 73). |
| RFC 8955 | Dissemination of Flow Specification Rules — IPv4 (`afi-safi flowspec-ipv4`, SAFI 133): received, selected into a Loc-RIB, re-advertised and shown (`show bgp flowspec`). Not installed in a dataplane, and no local rules are originated. |
| RFC 8956 | Dissemination of Flow Specification Rules for IPv6 — `afi-safi flowspec-ipv6` (`show bgp flowspec ipv6`), as for IPv4. |
| RFC 9117 | Revised Validation Procedure for BGP Flow Specifications — a flow specification is re-advertised only when valid: it has a destination prefix and was originated within the AS, or by the originator of the best unicast route to that destination. `neighbor … flowspec validation false` turns the check off for a neighbor. Validity is not computed again when the unicast routes change, and the more-specific-route check is not made. |
| RFC 9552 | Distribution of Link-State and Traffic Engineering Information Using BGP (BGP-LS) — the IS-IS topology, exported to BGP-LS peers. Reported to a BMP monitoring station under `bmp target … afi-safi link-state` (RFC 7854, RFC 9069). |
| RFC 8571 | BGP-LS Advertisement of IGP Traffic Engineering Performance Metric Extensions — the delay and loss TLVs (1114–1120), Anomalous bit included. |
| RFC 9294 | BGP-LS Advertisement of Application-Specific Link Attributes (TLV 1122). |
| draft-ietf-bess-mup-safi | BGP Mobile User Plane (MUP) SAFI 85 — Type-1 Session Transformed and Type-2 Direct Segment routes. Reported to a BMP monitoring station under `bmp target … afi-safi mup` (RFC 7854, RFC 9069). |

## OSPFv2

| RFC / Internet-Draft | Description |
| --- | --- |
| RFC 2328 | OSPF Version 2 — the base link-state IGP for IPv4. |
| RFC 5250 | The OSPF Opaque LSA Option — the carrier for TE and Segment Routing extensions. |
| RFC 3101 | The OSPF Not-So-Stubby Area (NSSA) Option. |
| RFC 3623 | Graceful OSPF Restart (restart signalling and helper mode). |
| RFC 5709 | OSPFv2 HMAC-SHA Cryptographic Authentication. |
| RFC 7474 | Security Extension for OSPFv2 when Using Manual Key Management (key rollover). |
| RFC 6987 | OSPF Stub Router Advertisement (max-metric on startup / administratively). |
| RFC 7770 | Extensions to OSPF for Advertising Optional Router Capabilities (Router Information LSA). |
| RFC 7684 | OSPFv2 Prefix/Link Attribute Advertisement (Extended Prefix / Extended Link LSAs). |
| RFC 8665 | OSPF Extensions for Segment Routing (SR-MPLS). |
| RFC 7471 | OSPF Traffic Engineering Metric Extensions — unidirectional delay, min/max delay, delay variation and link loss, measured by STAMP or configured statically, with the Anomalous bit. |
| RFC 9492 | OSPF Application-Specific Link Attributes (ASLA). |
| RFC 9350 | IGP Flexible Algorithm (Flex-Algo) constraint-based SPF. |
| RFC 9855 | Topology-Independent Loop-Free Alternate (TI-LFA) fast reroute using Segment Routing. |

## OSPFv3

| RFC / Internet-Draft | Description |
| --- | --- |
| RFC 5340 | OSPF for IPv6 (OSPFv3) — the base link-state IGP for IPv6, including instance-id support. |
| RFC 5187 | OSPFv3 Graceful Restart. |
| RFC 7166 | Supporting Authentication Trailer for OSPFv3. |
| RFC 8362 | OSPFv3 Link State Advertisement (LSA) Extensibility (the E-… extended LSA family). |
| RFC 8666 | OSPFv3 Extensions for Segment Routing (SR-MPLS). |
| RFC 9513 | OSPFv3 Extensions for SRv6. |
| RFC 3101 | The OSPF Not-So-Stubby Area (NSSA) Option. |
| RFC 6987 | OSPF Stub Router Advertisement (max-metric). |
| RFC 7471 | OSPF Traffic Engineering Metric Extensions — the same delay and loss metrics as OSPFv2, at the OSPFv3 Extended-LSA code points (13–16) in the E-Router-LSA ASLA. |
| RFC 9492 | OSPF Application-Specific Link Attributes (ASLA), carried in the OSPFv3 E-Router-LSA. |
| RFC 9350 | IGP Flexible Algorithm (Flex-Algo) constraint-based SPF. |
| RFC 9855 | Topology-Independent Loop-Free Alternate (TI-LFA) fast reroute using Segment Routing. |

## IS-IS

| RFC / Internet-Draft | Description |
| --- | --- |
| ISO/IEC 10589 | Intermediate System to Intermediate System (IS-IS) — the base link-state routing standard. |
| RFC 1195 | Use of OSI IS-IS for Routing in TCP/IP and Dual Environments (IPv4 reachability) — with the IS Reachability TLV (2) of ISO 10589, its IP Internal and IP External Reachability TLVs (128, 130) are the narrow metrics of `metric-style narrow`. |
| RFC 3787 | Recommendations for Interoperable IP Networks Using IS-IS — section 5, moving a domain between narrow and wide metrics: `metric-style transition`, `narrow-transition` and `wide-transition`, and the lower of two metrics where the styles disagree. |
| RFC 5302 | Domain-Wide Prefix Distribution with Two-Level IS-IS — the internal and external metric types of the narrow-metric TLVs, and an internal metric preferred to an external one within a level (section 3.2); the up/down bit is decoded and shown. |
| RFC 5308 | Routing IPv6 with IS-IS. |
| RFC 5120 | Multi-Topology (MT) Routing in IS-IS. |
| RFC 5301 | Dynamic Hostname Exchange Mechanism for IS-IS. |
| RFC 5303 | Three-Way Handshake for IS-IS Point-to-Point Adjacencies. |
| RFC 5304 | IS-IS Cryptographic Authentication (MD5). |
| RFC 5310 | IS-IS Generic Cryptographic Authentication (HMAC-SHA family). |
| RFC 5305 | IS-IS Extensions for Traffic Engineering — the extended reachability TLVs (22, 135): the wide metrics, and the default `metric-style`. |
| RFC 5306 | Restart Signaling for IS-IS (graceful restart). |
| RFC 5307 | IS-IS Extensions in Support of GMPLS — Shared Risk Link Group (SRLG) advertisement. |
| RFC 5311 | Simplified Extension of the LSP Space for IS-IS (LSP fragmentation). |
| RFC 6119 | IPv6 Traffic Engineering in IS-IS (IPv6 SRLG and TE). |
| RFC 6232 | Purge Originator Identification TLV for IS-IS. |
| RFC 7794 | IS-IS Prefix Attributes for Extended IPv4 and IPv6 Reachability — the IPv4 and IPv6 Source Router ID sub-TLVs; the attribute flags sub-TLV (X, R, N, with E of RFC 9088 and A of RFC 9352) is decoded and shown, not originated. |
| RFC 8570 | IS-IS Traffic Engineering Attributes — unidirectional delay, min/max delay, delay variation and link loss, measured by STAMP or configured statically, with the Anomalous bit. |
| RFC 8667 | IS-IS Extensions for Segment Routing (SR-MPLS). |
| RFC 9479 | IS-IS Application-Specific Link Attributes (ASLA). |
| RFC 9352 | IS-IS Extensions to Support Segment Routing over the IPv6 Data Plane (SRv6). |
| RFC 9350 | IGP Flexible Algorithm (Flex-Algo) constraint-based SPF. |
| draft-ietf-lsr-flex-algo-link-loss | Flex-Algo Exclude Maximum Link Loss — prune links whose advertised loss exceeds the definition's maximum (FAD sub-TLV 252, the draft's provisional type). |
| RFC 9855 | Topology-Independent Loop-Free Alternate (TI-LFA) fast reroute using Segment Routing. |
| RFC 9666 | Area Proxy for IS-IS — a Level-1 area presented to the Level-2 backbone as a single proxy node (Proxy LSP, boundary filtering, Area SID). |
| RFC 9667 | Dynamic Flooding on Dense Graphs — the Area Leader election sub-TLV, as reused by Area Proxy. |

## PIM (Multicast)

| RFC / Internet-Draft | Description |
| --- | --- |
| RFC 7761 | Protocol Independent Multicast — Sparse Mode (PIM-SM), the base ASM protocol (shared tree, Register, SPT switch, Assert, DR election) for both IPv4 and IPv6. |
| RFC 4607 | Source-Specific Multicast (SSM) for IP — the `232.0.0.0/8` and `FF3x::/32` ranges and source-specific joins. |
| RFC 3376 | Internet Group Management Protocol, Version 3 (IGMPv3) — IPv4 local membership, including source lists. |
| RFC 3810 | Multicast Listener Discovery Version 2 (MLDv2) for IPv6 — the IPv6 local-membership counterpart. |
| RFC 5059 | Bootstrap Router (BSR) Mechanism for PIM — Candidate-BSR election and RP-set flooding. |
| RFC 2362 | PIM-SM (historic) — the group-to-RP hash used to break same-priority RP-set ties consistently across the domain. |
| RFC 3956 | Embedding the Rendezvous Point (RP) Address in an IPv6 Multicast Address (Embedded-RP). |

## STAMP (performance measurement)

| RFC / Internet-Draft | Description |
| --- | --- |
| RFC 8762 | Simple Two-Way Active Measurement Protocol (STAMP) — the Session-Sender measuring each P2P IGP link's delay and loss, and the Session-Reflector: stateless by default, stateful (its own per-peer sequence counter) on request. |
| RFC 8972 | STAMP Optional Extensions — the Session-Sender Identifier (SSID) and the Extra Padding TLV for symmetric-size replies. |
| RFC 7680 | A One-Way Loss Metric for IP Performance Metrics — the waiting time after which an unanswered probe counts as lost. |

## BFD

| RFC / Internet-Draft | Description |
| --- | --- |
| RFC 5880 | Bidirectional Forwarding Detection (BFD) — the base protocol and Echo function. |
| RFC 5881 | BFD for IPv4 and IPv6 (single-hop). |
| RFC 5882 | Generic Application of BFD — client integration for BGP, OSPF and IS-IS. |
| RFC 5883 | BFD for Multihop Paths. |
| RFC 5082 | The Generalized TTL Security Mechanism (GTSM) — TTL=255 check on single-hop sessions. |

## SRv6

| RFC / Internet-Draft | Description |
| --- | --- |
| RFC 8402 | Segment Routing Architecture. |
| RFC 8754 | IPv6 Segment Routing Header (SRH) and Reduced SRH. |
| RFC 8986 | SRv6 Network Programming — End, End.X and End.DT4/DT6/DT46 endpoint behaviors. |
| RFC 9800 | Compressed SRv6 Segment List Encoding (NEXT-C-SID / micro-SID). |
| RFC 9513 | OSPFv3 Extensions for SRv6 (IGP advertisement of locators and End SIDs). |
| RFC 9352 | IS-IS Extensions to Support SRv6 (IGP advertisement of locators and End SIDs). |
| RFC 9252 | BGP Overlay Services based on SRv6 (L3VPN / EVPN service SIDs). |
| draft-ietf-rtgwg-srv6-egress-protection | SRv6 egress-node protection with a mirror SID. |

## SR-MPLS

| RFC / Internet-Draft | Description |
| --- | --- |
| RFC 8402 | Segment Routing Architecture. |
| RFC 8660 | Segment Routing with the MPLS Data Plane. |
| RFC 3032 | MPLS Label Stack Encoding (the SR-MPLS forwarding label stack). |
| RFC 8665 | OSPF Extensions for Segment Routing (SR-MPLS). |
| RFC 8666 | OSPFv3 Extensions for Segment Routing (SR-MPLS). |
| RFC 8667 | IS-IS Extensions for Segment Routing (SR-MPLS). |
| RFC 8669 | BGP Prefix Segment Identifiers (BGP Prefix-SID attribute). |
| RFC 8679 | MPLS Egress Protection Framework (mirror SID egress protection). |
| RFC 9256 | Segment Routing Policy Architecture (candidate-path model). |

## L3VPN

| RFC / Internet-Draft | Description |
| --- | --- |
| RFC 4364 | BGP/MPLS IP Virtual Private Networks (VPNv4), including Inter-AS Options A/B/C/AB. |
| RFC 4659 | BGP-MPLS IP VPN Extension for IPv6 VPN (VPNv6). |
| RFC 4798 | Connecting IPv6 Islands over IPv4 MPLS using IPv6 Provider Edge Routers (6PE). |
| RFC 8277 | Using BGP to Bind MPLS Labels to Address Prefixes (labeled unicast, SAFI 4; obsoletes RFC 3107). |
| RFC 4684 | Constrained Route Distribution for BGP/MPLS IP VPNs — Route Target Constraint (RTC). |
| RFC 9252 | BGP Overlay Services based on SRv6 — L3VPN over an SRv6 underlay (per-VRF End.DT46). |
| RFC 8950 | Advertising IPv4 NLRI with an IPv6 Next Hop (VPN v4-over-v6 next hops). |

## EVPN

| RFC / Internet-Draft | Description |
| --- | --- |
| RFC 7432 | BGP MPLS-Based Ethernet VPN (EVPN) — the base control plane, and MPLS-encapsulated L2 forwarding (Type-2 / Type-3) over the cradle eBPF data plane. |
| RFC 8365 | A Network Virtualization Overlay Solution Using EVPN (EVPN over VXLAN). |
| RFC 9136 | IP Prefix Advertisement in EVPN (Type-5 routes). |
| RFC 9135 | Integrated Routing and Bridging in EVPN — the symmetric IRB of Type-5 routes over VXLAN, with the Router's MAC extended community. |
| RFC 10039 | EVPN Interworking with IPVPN — a gateway PE that joins an EVPN VXLAN fabric and a VPNv4 / VPNv6 core in one VRF (`gateway-pe`), and the D-PATH attribute for loop prevention and best path (`domain-id`). See [Gateway between a VXLAN fabric and a VPN core](ch-02-06-bgp-evpn-type5.md#gateway-between-a-vxlan-fabric-and-a-vpn-core). |
| RFC 8584 | Framework for EVPN Designated Forwarder (DF) Election Extensibility. |
| RFC 9785 | Preference-Based EVPN DF Election (Alg 2 / Alg 3, the Don't-Preempt capability) — `df-election algorithm preference`. Non-revertive operation (§4.3) is not implemented. |
| RFC 9722 | Fast Recovery for EVPN DF Election — the Service Carving Time extended community and the T capability, so a whole segment carves at one announced instant: `df-election fast-recovery`. |
| draft-ietf-bess-rfc7432bis | EVPN base specification, revised — the Layer-2 Attributes control flags (§7.11.1) used to signal the elected single-active role on an E-LAN per-EVI A-D: `role-signaling l2-attr`. The draft does not specify the ingress procedure, so ours is off by default. |
| RFC 8214 | Virtual Private Wire Service (VPWS) Support in EVPN (E-Line services). |
| RFC 9251 | IGMP and MLD Proxy for EVPN (selective multicast). |
| RFC 9574 | Optimized Ingress Replication Solution for EVPN. |
| RFC 9572 | Multicast and Ethernet VPN with Segmentation — BUM tunnel segmentation (route types 9/10/11). |
| RFC 9524 | Segment Routing point-to-multipoint (P2MP) replication trees for BUM delivery. |
| draft-ietf-bess-mvpn-evpn-sr-p2mp | MVPN/EVPN steering over SR point-to-multipoint (P2MP) replication segments. |
