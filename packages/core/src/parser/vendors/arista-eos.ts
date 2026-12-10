// packages/core/src/parser/vendors/arista-eos.ts

import type { VendorSchema } from '../VendorSchema';

const EOS_GLOBAL_SETTING = /^(?:(?:ip\s+routing\s+vrf|snmp-server\s+(?:community|group|view|user|host|contact|vrf)|ntp\s+(?:authentication-key|local-interface|server|trusted-key))\s+\S+|ntp\s+(?:authenticate|local(?:\s+stratum\s+\d+)?|serve\s+all)$)/i;

/**
 * @internal Global settings with no body in the rule tree. Keep each family
 * under a single block starter so all its forms still share indentation
 * evidence when assigning lexical scope for masking.
 */
export const isEosLeaf = (text: string, vendor: VendorSchema): boolean =>
  vendor.id === 'arista-eos' && EOS_GLOBAL_SETTING.test(text);

/**
 * Arista EOS (Extensible Operating System) configuration schema.
 *
 * Arista EOS is heavily based on Cisco IOS-like syntax but includes
 * unique features and constructs specific to Arista switches:
 *
 * - **MLAG (Multi-Chassis Link Aggregation)**: peer-link, domain-id
 * - **VXLAN**: vxlan vni, vxlan flood vtep
 * - **eAPI**: management api http-commands
 * - **Daemon**: custom daemon configurations
 * - **Event-handler**: event-driven automation
 * - **CVX (CloudVision Exchange)**: CVX service integration
 * - **Traffic policies**: hardware counters, queuing
 *
 * Configuration structure:
 * - Uses indentation-based hierarchy (like Cisco IOS)
 * - '!' serves as comment marker and section delimiter
 * - exit/end commands to close blocks
 * - No braces for hierarchy
 *
 * Example config:
 * ```
 * hostname arista-leaf-01
 * !
 * interface Ethernet1
 *    description Uplink to Spine
 *    mtu 9214
 *    no switchport
 *    ip address 10.0.0.1/30
 * !
 * mlag configuration
 *    domain-id MLAG_DOMAIN
 *    local-interface Vlan4094
 *    peer-address 10.0.0.2
 *    peer-link Port-Channel1
 * !
 * ```
 */
export const AristaEOSSchema: VendorSchema = {
  id: 'arista-eos',
  name: 'Arista EOS',
  useBraceHierarchy: false,

  commentPatterns: [/^!/],
  sectionDelimiter: '!',

  blockStarters: [
    // ============ DEPTH 0: Top-level blocks ============
    // Only at the top level: indented under a section the same words are
    // sub-commands (`spanning-tree portfast`, `lldp receive`, `ip pim
    // sparse-mode`, `mpls ip` under an interface; `bfd default` under a
    // router; `interface disabled default` under mpls ldp)

    // Interface blocks (all interface types)
    { pattern: /^interface\s+\S+/i, depth: 0, parents: [] },

    // Routing protocols
    { pattern: /^router\s+(?!router-id)\S+/i, depth: 0, parents: [] },

    // VLAN configuration. Under router bgp, "vlan N" opens a MAC-VRF and
    // "vlan-aware-bundle" a bundle of them; inside a bundle "vlan 10-20"
    // only lists its VLANs
    { pattern: /^vlan\s+\d+/i, depth: 0, parents: [] },
    { pattern: /^vlan\s+\d+$/i, depth: 1, parents: [/^router\s+bgp\b/i] },
    { pattern: /^vlan-aware-bundle\s+\S+/i, depth: 1, parents: [/^router\s+bgp\b/i] },

    // ACL and Security
    { pattern: /^ip\s+access-list\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^ipv6\s+access-list\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^mac\s+access-list\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^ip\s+prefix-list\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^ipv6\s+prefix-list\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^route-map\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^as-path\s+access-list\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^community-list\s+\S+/i, depth: 0, parents: [] },

    // QoS
    { pattern: /^class-map\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^policy-map\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^control-plane/i, depth: 0, parents: [] },

    // Line and management
    { pattern: /^line\s+(vty|console)\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^line\s+\d+/i, depth: 0, parents: [] },

    // AAA
    { pattern: /^aaa\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^tacacs-server\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^radius-server\s+\S+/i, depth: 0, parents: [] },

    // VRF
    { pattern: /^vrf\s+instance\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^vrf\s+definition\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^ip\s+routing\s+vrf\s+\S+/i, depth: 0, parents: [], body: false },

    // ============ Arista-specific top-level blocks ============

    // MLAG configuration
    { pattern: /^mlag\s+configuration/i, depth: 0, parents: [] },

    // VXLAN configuration
    { pattern: /^interface\s+Vxlan\d*/i, depth: 0, parents: [] },

    // Management API (eAPI)
    { pattern: /^management\s+api\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^management\s+ssh/i, depth: 0, parents: [] },
    { pattern: /^management\s+telnet/i, depth: 0, parents: [] },
    { pattern: /^management\s+security/i, depth: 0, parents: [] },
    { pattern: /^management\s+console/i, depth: 0, parents: [] },
    { pattern: /^management\s+cvx/i, depth: 0, parents: [] },

    // Daemon configuration
    { pattern: /^daemon\s+\S+/i, depth: 0, parents: [] },

    // Event handler
    { pattern: /^event-handler\s+\S+/i, depth: 0, parents: [] },

    // CVX (CloudVision Exchange)
    { pattern: /^cvx/i, depth: 0, parents: [] },

    // Spanning tree
    { pattern: /^spanning-tree\s+\S+/i, depth: 0, parents: [] },

    // Port-channel
    { pattern: /^port-channel\s+\S+/i, depth: 0, parents: [] },

    // Monitor session (SPAN)
    { pattern: /^monitor\s+session\s+\S+/i, depth: 0, parents: [] },

    // Tap aggregation
    { pattern: /^tap\s+aggregation/i, depth: 0, parents: [] },

    // Traffic policy
    { pattern: /^traffic-policy\s+\S+/i, depth: 0, parents: [] },

    // Peer filter
    { pattern: /^peer-filter\s+\S+/i, depth: 0, parents: [] },

    // Hardware counters
    { pattern: /^hardware\s+counter\s+\S+/i, depth: 0, parents: [] },

    // Queue monitor
    { pattern: /^queue-monitor\s+\S+/i, depth: 0, parents: [] },

    // SFlow
    { pattern: /^sflow\s+\S*/i, depth: 0, parents: [] },

    // LLDP
    { pattern: /^lldp\s+\S*/i, depth: 0, parents: [] },

    // BFD
    { pattern: /^bfd/i, depth: 0, parents: [] },

    // PTP (Precision Time Protocol)
    { pattern: /^ptp/i, depth: 0, parents: [] },

    // MPLS
    { pattern: /^mpls\s+\S+/i, depth: 0, parents: [] },

    // IP virtual-router
    { pattern: /^ip\s+virtual-router\s+\S+/i, depth: 0, parents: [] },

    // Multicast
    { pattern: /^ip\s+multicast-routing/i, depth: 0, parents: [] },
    { pattern: /^ip\s+pim\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^ip\s+igmp\s+snooping/i, depth: 0, parents: [] },

    // EVPN
    { pattern: /^router\s+bgp\s+\d+/i, depth: 0, parents: [] },

    // Loopback, SVI, Port-Channel interfaces
    { pattern: /^interface\s+Loopback\d+/i, depth: 0, parents: [] },
    { pattern: /^interface\s+Vlan\d+/i, depth: 0, parents: [] },
    { pattern: /^interface\s+Port-Channel\d+/i, depth: 0, parents: [] },
    { pattern: /^interface\s+Management\d+/i, depth: 0, parents: [] },

    // Other common blocks
    { pattern: /^key\s+chain\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^track\s+\d+/i, depth: 0, parents: [] },
    { pattern: /^ip\s+sla\s+\d+/i, depth: 0, parents: [] },
    { pattern: /^snmp-server\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^banner\s+(motd|login|exec)/i, depth: 0, parents: [] },
    { pattern: /^logging\s+\S+/i, depth: 0, parents: [] },
    { pattern: /^ntp\s+\S+/i, depth: 0, parents: [] },

    // ============ DEPTH 1: Inside routing protocols ============
    // EOS has no neighbor, network or redistribute sub-mode: those lines are
    // commands at every level, so they must not close a section

    { pattern: /^address-family\s+\S+/i, depth: 1 },
    // A vrf sub-mode exists under router bgp (and other routers) and the
    // management services; under an interface `vrf X` only assigns the VRF
    { pattern: /^vrf\s+\S+/i, depth: 1, parents: [/^router\s/i, /^management\s/i] },
    { pattern: /^class\s+\S+/i, depth: 1 },

    // EVPN address family
    { pattern: /^address-family\s+evpn/i, depth: 1 },
  ],

  blockEnders: [
    /^exit-address-family$/i,
    /^exit-vrf$/i,
    /^exit$/i,
    /^end$/i,
  ],

  opaqueBlocks: [
    // banner login / banner motd: text lines up to a line holding only EOF
    { pattern: /^banner\s+(?:login|motd)\s*$/i, end: /^EOF$/ },
  ],
};
