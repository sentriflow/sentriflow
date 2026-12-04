// packages/core/src/parser/vendors/cisco-nxos.ts

import type { VendorSchema } from '../VendorSchema';

/**
 * Commands of a `vlan <list>` block (config-vlan mode), each also with `no`:
 * `name`, `state`, `shutdown`, `mode ce|fabricpath`, `vn-segment`,
 * `private-vlan ...`, `remote-span`, `xconnect`. The list is closed: in
 * flattened text the block ends at the first other command, and that line and
 * the ones after it are top-level (see BlockStarterDef.body).
 */
const VLAN_BODY = /^(?:no\s+)?(?:name|state|shutdown|mode|vn-segment|private-vlan|remote-span|xconnect)\b/i;

/**
 * Commands of a `role name <name>` block (config-role mode), each also with
 * `no`: `rule <n> ...`, `description`, and the `vlan|vsan policy deny`
 * sub-modes and their `permit vlan|vsan ...` lines, which are commands here
 * (flattened text cannot tell a `permit` line from its sub-mode). The
 * `interface|vrf policy deny` sub-modes are blocks of their own
 * (ROLE_POLICY_BLOCK); only their negated form, which is not a block
 * starter, is a command here.
 */
const ROLE_BODY = /^(?:no\s+)?(?:rule\s+\d+|description\b|(?:vlan|vsan)\s+policy\b|permit\s+(?:vlan|vsan)\b|no\s+(?:interface|vrf)\s+policy\b)/i;

/**
 * Commands of an `aaa group server tacacs+|radius <name>` block (config-tacacs+
 * and config-radius modes), each also with `no`: `server`, `use-vrf`,
 * `source-interface`, `deadtime` (Cisco NX-OS security guide, TACACS+ and
 * RADIUS chapters). The list is closed: in flattened text the block ends at
 * the first other command, and that line and the ones after it are top-level
 * (see BlockStarterDef.body), so the `aaa authentication|accounting|
 * authorization` lines that follow a group are never swallowed.
 */
const AAA_GROUP_BODY = /^(?:no\s+)?(?:server|use-vrf|source-interface|deadtime)\b/i;

/**
 * The `interface policy deny` and `vrf policy deny` sub-modes of a role,
 * which also match the `interface` and `vrf` block starters. They are
 * depth-1 blocks under `role name` that hold only their `permit interface|vrf
 * ...` lines, so in flattened text neither ends the role at the top level
 * nor holds the lines after the role.
 */
const ROLE_POLICY_BLOCK = /^(?:interface|vrf)\s+policy\s+deny\b/i;
const ROLE_POLICY_BODY = /^(?:no\s+)?permit\s+(?:interface|vrf)\b/i;

/**
 * Cisco NX-OS configuration schema.
 *
 * NX-OS (Nexus Operating System) is used on Cisco Nexus data center switches.
 * It shares similarities with IOS but has unique features:
 * - Feature-based activation (feature bgp, feature ospf)
 * - VDC (Virtual Device Context) support
 * - Different VRF syntax (vrf member vs ip vrf)
 * - Role-based CLI
 *
 * Configuration structure follows IOS patterns but with NX-OS extensions.
 */
export const CiscoNXOSSchema: VendorSchema = {
  id: 'cisco-nxos',
  name: 'Cisco NX-OS',
  useBraceHierarchy: false,

  commentPatterns: [/^!/],
  sectionDelimiter: '!',

  blockStarters: [
    // ============ DEPTH 0: Top-level blocks (NX-OS specific) ============

    // NX-OS specific features. `feature` and `install feature-set` are one
    // line: they end the blocks before them but have no body (see
    // BlockStarterDef.body), also in flattened text.
    { pattern: /^feature\s+\S+/i, depth: 0, body: false },
    { pattern: /^vdc\s+\S+/i, depth: 0 },
    { pattern: /^install\s+feature-set\s+\S+/i, depth: 0, body: false },

    // Port-channel and vPC (NX-OS specific)
    { pattern: /^vpc\s+domain\s+\d+/i, depth: 0 },

    // FabricPath (NX-OS specific)
    { pattern: /^fabricpath\s+domain\s+\S+/i, depth: 0 },

    // OTV (Overlay Transport Virtualization)
    { pattern: /^otv\s+site-identifier\s+\S+/i, depth: 0 },

    // Banners (text between delimiters, see opaqueBlocks)
    { pattern: /^banner\s+(motd|exec)\b/i, depth: 0 },

    // Role policy sub-modes: before `interface` and `vrf`, which also match
    { pattern: ROLE_POLICY_BLOCK, depth: 1, parents: [/^role\s+name\s/i], body: ROLE_POLICY_BODY },

    // Interface blocks (same as IOS)
    { pattern: /^interface\s+\S+/i, depth: 0 },

    // Routing protocol blocks
    { pattern: /^router\s+(?!router-id)\S+/i, depth: 0 },

    // VLAN
    { pattern: /^vlan\s+\d+/i, depth: 0, body: VLAN_BODY },

    // ACL (NX-OS uses similar syntax)
    { pattern: /^ip\s+access-list\s+\S+/i, depth: 0 },
    { pattern: /^ipv6\s+access-list\s+\S+/i, depth: 0 },
    { pattern: /^mac\s+access-list\s+\S+/i, depth: 0 },

    // Route-map and prefix-list (a prefix-list entry is one line)
    { pattern: /^route-map\s+\S+/i, depth: 0 },
    { pattern: /^ip\s+prefix-list\s+\S+/i, depth: 0, body: false },
    { pattern: /^ipv6\s+prefix-list\s+\S+/i, depth: 0, body: false },

    // QoS (NX-OS Modular QoS CLI)
    { pattern: /^class-map\s+\S+/i, depth: 0 },
    { pattern: /^policy-map\s+\S+/i, depth: 0 },

    // Line and management
    { pattern: /^line\s+(vty|console)\s+\S+/i, depth: 0 },

    // AAA
    { pattern: /^aaa\s+group\s+server\s+\S+/i, depth: 0, body: AAA_GROUP_BODY },

    // VRF definition (NX-OS style)
    { pattern: /^vrf\s+context\s+\S+/i, depth: 0 },

    // Zone-based firewall
    { pattern: /^zone\s+\S+/i, depth: 0 },

    // Control plane
    { pattern: /^control-plane/i, depth: 0 },

    // Spanning tree (MST configuration)
    { pattern: /^spanning-tree\s+mst\s+configuration/i, depth: 0 },

    // Role-based CLI
    { pattern: /^role\s+name\s+\S+/i, depth: 0, body: ROLE_BODY },

    // SNMP server (a user is one line)
    { pattern: /^snmp-server\s+user\s+\S+/i, depth: 0, body: false },

    // ============ DEPTH 1: Inside routing protocols ============

    { pattern: /^address-family\s+\S+/i, depth: 1 },
    { pattern: /^vrf\s+member\s+\S+/i, depth: 1 },
    // VRF sub-context inside router bgp (e.g., "vrf TENANT-A")
    // Uses negative lookahead (?!member\s) to avoid matching "vrf member X"
    // This removes the ordering dependency with the vrf member pattern above
    { pattern: /^vrf\s+(?!member\s)\S+/i, depth: 1 },
    { pattern: /^template\s+peer\s+\S+/i, depth: 1 },
    { pattern: /^neighbor\s+\S+/i, depth: 1 },
    { pattern: /^class\s+\S+/i, depth: 1 },

    // ============ DEPTH 2: Inside neighbor / address-family ============

    // address-family inside neighbor block
    { pattern: /^address-family\s+\S+/i, depth: 2 },

    // Inside policy-map class (QoS)
    { pattern: /^police\s+/i, depth: 2 },
  ],

  blockEnders: [
    /^exit-address-family$/i,
    /^exit-vrf$/i,
    /^exit$/i,
  ],

  opaqueBlocks: [
    // banner motd #...#: the text between the delimiters is not configuration
    { pattern: /^banner\s+(?:motd|exec)\b/i, end: 'delimiter' },
  ],
};
