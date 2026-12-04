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
 * Commands of a `line console` block (config-console mode: `databits`,
 * `exec-timeout`, `parity`, `speed`, `stopbits`) and a `line vty` block
 * (config-line mode: `exec-timeout`, `session-limit`, and `access-class`,
 * `ipv6 access-class`, `absolute-timeout` and `logout-warning` as printed in
 * the NX-OS configurations of the test corpus), each also with `no`. The
 * list is closed: in flattened text the block ends at the first other
 * command (see BlockStarterDef.body).
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/105x/configuration/fundamentals/cisco-nexus-9000-series-nx-os-fundamentals-configuration-guide-release-105x/m-configuring-terninal-settings.html
 */
const LINE_BODY =
  /^(?:no\s+)?(?:exec-timeout|session-limit|absolute-timeout|logout-warning|(?:ip\s+|ipv6\s+)?access-class|databits|parity|speed|stopbits)\b/i;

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
 * Statements of global configuration mode that no configuration sub-mode
 * has, each also with `no` (see VendorSchema.topLevelStatements): in
 * flattened text they end the interface, ACL, vrf context, routing or QoS
 * block before them. The logging, NTP, TACACS+, AAA, SSH and user-account
 * commands are entered at `switch(config)#` in the Cisco NX-OS configuration
 * guides, and no line matching the pattern is indented under a block in any
 * NX-OS configuration of the test corpus. Commands that a sub-mode also has
 * are left out:
 * - `logging event port ...` (interface) and `logging drop threshold`
 *   (control-plane policy class): only the global `logging` keywords listed.
 * - `ntp multicast client`, `ntp broadcast` and other interface forms: only
 *   the global `ntp` keywords listed.
 * - `ip domain-name`, `ip name-server`, `ip route` and other `ip` commands
 *   (`vrf context`), `system qos` and `system vlan`, `cdp enable`, `lldp`,
 *   `spanning-tree`, `vpc`, `service-policy` (interface or other sub-modes).
 *   Only `ip source-route`, `system default switchport` and the
 *   `spanning-tree port type {edge|network|normal} [bpduguard|bpdufilter]
 *   default` forms are global-only and listed.
 * - `hostname dynamic` (`router isis`) and `version 9` (`flow exporter`):
 *   `hostname dynamic` alone is not a host name, and `version` takes a
 *   release number such as `9.3(8)`.
 */
const TOP_LEVEL_STATEMENTS =
  /^(?:no\s+)?(?:hostname\s+(?!dynamic\s*$)\S|switchname\s|version\s+\d+\.\d|feature\s|logging\s+(?:server|timestamp|source-interface|level|logfile|console|monitor|origin-id|module|message|rfc-strict)\b|ntp\s+(?:server|peer|authenticate|authentication-key|trusted-key|access-group|source|source-interface|logging|master|distribute|commit)\b|clock\s+(?:timezone|summer-time|protocol)\b|snmp-server\s|aaa\s+(?:authentication|authorization|accounting|user)\b|(?:tacacs|radius)-server\s|username\s|userpassphrase\s|password\s+(?:strength-check|secure-mode|prompt)\b|ssh\s|(?:system\s+)?login\s+(?:block-for|on-failure|on-success)\b|nxapi\s|copp\s+profile\b|boot\s+(?:nxos|kickstart|system|poap)\b|ip\s+source-route\s*$|system\s+default\s+switchport\b|spanning-tree\s+port\s+type\s+(?:edge|network|normal)\s+(?:bpduguard\s+|bpdufilter\s+)?default\b)/i;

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
  topLevelStatements: TOP_LEVEL_STATEMENTS,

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

    // Route-map and prefix-list (a prefix-list entry is one line). Only the
    // global form `route-map <name> [permit|deny|pbr-statistics] [<seq>]` opens a block: the
    // neighbour address-family line `route-map <name> in|out` is a command.
    { pattern: /^route-map\s+\S+(?:\s*$|\s+(?:permit|deny|pbr-statistics)(?:\s|$)|\s+\d+\s*$)/i, depth: 0 },
    { pattern: /^ip\s+prefix-list\s+\S+/i, depth: 0, body: false },
    { pattern: /^ipv6\s+prefix-list\s+\S+/i, depth: 0, body: false },

    // QoS (NX-OS Modular QoS CLI)
    { pattern: /^class-map\s+\S+/i, depth: 0 },
    { pattern: /^policy-map\s+\S+/i, depth: 0 },

    // Line and management: NX-OS writes the bare `line console` and `line vty`
    { pattern: /^line\s+(?:vty|console)\b/i, depth: 0, body: LINE_BODY },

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
    // `vrf member <vrf>` is one line of an interface; the lines after it in
    // unindented text are the interface's, not its body.
    { pattern: /^vrf\s+member\s+\S+/i, depth: 1, body: false },
    // VRF sub-context inside router bgp (e.g., "vrf TENANT-A")
    // Uses negative lookahead (?!member\s) to avoid matching "vrf member X"
    // This removes the ordering dependency with the vrf member pattern above
    { pattern: /^vrf\s+(?!member\s)\S+/i, depth: 1 },
    { pattern: /^template\s+peer(?:-session|-policy)?\s+\S+/i, depth: 1 },
    { pattern: /^neighbor\s+\S+/i, depth: 1 },
    { pattern: /^class\s+\S+/i, depth: 1 },

    // ============ DEPTH 2: Inside neighbor / address-family ============

    // address-family inside neighbor block
    { pattern: /^address-family\s+\S+/i, depth: 2 },

    // ============ DEPTH 3: Inside a VRF neighbour ============

    // address-family of a neighbour under `vrf <name>` (router bgp > vrf > neighbor)
    { pattern: /^address-family\s+\S+/i, depth: 3 },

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
