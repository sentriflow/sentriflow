// packages/core/src/parser/vendors/aruba-aosswitch.ts

import type { VendorSchema } from '../VendorSchema';

/**
 * The body of a one-line global statement (see BlockStarterDef.body): no
 * command is part of it, so the statement ends at the next unindented line,
 * also in flattened text. An indented line under it is a continuation the
 * switch prints on its own line (the hash after `password manager user-name
 * "manager" sha1`, or after `aaa authentication local-user ... password
 * sha1`) and stays under it, as in the device output before.
 */
const ONE_LINE = /(?!)/;

/**
 * Statements of the global configuration context that no AOS-Switch
 * sub-context has, each also with `no` (see VendorSchema.topLevelStatements):
 * in flattened text they end a `vlan` or `interface` block that has no
 * indented body. Pages are those of the AOS-S 16.11 Management and
 * Configuration Guide (MCG, 2930M/F) and Access Security Guide (ASG,
 * 3810M/5400R):
 * - `hostname`, `module`: unindented in the running-config listing, MCG p. 84.
 * - `include-credentials`: ASG p. 29; unindented in the configuration
 *   template, MCG p. 285. `encrypt-credentials`: `(config)#`, ASG p. 310.
 * - `ip ssh`: `(config)#`, ASG p. 516. `web-management`, `telnet-server`: the
 *   switch-wide servers with their `listen` option, MCG p. 731.
 * - `password`: `(config)#`, ASG p. 21. `console`: switch-wide session
 *   settings, ASG pp. 14 and 415.
 * - `snmp-server`: `(config)#`, MCG p. 175. `snmpv3`: unindented in the
 *   configuration template, MCG p. 285.
 * - `radius-server`, `tacacs-server`: `(config)#`, ASG p. 25. `aaa`:
 *   `(config)#`, ASG p. 94.
 * - `timesync`: `(config)#`, MCG p. 16. `sntp`: `(config)#`, MCG p. 23.
 *   `ntp`: `(config)#`, MCG p. 35, except `ntp ipv6-multicast`, a VLAN
 *   context command (MCG p. 40).
 * - `logging`: `(config)#`, MCG p. 478.
 * - `ip routing`: unindented in the running-config listing, MCG p. 604.
 *   `ip dns`: `(config)#`, MCG p. 519. `ip authorized-managers`:
 *   `(config)#`, ASG p. 636.
 * - `crypto`: `(config)#`, ASG p. 126. `oobm` (the command that enters the
 *   OOBM context): `(config)#`, MCG p. 723. `trunk`: `(config)#`, MCG p. 120.
 * Each word ends at `\b`, so hyphenated global commands that start with it
 * match too (`trunk-load-balance`, `(config)#`, MCG p. 133).
 * Left out: `ip default-gateway`, which the OOBM context also has (MCG
 * p. 725; `oobm` is not a block starter, so nothing would change there, but
 * the pattern lists only commands that no context has), and `time`,
 * `ip route` and `banner`, whose context neither guide gives.
 * `spanning-tree`, `lldp`, `loop-protect`, `dhcp-snooping`, `qos` and
 * `ip igmp` are left out too: neither guide shows that they have no VLAN or
 * interface form.
 */
const TOP_LEVEL_STATEMENTS =
  /^(?:no\s+)?(?:hostname|module|include-credentials|encrypt-credentials|ip\s+ssh|web-management|telnet-server|password|console|snmp-server|snmpv3|radius-server|tacacs-server|aaa|timesync|sntp|ntp(?!\s+ipv6-multicast\b)|logging|ip\s+routing|ip\s+dns|ip\s+authorized-managers|crypto|oobm|trunk)\b/i;

/**
 * Aruba AOS-Switch (ProVision) configuration schema.
 *
 * AOS-Switch is used on legacy ProCurve/Aruba switches (2530, 2930, 3810, etc.).
 * It uses a VLAN-centric configuration model where ports are assigned to VLANs
 * rather than VLANs being assigned to ports.
 *
 * Key characteristics:
 * - VLAN-centric: VLANs contain port lists with tagged/untagged designations
 * - Port ranges: 1-24, 25-48, A1-A24 (for stacking)
 * - Trunks: LAG configuration using 'trunk' command
 * - Comments: Both ';' and '!' can be comments
 *
 * Configuration structure:
 * - VLANs are the primary configuration unit
 * - Ports are referenced within VLAN definitions
 * - Less hierarchical than Cisco/AOS-CX
 */
export const ArubaAOSSwitchSchema: VendorSchema = {
  id: 'aruba-aosswitch',
  name: 'Aruba AOS-Switch (ProVision)',
  useBraceHierarchy: false,

  commentPatterns: [/^;/, /^!/],
  sectionDelimiter: undefined, // Uses 'exit' to end blocks
  topLevelStatements: TOP_LEVEL_STATEMENTS,

  blockStarters: [
    // ============ DEPTH 0: Top-level blocks ============
    // AOS-Switch prints an indented body, closed by `exit`, for contexts
    // such as `vlan`, `interface`, `router`, named ACLs and
    // `aaa authorization user-role name`. The other depth-0 starters are
    // one-line global statements: they end the blocks before them but hold
    // no unindented lines (ONE_LINE), so in flattened text the lines after
    // them stay at the top level.

    // VLAN definitions (primary configuration unit)
    { pattern: /^vlan\s+\d+/i, depth: 0 },

    // Interface configuration (less common, but supported)
    { pattern: /^interface\s+\S+/i, depth: 0 },

    // Trunk (LAG) configuration
    { pattern: /^trunk\s+\S+/i, depth: 0, body: ONE_LINE },

    // Spanning tree configuration
    { pattern: /^spanning-tree\s+\S+/i, depth: 0, body: ONE_LINE },

    // Routing protocols
    { pattern: /^router\s+ospf\s*\d*/i, depth: 0 },
    { pattern: /^router\s+rip/i, depth: 0 },

    // IP routing
    { pattern: /^ip\s+route\s+\S+/i, depth: 0, body: ONE_LINE },
    { pattern: /^ip\s+routing/i, depth: 0, body: ONE_LINE },

    // RADIUS/TACACS+ servers
    { pattern: /^radius-server\s+\S+/i, depth: 0, body: ONE_LINE },
    { pattern: /^tacacs-server\s+\S+/i, depth: 0, body: ONE_LINE },

    // User role: a context with a body (`(user-role)#`, ASG p. 422; listed
    // with `policy` and `vlan-id` lines, ASG p. 440). Before the one-line
    // `aaa` statements, which also match.
    { pattern: /^aaa\s+authorization\s+user-role\s+name\s/i, depth: 0 },

    // AAA configuration
    { pattern: /^aaa\s+\S+/i, depth: 0, body: ONE_LINE },

    // Port access (802.1X)
    { pattern: /^aaa\s+port-access\s+\S+/i, depth: 0, body: ONE_LINE },

    // SNMP configuration
    { pattern: /^snmp-server\s+\S+/i, depth: 0, body: ONE_LINE },

    // Console configuration
    { pattern: /^console\s+\S+/i, depth: 0, body: ONE_LINE },

    // Telnet/SSH configuration
    { pattern: /^telnet-server\s+\S+/i, depth: 0, body: ONE_LINE },
    { pattern: /^ip\s+ssh\s*$/i, depth: 0, body: ONE_LINE },

    // Time/NTP configuration
    { pattern: /^timesync\s+\S+/i, depth: 0, body: ONE_LINE },
    { pattern: /^sntp\s+\S+/i, depth: 0, body: ONE_LINE },

    // Logging configuration
    { pattern: /^logging\s+\S+/i, depth: 0, body: ONE_LINE },

    // Manager/Operator passwords
    { pattern: /^password\s+\S+/i, depth: 0, body: ONE_LINE },

    // Access control lists
    { pattern: /^ip\s+access-list\s+\S+/i, depth: 0 },

    // IGMP/Multicast
    { pattern: /^igmp\s+\S+/i, depth: 0, body: ONE_LINE },

    // LLDP
    { pattern: /^lldp\s+\S+/i, depth: 0, body: ONE_LINE },

    // Loop protection
    { pattern: /^loop-protect\s+\S+/i, depth: 0, body: ONE_LINE },

    // QoS
    { pattern: /^qos\s+\S+/i, depth: 0, body: ONE_LINE },

    // DHCP snooping
    { pattern: /^dhcp-snooping\s*$/i, depth: 0, body: ONE_LINE },

    // Banner
    { pattern: /^banner\s+\S+/i, depth: 0, body: ONE_LINE },

    // ============ DEPTH 1: Nested blocks (rare in AOS-Switch) ============

    { pattern: /^area\s+\S+/i, depth: 1 },
  ],

  blockEnders: [
    /^exit$/i,
  ],

  opaqueBlocks: [
    // banner motd "...": the quoted text may span lines; `\"` is a quote in it
    { pattern: /^banner\s+(?:motd|exec)\b/i, end: 'delimiter', escape: '\\' },
  ],
};
