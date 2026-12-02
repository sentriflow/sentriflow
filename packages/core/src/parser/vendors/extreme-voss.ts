// packages/core/src/parser/vendors/extreme-voss.ts

import type { VendorSchema } from '../VendorSchema';

/**
 * Extreme Networks VOSS (VSP Operating System Software) / Fabric Engine
 * configuration schema.
 *
 * VOSS is used on Extreme Networks VSP (Virtual Services Platform) switches.
 * Its CLI is mode-based like Cisco IOS, but `show running-config` does not
 * indent: global commands and the lines of a configuration mode all start in
 * column 0, and a mode ends at `exit`. Comments start with `#` (the running
 * configuration's section banners) or `!`.
 *
 * Only the commands that enter a configuration mode start a block (VOSS 9.1
 * User Guide, "CLI command modes"): `interface ...`, `router isis|bgp|ospf|
 * rip|vrrp|bfd`, `router isis remote`, `router vrf <name>`, `logical-intf isis
 * <id>`, `mgmt clip|oob|vlan`, `i-sid <id> elan|elan-transparent`,
 * `route-map <name> <seq>`, `application`, `ovsdb`, `vnid <id> i-sid <id>`,
 * `ip dhcp-server subnet <prefix>`, `ipv6 fhs dhcp-guard|ra-guard policy
 * <name>` and `macsec mka profile <name>`. Everything else is a global
 * command, including the one-line forms that share a prefix with a mode
 * (`router isis enable`, `router bgp <as> enable`, `i-sid name <id> <name>`,
 * `mlt 1 enable`, `ssh`, `boot config flags sshd`, `ip vrrp ...`).
 *
 * A bare `i-sid <id>` also enters ELAN mode when typed, but inside
 * `router vrf` the same line sets the Layer 3 VSN I-SID; in unindented text
 * the two cannot be told apart, so only the `elan` / `elan-transparent` forms
 * start a block. A route map can be global or belong to a VRF (entered from
 * `router vrf`), so it is defined at depth 0 and 1.
 *
 * Example (`show running-config`):
 * ```
 * #
 * # VLAN CONFIGURATION
 * #
 * vlan create 10 name "Data" type port-mstprstp 0
 * vlan i-sid 10 20010
 * interface Vlan 10
 * ip address 10.1.10.2 255.255.255.0 0
 * ip vrrp address 1 10.1.10.1
 * ip vrrp 1 enable
 * exit
 * #
 * # ISIS SPBM CONFIGURATION
 * #
 * router isis
 * spbm 1
 * spbm 1 nick-name f.30.13
 * spbm 1 b-vid 4051-4052 primary 4051
 * exit
 * router isis enable
 * ```
 */
const ROUTE_MAP = /^route-map\s+\S+\s+\d+\s*$/i;

export const ExtremeVOSSSchema: VendorSchema = {
  id: 'extreme-voss',
  name: 'Extreme Networks VOSS',
  useBraceHierarchy: false,

  commentPatterns: [/^!/, /^#/],
  sectionDelimiter: '!',

  blockStarters: [
    // Interface modes: GigabitEthernet, mlt, mgmtEthernet, loopback, Vlan
    { pattern: /^interface\s+\S+/i, depth: 0 },
    { pattern: /^logical-intf\s+isis\s+\d+/i, depth: 0 },

    // Router modes (`router isis enable`, `router bgp <as> enable` are commands)
    { pattern: /^router\s+(isis|bgp|ospf|rip|vrrp|bfd)\s*$/i, depth: 0 },
    { pattern: /^router\s+isis\s+remote\s*$/i, depth: 0 },
    { pattern: /^router\s+vrf\s+\S+\s*$/i, depth: 0 },

    // Segmented management instances
    { pattern: /^mgmt\s+(clip|oob|vlan)\b/i, depth: 0 },

    // ELAN services (`i-sid name ...` is a command, `i-sid <id>` see above)
    { pattern: /^i-sid\s+\d+\s+elan(-transparent)?\s*$/i, depth: 0 },
    { pattern: /^vnid\s+\d+\s+i-sid\s+\d+\s*$/i, depth: 0 },

    // Route maps, global or inside router vrf
    { pattern: ROUTE_MAP, depth: 0 },
    { pattern: ROUTE_MAP, depth: 1 },

    // Other configuration modes
    { pattern: /^application\s*$/i, depth: 0 },
    { pattern: /^ovsdb\s*$/i, depth: 0 },
    { pattern: /^ip\s+dhcp-server\s+subnet\s+\S+\s*$/i, depth: 0 },
    { pattern: /^ipv6\s+fhs\s+(dhcp-guard|ra-guard)\s+policy\s+\S+\s*$/i, depth: 0 },
    { pattern: /^macsec\s+mka\s+profile\s+\S+\s*$/i, depth: 0 },
  ],

  blockEnders: [
    /^exit$/i,
    /^end$/i,
    /^back$/i,
  ],
};
