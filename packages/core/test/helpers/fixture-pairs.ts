// packages/core/test/helpers/fixture-pairs.ts

/**
 * Vendors with registered fixture pairs.
 */
export type FixtureVendorId =
  | 'cisco-ios'
  | 'cisco-nxos'
  | 'juniper-junos'
  | 'vyos'
  | 'paloalto-panos';

/**
 * Represents a pair of indented and non-indented configuration fixtures
 * for AST equivalence testing. For brace-hierarchy vendors (JunOS, VyOS,
 * PAN-OS) the "indented" fixture is the brace format and the "flat" fixture
 * is the equivalent set-command format.
 */
export interface TestFixturePair {
  /** Unique name for this fixture pair (e.g., "comprehensive-router") */
  name: string;

  /** Vendor ID for parsing */
  vendor: FixtureVendorId;

  /** Path to indented fixture file (relative to packages/core/) */
  indentedPath: string;

  /** Path to non-indented (flat) fixture file (relative to packages/core/) */
  flatPath: string;

  /** Expected number of section nodes in the AST */
  expectedSections: number;

  /** Expected number of command nodes in the AST */
  expectedCommands: number;

  /** Block starter categories covered by this fixture (for coverage tracking) */
  coverageCategories: string[];

  /**
   * Whether the indented and flat versions should produce identical AST structures.
   * Set to false for fixtures with context-dependent nesting that the parser
   * cannot replicate without indentation (e.g., police sub-commands, neighbor address-family).
   * When false, only node counts are validated, not exact tree structure.
   */
  strictEquivalence: boolean;
}

/**
 * Registry of all Cisco IOS fixture pairs for AST equivalence testing.
 */
export const CISCO_IOS_FIXTURE_PAIRS: TestFixturePair[] = [
  {
    name: 'comprehensive-router',
    vendor: 'cisco-ios',
    indentedPath: 'test/fixtures/cisco-ios/comprehensive-router.txt',
    flatPath: 'test/fixtures/cisco-ios/comprehensive-router-flat.txt',
    expectedSections: 29,
    expectedCommands: 65,
    coverageCategories: ['interface', 'router', 'vrf', 'address-family', 'ip-sla', 'track', 'redundancy', 'archive', 'key-chain'],
    strictEquivalence: true,
  },
  {
    name: 'comprehensive-switch',
    vendor: 'cisco-ios',
    indentedPath: 'test/fixtures/cisco-ios/comprehensive-switch.txt',
    flatPath: 'test/fixtures/cisco-ios/comprehensive-switch-flat.txt',
    expectedSections: 13,
    expectedCommands: 58,
    coverageCategories: ['vlan', 'interface', 'port-channel'],
    strictEquivalence: true,
  },
  {
    name: 'routing-protocols',
    vendor: 'cisco-ios',
    indentedPath: 'test/fixtures/cisco-ios/routing-protocols.txt',
    flatPath: 'test/fixtures/cisco-ios/routing-protocols-flat.txt',
    expectedSections: 35,
    expectedCommands: 84,
    coverageCategories: ['vrf', 'interface', 'router', 'address-family', 'af-interface', 'topology', 'ip-prefix-list', 'route-map', 'key-chain'],
    strictEquivalence: true,
  },
  {
    name: 'security-hardening',
    vendor: 'cisco-ios',
    indentedPath: 'test/fixtures/cisco-ios/security-hardening.txt',
    flatPath: 'test/fixtures/cisco-ios/security-hardening-flat.txt',
    expectedSections: 33,
    expectedCommands: 72,
    coverageCategories: ['aaa-group', 'tacacs-server', 'radius-server', 'ip-access-list', 'class-map', 'policy-map', 'control-plane', 'line'],
    strictEquivalence: true,
  },
];

/**
 * Registry of all Cisco NX-OS fixture pairs for AST equivalence testing.
 */
export const CISCO_NXOS_FIXTURE_PAIRS: TestFixturePair[] = [
  {
    name: 'comprehensive-nexus',
    vendor: 'cisco-nxos',
    indentedPath: 'test/fixtures/cisco-nxos/comprehensive-nexus.txt',
    flatPath: 'test/fixtures/cisco-nxos/comprehensive-nexus-flat.txt',
    expectedSections: 46,
    expectedCommands: 76,
    coverageCategories: ['feature', 'vrf-context', 'interface', 'router', 'address-family', 'neighbor', 'route-map', 'ip-prefix-list'],
    // Has address-family inside neighbor block - parser can't distinguish context without indentation
    strictEquivalence: false,
  },
  {
    name: 'vpc-fabricpath',
    vendor: 'cisco-nxos',
    indentedPath: 'test/fixtures/cisco-nxos/vpc-fabricpath.txt',
    flatPath: 'test/fixtures/cisco-nxos/vpc-fabricpath-flat.txt',
    expectedSections: 25,
    expectedCommands: 82,
    coverageCategories: ['feature', 'fabricpath-domain', 'vpc-domain', 'vlan', 'interface', 'port-channel', 'spanning-tree-mst'],
    // Has interface sub-blocks that rely on indentation for nesting
    strictEquivalence: false,
  },
];

/**
 * Registry of all Cisco ASA fixture pairs for AST equivalence testing.
 * Note: ASA uses cisco-ios schema but separate fixtures directory.
 */
export const CISCO_ASA_FIXTURE_PAIRS: TestFixturePair[] = [
  {
    name: 'comprehensive-asa',
    vendor: 'cisco-ios',  // ASA uses IOS schema
    indentedPath: 'test/fixtures/cisco-asa/comprehensive-asa.txt',
    flatPath: 'test/fixtures/cisco-asa/comprehensive-asa-flat.txt',
    expectedSections: 35,
    expectedCommands: 57,
    coverageCategories: ['interface', 'object', 'object-group', 'access-list', 'crypto-map', 'crypto-ipsec', 'crypto-ikev2'],
    // Has tunnel-group attributes and crypto map sub-commands that rely on indentation
    strictEquivalence: false,
  },
  {
    name: 'mpf-security',
    vendor: 'cisco-ios',  // ASA uses IOS schema
    indentedPath: 'test/fixtures/cisco-asa/mpf-security.txt',
    flatPath: 'test/fixtures/cisco-asa/mpf-security-flat.txt',
    expectedSections: 30,
    expectedCommands: 61,
    coverageCategories: ['object-group', 'class-map', 'policy-map'],
    // Has class/inspect commands inside policy-map that rely on indentation
    strictEquivalence: false,
  },
];

/**
 * Registry of Juniper JunOS brace/set fixture pairs. The set fixtures are the brace
 * fixtures flattened with test/helpers/brace-to-set.ts (one `set` line per leaf).
 */
export const JUNIPER_JUNOS_FIXTURE_PAIRS: TestFixturePair[] = [
  {
    name: 'juniper-junos-basic-interface',
    vendor: 'juniper-junos',
    indentedPath: 'test/fixtures/juniper-junos/basic-interface.txt',
    flatPath: 'test/fixtures/juniper-junos/basic-interface-set.txt',
    expectedSections: 19,
    expectedCommands: 13,
    coverageCategories: ['system', 'interfaces', 'unit', 'family'],
    strictEquivalence: true,
  },
  {
    name: 'juniper-junos-bgp-config',
    vendor: 'juniper-junos',
    indentedPath: 'test/fixtures/juniper-junos/bgp-config.txt',
    flatPath: 'test/fixtures/juniper-junos/bgp-config-set.txt',
    expectedSections: 27,
    expectedCommands: 24,
    coverageCategories: ['routing-options', 'protocols', 'bgp', 'ospf', 'policy-options'],
    strictEquivalence: true,
  },
  {
    name: 'juniper-junos-firewall-filter',
    vendor: 'juniper-junos',
    indentedPath: 'test/fixtures/juniper-junos/firewall-filter.txt',
    flatPath: 'test/fixtures/juniper-junos/firewall-filter-set.txt',
    expectedSections: 17,
    expectedCommands: 18,
    coverageCategories: ['firewall', 'filter', 'term', 'policer'],
    strictEquivalence: true,
  },
];

/**
 * Registry of VyOS brace/set fixture pairs. The set fixtures are the brace
 * fixtures flattened with test/helpers/brace-to-set.ts (one `set` line per leaf).
 */
export const VYOS_FIXTURE_PAIRS: TestFixturePair[] = [
  {
    name: 'vyos-basic-config',
    vendor: 'vyos',
    indentedPath: 'test/fixtures/vyos/basic-config.txt',
    flatPath: 'test/fixtures/vyos/basic-config-set.txt',
    expectedSections: 30,
    expectedCommands: 20,
    coverageCategories: ['interfaces', 'system', 'login', 'service'],
    strictEquivalence: true,
  },
  {
    name: 'vyos-firewall-config',
    vendor: 'vyos',
    indentedPath: 'test/fixtures/vyos/firewall-config.txt',
    flatPath: 'test/fixtures/vyos/firewall-config-set.txt',
    expectedSections: 49,
    expectedCommands: 26,
    coverageCategories: ['firewall', 'group', 'name', 'rule', 'zone'],
    strictEquivalence: true,
  },
  {
    name: 'vyos-nat-config',
    vendor: 'vyos',
    indentedPath: 'test/fixtures/vyos/nat-config.txt',
    flatPath: 'test/fixtures/vyos/nat-config-set.txt',
    expectedSections: 15,
    expectedCommands: 19,
    coverageCategories: ['nat', 'source', 'destination', 'rule'],
    strictEquivalence: true,
  },
  {
    name: 'vyos-routing-config',
    vendor: 'vyos',
    indentedPath: 'test/fixtures/vyos/routing-config.txt',
    flatPath: 'test/fixtures/vyos/routing-config-set.txt',
    expectedSections: 48,
    expectedCommands: 26,
    coverageCategories: ['protocols', 'bgp', 'ospf', 'static', 'policy'],
    strictEquivalence: true,
  },
  {
    name: 'vyos-vpn-config',
    vendor: 'vyos',
    indentedPath: 'test/fixtures/vyos/vpn-config.txt',
    flatPath: 'test/fixtures/vyos/vpn-config-set.txt',
    expectedSections: 29,
    expectedCommands: 41,
    coverageCategories: ['interfaces', 'wireguard', 'vpn', 'ipsec', 'l2tp'],
    strictEquivalence: true,
  },
];

/**
 * Registry of Palo Alto PAN-OS brace/set fixture pairs. The set fixtures are the brace
 * fixtures flattened with test/helpers/brace-to-set.ts (one `set` line per leaf).
 */
export const PALOALTO_PANOS_FIXTURE_PAIRS: TestFixturePair[] = [
  {
    name: 'paloalto-panos-basic-config',
    vendor: 'paloalto-panos',
    indentedPath: 'test/fixtures/paloalto-panos/basic-config.txt',
    flatPath: 'test/fixtures/paloalto-panos/basic-config-set.txt',
    expectedSections: 11,
    expectedCommands: 14,
    coverageCategories: ['deviceconfig', 'system', 'setting'],
    strictEquivalence: true,
  },
  {
    name: 'paloalto-panos-network-config',
    vendor: 'paloalto-panos',
    indentedPath: 'test/fixtures/paloalto-panos/network-config.txt',
    flatPath: 'test/fixtures/paloalto-panos/network-config-set.txt',
    expectedSections: 43,
    expectedCommands: 31,
    coverageCategories: ['network', 'interface', 'virtual-router', 'zone'],
    strictEquivalence: true,
  },
  {
    name: 'paloalto-panos-panorama-config',
    vendor: 'paloalto-panos',
    indentedPath: 'test/fixtures/paloalto-panos/panorama-config.txt',
    flatPath: 'test/fixtures/paloalto-panos/panorama-config-set.txt',
    expectedSections: 39,
    expectedCommands: 48,
    coverageCategories: ['device-group', 'template', 'template-stack', 'shared'],
    strictEquivalence: true,
  },
  {
    name: 'paloalto-panos-profiles',
    vendor: 'paloalto-panos',
    indentedPath: 'test/fixtures/paloalto-panos/profiles.txt',
    flatPath: 'test/fixtures/paloalto-panos/profiles-set.txt',
    expectedSections: 38,
    expectedCommands: 71,
    coverageCategories: ['profiles', 'virus', 'spyware', 'url-filtering', 'file-blocking'],
    strictEquivalence: true,
  },
  {
    name: 'paloalto-panos-security-policy',
    vendor: 'paloalto-panos',
    indentedPath: 'test/fixtures/paloalto-panos/security-policy.txt',
    flatPath: 'test/fixtures/paloalto-panos/security-policy-set.txt',
    expectedSections: 19,
    expectedCommands: 68,
    coverageCategories: ['rulebase', 'security', 'nat', 'rules'],
    strictEquivalence: true,
  },
];

/**
 * A PAN-OS configuration as a brace-format fixture and as an XML export
 * (gecko#48). The XML fixtures use the PAN-OS XML layout (`config` /
 * `devices` / `localhost.localdomain` / `vsys1` wrappers, `<entry name>`
 * entries, `<member>` lists), so their hierarchy is not identical to the brace
 * fixtures (which start below the wrappers and repeat statements where PAN-OS
 * keeps a member list); the findings must be.
 */
export interface XmlFixturePair {
  name: string;
  vendor: FixtureVendorId;
  /** Brace-format fixture (relative to packages/core/) */
  bracePath: string;
  /** XML fixture (relative to packages/core/) */
  xmlPath: string;
}

/**
 * Registry of PAN-OS brace/XML fixture pairs.
 */
export const PALOALTO_PANOS_XML_FIXTURE_PAIRS: XmlFixturePair[] = [
  'basic-config',
  'network-config',
  'panorama-config',
  'profiles',
  'security-policy',
  'compact-blocks',
].map((name) => ({
  name: `paloalto-panos-${name}-xml`,
  vendor: 'paloalto-panos',
  bracePath: `test/fixtures/paloalto-panos/${name}.txt`,
  xmlPath: `test/fixtures/paloalto-panos/${name}.xml`,
}));

/**
 * Registry of brace-format pairs written two ways: one statement or block per
 * line ("indented"), and several blocks and statements per line ("flat").
 * Both must produce the same AST (gecko#46).
 */
export const BRACE_COMPACT_FIXTURE_PAIRS: TestFixturePair[] = [
  {
    name: 'juniper-junos-compact-blocks',
    vendor: 'juniper-junos',
    indentedPath: 'test/fixtures/juniper-junos/compact-blocks.txt',
    flatPath: 'test/fixtures/juniper-junos/compact-blocks-oneline.txt',
    expectedSections: 10,
    expectedCommands: 7,
    coverageCategories: ['system', 'syslog', 'interfaces', 'unit', 'family'],
    strictEquivalence: true,
  },
  {
    name: 'vyos-compact-blocks',
    vendor: 'vyos',
    indentedPath: 'test/fixtures/vyos/compact-blocks.txt',
    flatPath: 'test/fixtures/vyos/compact-blocks-oneline.txt',
    expectedSections: 4,
    expectedCommands: 3,
    coverageCategories: ['interfaces', 'service'],
    strictEquivalence: true,
  },
  {
    name: 'paloalto-panos-compact-blocks',
    vendor: 'paloalto-panos',
    indentedPath: 'test/fixtures/paloalto-panos/compact-blocks.txt',
    flatPath: 'test/fixtures/paloalto-panos/compact-blocks-oneline.txt',
    expectedSections: 8,
    expectedCommands: 7,
    coverageCategories: ['deviceconfig', 'rulebase', 'rules'],
    strictEquivalence: true,
  },
];

/**
 * Gets all registered fixture pairs across all vendors.
 */
export function getAllFixturePairs(): TestFixturePair[] {
  return [
    ...CISCO_IOS_FIXTURE_PAIRS,
    ...CISCO_NXOS_FIXTURE_PAIRS,
    ...CISCO_ASA_FIXTURE_PAIRS,
    ...JUNIPER_JUNOS_FIXTURE_PAIRS,
    ...VYOS_FIXTURE_PAIRS,
    ...PALOALTO_PANOS_FIXTURE_PAIRS,
    ...BRACE_COMPACT_FIXTURE_PAIRS,
  ];
}

/**
 * Gets fixture pairs for a specific vendor.
 */
export function getFixturePairsByVendor(vendor: FixtureVendorId): TestFixturePair[] {
  return getAllFixturePairs().filter(pair => pair.vendor === vendor);
}
