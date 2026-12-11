// packages/rules-default/test/arista-rules.test.ts

import { describe, test, expect } from 'bun:test';
import { SchemaAwareParser, AristaEOSSchema, RuleEngine } from '@sentriflow/core';
import type { IRule, RuleResult } from '@sentriflow/core';
import { countingTree, expectLinearWork } from '../../core/test/helpers/work-counter';
import {
  allAristaRules,
  MlagConfigComplete,
  VxlanSourceInterface,
  VxlanVniMappings,
  ManagementApiHttps,
  EosEapiHttpWithHttps,
  ManagementApiEnabled,
  L3InterfaceIpAddress,
  BgpRouterId,
  EvpnConfigured,
  SpanningTreeMode,
  ManagementSshEnabled,
  VrfDescription,
} from '../src/arista/eos-rules';

const parseArista = (config: string) => {
  const parser = new SchemaAwareParser({ vendor: AristaEOSSchema });
  return parser.parse(config);
};

/**
 * Runs `rule` on `build(n)` and `build(4 * n)` behind a counting tree, asserts
 * the tree reads grow linearly, and returns the results at `4 * n`.
 */
const linearRun = (rule: IRule, build: (n: number) => string, n: number): RuleResult[] => {
  let results: RuleResult[] = [];
  expectLinearWork((size) => {
    const counted = countingTree(parseArista(build(size)));
    results = new RuleEngine().run(counted.nodes, [rule]);
    return counted.reads();
  }, n);
  return results;
};

const runRule = (rule: typeof MlagConfigComplete, config: string) => {
  const ast = parseArista(config);
  const engine = new RuleEngine();
  return engine.run(ast, [rule]);
};

// ============================================================================
// MLAG Rules Tests
// ============================================================================

describe('Arista MLAG Rules', () => {
  describe('ARI-MLAG-001: MLAG Config Complete', () => {
    test('should fail when MLAG is missing required settings', () => {
      const config = `mlag configuration
   domain-id MLAG_DOMAIN`;
      const results = runRule(MlagConfigComplete, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('incomplete');
    });

    test('should pass when MLAG has all required settings', () => {
      const config = `mlag configuration
   domain-id MLAG_DOMAIN
   local-interface Vlan4094
   peer-address 10.255.255.2
   peer-link Port-Channel1`;
      const results = runRule(MlagConfigComplete, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// VXLAN Rules Tests
// ============================================================================

describe('Arista VXLAN Rules', () => {
  describe('ARI-VXLAN-001: VXLAN Source Interface', () => {
    test('should fail when VXLAN has no source-interface', () => {
      const config = `interface Vxlan1
   vxlan udp-port 4789
   vxlan vni 10010 vlan 10`;
      const results = runRule(VxlanSourceInterface, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('source-interface');
    });

    test('should pass when VXLAN has source-interface', () => {
      const config = `interface Vxlan1
   vxlan source-interface Loopback1
   vxlan udp-port 4789
   vxlan vni 10010 vlan 10`;
      const results = runRule(VxlanSourceInterface, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('ARI-VXLAN-002: VXLAN VNI Mappings', () => {
    test('should warn when VXLAN has no VNI mappings', () => {
      const config = `interface Vxlan1
   vxlan source-interface Loopback1
   vxlan udp-port 4789`;
      const results = runRule(VxlanVniMappings, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when VXLAN has VNI mappings', () => {
      const config = `interface Vxlan1
   vxlan source-interface Loopback1
   vxlan vni 10010 vlan 10
   vxlan vni 10020 vlan 20`;
      const results = runRule(VxlanVniMappings, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Management API Rules Tests
// ============================================================================

describe('EOS explicit management settings', () => {
  const api = 'management api http-commands';
  const ssh = 'management ssh';
  const inspect = (header: string, body: string[], rules: IRule[]) => {
    const parser = new SchemaAwareParser({ vendor: AristaEOSSchema, source: 'snippet' });
    const nodes = parser.parse([header, ...body.map((line) => '   ' + line)].join('\n'));
    return new RuleEngine().run(nodes, rules);
  };

  for (const [header, rule] of [[api, ManagementApiEnabled], [ssh, ManagementSshEnabled]] as const) {
    describe(rule.id, () => {
      test('anchors the final shutdown and honors a later no shutdown', () => {
        const disabled = inspect(header, ['no shutdown', 'shutdown'], [rule]);
        expect(disabled).toMatchObject([{
          passed: false, level: 'info', nodeId: 'shutdown', loc: { startLine: 2 },
        }]);
        expect(inspect(header, ['shutdown', 'no shutdown'], [rule])).toMatchObject([{ passed: true }]);
      });

      test('does not infer an enabled service from missing or VRF-only state', () => {
        const result = inspect(header, ['vrf BLUE', '   shutdown'], [rule]);
        expect(result).toMatchObject([{ passed: true }]);
        expect(result[0]?.message).not.toMatch(/is enabled/i);
        const direct = inspect(header, ['shutdown', 'vrf BLUE', '   no shutdown'], [rule]);
        expect(direct).toMatchObject([{ passed: false, loc: { startLine: 1 } }]);
      });

      test('ignores longer headers and incomplete or unrelated commands', () => {
        expect(inspect(header + '-extra', ['shutdown'], [rule]).filter((r) => !r.passed)).toEqual([]);
        expect(inspect(header, ['no shutdown', 'shutdown extra', 'no'], [rule]))
          .toMatchObject([{ passed: true }]);
      });
    });
  }

  test('default shutdown restores disabled eAPI access', () => {
    expect(inspect(api, ['no shutdown', 'default shutdown'], [ManagementApiEnabled]))
      .toMatchObject([{ passed: false, nodeId: 'default shutdown', loc: { startLine: 2 } }]);
  });

  const transport = (lines: string[], header = api) =>
    inspect(header, lines, [ManagementApiHttps, EosEapiHttpWithHttps])
      .filter((r) => !r.passed).map((r) => [r.ruleId, r.nodeId, r.loc?.startLine]);

  test('applies the final HTTP binding and reports its line, even in a shut section', () => {
    expect(transport(['no protocol http', 'protocol http', 'shutdown']))
      .toEqual([['ARI-API-001', 'protocol http', 2]]);
    expect(transport(['protocol http', 'protocol https', 'protocol http port 8080']))
      .toEqual([['ARISTA-MGMT-014', 'protocol http port 8080', 3]]);
    for (const reset of ['no protocol http', 'default protocol http', 'no protocol http port 80']) {
      expect(transport(['protocol http', reset])).toEqual([]);
      expect(transport([reset, 'protocol http', 'protocol https']))
        .toEqual([['ARISTA-MGMT-014', 'protocol http', 2]]);
    }
  });

  test('the separate localhost listener cannot clear or enable non-local HTTP', () => {
    for (const local of ['protocol http localhost', 'no protocol http localhost port 8080']) {
      expect(transport(['protocol http', local])).toEqual([['ARI-API-001', 'protocol http', 1]]);
      expect(transport(['no protocol http', local])).toEqual([]);
    }
  });

  test('assigns HTTP to exactly one rule using the last explicit HTTPS setting', () => {
    expect(transport(['protocol https', 'no protocol https', 'protocol http']))
      .toEqual([['ARI-API-001', 'protocol http', 3]]);
    for (const enable of ['protocol https', 'protocol https port 8443', 'default protocol https', 'transport https']) {
      expect(transport(['no protocol https', 'protocol http', enable]))
        .toEqual([['ARISTA-MGMT-014', 'protocol http', 2]]);
    }
    expect(transport(['transport https', 'no transport https', 'protocol http']))
      .toEqual([['ARI-API-001', 'protocol http', 3]]);
  });

  test('does not confuse a certificate setting, near miss or nested command with a protocol switch', () => {
    expect(transport(['protocol http', 'protocol https certificate example.crt', 'protocol https-extra',
      'protocol https ssl profile example', 'protocol https port', 'vrf BLUE', '   protocol https']))
      .toEqual([['ARI-API-001', 'protocol http', 1]]);
    for (const header of [api + '-extra', 'management api gnmi']) {
      expect(transport(['protocol http'], header)).toEqual([]);
      expect(transport(['protocol https', 'protocol http'], header)).toEqual([]);
    }
    expect(transport(['protocol http port 0', 'protocol http port 65536', 'protocol http port'])).toEqual([]);
  });

  test('makes no claim of active HTTPS when only a disable instruction is visible', () => {
    const result = inspect(api, ['no protocol https'], [ManagementApiHttps]);
    expect(result).toMatchObject([{ passed: true }]);
    expect(result[0]?.message).not.toMatch(/uses the default HTTPS|is using HTTPS/);
  });
});

describe('Arista Management API Rules', () => {
  describe('ARI-API-001: Management API HTTPS', () => {
    test('should fail when API uses HTTP without HTTPS', () => {
      const config = `management api http-commands
   protocol http
   no shutdown`;
      const results = runRule(ManagementApiHttps, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('HTTPS');
    });

    test('should pass when API uses HTTPS', () => {
      const config = `management api http-commands
   protocol https
   no shutdown`;
      const results = runRule(ManagementApiHttps, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should not fire when HTTP is disabled with no protocol http', () => {
      const config = `management api http-commands
   no protocol http
   no shutdown`;
      const failures = runRule(ManagementApiHttps, config).filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should not fire when protocol http is later turned off by no protocol http', () => {
      const config = `management api http-commands
   protocol http
   no protocol http
   no shutdown`;
      const failures = runRule(ManagementApiHttps, config).filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should not fire for loopback-only protocol http localhost without HTTPS', () => {
      const config = `management api http-commands
   protocol http localhost
   no shutdown`;
      const failures = runRule(ManagementApiHttps, config).filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('ARI-API-002: Management API Enabled', () => {
    test('should report when API is shutdown', () => {
      const config = `management api http-commands
   shutdown`;
      const results = runRule(ManagementApiEnabled, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when API is enabled', () => {
      const config = `management api http-commands
   protocol https
   no shutdown`;
      const results = runRule(ManagementApiEnabled, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Interface Rules Tests
// ============================================================================

describe('Arista Interface Rules', () => {
  describe('ARI-INT-002: L3 Interface IP Address', () => {
    test('should warn when SVI has no IP', () => {
      const config = `interface Vlan10
   description Server Network`;
      const results = runRule(L3InterfaceIpAddress, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when SVI has IP', () => {
      const config = `interface Vlan10
   description Server Network
   ip address 10.10.10.1/24`;
      const results = runRule(L3InterfaceIpAddress, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should pass when SVI has virtual-router address with IP', () => {
      const config = `interface Vlan10
   description Server Network
   ip address 10.10.10.1/24
   ip virtual-router address 10.10.10.254`;
      const results = runRule(L3InterfaceIpAddress, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should pass when Loopback has IP', () => {
      const config = `interface Loopback0
   description Router-ID
   ip address 192.168.255.1/32`;
      const results = runRule(L3InterfaceIpAddress, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// BGP Rules Tests
// ============================================================================

describe('Arista BGP Rules', () => {
  describe('ARI-BGP-001: BGP Router ID', () => {
    test('should warn when router-id is missing', () => {
      const config = `router bgp 65001
   neighbor SPINE peer group
   neighbor SPINE remote-as 65000`;
      const results = runRule(BgpRouterId, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when router-id is configured', () => {
      const config = `router bgp 65001
   router-id 192.168.255.1
   neighbor SPINE peer group`;
      const results = runRule(BgpRouterId, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('ARI-BGP-002: EVPN Configured', () => {
    test('should report when VXLAN is configured without EVPN', () => {
      const config = `interface Vxlan1
   vxlan source-interface Loopback1
router bgp 65001
   router-id 192.168.255.1
   address-family ipv4
      neighbor SPINE activate`;
      const results = runRule(EvpnConfigured, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when EVPN address-family is configured', () => {
      const config = `router bgp 65001
   router-id 192.168.255.1
   address-family evpn
      neighbor SPINE activate`;
      const results = runRule(EvpnConfigured, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Spanning Tree Rules Tests
// ============================================================================

describe('Arista Spanning Tree Rules', () => {
  describe('ARI-STP-001: Spanning Tree Mode', () => {
    test('should report when spanning-tree mode is not set', () => {
      const config = `spanning-tree portfast bpduguard default`;
      const results = runRule(SpanningTreeMode, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when spanning-tree mode is set', () => {
      const config = `spanning-tree mode mstp`;
      const results = runRule(SpanningTreeMode, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    // every spanning-tree line other than "spanning-tree mode" used to
    // fail, including interface-level lines, even when the mode was configured.
    test('should pass when the mode is set, whatever other spanning-tree lines exist', () => {
      const config = `spanning-tree mode mstp
spanning-tree mst 0 priority 4096
no spanning-tree vlan-id 4093-4094
interface Ethernet1
   spanning-tree portfast
   spanning-tree bpduguard enable
interface Ethernet2
   spanning-tree portfast
`;
      const results = runRule(SpanningTreeMode, config);
      expect(results.length).toBeGreaterThan(0);
      expect(results.filter((r) => !r.passed)).toEqual([]);
    });

    test('should report once per config when the mode is not set', () => {
      const config = `spanning-tree mst 0 priority 4096
spanning-tree portfast bpduguard default
interface Ethernet1
   spanning-tree portfast
interface Ethernet2
   spanning-tree portfast
`;
      const failures = runRule(SpanningTreeMode, config).filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.nodeId).toBe('spanning-tree mst 0 priority 4096');
    });

    test('should not report interface-level spanning-tree lines alone', () => {
      const config = `interface Ethernet1
   spanning-tree portfast
`;
      const failures = runRule(SpanningTreeMode, config).filter((r) => !r.passed);
      expect(failures).toEqual([]);
    });
  });
});

// ============================================================================
// Security Rules Tests
// ============================================================================

describe('Arista Security Rules', () => {
  describe('ARI-SEC-002: Management SSH Enabled', () => {
    test('should warn when SSH is shutdown', () => {
      const config = `management ssh
   shutdown`;
      const results = runRule(ManagementSshEnabled, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when SSH is enabled', () => {
      const config = `management ssh
   no shutdown`;
      const results = runRule(ManagementSshEnabled, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// VRF Rules Tests
// ============================================================================

describe('Arista VRF Rules', () => {
  describe('ARI-VRF-001: VRF Description', () => {
    test('should warn when VRF has no description', () => {
      const config = `vrf instance TENANT_A`;
      const results = runRule(VrfDescription, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when VRF has description', () => {
      const config = `vrf instance TENANT_A
   description Tenant A Production VRF`;
      const results = runRule(VrfDescription, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should skip default and management VRFs', () => {
      const config = `vrf instance default`;
      const results = runRule(VrfDescription, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// All Rules Export Test
// ============================================================================

describe('Arista Rules Export', () => {
  test('should export all Arista rules', () => {
    expect(allAristaRules.length).toBeGreaterThan(0);
    // ARISTA-* ids were ported and keep their ids.
    expect(allAristaRules.every((r) => r.id.startsWith('ARI-') || r.id.startsWith('ARISTA-'))).toBe(true);
  });

  test('should have unique rule IDs', () => {
    const ids = allAristaRules.map((r) => r.id);
    const uniqueIds = new Set(ids);
    expect(uniqueIds.size).toBe(ids.length);
  });

  const WHOLE_CONFIG_RULES = new Set([
    'ARISTA-SEC-001',
    'ARI-SYS-002',
    'ARI-SYS-003',
    'ARI-SYS-004',
    'ARISTA-MGMT-007',
    'ARISTA-MGMT-013',
    'ARISTA-CTRL-001',
  ]);

  test('all rules should have required metadata', () => {
    for (const rule of allAristaRules) {
      expect(rule.id).toBeDefined();
      // These judge the whole configuration and have no selector
      if (!WHOLE_CONFIG_RULES.has(rule.id)) expect(rule.selector).toBeDefined();
      expect(rule.metadata).toBeDefined();
      expect(rule.metadata.level).toBeDefined();
      expect(rule.metadata.obu).toBeDefined();
      expect(rule.metadata.owner).toBeDefined();
      expect(rule.check).toBeDefined();
    }
  });

  test('all rules should have vendor set to arista-eos', () => {
    for (const rule of allAristaRules) {
      expect(rule.vendor).toBe('arista-eos');
    }
  });
});

// Defaults verified against the EOS manual (docs/vendor-defaults.md).
describe('Arista EOS rules: verified EOS defaults', () => {
  const byId = (id: string) => {
    const rule = allAristaRules.find((r) => r.id === id);
    if (!rule) throw new Error(`rule ${id} not found`);
    return rule;
  };
  const failures = (id: string, config: string) => runRule(byId(id), config).filter((r) => !r.passed);

  test('ARISTA-MLAG-003: absent reload delays are the platform default, an info hint', () => {
    const absent = failures('ARISTA-MLAG-003', 'mlag configuration\n   domain-id MLAG1\n');
    expect(absent).toHaveLength(1);
    expect(absent[0]?.level).toBe('info');
    expect(absent[0]?.message).toContain('platform default');
    expect(failures('ARISTA-MLAG-003', 'mlag configuration\n   domain-id MLAG1\n   reload-delay mlag 300\n')[0]?.level).toBe('info');
    expect(
      failures('ARISTA-MLAG-003', 'mlag configuration\n   domain-id MLAG1\n   reload-delay mlag 300\n   reload-delay non-mlag 330\n')
    ).toEqual([]);
  });

  test('ARISTA-CTRL-001: without an ACL, EOS applies default-control-plane-acl', () => {
    const absent = failures('ARISTA-CTRL-001', 'system control-plane\n   tcp mss ceiling ipv4 1344\n');
    expect(absent).toHaveLength(1);
    expect(absent[0]?.message).toContain('default-control-plane-acl');
    expect(failures('ARISTA-CTRL-001', 'system control-plane\n   ip access-group CPP-ACL in\n')).toEqual([]);
  });

  test('ARISTA-BGP-003: an absent maximum-routes is the EOS default limit (12000)', () => {
    expect(failures('ARISTA-BGP-003', 'router bgp 65000\n   neighbor 192.0.2.1 remote-as 65001\n')).toEqual([]);
    expect(failures('ARISTA-BGP-003', 'router bgp 65000\n   neighbor 192.0.2.1 remote-as 65001\n   neighbor 192.0.2.1 maximum-routes 0\n')).toHaveLength(1);
  });

  test('ARISTA-BGP-005: logging neighbor changes is the EOS default', () => {
    expect(failures('ARISTA-BGP-005', 'router bgp 65000\n   router-id 192.0.2.1\n')).toEqual([]);
    expect(failures('ARISTA-BGP-005', 'router bgp 65000\n   no bgp log-neighbor-changes\n')).toHaveLength(1);
  });
});

// Rules that searched the whole configuration again for each matched line
// were quadratic: 2 s to 28 s for 10,000 lines, and minutes for 10,000
// "router bgp" blocks.
describe('Arista rules on many matching lines', () => {
  const many = (line: (i: number) => string, n: number): string => Array.from({ length: n }, (_, i) => line(i)).join('\n');
  const cases: [string, (n: number) => string, string, number, number][] = [
    ['ARI-STP-001', (n) => many((i) => `spanning-tree mst ${i} priority 4096`, n), 'spanning-tree mode mstp', 1, 0],
    ['ARISTA-MGMT-008', (n) => many((i) => `aaa authentication login L${i} group tacacs+ local`, n), 'aaa accounting commands all default start-stop group tacacs+', 1, 0],
    ['ARISTA-LOG-003', (n) => many((i) => `logging host 10.0.${i >> 8}.${i & 255}`, n), 'logging source-interface Loopback0', 1, 0],
    // One finding per interface of the process: the interfaces are the many lines.
    ['ARISTA-CTRL-003', (n) => many((i) => `interface Ethernet${i}\n   ip ospf area 0.0.0.0`, n), 'router ospf 1', 0, 10_000],
    ['ARISTA-CTRL-004', (n) => many((i) => `interface Ethernet${i}\n   isis enable CORE`, n), 'router isis CORE', 0, 10_000],
    // Many processes, one unauthenticated interface that each of them judges.
    [
      'ARISTA-CTRL-003',
      (n) => `interface Ethernet1\n   ip ospf area 0.0.0.0\n${many((i) => `router ospf ${i + 1}`, n)}`,
      'hostname sw1',
      10_000,
      10_000,
    ],
    [
      'ARISTA-CTRL-004',
      (n) => `interface Ethernet1\n   isis enable CORE\n${many(() => 'router isis CORE', n)}`,
      'hostname sw1',
      10_000,
      10_000,
    ],
    [
      'ARISTA-BGP-003',
      (n) => many(() => 'router bgp 65000\n   neighbor 10.0.0.1 remote-as 65001\n   neighbor 10.0.0.1 maximum-routes 0', n),
      'router bgp 65000\n   address-family evpn\n      neighbor 10.0.0.1 activate',
      10_000,
      0,
    ],
    [
      'ARISTA-VXLAN-002',
      (n) => many(() => 'router bgp 65000\n   neighbor 10.0.0.1 remote-as 65000', n),
      'router bgp 65000\n   address-family evpn\n      neighbor 10.0.0.1 activate',
      0,
      10_001,
    ],
  ];
  for (const [id, lines, extra, without, withExtra] of cases) {
    test(`${id} is linear in the number of matching lines`, () => {
      const rule = allAristaRules.find((r) => r.id === id);
      if (!rule) throw new Error(`${id} not found`);
      for (const [build, failed] of [[lines, without], [(n: number) => `${extra}\n${lines(n)}`, withExtra]] as const) {
        // Tree reads at 2,500 and 10,000 matching lines; results at 10,000.
        const results = linearRun(rule, build, 2_500);
        expect(results.filter((r) => !r.passed)).toHaveLength(failed);
      }
    }, 30_000);
  }
});

// ARISTA-CTRL-003 judged each interface against every line of the process: the
// time grew with interfaces times process lines.
describe('ARISTA-CTRL-003 and ARISTA-CTRL-004 scale with interfaces and process lines together', () => {
  // 4,000 distinct /24 networks do not fit in the documentation ranges, so this
  // input numbers them from 10.0.0.0/8.
  const build = (n: number, kind: 'ospf' | 'isis', keyed = true): string => {
    const lines: string[] = [];
    for (let i = 0; i < n; i++) {
      lines.push(`interface Vlan${i + 1}`, kind === 'ospf' ? `   ip address 10.${i >> 8}.${i & 255}.1/24` : '   isis enable CORE');
    }
    lines.push(kind === 'ospf' ? 'router ospf 1' : 'router isis CORE');
    if (kind === 'isis' && keyed) lines.push('   authentication key example-router');
    for (let i = 0; i < n; i++) {
      lines.push(kind === 'ospf' ? `   network 10.${i >> 8}.${i & 255}.0/24 area 0.0.0.0` : `   authentication mode md5 level-${(i % 2) + 1}`);
      if (kind === 'ospf') lines.push(`   passive-interface Vlan${i + 1}`);
    }
    return lines.join('\n');
  };
  for (const [id, kind] of [['ARISTA-CTRL-003', 'ospf'], ['ARISTA-CTRL-004', 'isis']] as const) {
    test(`${id}: 4N interfaces and lines take about 4x the work of N`, () => {
      const rule = allAristaRules.find((r) => r.id === id);
      if (!rule) throw new Error(`${id} not found`);
      // Tree reads at 1,000 and 4,000 interfaces and process lines.
      const results = linearRun(rule, (n) => build(n, kind), 1000);
      expect(results.filter((result) => !result.passed)).toHaveLength(0);
    }, 30_000);
  }

  test('ARISTA-CTRL-004: reporting a missing key on each interface scales with the input', () => {
    const rule = allAristaRules.find((r) => r.id === 'ARISTA-CTRL-004');
    if (!rule) throw new Error('ARISTA-CTRL-004 not found');
    const results = linearRun(rule, (n) => build(n, 'isis', false), 1000);
    expect(results.filter((result) => !result.passed)).toHaveLength(4000);
  }, 30_000);
});
