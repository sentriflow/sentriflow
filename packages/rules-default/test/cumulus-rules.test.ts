// packages/rules-default/test/cumulus-rules.test.ts

import { describe, test, expect } from 'bun:test';
import { SchemaAwareParser, CumulusLinuxSchema, RuleEngine } from '@sentriflow/core';
import {
  allCumulusRules,
  CumulusNcluCommit,
  CumulusNvueApply,
  CumulusInterfaceDescription,
  CumulusBpduGuard,
  CumulusPortAdminEdge,
  CumulusBridgeVlans,
  CumulusBridgePorts,
  CumulusBondSlaves,
  CumulusBondClagId,
  CumulusVlanAddress,
  CumulusVlanRawDevice,
  CumulusBgpRouterId,
  CumulusBgpNeighbors,
  CumulusBgpUnnumbered,
  CumulusPeerlinkMtu,
  CumulusLoopbackAddress,
  CumulusSnmpDefaultCommunity,
} from '../src/cumulus/cumulus-rules';
import { failures, fixture, lineOf } from './helpers/rule-test';

const parseCumulus = (config: string) => {
  const parser = new SchemaAwareParser({ vendor: CumulusLinuxSchema });
  return parser.parse(config);
};

const runRule = (rule: typeof CumulusInterfaceDescription, config: string) => {
  const ast = parseCumulus(config);
  const engine = new RuleEngine();
  return engine.run(ast, [rule]);
};

// ============================================================================
// Interface Rules Tests
// ============================================================================

describe('Cumulus Interface Rules', () => {
  describe('CUM-IF-001: Switch Port Description', () => {
    test('should fail when switch port has no alias', () => {
      const config = `auto swp1
iface swp1
    bridge-vids 10 20 30`;
      const results = runRule(CumulusInterfaceDescription, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('alias');
    });

    test('should pass when switch port has alias', () => {
      const config = `auto swp1
iface swp1
    alias UPLINK:SPINE-01:swp1
    bridge-vids 10 20 30`;
      const results = runRule(CumulusInterfaceDescription, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('CUM-IF-002: BPDU Guard', () => {
    test('should fail when access port has no BPDU guard', () => {
      const config = `auto swp10
iface swp10
    bridge-access 100`;
      const results = runRule(CumulusBpduGuard, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('BPDU guard');
    });

    test('should pass when access port has BPDU guard', () => {
      const config = `auto swp10
iface swp10
    bridge-access 100
    mstpctl-bpduguard yes`;
      const results = runRule(CumulusBpduGuard, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('CUM-IF-003: Port Admin Edge', () => {
    test('should report when access port has no portadminedge', () => {
      const config = `auto swp10
iface swp10
    bridge-access 100`;
      const results = runRule(CumulusPortAdminEdge, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('portadminedge');
    });

    test('should pass when access port has portadminedge', () => {
      const config = `auto swp10
iface swp10
    bridge-access 100
    mstpctl-portadminedge yes`;
      const results = runRule(CumulusPortAdminEdge, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Bridge Rules Tests
// ============================================================================

describe('Cumulus Bridge Rules', () => {
  describe('CUM-BR-001: Bridge VLANs', () => {
    test('should fail when VLAN-aware bridge has no VLANs', () => {
      const config = `auto bridge
iface bridge
    bridge-vlan-aware yes
    bridge-ports swp1 swp2`;
      const results = runRule(CumulusBridgeVlans, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('no VLANs');
    });

    test('should pass when VLAN-aware bridge has VLANs', () => {
      const config = `auto bridge
iface bridge
    bridge-vlan-aware yes
    bridge-ports swp1 swp2
    bridge-vids 10 20 30`;
      const results = runRule(CumulusBridgeVlans, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('CUM-BR-002: Bridge Ports', () => {
    test('should fail when bridge has no ports', () => {
      const config = `auto bridge
iface bridge
    bridge-vlan-aware yes`;
      const results = runRule(CumulusBridgePorts, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('bridge-ports');
    });

    test('should pass when bridge has ports', () => {
      const config = `auto bridge
iface bridge
    bridge-ports swp1 swp2 peerlink
    bridge-vids 10 20 30`;
      const results = runRule(CumulusBridgePorts, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Bond Rules Tests
// ============================================================================

describe('Cumulus Bond Rules', () => {
  describe('CUM-BOND-001: Bond Slaves', () => {
    test('should process bond without slaves', () => {
      const config = `auto bond0
iface bond0
    bond-mode 802.3ad`;
      const results = runRule(CumulusBondSlaves, config);
      // Rule runs - check it executes without error
      expect(results).toBeDefined();
    });

    test('should pass when bond has slaves', () => {
      const config = `auto bond0
iface bond0
    bond-slaves swp1 swp2
    bond-mode 802.3ad`;
      const results = runRule(CumulusBondSlaves, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('CUM-BOND-002: MLAG CLAG-ID', () => {
    test('should report when bond has no clag-id', () => {
      const config = `auto bond0
iface bond0
    bond-slaves swp1 swp2
    bond-mode 802.3ad`;
      const results = runRule(CumulusBondClagId, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('clag-id');
    });

    test('should pass when bond has clag-id', () => {
      const config = `auto bond0
iface bond0
    bond-slaves swp1 swp2
    bond-mode 802.3ad
    clag-id 1`;
      const results = runRule(CumulusBondClagId, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// VLAN Rules Tests
// ============================================================================

describe('Cumulus VLAN Rules', () => {
  describe('CUM-VLAN-001: VLAN IP Address', () => {
    test('should report when VLAN has no address', () => {
      const config = `auto vlan100
iface vlan100
    vlan-raw-device bridge
    vlan-id 100`;
      const results = runRule(CumulusVlanAddress, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('address');
    });

    test('should pass when VLAN has address', () => {
      const config = `auto vlan100
iface vlan100
    address 10.10.100.1/24
    vlan-raw-device bridge
    vlan-id 100`;
      const results = runRule(CumulusVlanAddress, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('CUM-VLAN-002: VLAN Raw Device', () => {
    test('should fail when VLAN has no vlan-raw-device', () => {
      const config = `auto vlan100
iface vlan100
    address 10.10.100.1/24
    vlan-id 100`;
      const results = runRule(CumulusVlanRawDevice, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('vlan-raw-device');
    });

    test('should pass when VLAN has vlan-raw-device', () => {
      const config = `auto vlan100
iface vlan100
    address 10.10.100.1/24
    vlan-raw-device bridge
    vlan-id 100`;
      const results = runRule(CumulusVlanRawDevice, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// BGP Rules Tests
// ============================================================================

describe('Cumulus BGP Rules', () => {
  describe('CUM-BGP-001: BGP Router-ID', () => {
    test('should fail when BGP has no router-id', () => {
      const config = `router bgp 65000
  neighbor swp51 interface remote-as external`;
      const results = runRule(CumulusBgpRouterId, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('router-id');
    });

    test('should pass when BGP has router-id', () => {
      const config = `router bgp 65000
  bgp router-id 10.255.0.1
  neighbor swp51 interface remote-as external`;
      const results = runRule(CumulusBgpRouterId, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('CUM-BGP-002: BGP Neighbors', () => {
    test('should fail when BGP has no neighbors', () => {
      const config = `router bgp 65000
  bgp router-id 10.255.0.1`;
      const results = runRule(CumulusBgpNeighbors, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('no neighbors');
    });

    test('should pass when BGP has neighbors', () => {
      const config = `router bgp 65000
  bgp router-id 10.255.0.1
  neighbor swp51 interface remote-as external`;
      const results = runRule(CumulusBgpNeighbors, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('CUM-BGP-003: BGP Unnumbered', () => {
    test('should report traditional BGP peering', () => {
      const config = `router bgp 65000
  bgp router-id 10.255.0.1
  neighbor 10.0.0.2 remote-as 65001`;
      const results = runRule(CumulusBgpUnnumbered, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('unnumbered');
    });

    test('should pass when using BGP unnumbered', () => {
      const config = `router bgp 65000
  bgp router-id 10.255.0.1
  neighbor swp51 interface remote-as external`;
      const results = runRule(CumulusBgpUnnumbered, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// MLAG Rules Tests
// ============================================================================

describe('Cumulus MLAG Rules', () => {
  describe('CUM-MLAG-001: Peerlink MTU', () => {
    test('should fail when peerlink has low MTU', () => {
      const config = `auto peerlink
iface peerlink
    bond-slaves swp49 swp50
    bond-mode 802.3ad
    mtu 1500`;
      const results = runRule(CumulusPeerlinkMtu, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('MTU');
    });

    test('should pass when peerlink has no mtu line (ifupdown2 default 9216)', () => {
      const config = `auto peerlink
iface peerlink
    bond-slaves swp49 swp50
    bond-mode 802.3ad`;
      const results = runRule(CumulusPeerlinkMtu, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should pass when peerlink has high MTU', () => {
      const config = `auto peerlink
iface peerlink
    bond-slaves swp49 swp50
    bond-mode 802.3ad
    mtu 9216`;
      const results = runRule(CumulusPeerlinkMtu, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Loopback Rules Tests
// ============================================================================

describe('Cumulus Loopback Rules', () => {
  describe('CUM-LO-001: Loopback Address', () => {
    test('should fail when loopback has no address', () => {
      const config = `auto lo
iface lo inet loopback`;
      const results = runRule(CumulusLoopbackAddress, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('address');
    });

    test('should pass when loopback has address', () => {
      const config = `auto lo
iface lo inet loopback
    address 10.255.0.1/32`;
      const results = runRule(CumulusLoopbackAddress, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Rules Export Tests
// ============================================================================

describe('Cumulus Rules Export', () => {
  test('should export all Cumulus rules', () => {
    expect(allCumulusRules.length).toBeGreaterThan(0);
    expect(allCumulusRules.length).toBe(34);
  });

  test('should have unique rule IDs', () => {
    const ids = allCumulusRules.map((r) => r.id);
    const uniqueIds = new Set(ids);
    expect(uniqueIds.size).toBe(ids.length);
  });

  test('all rules should have required metadata', () => {
    for (const rule of allCumulusRules) {
      expect(rule.id).toMatch(/^CUM-/);
      expect(rule.metadata.level).toBeDefined();
      expect(rule.metadata.obu).toBeDefined();
      expect(rule.metadata.owner).toBeDefined();
      expect(rule.vendor).toBe('cumulus-linux');
    }
  });
});

describe('Cumulus VLAN devices are not bonds or bridges', () => {
  const subif = fixture('cumulus/subif.interfaces');

  test('CUM-BOND-001 skips VLAN sub-interfaces of a bond', () => {
    expect(failures(CumulusBondSlaves, subif, CumulusLinuxSchema)).toEqual([]);
  });

  test('CUM-BR-002 skips VLAN sub-interfaces and SVIs of a bridge', () => {
    expect(failures(CumulusBridgePorts, subif, CumulusLinuxSchema)).toEqual([]);
  });

  test('CUM-BOND-001 still reports a bond without slaves', () => {
    const config = 'auto bond2\niface bond2\n    bond-mode 802.3ad\n';
    expect(failures(CumulusBondSlaves, config, CumulusLinuxSchema)).toHaveLength(1);
  });

  test('CUM-BR-002 still reports a bridge without ports', () => {
    const config = 'auto br_default\niface br_default\n    bridge-vlan-aware yes\n';
    expect(failures(CumulusBridgePorts, config, CumulusLinuxSchema)).toHaveLength(1);
  });
});

describe('CUM-SNMP-001: well-known SNMP community in NVUE commands', () => {
  // A default community name is shown as written; any other name is masked
  const message = (name: string): string =>
    `SNMP community "${name}" is a well-known default (NVUE "readonly-community"). Use a unique string restricted with "access <prefix>", or SNMPv3.`;
  const MESSAGE = message('public');
  const run = (config: string) => failures(CumulusSnmpDefaultCommunity, config, CumulusLinuxSchema);
  const leaks = (config: string, value: RegExp) =>
    JSON.stringify(new RuleEngine().run(parseCumulus(config), [CumulusSnmpDefaultCommunity])).match(value);

  test('reports the public community of the NVUE command fixture at its line', () => {
    const config = fixture('cumulus/nvue-commands.txt');
    const found = run(config);
    expect(found.map((r) => [r.loc?.startLine, r.message])).toEqual([[2, MESSAGE]]);
    expect(lineOf(config, 'readonly-community public')).toBe(2);
    expect(found[0]?.nodeId).toContain('readonly-community public');
    // the same line with any other name: not reported, never echoed
    expect(leaks(config.replace('readonly-community public', 'readonly-community S3cret-Example'), /S3cret-Example/)).toBeNull();
  });

  test('reports the system path and the -v6 community, naming the default', () => {
    const config = 'nv set system snmp-server readonly-community-v6 PRIVATE access any\n';
    expect(run(config).map((r) => r.message)).toEqual([message('PRIVATE')]);
    expect(leaks(config, /PRIVATE/)).not.toBeNull();
    expect(leaks('nv set system snmp-server readonly-community-v6 PRIVATE1 access any\n', /PRIVATE1/)).toBeNull();
  });

  test('reports a quoted community in any letter case, naming it', () => {
    const config = "nv set system snmp-server readonly-community 'Public' access any\n";
    expect(run(config).map((r) => r.message)).toEqual([message('Public')]);
    expect(leaks("nv set system snmp-server readonly-community 'Public-ro' access any\n", /public-ro/i)).toBeNull();
  });

  test('reports the fixture with CRLF line endings at the same line', () => {
    const config = fixture('cumulus/nvue-commands.txt').replace(/\n/g, '\r\n');
    expect(run(config).map((r) => [r.loc?.startLine, r.message])).toEqual([[2, MESSAGE]]);
    expect(leaks(config.replace('readonly-community public', 'readonly-community S3cret-Example'), /S3cret-Example/)).toBeNull();
  });

  test('passes a unique, restricted community and an ifupdown file', () => {
    const results = (config: string) =>
      new RuleEngine().run(parseCumulus(config), [CumulusSnmpDefaultCommunity]);
    const unique = results('nv set system snmp-server readonly-community Xk7ro-unique access 192.0.2.0/24\n');
    expect(unique.filter((r) => !r.passed)).toEqual([]);
    expect(unique.filter((r) => r.passed)).toHaveLength(1);
    const ifupdown = results('auto swp1\niface swp1\n');
    expect(ifupdown.filter((r) => !r.passed)).toEqual([]);
  });
});

describe('Cumulus command transcripts', () => {
  for (const [rule, stage, remove, review, finish, discard] of [
    [CumulusNcluCommit, 'net add hostname leaf', 'net del hostname', 'net pending', 'net commit', 'net abort'],
    [CumulusNvueApply, 'nv set system hostname leaf', 'nv unset system hostname', 'nv config diff', 'nv config apply', 'nv config detach'],
  ] as const) {
    const reports = (...commands: string[]) => runRule(rule, commands.join('\n')).filter((r) => !r.passed);

    test(`${rule.id} anchors the final reviewed batch once without copying arguments`, () => {
      const result = reports(stage, finish, stage, remove, review, review);
      expect(result).toHaveLength(1);
      expect(result[0]?.loc?.startLine).toBe(2);
      expect(result[0]?.level).toBe('info');
      expect(result[0]?.nodeId).toStartWith(stage.split(' ').slice(0, 2).join(' '));
      expect(JSON.stringify(result)).not.toContain('leaf');
    });

    test(`${rule.id} skips help, selections and command arguments in results`, () => {
      for (const help of ['--help', '-h', '?', '--complete']) {
        expect(reports(stage.split(' ').slice(0, 2).join(' ') + ' ' + help, review)).toEqual([]);
      }
      expect(reports(stage + ' --help', review)).toEqual([]);
      expect(reports(stage, review, discard + ' --help')).toHaveLength(1);
      const input = stage + '\n' + review;
      const parser = new SchemaAwareParser({ vendor: CumulusLinuxSchema, source: 'snippet' });
      expect(new RuleEngine().run(parser.parse(input), [rule])).toEqual([]);
      for (const config of [input, input + '\n' + finish]) {
        expect(JSON.stringify(runRule(rule, config))).not.toContain('leaf');
      }
    });

    test(`${rule.id} leaves exports and resolved batches alone`, () => {
      expect(reports(stage, remove)).toEqual([]);
      expect(reports(review)).toEqual([]);
      expect(reports(stage, review, finish)).toEqual([]);
      expect(reports(stage, review, discard)).toEqual([]);
      expect(reports(review, stage)).toEqual([]);
      expect(reports(stage, finish, remove)).toEqual([]);
      expect(reports(stage, review, finish, remove)).toEqual([]);
      expect(reports(stage, review, finish, remove, review)).toHaveLength(1);
      expect(reports(stage, review, finish + 'ed')).toHaveLength(1);
    });
  }
});

test('NCLU recognizes JSON review and annotated commits', () => {
  const batch = 'net add hostname leaf\nnet pending json';
  const reports = (input: string) => runRule(CumulusNcluCommit, input).filter((r) => !r.passed);
  expect(reports(batch)).toHaveLength(1);
  expect(reports(batch + '\nnet commit verbose confirm 60 description lab')).toEqual([]);
});

test('NVUE distinguishes an apply from a status query or declined apply', () => {
  const batch = 'nv set system hostname leaf\nnv config diff\nnv config apply ';
  const reports = (options: string) => runRule(CumulusNvueApply, batch + options).filter((r) => !r.passed);
  for (const options of ['--y', '--assume-yes', '--confirm 60m', '-m "new hostname"', '27']) {
    expect(reports(options)).toEqual([]);
  }
  for (const options of ['--confirm-status', '--assume-no', '27 --confirm-status', '27 --assume-no', 'startup --help']) {
    expect(reports(options)).toHaveLength(1);
  }
});

test('quoted arguments are data and verbose verification reviews the pending revision', () => {
  const stage = 'nv set interface swp1 description "type --help here"';
  const input = stage + '\nnv config verify --verbose';
  const reports = (text: string) => runRule(CumulusNvueApply, text).filter((r) => !r.passed);
  expect(reports(input)).toHaveLength(1);
  expect(reports('nv set interface swp1 description "--help"\nnv config diff')).toHaveLength(1);
  for (const message of ['"test --assume-no properly"', '"read --help here"', 'request--assume-no', '--help']) {
    expect(reports(input + '\nnv config apply -m ' + message)).toEqual([]);
  }
  for (const message of ['""', '"-m"', '"ok"']) {
    expect(reports(input + '\nnv config apply -m ' + message + ' --assume-no')).toHaveLength(1);
  }
});
