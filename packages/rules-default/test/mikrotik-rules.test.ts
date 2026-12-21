// packages/rules-default/test/mikrotik-rules.test.ts
// Tests for MikroTik RouterOS rules
// Per-rule fail/pass fixtures are in fixture-coverage.test.ts.

import { describe, test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import { SchemaAwareParser, MikroTikRouterOSSchema, RuleEngine } from '@sentriflow/core';
import type { IRule } from '@sentriflow/core';
import {
  allMikroTikRules,
  MikrotikSystemIdentity,
  MikrotikDisableUnusedServices,
  MikrotikInputChainDrop,
  MikrotikNtpRequired,
  MikrotikWinboxRestricted,
  MikrotikNeighborDiscoveryRestricted,
  MikrotikCloudDdnsDisabled,
  MikrotikSshNonDefaultPort,
  MikrotikAdminUser,
  MikrotikSnmpV3Required,
  MikrotikMacWinboxDisabled,
  MikrotikDnsRemoteRequests,
  MikrotikDnsRequired,
  MikrotikLoginBanner,
  MikrotikStatefulFirst,
  MikrotikDropInvalidState,
  MikrotikForwardChainDrop,
  MikrotikNatOutInterface,
  MikrotikInterfaceComments,
  MikrotikBridgeStp,
  MikrotikOspfRouterId,
  MikrotikMacServer,
  MikrotikBgpMd5Auth,
  MikrotikBgpMaxPrefix,
  MikrotikBgpPrefixFiltering,
  MikrotikIpsecStrongEncryption,
  MikrotikBridgeVlanFiltering,
  MikrotikVrrpAuthentication,
  MikrotikRemoteSyslog,
  MikrotikFirewallLogging,
} from '../src/mikrotik/routeros-rules';

const parseMikrotik = (config: string) => {
  const parser = new SchemaAwareParser({ vendor: MikroTikRouterOSSchema });
  return parser.parse(config);
};

const runRule = (rule: typeof MikrotikSystemIdentity, config: string) => {
  const ast = parseMikrotik(config);
  const engine = new RuleEngine();
  return engine.run(ast, [rule]);
};

const failuresOf = (rule: typeof MikrotikSystemIdentity, config: string) =>
  runRule(rule, config).filter((r) => !r.passed);

// ============================================================================
// System Rules Tests
// ============================================================================

describe('MikroTik System Rules', () => {
  describe('MIK-SYS-001: System Identity', () => {
    test('should fail when identity is default MikroTik', () => {
      const config = `/system identity
set name=MikroTik`;
      const results = runRule(MikrotikSystemIdentity, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('default');
    });

    test('should pass when identity is customized', () => {
      const config = `/system identity
set name=CORE-RTR-01`;
      const results = runRule(MikrotikSystemIdentity, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Security Rules Tests
// ============================================================================

describe('MikroTik Security Rules', () => {
  describe('MIK-SEC-001: Disable Unused Services', () => {
    test('should warn when dangerous services are enabled', () => {
      const config = `/ip service
set telnet disabled=no
set ftp disabled=no`;
      const results = runRule(MikrotikDisableUnusedServices, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBeGreaterThan(0);
    });

    test('should pass when dangerous services are disabled', () => {
      const config = `/ip service
set telnet disabled=yes
set ftp disabled=yes
set www disabled=yes
set api disabled=yes`;
      const results = runRule(MikrotikDisableUnusedServices, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Firewall Rules Tests
// ============================================================================

describe('MikroTik Firewall Rules', () => {
  describe('MIK-FW-001: Input Chain Drop', () => {
    test('should fail when input chain has no drop rule', () => {
      const config = `/ip firewall filter
add chain=input action=accept`;
      const results = runRule(MikrotikInputChainDrop, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('no enabled drop entry');
      expect(failures[0]?.level).toBe('error');
    });

    test('a configuration without /ip firewall filter is reported at warning (bridge-only switch)', () => {
      const config = `/interface bridge
add name=bridge1 vlan-filtering=yes
/interface bridge port
add bridge=bridge1 interface=ether2
/ip address
add address=10.0.0.2/24 interface=bridge1`;
      const failures = failuresOf(MikrotikInputChainDrop, config);
      expect(failures).toHaveLength(1);
      expect(failures[0]?.level).toBe('warning');
      expect(failures[0]?.message).toContain('/ip firewall filter is not configured');
    });

    test('should pass when input chain has drop rule', () => {
      const config = `/ip firewall filter
add chain=input action=accept connection-state=established,related
add chain=input action=drop`;
      const results = runRule(MikrotikInputChainDrop, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Rules Export Tests
// ============================================================================

describe('MikroTik Rules Export', () => {
  test('should export all MikroTik rules', () => {
    expect(allMikroTikRules.length).toBe(45);
  });

  test('should have unique rule IDs', () => {
    const ids = allMikroTikRules.map((r) => r.id);
    const uniqueIds = new Set(ids);
    expect(uniqueIds.size).toBe(ids.length);
  });

  test('all rules should have required metadata', () => {
    for (const rule of allMikroTikRules) {
      expect(rule.id).toMatch(/^MIK-/);
      expect(rule.metadata.level).toBeDefined();
      expect(rule.metadata.obu).toBeDefined();
      expect(rule.metadata.owner).toBeDefined();
      expect(rule.vendor).toBe('mikrotik-routeros');
    }
  });

  test('rules should cover system, security, and firewall', () => {
    const ruleIds = allMikroTikRules.map((r) => r.id);
    expect(ruleIds).toContain('MIK-SYS-001');
    expect(ruleIds).toContain('MIK-SEC-001');
    expect(ruleIds).toContain('MIK-FW-001');
  });
});

// ============================================================================
// RouterOS defaults and export formats (S3a port review)
// ============================================================================

describe('MikroTik rules: export formats', () => {
  test('a selector matching a longer path is not applicable (/interface bridge port)', () => {
    const config = `/interface bridge port
add bridge=bridge1 interface=ether2 pvid=10
`;
    expect(failuresOf(MikrotikBridgeStp, config)).toEqual([]);
    expect(failuresOf(MikrotikBridgeVlanFiltering, config)).toEqual([]);
  });

  test('/tool mac-server is not judged on its mac-winbox and ping sub-paths', () => {
    const config = `/tool mac-server mac-winbox
set allowed-interface-list=LAN
/tool mac-server ping
set enabled=no
`;
    // The sub-paths say nothing about /tool mac-server itself, which keeps its
    // default (all interfaces) and is reported once, at the first line.
    const failures = failuresOf(MikrotikMacServer, config);
    expect(failures).toHaveLength(1);
    expect(failures[0]?.loc?.startLine).toBe(0);
    expect(failures[0]?.message).toContain('/tool mac-server is not configured');
    expect(failuresOf(MikrotikMacServer, `${config}/tool mac-server\nset allowed-interface-list=LAN\n`)).toEqual([]);
  });

  test('settings split over terse lines are judged once, together', () => {
    const config = `/ip service set telnet disabled=yes
/ip service set winbox address=10.0.0.0/8
/ip service set ssh port=2222
`;
    expect(failuresOf(MikrotikWinboxRestricted, config)).toEqual([]);
    expect(failuresOf(MikrotikSshNonDefaultPort, config)).toEqual([]);
  });

  test('a path repeated in two blocks is reported once', () => {
    const config = `/system ntp client
set mode=unicast
/system ntp client
set servers=192.0.2.123
`;
    expect(failuresOf(MikrotikNtpRequired, config)).toHaveLength(1);
  });

  test('properties on wrapped lines are read', () => {
    const config = `/ip firewall filter
add action=accept chain=forward comment="defconf: fasttrack" \\
    connection-state=established,related
add action=drop chain=forward comment="defconf: drop invalid" \\
    connection-state=invalid
`;
    expect(failuresOf(MikrotikDropInvalidState, config)).toEqual([]);
  });
});

describe('MikroTik rules: RouterOS defaults', () => {
  test('MIK-SEC-001: service names match exactly (api is not api-ssl, www is not www-ssl)', () => {
    const off = 'set telnet disabled=yes\nset ftp disabled=yes\n';
    const sslOnly = `/ip service\n${off}set api disabled=yes\nset www disabled=yes\nset api-ssl certificate=router\nset www-ssl certificate=router disabled=no\n`;
    expect(failuresOf(MikrotikDisableUnusedServices, sslOnly)).toEqual([]);
    const apiOn = failuresOf(MikrotikDisableUnusedServices, `/ip service\n${off}set www disabled=yes\nset api-ssl disabled=yes\nset api address=10.0.0.0/8\n`);
    expect(apiOn).toHaveLength(1);
    expect(apiOn[0]?.message).toBe("Service 'api' is enabled. Consider disabling it.");
  });

  test('MIK-SEC-003: an unlisted winbox keeps the default (any address)', () => {
    expect(failuresOf(MikrotikWinboxRestricted, '/ip service\nset telnet disabled=yes\n')).toHaveLength(1);
    expect(failuresOf(MikrotikWinboxRestricted, '/ip service\nset winbox disabled=yes\n')).toEqual([]);
  });

  test('MIK-SEC-004: renaming the default admin counts', () => {
    expect(failuresOf(MikrotikAdminUser, '/user\nset [ find name=admin ] name=ops-root\n')).toEqual([]);
    expect(failuresOf(MikrotikAdminUser, '/user\nadd name=admin group=full\n')).toHaveLength(1);
  });

  test('MIK-SEC-006: communities are not judged while SNMP is disabled (the default)', () => {
    const community = '/snmp community\nadd addresses=10.0.0.0/8 name=public\n';
    expect(failuresOf(MikrotikSnmpV3Required, community)).toEqual([]);
    expect(failuresOf(MikrotikSnmpV3Required, `/snmp\nset enabled=yes\n${community}`)).toHaveLength(1);
    const authOnly = '/snmp\nset enabled=yes\n/snmp community\nset [ find default=yes ] disabled=yes\nadd name=nms security=authorized encryption-protocol=AES\n';
    expect(failuresOf(MikrotikSnmpV3Required, authOnly)[0]?.message).toContain('without encryption');
  });

  test('MIK-SEC-007: MAC-Winbox limited to an interface list passes', () => {
    expect(failuresOf(MikrotikMacWinboxDisabled, '/tool mac-server mac-winbox\nset allowed-interface-list=none\n')).toEqual([]);
    expect(failuresOf(MikrotikMacWinboxDisabled, '/tool mac-server mac-winbox\nset allowed-interface-list=LAN\n')).toEqual([]);
  });

  test('MIK-SEC-014: remote requests are reported without an input default drop', () => {
    const dns = '/ip dns\nset allow-remote-requests=yes\n';
    expect(failuresOf(MikrotikDnsRemoteRequests, dns)).toHaveLength(1);
    // a targeted drop is not a default deny
    const targeted = `${dns}/ip firewall filter\nadd action=drop chain=input dst-port=22 protocol=tcp\n`;
    expect(failuresOf(MikrotikDnsRemoteRequests, targeted)).toHaveLength(1);
  });

  test('MIK-SEC-015: show-at-login defaults to yes; show-at-login=no is no banner', () => {
    expect(failuresOf(MikrotikLoginBanner, '/system note\nset note="Authorized use only"\n')).toEqual([]);
    expect(failuresOf(MikrotikLoginBanner, '/system note\nset note="Authorized use only" show-at-login=no\n')).toHaveLength(1);
  });

  test('MIK-FW-004: both states need an enabled accept before the same chain drop', () => {
    const filter = '/ip firewall filter\n';
    const established = 'add chain=input action=accept connection-state=established\n';
    const related = 'add chain=input action=accept connection-state=related\n';
    const drop = 'add chain=input action=drop\n';

    expect(failuresOf(MikrotikStatefulFirst, filter + related + drop).map((r) => r.message)).toEqual([
      expect.stringContaining('established'),
    ]);
    expect(failuresOf(MikrotikStatefulFirst, filter + established + drop).map((r) => r.message)).toEqual([
      expect.stringContaining('related'),
    ]);
    expect(failuresOf(MikrotikStatefulFirst, filter + established + related + drop)).toEqual([]);
    expect(runRule(MikrotikStatefulFirst, filter + related).map((r) => r.message)).toContain(
      'No qualifying default drop in the input or forward chain.'
    );
    expect(failuresOf(MikrotikStatefulFirst, filter + established + drop + related)).toHaveLength(1);
    expect(failuresOf(MikrotikStatefulFirst, filter + established + related.replace('chain=input', 'chain=forward') + drop)).toHaveLength(1);
    expect(failuresOf(MikrotikStatefulFirst, filter + established + related.trimEnd() + ' disabled=yes\n' + drop)).toHaveLength(1);
  });

  test('MIK-FW-004: RouterOS boolean aliases control whether accepts and drops are enabled', () => {
    const filter = '/ip firewall filter\n';
    const accept = 'add chain=input action=accept connection-state=established,related';
    const drop = 'add chain=input action=drop';

    expect(failuresOf(MikrotikStatefulFirst, `${filter}${accept} disabled=true\n${drop} disabled=false\n`)).toHaveLength(1);
    expect(failuresOf(MikrotikStatefulFirst, `${filter}${accept} disabled=false\n${drop}\n`)).toEqual([]);
    expect(failuresOf(MikrotikStatefulFirst, `${filter}${drop} disabled=true\n`)).toEqual([]);
  });

  test('MIK-FW-004: a limited accept or FastTrack alone cannot stand in for a stateful accept', () => {
    const accept = 'add chain=forward action=accept connection-state=established,related';
    const check = (rule: string) =>
      failuresOf(MikrotikStatefulFirst, `/ip firewall filter\n${rule}\nadd chain=forward action=drop\n`);

    expect(check(`${accept} protocol=tcp dst-port=443`)).toHaveLength(1);
    expect(check(`${accept} in-interface-list=LAN`)).toHaveLength(1);
    expect(check(`${accept} connection-mark=marked`)).toHaveLength(1);
    expect(check(accept.replace('action=accept', 'action=fasttrack-connection'))).toHaveLength(1);
    expect(check(accept.replace('established,related', '!new,established,related'))).toHaveLength(1);
    expect(check(`${accept} comment="permit tracked connections" log=yes log-prefix="ACCEPT "`)).toEqual([]);
    expect(check(accept.replace(' action=accept', ''))).toEqual([]);
  });

  test('MIK-FW-004: a default drop before the stateful accept is reported per chain', () => {
    const config = `/ip firewall filter
add action=accept chain=input connection-state=established,related
add action=drop chain=input
add action=drop chain=forward in-interface-list=WAN
add action=accept chain=forward connection-state=established,related
`;
    const failures = failuresOf(MikrotikStatefulFirst, config);
    expect(failures).toHaveLength(1);
    expect(failures[0]?.message).toContain('forward');
    expect(failures[0]?.message).not.toContain('input');
  });

  test('MIK-FW-007: no forward rules at all is left to MIK-FW-002', () => {
    expect(failuresOf(MikrotikForwardChainDrop, '/ip firewall filter\nadd action=drop chain=input\n')).toEqual([]);
  });

  test('MIK-NAT-001: out-interface is not confused with out-interface-list', () => {
    expect(failuresOf(MikrotikNatOutInterface, '/ip firewall nat\nadd action=masquerade chain=srcnat out-interface=ether1\n')).toEqual([]);
    expect(failuresOf(MikrotikNatOutInterface, '/ip firewall nat\nadd action=masquerade chain=srcnat disabled=yes\n')).toEqual([]);
  });

  test('MIK-IF-001: the interface is named by its new name or default-name', () => {
    const failures = failuresOf(MikrotikInterfaceComments, '/interface ethernet\nset [ find default-name=ether2 ] mtu=9000\n');
    expect(failures[0]?.message).toContain('"ether2"');
  });

  test('MIK-IF-002: a bridge without protocol-mode runs RSTP (the default)', () => {
    expect(failuresOf(MikrotikBridgeStp, '/interface bridge\nadd name=bridge1\n')).toEqual([]);
  });

  test('MIK-RTR-003: each OSPF instance needs its own router-id', () => {
    const config = `/routing ospf instance
add name=default-v2 router-id=10.0.0.1
add name=default-v3 version=3
`;
    expect(failuresOf(MikrotikOspfRouterId, config)[0]?.message).toContain('"default-v3"');
  });

  test('MIK-BGP-001: messages name the peer by remote AS when unnamed', () => {
    const failures = failuresOf(MikrotikBgpMd5Auth, '/routing bgp connection\nadd remote.as=65001 local.role=ebgp\n');
    expect(failures[0]?.message).toContain('AS65001');
  });

  test('MIK-BGP-003: RouterOS 7 output.filter-chain counts as an output filter', () => {
    const config = '/routing bgp connection\nadd input.filter=in name=p1 output.filter-chain=out remote.address=192.0.2.1\n';
    expect(failuresOf(MikrotikBgpPrefixFiltering, config)).toEqual([]);
  });

  test('MIK-VPN-001: algorithms are matched as list items', () => {
    expect(failuresOf(MikrotikIpsecStrongEncryption, '/ip ipsec profile\nadd enc-algorithm=aes-256,aes-128 hash-algorithm=sha256 name=p\n')).toEqual([]);
    expect(failuresOf(MikrotikIpsecStrongEncryption, '/ip ipsec profile\nadd enc-algorithm=aes-256,des name=p\n')).toHaveLength(1);
  });

  test('MIK-VLAN-001: a VLAN interface on a bridge means the bridge carries VLANs', () => {
    const config = `/interface bridge
add name=bridge1
/interface vlan
add interface=bridge1 name=vlan20 vlan-id=20
`;
    expect(failuresOf(MikrotikBridgeVlanFiltering, config)).toHaveLength(1);
  });

  test('MIK-HA-001: VRRPv2 with authentication=none is reported', () => {
    expect(failuresOf(MikrotikVrrpAuthentication, '/interface vrrp\nadd interface=bridge name=v1 version=2 authentication=none password=x\n')).toHaveLength(1);
    expect(failuresOf(MikrotikVrrpAuthentication, '/interface vrrp\nadd interface=bridge name=v1 version=2 authentication=ah password=x\n')).toEqual([]);
  });

  test('MIK-LOG-001: an enabled topic assignment must reference a usable remote action', () => {
    const action = '/system logging action\nadd name=SIEM remote=192.0.2.9 target=remote\n';
    const logging = '/system logging\n';
    const assignment = 'add topics=info action=SIEM\n';
    const fail = (config: string) => expect(failuresOf(MikrotikRemoteSyslog, config)).toHaveLength(1);

    fail(action);
    fail(action + logging + 'add topics=info action=memory\n');
    fail(action + logging + 'add topics=info action=siem\n');
    fail(action + logging + 'add topics=info action=SIEM disabled=yes\n');
    fail(action + logging + assignment + 'disable [ find action=SIEM ]\n');
    fail(action + logging + assignment + 'set [ find action=SIEM ] action=memory\n');
    expect(failuresOf(MikrotikRemoteSyslog, action + logging + assignment + 'disable [ find action=siem ]\n')).toEqual([]);
    fail(action + 'set SIEM remote=0.0.0.0\n' + logging + assignment);
    fail(action + 'set SIEM target=memory\n' + logging + assignment);
    fail(action.replace('192.0.2.9', '::') + logging + assignment);
    expect(failuresOf(MikrotikRemoteSyslog, action + logging + assignment)).toEqual([]);
  });

  test('MIK-LOG-001: disabled aliases work in both logging rules and selectors', () => {
    const config = '/system logging action\nset 3 remote=192.0.2.9\n/system logging\n';
    const topics = 'add topics=info action=remote';
    expect(failuresOf(MikrotikRemoteSyslog, `${config}${topics} disabled=true\n`)).toHaveLength(1);
    expect(failuresOf(MikrotikRemoteSyslog, `${config}${topics} disabled=false\n`)).toEqual([]);
    expect(failuresOf(MikrotikRemoteSyslog, `${config}${topics}\nset [ find where disabled=false action=remote ] disabled=true\n`)).toHaveLength(1);
    expect(failuresOf(MikrotikRemoteSyslog, `${config}${topics} disabled=true\nset [ find where disabled=true action=remote ] disabled=false\n`)).toEqual([]);
  });

  test('MIK-LOG-001: resolves the built-in remote action and changes to default topic rules', () => {
    for (const selector of ['3', 'remote', '[ find name=remote ]', '[ find where name="remote" ]']) {
      const config = `/system logging action set ${selector} remote=192.0.2.9\n/system logging set 0 action=remote\n`;
      expect(failuresOf(MikrotikRemoteSyslog, config)).toEqual([]);
    }
    const config = '/system logging\nset [ find where topics=info ] action=remote\n/system logging action\nset 3 remote=192.0.2.9\n';
    expect(failuresOf(MikrotikRemoteSyslog, config)).toEqual([]);
    expect(failuresOf(MikrotikRemoteSyslog, config.replace('set 3', 'set 0'))).toHaveLength(1);
  });
});

// ============================================================================
// Absent paths, quoted values and the factory configuration (0.7.0 review)
// ============================================================================

const ruleById = (id: string): IRule => {
  const rule = allMikroTikRules.find((r) => r.id === id);
  if (!rule) throw new Error(`no rule ${id}`);
  return rule;
};

const failingIds = (config: string, rules: IRule[] = allMikroTikRules): string[] =>
  [...new Set(new RuleEngine().run(parseMikrotik(config), rules).filter((r) => !r.passed).map((r) => r.ruleId))].sort();

describe('MikroTik rules: an absent path keeps its RouterOS defaults', () => {
  test('MIK-SEC-001: services without a set line are enabled (telnet, ftp, www, api)', () => {
    const failures = failuresOf(MikrotikDisableUnusedServices, '/ip service\nset ssh port=2222\nset winbox address=10.0.0.0/8\n');
    // One finding per service, at the /ip service line.
    expect(failures.map((f) => f.message)).toEqual(
      ['telnet', 'ftp', 'api', 'www'].map((s) => `Service '${s}' is enabled (RouterOS default). Consider disabling it.`)
    );
    expect(failures.every((f) => f.nodeId === '/ip service' && f.loc?.startLine === 0)).toBe(true);
  });

  test('MIK-SEC-001: a comma list of services is disabled together', () => {
    expect(failuresOf(MikrotikDisableUnusedServices, '/ip service\nset telnet,ftp,www,api disabled=yes\n')).toEqual([]);
  });

  // Each rule judges by defaults that fail; the config has none of their paths.
  const absent: Array<[string, string]> = [
    ['MIK-SYS-001', '/system identity'],
    ['MIK-SYS-002', '/system ntp client'],
    ['MIK-SYS-003', '/ip dns'],
    ['MIK-SEC-001', '/ip service'],
    ['MIK-SEC-002', '/ip service'],
    ['MIK-SEC-003', '/ip service'],
    ['MIK-SEC-005', '/ip ssh'],
    ['MIK-SEC-007', '/tool mac-server mac-winbox'],
    ['MIK-SEC-008', '/tool mac-server ping'],
    ['MIK-SEC-009', '/ip neighbor discovery-settings'],
    ['MIK-SEC-015', '/system note'],
    ['MIK-FW-001', '/ip firewall filter'],
    ['MIK-FW-002', '/ip firewall filter'],
    ['MIK-FW-005', '/ip firewall filter'],
    ['MIK-TOOL-001', '/tool bandwidth-server'],
    ['MIK-TOOL-002', '/tool mac-server'],
    ['MIK-LOG-001', '/system logging action'],
  ];
  const unrelated = '/interface bridge\nadd name=bridge1\n/interface bridge port\nadd bridge=bridge1 interface=ether2\n/ip address\nadd address=10.0.0.1/24 comment=lan interface=bridge1\n';

  for (const [id, path] of absent) {
    test(`${id} reports at the first line only when ${path} is absent`, () => {
      const results = runRule(ruleById(id), unrelated);
      const failures = results.filter((r) => !r.passed);
      // MIK-SEC-001 reports each of its four services.
      expect(failures).toHaveLength(id === 'MIK-SEC-001' ? 4 : 1);
      // No other node gets a result, passed or not.
      expect(results).toHaveLength(failures.length);
      for (const failure of failures) {
        expect(failure.nodeId).toBe('/interface bridge');
        expect(failure.loc?.startLine).toBe(0);
        expect(failure.message).toContain(`${path} is not configured`);
      }
    });
  }

  test('MIK-SEC-006: with SNMP enabled and no /snmp community, the default "public" community is reported', () => {
    const failures = failuresOf(ruleById('MIK-SEC-006'), '/snmp\nset enabled=yes\n');
    expect(failures).toHaveLength(1);
    expect(failures[0]?.message).toContain('"public" uses default community string');
    expect(failuresOf(ruleById('MIK-SEC-006'), '/snmp\nset contact=noc\n')).toEqual([]);
  });

  test('MIK-SEC-006: the default community counts until it is disabled', () => {
    const v3Only = '/snmp\nset enabled=yes\n/snmp community\nadd authentication-protocol=SHA1 encryption-protocol=AES name=nms security=private\n';
    expect(failuresOf(ruleById('MIK-SEC-006'), v3Only)[0]?.message).toContain('"public"');
    const defaultOff = v3Only.replace('/snmp community\n', '/snmp community\nset [ find default=yes ] disabled=yes\n');
    expect(failuresOf(ruleById('MIK-SEC-006'), defaultOff)).toEqual([]);
  });

  test('a present path is reported at its own line, and only there', () => {
    const config = `${unrelated}/ip ssh\nset host-key-type=ed25519\n/ip ssh\nset forwarding-enabled=no\n`;
    const results = runRule(ruleById('MIK-SEC-005'), config);
    const failures = results.filter((r) => !r.passed);
    expect(failures).toHaveLength(1);
    expect(failures[0]?.nodeId).toBe('/ip ssh');
    expect(failures[0]?.message).not.toContain('not configured');
  });

  test('a terse export is anchored on its first line, once', () => {
    const config = '/system identity set name=r1\n/ip address add address=10.0.0.1/24 interface=ether1\n/ip address add address=10.0.1.1/24 interface=ether2\n';
    const failures = failuresOf(ruleById('MIK-SEC-005'), config);
    expect(failures).toHaveLength(1);
    expect(failures[0]?.loc?.startLine).toBe(0);
  });

  test('defaults that pass are not reported on an absent path', () => {
    const results = runRule(ruleById('MIK-SEC-009'), '/ip neighbor discovery-settings\nset discover-interface-list=LAN\n');
    expect(results.filter((r) => !r.passed)).toEqual([]);
  });

  test('rules that run without vendor filtering stay silent on other vendors', () => {
    const cisco = new SchemaAwareParser().parse('hostname r1\ninterface GigabitEthernet0/1\n ip address 10.0.0.1 255.255.255.0\n');
    expect(new RuleEngine().run(cisco, allMikroTikRules).filter((r) => !r.passed)).toEqual([]);
  });
});

describe('MikroTik rules: quoted values are not properties', () => {
  test('MIK-FW-001: a comment mentioning disabled=yes does not disable the drop rule', () => {
    const config = '/ip firewall filter\nadd action=drop chain=input comment="note disabled=yes on backup router"\n';
    expect(failuresOf(MikrotikInputChainDrop, config)).toEqual([]);
  });

  test('MIK-SEC-014: a comment mentioning protocol=tcp does not narrow a default drop', () => {
    const config = '/ip dns\nset allow-remote-requests=yes\n/ip firewall filter\nadd action=drop chain=input comment="was protocol=tcp only" in-interface-list=!LAN\n';
    expect(failuresOf(MikrotikDnsRemoteRequests, config)).toEqual([]);
  });

  test('MIK-SEC-006: security=private inside a comment is not SNMPv3', () => {
    const config = '/snmp\nset enabled=yes\n/snmp community\nset [ find default=yes ] disabled=yes\nadd name=monitoring comment="security=private planned" addresses=10.0.0.0/8\n';
    expect(failuresOf(MikrotikSnmpV3Required, config)[0]?.message).toContain('"****" uses insecure SNMPv1/v2c'); // the community, masked by the engine
  });

  test('MIK-HA-002: "passive" inside a comment does not make a template passive', () => {
    const config = '/routing ospf interface-template\nadd area=backbone comment="not passive yet" interfaces=ether1\n';
    expect(failuresOf(ruleById('MIK-HA-002'), config)).toHaveLength(1);
    expect(failuresOf(ruleById('MIK-HA-002'), '/routing ospf interface-template\nadd area=backbone interfaces=ether1 passive\n')).toEqual([]);
  });

  test('MIK-NAT-002: chain and action inside a comment are not read', () => {
    const config = '/ip firewall nat\nadd action=masquerade chain=srcnat comment="note: chain=dstnat action=dst-nat" out-interface=ether1\n';
    expect(failuresOf(ruleById('MIK-NAT-002'), config)).toEqual([]);
  });
});

describe('MIK-FW-008: where firewall log entries go (/system logging)', () => {
  const FILTER = `/ip firewall filter
add action=accept chain=input connection-state=established,related
add action=drop chain=input in-interface-list=!LAN log=yes log-prefix=INPUT-DROP
add action=drop chain=forward connection-state=new in-interface-list=WAN log=yes log-prefix=FWD-DROP
`;
  const LOST =
    'No enabled /system logging rule passes firewall log entries to an action that keeps them (memory, disk, or remote with a server address), so what log=yes drop rules write is not kept.';
  const UNKNOWN = (why: string) => `Could not tell whether /system logging keeps firewall log entries: ${why}.`;
  const SOME =
    'only firewall entries with the info topic reach an action that keeps them, and the RouterOS manual does not say which of info, error and warning firewall entries carry';
  const judged = (logging: string, filter = FILTER) =>
    failuresOf(MikrotikFirewallLogging, `${filter}${logging}`).map((r) => [r.loc?.startLine, r.level, r.message]);
  const ALL_OFF = '/system logging\nset 0 disabled=yes\nset 1 disabled=yes\nset 2 disabled=yes\nset 3 disabled=yes\n';

  test('filter logging and disabled flags accept the same boolean aliases as logging rules', () => {
    expect(judged('', '/ip firewall filter\nadd action=drop chain=input disabled=false log=true\n')).toEqual([]);
    expect(judged(ALL_OFF, '/ip firewall filter\nadd action=drop chain=input disabled=true\n')).toEqual([]);
    expect(judged('', '/ip firewall filter\nadd action=drop chain=input disabled=false log=false\n')).toEqual([
      [1, 'info', 'Drop rule in input chain has no logging enabled.'],
    ]);
  });

  test('without /system logging lines the default rules keep the entries (as in the oxidized RouterOS exports)', () => {
    expect(judged('')).toEqual([]);
    expect(judged('/system logging\nadd action=remote topics=info\n')).toEqual([]);
  });

  test('the four default rules disabled: reported once, at /system logging (it passed before)', () => {
    expect(judged(ALL_OFF)).toEqual([[4, 'info', LOST]]);
    expect(judged(ALL_OFF.replaceAll('disabled=yes', 'disabled=true'))).toEqual([[4, 'info', LOST]]);
    expect(judged('/system logging\nset [ find where disabled=false default=true ] disabled=true\n')).toEqual([[4, 'info', LOST]]);

    for (const off of ['disable 0,1,2,3', 'set [ find default=yes ] disabled=yes', 'set [ find ] disabled=yes', 'remove [ find default=yes ]']) {
      expect(judged(`/system logging\n${off}\n`)).toEqual([[4, 'info', LOST]]);
    }
    // in addition to, not instead of, the finding for a drop rule without log=yes
    const unlogged = `${FILTER}add action=drop chain=input protocol=tcp dst-port=23\n`;
    expect(judged(ALL_OFF, unlogged)).toEqual([
      [4, 'info', 'Drop rule in input chain has no logging enabled.'],
      [5, 'info', LOST],
    ]);
    // a table without drop rules is not judged for it
    expect(judged(ALL_OFF, '/ip firewall filter\nadd action=accept chain=input\n')).toEqual([]);
  });

  test('a rule that passes the firewall topic to memory, disk or a syslog server with an address keeps them', () => {
    expect(judged(`${ALL_OFF}add topics=firewall action=disk\n`)).toEqual([]);
    expect(judged(`${ALL_OFF}add action=memory\n`)).toEqual([]);
    expect(judged(`${ALL_OFF}add topics=firewall,!debug\n`)).toEqual([]);
    expect(judged(`/system logging action\nset remote remote=192.0.2.10\n${ALL_OFF}add topics=firewall action=remote\n`)).toEqual([]);
    expect(judged(`/system logging action\nset 3 remote=192.0.2.10\n${ALL_OFF}add topics=firewall action=remote\n`)).toEqual([]);
    expect(judged(`/system logging action\nadd name=siem remote=192.0.2.10 target=remote\n${ALL_OFF}add action=siem topics=firewall\n`)).toEqual([]);
    expect(judged(`/system logging\nset 0 action=disk\nset 1 action=disk\nset 2 action=disk\n`)).toEqual([]);
    // the default remote action has no server; echo only shows entries
    expect(judged(`${ALL_OFF}add topics=firewall action=remote\n`)).toEqual([[4, 'info', LOST]]);
    expect(judged(`${ALL_OFF}add topics=firewall action=echo\n`)).toEqual([[4, 'info', LOST]]);
    expect(judged(`${ALL_OFF}add topics=firewall action=disk disabled=yes\n`)).toEqual([[4, 'info', LOST]]);
    // excluded with !firewall, or a topic firewall entries lack
    expect(judged('/system logging\nset 0 topics=info,!firewall\nset 1 topics=error,!firewall\nset 2 topics=warning,!firewall\n')).toEqual([[4, 'info', LOST]]);
    expect(judged(`${ALL_OFF}add topics=firewall,debug action=disk\n`)).toEqual([[4, 'info', LOST]]);
  });

  test('when only some importance topics are kept, or a rule cannot be judged, the finding says so', () => {
    expect(judged('/system logging\nset 1 disabled=yes\nset 2 disabled=yes\n')).toEqual([[4, 'info', UNKNOWN(SOME)]]);
    expect(judged(`${ALL_OFF}add topics=info action=disk\n`)).toEqual([[4, 'info', UNKNOWN(SOME)]]);
    expect(judged(`${ALL_OFF}add topics=firewall action=disk regex=DROP\n`)).toEqual([
      [4, 'info', UNKNOWN('the rules that could pass firewall entries use a regex, or an action whose target the rule does not judge (email, script, or one the export does not define)')],
    ]);
    expect(judged(`${ALL_OFF}add topics=firewall action=siem\n`)).toHaveLength(1);
    // a selector the rule does not evaluate: reported at that line
    const where = judged('/system logging\nset [ find where topics~"info" ] disabled=yes\n');
    expect(where.map(([line, level]) => [line, level])).toEqual([[5, 'info']]);
    expect(String(where[0]?.[2])).toStartWith('Could not tell whether /system logging keeps firewall log entries: the rule does not evaluate this logging command');
  });

  test('a filter table without a drop rule passes and says there is none to judge (it said that drop rules log)', () => {
    const passes = (config: string) => runRule(MikrotikFirewallLogging, config).filter((r) => r.passed).map((r) => r.message);
    const NONE =
      'No drop rule to judge: the filter table has no enabled drop, reject or tarpit rule (a rule that drops only invalid connections is not judged).';
    expect(passes('/ip firewall filter\nadd action=accept chain=input\n')).toEqual([NONE]);
    expect(passes('/ip firewall filter\nadd action=drop chain=input connection-state=invalid\nadd action=drop chain=input disabled=yes\n')).toEqual([NONE]);
    // with drop rules that log, the message is unchanged
    expect(passes(FILTER)).toEqual(['Firewall drop rules have logging enabled.']);
    // terse export: a line without a drop rule points to the lines that have one
    const terse = ['/ip firewall filter add action=accept chain=input', '/ip firewall filter add action=drop chain=input log=yes', ''].join('\n');
    expect(passes(terse)).toEqual([
      'No drop rule here to judge; the drop rules of the filter table are judged at their own lines.',
      'Firewall drop rules have logging enabled.',
    ]);
  });

  test('terse export: reported once', () => {
    const terse = [
      '/ip firewall filter add action=drop chain=input in-interface-list=!LAN log=yes',
      '/ip firewall filter add action=drop chain=forward in-interface-list=WAN log=yes',
      '/system logging set 0 disabled=yes',
      '/system logging set 1 disabled=yes',
      '/system logging set 2 disabled=yes',
      '',
    ].join('\n');
    expect(failuresOf(MikrotikFirewallLogging, terse).map((r) => [r.loc?.startLine, r.message])).toEqual([[2, LOST]]);
  });
});

describe('MikroTik rules: factory default configuration (defconf)', () => {
  const defconf = readFileSync(join(import.meta.dir, 'fixtures', 'mikrotik-defconf.rsc'), 'utf8');

  test('reports issues that defconf leaves open and user evidence that the export omits', () => {
    expect(failingIds(defconf)).toEqual([
      'MIK-FW-008', // drop rules do not log
      'MIK-LOG-001', // no remote syslog
      'MIK-SEC-001', // telnet, ftp, www, api enabled
      'MIK-SEC-002', // ssh on port 22
      'MIK-SEC-003', // winbox from any address
      'MIK-SEC-004', // user account evidence omitted
      'MIK-SEC-005', // ssh strong-crypto off
      'MIK-SEC-008', // MAC ping enabled
      'MIK-SEC-015', // no login banner
      'MIK-SYS-001', // identity left at MikroTik
      'MIK-SYS-002', // NTP client disabled
      'MIK-TOOL-001', // bandwidth server enabled
    ]);
  });

  test('absent paths are reported once, at the first path line', () => {
    const failures = new RuleEngine().run(parseMikrotik(defconf), allMikroTikRules).filter((r) => !r.passed);
    const keys = failures.map((r) => `${r.ruleId} ${r.loc?.startLine} ${r.message}`);
    expect(keys.length).toBe(new Set(keys).size);
    const atFirstLine = failures.filter((r) => r.nodeId === '/interface bridge').map((r) => r.ruleId);
    expect(atFirstLine.sort()).toEqual([
      'MIK-LOG-001',
      'MIK-SEC-001', 'MIK-SEC-001', 'MIK-SEC-001', 'MIK-SEC-001',
      'MIK-SEC-002', 'MIK-SEC-003', 'MIK-SEC-004', 'MIK-SEC-005', 'MIK-SEC-008',
      'MIK-SYS-001', 'MIK-SYS-002', 'MIK-TOOL-001',
    ]);
  });

  test('the services findings name every default-enabled insecure service', () => {
    const messages = failuresOf(MikrotikDisableUnusedServices, defconf).map((f) => f.message).join('\n');
    for (const service of ['telnet', 'ftp', 'www', 'api']) {
      expect(messages).toContain(`Service '${service}' is enabled (RouterOS default)`);
    }
  });
});

// Defaults verified against MikroTik documentation (docs/vendor-defaults.md).
describe('MikroTik rules: verified RouterOS defaults', () => {
  test('MIK-SEC-003: RouterOS 7.24+ exports the winbox restriction as available-from', () => {
    expect(failuresOf(MikrotikWinboxRestricted, '/ip service\nset winbox available-from=192.0.2.0/24\n')).toEqual([]);
    expect(failuresOf(MikrotikWinboxRestricted, '/ip service\nset winbox address=192.0.2.0/24\n')).toEqual([]);
    expect(failuresOf(MikrotikWinboxRestricted, '/ip service\nset winbox available-from=0.0.0.0/0\n')).toHaveLength(1);
    expect(failuresOf(MikrotikWinboxRestricted, '/ip service\nset winbox port=8291\n')).toHaveLength(1);
  });

  test('MIK-SEC-009: the default list "static" covers every configured interface', () => {
    const rule = MikrotikNeighborDiscoveryRestricted;
    // Absent: RouterOS default (static).
    expect(failuresOf(rule, '/ip neighbor discovery-settings\nset discover-interval=30s\n')).toHaveLength(1);
    // Explicit catch-all lists are not a restriction.
    for (const list of ['static', '!dynamic', 'all']) {
      expect(failuresOf(rule, `/ip neighbor discovery-settings\nset discover-interface-list=${list}\n`)).toHaveLength(1);
    }
    expect(failuresOf(rule, '/ip neighbor discovery-settings\nset discover-interface-list=LAN\n')).toEqual([]);
    expect(failuresOf(rule, '/ip neighbor discovery-settings\nset discover-interface-list=none\n')).toEqual([]);
  });

  test('MIK-SEC-010: ddns-enabled=auto (RouterOS 7.17+ default) is not reported', () => {
    expect(failuresOf(MikrotikCloudDdnsDisabled, '/ip cloud\nset ddns-enabled=auto\n')).toEqual([]);
    expect(failuresOf(MikrotikCloudDdnsDisabled, '/ip cloud\nset ddns-enabled=yes\n')).toHaveLength(1);
  });
});

describe('MikroTik rule scope and export evidence', () => {
  test('MIK-FW-001 and MIK-FW-007 distinguish selective blocks from unrestricted entries', () => {
    for (const [chain, rule] of [['input', MikrotikInputChainDrop], ['forward', MikrotikForwardChainDrop]] as const) {
      const prefix = '/ip firewall filter\nadd chain=' + chain + ' action=drop';
      const [selective] = runRule(rule, prefix + ' protocol=tcp dst-port=25\n');
      expect(selective).toMatchObject({ passed: true, message: expect.stringContaining('other unmatched traffic') });

      const [unrestricted] = runRule(rule, prefix + ' comment="used to set protocol=tcp" log=yes\n');
      expect(unrestricted).toMatchObject({ passed: true, message: expect.stringContaining('without explicit packet match conditions') });
      expect(failuresOf(rule, prefix + ' disabled=true\nadd chain=' + chain + ' action=accept\n')).toHaveLength(1);
    }

    const forward = '/ip firewall filter\nadd chain=forward action=';
    expect(failuresOf(MikrotikForwardChainDrop, forward + 'drop connection-state=invalid\n')).toHaveLength(1);
    expect(runRule(MikrotikForwardChainDrop, forward + 'tarpit protocol=tcp\n')[0]?.message).toContain('selective');
    expect(runRule(MikrotikForwardChainDrop, forward + 'reject reject-with=icmp-admin-prohibited\n')[0]?.message).toContain('without explicit packet match conditions');
  });

  test('MIK-SEC-004 distinguishes unavailable accounts from visible account commands', () => {
    const partial = '/system identity\nset name=lab-router\n/user group\nadd name=ro policy=read\n';
    const results = runRule(MikrotikAdminUser, partial);
    expect(results).toHaveLength(1);
    expect(results[0]).toMatchObject({ passed: false, level: 'info', message: expect.stringContaining('/user print') });
    expect(failuresOf(MikrotikAdminUser, '/user\nadd name=ops disabled=true group=read\n')[0]?.level).toBe('warning');
    expect(failuresOf(MikrotikAdminUser, '/user\nadd name="site ops" group=read\nset "site ops" disabled=yes\n')[0]?.level).toBe('warning');
    expect(failuresOf(MikrotikAdminUser, '/user\nadd name=ops group=read\n')).toEqual([]);
  });

  test('MIK-SEC-006 judges names separately when both access modes are disabled', () => {
    const config = '/snmp set enabled=yes\n/snmp community set [ find name=public ] security=none read-access=no write-access=false\n';
    const disabled = failuresOf(MikrotikSnmpV3Required, config);
    expect(disabled).toHaveLength(1);
    expect(disabled[0]?.level).toBe('warning');
    expect(disabled[0]?.message).toContain('default community string');
    expect(disabled[0]?.message).not.toContain('SNMPv1/v2c');

    const split = '/snmp set enabled=yes\n/snmp community\nset [find default=yes] read-access=no\n' +
      'set [find default=yes] write-access=no\nset [find default=yes] addresses=192.0.2.1/32\n';
    expect(failuresOf(MikrotikSnmpV3Required, split).map((r) => r.level)).toEqual(['warning']);

    for (const [off, on] of [['read-access=no', 'read-access=yes'], ['write-access=false', 'write-access=true']] as const) {
      const enabled = failuresOf(MikrotikSnmpV3Required, config.replace(off, on));
      expect(enabled).toHaveLength(1);
      expect(enabled[0]).toMatchObject({ level: 'error', message: expect.stringContaining('SNMPv1/v2c') });
    }
    const omitted = failuresOf(MikrotikSnmpV3Required, config.replace(' write-access=false', ''));
    expect(omitted.map((r) => r.level)).toEqual(['warning']);
    expect(omitted[0]?.message).not.toContain('SNMPv1/v2c');
    expect(failuresOf(MikrotikSnmpV3Required, config.replace(' read-access=no', ''))[0]?.level).toBe('error');
    expect(failuresOf(MikrotikSnmpV3Required, config + '/snmp set enabled=no\n')).toEqual([]);
    expect(failuresOf(MikrotikSnmpV3Required, config.replace('security=none', 'name=lab security=none'))).toEqual([]);
    expect(failuresOf(MikrotikSnmpV3Required, config.replace('security=none read-access=no write-access=false', 'security=private'))[0]?.level).toBe('warning');
  });

  test('MIK-BGP-001 distinguishes an empty key from hidden evidence', () => {
    const peer = '/routing bgp connection\nadd name=peer remote.address=192.0.2.1';
    for (const setting of ['', ' tcp-md5-key=****']) {
      const outcomes = failuresOf(MikrotikBgpMd5Auth, peer + setting + '\n');
      expect(outcomes).toHaveLength(1);
      expect(outcomes[0]).toMatchObject({ level: 'info', message: expect.stringContaining('without exporting the key') });
    }
    expect(failuresOf(MikrotikBgpMd5Auth, peer + ' tcp-md5-key=""\n')[0]?.level).toBe('error');
    expect(failuresOf(MikrotikBgpMd5Auth, peer + ' disabled=true\n')).toEqual([]);
    const sampleKey = 'test-key-123';
    const visible = runRule(MikrotikBgpMd5Auth, '/routing bgp peer add remote-address=192.0.2.1 tcp-md5-key=' + sampleKey + '\n');
    expect(visible).toHaveLength(1);
    expect(visible[0]?.passed).toBe(true);
    expect(JSON.stringify(visible)).not.toContain(sampleKey);
  });

  test('MIK-BGP-002 applies template limits per configured family and honors explicit overrides', () => {
    const template = '/routing bgp template\nadd name=Lab input.filter=in .limit-process-routes-ipv4=1000\n' +
      'add name=Branch templates=Lab\n';
    const peer = template + '/routing bgp connection add name=peer templates=Branch';
    expect(failuresOf(MikrotikBgpMaxPrefix, peer + ' afi=ip\n')).toEqual([]);
    expect(failuresOf(MikrotikBgpMaxPrefix, peer + ' afi=ip,ipv6\n')[0]).toMatchObject({
      level: 'warning', message: expect.stringContaining('for IPv6.'),
    });
    expect(failuresOf(MikrotikBgpMaxPrefix, peer + ' afi=ipv6 input.limit-process-routes-ipv6=2000\n')).toEqual([]);
    expect(failuresOf(MikrotikBgpMaxPrefix, peer + ' afi=ip,ipv6 input.limit-process-routes-ipv6=2000 .limit-process-routes-ipv4=""\n')[0]?.message)
      .toContain('for IPv4.');
    expect(failuresOf(MikrotikBgpMaxPrefix, peer + ' afi=ip input.limit-process-routes-ipv4=0\n')).toHaveLength(1);
    expect(failuresOf(MikrotikBgpMaxPrefix, peer + ' afi=ip\n/routing bgp template set "Lab" input.limit-process-routes-ipv4=""\n')).toHaveLength(1);
    expect(failuresOf(MikrotikBgpMaxPrefix, '/routing bgp peer\nadd remote-address=192.0.2.1 max-prefix-limit=50\n')).toEqual([]);
  });

  test('MIK-BGP-002 reports missing, conflicting and cyclic template evidence as informational', () => {
    const peer = '/routing bgp connection add name=peer afi=ip templates=Lab';
    const templates = '/routing bgp template\nadd name=Lab input.limit-process-routes-ipv4=1000\nadd name=Other input.limit-process-routes-ipv4=2000\n';
    const cycle = '/routing bgp template\nadd name=Lab templates=Other\nadd name=Other templates=Lab\n';
    for (const config of [peer, templates + peer + ',Other\n', cycle + peer]) {
      const outcomes = failuresOf(MikrotikBgpMaxPrefix, config);
      expect(outcomes).toHaveLength(1);
      expect(outcomes[0]).toMatchObject({ level: 'info', message: expect.stringContaining('unresolved') });
    }
    expect(failuresOf(MikrotikBgpMaxPrefix, peer + ' input.limit-process-routes-ipv4=1000\n')).toEqual([]);
  });

  test('MIK-BGP-003 handles early filters, shorthand, and template overrides', () => {
    const direct = '/routing bgp connection\nadd name=peer input.filter-nlri=early output.filter-chain=out';
    expect(failuresOf(MikrotikBgpPrefixFiltering, direct + '\n')).toEqual([]);

    const template = '/routing bgp template\nadd name=Lab input.affinity=alone .filter-nlri=early output.affinity=alone .filter-chain=out\n';
    const peer = template + '/routing bgp connection add name=peer templates=Lab';
    expect(failuresOf(MikrotikBgpPrefixFiltering, peer + '\n')).toEqual([]);
    expect(failuresOf(MikrotikBgpPrefixFiltering, peer + ' input.filter-nlri=""\n')[0]).toMatchObject({
      level: 'warning', message: expect.stringContaining('no visible input filter'),
    });
    expect(failuresOf(MikrotikBgpPrefixFiltering, peer + ' output.filter-chain="" .filter-select=choose\n')).toEqual([]);
    expect(failuresOf(MikrotikBgpPrefixFiltering, peer.replace('templates=Lab', 'templates=lab'))[0]?.level).toBe('info');
    expect(failuresOf(MikrotikBgpPrefixFiltering, '/routing bgp peer add name=peer in-filter=before out-filter=after\n')).toEqual([]);
    expect(failuresOf(MikrotikBgpPrefixFiltering, '/routing bgp connection add name=peer comment="input.filter-nlri=early" output.filter-chain=out\n')).toHaveLength(1);
  });

  test('MIK-SYS-003 recognizes DNS-over-HTTPS with static bootstrap and keeps the last value', () => {
    const config = '/ip dns\nset use-doh-server=https://resolver.example.test/dns-query verify-doh-cert=yes\n' +
      '/ip dns static\nadd name=resolver.example.test address=192.0.2.53\n';
    expect(runRule(MikrotikDnsRequired, config)[0]).toMatchObject({
      passed: true, message: expect.stringContaining('DNS-over-HTTPS endpoint is configured'),
    });
    expect(runRule(MikrotikDnsRequired, config + '/ip dns set servers=192.0.2.53\n')[0]?.message).toContain('DNS-over-HTTPS');
    expect(failuresOf(MikrotikDnsRequired, config + '/ip dns set use-doh-server=""\n')).toHaveLength(1);
    expect(failuresOf(MikrotikDnsRequired, config.replace('https://', 'http://'))).toHaveLength(1);
    expect(failuresOf(MikrotikDnsRequired, config.replace('resolver.example.test/dns-query', ':443/dns-query'))).toHaveLength(1);
    const dhcp = '/ip dhcp-client add interface=ether1';
    expect(failuresOf(MikrotikDnsRequired, dhcp + '\n')).toEqual([]);
    expect(failuresOf(MikrotikDnsRequired, dhcp + ' disabled=true\n')).toHaveLength(1);
    expect(failuresOf(MikrotikDnsRequired, dhcp + ' use-peer-dns=false\n')).toHaveLength(1);
    expect(failuresOf(MikrotikDnsRequired, '/interface pppoe-client add interface=ether1 use-peer-dns=true\n')).toEqual([]);
  });

  test('MIK-HA-001 distinguishes hidden VRRPv2 passwords and skips version 3', () => {
    const config = '/interface vrrp\nadd interface=ether1 name=lab-vrrp version=2 vrid=10 authentication=ah';
    for (const setting of ['', ' password=****']) {
      const results = failuresOf(MikrotikVrrpAuthentication, config + setting + '\n');
      expect(results).toHaveLength(1);
      expect(results[0]).toMatchObject({ level: 'info', message: expect.stringContaining('password is unavailable') });
    }
    expect(failuresOf(MikrotikVrrpAuthentication, config + ' password=""\n')[0]?.level).toBe('warning');
    expect(runRule(MikrotikVrrpAuthentication, config.replace('version=2', 'version=3'))[0]?.message).toBe('No enabled VRRPv2 instances are shown.');
    expect(failuresOf(MikrotikVrrpAuthentication, config + ' disabled=true\n')).toEqual([]);
  });
});
