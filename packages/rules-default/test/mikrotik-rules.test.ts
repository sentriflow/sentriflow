// packages/rules-default/test/mikrotik-rules.test.ts
// Tests for MikroTik RouterOS rules
// Per-rule fail/pass fixtures are in fixture-coverage.test.ts.

import { describe, test, expect } from 'bun:test';
import { SchemaAwareParser, MikroTikRouterOSSchema, RuleEngine } from '@sentriflow/core';
import {
  allMikroTikRules,
  MikrotikSystemIdentity,
  MikrotikDisableUnusedServices,
  MikrotikInputChainDrop,
  MikrotikNtpRequired,
  MikrotikWinboxRestricted,
  MikrotikSshNonDefaultPort,
  MikrotikAdminUser,
  MikrotikSnmpV3Required,
  MikrotikMacWinboxDisabled,
  MikrotikDnsRemoteRequests,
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
  MikrotikBgpPrefixFiltering,
  MikrotikIpsecStrongEncryption,
  MikrotikBridgeVlanFiltering,
  MikrotikVrrpAuthentication,
  MikrotikRemoteSyslog,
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
      expect(failures[0]?.message).toContain('no default drop');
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
    expect(runRule(MikrotikMacServer, config).every((r) => r.passed)).toBe(true);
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
    const sslOnly = '/ip service\nset api disabled=yes\nset www disabled=yes\nset api-ssl certificate=router\nset www-ssl certificate=router disabled=no\n';
    expect(failuresOf(MikrotikDisableUnusedServices, sslOnly)).toEqual([]);
    const apiOn = failuresOf(MikrotikDisableUnusedServices, '/ip service\nset api-ssl disabled=yes\nset api address=10.0.0.0/8\n');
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
    expect(runRule(MikrotikAdminUser, '/user group\nadd name=ro policy=read\n').every((r) => r.passed)).toBe(true);
  });

  test('MIK-SEC-006: communities are not judged while SNMP is disabled (the default)', () => {
    const community = '/snmp community\nadd addresses=10.0.0.0/8 name=public\n';
    expect(failuresOf(MikrotikSnmpV3Required, community)).toEqual([]);
    expect(failuresOf(MikrotikSnmpV3Required, `/snmp\nset enabled=yes\n${community}`)).toHaveLength(1);
    const authOnly = '/snmp\nset enabled=yes\n/snmp community\nadd name=nms security=authorized encryption-protocol=AES\n';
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

  test('MIK-LOG-001: a remote action at 0.0.0.0 is not a syslog server', () => {
    expect(failuresOf(MikrotikRemoteSyslog, '/system logging action\nset 3 remote=0.0.0.0\n')).toHaveLength(1);
    expect(failuresOf(MikrotikRemoteSyslog, '/system logging action\nadd name=siem remote=192.0.2.9 target=remote\n')).toEqual([]);
  });
});
