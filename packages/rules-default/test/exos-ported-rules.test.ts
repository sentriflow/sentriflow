// packages/rules-default/test/exos-ported-rules.test.ts
// Extreme EXOS ported rules.
// Basic fail/pass fixtures live in fixture-coverage.test.ts; this file covers
// defaults, context-dependent cases and the corrections made while porting.

import { describe, test, expect } from 'bun:test';
import { SchemaAwareParser, ExtremeEXOSSchema, RuleEngine } from '@sentriflow/core';
import type { IRule, RuleResult } from '@sentriflow/core';
import {
  allExosRules,
  ExosIdleTimeout,
  ExosSnmpv3UserSecurity,
  ExosSnmpV1V2cDisabled,
  ExosLoginLockout,
  ExosLoginBanner,
  ExosDosProtection,
  ExosMacLearningLimit,
  ExosMacLocking,
  ExosDhcpSnooping,
  ExosDhcpTrustedPorts,
  ExosArpValidation,
  ExosSourceIpLockdown,
  ExosBgpAuthentication,
  ExosBgpMaxPrefix,
  ExosBgpRoutePolicy,
  ExosBgpRouterId,
  ExosBgpGracefulRestart,
  ExosOspfAuthentication,
  ExosOspfRouterId,
  ExosOspfPassive,
  ExosSflow,
  ExosDot1xEnabled,
  ExosNetloginPorts,
} from '../src/extreme/exos-rules';
import { getRulesByExtremeVendor } from '../src/extreme';
import { allRules } from '../src/index';

const PORTED_IDS = [
  'EXOS-MGMT-004', 'EXOS-MGMT-007', 'EXOS-MGMT-008', 'EXOS-MGMT-009', 'EXOS-MGMT-010',
  'EXOS-CTRL-001', 'EXOS-CTRL-003', 'EXOS-CTRL-004',
  'EXOS-DATA-002', 'EXOS-DATA-003', 'EXOS-DATA-004', 'EXOS-DATA-005',
  'EXOS-BGP-001', 'EXOS-BGP-002', 'EXOS-BGP-003', 'EXOS-BGP-004', 'EXOS-BGP-005',
  'EXOS-OSPF-001', 'EXOS-OSPF-002', 'EXOS-OSPF-003',
  'EXOS-SYS-005', 'EXOS-NAC-001', 'EXOS-NAC-002',
];

const run = (rule: IRule, config: string): RuleResult[] =>
  new RuleEngine()
    .run(new SchemaAwareParser({ vendor: ExtremeEXOSSchema }).parse(config), [rule])
    .filter((r) => r.ruleId === rule.id);

const failures = (rule: IRule, config: string): RuleResult[] => run(rule, config).filter((r) => !r.passed);

/** 0-based line of the first line containing `needle` (the parser's line numbering). */
const lineOf = (config: string, needle: string): number => config.split('\n').findIndex((l) => l.includes(needle));

const ACCESS = `create vlan "Users" tag 20
configure vlan Users add ports 1:1-1:24 untagged
`;

describe('EXOS ported rules: registration', () => {
  test('all ported rules are exported for the extreme-exos vendor', () => {
    const exos = new Set(allExosRules.map((r) => r.id));
    const vendor = new Set(getRulesByExtremeVendor('extreme-exos').map((r) => r.id));
    const all = new Set(allRules.map((r) => r.id));
    for (const id of PORTED_IDS) {
      expect(exos.has(id)).toBe(true);
      expect(vendor.has(id)).toBe(true);
      expect(all.has(id)).toBe(true);
    }
  });

  test('a whole-configuration rule reports once per configuration, not once per line', () => {
    const config = `configure snmp sysname "sw1"
configure sntp-client primary server 10.0.0.1 vr VR-Default
enable sntp-client
enable ssh2
`;
    expect(run(ExosDosProtection, config)).toHaveLength(1);
    expect(run(ExosIdleTimeout, config)).toHaveLength(1);
  });
});

describe('EXOS-MGMT-004: idle timeout', () => {
  test('the 20-minute default fails as absent config', () => {
    const f = failures(ExosIdleTimeout, 'configure snmp sysname "sw1"\n');
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.message).toContain('20 minutes');
  });

  test('values are minutes: 10 passes, 11 fails (the earlier rule read seconds)', () => {
    expect(failures(ExosIdleTimeout, 'configure cli idle-timeout 10\n')).toEqual([]);
    expect(failures(ExosIdleTimeout, 'configure cli idle-timeout 11\n')).toHaveLength(1);
  });

  test('the pre-30.3 syntax is read', () => {
    expect(failures(ExosIdleTimeout, 'configure idletimeout 5\n')).toEqual([]);
  });

  test('a disabled idle timer fails at its line; a later enable restores it', () => {
    const config = 'configure cli idle-timeout 5\ndisable cli idletimeout\n';
    const f = failures(ExosIdleTimeout, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'disable cli'));
    expect(failures(ExosIdleTimeout, `${config}enable cli idle-timeout\n`)).toEqual([]);
  });

  test('ssh2 idletimeout none fails at its line', () => {
    const config = 'configure cli idle-timeout 5\nconfigure ssh2 idletimeout none\n';
    const f = failures(ExosIdleTimeout, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'ssh2'));
  });
});

describe('EXOS-MGMT-007: SNMPv3 users', () => {
  test('privacy without an algorithm is DES and is reported as a warning', () => {
    const f = failures(ExosSnmpv3UserSecurity, 'configure snmpv3 add user noc authentication sha authpass privacy privpass\n');
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('warning');
    expect(f[0]?.message).toContain('DES');
  });

  test('saved-configuration form with encrypted secrets is read', () => {
    expect(
      failures(ExosSnmpv3UserSecurity, 'configure snmpv3 add user "noc" authentication encrypted sha "a" privacy encrypted aes 256 "b"\n')
    ).toEqual([]);
  });

  test('a user without authentication fails as an error', () => {
    const f = failures(ExosSnmpv3UserSecurity, 'configure snmpv3 add user guest\n');
    expect(f[0]?.level).toBe('error');
  });
});

describe('EXOS-MGMT-008: SNMPv1/v2c', () => {
  test('absent SNMP access is an info hint: the default depends on the release (enabled on 16.1, disabled from 22.1)', () => {
    const f = failures(ExosSnmpV1V2cDisabled, 'configure snmp community "x" read-only\n');
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('info');
    expect(f[0]?.absent).toBe(true);
  });

  test('enable snmp access (all versions) fails', () => {
    expect(failures(ExosSnmpV1V2cDisabled, 'enable snmp access\n')).toHaveLength(1);
  });

  test('the last statement wins', () => {
    expect(failures(ExosSnmpV1V2cDisabled, 'disable snmp access snmp-v1v2c\nenable snmp access\n')).toHaveLength(1);
    expect(failures(ExosSnmpV1V2cDisabled, 'enable snmp access\ndisable snmp access\n')).toEqual([]);
    expect(failures(ExosSnmpV1V2cDisabled, 'enable snmp access\nenable snmp access snmpv3\ndisable snmp access snmp-v1v2c\n')).toEqual([]);
  });
});

describe('EXOS-MGMT-009 / MGMT-010', () => {
  test('lockout off fails at its line', () => {
    const config = 'configure account all password-policy lockout-on-login-failures on\nconfigure account admin password-policy lockout-on-login-failures off\n';
    const f = failures(ExosLoginLockout, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'admin'));
  });

  test('uses the lockout argument even when an account name contains on or off', () => {
    const config = [
      'configure account help-off password-policy lockout-on-login-failures ON',
      'configure account help-on password-policy lockout-on-login-failures OFF',
    ];
    expect(run(ExosLoginLockout, config[0]!)[0]?.passed).toBe(true);
    const f = failures(ExosLoginLockout, config.join('\n'));
    expect(f.map((result) => result.loc?.startLine)).toEqual([1]);
  });

  test('a longer token beginning with on is not a lockout setting', () => {
    const config = 'configure account help-off password-policy lockout-on-login-failures on-call';
    const f = failures(ExosLoginLockout, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
  });

  test('absent lockout fails as absent config', () => {
    expect(failures(ExosLoginLockout, 'enable ssh2\n')[0]?.absent).toBe(true);
  });

  test('a banner absent from the file is an info hint (it may be kept only in NVRAM)', () => {
    const f = failures(ExosLoginBanner, 'enable ssh2\n');
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('info');
    expect(f[0]?.absent).toBe(true);
  });

  test('configure banner without a qualifier is the pre-login banner', () => {
    expect(failures(ExosLoginBanner, 'configure banner\nAuthorized use only\n')).toEqual([]);
  });
});

describe('EXOS-CTRL-001 / CTRL-003 / CTRL-004', () => {
  test('absent DoS protection fails as absent config; disable fails at its line', () => {
    expect(failures(ExosDosProtection, 'enable ssh2\n')[0]?.absent).toBe(true);
    const config = 'enable dos-protect\ndisable dos-protect\n';
    expect(failures(ExosDosProtection, config)[0]?.loc?.startLine).toBe(lineOf(config, 'disable'));
  });

  test('MAC learning limits apply only with untagged access ports outside Default', () => {
    expect(failures(ExosMacLearningLimit, 'configure vlan Default add ports 1:1-1:24 untagged\n')).toEqual([]);
    expect(failures(ExosMacLearningLimit, 'configure vlan Users add ports 1:1-1:24 tagged\n')).toEqual([]);
    const f = failures(ExosMacLearningLimit, ACCESS);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(ACCESS, 'add ports'));
  });

  test('accepts tagged VLAN IDs, ranges, port tags and named VLANs for learning limits', () => {
    const commands = [
      'configure ports 1:1 tagged vlan 20 limit-learning 4 action blackhole',
      'configure ports 1:1-1:24 tagged vlan 20,30-40 lock-learning',
      'configure ports 1:1 tagged 20 vlan Users lock-learning',
      'configure ports 1:1-1:24 vlan Users limit-learning 4 action blackhole',
    ];
    for (const command of commands) {
      const results = run(ExosMacLearningLimit, `${ACCESS}${command}\n`);
      expect(results.map((r) => r.passed)).toEqual([true]);
      expect(results[0]?.nodeId).toBe(command);
    }
    const unrelated = 'configure ports 1:1 tagged vlan 20 limit-learning-other 4';
    expect(failures(ExosMacLearningLimit, `${ACCESS}${unrelated}\n`)).toHaveLength(1);
  });

  test('MAC locking on ports satisfies the learning limit', () => {
    expect(failures(ExosMacLearningLimit, `${ACCESS}enable mac-locking\nenable mac-locking ports 1:1-1:24\n`)).toEqual([]);
  });

  test('MAC locking enabled globally but on no port fails at the global line', () => {
    const f = failures(ExosMacLocking, 'enable mac-locking\n');
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(0);
  });

  test('no MAC locking at all is left to EXOS-CTRL-003', () => {
    expect(failures(ExosMacLocking, ACCESS)).toEqual([]);
  });
});

describe('EXOS-DATA-*: access-port protections', () => {
  test('no access ports: the rules do not apply', () => {
    const config = 'configure vlan core ipaddress 10.0.0.1/30\n';
    for (const rule of [ExosDhcpSnooping, ExosArpValidation, ExosSourceIpLockdown, ExosDot1xEnabled]) {
      expect(failures(rule, config)).toEqual([]);
    }
  });

  test('absent protections are reported at the first access-port line', () => {
    for (const rule of [ExosDhcpSnooping, ExosArpValidation, ExosSourceIpLockdown]) {
      const f = failures(rule, ACCESS);
      expect(f).toHaveLength(1);
      expect(f[0]?.absent).toBe(true);
      expect(f[0]?.loc?.startLine).toBe(lineOf(ACCESS, 'add ports'));
    }
  });

  test('DHCP snooping with violation-action none fails at its line', () => {
    const config = `${ACCESS}enable ip-security dhcp-snooping vlan Users ports all violation-action none\n`;
    const f = failures(ExosDhcpSnooping, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'dhcp-snooping'));
  });

  test('a trusted DHCP server satisfies EXOS-DATA-003', () => {
    const config = `${ACCESS}enable ip-security dhcp-snooping vlan Users ports all violation-action drop-packet
configure trusted-servers vlan Users add server 10.0.0.5 trust-for dhcp-server
`;
    expect(failures(ExosDhcpTrustedPorts, config)).toEqual([]);
  });
});

describe('EXOS-BGP-*', () => {
  test('iBGP neighbors are not judged for prefix limits and inbound policy', () => {
    const config = 'configure bgp AS-number 65000\ncreate bgp neighbor 10.0.0.2 remote-AS-number 65000\n';
    expect(failures(ExosBgpMaxPrefix, config)).toEqual([]);
    expect(failures(ExosBgpRoutePolicy, config)).toEqual([]);
    expect(failures(ExosBgpAuthentication, config)).toHaveLength(1);
  });

  test('neighbor all password covers every neighbor', () => {
    const config = `configure bgp AS-number 65000
create bgp neighbor 192.0.2.1 remote-AS-number 65001
create bgp neighbor 192.0.2.5 remote-AS-number 65002
configure bgp neighbor all password encrypted "x"
`;
    expect(failures(ExosBgpAuthentication, config)).toEqual([]);
  });

  test('the neighbor setting overrides the peer group, and peer-group none removes inheritance', () => {
    const config = `configure bgp AS-number 65000
create bgp peer-group transit
configure bgp peer-group transit remote-AS-number 65001
configure bgp peer-group transit password encrypted "x"
create bgp neighbor 192.0.2.1 peer-group transit
create bgp neighbor 192.0.2.5 peer-group transit
configure bgp neighbor 192.0.2.5 password none
create bgp neighbor 192.0.2.9 peer-group transit
configure bgp neighbor 192.0.2.9 peer-group none
`;
    const f = failures(ExosBgpAuthentication, config);
    expect(f.map((r) => r.loc?.startLine)).toEqual([lineOf(config, 'neighbor 192.0.2.5 peer'), lineOf(config, 'neighbor 192.0.2.9 peer-group transit')]);
  });

  test('peer-group remote AS decides iBGP; address-family settings count', () => {
    const config = `configure bgp AS-number 65000
create bgp peer-group rr
configure bgp peer-group rr remote-AS-number 65000
create bgp neighbor 10.0.0.2 peer-group rr
create bgp neighbor 192.0.2.1 remote-AS-number 65001
configure bgp neighbor 192.0.2.1 address-family ipv4-unicast maximum-prefix 500
configure bgp neighbor 192.0.2.1 address-family ipv4-unicast route-policy in transit-in
`;
    expect(failures(ExosBgpMaxPrefix, config)).toEqual([]);
    expect(failures(ExosBgpRoutePolicy, config)).toEqual([]);
  });

  test('route-policy in none removes the filter', () => {
    const config = `configure bgp AS-number 65000
create bgp neighbor 192.0.2.1 remote-AS-number 65001
configure bgp neighbor 192.0.2.1 route-policy in none
`;
    expect(failures(ExosBgpRoutePolicy, config)).toHaveLength(1);
  });

  test('router ID: absent fails as absent at the first BGP line; 0.0.0.0 removes it', () => {
    const config = 'enable ssh2\nconfigure bgp AS-number 65000\n';
    const f = failures(ExosBgpRouterId, config);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'AS-number'));
    expect(failures(ExosBgpRouterId, 'configure bgp AS-number 65000\nconfigure bgp routerid 0.0.0.0\n')).toHaveLength(1);
  });

  test('graceful restart: absent is an info hint; aware-only passes; no BGP passes', () => {
    const f = failures(ExosBgpGracefulRestart, 'configure bgp AS-number 65000\n');
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.level).toBe('info');
    expect(failures(ExosBgpGracefulRestart, 'configure bgp AS-number 65000\nconfigure bgp restart aware-only\n')).toEqual([]);
    expect(failures(ExosBgpGracefulRestart, 'enable ssh2\n')).toEqual([]);
  });
});

describe('EXOS-OSPF-*', () => {
  test('authentication for all VLANs or for the area covers a VLAN', () => {
    expect(
      failures(ExosOspfAuthentication, 'configure ospf add vlan core1 area 0.0.0.0\nconfigure ospf vlan all authentication md5 1 key\n')
    ).toEqual([]);
    expect(
      failures(ExosOspfAuthentication, 'configure ospf add vlan core1 area 0.0.0.1\nconfigure ospf area 0.0.0.1 authentication encrypted md5 1 "k"\n')
    ).toEqual([]);
  });

  test('a VLAN setting of none overrides the area', () => {
    const config = `configure ospf add vlan "core1" area 0.0.0.1
configure ospf area 0.0.0.1 authentication md5 1 key
configure ospf vlan core1 authentication none
`;
    expect(failures(ExosOspfAuthentication, config)).toHaveLength(1);
  });

  test('area authentication only applies to VLANs already in the area', () => {
    const config = `configure ospf add vlan early area 0.0.0.0
configure ospf area 0.0.0.0 authentication encrypted md5 1 "fixture"
configure ospf add vlan core1 area 0.0.0.0
configure ospf add vlan loopback area 0.0.0.0 passive
`;
    const results = failures(ExosOspfAuthentication, config);
    expect(results).toHaveLength(1);
    expect(results[0]?.loc?.startLine).toBe(lineOf(config, 'add vlan core1'));
    expect(results[0]?.message).toBe('OSPF VLAN core1 has no authentication.');
    expect(
      failures(ExosOspfAuthentication, config + 'configure ospf vlan core1 authentication md5 1 key\n')
    ).toEqual([]);
    expect(
      failures(ExosOspfAuthentication, config + 'configure ospf area 0.0.0.0 authentication md5 1 key\n')
    ).toEqual([]);
  });

  test('subsequent authentication commands affect their current target VLANs only', () => {
    const config = `configure ospf add vlan first area 0.0.0.0
configure ospf add vlan second area 0.0.0.1
configure ospf vlan "FIRST" authentication none
configure ospf vlan all authentication md5 1 key
configure ospf area 0.0.0.1 authentication none
configure ospf add vlan late area 0.0.0.0
`;
    expect(failures(ExosOspfAuthentication, config).map((r) => r.loc?.startLine)).toEqual([
      lineOf(config, 'add vlan second'),
      lineOf(config, 'add vlan late'),
    ]);
  });

  test('authentication mode comes from the command keyword', () => {
    const config = `configure ospf add vlan core1 area 0.0.0.0
configure ospf vlan core1 authentication simple-password "md5"
`;
    const results = failures(ExosOspfAuthentication, config);
    expect(results).toHaveLength(1);
    expect(results[0]?.message).toBe('OSPF VLAN core1 uses cleartext simple-password authentication; use MD5.');
    expect(results[0]?.nodeId).toBe('configure ospf add vlan core1 area 0.0.0.0');
  });

  test('a later simple password supersedes MD5 regardless of its quoted value', () => {
    const config = String.raw`configure ospf add vlan core1 area 0.0.0.0
configure ospf area 0.0.0.0 authentication md5 1 example
configure ospf vlan core1 authentication simple-password "sample\"entry"
`;
    const findings = failures(ExosOspfAuthentication, config);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.message).toContain('simple-password');
    expect(findings[0]?.message).not.toContain('sample');
  });

  test('router ID absent fails as absent at the first OSPF interface', () => {
    const config = 'enable ssh2\nconfigure ospf add vlan core1 area 0.0.0.0\n';
    const f = failures(ExosOspfRouterId, config);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'ospf add'));
  });

  test('no passive OSPF VLAN is an absent hint', () => {
    const f = failures(ExosOspfPassive, 'configure ospf add vlan core1 area 0.0.0.0\nconfigure ospf add vlan core2 area 0.0.0.0\n');
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
  });
});

describe('EXOS-SYS-005 / NAC-*', () => {
  test('absent sFlow is an absent info hint', () => {
    const f = failures(ExosSflow, 'enable ssh2\n');
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.level).toBe('info');
  });

  test('a guest-VLAN command is not global 802.1X', () => {
    const config = `${ACCESS}enable netlogin dot1x guest-vlan ports 1:1\n`;
    expect(failures(ExosDot1xEnabled, config)).toHaveLength(1);
  });

  test('802.1X enabled globally on no port fails at the global line', () => {
    const f = failures(ExosNetloginPorts, 'enable netlogin dot1x mac\nenable netlogin ports 1:1 mac\n');
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(0);
  });
});
