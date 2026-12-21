// packages/rules-default/test/voss-ported-rules.test.ts
// Extreme VOSS ported rules.
// Basic fail/pass fixtures live in fixture-coverage.test.ts; this file covers
// defaults, the VOSS running-config layout (flat lines, blocks closed by
// `exit`) and the corrections made while porting.

import { describe, test, expect } from 'bun:test';
import { SchemaAwareParser, ExtremeVOSSSchema, RuleEngine } from '@sentriflow/core';
import type { IRule, RuleResult } from '@sentriflow/core';
import {
  allVossRules,
  VossTelnetDisabled,
  VossCliTimeout,
  VossWebServerSecure,
  VossCentralAuth,
  VossSnmpv3Required,
  VossSnmpv1v2cDisabled,
  VossPasswordLockout,
  VossLoginBanner,
  VossDhcpSnooping,
  VossIpSourceGuard,
  VossMacLimitLearning,
  VossIsisHelloAuth,
  VossAutoSenseSecure,
  VossVrrpCriticalIp,
  VossSmltVirtualIst,
  VossSflowEnabled,
  VossCliLogging,
  VossSnmpLogging,
  VossEapolEnabled,
} from '../src/extreme/voss-rules';

const run = (rule: IRule, config: string): RuleResult[] =>
  new RuleEngine()
    .run(new SchemaAwareParser({ vendor: ExtremeVOSSSchema }).parse(config), [rule])
    .filter((r) => r.ruleId === rule.id);

const failures = (rule: IRule, config: string): RuleResult[] => run(rule, config).filter((r) => !r.passed);

const lineOf = (config: string, needle: string): number => config.split('\n').findIndex((l) => l.includes(needle));

/** A minimal VOSS running-config preamble: the first line anchors absent findings. */
const HEAD = `config terminal
snmp-server name "vsp-01"
`;

describe('VOSS ported rules: registration', () => {
  test('all ported rules are exported in allVossRules', () => {
    const ids = new Set(allVossRules.map((r) => r.id));
    for (const id of [
      'VOSS-MGMT-001', 'VOSS-MGMT-003', 'VOSS-MGMT-004', 'VOSS-MGMT-005',
      'VOSS-MGMT-008', 'VOSS-MGMT-009', 'VOSS-MGMT-010', 'VOSS-MGMT-011',
      'VOSS-DATA-002', 'VOSS-DATA-003', 'VOSS-DATA-004',
      'VOSS-ISIS-003', 'VOSS-ISIS-005',
      'VOSS-HA-001', 'VOSS-HA-002',
      'VOSS-LOG-002', 'VOSS-LOG-003', 'VOSS-LOG-004',
      'VOSS-NAC-001',
    ]) {
      expect(ids.has(id)).toBe(true);
    }
  });

  test('whole-configuration rules report once per configuration', () => {
    const config = `${HEAD}interface GigabitEthernet 1/1
no shutdown
exit
interface GigabitEthernet 1/2
no shutdown
exit
`;
    expect(run(VossCliLogging, config)).toHaveLength(1);
    expect(run(VossTelnetDisabled, config)).toHaveLength(1);
  });

  test('router isis enable is a global command, not a block that hides later lines', () => {
    const config = `${HEAD}router isis
spbm 1
exit
router isis enable
clilog enable
`;
    expect(failures(VossCliLogging, config)).toEqual([]);
  });

  test('lines inside a block are not global settings', () => {
    const config = `${HEAD}mgmt vlan 4048
clilog enable
exit
`;
    expect(failures(VossCliLogging, config)).toHaveLength(1);
  });
});

describe('VOSS-MGMT-001: Telnet server', () => {
  test('boot config flags telnetd fails at its line', () => {
    const config = `${HEAD}boot config flags sshd
boot config flags telnetd
`;
    const f = failures(VossTelnetDisabled, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'flags telnetd'));
    expect(f[0]?.level).toBe('error');
  });

  test('no telnetd flag passes: the Telnet server is disabled by default', () => {
    expect(failures(VossTelnetDisabled, `${HEAD}boot config flags sshd\n`)).toEqual([]);
  });

  test('a later no form disables it', () => {
    const config = `${HEAD}boot config flags telnetd
no boot config flags telnetd
`;
    expect(failures(VossTelnetDisabled, config)).toEqual([]);
  });

  test('the old telnet-server syntax is not VOSS and is not read', () => {
    expect(failures(VossTelnetDisabled, `${HEAD}telnet-server enable\n`)).toEqual([]);
  });
});

describe('VOSS-MGMT-003: CLI idle timeout', () => {
  test('absent cli timeout fails as absent config (default 900 seconds)', () => {
    const f = failures(VossCliTimeout, HEAD);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.message).toContain('900');
  });

  test('cli timeout above 600 fails at its line', () => {
    const config = `${HEAD}cli timeout 1800\n`;
    const f = failures(VossCliTimeout, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'cli timeout'));
    expect(f[0]?.absent).toBeUndefined();
  });

  test('cli timeout of 600 or less passes; ssh timeout (login grace time) is not the idle timeout', () => {
    expect(failures(VossCliTimeout, `${HEAD}cli timeout 600\nssh timeout 60\n`)).toEqual([]);
    expect(failures(VossCliTimeout, `${HEAD}ssh timeout 60\n`)).toHaveLength(1);
  });

  test('timeout reset restores 900 seconds and reports the reset line', () => {
    const config = `${HEAD}cli timeout 600\ndefault cli timeout\n`;
    const f = failures(VossCliTimeout, config);
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({
      level: 'warning',
      loc: { startLine: lineOf(config, 'default cli timeout') },
    });
    expect(f[0]?.absent).toBeUndefined();
    expect(f[0]?.message).toContain('900');
    expect(failures(VossCliTimeout, `${config}CLI   TIMEOUT 300\n`)).toEqual([]);
  });

  test('a timeout reset inside an interface block does not change the global timer', () => {
    const config = `${HEAD}cli timeout 600\ninterface GigabitEthernet 1/1\ndefault cli timeout\nexit\n`;
    expect(failures(VossCliTimeout, config)).toEqual([]);
  });
});

describe('VOSS-MGMT-004: web server secure-only', () => {
  test('no web-server secure-only with the web server enabled fails at the no line', () => {
    const config = `${HEAD}web-server enable
no web-server secure-only
`;
    const f = failures(VossWebServerSecure, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'no web-server secure-only'));
  });

  test('secure-only is on by default', () => {
    expect(failures(VossWebServerSecure, `${HEAD}web-server enable\n`)).toEqual([]);
  });

  test('secure-only off while the web server is disabled (the default) serves nothing', () => {
    expect(failures(VossWebServerSecure, `${HEAD}no web-server secure-only\n`)).toEqual([]);
  });

  test('resetting secure-only restores HTTPS, and a subsequent negation enables HTTP again', () => {
    const config = `${HEAD}web-server enable\nno web-server secure-only\ndefault web-server secure-only\n`;
    expect(failures(VossWebServerSecure, `${HEAD}web-server enable\ndefault web-server secure-only\n`)).toEqual([]);
    expect(failures(VossWebServerSecure, config)).toEqual([]);
    const override = `${config}NO  WEB-SERVER SECURE-ONLY\n`;
    const f = failures(VossWebServerSecure, override);
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({
      level: 'error',
      loc: { startLine: lineOf(override, 'NO  WEB-SERVER SECURE-ONLY') },
    });
  });

  test('resetting or negating web-server enable shuts off exposure until it is reenabled', () => {
    const config = `${HEAD}web-server enable\nno web-server secure-only\n`;
    for (const action of ['default', 'no']) {
      const disabled = `${config}${action} web-server enable\n`;
      expect(failures(VossWebServerSecure, disabled)).toEqual([]);
      expect(failures(VossWebServerSecure, `${disabled}web-server enable\n`)).toHaveLength(1);
    }
  });

  test('a secure-only reset inside an interface block does not change the global setting', () => {
    const config = `${HEAD}web-server enable\nno web-server secure-only\ninterface GigabitEthernet 1/1\ndefault web-server secure-only\nexit\n`;
    const f = failures(VossWebServerSecure, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'no web-server secure-only'));
  });
});

describe('VOSS-MGMT-005: centralized authentication', () => {
  test('no RADIUS or TACACS+ server fails as absent config', () => {
    const f = failures(VossCentralAuth, HEAD);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
  });

  test('RADIUS server used by cli with radius enable passes', () => {
    const config = `${HEAD}radius enable
radius server host 10.0.0.5 key secret used-by cli
`;
    expect(failures(VossCentralAuth, config)).toEqual([]);
  });

  test('TACACS+ server with tacacs protocol enable passes', () => {
    const config = `${HEAD}tacacs server host 10.0.0.6 key secret
tacacs protocol enable
`;
    expect(failures(VossCentralAuth, config)).toEqual([]);
  });

  test('a RADIUS server without radius enable fails at the server line (RADIUS is disabled by default)', () => {
    const config = `${HEAD}radius server host 10.0.0.5 key secret used-by cli\n`;
    const f = failures(VossCentralAuth, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'radius server host'));
    expect(f[0]?.message).toContain('radius enable');
  });

  test('a RADIUS server used only by EAPoL does not authenticate CLI users', () => {
    const config = `${HEAD}radius enable
radius server host 10.0.0.5 key secret used-by eapol
`;
    expect(failures(VossCentralAuth, config)).toHaveLength(1);
  });

  test('a TACACS+ server without tacacs protocol enable fails at the server line', () => {
    const config = `${HEAD}tacacs server host 10.0.0.6 key secret\n`;
    const f = failures(VossCentralAuth, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.message).toContain('tacacs protocol enable');
  });
});

describe('VOSS-MGMT-008: SNMPv3 users use authentication and privacy', () => {
  test('one finding per user without auth or without privacy', () => {
    const config = `${HEAD}snmp-server user "noauth" group "grp"
snmp-server user "authonly" group "grp" sha
snmp-server user "good" group "grp" sha aes
`;
    const f = failures(VossSnmpv3Required, config);
    expect(f).toHaveLength(2);
    expect(f.map((r) => r.loc?.startLine).sort()).toEqual(
      [lineOf(config, '"noauth"'), lineOf(config, '"authonly"')].sort()
    );
  });

  test('a user named like a protocol keyword is judged by its options', () => {
    expect(failures(VossSnmpv3Required, `${HEAD}snmp-server user sha group grp\n`)).toHaveLength(1);
  });

  test('md5 with des is still authPriv (the earlier rule accepted it)', () => {
    expect(failures(VossSnmpv3Required, `${HEAD}snmp-server user u1 md5 des\n`)).toEqual([]);
  });
});

describe('VOSS-MGMT-009: SNMPv1/v2c', () => {
  test('no visible community is an info hint: default communities are not saved in the config file', () => {
    const f = failures(VossSnmpv1v2cDisabled, HEAD);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('info');
    expect(f[0]?.absent).toBe(true);
  });

  test('each visible community line fails at error level', () => {
    const config = `${HEAD}snmp-server community "c1" group "readgrp"
snmp-server community "c2" group "writegrp"
`;
    const f = failures(VossSnmpv1v2cDisabled, config);
    expect(f).toHaveLength(2);
    expect(f.every((r) => r.level === 'error')).toBe(true);
  });

  test('block-snmp passes', () => {
    expect(failures(VossSnmpv1v2cDisabled, `${HEAD}boot config flags block-snmp\n`)).toEqual([]);
  });

  test('enhanced secure mode passes: the default communities are not supported in it', () => {
    expect(failures(VossSnmpv1v2cDisabled, `${HEAD}boot config flags enhancedsecure-mode non-jitc\n`)).toEqual([]);
  });
});

describe('VOSS-MGMT-010: login lockout', () => {
  test('absent settings pass: VOSS locks out after 3 attempts by default', () => {
    expect(failures(VossPasswordLockout, HEAD)).toEqual([]);
  });

  test('more than 5 retries fails at the line', () => {
    const config = `${HEAD}password default-lockout-retries 10\n`;
    const f = failures(VossPasswordLockout, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'default-lockout-retries'));
  });

  test('5 retries passes', () => {
    expect(failures(VossPasswordLockout, `${HEAD}password default-lockout-retries 5\n`)).toEqual([]);
  });

  test('resetting retries restores three, and a subsequent explicit value overrides the reset', () => {
    const config = `${HEAD}password default-lockout-retries 10\ndefault password default-lockout-retries\n`;
    expect(failures(VossPasswordLockout, config)).toEqual([]);
    const override = `${config}PASSWORD   DEFAULT-LOCKOUT-RETRIES 6\n`;
    const f = failures(VossPasswordLockout, override);
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({
      level: 'warning',
      loc: { startLine: lineOf(override, 'PASSWORD   DEFAULT-LOCKOUT-RETRIES 6') },
    });
  });

  test('a retry reset inside an interface block does not change the global limit', () => {
    const config = `${HEAD}password default-lockout-retries 10\ninterface GigabitEthernet 1/1\ndefault password default-lockout-retries\nexit\n`;
    const f = failures(VossPasswordLockout, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'password default-lockout-retries 10'));
  });
});

describe('VOSS-MGMT-011: logon banner', () => {
  test('default banner fails as absent config', () => {
    const f = failures(VossLoginBanner, HEAD);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
  });

  test('custom banner with text passes', () => {
    expect(failures(VossLoginBanner, `${HEAD}banner custom\nbanner "Authorized use only"\n`)).toEqual([]);
  });

  test('displayed message of the day passes', () => {
    expect(failures(VossLoginBanner, `${HEAD}banner motd "Authorized use only"\nbanner displaymotd\n`)).toEqual([]);
  });

  test('a message of the day that is not displayed fails at the motd line', () => {
    const config = `${HEAD}banner motd "Authorized use only"\n`;
    const f = failures(VossLoginBanner, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'banner motd'));
    expect(f[0]?.message).toContain('displaymotd');
  });

  test('banner text without banner custom is not shown', () => {
    const config = `${HEAD}banner "Authorized use only"\n`;
    expect(failures(VossLoginBanner, config)).toHaveLength(1);
  });
});

describe('VOSS-DATA-002: DHCP snooping', () => {
  test('absent global enable fails as absent config', () => {
    const f = failures(VossDhcpSnooping, HEAD);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
  });

  test('global enable without any VLAN enable fails at the global line', () => {
    const config = `${HEAD}ip dhcp-snooping enable\n`;
    const f = failures(VossDhcpSnooping, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'ip dhcp-snooping enable'));
  });

  test('global and VLAN enable pass (VLAN line inside interface Vlan ... exit)', () => {
    const config = `${HEAD}ip dhcp-snooping enable
interface Vlan 10
ip dhcp-snooping enable
exit
`;
    expect(failures(VossDhcpSnooping, config)).toEqual([]);
  });

  test('VLAN enable without the global enable still fails', () => {
    const config = `${HEAD}interface Vlan 10
ip dhcp-snooping enable
exit
`;
    expect(failures(VossDhcpSnooping, config)).toHaveLength(1);
  });
});

describe('VOSS-DATA-003: IP Source Guard', () => {
  const snooping = `${HEAD}ip dhcp-snooping enable
interface Vlan 10
ip dhcp-snooping enable
exit
`;

  test('not applicable without DHCP snooping', () => {
    expect(failures(VossIpSourceGuard, HEAD)).toEqual([]);
  });

  test('snooping without any IPSG port fails', () => {
    const f = failures(VossIpSourceGuard, snooping);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
  });

  test('a port with ip source verify enable passes', () => {
    const config = `${snooping}interface GigabitEthernet 1/1
ip source verify enable
exit
`;
    expect(failures(VossIpSourceGuard, config)).toEqual([]);
  });

  test('the old ip verify source syntax is not VOSS', () => {
    const config = `${snooping}interface GigabitEthernet 1/1
ip verify source
exit
`;
    expect(failures(VossIpSourceGuard, config)).toHaveLength(1);
  });
});

describe('VOSS-DATA-004: MAC learning limit', () => {
  test('no port limits MAC learning: info hint', () => {
    const f = failures(VossMacLimitLearning, HEAD);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('info');
  });

  test('a port with mac-security limit-learning enable passes', () => {
    const config = `${HEAD}interface GigabitEthernet 1/1
mac-security limit-learning enable
exit
`;
    expect(failures(VossMacLimitLearning, config)).toEqual([]);
  });
});

describe('VOSS-ISIS-003: IS-IS hello authentication', () => {
  test('one finding per IS-IS interface without HMAC hello authentication', () => {
    const config = `${HEAD}interface mlt 2
isis
isis spbm 1
isis enable
exit
interface GigabitEthernet 1/1
isis
isis spbm 1
isis hello-auth type simple key k1
isis enable
exit
interface GigabitEthernet 1/2
isis
isis spbm 1
isis hello-auth type hmac-sha-256 key k2
isis enable
exit
interface GigabitEthernet 1/3
no shutdown
exit
`;
    const f = failures(VossIsisHelloAuth, config);
    expect(f).toHaveLength(2);
    const lines = config.split('\n');
    const mltIsis = lines.findIndex((l, i) => l === 'isis enable' && i > lineOf(config, 'interface mlt 2'));
    expect(f.map((r) => r.loc?.startLine).sort((a, b) => (a ?? 0) - (b ?? 0))).toEqual([
      mltIsis,
      lineOf(config, 'hello-auth type simple'),
    ]);
  });

  test('hmac-md5 is accepted', () => {
    const config = `${HEAD}interface GigabitEthernet 1/1
isis
isis hello-auth type hmac-md5 key k1
isis enable
exit
`;
    expect(failures(VossIsisHelloAuth, config)).toEqual([]);
  });

  test('indented blocks are read the same way', () => {
    const config = `${HEAD}interface GigabitEthernet 1/1
   isis
   isis enable
exit
`;
    expect(failures(VossIsisHelloAuth, config)).toHaveLength(1);
  });
});

describe('VOSS-ISIS-005: Auto-sense IS-IS authentication', () => {
  test('each Auto-sense port fails when no global Auto-sense hello-auth is set', () => {
    const config = `${HEAD}interface GigabitEthernet 1/1
auto-sense enable
exit
interface GigabitEthernet 1/2
auto-sense enable
exit
`;
    const f = failures(VossAutoSenseSecure, config);
    expect(f).toHaveLength(2);
    expect(f[0]?.message).toContain('CVE-2025-11192');
  });

  test('simple (cleartext) Auto-sense authentication still fails', () => {
    const config = `${HEAD}auto-sense isis hello-auth type simple key k1
interface GigabitEthernet 1/1
auto-sense enable
exit
`;
    expect(failures(VossAutoSenseSecure, config)).toHaveLength(1);
  });

  test('HMAC Auto-sense authentication passes', () => {
    const config = `${HEAD}auto-sense isis hello-auth type hmac-sha-256 key k1
interface GigabitEthernet 1/1
auto-sense enable
exit
`;
    expect(failures(VossAutoSenseSecure, config)).toEqual([]);
  });

  test('ports without auto-sense enable pass (disabled by default)', () => {
    expect(failures(VossAutoSenseSecure, `${HEAD}interface GigabitEthernet 1/1\nno auto-sense enable\nexit\n`)).toEqual([]);
  });
});

describe('VOSS-HA-001: VRRP critical IP', () => {
  test('VRRP lines inside interface Vlan are read by block, not by parse tree', () => {
    const config = `${HEAD}interface Vlan 100
ip address 192.0.2.2 255.255.255.0 0
ip vrrp address 1 192.0.2.254
ip vrrp 1 enable
exit
interface Vlan 200
ip vrrp address 2 198.51.100.254
ip vrrp 2 critical-ip-addr 198.51.100.2
ip vrrp 2 critical-ip enable
ip vrrp 2 enable
exit
interface Vlan 300
ip vrrp address 3 203.0.113.254
ip vrrp 3 backup-master enable
ip vrrp 3 enable
exit
`;
    const f = failures(VossVrrpCriticalIp, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'ip vrrp 1 enable'));
    expect(f[0]?.level).toBe('info');
  });
});

describe('VOSS-HA-002: SMLT needs a virtual IST', () => {
  test('each SMLT fails without virtual-ist peer-ip', () => {
    const config = `${HEAD}interface mlt 1
smlt
exit
interface mlt 3
smlt
exit
`;
    expect(failures(VossSmltVirtualIst, config)).toHaveLength(2);
  });

  test('SMLT with a virtual IST passes', () => {
    const config = `${HEAD}virtual-ist peer-ip 192.0.2.1 vlan 100
interface mlt 1
smlt
exit
`;
    expect(failures(VossSmltVirtualIst, config)).toEqual([]);
  });
});

describe('VOSS-LOG-002/003/004 and NAC-001: global enables', () => {
  test('clilog enable passes; absent fails (disabled by default)', () => {
    expect(failures(VossCliLogging, `${HEAD}clilog enable\n`)).toEqual([]);
    const f = failures(VossCliLogging, HEAD);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.level).toBe('warning');
    // The earlier rule's `cli log enable` is not VOSS syntax.
    expect(failures(VossCliLogging, `${HEAD}cli log enable\n`)).toHaveLength(1);
  });

  test('snmplog enable passes; absent is an info finding', () => {
    expect(failures(VossSnmpLogging, `${HEAD}snmplog enable\n`)).toEqual([]);
    expect(failures(VossSnmpLogging, HEAD)[0]?.level).toBe('info');
  });

  test('sflow enable without a collector is reported at the enable line', () => {
    expect(failures(VossSflowEnabled, `${HEAD}sflow enable\nsflow collector 1 address 10.0.0.7\n`)).toEqual([]);
    const config = `${HEAD}sflow enable\n`;
    const f = failures(VossSflowEnabled, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'sflow enable'));
  });

  test('eapol enable passes; ports with eapol status auto but no global enable are reported', () => {
    expect(failures(VossEapolEnabled, `${HEAD}eapol enable\n`)).toEqual([]);
    expect(failures(VossEapolEnabled, HEAD)).toHaveLength(1);
    const config = `${HEAD}interface GigabitEthernet 1/1
eapol status auto
exit
interface GigabitEthernet 1/2
eapol status auto
exit
`;
    expect(failures(VossEapolEnabled, config)).toHaveLength(2);
  });
});
