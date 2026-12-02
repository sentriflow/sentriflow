// packages/rules-default/test/voss-open-rules.test.ts
// The original open Extreme VOSS rules read `show running-config` output,
// which is not indented: blocks end at `exit` (gecko#60). VOSS-SYS-001..003,
// VOSS-SEC-001, VOSS-SPBM-001, VOSS-ISIS-001/002 and VOSS-DVR-001 judge the
// whole configuration once with the VOSS 9.1 defaults recorded in
// docs/vendor-defaults.md; they used to select the very command they require,
// so a missing setting was never reported. Basic fail/pass fixtures live in
// fixture-coverage.test.ts; this file covers defaults and the corrections.

import { describe, test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import { SchemaAwareParser, ExtremeVOSSSchema, RuleEngine } from '@sentriflow/core';
import type { IRule, RuleResult } from '@sentriflow/core';
import {
  VossSysNameRequired,
  VossNtpRequired,
  VossLoggingRequired,
  VossSshEnabled,
  VossVlanIsidRequired,
  VossVlanIsidRange,
  VossInterfaceDefaultVlan,
  VossInterfaceNoShutdown,
  VossMltLacp,
  VossSpbmBvid,
  VossSpbmNickname,
  VossIsisEnabled,
  VossIsisSpbm,
  VossDvrDomainId,
} from '../src/extreme/voss-rules';

const OPEN_RULES: IRule[] = [
  VossSysNameRequired,
  VossNtpRequired,
  VossLoggingRequired,
  VossSshEnabled,
  VossVlanIsidRequired,
  VossVlanIsidRange,
  VossInterfaceDefaultVlan,
  VossInterfaceNoShutdown,
  VossMltLacp,
  VossSpbmBvid,
  VossSpbmNickname,
  VossIsisEnabled,
  VossIsisSpbm,
  VossDvrDomainId,
];

const ONCE_RULES: IRule[] = [
  VossSysNameRequired,
  VossNtpRequired,
  VossLoggingRequired,
  VossSshEnabled,
  VossSpbmBvid,
  VossIsisEnabled,
  VossIsisSpbm,
  VossDvrDomainId,
];

const run = (rule: IRule, config: string): RuleResult[] =>
  new RuleEngine()
    .run(new SchemaAwareParser({ vendor: ExtremeVOSSSchema }).parse(config), [rule])
    .filter((r) => r.ruleId === rule.id);

const failures = (rule: IRule, config: string): RuleResult[] => run(rule, config).filter((r) => !r.passed);

/** 0-based line of the first line containing `needle` (the parser's line numbering). */
const lineOf = (config: string, needle: string): number => config.split('\n').findIndex((l) => l.includes(needle));

const OTHER = 'cli timeout 600\n';

const RUNNING_CONFIG = readFileSync(
  join(import.meta.dir, '../../core/test/fixtures/extreme-voss/running-config.txt'),
  'utf-8'
);

describe('VOSS open rules on a realistic running configuration', () => {
  for (const rule of OPEN_RULES) {
    test(`${rule.id} reports no failure on a compliant configuration`, () => {
      expect(failures(rule, RUNNING_CONFIG).map((r) => r.message)).toEqual([]);
    });
  }

  for (const rule of ONCE_RULES) {
    test(`${rule.id} has no selector and reports once`, () => {
      expect(rule.selector).toBeUndefined();
      expect(run(rule, RUNNING_CONFIG)).toHaveLength(1);
    });
  }
});

describe('VOSS-SYS-001: system name', () => {
  test('an absent snmp-server name (none by default) fails once as absent', () => {
    const f = failures(VossSysNameRequired, OTHER);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.level).toBe('warning');
    expect(f[0]?.loc?.startLine).toBe(0);
  });

  test('a configured name passes at its line; an empty or removed name fails', () => {
    const config = `${OTHER}snmp-server name "VSP-CORE-01"\n`;
    const r = run(VossSysNameRequired, config);
    expect(r.filter((x) => !x.passed)).toEqual([]);
    expect(r[0]?.loc?.startLine).toBe(lineOf(config, 'snmp-server name'));
    expect(failures(VossSysNameRequired, 'snmp-server name ""\n')).toHaveLength(1);
    expect(failures(VossSysNameRequired, 'snmp-server name "a"\nno snmp-server name\n')).toHaveLength(1);
  });
});

describe('VOSS-SYS-002: NTP', () => {
  test('no NTP server fails as absent', () => {
    const f = failures(VossNtpRequired, `${OTHER}ntp\n`);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.level).toBe('warning');
  });

  test('servers without the global ntp command fail at the server line (NTP is disabled by default)', () => {
    const config = `${OTHER}ntp server 10.0.0.10 enable\n`;
    const f = failures(VossNtpRequired, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'ntp server'));
    expect(f[0]?.message).toContain('ntp');
    expect(failures(VossNtpRequired, `${config}ntp\n`)).toEqual([]);
  });

  test('a server is enabled by default; no ntp server ... enable and no ntp turn it off', () => {
    expect(failures(VossNtpRequired, 'ntp\nntp server 10.0.0.10\n')).toEqual([]);
    expect(failures(VossNtpRequired, 'ntp\nntp server 10.0.0.10\nno ntp server 10.0.0.10 enable\n')).toHaveLength(1);
    expect(failures(VossNtpRequired, 'ntp\nntp server 10.0.0.10\nno ntp server 10.0.0.10\n')).toHaveLength(1);
    const config = 'ntp server 10.0.0.10\nntp\nno ntp\n';
    const f = failures(VossNtpRequired, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(2);
  });
});

describe('VOSS-SYS-003: remote syslog', () => {
  test('no syslog host fails as absent', () => {
    const f = failures(VossLoggingRequired, OTHER);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.level).toBe('warning');
  });

  test('logging host is not VOSS syntax and does not count', () => {
    expect(failures(VossLoggingRequired, 'logging host 10.0.1.100\n')).toHaveLength(1);
  });

  test('a host with an address but not enabled fails at the address line (hosts are disabled by default)', () => {
    const config = `${OTHER}syslog host 1\nsyslog host 1 address 10.0.0.20\n`;
    const f = failures(VossLoggingRequired, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'address'));
    expect(failures(VossLoggingRequired, `${config}syslog host 1 enable\n`)).toEqual([]);
  });

  test('an enabled host without an address does not count', () => {
    expect(failures(VossLoggingRequired, 'syslog host 2 enable\n')).toHaveLength(1);
    expect(failures(VossLoggingRequired, 'syslog host 1 address 10.0.0.20\nsyslog host 2 enable\n')).toHaveLength(1);
  });

  test('no syslog enable turns remote logging off and fails at its line', () => {
    const config = 'syslog host 1 address 10.0.0.20\nsyslog host 1 enable\nno syslog enable\n';
    const f = failures(VossLoggingRequired, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(2);
    expect(failures(VossLoggingRequired, `${config}syslog enable\n`)).toEqual([]);
  });

  test('no syslog host <n> enable and no syslog host <n> turn the host off', () => {
    const on = 'syslog host 1 address 10.0.0.20\nsyslog host 1 enable\n';
    expect(failures(VossLoggingRequired, `${on}no syslog host 1 enable\n`)).toHaveLength(1);
    expect(failures(VossLoggingRequired, `${on}no syslog host 1\n`)).toHaveLength(1);
  });
});

describe('VOSS-SEC-001: SSH server', () => {
  test('an absent ssh (disabled by default) fails once as absent', () => {
    const f = failures(VossSshEnabled, OTHER);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.level).toBe('warning');
  });

  test('ssh or boot config flags sshd enable the SSH server; ssh options alone do not', () => {
    expect(failures(VossSshEnabled, 'ssh\n')).toEqual([]);
    expect(failures(VossSshEnabled, 'boot config flags sshd\n')).toEqual([]);
    expect(failures(VossSshEnabled, 'ssh timeout 60\nssh max-sessions 4\n')).toHaveLength(1);
  });

  test('no ssh fails at its line', () => {
    const config = 'boot config flags sshd\nssh\nno ssh\n';
    const f = failures(VossSshEnabled, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBeUndefined();
    expect(f[0]?.loc?.startLine).toBe(2);
  });
});

describe('VOSS-VLAN-001: C-VLAN I-SID with Fabric Connect', () => {
  const FABRIC = 'router isis\nspbm 1\nspbm 1 b-vid 4051 primary 4051\nexit\n';

  test('a VLAN without an I-SID fails at its line when SPBM is configured', () => {
    const config = `${FABRIC}vlan create 10 type port-mstprstp 0\nvlan create 4051 type spbm-bvlan\n`;
    const f = failures(VossVlanIsidRequired, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('info');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'vlan create 10'));
    expect(failures(VossVlanIsidRequired, `${config}vlan i-sid 10 20010\n`)).toEqual([]);
  });

  test('without SPBM a VLAN needs no I-SID', () => {
    expect(failures(VossVlanIsidRequired, 'vlan create 10 type port-mstprstp 0\n')).toEqual([]);
  });
});

describe('VOSS-INT-001 / INT-002: GigabitEthernet ports', () => {
  test('a port is judged on all of its blocks, once', () => {
    const config = `interface GigabitEthernet 1/1
no shutdown
exit
interface GigabitEthernet 1/1
default-vlan-id 10
exit
`;
    expect(run(VossInterfaceDefaultVlan, config)).toHaveLength(1);
    expect(failures(VossInterfaceDefaultVlan, config)).toEqual([]);
    expect(run(VossInterfaceNoShutdown, config)).toHaveLength(1);
    expect(failures(VossInterfaceNoShutdown, config)).toEqual([]);
  });

  test('tagged and Fabric (IS-IS) ports need no default-vlan-id', () => {
    expect(failures(VossInterfaceDefaultVlan, 'interface GigabitEthernet 1/49\nencapsulation dot1q\nexit\n')).toEqual([]);
    expect(failures(VossInterfaceDefaultVlan, 'interface GigabitEthernet 1/49\nisis\nisis enable\nexit\n')).toEqual([]);
    expect(failures(VossInterfaceDefaultVlan, 'interface GigabitEthernet 1/2\nno shutdown\nexit\n')).toHaveLength(1);
  });

  test('the last shutdown statement wins', () => {
    expect(failures(VossInterfaceNoShutdown, 'interface GigabitEthernet 1/1\nshutdown\nexit\n')).toHaveLength(1);
    expect(
      failures(VossInterfaceNoShutdown, 'interface GigabitEthernet 1/1\nshutdown\nexit\ninterface GigabitEthernet 1/1\nno shutdown\nexit\n')
    ).toEqual([]);
  });
});

describe('VOSS-MLT-001: LACP on an MLT', () => {
  test('lacp enable in any block of the MLT passes; lacp key alone does not enable LACP', () => {
    expect(failures(VossMltLacp, 'interface mlt 1\nlacp enable key 1\nexit\ninterface mlt 1\nisis\nexit\n')).toEqual([]);
    expect(run(VossMltLacp, 'interface mlt 1\nlacp enable key 1\nexit\ninterface mlt 1\nisis\nexit\n')).toHaveLength(1);
    expect(failures(VossMltLacp, 'interface mlt 1\nlacp key 1\nexit\n')).toHaveLength(1);
    expect(failures(VossMltLacp, 'interface mlt 1\nlacp enable\nno lacp enable\nexit\n')).toHaveLength(1);
  });
});

describe('VOSS-SPBM-001 / SPBM-002: SPBM instance', () => {
  test('an SPBM instance without B-VLANs fails at its line', () => {
    const config = `${OTHER}router isis\nspbm 1\nspbm 1 nick-name 1.00.01\nexit\n`;
    const f = failures(VossSpbmBvid, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('error');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'spbm 1'));
    expect(failures(VossSpbmBvid, OTHER)).toEqual([]);
  });

  test('nick-names are hexadecimal x.xx.xx', () => {
    expect(failures(VossSpbmNickname, 'router isis\nspbm 1 nick-name f.30.13\nexit\n')).toEqual([]);
    expect(failures(VossSpbmNickname, 'router isis\nspbm 1 nick-name 1.00.01\nexit\n')).toEqual([]);
    expect(failures(VossSpbmNickname, 'router isis\nspbm 1 nick-name 10.00.01\nexit\n')).toHaveLength(1);
    expect(failures(VossSpbmNickname, 'router isis\nspbm 1 nick-name 1.0g.01\nexit\n')).toHaveLength(1);
  });
});

describe('VOSS-ISIS-001 / ISIS-002: IS-IS', () => {
  const ISIS = 'router isis\nspbm 1\nspbm 1 b-vid 4051 primary 4051\nexit\n';

  test('IS-IS configured without router isis enable (disabled by default) fails at the router isis line', () => {
    const config = `${OTHER}${ISIS}`;
    const f = failures(VossIsisEnabled, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('error');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'router isis'));
    expect(failures(VossIsisEnabled, `${config}router isis enable\n`)).toEqual([]);
  });

  test('no router isis enable fails at its line; no IS-IS configuration passes', () => {
    const config = `${ISIS}router isis enable\nno router isis enable\n`;
    const f = failures(VossIsisEnabled, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'no router'));
    expect(failures(VossIsisEnabled, OTHER)).toEqual([]);
  });

  test('SPBM in any router isis block passes ISIS-002; router isis enable is not a block', () => {
    const config = `${ISIS}router isis\nis-type l1\nexit\nrouter isis enable\n`;
    expect(failures(VossIsisSpbm, config)).toEqual([]);
    const f = failures(VossIsisSpbm, 'router isis\nis-type l1\nexit\nrouter isis enable\n');
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(0);
  });
});

describe('VOSS-DVR-001: DvR domain', () => {
  test('dvr-leaf-mode without dvr leaf <domain-id> fails at the flag', () => {
    const config = `${OTHER}boot config flags dvr-leaf-mode\n`;
    const f = failures(VossDvrDomainId, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'dvr-leaf-mode'));
    expect(failures(VossDvrDomainId, `${config}dvr leaf 1\n`)).toEqual([]);
  });

  test('dvr leaf or controller without a domain ID fails; no DvR passes', () => {
    expect(failures(VossDvrDomainId, 'dvr leaf\n')).toHaveLength(1);
    expect(failures(VossDvrDomainId, 'dvr controller 5\n')).toEqual([]);
    expect(failures(VossDvrDomainId, OTHER)).toEqual([]);
  });
});
