// packages/rules-default/test/exos-open-rules.test.ts
// The original open Extreme EXOS rules (EXOS-SYS-001..004, EXOS-SEC-001..003,
// EXOS-EAPS-001, EXOS-STACK-001, EXOS-MLAG-001) judge the whole configuration
// once, like the ported rules (gecko#60). They used to select the very command
// they require, so a missing setting was never reported, and EAPS-001,
// STACK-001 and MLAG-001 never failed. Basic fail/pass fixtures live in
// fixture-coverage.test.ts; this file covers defaults and the corrections.

import { describe, test, expect } from 'bun:test';
import { SchemaAwareParser, ExtremeEXOSSchema, RuleEngine } from '@sentriflow/core';
import type { IRule, RuleResult } from '@sentriflow/core';
import {
  ExosSysnameRequired,
  ExosSntpRequired,
  ExosSntpEnabled,
  ExosSyslogRequired,
  ExosSsh2Enabled,
  ExosTelnetDisabled,
  ExosAaaRequired,
  ExosEapsControlVlan,
  ExosStackingPriority,
  ExosMlagIsc,
} from '../src/extreme/exos-rules';

const RULES: IRule[] = [
  ExosSysnameRequired,
  ExosSntpRequired,
  ExosSntpEnabled,
  ExosSyslogRequired,
  ExosSsh2Enabled,
  ExosTelnetDisabled,
  ExosAaaRequired,
  ExosEapsControlVlan,
  ExosStackingPriority,
  ExosMlagIsc,
];

const run = (rule: IRule, config: string): RuleResult[] =>
  new RuleEngine()
    .run(new SchemaAwareParser({ vendor: ExtremeEXOSSchema }).parse(config), [rule])
    .filter((r) => r.ruleId === rule.id);

const failures = (rule: IRule, config: string): RuleResult[] => run(rule, config).filter((r) => !r.passed);

/** 0-based line of the first line containing `needle` (the parser's line numbering). */
const lineOf = (config: string, needle: string): number => config.split('\n').findIndex((l) => l.includes(needle));

const OTHER = 'configure vlan Default delete ports all\n';

describe('EXOS open rules: judged once per configuration', () => {
  const config = `configure snmp sysname "sw1"
configure sntp-client primary 10.0.0.1 vr VR-Mgmt
enable sntp-client
configure syslog add 10.0.0.2:514 vr VR-Mgmt local0
enable syslog
enable ssh2
disable telnet
create eaps RING1
configure eaps RING1 add control vlan ctrl
create mlag peer P1
configure mlag peer P1 ipaddress 10.0.0.3 vr VR-Default
`;

  for (const rule of RULES) {
    test(`${rule.id} has no selector and reports once`, () => {
      expect(rule.selector).toBeUndefined();
      expect(run(rule, config)).toHaveLength(1);
    });
  }
});

describe('EXOS-SYS-001: sysName', () => {
  test('an absent sysName (the model name by default) fails once as absent', () => {
    const f = failures(ExosSysnameRequired, OTHER);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.level).toBe('warning');
    expect(f[0]?.loc?.startLine).toBe(0);
  });

  test('a configured sysName passes at its line', () => {
    const config = `${OTHER}configure snmp sysname "CORE-SW01"\n`;
    const r = run(ExosSysnameRequired, config);
    expect(r.filter((x) => !x.passed)).toEqual([]);
    expect(r[0]?.loc?.startLine).toBe(lineOf(config, 'sysname'));
  });
});

describe('EXOS-SYS-002 / SYS-003: time synchronisation', () => {
  test('no SNTP or NTP server fails SYS-002 as absent', () => {
    const f = failures(ExosSntpRequired, 'configure sntp-client update-interval 1200\n');
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.level).toBe('warning');
  });

  test('SNTP servers are read with and without the server keyword; NTP servers count', () => {
    expect(failures(ExosSntpRequired, 'configure sntp-client primary 10.0.0.1 vr VR-Mgmt\n')).toEqual([]);
    expect(failures(ExosSntpRequired, 'configure sntp-client primary server 10.0.0.1 vr VR-Default\n')).toEqual([]);
    expect(failures(ExosSntpRequired, 'configure ntp server add 10.0.0.1 vr VR-Mgmt\n')).toEqual([]);
  });

  test('SYS-003 judges only configurations with a time source (SYS-002 reports a missing one)', () => {
    expect(failures(ExosSntpEnabled, OTHER)).toEqual([]);
  });

  test('SNTP servers without enable sntp-client fail SYS-003 at the server line', () => {
    const config = `${OTHER}configure sntp-client primary 10.0.0.1 vr VR-Mgmt\n`;
    const f = failures(ExosSntpEnabled, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'sntp-client primary'));
    expect(failures(ExosSntpEnabled, `${config}enable sntp-client\n`)).toEqual([]);
  });

  test('disable sntp-client fails at its line; the last statement wins', () => {
    const config = 'configure sntp-client primary 10.0.0.1\nenable sntp-client\ndisable sntp-client\n';
    const f = failures(ExosSntpEnabled, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'disable'));
  });

  test('NTP servers need enable ntp (NTP is disabled by default)', () => {
    const config = 'configure ntp server add 10.0.0.1 vr VR-Mgmt\n';
    const f = failures(ExosSntpEnabled, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(failures(ExosSntpEnabled, `${config}enable ntp\n`)).toEqual([]);
  });
});

describe('EXOS-SYS-004: remote syslog', () => {
  test('no remote syslog server fails as absent', () => {
    const f = failures(ExosSyslogRequired, OTHER);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.level).toBe('warning');
  });

  test('a server without enable syslog fails at the server line (remote logging is disabled by default)', () => {
    const config = `${OTHER}configure syslog add 10.0.0.2:514 vr VR-Mgmt local0\n`;
    const f = failures(ExosSyslogRequired, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'syslog add'));
    expect(failures(ExosSyslogRequired, `${config}enable syslog\n`)).toEqual([]);
  });

  test('disable syslog after enable fails at its line', () => {
    const config = 'configure syslog add 10.0.0.2 local0\nenable syslog\ndisable syslog\n';
    const f = failures(ExosSyslogRequired, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'disable'));
  });
});

describe('EXOS-SEC-001 / SEC-002: SSH2 and Telnet', () => {
  test('absent enable ssh2 fails as absent (SSH2 is disabled by default)', () => {
    const f = failures(ExosSsh2Enabled, OTHER);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.level).toBe('warning');
  });

  test('enable ssh2 with options passes; a later disable ssh2 fails at its line', () => {
    expect(failures(ExosSsh2Enabled, 'enable ssh2 port 22 vr VR-Mgmt\n')).toEqual([]);
    const config = 'enable ssh2\ndisable ssh2\n';
    const f = failures(ExosSsh2Enabled, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBeUndefined();
    expect(f[0]?.loc?.startLine).toBe(1);
  });

  test('absent disable telnet fails as absent (Telnet is enabled by default)', () => {
    const f = failures(ExosTelnetDisabled, OTHER);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.level).toBe('warning');
  });

  test('enable telnet fails at its line (it was never evaluated before)', () => {
    const config = `${OTHER}enable telnet\n`;
    const f = failures(ExosTelnetDisabled, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBeUndefined();
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'enable telnet'));
  });

  test('the last telnet statement wins', () => {
    expect(failures(ExosTelnetDisabled, 'enable telnet\ndisable telnet\n')).toEqual([]);
    expect(failures(ExosTelnetDisabled, 'disable telnet\nenable telnet\n')).toHaveLength(1);
  });
});

describe('EXOS-SEC-003: management AAA', () => {
  const RADIUS = 'configure radius mgmt-access primary server 10.0.0.5 1812 client-ip 10.0.0.1 vr VR-Mgmt\n';

  test('no RADIUS or TACACS+ server is an absent info hint', () => {
    const f = failures(ExosAaaRequired, OTHER);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.level).toBe('info');
  });

  test('a RADIUS server without enable radius fails at the server line (the client is disabled by default)', () => {
    const config = `${OTHER}${RADIUS}`;
    const f = failures(ExosAaaRequired, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('info');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'radius'));
    expect(failures(ExosAaaRequired, `${config}enable radius mgmt-access\n`)).toEqual([]);
    expect(failures(ExosAaaRequired, `${config}enable radius\n`)).toEqual([]);
  });

  test('RADIUS enabled only for network login does not authenticate management sessions', () => {
    const config = 'configure radius netlogin primary server 10.0.0.5 1812 client-ip 10.0.0.1 vr VR-Mgmt\nenable radius netlogin\n';
    expect(failures(ExosAaaRequired, config)).toHaveLength(1);
  });

  test('TACACS+ with enable tacacs passes', () => {
    const config = 'configure tacacs primary server 10.0.0.6 client-ip 10.0.0.1 vr VR-Mgmt\nenable tacacs\n';
    expect(failures(ExosAaaRequired, config)).toEqual([]);
  });
});

describe('EXOS-EAPS-001: control VLAN', () => {
  test('a configuration without EAPS passes', () => {
    expect(failures(ExosEapsControlVlan, OTHER)).toEqual([]);
  });

  test('an EAPS domain without a control VLAN fails at its create line, at error', () => {
    const config = `create eaps RING1
configure eaps RING1 add control vlan ctrl1
create eaps "RING2"
configure eaps RING2 mode transit
create eaps shared-port 1:1
`;
    const f = failures(ExosEapsControlVlan, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('error');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'create eaps "RING2"'));
  });

  test('the vlan keyword is optional and names are compared unquoted', () => {
    expect(failures(ExosEapsControlVlan, 'create eaps "RING1"\nconfigure eaps RING1 add control ctrl1\n')).toEqual([]);
  });
});

describe('EXOS-STACK-001: stacking priority', () => {
  test('a saved configuration does not hold stacking settings: nothing to judge', () => {
    const r = run(ExosStackingPriority, OTHER);
    expect(r).toHaveLength(1);
    expect(r[0]?.passed).toBe(true);
    expect(r[0]?.message).toContain('NVRAM');
  });

  test('stacking commands without a node priority are an info finding', () => {
    const config = `${OTHER}enable stacking\n`;
    const f = failures(ExosStackingPriority, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('info');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'enable stacking'));
  });

  test('an explicit automatic priority is an info finding; a numeric priority passes', () => {
    expect(failures(ExosStackingPriority, 'enable stacking\nconfigure stacking priority automatic\n')).toHaveLength(1);
    expect(failures(ExosStackingPriority, 'enable stacking\nconfigure stacking slot 1 priority 100\n')).toEqual([]);
    expect(
      failures(ExosStackingPriority, 'configure stacking node-address 00:04:96:aa:bb:cc priority 100\n')
    ).toEqual([]);
  });
});

describe('EXOS-MLAG-001: MLAG peer address', () => {
  test('a configuration without MLAG passes', () => {
    expect(failures(ExosMlagIsc, OTHER)).toEqual([]);
  });

  test('a peer without an IP address fails at its create line, at error', () => {
    const config = `create mlag peer "P1"
configure mlag peer "P1" ipaddress 10.0.0.2 vr VR-Default
create mlag peer P2
enable mlag port 1:1 peer P2 id 1
`;
    const f = failures(ExosMlagIsc, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('error');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'create mlag peer P2'));
  });

  test('peer names are compared unquoted', () => {
    expect(failures(ExosMlagIsc, 'create mlag peer "P1"\nconfigure mlag peer P1 ipaddress 10.0.0.2\n')).toEqual([]);
  });
});
