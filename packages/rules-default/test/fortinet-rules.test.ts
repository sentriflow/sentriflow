// packages/rules-default/test/fortinet-rules.test.ts

import { describe, test, expect } from 'bun:test';
import { SchemaAwareParser, FortinetFortiGateSchema, RuleEngine, ConfigDocument } from '@sentriflow/core';
import {
  allFortinetRules,
  HostnameRequired,
  NtpRequired,
  DnsRequired,
  AdminTimeoutRequired,
  PasswordPolicyRequired,
  PreLoginBannerRequired,
  AdminTrustedHostRequired,
  LimitSuperAdmins,
  NoTelnetAccess,
  NoHttpManagement,
  InterfaceDescriptionRequired,
  PolicyLoggingRequired,
  PolicySecurityProfileRequired,
  NoOverlyPermissivePolicies,
  PolicyCommentRequired,
  NoAnyServicePolicy,
  HARecommended,
  HAEncryptionRequired,
  VpnStrongEncryption,
  VpnDpdEnabled,
  SyslogRequired,
  LogTransportEncrypted,
  EventLoggingEnabled,
  AntivirusProfileRequired,
  IpsSensorRequired,
  ApplicationListRequired,
  UsbAutoInstallDisabled,
  AdminMaintainerDisabled,
  PrivateDataEncryptionEnabled,
  PasswordPolicyEnabled,
  AdminLockoutConfigured,
  Admin2FARequired,
  SnmpSecurityRequired,
  Snmpv3SecurityLevel,
  SnmpV1V2cDisabled,
  LdapSecureConnection,
  SslProfileStrongProtocol,
  DosPolicyRequired,
  SdwanHealthCheckRequired,
  VpnIkeVersion2,
  VpnStrongDhGroup,
  VpnPfsEnabled,
  SslVpnStrongSettings,
  NoWanManagementAccess,
  ZoneIntrazoneDeny,
  PolicySslInspectionRequired,
  StaticKeyCiphersDisabled,
  DhParamsMinimum,
  PostLoginBannerRequired,
  DefaultAdminNameUnused,
  AdminDefaultPorts,
  AdminHttpsTlsVersions,
  NtpServerAuthentication,
  OspfAuthentication,
} from '../src/fortinet/fortigate-rules';

const parseFortigate = (config: string) => {
  const parser = new SchemaAwareParser({ vendor: FortinetFortiGateSchema });
  return parser.parse(config);
};

const runRule = (rule: typeof HostnameRequired, config: string) => {
  const ast = parseFortigate(config);
  const engine = new RuleEngine();
  return engine.run(ast, [rule]);
};

// ============================================================================
// System Rules Tests
// ============================================================================

describe('FortiGate System Rules', () => {
  describe('FGT-SYS-001: Hostname Required', () => {
    test.each(['unset hostname', 'set hostname ""', 'set hostname "   "'])(
      'should warn when %s clears a configured hostname',
      (reset) => {
        const config = `config system global
    set hostname "FW-01"
    ${reset}
end`;
        expect(failuresOf(HostnameRequired, config)).toHaveLength(1);
      },
    );

    test('should accept a hostname configured after a reset', () => {
      const config = `config system global
    unset hostname
    set hostname "FW-02"
end`;
      expect(failuresOf(HostnameRequired, config)).toEqual([]);
    });

    test('should fail when hostname is missing', () => {
      const config = `config system global
    set timezone "America/New_York"
end`;
      const results = runRule(HostnameRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('hostname');
    });

    test('should pass when hostname is configured', () => {
      const config = `config system global
    set hostname "FW-01"
    set timezone "America/New_York"
end`;
      const results = runRule(HostnameRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('FGT-SYS-002: NTP Required', () => {
    test('should fail when NTP is not enabled', () => {
      const config = `config system ntp
    set ntpsync disable
end`;
      const results = runRule(NtpRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('NTP');
    });

    test.each([
      ['set ntpsync enable\n set ntpsync disable', false],
      ['set ntpsync disable\n set ntpsync enable', true],
      ['set ntpsync enable\n unset ntpsync', false],
      ['set ntpsync enable\n set type fortiguard\n set type custom', false],
      ['set ntpsync enable\n set type custom\n unset type', true],
    ])('uses the last direct NTP settings from %s', (commands, passed) => {
      const results = runRule(NtpRequired, `config system ntp\n ${commands}\nend`);
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(passed);
    });

    test('should pass when NTP is enabled with servers', () => {
      const config = `config system ntp
    set ntpsync enable
    set type fortiguard
    edit 1
        set server "0.pool.ntp.org"
    next
end`;
      const results = runRule(NtpRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    const customNtp = (servers: string) => `config system ntp
    set ntpsync enable
    set type custom
${servers}
end`;

    test.each([
      ['an empty edit', ''],
      ['a valueless server command', '\n            set server'],
      ['an empty quoted server', '\n            set server ""'],
      ['a whitespace-only quoted server', '\n            set server "   "'],
      ['two empty quoted server operands', '\n            set server "" ""'],
      ['an empty operand before a hostname', '\n            set server "" ntp.example.test'],
      ['an empty operand after a hostname', '\n            set server ntp.example.test ""'],
    ])('should reject a custom NTP table with %s', (_description, server) => {
      const config = customNtp(`    config ntpserver
        edit 1${server}
        next
    end`);
      expect(failuresOf(NtpRequired, config)).toEqual([
        expect.objectContaining({
          nodeId: 'config system ntp',
          level: 'warning',
          message: 'NTP type is custom but no NTP servers are configured.',
        }),
      ]);
    });

    test.each([
      ['unset server', false],
      ['set server ""', false],
      ['unset server\n            set server "ntp.example.test"', true],
    ])('evaluates the final server setting after %s', (commands, passed) => {
      const config = customNtp(`    config ntpserver
        edit 1
            set server "192.0.2.123"
            ${commands}
        next
    end`);
      expect(runRule(NtpRequired, config)).toMatchObject([{ passed }]);
    });

    test('should reject a custom NTP server set in the table outside an edit', () => {
      const config = customNtp(`    config ntpserver
        set server 192.0.2.123
    end`);
      expect(failuresOf(NtpRequired, config)).toHaveLength(1);
    });

    test('should require a server value in a direct custom NTP edit', () => {
      const edit = (server: string) => customNtp(`    edit 1${server}
    next`);
      expect(failuresOf(NtpRequired, edit(''))).toHaveLength(1);
      expect(failuresOf(NtpRequired, edit('\n        set server 192.0.2.123'))).toEqual([]);
    });

    test('should find a custom NTP server after a gap in a programmatic edit', () => {
      const [ntp] = parseFortigate(customNtp(`    edit 1
        set server 192.0.2.123
    next`));
      const entry = ntp?.children.find((child) => child.id === 'edit 1');
      const server = entry?.children[0];
      if (!ntp || !entry || !server) throw new Error('Expected a custom NTP server in the fixture');
      entry.children[1] = server;
      delete entry.children[0];

      expect(NtpRequired.check(ntp, {})).toMatchObject({ passed: true });
    });

    test.each(['192.0.2.123', '2001:db8::123', '"ntp.example.test"'])(
      'should accept custom NTP server %s alongside an empty edit',
      (server) => {
        const config = customNtp(`    config ntpserver
        edit 1
        next
        edit 2
            set server ${server}
        next
    end`);
        expect(failuresOf(NtpRequired, config)).toEqual([]);
      },
    );

    test('a later edit of the same custom server clears its address without clearing other entries', () => {
      const repeated = (id: number) => customNtp(`    config ntpserver
        edit 1
            set server 192.0.2.123
        next
    end
    config ntpserver
        edit ${id}
            unset server
        next
    end`);
      expect(failuresOf(NtpRequired, repeated(1))).toMatchObject([{ level: 'warning' }]);
      expect(failuresOf(NtpServerAuthentication, repeated(1))).toEqual([]);
      expect(failuresOf(NtpRequired, repeated(2))).toEqual([]);
      expect(failuresOf(NtpServerAuthentication, repeated(2))).toMatchObject([{ level: 'warning', nodeId: 'edit 1' }]);
    });

    test('should read every direct config ntpserver subsection, not only the first', () => {
      const config = customNtp(`    config ntpserver
        edit 1
        next
    end
    config ntpserver
        edit 2
            set server 192.0.2.123
        next
    end`);
      expect(failuresOf(NtpRequired, config)).toEqual([]);
      expect(failuresOf(NtpRequired, customNtp(`    config ntpserver
        edit 1
        next
    end
    config ntpserver
        edit 2
        next
    end`))).toHaveLength(1);
    });
  });

  describe('FGT-SYS-003: DNS Required', () => {
    test.each(['dns-database', 'dns-server', 'dns64'])('should ignore config system %s', (block) => {
      expect(runRule(DnsRequired, `config system ${block}
    edit 1
    next
end`)).toEqual([]);
    });

    test('should fail when primary DNS is not configured', () => {
      const config = `config system dns
    set protocol cleartext
end`;
      const results = runRule(DnsRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when DNS servers are configured', () => {
      const config = `config system dns
    set primary 8.8.8.8
    set secondary 8.8.4.4
end`;
      const results = runRule(DnsRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test.each([
      ['an omitted IPv4 primary', ''],
      ['an unspecified IPv4 primary', '    set primary 0.0.0.0\n'],
    ])('should accept a configured IPv6 primary with %s', (_description, ipv4) => {
      const config = `config system dns
${ipv4}    set ip6-primary 2001:db8::53
    set ip6-secondary 2001:db8::54
end`;
      expect(runRule(DnsRequired, config)).toEqual([
        expect.objectContaining({ passed: true, nodeId: 'config system dns', level: 'info' }),
      ]);
    });

    test.each([
      ['set primary 192.0.2.53', 'unset primary', false],
      ['set primary 192.0.2.53', 'set primary 0.0.0.0', false],
      ['set primary 0.0.0.0', 'set primary 192.0.2.53', true],
      ['set ip6-primary 2001:db8::53', 'unset ip6-primary', false],
      ['set ip6-primary 2001:db8::53', 'set ip6-primary ::', false],
      ['set ip6-primary ::', 'set ip6-primary 2001:db8::53', true],
      ['set primary 192.0.2.53', 'unset ip6-primary', true],
    ] as const)('should apply %s followed by %s', (first, last, passed) => {
      const config = `config system dns
    ${first}
    ${last}
end`;
      expect(runRule(DnsRequired, config).map((result) => result.passed)).toEqual([passed]);
    });

    test('should accept a fully expanded IPv6 primary', () => {
      expect(failuresOf(DnsRequired, `config system dns
    set ip6-primary 2001:DB8:0000:0000:0000:0000:0000:0053
end`)).toEqual([]);
    });

    test('should give no result when the DNS block is absent', () => {
      expect(runRule(DnsRequired, `config system global
    set hostname example-firewall
end`)).toEqual([]);
    });

    test.each([
      'set primary 0.0.0.0',
      'set ip6-primary ::',
      'set ip6-primary 0:0:0:0:0:0:0:0',
      'set ip6-primary 0000::0000',
      'set ip6-primary 192.0.2.53',
      'set ip6-primary 2001:db8:::53',
      'set ip6-primary 2001:db8::53/64',
      'set ip6-primary 2001:db8::53 2001:db8::54',
      'set ip6-secondary 2001:db8::54',
    ])('should warn at the DNS block for %s', (setting) => {
      const config = `# DNS settings
config system dns
    ${setting}
end`;
      expect(runRule(DnsRequired, config)).toEqual([
        expect.objectContaining({
          passed: false,
          nodeId: 'config system dns',
          level: 'warning',
          loc: expect.objectContaining({ startLine: 1 }),
        }),
      ]);
    });
  });

  describe('FGT-SYS-004: Admin Timeout Required', () => {
    test('should warn when admin timeout is too long', () => {
      const config = `config system global
    set hostname "FW-01"
    set admintimeout 60
end`;
      const results = runRule(AdminTimeoutRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('15 minutes');
    });

    test('should pass when admin timeout is appropriate', () => {
      const config = `config system global
    set hostname "FW-01"
    set admintimeout 15
end`;
      const results = runRule(AdminTimeoutRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test.each(['16', '20', '30'])('should warn when admin timeout is %s minutes (above 15)', (minutes) => {
      const failures = runRule(AdminTimeoutRequired, `config system global\n    set admintimeout ${minutes}\nend`)
        .filter((r) => !r.passed);
      expect(failures).toMatchObject([{ ruleId: 'FGT-SYS-004', level: 'warning', loc: { startLine: 0 } }]);
      expect(failures[0]?.message).toContain(`${minutes} minutes`);
    });

    test.each([
      ['set admintimeout 5\n    set admintimeout 60', '60 minutes'],
      ['set admintimeout 60\n    set admintimeout 10', undefined],
      ['set admintimeout 60\n    unset admintimeout', undefined],
      ['set admintimeout 10\n    set admintimeout invalid', '"invalid", which is not a number of minutes'],
    ])('uses the last direct admintimeout setting from %s', (commands, failure) => {
      const results = runRule(AdminTimeoutRequired, `config system global\n    ${commands}\nend`);
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(failure === undefined);
      if (failure) expect(results[0]?.message).toContain(failure);
    });

    test('an unset admintimeout returns to the FortiOS default of 5 minutes', () => {
      const results = runRule(AdminTimeoutRequired, `config system global\n    set admintimeout 60\n    unset admintimeout\nend`);
      expect(results).toMatchObject([{ passed: true, level: 'info' }]);
      expect(results[0]?.message).toContain('5 minutes (FortiOS default)');
    });

    test.each([
      ['10abc', '"10abc", which is not a number of minutes'],
      ['"1 0"', '"1 0", which is not a number of minutes'],
      ['10 20', '"10 20", which is not a number of minutes'],
      ['5\n    set admintimeout 10 20', '"10 20", which is not a number of minutes'],
      ['-5', '"-5", which is not a number of minutes'],
      ['0', '0, which is outside the FortiOS range of 1 to 480 minutes'],
      ['"0"', '0, which is outside the FortiOS range of 1 to 480 minutes'],
    ])('reads the global admintimeout %s strictly and reports it', (value, message) => {
      const results = runRule(AdminTimeoutRequired, `config system global\n    set admintimeout ${value}\nend`);
      expect(results).toMatchObject([{ passed: false, level: 'warning', nodeId: 'config system global' }]);
      expect(results[0]?.message).toContain(message);
    });

    test.each(['1', '10', '"15"', '015'])('passes a global admintimeout of %s written in decimal digits', (value) => {
      expect(runRule(AdminTimeoutRequired, `config system global\n    set admintimeout ${value}\nend`)).toMatchObject([{ passed: true }]);
    });

    describe('access profiles that override the global timeout', () => {
      const profiles = (...entries: string[][]) => `config system accprofile
${entries.map((lines, i) => `    edit "prof${i + 1}"\n${lines.map((l) => `        ${l}\n`).join('')}    next\n`).join('')}end
`;
      const failuresIn = (config: string) => runRule(AdminTimeoutRequired, config).filter((r) => !r.passed);

      test('an override of 30 minutes warns at the profile edit line, naming the profile', () => {
        const config = `config system global\n    set admintimeout 5\nend\n${profiles(['set admintimeout-override enable', 'set admintimeout 30'])}`;
        const failures = failuresIn(config);
        expect(failures).toMatchObject([{ ruleId: 'FGT-SYS-004', level: 'warning', nodeId: 'edit "prof1"', loc: { startLine: 4 } }]);
        expect(failures[0]?.message).toContain('Access profile "prof1"');
        expect(failures[0]?.message).toContain('admintimeout 30 minutes');
      });

      test('an override of 10 minutes passes', () => {
        const results = runRule(AdminTimeoutRequired, profiles(['set admintimeout-override enable', 'set admintimeout 10']));
        expect(results).toMatchObject([{ passed: true, level: 'info', nodeId: 'config system accprofile' }]);
      });

      test('an override without admintimeout takes the profile default of 10 minutes and passes', () => {
        expect(failuresIn(profiles(['set admintimeout-override enable']))).toEqual([]);
        expect(failuresIn(profiles(['set admintimeout-override enable', 'set admintimeout 60', 'unset admintimeout']))).toEqual([]);
      });

      test.each([
        ['the override disabled', ['set admintimeout-override disable', 'set admintimeout 480']],
        ['no override line', ['set admintimeout 480']],
        ['the override unset', ['set admintimeout-override enable', 'set admintimeout 480', 'unset admintimeout-override']],
      ])('a profile with %s is not judged', (_case, lines) => {
        expect(failuresIn(profiles(lines))).toEqual([]);
      });

      test.each([
        [['set admintimeout-override enable', 'set admintimeout 10', 'set admintimeout 60'], '60 minutes'],
        [['set admintimeout-override enable', 'set admintimeout 60', 'set admintimeout 10'], undefined],
        [['set admintimeout-override disable', 'set admintimeout 60', 'set admintimeout-override enable'], '60 minutes'],
        [['set admintimeout-override enable', 'set admintimeout 0'], '0, which FortiOS treats as never timing out'],
        [['set admintimeout-override enable', 'set admintimeout never'], '"never", which is not a number of minutes'],
        [['set admintimeout-override enable', 'set admintimeout 10abc'], '"10abc", which is not a number of minutes'],
        [['set admintimeout-override enable', 'set admintimeout 10 20'], '"10 20", which is not a number of minutes'],
        [['set admintimeout-override enable', 'set admintimeout 5', 'set admintimeout 10 20'], '"10 20", which is not a number of minutes'],
        [['set admintimeout-override enable', 'set admintimeout "15"'], undefined],
      ])('the last direct setting wins: %j', (lines, failure) => {
        const failures = failuresIn(profiles(lines));
        expect(failures).toHaveLength(failure === undefined ? 0 : 1);
        if (failure) expect(failures[0]?.message).toContain(failure);
      });

      test('one warning per overriding profile; the global block is judged on its own', () => {
        const config = `config system global\n    set admintimeout 60\nend\n${profiles(
          ['set admintimeout-override enable', 'set admintimeout 20'],
          ['set admintimeout-override enable', 'set admintimeout 5'],
          ['set admintimeout-override enable', 'set admintimeout 240'],
        )}`;
        expect(failuresIn(config).map((f) => f.nodeId)).toEqual(['config system global', 'edit "prof1"', 'edit "prof3"']);
      });

      test('finds config system accprofile under config global (VDOM layout)', () => {
        const vdom = `config global\nconfig system global\n    set admintimeout 10\nend\n${profiles(['set admintimeout-override enable', 'set admintimeout 30'])}end\nconfig vdom\nedit root\nnext\nend\n`;
        const failures = failuresIn(vdom);
        expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit "prof1"' }]);
        expect(failures[0]?.message).toContain('"prof1"');
      });
    });
  });

  describe('FGT-SYS-005: Password Policy Required', () => {
    test('should fail when strong-crypto is disabled', () => {
      const config = `config system global
    set hostname "FW-01"
    set admin-lockout-threshold 3
    set strong-crypto disable
end`;
      const results = runRule(PasswordPolicyRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('Strong crypto');
    });

    test.each([
      ['set admin-lockout-threshold 3\n set admin-lockout-threshold 10', 'threshold is 10'],
      ['set admin-lockout-threshold 10\n set admin-lockout-threshold 3', undefined],
      ['set admin-lockout-threshold 10\n unset admin-lockout-threshold', undefined],
      ['set admin-lockout-threshold 3\n set admin-lockout-threshold invalid', 'threshold is invalid'],
      ['set strong-crypto enable\n set strong-crypto disable', 'Strong crypto'],
      ['set strong-crypto disable\n unset strong-crypto', undefined],
    ])('uses the last direct global settings from %s', (commands, failure) => {
      const results = runRule(PasswordPolicyRequired, `config system global\n ${commands}\nend`);
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(failure === undefined);
      if (failure) expect(results[0]?.message).toContain(failure);
    });

    test('should pass when password policy is configured', () => {
      const config = `config system global
    set hostname "FW-01"
    set admin-lockout-threshold 3
    set strong-crypto enable
end`;
      const results = runRule(PasswordPolicyRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('FGT-SYS-006: Pre-Login Banner Required', () => {
    test.each(['set pre-login-banner disable', 'unset pre-login-banner'])(
      'should report when %s overrides an enabled banner',
      (reset) => {
        const config = `config system global
    set pre-login-banner enable
    ${reset}
end`;
        expect(failuresOf(PreLoginBannerRequired, config)).toHaveLength(1);
      },
    );

    test('should accept a banner enabled after an earlier disable', () => {
      const config = `config system global
    set pre-login-banner disable
    set pre-login-banner enable
end`;
      expect(failuresOf(PreLoginBannerRequired, config)).toHaveLength(0);
    });

    test('should report when pre-login banner is not enabled', () => {
      const config = `config system global
    set hostname "FW-01"
end`;
      const results = runRule(PreLoginBannerRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when pre-login banner is enabled', () => {
      const config = `config system global
    set hostname "FW-01"
    set pre-login-banner enable
end`;
      const results = runRule(PreLoginBannerRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Admin Rules Tests
// ============================================================================

describe('FortiGate Admin Rules', () => {
  describe('FGT-ADMIN-001: Admin Trusted Hosts Required', () => {
    test('should fail when admin has no trusted hosts', () => {
      const config = `config system admin
    edit "admin"
        set accprofile "super_admin"
        set vdom "root"
    next
end`;
      const results = runRule(AdminTrustedHostRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('trusted host');
    });

    test('should pass when admin has trusted hosts', () => {
      const config = `config system admin
    edit "admin"
        set accprofile "super_admin"
        set vdom "root"
        set trusthost1 192.168.1.0 255.255.255.0
    next
end`;
      const results = runRule(AdminTrustedHostRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    const adminEntry = (lines: string[]) => `config system admin
    edit "ops"
${lines.map((l) => `        ${l}\n`).join('')}    next
end`;

    test.each([
      ['0.0.0.0 0.0.0.0'],
      ['0.0.0.0/0'],
      ['0.0.0.0/0.0.0.0'],
      ['"0.0.0.0" "0.0.0.0"'],
      ['"0.0.0.0 0.0.0.0"'],
      ['"0.0.0.0/0"'],
      ['""'],
    ])('treats trusthost1 %s as no restriction', (value) => {
      const results = runRule(AdminTrustedHostRequired, adminEntry(['set accprofile "prof_admin"', `set trusthost1 ${value}`]));
      expect(results).toMatchObject([{ passed: false, level: 'error', nodeId: 'edit "ops"', loc: { startLine: 1 } }]);
      expect(results[0]?.message).toContain('any IPv4 or IPv6 address');
    });

    test.each([
      ['an IPv4 trusted host in CIDR form', ['set trusthost1 192.0.2.0/24']],
      ['IPv4 and IPv6 trusted hosts', ['set trusthost1 192.0.2.0 255.255.255.0', 'set ip6-trusthost1 2001:db8:10::/64']],
      ['a specific host after an any-address slot', ['set trusthost1 0.0.0.0 0.0.0.0', 'set trusthost2 192.0.2.10 255.255.255.255']],
      ['a later specific value', ['set trusthost1 0.0.0.0 0.0.0.0', 'set trusthost1 192.0.2.0 255.255.255.0']],
    ])('passes an admin restricted by %s', (_case, lines) => {
      expect(runRule(AdminTrustedHostRequired, adminEntry(lines))).toMatchObject([{ passed: true }]);
    });

    test.each([
      ['an IPv6 any-address value', ['set ip6-trusthost1 ::/0']],
      ['unset after a specific IPv4 value', ['set trusthost1 192.0.2.0 255.255.255.0', 'unset trusthost1']],
      ['unset after a specific IPv6 value', ['set ip6-trusthost3 2001:db8:10::/64', 'unset ip6-trusthost3']],
      ['a later any-address value', ['set trusthost1 192.0.2.0/24', 'set trusthost1 0.0.0.0/0']],
    ])('reports an admin left open by %s', (_case, lines) => {
      expect(runRule(AdminTrustedHostRequired, adminEntry(lines))).toMatchObject([{ passed: false, level: 'error' }]);
    });

    test('names a super admin by its last accprofile', () => {
      const [demoted] = runRule(AdminTrustedHostRequired, adminEntry(['set accprofile "super_admin"', 'set accprofile "prof_admin"']));
      expect(demoted?.message).toMatch(/^Admin "ops"/);
      const [promoted] = runRule(AdminTrustedHostRequired, adminEntry(['set accprofile "prof_admin"', 'set accprofile "SUPER_ADMIN"']));
      expect(promoted?.message).toMatch(/^Super admin "ops"/);
    });

    test.each([
      ['an IPv6 trusted host alone', ['set ip6-trusthost1 2001:db8:10::/64']],
      ['an IPv6 trusted host beside an IPv4 any-address value', ['set trusthost1 0.0.0.0 0.0.0.0', 'set ip6-trusthost2 2001:db8:10::/64']],
      ['an IPv6 trusted host after an IPv4 one is unset', ['set trusthost1 192.0.2.0/24', 'unset trusthost1', 'set ip6-trusthost1 2001:db8:10::/64']],
    ])('reports an admin limited only by IPv6 trusted hosts at info: %s', (_case, lines) => {
      const results = runRule(AdminTrustedHostRequired, adminEntry(['set accprofile "super_admin"', ...lines]));
      expect(results).toMatchObject([{ passed: false, level: 'info', nodeId: 'edit "ops"', loc: { startLine: 1 } }]);
      expect(results[0]?.message).toMatch(/^Super admin "ops" is limited only by IPv6 trusted hosts/);
      expect(results[0]?.message).toContain('IPv4 logins are not shown to be restricted');
    });

    describe('API users (config system api-user)', () => {
      const apiUsers = (...users: string[][]) => `config system api-user
${users.map((lines, i) => `    edit "api${i + 1}"\n        set accprofile "api_read"\n${lines.map((l) => `        ${l}\n`).join('')}    next\n`).join('')}end
`;
      const hosts = (...entries: string[][]) => [
        'config trusthost',
        ...entries.flatMap((lines, i) => [`    edit ${i + 1}`, ...lines.map((l) => `        ${l}`), '    next']),
        'end',
      ];

      test('reports an API user without a trusthost table at its edit line', () => {
        const results = runRule(AdminTrustedHostRequired, apiUsers([]));
        expect(results).toMatchObject([{ passed: false, level: 'error', nodeId: 'edit "api1"', loc: { startLine: 1 } }]);
        expect(results[0]?.message).toContain('API user "api1" has no trusted host restrictions: it has no "config trusthost" entry');
      });

      test.each([
        ['an entry left at its default', [[]]],
        ['an IPv4 any-address entry', [['set ipv4-trusthost 0.0.0.0 0.0.0.0']]],
        ['an IPv6 ::/0 entry', [['set type ipv6-trusthost', 'set ipv6-trusthost ::/0']]],
        ['an IPv4 value under the IPv6 type', [['set type ipv6-trusthost', 'set ipv4-trusthost 192.0.2.0 255.255.255.0']]],
        ['a value later unset', [['set ipv4-trusthost 192.0.2.0 255.255.255.0', 'unset ipv4-trusthost']]],
      ])('reports an API user whose only trusted host is %s', (_case, entries) => {
        const results = runRule(AdminTrustedHostRequired, apiUsers(hosts(...entries)));
        expect(results).toMatchObject([{ passed: false, level: 'error', nodeId: 'edit "api1"' }]);
        expect(results[0]?.message).toContain('every "config trusthost" entry is unset or admits any address');
      });

      test.each([
        ['a specific IPv4 entry', [['set ipv4-trusthost 192.0.2.10 255.255.255.255']]],
        ['an explicit IPv4 type', [['set type ipv4-trusthost', 'set ipv4-trusthost 198.51.100.0 255.255.255.0']]],
        ['IPv4 and IPv6 entries', [['set ipv4-trusthost 192.0.2.10 255.255.255.255'], ['set type ipv6-trusthost', 'set ipv6-trusthost 2001:db8::/64']]],
        ['a specific entry whose any-address value is replaced', [['set ipv4-trusthost 0.0.0.0 0.0.0.0', 'set ipv4-trusthost 192.0.2.0 255.255.255.0']]],
        ['entries of another type beside a specific one', [['set type other', 'set ipv4-trusthost 0.0.0.0 0.0.0.0'], ['set ipv4-trusthost 192.0.2.0 255.255.255.0']]],
      ])('passes an API user restricted by %s', (_case, entries) => {
        expect(runRule(AdminTrustedHostRequired, apiUsers(hosts(...entries)))).toMatchObject([
          { passed: true, nodeId: 'config system api-user' },
        ]);
      });

      test.each([
        ['0.0.0.0 0.0.0.0', [['set ipv4-trusthost 0.0.0.0 0.0.0.0'], ['set ipv4-trusthost 192.0.2.0 255.255.255.0']], 'IPv4', 'entry 1 (ipv4-trusthost 0.0.0.0 0.0.0.0)'],
        ['0.0.0.0/0', [['set ipv4-trusthost 192.0.2.0 255.255.255.0'], ['set ipv4-trusthost 0.0.0.0/0']], 'IPv4', 'entry 2 (ipv4-trusthost 0.0.0.0/0)'],
        ['an entry left empty', [['set ipv4-trusthost 192.0.2.0 255.255.255.0'], []], 'IPv4', 'entry 2 (ipv4-trusthost not set, so the default 0.0.0.0 0.0.0.0)'],
        ['an empty value', [['set ipv4-trusthost 192.0.2.0 255.255.255.0'], ['set ipv4-trusthost ""']], 'IPv4', 'entry 2 (ipv4-trusthost "" (empty, so the default))'],
        ['::/0', [['set ipv4-trusthost 192.0.2.0 255.255.255.0'], ['set type ipv6-trusthost', 'set ipv6-trusthost ::/0']], 'IPv6', 'entry 2 (ipv6-trusthost ::/0)'],
        ['an IPv6 entry left empty', [['set ipv4-trusthost 192.0.2.0 255.255.255.0'], ['set type ipv6-trusthost']], 'IPv6', 'entry 2 (ipv6-trusthost not set, so the default ::/0)'],
        ['0.0.0.0/0 beside IPv6 entries only', [['set type ipv6-trusthost', 'set ipv6-trusthost 2001:db8::/64'], ['set ipv4-trusthost 0.0.0.0/0']], 'IPv4', 'entry 2 (ipv4-trusthost 0.0.0.0/0)'],
      ])('reports an API user with a trusted host entry of %s beside restricting ones (it passed before)', (_case, entries, family, named) => {
        const results = runRule(AdminTrustedHostRequired, apiUsers(hosts(...entries)));
        expect(results).toMatchObject([{ passed: false, level: 'error', nodeId: 'edit "api1"' }]);
        expect(results[0]?.message).toContain(`API user "api1" has a "config trusthost" entry that admits every ${family} address: ${named}.`);
        expect(results[0]?.message).toContain('"Allow all (0.0.0.0/0)" is not allowed');
        expect(results[0]?.message).toContain(`so such an entry may defeat the user's other entries for ${family} access`);
      });

      test('names every open entry and both families in one finding', () => {
        const entries = [['set ipv4-trusthost 192.0.2.0 255.255.255.0'], ['set ipv4-trusthost 0.0.0.0 0.0.0.0'], ['set type ipv6-trusthost', 'set ipv6-trusthost ::/0']];
        const results = runRule(AdminTrustedHostRequired, apiUsers(hosts(...entries)));
        expect(results).toHaveLength(1);
        expect(results[0]?.message).toContain('admits every IPv4 and IPv6 address: entry 2 (ipv4-trusthost 0.0.0.0 0.0.0.0); entry 3 (ipv6-trusthost ::/0).');
      });

      test('reports an API user limited only by IPv6 trusted hosts at info', () => {
        const results = runRule(AdminTrustedHostRequired, apiUsers(hosts(['set type ipv6-trusthost', 'set ipv6-trusthost 2001:db8::/64'])));
        expect(results).toMatchObject([{ passed: false, level: 'info', nodeId: 'edit "api1"' }]);
        expect(results[0]?.message).toContain('API user "api1" is limited only by IPv6 trusted hosts, and no ipv4-trusthost entry restricts IPv4');
      });

      test('one finding per offending API user; admins are judged at their own block', () => {
        const config = `config system admin
    edit "netops"
        set trusthost1 192.0.2.0 255.255.255.0
    next
end
${apiUsers(hosts(['set ipv4-trusthost 192.0.2.10 255.255.255.255']), [], hosts([]))}`;
        const results = runRule(AdminTrustedHostRequired, config);
        expect(results.map((r) => [r.nodeId, r.passed])).toEqual([
          ['config system admin', true],
          ['edit "api2"', false],
          ['edit "api3"', false],
        ]);
      });

      test('an empty block passes; the block is read under config global (VDOM layout)', () => {
        expect(runRule(AdminTrustedHostRequired, 'config system api-user\nend\n')).toMatchObject([{ passed: true }]);
        const vdom = `config global\n${apiUsers([])}end\nconfig vdom\nedit root\nnext\nend\n`;
        expect(runRule(AdminTrustedHostRequired, vdom)).toMatchObject([{ passed: false, level: 'error', nodeId: 'edit "api1"' }]);
      });

      test('config system sso-admin is not judged', () => {
        expect(runRule(AdminTrustedHostRequired, 'config system sso-admin\n    edit "sso1"\n        set accprofile "super_admin"\n    next\nend\n')).toEqual([]);
      });
    });
  });

  describe('FGT-ADMIN-002: Limit Super Admins', () => {
    test('should warn when too many super_admin accounts exist', () => {
      const config = `config system admin
    edit "admin1"
        set accprofile "super_admin"
        set trusthost1 192.168.1.0 255.255.255.0
    next
    edit "admin2"
        set accprofile "super_admin"
        set trusthost1 192.168.1.0 255.255.255.0
    next
    edit "admin3"
        set accprofile "super_admin"
        set trusthost1 192.168.1.0 255.255.255.0
    next
    edit "admin4"
        set accprofile "super_admin"
        set trusthost1 192.168.1.0 255.255.255.0
    next
end`;
      const results = runRule(LimitSuperAdmins, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('super_admin');
    });

    test('should pass when super_admin count is reasonable', () => {
      const config = `config system admin
    edit "admin"
        set accprofile "super_admin"
        set trusthost1 192.168.1.0 255.255.255.0
    next
    edit "readonly"
        set accprofile "prof_admin"
    next
end`;
      const results = runRule(LimitSuperAdmins, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Interface Rules Tests
// ============================================================================

describe('FortiGate Interface Rules', () => {
  describe('FGT-IF-001: No Telnet Access', () => {
    test('should fail when interface allows telnet', () => {
      const config = `config system interface
    edit "internal"
        set ip 192.168.1.1 255.255.255.0
        set allowaccess ping https ssh telnet
    next
end`;
      const results = runRule(NoTelnetAccess, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('Telnet');
    });

    test('should pass when no interface has telnet access', () => {
      const config = `config system interface
    edit "lan"
        set ip 192.168.1.1 255.255.255.0
        set allowaccess ping https ssh
    next
end`;
      const results = runRule(NoTelnetAccess, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('FGT-IF-002: No HTTP Management', () => {
    test('should warn when interface allows HTTP', () => {
      const config = `config system interface
    edit "mgmt"
        set ip 192.168.1.1 255.255.255.0
        set allowaccess http https ssh
    next
end`;
      const results = runRule(NoHttpManagement, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('HTTP');
    });

    test('should pass when only HTTPS is allowed', () => {
      const config = `config system interface
    edit "mgmt"
        set ip 192.168.1.1 255.255.255.0
        set allowaccess https ssh
    next
end`;
      const results = runRule(NoHttpManagement, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    const ipv6Config = (statements: string[], ipv4Access = 'ping https') => `config system interface
    edit "example-mgmt"
        set ip 192.0.2.1 255.255.255.0
        set allowaccess ${ipv4Access}
        config ipv6
            set ip6-address 2001:db8::1/64
            ${statements.join('\n            ')}
        end
    next
end`;

    test.each([
      ['set', ['set ip6-allowaccess ping http https']],
      ['append', ['set ip6-allowaccess https', 'append ip6-allowaccess HTTP']],
      ['select', ['set ip6-allowaccess ping http https', 'select ip6-allowaccess ping http']],
    ])('warns when IPv6 permits HTTP through %s', (_verb, statements) => {
      const results = runRule(NoHttpManagement, ipv6Config(statements));
      expect(results).toHaveLength(1);
      expect(results[0]).toMatchObject({
        passed: false,
        level: 'warning',
        nodeId: 'edit "example-mgmt"',
        loc: { startLine: 1 },
      });
      expect(results[0]?.message).toContain('ip6-allowaccess');
    });

    test.each([
      ['HTTPS alone', ['set ip6-allowaccess https']],
      ['unset', ['set ip6-allowaccess http', 'unset ip6-allowaccess']],
      ['unselect', ['set ip6-allowaccess http https', 'unselect ip6-allowaccess http']],
      ['select', ['set ip6-allowaccess http https', 'select ip6-allowaccess https']],
      ['replacement', ['set ip6-allowaccess http', 'set ip6-allowaccess https']],
    ])('passes with IPv6 HTTP absent after %s', (_case, statements) => {
      const results = runRule(NoHttpManagement, ipv6Config(statements));
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(true);
    });

    test.each([
      ['append', 'https', 'append ip6-allowaccess http', false],
      ['unset', 'http https', 'unset ip6-allowaccess', true],
      ['unselect', 'http https', 'unselect ip6-allowaccess https', false],
    ])('applies %s when a command excerpt reopens config ipv6', (_verb, initial, update, passed) => {
      const config = `config system interface
    edit "example-mgmt"
        config ipv6
            set ip6-address 2001:db8::1/64
            set ip6-allowaccess ${initial}
        end
        config ipv6
            ${update}
        end
    next
end`;
      const results = runRule(NoHttpManagement, config);
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(passed);
    });

    test('warns once if both IPv4 and IPv6 permit HTTP', () => {
      const results = runRule(NoHttpManagement, ipv6Config(['set ip6-allowaccess http'], 'http'));
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(false);
    });

    const secondaryConfig = (statements: string[], ipv4Access = 'ping https') => `config system interface
    edit "example-dmz"
        set ip 192.0.2.1 255.255.255.0
        set allowaccess ${ipv4Access}
        config secondaryip
            edit 1
                set ip 198.51.100.1 255.255.255.0
                ${statements.join('\n                ')}
            next
        end
    next
end`;

    test.each([
      ['set', ['set allowaccess ping http']],
      ['append', ['set allowaccess ping', 'append allowaccess HTTP']],
      ['select', ['set allowaccess https', 'select allowaccess http']],
    ])('warns when a secondary IP permits HTTP through %s', (_verb, statements) => {
      const results = runRule(NoHttpManagement, secondaryConfig(statements));
      expect(results).toMatchObject([{
        passed: false,
        level: 'warning',
        nodeId: 'edit "example-dmz"',
        loc: { startLine: 1 },
      }]);
      expect(results[0]?.message).toContain('"secondaryip allowaccess"');
    });

    test.each([
      ['unset', ['set allowaccess ping http', 'unset allowaccess']],
      ['unselect', ['set allowaccess http https', 'unselect allowaccess http']],
      ['replacement', ['set allowaccess http', 'set allowaccess https']],
    ])('passes when a secondary IP drops HTTP through %s', (_case, statements) => {
      expect(runRule(NoHttpManagement, secondaryConfig(statements))).toMatchObject([{ passed: true }]);
    });

    test('reports each setting that permits HTTP in one finding per interface', () => {
      const results = runRule(NoHttpManagement, secondaryConfig(['set allowaccess http'], 'ping http'));
      expect(results).toHaveLength(1);
      expect(results[0]?.message).toContain('("allowaccess", "secondaryip allowaccess")');
    });

    test.each([
      ['a later set', 'set allowaccess http https\n        set allowaccess https', true],
      ['unset', 'set allowaccess http https\n        unset allowaccess', true],
      ['unselect', 'set allowaccess http https\n        unselect allowaccess http', true],
      ['append', 'set allowaccess https\n        append allowaccess http', false],
      ['select', 'set allowaccess https\n        select allowaccess ping http', false],
    ])('reads the interface allowaccess list in order after %s', (_case, statements, passed) => {
      const results = runRule(NoHttpManagement, `config system interface
    edit "example-mgmt"
        ${statements}
    next
end`);
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(passed);
      if (!passed) expect(results[0]?.message).toContain('("allowaccess")');
    });

    describe('admin-https-redirect in config system global', () => {
      // The CLI and the VS Code extension give the engine the file's text; parse alone does not.
      const scanned = (config: string) =>
        new RuleEngine()
          .run(ConfigDocument.from({ roots: parseFortigate(config), text: config, vendor: FortinetFortiGateSchema }), [NoHttpManagement])
          .filter((r) => r.ruleId === NoHttpManagement.id);
      const header = (release: string) => `#config-version=FGT60F-${release}-FW-build1234-240101:opmode=0:vdom=0:user=admin\n`;
      const globalBlock = (lines: string[]) => `config system global\n${lines.map((l) => `    ${l}\n`).join('')}end\n`;
      const ifaces = `config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
        set allowaccess ping https ssh http
        config secondaryip
            edit 1
                set ip 198.51.100.1 255.255.255.0
                set allowaccess http
            next
        end
    next
    edit "port2"
        set ip 203.0.113.1 255.255.255.0
        set allowaccess ping https
    next
end
`;

      test.each([
        ['enable', ['set admin-https-redirect enable'], '(admin-https-redirect enable)'],
        ['ENABLE after disable', ['set admin-https-redirect disable', 'set admin-https-redirect ENABLE'], '(admin-https-redirect ENABLE)'],
      ])('an explicit redirect (%s) turns the finding into info', (_case, lines, reason) => {
        const results = runRule(NoHttpManagement, `${globalBlock(lines)}${ifaces}`);
        expect(results).toMatchObject([{ passed: false, level: 'info', nodeId: 'edit "port1"' }]);
        expect(results[0]?.message).toContain(`allows HTTP access ("allowaccess", "secondaryip allowaccess"), where HTTP administration only redirects to HTTPS ${reason}. Remove "http" from the interface so that it does not answer HTTP at all.`);
        expect(results[0]?.message).not.toContain('wanted');
      });

      test.each([
        ['disabled', ['set admin-https-redirect disable'], 'admin-https-redirect is disable, so HTTP administration is not redirected to HTTPS'],
        ['unset, release unknown', ['set admin-https-redirect enable', 'unset admin-https-redirect'], 'the configuration does not show its FortiOS release'],
        ['absent, release unknown', ['set hostname "fw"'], 'the default is enable from 6.4 but disable in the 6.0 reference'],
      ])('keeps the warning when the redirect is %s', (_case, lines, reason) => {
        const results = runRule(NoHttpManagement, `${globalBlock(lines)}${ifaces}`);
        expect(results).toMatchObject([{ passed: false, level: 'warning', nodeId: 'edit "port1"' }]);
        expect(results[0]?.message).toContain(reason);
      });

      test('a fragment without config system global keeps the warning', () => {
        const results = runRule(NoHttpManagement, ifaces);
        expect(results).toMatchObject([{ level: 'warning' }]);
        expect(results[0]?.message).toContain('admin-https-redirect is not known because config system global is not in the configuration');
      });

      test.each([['6.4.4'], ['7.4.7'], ['8.0.0']])('an absent setting is the default enable on FortiOS %s: info', (release) => {
        const results = scanned(`${header(release)}${globalBlock(['set hostname "fw"'])}${ifaces}`);
        expect(results).toMatchObject([{ passed: false, level: 'info', nodeId: 'edit "port1"' }]);
        expect(results[0]?.message).toContain(`(admin-https-redirect is not set; the FortiOS ${release} default is enable)`);
      });

      test('an absent setting before FortiOS 6.4 keeps the warning', () => {
        const head = '#config-version=FortiGate-VM64 v6.2.3,build1066,191218 (GA):opmode=1:vdom=0:user=demo\n';
        const results = scanned(`${head}${globalBlock(['set hostname "fw"'])}${ifaces}`);
        expect(results).toMatchObject([{ level: 'warning' }]);
        expect(results[0]?.message).toContain('on FortiOS 6.2.3 its default is not shown to be enable');
      });

      test('an explicit disable wins over the release default', () => {
        const results = scanned(`${header('7.4.7')}${globalBlock(['set admin-https-redirect disable'])}${ifaces}`);
        expect(results).toMatchObject([{ level: 'warning' }]);
      });

      test('reads config system global under config global (VDOM layout)', () => {
        const vdomLayout = `config global\n${globalBlock(['set admin-https-redirect enable'])}${ifaces}end\nconfig vdom\nedit root\nnext\nend\n`;
        expect(runRule(NoHttpManagement, vdomLayout)).toMatchObject([{ level: 'info', nodeId: 'edit "port1"' }]);
      });

      test('an IPv6 list with HTTP is judged the same way', () => {
        const results = runRule(NoHttpManagement, `${globalBlock(['set admin-https-redirect enable'])}${ipv6Config(['set ip6-allowaccess http'])}`);
        expect(results).toMatchObject([{ level: 'info', nodeId: 'edit "example-mgmt"' }]);
        expect(results[0]?.message).toContain('("ip6-allowaccess")');
      });

      test('interfaces without HTTP still pass', () => {
        const config = `${globalBlock(['set admin-https-redirect enable'])}config system interface\n    edit "port2"\n        set allowaccess https\n    next\nend\n`;
        expect(runRule(NoHttpManagement, config)).toMatchObject([{ passed: true, nodeId: 'config system interface' }]);
      });
    });
  });

  describe('FGT-IF-003: Interface Description Required', () => {
    test('should report when interface has no description', () => {
      const config = `config system interface
    edit "port1"
        set ip 192.168.1.1 255.255.255.0
        set type physical
    next
end`;
      const results = runRule(InterfaceDescriptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when interface has description or alias', () => {
      const config = `config system interface
    edit "port1"
        set ip 192.168.1.1 255.255.255.0
        set description "WAN interface"
    next
    edit "port2"
        set ip 10.0.0.1 255.255.255.0
        set alias "LAN"
    next
end`;
      const results = runRule(InterfaceDescriptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Firewall Policy Rules Tests
// ============================================================================

describe('FortiGate Firewall Policy Rules', () => {
  describe('FGT-POL-001: Policy Logging Required', () => {
    test('should fail when logtraffic is explicitly disabled', () => {
      const config = `config firewall policy
    edit 1
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set logtraffic disable
    next
end`;
      const failures = runRule(PolicyLoggingRequired, config).filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('logging');
    });

    test('should pass when logtraffic is omitted (FortiOS default is utm)', () => {
      const config = `config firewall policy
    edit 1
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end`;
      const results = runRule(PolicyLoggingRequired, config);
      expect(results.filter((r) => !r.passed).length).toBe(0);
      expect(results[0]?.message).toContain('default is utm');
    });

    test('should pass when logging is enabled', () => {
      const config = `config firewall policy
    edit 1
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "HTTP"
        set logtraffic all
    next
end`;
      const results = runRule(PolicyLoggingRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('FGT-POL-002: Policy Security Profile Required', () => {
    test('should fail when accept policy has no UTM profile', () => {
      const config = `config firewall policy
    edit 1
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "LAN"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "HTTP"
        set logtraffic all
    next
end`;
      const results = runRule(PolicySecurityProfileRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('UTM');
    });

    test('should pass when security profile is attached', () => {
      const config = `config firewall policy
    edit 1
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "LAN"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "HTTP"
        set logtraffic all
        set av-profile "default"
        set webfilter-profile "default"
    next
end`;
      const results = runRule(PolicySecurityProfileRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should not apply to deny policies', () => {
      const config = `config firewall policy
    edit 99
        set srcintf "any"
        set dstintf "any"
        set srcaddr "all"
        set dstaddr "all"
        set action deny
        set schedule "always"
        set service "ALL"
        set logtraffic all
    next
end`;
      const results = runRule(PolicySecurityProfileRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('FGT-POL-003: No Overly Permissive Policies', () => {
    test('should fail on all-all-all policy', () => {
      const config = `config firewall policy
    edit 1
        set srcintf "any"
        set dstintf "any"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end`;
      const results = runRule(NoOverlyPermissivePolicies, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('overly permissive');
    });

    test('should pass when policy is specific', () => {
      const config = `config firewall policy
    edit 1
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "LAN_SUBNET"
        set dstaddr "WEB_SERVERS"
        set action accept
        set schedule "always"
        set service "HTTP" "HTTPS"
        set logtraffic all
    next
end`;
      const results = runRule(NoOverlyPermissivePolicies, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('FGT-POL-004: Policy Comment Required', () => {
    test('should report when policy has no name or comment', () => {
      const config = `config firewall policy
    edit 1
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
    next
end`;
      const results = runRule(PolicyCommentRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when policy has name or comments', () => {
      const config = `config firewall policy
    edit 1
        set name "Allow-Internet"
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
    next
    edit 2
        set srcintf "dmz"
        set dstintf "wan"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set comments "DMZ outbound access"
    next
end`;
      const results = runRule(PolicyCommentRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('FGT-POL-005: No Any Service Policy', () => {
    test('should warn when policy uses ALL service', () => {
      const config = `config firewall policy
    edit 1
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "LAN"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end`;
      const results = runRule(NoAnyServicePolicy, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('ALL');
    });

    test('should pass when specific services are used', () => {
      const config = `config firewall policy
    edit 1
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "LAN"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "HTTP" "HTTPS" "DNS"
    next
end`;
      const results = runRule(NoAnyServicePolicy, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    const policyTable = (table: string, entries: string[][]) => `config firewall ${table}
${entries.map((lines, i) => `    edit ${i + 1}\n${lines.map((l) => `        ${l}\n`).join('')}    next\n`).join('')}end`;

    test('warns at each policy-based IPsec policy using ALL', () => {
      const results = runRule(NoAnyServicePolicy, policyTable('policy', [
        ['set action accept', 'set service "HTTPS"'],
        ['set action ipsec', 'set vpntunnel "branch"', 'set service "ALL"'],
      ]));
      expect(results).toMatchObject([
        { ruleId: 'FGT-POL-005', passed: false, level: 'warning', nodeId: 'edit 2', loc: { startLine: 5 } },
      ]);
      expect(results[0]?.message).toContain('(action ipsec)');
    });

    test('judges accept policies in the NGFW security-policy table', () => {
      const results = runRule(NoAnyServicePolicy, policyTable('security-policy', [
        ['set name "apps"', 'set action accept', 'set service "ALL"'],
        ['set name "default-deny"', 'set service "ALL"'],
        ['set name "web"', 'set action accept', 'set service "HTTPS"'],
      ]));
      expect(results).toHaveLength(1);
      expect(results[0]).toMatchObject({ passed: false, level: 'warning', nodeId: 'edit 1', loc: { startLine: 1 } });
      expect(results[0]?.message).toContain('Security policy 1');
    });

    test.each(['security-policy', 'policy'])('passes a %s table whose only ALL policy has no action (default deny)', (table) => {
      expect(runRule(NoAnyServicePolicy, policyTable(table, [['set service "ALL"']]))).toMatchObject([{ passed: true }]);
    });

    test.each([
      ['a quoted name containing ALL', ['set service "ALL branch"']],
      ['a later set without ALL', ['set service "ALL"', 'set service "HTTPS"']],
      ['unselect', ['set service "ALL" "HTTPS"', 'unselect service "ALL"']],
      ['unset', ['set service "ALL"', 'unset service']],
      ['a later deny action', ['set service "ALL"', 'set action deny']],
      ['a later disable', ['set service "ALL"', 'set status disable']],
    ])('passes an accept policy after %s', (_case, lines) => {
      expect(runRule(NoAnyServicePolicy, policyTable('policy', [['set action accept', ...lines]])))
        .toMatchObject([{ passed: true }]);
    });

    test.each([
      ['ALL among other services', ['set action accept', 'set service "HTTPS" "all"']],
      ['an unquoted ALL', ['set action accept', 'set service ALL']],
      ['append', ['set action accept', 'set service "HTTPS"', 'append service "ALL"']],
      ['select', ['set action accept', 'set service "HTTPS"', 'select service "ALL"']],
      ['a later accept action', ['set action deny', 'set service "ALL"', 'set action accept']],
      ['a later enable', ['set action accept', 'set status disable', 'set service "ALL"', 'set status enable']],
    ])('warns for an ALL service with %s', (_case, lines) => {
      expect(runRule(NoAnyServicePolicy, policyTable('policy', [lines])))
        .toMatchObject([{ passed: false, level: 'warning', nodeId: 'edit 1', loc: { startLine: 1 } }]);
    });

    test.each([
      ['set service "ALL_TCP"', '"ALL_TCP" (every TCP port) service'],
      ['set service "ALL_UDP"', '"ALL_UDP" (every UDP port) service'],
      ['set service ALL_TCP', '"ALL_TCP" (every TCP port) service'],
      ['set service "DNS" "ALL_UDP"', '"ALL_UDP" (every UDP port) service'],
      ['set service "HTTPS"\n        append service "ALL_TCP"', '"ALL_TCP" (every TCP port) service'],
    ])('warns for the predefined broad service in %s and names it', (service, named) => {
      const results = runRule(NoAnyServicePolicy, policyTable('policy', [['set action accept', service]]));
      expect(results).toMatchObject([{ passed: false, level: 'warning', nodeId: 'edit 1', loc: { startLine: 1 } }]);
      expect(results[0]?.message).toContain(`uses the ${named}.`);
    });

    test('names every broad service in a mixed list, once per policy', () => {
      const results = runRule(NoAnyServicePolicy, policyTable('policy', [
        ['set action accept', 'set service "ALL_TCP" "HTTPS" "ALL_UDP" "ALL"'],
        ['set action accept', 'set service "ALL_UDP" "DNS"'],
      ]));
      expect(results.map((r) => r.nodeId)).toEqual(['edit 1', 'edit 2']);
      expect(results[0]?.message).toContain('uses the "ALL_TCP" (every TCP port), "ALL_UDP" (every UDP port) and "ALL" (any protocol) services.');
      expect(results[1]?.message).toContain('uses the "ALL_UDP" (every UDP port) service.');
    });

    test.each([
      ['a lookalike custom name', ['set service "ALL_TCP_custom"']],
      ['a custom service named WEB', ['set service "WEB"']],
      ['a quoted name containing ALL_UDP', ['set service "ALL_UDP branch"']],
      ['ALL_TCP removed by unselect', ['set service "ALL_TCP" "HTTPS"', 'unselect service "ALL_TCP"']],
      ['ALL_UDP on a deny policy', ['set service "ALL_UDP"', 'set action deny']],
    ])('passes an accept policy with %s', (_case, lines) => {
      expect(runRule(NoAnyServicePolicy, policyTable('policy', [['set action accept', ...lines]])))
        .toMatchObject([{ passed: true }]);
    });

    test('a consolidated accept with no service needs verification unless an Internet Service supplies it', () => {
      const results = runRule(NoAnyServicePolicy, policyTable('consolidated policy', [
        ['set action accept'],
        ['set action accept', 'set service HTTPS', 'unset service'],
        ['set action accept', 'set internet-service enable', 'set internet-service-id 65537'],
        ['set action accept', 'set service HTTPS'],
        ['set action deny'],
      ]));
      expect(results).toMatchObject([
        { passed: false, level: 'info', nodeId: 'edit 1' },
        { passed: false, level: 'info', nodeId: 'edit 2' },
      ]);
      expect(results[0]?.message).toContain('no service list');
    });

    test('a consolidated policy with no effective action or service gets one informational finding', () => {
      const results = runRule(NoAnyServicePolicy, policyTable('consolidated policy', [
        ['set srcaddr4 "all"', 'set dstaddr4 "all"'],
        ['set action accept', 'unset action', 'set service "HTTPS"', 'unset service'],
        ['set status disable'],
        ['set action deny'],
        ['set service "HTTPS"'],
        ['set internet-service enable'],
      ]));
      expect(results).toMatchObject([
        { passed: false, level: 'info', nodeId: 'edit 1' },
        { passed: false, level: 'info', nodeId: 'edit 2' },
      ]);
      expect(results).toHaveLength(2);
      expect(results[0]?.message).toContain('the rule could not confirm whether the entry allows traffic or which services it matches');
    });

    describe('service negation (service-negate enable)', () => {
      test.each([
        ['a narrow service', ['set service "HTTPS"', 'set service-negate enable']],
        ['ALL_TCP', ['set service "ALL_TCP"', 'set service-negate enable']],
        ['ALL_TCP and ALL_UDP', ['set service-negate enable', 'set service "ALL_TCP" "ALL_UDP"']],
        ['a later enable', ['set service "DNS"', 'set service-negate disable', 'set service-negate enable']],
      ])('warns for a negated list holding %s', (_case, lines) => {
        const results = runRule(NoAnyServicePolicy, policyTable('policy', [['set action accept', ...lines]]));
        expect(results).toMatchObject([{ passed: false, level: 'warning', nodeId: 'edit 1', loc: { startLine: 1 } }]);
        expect(results[0]?.message).toContain('negates its service list (service-negate enable)');
        expect(results[0]?.message).not.toContain('uses the');
      });

      test('a negated ALL matches no service and passes', () => {
        expect(runRule(NoAnyServicePolicy, policyTable('policy', [['set action accept', 'set service "ALL"', 'set service-negate enable']])))
          .toMatchObject([{ passed: true }]);
        expect(runRule(NoAnyServicePolicy, policyTable('policy', [['set action accept', 'set service "HTTPS" "all"', 'set service-negate enable']])))
          .toMatchObject([{ passed: true }]);
      });

      test('after unset service-negate the list is judged as written', () => {
        expect(runRule(NoAnyServicePolicy, policyTable('policy', [['set action accept', 'set service "HTTPS"', 'set service-negate enable', 'unset service-negate']])))
          .toMatchObject([{ passed: true }]);
        const results = runRule(NoAnyServicePolicy, policyTable('policy', [['set action accept', 'set service "ALL_TCP"', 'set service-negate enable', 'unset service-negate']]));
        expect(results).toMatchObject([{ passed: false, level: 'warning' }]);
        expect(results[0]?.message).toContain('uses the "ALL_TCP" (every TCP port) service.');
      });

      test('a disabled or deny policy with a negated list is skipped', () => {
        expect(runRule(NoAnyServicePolicy, policyTable('policy', [
          ['set action accept', 'set service "HTTPS"', 'set service-negate enable', 'set status disable'],
          ['set service "HTTPS"', 'set service-negate enable'],
        ]))).toMatchObject([{ passed: true }]);
      });

      test('the NGFW security-policy table is read the same way', () => {
        const results = runRule(NoAnyServicePolicy, policyTable('security-policy', [['set action accept', 'set service "HTTPS"', 'set service-negate enable']]));
        expect(results).toMatchObject([{ passed: false, level: 'warning', nodeId: 'edit 1' }]);
        expect(results[0]?.message).toContain('Security policy 1');
      });
    });

    describe('service groups and custom services', () => {
      const services = (table: 'group' | 'custom', entries: Record<string, string[]>) => `config firewall service ${table}
${Object.entries(entries).map(([name, lines]) => `    edit "${name}"\n${lines.map((l) => `        ${l}\n`).join('')}    next\n`).join('')}end
`;
      const usingService = (name: string) => policyTable('policy', [['set action accept', `set service "${name}"`]]);

      test('a group that holds ALL is reported like ALL and named', () => {
        const config = `${services('group', { 'any-svc': ['set member "HTTPS" "ALL"'] })}${usingService('any-svc')}`;
        const failures = failuresOf(NoAnyServicePolicy, config);
        expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit 1' }]);
        expect(failures[0]?.message).toContain('uses service group "any-svc", which holds the "ALL" (any protocol) service.');
      });

      test('nested groups are opened and the path is named', () => {
        const config = `${services('group', { outer: ['set member "HTTPS" "inner"'], inner: ['set member "ALL_TCP"'] })}${usingService('OUTER')}`;
        const failures = failuresOf(NoAnyServicePolicy, config);
        expect(failures).toHaveLength(1);
        expect(failures[0]?.message).toContain('service group "outer", which holds service group "inner", which holds the "ALL_TCP" (every TCP port) service');
      });

      test('groups that contain each other are not followed again', () => {
        const config = `${services('group', { a: ['set member "b" "HTTPS"'], b: ['set member "a" "DNS"'] })}${usingService('a')}`;
        expect(runRule(NoAnyServicePolicy, config)).toMatchObject([{ passed: true }]);
      });

      test('a group with narrow members only passes', () => {
        const config = `${services('group', { web: ['set member "HTTP" "HTTPS"'] })}${usingService('web')}`;
        expect(runRule(NoAnyServicePolicy, config)).toMatchObject([{ passed: true }]);
      });

      test('a predefined broad service and a broad group in one list give one finding naming both', () => {
        const config = `${services('group', { g: ['set member "ALL_UDP"'] })}${policyTable('policy', [['set action accept', 'set service "ALL" "g"']])}`;
        const failures = failuresOf(NoAnyServicePolicy, config);
        expect(failures).toHaveLength(1);
        expect(failures[0]?.message).toContain('uses the "ALL" (any protocol) service; it also uses service group "g", which holds the "ALL_UDP" (every UDP port) service.');
      });

      test.each([
        ['tcp-portrange 1-65535', 'every TCP destination port (tcp-portrange 1-65535)'],
        ['tcp-portrange 0-65535', 'every TCP destination port (tcp-portrange 0-65535)'],
        ['tcp-portrange 1-65535:1-65535', 'every TCP destination port (tcp-portrange 1-65535:1-65535)'],
        ['tcp-portrange 1-32767 32768-65535', 'every TCP destination port (tcp-portrange 1-32767 32768-65535)'],
        ['udp-portrange 1-65535', 'every UDP destination port (udp-portrange 1-65535)'],
        ['tcp-portrange 0-65535\n        set udp-portrange 0-65535', 'every TCP and UDP destination port (tcp-portrange 0-65535, udp-portrange 0-65535)'],
      ])('a custom service with %s is reported like ALL_TCP or ALL_UDP', (range, covers) => {
        const config = `${services('custom', { wide: [`set ${range}`] })}${usingService('wide')}`;
        const failures = failuresOf(NoAnyServicePolicy, config);
        expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit 1' }]);
        expect(failures[0]?.message).toContain(`uses custom service "wide", which covers ${covers}.`);
      });

      test.each([
        ['sctp-portrange 1-65535', 'every SCTP destination port (sctp-portrange 1-65535)'],
        ['sctp-portrange 0-65535', 'every SCTP destination port (sctp-portrange 0-65535)'],
        ['sctp-portrange 1-30000 30001-65535:1-65535', 'every SCTP destination port (sctp-portrange 1-30000 30001-65535:1-65535)'],
        ['protocol TCP/UDP/UDP-Lite/SCTP\n        set udplite-portrange 1-65535', 'every UDP-Lite destination port (udplite-portrange 1-65535)'],
        ['tcp-portrange 443\n        set udp-portrange 0-65535\n        set sctp-portrange 0-65535', 'every UDP and SCTP destination port (udp-portrange 0-65535, sctp-portrange 0-65535)'],
        ['tcp-portrange 1-65535\n        set udp-portrange 1-65535\n        set sctp-portrange 1-65535', 'every TCP, UDP and SCTP destination port (tcp-portrange 1-65535, udp-portrange 1-65535, sctp-portrange 1-65535)'],
      ])('a custom service with %s is reported for that protocol (it passed before)', (range, covers) => {
        const config = `${services('custom', { wide: [`set ${range}`] })}${usingService('wide')}`;
        const failures = failuresOf(NoAnyServicePolicy, config);
        expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit 1' }]);
        expect(failures[0]?.message).toContain(`uses custom service "wide", which covers ${covers}.`);
      });

      test.each([
        ['an SCTP range that leaves ports out', ['set sctp-portrange 1-3867 3869-65535']],
        ['a single SCTP port', ['set sctp-portrange 3868']],
        ['an SCTP range with protocol ICMP', ['set protocol ICMP', 'set sctp-portrange 1-65535']],
        ['an SCTP range with a destination address range', ['set sctp-portrange 1-65535', 'set iprange 192.0.2.1-192.0.2.9']],
      ])('a custom service with %s is not reported', (_case, lines) => {
        const config = `${services('custom', { svc: lines })}${usingService('svc')}`;
        expect(runRule(NoAnyServicePolicy, config)).toMatchObject([{ passed: true }]);
      });

      test.each([
        ['a range that leaves ports out', ['set tcp-portrange 1-1024 1025-65534']],
        ['a range that starts at 2', ['set tcp-portrange 2-65535']],
        ['a single port', ['set tcp-portrange 443']],
        ['protocol IP for one IP protocol', ['set protocol IP', 'set protocol-number 89']],
        ['protocol IP and a destination address range', ['set protocol IP', 'set iprange 192.0.2.1-192.0.2.9']],
        ['protocol ICMP', ['set protocol ICMP']],
        ['a destination address range', ['set tcp-portrange 1-65535', 'set iprange 192.0.2.1-192.0.2.9']],
        ['a destination FQDN', ['set tcp-portrange 1-65535', 'set fqdn "updates.example.com"']],
        ['a web proxy service', ['set proxy enable', 'set protocol ALL', 'set tcp-portrange 0-65535:0-65535']],
      ])('a custom service with %s is not reported', (_case, lines) => {
        const config = `${services('custom', { svc: lines })}${usingService('svc')}`;
        expect(runRule(NoAnyServicePolicy, config)).toMatchObject([{ passed: true }]);
      });

      test.each([
        ['no protocol-number', ['set protocol IP'], 'protocol-number unset, default 0'],
        ['protocol-number 0', ['set protocol IP', 'set protocol-number 0'], 'protocol-number 0'],
        ['protocol-number set and then unset', ['set protocol IP', 'set protocol-number 6', 'unset protocol-number'], 'protocol-number unset, default 0'],
      ])('a custom service with protocol IP and %s is reported like ALL', (_case, lines, number) => {
        const config = `${services('custom', { ipany: lines })}${usingService('ipany')}`;
        const failures = failuresOf(NoAnyServicePolicy, config);
        expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit 1' }]);
        expect(failures[0]?.message).toContain(`uses custom service "ipany", which covers every IP protocol, as ALL does (protocol IP, ${number}).`);
      });

      test.each([
        ['6', 'every TCP port, as ALL_TCP does'],
        ['17', 'every UDP port, as ALL_UDP does'],
      ])('a custom service with protocol IP and protocol-number %s is reported like ALL_TCP or ALL_UDP (it passed before)', (number, covers) => {
        const config = `${services('custom', { 'ip-one': ['set protocol IP', `set protocol-number ${number}`] })}${usingService('ip-one')}`;
        const failures = failuresOf(NoAnyServicePolicy, config);
        expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit 1' }]);
        expect(failures[0]?.message).toContain(`uses custom service "ip-one", which covers ${covers} (protocol IP, protocol-number ${number}).`);
      });

      test.each([
        ['132', 'every SCTP port'],
        ['136', 'every UDP-Lite port'],
      ])('a custom service with protocol IP and protocol-number %s is reported like a range of every port (it passed before)', (number, covers) => {
        const config = `${services('custom', { 'ip-one': ['set protocol IP', `set protocol-number ${number}`] })}${usingService('ip-one')}`;
        const failures = failuresOf(NoAnyServicePolicy, config);
        expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit 1' }]);
        expect(failures[0]?.message).toContain(`uses custom service "ip-one", which covers ${covers} (protocol IP, protocol-number ${number}).`);
        const ranged = `${services('custom', { 'ip-one': ['set protocol IP', `set protocol-number ${number}`, 'set iprange 192.0.2.1-192.0.2.9'] })}${usingService('ip-one')}`;
        expect(runRule(NoAnyServicePolicy, ranged)).toMatchObject([{ passed: true }]);
      });

      test.each([
        ['an address range', 'set iprange 192.0.2.1-192.0.2.9'],
        ['an FQDN', 'set fqdn "updates.example.com"'],
        ['web proxy', 'set proxy enable'],
      ])('protocol IP with protocol-number 6 and %s is not reported', (_case, line) => {
        const config = `${services('custom', { svc: ['set protocol IP', 'set protocol-number 6', line] })}${usingService('svc')}`;
        expect(runRule(NoAnyServicePolicy, config)).toMatchObject([{ passed: true }]);
      });

      test('a group that holds a wide custom service names both', () => {
        const config = `${services('custom', { 'tcp-any': ['set tcp-portrange 1-65535'] })}${services('group', { out: ['set member "tcp-any"'] })}${usingService('out')}`;
        const failures = failuresOf(NoAnyServicePolicy, config);
        expect(failures[0]?.message).toContain('service group "out", which holds custom service "tcp-any", which covers every TCP destination port');
      });

      test('objects are looked up in the policy VDOM only', () => {
        const vdom = (name: string, body: string) => `edit ${name}\n${body}next\n`;
        const config = `config vdom\n${vdom('a', services('group', { g: ['set member "ALL"'] }))}${vdom('b', `${usingService('g')}\n`)}${vdom('c', `${services('group', { g: ['set member "ALL"'] })}${usingService('g')}\n`)}end\n`;
        const failures = failuresOf(NoAnyServicePolicy, config);
        expect(failures).toHaveLength(1);
        expect(failures[0]?.message).toContain('service group "g", which holds the "ALL" (any protocol) service');
        expect(failures[0]?.loc?.startLine).toBeGreaterThan(config.split('\n').indexOf('edit c'));
      });
    });

    describe('NGFW security policies without a service', () => {
      test('an accept policy with no service and no application is an info that names the gap', () => {
        const failures = failuresOf(NoAnyServicePolicy, policyTable('security-policy', [['set name "open"', 'set action accept', 'set srcaddr "all"']]));
        expect(failures).toMatchObject([{ level: 'info', nodeId: 'edit 1', loc: { startLine: 1 } }]);
        expect(failures[0]?.message).toContain('names no service and no application');
      });

      test.each([
        ['an application', 'set application 15832'],
        ['an application category', 'set app-category 2 6'],
        ['an application group', 'set app-group "social"'],
        ['an application and a URL category', 'set application 15832\n        set url-category 23'],
        ['a URL category and Internet Service', 'set url-category 23\n        set internet-service enable'],
        ['Internet Service', 'set internet-service enable'],
        ['IPv6 Internet Service', 'set internet-service6 enable'],
      ])('passes an accept policy with %s and no service', (_case, line) => {
        expect(runRule(NoAnyServicePolicy, policyTable('security-policy', [['set action accept', line]]))).toMatchObject([{ passed: true }]);
      });

      test('an accept policy whose only match is a URL category is an info (it passed before)', () => {
        // the form of Fortinet's 7.6.0 NGFW policy example "allow-QA-Email"
        const failures = failuresOf(NoAnyServicePolicy, policyTable('security-policy', [['set name "allow-QA-Email"', 'set action accept', 'set srcaddr "all"', 'set dstaddr "all"', 'set url-category 23', 'set groups "QA"']]));
        expect(failures).toMatchObject([{ level: 'info', nodeId: 'edit 1' }]);
        expect(failures[0]?.message).toContain('names a URL category but no service and no application, application category or application group');
        expect(failures[0]?.message).toContain('No Fortinet document read says which services a policy that matches only by URL category allows');
        // a URL category removed again leaves the policy with no match at all
        const removed = failuresOf(NoAnyServicePolicy, policyTable('security-policy', [['set action accept', 'set url-category 23', 'unset url-category']]));
        expect(removed[0]?.message).toContain('names no service and no application');
      });

      test('deny or disabled security policies, and firewall policies, without a service are not reported', () => {
        expect(runRule(NoAnyServicePolicy, policyTable('security-policy', [['set name "deny"'], ['set action accept', 'set status disable']])))
          .toMatchObject([{ passed: true }]);
        expect(runRule(NoAnyServicePolicy, policyTable('policy', [['set action accept']]))).toMatchObject([{ passed: true }]);
      });

      test.each([
        ['enforcement left at its default', ['set application 15832']],
        ['enforce-default-app-port disable', ['set application 15832', 'set enforce-default-app-port disable']],
      ])('an application policy with %s and no service passes; the VDOM setting is not read', (_case, lines) => {
        const settings = 'config system settings\n    set default-app-port-as-service disable\nend\n';
        expect(runRule(NoAnyServicePolicy, `${settings}${policyTable('security-policy', [['set action accept', ...lines]])}`)).toMatchObject([{ passed: true }]);
      });

      test('an application policy with enforcement off judges its service as written', () => {
        const failures = failuresOf(NoAnyServicePolicy, policyTable('security-policy', [['set action accept', 'set application 16060', 'set enforce-default-app-port disable', 'set service "ALL_TCP"']]));
        expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit 1' }]);
        expect(failures[0]?.message).toContain('Security policy 1 (action accept) uses the "ALL_TCP" (every TCP port) service.');
        const narrow = policyTable('security-policy', [['set action accept', 'set application 16060', 'set enforce-default-app-port disable', 'set service "SSH"']]);
        expect(runRule(NoAnyServicePolicy, narrow)).toMatchObject([{ passed: true }]);
      });
    });

    describe('the consolidated policy table (FortiOS 6.2 consolidated mode)', () => {
      const consolidated = (entries: string[][]) => policyTable('consolidated policy', entries.map((lines) => ['set srcaddr4 "all"', 'set dstaddr4 "all"', ...lines]));

      test('an accept entry using ALL is a warning at its edit line (it was not read before)', () => {
        const failures = failuresOf(NoAnyServicePolicy, consolidated([['set action accept', 'set service "HTTPS"'], ['set action accept', 'set service "ALL"']]));
        expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit 2' }]);
        expect(failures[0]?.message).toContain('Consolidated policy 2 (action accept) uses the "ALL" (any protocol) service.');
      });

      test('ipsec entries, negated lists and groups are judged as in the policy table', () => {
        const groups = 'config firewall service group\n    edit "out"\n        set member "DNS" "ALL_UDP"\n    next\nend\n';
        const failures = failuresOf(NoAnyServicePolicy, `${groups}${consolidated([
          ['set action ipsec', 'set service "ALL_TCP"'],
          ['set action accept', 'set service "HTTPS"', 'set service-negate enable'],
          ['set action accept', 'set service "out"'],
        ])}`);
        expect(failures.map((f) => f.nodeId)).toEqual(['edit 1', 'edit 2', 'edit 3']);
        expect(failures[1]?.message).toContain('negates its service list');
        expect(failures[2]?.message).toContain('service group "out", which holds the "ALL_UDP" (every UDP port) service');
      });

      test('an entry with ALL and no action is an info that names the service (it passed before)', () => {
        const results = failuresOf(NoAnyServicePolicy, consolidated([
          ['set service "ALL"'],
          ['set action accept', 'unset action', 'set service "ALL_TCP"'],
          ['set service "HTTPS"', 'set service-negate enable'],
        ]));
        expect(results.map((r) => [r.nodeId, r.level])).toEqual([['edit 1', 'info'], ['edit 2', 'info'], ['edit 3', 'info']]);
        expect(results[0]?.message).toContain('Consolidated policy 1 uses the "ALL" (any protocol) service, but it sets no action, and the consolidated policy references read (6.2.9 and 6.4.0) give no default action');
        expect(results[0]?.message).toContain('Set "action" explicitly, and consider specifying exact services.');
        expect(results[1]?.message).toContain('the "ALL_TCP" (every TCP port) service');
        expect(results[2]?.message).toContain('negates its service list (service-negate enable), so it matches every service except the ones listed, but it sets no action');
      });

      test('in the policy table, an entry with no action still takes the deny default and passes', () => {
        expect(runRule(NoAnyServicePolicy, policyTable('policy', [['set service "ALL"']]))).toMatchObject([{ passed: true }]);
      });

      test('deny, disabled and narrow entries pass', () => {
        const results = runRule(NoAnyServicePolicy, consolidated([
          ['set service "HTTPS"'],
          ['set action deny', 'set service "ALL"'],
          ['set action accept', 'set status disable', 'set service "ALL"'],
          ['set action accept', 'set service "HTTPS" "DNS"'],
        ]));
        expect(results).toMatchObject([{ passed: true, nodeId: 'config firewall consolidated policy' }]);
      });
    });
  });
});

// ============================================================================
// HA Rules Tests
// ============================================================================

describe('FortiGate HA Rules', () => {
  describe('FGT-HA-001: HA Recommended', () => {
    test.each(['unset mode', 'set mode standalone'])('should report when %s clears HA mode', (reset) => {
      const config = `config system ha
    set mode a-p
    ${reset}
end`;
      expect(failuresOf(HARecommended, config)).toHaveLength(1);
    });

    test('should accept a later active HA mode', () => {
      const config = `config system ha
    set mode standalone
    set mode a-a
end`;
      expect(failuresOf(HARecommended, config)).toHaveLength(0);
    });

    test('should inform when HA is not configured', () => {
      const config = `config system ha
    set mode standalone
end`;
      const results = runRule(HARecommended, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('High Availability');
    });

    test('should pass when HA is configured', () => {
      const config = `config system ha
    set mode a-p
    set group-id 10
    set group-name "FW-Cluster"
end`;
      const results = runRule(HARecommended, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('FGT-HA-002: HA Encryption Required', () => {
    test('should ignore config system ha-monitor', () => {
      expect(runRule(HAEncryptionRequired, `config system ha-monitor
    set monitor-vlan enable
end`)).toEqual([]);
    });

    test('should warn when HA encryption is not enabled', () => {
      const config = `config system ha
    set mode a-p
    set group-id 10
end`;
      const results = runRule(HAEncryptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('encryption');
    });

    test('should pass when HA encryption is enabled', () => {
      const config = `config system ha
    set mode a-p
    set group-id 10
    set encryption enable
end`;
      const results = runRule(HAEncryptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test.each(['set encryption disable', 'unset encryption'])(
      'should warn when enabled encryption is followed by %s',
      (command) => {
        const config = `config system ha
    set mode a-p
    set encryption enable
    ${command}
end`;
        expect(runRule(HAEncryptionRequired, config)).toMatchObject([
          { passed: false, level: 'warning', nodeId: 'config system ha', loc: { startLine: 0 } },
        ]);
      }
    );

    test('should pass when encryption is enabled after a reset', () => {
      const config = `config system ha
    set mode a-a
    set encryption disable
    unset encryption
    set encryption enable
end`;
      expect(runRule(HAEncryptionRequired, config)).toMatchObject([
        { passed: true, message: 'HA encryption is enabled.' },
      ]);
    });

    test('should warn when standalone mode is replaced by active-passive mode', () => {
      const config = `config system ha
    set mode standalone
    set mode a-p
end`;
      expect(runRule(HAEncryptionRequired, config)).toMatchObject([
        { passed: false, level: 'warning' },
      ]);
    });

    test.each(['set mode standalone', 'unset mode'])(
      'should skip encryption when active-passive mode is followed by %s',
      (command) => {
        const config = `config system ha
    set mode a-p
    ${command}
end`;
        expect(runRule(HAEncryptionRequired, config)).toMatchObject([
          { passed: true, message: 'HA not configured, encryption check not applicable.' },
        ]);
      }
    );
  });
});

// ============================================================================
// VPN Rules Tests
// ============================================================================

describe('FortiGate VPN Rules', () => {
  describe('FGT-VPN-001: VPN Strong Encryption', () => {
    test.each(['phase1-interface', 'phase1'])(
      'should flag only weak proposals in %s',
      (table) => {
        const config = `config vpn ipsec ${table}
    edit "legacy-vpn"
        set interface "wan1"
        set proposal des-md5
        set remote-gw 192.0.2.1
    next
    edit "mixed-vpn"
        set interface "wan1"
        set proposal aes256-sha256 3des-sha256 aes128-sha256
        set remote-gw 192.0.2.2
    next
    edit "supported-vpn"
        set interface "wan1"
        set proposal aes256-sha256 aes128-sha256
        set remote-gw 192.0.2.3
    next
end`;
        expect(runRule(VpnStrongEncryption, config)).toMatchObject([
          {
            ruleId: 'FGT-VPN-001',
            passed: false,
            level: 'error',
            nodeId: 'edit "legacy-vpn"',
            loc: { startLine: 1 },
            message: 'IPsec tunnel "legacy-vpn" uses weak encryption algorithm: des-md5',
          },
          {
            ruleId: 'FGT-VPN-001',
            passed: false,
            level: 'error',
            nodeId: 'edit "mixed-vpn"',
            loc: { startLine: 6 },
            message: 'IPsec tunnel "mixed-vpn" uses weak encryption algorithm: 3des-sha256',
          },
        ]);
      }
    );

    test.each(['phase1-interface', 'phase1'])(
      'should return a pass for supported proposals in %s',
      (table) => {
        const config = `CONFIG  vpn	ipsec   ${table}
    edit "secure-vpn"
        set interface "wan1"
        set proposal aes256-sha256 aes128-sha256
        set remote-gw 192.0.2.1
    next
end`;
        expect(runRule(VpnStrongEncryption, config)).toMatchObject([
          { passed: true, message: 'All IPsec tunnels use strong encryption.' },
        ]);
      }
    );

    test.each(['phase1-extra', 'phase1-interface-extra', 'phase1 interface', 'phase2', 'phase2-interface'])(
      'should ignore the %s table',
      (table) => {
        const config = `config vpn ipsec ${table}
    edit "other"
        set proposal des-md5
    next
end`;
        expect(runRule(VpnStrongEncryption, config)).toEqual([]);
      }
    );
  });

  describe('FGT-VPN-002: VPN DPD Enabled', () => {
    test.each(['phase1-interface', 'phase1'])(
      'should warn at each disabled tunnel in %s',
      (table) => {
        const config = `CONFIG  vpn	ipsec   ${table}
    edit "explicit-disable"
        set dpd disable
    next
    edit "default-dpd"
        set remote-gw 192.0.2.10
    next
    edit "first-value"
        set dpd OFF
        set dpd on-demand
    next
end`;
        expect(runRule(VpnDpdEnabled, config)).toMatchObject([
          {
            ruleId: 'FGT-VPN-002',
            passed: false,
            level: 'warning',
            nodeId: 'edit "explicit-disable"',
            loc: { startLine: 1 },
            message: 'IPsec tunnel "explicit-disable" does not have DPD enabled.',
          },
          {
            ruleId: 'FGT-VPN-002',
            passed: false,
            level: 'warning',
            nodeId: 'edit "first-value"',
            loc: { startLine: 7 },
            message: 'IPsec tunnel "first-value" does not have DPD enabled.',
          },
        ]);
      }
    );

    test.each(['phase1-interface', 'phase1'])(
      'should pass with enabled modes and the on-demand default in %s',
      (table) => {
        const config = `config vpn ipsec ${table}
    edit "demand"
        set dpd on-demand
    next
    edit "idle"
        set dpd on-idle
    next
    edit "default-dpd"
        set remote-gw 192.0.2.10
    next
end`;
        expect(runRule(VpnDpdEnabled, config)).toMatchObject([
          { passed: true, level: 'info', message: 'All IPsec tunnels have DPD enabled.' },
        ]);
      }
    );

    test.each(['phase1-extra', 'phase1-interface-extra', 'phase1 interface', 'phase2', 'phase2-interface'])(
      'should ignore the %s table',
      (table) => {
        const config = `config vpn ipsec ${table}
    edit "other"
        set dpd disable
    next
end`;
        expect(runRule(VpnDpdEnabled, config)).toEqual([]);
      }
    );
  });
});

// ============================================================================
// Logging Rules Tests
// ============================================================================

describe('FortiGate Logging Rules', () => {
  describe('FGT-LOG-001: Syslog Required', () => {
    test.each(['unset status', 'set status disable', 'unset server', 'set server 0.0.0.0', 'set server "   "'])(
      'should warn when %s clears syslog configuration',
      (reset) => {
        const config = `config log syslogd setting
    set status enable
    set server "192.0.2.1"
    ${reset}
end`;
        expect(failuresOf(SyslogRequired, config)).toHaveLength(1);
      },
    );

    test('should accept later enabled status and a replacement server', () => {
      const config = `config log syslogd setting
    set status disable
    set server 0.0.0.0
    set status enable
    set server "192.0.2.1"
end`;
      expect(failuresOf(SyslogRequired, config)).toHaveLength(0);
    });

    test('should warn when syslog is not enabled', () => {
      const config = `config log syslogd setting
    set status disable
end`;
      const results = runRule(SyslogRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when syslog is configured', () => {
      const config = `config log syslogd setting
    set status enable
    set server "192.168.1.100"
    set port 514
end`;
      const results = runRule(SyslogRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// FortiOS 8.0 hardening guide: encrypted protocols, event logging, zones
// Defaults (FortiOS 6.4-8.0 CLI reference, docs/vendor-defaults.md): log
// destinations status disable, syslog enc-algorithm disable, FortiAnalyzer
// enc-algorithm high; eventfilter event/system/user enable; SNMP community v1/v2c
// switches enable, sysinfo status disable; LDAP secure disable,
// server-identity-check enable; zone intrazone deny.
// ============================================================================

describe('FortiGate hardening rules (FortiOS 8.0 guide)', () => {
  const global = `config system global\n    set hostname "fw"\nend\n`;
  const inVdom = (body: string) => `config global\n${global}end\nconfig vdom\nedit root\n${body}next\nend\n`;

  describe('FGT-AUTH-001: LDAP servers use LDAPS or STARTTLS', () => {
    const ldap = (settings: string) => `config user ldap
    edit "ad"
        set server "192.0.2.20"
        set cnid "sAMAccountName"${settings}
    next
end
`;

    test('an unset secure is the default disable: one warning at the entry', () => {
      const failures = failuresOf(LdapSecureConnection, ldap(''));
      expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit "ad"', loc: { startLine: 1 } }]);
      expect(failures[0]?.message).toContain('FortiOS default');
    });

    test.each(['set secure disable', 'set secure ldaps\n        unset secure', 'set secure none'])('fails on %s', (line) => {
      expect(failuresOf(LdapSecureConnection, ldap(`\n        ${line}`))).toHaveLength(1);
    });

    const ca = '\n        set ca-cert "LDAPS_ROOT_CA"';

    test.each(['set secure ldaps', 'set secure starttls', 'set secure "LDAPS"', 'set secure disable\n        set secure StartTLS'])(
      'passes on %s with a CA certificate',
      (line) => {
        const results = runRule(LdapSecureConnection, ldap(`\n        ${line}${ca}`));
        expect(results).toMatchObject([{ passed: true, nodeId: 'config user ldap' }]);
        expect(results[0]?.message).toContain('with a CA certificate (ca-cert) and the server identity check');
      },
    );

    test.each([
      ['no ca-cert line', 'set secure ldaps'],
      ['no ca-cert line (STARTTLS)', 'set secure starttls'],
      ['an unset ca-cert', `set secure ldaps${ca}\n        unset ca-cert`],
      ['an empty ca-cert', 'set secure "LDAPS"\n        set ca-cert ""'],
    ])('TLS with %s is a warning that the certificate is not checked against a CA', (_case, line) => {
      const failures = failuresOf(LdapSecureConnection, ldap(`\n        ${line}`));
      expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit "ad"', loc: { startLine: 1 } }]);
      expect(failures[0]?.message).toContain('with no CA certificate (ca-cert is not set), so the server certificate is not checked against a CA certificate');
      expect(failures[0]?.message).toContain('before 7.4.4');
    });

    test('TLS with server-identity-check disabled is a warning; unset or enabled passes', () => {
      const failures = failuresOf(LdapSecureConnection, ldap(`\n        set secure ldaps${ca}\n        set server-identity-check disable`));
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).toContain('server-identity-check is disabled');
      expect(failures[0]?.message).not.toContain('ca-cert');
      expect(failuresOf(LdapSecureConnection, ldap(`\n        set secure starttls${ca}\n        set server-identity-check enable`))).toEqual([]);
      expect(failuresOf(LdapSecureConnection, ldap(`\n        set secure ldaps${ca}\n        set server-identity-check DISABLE\n        unset server-identity-check`))).toEqual([]);
    });

    test('no CA certificate and the identity check off: one warning naming both', () => {
      const failures = failuresOf(LdapSecureConnection, ldap('\n        set secure starttls\n        set server-identity-check disable'));
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).toContain('no CA certificate (ca-cert is not set) and server-identity-check disabled');
    });

    test('messages never repeat a bind password', () => {
      const failures = failuresOf(LdapSecureConnection, ldap('\n        set secure ldaps\n        set dn "dc=example,dc=com"\n        set password ENC secret-placeholder'));
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).not.toContain('secret-placeholder');
    });

    test('one finding per offending server, at its own line', () => {
      const config = `config user ldap
    edit "ad1"
        set secure ldaps
        set ca-cert "CA1"
    next
    edit "ad2"
    next
    edit "ad3"
        set secure starttls
        set ca-cert "CA1"
        set server-identity-check disable
    next
    edit "ad4"
        set secure ldaps
    next
end`;
      expect(failuresOf(LdapSecureConnection, config).map((f) => f.loc?.startLine)).toEqual([5, 7, 12]);
    });

    test('judges entries inside a VDOM; an empty block passes; an absent block gives no result', () => {
      expect(failuresOf(LdapSecureConnection, inVdom(ldap('')))).toHaveLength(1);
      expect(failuresOf(LdapSecureConnection, inVdom(ldap('\n        set secure ldaps')))).toMatchObject([{ level: 'warning' }]);
      expect(failuresOf(LdapSecureConnection, inVdom(ldap(`\n        set secure ldaps${ca}`)))).toEqual([]);
      expect(runRule(LdapSecureConnection, `config user ldap\nend\n`)).toMatchObject([{ passed: true }]);
      expect(runRule(LdapSecureConnection, global)).toEqual([]);
    });
  });

  describe('FGT-LOG-002: remote log transport is encrypted', () => {
    test('an enabled syslog server without enc-algorithm uses the default disable', () => {
      const failures = failuresOf(LogTransportEncrypted, `config log syslogd setting\n    set status enable\n    set server "192.0.2.10"\nend\n`);
      expect(failures).toMatchObject([{ level: 'warning', nodeId: 'config log syslogd setting', loc: { startLine: 0 } }]);
      expect(failures[0]?.message).toContain('without TLS');
      expect(failures[0]?.message).toContain('FortiOS default');
    });

    test.each([
      ['set enc-algorithm disable', 1],
      ['set enc-algorithm low', 1],
      ['set enc-algorithm "LOW"', 1],
      ['set enc-algorithm high\n    unset enc-algorithm', 1],
      ['set enc-algorithm high', 0],
      ['set enc-algorithm high-medium', 0],
      ['set enc-algorithm disable\n    set enc-algorithm high', 0],
    ])('syslog with %s gives %i finding(s)', (line, count) => {
      const config = `config log syslogd setting\n    set status enable\n    set mode reliable\n    ${line}\nend\n`;
      expect(failuresOf(LogTransportEncrypted, config)).toHaveLength(count);
    });

    test.each([
      ['no mode line', '', 'mode is udp (the FortiOS default)'],
      ['set mode udp', '\n    set mode udp', 'mode is udp,'],
      ['set mode legacy-reliable', '\n    set mode legacy-reliable', 'mode is legacy-reliable,'],
      ['set mode reliable then unset mode', '\n    set mode reliable\n    unset mode', 'mode is udp (the FortiOS default)'],
    ])('syslog with enc-algorithm high and %s sends logs without TLS', (_name, mode, text) => {
      const failures = failuresOf(LogTransportEncrypted, `config log syslogd setting\n    set status enable${mode}\n    set enc-algorithm high\nend\n`);
      expect(failures).toMatchObject([{ level: 'warning', nodeId: 'config log syslogd setting' }]);
      expect(failures[0]?.message).toContain('without TLS');
      expect(failures[0]?.message).toContain(text);
    });

    test('syslog passes with mode reliable and a strong algorithm, and says so', () => {
      const results = runRule(LogTransportEncrypted, `config log syslogd setting\n    set status enable\n    set mode reliable\n    set enc-algorithm high-medium\nend\n`);
      expect(results).toMatchObject([{ passed: true, level: 'info' }]);
      expect(results[0]?.message).toContain('mode reliable, enc-algorithm high-medium');
    });

    test.each(['config log syslogd2 setting', 'config log syslogd4 setting', 'config log syslogd override-setting', 'config log syslogd3 override-setting'])(
      '%s is judged like the primary server',
      (block) => {
        expect(failuresOf(LogTransportEncrypted, `${block}\n    set status enable\nend\n`)).toHaveLength(1);
      },
    );

    test('a disabled or unset destination passes without a finding', () => {
      for (const status of ['', '\n    set status disable', '\n    set status enable\n    unset status']) {
        const results = runRule(LogTransportEncrypted, `config log syslogd setting${status}\n    set enc-algorithm disable\nend\n`);
        expect(results).toMatchObject([{ passed: true, level: 'info' }]);
      }
    });

    const faz = (block: string, line: string) => `${block}\n    set status enable${line}\nend\n`;

    test('FortiAnalyzer at its defaults (reliable disable) is a warning that names reliable', () => {
      const failures = failuresOf(LogTransportEncrypted, faz('config log fortianalyzer setting', ''));
      expect(failures).toMatchObject([{ level: 'warning', nodeId: 'config log fortianalyzer setting', loc: { startLine: 0 } }]);
      expect(failures[0]?.message).toContain('reliable disable, the FortiOS default');
      expect(failures[0]?.message).toContain('UDP 514');
      expect(failures[0]?.message).not.toContain('low-strength');
    });

    test.each([
      ['set reliable enable', 0],
      ['set reliable enable\n    set enc-algorithm high-medium', 0],
      ['set reliable enable\n    set enc-algorithm high', 0],
      ['set reliable disable', 1],
      ['set reliable enable\n    unset reliable', 1],
      ['set enc-algorithm high', 1],
    ])('FortiAnalyzer with %s gives %i finding(s)', (line, count) => {
      expect(failuresOf(LogTransportEncrypted, faz('config log fortianalyzer setting', `\n    ${line}`))).toHaveLength(count);
    });

    test('FortiAnalyzer with low ciphers and no reliable logging names both in one finding', () => {
      const failures = failuresOf(LogTransportEncrypted, faz('config log fortianalyzer setting', '\n    set enc-algorithm low'));
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).toContain('does not use reliable logging');
      expect(failures[0]?.message).toContain('low-strength ciphers (enc-algorithm low)');
    });

    test.each(['config log fortianalyzer setting', 'config log fortianalyzer3 setting', 'config log fortianalyzer2 override-setting'])(
      '%s with reliable enable and enc-algorithm low is a low-strength warning',
      (block) => {
        const failures = failuresOf(LogTransportEncrypted, faz(block, '\n    set reliable enable\n    set enc-algorithm low'));
        expect(failures).toMatchObject([{ level: 'warning' }]);
        expect(failures[0]?.message).toContain('low-strength');
        expect(failures[0]?.message).not.toContain('reliable disable');
      },
    );

    test.each([
      ['config log fortianalyzer setting', 'set reliable enable\n    set enc-algorithm disable'],
      ['config log fortianalyzer2 override-setting', 'set reliable enable\n    set enc-algorithm DISABLE'],
      ['config log fortianalyzer-cloud setting', 'set enc-algorithm disable'],
    ])('%s with encryption turned off (%s) is a warning (it passed before)', (block, line) => {
      const failures = failuresOf(LogTransportEncrypted, faz(block, `\n    ${line}`));
      expect(failures).toMatchObject([{ level: 'warning', nodeId: block }]);
      expect(failures[0]?.message).toContain('turns SSL encryption off (enc-algorithm');
      expect(failures[0]?.message).not.toContain('reliable disable');
    });

    test('FortiAnalyzer without reliable logging and with encryption off names both', () => {
      const failures = failuresOf(LogTransportEncrypted, faz('config log fortianalyzer setting', '\n    set enc-algorithm disable'));
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).toContain('does not use reliable logging');
      expect(failures[0]?.message).toContain('it also turns SSL encryption off (enc-algorithm disable');
    });

    test('FortiAnalyzer Cloud: low is a warning; otherwise an info that encryption could not be confirmed', () => {
      const low = failuresOf(LogTransportEncrypted, faz('config log fortianalyzer-cloud setting', '\n    set enc-algorithm low'));
      expect(low).toMatchObject([{ level: 'warning' }]);
      expect(low[0]?.message).toContain('low-strength');
      for (const line of ['', '\n    set enc-algorithm high-medium', '\n    set reliable enable']) {
        const failures = failuresOf(LogTransportEncrypted, faz('config log fortianalyzer-cloud setting', line));
        expect(failures).toMatchObject([{ level: 'info', nodeId: 'config log fortianalyzer-cloud setting' }]);
        expect(failures[0]?.message).toContain('could not confirm');
      }
    });

    test('other log blocks give no result', () => {
      for (const block of ['config log syslogd filter', 'config log fortianalyzer filter']) {
        expect(runRule(LogTransportEncrypted, `${block}\n    set status enable\nend\n`)).toEqual([]);
      }
    });

    test('judges override blocks inside a VDOM, each at its own line', () => {
      const body = `config log syslogd override-setting\n    set status enable\nend\nconfig log fortianalyzer override-setting\n    set status enable\n    set reliable enable\n    set enc-algorithm low\nend\n`;
      const failures = failuresOf(LogTransportEncrypted, inVdom(body));
      expect(failures.map((f) => f.nodeId)).toEqual(['config log syslogd override-setting', 'config log fortianalyzer override-setting']);
      expect(new Set(failures.map((f) => f.loc?.startLine)).size).toBe(2);
    });

    describe('certificate verification and the minimum TLS version', () => {
      const fazReliable = (lines: string) => faz('config log fortianalyzer setting', `\n    set reliable enable${lines}`);
      const withGlobal = (setting: string, destination: string) =>
        `config system global\n    set hostname "fw"\n${setting}end\n${destination}`;

      test.each([
        ['config log fortianalyzer setting', 'set reliable enable\n    set certificate-verification disable'],
        ['config log fortianalyzer3 override-setting', 'set reliable enable\n    set certificate-verification DISABLE'],
        ['config log fortianalyzer-cloud setting', 'set certificate-verification disable'],
      ])('%s with certificate-verification turned off is a warning (it passed or was info before)', (block, lines) => {
        const failures = failuresOf(LogTransportEncrypted, faz(block, `\n    ${lines}`));
        expect(failures).toMatchObject([{ level: 'warning', nodeId: block }]);
        expect(failures[0]?.message).toContain("does not verify the collector's certificate (certificate-verification");
        expect(failures[0]?.message).toContain('Use certificate-verification enable.');
        expect(failures[0]?.message).not.toContain('Set reliable enable');
        expect(failures[0]?.message).not.toContain('could not confirm');
      });

      test('certificate-verification enable, or a disable set back with unset, passes (the default is enable)', () => {
        for (const lines of ['\n    set certificate-verification enable', '\n    set certificate-verification disable\n    unset certificate-verification']) {
          expect(failuresOf(LogTransportEncrypted, fazReliable(lines))).toEqual([]);
        }
      });

      test('syslog has no certificate-verification setting, so the line is not read there', () => {
        const config = `config log syslogd setting\n    set status enable\n    set mode reliable\n    set enc-algorithm high\n    set certificate-verification disable\nend\n`;
        expect(failuresOf(LogTransportEncrypted, config)).toEqual([]);
      });

      test.each([
        ['config log fortianalyzer setting', 'set reliable enable\n    set ssl-min-proto-version TLSv1-1'],
        ['config log fortianalyzer2 setting', 'set reliable enable\n    set ssl-min-proto-version SSLv3'],
        ['config log fortianalyzer-cloud setting', 'set ssl-min-proto-version tlsv1'],
        ['config log syslogd setting', 'set mode reliable\n    set enc-algorithm high\n    set ssl-min-proto-version TLSv1-1'],
        ['config log syslogd2 override-setting', 'set mode reliable\n    set enc-algorithm high-medium\n    set ssl-min-proto-version "TLSv1"'],
        ['config log fortiguard setting', 'set ssl-min-proto-version TLSv1-1'],
      ])('%s accepting a protocol below TLS 1.2 is a warning (it passed or was info before)', (block, lines) => {
        const failures = failuresOf(LogTransportEncrypted, faz(block, `\n    ${lines}`));
        expect(failures).toMatchObject([{ level: 'warning', nodeId: block }]);
        expect(failures[0]?.message).toContain('accepts protocol versions below TLS 1.2 (ssl-min-proto-version ');
        expect(failures[0]?.message).toContain('ssl-min-proto-version TLSv1-2 or later');
      });

      test.each(['TLSv1-2', 'TLSv1-3', 'default'])('ssl-min-proto-version %s passes when config system global is at its default', (version) => {
        expect(failuresOf(LogTransportEncrypted, withGlobal('', fazReliable(`\n    set ssl-min-proto-version ${version}`)))).toEqual([]);
      });

      test.each([
        ['TLSv1-0', false, 'sets its ssl-min-proto-version to an unrecognized value'],
        ['TLSv1.1', false, 'sets its ssl-min-proto-version to an unrecognized value'],
        ['TLSv1.2', true, 'inherits an unrecognized ssl-min-proto-version from "config system global"'],
      ])('an undocumented %s spelling leaves the minimum protocol unconfirmed', (version, inherited, source) => {
        const config = inherited
          ? withGlobal(`    set ssl-min-proto-version ${version}\n`, fazReliable(''))
          : fazReliable(`\n    set ssl-min-proto-version ${version}`);
        const failures = failuresOf(LogTransportEncrypted, config);
        expect(failures).toMatchObject([{ level: 'info', nodeId: 'config log fortianalyzer setting' }]);
        expect(failures[0]?.message).toContain(source);
      });

      test('an explicit documented minimum overrides an unknown global value', () => {
        const config = withGlobal('    set ssl-min-proto-version TLSv1.1\n', fazReliable('\n    set ssl-min-proto-version TLSv1-2'));
        expect(failuresOf(LogTransportEncrypted, config)).toEqual([]);
      });

      test('an independently established transport problem remains a warning', () => {
        const config = fazReliable('\n    set ssl-min-proto-version TLSv1.1\n    set certificate-verification disable');
        const failures = failuresOf(LogTransportEncrypted, config);
        expect(failures).toMatchObject([{ level: 'warning' }]);
        expect(failures[0]?.message).toContain('does not verify');
        expect(failures[0]?.message).not.toContain('unrecognized value');
      });

      test('a destination at default follows a global ssl-min-proto-version below TLS 1.2', () => {
        for (const own of ['', '\n    set ssl-min-proto-version default']) {
          const failures = failuresOf(LogTransportEncrypted, withGlobal('    set ssl-min-proto-version TLSv1-1\n', fazReliable(own)));
          expect(failures).toMatchObject([{ level: 'warning', nodeId: 'config log fortianalyzer setting' }]);
          expect(failures[0]?.message).toContain('follows ssl-min-proto-version TLSv1-1 in config system global');
          expect(failures[0]?.message).toContain(own === '' ? 'ssl-min-proto-version is not set, and its default' : 'ssl-min-proto-version default follows');
        }
        const syslog = `config log syslogd setting\n    set status enable\n    set mode reliable\n    set enc-algorithm high\nend\n`;
        expect(failuresOf(LogTransportEncrypted, withGlobal('    set ssl-min-proto-version SSLv3\n', syslog))).toMatchObject([{ level: 'warning' }]);
      });

      test('an explicit TLSv1-2 on the destination overrides a weak global value', () => {
        const config = withGlobal('    set ssl-min-proto-version TLSv1\n', fazReliable('\n    set ssl-min-proto-version TLSv1-2'));
        expect(failuresOf(LogTransportEncrypted, config)).toEqual([]);
      });

      test('a global TLSv1-2, or a global line set back with unset, is not reported', () => {
        for (const setting of ['    set ssl-min-proto-version TLSv1-2\n', '    set ssl-min-proto-version TLSv1\n    unset ssl-min-proto-version\n']) {
          expect(failuresOf(LogTransportEncrypted, withGlobal(setting, fazReliable('')))).toEqual([]);
        }
      });

      test('the global value is read under config global in a VDOM layout', () => {
        const config = `config global\nconfig system global\n    set ssl-min-proto-version TLSv1-1\nend\nend\nconfig vdom\nedit root\n${fazReliable('').replace('setting', 'override-setting')}next\nend\n`;
        const failures = failuresOf(LogTransportEncrypted, config);
        expect(failures).toMatchObject([{ level: 'warning', nodeId: 'config log fortianalyzer override-setting' }]);
        expect(failures[0]?.message).toContain('in config system global');
      });

      test('syslog over UDP keeps its single without-TLS finding; the TLS version is not added', () => {
        const config = withGlobal('    set ssl-min-proto-version TLSv1\n', `config log syslogd setting\n    set status enable\n    set enc-algorithm high\nend\n`);
        const failures = failuresOf(LogTransportEncrypted, config);
        expect(failures).toHaveLength(1);
        expect(failures[0]?.message).toContain('without TLS');
        expect(failures[0]?.message).not.toContain('below TLS 1.2');
      });

      test('FortiAnalyzer names every problem in one finding, and the fix names each setting', () => {
        const failures = failuresOf(LogTransportEncrypted, faz('config log fortianalyzer setting', '\n    set enc-algorithm low\n    set certificate-verification disable\n    set ssl-min-proto-version TLSv1-1'));
        expect(failures).toHaveLength(1);
        const message = failures[0]?.message ?? '';
        expect(message).toContain('does not use reliable logging');
        expect(message).toContain('low-strength ciphers (enc-algorithm low)');
        expect(message).toContain('certificate-verification disable');
        expect(message).toContain('(ssl-min-proto-version TLSv1-1)');
        expect(message).toContain('Set reliable enable and use enc-algorithm high or high-medium, with certificate-verification enable and ssl-min-proto-version TLSv1-2 or later.');
      });
    });

    describe('FortiCloud (config log fortiguard setting) and WebTrends', () => {
      test('FortiCloud is judged like FortiAnalyzer Cloud: low or off is a warning, otherwise an info (it had no result before)', () => {
        for (const [line, level, text] of [
          ['\n    set enc-algorithm low', 'warning', 'low-strength'],
          ['\n    set enc-algorithm disable', 'warning', 'turns SSL encryption off'],
          ['', 'info', 'enc-algorithm high, the FortiOS default'],
          ['\n    set enc-algorithm high-medium', 'info', 'could not confirm'],
        ] as const) {
          const failures = failuresOf(LogTransportEncrypted, faz('config log fortiguard setting', line));
          expect(failures).toMatchObject([{ level, nodeId: 'config log fortiguard setting' }]);
          expect(failures[0]?.message).toContain(text);
        }
        const info = failuresOf(LogTransportEncrypted, faz('config log fortiguard setting', ''));
        expect(info[0]?.message).toContain('FortiCloud has no reliable setting');
      });

      test('FortiCloud has no certificate-verification setting, so the line is not read there', () => {
        const failures = failuresOf(LogTransportEncrypted, faz('config log fortiguard setting', '\n    set certificate-verification disable'));
        expect(failures).toMatchObject([{ level: 'info' }]);
      });

      test('an enabled WebTrends destination is a warning that says it has no encryption setting (it had no result before)', () => {
        const failures = failuresOf(LogTransportEncrypted, `config log webtrends setting\n    set status enable\n    set server "192.0.2.80"\nend\n`);
        expect(failures).toMatchObject([{ level: 'warning', nodeId: 'config log webtrends setting', loc: { startLine: 0 } }]);
        expect(failures[0]?.message).toContain('no encryption setting (only status and server)');
      });

      test('FortiCloud and WebTrends that are not enabled pass', () => {
        for (const block of ['config log fortiguard setting', 'config log webtrends setting']) {
          for (const status of ['', '\n    set status disable']) {
            expect(runRule(LogTransportEncrypted, `${block}${status}\n    set server "192.0.2.80"\nend\n`)).toMatchObject([{ passed: true, level: 'info' }]);
          }
        }
      });

      test('their filter blocks give no result', () => {
        for (const block of ['config log fortiguard filter', 'config log fortianalyzer-cloud filter', 'config log webtrends filter']) {
          expect(runRule(LogTransportEncrypted, `${block}\n    set status enable\nend\n`)).toEqual([]);
        }
      });
    });

    describe('the VDOM override blocks of FortiAnalyzer Cloud and FortiCloud', () => {
      const vdom = (body: string) => `config vdom\nedit root\n${body}next\nend\n`;
      const fazCloud = 'config log fortianalyzer-cloud override-setting\n    set status enable\nend\n';
      const fortiCloud = (override: string) => `config log fortiguard override-setting\n${override}    set status enable\nend\n`;

      test('an enabled FortiAnalyzer Cloud override block that faz-override puts in use is an info (it had no result before)', () => {
        const results = runRule(LogTransportEncrypted, vdom(`config log setting\n    set faz-override enable\nend\n${fazCloud}`));
        expect(results).toMatchObject([{ passed: false, level: 'info', nodeId: 'config log fortianalyzer-cloud override-setting' }]);
        expect(results[0]?.message).toContain('in VDOM "root" is enabled and in use (faz-override is enabled in "config log setting")');
        expect(results[0]?.message).toContain('gives this override block no encryption setting, so the rule could not confirm that the FortiAnalyzer Cloud logs it sends are encrypted in transit');
      });

      test('an enabled FortiCloud override block with override enable is an info (it had no result before)', () => {
        const results = runRule(LogTransportEncrypted, vdom(fortiCloud('    set override enable\n')));
        expect(results).toMatchObject([{ passed: false, level: 'info', nodeId: 'config log fortiguard override-setting' }]);
        expect(results[0]?.message).toContain('in use (config log fortiguard override-setting has override enable)');
        expect(results[0]?.message).toContain('the FortiCloud logs it sends');
      });

      test('an inherited low enc-algorithm in the global block does not make the override block a warning', () => {
        const config = `config global\nconfig log fortiguard setting\n    set status enable\n    set enc-algorithm low\nend\nend\n${vdom(fortiCloud('    set override enable\n'))}`;
        const override = runRule(LogTransportEncrypted, config).filter((r) => r.nodeId === 'config log fortiguard override-setting');
        expect(override).toMatchObject([{ passed: false, level: 'info' }]);
      });

      test('an enabled override block the VDOM does not use passes, naming the switch that is off', () => {
        const unusedFaz = runRule(LogTransportEncrypted, vdom(fazCloud));
        expect(unusedFaz).toMatchObject([{ passed: true, level: 'info' }]);
        expect(unusedFaz[0]?.message).toContain('is not used, because faz-override is not enabled in "config log setting" (default disable)');
        const unusedCloud = runRule(LogTransportEncrypted, vdom(fortiCloud('    set override disable\n')));
        expect(unusedCloud).toMatchObject([{ passed: true, level: 'info' }]);
        expect(unusedCloud[0]?.message).toContain('is not used, because its override setting is not enabled');
      });

      test('an override block that is not enabled passes', () => {
        for (const block of ['config log fortianalyzer-cloud override-setting', 'config log fortiguard override-setting']) {
          expect(runRule(LogTransportEncrypted, vdom(`config log setting\n    set faz-override enable\nend\n${block}\n    set override enable\n    set status disable\nend\n`))).toMatchObject([
            { passed: true, level: 'info' },
          ]);
        }
      });
    });
  });

  describe('FGT-LOG-003: event logging is enabled', () => {
    const memoryOn = `config log memory setting\n    set status enable\nend\nconfig log memory filter\n    set severity information\nend\n`;
    const localOff = `config log memory setting\n    set status disable\nend\nconfig log disk setting\n    set status disable\nend\n`;

    test('an absent eventfilter passes at config system global (defaults enable), naming the log device found on', () => {
      const results = runRule(EventLoggingEnabled, `${global}${memoryOn}`);
      expect(results).toMatchObject([{ passed: true, nodeId: 'config system global' }]);
      expect(results[0]?.message).toContain('FortiOS defaults');
      expect(results[0]?.message).toContain('config log memory setting has status enable');
    });

    test('a fragment without config system global gives no result, log devices included', () => {
      expect(runRule(EventLoggingEnabled, `config log syslogd setting\n    set status enable\nend\n`)).toEqual([]);
      expect(runRule(EventLoggingEnabled, localOff)).toEqual([]);
    });

    test.each([
      ['set event disable', 'event logging (event)'],
      ['set system disable', 'system event logging (system)'],
      ['set user DISABLE', 'user authentication event logging (user)'],
    ])('%s is a warning at the block', (line, label) => {
      const failures = failuresOf(EventLoggingEnabled, `${global}${memoryOn}config log eventfilter\n    ${line}\nend\n`);
      expect(failures).toMatchObject([{ level: 'warning', nodeId: 'config log eventfilter' }]);
      expect(failures[0]?.message).toContain(label);
    });

    test('several switches off give one finding; unset restores the default', () => {
      const failures = failuresOf(EventLoggingEnabled, `config log eventfilter\n    set system disable\n    set user disable\nend\n`);
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).toContain('system event logging');
      expect(failures[0]?.message).toContain('user authentication event logging');
      expect(failuresOf(EventLoggingEnabled, `config log eventfilter\n    set user disable\n    unset user\nend\n`)).toEqual([]);
    });

    test('other event categories are not required', () => {
      const results = runRule(EventLoggingEnabled, `config log eventfilter\n    set vpn disable\n    set wan-opt disable\nend\n`);
      expect(results).toMatchObject([{ passed: true }]);
    });

    test('in a VDOM layout the VDOM eventfilter is judged, and global judges the log devices', () => {
      const results = runRule(EventLoggingEnabled, inVdom(`config log eventfilter\n    set event disable\nend\n${memoryOn}`));
      expect(results.filter((r) => !r.passed)).toMatchObject([{ nodeId: 'config log eventfilter' }]);
      expect(results.filter((r) => r.passed)).toMatchObject([{ nodeId: 'config system global' }]);
      expect(results.find((r) => r.passed)?.message).toMatch(/^A log device keeps records/);
    });

    describe('log devices', () => {
      // Trimmed from a published FortiOS 6.2 sample configuration: every log device off.
      const allOff = `config system global
    set admintimeout 30
    set hostname "fortigate-01"
end
config log memory setting
    set status disable
end
config log disk setting
    set status disable
end
config log null-device setting
    set status disable
end
config log setting
    set fwpolicy-implicit-log enable
    set local-in-allow enable
end
`;

      /** The config log setting switch that puts an override-setting block in use; nothing for a global block. */
      const overrideOn = (block: string) => {
        if (!block.endsWith('override-setting')) return '';
        return `config log setting\n    set ${block.includes('fortianalyzer') ? 'faz' : 'syslog'}-override enable\nend\n`;
      };

      test('memory, disk and null device off with no remote destination is one warning at the memory block', () => {
        const failures = failuresOf(EventLoggingEnabled, allOff);
        expect(failures).toMatchObject([{ level: 'warning', nodeId: 'config log memory setting', loc: { startLine: 4 } }]);
        expect(failures[0]?.message).toMatch(/^No log device keeps records/);
        expect(failures[0]?.absent).toBeUndefined();
      });

      test('the null device does not count as a log device', () => {
        const config = allOff.replace(/(config log null-device setting\r?\n {4}set status) disable/, '$1 enable');
        expect(config).not.toBe(allOff);
        expect(failuresOf(EventLoggingEnabled, config)).toMatchObject([{ level: 'warning' }]);
      });

      test.each([
        ['config log disk setting', 'config log disk setting\n    set status enable\nend\n'],
        ['config log syslogd setting', 'config log syslogd setting\n    set status enable\n    set server "192.0.2.50"\nend\n'],
        ['config log syslogd3 override-setting', 'config log setting\n    set syslog-override enable\nend\nconfig log syslogd3 override-setting\n    set status enable\n    set server "syslog.example.com"\nend\n'],
        ['config log fortianalyzer2 setting', 'config log fortianalyzer2 setting\n    set status enable\n    set server "192.0.2.51"\nend\n'],
        ['config log fortianalyzer-cloud setting', 'config log fortianalyzer-cloud setting\n    set status enable\nend\n'],
        ['config log fortiguard setting', 'config log fortiguard setting\n    set status enable\nend\n'],
        ['config log webtrends setting', 'config log webtrends setting\n    set status enable\n    set server "192.0.2.52"\nend\n'],
      ])('%s with status enable (and a server where it needs one) keeps records', (block, text) => {
        const results = runRule(EventLoggingEnabled, `${allOff}${text}`);
        expect(results.filter((r) => !r.passed)).toEqual([]);
        expect(results.find((r) => r.passed)?.message).toContain(`${block} has status enable`);
      });

      test.each([
        ['config log syslogd setting', ''],
        ['config log syslogd4 override-setting', '\n    set server ""'],
        ['config log fortianalyzer setting', '\n    set server "192.0.2.51"\n    unset server'],
        ['config log fortianalyzer3 override-setting', ''],
        ['config log webtrends setting', ''],
      ])('%s enabled with no server keeps nothing, and the warning names it (it counted before)', (block, server) => {
        const failures = failuresOf(EventLoggingEnabled, `${allOff}${overrideOn(block)}${block}\n    set status enable${server}\nend\n`);
        expect(failures).toMatchObject([{ level: 'warning', nodeId: 'config log memory setting' }]);
        expect(failures[0]?.message).toContain(`${block} has status enable but no server (server has no default)`);
      });

      test.each([
        ['config log syslogd setting', '0.0.0.0', '0.0.0.0'],
        ['config log fortianalyzer setting', '"0.0.0.0"', '0.0.0.0'],
        ['config log syslogd2 override-setting', '"::"', '::'],
        ['config log webtrends setting', '::', '::'],
        ['config log fortianalyzer2 override-setting', '0:0:0:0:0:0:0:0', '0:0:0:0:0:0:0:0'],
      ])('%s with server %s (the unspecified address) keeps nothing, and the warning names it (it counted before)', (block, written, server) => {
        const failures = failuresOf(EventLoggingEnabled, `${allOff}${overrideOn(block)}${block}\n    set status enable\n    set server ${written}\nend\n`);
        expect(failures).toMatchObject([{ level: 'warning', nodeId: 'config log memory setting' }]);
        expect(failures[0]?.message).toContain(`${block} has status enable but server ${server}, the unspecified address, which names no host`);
      });

      test.each(['10.0.0.0', '::1', '0.0.0.10'])('a server of %s counts', (server) => {
        const config = `${allOff}config log syslogd setting\n    set status enable\n    set server "${server}"\nend\n`;
        expect(failuresOf(EventLoggingEnabled, config)).toEqual([]);
      });

      test('destinations with no server and with the unspecified address are named with their reasons', () => {
        const config = `${allOff}config log syslogd setting\n    set status enable\nend\nconfig log syslogd2 setting\n    set status enable\n    set server 0.0.0.0\nend\n`;
        const failures = failuresOf(EventLoggingEnabled, config);
        expect(failures).toMatchObject([{ level: 'warning' }]);
        expect(failures[0]?.message).toContain('config log syslogd setting has status enable but no server (server has no default); config log syslogd2 setting has status enable but server 0.0.0.0, the unspecified address, which names no host');
      });

      test('an enabled destination without a server does not hide one with a server; two without are both named', () => {
        const withServer = 'config log syslogd2 setting\n    set status enable\n    set server "192.0.2.50"\nend\n';
        const without = 'config log syslogd setting\n    set status enable\nend\nconfig log fortianalyzer setting\n    set status enable\nend\n';
        expect(failuresOf(EventLoggingEnabled, `${allOff}${without}${withServer}`)).toEqual([]);
        const failures = failuresOf(EventLoggingEnabled, `${global}${without}`);
        expect(failures).toMatchObject([{ level: 'info', absent: true }]);
        expect(failures[0]?.message).toContain('config log syslogd setting, config log fortianalyzer setting have status enable but no server');
      });

      test('a remote destination with status disable keeps nothing', () => {
        const failures = failuresOf(EventLoggingEnabled, `${allOff}config log syslogd setting\n    set status disable\nend\n`);
        expect(failures).toMatchObject([{ level: 'warning' }]);
      });

      test('an absent disk block (model-dependent default) is an info at config system global', () => {
        const config = `${global}config log memory setting\n    set status disable\nend\n`;
        const failures = failuresOf(EventLoggingEnabled, config);
        expect(failures).toMatchObject([{ level: 'info', nodeId: 'config system global', absent: true }]);
        expect(failures[0]?.message).toMatch(/^Could not confirm that a log device keeps records/);
        expect(failures[0]?.message).toContain('config log disk setting is not in the configuration');
        expect(failures[0]?.message).toContain('differs between FortiGate models');
      });

      test('a memory block whose status is unset is an info at that block', () => {
        const config = `${global}config log memory setting\n    set status enable\n    unset status\nend\nconfig log disk setting\n    set status disable\nend\n`;
        const failures = failuresOf(EventLoggingEnabled, config);
        expect(failures).toMatchObject([{ level: 'info', nodeId: 'config log memory setting', loc: { startLine: 3 } }]);
        expect(failures[0]?.absent).toBeUndefined();
        expect(failures[0]?.message).toContain('config log memory setting does not set status');
      });

      test('with neither block, one info names both', () => {
        const failures = failuresOf(EventLoggingEnabled, global);
        expect(failures).toMatchObject([{ level: 'info', absent: true }]);
        expect(failures[0]?.message).toContain('config log memory setting is not in the configuration and config log disk setting is not in the configuration');
      });

      test('judges each VDOM: a VDOM with its own destination passes, one without is reported by name', () => {
        const config = `config global
${global}${localOff}end
config vdom
edit root
config log setting
    set syslog-override enable
end
config log syslogd override-setting
    set status enable
    set server "192.0.2.50"
end
next
edit dmz
config log eventfilter
    set event enable
end
next
end
`;
        const failures = failuresOf(EventLoggingEnabled, config);
        expect(failures).toMatchObject([{ level: 'warning', nodeId: 'config log memory setting' }]);
        expect(failures[0]?.message).toMatch(/^In VDOM "dmz", no log device keeps records/);
      });

      test('a VDOM sees a device turned on in the global section', () => {
        const config = `config global\n${global}${localOff}config log syslogd setting\n    set status enable\n    set server "192.0.2.50"\nend\nend\nconfig vdom\nedit root\nnext\nedit dmz\nnext\nend\n`;
        expect(failuresOf(EventLoggingEnabled, config)).toEqual([]);
      });

      describe('VDOM override switches (faz-override, syslog-override, override)', () => {
        const fazGlobal = 'config log fortianalyzer setting\n    set status enable\n    set server "192.0.2.51"\nend\n';
        const vdoms = (globalBody: string, root: string, dmz = '') =>
          `config global\n${global}${localOff}${globalBody}end\nconfig vdom\nedit root\n${root}next\nedit dmz\n${dmz}next\nend\n`;
        const logSetting = (line: string) => `config log setting\n    ${line}\nend\n`;

        test('a VDOM whose faz-override is on does not count the global FortiAnalyzer (it did before)', () => {
          const dmz = `${logSetting('set faz-override enable')}config log fortianalyzer override-setting\n    set status disable\nend\n`;
          const failures = failuresOf(EventLoggingEnabled, vdoms(fazGlobal, '', dmz));
          expect(failures).toMatchObject([{ level: 'warning', nodeId: 'config log memory setting' }]);
          expect(failures[0]?.message).toMatch(/^In VDOM "dmz", no log device keeps records/);
          expect(failures[0]?.message).toContain('config log fortianalyzer setting has status enable but does not apply, because faz-override is enabled in "config log setting", which sends these logs to the override-setting blocks instead');
        });

        test('with faz-override on, the VDOM counts its own enabled override block', () => {
          const dmz = `${logSetting('set faz-override enable')}config log fortianalyzer2 override-setting\n    set status enable\n    set server "198.51.100.7"\nend\n`;
          const results = runRule(EventLoggingEnabled, vdoms('', '', dmz));
          expect(results.filter((r) => !r.passed)).toMatchObject([{ message: expect.stringMatching(/^In VDOM "root", no log device/) }]);
        });

        test('an enabled override block is not used while its switch is off (it counted before)', () => {
          const root = 'config log syslogd override-setting\n    set status enable\n    set server "192.0.2.50"\nend\n';
          const failures = failuresOf(EventLoggingEnabled, vdoms('', root));
          expect(failures[0]?.message).toMatch(/^In VDOM "root", no log device keeps records/);
          expect(failures[0]?.message).toContain('config log syslogd override-setting has status enable but is not used, because syslog-override is not enabled in "config log setting" (default disable)');
          // syslog-override disable written out, or set and then unset, is the same
          for (const line of ['set syslog-override disable', 'set syslog-override enable\n    unset syslog-override']) {
            expect(failuresOf(EventLoggingEnabled, vdoms('', `${logSetting(line)}${root}`))[0]?.message).toContain('is not used, because syslog-override');
          }
        });

        test('each switch covers its own destinations: syslog-override leaves the global FortiAnalyzer in use', () => {
          const dmz = logSetting('set syslog-override enable');
          expect(failuresOf(EventLoggingEnabled, vdoms(fazGlobal, '', dmz))).toEqual([]);
        });

        test('faz-override also takes FortiAnalyzer Cloud to the VDOM override block', () => {
          const cloud = 'config log fortianalyzer-cloud setting\n    set status enable\nend\n';
          const off = failuresOf(EventLoggingEnabled, vdoms(cloud, '', logSetting('set faz-override enable')));
          expect(off[0]?.message).toContain('config log fortianalyzer-cloud setting has status enable but does not apply, because faz-override is enabled');
          const own = `${logSetting('set faz-override enable')}config log fortianalyzer-cloud override-setting\n    set status enable\nend\n`;
          expect(failuresOf(EventLoggingEnabled, vdoms(cloud, own, own))).toEqual([]);
        });

        test('FortiCloud follows the override setting of its own override block', () => {
          const forticloud = 'config log fortiguard setting\n    set status enable\nend\n';
          const replaced = failuresOf(EventLoggingEnabled, vdoms(forticloud, '', 'config log fortiguard override-setting\n    set override enable\n    set status disable\nend\n'));
          expect(replaced[0]?.message).toContain('config log fortiguard setting has status enable but does not apply, because config log fortiguard override-setting has override enable');
          const unused = failuresOf(EventLoggingEnabled, vdoms('', 'config log fortiguard override-setting\n    set status enable\nend\n'));
          expect(unused[0]?.message).toContain('config log fortiguard override-setting has status enable but is not used, because its override setting is not enabled (default disable)');
          expect(unused[0]?.message).toMatch(/^In VDOM "root"/);
        });

        test('the 6.0 form, override enable in the FortiAnalyzer override block, puts it in use', () => {
          const own = 'config log fortianalyzer override-setting\n    set override enable\n    set status enable\n    set server "198.51.100.7"\nend\n';
          expect(failuresOf(EventLoggingEnabled, vdoms('', own, own))).toEqual([]);
        });

        test('without VDOMs, the root config log setting decides', () => {
          const config = `${allOff}config log setting\n    set faz-override enable\nend\n${fazGlobal}`;
          expect(failuresOf(EventLoggingEnabled, config)[0]?.message).toContain('config log fortianalyzer setting has status enable but does not apply');
          expect(failuresOf(EventLoggingEnabled, `${config}config log fortianalyzer override-setting\n    set status enable\n    set server "198.51.100.7"\nend\n`)).toEqual([]);
        });
      });

      describe('log filters', () => {
        const memoryFilter = (severity: string) => `config log memory filter\n    set severity ${severity}\nend\n`;
        const memoryEnabled = (rest: string) => `${global}config log memory setting\n    set status enable\nend\nconfig log disk setting\n    set status disable\nend\n${rest}`;

        test.each(['emergency', 'alert', 'critical', 'error', 'WARNING', 'notification'])(
          'memory logging with filter severity %s keeps no information-level events: a warning (it passed before)',
          (severity) => {
            const failures = failuresOf(EventLoggingEnabled, memoryEnabled(memoryFilter(severity)));
            expect(failures).toMatchObject([{ level: 'warning', nodeId: 'config log memory setting' }]);
            expect(failures[0]?.message).toContain(`memory logging drops information-level events (config log memory filter severity ${severity.toLowerCase()} keeps only that severity and above), disk logging is off (status disable), and no remote`);
            expect(failures[0]?.message).toContain('with a filter severity of information or debug');
          }
        );

        test.each([
          ['information', memoryFilter('information')],
          ['debug', memoryFilter('debug')],
        ])('memory logging with %s keeps records', (_case, filter) => {
          expect(failuresOf(EventLoggingEnabled, memoryEnabled(filter))).toEqual([]);
        });

        const freeStyle = (category: string, lastCommand = '') => `    config free-style
        edit 1
            set category ${category}
            set filter "logid 32001"
            set filter-type exclude
${lastCommand}        next
    end
`;
        const filterOn = (block: string, severity: string, settings: string) =>
          `config log ${block}\n    set severity ${severity}\n${settings}end\n`;

        test('an unrecognized severity does not establish event retention', () => {
          const failures = failuresOf(EventLoggingEnabled, memoryEnabled(memoryFilter('verbose')));
          expect(failures).toMatchObject([{ level: 'info', nodeId: 'config log memory filter' }]);
          expect(failures[0]?.message).toContain('sets an unrecognized severity');
        });

        test('a free-style event exclusion leaves retention unconfirmed on the only enabled device', () => {
          const excluded = filterOn('memory filter', 'information', freeStyle('event'));
          const failures = failuresOf(EventLoggingEnabled, memoryEnabled(excluded));
          expect(failures).toMatchObject([{ level: 'info', nodeId: 'edit 1' }]);
          expect(failures[0]?.message).toContain('has a free-style filter (exclude) that may affect event logging');
          expect(failures[0]?.message).not.toContain('32001');

          const withDisk = memoryEnabled(excluded).replace('set status disable', 'set status enable');
          expect(failuresOf(EventLoggingEnabled, withDisk)).toEqual([]);
        });

        test('a reopened free-style entry clears only its own filter expression', () => {
          const reopen = (id: number) => memoryEnabled(
            filterOn('memory filter', 'information', freeStyle('event')) +
            filterOn('memory filter', 'information', `    config free-style
        edit ${id}
            unset filter
        next
    end
`));
          expect(failuresOf(EventLoggingEnabled, reopen(1))).toEqual([]);
          expect(failuresOf(EventLoggingEnabled, reopen(2))).toMatchObject([{ level: 'info', nodeId: 'edit 1' }]);
        });

        test('traffic-only and cleared free-style filters leave the severity verdict in effect', () => {
          for (const settings of [freeStyle('traffic'), freeStyle('event', '            unset filter\n')]) {
            expect(failuresOf(EventLoggingEnabled, memoryEnabled(filterOn('memory filter', 'information', settings)))).toEqual([]);
          }
          const failures = failuresOf(EventLoggingEnabled, memoryEnabled(filterOn('memory filter', 'warning', freeStyle('event'))));
          expect(failures).toMatchObject([{ level: 'warning', message: expect.stringContaining('drops information-level events') }]);
        });

        test('legacy filter expressions leave remote event retention unconfirmed until unset', () => {
          const syslog = 'config log syslogd setting\n    set status enable\n    set server "192.0.2.50"\nend\n';
          const expression = '    set filter "event-level(information)"\n    set filter-type exclude\n';
          const config = (lastCommand: string) => allOff + syslog + filterOn('syslogd filter', 'information', expression + lastCommand);
          const failures = failuresOf(EventLoggingEnabled, config(''));
          expect(failures).toMatchObject([{ level: 'info', nodeId: 'config log syslogd filter' }]);
          expect(failures[0]?.message).toContain('has a legacy filter expression that may affect event logging');
          expect(failuresOf(EventLoggingEnabled, config('    unset filter\n'))).toEqual([]);
        });

        describe('memory filter with no severity line (documents disagree from FortiOS 7.0)', () => {
          // The CLI gives the engine the file's text, which holds the header; parse alone does not.
          const scanned = (config: string) =>
            new RuleEngine()
              .run(ConfigDocument.from({ roots: parseFortigate(config), text: config, vendor: FortinetFortiGateSchema }), [EventLoggingEnabled])
              .filter((r) => r.ruleId === EventLoggingEnabled.id && !r.passed);
          const header = (release: string) => `#config-version=FGT60F-${release}-FW-build1639-240313:opmode=0:vdom=0:user=admin\n`;
          const disputed = 'config log memory filter sets no severity, and Fortinet\'s documents disagree on its default from FortiOS 7.0';

          test('memory as the only device on a 7.2 header is an info at the memory block that names severity information', () => {
            const failures = scanned(`${header('7.2.8')}${memoryEnabled('')}`);
            expect(failures).toMatchObject([{ level: 'info', nodeId: 'config log memory setting' }]);
            expect(failures[0]?.message).toContain(`config log memory setting has status enable, but ${disputed}`);
            expect(failures[0]?.message).toContain('a Fortinet technical tip says memory logging keeps only warning and above');
            expect(failures[0]?.message).toContain('this configuration is FortiOS 7.2.8');
            expect(failures[0]?.message).toContain('set "severity information"');
            expect(failures[0]?.message).not.toContain('differs between FortiGate models');
          });

          test.each([
            ['no header', ''],
            ['a 7.0.0 header', '7.0.0'],
            ['an 8.0 header', '8.0.1'],
          ])('with %s it is an info too', (_case, release) => {
            const failures = scanned(`${release ? header(release) : ''}${memoryEnabled('')}`);
            expect(failures).toMatchObject([{ level: 'info', nodeId: 'config log memory setting' }]);
            expect(failures[0]?.message).toContain(disputed);
          });

          test.each([
            ['a 6.4 header', header('6.4.15'), ''],
            ['the older 6.2 header form', '#config-version=FortiGate-VM64 v6.2.3,build1066,191218 (GA):opmode=1:vdom=0:user=demo\n', ''],
            ['severity information on a 7.2 header', header('7.2.8'), memoryFilter('information')],
            ['severity debug on a 7.2 header', header('7.2.8'), memoryFilter('debug')],
          ])('with %s, memory logging keeps records', (_case, head, filter) => {
            expect(scanned(`${head}${memoryEnabled(filter)}`)).toEqual([]);
          });

          test.each([
            ['disk logging', `${header('7.2.8')}${global}config log memory setting\n    set status enable\nend\nconfig log disk setting\n    set status enable\nend\n`],
            ['a syslog server', `${header('7.2.8')}${memoryEnabled('config log syslogd setting\n    set status enable\n    set server "192.0.2.50"\nend\n')}`],
          ])('with %s also keeping records it passes', (_case, config) => {
            expect(scanned(config)).toEqual([]);
          });

          test.each([
            ['severity set and then unset', 'config log memory filter\n    set severity emergency\n    unset severity\nend\n'],
            ['a filter of another destination only', 'config log disk filter\n    set severity emergency\nend\n'],
          ])('%s leaves the memory severity unset: pass on 6.4, info on 7.2', (_case, filter) => {
            expect(scanned(`${header('6.4.15')}${memoryEnabled(filter)}`)).toEqual([]);
            expect(scanned(`${header('7.2.8')}${memoryEnabled(filter)}`)).toMatchObject([{ level: 'info' }]);
          });

          test('beside a disk block that does not set status, both are named in one info', () => {
            const config = `${header('7.2.8')}${global}config log memory setting\n    set status enable\nend\nconfig log disk setting\n    set max-log-file-size 100\nend\n`;
            const failures = scanned(config);
            expect(failures).toMatchObject([{ level: 'info' }]);
            expect(failures[0]?.message).toContain(`${disputed}`);
            expect(failures[0]?.message).toContain('config log disk setting does not set status');
            expect(failures[0]?.message).toContain('differs between FortiGate models');
          });

          test('memory logging that is off is not disputed: memory and disk off stays a warning', () => {
            const config = `${header('7.2.8')}${global}config log memory setting\n    set status disable\nend\nconfig log disk setting\n    set status disable\nend\n`;
            expect(scanned(config)).toMatchObject([{ level: 'warning' }]);
          });
        });

        test('a filtered memory device whose status is unset is a warning, not an info', () => {
          const config = `${global}config log memory setting\n    unset status\nend\nconfig log disk setting\n    set status disable\nend\n${memoryFilter('alert')}`;
          expect(failuresOf(EventLoggingEnabled, config)).toMatchObject([{ level: 'warning', nodeId: 'config log memory setting' }]);
        });

        test('a filtered memory device beside an absent disk block is named in the info', () => {
          const failures = failuresOf(EventLoggingEnabled, `${global}${memoryFilter('emergency')}`);
          expect(failures).toMatchObject([{ level: 'info', absent: true }]);
          expect(failures[0]?.message).toContain('config log disk setting is not in the configuration');
          expect(failures[0]?.message).toContain('models; memory logging drops information-level events (config log memory filter severity emergency keeps only that severity and above), and no remote');
        });

        test('a remote destination whose filter is above information keeps nothing, and the warning names the filter', () => {
          const config = `${allOff}config log fortianalyzer setting\n    set status enable\n    set server "192.0.2.51"\nend\nconfig log fortianalyzer filter\n    set severity critical\nend\n`;
          const failures = failuresOf(EventLoggingEnabled, config);
          expect(failures).toMatchObject([{ level: 'warning' }]);
          expect(failures[0]?.message).toContain('config log fortianalyzer setting has status enable but its filter keeps only messages of severity critical and above (config log fortianalyzer filter severity critical), so it drops information-level events');
        });

        test('each destination has its own filter: a syslogd2 filter leaves syslogd in use', () => {
          const config = `${allOff}config log syslogd setting\n    set status enable\n    set server "192.0.2.50"\nend\nconfig log syslogd2 filter\n    set severity emergency\nend\n`;
          expect(failuresOf(EventLoggingEnabled, config)).toEqual([]);
        });

        test('an override block is judged by its override-filter', () => {
          const body = (severity: string) => `config log setting\n    set faz-override enable\nend\nconfig log fortianalyzer override-setting\n    set status enable\n    set server "198.51.100.7"\nend\nconfig log fortianalyzer override-filter\n    set severity ${severity}\nend\n`;
          const config = (severity: string) => `config global\n${global}${localOff}end\nconfig vdom\nedit root\n${body(severity)}next\nend\n`;
          expect(failuresOf(EventLoggingEnabled, config('information'))).toEqual([]);
          expect(failuresOf(EventLoggingEnabled, config('alert'))[0]?.message).toContain('(config log fortianalyzer override-filter severity alert)');
        });

        test("a VDOM's own memory filter comes before the one outside config vdom", () => {
          const config = `config global\n${global}${memoryFilter('information')}end\nconfig vdom\nedit root\nconfig log memory setting\n    set status enable\nend\nconfig log disk setting\n    set status disable\nend\n${memoryFilter('emergency')}next\nedit dmz\nconfig log memory setting\n    set status enable\nend\nnext\nend\n`;
          const failures = failuresOf(EventLoggingEnabled, config);
          expect(failures).toHaveLength(1);
          expect(failures[0]?.message).toMatch(/^In VDOM "root", no log device keeps records/);
        });
      });
    });
  });

  describe('FGT-MGMT-011: SNMP communities do not use v1 or v2c', () => {
    const sysinfo = (status: string) => `config system snmp sysinfo\n    ${status}\nend\n`;
    const community = (settings: string) => `config system snmp community
    edit 1
        set name "x7-mon-ro"${settings}
    next
end
`;
    const allOff = '\n        set query-v1-status disable\n        set query-v2c-status disable\n        set trap-v1-status disable\n        set trap-v2c-status disable';

    test('an enabled agent and default switches: one warning at the entry, without the community string', () => {
      const failures = failuresOf(SnmpV1V2cDisabled, `${global}${sysinfo('set status enable')}${community('')}`);
      expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit 1' }]);
      expect(failures[0]?.message).toContain('query-v1-status, query-v2c-status, trap-v1-status, trap-v2c-status');
      expect(failures[0]?.message).not.toContain('x7-mon-ro');
    });

    test('a community with every v1/v2c switch off passes; a disabled community is skipped', () => {
      expect(runRule(SnmpV1V2cDisabled, `${sysinfo('set status enable')}${community(allOff)}`)).toMatchObject([{ passed: true }]);
      expect(failuresOf(SnmpV1V2cDisabled, `${sysinfo('set status enable')}${community('\n        set status disable')}`)).toEqual([]);
    });

    test('lists only the switches still on; unset restores the default', () => {
      const failures = failuresOf(SnmpV1V2cDisabled, `${sysinfo('set status enable')}${community(`${allOff}\n        unset trap-v2c-status`)}`);
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).toContain('(trap-v2c-status; unset switches default to enable)');
      expect(failuresOf(SnmpV1V2cDisabled, `${sysinfo('set status enable')}${community(allOff.replace(/disable/g, 'DISABLE'))}`)).toEqual([]);
    });

    test('with the agent off (explicit, or sysinfo absent from a full show) the finding is info', () => {
      for (const config of [`${global}${sysinfo('set status disable')}${community('')}`, `${global}${community('')}`, `${sysinfo('set contact-info "noc"')}${community('')}`]) {
        expect(failuresOf(SnmpV1V2cDisabled, config)).toMatchObject([{ level: 'info' }]);
      }
    });

    test('a fragment without sysinfo cannot tell the agent state: warning with a note', () => {
      const failures = failuresOf(SnmpV1V2cDisabled, community(''));
      expect(failures).toMatchObject([{ level: 'warning' }]);
      expect(failures[0]?.message).toContain('unknown');
    });

    test('one finding per community; the VDOM layout reads sysinfo under config global', () => {
      const body = `${sysinfo('set status enable')}config system snmp community
    edit 1
    next
    edit 2${allOff}
    next
    edit 3
        set query-v2c-status disable
    next
end
`;
      const vdom = `config global\n${global}${body}end\nconfig vdom\nedit root\nnext\nend\n`;
      const failures = failuresOf(SnmpV1V2cDisabled, vdom);
      expect(failures.map((f) => f.nodeId)).toEqual(['edit 1', 'edit 3']);
      expect(failures.every((f) => f.level === 'warning')).toBe(true);
    });

    test('an empty community block passes', () => {
      expect(runRule(SnmpV1V2cDisabled, `config system snmp community\nend\n`)).toMatchObject([{ passed: true }]);
    });

    test.each([
      ['traps only', '\n        set query-v1-status disable\n        set query-v2c-status disable', 'for traps,'],
      ['queries only', '\n        set trap-v1-status disable\n        set trap-v2c-status disable', 'for queries,'],
      ['queries and traps', '', 'for queries and traps,'],
    ])('the warning says what the community uses SNMPv1/v2c for: %s', (_case, settings, uses) => {
      const failures = failuresOf(SnmpV1V2cDisabled, `${sysinfo('set status enable')}${community(settings)}`);
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).toContain(`uses SNMPv1/v2c ${uses}`);
      expect(failures[0]?.message).not.toContain('accepts');
    });

    test('a traps-only community with the agent off is an info finding about traps', () => {
      const traps = '\n        set query-v1-status disable\n        set query-v2c-status disable\n        set trap-v1-status disable';
      const failures = failuresOf(SnmpV1V2cDisabled, `${global}${community(traps)}`);
      expect(failures).toMatchObject([{ level: 'info' }]);
      expect(failures[0]?.message).toContain('has SNMPv1/v2c traps enabled (trap-v2c-status; unset switches default to enable)');
      expect(failures[0]?.message).not.toContain('answer');
    });
  });

  describe('FGT-NET-004: zones block intra-zone traffic', () => {
    const zone = (settings: string) => `config system zone
    edit "inside"
        set interface "port1" "port2"${settings}
    next
end
`;

    test('an unset intrazone is the default deny', () => {
      expect(runRule(ZoneIntrazoneDeny, zone(''))).toMatchObject([{ passed: true }]);
    });

    test.each(['set intrazone allow', 'set intrazone "ALLOW"', 'set intrazone deny\n        set intrazone allow'])('%s is a warning at the zone', (line) => {
      expect(failuresOf(ZoneIntrazoneDeny, zone(`\n        ${line}`))).toMatchObject([{ level: 'warning', nodeId: 'edit "inside"', loc: { startLine: 1 } }]);
    });

    test.each(['set intrazone deny', 'set intrazone allow\n        unset intrazone'])('%s passes', (line) => {
      expect(failuresOf(ZoneIntrazoneDeny, zone(`\n        ${line}`))).toEqual([]);
    });

    test('a zone with fewer than two interfaces is info; append adds members', () => {
      const one = `config system zone\n    edit "z1"\n        set interface "port1"\n        set intrazone allow\n    next\nend\n`;
      expect(failuresOf(ZoneIntrazoneDeny, one)).toMatchObject([{ level: 'info' }]);
      expect(failuresOf(ZoneIntrazoneDeny, one.replace('set intrazone allow', 'append interface "port2"\n        set intrazone allow'))).toMatchObject([{ level: 'warning' }]);
    });

    test('judges zones inside a VDOM, one finding per zone', () => {
      const body = `config system zone
    edit "a"
        set interface "port1" "port2"
        set intrazone allow
    next
    edit "b"
        set interface "port3" "port4"
    next
    edit "c"
        set interface "port5" "port6"
        set intrazone allow
    next
end
`;
      expect(failuresOf(ZoneIntrazoneDeny, inVdom(body)).map((f) => f.nodeId)).toEqual(['edit "a"', 'edit "c"']);
    });

    test('an empty block passes; an absent block gives no result', () => {
      expect(runRule(ZoneIntrazoneDeny, `config system zone\nend\n`)).toMatchObject([{ passed: true }]);
      expect(runRule(ZoneIntrazoneDeny, global)).toEqual([]);
    });
  });
});

// ============================================================================
// Security Profile Rules Tests
// ============================================================================

describe('FortiGate Security Profile Rules', () => {
  describe('FGT-PROF-001: Antivirus Profile Required', () => {
    test('should warn when no AV profile is configured', () => {
      const config = `config antivirus profile
end`;
      const results = runRule(AntivirusProfileRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when AV profile is configured', () => {
      const config = `config antivirus profile
    edit "default"
        set scan-mode default
    next
end`;
      const results = runRule(AntivirusProfileRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('FGT-PROF-002: IPS Sensor Required', () => {
    test('should warn when no IPS sensor is configured', () => {
      const config = `config ips sensor
end`;
      const results = runRule(IpsSensorRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when IPS sensor is configured', () => {
      const config = `config ips sensor
    edit "default"
        set comment "Default IPS sensor"
    next
end`;
      const results = runRule(IpsSensorRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('FGT-PROF-004: Application List Required', () => {
    test('should pass when application list is configured', () => {
      const config = `config application list
    edit "default"
        set comment "Default application control"
    next
end`;
      const results = runRule(ApplicationListRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// All Rules Export Test
// ============================================================================

describe('FortiGate Rules Export', () => {
  test('should export all FortiGate rules', () => {
    expect(allFortinetRules.length).toBeGreaterThan(0);
    expect(allFortinetRules.every((r) => r.id.startsWith('FGT-'))).toBe(true);
  });

  test('should have unique rule IDs', () => {
    const ids = allFortinetRules.map((r) => r.id);
    const uniqueIds = new Set(ids);
    expect(uniqueIds.size).toBe(ids.length);
  });

  test('all rules should have required metadata', () => {
    for (const rule of allFortinetRules) {
      expect(rule.id).toBeDefined();
      expect(rule.selector).toBeDefined();
      expect(rule.metadata).toBeDefined();
      expect(rule.metadata.level).toBeDefined();
      expect(rule.metadata.obu).toBeDefined();
      expect(rule.metadata.owner).toBeDefined();
      expect(rule.check).toBeDefined();
    }
  });
});

// ============================================================================
// Ported rules
// A plain `show` omits default values, so an absent setting is judged by its
// FortiOS default.
// ============================================================================

const failuresOf = (rule: typeof HostnameRequired, config: string) =>
  runRule(rule, config).filter((r) => r.ruleId === rule.id && !r.passed);

describe('FortiGate ported rules (defaults from plain show)', () => {
  test('FGT-HARD-002: auto-install-config and auto-install-image default to disable', () => {
    // FortiOS 6.4-7.6 CLI reference: both default to disable, so plain `show` prints an enabled one.
    expect(failuresOf(UsbAutoInstallDisabled, `config system auto-install\nend`)).toEqual([]);
    expect(failuresOf(UsbAutoInstallDisabled, `config system auto-install\n    set auto-install-config disable\nend`)).toEqual([]);
    const failures = failuresOf(UsbAutoInstallDisabled, `config system auto-install\n    set auto-install-image enable\nend`);
    expect(failures).toHaveLength(1);
    expect(failures[0]?.message).toContain('auto-install-image');
    expect(failures[0]?.message).not.toContain('auto-install-config');
  });

  test('FGT-HARD-004: explicit enable is a warning; absent is an info hint (maintainer removed in 7.2.4)', () => {
    const absent = failuresOf(AdminMaintainerDisabled, `config system global\n    set hostname "fw"\nend`);
    expect(absent).toHaveLength(1);
    expect(absent[0]?.level).toBe('info');
    expect(absent[0]?.message).toContain('7.2.4');
    expect(failuresOf(AdminMaintainerDisabled, `config system global\n    set admin-maintainer enable\nend`)[0]?.level).toBe('warning');
    expect(failuresOf(AdminMaintainerDisabled, `config system global\n    set admin-maintainer disable\nend`)).toEqual([]);
  });

  test('a maintainer reset restores the version-dependent hint', () => {
    const result = failuresOf(AdminMaintainerDisabled, `config system global
    set admin-maintainer disable
    unset admin-maintainer
end`);
    expect(result).toMatchObject([{level: 'info', passed: false}]);
  });

  test.each([
    ['set two-factor email', 'unset two-factor'],
    ['set remote-auth enable', 'set remote-auth disable'],
    ['set two-factor fortitoken', 'set two-factor disable'],
  ])('MFA follows %s then %s', (first, last) => {
    expect(failuresOf(Admin2FARequired, `config system admin
    edit "ops"
        ${first}
        ${last}
    next
end`)).toMatchObject([{level: 'warning', loc: { startLine: 1 }}]);
  });

  test('FGT-HARD-006: private-data-encryption defaults to disable', () => {
    expect(failuresOf(PrivateDataEncryptionEnabled, `config system global\n    set hostname "fw"\nend`)).toHaveLength(1);
    expect(failuresOf(PrivateDataEncryptionEnabled, `config system global\n    set private-data-encryption enable\nend`)).toEqual([]);
  });

  test('FGT-MGMT-004: an enabled policy without minimum-length uses the default 8', () => {
    const config = `config system password-policy
    set status enable
    set min-lower-case-letter 1
    set min-upper-case-letter 1
    set min-non-alphanumeric 1
    set min-number 1
end`;
    const failures = failuresOf(PasswordPolicyEnabled, config);
    expect(failures).toHaveLength(1);
    expect(failures[0]?.message).toContain('8');
    expect(failuresOf(PasswordPolicyEnabled, config.replace('set status enable', 'set status enable\n    set minimum-length 12'))).toEqual([]);
  });

  describe('FGT-MGMT-004: password policy scope', () => {
    const enabledPolicy = (settings: string) => `config system password-policy
    set status enable
${settings}    set minimum-length 12
    set min-upper-case-letter 1
    set min-lower-case-letter 1
    set min-number 1
    set min-non-alphanumeric 1
end`;

    test.each([
      ['unset status', 'error'],
      ['set minimum-length 8', 'warning'],
      ['set minimum-length invalid', 'warning'],
      ['unset min-number', 'warning'],
      ['set apply-to ipsec-preshared-key', 'error'],
    ])('applies a final %s to the password policy', (command, level) => {
      const config = enabledPolicy('    set apply-to admin-password\n').replace(/end$/, `    ${command}\nend`);
      expect(failuresOf(PasswordPolicyEnabled, config)).toMatchObject([{ level }]);
    });

    test.each(['', '    set apply-to ipsec-preshared-key\n    unset apply-to\n'])(
      'appending an IPsec scope retains default administrator coverage after %s',
      (before) => {
        const config = enabledPolicy(before + '    append apply-to ipsec-preshared-key\n');
        expect(failuresOf(PasswordPolicyEnabled, config)).toEqual([]);
      },
    );

    test('reports when a strong policy applies only to IPsec pre-shared keys', () => {
      const config = enabledPolicy('    set apply-to ipsec-preshared-key\n');
      expect(runRule(PasswordPolicyEnabled, config)).toMatchObject([{
        ruleId: 'FGT-MGMT-004',
        passed: false,
        level: 'error',
        nodeId: 'config system password-policy',
        loc: { startLine: 0 },
      }]);
    });

    test.each(['', 'admin-password', 'ipsec-preshared-key admin-password'])(
      'passes policies with the default scope or administrator scope (%s)',
      (scope) => {
        const settings = scope ? `    set apply-to ${scope}\n` : '';
        expect(runRule(PasswordPolicyEnabled, enabledPolicy(settings))).toMatchObject([
          { passed: true, level: 'info' },
        ]);
      },
    );
  });

  test('FGT-MGMT-004: an empty password-policy block is disabled (default); the guest-admin policy is not this rule', () => {
    expect(failuresOf(PasswordPolicyEnabled, `config system password-policy\nend`)[0]?.level).toBe('error');
    // The guest-admin policy is not this rule: the admin policy is absent and reported once, at global.
    const guestOnly = failuresOf(PasswordPolicyEnabled, `config system global\n    set hostname "fw"\nend\nconfig system password-policy-guest-admin\n    set status enable\nend`);
    expect(guestOnly).toHaveLength(1);
    expect(guestOnly[0]?.nodeId).toBe('config system global');
  });

  test('FGT-MGMT-005: absent lockout duration is the default 60 s and passes; a shorter one fails', () => {
    expect(failuresOf(AdminLockoutConfigured, `config system global\n    set hostname "fw"\nend`)).toEqual([]);
    expect(failuresOf(AdminLockoutConfigured, `config system global\n    set admin-lockout-duration 30\nend`)).toHaveLength(1);
  });

  test('FGT-MGMT-006: admins without two-factor fail; remote-auth admins are not judged', () => {
    const config = `config system admin
    edit "admin"
        set accprofile "super_admin"
    next
    edit "radius-admins"
        set remote-auth enable
        set wildcard enable
        set remote-group "ADMINS"
    next
    edit "ops"
        set two-factor fortitoken
    next
end`;
    const failures = failuresOf(Admin2FARequired, config);
    expect(failures).toHaveLength(1);
    expect(failures[0]?.message).toContain('"admin" (super_admin)');
    expect(failures[0]?.nodeId).toContain('admin');
    expect(failures[0]?.loc?.startLine).toBe(1);
  });

  test('FGT-MGMT-009: default community names fail; disabled communities are ignored', () => {
    const config = (status: string) => `config system snmp community
    edit 1
        set name "public"${status}
    next
end`;
    expect(failuresOf(SnmpSecurityRequired, config(''))).toHaveLength(1);
    expect(failuresOf(SnmpSecurityRequired, config('\n        set status disable'))).toEqual([]);
  });

  test('FGT-MGMT-009B: absent security-level is the default no-auth-no-priv', () => {
    expect(failuresOf(Snmpv3SecurityLevel, `config system snmp user\n    edit "mon"\n        set notify-hosts 10.0.0.5\n    next\nend`)).toHaveLength(1);
    expect(failuresOf(Snmpv3SecurityLevel, `config system snmp user\n    edit "mon"\n        set security-level auth-priv\n    next\nend`)).toEqual([]);
  });

  test('FGT-SSL-002: an explicit weak version is an error, an absent one is an info hint', () => {
    const weak = `config firewall ssl-ssh-profile
    edit "deep"
        config https
            set ports 443
            set min-allowed-ssl-version tls-1.0
        end
    next
end`;
    expect(failuresOf(SslProfileStrongProtocol, weak)[0]?.level).toBe('error');
    const absent = weak.replace('            set min-allowed-ssl-version tls-1.0\n', '');
    expect(failuresOf(SslProfileStrongProtocol, absent)[0]?.level).toBe('info');
    const unsupported = failuresOf(SslProfileStrongProtocol, absent.replace('config https', 'config imaps'));
    expect(unsupported[0]?.message).not.toContain('allows TLS 1.1');
    expect(unsupported[0]?.message).toContain('where supported');
    expect(failuresOf(SslProfileStrongProtocol, weak.replace('tls-1.0', 'tls-1.2'))).toEqual([]);
  });

  test('FGT-DOS-001: an enabled flood anomaly without action uses the default pass', () => {
    const config = `config firewall DoS-policy
    edit 1
        set interface "wan1"
        config anomaly
            edit "tcp_syn_flood"
                set status enable
                set log enable
            next
        end
    next
end`;
    expect(failuresOf(DosPolicyRequired, config)[0]?.message).toContain('tcp_syn_flood');
    expect(failuresOf(DosPolicyRequired, config.replace('set log enable', 'set log enable\n                set action block'))).toEqual([]);
  });

  test('FGT-SDW-002: SD-WAN is disabled by default', () => {
    const config = `config system sdwan
    config members
        edit 1
            set interface "wan1"
        next
    end
end`;
    expect(failuresOf(SdwanHealthCheckRequired, config)).toEqual([]);
    expect(failuresOf(SdwanHealthCheckRequired, config.replace('config system sdwan', 'config system sdwan\n    set status enable'))).toHaveLength(1);
  });

  test('FGT-VPN-003: absent ike-version is IKEv1 (default)', () => {
    expect(failuresOf(VpnIkeVersion2, `config vpn ipsec phase1-interface\n    edit "t1"\n        set interface "wan1"\n    next\nend`)).toHaveLength(1);
    expect(failuresOf(VpnIkeVersion2, `config vpn ipsec phase1-interface\n    edit "t1"\n        set ike-version 2\n    next\nend`)).toEqual([]);
  });

  test('FGT-VPN-004: a weak group finding recommends groups supported by both peers', () => {
    const [failure] = failuresOf(VpnStrongDhGroup, `config vpn ipsec phase1-interface\n    edit "t1"\n        set dhgrp 14 5\n    next\nend`);
    expect(failure?.level).toBe('error');
    expect(failure?.message).toContain('weak DH group(s): 5.');
    expect(failure?.message).toContain('Use group 20 or 21 if both peers support it.');
    expect(VpnStrongDhGroup.metadata?.remediation).toContain('group 20 or 21');
    expect(VpnStrongDhGroup.metadata?.remediation).not.toContain('14');
  });

  test('FGT-VPN-004: an omitted dhgrp passes and prompts verification of the device default', () => {
    const results = runRule(VpnStrongDhGroup, `config vpn ipsec phase1-interface\n    edit "t1"\n        set interface "wan1"\n    next\nend`);
    expect(results).toHaveLength(1);
    expect(results[0]?.passed).toBe(true);
    expect(results[0]?.message).toContain('No IPsec tunnel explicitly lists DH groups 1, 2, or 5.');
    expect(results[0]?.message).toContain('Verify the effective dhgrp for "t1".');
    expect(results[0]?.message).toContain('FortiOS 7.6.0 used group 14 by default.');
  });

  test.each(['14', '20 21'])('FGT-VPN-004: explicitly configured %s passes the targeted check', (groups) => {
    expect(failuresOf(VpnStrongDhGroup, `config vpn ipsec phase1-interface\n    edit "t1"\n        set dhgrp ${groups}\n    next\nend`)).toEqual([]);
  });

  describe('FGT-VPN-005: Phase 2 PFS', () => {
    test.each(['phase2-interface', 'phase2'])('reports disabled PFS at each offending edit in %s', (table) => {
      const config = `CONFIG  vpn	ipsec   ${table}
    edit "disabled"
        set pfs DISABLE
    next
    edit "default"
        set phase1name "t1"
    next
    edit "first-value"
        set pfs disable
        set pfs enable
    next
end`;
      expect(runRule(VpnPfsEnabled, config)).toMatchObject([
        { ruleId: 'FGT-VPN-005', passed: false, level: 'warning', nodeId: 'edit "disabled"', loc: { startLine: 1 } },
        { ruleId: 'FGT-VPN-005', passed: false, level: 'warning', nodeId: 'edit "first-value"', loc: { startLine: 7 } },
      ]);
    });

    test.each(['phase2-interface', 'phase2'])('passes enabled and default PFS in %s', (table) => {
      const config = `config vpn ipsec ${table}
    edit "enabled"
        set pfs EnAbLe
    next
    edit "default"
        set phase1name "t1"
    next
end`;
      expect(runRule(VpnPfsEnabled, config)).toMatchObject([{ passed: true, level: 'info' }]);
    });

    test.each(['phase2-extra', 'phase2-interface-extra', 'phase2 interface', 'phase1', 'phase1-interface'])(
      'ignores the %s table',
      (table) => {
        const config = `config vpn ipsec ${table}
    edit "other"
        set pfs disable
    next
end`;
        expect(runRule(VpnPfsEnabled, config)).toEqual([]);
      }
    );
  });

  test('FGT-VPN-006: defaults pass; SSL VPN not listening on any interface is not judged', () => {
    expect(failuresOf(SslVpnStrongSettings, `config vpn ssl settings\n    set servercert "Fortinet_Factory"\n    set source-interface "wan1"\nend`)).toEqual([]);
    expect(failuresOf(SslVpnStrongSettings, `config vpn ssl settings\n    set ssl-min-proto-ver tls1-0\n    set login-attempt-limit 10\nend`)).toEqual([]);
    const failures = failuresOf(SslVpnStrongSettings, `config vpn ssl settings\n    set ssl-min-proto-ver tls1-0\n    set login-attempt-limit 10\n    set source-interface "wan1"\nend`);
    expect(failures).toHaveLength(1);
    expect(failures[0]?.message).toContain('tls1-0');
    expect(failures[0]?.message).toContain('login attempt');
  });

  test('FGT-NET-003: management protocols on a WAN-role interface fail', () => {
    const config = `config system interface
    edit "wan1"
        set role wan
        set allowaccess ping https ssh
    next
    edit "internal"
        set role lan
        set allowaccess ping https ssh
    next
end`;
    const failures = failuresOf(NoWanManagementAccess, config);
    expect(failures).toHaveLength(1);
    expect(failures[0]?.message).toContain('wan1');
    expect(failures[0]?.message).toContain('https, ssh');
    expect(failuresOf(NoWanManagementAccess, config.replace('ping https ssh', 'ping'))).toEqual([]);
  });

  test('FGT-POL-006: an absent or "no-inspection" ssl-ssh-profile is no inspection', () => {
    const policy = (extra: string) => `config firewall policy
    edit 1
        set srcintf "lan"
        set dstintf "wan1"
        set action accept
        set utm-status enable
        set av-profile "default"${extra}
    next
end`;
    expect(failuresOf(PolicySslInspectionRequired, policy(''))).toHaveLength(1);
    expect(failuresOf(PolicySslInspectionRequired, policy('\n        set ssl-ssh-profile "no-inspection"'))).toHaveLength(1);
    expect(failuresOf(PolicySslInspectionRequired, policy('\n        set ssl-ssh-profile "certificate-inspection"'))).toEqual([]);
  });
});

describe('FortiGate system rules: absent settings use FortiOS defaults', () => {
  test('FGT-SYS-002: ntpsync defaults to disable, type to fortiguard', () => {
    // FortiOS 6.4-7.6 CLI reference: ntpsync default disable, so plain `show` prints "set ntpsync enable".
    const absent = failuresOf(NtpRequired, `config system ntp\n    set server-mode disable\nend`);
    expect(absent).toHaveLength(1);
    expect(absent[0]?.message).toContain('FortiOS default');
    expect(failuresOf(NtpRequired, `config system ntp\n    set ntpsync enable\nend`)).toEqual([]);
    expect(failuresOf(NtpRequired, `config system ntp\n    set ntpsync disable\nend`)).toHaveLength(1);
  });

  test('FGT-SYS-002: custom type needs servers under config ntpserver', () => {
    expect(failuresOf(NtpRequired, `config system ntp\n    set ntpsync enable\n    set type custom\nend`)[0]?.message).toContain('no NTP servers');
    const custom = `config system ntp
    set ntpsync enable
    set type custom
    config ntpserver
        edit 1
            set server "192.0.2.123"
        next
    end
end`;
    expect(failuresOf(NtpRequired, custom)).toEqual([]);
  });

  test('FGT-SYS-004: admintimeout defaults to 5 minutes', () => {
    expect(failuresOf(AdminTimeoutRequired, `config system global\n    set hostname "fw"\nend`)).toEqual([]);
    expect(failuresOf(AdminTimeoutRequired, `config system global\n    set admintimeout 480\nend`)).toHaveLength(1);
  });

  test('FGT-SYS-005: absent lockout threshold is the default 3; an explicit weaker one fails', () => {
    const base = `config system global\n    set hostname "fw"\n`;
    expect(failuresOf(PasswordPolicyRequired, `${base}end`)).toEqual([]);
    const weak = failuresOf(PasswordPolicyRequired, `${base}    set admin-lockout-threshold 10\nend`);
    expect(weak).toHaveLength(1);
    expect(weak[0]?.level).toBe('error');
  });

  test('FGT-SYS-005: strong-crypto disable is an error; absent is the default (enable)', () => {
    expect(failuresOf(PasswordPolicyRequired, `config system global\n    set strong-crypto disable\nend`)[0]?.level).toBe('error');
    expect(failuresOf(PasswordPolicyRequired, `config system global\n    set hostname "fw"\nend`)).toEqual([]);
  });
});

describe('FortiGate rules: an absent block keeps its FortiOS defaults', () => {
  const global = `config system global\n    set hostname "fw"\nend\n`;
  const policy = `config firewall policy\n    edit 1\n        set name "p1"\n    next\nend\n`;

  // Each rule judges a whole block whose FortiOS defaults fail.
  const absent: Array<[typeof HostnameRequired, string, 'error' | 'warning' | 'info']> = [
    [NtpRequired, 'config system ntp', 'warning'],
    [PasswordPolicyEnabled, 'config system password-policy', 'error'],
    [DosPolicyRequired, 'config firewall DoS-policy', 'warning'],
    [SyslogRequired, 'config log syslogd setting', 'warning'],
    [HARecommended, 'config system ha', 'info'],
  ];

  for (const [rule, block, level] of absent) {
    test(`${rule.id} reports once, at config system global, when ${block} is absent`, () => {
      const results = runRule(rule, `${policy}${global}`);
      expect(results).toHaveLength(1);
      const failure = results[0];
      expect(failure?.passed).toBe(false);
      expect(failure?.level).toBe(level);
      expect(failure?.nodeId).toBe('config system global');
      expect(failure?.message).toContain(`${block} is not in the configuration`);
      expect(failure?.absent).toBe(true);
    });

    test(`${rule.id} gives no result for a fragment without config system global`, () => {
      expect(runRule(rule, policy)).toEqual([]);
    });

    test(`${rule.id} finds config system global under config global (VDOM layout)`, () => {
      const vdom = `config global\n${global}end\nconfig vdom\nedit root\n${policy}next\nend\n`;
      const results = runRule(rule, vdom);
      expect(results).toHaveLength(1);
      expect(results[0]?.nodeId).toBe('config system global');
      expect(results[0]?.passed).toBe(false);
      expect(results[0]?.absent).toBe(true);
    });
  }

  test('a fragment holding only a firewall address block gets no absent-block findings', () => {
    const fragment = `config firewall address\n    edit "h1"\n        set subnet 10.0.0.1 255.255.255.255\n    next\nend\n`;
    const rules = [PasswordPolicyEnabled, NtpRequired, DosPolicyRequired, SyslogRequired, HARecommended];
    const results = new RuleEngine().run(parseFortigate(fragment), rules);
    expect(results).toEqual([]);
  });

  test('FGT-MGMT-004: a full configuration without password-policy is an error at config system global', () => {
    const results = runRule(PasswordPolicyEnabled, `${global}config firewall address\n    edit "h1"\n    next\nend\n`);
    expect(results).toHaveLength(1);
    expect(results[0]?.passed).toBe(false);
    expect(results[0]?.level).toBe('error');
    expect(results[0]?.nodeId).toBe('config system global');
    expect(results[0]?.absent).toBe(true);
  });

  // FortiOS ships predefined security profiles, so an absent profile block in
  // a `show` export is not evidence that no profile exists: only a present
  // block is judged.
  const profiles: Array<[typeof HostnameRequired, string]> = [
    [AntivirusProfileRequired, 'config antivirus profile'],
    [IpsSensorRequired, 'config ips sensor'],
    [ApplicationListRequired, 'config application list'],
  ];

  for (const [rule, block] of profiles) {
    test(`${rule.id} gives no result when ${block} is absent`, () => {
      expect(runRule(rule, `${policy}${global}`)).toEqual([]);
    });

    test(`${rule.id} judges ${block} where it is present`, () => {
      const results = runRule(rule, `${global}${block}\nend\n`);
      expect(results).toHaveLength(1);
      expect(results[0]?.nodeId).toBe(block);
      expect(results[0]?.passed).toBe(false);
      expect(results[0]?.absent).toBeUndefined();
    });
  }

  test('a present block is judged there, and global gets no result', () => {
    const results = runRule(NtpRequired, `${global}config system ntp\n    set ntpsync enable\nend\n`);
    expect(results).toHaveLength(1);
    expect(results[0]?.nodeId).toBe('config system ntp');
    expect(results[0]?.passed).toBe(true);
  });

  test('FGT-DOS-001: an IPv6 DoS policy block counts as present', () => {
    const v6 = `${global}config firewall DoS-policy6\n    edit 1\n        config anomaly\n            edit "tcp_syn_flood"\n                set status enable\n                set action block\n            next\n        end\n    next\nend\n`;
    const results = runRule(DosPolicyRequired, v6);
    expect(results.filter((r) => r.nodeId === 'config system global')).toEqual([]);
  });

  test('FGT-LOG-001: a secondary syslog block does not configure the primary server', () => {
    const config = `${global}config log syslogd2 setting
    set status enable
    set server "192.0.2.1"
end`;
    const results = runRule(SyslogRequired, config);
    expect(results).toHaveLength(1);
    expect(results[0]?.nodeId).toBe('config system global');
    expect(results[0]?.absent).toBe(true);
  });

  test('FGT-HA-001: the ha-monitor block is not config system ha', () => {
    const results = runRule(HARecommended, `${global}config system ha-monitor\n    set monitor-vlan enable\nend\n`);
    expect(results).toHaveLength(1);
    expect(results[0]?.nodeId).toBe('config system global');
  });
});

// ============================================================================
// Hardening settings: static key ciphers, DH bits, post-login banner, admin
// ports, admin HTTPS TLS versions and the default administrator name
// ============================================================================

describe('FortiGate hardening rules', () => {
  const global = (lines: string) => `config system global\n${lines}end\n`;
  const resultsOf = (rule: typeof HostnameRequired, config: string) =>
    runRule(rule, config).filter((r) => r.ruleId === rule.id);
  const fragment = `config firewall address\n    edit "h1"\n        set subnet 10.0.0.1 255.255.255.255\n    next\nend\n`;
  const vdom = (block: string) => `config global\n${block}end\nconfig vdom\nedit root\n${fragment}next\nend\n`;

  describe('FGT-SYS-007: static key ciphers', () => {
    test('an absent setting is the FortiOS default enable and fails', () => {
      const failures = failuresOf(StaticKeyCiphersDisabled, global('    set strong-crypto enable\n'));
      expect(failures).toHaveLength(1);
      expect(failures[0]?.level).toBe('warning');
      expect(failures[0]?.nodeId).toBe('config system global');
      expect(failures[0]?.message).toContain('default is enable');
    });

    test.each([
      ['disable', '    set ssl-static-key-ciphers disable\n', true],
      ['upper-case DISABLE', '    set ssl-static-key-ciphers DISABLE\n', true],
      ['quoted "disable"', '    set ssl-static-key-ciphers "disable"\n', true],
      ['enable', '    set ssl-static-key-ciphers enable\n', false],
      ['enable then disable', '    set ssl-static-key-ciphers enable\n    set ssl-static-key-ciphers disable\n', true],
      ['disable then unset', '    set ssl-static-key-ciphers disable\n    unset ssl-static-key-ciphers\n', false],
    ])('%s', (_label, lines, passes) => {
      const results = resultsOf(StaticKeyCiphersDisabled, global(lines));
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(passes);
    });

    test('is judged under config global (VDOM layout); a fragment gets no result', () => {
      const results = resultsOf(StaticKeyCiphersDisabled, vdom(global('    set ssl-static-key-ciphers enable\n')));
      expect(results).toHaveLength(1);
      expect(results[0]?.nodeId).toBe('config system global');
      expect(results[0]?.passed).toBe(false);
      expect(resultsOf(StaticKeyCiphersDisabled, fragment)).toEqual([]);
    });
  });

  describe('FGT-SYS-008: Diffie-Hellman bits', () => {
    test('an absent setting is the FortiOS default 2048 and passes', () => {
      const results = resultsOf(DhParamsMinimum, global('    set hostname "fw"\n'));
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(true);
      expect(results[0]?.message).toContain('2048 bits (FortiOS default)');
    });

    test.each([
      ['1024', '    set dh-params 1024\n', false],
      ['1536', '    set dh-params 1536\n', false],
      ['quoted "1024"', '    set dh-params "1024"\n', false],
      ['2048', '    set dh-params 2048\n', true],
      ['3072', '    set dh-params 3072\n', true],
      ['8192', '    set dh-params 8192\n', true],
      ['8192 then 1024', '    set dh-params 8192\n    set dh-params 1024\n', false],
      ['1024 then unset', '    set dh-params 1024\n    unset dh-params\n', true],
      ['a value that is not a number', '    set dh-params 1024bits\n', false],
    ])('%s', (_label, lines, passes) => {
      const results = resultsOf(DhParamsMinimum, global(lines));
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(passes);
      if (!passes) expect(results[0]?.level).toBe('warning');
    });

    test('is judged under config global (VDOM layout); a fragment gets no result', () => {
      const results = resultsOf(DhParamsMinimum, vdom(global('    set dh-params 1024\n')));
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(false);
      expect(resultsOf(DhParamsMinimum, fragment)).toEqual([]);
    });
  });

  describe('FGT-SYS-010: post-login banner', () => {
    test('an absent setting is the FortiOS default disable: an info finding at the block', () => {
      const failures = failuresOf(PostLoginBannerRequired, global('    set pre-login-banner enable\n'));
      expect(failures).toHaveLength(1);
      expect(failures[0]?.level).toBe('info');
      expect(failures[0]?.nodeId).toBe('config system global');
    });

    test.each([
      ['enable', '    set post-login-banner enable\n', true],
      ['quoted upper-case "ENABLE"', '    set post-login-banner "ENABLE"\n', true],
      ['disable', '    set post-login-banner disable\n', false],
      ['enable then disable', '    set post-login-banner enable\n    set post-login-banner disable\n', false],
      ['enable then unset', '    set post-login-banner enable\n    unset post-login-banner\n', false],
      ['disable then enable', '    set post-login-banner disable\n    set post-login-banner enable\n', true],
    ])('%s', (_label, lines, passes) => {
      const results = resultsOf(PostLoginBannerRequired, global(lines));
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(passes);
    });

    test('the pre-login banner does not count', () => {
      expect(failuresOf(PostLoginBannerRequired, global('    set pre-login-banner enable\n'))).toHaveLength(1);
      expect(failuresOf(PreLoginBannerRequired, global('    set post-login-banner enable\n'))).toHaveLength(1);
    });

    test('is judged under config global (VDOM layout); a fragment gets no result', () => {
      const results = resultsOf(PostLoginBannerRequired, vdom(global('    set post-login-banner enable\n')));
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(true);
      expect(resultsOf(PostLoginBannerRequired, fragment)).toEqual([]);
    });
  });

  describe('FGT-MGMT-010: default admin ports', () => {
    test('absent ports are the FortiOS defaults 443, 22, 80 and 23: one info finding naming all four', () => {
      const failures = failuresOf(AdminDefaultPorts, global('    set hostname "fw"\n'));
      expect(failures).toHaveLength(1);
      expect(failures[0]?.level).toBe('info');
      expect(failures[0]?.nodeId).toBe('config system global');
      expect(failures[0]?.message).toContain('HTTPS 443 (admin-sport not set; FortiOS default)');
      expect(failures[0]?.message).toContain('SSH 22 (admin-ssh-port not set; FortiOS default)');
      expect(failures[0]?.message).toContain('HTTP 80 (admin-port not set; FortiOS default)');
      expect(failures[0]?.message).toContain('Telnet 23 (admin-telnet-port not set; FortiOS default)');
    });

    test('reports HTTP and Telnet left on their default ports when HTTPS and SSH are moved', () => {
      const failures = failuresOf(AdminDefaultPorts, global('    set admin-sport 8443\n    set admin-ssh-port 2222\n    set admin-port 80\n'));
      expect(failures).toMatchObject([{ level: 'info', nodeId: 'config system global' }]);
      expect(failures[0]?.message).toContain('default ports: HTTP 80 (admin-port); Telnet 23 (admin-telnet-port not set; FortiOS default)');
      expect(failures[0]?.message).not.toContain('HTTPS');
      expect(failures[0]?.message).not.toContain('SSH');
    });

    test('an unset admin-telnet-port returns to 23', () => {
      const config = global('    set admin-sport 8443\n    set admin-ssh-port 2222\n    set admin-port 8081\n    set admin-telnet-port 2323\n    unset admin-telnet-port\n');
      expect(failuresOf(AdminDefaultPorts, config)[0]?.message).toContain('port: Telnet 23 (admin-telnet-port not set; FortiOS default)');
    });

    test('names only the service still on its default port', () => {
      const failures = failuresOf(AdminDefaultPorts, global('    set admin-sport 8443\n'));
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).toContain('SSH 22');
      expect(failures[0]?.message).not.toContain('HTTPS');
    });

    test('an explicit, quoted default port is reported as set', () => {
      const failures = failuresOf(AdminDefaultPorts, global('    set admin-sport "443"\n    set admin-ssh-port 2222\n'));
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).toContain('HTTPS 443 (admin-sport)');
      expect(failures[0]?.message).not.toContain('SSH');
    });

    test('passes when all four services are on other ports', () => {
      const config = global('    set admin-sport 8443\n    set admin-ssh-port 2222\n    set admin-port 8081\n    set admin-telnet-port 2323\n');
      const results = resultsOf(AdminDefaultPorts, config);
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(true);
      expect(results[0]?.message).toContain('HTTPS 8443, SSH 2222, HTTP 8081, Telnet 2323');
    });

    test('an unset returns the port to its default', () => {
      const config = global('    set admin-sport 8443\n    set admin-ssh-port 2222\n    unset admin-ssh-port\n');
      expect(failuresOf(AdminDefaultPorts, config)[0]?.message).toContain('SSH 22 (admin-ssh-port not set; FortiOS default)');
    });

    test('is judged under config global (VDOM layout); a fragment gets no result', () => {
      const results = resultsOf(AdminDefaultPorts, vdom(global('    set admin-sport 8443\n    set admin-ssh-port 2222\n    set admin-port 8081\n    set admin-telnet-port 2323\n')));
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(true);
      expect(resultsOf(AdminDefaultPorts, fragment)).toEqual([]);
    });
  });

  describe('FGT-MGMT-012: admin HTTPS TLS versions', () => {
    test.each([
      ['absent list, default strong-crypto, release unknown', '    set hostname "fw"\n', false, 'info'],
      ['absent list, strong-crypto disable, release unknown', '    set strong-crypto disable\n', false, 'info'],
      ['tlsv1-2 tlsv1-3', '    set admin-https-ssl-versions tlsv1-2 tlsv1-3\n', true, undefined],
      ['tlsv1-3 with strong-crypto disable', '    set strong-crypto disable\n    set admin-https-ssl-versions tlsv1-3\n', true, undefined],
      ['tlsv1-1 with strong-crypto disable', '    set strong-crypto disable\n    set admin-https-ssl-versions tlsv1-1 tlsv1-2\n', false, 'warning'],
      ['tlsv1-1 with default strong-crypto: overridden', '    set admin-https-ssl-versions tlsv1-1 tlsv1-2\n', false, 'info'],
      ['tlsv1-1 with strong-crypto enable: overridden', '    set strong-crypto enable\n    set admin-https-ssl-versions tlsv1-1 tlsv1-2\n', false, 'info'],
      ['strong-crypto disable then unset', '    set strong-crypto disable\n    unset strong-crypto\n    set admin-https-ssl-versions tlsv1-1\n', false, 'info'],
      ['older sslv3 and tlsv1-0 values', '    set strong-crypto disable\n    set admin-https-ssl-versions sslv3 tlsv1-0 tlsv1-2\n', false, 'warning'],
      ['quoted upper-case "TLSv1-1"', '    set strong-crypto disable\n    set admin-https-ssl-versions "TLSv1-1" tlsv1-2\n', false, 'warning'],
      ['append tlsv1-1', '    set strong-crypto disable\n    set admin-https-ssl-versions tlsv1-2 tlsv1-3\n    append admin-https-ssl-versions tlsv1-1\n', false, 'warning'],
      ['unselect tlsv1-1', '    set strong-crypto disable\n    set admin-https-ssl-versions tlsv1-1 tlsv1-2\n    unselect admin-https-ssl-versions tlsv1-1\n', true, undefined],
      ['weak list replaced by set', '    set strong-crypto disable\n    set admin-https-ssl-versions tlsv1-1 tlsv1-2\n    set admin-https-ssl-versions tlsv1-2\n', true, undefined],
      ['weak list then unset, release unknown', '    set admin-https-ssl-versions tlsv1-1\n    unset admin-https-ssl-versions\n', false, 'info'],
    ])('%s', (_label, lines, passes, level) => {
      const results = resultsOf(AdminHttpsTlsVersions, global(lines));
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(passes);
      if (level) expect<string | undefined>(results[0]?.level).toBe(level);
    });

    describe('the FortiOS release in the #config-version header', () => {
      // The CLI and the VS Code extension give the engine the file's text; parse alone does not.
      const scanned = (config: string) =>
        new RuleEngine()
          .run(ConfigDocument.from({ roots: parseFortigate(config), text: config, vendor: FortinetFortiGateSchema }), [AdminHttpsTlsVersions])
          .filter((r) => r.ruleId === AdminHttpsTlsVersions.id);
      const header = (release: string) => `#config-version=FGT60F-${release}-FW-build1966-220307:opmode=0:vdom=0:user=admin\n#conf_file_ver=1\n`;

      test.each([
        ['6.4.9, default strong-crypto', header('6.4.9'), ''],
        ['6.4.9, strong-crypto enable', header('6.4.9'), '    set strong-crypto enable\n'],
        ['6.4.9, strong-crypto disable', header('6.4.9'), '    set strong-crypto disable\n'],
        ['6.2.3 in the older header form', '#config-version=FortiGate-VM64 v6.2.3,build1066,191218 (GA):opmode=1:vdom=0:user=demo\n', ''],
      ])('an absent list warns before FortiOS 7.0: %s', (_case, head, lines) => {
        const results = scanned(`${head}${global(`    set hostname "fw"\n${lines}`)}`);
        expect(results).toMatchObject([{ passed: false, level: 'warning', nodeId: 'config system global' }]);
        expect(results[0]?.message).toContain('includes tlsv1-1 before FortiOS 7.0');
        expect(results[0]?.message).toMatch(/FortiOS 6\.[24]\.[39] uses its default list/);
      });

      test.each([
        ['7.0.0, default strong-crypto', '7.0.0', ''],
        ['7.2.8, strong-crypto disable', '7.2.8', '    set strong-crypto disable\n'],
        ['8.0.0, default strong-crypto', '8.0.0', ''],
      ])('an absent list passes from FortiOS 7.0: %s', (_case, release, lines) => {
        const results = scanned(`${header(release)}${global(lines)}`);
        expect(results).toMatchObject([{ passed: true, level: 'info' }]);
        expect(results[0]?.message).toContain(`the FortiOS ${release} default is tlsv1-2 tlsv1-3`);
      });

      test('a listed tlsv1-1 warns on FortiOS 6.4 even with strong-crypto enabled, and is a note on 7.2', () => {
        const lines = '    set admin-https-ssl-versions tlsv1-1 tlsv1-2 tlsv1-3\n';
        const old = scanned(`${header('6.4.9')}${global(lines)}`);
        expect(old).toMatchObject([{ passed: false, level: 'warning' }]);
        expect(old[0]?.message).toContain('allows tlsv1-1 (admin-https-ssl-versions) on FortiOS 6.4.9');
        expect(scanned(`${header('7.2.8')}${global(lines)}`)).toMatchObject([{ passed: false, level: 'info' }]);
      });

      test('an explicit tlsv1-2 tlsv1-3 passes on every release', () => {
        for (const release of ['6.4.9', '7.2.8']) {
          expect(scanned(`${header(release)}${global('    set admin-https-ssl-versions tlsv1-2 tlsv1-3\n')}`)).toMatchObject([{ passed: true }]);
        }
      });

      test('reads the header after other comment lines and in a VDOM layout', () => {
        const oxidized = `# Version: FortiGate-91G v7.4.7,build2731,250120 (GA.M)\n# Serial-Number: FGT91GTK00000000\n\n#config-version=FGT91G-7.4.7-FW-build2731-250120:opmode=0:vdom=1:user=admin\n`;
        const results = scanned(`${oxidized}${vdom(global(''))}`);
        expect(results).toMatchObject([{ passed: true }]);
        expect(results[0]?.message).toContain('FortiOS 7.4.7');
      });

      test.each([
        ['no header', ''],
        ['a header after the first config line', null],
      ])('treats the release as unknown with %s', (_case, head) => {
        const config = head === null
          ? `${global('')}#config-version=FGT60F-7.2.8-FW-build1639-240313:opmode=0:vdom=0:user=admin\n`
          : `${head}${global('')}`;
        const results = scanned(config);
        expect(results).toMatchObject([{ passed: false, level: 'info' }]);
        expect(results[0]?.message).toContain('does not show its FortiOS release (no "#config-version=" header)');
      });

      test.each([
        ['a header without a release', '#config-version=unknown:opmode=0\n'],
        ['a release with two numbers', '#config-version=FG100D-5.06-FW-build1234-180120:opmode=0:vdom=0\n'],
      ])('says the release could not be read from %s', (_case, head) => {
        const results = scanned(`${head}${global('')}`);
        expect(results).toMatchObject([{ passed: false, level: 'info' }]);
        expect(results[0]?.message).toContain('the FortiOS release could not be read from its "#config-version=" header');
        expect(results[0]?.message).not.toContain('no "#config-version=" header');
      });

      test.each([
        ['unselect tlsv1-1 on 6.4', '6.4.9', '    unselect admin-https-ssl-versions tlsv1-1\n', true, undefined],
        ['unselect tlsv1-1 on 6.0', '6.0.4', '    unselect admin-https-ssl-versions tlsv1-1\n', true, undefined],
        ['unset, then unselect tlsv1-1 on 6.4', '6.4.9', '    set admin-https-ssl-versions tlsv1-2\n    unset admin-https-ssl-versions\n    unselect admin-https-ssl-versions tlsv1-1\n', true, undefined],
        ['unselect tlsv1-3 on 6.4 leaves tlsv1-1', '6.4.9', '    unselect admin-https-ssl-versions tlsv1-3\n', false, 'warning'],
        ['append tlsv1-1 on 7.2', '7.2.8', '    set strong-crypto disable\n    append admin-https-ssl-versions tlsv1-1\n', false, 'warning'],
        ['unselect tlsv1-3 on 7.2', '7.2.8', '    unselect admin-https-ssl-versions tlsv1-3\n', true, undefined],
      ])('list edits apply to the release default: %s', (_case, release, lines, passes, level) => {
        const results = scanned(`${header(release)}${global(lines)}`);
        expect(results).toHaveLength(1);
        expect(results[0]?.passed).toBe(passes);
        if (level) expect<string | undefined>(results[0]?.level).toBe(level);
      });

      test('deleting every allowed TLS version is informational until the effective list is verified', () => {
        const removal = '    unselect admin-https-ssl-versions tlsv1-2 tlsv1-3\n';
        for (const lines of [removal, '    set admin-https-ssl-versions tlsv1-2\n' + removal]) {
          const results = scanned(`${header('7.2.8')}${global(lines)}`);
          expect(results).toMatchObject([{ passed: false, level: 'info', nodeId: 'config system global' }]);
          expect(results[0]?.message).toContain('commands leave an empty admin-https-ssl-versions list');
        }
        expect(scanned(`${header('7.2.8')}${global(removal + '    unset admin-https-ssl-versions\n')}`))
          .toMatchObject([{ passed: true }]);
      });

      test('an edit that leaves the default list reads as not set', () => {
        const results = scanned(`${header('6.4.9')}${global('    unselect admin-https-ssl-versions tlsv1-0\n')}`);
        expect(results).toMatchObject([{ passed: false, level: 'warning' }]);
        expect(results[0]?.message).toContain('FortiOS 6.4.9 uses its default list');
      });

      test('appending tlsv1-2 to an unset list on 7.2 lists both defaults and passes', () => {
        const results = scanned(`${header('7.2.8')}${global('    append admin-https-ssl-versions tlsv1-2\n')}`);
        expect(results).toMatchObject([{ passed: true }]);
      });

      describe('append and unselect without a known default list (unknown release or before 5.2.2)', () => {
        const fiveOne = '#config-version=FGT60D-5.2.1-FW-build618-141030:opmode=0:vdom=0:user=admin\n';
        const fiveSix = '#config-version=FGT60E-5.6.3-FW-build1547-171204:opmode=0:vdom=0:user=admin\n';

        test.each([
          ['an unknown release', '', 'does not show its FortiOS release (no "#config-version=" header): the default those lines edit is tlsv1-2 tlsv1-3'],
          ['FortiOS 5.2.1', fiveOne, 'a Fortinet note says the setting was added in FortiOS 5.2.2, so the list those lines edit on FortiOS 5.2.1 is not known'],
        ])('a list that is only edited is an info that says so on %s', (_case, head, text) => {
          for (const lines of [
            '    append admin-https-ssl-versions tlsv1-2 tlsv1-3\n',
            '    set strong-crypto disable\n    append admin-https-ssl-versions tlsv1-2\n',
            '    append admin-https-ssl-versions tlsv1-1\n    unselect admin-https-ssl-versions tlsv1-1\n',
            '    unselect admin-https-ssl-versions tlsv1-1\n',
            '    set admin-https-ssl-versions tlsv1-2\n    unset admin-https-ssl-versions\n    append admin-https-ssl-versions tlsv1-3\n',
          ]) {
            const results = scanned(`${head}${global(lines)}`);
            expect(results).toMatchObject([{ passed: false, level: 'info', nodeId: 'config system global' }]);
            expect(results[0]?.message).toContain('admin-https-ssl-versions is not set, only edited by append or unselect lines, and');
            expect(results[0]?.message).toContain(text);
          }
        });

        test('an unselect-only list on an unknown release says it was only edited (it said "not set" before)', () => {
          const results = scanned(global('    unselect admin-https-ssl-versions tlsv1-1\n'));
          expect(results).toMatchObject([{ passed: false, level: 'info' }]);
          expect(results[0]?.message).toContain('only edited by append or unselect lines');
          expect(scanned(global(''))[0]?.message).toContain('admin-https-ssl-versions is not set, and the configuration does not show');
        });

        test('an appended weak version still counts as listed, whatever the default', () => {
          const disabled = scanned(global('    set strong-crypto disable\n    append admin-https-ssl-versions tlsv1-1\n'));
          expect(disabled).toMatchObject([{ passed: false, level: 'warning' }]);
          expect(disabled[0]?.message).toContain('allows tlsv1-1 (admin-https-ssl-versions)');
          const strong = scanned(global('    append admin-https-ssl-versions tlsv1-1\n'));
          expect(strong).toMatchObject([{ passed: false, level: 'info' }]);
          expect(strong[0]?.message).toContain('lists tlsv1-1');
          const early = scanned(`${fiveOne}${global('    append admin-https-ssl-versions tlsv1-0 tlsv1-2\n')}`);
          expect(early).toMatchObject([{ passed: false, level: 'warning' }]);
          expect(early[0]?.message).toContain('allows tlsv1-0 (admin-https-ssl-versions) on FortiOS 5.2.1');
        });

        test('a set or select line before the append makes the list a written one', () => {
          for (const verb of ['set', 'select']) {
            const results = scanned(global(`    ${verb} admin-https-ssl-versions tlsv1-2\n    append admin-https-ssl-versions tlsv1-3\n`));
            expect(results).toMatchObject([{ passed: true }]);
          }
          expect(scanned(`${fiveOne}${global('    set admin-https-ssl-versions tlsv1-2\n    append admin-https-ssl-versions tlsv1-3\n')}`)).toMatchObject([{ passed: true }]);
        });

        test.each([
          ['5.2.1', fiveOne],
          ['5.0.14', '#config-version=FGT60D-5.0.14-FW-build4440-151111:opmode=0:vdom=0:user=admin\n'],
        ])('before 5.2.2, an absent list is a warning that names no default list (it claimed one before): FortiOS %s', (release, head) => {
          for (const strong of ['', '    set strong-crypto disable\n']) {
            const results = scanned(`${head}${global(strong)}`);
            expect(results).toMatchObject([{ passed: false, level: 'warning' }]);
            expect(results[0]?.message).toContain(`a Fortinet note says the setting was added in FortiOS 5.2.2, so FortiOS ${release} has no such list and the rule cannot show that HTTPS administration is limited to TLS 1.2 and later`);
            expect(results[0]?.message).toContain('Upgrade to a release that has the setting');
            expect(results[0]?.message).not.toContain('default list');
          }
        });

        test.each([
          ['unselect tlsv1-1 (it warned "includes tlsv1-1" before)', '    unselect admin-https-ssl-versions tlsv1-1\n', true, undefined],
          ['append, then unselect tlsv1-1', '    append admin-https-ssl-versions tlsv1-1\n    unselect admin-https-ssl-versions tlsv1-1\n', true, undefined],
          ['append tlsv1-2 tlsv1-3', '    append admin-https-ssl-versions tlsv1-2 tlsv1-3\n', false, 'allows tlsv1-1 (admin-https-ssl-versions) on FortiOS 5.6.3'],
          ['unset, then append tlsv1-3', '    set admin-https-ssl-versions tlsv1-2\n    unset admin-https-ssl-versions\n    append admin-https-ssl-versions tlsv1-3\n', false, 'allows tlsv1-1 (admin-https-ssl-versions) on FortiOS 5.6.3'],
          ['unselect tlsv1-2', '    unselect admin-https-ssl-versions tlsv1-2\n', false, 'allows tlsv1-1 (admin-https-ssl-versions) on FortiOS 5.6.3'],
          ['no list', '', false, 'admin-https-ssl-versions is not set, so FortiOS 5.6.3 uses its default list, which includes tlsv1-1'],
        ])('from 5.2.2, edits apply to the tlsv1-1 tlsv1-2 default of Fortinet note 98750: %s', (_case, lines, passes, text) => {
          const results = scanned(`${fiveSix}${global(lines)}`);
          expect(results).toHaveLength(1);
          expect(results[0]?.passed).toBe(passes);
          if (text) {
            expect<string | undefined>(results[0]?.level).toBe('warning');
            expect(results[0]?.message).toContain(text);
          }
        });

        test('with a known default from 6.0, append still edits that default as before', () => {
          const results = scanned(`${header('6.4.9')}${global('    append admin-https-ssl-versions tlsv1-3\n')}`);
          expect(results).toMatchObject([{ passed: false, level: 'warning' }]);
          expect(results[0]?.message).toContain('allows tlsv1-1');
        });
      });
    });

    test('the warning names the weak versions; the info note says strong-crypto overrides them', () => {
      const warning = failuresOf(AdminHttpsTlsVersions, global('    set strong-crypto disable\n    set admin-https-ssl-versions tlsv1-1 tlsv1-2\n'));
      expect(warning[0]?.message).toContain('allows tlsv1-1');
      expect(warning[0]?.message).not.toContain('tlsv1-2 (');
      const note = failuresOf(AdminHttpsTlsVersions, global('    set admin-https-ssl-versions tlsv1-1 tlsv1-2\n'));
      expect(note[0]?.message).toContain('only TLS 1.2 and 1.3');
      expect(note[0]?.message).toContain('strong-crypto enabled (FortiOS default)');
    });

    test('is judged under config global (VDOM layout); a fragment gets no result', () => {
      const lines = '    set strong-crypto disable\n    set admin-https-ssl-versions tlsv1-1 tlsv1-2\n';
      const results = resultsOf(AdminHttpsTlsVersions, vdom(global(lines)));
      expect(results).toHaveLength(1);
      expect(results[0]?.level).toBe('warning');
      expect(resultsOf(AdminHttpsTlsVersions, fragment)).toEqual([]);
    });
  });

  describe('FGT-ADMIN-003: default administrator name', () => {
    const admins = (...names: string[]) =>
      `config system admin\n${names.map((name) => `    edit ${name}\n        set accprofile "super_admin"\n    next\n`).join('')}end\n`;

    test('reports the admin entry at its edit line', () => {
      const config = admins('"netops"', '"admin"');
      const failures = failuresOf(DefaultAdminNameUnused, config);
      expect(failures).toHaveLength(1);
      expect(failures[0]?.level).toBe('warning');
      expect(failures[0]?.nodeId).toBe('edit "admin"');
      expect(failures[0]?.loc?.startLine).toBe(4);
      expect(failures[0]?.message).not.toContain('ignoring case');
    });

    test.each([
      ['unquoted admin', 'admin', true],
      ["single-quoted 'admin'", "'admin'", true],
      ['"Admin"', '"Admin"', true],
      ['"ADMIN"', '"ADMIN"', true],
      ['"admin2"', '"admin2"', false],
      ['"netadmin"', '"netadmin"', false],
      ['"admin " with a trailing space', '"admin "', false],
    ])('%s', (_label, name, reported) => {
      expect(failuresOf(DefaultAdminNameUnused, admins(name))).toHaveLength(reported ? 1 : 0);
    });

    test('a name that differs only in case says it was compared ignoring case', () => {
      expect(failuresOf(DefaultAdminNameUnused, admins('"Admin"'))[0]?.message).toContain('ignoring case');
    });

    test('one finding per matching entry', () => {
      const failures = failuresOf(DefaultAdminNameUnused, admins('"admin"', '"ops"', '"ADMIN"'));
      expect(failures.map((f) => f.nodeId)).toEqual(['edit "admin"', 'edit "ADMIN"']);
    });

    test('passes without a default-named account, and on an empty block', () => {
      for (const config of [admins('"netops"', '"audit"'), 'config system admin\nend\n']) {
        const results = resultsOf(DefaultAdminNameUnused, config);
        expect(results).toHaveLength(1);
        expect(results[0]?.passed).toBe(true);
      }
    });

    test('gives no result when config system admin is absent', () => {
      expect(resultsOf(DefaultAdminNameUnused, global('    set hostname "fw"\n'))).toEqual([]);
    });

    test('finds config system admin under config global (VDOM layout)', () => {
      const failures = failuresOf(DefaultAdminNameUnused, vdom(admins('"admin"')));
      expect(failures).toHaveLength(1);
      expect(failures[0]?.nodeId).toBe('edit "admin"');
    });
  });
});

describe('FGT-SYS-009: NTP server authentication', () => {
  const ntp = (settings: string, servers: string) => `config system ntp
    set ntpsync enable
${settings}    config ntpserver
${servers}    end
end
`;
  const server = (id: number, address: string, extra = '') => `        edit ${id}
            set server "${address}"${extra}
        next
`;
  const keyed = '\n            set authentication enable\n            set key ENC placeholder-not-a-key\n            set key-id 1\n            set key-type SHA256';

  test('judges nothing while synchronization is off (the default) or the block is absent', () => {
    const off = `config system ntp\n    set type custom\n${'    config ntpserver\n'}${server(1, '192.0.2.123')}    end\nend\n`;
    expect(runRule(NtpServerAuthentication, off)).toMatchObject([{ passed: true, nodeId: 'config system ntp' }]);
    expect(runRule(NtpServerAuthentication, `config system global\n    set hostname "fw"\nend\n`)).toEqual([]);
  });

  test.each([
    ['the default type', '', 'type is not set; the FortiOS default is fortiguard'],
    ['an explicit type fortiguard', '    set type fortiguard\n', '(type fortiguard)'],
    ['a type set back to the default', '    set type custom\n    unset type\n', 'type is not set; the FortiOS default is fortiguard'],
    ['an upper-case FORTIGUARD', '    set type FORTIGUARD\n', '(type FORTIGUARD)'],
  ])('gives FortiGuard NTP with %s an info finding, not a pass, without judging servers', (_case, settings, source) => {
    const results = runRule(NtpServerAuthentication, ntp(settings, server(1, '192.0.2.123')));
    expect(results).toHaveLength(1);
    expect(results[0]).toMatchObject({ passed: false, level: 'info', nodeId: 'config system ntp', loc: { startLine: 0 } });
    expect(results[0]?.message).toContain(`FortiGuard servers (${source.replace(/^\(|\)$/g, '')})`);
    expect(results[0]?.message).toContain('FortiOS offers no authentication setting for them');
  });

  test('FortiGuard NTP with synchronization off is not judged', () => {
    const results = runRule(NtpServerAuthentication, `config system ntp\n    set type fortiguard\nend\n`);
    expect(results).toMatchObject([{ passed: true, nodeId: 'config system ntp' }]);
  });

  test('reports each custom server without authentication at its entry', () => {
    const config = ntp('    set type custom\n', `${server(1, '192.0.2.123')}${server(2, '198.51.100.7', keyed)}${server(3, '203.0.113.9', '\n            set authentication disable')}`);
    const failures = failuresOf(NtpServerAuthentication, config);
    expect(failures).toHaveLength(2);
    expect(failures.map((f) => [f.nodeId, f.level, f.loc?.startLine])).toEqual([
      ['edit 1', 'warning', 4],
      ['edit 3', 'warning', 14],
    ]);
    expect(failures[0]?.message).toContain('the FortiOS default is disable');
    expect(failures[1]?.message).not.toContain('default');
    expect(failures.every((f) => !f.message.includes('placeholder-not-a-key'))).toBe(true);
  });

  test('passes custom servers that authenticate with a key', () => {
    const results = runRule(NtpServerAuthentication, ntp('    set type custom\n', `${server(1, '192.0.2.123', keyed)}${server(2, 'ntp.example.test', keyed)}`));
    expect(results).toMatchObject([{ passed: true, nodeId: 'config system ntp' }]);
  });

  test('reports authentication enabled without a key', () => {
    const failures = failuresOf(NtpServerAuthentication, ntp('    set type custom\n', server(1, '192.0.2.123', '\n            set authentication enable\n            set key-id 1')));
    expect(failures).toHaveLength(1);
    expect(failures[0]?.message).toContain('no key');
  });

  test.each([
    ['set authentication enable\n            unset authentication\n            set key ENC placeholder', 'not authenticated'],
    ['set authentication enable\n            set key ENC placeholder\n            unset key', 'no key'],
    ['set authentication disable\n            set authentication enable\n            set key ENC placeholder\n            set key-id 1\n            set key-type SHA1', undefined],
  ])('applies the last direct setting of %s', (lines, message) => {
    const failures = failuresOf(NtpServerAuthentication, ntp('    set type custom\n', server(1, '192.0.2.123', `\n            ${lines}`)));
    if (message === undefined) expect(failures).toEqual([]);
    else expect(failures[0]?.message).toContain(message);
  });

  test('reads values case-insensitively and quoted', () => {
    const config = ntp('    set type CUSTOM\n', server(1, '192.0.2.123', '\n            set authentication "ENABLE"\n            set key ENC placeholder\n            set key-id "7"\n            set key-type "sha256"'));
    expect(failuresOf(NtpServerAuthentication, config)).toEqual([]);
    const disabled = ntp('    set type custom\n', server(1, '192.0.2.123', '\n            set authentication DISABLE'));
    expect(failuresOf(NtpServerAuthentication, disabled)).toHaveLength(1);
  });

  test.each([
    ['no key-id line', '', 'key-id is not set (the FortiOS default is 0)'],
    ['key-id 0', '\n            set key-id 0', 'key-id is 0'],
    ['a quoted key-id "0"', '\n            set key-id "0"', 'key-id is 0'],
    ['a key-id set and then unset', '\n            set key-id 4\n            unset key-id', 'key-id is not set (the FortiOS default is 0)'],
  ])('reports authentication with a key but %s (it passed before)', (_case, line, written) => {
    const lines = `\n            set authentication enable\n            set key ENC placeholder-not-a-key${line}`;
    const failures = failuresOf(NtpServerAuthentication, ntp('    set type custom\n', server(1, '192.0.2.123', lines)));
    expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit 1' }]);
    expect(failures[0]?.message).toContain(`NTP server 192.0.2.123 (entry 1) has authentication enabled and a key, but ${written}.`);
    expect(failures[0]?.message).toContain('RFC 5905 authenticates only with a nonzero key ID');
    expect(failures[0]?.message).not.toContain('placeholder-not-a-key');
  });

  test('a key-id from 1 passes, and the pass names the key-id', () => {
    const results = runRule(NtpServerAuthentication, ntp('    set type custom\n', server(1, '192.0.2.123', '\n            set authentication enable\n            set key ENC placeholder\n            set key-id 4294967295\n            set key-type SHA256')));
    expect(results).toMatchObject([{ passed: true }]);
    expect(results[0]?.message).toContain('a key, a nonzero key-id and a key type other than MD5');
  });

  test('skips entries without a server and passes when no custom server is left', () => {
    const results = runRule(NtpServerAuthentication, ntp('    set type custom\n', '        edit 1\n        next\n'));
    expect(results).toMatchObject([{ passed: true }]);
    expect(results[0]?.message).toContain('No custom NTP server');
  });

  test('finds config system ntp under config global (VDOM layout)', () => {
    const config = `config global\n${ntp('    set type custom\n', server(1, '192.0.2.123'))}end\nconfig vdom\nedit root\nnext\nend\n`;
    const failures = failuresOf(NtpServerAuthentication, config);
    expect(failures).toHaveLength(1);
    expect(failures[0]?.nodeId).toBe('edit 1');
  });

  test.each([
    ['a word', 'abc'],
    ['two numbers', '1 2'],
    ['a negative number', '-1'],
    ['a number above 4294967295', '4294967296'],
    ['a hexadecimal value', '0x10'],
  ])('reports a key-id that is %s as not a usable key ID (it passed before)', (_case, value) => {
    const lines = `\n            set authentication enable\n            set key ENC placeholder-not-a-key\n            set key-id ${value}\n            set key-type SHA256`;
    const failures = failuresOf(NtpServerAuthentication, ntp('    set type custom\n', server(1, '192.0.2.123', lines)));
    expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit 1' }]);
    expect(failures[0]?.message).toContain(`key-id is "${value}", which is not a whole number from 0 to 4294967295`);
    expect(failures[0]?.message).toContain('not a usable key ID');
    expect(failures[0]?.message).not.toContain('placeholder-not-a-key');
  });

  test('a later numeric key-id replaces an earlier word, and the last line decides', () => {
    const lines = (ids: string) => `\n            set authentication enable\n            set key ENC placeholder\n${ids}            set key-type SHA1`;
    const fixed = ntp('    set type custom\n', server(1, '192.0.2.123', lines('            set key-id abc\n            set key-id 3\n')));
    expect(failuresOf(NtpServerAuthentication, fixed)).toEqual([]);
    const broken = ntp('    set type custom\n', server(1, '192.0.2.123', lines('            set key-id 3\n            set key-id abc\n')));
    expect(failuresOf(NtpServerAuthentication, broken)).toHaveLength(1);
  });

  describe('the key type (RFC 8573 deprecates MD5)', () => {
    const scanned = (config: string) =>
      new RuleEngine()
        .run(ConfigDocument.from({ roots: parseFortigate(config), text: config, vendor: FortinetFortiGateSchema }), [NtpServerAuthentication])
        .filter((r) => r.ruleId === NtpServerAuthentication.id);
    const header = (release: string) => `#config-version=FGT60F-${release}-FW-build1234-240101:opmode=0:vdom=0:user=admin\n`;
    const entry = (extra: string) =>
      ntp('    set type custom\n', server(1, '192.0.2.123', `\n            set authentication enable\n            set key ENC placeholder-not-a-key\n            set key-id 1${extra}`));

    test.each([
      ['key-type MD5', '\n            set key-type MD5'],
      ['key-type md5', '\n            set key-type md5'],
      ['key-type SHA256 replaced by MD5', '\n            set key-type SHA256\n            set key-type MD5'],
    ])('reports %s as a warning on any release (it passed before)', (_case, extra) => {
      for (const head of ['', header('7.2.8')]) {
        const failures = scanned(`${head}${entry(extra)}`).filter((r) => !r.passed);
        expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit 1' }]);
        expect(failures[0]?.message).toContain('authenticates with MD5 (key-type');
        expect(failures[0]?.message).toContain('RFC 8573 deprecates');
        expect(failures[0]?.message).not.toContain('placeholder-not-a-key');
      }
    });

    test.each([
      ['SHA1', ['', header('7.4.3'), header('8.0.0')]],
      ['"sha256"', ['', header('7.4.4'), header('7.6.0'), header('8.0.0')]],
      ['AES128', [header('8.0.0')]],
    ])('key-type %s passes for the documented release options', (type, headers) => {
      for (const head of headers) {
        expect(scanned(`${head}${entry(`\n            set key-type ${type}`)}`)).toMatchObject([{ passed: true }]);
      }
    });

    test.each([
      ['7.6.0', 'AES128', 'outside the documented options for FortiOS 7.6.0'],
      ['7.4.3', 'SHA256', 'outside the documented options for FortiOS 7.4.3'],
      ['6.0.4', 'SHA1', 'outside the documented options for FortiOS 6.0.4'],
      ['', 'AES128', 'does not show its FortiOS release'],
      ['8.0.0', 'unlisted', 'sets an unrecognized key-type'],
    ])('key-type %s / %s leaves authentication unconfirmed', (release, type, message) => {
      const results = scanned(`${release ? header(release) : ''}${entry(`\n            set key-type ${type}`)}`);
      expect(results).toMatchObject([{ passed: false, level: 'info', nodeId: 'edit 1' }]);
      expect(results[0]?.message).toContain(message);
      expect(results[0]?.message).not.toContain('placeholder-not-a-key');
    });

    test.each(['7.4.4', '7.4.8', '7.6.0', '8.0.0', '6.0.4'])('an unset key-type on FortiOS %s is MD5, the default, and a warning', (release) => {
      const failures = scanned(`${header(release)}${entry('')}`).filter((r) => !r.passed);
      expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit 1' }]);
      expect(failures[0]?.message).toContain(`key-type is not set, and the FortiOS ${release} default is MD5`);
    });

    test.each(['6.2.16', '6.4.9', '7.0.12', '7.2.11', '7.4.3'])('an unset key-type on FortiOS %s, where the documents differ, is an info', (release) => {
      const failures = scanned(`${header(release)}${entry('')}`).filter((r) => !r.passed);
      expect(failures).toMatchObject([{ level: 'info', nodeId: 'edit 1' }]);
      expect(failures[0]?.message).toContain(`may authenticate with MD5 (key-type is not set, and for FortiOS ${release} Fortinet's documents differ`);
    });

    test('an unset key-type with the release unknown is an info that says why', () => {
      for (const head of ['', '#config-version=unknown:opmode=0\n']) {
        const failures = scanned(`${head}${entry('')}`).filter((r) => !r.passed);
        expect(failures).toMatchObject([{ level: 'info', nodeId: 'edit 1' }]);
        expect(failures[0]?.message).toContain('the default is MD5 from FortiOS 7.4.4 and 7.6.0');
        expect(failures[0]?.message).toContain('#config-version=');
      }
    });

    test('an unset key-type with ntpv3 enabled is MD5 and a warning on every release', () => {
      for (const head of ['', header('7.2.8'), header('8.0.0')]) {
        const failures = scanned(`${head}${entry('\n            set ntpv3 enable')}`).filter((r) => !r.passed);
        expect(failures).toMatchObject([{ level: 'warning' }]);
        expect(failures[0]?.message).toContain('authenticates with MD5 (ntpv3 enable, and NTPv3 supports only MD5)');
        expect(failures[0]?.message).toContain('"ntpv3 disable"');
      }
    });

    test.each([
      ['7.4.4', 'SHA1'],
      ['7.4.4', 'SHA256'],
      ['8.0.0', 'AES128'],
      ['8.0.0', 'sha256'],
    ])('ntpv3 enable on FortiOS %s is reported whatever key-type %s says (it passed before)', (release, type) => {
      for (const order of [`\n            set ntpv3 enable\n            set key-type ${type}`, `\n            set key-type ${type}\n            set ntpv3 enable`]) {
        const failures = scanned(`${header(release)}${entry(order)}`).filter((r) => !r.passed);
        expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit 1' }]);
        expect(failures[0]?.message).toContain(`uses NTPv3 (ntpv3 enable), which supports only MD5 authentication, so its key-type ${type} does not work`);
        expect(failures[0]?.message).toContain('Set "ntpv3 disable" and set "key-type SHA256"');
      }
    });

    test('ntpv3 disable with a non-MD5 key-type passes', () => {
      expect(scanned(`${header('7.4.4')}${entry('\n            set ntpv3 disable\n            set key-type SHA256')}`)).toMatchObject([{ passed: true }]);
    });

    test.each([
      ['6.0.4', 'FortiOS 6.0.4 offers only MD5 for NTP authentication', 'needs an upgrade', 'key-type SHA256'],
      ['7.2.8', 'On FortiOS 7.2.8, keep NTPv4 ("ntpv3 disable", the default) and authenticate with SHA1', '"key-type SHA1" selects', 'key-type SHA256'],
      ['7.4.3', 'On FortiOS 7.4.3, keep NTPv4', 'authenticate with SHA1', 'AES128'],
      ['7.4.4', 'Set "key-type SHA256", the same type as on the server.', 'RFC 8573 deprecates MD5', 'AES128'],
      ['7.6.0', 'Set "key-type SHA256", the same type as on the server.', 'RFC 8573 deprecates MD5', 'AES128'],
      ['8.0.0', 'Set "key-type SHA256" or "key-type AES128", the same type as on the server.', 'RFC 8573 deprecates MD5', 'upgrade'],
    ])('the advice for an MD5 key fits FortiOS %s', (release, advice, also, absent) => {
      const failures = scanned(`${header(release)}${entry('\n            set key-type MD5')}`).filter((r) => !r.passed);
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).toContain(advice);
      expect(failures[0]?.message).toContain(also);
      expect(failures[0]?.message).not.toContain(absent);
    });

    test('with the release unknown, the advice covers every release range', () => {
      const failures = scanned(entry('\n            set key-type MD5')).filter((r) => !r.passed);
      expect(failures[0]?.message).toContain('Set "key-type SHA256" (FortiOS 7.4.4 and later; 8.0 also offers AES128), or authenticate with SHA1 over NTPv4 on 6.2 to 7.4.3');
      expect(failures[0]?.message).toContain('releases before 6.2 offer only MD5');
    });

    test('the advice is added after a bad key-id too', () => {
      const failures = scanned(`${header('6.0.4')}${ntp('    set type custom\n', server(1, '192.0.2.123', '\n            set authentication enable\n            set key ENC placeholder\n            set key-id 0'))}`).filter((r) => !r.passed);
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).toContain('key-id is 0');
      expect(failures[0]?.message).toContain('The entry also authenticates with MD5 (key-type is not set, and the FortiOS 6.0.4 default is MD5)');
      expect(failures[0]?.message).toContain('needs an upgrade');
    });

    test('a key-type set and then unset returns to the release default', () => {
      const failures = scanned(`${header('7.6.0')}${entry('\n            set key-type SHA256\n            unset key-type')}`).filter((r) => !r.passed);
      expect(failures).toMatchObject([{ level: 'warning' }]);
      expect(failures[0]?.message).toContain('default is MD5');
    });

    test('a bad key-id and MD5 on one entry give one warning that names both', () => {
      const config = ntp('    set type custom\n', server(1, '192.0.2.123', '\n            set authentication enable\n            set key ENC placeholder\n            set key-id 0\n            set key-type MD5'));
      const failures = failuresOf(NtpServerAuthentication, config);
      expect(failures).toMatchObject([{ level: 'warning', nodeId: 'edit 1' }]);
      expect(failures[0]?.message).toContain('key-id is 0');
      expect(failures[0]?.message).toContain('The entry also authenticates with MD5 (key-type MD5)');
    });

    test('the block-level key-type for server-mode is not read', () => {
      const config = ntp('    set type custom\n    set key-type MD5\n', server(1, '192.0.2.123', '\n            set authentication enable\n            set key ENC placeholder\n            set key-id 1\n            set key-type SHA256'));
      expect(failuresOf(NtpServerAuthentication, config)).toEqual([]);
    });
  });

  test('reads every config ntpserver subsection and entries placed directly in the block (a second one was not read before)', () => {
    const config = `config system ntp
    set ntpsync enable
    set type custom
    config ntpserver
${server(1, '192.0.2.123', keyed)}    end
    config ntpserver
${server(2, '198.51.100.7')}    end
${server(3, '203.0.113.9')}end
`;
    const failures = failuresOf(NtpServerAuthentication, config);
    expect(failures.map((f) => f.nodeId).sort()).toEqual(['edit 2', 'edit 3']);
    expect(failures.every((f) => f.level === 'warning')).toBe(true);
  });
});

describe('FGT-ROUTE-001: OSPF authentication', () => {
  const interfaces = `config system interface
    edit "port1"
        set vdom "root"
        set ip 10.11.101.1 255.255.255.0
    next
    edit "port2"
        set vdom "root"
        set ip 10.11.102.1/24
    next
    edit "port3"
        set vdom "root"
        set ip 192.168.102.1 255.255.255.0
    next
end
`;
  const ospf = (area: string, ospfInterfaces: string, extra = '') => `config router ospf
    set router-id 10.11.101.1${extra}
    config area
        edit 0.0.0.0${area}
        next
    end
    config ospf-interface
${ospfInterfaces}    end
    config network
        edit 1
            set prefix 10.11.0.0 255.255.0.0
        next
        edit 2
            set prefix 192.168.102.0 255.255.255.0
        next
    end
end
`;
  const entry = (name: string, iface: string, extra = '') => `        edit "${name}"
            set interface "${iface}"${extra}
        next
`;
  const digest = '\n            set authentication message-digest\n            set keychain "ospf-keys"';
  const allDigest = `${entry('p1', 'port1', digest)}${entry('p2', 'port2', digest)}${entry('p3', 'port3', digest)}`;
  const md5Keys = '\n            config md5-keys\n                edit 1\n                    set key-string ENC key-placeholder\n                next\n            end';
  const allKeyed = `${entry('p1', 'port1', md5Keys)}${entry('p2', 'port2', md5Keys)}${entry('p3', 'port3', md5Keys)}`;

  test.each([
    ['only a router id', 'config router ospf\n    set router-id 10.11.101.1\nend\n'],
    ['areas and interfaces but no network', 'config router ospf\n    config area\n        edit 0.0.0.0\n        next\n    end\n    config ospf-interface\n        edit "p1"\n            set interface "port1"\n        next\n    end\nend\n'],
    ['an empty network block', 'config router ospf\n    config network\n    end\nend\n'],
  ])('does not judge OSPF that is not in use: %s', (_name, config) => {
    const results = runRule(OspfAuthentication, `${interfaces}${config}`);
    expect(results).toHaveLength(1);
    expect(results[0]).toMatchObject({ passed: true, nodeId: 'config router ospf' });
    expect(results[0]?.message).toContain('not in use');
  });

  test('ignores config router ospf6', () => {
    expect(runRule(OspfAuthentication, 'config router ospf6\n    set router-id 10.11.101.1\nend\n')).toEqual([]);
  });

  test('defaults: no area or interface setting means no authentication on every OSPF interface', () => {
    const failures = failuresOf(OspfAuthentication, `${interfaces}${ospf('', entry('p1', 'port1'))}`);
    expect(failures.map((f) => [f.nodeId, f.level])).toEqual([
      ['edit "p1"', 'warning'],
      ['edit 1', 'warning'],
      ['edit 2', 'warning'],
    ]);
    expect(failures[0]?.message).toContain('area 0.0.0.0 (no authentication)');
    expect(failures[1]?.message).toContain('port2');
    expect(failures[2]?.message).toContain('port3');
  });

  test('passes when the area uses message-digest (7.0.1 and later) or md5 (earlier releases) and every interface has a key', () => {
    for (const type of ['message-digest', 'md5', 'MESSAGE-DIGEST']) {
      const results = runRule(OspfAuthentication, `${interfaces}${ospf(`\n            set authentication ${type}`, allKeyed)}`);
      expect(results).toMatchObject([{ passed: true, nodeId: 'config router ospf' }]);
      expect(results[0]?.message).toContain('and has a key of its own');
    }
  });

  test('passes when every OSPF interface sets message-digest itself, whatever the area', () => {
    expect(failuresOf(OspfAuthentication, `${interfaces}${ospf('', allDigest)}`)).toEqual([]);
  });

  test('reports plain-text authentication on an interface entry, over a digest area', () => {
    const config = `${interfaces}${ospf('\n            set authentication message-digest', `${entry('p1', 'port1', '\n            set authentication text\n            set authentication-key ENC placeholder')}${entry('p2', 'port2', md5Keys)}${entry('p3', 'port3', md5Keys)}`)}`;
    const failures = failuresOf(OspfAuthentication, config);
    expect(failures).toHaveLength(1);
    expect(failures[0]?.nodeId).toBe('edit "p1"');
    expect(failures[0]?.message).toContain('plain-text');
    expect(failures[0]?.message).not.toContain('placeholder');
  });

  test('reports a plain-text area for interfaces that do not set their own', () => {
    const failures = failuresOf(OspfAuthentication, `${interfaces}${ospf('\n            set authentication text', `${entry('p1', 'port1')}${entry('p2', 'port2', digest)}`)}`);
    expect(failures.map((f) => f.nodeId)).toEqual(['edit "p1"', 'edit 2']);
    expect(failures[0]?.message).toContain('area 0.0.0.0 (plain-text authentication)');
  });

  test('an unset interface authentication falls back to the area', () => {
    const unset = entry('p1', 'port1', '\n            set authentication message-digest\n            unset authentication');
    const failures = failuresOf(OspfAuthentication, `${interfaces}${ospf('', `${unset}${entry('p2', 'port2', digest)}${entry('p3', 'port3', digest)}`)}`);
    expect(failures.map((f) => f.nodeId)).toEqual(['edit "p1"']);
  });

  test('passive interfaces are not judged', () => {
    const config = `${interfaces}${ospf('', `${entry('p1', 'port1', digest)}${entry('p2', 'port2', digest)}`, '\n    set passive-interface "port3"')}`;
    expect(failuresOf(OspfAuthentication, config)).toEqual([]);
  });

  test('an interface outside every OSPF network is not judged', () => {
    const outside = interfaces.replace('end\n', '    edit "port9"\n        set vdom "root"\n        set ip 172.16.9.1 255.255.255.0\n    next\nend\n');
    const config = `${outside}${ospf('', `${allDigest}${entry('p9', 'port9')}`)}`;
    expect(failuresOf(OspfAuthentication, config)).toEqual([]);
  });

  test('area ids compare as numbers and the entry address is read from set ip', () => {
    const config = `${interfaces}${ospf('', allDigest)}`
      .replace('edit 0.0.0.0', 'edit 0.0.0.0\n        next\n        edit 1\n            set authentication message-digest')
      .replace('set prefix 192.168.102.0 255.255.255.0', 'set prefix 192.168.102.0 255.255.255.0\n            set area 0.0.0.1')
      .replace(entry('p3', 'port3', digest), entry('p3', 'port3', '\n            set ip 192.168.102.1\n            set keychain "ospf-keys"'));
    expect(failuresOf(OspfAuthentication, config)).toEqual([]);
  });

  test('a fragment without config system interface is judged from the OSPF block alone', () => {
    expect(failuresOf(OspfAuthentication, ospf('', '')).map((f) => f.nodeId)).toEqual(['edit 1', 'edit 2']);
    expect(failuresOf(OspfAuthentication, ospf('', entry('p1', 'port1', digest)))).toEqual([]);
    const unknown = failuresOf(OspfAuthentication, ospf('', entry('p1', 'port1')));
    expect(unknown.map((f) => f.nodeId)).toEqual(['edit "p1"']);
    expect(unknown[0]?.message).toContain('its area is not known');
  });

  test('VDOM layout: only interfaces of the OSPF VDOM are judged', () => {
    const config = `config global
config system interface
    edit "port1"
        set vdom "root"
        set ip 10.11.101.1 255.255.255.0
    next
    edit "port5"
        set vdom "vd2"
        set ip 10.11.101.5 255.255.255.0
    next
end
end
config vdom
edit root
${ospf('', '')}next
end
`;
    const failures = failuresOf(OspfAuthentication, config);
    expect(failures).toHaveLength(1);
    expect(failures[0]?.nodeId).toBe('edit 1');
    expect(failures[0]?.message).toContain('port1');
    expect(failures[0]?.message).not.toContain('port5');
  });

  test('secondary addresses place an interface in a network', () => {
    const secondary = `config system interface
    edit "port4"
        set ip 172.16.4.1 255.255.255.0
        config secondaryip
            edit 1
                set ip 10.11.104.1 255.255.255.0
            next
        end
    next
end
`;
    const failures = failuresOf(OspfAuthentication, `${secondary}${ospf('', '')}`);
    expect(failures.map((f) => f.nodeId)).toEqual(['edit 1']);
    expect(failures[0]?.message).toContain('port4');
  });

  describe('a network that covers every interface (mask 0.0.0.0, or no prefix)', () => {
    const anyNetwork = (prefixLine: string, area = '', ospfInterfaces = '', extra = '') => `config router ospf
    set router-id 10.11.101.1${extra}
    config area
        edit 0.0.0.0${area}
        next
    end
    config ospf-interface
${ospfInterfaces}    end
    config network
        edit 1${prefixLine}
        next
    end
end
`;
    const withLoopback = interfaces.replace('end\n', '    edit "lo0"\n        set vdom "root"\n        set ip 10.255.0.1 255.255.255.255\n        set type loopback\n    next\n    edit "port7"\n        set vdom "root"\n        set mode dhcp\n    next\nend\n');

    test.each([
      ['set prefix 0.0.0.0 0.0.0.0', '\n            set prefix 0.0.0.0 0.0.0.0'],
      ['set prefix 0.0.0.0/0', '\n            set prefix 0.0.0.0/0'],
      ['set prefix 0.0.0.0/0.0.0.0', '\n            set prefix 0.0.0.0/0.0.0.0'],
      ['set prefix "0.0.0.0" "0.0.0.0"', '\n            set prefix "0.0.0.0" "0.0.0.0"'],
      ['no prefix line', ''],
      ['a prefix that is unset', '\n            set prefix 10.11.0.0 255.255.0.0\n            unset prefix'],
    ])('%s covers every interface, DHCP ones included and loopbacks left out', (_name, prefixLine) => {
      const failures = failuresOf(OspfAuthentication, `${withLoopback}${anyNetwork(prefixLine)}`);
      expect(failures).toHaveLength(1);
      expect(failures[0]).toMatchObject({ nodeId: 'edit 1', level: 'warning' });
      expect(failures[0]?.message).toContain('OSPF network 0.0.0.0/0 (entry 1, all interfaces');
      expect(failures[0]?.message).toContain('interface(s) port1, port2, port3, port7 (mode dhcp),');
      expect(failures[0]?.message).not.toContain('lo0');
      if (prefixLine === '' || prefixLine.includes('unset')) expect(failures[0]?.message).toContain('prefix not set, FortiOS default 0.0.0.0 0.0.0.0');
    });

    test('passes when the area uses message-digest, or every interface sets it, with keys', () => {
      expect(runRule(OspfAuthentication, `${interfaces}${anyNetwork('', '\n            set authentication message-digest', allKeyed)}`))
        .toMatchObject([{ passed: true, nodeId: 'config router ospf' }]);
      expect(failuresOf(OspfAuthentication, `${interfaces}${anyNetwork('\n            set prefix 0.0.0.0 0.0.0.0', '', allDigest)}`)).toEqual([]);
    });

    test('an interface entry without its own type takes the area of the all-interfaces network', () => {
      const failures = failuresOf(OspfAuthentication, `${interfaces}${anyNetwork('\n            set prefix 0.0.0.0/0', '\n            set authentication text', `${entry('p1', 'port1')}${entry('p2', 'port2', digest)}${entry('p3', 'port3', digest)}`)}`);
      expect(failures.map((f) => f.nodeId)).toEqual(['edit "p1"']);
      expect(failures[0]?.message).toContain('area 0.0.0.0 (plain-text authentication)');
    });

    test('passive interfaces are skipped', () => {
      const config = `${interfaces}${anyNetwork('', '', `${entry('p1', 'port1', digest)}`, '\n    set passive-interface "port2" "port3"')}`;
      expect(failuresOf(OspfAuthentication, config)).toEqual([]);
    });

    test('VDOM layout: only interfaces of the OSPF VDOM are covered', () => {
      const config = `config global
config system interface
    edit "port1"
        set vdom "root"
        set ip 10.11.101.1 255.255.255.0
    next
    edit "port5"
        set vdom "vd2"
        set ip 172.16.5.1 255.255.255.0
    next
end
end
config vdom
edit root
${anyNetwork('\n            set prefix 0.0.0.0 0.0.0.0')}next
end
`;
      const failures = failuresOf(OspfAuthentication, config);
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).toContain('port1');
      expect(failures[0]?.message).not.toContain('port5');
    });

    test('a secondary address alone places an interface in the network', () => {
      const secondary = `config system interface
    edit "port4"
        config secondaryip
            edit 1
                set ip 10.11.104.1 255.255.255.0
            next
        end
    next
end
`;
      const failures = failuresOf(OspfAuthentication, `${secondary}${anyNetwork('')}`);
      expect(failures[0]?.message).toContain('port4');
    });

    test('a digest area over every interface reports interfaces without an entry, and so without a key', () => {
      const failures = failuresOf(OspfAuthentication, `${interfaces}${anyNetwork('\n            set prefix 0.0.0.0/0', '\n            set authentication message-digest', entry('p1', 'port1', md5Keys))}`);
      expect(failures).toMatchObject([{ nodeId: 'edit 1', level: 'warning' }]);
      expect(failures[0]?.message).toContain('which uses message-digest authentication, covers interface(s) port2, port3, which have no "config ospf-interface" entry');
      expect(failures[0]?.message).toContain('key ID 0');
    });

    test('nothing to judge (a wildcard network whose only interface has no address) says so', () => {
      const bare = 'config system interface\n    edit "wan1"\n        set vdom "root"\n    next\nend\n';
      const results = runRule(OspfAuthentication, `${bare}${anyNetwork('', '\n            set authentication message-digest')}`);
      expect(results).toMatchObject([{ passed: true, nodeId: 'config router ospf' }]);
      expect(results[0]?.message).toContain('No OSPF interface was found to judge');
      expect(results[0]?.message).not.toContain('Every OSPF interface');
    });

    test.each(['dhcp', 'pppoe', 'PPPoE'])('an interface with mode %s and no entry is judged like the others in the area', (mode) => {
      const dynamic = `config system interface\n    edit "wan1"\n        set vdom "root"\n        set mode ${mode}\n    next\nend\n`;
      const failures = failuresOf(OspfAuthentication, `${dynamic}${anyNetwork('', '\n            set authentication message-digest')}`);
      expect(failures).toMatchObject([{ nodeId: 'edit 1', level: 'warning' }]);
      expect(failures[0]?.message).toContain(`covers interface(s) wan1 (mode ${mode.toLowerCase()}), which have no "config ospf-interface" entry`);
    });

    test('an entry for a DHCP interface without its own type takes the area of the all-interfaces network', () => {
      const dynamic = withLoopback.replace(/ {4}edit "lo0"[\s\S]*?next\r?\n/, '');
      const ospfInterfaces = `${entry('p1', 'port1', digest)}${entry('p2', 'port2', digest)}${entry('p3', 'port3', digest)}${entry('p7', 'port7')}`;
      const failures = failuresOf(OspfAuthentication, `${dynamic}${anyNetwork('', '\n            set authentication text', ospfInterfaces)}`);
      expect(failures).toMatchObject([{ nodeId: 'edit "p7"', level: 'warning' }]);
      expect(failures[0]?.message).toContain('takes the authentication of area 0.0.0.0 (plain-text authentication)');
    });

    test('a loopback is not judged, with or without an entry, unless its entry sets a network type', () => {
      const keyedDigest = `${entry('p1', 'port1', md5Keys)}${entry('p2', 'port2', md5Keys)}${entry('p3', 'port3', md5Keys)}`;
      const noDhcp = withLoopback.replace(/ {4}edit "port7"[\s\S]*?next\r?\n/, '');
      const results = runRule(OspfAuthentication, `${noDhcp}${anyNetwork('', '\n            set authentication message-digest', keyedDigest)}`);
      expect(results).toMatchObject([{ passed: true, nodeId: 'config router ospf' }]);
      expect(results[0]?.message).toContain('Loopback interface(s) lo0 are not judged');
      const withEntry = `${keyedDigest}${entry('lo', 'lo0')}`;
      expect(failuresOf(OspfAuthentication, `${noDhcp}${anyNetwork('', '\n            set authentication message-digest', withEntry)}`)).toEqual([]);
      const pointToPoint = `${keyedDigest}${entry('lo', 'lo0', '\n            set network-type point-to-point')}`;
      const failures = failuresOf(OspfAuthentication, `${noDhcp}${anyNetwork('', '\n            set authentication message-digest', pointToPoint)}`);
      expect(failures).toMatchObject([{ nodeId: 'edit "lo"', level: 'warning' }]);
      expect(failures[0]?.message).toContain('takes message-digest authentication from area 0.0.0.0 but has no');
    });

    test('a text entry gets no finding of its own on a loopback without a network type or on a passive interface', () => {
      const keyedDigest = `${entry('p1', 'port1', md5Keys)}${entry('p2', 'port2', md5Keys)}${entry('p3', 'port3', md5Keys)}`;
      const noDhcp = withLoopback.replace(/ {4}edit "port7"[\s\S]*?next\r?\n/, '');
      const text = '\n            set authentication text';
      const area = '\n            set authentication message-digest';
      expect(failuresOf(OspfAuthentication, `${noDhcp}${anyNetwork('', area, `${keyedDigest}${entry('lo', 'lo0', text)}`)}`)).toEqual([]);
      const passive = `${entry('p1', 'port1', md5Keys)}${entry('p2', 'port2', md5Keys)}${entry('p3', 'port3', text)}`;
      expect(failuresOf(OspfAuthentication, `${noDhcp}${anyNetwork('', area, passive, '\n    set passive-interface "port3"')}`)).toEqual([]);
      const judged = failuresOf(OspfAuthentication, `${noDhcp}${anyNetwork('', area, passive)}`);
      expect(judged).toMatchObject([{ nodeId: 'edit "p3"', level: 'warning' }]);
    });
  });

  describe('message-digest needs a key on the interface', () => {
    const digestArea = '\n            set authentication message-digest';
    const own = (keys: string) => `\n            set authentication message-digest${keys}`;

    test.each([
      ['a config md5-keys entry with a key-string', md5Keys],
      ['a keychain (7.6.0 reference)', '\n            set keychain "ospf-keys"'],
      ['an md5-keychain (6.2.3 and 6.4.16 references)', '\n            set md5-keychain "ospf-keys"'],
      ['a 6.0-style md5-key line', '\n            set md5-key 6 ENC key-placeholder'],
      ['an md5-keys line', '\n            set md5-keys 1 ENC key-placeholder'],
    ])('passes an interface with its own digest type and %s', (_case, keys) => {
      const config = `${interfaces}${ospf('', `${entry('p1', 'port1', own(keys))}${entry('p2', 'port2', digest)}${entry('p3', 'port3', digest)}`)}`;
      expect(failuresOf(OspfAuthentication, config)).toEqual([]);
    });

    test.each([
      ['no key at all', ''],
      ['an md5-keys entry without a key-string', '\n            config md5-keys\n                edit 1\n                next\n            end'],
      ['an empty keychain', '\n            set keychain ""'],
      ['a keychain that is unset', '\n            set keychain "ospf-keys"\n            unset keychain'],
    ])('warns for an interface with its own digest type and %s', (_case, keys) => {
      const config = `${interfaces}${ospf('', `${entry('p1', 'port1', own(keys))}${entry('p2', 'port2', digest)}${entry('p3', 'port3', digest)}`)}`;
      const failures = failuresOf(OspfAuthentication, config);
      expect(failures).toMatchObject([{ nodeId: 'edit "p1"', level: 'warning' }]);
      expect(failures[0]?.message).toContain('uses message-digest authentication but has no "config md5-keys" entry with a key-string');
      expect(failures[0]?.message).toContain('key ID 0');
      expect(failures[0]?.message).not.toContain('key-placeholder');
    });

    test('an interface inheriting a digest area needs a key; with one it passes', () => {
      const noKey = failuresOf(OspfAuthentication, `${interfaces}${ospf(digestArea, `${entry('p1', 'port1')}${entry('p2', 'port2', md5Keys)}${entry('p3', 'port3', md5Keys)}`)}`);
      expect(noKey).toMatchObject([{ nodeId: 'edit "p1"', level: 'warning' }]);
      expect(noKey[0]?.message).toContain('takes message-digest authentication from area 0.0.0.0 but has no');
      expect(failuresOf(OspfAuthentication, `${interfaces}${ospf(digestArea, allKeyed)}`)).toEqual([]);
    });

    test("Fortinet's tip: a digest area, port2 with key 10 and port3 with an empty entry reports port3 only", () => {
      const tip = `config system interface
    edit "port2"
        set ip 10.171.0.1 255.255.240.0
    next
    edit "port3"
        set ip 10.121.0.1 255.255.240.0
    next
end
config router ospf
    set router-id 10.171.0.1
    config area
        edit 0.0.0.0
            set authentication message-digest
        next
    end
    config ospf-interface
        edit "port2"
            set interface "port2"
            config md5-keys
                edit 10
                    set key-string ENC key-placeholder
                next
            end
        next
        edit "port3"
            set interface "port3"
        next
    end
    config network
        edit 1
            set prefix 10.171.0.0 255.255.240.0
        next
        edit 2
            set prefix 10.121.0.0 255.255.240.0
        next
    end
end
`;
      const failures = failuresOf(OspfAuthentication, tip);
      expect(failures.map((f) => f.nodeId)).toEqual(['edit "port3"']);
    });

    test('a digest area reports covered interfaces that have no entry', () => {
      const failures = failuresOf(OspfAuthentication, `${interfaces}${ospf(digestArea, entry('p1', 'port1', md5Keys))}`);
      expect(failures.map((f) => f.nodeId)).toEqual(['edit 1', 'edit 2']);
      expect(failures[0]?.message).toContain('port2');
      expect(failures[1]?.message).toContain('port3');
      expect(failures[0]?.message).toContain('which have no "config ospf-interface" entry and so no "config md5-keys" entry');
    });

    test('passive interfaces without a key are skipped', () => {
      const config = `${interfaces}${ospf(digestArea, entry('p1', 'port1', own('')), '\n    set passive-interface "port1" "port2" "port3"')}`;
      expect(failuresOf(OspfAuthentication, config)).toEqual([]);
    });

    test('a fragment with a digest area and no interface entry is reported at the network', () => {
      const failures = failuresOf(OspfAuthentication, ospf(digestArea, ''));
      expect(failures.map((f) => f.nodeId)).toEqual(['edit 1', 'edit 2']);
      expect(failures[0]?.message).toContain('no "config ospf-interface" entry sets a key');
    });

    test('an entry whose address is unknown needs a key when an area uses digest', () => {
      const failures = failuresOf(OspfAuthentication, ospf(digestArea, entry('p9', 'port9')));
      expect(failures.map((f) => f.nodeId)).toEqual(['edit "p9"']);
      expect(failures[0]?.message).toContain('its area is not known');
      expect(failuresOf(OspfAuthentication, ospf(digestArea, entry('p9', 'port9', md5Keys)))).toEqual([]);
    });

    test('a keyed entry whose address is unknown is an info when not every area uses digest', () => {
      const mixed = ospf(digestArea, entry('p9', 'port9', md5Keys)).replace('set prefix 192.168.102.0 255.255.255.0', 'set prefix 192.168.102.0 255.255.255.0\n            set area 0.0.0.1');
      const failures = failuresOf(OspfAuthentication, mixed);
      expect(failures).toMatchObject([{ nodeId: 'edit "p9"', level: 'info' }]);
      expect(failures[0]?.message).toContain('its area could not be determined');
      expect(failures[0]?.message).toContain('area 0.0.0.1 (no authentication)');
    });

    test('VDOM layout: only interfaces of the OSPF VDOM are named', () => {
      const config = `config global
config system interface
    edit "port1"
        set vdom "root"
        set ip 10.11.101.1 255.255.255.0
    next
    edit "port5"
        set vdom "vd2"
        set ip 10.11.101.5 255.255.255.0
    next
end
end
config vdom
edit root
${ospf(digestArea, '')}next
end
`;
      const failures = failuresOf(OspfAuthentication, config);
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).toContain('port1');
      expect(failures[0]?.message).not.toContain('port5');
    });
  });

  describe('an interface entry with status disable is read as no entry', () => {
    const off = '\n            set status disable';

    test('a disabled digest entry leaves its interface without an entry, and the network says why', () => {
      const ospfInterfaces = `${entry('p1', 'port1', `${digest}${off}`)}${entry('p2', 'port2', digest)}${entry('p3', 'port3', digest)}`;
      const failures = failuresOf(OspfAuthentication, `${interfaces}${ospf('', ospfInterfaces)}`);
      expect(failures).toMatchObject([{ nodeId: 'edit 1', level: 'warning' }]);
      expect(failures[0]?.message).toContain('covers interface(s) port1, which have no "config ospf-interface" entry');
      expect(failures[0]?.message).toContain('the "config ospf-interface" entry of port1 has status disable');
    });

    test('a disabled text entry is not reported as text; the area decides', () => {
      const text = '\n            set authentication text\n            set authentication-key ENC placeholder';
      const ospfInterfaces = `${entry('p1', 'port1', `${text}${off}`)}${entry('p2', 'port2', md5Keys)}${entry('p3', 'port3', md5Keys)}`;
      const config = `${interfaces}${ospf('\n            set authentication message-digest', ospfInterfaces)}`;
      const failures = failuresOf(OspfAuthentication, config);
      expect(failures.map((f) => f.nodeId)).toEqual(['edit 1']);
      expect(failures[0]?.message).not.toContain('plain-text');
      expect(failures[0]?.message).toContain('port1');
    });

    test('unset status restores the default enable', () => {
      const ospfInterfaces = `${entry('p1', 'port1', `${digest}${off}\n            unset status`)}${entry('p2', 'port2', digest)}${entry('p3', 'port3', digest)}`;
      expect(failuresOf(OspfAuthentication, `${interfaces}${ospf('', ospfInterfaces)}`)).toEqual([]);
    });

    test('a fragment whose only entry is disabled is judged at the networks', () => {
      const failures = failuresOf(OspfAuthentication, ospf('', entry('p1', 'port1', `${digest}${off}`)));
      expect(failures.map((f) => f.nodeId)).toEqual(['edit 1', 'edit 2']);
      expect(failures[0]?.message).toContain('the "config ospf-interface" entry of port1 has status disable');
    });
  });
});
