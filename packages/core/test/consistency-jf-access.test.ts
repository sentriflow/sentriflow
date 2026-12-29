import { describe, expect, test } from 'bun:test';
import { ConfigDocument, FortinetFortiGateSchema, JuniperJunOSSchema, SchemaAwareParser } from '../src';
import { extractConsistency } from '../src/consistency/extract';
import { noticeKeysFor } from '../src/consistency/notices';

function profile(vendor: typeof JuniperJunOSSchema | typeof FortinetFortiGateSchema, ...lines: string[]) {
  const parser = new SchemaAwareParser({ vendor });
  const text = lines.join('\n');
  return extractConsistency(ConfigDocument.from({
    roots: parser.parse(text), vendor, text, inputFormat: parser.getInputFormat(), warnings: parser.getWarnings(),
  }), vendor.id)!;
}

const fingerprint = (text: string) => noticeKeysFor(text).exact;

describe('Junos consistency access settings', () => {
  test('compares configured banners, SSH, AAA, class timeouts and SNMP from set format', () => {
    const read = profile(JuniperJunOSSchema,
      'set system host-name edge',
      'set system login message "Unauthorized access prohibited.\\nSynthetic warning"',
      'set system login announcement "Synthetic post-login warning"',
      'set system services ssh protocol-version v2',
      'set system services ssh ciphers [aes256-ctr aes128-ctr]',
      'set system services ssh macs hmac-sha2-512',
      'set system services ssh macs hmac-sha2-256',
      'set system authentication-order [tacplus radius password]',
      'set system tacplus-options no-cmd-authorization',
      'set system login class Operations permissions [view network]',
      'set system login class Operations idle-timeout 005',
      'set system login user canary-admin class Operations',
      'set system login user canary-admin authentication encrypted-password "canary-admin-password"',
      'set snmp community canary-community authorization read-only',
      'set snmp v3 usm local-engine user canary-monitor authentication-sha authentication-password "canary-auth-password"',
      'set snmp v3 usm local-engine user canary-monitor privacy-aes128 privacy-password "canary-priv-password"',
    );
    expect(read.loginBanner).toMatchObject({
      values: [fingerprint('Unauthorized access prohibited.\nSynthetic warning')], lines: [2],
    });
    expect(read.execBanner).toMatchObject({ values: [fingerprint('Synthetic post-login warning')], lines: [3] });
    expect(read).toMatchObject({
      sshVersion: { values: ['server 2'], lines: [4] },
      sshCiphers: { values: ['server aes256-ctr aes128-ctr'], lines: [5] },
      sshMacs: { values: ['server hmac-sha2-512 hmac-sha2-256'], lines: [6, 7] },
      aaaAuthentication: { values: ['login tacacs+ radius local'], lines: [8] },
      aaaAuthorization: { values: ['commands tacacs+ disabled', 'login-class Operations permissions network view'], lines: [9, 10] },
      sessionTimeout: { values: ['login-class Operations 300s'], lines: [11] },
      snmpSecurity: { values: ['v1', 'v2c', 'v3 auth-priv'], lines: [14, 15, 16] },
    });
    expect(read.issues).toBeUndefined();
    expect(JSON.stringify(read)).not.toMatch(/canary-|Synthetic/);
  });

  test('reads brace-form notices with escape sequences and ignores inactive and unrelated statements', () => {
    const read = profile(JuniperJunOSSchema,
      'system {',
      '  login {',
      '    message "Use \\"approved\\" access only; otherwise stop.";',
      '    inactive: announcement "canary-inactive";',
      '    class Operations { permissions [network view]; idle-timeout 5; }',
      '  }',
      '  services { ssh { ciphers [aes128-ctr aes256-ctr]; } netconf { ssh; } }',
      '  authentication-order [password radius];',
      '}',
      'snmp { v3 { vacm { access { group PrivateName {',
      '  default-context-prefix { security-model usm { security-level privacy { read-view canary-view; } } }',
      '} } } } }',
      'groups { dormant { system { login { message "canary-unused"; } } } }',
    );
    expect(read).toMatchObject({
      loginBanner: { values: [fingerprint('Use "approved" access only; otherwise stop.')], lines: [3] },
      execBanner: { values: [], lines: [] },
      aaaAuthentication: { values: ['login local radius'], lines: [8] },
      aaaAuthorization: { values: ['login-class Operations permissions network view'], lines: [5] },
      sshCiphers: { values: ['server aes128-ctr aes256-ctr'], lines: [7] },
      snmpSecurity: { values: ['v3 auth-priv'], lines: [11] },
    });
    expect(read.issues).toBeUndefined();
    expect(JSON.stringify(read)).not.toMatch(/canary-|PrivateName/);
  });

  test('keeps resets, conflicting or unsupported settings, and inherited settings out of the vote', () => {
    const read = profile(JuniperJunOSSchema,
      'set system login message "canary-visible-one"',
      'set system login message "canary-visible-two"',
      'set system services ssh ciphers canary-unknown-cipher',
      'set system services ssh macs hmac-sha2-256',
      'delete system services ssh macs hmac-sha2-256',
      'set system login class Operations allow-commands "canary-pattern"',
      'set system login class Operations idle-timeout 9999',
      'set system authentication-order [tacplus password canary-method]',
      'set snmp apply-groups canary-inheritance',
      'set system login announcement "Explicit notice"',
    );
    expect(read).toMatchObject({
      loginBanner: null, sshCiphers: null, sshMacs: null, aaaAuthentication: null,
      aaaAuthorization: null, sessionTimeout: null, snmpSecurity: null,
      execBanner: { values: [fingerprint('Explicit notice')], lines: [10] },
      issues: {
        loginBanner: { lines: [1, 2] },
        sshCiphers: { lines: [3] },
        sshMacs: { lines: [5] },
        aaaAuthorization: { lines: [6] },
        sessionTimeout: { lines: [7] },
        aaaAuthentication: { lines: [8] },
        snmpSecurity: { lines: [9] },
      },
    });
    expect(JSON.stringify(read)).not.toContain('canary-');
  });

  test('does not treat a nested capture as empty access settings', () => {
    const read = profile(JuniperJunOSSchema, '[edit system login]', 'set system login message "canary-notice"');
    expect(read).toMatchObject({ loginBanner: null, snmpSecurity: null, issues: { loginBanner: { lines: [1] } } });
    expect(JSON.stringify(read)).not.toContain('canary-');
  });

  test('compact inline comments cannot hide a configured method or cipher', () => {
    const parsed = profile(JuniperJunOSSchema, 'system {',
      ' authentication-order [ radius /*abc*/ tacplus /* comment */ password ];',
      ' services {', '  ssh {', '   ciphers [ aes128-ctr /*x*/ aes256-ctr /*y*/ ];', '  }', ' }', '}');
    expect(parsed.aaaAuthentication?.values).toEqual(['login radius tacacs+ local']);
    expect(parsed.sshCiphers?.values).toEqual(['server aes128-ctr aes256-ctr']);
  });

  test('reads multiline brace lists and bracketed set-format SSH versions', () => {
    const brace = profile(JuniperJunOSSchema,
      'system { services { ssh {',
      '  protocol-version [',
      '    v2 /* versions in any order */',
      '    v1',
      '  ];',
      '  macs [ hmac-sha2-512',
      '    hmac-sha2-256 ];',
      '} } }',
    );
    const set = profile(JuniperJunOSSchema, 'set system services ssh protocol-version [v1 v2]');
    expect(brace.sshVersion).toEqual({ values: ['server 1 2'], lines: [2, 3, 4] });
    expect(brace.sshMacs).toEqual({ values: ['server hmac-sha2-512 hmac-sha2-256'], lines: [6, 7] });
    expect(set.sshVersion).toEqual({ values: ['server 1 2'], lines: [1] });
  });

  test('reports legacy VACM security models and withholds an unspecified model', () => {
    const declarations = [
      'set snmp v3 vacm access group canary-usm default-context-prefix security-model usm security-level privacy read-view view',
      'set snmp v3 vacm access group canary-legacy default-context-prefix security-model v1 security-level none read-view view',
      'set snmp v3 vacm access group canary-legacy default-context-prefix security-model v2c security-level none read-view view',
    ];
    const legacy = profile(JuniperJunOSSchema, ...declarations);
    expect(legacy.snmpSecurity).toEqual({ values: ['v1', 'v2c', 'v3 auth-priv'], lines: [1, 2, 3] });
    const unspecified = profile(JuniperJunOSSchema, ...declarations,
      'set snmp v3 vacm access group canary-any default-context-prefix security-model any security-level none read-view view',
    );
    expect(unspecified.snmpSecurity).toBeNull();
    expect(unspecified.issues?.snmpSecurity?.lines).toEqual([4]);
    expect(JSON.stringify([legacy, unspecified])).not.toContain('canary-');
  });
});

describe('FortiOS consistency access settings', () => {
  test('compares admin notices, independent display state, SSH, admin AAA, timeouts and SNMP', () => {
    const read = profile(FortinetFortiGateSchema,
      'config global',
      'config system global',
      'set pre-login-banner enable',
      'set post-login-banner disable',
      'set admin-ssh-v1 disable',
      'set ssh-enc-algo aes256-ctr aes128-ctr',
      'set ssh-mac-algo hmac-sha2-512 hmac-sha2-256',
      'set admintimeout 5',
      'end',
      'config system replacemsg admin "pre_admin-disclaimer-text"',
      'set buffer "Synthetic pre-login notice',
      'config system global',
      'set admin-ssh-v1 enable',
      'end',
      'Second line of the notice"',
      'set header none',
      'end',
      'config system replacemsg admin "post_admin-disclaimer-text"',
      'set buffer "Use \\"approved\\" access"',
      'end',
      'config system admin',
      'edit "canary-admin"',
      'set remote-auth enable',
      'set accprofile-override enable',
      'set remote-group "canary-remote-group"',
      'set password ENC canary-admin-password',
      'next',
      'end',
      'config system accprofile',
      'edit "Operations"',
      'set admintimeout-override enable',
      'set admintimeout 15',
      'next',
      'end',
      'config system snmp sysinfo',
      'set status enable',
      'end',
      'config system snmp community',
      'edit 1',
      'set name "canary-community"',
      'set query-v1-status disable',
      'set trap-v1-status disable',
      'set query-v2c-status enable',
      'next',
      'end',
      'config system snmp user',
      'edit "canary-monitor"',
      'set security-level auth-priv',
      'set auth-pwd ENC canary-auth-password',
      'set priv-pwd ENC canary-priv-password',
      'next',
      'end',
      'end',
    );
    expect(read.loginBanner).toMatchObject({
      values: [fingerprint('Synthetic pre-login notice\nconfig system global\nset admin-ssh-v1 enable\nend\nSecond line of the notice')],
      lines: [11],
    });
    expect(read.execBanner).toMatchObject({ values: [fingerprint('Use "approved" access')], lines: [19] });
    expect(read).toMatchObject({
      bannerDisplay: { values: ['post-login disabled', 'pre-login enabled'], lines: [3, 4] },
      sshVersion: { values: ['server 2'], lines: [5] },
      sshCiphers: { values: ['server aes256-ctr aes128-ctr'], lines: [6] },
      sshMacs: { values: ['server hmac-sha2-512 hmac-sha2-256'], lines: [7] },
      aaaAuthentication: { values: ['login remote'], lines: [23] },
      aaaAuthorization: { values: ['exec remote'], lines: [24] },
      sessionTimeout: { values: ['admin 300s', 'admin-profile Operations 900s'], lines: [8, 31, 32] },
      snmpSecurity: { values: ['agent enabled', 'v2c', 'v3 auth-priv'], lines: [36, 39, 43, 48] },
    });
    expect(read.issues).toBeUndefined();
    expect(JSON.stringify(read)).not.toMatch(/canary-|Synthetic/);
  });

  test('keeps ambiguous and out-of-scope evidence out of the vote', () => {
    const read = profile(FortinetFortiGateSchema,
      'config global',
      'config system global',
      'set pre-login-banner disable',
      'unset post-login-banner',
      'set ssh-enc-algo aes256-ctr canary-cipher',
      'set admintimeout canary-timeout',
      'end',
      'config system admin',
      'edit "canary-admin"',
      'set remote-auth enable',
      'set remote-auth disable',
      'set accprofile-override canary-override',
      'next',
      'end',
      'config system snmp user',
      'edit "canary-monitor"',
      'set security-level canary-level',
      'next',
      'end',
      'config system replacemsg admin "post_admin-disclaimer-text"',
      'set buffer "Explicit notice"',
      'end',
      'end',
      'config vdom',
      'edit root',
      'config system replacemsg admin "pre_admin-disclaimer-text"',
      'set buffer "canary-scoped-banner"',
      'end',
      'next',
      'end',
    );
    expect(read).toMatchObject({
      loginBanner: null, bannerDisplay: null, sshCiphers: null, aaaAuthentication: null, aaaAuthorization: null,
      sessionTimeout: null, snmpSecurity: null,
      execBanner: { values: [fingerprint('Explicit notice')], lines: [21] },
      sshMacs: { values: [], lines: [] },
      issues: {
        loginBanner: { lines: [26] },
        bannerDisplay: { lines: [4] },
        sshCiphers: { lines: [5] },
        sessionTimeout: { lines: [6] },
        aaaAuthentication: { lines: [10, 11] },
        aaaAuthorization: { lines: [12] },
        snmpSecurity: { lines: [17] },
      },
    });
    expect(JSON.stringify(read)).not.toContain('canary-');
  });

  test('treats unrelated replacement-message sections as opaque and never infers display state', () => {
    const read = profile(FortinetFortiGateSchema,
      'config system replacemsg http "url-block"',
      'set buffer "canary-unrelated"',
      'end',
      'config system replacemsg admin "pre_admin-disclaimer-text"',
      'set buffer "Synthetic notice"',
      'end',
    );
    expect(read).toMatchObject({
      loginBanner: { values: [fingerprint('Synthetic notice')], lines: [5] },
      execBanner: { values: [], lines: [] },
      bannerDisplay: { values: [], lines: [] },
    });
    expect(read.issues).toBeUndefined();
    expect(JSON.stringify(read)).not.toMatch(/canary-|Synthetic/);
  });
});
