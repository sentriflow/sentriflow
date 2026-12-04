import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, test } from 'bun:test';
import { CiscoNXOSSchema, RuleEngine, SchemaAwareParser } from '@sentriflow/core';
import type { ConfigNode, IRule } from '@sentriflow/core';
import { CiscoNoPlaintextPasswords, CiscoSnmpNoDefaultCommunity, NxosSecretStorage, SnmpNoRwAccess } from '../src/cisco/ios-rules';
import {
  NxosAaaAccounting,
  NxosAaaCommandAuthorization,
  NxosAaaNoneMethod,
  NxosAaaServerKey,
  NxosConsoleExecTimeout,
  NxosCopp,
  NxosLogSourceInterface,
  NxosLogTimestamps,
  NxosLoginFailureLog,
  NxosNtpAuthenticate,
  NxosNtpServerKeys,
  NxosNtpServers,
  NxosSnmpCommunityAcl,
  NxosSnmpEnforcePriv,
  NxosSnmpUserPriv,
  NxosSyslogServer,
  NxosRemoteAaaLogin,
  NxosBannerDisclosure,
  NxosBannerRequired,
  NxosLoginBlockFor,
  NxosNxapiHttp,
  NxosNxapiTls,
  NxosPasswordMinLength,
  NxosPasswordStrengthCheck,
  NxosSshAlgorithms,
  NxosSshKeyStrength,
  NxosSshLoginAttempts,
  NxosVtyAccessClass,
} from '../src/cisco/nxos-rules';
import { failures, lineOf } from './helpers/rule-test';

const parse = (config: string): ConfigNode[] => new SchemaAwareParser({ vendor: CiscoNXOSSchema }).parse(config);

const results = (rule: IRule, config: string) =>
  new RuleEngine().run(parse(config), [rule]).filter((r) => r.ruleId === rule.id);

/** The configuration parsed as an editor selection: every node has source 'snippet'. */
const snippet = (config: string): ConfigNode[] => {
  const ast = parse(config);
  const mark = (node: ConfigNode): void => {
    node.source = 'snippet';
    node.children.forEach(mark);
  };
  ast.forEach(mark);
  return ast;
};

describe('NET-SEC-001 on NX-OS', () => {
  test('password policy commands are not passwords', () => {
    const cfg = 'hostname leaf1\npassword strength-check\npassword secure-mode\npassword prompt username\n';
    expect(failures(CiscoNoPlaintextPasswords, cfg, CiscoNXOSSchema)).toEqual([]);
  });

  test('a line password is still reported', () => {
    const cfg = 'hostname leaf1\nfeature telnet\nline vty\n  password 0 example-pass\n';
    expect(failures(CiscoNoPlaintextPasswords, cfg, CiscoNXOSSchema)).toHaveLength(1);
  });
});

describe('CISCO-SEC-002 on NX-OS RadSec', () => {
  const host = 'radius-server host 192.0.2.11 key radsec auth-port 2083 acct-port 2083 authentication accounting\n';
  const head = 'hostname leaf1\nfeature password encryption aes\n';

  test('the RadSec shared secret over TLS is not judged', () => {
    expect(failures(NxosSecretStorage, `${head}radius-server secure tls\n${host}`, CiscoNXOSSchema)).toEqual([]);
  });

  test('the exemption does not depend on the order of the two lines', () => {
    expect(failures(NxosSecretStorage, `${head}${host}radius-server secure tls\n`, CiscoNXOSSchema)).toEqual([]);
  });

  test('key radsec without radius-server secure tls is a plain shared secret', () => {
    expect(failures(NxosSecretStorage, `${head}${host}`, CiscoNXOSSchema)).toHaveLength(1);
  });

  test('the DTLS key is still judged', () => {
    const cfg = `${head}radius-server secure dtls\nradius-server host 192.0.2.11 key radius/dtls auth-port 2083 acct-port 2083 authentication accounting\n`;
    expect(failures(NxosSecretStorage, cfg, CiscoNXOSSchema)).toHaveLength(1);
  });

  test('another plain key next to the RadSec line is still judged', () => {
    const cfg = `${head}radius-server secure tls\n${host}radius-server host 192.0.2.12 key example-key\n`;
    expect(failures(NxosSecretStorage, cfg, CiscoNXOSSchema)).toHaveLength(1);
  });
});

describe('whole-configuration judging (NXOS-MGMT-004)', () => {
  test('a fragment without hostname, switchname or version gets only a pass', () => {
    const r = results(NxosLoginBlockFor, 'ssh login-attempts 3\n');
    expect(r.length).toBeGreaterThan(0);
    expect(r.every((x) => x.passed)).toBe(true);
  });

  test('a whole configuration without the setting gets one absent warning at line 0', () => {
    const f = failures(NxosLoginBlockFor, 'hostname leaf1\nssh login-attempts 3\n', CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('warning');
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.loc?.startLine).toBe(0);
  });

  test('switchname or version also marks a whole configuration', () => {
    expect(failures(NxosLoginBlockFor, 'switchname leaf1\nssh login-attempts 3\n', CiscoNXOSSchema)).toHaveLength(1);
    expect(failures(NxosLoginBlockFor, 'version 10.3(4a)\nssh login-attempts 3\n', CiscoNXOSSchema)).toHaveLength(1);
  });

  test('a snippet with hostname is not judged for absence', () => {
    const r = new RuleEngine().run(snippet('hostname leaf1\nssh login-attempts 3\n'), [NxosLoginBlockFor]);
    expect(r.filter((x) => x.ruleId === 'NXOS-MGMT-004' && !x.passed)).toEqual([]);
  });

  test('two runs over the same AST return the same results', () => {
    const ast = parse('hostname leaf1\nssh login-attempts 3\n');
    const engine = new RuleEngine();
    const first = engine.run(ast, [NxosLoginBlockFor]);
    expect(engine.run(ast, [NxosLoginBlockFor])).toEqual(first);
    expect(first.filter((x) => !x.passed)).toHaveLength(1);
  });
});

describe('NXOS-MGMT-001', () => {
  test('an RSA key under 2048 bits is a warning on its line', () => {
    const config = 'hostname leaf1\nssh key rsa 1024\n';
    const f = failures(NxosSshKeyStrength, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('warning');
    expect(f[0]?.absent).toBeUndefined();
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'ssh key rsa'));
  });

  test('a DSA key is a warning', () => {
    const config = 'hostname leaf1\nssh key dsa\n';
    const f = failures(NxosSshKeyStrength, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'ssh key dsa'));
    // The key type is not a secret: it is not masked in the message or the node id.
    expect(f[0]?.message).toContain('The SSH server key is DSA');
    expect(f[0]?.message).not.toContain('****');
    expect(f[0]?.nodeId).toBe('ssh key dsa');
  });

  test('an RSA key without bits is a warning (1024 bits)', () => {
    expect(failures(NxosSshKeyStrength, 'hostname leaf1\nssh key rsa\n', CiscoNXOSSchema)).toHaveLength(1);
  });

  test('RSA 2048 and ECDSA pass', () => {
    expect(failures(NxosSshKeyStrength, 'hostname leaf1\nssh key rsa 2048\n', CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosSshKeyStrength, 'hostname leaf1\nssh key ecdsa 256\n', CiscoNXOSSchema)).toEqual([]);
  });

  test('the ECDSA pass names the key type and keeps its line unmasked', () => {
    const r = results(NxosSshKeyStrength, 'hostname leaf1\nssh key ecdsa 256\n');
    expect(r).toHaveLength(1);
    expect(r[0]?.passed).toBe(true);
    expect(r[0]?.message).toContain('ECDSA');
    expect(r[0]?.message).not.toContain('****');
    expect(r[0]?.nodeId).toBe('ssh key ecdsa 256');
  });

  test('no key line on a whole configuration is an absent info at the first statement', () => {
    const f = failures(NxosSshKeyStrength, 'hostname leaf1\nfeature ssh\n', CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('info');
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.loc?.startLine).toBe(0);
  });

  test('no key line on a fragment passes', () => {
    expect(failures(NxosSshKeyStrength, 'feature ssh\n', CiscoNXOSSchema)).toEqual([]);
  });

  test('no key line with SSH disabled passes', () => {
    expect(failures(NxosSshKeyStrength, 'hostname leaf1\nno feature ssh\n', CiscoNXOSSchema)).toEqual([]);
  });

  test('an export line is not a key', () => {
    const config = 'hostname leaf1\nssh key rsa 2048\nssh key rsa export bootflash:host_key rsa\n';
    expect(failures(NxosSshKeyStrength, config, CiscoNXOSSchema)).toEqual([]);
  });
});

describe('NXOS-MGMT-002', () => {
  test('each "all" line is a warning on its line', () => {
    const config = 'hostname leaf1\nssh ciphers all\nssh kexalgos all\n';
    const f = failures(NxosSshAlgorithms, config, CiscoNXOSSchema);
    expect(f).toHaveLength(2);
    expect(f.map((x) => x.loc?.startLine)).toEqual([lineOf(config, 'ssh ciphers'), lineOf(config, 'ssh kexalgos')]);
    expect(f.every((x) => x.level === 'warning')).toBe(true);
  });

  test('ssh macs all and ssh cipher-mode weak are warnings', () => {
    expect(failures(NxosSshAlgorithms, 'hostname leaf1\nssh macs all\n', CiscoNXOSSchema)).toHaveLength(1);
    expect(failures(NxosSshAlgorithms, 'hostname leaf1\nssh cipher-mode weak\n', CiscoNXOSSchema)).toHaveLength(1);
  });

  test('a single named algorithm passes', () => {
    expect(failures(NxosSshAlgorithms, 'hostname leaf1\nssh ciphers aes256-ctr\n', CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosSshAlgorithms, 'hostname leaf1\nssh kexalgos ecdh-sha2-nistp521\n', CiscoNXOSSchema)).toEqual([]);
  });

  test('no algorithm line passes with a result', () => {
    const r = results(NxosSshAlgorithms, 'hostname leaf1\n');
    expect(r).toHaveLength(1);
    expect(r[0]?.passed).toBe(true);
  });
});

describe('NXOS-MGMT-003', () => {
  test('more than 3 attempts is a warning on its line', () => {
    const config = 'hostname leaf1\nssh login-attempts 5\n';
    const f = failures(NxosSshLoginAttempts, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('warning');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'ssh login-attempts'));
  });

  test('3 or fewer attempts pass', () => {
    expect(failures(NxosSshLoginAttempts, 'hostname leaf1\nssh login-attempts 3\n', CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosSshLoginAttempts, 'hostname leaf1\nssh login-attempts 1\n', CiscoNXOSSchema)).toEqual([]);
  });

  test('no line passes at the first statement (default 3)', () => {
    const r = results(NxosSshLoginAttempts, 'hostname leaf1\n');
    expect(r).toHaveLength(1);
    expect(r[0]?.passed).toBe(true);
    expect(r[0]?.loc?.startLine).toBe(0);
  });
});

describe('NXOS-MGMT-004', () => {
  test('system login block-for passes', () => {
    const config = 'hostname leaf1\nsystem login block-for 120 attempts 3 within 60\n';
    const r = results(NxosLoginBlockFor, config);
    expect(r).toHaveLength(1);
    expect(r[0]?.passed).toBe(true);
    expect(r[0]?.loc?.startLine).toBe(lineOf(config, 'block-for'));
  });

  test('the older login block-for form passes', () => {
    expect(failures(NxosLoginBlockFor, 'hostname leaf1\nlogin block-for 120 attempts 3 within 60\n', CiscoNXOSSchema)).toEqual([]);
  });

  test('a quiet-mode access class alone does not start a quiet period', () => {
    expect(failures(NxosLoginBlockFor, 'hostname leaf1\nsystem login quiet-mode access-class QUIET\n', CiscoNXOSSchema)).toHaveLength(1);
  });

  // Unindented text: one-line statements the schema lists as block starters do not take the lines after them
  for (const before of [
    'feature ssh',
    'install feature-set fex',
    'snmp-server user admin network-admin auth sha 0x0123abcd localizedkey',
    'ip prefix-list PL seq 5 permit 10.0.0.0/8',
    'vlan 10\nname USERS',
    'role name OPS\nrule 1 permit read',
  ]) {
    test(`login block-for after "${before.split('\n')[0] ?? ''}" in unindented text is found`, () => {
      const config = `hostname leaf1\n${before}\nlogin block-for 120 attempts 3 within 60\n`;
      const r = results(NxosLoginBlockFor, config);
      expect(r).toHaveLength(1);
      expect(r[0]?.passed).toBe(true);
      expect(r[0]?.loc?.startLine).toBe(lineOf(config, 'block-for'));
    });
  }
});

describe('NXOS-MGMT-005', () => {
  test('exec-timeout 0 is a warning on the child line', () => {
    const config = 'line console\n  exec-timeout 0\n';
    const f = failures(NxosConsoleExecTimeout, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('warning');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'exec-timeout'));
  });

  test('no exec-timeout is a warning on line console (default 30)', () => {
    const f = failures(NxosConsoleExecTimeout, 'line console\n', CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(0);
  });

  test('more than 15 minutes is a warning on the child line', () => {
    const config = 'line console\n  exec-timeout 30\n';
    const f = failures(NxosConsoleExecTimeout, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'exec-timeout'));
  });

  test('15 minutes or less passes', () => {
    expect(failures(NxosConsoleExecTimeout, 'line console\n  exec-timeout 15\n', CiscoNXOSSchema)).toEqual([]);
    const r = results(NxosConsoleExecTimeout, 'line console\n  exec-timeout 10\n');
    expect(r).toHaveLength(1);
    expect(r[0]?.passed).toBe(true);
  });
});

describe('NXOS-MGMT-006', () => {
  test('line vty without an access class is a warning on line vty', () => {
    const config = 'line vty\n  exec-timeout 10\n';
    const f = failures(NxosVtyAccessClass, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('warning');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'line vty'));
  });

  test('ip access-class and the running-config form access-class pass', () => {
    const acl = 'ip access-list VTY-ACL\n  10 permit tcp 192.0.2.0/24 any eq 22\n';
    expect(failures(NxosVtyAccessClass, `${acl}line vty\n  exec-timeout 10\n  ip access-class VTY-ACL in\n`, CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosVtyAccessClass, `${acl}line vty\n  access-class VTY-ACL in\n`, CiscoNXOSSchema)).toEqual([]);
  });

  test('an outbound access class does not restrict sources', () => {
    expect(failures(NxosVtyAccessClass, 'line vty\n  ip access-class VTY-ACL out\n', CiscoNXOSSchema)).toHaveLength(1);
  });

  test('an IPv6 access class alone leaves IPv4 open', () => {
    const f = failures(NxosVtyAccessClass, 'line vty\n  ipv6 access-class V6-ACL in\n', CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.message).toContain('IPv4');
  });
});

describe('NXOS-MGMT-007', () => {
  test('no banner on a whole configuration is an absent info at the first statement', () => {
    const f = failures(NxosBannerRequired, 'hostname leaf1\nfeature ssh\n', CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('info');
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.nodeId).toBe('hostname leaf1');
    expect(f[0]?.message).toBe('No "banner motd" is configured: logins show the default "User Access Verification" text.');
  });

  test('a multi-line and a one-line banner pass at the banner', () => {
    const multi = 'hostname leaf1\nbanner motd #\nAuthorised access only. Activity may be monitored.\n#\n';
    const r = results(NxosBannerRequired, multi);
    expect(r).toHaveLength(1);
    expect(r[0]?.passed).toBe(true);
    expect(r[0]?.nodeId).toBe('banner motd #');
    expect(failures(NxosBannerRequired, 'hostname leaf1\nbanner motd @Authorised access only@\n', CiscoNXOSSchema)).toEqual([]);
  });

  test('a fragment is not reported as not configured', () => {
    expect(failures(NxosBannerRequired, 'feature ssh\n', CiscoNXOSSchema)).toEqual([]);
    expect(new RuleEngine().run(snippet('hostname leaf1\nfeature ssh\n'), [NxosBannerRequired]).filter((r) => !r.passed)).toEqual([]);
  });
});

describe('NXOS-MGMT-008', () => {
  test('a banner that names the platform and version is a warning on the banner line', () => {
    const config = 'banner motd #\nNexus 9000 switch, NX-OS version 10.3(9)\n#\n';
    const f = failures(NxosBannerDisclosure, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('warning');
    expect(f[0]?.nodeId).toBe('banner motd #');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'banner motd'));
    expect(f[0]?.message).toBe('The MOTD banner names the platform or software version: keep it a generic legal warning.');
  });

  test('a one-line banner naming the platform fails; a generic one passes', () => {
    expect(failures(NxosBannerDisclosure, 'banner motd #Cisco Nexus switch#\n', CiscoNXOSSchema)).toHaveLength(1);
    const ok = 'banner motd #\nAuthorised access only. Activity may be monitored.\n#\n';
    expect(failures(NxosBannerDisclosure, ok, CiscoNXOSSchema)).toEqual([]);
    expect(results(NxosBannerDisclosure, ok)).toHaveLength(1);
  });

  test('words that only contain a platform name or "version" are not disclosure', () => {
    expect(failures(NxosBannerDisclosure, 'banner motd #previous and various notices#\n', CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosBannerDisclosure, 'banner motd #policy version 2#\n', CiscoNXOSSchema)).toEqual([]);
  });
});

describe('NXOS-MGMT-009', () => {
  test('nxapi http port is an error on its line, with any port', () => {
    const config = 'hostname leaf1\nfeature nxapi\nnxapi http port 8080\n';
    const f = failures(NxosNxapiHttp, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('error');
    expect(f[0]?.nodeId).toBe('nxapi http port 8080');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'nxapi http'));
    expect(f[0]?.message).toBe('NX-API listens on HTTP: the username and password cross the network in clear text.');
  });

  test('no nxapi http and HTTPS only pass', () => {
    expect(failures(NxosNxapiHttp, 'hostname leaf1\nno nxapi http\n', CiscoNXOSSchema)).toEqual([]);
    const r = results(NxosNxapiHttp, 'hostname leaf1\nfeature nxapi\nnxapi https port 443\n');
    expect(r).toHaveLength(1);
    expect(r[0]?.passed).toBe(true);
  });
});

describe('NXOS-MGMT-010', () => {
  test('weak ciphers and old protocols are one warning each, on their lines', () => {
    const config = 'hostname leaf1\nnxapi ssl ciphers weak\nnxapi ssl protocols TLSv1.0 TLSv1.1 TLSv1.2\n';
    const f = failures(NxosNxapiTls, config, CiscoNXOSSchema);
    expect(f).toHaveLength(2);
    expect(f[0]?.nodeId).toBe('nxapi ssl ciphers weak');
    expect(f[0]?.message).toBe('NX-API allows weak TLS ciphers: remove "nxapi ssl ciphers weak".');
    expect(f[1]?.nodeId).toBe('nxapi ssl protocols TLSv1.0 TLSv1.1 TLSv1.2');
    expect(f[1]?.message).toBe('NX-API enables TLS 1.0 or 1.1: allow TLSv1.2 and TLSv1.3 only.');
    expect(f[1]?.loc?.startLine).toBe(lineOf(config, 'nxapi ssl protocols'));
  });

  test('the hyphenated form is accepted; TLSv1.2 is not TLSv1', () => {
    expect(failures(NxosNxapiTls, 'nxapi ssl-ciphers weak\n', CiscoNXOSSchema)).toHaveLength(1);
    expect(failures(NxosNxapiTls, 'nxapi ssl-protocols TLSv1\n', CiscoNXOSSchema)).toHaveLength(1);
    expect(failures(NxosNxapiTls, 'nxapi ssl protocols TLSv1.2\n', CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosNxapiTls, 'nxapi ssl protocols TLSv1.2 TLSv1.3\n', CiscoNXOSSchema)).toEqual([]);
    expect(results(NxosNxapiTls, 'hostname leaf1\nnxapi ssl protocols TLSv1.3\n')[0]?.passed).toBe(true);
  });
});

describe('NXOS-AAA-001', () => {
  test('no password strength-check is a warning on its line', () => {
    const config = 'hostname leaf1\nno password strength-check\n';
    const f = failures(NxosPasswordStrengthCheck, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('warning');
    expect(f[0]?.nodeId).toBe('no password strength-check');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'no password'));
    expect(f[0]?.message).toBe('Password strength checking is disabled: weak local passwords are accepted.');
  });

  test('the last line decides, and enabled or absent passes', () => {
    expect(failures(NxosPasswordStrengthCheck, 'no password strength-check\npassword strength-check\n', CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosPasswordStrengthCheck, 'password strength-check\nno password strength-check\n', CiscoNXOSSchema)).toHaveLength(1);
    expect(failures(NxosPasswordStrengthCheck, 'hostname leaf1\nfeature ssh\n', CiscoNXOSSchema)).toEqual([]);
    expect(results(NxosPasswordStrengthCheck, 'hostname leaf1\npassword strength-check\n')[0]?.passed).toBe(true);
  });
});

describe('NXOS-AAA-002', () => {
  test('a minimum under 8 is a warning on its line', () => {
    const config = 'hostname leaf1\nuserpassphrase min-length 6 max-length 80\n';
    const f = failures(NxosPasswordMinLength, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('warning');
    expect(f[0]?.nodeId).toBe('userpassphrase min-length 6 max-length 80');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'userpassphrase'));
    expect(f[0]?.message).toBe('The minimum password length is 6: set 8 or more.');
  });

  test('8 or more, max-length alone and no line pass; the last line decides', () => {
    expect(failures(NxosPasswordMinLength, 'userpassphrase min-length 8\n', CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosPasswordMinLength, 'userpassphrase min-length 12 max-length 80\n', CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosPasswordMinLength, 'userpassphrase max-length 80\n', CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosPasswordMinLength, 'hostname leaf1\n', CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosPasswordMinLength, 'userpassphrase min-length 6\nuserpassphrase min-length 10\n', CiscoNXOSSchema)).toEqual([]);
    expect(results(NxosPasswordMinLength, 'hostname leaf1\nuserpassphrase min-length 12 max-length 80\n')[0]?.passed).toBe(true);
  });
});

describe('statements after a feature line', () => {
  // In unindented text a "feature" line takes no children: the statements after it are top-level,
  // and whole-configuration rules see them.
  const config = 'hostname leaf1\nfeature ssh\nfeature nxapi\nssh login-attempts 5\nnxapi http port 80\nno password strength-check\n';

  test('whole-configuration rules judge the statements after a feature line', () => {
    const attempts = failures(NxosSshLoginAttempts, config, CiscoNXOSSchema);
    expect(attempts).toHaveLength(1);
    expect(attempts[0]?.loc?.startLine).toBe(lineOf(config, 'ssh login-attempts'));
    const http = failures(NxosNxapiHttp, config, CiscoNXOSSchema);
    expect(http).toHaveLength(1);
    expect(http[0]?.loc?.startLine).toBe(lineOf(config, 'nxapi http'));
    expect(failures(NxosPasswordStrengthCheck, config, CiscoNXOSSchema)).toHaveLength(1);
  });
});

describe('NXOS-AAA-003', () => {
  const warn = 'No "aaa authentication login default group" is configured: login uses only local accounts.';

  test('a whole configuration with local login only is an absent warning at the first line', () => {
    const f = failures(NxosRemoteAaaLogin, 'hostname leaf1\nfeature ssh\n', CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('warning');
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.nodeId).toBe('hostname leaf1');
    expect(f[0]?.message).toBe(warn);
    expect(f[0]?.loc?.startLine).toBe(0);
  });

  test('an explicit local method is the same finding; a fragment gets none', () => {
    const f = failures(NxosRemoteAaaLogin, 'hostname leaf1\naaa authentication login default local\n', CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.message).toBe(warn);
    expect(failures(NxosRemoteAaaLogin, 'aaa authentication login default local\n', CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosRemoteAaaLogin, 'feature ssh\n', CiscoNXOSSchema)).toEqual([]);
  });

  test('a server group passes at the login line', () => {
    const config =
      'hostname leaf1\nfeature tacacs+\ntacacs-server host 192.0.2.10 key 7 "example-key"\naaa group server tacacs+ TACACS\n  server 192.0.2.10\n  use-vrf management\naaa authentication login default group TACACS\n';
    expect(failures(NxosRemoteAaaLogin, config, CiscoNXOSSchema)).toEqual([]);
    const r = results(NxosRemoteAaaLogin, config);
    expect(r).toHaveLength(1);
    expect(r[0]?.passed).toBe(true);
    expect(r[0]?.message).toBe('Login authenticates against the "TACACS" server group.');
    expect(r[0]?.nodeId).toBe('aaa authentication login default group TACACS');
    expect(r[0]?.loc?.startLine).toBe(lineOf(config, 'aaa authentication login'));
  });

  test('the built-in group names pass', () => {
    expect(failures(NxosRemoteAaaLogin, 'hostname leaf1\naaa authentication login default group radius\n', CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosRemoteAaaLogin, 'hostname leaf1\naaa authentication login default group tacacs+\n', CiscoNXOSSchema)).toEqual([]);
  });
});

describe('NXOS-AAA-004', () => {
  test('none in the default method list is an error on its line', () => {
    const config = 'hostname leaf1\naaa authentication login default group TACACS none\n';
    const f = failures(NxosAaaNoneMethod, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('error');
    expect(f[0]?.nodeId).toBe('aaa authentication login default group TACACS none');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'aaa authentication'));
    expect(f[0]?.message).toBe(
      '"aaa authentication login default group TACACS none" lets anyone log in without authentication when the servers do not answer: remove "none".'
    );
  });

  test('the console method list counts, one finding per line', () => {
    const config = 'hostname leaf1\naaa authentication login console none\naaa authentication login default group RAD none\n';
    const f = failures(NxosAaaNoneMethod, config, CiscoNXOSSchema);
    expect(f.map((r) => r.loc?.startLine)).toEqual([lineOf(config, 'login console'), lineOf(config, 'login default')]);
  });

  test('a group named none-servers, fallback lines and a clean list pass', () => {
    expect(failures(NxosAaaNoneMethod, 'hostname leaf1\naaa authentication login default group none-servers\n', CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosAaaNoneMethod, 'hostname leaf1\naaa authentication login default group TACACS\n', CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosAaaNoneMethod, 'hostname leaf1\naaa authentication login error-enable\n', CiscoNXOSSchema)).toEqual([]);
    const r = results(NxosAaaNoneMethod, 'hostname leaf1\naaa authentication login default group TACACS\n');
    expect(r[0]?.passed).toBe(true);
    expect(r[0]?.nodeId).toBe('hostname leaf1');
  });
});

describe('NXOS-AAA-005', () => {
  const login = 'hostname leaf1\naaa authentication login default group TACACS\n';

  test('server-group login without accounting is a warning on the login line', () => {
    const f = failures(NxosAaaAccounting, login, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('warning');
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.nodeId).toBe('aaa authentication login default group TACACS');
    expect(f[0]?.loc?.startLine).toBe(lineOf(login, 'aaa authentication'));
    expect(f[0]?.message).toBe(
      'Login uses the "TACACS" server group but no "aaa accounting default group" is configured: commands entered are not recorded on the AAA servers.'
    );
  });

  test('accounting to a group passes at its line', () => {
    const config = `${login}aaa accounting default group TACACS\n`;
    expect(failures(NxosAaaAccounting, config, CiscoNXOSSchema)).toEqual([]);
    const r = results(NxosAaaAccounting, config);
    expect(r).toHaveLength(1);
    expect(r[0]?.passed).toBe(true);
    expect(r[0]?.loc?.startLine).toBe(lineOf(config, 'aaa accounting'));
  });

  test('local accounting, local login and fragments are not judged', () => {
    expect(results(NxosAaaAccounting, `${login}aaa accounting default local\n`).filter((r) => !r.passed)).toHaveLength(1);
    expect(results(NxosAaaAccounting, 'hostname leaf1\naaa authentication login default local\n')).toEqual([]);
    expect(results(NxosAaaAccounting, 'hostname leaf1\n')).toEqual([]);
  });
});

describe('NXOS-AAA-006', () => {
  const tacacs = 'hostname leaf1\naaa group server tacacs+ TACACS\n  server 192.0.2.10\naaa authentication login default group TACACS\n';

  test('TACACS+ login without command authorization is an info on the login line', () => {
    const f = failures(NxosAaaCommandAuthorization, tacacs, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('info');
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.nodeId).toBe('aaa authentication login default group TACACS');
    expect(f[0]?.loc?.startLine).toBe(lineOf(tacacs, 'aaa authentication'));
    expect(f[0]?.message).toBe(
      'Login uses the TACACS+ group "TACACS" but no "aaa authorization commands default group" is configured: the TACACS+ server does not authorise each command.'
    );
  });

  test('either authorization form passes', () => {
    for (const line of ['aaa authorization commands default group TACACS local', 'aaa authorization config-commands default group TACACS local']) {
      const config = `${tacacs}${line}\n`;
      expect(failures(NxosAaaCommandAuthorization, config, CiscoNXOSSchema)).toEqual([]);
      const r = results(NxosAaaCommandAuthorization, config);
      expect(r).toHaveLength(1);
      expect(r[0]?.nodeId).toBe(line);
    }
  });

  test('the built-in tacacs+ group is judged', () => {
    expect(failures(NxosAaaCommandAuthorization, 'hostname leaf1\naaa authentication login default group tacacs+\n', CiscoNXOSSchema)).toHaveLength(1);
  });

  test('a RADIUS group, local login and fragments give no result', () => {
    const radius = 'hostname leaf1\naaa group server radius RAD\n  server 192.0.2.11\naaa authentication login default group RAD\n';
    expect(results(NxosAaaCommandAuthorization, radius)).toEqual([]);
    expect(results(NxosAaaCommandAuthorization, 'hostname leaf1\naaa authentication login default group radius\n')).toEqual([]);
    expect(results(NxosAaaCommandAuthorization, 'hostname leaf1\n')).toEqual([]);
  });
});

describe('NXOS-AAA-007', () => {
  test('a TACACS+ host without a key is an error on its line', () => {
    const config = 'hostname leaf1\nfeature tacacs+\ntacacs-server host 192.0.2.10\n';
    const f = failures(NxosAaaServerKey, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('error');
    expect(f[0]?.nodeId).toBe('tacacs-server host 192.0.2.10');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'tacacs-server host'));
    expect(f[0]?.message).toBe(
      'The TACACS+ server 192.0.2.10 has no key and no global "tacacs-server key" is set: the switch cannot authenticate to it.'
    );
    expect(f[0]?.message).not.toContain('****');
  });

  test('a RADIUS host without a key, and options other than key, are findings', () => {
    const r = failures(NxosAaaServerKey, 'hostname leaf1\nradius-server host 192.0.2.11 authentication accounting\n', CiscoNXOSSchema);
    expect(r).toHaveLength(1);
    expect(r[0]?.nodeId).toBe('radius-server host 192.0.2.11 authentication accounting');
    expect(r[0]?.message).toBe(
      'The RADIUS server 192.0.2.11 has no key and no global "radius-server key" is set: the switch cannot authenticate to it.'
    );
    const t = failures(NxosAaaServerKey, 'hostname leaf1\ntacacs-server host 192.0.2.10 port 49 timeout 5\n', CiscoNXOSSchema);
    expect(t).toHaveLength(1);
    expect(t[0]?.nodeId).toBe('tacacs-server host 192.0.2.10 port 49 timeout 5');
  });

  test('a key on the host line passes and its value is in no message or nodeId', () => {
    const config = 'hostname leaf1\ntacacs-server host 192.0.2.10 key 7 "example-key"\n';
    expect(failures(NxosAaaServerKey, config, CiscoNXOSSchema)).toEqual([]);
    const r = results(NxosAaaServerKey, config);
    expect(r).toHaveLength(1);
    expect(r[0]?.passed).toBe(true);
    expect(JSON.stringify(r)).not.toContain('example-key');
  });

  test('a global key covers the hosts of its protocol only', () => {
    const config = 'hostname leaf1\ntacacs-server key 7 "example-key"\ntacacs-server host 192.0.2.10\nradius-server host 192.0.2.11\n';
    const f = failures(NxosAaaServerKey, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.nodeId).toBe('radius-server host 192.0.2.11');
    expect(JSON.stringify(results(NxosAaaServerKey, config))).not.toContain('example-key');
    const ok = 'hostname leaf1\nfeature tacacs+\ntacacs-server key 7 "example-key"\ntacacs-server host 192.0.2.10\n';
    expect(failures(NxosAaaServerKey, ok, CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosAaaServerKey, 'radius-server key 0 example-key\nradius-server host 192.0.2.11\n', CiscoNXOSSchema)).toEqual([]);
  });

  test('key radsec counts as a key wherever it is on the line', () => {
    const a = 'hostname leaf1\nradius-server host 192.0.2.11 key radsec auth-port 2083 acct-port 2083 authentication accounting\n';
    const b = 'hostname leaf1\nradius-server host 192.0.2.11 authentication accounting key radsec auth-port 2083 acct-port 2083\n';
    expect(failures(NxosAaaServerKey, a, CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosAaaServerKey, b, CiscoNXOSSchema)).toEqual([]);
  });

  test('a keyless host line that carries a secret is reported with the secret masked', () => {
    const config = 'hostname leaf1\nradius-server host 192.0.2.11 test username user1 password example-pw idle-time 3\n';
    const f = failures(NxosAaaServerKey, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.nodeId).toBe('radius-server host 192.0.2.11 test username user1 password ****');
    expect(JSON.stringify(f)).not.toContain('example-pw');
  });

  test('no server and a fragment pass or stay silent', () => {
    expect(failures(NxosAaaServerKey, 'hostname leaf1\n', CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosAaaServerKey, 'tacacs-server host 192.0.2.10\n', CiscoNXOSSchema)).toHaveLength(1);
    expect(failures(NxosAaaServerKey, 'tacacs-server timeout 5\n', CiscoNXOSSchema)).toEqual([]);
  });
});

describe('NXOS-AAA-008', () => {
  test('a whole configuration without it is an absent info at the first line', () => {
    const f = failures(NxosLoginFailureLog, 'hostname leaf1\nfeature ssh\n', CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('info');
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.nodeId).toBe('hostname leaf1');
    expect(f[0]?.message).toBe(
      'No "login on-failure log" is configured: failed logins are not logged (it needs "logging level authpriv 6" too).'
    );
  });

  test('the line passes at its own position; a negated line and a fragment do not fail wrongly', () => {
    const config = 'hostname leaf1\nlogin on-failure log\nlogging level authpriv 6\n';
    expect(failures(NxosLoginFailureLog, config, CiscoNXOSSchema)).toEqual([]);
    const r = results(NxosLoginFailureLog, config);
    expect(r[0]?.passed).toBe(true);
    expect(r[0]?.loc?.startLine).toBe(lineOf(config, 'login on-failure'));
    expect(failures(NxosLoginFailureLog, 'hostname leaf1\nno login on-failure log\n', CiscoNXOSSchema)).toHaveLength(1);
    expect(failures(NxosLoginFailureLog, 'feature ssh\n', CiscoNXOSSchema)).toEqual([]);
  });
});

describe('AAA rules on unindented text', () => {
  // body-less NX-OS one-liners must not hide later statements (parser, Task 5b)
  const config =
    'hostname leaf1\nfeature tacacs+\ntacacs-server host 192.0.2.10\naaa authentication login default group TACACS none\nno cdp enable\n';

  test('statements after feature and host lines are judged', () => {
    expect(failures(NxosAaaNoneMethod, config, CiscoNXOSSchema)).toHaveLength(1);
    expect(failures(NxosAaaServerKey, config, CiscoNXOSSchema)).toHaveLength(1);
    expect(failures(NxosRemoteAaaLogin, config, CiscoNXOSSchema)).toEqual([]);
  });
});

describe('AAA rules after an aaa group server block in unindented text', () => {
  // show running-config prints the aaa lines right after the groups; the group must not swallow them
  const config =
    'hostname leaf1\nfeature tacacs+\ntacacs-server host 192.0.2.10\nradius-server host 192.0.2.11\n' +
    'aaa group server tacacs+ T\nserver 192.0.2.10\nuse-vrf management\n' +
    'aaa authentication login default group T none\nno cdp enable\n';

  test('NXOS-AAA-004 reports the none method after a group', () => {
    const f = failures(NxosAaaNoneMethod, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.nodeId).toBe('aaa authentication login default group T none');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'aaa authentication'));
  });

  test('NXOS-AAA-007 reports both keyless hosts', () => {
    const f = failures(NxosAaaServerKey, config, CiscoNXOSSchema);
    expect(f.map((r) => r.nodeId)).toEqual(['tacacs-server host 192.0.2.10', 'radius-server host 192.0.2.11']);
  });

  test('NXOS-AAA-003 and NXOS-AAA-008 judge the lines after a group', () => {
    expect(failures(NxosRemoteAaaLogin, config, CiscoNXOSSchema)).toEqual([]);
    const f = failures(NxosLoginFailureLog, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    const logged = `${config}login on-failure log\n`;
    expect(failures(NxosLoginFailureLog, logged, CiscoNXOSSchema)).toEqual([]);
  });

  test('NXOS-AAA-005 and NXOS-AAA-006 see accounting and authorization after groups (flattened nxos_aaa)', () => {
    const flat =
      'hostname nxos_aaa\nfeature tacacs+\naaa group server tacacs+ aaa_server_group1\ndeadtime 0\nserver 192.0.2.1\nserver 192.0.2.2\n' +
      'source-interface Vlan4\nuse-vrf management\naaa group server tacacs+ aaa_server_group2\nno source-interface\n' +
      'aaa accounting default group aaa_server_group1 aaa_server_group2 local\n' +
      'aaa authentication login default group aaa_server_group1 local\naaa authentication login error-enable\n' +
      'aaa authorization commands default group aaa_server_group1 local\n' +
      'aaa authorization config-commands default group aaa_server_group1 local\n' +
      'aaa group server radius aaa_server_radius1\ndeadtime 1440\nserver 192.0.2.1\nsource-interface Vlan4\nuse-vrf management\n';
    for (const rule of [NxosRemoteAaaLogin, NxosAaaAccounting, NxosAaaCommandAuthorization]) {
      const r = results(rule, flat);
      expect(r).toHaveLength(1);
      expect(r[0]?.passed).toBe(true);
    }
    expect(results(NxosAaaAccounting, flat)[0]?.nodeId).toBe('aaa accounting default group aaa_server_group1 aaa_server_group2 local');
    expect(results(NxosAaaCommandAuthorization, flat)[0]?.nodeId).toBe('aaa authorization commands default group aaa_server_group1 local');
    expect(failures(NxosAaaNoneMethod, flat, CiscoNXOSSchema)).toEqual([]);
  });
});

describe('NXOS-AAA-007 judges a host, not a line', () => {
  test('the RadSec procedure: key on one line, tls options on others', () => {
    const config =
      'hostname leaf1\nradius-server host 192.0.2.11 key radsec auth-port 2083 acct-port 2083 authentication accounting\n' +
      'radius-server host 192.0.2.11 tls client-trustpoint rad1\nradius-server host 192.0.2.11 tls idle-timeout 80\n';
    expect(failures(NxosAaaServerKey, config, CiscoNXOSSchema)).toEqual([]);
    expect(results(NxosAaaServerKey, config).every((r) => r.passed)).toBe(true);
  });

  test('port and timeout lines of a keyed host, in either order, are not findings', () => {
    const keyed = 'tacacs-server host 192.0.2.10 key 7 "example-key"';
    for (const order of [[keyed, 'tacacs-server host 192.0.2.10 port 2', 'tacacs-server host 192.0.2.10 timeout 10'],
      ['tacacs-server host 192.0.2.10 timeout 10', 'tacacs-server host 192.0.2.10 port 2', keyed]]) {
      const config = `hostname leaf1\n${order.join('\n')}\n`;
      expect(failures(NxosAaaServerKey, config, CiscoNXOSSchema)).toEqual([]);
      expect(JSON.stringify(results(NxosAaaServerKey, config))).not.toContain('example-key');
    }
  });

  test('a keyless host with several option lines is reported once, at its first line', () => {
    const config =
      'hostname leaf1\ntacacs-server host 192.0.2.10 port 2\ntacacs-server host 192.0.2.10 timeout 10\ntacacs-server host 192.0.2.12 key 0 example-key\n';
    const f = failures(NxosAaaServerKey, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.nodeId).toBe('tacacs-server host 192.0.2.10 port 2');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'port 2'));
    expect(f[0]?.message).toBe(
      'The TACACS+ server 192.0.2.10 has no key and no global "tacacs-server key" is set: the switch cannot authenticate to it.'
    );
  });

  test('a key on another host does not cover this one; names are compared as written', () => {
    const config = 'hostname leaf1\nradius-server host 192.0.2.11 key 0 example-key\nradius-server host 192.0.2.13 timeout 10\n';
    const f = failures(NxosAaaServerKey, config, CiscoNXOSSchema);
    expect(f.map((r) => r.nodeId)).toEqual(['radius-server host 192.0.2.13 timeout 10']);
  });
});

const HOST = 'hostname leaf1\n';
const SYSLOG = 'logging server 192.0.2.20 6 use-vrf management\n';

describe('NXOS-LOG-001 remote syslog server', () => {
  test('a whole configuration without a server: one absent warning at the first line', () => {
    const f = failures(NxosSyslogServer, `${HOST}logging logfile messages 6\n`, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('warning');
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.loc?.startLine).toBe(0);
  });

  test('a server passes, at its line, with or without severity and vrf', () => {
    for (const line of ['logging server 192.0.2.20 6 use-vrf management', 'logging server syslog.example.net', 'logging server 2001:db8::3 5 use-vrf red']) {
      const config = `${HOST}${line}\n`;
      expect(failures(NxosSyslogServer, config, CiscoNXOSSchema)).toEqual([]);
      const r = results(NxosSyslogServer, config);
      expect(r).toHaveLength(1);
      expect(r[0]?.passed).toBe(true);
      expect(r[0]?.loc?.startLine).toBe(1);
    }
  });

  test('logging server dns-refresh-interval is not a server', () => {
    const f = failures(NxosSyslogServer, `${HOST}logging server dns-refresh-interval 60\n`, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
  });

  test('a fragment is not reported as missing a server', () => {
    expect(failures(NxosSyslogServer, 'logging logfile messages 6\n', CiscoNXOSSchema)).toEqual([]);
    const r = new RuleEngine().run(snippet(`${HOST}logging logfile messages 6\n`), [NxosSyslogServer]);
    expect(r.filter((x) => !x.passed)).toEqual([]);
  });

  test('any severity is accepted: the guides give no minimum', () => {
    for (const sev of ['0', '3', '4', '6', '7']) {
      expect(failures(NxosSyslogServer, `${HOST}logging server 192.0.2.20 ${sev} use-vrf management\n`, CiscoNXOSSchema)).toEqual([]);
    }
  });

  test('a second server does not change the result; the first is reported as the pass', () => {
    const config = `${HOST}logging server 192.0.2.20 0\nlogging server 192.0.2.21 6 use-vrf management\n`;
    expect(failures(NxosSyslogServer, config, CiscoNXOSSchema)).toEqual([]);
    expect(results(NxosSyslogServer, config)[0]?.loc?.startLine).toBe(1);
  });

  test('a port number after the host is not read as the severity', () => {
    expect(failures(NxosSyslogServer, `${HOST}logging server 192.0.2.20 port 514 facility local7\n`, CiscoNXOSSchema)).toEqual([]);
  });

  test('flat text after a feature line is judged', () => {
    const config = `${HOST}feature ssh\nlogging server 192.0.2.20 6 use-vrf management\n`;
    expect(failures(NxosSyslogServer, config, CiscoNXOSSchema)).toEqual([]);
    expect(results(NxosSyslogServer, config)[0]?.passed).toBe(true);
  });
});

describe('NXOS-LOG-002 millisecond timestamps', () => {
  test('seconds is an info finding on the line', () => {
    const config = `${HOST}logging timestamp seconds\n`;
    const f = failures(NxosLogTimestamps, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('info');
    expect(f[0]?.loc?.startLine).toBe(1);
    expect(f[0]?.nodeId).toBe('logging timestamp seconds');
  });

  test('no line on a whole configuration: the default is seconds, so one absent finding', () => {
    const f = failures(NxosLogTimestamps, `${HOST}logging server 192.0.2.20\n`, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.loc?.startLine).toBe(0);
  });

  test('a fragment is not judged', () => {
    expect(failures(NxosLogTimestamps, 'logging server 192.0.2.20\n', CiscoNXOSSchema)).toEqual([]);
  });

  test('milliseconds and microseconds pass', () => {
    for (const unit of ['milliseconds', 'microseconds']) {
      const config = `${HOST}logging timestamp ${unit}\n`;
      expect(failures(NxosLogTimestamps, config, CiscoNXOSSchema)).toEqual([]);
      expect(results(NxosLogTimestamps, config)[0]?.passed).toBe(true);
    }
  });

  test('the last line wins, and "no" returns to the default', () => {
    expect(failures(NxosLogTimestamps, `${HOST}logging timestamp seconds\nlogging timestamp milliseconds\n`, CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosLogTimestamps, `${HOST}logging timestamp milliseconds\nlogging timestamp seconds\n`, CiscoNXOSSchema)).toHaveLength(1);
    const reset = failures(NxosLogTimestamps, `${HOST}logging timestamp milliseconds\nno logging timestamp milliseconds\n`, CiscoNXOSSchema);
    expect(reset).toHaveLength(1);
  });
});

describe('NXOS-LOG-003 fixed logging source interface', () => {
  test('a server without a source interface: info on the first server line', () => {
    const config = `${HOST}logging server 192.0.2.20 6 use-vrf management\nlogging server 192.0.2.21\n`;
    const f = failures(NxosLogSourceInterface, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('info');
    expect(f[0]?.loc?.startLine).toBe(1);
  });

  test('no server: not judged (NXOS-LOG-001 owns it)', () => {
    expect(results(NxosLogSourceInterface, HOST)).toEqual([]);
    expect(failures(NxosLogSourceInterface, `${HOST}logging server dns-refresh-interval 60\n`, CiscoNXOSSchema)).toEqual([]);
  });

  test('a source interface passes, written as the guide writes it', () => {
    for (const form of ['loopback 0', 'Loopback 0', 'mgmt0']) {
      const config = `${HOST}${SYSLOG}logging source-interface ${form}\n`;
      expect(failures(NxosLogSourceInterface, config, CiscoNXOSSchema)).toEqual([]);
      expect(results(NxosLogSourceInterface, config)[0]?.passed).toBe(true);
    }
  });

  test('"no logging source-interface" after the line removes it', () => {
    const config = `${HOST}${SYSLOG}logging source-interface loopback 0\nno logging source-interface\n`;
    expect(failures(NxosLogSourceInterface, config, CiscoNXOSSchema)).toHaveLength(1);
  });

  test('a fragment is not judged', () => {
    expect(failures(NxosLogSourceInterface, SYSLOG, CiscoNXOSSchema)).toEqual([]);
  });
});

const NTP_A = 'ntp server 192.0.2.30 use-vrf management\n';
const NTP_B = 'ntp server 192.0.2.31 use-vrf management\n';

describe('NXOS-NTP-001 two NTP servers', () => {
  test('none on a whole configuration: absent warning', () => {
    const f = failures(NxosNtpServers, HOST, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('warning');
    expect(f[0]?.absent).toBe(true);
  });

  test('a fragment is not judged', () => {
    expect(failures(NxosNtpServers, 'logging server 192.0.2.20\n', CiscoNXOSSchema)).toEqual([]);
  });

  test('one server is an info finding on it', () => {
    const f = failures(NxosNtpServers, `${HOST}${NTP_A}`, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('info');
    expect(f[0]?.loc?.startLine).toBe(1);
  });

  test('two different servers pass at the first', () => {
    const config = `${HOST}${NTP_A}${NTP_B}`;
    expect(failures(NxosNtpServers, config, CiscoNXOSSchema)).toEqual([]);
    expect(results(NxosNtpServers, config)[0]?.loc?.startLine).toBe(1);
  });

  test('the same server written twice (two vrfs) counts once', () => {
    const config = `${HOST}${NTP_A}ntp server 192.0.2.30 use-vrf red\n`;
    expect(failures(NxosNtpServers, config, CiscoNXOSSchema)).toHaveLength(1);
  });

  test('a peer is a time source too', () => {
    expect(failures(NxosNtpServers, `${HOST}${NTP_A}ntp peer 2001:db8::4101\n`, CiscoNXOSSchema)).toEqual([]);
  });

  test('"no ntp server" is not a server; "ntp source-interface" is not a source', () => {
    const f = failures(NxosNtpServers, `${HOST}no ntp server 192.0.2.30\nntp source-interface ethernet 2/1\n`, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
  });
});

describe('NXOS-NTP-002 NTP authentication', () => {
  const keyed = `${HOST}ntp authenticate\nntp authentication-key 42 md5 example-key\nntp trusted-key 42\nntp server 192.0.2.30 key 42 use-vrf management\n`;

  test('sources without ntp authenticate: absent warning on the first source line', () => {
    const config = `${HOST}${NTP_A}${NTP_B}`;
    const f = failures(NxosNtpAuthenticate, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('warning');
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.loc?.startLine).toBe(1);
  });

  test('no source at all: not judged', () => {
    expect(results(NxosNtpAuthenticate, HOST)).toEqual([]);
  });

  test('a fragment of servers is not judged', () => {
    expect(failures(NxosNtpAuthenticate, `${NTP_A}${NTP_B}`, CiscoNXOSSchema)).toEqual([]);
  });

  test('authenticate with a trusted key passes, at the authenticate line; no secret shows', () => {
    expect(failures(NxosNtpAuthenticate, keyed, CiscoNXOSSchema)).toEqual([]);
    const r = results(NxosNtpAuthenticate, keyed);
    expect(r).toHaveLength(1);
    expect(r[0]?.loc?.startLine).toBe(1);
    expect(JSON.stringify(r)).not.toContain('example-key');
  });

  test('authenticate with no trusted key is not judged here: NXOS-NTP-003 reports each source line', () => {
    const config = `${HOST}ntp authenticate\nntp authentication-key 42 md5 example-key\n${NTP_A}`;
    expect(failures(NxosNtpAuthenticate, config, CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosNtpServerKeys, config, CiscoNXOSSchema)).toHaveLength(1);
  });

  test('"no ntp authenticate" after the line turns it off again', () => {
    const config = `${keyed}no ntp authenticate\n`;
    const f = failures(NxosNtpAuthenticate, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
  });

  test('a peer-only configuration is judged too', () => {
    const f = failures(NxosNtpAuthenticate, `${HOST}ntp peer 192.0.2.40\n`, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(1);
  });
});

describe('NXOS-NTP-003 every NTP source uses a trusted key', () => {
  const base = `${HOST}ntp authenticate\nntp authentication-key 42 md5 example-key\nntp trusted-key 42\n`;

  test('not judged without ntp authenticate', () => {
    expect(results(NxosNtpServerKeys, `${HOST}${NTP_A}`)).toEqual([]);
  });

  test('a keyed source passes; the other keyless one is the only finding', () => {
    const config = `${base}ntp server 192.0.2.30 key 42 use-vrf management\n${NTP_B}`;
    const f = failures(NxosNtpServerKeys, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('warning');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, '192.0.2.31'));
    expect(f[0]?.message).toContain('without authentication');
  });

  test('every source keyed: pass at the first source, aes128cmac accepted', () => {
    const config = `${HOST}ntp authenticate\nntp authentication-key 42 aes128cmac example-key\nntp trusted-key 42\nntp server 192.0.2.30 key 42 use-vrf management\nntp peer 192.0.2.31 key 42\n`;
    expect(failures(NxosNtpServerKeys, config, CiscoNXOSSchema)).toEqual([]);
    const r = results(NxosNtpServerKeys, config);
    expect(r).toHaveLength(1);
    expect(r[0]?.passed).toBe(true);
    expect(r[0]?.loc?.startLine).toBe(4);
  });

  test('a key that is not trusted is a finding', () => {
    const config = `${base}ntp authentication-key 7 md5 example-other\nntp server 192.0.2.30 key 7\n`;
    const f = failures(NxosNtpServerKeys, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.message).toContain('trusted');
    expect(JSON.stringify(f)).not.toContain('example-');
  });

  test('a key with no ntp authentication-key is a finding', () => {
    const config = `${HOST}ntp authenticate\nntp trusted-key 42\nntp server 192.0.2.30 key 42\n`;
    const f = failures(NxosNtpServerKeys, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.message).toContain('authentication-key');
  });

  test('a peer without a key is a finding', () => {
    const config = `${base}ntp peer 192.0.2.40\n`;
    const f = failures(NxosNtpServerKeys, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'ntp peer'));
  });

  test('authenticate with no trusted key at all: every keyed source is a finding', () => {
    const config = `${HOST}ntp authenticate\nntp authentication-key 42 md5 example-key\nntp server 192.0.2.30 key 42\nntp server 192.0.2.31 key 42\n`;
    expect(failures(NxosNtpServerKeys, config, CiscoNXOSSchema)).toHaveLength(2);
  });

  test('the key word may come after use-vrf, and a host named "key" is not a key', () => {
    const ok = `${base}ntp server 192.0.2.30 use-vrf management key 42\n`;
    expect(failures(NxosNtpServerKeys, ok, CiscoNXOSSchema)).toEqual([]);
    for (const host of ['key.example.net', 'key', 'key 42']) {
      const f = failures(NxosNtpServerKeys, `${base}ntp server ${host}\n`, CiscoNXOSSchema);
      expect(f).toHaveLength(1);
      expect(f[0]?.message).toBe('This NTP source has no "key": it will continue to operate without authentication.');
    }
  });

  test('no message or node id carries a key value (flat text, after feature lines)', () => {
    const config = `${HOST}feature ssh\n${base.replace(HOST, '')}ntp server 192.0.2.30 key 7\n${NTP_B}`;
    const f = failures(NxosNtpServerKeys, config, CiscoNXOSSchema);
    expect(f).toHaveLength(2);
    expect(JSON.stringify(results(NxosNtpServerKeys, config))).not.toContain('example-key');
  });

  test('a fragment judges a keyless source but not key ids defined elsewhere', () => {
    const frag = 'ntp authenticate\nntp server 192.0.2.30 key 42\nntp server 192.0.2.31\n';
    const f = failures(NxosNtpServerKeys, frag, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(2);
  });
});

describe('Task 7 messages and node ids, in full', () => {
  const one = (rule: IRule, config: string) => {
    const r = results(rule, config);
    expect(r).toHaveLength(1);
    return r[0];
  };
  const shape = (r: { passed: boolean; level: string; message: string; nodeId: string; absent?: boolean } | undefined) =>
    r && { passed: r.passed, level: r.level, message: r.message, nodeId: r.nodeId, absent: r.absent };
  const KEYS = 'ntp authenticate\nntp authentication-key 42 md5 example-key\nntp trusted-key 42\n';

  test('NXOS-LOG-001', () => {
    expect(shape(one(NxosSyslogServer, `${HOST}logging logfile messages 6\n`))).toEqual({
      passed: false, level: 'warning', absent: true, nodeId: 'hostname leaf1',
      message: 'No "logging server" is configured: system messages stay on the switch.',
    });
    expect(shape(one(NxosSyslogServer, `${HOST}${SYSLOG}`))).toEqual({
      passed: true, level: 'info', absent: undefined, nodeId: 'logging server 192.0.2.20 6 use-vrf management',
      message: 'System messages are sent to a remote syslog server.',
    });
    expect(shape(one(NxosSyslogServer, 'logging logfile messages 6\n'))).toEqual({
      passed: true, level: 'info', absent: undefined, nodeId: 'logging logfile messages 6',
      message: 'Not a whole configuration: the syslog server is not judged.',
    });
  });

  test('NXOS-LOG-002', () => {
    expect(shape(one(NxosLogTimestamps, `${HOST}logging timestamp seconds\n`))).toEqual({
      passed: false, level: 'info', absent: undefined, nodeId: 'logging timestamp seconds',
      message: 'Log timestamps are in seconds: events from different devices cannot be ordered closely.',
    });
    expect(shape(one(NxosLogTimestamps, HOST))).toEqual({
      passed: false, level: 'info', absent: true, nodeId: 'hostname leaf1',
      message: 'No "logging timestamp" is configured: the default is seconds.',
    });
    expect(shape(one(NxosLogTimestamps, `${HOST}logging timestamp milliseconds\n`))).toEqual({
      passed: true, level: 'info', absent: undefined, nodeId: 'logging timestamp milliseconds',
      message: 'Log timestamps have sub-second precision.',
    });
    expect(one(NxosLogTimestamps, 'logging server 192.0.2.20\n')?.message).toBe('Not a whole configuration: the log timestamp unit is not judged.');
  });

  test('NXOS-LOG-003', () => {
    expect(shape(one(NxosLogSourceInterface, `${HOST}${SYSLOG}`))).toEqual({
      passed: false, level: 'info', absent: true, nodeId: 'logging server 192.0.2.20 6 use-vrf management',
      message: 'No "logging source-interface" is configured: the source address of log messages follows the outgoing interface.',
    });
    expect(shape(one(NxosLogSourceInterface, `${HOST}${SYSLOG}logging source-interface loopback 0\n`))).toEqual({
      passed: true, level: 'info', absent: undefined, nodeId: 'logging source-interface loopback 0',
      message: 'Remote logging uses a fixed source interface.',
    });
    expect(one(NxosLogSourceInterface, SYSLOG)?.message).toBe('Not a whole configuration: the logging source interface is not judged.');
  });

  test('NXOS-NTP-001', () => {
    expect(shape(one(NxosNtpServers, HOST))).toEqual({
      passed: false, level: 'warning', absent: true, nodeId: 'hostname leaf1',
      message: 'No NTP server is configured: the clock, and so the log times, can drift.',
    });
    expect(shape(one(NxosNtpServers, `${HOST}${NTP_A}`))).toEqual({
      passed: false, level: 'info', absent: undefined, nodeId: 'ntp server 192.0.2.30 use-vrf management',
      message: 'Only one NTP time source is configured: there is no redundancy if it fails or is wrong.',
    });
    expect(shape(one(NxosNtpServers, `${HOST}${NTP_A}${NTP_B}`))).toEqual({
      passed: true, level: 'info', absent: undefined, nodeId: 'ntp server 192.0.2.30 use-vrf management',
      message: 'Two or more NTP time sources are configured.',
    });
    expect(one(NxosNtpServers, 'logging server 192.0.2.20\n')?.message).toBe('Not a whole configuration: NTP servers are not judged.');
  });

  test('NXOS-NTP-002', () => {
    expect(shape(one(NxosNtpAuthenticate, `${HOST}${NTP_A}`))).toEqual({
      passed: false, level: 'warning', absent: true, nodeId: 'ntp server 192.0.2.30 use-vrf management',
      message: 'NTP authentication is not enabled: any source can set the clock.',
    });
    expect(shape(one(NxosNtpAuthenticate, `${HOST}${KEYS}ntp server 192.0.2.30 key 42\n`))).toEqual({
      passed: true, level: 'info', absent: undefined, nodeId: 'ntp authenticate',
      message: 'NTP authentication is enabled.',
    });
    expect(one(NxosNtpAuthenticate, NTP_A)?.message).toBe('Not a whole configuration: NTP authentication is not judged.');
  });

  test('NXOS-NTP-003 (the engine masks the id after "key" in node ids; messages carry the id)', () => {
    const f = results(NxosNtpServerKeys, `${HOST}${KEYS}ntp server 192.0.2.30 key 7\nntp server 192.0.2.31 key 42\nntp peer 192.0.2.32\n`);
    expect(f.map(shape)).toEqual([
      { passed: false, level: 'warning', absent: undefined, nodeId: 'ntp server 192.0.2.30 key ****',
        message: 'This NTP source uses key 7, which is not named by any "ntp trusted-key".' },
      { passed: false, level: 'warning', absent: undefined, nodeId: 'ntp peer 192.0.2.32',
        message: 'This NTP source has no "key": it will continue to operate without authentication.' },
    ]);
    const g = results(NxosNtpServerKeys, `${HOST}ntp authenticate\nntp trusted-key 42\nntp server 192.0.2.30 key 42\n`);
    expect(g.map(shape)).toEqual([
      { passed: false, level: 'warning', absent: undefined, nodeId: 'ntp server 192.0.2.30 key ****',
        message: 'This NTP source uses key 42, which has no "ntp authentication-key" line.' },
    ]);
    expect(shape(one(NxosNtpServerKeys, `${HOST}${KEYS}ntp server 192.0.2.30 key 42\n`))).toEqual({
      passed: true, level: 'info', absent: undefined, nodeId: 'ntp server 192.0.2.30 key ****',
      message: 'Every NTP source uses a trusted authentication key.',
    });
  });
});

describe('logging and NTP rules after blocks in unindented text', () => {
  // show running-config prints logging and NTP after interface, ACL, vrf, routing and QoS blocks;
  // in flattened text a global-only statement ends the block before it (parser, Task 7b)
  const BLOCKS: Record<string, string> = {
    interface: 'interface Ethernet1/1\ndescription uplink\nip address 192.0.2.1/30\nno shutdown\n',
    'ip access-list': 'ip access-list ACL-MGMT\n10 permit ip 192.0.2.0/24 any\n',
    'vrf context': 'vrf context management\nip route 0.0.0.0/0 192.0.2.254\n',
    'router bgp': 'router bgp 65001\nneighbor 192.0.2.2\nremote-as 65002\nvrf TENANT\naddress-family ipv4 unicast\n',
    'router ospf': 'router ospf 1\nrouter-id 192.0.2.1\n',
    'class-map': 'class-map type qos match-any CM-VOICE\nmatch dscp 46\n',
  };
  const LOGGING = 'logging server 192.0.2.20 6 use-vrf management\n';
  const NTP =
    'ntp authenticate\nntp authentication-key 42 md5 example-key 7\nntp trusted-key 42\n' +
    'ntp server 192.0.2.30 key 42 use-vrf management\nntp server 192.0.2.31 use-vrf management\n';

  for (const [name, block] of Object.entries(BLOCKS)) {
    test(`${name}: LOG-001 and NTP-001/002/003 judge the statements after it`, () => {
      const config = `${HOST}${block}${LOGGING}${NTP}`;
      const log = results(NxosSyslogServer, config);
      expect(log).toHaveLength(1);
      expect(log[0]?.passed).toBe(true);
      expect(log[0]?.loc?.startLine).toBe(lineOf(config, 'logging server'));

      const servers = results(NxosNtpServers, config);
      expect(servers).toHaveLength(1);
      expect(servers[0]?.passed).toBe(true);
      expect(servers[0]?.loc?.startLine).toBe(lineOf(config, 'ntp server 192.0.2.30'));

      const auth = results(NxosNtpAuthenticate, config);
      expect(auth).toHaveLength(1);
      expect(auth[0]?.passed).toBe(true);
      expect(auth[0]?.loc?.startLine).toBe(lineOf(config, 'ntp authenticate'));

      const keys = failures(NxosNtpServerKeys, config, CiscoNXOSSchema);
      expect(keys).toHaveLength(1);
      expect(keys[0]?.loc?.startLine).toBe(lineOf(config, 'ntp server 192.0.2.31'));
    });

    test(`${name}: with neither logging nor NTP, the absence is still reported once`, () => {
      const config = `${HOST}${block}snmp-server contact noc@example.net\n`;
      const log = failures(NxosSyslogServer, config, CiscoNXOSSchema);
      expect(log).toHaveLength(1);
      expect(log[0]?.absent).toBe(true);
      const ntp = failures(NxosNtpServers, config, CiscoNXOSSchema);
      expect(ntp).toHaveLength(1);
      expect(ntp[0]?.absent).toBe(true);
    });

    test(`${name}: NTP-002 reports a missing ntp authenticate after it`, () => {
      const config = `${HOST}${block}ntp server 192.0.2.30 use-vrf management\n`;
      const f = failures(NxosNtpAuthenticate, config, CiscoNXOSSchema);
      expect(f).toHaveLength(1);
      expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'ntp server'));
    });
  }

  test('the hostname after a block still makes it a whole configuration', () => {
    const config = `interface Ethernet1/1\nno shutdown\n${HOST}`;
    const f = failures(NxosSyslogServer, config, CiscoNXOSSchema);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
  });

  test('batfish nxos_ntp (flattened): two servers, authentication on, the keyless server reported', () => {
    const config =
      '!RANCID-CONTENT-TYPE: cisco-nx\n!\nhostname nxos_ntp\n!\n\n' +
      'ip access-list acl_peer\nip access-list acl_query_only\nip access-list acl_serve\nip access-list acl_serve_only\n\n' +
      'ntp access-group match-all\nntp access-group peer acl_peer\nntp access-group query-only acl_query_only\n' +
      'ntp access-group serve acl_serve\nntp access-group serve-only acl_serve_only\n\n' +
      'ntp authenticate\nntp authentication-key 1 md5 example-key 7\nntp authentication-key 12345 md5 example-other\n' +
      'ntp trusted-key 1\nntp trusted-key 12345\n\nntp commit\nntp distribute\n\n' +
      'ntp peer 198.51.100.1\nntp peer 198.51.100.2\n\n' +
      'ntp server 192.0.2.1\nntp server 192.0.2.2 key 12345\nntp server 192.0.2.2 maxpoll 10\nntp server 192.0.2.2 minpoll 10\n' +
      'ntp server 192.0.2.3 use-vrf management key 12345 minpoll 10 maxpoll 10\nntp server 192.0.2.4 prefer\n\n' +
      'ntp source-interface mgmt0\n';
    expect(failures(NxosNtpServers, config, CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosNtpAuthenticate, config, CiscoNXOSSchema)).toEqual([]);
    const keys = failures(NxosNtpServerKeys, config, CiscoNXOSSchema);
    const lines = keys.map((r) => r.loc?.startLine);
    // the keyless server under ntp authenticate (it was hidden in the last ACL before Task 7b)
    for (const needle of ['ntp peer 198.51.100.1', 'ntp peer 198.51.100.2', 'ntp server 192.0.2.1', 'ntp server 192.0.2.4']) {
      expect(lines).toContain(lineOf(config, needle));
    }
    expect(lines).not.toContain(lineOf(config, 'ntp server 192.0.2.2 key'));
    expect(lines).not.toContain(lineOf(config, 'ntp server 192.0.2.3'));
    for (const r of keys) expect(r.message).toContain('without authentication');
  });
});

describe('Task 8: SNMP and control-plane policing', () => {
  const one = (rule: IRule, config: string) => {
    const r = results(rule, config);
    expect(r).toHaveLength(1);
    return r[0];
  };
  const shape = (r: { passed: boolean; level: string; message: string; nodeId: string; absent?: boolean } | undefined) =>
    r && { passed: r.passed, level: r.level, message: r.message, nodeId: r.nodeId, absent: r.absent };
  const AUTH = 'snmp-server user monitor network-operator auth sha example-auth\n';
  const AUTHPRIV = 'snmp-server user monitor network-operator auth sha example-auth priv aes-128 example-priv\n';
  const secretFree = (rs: { message: string; nodeId: string }[], ...secrets: string[]) => {
    for (const r of rs) for (const s of secrets) {
      expect(r.message).not.toContain(s);
      expect(r.nodeId).not.toContain(s);
    }
  };

  describe('NXOS-SNMP-001', () => {
    const r1 = (config: string) => shape(one(NxosSnmpUserPriv, config));
    test('authentication and privacy pass, with the full result', () => {
      expect(shape(one(NxosSnmpUserPriv, AUTHPRIV))).toEqual({
        passed: true, level: 'info', absent: undefined,
        nodeId: 'snmp-server user monitor network-operator auth sha ****',
        message: 'This SNMPv3 user uses authentication and privacy.',
      });
    });
    test('authentication without privacy is a warning; the passphrase is not echoed', () => {
      const r = results(NxosSnmpUserPriv, AUTH);
      expect(r.map(shape)).toEqual([{
        passed: false, level: 'warning', absent: undefined,
        nodeId: 'snmp-server user monitor network-operator auth sha ****',
        message: 'This SNMPv3 user has authentication but no privacy: its messages are not encrypted.',
      }]);
      secretFree(r, 'example-auth');
    });
    test('a user with neither is a warning', () => {
      expect(r1('snmp-server user monitor network-operator\n')).toEqual({
        passed: false, level: 'warning', absent: undefined,
        nodeId: 'snmp-server user monitor network-operator',
        message: 'This SNMPv3 user has neither authentication nor privacy.',
      });
    });
    test('enforcePriv and ACL lines are not user definitions', () => {
      expect(results(NxosSnmpUserPriv, 'snmp-server user Admin enforcePriv\n')).toEqual([]);
      expect(results(NxosSnmpUserPriv, 'snmp-server user Admin use-ipv4acl SNMP-ACL\n')).toEqual([]);
      expect(results(NxosSnmpUserPriv, 'snmp-server user Admin use-ipv6acl SNMP-ACL6\n')).toEqual([]);
    });
    test('keywords match per word: names such as author or private prove nothing', () => {
      expect(failures(NxosSnmpUserPriv, 'snmp-server user monitor author\n', CiscoNXOSSchema)).toHaveLength(1);
      expect(r1('snmp-server user monitor private auth sha example-auth\n')?.message).toBe(
        'This SNMPv3 user has authentication but no privacy: its messages are not encrypted.'
      );
      expect(r1('snmp-server user auth priv\n')?.message).toBe('This SNMPv3 user has neither authentication nor privacy.');
      // a passphrase named "priv" is not the priv keyword
      expect(r1('snmp-server user monitor network-operator auth sha priv\n')?.message).toBe(
        'This SNMPv3 user has authentication but no privacy: its messages are not encrypted.'
      );
    });
    test('any one of many users fails; the others do not hide it', () => {
      const config = `${HOST}${AUTHPRIV}snmp-server user bad network-operator auth md5 example-auth2\nsnmp-server user monitor2 network-operator auth sha example-a priv aes-128 example-p\n`;
      const f = failures(NxosSnmpUserPriv, config, CiscoNXOSSchema);
      expect(f).toHaveLength(1);
      expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'user bad'));
      secretFree(f, 'example-auth2');
    });
    test('M02: auth with no passphrase is not authentication', () => {
      expect(r1('snmp-server user monitor network-operator auth sha\n')?.message).toBe('This SNMPv3 user has neither authentication nor privacy.');
    });
    test('M07: a group named auth does not pass (auth is the keyword only before an algorithm)', () => {
      expect(r1('snmp-server user m auth auth sha priv\n')?.message).toBe(
        'This SNMPv3 user has authentication but no privacy: its messages are not encrypted.'
      );
      expect(r1('snmp-server user m auth\n')?.message).toBe('This SNMPv3 user has neither authentication nor privacy.');
    });
    test('lines the device prints: localizedkey, localizedV2key, engineID with no group, auth-only', () => {
      const ok = (line: string, nodeId: string) =>
        expect(r1(`${line}\n`)).toEqual({ passed: true, level: 'info', absent: undefined, nodeId, message: 'This SNMPv3 user uses authentication and privacy.' });
      ok('snmp-server user admin network-admin auth md5 0x0123456789abcdef0123456789abcdef priv 0x0123456789abcdef0123456789abcdef localizedkey',
         'snmp-server user admin network-admin auth md5 ****');
      ok('snmp-server user admin network-admin auth sha 0x0123456789abcdef0123456789abcdef priv aes-128 0x0123456789abcdef0123456789abcdef localizedV2key',
         'snmp-server user admin network-admin auth sha ****');
      ok('snmp-server user ops auth sha 0x0123456789abcdef0123456789abcdef priv aes-128 0x0123456789abcdef0123456789abcdef localizedkey engineID 128:1:2:3:4:5',
         'snmp-server user ops auth sha ****');
      expect(r1('snmp-server user monitor network-operator auth sha 0x0123456789abcdef0123456789abcdef localizedkey\n')).toEqual({
        passed: false, level: 'warning', absent: undefined, nodeId: 'snmp-server user monitor network-operator auth sha ****',
        message: 'This SNMPv3 user has authentication but no privacy: its messages are not encrypted.',
      });
    });
    describe('a user with several lines is judged once, per user', () => {
      const ROLE = 'snmp-server user monitor superuser\n';
      test('a role line next to the authPriv line is no finding (indented and flat)', () => {
        const indented = `${HOST}${AUTHPRIV}${ROLE}`;
        const flat = `${HOST}interface Ethernet1/1\nno shutdown\n${AUTHPRIV}${ROLE}`;
        for (const config of [indented, flat]) {
          expect(failures(NxosSnmpUserPriv, config, CiscoNXOSSchema)).toEqual([]);
          expect(shape(one(NxosSnmpUserPriv, config))).toEqual({
            passed: true, level: 'info', absent: undefined,
            nodeId: 'snmp-server user monitor network-operator auth sha ****',
            message: 'This SNMPv3 user uses authentication and privacy.',
          });
        }
      });
      test('the role line may come first, and the device-printed form is the same', () => {
        const config = `${HOST}snmp-server user admin network-operator\nsnmp-server user admin network-admin auth md5 0xabcdef0123456789 priv 0xabcdef0123456789 localizedkey\n`;
        expect(failures(NxosSnmpUserPriv, config, CiscoNXOSSchema)).toEqual([]);
      });
      test('names are exact and case-sensitive: another user line does not help', () => {
        const config = `${HOST}${ROLE}snmp-server user Monitor network-operator auth sha example-a priv aes-128 example-p\n`;
        const f = failures(NxosSnmpUserPriv, config, CiscoNXOSSchema);
        expect(f).toHaveLength(1);
        expect(f[0]?.message).toBe('This SNMPv3 user has neither authentication nor privacy.');
        expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'user monitor'));
      });
      test('a user with only role lines is reported once, at its first line', () => {
        const config = `${HOST}snmp-server user ops network-operator\nsnmp-server user ops superuser\n`;
        const f = failures(NxosSnmpUserPriv, config, CiscoNXOSSchema);
        expect(f.map(shape)).toEqual([{
          passed: false, level: 'warning', absent: undefined, nodeId: 'snmp-server user ops network-operator',
          message: 'This SNMPv3 user has neither authentication nor privacy.',
        }]);
        expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'user ops network-operator'));
      });
      test('auth on one line and no priv on any line: one auth-without-privacy warning at the first line', () => {
        const config = `${HOST}snmp-server user ops network-operator\nsnmp-server user ops auth sha example-auth\n`;
        const f = failures(NxosSnmpUserPriv, config, CiscoNXOSSchema);
        expect(f).toHaveLength(1);
        expect(f[0]?.message).toBe('This SNMPv3 user has authentication but no privacy: its messages are not encrypted.');
        expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'user ops network-operator'));
        secretFree(f, 'example-auth');
      });
    });
    test('unindented text after a block', () => {
      const config = `${HOST}interface Ethernet1/1\ndescription uplink\nno shutdown\n${AUTH}`;
      const f = failures(NxosSnmpUserPriv, config, CiscoNXOSSchema);
      expect(f).toHaveLength(1);
      expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'snmp-server user'));
    });
  });

  describe('NXOS-SNMP-002', () => {
    const FAIL = `${HOST}${AUTHPRIV}`;
    test('users without enforcement: info, absent, on the first SNMP line', () => {
      expect(shape(one(NxosSnmpEnforcePriv, FAIL))).toEqual({
        passed: false, level: 'info', absent: true,
        nodeId: 'snmp-server user monitor network-operator auth sha ****',
        message: 'SNMPv3 privacy is not enforced: the agent accepts messages without authentication and encryption.',
      });
    });
    test('globalEnforcePriv passes (any letter case)', () => {
      for (const line of ['snmp-server globalEnforcePriv', 'snmp-server globalenforcepriv']) {
        expect(shape(one(NxosSnmpEnforcePriv, `${FAIL}${line}\n`))).toEqual({
          passed: true, level: 'info', absent: undefined, nodeId: line,
          message: 'Privacy is enforced for every SNMPv3 message ("snmp-server globalEnforcePriv").',
        });
      }
    });
    test('enforcePriv on every user passes; one user without it fails (any one of many)', () => {
      const both = `${HOST}${AUTHPRIV}snmp-server user ops network-operator auth sha example-a priv aes-128 example-p\n`;
      const per = 'snmp-server user monitor enforcePriv\n';
      expect(shape(one(NxosSnmpEnforcePriv, `${both}${per}snmp-server user ops enforcePriv\n`))?.passed).toBe(true);
      const f = failures(NxosSnmpEnforcePriv, `${both}${per}`, CiscoNXOSSchema);
      expect(f).toHaveLength(1);
      expect(f[0]?.absent).toBe(true);
      // another user's enforcePriv does not cover this one; a name is exact
      expect(failures(NxosSnmpEnforcePriv, `${both}snmp-server user mon enforcePriv\nsnmp-server user ops enforcePriv\n`, CiscoNXOSSchema)).toHaveLength(1);
    });
    test('a community alone is judged: the default local users accept messages without privacy', () => {
      const f = results(NxosSnmpEnforcePriv, `${HOST}snmp-server community example-ro group network-operator\n`);
      expect(f.map(shape)).toEqual([{
        passed: false, level: 'info', absent: true, nodeId: 'snmp-server community ****',
        message: 'SNMPv3 privacy is not enforced: the agent accepts messages without authentication and encryption.',
      }]);
      secretFree(f, 'example-ro');
    });
    test('no user and no community: not judged', () => {
      expect(results(NxosSnmpEnforcePriv, `${HOST}snmp-server contact noc@example.net\n`)).toEqual([]);
    });
    test('a lone enforcePriv line defines no user: nothing is enforced', () => {
      expect(shape(one(NxosSnmpEnforcePriv, `${HOST}snmp-server user Admin enforcePriv\n`))).toEqual({
        passed: false, level: 'info', absent: true, nodeId: 'snmp-server user Admin enforcePriv',
        message: 'SNMPv3 privacy is not enforced: the agent accepts messages without authentication and encryption.',
      });
    });
    test('a fragment is not judged: user-only and community-only give a pass, not an absence', () => {
      for (const [config, nodeId] of [
        [AUTHPRIV, 'snmp-server user monitor network-operator auth sha ****'],
        ['snmp-server community example-ro group network-operator\n', 'snmp-server community ****'],
      ] as const) {
        expect(shape(one(NxosSnmpEnforcePriv, config))).toEqual({
          passed: true, level: 'info', absent: undefined, nodeId,
          message: 'Not a whole configuration: SNMPv3 privacy enforcement is not judged.',
        });
        expect(failures(NxosSnmpEnforcePriv, config, CiscoNXOSSchema)).toEqual([]);
      }
      // a fragment that carries the setting is still a pass
      expect(shape(one(NxosSnmpEnforcePriv, `${AUTHPRIV}snmp-server globalEnforcePriv\n`))?.message).toContain('globalEnforcePriv');
    });
    test('the last globalEnforcePriv line wins: "no" after it cancels it', () => {
      const off = `${FAIL}snmp-server globalEnforcePriv\nno snmp-server globalEnforcePriv\n`;
      expect(failures(NxosSnmpEnforcePriv, off, CiscoNXOSSchema)).toHaveLength(1);
      const on = `${FAIL}no snmp-server globalEnforcePriv\nsnmp-server globalEnforcePriv\n`;
      expect(failures(NxosSnmpEnforcePriv, on, CiscoNXOSSchema)).toEqual([]);
    });
    test('a trailing word after globalEnforcePriv still counts; a longer keyword does not', () => {
      expect(failures(NxosSnmpEnforcePriv, `${FAIL}snmp-server globalEnforcePriv extra\n`, CiscoNXOSSchema)).toEqual([]);
      expect(failures(NxosSnmpEnforcePriv, `${FAIL}snmp-server globalEnforcePrivate\n`, CiscoNXOSSchema)).toHaveLength(1);
    });
    test('with a community only the global line passes; per-user lines do not', () => {
      const config = `${FAIL}snmp-server community example-ro group network-operator\nsnmp-server user monitor enforcePriv\n`;
      expect(failures(NxosSnmpEnforcePriv, config, CiscoNXOSSchema)).toHaveLength(1);
      expect(failures(NxosSnmpEnforcePriv, `${config}snmp-server globalEnforcePriv\n`, CiscoNXOSSchema)).toEqual([]);
    });
    test('"no snmp-server globalEnforcePriv" is not the setting', () => {
      expect(failures(NxosSnmpEnforcePriv, `${FAIL}no snmp-server globalEnforcePriv\n`, CiscoNXOSSchema)).toHaveLength(1);
    });
    test('unindented text: the SNMP lines after blocks are found', () => {
      const config = `${HOST}interface Ethernet1/1\nno shutdown\nip access-list SNMP-ACL\n10 permit udp 192.0.2.0/24 any eq snmp\n${AUTHPRIV}snmp-server globalEnforcePriv\n`;
      expect(shape(one(NxosSnmpEnforcePriv, config))?.passed).toBe(true);
      const bare = `${HOST}interface Ethernet1/1\nno shutdown\n${AUTHPRIV}`;
      const f = failures(NxosSnmpEnforcePriv, bare, CiscoNXOSSchema);
      expect(f).toHaveLength(1);
      expect(f[0]?.loc?.startLine).toBe(lineOf(bare, 'snmp-server user'));
    });
  });

  describe('NXOS-SNMP-003', () => {
    const RO = `${HOST}snmp-server community example-ro group network-operator\n`;
    test('a community without an ACL is a warning on its line, with the full result', () => {
      const r = results(NxosSnmpCommunityAcl, RO);
      expect(r.map(shape)).toEqual([{
        passed: false, level: 'warning', absent: undefined, nodeId: 'snmp-server community ****',
        message: 'This SNMP community is not restricted by an ACL: any host that knows the community string can use it.',
      }]);
      expect(r[0]?.loc?.startLine).toBe(lineOf(RO, 'snmp-server community'));
      secretFree(r, 'example-ro');
    });
    test('use-ipv4acl on a separate line passes', () => {
      const config = `${RO}snmp-server community example-ro use-ipv4acl SNMP-ACL\n`;
      expect(shape(one(NxosSnmpCommunityAcl, config))).toEqual({
        passed: true, level: 'info', absent: undefined, nodeId: 'hostname leaf1',
        message: 'Every SNMP community is restricted by an ACL.',
      });
    });
    test('use-acl and use-ipv6acl pass; use-ipv4acl on the same line passes', () => {
      for (const acl of ['use-acl SNMP-ACL', 'use-ipv6acl SNMP-ACL6', 'use-ipv4acl SNMP-ACL']) {
        expect(failures(NxosSnmpCommunityAcl, `${RO}snmp-server community example-ro ${acl}\n`, CiscoNXOSSchema)).toEqual([]);
      }
      expect(failures(NxosSnmpCommunityAcl, `${HOST}snmp-server community example-ro ro use-ipv4acl SNMP-ACL\n`, CiscoNXOSSchema)).toEqual([]);
    });
    test('two communities, one with an ACL: only the other is reported', () => {
      const config = `${RO}snmp-server community example-ro use-ipv4acl SNMP-ACL\nsnmp-server community example-rw rw\n`;
      const f = failures(NxosSnmpCommunityAcl, config, CiscoNXOSSchema);
      expect(f).toHaveLength(1);
      expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'example-rw'));
      secretFree(f, 'example-rw', 'example-ro');
    });
    test('an ACL on another community does not cover this one; names are exact', () => {
      const config = `${HOST}snmp-server community example-ro ro\nsnmp-server community example-ro2 use-ipv4acl SNMP-ACL\n`;
      expect(failures(NxosSnmpCommunityAcl, config, CiscoNXOSSchema)).toHaveLength(1);
    });
    test('a community reported once however many lines it has', () => {
      const config = `${HOST}snmp-server community example-ro ro\nsnmp-server community example-ro group network-operator\n`;
      const f = failures(NxosSnmpCommunityAcl, config, CiscoNXOSSchema);
      expect(f).toHaveLength(1);
      expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'snmp-server community'));
    });
    test('a group or ACL named like the keyword is not the keyword', () => {
      expect(failures(NxosSnmpCommunityAcl, `${HOST}snmp-server community example-ro group use-acl\n`, CiscoNXOSSchema)).toHaveLength(1);
    });
    test('M13: an ACL line before a plain line of the same community still restricts it', () => {
      const config = `${HOST}snmp-server community example-ro use-ipv4acl SNMP-ACL\nsnmp-server community example-ro group network-operator\n`;
      expect(failures(NxosSnmpCommunityAcl, config, CiscoNXOSSchema)).toEqual([]);
    });
    test('M16: community names are case-sensitive', () => {
      const config = `${HOST}snmp-server community Example-ro ro\nsnmp-server community example-ro use-ipv4acl SNMP-ACL\n`;
      const f = failures(NxosSnmpCommunityAcl, config, CiscoNXOSSchema);
      expect(f).toHaveLength(1);
      expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'Example-ro'));
    });
    test('no communities: passes at the first statement', () => {
      expect(shape(one(NxosSnmpCommunityAcl, `${HOST}snmp-server contact noc@example.net\n`))).toEqual({
        passed: true, level: 'info', absent: undefined, nodeId: 'hostname leaf1',
        message: 'No SNMP community is configured.',
      });
    });
    test('unindented text: communities after blocks', () => {
      const config = `${HOST}interface Ethernet1/1\nno shutdown\nip access-list SNMP-ACL\n10 permit udp 192.0.2.0/24 any eq snmp\nsnmp-server community example-ro group network-operator\nsnmp-server community example-ro use-ipv4acl SNMP-ACL\nsnmp-server community example-rw rw\n`;
      const f = failures(NxosSnmpCommunityAcl, config, CiscoNXOSSchema);
      expect(f).toHaveLength(1);
      expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'example-rw'));
    });
    test('quoted names are the same community', () => {
      const config = `${HOST}snmp-server community "example-ro" ro\nsnmp-server community example-ro use-ipv4acl SNMP-ACL\n`;
      expect(failures(NxosSnmpCommunityAcl, config, CiscoNXOSSchema)).toEqual([]);
    });
  });

  describe('NXOS-CTRL-001', () => {
    test('no policy on a whole configuration: warning, absent, at the first statement', () => {
      expect(shape(one(NxosCopp, `${HOST}feature ssh\n`))).toEqual({
        passed: false, level: 'warning', absent: true, nodeId: 'hostname leaf1',
        message: 'No CoPP policy is applied: the control plane can be vulnerable to denial-of-service attacks.',
      });
    });
    test('a copp profile passes, in each form', () => {
      for (const p of ['strict', 'moderate', 'lenient', 'dense', 'STRICT']) {
        expect(shape(one(NxosCopp, `${HOST}copp profile ${p}\n`))).toEqual({
          passed: true, level: 'info', absent: undefined, nodeId: `copp profile ${p}`,
          message: 'A CoPP policy is applied.',
        });
      }
    });
    test('a profile word is not a prefix match', () => {
      expect(failures(NxosCopp, `${HOST}copp profile stricter\n`, CiscoNXOSSchema)).toHaveLength(1);
      expect(failures(NxosCopp, `${HOST}no copp profile strict\n`, CiscoNXOSSchema)).toHaveLength(1);
    });
    test('control-plane with service-policy input passes (indented and flat)', () => {
      const indented = `${HOST}policy-map type control-plane COPP-POLICY\n  class class-default\n    police cir 64000 kbps\ncontrol-plane\n  service-policy input COPP-POLICY\n`;
      expect(shape(one(NxosCopp, indented))?.passed).toBe(true);
      const flat = `${HOST}interface Ethernet1/1\nno shutdown\npolicy-map type control-plane COPP-POLICY\nclass class-default\npolice cir 64000 kbps\ncontrol-plane\nservice-policy input COPP-POLICY\nsnmp-server contact noc@example.net\n`;
      expect(failures(NxosCopp, flat, CiscoNXOSSchema)).toEqual([]);
      expect(shape(one(NxosCopp, flat))?.passed).toBe(true);
    });
    test('M20: any control-plane block counts, not only the first', () => {
      const config = `${HOST}control-plane\n  service-policy output COPP-POLICY\ncontrol-plane\n  service-policy input COPP-POLICY\n`;
      expect(failures(NxosCopp, config, CiscoNXOSSchema)).toEqual([]);
    });
    test('the real fixture passes', () => {
      const config = readFileSync(join(import.meta.dir, '../../core/test/fixtures/cisco-nxos/nxos-security.txt'), 'utf8');
      expect(failures(NxosCopp, config, CiscoNXOSSchema)).toEqual([]);
    });
    test('other contexts do not count: output direction, an interface, an empty control-plane', () => {
      expect(failures(NxosCopp, `${HOST}control-plane\n  service-policy output COPP-POLICY\n`, CiscoNXOSSchema)).toHaveLength(1);
      expect(failures(NxosCopp, `${HOST}interface Ethernet1/1\n  service-policy input QOS-IN\n`, CiscoNXOSSchema)).toHaveLength(1);
      expect(failures(NxosCopp, `${HOST}control-plane\n`, CiscoNXOSSchema)).toHaveLength(1);
      expect(failures(NxosCopp, `${HOST}interface Ethernet1/1\n  no shutdown\ncontrol-plane\n  service-policy input\n`, CiscoNXOSSchema)).toHaveLength(1);
    });
    test('a fragment is not judged', () => {
      expect(shape(one(NxosCopp, 'feature ssh\n'))).toEqual({
        passed: true, level: 'info', absent: undefined, nodeId: 'feature ssh',
        message: 'Not a whole configuration: control-plane policing is not judged.',
      });
      expect(failures(NxosCopp, 'feature ssh\n', CiscoNXOSSchema)).toEqual([]);
    });
  });

  describe('NET-SNMP-004 and CISCO-SNMP-001 on NX-OS and IOS', () => {
    const nx = (rule: IRule, config: string) => failures(rule, config, CiscoNXOSSchema);
    const ios = (rule: IRule, config: string) => failures(rule, config);
    test('NET-SNMP-004: the rw keyword on NX-OS', () => {
      const f = nx(SnmpNoRwAccess, 'snmp-server community example-rw rw\n');
      expect(f).toHaveLength(1);
      expect(f.map((r) => [r.level, r.message, r.nodeId, r.loc?.startLine])).toEqual([
        ['warning', 'SNMP RW (write) access is configured. This is a security risk.', 'snmp-server community ****', 0],
      ]);
      expect(nx(SnmpNoRwAccess, 'snmp-server community example-rw RW\n')).toHaveLength(1);
      expect(nx(SnmpNoRwAccess, 'snmp-server community example-ro group network-operator\n')).toEqual([]);
      expect(nx(SnmpNoRwAccess, 'snmp-server community example-ro ro\n')).toEqual([]);
      expect(nx(SnmpNoRwAccess, 'snmp-server community example-ro group network-admin\n')).toEqual([]);
    });
    test('NET-SNMP-004: words that merely contain or equal rw elsewhere are not the keyword', () => {
      expect(ios(SnmpNoRwAccess, 'snmp-server community rwsnmpcom\n')).toEqual([]);
      expect(nx(SnmpNoRwAccess, 'snmp-server community rwsnmpcom ro\n')).toEqual([]);
      expect(ios(SnmpNoRwAccess, 'snmp-server community example-ro RO rwacl\n')).toEqual([]);
      expect(ios(SnmpNoRwAccess, 'snmp-server community RW RO\n')).toEqual([]);
      expect(ios(SnmpNoRwAccess, 'snmp-server community example-ro view RW RO\n')).toEqual([]);
      expect(ios(SnmpNoRwAccess, 'snmp-server community example-ro RO rw\n')).toEqual([]);
      expect(nx(SnmpNoRwAccess, 'snmp-server community example-ro group rw\n')).toEqual([]);
    });
    test('NET-SNMP-004: ACL values named rw are not the access keyword', () => {
      for (const line of [
        'snmp-server community example-ro use-acl rw', 'snmp-server community example-ro use-ipv4acl rw',
        'snmp-server community example-ro use-ipv6acl rw',
      ]) expect(nx(SnmpNoRwAccess, `${line}\n`)).toEqual([]);
      expect(ios(SnmpNoRwAccess, 'snmp-server community example-ro ipv6 rw RO\n')).toEqual([]);
      expect(ios(SnmpNoRwAccess, 'snmp-server community example-ro ipv6 V6 RW\n')).toHaveLength(1);
    });
    test('NET-SNMP-004: the pass message is true for every line it passes', () => {
      for (const line of ['snmp-server community example-ro group network-operator', 'snmp-server community example-ro ro']) {
        const r = new RuleEngine().run(parse(`${line}\n`), [SnmpNoRwAccess]).filter((x) => x.ruleId === 'NET-SNMP-004');
        expect(r.map((x) => [x.passed, x.message, x.nodeId])).toEqual([[true, 'This SNMP community line does not use the "rw" keyword.', 'snmp-server community ****']]);
      }
    });
    test('NET-SNMP-004: IOS still reports a read-write community', () => {
      expect(ios(SnmpNoRwAccess, 'snmp-server community example-rw RW 10\n')).toHaveLength(1);
      expect(ios(SnmpNoRwAccess, 'snmp-server community example-rw view V1 rw\n')).toHaveLength(1);
    });
    test('NET-SNMP-004: flat NX-OS text after a block', () => {
      const config = `${HOST}interface Ethernet1/1\nno shutdown\nsnmp-server community example-rw rw\n`;
      expect(nx(SnmpNoRwAccess, config)).toHaveLength(1);
    });
    test('CISCO-SNMP-001 on NX-OS: a well-known name is masked in message and nodeId', () => {
      const f = nx(CiscoSnmpNoDefaultCommunity, 'snmp-server community admin group network-operator\n');
      expect(f.map((r) => [r.level, r.message, r.nodeId, r.loc?.startLine])).toEqual([
        ['error', 'Default SNMP community string "****" detected. Use a complex string or migrate to SNMPv3.', 'snmp-server community ****', 0],
      ]);
      secretFree(f, 'admin');
      expect(nx(CiscoSnmpNoDefaultCommunity, 'snmp-server community example-ro group network-operator\n')).toEqual([]);
    });
    test('CISCO-SNMP-001 compares a whole word (a name that merely starts like a default passes)', () => {
      expect(nx(CiscoSnmpNoDefaultCommunity, 'snmp-server community administrator group network-operator\n')).toEqual([]);
    });
  });
});
