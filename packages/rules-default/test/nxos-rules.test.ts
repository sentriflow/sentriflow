import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, test } from 'bun:test';
import { CiscoNXOSSchema, RuleEngine, SchemaAwareParser } from '@sentriflow/core';
import type { ConfigNode, IRule } from '@sentriflow/core';
import {
  CiscoBgpLogNeighborChanges,
  CiscoBgpMaxPrefix,
  CiscoBgpTtlSecurity,
  CiscoNoDirectedBroadcast,
  CiscoNoPlaintextPasswords,
  CiscoSnmpNoDefaultCommunity,
  CiscoWanUrpf,
  NxosSecretStorage,
  SnmpNoRwAccess,
  VtyExecTimeout,
} from '../src/cisco/ios-rules';
import {
  NxosAaaAccounting,
  NxosAaaCommandAuthorization,
  NxosAaaNoneMethod,
  NxosAaaServerKey,
  NxosConsoleExecTimeout,
  NxosCopp,
  NxosEigrpAuthentication,
  NxosHsrpMd5,
  NxosOspfAuthentication,
  NxosOspfCleartext,
  NxosOspfLogAdjacency,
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
  NxosBpduGuard,
  NxosIcmpRedirects,
  NxosLoginBlockFor,
  NxosNxapiHttp,
  NxosNxapiTls,
  NxosPasswordMinLength,
  NxosPasswordStrengthCheck,
  NxosProxyArp,
  NxosSourceRoute,
  NxosStormControl,
  NxosVpcPeerKeepalive,
  NxosSshAlgorithms,
  NxosSshKeyStrength,
  NxosSshLoginAttempts,
  NxosVtyAccessClass,
} from '../src/cisco/nxos-rules';
import { RULE_EXAMPLES } from '../examples';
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

  test('only the exact global policy forms are exempt', () => {
    for (const line of ['password prompt example-pass', 'password secure-mode example-pass', 'password strength-check example-pass']) {
      expect(failures(CiscoNoPlaintextPasswords, `hostname leaf1\n${line}\n`, CiscoNXOSSchema)).toHaveLength(1);
    }
    for (const word of ['secure-mode', 'strength-check', 'prompt username']) {
      expect(failures(CiscoNoPlaintextPasswords, `hostname leaf1\nline vty\n  password ${word}\n`, CiscoNXOSSchema)).toHaveLength(1);
    }
  });
});

describe('NET-SEC-001 on IOS', () => {
  test('a line password that starts with a policy word is an error', () => {
    for (const value of ['prompt', 'prompt me 123', 'secure-mode', 'strength-check', 'prompt username']) {
      const f = failures(CiscoNoPlaintextPasswords, `hostname r1\nline vty 0 4\n password ${value}\n login\n`);
      expect(f).toHaveLength(1);
      expect(f[0]?.level).toBe('error');
    }
  });
});

describe('CISCO-SEC-002 on NX-OS RadSec and DTLS', () => {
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

  test('the documented DTLS token requires the matching, enabled transport', () => {
    const dtls = host.replace('key radsec', 'key radius/dtls');
    expect(failures(NxosSecretStorage, `${head}radius-server secure dtls\n${dtls}`, CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosSecretStorage, `${head}${dtls}radius-server secure dtls\n`, CiscoNXOSSchema)).toEqual([]);
    for (const config of [
      dtls,
      `radius-server secure tls\n${dtls}`,
      `radius-server secure dtls\nno radius-server secure dtls\n${dtls}`,
      `radius-server secure dtls\n${host}`,
      `radius-server secure dtls\n${dtls.replace('radius/dtls', 'radius/dtls-other')}`,
      `radius-server secure dtls\n${dtls.replace('radius/dtls', 'RADIUS/DTLS')}`,
      `radius-server secure tls\n${host.replace('radsec', 'RADSEC')}`,
      `radius-server secure dtls\ntacacs-server host 192.0.2.12 key radius/dtls\n`,
    ]) {
      expect(failures(NxosSecretStorage, head + config, CiscoNXOSSchema).map((r) => r.level)).toEqual(['error']);
    }
  });

  test('a secure RADIUS transport leaves other keys in scope and masked', () => {
    const cfg = `${head}radius-server secure dtls\n${host.replace('key radsec', 'key 7 radius/dtls')}tacacs-server key 0 other-key\n`;
    const findings = failures(NxosSecretStorage, cfg, CiscoNXOSSchema);
    expect(findings.map((r) => r.level)).toEqual(['warning', 'error']);
    expect(JSON.stringify(findings)).not.toMatch(/radius\/dtls|other-key/);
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

describe('line console and line vty in unindented text', () => {
  const flatten = (config: string): string => config.replace(/^[ \t]+/gm, '');
  const outcome = (rule: IRule, config: string) =>
    results(rule, config).map((r) => ({ passed: r.passed, level: r.level, message: r.message, nodeId: r.nodeId, line: r.loc?.startLine }));
  const vtyTimeout = 'line vty\n  exec-timeout 10\n';
  const cases: Array<[string, IRule, string]> = [
    ['NXOS-MGMT-005 pass example', NxosConsoleExecTimeout, RULE_EXAMPLES['NXOS-MGMT-005']?.pass ?? ''],
    ['NXOS-MGMT-005 fail example', NxosConsoleExecTimeout, RULE_EXAMPLES['NXOS-MGMT-005']?.fail ?? ''],
    ['NXOS-MGMT-006 pass example', NxosVtyAccessClass, RULE_EXAMPLES['NXOS-MGMT-006']?.pass ?? ''],
    ['NXOS-MGMT-006 fail example', NxosVtyAccessClass, RULE_EXAMPLES['NXOS-MGMT-006']?.fail ?? ''],
    ['NET-MGMT-003 pass example', VtyExecTimeout, RULE_EXAMPLES['NET-MGMT-003']?.pass ?? ''],
    ['NET-MGMT-003 on the NX-OS form', VtyExecTimeout, vtyTimeout],
  ];
  for (const [name, rule, config] of cases) {
    test(`${name}: the same results flattened as indented`, () => {
      expect(config).not.toBe('');
      expect(flatten(config)).not.toBe(config);
      expect(outcome(rule, flatten(config))).toEqual(outcome(rule, config));
    });
  }

  test('pass examples flattened after an interface and with a hostname still pass', () => {
    const head = 'hostname leaf1\ninterface mgmt0\nvrf member management\nip address 192.0.2.5/24\n';
    for (const [rule, config] of [
      [NxosConsoleExecTimeout, RULE_EXAMPLES['NXOS-MGMT-005']?.pass ?? ''],
      [NxosVtyAccessClass, RULE_EXAMPLES['NXOS-MGMT-006']?.pass ?? ''],
      [VtyExecTimeout, vtyTimeout],
    ] as const) {
      const r = results(rule, head + flatten(config));
      expect(r).toHaveLength(1);
      expect(r[0]?.passed).toBe(true);
    }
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

  test('local accounting is a finding; local login and no login line give no result', () => {
    expect(results(NxosAaaAccounting, `${login}aaa accounting default local\n`).filter((r) => !r.passed)).toHaveLength(1);
    expect(results(NxosAaaAccounting, 'hostname leaf1\naaa authentication login default local\n')).toEqual([]);
    expect(results(NxosAaaAccounting, 'hostname leaf1\n')).toEqual([]);
  });

  test('a fragment with a group login and no accounting line is not judged', () => {
    for (const ast of [parse('aaa authentication login default group TACACS\n'), snippet(login)]) {
      const r = new RuleEngine().run(ast, [NxosAaaAccounting]).filter((x) => x.ruleId === 'NXOS-AAA-005');
      expect(r.map((x) => [x.passed, x.message])).toEqual([[true, 'Not a whole configuration: AAA accounting is not judged.']]);
    }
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

  test('a fragment with a TACACS+ login and no authorization line is not judged', () => {
    for (const ast of [parse('aaa authentication login default group tacacs+\n'), snippet(tacacs)]) {
      const r = new RuleEngine().run(ast, [NxosAaaCommandAuthorization]).filter((x) => x.ruleId === 'NXOS-AAA-006');
      expect(r.map((x) => [x.passed, x.message])).toEqual([[true, 'Not a whole configuration: command authorization is not judged.']]);
    }
  });

  test('a RADIUS group, local login and no login line give no result', () => {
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

  test('a global key counts for the hosts of its protocol only', () => {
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

  test('no server passes, and a keyless host of a fragment is not judged', () => {
    expect(failures(NxosAaaServerKey, 'hostname leaf1\n', CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosAaaServerKey, 'tacacs-server host 192.0.2.10\n', CiscoNXOSSchema)).toEqual([]);
    expect(results(NxosAaaServerKey, 'tacacs-server host 192.0.2.10\n')).toEqual([
      expect.objectContaining({
        passed: true,
        nodeId: 'tacacs-server host 192.0.2.10',
        message:
          'The TACACS+ server 192.0.2.10 has no key on its lines, and the global "tacacs-server key" is not in this text, so it is not judged.',
      }),
    ]);
    const r = new RuleEngine().run(snippet('hostname leaf1\nradius-server host 192.0.2.11\n'), [NxosAaaServerKey]);
    expect(r.filter((x) => !x.passed)).toEqual([]);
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
  // body-less NX-OS one-liners must not hide later statements (parser)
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

  test('certificate-based TACACS+ over TLS satisfies the check for that host', () => {
    const global = 'tacacs-server secure tls\n';
    const host = 'tacacs-server host 192.0.2.10';
    const options = `${host} port 449\n${host} tls client-trustpoint trusttplus\n`;
    const config = `hostname leaf1\nfeature tacacs+\n${global}${options}`;
    expect(failures(NxosAaaServerKey, config, CiscoNXOSSchema)).toEqual([]);
    expect(failures(NxosAaaServerKey, config + 'tacacs-server host 192.0.2.11 port 449\n', CiscoNXOSSchema).map((r) => r.nodeId))
      .toEqual(['tacacs-server host 192.0.2.11 port 449']);
    for (const incomplete of [
      config.replace(global, ''),
      config + 'no tacacs-server secure tls\n',
      config.replace('client-trustpoint trusttplus', 'idle-timeout 80'),
      config + `no ${host} tls client-trustpoint\n`,
      config.replaceAll('tacacs-server host', 'radius-server host'),
    ]) {
      expect(failures(NxosAaaServerKey, incomplete, CiscoNXOSSchema)).toHaveLength(1);
    }
  });

  test('a key keyword without a value does not satisfy the check', () => {
    const head = 'hostname leaf1\ntacacs-server host 192.0.2.10';
    for (const config of [`${head} key\n`, `${head} key 7\n`, `${head} port 449\ntacacs-server key 7\n`]) {
      expect(failures(NxosAaaServerKey, config, CiscoNXOSSchema)).toHaveLength(1);
    }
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

describe('logging and NTP messages and node ids, in full', () => {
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
      message: 'An NTP source is configured and global NTP authentication is disabled.',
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
  // in flattened text a global-only statement ends the block before it (parser)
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
    // the keyless server under ntp authenticate (it was hidden in the last ACL before the global-only statements ended blocks)
    for (const needle of ['ntp peer 198.51.100.1', 'ntp peer 198.51.100.2', 'ntp server 192.0.2.1', 'ntp server 192.0.2.4']) {
      expect(lines).toContain(lineOf(config, needle));
    }
    expect(lines).not.toContain(lineOf(config, 'ntp server 192.0.2.2 key'));
    expect(lines).not.toContain(lineOf(config, 'ntp server 192.0.2.3'));
    for (const r of keys) expect(r.message).toContain('without authentication');
  });
});

describe('SNMP and control-plane policing', () => {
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
    test('auth with no passphrase is not authentication', () => {
      expect(r1('snmp-server user monitor network-operator auth sha\n')?.message).toBe('This SNMPv3 user has neither authentication nor privacy.');
    });
    test('a group named auth does not pass (auth is the keyword only before an algorithm)', () => {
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
    test('an ACL line before a plain line of the same community still restricts it', () => {
      const config = `${HOST}snmp-server community example-ro use-ipv4acl SNMP-ACL\nsnmp-server community example-ro group network-operator\n`;
      expect(failures(NxosSnmpCommunityAcl, config, CiscoNXOSSchema)).toEqual([]);
    });
    test('community names are case-sensitive', () => {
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
    test('any control-plane block counts, not only the first', () => {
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

describe('Layer 2, data plane and anti-spoofing', () => {
  /** The same text with nothing indented: what a paste that lost its indentation looks like. */
  const flatten = (config: string): string =>
    config
      .split('\n')
      .map((l) => l.trim())
      .join('\n');
  /** Run `check` on the text as written and with the indentation stripped. */
  const bothForms = (config: string, check: (config: string, form: string) => void): void => {
    check(config, 'indented');
    check(flatten(config), 'flat');
  };
  const shape = (rule: IRule, config: string) =>
    results(rule, config).map((r) => ({
      passed: r.passed,
      level: r.level,
      message: r.message,
      nodeId: r.nodeId,
      line: r.loc?.startLine,
      absent: r.absent,
    }));
  const fails = (rule: IRule, config: string) => failures(rule, config, CiscoNXOSSchema);
  const nx = fails;

  const EDGE_PORT = 'interface Ethernet1/5\n  switchport\n  switchport access vlan 10\n  spanning-tree port type edge\n  no shutdown\n';
  const EDGE_GUARDED =
    'interface Ethernet1/5\n  switchport\n  switchport access vlan 10\n  spanning-tree port type edge\n  spanning-tree bpduguard enable\n  no shutdown\n';
  const GLOBAL_GUARD = 'spanning-tree port type edge bpduguard default\n';
  const EDGE_DEFAULT = 'spanning-tree port type edge default\n';
  const ACCESS_PORT = 'interface Ethernet1/6\n  switchport\n  switchport access vlan 20\n  no shutdown\n';

  describe('NXOS-L2-001', () => {
    const FAIL_MSG = 'This edge port has no BPDU Guard, per interface or by default.';
    // a missing global default is judged only on a whole configuration
    const whole = (config: string): string => `${HOST}${config}`;
    test('metadata', () => {
      expect(NxosBpduGuard.id).toBe('NXOS-L2-001');
      expect(NxosBpduGuard.vendor).toBe('cisco-nxos');
      expect(NxosBpduGuard.metadata.level).toBe('warning');
      expect(NxosBpduGuard.metadata.description).toBe('Spanning-tree edge ports must have BPDU Guard (NX-OS)');
      expect(NxosBpduGuard.category).toBe('Network-Segmentation');
      expect(NxosBpduGuard.metadata.obu).toBe('Network Engineering');
      expect(NxosBpduGuard.metadata.owner).toBe('NetOps');
      expect(NxosBpduGuard.metadata.remediation).toBe(
        'Enable BPDU Guard on edge ports: "spanning-tree port type edge bpduguard default" for all edge ports, or "spanning-tree bpduguard enable" on the interface.'
      );
    });
    test('an edge port without BPDU Guard is a warning on its interface line', () => {
      bothForms(whole(EDGE_PORT), (config) => {
        expect(shape(NxosBpduGuard, config)).toEqual([
          { passed: false, level: 'warning', message: FAIL_MSG, nodeId: 'interface Ethernet1/5', line: 1, absent: undefined },
        ]);
      });
    });
    test('in a fragment an edge port without its own BPDU Guard line is not judged: the global default may be elsewhere', () => {
      bothForms(EDGE_PORT, (config) => {
        expect(shape(NxosBpduGuard, config)).toEqual([
          {
            passed: true,
            level: 'info',
            message:
              'This edge port has no "spanning-tree bpduguard enable", and the global "spanning-tree port type edge bpduguard default" is not in this text, so BPDU Guard is not judged.',
            nodeId: 'interface Ethernet1/5',
            line: 0,
            absent: undefined,
          },
        ]);
      });
      const r = new RuleEngine().run(snippet(whole(EDGE_PORT)), [NxosBpduGuard]);
      expect(r.filter((x) => x.ruleId === 'NXOS-L2-001' && !x.passed)).toEqual([]);
      bothForms(EDGE_PORT.replace('  no shutdown\n', '  spanning-tree bpduguard disable\n  no shutdown\n'), (c) =>
        expect(fails(NxosBpduGuard, c)).toHaveLength(1)
      );
    });
    test('the interface "spanning-tree bpduguard enable" passes, at that line', () => {
      bothForms(EDGE_GUARDED, (config) => {
        expect(shape(NxosBpduGuard, config)).toEqual([
          { passed: true, level: 'info', message: 'BPDU Guard is enabled on this edge port.', nodeId: 'spanning-tree bpduguard enable', line: 4, absent: undefined },
        ]);
      });
    });
    test('the global default passes every edge port (also when it follows the interface in flat text)', () => {
      for (const config of [`${GLOBAL_GUARD}${EDGE_PORT}`, `${EDGE_PORT}${GLOBAL_GUARD}`]) {
        bothForms(config, (c) => {
          expect(fails(NxosBpduGuard, c)).toEqual([]);
          const r = shape(NxosBpduGuard, c);
          expect(r).toHaveLength(1);
          expect(r[0]?.message).toBe('BPDU Guard is enabled on edge ports by "spanning-tree port type edge bpduguard default".');
          expect(r[0]?.nodeId).toBe('interface Ethernet1/5');
        });
      }
    });
    test('"spanning-tree bpduguard disable" on the port is a warning on that line, also under the global default', () => {
      const config = `${GLOBAL_GUARD}${EDGE_PORT.replace('  no shutdown\n', '  spanning-tree bpduguard disable\n  no shutdown\n')}`;
      bothForms(config, (c) => {
        const f = fails(NxosBpduGuard, c);
        expect(f).toHaveLength(1);
        expect(f[0]?.level).toBe('warning');
        expect(f[0]?.nodeId).toBe('spanning-tree bpduguard disable');
        expect(f[0]?.loc?.startLine).toBe(lineOf(c, 'bpduguard disable'));
        expect(f[0]?.message).toBe(
          'BPDU Guard is disabled on this edge port: remove "spanning-tree bpduguard disable" or use "spanning-tree bpduguard enable".'
        );
      });
    });
    test('the last of "enable" and "disable" on a port wins', () => {
      const base = EDGE_PORT.replace('  no shutdown\n', '');
      expect(fails(NxosBpduGuard, `${base}  spanning-tree bpduguard disable\n  spanning-tree bpduguard enable\n  no shutdown\n`)).toEqual([]);
      expect(fails(NxosBpduGuard, `${base}  spanning-tree bpduguard enable\n  spanning-tree bpduguard disable\n  no shutdown\n`)).toHaveLength(1);
    });
    test('a negated or lookalike global is not the default', () => {
      expect(fails(NxosBpduGuard, whole(`no ${GLOBAL_GUARD}${EDGE_PORT}`))).toHaveLength(1);
      expect(fails(NxosBpduGuard, whole(`spanning-tree port type edge bpduguard default extra\n${EDGE_PORT}`))).toHaveLength(1);
      expect(fails(NxosBpduGuard, whole(`spanning-tree port type network bpduguard default\n${EDGE_PORT}`))).toHaveLength(1);
      expect(fails(NxosBpduGuard, whole(`${GLOBAL_GUARD}no ${GLOBAL_GUARD}${EDGE_PORT}`))).toHaveLength(1);
    });
    test('the global edge default makes an access port without a port-type line an edge port', () => {
      bothForms(whole(`${EDGE_DEFAULT}${ACCESS_PORT}`), (c) => {
        const f = fails(NxosBpduGuard, c);
        expect(f).toHaveLength(1);
        expect(f[0]?.nodeId).toBe('interface Ethernet1/6');
        expect(f[0]?.loc?.startLine).toBe(lineOf(c, 'interface Ethernet1/6'));
      });
      bothForms(`${EDGE_DEFAULT}${GLOBAL_GUARD}${ACCESS_PORT}`, (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
    });
    test('under the global edge default a trunk or a normal or network port is not an edge port', () => {
      const trunk = 'interface Ethernet1/6\n  switchport\n  switchport mode trunk\n  no shutdown\n';
      const normal = 'interface Ethernet1/6\n  switchport\n  spanning-tree port type normal\n  no shutdown\n';
      const network = 'interface Ethernet1/6\n  switchport\n  spanning-tree port type network\n  no shutdown\n';
      for (const port of [trunk, normal, network]) bothForms(`${EDGE_DEFAULT}${port}`, (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
    });
    test('an explicit "spanning-tree port type edge trunk" is an edge port even on a trunk', () => {
      const port = 'interface Ethernet1/6\n  switchport\n  switchport mode trunk\n  spanning-tree port type edge trunk\n  no shutdown\n';
      bothForms(whole(port), (c) => expect(fails(NxosBpduGuard, c)).toHaveLength(1));
    });
    test('without the global edge default a port with no port-type line is not an edge port', () => {
      bothForms(ACCESS_PORT, (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
    });
    test('"no switchport" (Layer 3) is not an edge port, nor a port that is not enabled', () => {
      bothForms(EDGE_PORT.replace('  switchport\n', '  no switchport\n'), (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
      bothForms(EDGE_PORT.replace('  no shutdown\n', ''), (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
      bothForms(EDGE_PORT.replace('  no shutdown\n', '  shutdown\n'), (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
    });
    test('"system default switchport" makes a port without a switchport line Layer 2, but not a routed port or subinterface', () => {
      const bare = 'interface Ethernet1/5\n  spanning-tree port type edge\n  no shutdown\n';
      bothForms(whole(`system default switchport\n${bare}`), (c) => expect(fails(NxosBpduGuard, c)).toHaveLength(1));
      bothForms(bare, (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
      bothForms(`no system default switchport\n${bare}`, (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
      const routed = 'interface Ethernet1/5\n  ip address 203.0.113.1/30\n  spanning-tree port type edge\n  no shutdown\n';
      bothForms(`system default switchport\n${routed}`, (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
      const sub = 'interface Ethernet1/5.10\n  encapsulation dot1q 10\n  spanning-tree port type edge\n  no shutdown\n';
      bothForms(`system default switchport\n${sub}`, (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
      const vrf = 'interface Ethernet1/5\n  vrf member v1\n  spanning-tree port type edge\n  no shutdown\n';
      bothForms(`system default switchport\n${vrf}`, (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
    });
    test('Fabric Extender host ports (Ethernet1xx/1/n) always have BPDU Guard: not reported, also with "disable" or the global edge default', () => {
      const fex = (extra: string) => `interface Ethernet101/1/1\n  switchport\n  spanning-tree port type edge\n${extra}  no shutdown\n`;
      bothForms(fex(''), (c) => {
        expect(fails(NxosBpduGuard, c)).toEqual([]);
        expect(shape(NxosBpduGuard, c).map((r) => [r.passed, r.message])).toEqual([[true, 'Fabric Extender host interfaces always run BPDU Guard, which cannot be disabled.']]);
      });
      bothForms(fex('  spanning-tree bpduguard disable\n'), (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
      bothForms(`${EDGE_DEFAULT}interface Ethernet199/1/48\n  switchport\n  no shutdown\n`, (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
      for (const name of ['Ethernet1/49/1', 'Ethernet200/1/1', 'Ethernet101/1', 'Ethernet1011/1/1']) {
        bothForms(whole(fex('').replace('Ethernet101/1/1', name)), (c) => expect(fails(NxosBpduGuard, c)).toHaveLength(1));
      }
    });
    test('an access-only default: dot1q-tunnel, fex-fabric and other modes are not edge ports under the global edge default', () => {
      for (const mode of ['dot1q-tunnel', 'fex-fabric', 'trunk', 'private-vlan trunk secondary']) {
        const port = `interface Ethernet1/6\n  switchport\n  switchport mode ${mode}\n  no shutdown\n`;
        bothForms(`${EDGE_DEFAULT}${port}`, (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
      }
      for (const mode of ['access', 'private-vlan host']) {
        const port = `interface Ethernet1/6\n  switchport\n  switchport mode ${mode}\n  no shutdown\n`;
        bothForms(whole(`${EDGE_DEFAULT}${port}`), (c) => expect(fails(NxosBpduGuard, c)).toHaveLength(1));
      }
    });
    test('"spanning-tree port type edge" without "trunk" does not make a non-access port an edge port; "edge trunk" does', () => {
      for (const mode of ['trunk', 'dot1q-tunnel', 'fex-fabric']) {
        const plain = `interface Ethernet1/6\n  switchport\n  switchport mode ${mode}\n  spanning-tree port type edge\n  no shutdown\n`;
        bothForms(plain, (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
      }
      const accessMode = 'interface Ethernet1/6\n  switchport\n  switchport mode access\n  spanning-tree port type edge\n  no shutdown\n';
      bothForms(whole(accessMode), (c) => expect(fails(NxosBpduGuard, c)).toHaveLength(1));
    });
    test('one unguarded edge port among guarded ones is reported, once, at its own line', () => {
      const config = whole(`${EDGE_GUARDED}${EDGE_PORT.replace('Ethernet1/5', 'Ethernet1/7')}${EDGE_GUARDED.replace('Ethernet1/5', 'Ethernet1/8')}`);
      bothForms(config, (c) => {
        const f = fails(NxosBpduGuard, c);
        expect(f.map((r) => [r.nodeId, r.loc?.startLine])).toEqual([['interface Ethernet1/7', lineOf(c, 'interface Ethernet1/7')]]);
      });
    });
    test('a port-channel is an edge port when it says so, and is enabled unless shut', () => {
      const pc = 'interface port-channel10\n  switchport\n  spanning-tree port type edge trunk\n';
      bothForms(whole(pc), (c) => expect(fails(NxosBpduGuard, c).map((r) => r.nodeId)).toEqual(['interface port-channel10']));
      bothForms(`${pc}  spanning-tree bpduguard enable\n`, (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
      bothForms(`${pc}  shutdown\n`, (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
    });
    test('a member port is judged on its own lines, as the device prints them', () => {
      const member = 'interface Ethernet1/5\n  switchport\n  spanning-tree port type edge\n  channel-group 10 mode active\n  no shutdown\n';
      bothForms(whole(member), (c) => expect(fails(NxosBpduGuard, c)).toHaveLength(1));
    });
    test('Vlan, loopback, mgmt0 and tunnel interfaces are never edge ports', () => {
      for (const name of ['Vlan10', 'loopback0', 'mgmt0', 'Tunnel1']) {
        const config = `${EDGE_DEFAULT}interface ${name}\n  switchport\n  spanning-tree port type edge\n  no shutdown\n`;
        bothForms(config, (c) => expect(fails(NxosBpduGuard, c)).toEqual([]));
      }
    });
    test('a configuration with no interface has no result; a fragment is judged only on its own lines', () => {
      expect(results(NxosBpduGuard, `${HOST}${EDGE_DEFAULT}`)).toEqual([]);
      expect(fails(NxosBpduGuard, EDGE_PORT)).toEqual([]);
      expect(fails(NxosBpduGuard, whole(EDGE_PORT))).toHaveLength(1);
    });
    test('port-type and bpduguard keywords are matched per word', () => {
      const base = (line: string) => `interface Ethernet1/5\n  switchport\n  ${line}\n  no shutdown\n`;
      expect(fails(NxosBpduGuard, base('spanning-tree port type edge-foo'))).toEqual([]);
      expect(fails(NxosBpduGuard, base('spanning-tree port type edge trunkx'))).toEqual([]);
      expect(fails(NxosBpduGuard, whole(base('spanning-tree port type edge')).replace('  no shutdown\n', '  spanning-tree bpduguard enablex\n  no shutdown\n'))).toHaveLength(1);
    });
    test('a bare port stanza, as show running-config lists most ports, has no result that fails', () => {
      expect(fails(NxosBpduGuard, `${EDGE_DEFAULT}interface Ethernet1/9\n  switchport\n  spanning-tree port type edge\n`)).toEqual([]);
    });
  });

  describe('NXOS-L2-002', () => {
    const FAIL_MSG = 'This edge port has no storm-control level: broadcast, multicast and unicast traffic is not rate limited.';
    test('metadata', () => {
      expect(NxosStormControl.id).toBe('NXOS-L2-002');
      expect(NxosStormControl.vendor).toBe('cisco-nxos');
      expect(NxosStormControl.metadata.level).toBe('info');
      expect(NxosStormControl.metadata.description).toBe('Spanning-tree edge ports should limit broadcast storms (NX-OS)');
      expect(NxosStormControl.category).toBe('Network-Segmentation');
      expect(NxosStormControl.metadata.obu).toBe('Network Engineering');
      expect(NxosStormControl.metadata.owner).toBe('NetOps');
      expect(NxosStormControl.metadata.remediation).toBe(
        'Configure traffic storm control on edge ports, for example "storm-control broadcast level 1.00" and "storm-control multicast level 1.00", with levels chosen from measured traffic.'
      );
    });
    test('an edge port without a storm-control level is an info on its interface line', () => {
      bothForms(EDGE_GUARDED, (c) => {
        expect(shape(NxosStormControl, c)).toEqual([
          { passed: false, level: 'info', message: FAIL_MSG, nodeId: 'interface Ethernet1/5', line: 0, absent: undefined },
        ]);
      });
    });
    test('a broadcast, multicast or unicast level passes, at that line', () => {
      for (const kind of ['broadcast', 'multicast', 'unicast']) {
        const config = EDGE_GUARDED.replace('  no shutdown\n', `  storm-control ${kind} level 1.00\n  no shutdown\n`);
        bothForms(config, (c) => {
          expect(shape(NxosStormControl, c)).toEqual([
            { passed: true, level: 'info', message: 'This edge port has a storm-control level.', nodeId: `storm-control ${kind} level 1.00`, line: 5, absent: undefined },
          ]);
        });
      }
    });
    test('"storm-control action" alone, or a lookalike word, is not a level', () => {
      for (const line of ['storm-control action shutdown', 'storm-control broadcast levels 1.00', 'storm-control anycast level 1.00', 'no storm-control broadcast level']) {
        bothForms(EDGE_GUARDED.replace('  no shutdown\n', `  ${line}\n  no shutdown\n`), (c) => expect(fails(NxosStormControl, c)).toHaveLength(1));
      }
    });
    test('a level of 100 percent means no storm control: reported at that line, 100.00 too, 99.99 passes', () => {
      const MSG = 'This storm-control level is 100 percent, which means no traffic storm control: set a lower level.';
      for (const level of ['100', '100.00']) {
        const config = EDGE_GUARDED.replace('  no shutdown\n', `  storm-control broadcast level ${level}\n  no shutdown\n`);
        bothForms(config, (c) => {
          expect(shape(NxosStormControl, c)).toEqual([
            { passed: false, level: 'info', message: MSG, nodeId: `storm-control broadcast level ${level}`, line: 5, absent: undefined },
          ]);
        });
      }
      const both = EDGE_GUARDED.replace('  no shutdown\n', '  storm-control broadcast level 100\n  storm-control multicast level 100.00\n  no shutdown\n');
      bothForms(both, (c) => expect(fails(NxosStormControl, c).map((r) => r.loc?.startLine)).toEqual([5, 6]));
      const mixed = EDGE_GUARDED.replace('  no shutdown\n', '  storm-control broadcast level 100\n  storm-control multicast level 1.00\n  no shutdown\n');
      bothForms(mixed, (c) => expect(fails(NxosStormControl, c)).toEqual([]));
      bothForms(EDGE_GUARDED.replace('  no shutdown\n', '  storm-control unicast level 99.99\n  no shutdown\n'), (c) => expect(fails(NxosStormControl, c)).toEqual([]));
      bothForms(EDGE_GUARDED.replace('  no shutdown\n', '  storm-control unicast level 1000\n  no shutdown\n'), (c) => expect(fails(NxosStormControl, c)).toHaveLength(1));
    });
    test('a Fabric Extender host port is still judged for storm control', () => {
      bothForms('interface Ethernet101/1/1\n  switchport\n  spanning-tree port type edge\n  no shutdown\n', (c) => expect(fails(NxosStormControl, c)).toHaveLength(1));
    });
    test('the global edge default makes an access port an edge port; a trunk is not', () => {
      bothForms(`${EDGE_DEFAULT}${ACCESS_PORT}`, (c) => expect(fails(NxosStormControl, c).map((r) => r.nodeId)).toEqual(['interface Ethernet1/6']));
      const trunk = 'interface Ethernet1/6\n  switchport\n  switchport mode trunk\n  no shutdown\n';
      bothForms(`${EDGE_DEFAULT}${trunk}`, (c) => expect(fails(NxosStormControl, c)).toEqual([]));
    });
    test('a port that is not an edge port, is routed or is not enabled is not judged', () => {
      bothForms(ACCESS_PORT, (c) => expect(fails(NxosStormControl, c)).toEqual([]));
      bothForms(EDGE_PORT.replace('  switchport\n', '  no switchport\n'), (c) => expect(fails(NxosStormControl, c)).toEqual([]));
      bothForms(EDGE_PORT.replace('  no shutdown\n', ''), (c) => expect(fails(NxosStormControl, c)).toEqual([]));
    });
    test('one edge port without a level among good ones is reported once', () => {
      const good = (n: string) => EDGE_PORT.replace('Ethernet1/5', n).replace('  no shutdown\n', '  storm-control broadcast level 1.00\n  no shutdown\n');
      const config = `${good('Ethernet1/5')}${EDGE_PORT.replace('Ethernet1/5', 'Ethernet1/6')}${good('Ethernet1/7')}`;
      bothForms(config, (c) => expect(fails(NxosStormControl, c).map((r) => r.nodeId)).toEqual(['interface Ethernet1/6']));
    });
    test('a port-channel edge port is judged', () => {
      bothForms('interface port-channel10\n  switchport\n  spanning-tree port type edge trunk\n', (c) =>
        expect(fails(NxosStormControl, c).map((r) => r.nodeId)).toEqual(['interface port-channel10'])
      );
    });
  });

  describe('NXOS-L2-003', () => {
    const FAIL = 'feature vpc\nvpc domain 10\n  peer-gateway\n';
    const PASS = 'feature vpc\nvpc domain 10\n  peer-keepalive destination 192.0.2.2 source 192.0.2.1 vrf management\n';
    test('metadata', () => {
      expect(NxosVpcPeerKeepalive.id).toBe('NXOS-L2-003');
      expect(NxosVpcPeerKeepalive.vendor).toBe('cisco-nxos');
      expect(NxosVpcPeerKeepalive.metadata.level).toBe('warning');
      expect(NxosVpcPeerKeepalive.metadata.description).toBe('A vPC domain must have a peer-keepalive link (NX-OS)');
      expect(NxosVpcPeerKeepalive.category).toBe('High-Availability');
      expect(NxosVpcPeerKeepalive.metadata.obu).toBe('Network Engineering');
      expect(NxosVpcPeerKeepalive.metadata.owner).toBe('NetOps');
      expect(NxosVpcPeerKeepalive.metadata.remediation).toBe(
        'Configure "peer-keepalive destination <peer-ip> source <local-ip> vrf <vrf>" under "vpc domain <id>", preferably in a VRF of its own.'
      );
    });
    test('a vPC domain with no peer-keepalive is a warning on the domain line', () => {
      bothForms(FAIL, (c) => {
        expect(shape(NxosVpcPeerKeepalive, c)).toEqual([
          {
            passed: false,
            level: 'warning',
            message: 'This vPC domain has no peer-keepalive destination: the vPC peer-link cannot come up without the peer-keepalive link.',
            nodeId: 'vpc domain 10',
            line: 1,
            absent: undefined,
          },
        ]);
      });
    });
    test('a peer-keepalive destination passes, at that line', () => {
      bothForms(PASS, (c) => {
        expect(shape(NxosVpcPeerKeepalive, c)).toEqual([
          {
            passed: true,
            level: 'info',
            message: 'This vPC domain has a peer-keepalive destination.',
            nodeId: 'peer-keepalive destination 192.0.2.2 source 192.0.2.1 vrf management',
            line: 2,
            absent: undefined,
          },
        ]);
      });
    });
    test('a destination without a value, or another peer- command, is not a keepalive', () => {
      for (const line of ['peer-keepalive destination', 'peer-keepalivex destination 192.0.2.2', 'peer-switch', 'no peer-keepalive destination 192.0.2.2']) {
        bothForms(`feature vpc\nvpc domain 10\n  ${line}\n`, (c) => expect(fails(NxosVpcPeerKeepalive, c)).toHaveLength(1));
      }
    });
    test('the keepalive can follow other statements of the domain, and the domain can be followed by interfaces', () => {
      const config = 'feature vpc\nvpc domain 10\n  peer-switch\n  peer-gateway\n  peer-keepalive destination 192.0.2.2 source 192.0.2.1 vrf management\ninterface port-channel1\n  vpc peer-link\n';
      bothForms(config, (c) => expect(fails(NxosVpcPeerKeepalive, c)).toEqual([]));
    });
    test('the keepalive of another block is not the domain\'s', () => {
      const config = 'feature vpc\nvpc domain 10\n  peer-gateway\ninterface Vlan10\n  peer-keepalive destination 192.0.2.2\n';
      bothForms(config, (c) => expect(fails(NxosVpcPeerKeepalive, c)).toHaveLength(1));
    });
    test('feature vpc with no domain, or a fragment without a domain, has no result', () => {
      expect(results(NxosVpcPeerKeepalive, `${HOST}feature vpc\n`)).toEqual([]);
      expect(results(NxosVpcPeerKeepalive, `${HOST}vpc peer-link\n`)).toEqual([]);
    });
    test('a domain in a fragment is judged as declared', () => {
      expect(fails(NxosVpcPeerKeepalive, 'vpc domain 10\n  peer-gateway\n')).toHaveLength(1);
    });
  });

  describe('NXOS-DATA-001', () => {
    test('metadata', () => {
      expect(NxosSourceRoute.id).toBe('NXOS-DATA-001');
      expect(NxosSourceRoute.vendor).toBe('cisco-nxos');
      expect(NxosSourceRoute.metadata.level).toBe('warning');
      expect(NxosSourceRoute.metadata.description).toBe('IP source routing must be disabled (NX-OS)');
      expect(NxosSourceRoute.category).toBe('Service-Hardening');
      expect(NxosSourceRoute.metadata.security?.cwe).toEqual(['CWE-284']);
      expect(NxosSourceRoute.metadata.remediation).toBe('Configure "no ip source-route" (IP source routing is enabled by default on NX-OS).');
    });
    test('absent on a whole configuration: warning, absent, at the first statement', () => {
      expect(shape(NxosSourceRoute, `${HOST}feature ssh\n`)).toEqual([
        {
          passed: false,
          level: 'warning',
          absent: true,
          nodeId: 'hostname leaf1',
          line: 0,
          message: 'No "no ip source-route" is configured: IP source routing is enabled by default.',
        },
      ]);
    });
    test('"no ip source-route" passes, at its line', () => {
      expect(shape(NxosSourceRoute, `${HOST}no ip source-route\n`)).toEqual([
        { passed: true, level: 'info', absent: undefined, nodeId: 'no ip source-route', line: 1, message: 'IP source routing is disabled ("no ip source-route").' },
      ]);
    });
    test('"ip source-route" is a warning on its line', () => {
      expect(shape(NxosSourceRoute, `${HOST}ip source-route\n`)).toEqual([
        { passed: false, level: 'warning', absent: undefined, nodeId: 'ip source-route', line: 1, message: 'IP source routing is enabled: configure "no ip source-route".' },
      ]);
      expect(shape(NxosSourceRoute, 'ip source-route\n')).toHaveLength(1);
    });
    test('the last of the two lines wins', () => {
      expect(fails(NxosSourceRoute, `${HOST}no ip source-route\nip source-route\n`).map((r) => r.loc?.startLine)).toEqual([2]);
      expect(fails(NxosSourceRoute, `${HOST}ip source-route\nno ip source-route\n`)).toEqual([]);
    });
    test('a fragment or an editor selection gets no absent finding', () => {
      expect(fails(NxosSourceRoute, 'feature ssh\n')).toEqual([]);
      expect(fails(NxosSourceRoute, 'interface Ethernet1/1\n  no switchport\n')).toEqual([]);
      const ast = snippet(`${HOST}feature ssh\n`);
      expect(new RuleEngine().run(ast, [NxosSourceRoute]).filter((r) => !r.passed)).toEqual([]);
    });
    test('case and keywords: a lookalike line is not the setting', () => {
      expect(fails(NxosSourceRoute, `${HOST}NO IP SOURCE-ROUTE\n`)).toEqual([]);
      expect(fails(NxosSourceRoute, `${HOST}no ip source-route-foo\n`)).toHaveLength(1);
      expect(fails(NxosSourceRoute, `${HOST}no ip source-routing\n`)).toHaveLength(1);
      expect(fails(NxosSourceRoute, `${HOST}no ip source-route extra\n`)).toHaveLength(1);
    });
    test('the line after interface, vpc and vrf blocks in flat text is top-level', () => {
      for (const block of ['interface Ethernet1/1\nno shutdown\n', 'vpc domain 10\npeer-gateway\n', 'vrf context management\nip route 0.0.0.0/0 192.0.2.254\n']) {
        expect(fails(NxosSourceRoute, `${HOST}${block}no ip source-route\n`)).toEqual([]);
        expect(shape(NxosSourceRoute, `${HOST}${block}no ip source-route\n`)[0]?.nodeId).toBe('no ip source-route');
        expect(fails(NxosSourceRoute, `${HOST}${block}ip source-route\n`)).toHaveLength(1);
      }
    });
    test('the line of an interface body is not the global setting', () => {
      const config = `${HOST}interface Ethernet1/1\n  no switchport\n  no ip source-route\n`;
      expect(fails(NxosSourceRoute, config).map((r) => r.absent)).toEqual([true]);
    });
  });

  describe('NXOS-DATA-002', () => {
    const L3 = 'interface Ethernet1/1\n  no switchport\n  ip address 203.0.113.1/30\n  no shutdown\n';
    const L3_OK = 'interface Ethernet1/1\n  no switchport\n  ip address 203.0.113.1/30\n  no ip redirects\n  no shutdown\n';
    const FAIL_MSG = 'This Layer 3 interface sends ICMP redirects: configure "no ip redirects".';
    test('metadata', () => {
      expect(NxosIcmpRedirects.id).toBe('NXOS-DATA-002');
      expect(NxosIcmpRedirects.vendor).toBe('cisco-nxos');
      expect(NxosIcmpRedirects.metadata.level).toBe('warning');
      expect(NxosIcmpRedirects.metadata.description).toBe('Layer 3 interfaces must not send ICMP redirects (NX-OS)');
      expect(NxosIcmpRedirects.category).toBe('Service-Hardening');
      expect(NxosIcmpRedirects.metadata.security?.cwe).toEqual(['CWE-284']);
      expect(NxosIcmpRedirects.metadata.remediation).toBe(
        'Configure "no ip redirects" on every Layer 3 interface (NX-OS sends ICMP redirects by default).'
      );
    });
    test('an enabled Layer 3 interface without "no ip redirects" is a warning on its interface line (the default is not printed)', () => {
      bothForms(L3, (c) => {
        expect(shape(NxosIcmpRedirects, c)).toEqual([
          { passed: false, level: 'warning', message: FAIL_MSG, nodeId: 'interface Ethernet1/1', line: 0, absent: undefined },
        ]);
      });
    });
    test('"no ip redirects", the form the device prints, passes at its line', () => {
      bothForms(L3_OK, (c) => {
        expect(shape(NxosIcmpRedirects, c)).toEqual([
          { passed: true, level: 'info', message: 'ICMP redirects are disabled on this interface.', nodeId: 'no ip redirects', line: 3, absent: undefined },
        ]);
      });
    });
    test('the last of "ip redirects" and "no ip redirects" wins; the warning is on the "ip redirects" line', () => {
      const base = L3.replace('  no shutdown\n', '');
      bothForms(`${base}  no ip redirects\n  ip redirects\n  no shutdown\n`, (c) => {
        const f = fails(NxosIcmpRedirects, c);
        expect(f.map((r) => [r.nodeId, r.message, r.loc?.startLine])).toEqual([['ip redirects', FAIL_MSG, 4]]);
      });
      bothForms(`${base}  ip redirects\n  no ip redirects\n  no shutdown\n`, (c) => expect(fails(NxosIcmpRedirects, c)).toEqual([]));
    });
    test('the same interface without "no shutdown" is not judged', () => {
      bothForms(L3.replace('  no shutdown\n', ''), (c) => expect(fails(NxosIcmpRedirects, c)).toEqual([]));
      bothForms(L3.replace('  no shutdown\n', '  shutdown\n'), (c) => expect(fails(NxosIcmpRedirects, c)).toEqual([]));
    });
    test('loopback and mgmt0 interfaces with an address are not judged', () => {
      bothForms('interface loopback0\n  ip address 192.0.2.1/32\n', (c) => expect(fails(NxosIcmpRedirects, c)).toEqual([]));
      bothForms('interface mgmt0\n  vrf member management\n  ip address 192.0.2.5/24\n', (c) => expect(fails(NxosIcmpRedirects, c)).toEqual([]));
    });
    test('a Vlan SVI with an address and "no shutdown" is judged; without "no shutdown" it is not', () => {
      const svi = 'interface Vlan10\n  ip address 198.51.100.1/24\n  no shutdown\n';
      bothForms(svi, (c) => expect(fails(NxosIcmpRedirects, c).map((r) => r.nodeId)).toEqual(['interface Vlan10']));
      bothForms(svi.replace('  no shutdown\n', ''), (c) => expect(fails(NxosIcmpRedirects, c)).toEqual([]));
    });
    test('"ip local-proxy-arp" turns redirects off (NXOS-DATA-003 reports that), so the interface is not judged', () => {
      const svi = 'interface Vlan10\n  ip address 198.51.100.1/24\n  ip local-proxy-arp\n  no shutdown\n';
      bothForms(svi, (c) => expect(fails(NxosIcmpRedirects, c)).toEqual([]));
      bothForms(svi.replace('ip local-proxy-arp', 'no ip local-proxy-arp'), (c) => expect(fails(NxosIcmpRedirects, c)).toHaveLength(1));
    });
    test('"ip local-proxy-arp" with its documented keywords also turns redirects off; the "no" form does not', () => {
      const svi = (line: string) => `interface Vlan10\n  ip address 198.51.100.1/24\n  ${line}\n  no shutdown\n`;
      for (const line of ['ip local-proxy-arp reachable', 'ip local-proxy-arp no-hw-flooding', 'ip local-proxy-arp hw-flooding']) {
        bothForms(svi(line), (c) => expect(fails(NxosIcmpRedirects, c)).toEqual([]));
      }
      for (const line of ['no ip local-proxy-arp reachable', 'ip local-proxy-arp bogus', 'ip local-proxy-arpx reachable']) {
        bothForms(svi(line), (c) => expect(fails(NxosIcmpRedirects, c)).toHaveLength(1));
      }
    });
    test('an address line without a value does not make an interface Layer 3', () => {
      bothForms('interface Vlan10\n  ip address\n  no shutdown\n', (c) => expect(fails(NxosIcmpRedirects, c)).toEqual([]));
    });
    test('a Layer 2 port, an interface with no address and a Layer 2 SVI are not judged', () => {
      bothForms('interface Ethernet1/1\n  switchport\n  no shutdown\n', (c) => expect(fails(NxosIcmpRedirects, c)).toEqual([]));
      bothForms('interface Vlan10\n  no shutdown\n', (c) => expect(fails(NxosIcmpRedirects, c)).toEqual([]));
    });
    test('one interface without "no ip redirects" among good ones is reported once, at its own line', () => {
      const config = `${L3_OK}${L3.replace('Ethernet1/1', 'Ethernet1/2').replace('203.0.113.1', '203.0.113.5')}${L3_OK.replace('Ethernet1/1', 'Ethernet1/3').replace('203.0.113.1', '203.0.113.9')}`;
      bothForms(config, (c) => {
        const f = fails(NxosIcmpRedirects, c);
        expect(f.map((r) => [r.nodeId, r.loc?.startLine])).toEqual([['interface Ethernet1/2', lineOf(c, 'interface Ethernet1/2')]]);
      });
    });
    test('a vrf member interface is judged on the lines after "vrf member"', () => {
      const vrf = 'interface Ethernet1/1\n  no switchport\n  vrf member TENANT-A\n  ip address 203.0.113.1/30\n  no shutdown\n';
      bothForms(vrf, (c) => expect(fails(NxosIcmpRedirects, c).map((r) => r.nodeId)).toEqual(['interface Ethernet1/1']));
      bothForms(vrf.replace('  no shutdown\n', '  no ip redirects\n  no shutdown\n'), (c) => expect(fails(NxosIcmpRedirects, c)).toEqual([]));
    });
    test('a routed subinterface and a Layer 3 port-channel are judged', () => {
      const sub = 'interface Ethernet1/1.10\n  encapsulation dot1q 10\n  ip address 203.0.113.1/30\n  no shutdown\n';
      bothForms(sub, (c) => expect(fails(NxosIcmpRedirects, c).map((r) => r.nodeId)).toEqual(['interface Ethernet1/1.10']));
      bothForms(sub.replace('  no shutdown\n', '  no ip redirects\n  no shutdown\n'), (c) => expect(fails(NxosIcmpRedirects, c)).toEqual([]));
      const pc = 'interface port-channel10\n  no switchport\n  ip address 203.0.113.1/30\n';
      bothForms(pc, (c) => expect(fails(NxosIcmpRedirects, c).map((r) => r.nodeId)).toEqual(['interface port-channel10']));
      bothForms(`${pc}  no ip redirects\n`, (c) => expect(fails(NxosIcmpRedirects, c)).toEqual([]));
    });
    test('the line must be exactly "no ip redirects"', () => {
      for (const line of ['no ip redirectsx', 'no ip redirects extra', 'ip redirects']) {
        bothForms(L3.replace('  no shutdown\n', `  ${line}\n  no shutdown\n`), (c) => expect(fails(NxosIcmpRedirects, c)).toHaveLength(1));
      }
      bothForms(L3.replace('  no shutdown\n', '  NO IP REDIRECTS\n  no shutdown\n'), (c) => expect(fails(NxosIcmpRedirects, c)).toEqual([]));
    });
    test('an interface that is not judged passes with a message that says so', () => {
      expect(shape(NxosIcmpRedirects, 'interface loopback0\n  ip address 192.0.2.1/32\n')).toEqual([
        {
          passed: true,
          level: 'info',
          message: 'This is not an enabled Layer 3 interface (loopback, management and local-proxy-ARP interfaces excluded): ICMP redirects are not judged.',
          nodeId: 'interface loopback0',
          line: 0,
          absent: undefined,
        },
      ]);
    });
  });

  describe('NXOS-DATA-003', () => {
    const SVI = 'interface Vlan10\n  ip address 198.51.100.1/24\n  ip proxy-arp\n  no shutdown\n';
    test('metadata', () => {
      expect(NxosProxyArp.id).toBe('NXOS-DATA-003');
      expect(NxosProxyArp.vendor).toBe('cisco-nxos');
      expect(NxosProxyArp.metadata.level).toBe('warning');
      expect(NxosProxyArp.metadata.description).toBe('Proxy ARP must not be enabled on interfaces (NX-OS)');
      expect(NxosProxyArp.category).toBe('Service-Hardening');
      expect(NxosProxyArp.metadata.security?.cwe).toEqual(['CWE-290']);
      expect(NxosProxyArp.metadata.remediation).toBe(
        'Remove "ip proxy-arp" and "ip local-proxy-arp" from the interface; proxy ARP is disabled by default on NX-OS.'
      );
    });
    test('"ip proxy-arp" is a warning on that line', () => {
      bothForms(SVI, (c) => {
        expect(shape(NxosProxyArp, c)).toEqual([
          {
            passed: false,
            level: 'warning',
            message: '"ip proxy-arp" enables proxy ARP on this interface: remove it (proxy ARP is disabled by default).',
            nodeId: 'ip proxy-arp',
            line: 2,
            absent: undefined,
          },
        ]);
      });
    });
    test('"ip local-proxy-arp" is a warning on that line', () => {
      bothForms(SVI.replace('ip proxy-arp', 'ip local-proxy-arp'), (c) => {
        const f = fails(NxosProxyArp, c);
        expect(f.map((r) => [r.nodeId, r.loc?.startLine, r.level])).toEqual([['ip local-proxy-arp', 2, 'warning']]);
      });
    });
    test('an interface without either (proxy ARP is off by default, so the line is not printed) passes', () => {
      const pass = 'interface Vlan10\n  ip address 198.51.100.1/24\n  no ip redirects\n  no shutdown\n';
      bothForms(pass, (c) => {
        expect(shape(NxosProxyArp, c)).toEqual([
          { passed: true, level: 'info', message: 'Proxy ARP is not enabled on this interface.', nodeId: 'interface Vlan10', line: 0, absent: undefined },
        ]);
      });
    });
    test('"no ip proxy-arp" and "no ip local-proxy-arp" are no finding', () => {
      bothForms(SVI.replace('  ip proxy-arp\n', '  no ip proxy-arp\n  no ip local-proxy-arp\n'), (c) => expect(fails(NxosProxyArp, c)).toEqual([]));
    });
    test('the last of "ip proxy-arp" and "no ip proxy-arp" wins', () => {
      bothForms(SVI.replace('  ip proxy-arp\n', '  ip proxy-arp\n  no ip proxy-arp\n'), (c) => expect(fails(NxosProxyArp, c)).toEqual([]));
      bothForms(SVI.replace('  ip proxy-arp\n', '  no ip proxy-arp\n  ip proxy-arp\n'), (c) => expect(fails(NxosProxyArp, c).map((r) => r.loc?.startLine)).toEqual([3]));
    });
    test('both commands on one interface are reported, each at its own line', () => {
      bothForms(SVI.replace('  ip proxy-arp\n', '  ip proxy-arp\n  ip local-proxy-arp\n'), (c) => {
        expect(fails(NxosProxyArp, c).map((r) => [r.nodeId, r.loc?.startLine])).toEqual([['ip proxy-arp', 2], ['ip local-proxy-arp', 3]]);
      });
    });
    test('"ip local-proxy-arp" with a documented keyword is reported at its line; "no" with a keyword is not', () => {
      for (const kw of ['reachable', 'no-hw-flooding', 'hw-flooding']) {
        bothForms(SVI.replace('ip proxy-arp', `ip local-proxy-arp ${kw}`), (c) => {
          expect(fails(NxosProxyArp, c).map((r) => [r.nodeId, r.loc?.startLine])).toEqual([[`ip local-proxy-arp ${kw}`, 2]]);
        });
        bothForms(SVI.replace('ip proxy-arp', `no ip local-proxy-arp ${kw}`), (c) => expect(fails(NxosProxyArp, c)).toEqual([]));
      }
      bothForms(SVI.replace('ip proxy-arp', 'ip local-proxy-arp bogus'), (c) => expect(fails(NxosProxyArp, c)).toEqual([]));
    });
    test('findings are in line order, whichever command comes first', () => {
      bothForms(SVI.replace('  ip proxy-arp\n', '  ip local-proxy-arp\n  ip proxy-arp\n'), (c) => {
        expect(fails(NxosProxyArp, c).map((r) => [r.nodeId, r.loc?.startLine])).toEqual([['ip local-proxy-arp', 2], ['ip proxy-arp', 3]]);
      });
    });
    test('the same interface without "no shutdown" is not judged', () => {
      bothForms(SVI.replace('  no shutdown\n', ''), (c) => expect(fails(NxosProxyArp, c)).toEqual([]));
      bothForms(SVI.replace('  no shutdown\n', '  shutdown\n'), (c) => expect(fails(NxosProxyArp, c)).toEqual([]));
    });
    test('every enabled interface kind is judged: routed port, port-channel, loopback, mgmt0, vrf member', () => {
      for (const head of ['interface Ethernet1/1\n  no switchport\n  ip address 203.0.113.1/30\n  no shutdown', 'interface port-channel10\n  no switchport\n  ip address 203.0.113.1/30', 'interface loopback0\n  ip address 192.0.2.1/32', 'interface mgmt0\n  ip address 192.0.2.5/24', 'interface Ethernet1/1\n  no switchport\n  vrf member TENANT-A\n  ip address 203.0.113.1/30\n  no shutdown']) {
        bothForms(`${head}\n  ip proxy-arp\n`, (c) => expect(fails(NxosProxyArp, c)).toHaveLength(1));
      }
    });
    test('one interface with proxy ARP among good ones is reported once', () => {
      const good = (n: string) => `interface Vlan${n}\n  ip address 198.51.100.${n}/24\n  no shutdown\n`;
      bothForms(`${good('11')}${SVI}${good('12')}`, (c) => expect(fails(NxosProxyArp, c).map((r) => r.loc?.startLine)).toEqual([5]));
    });
    test('the commands are matched per word, in any case', () => {
      for (const line of ['ip proxy-arpx', 'ip proxy-arp-foo', 'ip proxy-arp extra', 'ip local-proxy-arpx', 'ip proxyarp']) {
        bothForms(SVI.replace('ip proxy-arp', line), (c) => expect(fails(NxosProxyArp, c)).toEqual([]));
      }
      bothForms(SVI.replace('ip proxy-arp', 'IP PROXY-ARP'), (c) => expect(fails(NxosProxyArp, c)).toHaveLength(1));
    });
    test('a configuration with no interface has no result', () => {
      expect(results(NxosProxyArp, `${HOST}feature ssh\n`)).toEqual([]);
    });
  });

  describe('CISCO-DATA-001 on NX-OS', () => {
    const URPF_WAN = 'feature ospf\ninterface Ethernet1/1\n  description WAN uplink\n  no switchport\n  ip address 203.0.113.1/30\n  no shutdown\n';
    test('now runs on NX-OS and IOS', () => {
      expect(CiscoWanUrpf.vendor).toEqual(['cisco-ios', 'cisco-nxos']);
    });
    test('a WAN interface without uRPF is a warning on the interface line', () => {
      bothForms(URPF_WAN, (c) => {
        const f = nx(CiscoWanUrpf, c);
        expect(f).toHaveLength(1);
        expect(f[0]?.level).toBe('warning');
        expect(f[0]?.nodeId).toBe('interface Ethernet1/1');
        expect(f[0]?.loc?.startLine).toBe(lineOf(c, 'interface Ethernet1/1'));
        expect(f[0]?.message).toBe('WAN interface "Ethernet1/1" should have uRPF enabled for anti-spoofing protection.');
      });
    });
    test('uRPF passes, strict and loose', () => {
      for (const mode of ['rx', 'any']) {
        bothForms(URPF_WAN.replace('  no shutdown\n', `  ip verify unicast source reachable-via ${mode}\n  no shutdown\n`), (c) =>
          expect(nx(CiscoWanUrpf, c)).toEqual([])
        );
      }
    });
    test('without "no shutdown" the interface is not in service and not judged', () => {
      bothForms(URPF_WAN.replace('  no shutdown\n', ''), (c) => expect(nx(CiscoWanUrpf, c)).toEqual([]));
      bothForms(URPF_WAN.replace('  no shutdown\n', '  shutdown\n'), (c) => expect(nx(CiscoWanUrpf, c)).toEqual([]));
    });
    test('a vrf member WAN interface is judged on the lines after "vrf member"', () => {
      const vrf = URPF_WAN.replace('  ip address', '  vrf member INET\n  ip address');
      bothForms(vrf, (c) => expect(nx(CiscoWanUrpf, c)).toHaveLength(1));
      bothForms(vrf.replace('  no shutdown\n', '  ip verify unicast source reachable-via rx\n  no shutdown\n'), (c) => expect(nx(CiscoWanUrpf, c)).toEqual([]));
    });
    test('an NX-OS Layer 2 port (a trunk to an "edge" switch) is not judged: uRPF is a Layer 3 command', () => {
      const l2 = 'feature ospf\ninterface Ethernet1/1\n  description edge-sw1 trunk\n  switchport\n  switchport mode trunk\n  no shutdown\n';
      bothForms(l2, (c) => expect(nx(CiscoWanUrpf, c)).toEqual([]));
      bothForms(l2.replace('  switchport\n', '  no switchport\n  ip address 203.0.113.1/30\n'), (c) => expect(nx(CiscoWanUrpf, c)).toHaveLength(1));
    });
    test('a Layer 2 port made so by "system default switchport" (no switchport line) is not judged; a routed one is', () => {
      const bare = 'feature ospf\nsystem default switchport\ninterface Ethernet1/1\n  description WAN uplink\n  no shutdown\n';
      bothForms(bare, (c) => expect(nx(CiscoWanUrpf, c)).toEqual([]));
      bothForms(bare.replace('  no shutdown\n', '  no switchport\n  ip address 203.0.113.1/30\n  no shutdown\n'), (c) => expect(nx(CiscoWanUrpf, c)).toHaveLength(1));
    });
    test('the last of "system default switchport" and its no form wins', () => {
      const port = 'interface Ethernet1/1\n  description WAN uplink\n  ip address 203.0.113.1/30\n  no shutdown\n';
      bothForms(`feature ospf\nsystem default switchport\nno system default switchport\n${port}`, (c) => expect(nx(CiscoWanUrpf, c)).toHaveLength(1));
      bothForms(`feature ospf\nno system default switchport\nsystem default switchport\n${port}`, (c) => expect(nx(CiscoWanUrpf, c)).toEqual([]));
    });
    test('an interface that is not a WAN interface, or a loopback, is not judged', () => {
      bothForms(URPF_WAN.replace('WAN uplink', 'servers'), (c) => expect(nx(CiscoWanUrpf, c)).toEqual([]));
      bothForms('feature ospf\ninterface loopback0\n  description WAN\n  ip address 192.0.2.1/32\n', (c) => expect(nx(CiscoWanUrpf, c)).toEqual([]));
    });
    test('a port-channel WAN interface is judged unless shut', () => {
      const pc = 'feature ospf\ninterface port-channel10\n  description WAN uplink\n  no switchport\n  ip address 203.0.113.1/30\n';
      bothForms(pc, (c) => expect(nx(CiscoWanUrpf, c)).toHaveLength(1));
      bothForms(`${pc}  shutdown\n`, (c) => expect(nx(CiscoWanUrpf, c)).toEqual([]));
    });
    test('IOS is unchanged: an interface without "shutdown" is judged', () => {
      const ios = 'interface GigabitEthernet0/0\n description WAN uplink\n ip address 203.0.113.1 255.255.255.252\n';
      expect(failures(CiscoWanUrpf, ios)).toHaveLength(1);
      expect(failures(CiscoWanUrpf, `${ios} shutdown\n`)).toEqual([]);
    });
  });

  describe('CISCO-DATA-005 on NX-OS', () => {
    const VLAN = 'feature interface-vlan\ninterface Vlan10\n  ip address 198.51.100.1/24\n  ip directed-broadcast\n  no shutdown\n';
    test('now runs on NX-OS and IOS', () => {
      expect(CiscoNoDirectedBroadcast.vendor).toEqual(['cisco-ios', 'cisco-nxos']);
    });
    test('"ip directed-broadcast" is an error on the interface line', () => {
      bothForms(VLAN, (c) => {
        const f = nx(CiscoNoDirectedBroadcast, c);
        expect(f).toHaveLength(1);
        expect(f[0]?.level).toBe('error');
        expect(f[0]?.nodeId).toBe('interface Vlan10');
        expect(f[0]?.loc?.startLine).toBe(lineOf(c, 'interface Vlan10'));
        expect(f[0]?.message).toBe('Interface "Vlan10" has ip directed-broadcast enabled. Disable with "no ip directed-broadcast".');
      });
    });
    test('without the line (disabled by default) there is no finding', () => {
      bothForms(VLAN.replace('  ip directed-broadcast\n', ''), (c) => expect(nx(CiscoNoDirectedBroadcast, c)).toEqual([]));
    });
    test('without "no shutdown" the interface is not judged', () => {
      bothForms(VLAN.replace('  no shutdown\n', ''), (c) => expect(nx(CiscoNoDirectedBroadcast, c)).toEqual([]));
      bothForms(VLAN.replace('  no shutdown\n', '  shutdown\n'), (c) => expect(nx(CiscoNoDirectedBroadcast, c)).toEqual([]));
    });
    test('an access-list form is the setting, a "no" form is not', () => {
      bothForms(VLAN.replace('ip directed-broadcast', 'ip directed-broadcast 101'), (c) => expect(nx(CiscoNoDirectedBroadcast, c)).toHaveLength(1));
      bothForms(VLAN.replace('  ip directed-broadcast\n', '  no ip directed-broadcast\n'), (c) => expect(nx(CiscoNoDirectedBroadcast, c)).toEqual([]));
    });
    test('one interface among good ones is reported once; routed, vrf member and port-channel interfaces are judged', () => {
      const ok = (n: string) => `interface Vlan${n}\n  ip address 198.51.100.${n}/24\n  no shutdown\n`;
      bothForms(`feature interface-vlan\n${ok('11')}${VLAN.replace('feature interface-vlan\n', '')}${ok('12')}`, (c) => expect(nx(CiscoNoDirectedBroadcast, c).map((r) => r.nodeId)).toEqual(['interface Vlan10']));
      bothForms('feature ospf\ninterface Ethernet1/1\n  no switchport\n  vrf member T\n  ip address 203.0.113.1/30\n  ip directed-broadcast\n  no shutdown\n', (c) =>
        expect(nx(CiscoNoDirectedBroadcast, c)).toHaveLength(1)
      );
      bothForms('feature ospf\ninterface port-channel10\n  no switchport\n  ip address 203.0.113.1/30\n  ip directed-broadcast\n', (c) =>
        expect(nx(CiscoNoDirectedBroadcast, c)).toHaveLength(1)
      );
    });
    test('IOS is unchanged: an interface without "shutdown" is judged', () => {
      const ios = 'interface Vlan10\n ip address 198.51.100.1 255.255.255.0\n ip directed-broadcast\n';
      expect(failures(CiscoNoDirectedBroadcast, ios)).toHaveLength(1);
      expect(failures(CiscoNoDirectedBroadcast, `${ios} shutdown\n`)).toEqual([]);
    });
  });
});

describe('routing protocol authentication', () => {
  /** The same text with nothing indented: what a paste that lost its indentation looks like. */
  const flatten = (config: string): string =>
    config
      .split('\n')
      .map((l) => l.trim())
      .join('\n');
  const bothForms = (config: string, check: (config: string, form: string) => void): void => {
    check(config, 'indented');
    check(flatten(config), 'flat');
  };
  const shape = (rule: IRule, config: string) =>
    results(rule, config).map((r) => ({
      passed: r.passed,
      level: r.level,
      message: r.message,
      nodeId: r.nodeId,
      line: r.loc?.startLine,
      absent: r.absent,
    }));
  const fails = (rule: IRule, config: string) => failures(rule, config, CiscoNXOSSchema);
  const failLines = (rule: IRule, config: string): Array<number | undefined> => fails(rule, config).map((r) => r.loc?.startLine);
  const ind = (...lines: string[]): string => lines.map((l) => `  ${l}\n`).join('');

  const OSPF_HEAD = 'feature ospf\nrouter ospf 1\n  router-id 192.0.2.1\n';
  const AREA_MD = '  area 0.0.0.0 authentication message-digest\n';
  /** An enabled routed port in OSPF instance `tag`; `body` is indented lines placed before "ip router ospf". */
  const ospfPort = (body = '', area = '0.0.0.0', name = 'Ethernet1/1', tag = '1'): string =>
    `interface ${name}\n  no switchport\n  ip address 203.0.113.1/30\n${body}  ip router ospf ${tag} area ${area}\n  no shutdown\n`;

  describe('NXOS-OSPF-001', () => {
    const FAIL_MSG =
      'OSPF adjacencies of instance 1, area 0.0.0.0 on this interface are not authenticated: configure "ip ospf authentication message-digest" here or "area 0.0.0.0 authentication message-digest" under "router ospf 1".';
    const BRIEF_FAIL = `${OSPF_HEAD}${ospfPort()}`;
    const BRIEF_PASS = `${OSPF_HEAD}${AREA_MD}${ospfPort(ind('ip ospf message-digest-key 1 md5 3 example-hash'))}`;
    test('metadata', () => {
      expect(NxosOspfAuthentication.id).toBe('NXOS-OSPF-001');
      expect(NxosOspfAuthentication.vendor).toBe('cisco-nxos');
      expect(NxosOspfAuthentication.selector).toBe('interface');
      expect(NxosOspfAuthentication.metadata.level).toBe('warning');
      expect(NxosOspfAuthentication.metadata.description).toBe('OSPF interfaces must authenticate their adjacencies (NX-OS)');
      expect(NxosOspfAuthentication.category).toBe('Routing');
      expect(NxosOspfAuthentication.metadata.security?.cwe).toEqual(['CWE-306']);
      expect(NxosOspfAuthentication.metadata.obu).toBe('Security');
      expect(NxosOspfAuthentication.metadata.owner).toBe('SecOps');
      expect(NxosOspfAuthentication.metadata.remediation).toBe(
        'Authenticate OSPF with "area <area-id> authentication message-digest" under "router ospf <tag>" and "ip ospf message-digest-key <id> md5 <key>" on each interface, or with "ip ospf authentication message-digest" (or "ip ospf authentication key-chain <name>") on the interface.'
      );
    });
    test('no authentication anywhere is a warning on the interface line (setting absent at an unsafe default)', () => {
      bothForms(BRIEF_FAIL, (c) => {
        expect(shape(NxosOspfAuthentication, c)).toEqual([
          { passed: false, level: 'warning', message: FAIL_MSG, nodeId: 'interface Ethernet1/1', line: lineOf(c, 'interface Ethernet1/1'), absent: undefined },
        ]);
      });
    });
    test('area authentication passes, at the area line, and the printed type-3 key line is no problem', () => {
      bothForms(BRIEF_PASS, (c) => {
        expect(fails(NxosOspfAuthentication, c)).toEqual([]);
        expect(shape(NxosOspfAuthentication, c)).toEqual([
          {
            passed: true,
            level: 'info',
            message: 'Area 0.0.0.0 sets OSPF authentication for this interface under "router ospf 1" (keys are not checked).',
            nodeId: 'area 0.0.0.0 authentication message-digest',
            line: lineOf(c, 'area 0.0.0.0 authentication'),
            absent: undefined,
          },
        ]);
      });
    });
    test('decimal and dotted area ids match, both ways', () => {
      for (const [router, port] of [
        ['0', '0.0.0.0'],
        ['0.0.0.0', '0'],
        ['16777216', '1.0.0.0'],
        ['1.0.0.0', '16777216'],
        ['4294967295', '255.255.255.255'],
        ['0.0.0.10', '10'],
      ] as const) {
        const config = `${OSPF_HEAD}  area ${router} authentication message-digest\n${ospfPort('', port)}`;
        bothForms(config, (c) => expect(fails(NxosOspfAuthentication, c)).toEqual([]));
      }
    });
    test('another area, another tag and an unparsable id do not match', () => {
      bothForms(`${OSPF_HEAD}  area 0.0.0.1 authentication message-digest\n${ospfPort()}`, (c) => expect(fails(NxosOspfAuthentication, c)).toHaveLength(1));
      bothForms(`${OSPF_HEAD}  area 4294967296 authentication message-digest\n${ospfPort('', '0.0.0.0')}`, (c) => expect(fails(NxosOspfAuthentication, c)).toHaveLength(1));
      const other = `feature ospf\nrouter ospf 2\n  area 0.0.0.0 authentication message-digest\nrouter ospf 1\n  router-id 192.0.2.1\n${ospfPort()}`;
      bothForms(other, (c) => expect(fails(NxosOspfAuthentication, c)).toHaveLength(1));
    });
    test('"router ospfv3" is not the router block', () => {
      const config = `feature ospfv3\nrouter ospfv3 1\n  area 0.0.0.0 authentication message-digest\nfeature ospf\nrouter ospf 1\n  router-id 192.0.2.1\n${ospfPort()}`;
      bothForms(config, (c) => expect(fails(NxosOspfAuthentication, c)).toHaveLength(1));
      expect(fails(NxosOspfAuthentication, `feature ospfv3\nrouter ospfv3 1\n${ospfPort().replace('ip router ospf 1 area 0.0.0.0', 'ipv6 router ospfv3 1 area 0.0.0.0')}`)).toEqual([]);
    });
    test('an interface-level "ip ospf authentication message-digest", "key-chain" or bare line passes, at that line', () => {
      for (const line of ['ip ospf authentication message-digest', 'ip ospf authentication key-chain OSPF-KEYS', 'ip ospf authentication']) {
        bothForms(`${OSPF_HEAD}${ospfPort(ind(line))}`, (c) => {
          expect(fails(NxosOspfAuthentication, c)).toEqual([]);
          expect(shape(NxosOspfAuthentication, c)).toEqual([
            {
              passed: true,
              level: 'info',
              message: 'This interface sets its own OSPF authentication mode (keys are not checked).',
              nodeId: line,
              line: lineOf(c, line),
              absent: undefined,
            },
          ]);
        });
      }
    });
    test('key lines alone are not authentication: "authentication-key" and "message-digest-key" need "ip ospf authentication" or an authenticated area', () => {
      for (const line of ['ip ospf authentication-key 3 example-hash', 'ip ospf message-digest-key 1 md5 3 example-hash', 'ip ospf authentication-key 0 example-pass']) {
        bothForms(`${OSPF_HEAD}${ospfPort(ind(line))}`, (c) => {
          const f = fails(NxosOspfAuthentication, c);
          expect(f).toHaveLength(1);
          expect(JSON.stringify(results(NxosOspfAuthentication, c))).not.toMatch(/example-(hash|pass)/);
        });
      }
      bothForms(`${OSPF_HEAD}${ospfPort(ind('ip ospf authentication message-digest', 'ip ospf message-digest-key 1 md5 3 example-hash'))}`, (c) =>
        expect(fails(NxosOspfAuthentication, c)).toEqual([])
      );
    });
    test('"ip ospf authentication null" switches authentication off, also where the area authenticates', () => {
      const config = `${OSPF_HEAD}${AREA_MD}${ospfPort(ind('ip ospf authentication null'))}`;
      bothForms(config, (c) => {
        expect(shape(NxosOspfAuthentication, c)).toEqual([
          {
            passed: false,
            level: 'warning',
            message:
              '"ip ospf authentication null" switches OSPF authentication off on this interface (instance 1, area 0.0.0.0), overriding any area authentication.',
            nodeId: 'interface Ethernet1/1',
            line: lineOf(c, 'interface Ethernet1/1'),
            absent: undefined,
          },
        ]);
      });
      bothForms(`${OSPF_HEAD}${ospfPort(ind('ip ospf authentication null'))}`, (c) => expect(fails(NxosOspfAuthentication, c)).toHaveLength(1));
    });
    test('the last interface authentication line wins, "no" forms included', () => {
      const f = (lines: string[], router = '') => fails(NxosOspfAuthentication, `${OSPF_HEAD}${router}${ospfPort(ind(...lines))}`).length;
      expect(f(['ip ospf authentication null', 'ip ospf authentication message-digest'])).toBe(0);
      expect(f(['ip ospf authentication message-digest', 'ip ospf authentication null'])).toBe(1);
      expect(f(['ip ospf authentication null', 'ip ospf authentication key-chain OSPF-KEYS'])).toBe(0);
      expect(f(['ip ospf authentication key-chain OSPF-KEYS', 'ip ospf authentication null'])).toBe(1);
      expect(f(['ip ospf authentication message-digest', 'no ip ospf authentication'])).toBe(1);
      expect(f(['ip ospf authentication message-digest', 'no ip ospf authentication'], AREA_MD)).toBe(0);
      expect(f(['ip ospf authentication null', 'no ip ospf authentication'], AREA_MD)).toBe(0);
      expect(f(['ip ospf authentication key-chain OSPF-KEYS', 'no ip ospf authentication key-chain OSPF-KEYS'])).toBe(1);
    });
    test('the last "area <id> authentication" line wins, "no" forms included', () => {
      const area = (lines: string[]) => fails(NxosOspfAuthentication, `${OSPF_HEAD}${ind(...lines)}${ospfPort()}`).length;
      expect(area(['area 0.0.0.0 authentication message-digest', 'no area 0.0.0.0 authentication'])).toBe(1);
      expect(area(['no area 0.0.0.0 authentication', 'area 0.0.0.0 authentication message-digest'])).toBe(0);
      expect(area(['area 0.0.0.0 authentication-key', 'area 0.0.0.0 stub'])).toBe(1);
    });
    test('VRF: the area authentication under "vrf BLUE" serves an interface in BLUE, the top of the router block does not', () => {
      const vrfAuth = `${OSPF_HEAD}  vrf BLUE\n    area 0.0.0.0 authentication message-digest\n`;
      bothForms(`${vrfAuth}${ospfPort(ind('vrf member BLUE'))}`, (c) => {
        expect(fails(NxosOspfAuthentication, c)).toEqual([]);
        expect(shape(NxosOspfAuthentication, c)[0]?.message).toBe(
          'Area 0.0.0.0 sets OSPF authentication for this interface under "vrf BLUE" of "router ospf 1" (keys are not checked).'
        );
      });
      bothForms(`${OSPF_HEAD}${AREA_MD}  vrf BLUE\n    router-id 192.0.2.9\n${ospfPort(ind('vrf member BLUE'))}`, (c) => {
        const f = fails(NxosOspfAuthentication, c);
        expect(f).toHaveLength(1);
        expect(f[0]?.message).toBe(
          'OSPF adjacencies of instance 1, area 0.0.0.0 on this interface are not authenticated: configure "ip ospf authentication message-digest" here or "area 0.0.0.0 authentication message-digest" under "vrf BLUE" of "router ospf 1".'
        );
      });
      // the top of the router block (no "vrf" section at all) does not serve a VRF interface
      bothForms(`${OSPF_HEAD}${AREA_MD}${ospfPort(ind('vrf member BLUE'))}`, (c) => expect(fails(NxosOspfAuthentication, c)).toHaveLength(1));
      // a VRF section does not serve the default VRF or another VRF
      bothForms(`${vrfAuth}${ospfPort()}`, (c) => expect(fails(NxosOspfAuthentication, c)).toHaveLength(1));
      bothForms(`${vrfAuth}${ospfPort(ind('vrf member RED'))}`, (c) => expect(fails(NxosOspfAuthentication, c)).toHaveLength(1));
    });
    test('the lines after "vrf member" stay in the interface', () => {
      bothForms(`${OSPF_HEAD}${ospfPort(ind('vrf member BLUE', 'ip ospf authentication message-digest'))}`, (c) => expect(fails(NxosOspfAuthentication, c)).toEqual([]));
    });
    test('passive interfaces form no adjacency and are not judged', () => {
      const pass = 'This interface is passive for OSPF instance 1, so no adjacency forms: authentication is not judged.';
      bothForms(`${OSPF_HEAD}${ospfPort(ind('ip ospf passive-interface'))}`, (c) => {
        expect(fails(NxosOspfAuthentication, c)).toEqual([]);
        expect(shape(NxosOspfAuthentication, c).map((r) => r.message)).toEqual([pass]);
      });
      bothForms(`${OSPF_HEAD}  passive-interface default\n${ospfPort()}`, (c) => {
        expect(fails(NxosOspfAuthentication, c)).toEqual([]);
        expect(shape(NxosOspfAuthentication, c).map((r) => r.message)).toEqual([pass]);
      });
    });
    test('an interface can override "passive-interface default" with "no ip ospf passive-interface" (last line wins)', () => {
      bothForms(`${OSPF_HEAD}  passive-interface default\n${ospfPort(ind('no ip ospf passive-interface'))}`, (c) => expect(fails(NxosOspfAuthentication, c)).toHaveLength(1));
      bothForms(`${OSPF_HEAD}${ospfPort(ind('ip ospf passive-interface', 'no ip ospf passive-interface'))}`, (c) => expect(fails(NxosOspfAuthentication, c)).toHaveLength(1));
      bothForms(`${OSPF_HEAD}${ospfPort(ind('no ip ospf passive-interface', 'ip ospf passive-interface'))}`, (c) => expect(fails(NxosOspfAuthentication, c)).toEqual([]));
      // "default ip ospf passive-interface" removes the interface line: the router setting decides again
      bothForms(`${OSPF_HEAD}  passive-interface default\n${ospfPort(ind('no ip ospf passive-interface', 'default ip ospf passive-interface'))}`, (c) =>
        expect(fails(NxosOspfAuthentication, c)).toEqual([])
      );
      bothForms(`${OSPF_HEAD}  no passive-interface default\n${ospfPort()}`, (c) => expect(fails(NxosOspfAuthentication, c)).toHaveLength(1));
      bothForms(`${OSPF_HEAD}  passive-interface default\n  no passive-interface default\n${ospfPort()}`, (c) => expect(fails(NxosOspfAuthentication, c)).toHaveLength(1));
    });
    test('VRF passive-interface default: the VRF section overrides the router block for its interfaces', () => {
      const vrf = (line: string) => `${OSPF_HEAD}  vrf BLUE\n    ${line}\n${ospfPort(ind('vrf member BLUE'))}`;
      bothForms(vrf('passive-interface default'), (c) => expect(fails(NxosOspfAuthentication, c)).toEqual([]));
      bothForms(vrf('no passive-interface default'), (c) => expect(fails(NxosOspfAuthentication, c)).toHaveLength(1));
      bothForms(`${OSPF_HEAD}  passive-interface default\n  vrf BLUE\n    no passive-interface default\n${ospfPort(ind('vrf member BLUE'))}`, (c) =>
        expect(fails(NxosOspfAuthentication, c)).toHaveLength(1)
      );
      // a VRF section that is silent leaves the router setting in force; one for another VRF does not matter
      bothForms(`${OSPF_HEAD}  passive-interface default\n  vrf BLUE\n    router-id 192.0.2.9\n${ospfPort(ind('vrf member BLUE'))}`, (c) => expect(fails(NxosOspfAuthentication, c)).toEqual([]));
      bothForms(`${OSPF_HEAD}  vrf RED\n    passive-interface default\n${ospfPort(ind('vrf member BLUE'))}`, (c) => expect(fails(NxosOspfAuthentication, c)).toHaveLength(1));
    });
    test('only enabled, non-loopback interfaces in an OSPF instance are judged', () => {
      const not = (config: string, message: string) =>
        bothForms(config, (c) => {
          expect(fails(NxosOspfAuthentication, c)).toEqual([]);
          expect(shape(NxosOspfAuthentication, c).map((r) => r.message)).toEqual([message]);
        });
      const NOT_ENABLED = 'This interface is not enabled, or is a loopback: its OSPF authentication is not judged.';
      not(`${OSPF_HEAD}${ospfPort().replace('  no shutdown\n', '')}`, NOT_ENABLED);
      not(`${OSPF_HEAD}${ospfPort().replace('  no shutdown\n', '  shutdown\n')}`, NOT_ENABLED);
      not(`${OSPF_HEAD}${ospfPort('', '0.0.0.0', 'loopback0').replace('no switchport', 'description rid')}`, NOT_ENABLED);
      not(`${OSPF_HEAD}interface Ethernet1/9\n  no switchport\n  ip address 203.0.113.9/30\n  no shutdown\n`, 'This interface is not in an OSPFv2 instance ("ip router ospf <tag> area <area>"): OSPF authentication is not judged.');
      // bare stanzas of "show running-config" (neither shutdown nor no shutdown) are not judged
      not(`${OSPF_HEAD}interface Ethernet1/2\n  ip router ospf 1 area 0.0.0.0\n`, NOT_ENABLED);
    });
    test('Vlan, port-channel and routed subinterfaces are judged when enabled', () => {
      for (const name of ['Vlan10', 'port-channel10', 'Ethernet1/1.100']) {
        const config = `${OSPF_HEAD}${ospfPort('', '0.0.0.0', name)}`;
        bothForms(config, (c) => expect(fails(NxosOspfAuthentication, c)).toHaveLength(1));
      }
    });
    test('one bad interface among good ones is reported once, at its own line', () => {
      const good = (n: string) => ospfPort(ind('ip ospf authentication message-digest'), '0.0.0.0', `Ethernet1/${n}`);
      const config = `${OSPF_HEAD}${good('1')}${ospfPort('', '0.0.0.0', 'Ethernet1/2')}${good('3')}`;
      bothForms(config, (c) => {
        expect(failLines(NxosOspfAuthentication, c)).toEqual([lineOf(c, 'interface Ethernet1/2')]);
        expect(fails(NxosOspfAuthentication, c)[0]?.nodeId).toBe('interface Ethernet1/2');
      });
    });
    test('an interface in two OSPF instances is judged for each', () => {
      const config = `${OSPF_HEAD}${AREA_MD}router ospf 2\n  router-id 192.0.2.2\n${ospfPort().replace('  no shutdown\n', '  ip router ospf 2 area 0.0.0.5\n  no shutdown\n')}`;
      bothForms(config, (c) => {
        const f = fails(NxosOspfAuthentication, c);
        expect(f).toHaveLength(1);
        expect(f[0]?.message).toContain('instance 2, area 0.0.0.5');
      });
    });
    test('a fragment without the router block is not judged for area authentication, a whole configuration is', () => {
      const fragment = ospfPort();
      expect(fails(NxosOspfAuthentication, fragment)).toEqual([]);
      expect(shape(NxosOspfAuthentication, fragment)[0]?.message).toBe('"router ospf 1" is not in this text, so area authentication is not judged.');
      expect(fails(NxosOspfAuthentication, `hostname leaf1\n${fragment}`)).toHaveLength(1);
      // the interface's own authentication is judged in a fragment
      expect(fails(NxosOspfAuthentication, ospfPort(ind('ip ospf authentication null')))).toHaveLength(1);
      expect(fails(NxosOspfAuthentication, ospfPort(ind('ip ospf authentication message-digest')))).toEqual([]);
      // never an absent finding
      for (const c of [fragment, `hostname leaf1\n${fragment}`, BRIEF_FAIL]) expect(results(NxosOspfAuthentication, c).every((r) => r.absent === undefined)).toBe(true);
    });
    test('an editor selection of an interface is a fragment even with a hostname line', () => {
      const ast = snippet(`hostname leaf1\n${ospfPort()}`);
      expect(new RuleEngine().run(ast, [NxosOspfAuthentication]).filter((r) => !r.passed)).toEqual([]);
    });
    test('messages and node ids carry no key', () => {
      const config = `${OSPF_HEAD}${ospfPort(ind('ip ospf authentication-key 0 example-pass', 'ip ospf message-digest-key 1 md5 0 example-md5'))}`;
      bothForms(config, (c) => expect(JSON.stringify(results(NxosOspfAuthentication, c))).not.toMatch(/example-(pass|md5)/));
    });
  });

  describe('NXOS-OSPF-002', () => {
    const FAIL_MSG = 'Area 0.0.0.0 uses clear-text OSPF authentication: configure "area 0.0.0.0 authentication message-digest".';
    const IF_MSG =
      'This interface uses clear-text OSPF authentication ("ip ospf authentication" without "message-digest" or "key-chain"): use "ip ospf authentication message-digest" or "ip ospf authentication key-chain <name>".';
    test('metadata', () => {
      expect(NxosOspfCleartext.id).toBe('NXOS-OSPF-002');
      expect(NxosOspfCleartext.vendor).toBe('cisco-nxos');
      expect(NxosOspfCleartext.selectors).toEqual(['interface', 'router ospf']);
      expect(NxosOspfCleartext.metadata.level).toBe('warning');
      expect(NxosOspfCleartext.metadata.description).toBe('OSPF must not use clear-text authentication (NX-OS)');
      expect(NxosOspfCleartext.category).toBe('Routing');
      expect(NxosOspfCleartext.metadata.security?.cwe).toEqual(['CWE-319']);
      expect(NxosOspfCleartext.metadata.remediation).toBe(
        'Use message-digest or key-chain authentication ("area <area-id> authentication message-digest", "ip ospf authentication message-digest" or "ip ospf authentication key-chain <name>") and remove "ip ospf authentication-key".'
      );
    });
    test('"area <id> authentication" without message-digest is a warning on that line', () => {
      const config = 'router ospf 1\n  router-id 192.0.2.1\n  area 0.0.0.0 authentication\n';
      bothForms(config, (c) => {
        expect(shape(NxosOspfCleartext, c)).toEqual([
          { passed: false, level: 'warning', message: FAIL_MSG, nodeId: 'area 0.0.0.0 authentication', line: lineOf(c, 'area 0.0.0.0'), absent: undefined },
        ]);
      });
    });
    test('message-digest passes with a pass that claims only the area lines', () => {
      bothForms('router ospf 1\n  router-id 192.0.2.1\n  area 0.0.0.0 authentication message-digest\n', (c) => {
        expect(fails(NxosOspfCleartext, c)).toEqual([]);
        expect(shape(NxosOspfCleartext, c)).toEqual([
          { passed: true, level: 'info', message: 'No area of this OSPF instance uses clear-text authentication.', nodeId: 'router ospf 1', line: 0, absent: undefined },
        ]);
      });
    });
    test('an interface with bare "ip ospf authentication" is a warning on that line', () => {
      const config = 'interface Ethernet1/1\n  no switchport\n  ip router ospf 1 area 0.0.0.0\n  ip ospf authentication\n  ip ospf authentication-key 0 example-pass\n  no shutdown\n';
      bothForms(config, (c) => {
        expect(shape(NxosOspfCleartext, c)).toEqual([
          { passed: false, level: 'warning', message: IF_MSG, nodeId: 'ip ospf authentication', line: c.split('\n').findIndex((l) => l.trim() === 'ip ospf authentication'), absent: undefined },
        ]);
        expect(JSON.stringify(results(NxosOspfCleartext, c))).not.toContain('example-pass');
      });
    });
    test('key-chain and message-digest on the interface (either order, either sibling) are not clear text', () => {
      const f = (lines: string[]) => fails(NxosOspfCleartext, `interface Ethernet1/1\n${ind(...lines)}`).length;
      expect(f(['ip ospf authentication key-chain OSPF-KEYS'])).toBe(0);
      expect(f(['ip ospf authentication', 'ip ospf authentication key-chain OSPF-KEYS'])).toBe(0);
      expect(f(['ip ospf authentication key-chain OSPF-KEYS', 'ip ospf authentication'])).toBe(0);
      expect(f(['ip ospf authentication message-digest'])).toBe(0);
      expect(f(['ip ospf authentication', 'ip ospf authentication message-digest'])).toBe(0);
      expect(f(['ip ospf authentication message-digest', 'ip ospf authentication'])).toBe(1);
      expect(f(['ip ospf authentication null'])).toBe(0);
      expect(f(['ip ospf authentication', 'ip ospf authentication null'])).toBe(0);
      expect(f(['ip ospf authentication', 'no ip ospf authentication'])).toBe(0);
      expect(f(['ip ospf authentication-key 0 example-pass'])).toBe(0);
      expect(f(['ip ospf authentication-key 3 example-hash', 'ip ospf message-digest-key 1 md5 3 example-hash'])).toBe(0);
    });
    test('a shut or bare interface with the setting is still reported: the line is explicit, not a default', () => {
      bothForms('interface Ethernet1/1\n  ip ospf authentication\n', (c) => expect(fails(NxosOspfCleartext, c)).toHaveLength(1));
      bothForms('interface Ethernet1/1\n  ip ospf authentication\n  shutdown\n', (c) => expect(fails(NxosOspfCleartext, c)).toHaveLength(1));
    });
    test('VRF section: "area 0.0.0.1 authentication" under "vrf BLUE" is reported at its line, and both the router and VRF lines are found', () => {
      const config = 'router ospf 1\n  area 0.0.0.0 authentication\n  vrf BLUE\n    area 0.0.0.1 authentication\n    area 0.0.0.2 authentication message-digest\n';
      bothForms(config, (c) => {
        expect(failLines(NxosOspfCleartext, c)).toEqual([lineOf(c, 'area 0.0.0.0'), lineOf(c, 'area 0.0.0.1')]);
        expect(fails(NxosOspfCleartext, c).map((r) => r.message)).toEqual([
          FAIL_MSG,
          'Area 0.0.0.1 uses clear-text OSPF authentication: configure "area 0.0.0.1 authentication message-digest".',
        ]);
      });
      const only = 'router ospf 1\n  vrf BLUE\n    area 0.0.0.1 authentication\n';
      bothForms(only, (c) => expect(failLines(NxosOspfCleartext, c)).toEqual([lineOf(c, 'area 0.0.0.1')]));
    });
    test('the last line for an area wins and a lookalike keyword is not the setting', () => {
      const f = (lines: string[]) => fails(NxosOspfCleartext, `router ospf 1\n${ind(...lines)}`).length;
      expect(f(['area 0.0.0.0 authentication', 'no area 0.0.0.0 authentication'])).toBe(0);
      expect(f(['no area 0.0.0.0 authentication', 'area 0.0.0.0 authentication'])).toBe(1);
      expect(f(['area 0.0.0.0 authentication', 'area 0.0.0.0 authentication message-digest'])).toBe(0);
      expect(f(['area 0.0.0.0 authentication-key'])).toBe(0);
      expect(f(['area 0.0.0.0 authentication message-digest-foo'])).toBe(0);
    });
    test('"router ospfv3" gives no result at all', () => {
      bothForms('router ospfv3 1\n  area 0.0.0.0 authentication\n', (c) => expect(results(NxosOspfCleartext, c)).toEqual([]));
    });
    test('one clear-text area among good ones, and a fragment, are judged as declared (never absent)', () => {
      bothForms('router ospf 1\n  area 0.0.0.0 authentication message-digest\n  area 0.0.0.1 authentication\n  area 0.0.0.2 authentication message-digest\n', (c) =>
        expect(failLines(NxosOspfCleartext, c)).toEqual([lineOf(c, 'area 0.0.0.1')])
      );
      expect(results(NxosOspfCleartext, 'router ospf 1\n  area 0.0.0.0 authentication\n').every((r) => r.absent === undefined)).toBe(true);
    });
    test('two clear-text interfaces and one router line are three findings in order', () => {
      const config = `router ospf 1\n  area 0.0.0.0 authentication\n${['1', '2']
        .map((n) => `interface Ethernet1/${n}\n  ip router ospf 1 area 0.0.0.0\n  ip ospf authentication\n  no shutdown\n`)
        .join('')}`;
      bothForms(config, (c) => expect(fails(NxosOspfCleartext, c).map((r) => r.nodeId)).toEqual(['area 0.0.0.0 authentication', 'ip ospf authentication', 'ip ospf authentication']));
    });
  });

  describe('NXOS-OSPF-003', () => {
    const FAIL_MSG = 'OSPF adjacency changes are not logged: configure "log-adjacency-changes" under "router ospf 1".';
    test('metadata', () => {
      expect(NxosOspfLogAdjacency.id).toBe('NXOS-OSPF-003');
      expect(NxosOspfLogAdjacency.vendor).toBe('cisco-nxos');
      expect(NxosOspfLogAdjacency.selector).toBe('router ospf');
      expect(NxosOspfLogAdjacency.metadata.level).toBe('info');
      expect(NxosOspfLogAdjacency.metadata.description).toBe('OSPF must log adjacency changes (NX-OS)');
      expect(NxosOspfLogAdjacency.category).toBe('Logging');
      expect(NxosOspfLogAdjacency.metadata.obu).toBe('Network Engineering');
      expect(NxosOspfLogAdjacency.metadata.owner).toBe('NetOps');
      expect(NxosOspfLogAdjacency.metadata.remediation).toBe('Configure "log-adjacency-changes" under "router ospf <tag>".');
    });
    test('a router block without the line is an info on the router line (fragments too: the router block is the declared object)', () => {
      for (const config of ['router ospf 1\n  router-id 192.0.2.1\n', 'hostname leaf1\nrouter ospf 1\n  router-id 192.0.2.1\n']) {
        bothForms(config, (c) => {
          expect(shape(NxosOspfLogAdjacency, c)).toEqual([
            { passed: false, level: 'info', message: FAIL_MSG, nodeId: 'router ospf 1', line: lineOf(c, 'router ospf 1'), absent: undefined },
          ]);
        });
      }
    });
    test('"log-adjacency-changes" and "log-adjacency-changes detail" pass, at that line', () => {
      for (const line of ['log-adjacency-changes', 'log-adjacency-changes detail']) {
        bothForms(`router ospf 1\n  router-id 192.0.2.1\n  ${line}\n`, (c) => {
          expect(shape(NxosOspfLogAdjacency, c)).toEqual([
            { passed: true, level: 'info', message: 'OSPF adjacency changes are logged.', nodeId: line, line: lineOf(c, 'log-adjacency'), absent: undefined },
          ]);
        });
      }
    });
    test('the last of the line and its "no" form wins; a lookalike keyword does not count', () => {
      const f = (lines: string[]) => fails(NxosOspfLogAdjacency, `router ospf 1\n${ind(...lines)}`).length;
      expect(f(['log-adjacency-changes', 'no log-adjacency-changes'])).toBe(1);
      expect(f(['no log-adjacency-changes', 'log-adjacency-changes'])).toBe(0);
      expect(f(['log-adjacency-changes-foo'])).toBe(1);
      expect(f(['no log-adjacency-changes'])).toBe(1);
    });
    test('the line under "vrf" does not serve the router block (the setting is per instance)', () => {
      bothForms('router ospf 1\n  vrf BLUE\n    log-adjacency-changes\n', (c) => expect(fails(NxosOspfLogAdjacency, c)).toHaveLength(1));
    });
    test('"router ospfv3" gives no result; one router among several is reported alone', () => {
      bothForms('router ospfv3 1\n  router-id 192.0.2.1\n', (c) => expect(results(NxosOspfLogAdjacency, c)).toEqual([]));
      const config = 'router ospf 1\n  log-adjacency-changes\nrouter ospf 2\n  router-id 192.0.2.2\nrouter ospf 3\n  log-adjacency-changes detail\n';
      bothForms(config, (c) => expect(failLines(NxosOspfLogAdjacency, c)).toEqual([lineOf(c, 'router ospf 2')]));
    });
    test('a "router ospf" node that is not a top-level node of the configuration is not judged', () => {
      const ast = parse('router ospf 1\n  router-id 192.0.2.1\n');
      const first = ast[0];
      expect(first).toBeDefined();
      const nested: ConfigNode = { ...first!, id: 'router ospf 2', children: [] };
      expect(NxosOspfLogAdjacency.check(nested, { getAst: () => ast } as never)).toEqual([]);
    });
  });

  const EIGRP_HEAD = 'feature eigrp\nrouter eigrp 1\n  router-id 192.0.2.1\n';
  const eigrpPort = (body = '', name = 'Ethernet1/2', tag = '1'): string =>
    `interface ${name}\n  no switchport\n  ip address 203.0.113.5/30\n${body}  ip router eigrp ${tag}\n  no shutdown\n`;

  describe('NXOS-EIGRP-001', () => {
    const FAIL_MSG =
      'EIGRP neighbours of instance 1 on this interface are not authenticated: configure "authentication mode md5" under "router eigrp 1", or "ip authentication mode eigrp 1 md5" here.';
    test('metadata', () => {
      expect(NxosEigrpAuthentication.id).toBe('NXOS-EIGRP-001');
      expect(NxosEigrpAuthentication.vendor).toBe('cisco-nxos');
      expect(NxosEigrpAuthentication.selector).toBe('interface');
      expect(NxosEigrpAuthentication.metadata.level).toBe('warning');
      expect(NxosEigrpAuthentication.metadata.description).toBe('EIGRP interfaces must authenticate their neighbours (NX-OS)');
      expect(NxosEigrpAuthentication.category).toBe('Routing');
      expect(NxosEigrpAuthentication.metadata.security?.cwe).toEqual(['CWE-306']);
      expect(NxosEigrpAuthentication.metadata.remediation).toBe(
        'Configure EIGRP MD5 authentication: "authentication mode md5" and "authentication key-chain <name>" under "router eigrp <tag>" (or its address family or VRF), or "ip authentication mode eigrp <tag> md5" and "ip authentication key-chain eigrp <tag> <name>" on the interface.'
      );
    });
    test('no authentication is a warning on the interface line (the setting is absent at an unsafe default)', () => {
      bothForms(`${EIGRP_HEAD}${eigrpPort()}`, (c) => {
        expect(shape(NxosEigrpAuthentication, c)).toEqual([
          { passed: false, level: 'warning', message: FAIL_MSG, nodeId: 'interface Ethernet1/2', line: lineOf(c, 'interface Ethernet1/2'), absent: undefined },
        ]);
      });
    });
    test('router-level "authentication mode md5" passes, at that line', () => {
      const config = `feature eigrp\nkey chain EIGRP-KEYS\n  key 1\n    key-string 7 example-key\nrouter eigrp 1\n  router-id 192.0.2.1\n  authentication mode md5\n  authentication key-chain EIGRP-KEYS\n${eigrpPort()}`;
      bothForms(config, (c) => {
        expect(fails(NxosEigrpAuthentication, c)).toEqual([]);
        expect(shape(NxosEigrpAuthentication, c)).toEqual([
          {
            passed: true,
            level: 'info',
            message: 'EIGRP instance 1 sets MD5 authentication mode ("authentication mode md5") for this interface, under "router eigrp 1" (the key chain is not checked).',
            nodeId: 'authentication mode md5',
            line: lineOf(c, 'authentication mode md5'),
            absent: undefined,
          },
        ]);
      });
    });
    test('interface-level "ip authentication mode eigrp <tag> md5" passes; another tag or a lookalike does not', () => {
      bothForms(`${EIGRP_HEAD}${eigrpPort(ind('ip authentication mode eigrp 1 md5'))}`, (c) => {
        expect(fails(NxosEigrpAuthentication, c)).toEqual([]);
        expect(shape(NxosEigrpAuthentication, c)[0]?.message).toBe('This interface sets MD5 authentication mode for EIGRP instance 1 ("ip authentication mode eigrp 1 md5"; the key chain is not checked).');
      });
      bothForms(`${EIGRP_HEAD}${eigrpPort(ind('ip authentication mode eigrp 2 md5'))}`, (c) => expect(fails(NxosEigrpAuthentication, c)).toHaveLength(1));
      bothForms(`${EIGRP_HEAD}${eigrpPort(ind('ip authentication key-chain eigrp 1 EIGRP-KEYS'))}`, (c) => expect(fails(NxosEigrpAuthentication, c)).toHaveLength(1));
      bothForms(`${EIGRP_HEAD}${eigrpPort(ind('ip authentication mode eigrp 1 md5x'))}`, (c) => expect(fails(NxosEigrpAuthentication, c)).toHaveLength(1));
    });
    test('the last interface line wins: "no ip authentication mode eigrp" falls back to the router setting', () => {
      const line = 'ip authentication mode eigrp 1 md5';
      bothForms(`${EIGRP_HEAD}${eigrpPort(ind(line, `no ${line}`))}`, (c) => expect(fails(NxosEigrpAuthentication, c)).toHaveLength(1));
      bothForms(`${EIGRP_HEAD}${eigrpPort(ind(`no ${line}`, line))}`, (c) => expect(fails(NxosEigrpAuthentication, c)).toEqual([]));
      bothForms(`${EIGRP_HEAD}  authentication mode md5\n${eigrpPort(ind(line, `no ${line}`))}`, (c) => expect(fails(NxosEigrpAuthentication, c)).toEqual([]));
    });
    test('the router "address-family ipv4 unicast" setting passes, the last line wins and an address-family line overrides the router', () => {
      bothForms(`${EIGRP_HEAD}  address-family ipv4 unicast\n    authentication mode md5\n${eigrpPort()}`, (c) => {
        expect(fails(NxosEigrpAuthentication, c)).toEqual([]);
        expect(shape(NxosEigrpAuthentication, c)[0]?.message).toBe(
          'EIGRP instance 1 sets MD5 authentication mode ("authentication mode md5") for this interface, under "router eigrp 1" address-family ipv4 unicast (the key chain is not checked).'
        );
      });
      bothForms(`${EIGRP_HEAD}  authentication mode md5\n  no authentication mode md5\n${eigrpPort()}`, (c) => expect(fails(NxosEigrpAuthentication, c)).toHaveLength(1));
      bothForms(`${EIGRP_HEAD}  authentication mode md5\n  address-family ipv4 unicast\n    no authentication mode md5\n${eigrpPort()}`, (c) =>
        expect(fails(NxosEigrpAuthentication, c)).toHaveLength(1)
      );
      // an IPv6 address family does not serve an IPv4 interface
      bothForms(`${EIGRP_HEAD}  address-family ipv6 unicast\n    authentication mode md5\n${eigrpPort()}`, (c) => expect(fails(NxosEigrpAuthentication, c)).toHaveLength(1));
    });
    test('VRF: the setting under "vrf BLUE" (or its address family) serves an interface in BLUE, the top of the router does not', () => {
      const vrf = `${EIGRP_HEAD}  vrf BLUE\n    authentication mode md5\n`;
      bothForms(`${vrf}${eigrpPort(ind('vrf member BLUE'))}`, (c) => {
        expect(fails(NxosEigrpAuthentication, c)).toEqual([]);
        expect(shape(NxosEigrpAuthentication, c)[0]?.message).toBe(
          'EIGRP instance 1 sets MD5 authentication mode ("authentication mode md5") for this interface, under "vrf BLUE" of "router eigrp 1" (the key chain is not checked).'
        );
      });
      bothForms(`${EIGRP_HEAD}  vrf BLUE\n    address-family ipv4 unicast\n      authentication mode md5\n${eigrpPort(ind('vrf member BLUE'))}`, (c) =>
        expect(fails(NxosEigrpAuthentication, c)).toEqual([])
      );
      bothForms(`${EIGRP_HEAD}  authentication mode md5\n${eigrpPort(ind('vrf member BLUE'))}`, (c) => {
        const f = fails(NxosEigrpAuthentication, c);
        expect(f).toHaveLength(1);
        expect(f[0]?.message).toBe(
          'EIGRP neighbours of instance 1 on this interface are not authenticated: configure "authentication mode md5" under "vrf BLUE" of "router eigrp 1", or "ip authentication mode eigrp 1 md5" here.'
        );
      });
      bothForms(`${vrf}${eigrpPort()}`, (c) => expect(fails(NxosEigrpAuthentication, c)).toHaveLength(1));
      bothForms(`${vrf}${eigrpPort(ind('vrf member RED'))}`, (c) => expect(fails(NxosEigrpAuthentication, c)).toHaveLength(1));
    });
    test('passive interfaces are not judged; "no ip passive-interface eigrp" and the last line decide; another tag does not matter', () => {
      const pass = 'This interface is passive for EIGRP instance 1, so no neighbour forms: authentication is not judged.';
      bothForms(`${EIGRP_HEAD}${eigrpPort(ind('ip passive-interface eigrp 1'))}`, (c) => {
        expect(fails(NxosEigrpAuthentication, c)).toEqual([]);
        expect(shape(NxosEigrpAuthentication, c).map((r) => r.message)).toEqual([pass]);
      });
      bothForms(`${EIGRP_HEAD}${eigrpPort(ind('ip passive-interface eigrp 1', 'no ip passive-interface eigrp 1'))}`, (c) => expect(fails(NxosEigrpAuthentication, c)).toHaveLength(1));
      bothForms(`${EIGRP_HEAD}${eigrpPort(ind('no ip passive-interface eigrp 1', 'ip passive-interface eigrp 1'))}`, (c) => expect(fails(NxosEigrpAuthentication, c)).toEqual([]));
      bothForms(`${EIGRP_HEAD}${eigrpPort(ind('ip passive-interface eigrp 2'))}`, (c) => expect(fails(NxosEigrpAuthentication, c)).toHaveLength(1));
    });
    test('the tag must match: "router eigrp 2" authenticated does not serve "ip router eigrp 1"', () => {
      const config = `feature eigrp\nrouter eigrp 2\n  authentication mode md5\nrouter eigrp 1\n  router-id 192.0.2.1\n${eigrpPort()}`;
      bothForms(config, (c) => expect(fails(NxosEigrpAuthentication, c)).toHaveLength(1));
    });
    test('only enabled, non-loopback interfaces in an EIGRP instance are judged; IPv6 EIGRP is not', () => {
      const not = (config: string, message: string) =>
        bothForms(config, (c) => {
          expect(fails(NxosEigrpAuthentication, c)).toEqual([]);
          expect(shape(NxosEigrpAuthentication, c).map((r) => r.message)).toEqual([message]);
        });
      const NOT_ENABLED = 'This interface is not enabled, or is a loopback: its EIGRP authentication is not judged.';
      not(`${EIGRP_HEAD}${eigrpPort().replace('  no shutdown\n', '')}`, NOT_ENABLED);
      not(`${EIGRP_HEAD}${eigrpPort().replace('  no shutdown\n', '  shutdown\n')}`, NOT_ENABLED);
      not(`${EIGRP_HEAD}${eigrpPort('', 'loopback0')}`, NOT_ENABLED);
      not(`${EIGRP_HEAD}${eigrpPort().replace('ip router eigrp 1', 'ipv6 router eigrp 1')}`, 'This interface is not in an EIGRP instance ("ip router eigrp <tag>"): EIGRP authentication is not judged.');
      not(`${EIGRP_HEAD}interface Ethernet1/3\n  ip router eigrp 1\n`, NOT_ENABLED);
    });
    test('one bad interface among good ones is reported alone', () => {
      const config = `${EIGRP_HEAD}  authentication mode md5\n${eigrpPort('', 'Ethernet1/1')}router eigrp 2\n${eigrpPort('', 'Ethernet1/2', '2')}${eigrpPort(ind('ip authentication mode eigrp 2 md5'), 'Ethernet1/3', '2')}`;
      bothForms(config, (c) => expect(fails(NxosEigrpAuthentication, c).map((r) => r.nodeId)).toEqual(['interface Ethernet1/2']));
    });
    test('a fragment without the router block is not judged for process authentication, a whole configuration is', () => {
      const fragment = eigrpPort();
      expect(fails(NxosEigrpAuthentication, fragment)).toEqual([]);
      expect(shape(NxosEigrpAuthentication, fragment)[0]?.message).toBe('"router eigrp 1" is not in this text, so process authentication is not judged.');
      expect(fails(NxosEigrpAuthentication, `hostname leaf1\n${fragment}`)).toHaveLength(1);
      expect(fails(NxosEigrpAuthentication, eigrpPort(ind('ip authentication mode eigrp 1 md5')))).toEqual([]);
      for (const c of [fragment, `hostname leaf1\n${fragment}`]) expect(results(NxosEigrpAuthentication, c).every((r) => r.absent === undefined)).toBe(true);
    });
    test('messages and node ids carry no key chain secret', () => {
      const config = `${EIGRP_HEAD}key chain EIGRP-KEYS\n  key 1\n    key-string 7 example-key\n${eigrpPort()}`;
      bothForms(config, (c) => expect(JSON.stringify(results(NxosEigrpAuthentication, c))).not.toContain('example-key'));
    });
  });

  describe('NXOS-FHRP-001', () => {
    const SVI = (body: string): string => `feature hsrp\ninterface Vlan10\n  ip address 198.51.100.2/24\n${body}  no shutdown\n`;
    const NONE_MSG = 'HSRP "hsrp 10" has no authentication, so it uses the default clear-text string "cisco": configure "authentication md5 key-chain <name>".';
    test('metadata', () => {
      expect(NxosHsrpMd5.id).toBe('NXOS-FHRP-001');
      expect(NxosHsrpMd5.vendor).toBe('cisco-nxos');
      expect(NxosHsrpMd5.selector).toBe('interface');
      expect(NxosHsrpMd5.metadata.level).toBe('warning');
      expect(NxosHsrpMd5.metadata.description).toBe('HSRP groups must use MD5 authentication (NX-OS)');
      expect(NxosHsrpMd5.category).toBe('High-Availability');
      expect(NxosHsrpMd5.metadata.security?.cwe).toEqual(['CWE-306']);
      expect(NxosHsrpMd5.metadata.remediation).toBe(
        'Configure "authentication md5 key-chain <name>" (or "authentication md5 key-string <key>") in each "hsrp <group>", with the same key on every group member. MD5 authentication needs HSRP version 2 ("hsrp version 2" on the interface); changing the version reinitializes the groups, so plan the change.'
      );
    });
    test('a group without authentication is a warning on the group line (the default is the text "cisco")', () => {
      bothForms(SVI('  hsrp 10\n    ip 198.51.100.1\n'), (c) => {
        expect(shape(NxosHsrpMd5, c)).toEqual([
          { passed: false, level: 'warning', message: NONE_MSG, nodeId: 'hsrp 10', line: lineOf(c, 'hsrp 10'), absent: undefined },
        ]);
      });
    });
    test('"authentication md5 key-chain" passes, at the authentication line', () => {
      bothForms(`feature hsrp\nkey chain HSRP-KEYS\n  key 1\n    key-string 7 example-key\n${SVI('  hsrp 10\n    authentication md5 key-chain HSRP-KEYS\n    ip 198.51.100.1\n').replace('feature hsrp\n', '')}`, (c) => {
        expect(fails(NxosHsrpMd5, c)).toEqual([]);
        expect(shape(NxosHsrpMd5, c)).toEqual([
          { passed: true, level: 'info', message: 'HSRP "hsrp 10" has MD5 authentication configured (the key is not checked).', nodeId: 'authentication md5 key-chain HSRP-KEYS', line: lineOf(c, 'authentication md5'), absent: undefined },
        ]);
      });
    });
    test('"authentication md5 key-string" passes and its key never reaches a result', () => {
      for (const form of ['authentication md5 key-string example-key', 'authentication md5 key-string 7 example-key timeout 30', 'authentication md5 key-string 0 example-key compatibility']) {
        bothForms(SVI(`  hsrp 10\n    ${form}\n    ip 198.51.100.1\n`), (c) => {
          expect(fails(NxosHsrpMd5, c)).toEqual([]);
          expect(results(NxosHsrpMd5, c)).toHaveLength(1);
          expect(JSON.stringify(results(NxosHsrpMd5, c))).not.toContain('example-key');
        });
      }
    });
    test('"authentication text" is a warning on that line and the string never reaches a result', () => {
      bothForms(SVI('  hsrp 10\n    authentication text example-pass\n    ip 198.51.100.1\n'), (c) => {
        expect(shape(NxosHsrpMd5, c)).toEqual([
          {
            passed: false,
            level: 'warning',
            message: 'HSRP "hsrp 10" uses clear-text authentication: configure "authentication md5 key-chain <name>".',
            nodeId: expect.not.stringContaining('example-pass') as unknown as string,
            line: lineOf(c, 'authentication text'),
            absent: undefined,
          },
        ]);
        expect(JSON.stringify(results(NxosHsrpMd5, c))).not.toContain('example-pass');
      });
    });
    test('"hsrp version 2" is not a group; a group with an address family is one', () => {
      bothForms(SVI('  hsrp version 2\n  hsrp 10\n    authentication md5 key-chain HSRP-KEYS\n    ip 198.51.100.1\n'), (c) => {
        expect(fails(NxosHsrpMd5, c)).toEqual([]);
        expect(results(NxosHsrpMd5, c)).toHaveLength(1);
      });
      bothForms(SVI('  hsrp version 2\n  hsrp bfd\n'), (c) => {
        expect(fails(NxosHsrpMd5, c)).toEqual([]);
        expect(shape(NxosHsrpMd5, c).map((r) => r.message)).toEqual(['This interface has no HSRP group.']);
      });
      bothForms(SVI('  hsrp 10 ipv6\n    ip 2001:db8::1\n'), (c) => {
        const f = fails(NxosHsrpMd5, c);
        expect(f.map((r) => r.nodeId)).toEqual(['hsrp 10 ipv6']);
        expect(f[0]?.message).toBe('HSRP "hsrp 10 ipv6" has no authentication, so it uses the default clear-text string "cisco": configure "authentication md5 key-chain <name>".');
      });
    });
    test('one finding per group: two unauthenticated groups are two, one bad group among good ones is one', () => {
      bothForms(SVI('  hsrp 10\n    ip 198.51.100.1\n  hsrp 20\n    ip 198.51.100.3\n'), (c) => {
        expect(failLines(NxosHsrpMd5, c)).toEqual([lineOf(c, 'hsrp 10'), lineOf(c, 'hsrp 20')]);
      });
      bothForms(SVI('  hsrp 10\n    authentication md5 key-chain K\n    ip 198.51.100.1\n  hsrp 20\n    ip 198.51.100.3\n  hsrp 30\n    authentication md5 key-chain K\n    ip 198.51.100.4\n'), (c) =>
        expect(failLines(NxosHsrpMd5, c)).toEqual([lineOf(c, 'hsrp 20')])
      );
      // the authentication of one group does not serve the next, in either order
      bothForms(SVI('  hsrp 10\n    ip 198.51.100.1\n  hsrp 20\n    authentication md5 key-chain K\n    ip 198.51.100.3\n'), (c) =>
        expect(failLines(NxosHsrpMd5, c)).toEqual([lineOf(c, 'hsrp 10')])
      );
    });
    test('the last authentication line of a group wins, "no" forms included', () => {
      const f = (lines: string[]) => fails(NxosHsrpMd5, SVI(`  hsrp 10\n${lines.map((l) => `    ${l}\n`).join('')}`));
      expect(f(['authentication text example-pass', 'authentication md5 key-chain K'])).toEqual([]);
      expect(f(['authentication md5 key-chain K', 'authentication text example-pass'])).toHaveLength(1);
      expect(f(['authentication md5 key-chain K', 'no authentication md5 key-chain K'])).toHaveLength(1);
      expect(f(['no authentication md5 key-chain K', 'authentication md5 key-chain K'])).toEqual([]);
      expect(f(['authentication md5-foo K'])).toHaveLength(1);
    });
    test('only enabled interfaces are judged; a bare Vlan or Ethernet stanza is not', () => {
      const body = '  hsrp 10\n    ip 198.51.100.1\n';
      bothForms(SVI(body).replace('  no shutdown\n', ''), (c) => {
        expect(fails(NxosHsrpMd5, c)).toEqual([]);
        expect(shape(NxosHsrpMd5, c).map((r) => r.message)).toEqual(['This interface is not enabled: its HSRP groups are not judged.']);
      });
      bothForms(SVI(body).replace('  no shutdown\n', '  shutdown\n'), (c) => expect(fails(NxosHsrpMd5, c)).toEqual([]));
      bothForms(`feature hsrp\ninterface Ethernet1/5\n  no switchport\n  ip address 198.51.100.2/24\n${body}`, (c) => expect(fails(NxosHsrpMd5, c)).toEqual([]));
      bothForms(`feature hsrp\ninterface Ethernet1/5\n  no switchport\n  ip address 198.51.100.2/24\n${body}  no shutdown\n`, (c) => expect(fails(NxosHsrpMd5, c)).toHaveLength(1));
    });
    test('an interface with no group gets only a pass; the authentication of another interface is not borrowed', () => {
      bothForms('feature hsrp\ninterface Vlan11\n  ip address 198.51.100.9/24\n  no shutdown\n', (c) => {
        expect(fails(NxosHsrpMd5, c)).toEqual([]);
        expect(shape(NxosHsrpMd5, c).map((r) => r.message)).toEqual(['This interface has no HSRP group.']);
      });
      const config = `${SVI('  hsrp 10\n    authentication md5 key-chain K\n    ip 198.51.100.1\n')}interface Vlan20\n  ip address 192.0.2.2/24\n  hsrp 10\n    ip 192.0.2.1\n  no shutdown\n`;
      bothForms(config, (c) => {
        const second = c.split('\n').map((l) => l.trim()).lastIndexOf('hsrp 10');
        expect(failLines(NxosHsrpMd5, c)).toEqual([second]);
      });
    });
    test('never an absent finding: groups are judged as declared, in a fragment too', () => {
      const fragment = 'interface Vlan10\n  ip address 198.51.100.2/24\n  hsrp 10\n    ip 198.51.100.1\n  no shutdown\n';
      expect(results(NxosHsrpMd5, fragment).every((r) => r.absent === undefined)).toBe(true);
      expect(fails(NxosHsrpMd5, fragment)).toHaveLength(1);
      expect(fails(NxosHsrpMd5, `hostname leaf1\n${fragment}`)).toHaveLength(1);
    });
  });

  describe('CISCO-BGP-003, -004 and -005 on NX-OS', () => {
    const BGP = `router bgp 65001
  log-neighbor-changes
  template peer-session EBGP
    password 3 example-hash
  neighbor 198.51.100.2
    remote-as 65002
    address-family ipv4 unicast
      maximum-prefix 1000
  neighbor 198.51.100.6
    inherit peer-session EBGP
    remote-as 65003
    ttl-security hops 1
  vrf TENANT
    log-neighbor-changes
    neighbor 203.0.113.2
      remote-as 65004
`;
    const TTL = (ip: string) => `eBGP peer ${ip} has no TTL security (GTSM). Configure "ttl-security hops 1" under "neighbor ${ip}" or its "template peer".`;
    const MAXP = (ip: string) => `BGP peer ${ip} has no maximum-prefix limit. Configure "maximum-prefix <limit>" under the neighbor's address family or its "template peer-policy".`;
    const NX_LOG = 'BGP neighbor-change logging is not configured. Configure "log-neighbor-changes" under "router bgp".';
    test('the three rules run on IOS and NX-OS', () => {
      for (const rule of [CiscoBgpTtlSecurity, CiscoBgpMaxPrefix, CiscoBgpLogNeighborChanges]) expect(rule.vendor).toEqual(['cisco-ios', 'cisco-nxos']);
    });
    test('remediation names the NX-OS form', () => {
      expect(CiscoBgpTtlSecurity.metadata.remediation).toBe(
        'Configure "neighbor <ip> ttl-security hops <1-254>" for eBGP peers. On NX-OS, configure "ttl-security hops <1-254>" under "neighbor <ip>" or its "template peer".'
      );
      expect(CiscoBgpMaxPrefix.metadata.remediation).toBe(
        'Configure "neighbor <ip> maximum-prefix <limit> <threshold> restart <minutes>" to prevent route table exhaustion. On NX-OS, configure "maximum-prefix <limit>" under the neighbor\'s address family or its "template peer-policy".'
      );
      expect(CiscoBgpLogNeighborChanges.metadata.remediation).toBe(
        'Configure "bgp log-neighbor-changes" under BGP process, and keep the messages with "logging buffered" or "logging host <address>" at level 5 (notifications) or above. On NX-OS, configure "log-neighbor-changes" under "router bgp" and under each "vrf" that has neighbors, remove "log-neighbor-changes disable" from neighbors and their templates, verify that "show logging level bgp" reports 5 or above or configure "logging level bgp 5" explicitly, and keep the messages in the log file or a "logging server" at level 5 or above.'
      );
    });
    test('CISCO-BGP-003: the neighbours without ttl-security (own or by template) are the two warnings, at their neighbour lines', () => {
      expect(shape(CiscoBgpTtlSecurity, BGP).filter((r) => !r.passed)).toEqual([
        { passed: false, level: 'warning', message: TTL('198.51.100.2'), nodeId: 'neighbor 198.51.100.2', line: lineOf(BGP, 'neighbor 198.51.100.2'), absent: undefined },
        { passed: false, level: 'warning', message: TTL('203.0.113.2'), nodeId: 'neighbor 203.0.113.2', line: lineOf(BGP, 'neighbor 203.0.113.2'), absent: undefined },
      ]);
    });
    test('CISCO-BGP-004: the neighbours without maximum-prefix are the two warnings with the NX-OS wording', () => {
      expect(shape(CiscoBgpMaxPrefix, BGP).filter((r) => !r.passed)).toEqual([
        { passed: false, level: 'warning', message: MAXP('198.51.100.6'), nodeId: 'neighbor 198.51.100.6', line: lineOf(BGP, 'neighbor 198.51.100.6'), absent: undefined },
        { passed: false, level: 'warning', message: MAXP('203.0.113.2'), nodeId: 'neighbor 203.0.113.2', line: lineOf(BGP, 'neighbor 203.0.113.2'), absent: undefined },
      ]);
    });
    test('IOS wording is unchanged for neighbours written on one line', () => {
      const ios = 'router bgp 65001\n neighbor 198.51.100.2 remote-as 65002\n';
      const ttl = failures(CiscoBgpTtlSecurity, ios);
      expect(ttl.map((r) => r.message)).toEqual(['eBGP peer 198.51.100.2 has no TTL security (GTSM). Configure "neighbor 198.51.100.2 ttl-security hops 1".']);
      const max = failures(CiscoBgpMaxPrefix, ios);
      expect(max.map((r) => r.message)).toEqual(['BGP peer 198.51.100.2 has no maximum-prefix limit. Configure one to prevent route table exhaustion.']);
    });
    const withBgpLevel = (config: string): string => `${config.trimEnd()}\n!\nlogging level bgp 5\n`;

    test('CISCO-BGP-005: "log-neighbor-changes" under router bgp passes; without it one info with the NX-OS message', () => {
      expect(fails(CiscoBgpLogNeighborChanges, withBgpLevel(BGP))).toEqual([]);
      const pass = shape(CiscoBgpLogNeighborChanges, withBgpLevel(BGP));
      expect(pass).toEqual([
        { passed: true, level: 'info', message: 'BGP log-neighbor-changes is enabled, and the log file (on at level 5 by default) keeps the messages.', nodeId: 'log-neighbor-changes', line: 1, absent: undefined },
      ]);
      const without = BGP.replace('  log-neighbor-changes\n', '');
      expect(shape(CiscoBgpLogNeighborChanges, withBgpLevel(without))).toEqual([
        { passed: false, level: 'info', message: NX_LOG, nodeId: 'router bgp 65001', line: 0, absent: undefined },
      ]);
    });
    test('CISCO-BGP-005: the NX-OS form is recognised from "feature bgp", a neighbour section or a vrf section, and the last of "[no] log-neighbor-changes" wins', () => {
      for (const config of ['feature bgp\nrouter bgp 65001\n  router-id 192.0.2.1\n', 'router bgp 65001\n  neighbor 198.51.100.2\n    remote-as 65002\n']) {
        expect(fails(CiscoBgpLogNeighborChanges, config).map((r) => r.message)).toEqual([NX_LOG]);
      }
      expect(fails(CiscoBgpLogNeighborChanges, 'router bgp 65001\n  log-neighbor-changes\n  no log-neighbor-changes\n')).toHaveLength(1);
      expect(fails(CiscoBgpLogNeighborChanges, withBgpLevel('router bgp 65001\n  no log-neighbor-changes\n  log-neighbor-changes\n'))).toEqual([]);
      // the per-neighbour "disable" form and the per-address-family line are not the router setting
      expect(fails(CiscoBgpLogNeighborChanges, 'router bgp 65001\n  neighbor 198.51.100.2\n    remote-as 65002\n    address-family ipv4 unicast\n      log-neighbor-changes disable\n')).toHaveLength(1);
      expect(fails(CiscoBgpLogNeighborChanges, 'router bgp 65001\n  vrf TENANT\n    log-neighbor-changes\n')).toHaveLength(1);
    });
    describe('CISCO-BGP-005: NX-OS needs a BGP logging level and a destination that keep level 5', () => {
      const LOGGED = 'router bgp 65001\n  log-neighbor-changes\n';
      const one = (top: string) => shape(CiscoBgpLogNeighborChanges, `${top}${LOGGED}`);
      const NOT_KEPT = (why: string) =>
        `BGP neighbor changes are logged ("log-neighbor-changes"), but the configuration has no log file or syslog server line that keeps the messages (level 5): ${why}. Keep the log file at level 5 or above ("logging logfile messages 5") or configure "logging server <address>" with a level of at least 5.`;
      const NOT_LOGGED = (line: string, level: number) =>
        `"log-neighbor-changes" is configured, but "${line}" logs BGP messages up to level ${level} only, so the neighbor-change messages (level 5) are not logged. Set "logging level bgp 5" or higher.`;

      test.each([
        ['no logging logfile', 'no logging logfile\n', '"no logging logfile" turns the log file off, and no "logging server" is configured'],
        ['a log file below level 5', 'logging logfile messages 3\n', '"logging logfile" keeps messages up to level 3 only, and no "logging server" is configured'],
        [
          'no log file and a server below level 5',
          'no logging logfile\nlogging server 192.0.2.10 4 use-vrf management\n',
          '"no logging logfile" turns the log file off, and every "logging server" forwards messages up to level 4 only',
        ],
        ['no log file and a removed server', 'no logging logfile\nlogging server 192.0.2.10\nno logging server 192.0.2.10\n', '"no logging logfile" turns the log file off, and no "logging server" is configured'],
        ['no log file and no server address', 'no logging logfile\nlogging server ::\nlogging server dns-refresh-interval 60\n', '"no logging logfile" turns the log file off, and no "logging server" is configured'],
      ])('%s is an info at router bgp (it passed before)', (_case, top, why) => {
        expect(one(`logging level bgp 5\n${top}`)).toEqual([{ passed: false, level: 'info', message: NOT_KEPT(why), nodeId: 'router bgp 65001', line: lineOf(`logging level bgp 5\n${top}${LOGGED}`, 'router bgp 65001'), absent: undefined }]);
      });

      test.each([
        ['logging level bgp 3', 'logging level bgp 3\n', 'logging level bgp 3', 3],
        ['logging level all 2', 'logging level all 2\n', 'logging level all 2', 2],
        ['a BGP level 6 then an all level 4', 'logging level bgp 6\nlogging level all 4\n', 'logging level all 4', 4],
      ])('%s is an info: the messages are not logged (it passed before)', (_case, top, line, level) => {
        expect(one(top).map((r) => [r.passed, r.level, r.message])).toEqual([[false, 'info', NOT_LOGGED(line, level)]]);
      });

      test.each([
        ['no log file line (the default log file)', 'logging level bgp 5\n', 'the log file (on at level 5 by default) keeps'],
        ['a log file at level 6', 'logging level bgp 5\nlogging logfile messages 6\n', 'the log file keeps'],
        ['no log file and a server without a level', 'logging level bgp 5\nno logging logfile\nlogging server 192.0.2.10\n', 'a syslog server keeps'],
        ['no log file and a server at level 5', 'logging level bgp 5\nno logging logfile\nlogging server syslog.example.com 5 use-vrf management\n', 'a syslog server keeps'],
        ['a BGP level 5 after an all level 3', 'logging level all 3\nlogging level bgp 5\n', 'the log file (on at level 5 by default) keeps'],
        ['a log file and a server', 'logging level bgp 5\nlogging logfile messages 5\nlogging server 192.0.2.10 6\n', 'the log file and a syslog server keep'],
      ])('%s passes and says what keeps the messages', (_case, top, by) => {
        expect(one(top).map((r) => [r.passed, r.message])).toEqual([[true, `BGP log-neighbor-changes is enabled, and ${by} the messages.`]]);
      });
    });

    describe('CISCO-BGP-005: each VRF is judged on its own line, and a neighbour or its template can switch the logging off', () => {
      const VRF_NONE = (vrf: string, ids: string, routerOn: boolean) =>
        `BGP neighbor-change logging is not configured for VRF ${vrf}, so changes of its neighbors (${ids}) are not logged${
          routerOn ? '; the line under "router bgp" is not read as reaching VRF neighbors' : ''
        }. Configure "log-neighbor-changes" under "vrf ${vrf}" in "router bgp".`;
      const DISABLED = (id: string, where = '') => `BGP neighbor ${id}${where} has "log-neighbor-changes disable", so its state changes are not logged. Remove that line.`;
      const INHERITED = (id: string, template: string) =>
        `BGP neighbor ${id} inherits "log-neighbor-changes disable" from "${template}", so its state changes are not logged. Remove the line from the template, or configure "log-neighbor-changes" under "neighbor ${id}".`;
      const ROUTER = 'feature bgp\nrouter bgp 65001\n  log-neighbor-changes\n  neighbor 198.51.100.2\n    remote-as 65002\n';
      const withVrf = (body: string) => `${ROUTER}  vrf RED\n${body}    neighbor 203.0.113.2\n      remote-as 65004\n      address-family ipv4 unicast\n`;
      const found = (config: string) => fails(CiscoBgpLogNeighborChanges, withBgpLevel(config)).map((r) => [r.message, r.nodeId, r.loc?.startLine]);

      test('a VRF with neighbours and no line of its own is reported at its vrf line, by name (the router line passed it before)', () => {
        bothForms(withVrf(''), (c) => expect(found(c)).toEqual([[VRF_NONE('RED', '203.0.113.2', true), 'vrf RED', lineOf(c, 'vrf RED')]]));
        bothForms(withVrf('    no log-neighbor-changes\n'), (c) => expect(found(c).map(([m]) => m)).toEqual([VRF_NONE('RED', '203.0.113.2', true)]));
        bothForms(withVrf('    log-neighbor-changes\n'), (c) => expect(found(c)).toEqual([]));
        // neither level has the line: the router finding and the VRF finding
        const none = withVrf('').replace('  log-neighbor-changes\n', '');
        bothForms(none, (c) => expect(found(c).map(([m]) => m)).toEqual([NX_LOG, VRF_NONE('RED', '203.0.113.2', false)]));
      });

      test('a VRF with its own line and no router-level line is no longer a false alarm; the router level is still judged on its own neighbours', () => {
        const vrfOnly = 'feature bgp\nrouter bgp 65001\n  router-id 192.0.2.1\n  vrf RED\n    log-neighbor-changes\n    neighbor 203.0.113.2\n      remote-as 65004\n';
        bothForms(vrfOnly, (c) => expect(found(c)).toEqual([]));
        expect(shape(CiscoBgpLogNeighborChanges, withBgpLevel(vrfOnly))).toEqual([
          { passed: true, level: 'info', message: 'BGP log-neighbor-changes is enabled, and the log file (on at level 5 by default) keeps the messages.', nodeId: 'router bgp 65001', line: 1, absent: undefined },
        ]);
        // the destinations are judged for VRF-only logging too
        expect(found(`no logging logfile\n${vrfOnly}`)).toHaveLength(1);
        const routerNeighbour = vrfOnly.replace('  vrf RED\n', '  neighbor 198.51.100.2\n    remote-as 65002\n  vrf RED\n');
        bothForms(routerNeighbour, (c) => expect(found(c)).toEqual([[NX_LOG, 'router bgp 65001', 1]]));
        // a VRF without neighbours needs no line; each VRF is judged apart
        const three = `${vrfOnly}  vrf BLUE\n    neighbor 203.0.113.6\n      remote-as 65005\n    neighbor 203.0.113.10\n      remote-as 65005\n  vrf GREEN\n    router-id 192.0.2.9\n`;
        bothForms(three, (c) => expect(found(c)).toEqual([[VRF_NONE('BLUE', '203.0.113.6, 203.0.113.10', false), 'vrf BLUE', lineOf(c, 'vrf BLUE')]]));
        // without any neighbour the router line is what is judged, as before
        expect(found('feature bgp\nrouter bgp 65001\n  vrf RED\n    log-neighbor-changes\n').map(([m]) => m)).toEqual([NX_LOG]);
      });

      test('more than three neighbours: three are named and the rest counted', () => {
        const many = [2, 6, 10, 14, 18].map((n) => `    neighbor 203.0.113.${n}\n      remote-as 65004\n`).join('');
        expect(found(`${ROUTER}  vrf RED\n${many}`).map(([m]) => m)).toEqual([VRF_NONE('RED', '203.0.113.2, 203.0.113.6, 203.0.113.10 and 2 more', true)]);
      });

      test('a neighbour with its own "log-neighbor-changes" is logged without the VRF line', () => {
        const own = `${ROUTER}  vrf RED\n    neighbor 203.0.113.2\n      remote-as 65004\n      log-neighbor-changes\n      address-family ipv4 unicast\n`;
        bothForms(own, (c) => expect(found(c)).toEqual([]));
        bothForms(own.replace('      log-neighbor-changes\n', '      log-neighbor-changes\n      no log-neighbor-changes\n'), (c) => expect(found(c)).toHaveLength(1));
      });

      test('"log-neighbor-changes disable" on a neighbour is reported at the neighbour, by name (it passed before)', () => {
        const neighbour = (lines: string) => `${ROUTER}  neighbor 198.51.100.6\n    remote-as 65003\n${lines}    address-family ipv4 unicast\n`;
        bothForms(neighbour('    log-neighbor-changes disable\n'), (c) =>
          expect(found(c)).toEqual([[DISABLED('198.51.100.6'), 'neighbor 198.51.100.6', lineOf(c, 'neighbor 198.51.100.6')]])
        );
        // under the neighbour's address family, and the 10.6(x) guide's "disable log-neighbor-changes" form
        for (const line of ['      log-neighbor-changes disable\n', '      disable log-neighbor-changes\n']) {
          expect(found(`${neighbour('')}${line}`).map(([m]) => m)).toEqual([DISABLED('198.51.100.6')]);
        }
        // in a VRF the finding names the VRF
        const inVrf = withVrf('    log-neighbor-changes\n').replace('      remote-as 65004\n', '      remote-as 65004\n      log-neighbor-changes disable\n');
        bothForms(inVrf, (c) => expect(found(c).map(([m, id]) => [m, id])).toEqual([[DISABLED('203.0.113.2', ' in VRF RED'), 'neighbor 203.0.113.2']]));
        // the last line wins; "no" and "default" return to the router line
        for (const later of ['log-neighbor-changes', 'no log-neighbor-changes disable', 'default log-neighbor-changes']) {
          expect(found(neighbour(`    log-neighbor-changes disable\n    ${later}\n`))).toEqual([]);
        }
        expect(found(neighbour('    log-neighbor-changes\n    log-neighbor-changes disable\n'))).toHaveLength(1);
      });

      test('"log-neighbor-changes disable" in an inherited template is reported, naming the neighbour and the template', () => {
        const T = `${ROUTER}  template peer-session QUIET\n    log-neighbor-changes disable\n  template peer EDGE\n    inherit peer-session QUIET\n    remote-as 65002\n  neighbor 198.51.100.6\n    inherit peer EDGE\n    address-family ipv4 unicast\n  neighbor 198.51.100.10\n    inherit peer-session QUIET\n    remote-as 65003\n`;
        bothForms(T, (c) =>
          expect(found(c)).toEqual([
            [INHERITED('198.51.100.6', 'template peer-session QUIET'), 'neighbor 198.51.100.6', lineOf(c, 'neighbor 198.51.100.6')],
            [INHERITED('198.51.100.10', 'template peer-session QUIET'), 'neighbor 198.51.100.10', lineOf(c, 'neighbor 198.51.100.10')],
          ])
        );
        // a "template peer" line of its own is named, and it overrides the session template it inherits
        expect(found(T.replace('    inherit peer-session QUIET\n    remote-as 65002\n', '    inherit peer-session QUIET\n    log-neighbor-changes disable\n')).map(([m]) => m)).toEqual([
          INHERITED('198.51.100.6', 'template peer EDGE'),
          INHERITED('198.51.100.10', 'template peer-session QUIET'),
        ]);
        expect(found(T.replace('    inherit peer-session QUIET\n    remote-as 65002\n', '    inherit peer-session QUIET\n    log-neighbor-changes\n')).map(([m]) => m)).toEqual([
          INHERITED('198.51.100.10', 'template peer-session QUIET'),
        ]);
        // the neighbour's own line overrides its templates
        expect(found(T.replace('    inherit peer EDGE\n', '    inherit peer EDGE\n    log-neighbor-changes\n')).map(([m]) => m)).toEqual([
          INHERITED('198.51.100.10', 'template peer-session QUIET'),
        ]);
        // a template nobody inherits, or a missing one, gives nothing; a cycle ends
        expect(found(`${ROUTER}  template peer-session QUIET\n    log-neighbor-changes disable\n`)).toEqual([]);
        expect(found(`${ROUTER}  neighbor 198.51.100.6\n    inherit peer NO-SUCH\n    remote-as 65003\n`)).toEqual([]);
        const cycle = `${ROUTER}  template peer-session A\n    inherit peer-session B\n  template peer-session B\n    inherit peer-session A\n  neighbor 198.51.100.6\n    inherit peer-session A\n    remote-as 65003\n`;
        expect(found(cycle)).toEqual([]);
      });

      test('sections with the same VRF or template name are one VRF or one template (a later section hid an earlier one)', () => {
        const tpl = `${ROUTER}  template peer-session S1\n    log-neighbor-changes disable\n  template peer-session S1\n    timers 10 30\n  neighbor 198.51.100.6\n    inherit peer-session S1\n    remote-as 65003\n`;
        bothForms(tpl, (c) => expect(found(c).map(([m]) => m)).toEqual([INHERITED('198.51.100.6', 'template peer-session S1')]));
        // a later line in a later section still wins
        expect(found(`${tpl.replace('    timers 10 30\n', '    log-neighbor-changes\n')}`)).toEqual([]);
        const vrf = `${ROUTER}  vrf RED\n    neighbor 203.0.113.2\n      remote-as 65004\n  vrf RED\n    log-neighbor-changes\n`;
        bothForms(vrf, (c) => expect(found(c)).toEqual([]));
        // reported once, at the first section, when neither has the line
        const none = vrf.replace('  vrf RED\n    log-neighbor-changes\n', '  vrf RED\n    neighbor 203.0.113.6\n      remote-as 65005\n');
        bothForms(none, (c) => expect(found(c)).toEqual([[VRF_NONE('RED', '203.0.113.2, 203.0.113.6', true), 'vrf RED', lineOf(c, 'vrf RED')]]));
      });

      test('unindented text: a "log-neighbor-changes" after an address family is read as the router\'s or the VRF\'s (it was read as the address family\'s)', () => {
        const flat = 'router bgp 65000\naddress-family ipv4 unicast\nnetwork 192.0.2.0/24\nlog-neighbor-changes\nneighbor 198.51.100.2\n';
        expect(found(flat)).toEqual([]);
        bothForms('router bgp 65000\n  address-family ipv4 unicast\n    network 192.0.2.0/24\n  log-neighbor-changes\n  neighbor 198.51.100.2\n    remote-as 65001\n', (c) =>
          expect(found(c)).toEqual([])
        );
        const inVrf = `${ROUTER}  vrf RED\n    address-family ipv4 unicast\n    log-neighbor-changes\n    neighbor 203.0.113.2\n      remote-as 65004\n`;
        bothForms(inVrf, (c) => expect(found(c)).toEqual([]));
        // indented text keeps its structure: a line indented under the address family is not the router's
        expect(found('router bgp 65000\n  address-family ipv4 unicast\n    log-neighbor-changes\n  neighbor 198.51.100.2\n    remote-as 65001\n').map(([m]) => m)).toEqual([NX_LOG]);
      });

      test('an omitted or reset BGP facility level requires verification on the switch', () => {
        const cfg = 'feature bgp\nrouter bgp 65001\n  log-neighbor-changes\n  neighbor 198.51.100.2\n    remote-as 65002\n';
        for (const config of [cfg, `logging level bgp 5\nno logging level bgp 5\n${cfg}`]) {
          expect(fails(CiscoBgpLogNeighborChanges, config)).toMatchObject([
            { passed: false, level: 'info', message: expect.stringContaining('show logging level bgp'), nodeId: 'router bgp 65001' },
          ]);
        }
        expect(fails(CiscoBgpLogNeighborChanges, `logging level bgp 4\n${cfg}`)[0]?.message).toContain('not logged');
        expect(fails(CiscoBgpLogNeighborChanges, `logging level bgp 5\n${cfg}`)).toEqual([]);
      });

      test('repeated sections of the same BGP process merge the VRF and neighbor settings', () => {
        const start = 'router bgp 65001\n  vrf RED\n    log-neighbor-changes\n    neighbor 203.0.113.2\n      log-neighbor-changes disable\n';
        const end = '!\nrouter bgp 65001\n  vrf RED\n    neighbor 203.0.113.2\n      remote-as 65004\n      log-neighbor-changes\n';
        bothForms(start + end, (c) => expect(found(c)).toEqual([]));
        bothForms(start + end.replace('      log-neighbor-changes\n', ''), (c) =>
          expect(found(c).map(([m]) => m)).toEqual([DISABLED('203.0.113.2', ' in VRF RED')])
        );
        const different = start.replace('    log-neighbor-changes\n', '') + end.replace('65001', '65002');
        expect(found(different)).toHaveLength(1);
        expect(found(different)[0]?.[0]).toContain('VRF RED');
      });

      test('without a line for the context, a disabled neighbour is covered by the context finding alone', () => {
        const cfg = 'feature bgp\nrouter bgp 65001\n  neighbor 198.51.100.6\n    remote-as 65003\n    log-neighbor-changes disable\n';
        bothForms(cfg, (c) => expect(found(c).map(([m]) => m)).toEqual([NX_LOG]));
      });
    });

    test('flat text: the same findings', () => {
      const flat = flatten(BGP);
      expect(fails(CiscoBgpTtlSecurity, flat).map((r) => r.message)).toEqual([TTL('198.51.100.2'), TTL('203.0.113.2')]);
      expect(fails(CiscoBgpMaxPrefix, flat).map((r) => r.message)).toEqual([MAXP('198.51.100.6'), MAXP('203.0.113.2')]);
      expect(fails(CiscoBgpLogNeighborChanges, withBgpLevel(flat))).toEqual([]);
      expect(fails(CiscoBgpLogNeighborChanges, withBgpLevel(flat.replace('log-neighbor-changes\n', '')))).toHaveLength(1);
    });
    test('prefix peers (dynamic neighbours) are judged like any neighbour, by their own or inherited settings', () => {
      const cfg = (peer: string) => `router bgp 65001\n  log-neighbor-changes\n${peer}`;
      const prefix = cfg('  neighbor 192.0.2.0/24\n    remote-as 65010\n');
      expect(shape(CiscoBgpTtlSecurity, prefix).filter((r) => !r.passed).map((r) => [r.message, r.nodeId, r.line])).toEqual([[TTL('192.0.2.0/24'), 'neighbor 192.0.2.0/24', 2]]);
      expect(shape(CiscoBgpMaxPrefix, prefix).filter((r) => !r.passed).map((r) => [r.message, r.nodeId, r.line])).toEqual([[MAXP('192.0.2.0/24'), 'neighbor 192.0.2.0/24', 2]]);
      // an IPv6 prefix and a dynamic AS list (route-map) are neighbours too
      expect(fails(CiscoBgpTtlSecurity, cfg('  neighbor 2001:db8::/32\n    remote-as 65010\n')).map((r) => r.nodeId)).toEqual(['neighbor 2001:db8::/32']);
      expect(fails(CiscoBgpMaxPrefix, cfg('  neighbor 192.0.2.0/24 remote-as route-map PEERS\n')).map((r) => r.nodeId)).toEqual(['neighbor 192.0.2.0/24 remote-as route-map PEERS']);
      expect(fails(CiscoBgpTtlSecurity, cfg('  neighbor 192.0.2.0/24\n    remote-as route-map PEERS\n')).map((r) => r.nodeId)).toEqual(['neighbor 192.0.2.0/24']);
      // the settings of a prefix peer pass it
      const ok = cfg('  neighbor 192.0.2.0/24\n    remote-as 65010\n    ttl-security hops 1\n    address-family ipv4 unicast\n      maximum-prefix 100\n');
      expect(fails(CiscoBgpTtlSecurity, ok)).toEqual([]);
      expect(fails(CiscoBgpMaxPrefix, ok)).toEqual([]);
      // a prefix peer in the same AS is iBGP: not asked for GTSM, but for a limit
      const ibgp = cfg('  neighbor 192.0.2.0/24\n    remote-as 65001\n');
      expect(fails(CiscoBgpTtlSecurity, ibgp)).toEqual([]);
      expect(fails(CiscoBgpMaxPrefix, ibgp)).toHaveLength(1);
      // a prefix peer with a dynamic AS list ignores ebgp-multihop (BGP configuration guide), so it is still asked for GTSM
      const multihop = cfg('  neighbor 192.0.2.0/24\n    remote-as route-map PEERS\n    ebgp-multihop 5\n');
      expect(fails(CiscoBgpTtlSecurity, multihop)).toHaveLength(1);
      // an individual eBGP neighbour with ebgp-multihop is not asked for GTSM
      expect(fails(CiscoBgpTtlSecurity, cfg('  neighbor 198.51.100.2\n    remote-as 65002\n    ebgp-multihop 5\n'))).toEqual([]);
      expect(fails(CiscoBgpTtlSecurity, cfg('  neighbor 192.0.2.0/24\n    remote-as 65010\n    ebgp-multihop 5\n'))).toEqual([]);
    });
    test('templates: "template peer" ttl-security, "template peer-policy" maximum-prefix and nested "inherit" are read; an unused or missing template gives nothing', () => {
      const cfg = `router bgp 65001
  log-neighbor-changes
  template peer EDGE
    ttl-security hops 1
    remote-as 65002
  template peer-policy LIMITS
    maximum-prefix 500
  template peer-policy OUTER
    inherit peer-policy LIMITS 10
  neighbor 198.51.100.2
    inherit peer EDGE
    address-family ipv4 unicast
      inherit peer-policy OUTER 10
  neighbor 198.51.100.6
    remote-as 65003
    inherit peer-session NO-SUCH
`;
      expect(fails(CiscoBgpTtlSecurity, cfg).map((r) => r.nodeId)).toEqual(['neighbor 198.51.100.6']);
      expect(fails(CiscoBgpMaxPrefix, cfg).map((r) => r.nodeId)).toEqual(['neighbor 198.51.100.6']);
      // a template that is not inherited is not a neighbour: nothing is reported for it
      const unused = 'router bgp 65001\n  log-neighbor-changes\n  template peer EDGE\n    remote-as 65002\n';
      expect(fails(CiscoBgpTtlSecurity, unused)).toEqual([]);
      expect(fails(CiscoBgpMaxPrefix, unused)).toEqual([]);
      // names are exact: a template with another name does not serve the neighbour
      expect(fails(CiscoBgpMaxPrefix, cfg.replace('inherit peer-policy OUTER 10', 'inherit peer-policy OTHER 10')).map((r) => r.nodeId)).toEqual([
        'neighbor 198.51.100.2',
        'neighbor 198.51.100.6',
      ]);
    });
    test('one neighbour among good ones, in a VRF, is reported alone at its line', () => {
      const cfg = `router bgp 65001
  log-neighbor-changes
  neighbor 198.51.100.2
    remote-as 65002
    ttl-security hops 1
  vrf TENANT
    neighbor 203.0.113.2
      remote-as 65004
    neighbor 203.0.113.6
      remote-as 65005
      ttl-security hops 1
`;
      expect(failLines(CiscoBgpTtlSecurity, cfg)).toEqual([lineOf(cfg, 'neighbor 203.0.113.2')]);
    });
    test('no message or node id carries a BGP password', () => {
      const cfg = 'router bgp 65001\n  neighbor 198.51.100.2\n    remote-as 65002\n    password 3 example-hash\n    address-family ipv4 unicast\n';
      for (const rule of [CiscoBgpTtlSecurity, CiscoBgpMaxPrefix, CiscoBgpLogNeighborChanges]) {
        bothForms(cfg, (c) => expect(JSON.stringify(results(rule, c))).not.toContain('example-hash'));
      }
    });
    test('a configuration without neighbours gets only passes (nothing is reported as absent)', () => {
      for (const rule of [CiscoBgpTtlSecurity, CiscoBgpMaxPrefix]) {
        expect(fails(rule, 'router bgp 65001\n  router-id 192.0.2.1\n')).toEqual([]);
      }
    });
  });

  describe('VRF neighbours, peer templates, mixed first-hop groups and OSPF edge cases', () => {
    const BGP_VRF = `router bgp 65001
  log-neighbor-changes
  template peer-policy PP
    maximum-prefix 20
  vrf A
    neighbor 203.0.113.6
      remote-as 65004
      address-family ipv4 unicast
        maximum-prefix 10
    neighbor 203.0.113.10
      remote-as 65009
      address-family ipv4 unicast
        inherit peer-policy PP 10
    neighbor 203.0.113.14
      remote-as 65010
      address-family ipv4 unicast
`;
    test('CISCO-BGP-004: a VRF neighbour with maximum-prefix, own or by peer-policy, in its address family passes; only the one without is reported', () => {
      bothForms(BGP_VRF, (c) => {
        expect(fails(CiscoBgpMaxPrefix, c).map((r) => r.nodeId)).toEqual(['neighbor 203.0.113.14']);
        expect(failLines(CiscoBgpMaxPrefix, c)).toEqual([lineOf(c, 'neighbor 203.0.113.14')]);
      });
    });
    test('CISCO-BGP-003: later neighbours of the VRF are all judged (they stay in the VRF)', () => {
      bothForms(BGP_VRF, (c) => expect(fails(CiscoBgpTtlSecurity, c).map((r) => r.nodeId)).toEqual(['neighbor 203.0.113.6', 'neighbor 203.0.113.10', 'neighbor 203.0.113.14']));
    });
    test('CISCO-BGP-004: unindented peer-policy and peer-session templates are read like indented ones', () => {
      const cfg = `router bgp 65001
  template peer-session SESS
    remote-as 65002
  template peer-policy PP
    maximum-prefix 1000
  neighbor 198.51.100.2
    inherit peer-session SESS
    address-family ipv4 unicast
      inherit peer-policy PP 10
  neighbor 198.51.100.6
    remote-as 65003
`;
      bothForms(cfg, (c) => expect(fails(CiscoBgpMaxPrefix, c).map((r) => r.nodeId)).toEqual(['neighbor 198.51.100.6']));
    });
    test('CISCO-BGP-004: a neighbour address-family "route-map <name> in" line neither hides maximum-prefix nor swallows the next neighbour', () => {
      const cfg = `router bgp 65001
  neighbor 198.51.100.2
    remote-as 65002
    address-family ipv4 unicast
      route-map IN in
      route-map OUT out
      maximum-prefix 100
  neighbor 198.51.100.6
    remote-as 65003
`;
      bothForms(cfg, (c) => expect(fails(CiscoBgpMaxPrefix, c).map((r) => r.nodeId)).toEqual(['neighbor 198.51.100.6']));
    });

    test('NXOS-FHRP-001: an HSRP group stops at a following VRRP group, in unindented text (both orders)', () => {
      const hsrpThenVrrp = 'interface Vlan10\n  ip address 198.51.100.2/24\n  hsrp 1\n    authentication md5 key-chain HK\n  vrrp 2\n    authentication text example-v\n  no shutdown\n';
      bothForms(hsrpThenVrrp, (c) => {
        expect(fails(NxosHsrpMd5, c)).toEqual([]);
        expect(results(NxosHsrpMd5, c)).toHaveLength(1);
      });
      for (const header of ['vrrp 2', 'vrrpv3 2']) {
        const vrrpAuth = `interface Vlan10\n  ip address 198.51.100.2/24\n  hsrp 1\n    ip 198.51.100.1\n  ${header}\n    authentication md5 key-chain VK\n  no shutdown\n`;
        bothForms(vrrpAuth, (c) => expect(fails(NxosHsrpMd5, c).map((r) => r.nodeId)).toEqual(['hsrp 1']));
      }
    });
    test('NXOS-FHRP-001: the remediation says MD5 needs HSRP version 2', () => {
      expect(NxosHsrpMd5.metadata.remediation).toContain('"hsrp version 2"');
      expect(NxosHsrpMd5.metadata.remediation).toContain('reinitializes');
    });

    test('NXOS-OSPF-001: the last "vrf member" line decides the interface VRF', () => {
      const cfg = `${OSPF_HEAD}  vrf RED\n    area 0.0.0.0 authentication message-digest\n`;
      bothForms(`${cfg}${ospfPort(ind('vrf member BLUE', 'vrf member RED'))}`, (c) => expect(fails(NxosOspfAuthentication, c)).toEqual([]));
      bothForms(`${cfg}${ospfPort(ind('vrf member RED', 'vrf member BLUE'))}`, (c) => expect(fails(NxosOspfAuthentication, c)).toHaveLength(1));
    });
    test('NXOS-OSPF-001: key-chain after null clears null; removing the key chain then leaves the area authentication in force', () => {
      const f = (lines: string[]) => fails(NxosOspfAuthentication, `${OSPF_HEAD}${AREA_MD}${ospfPort(ind(...lines))}`).length;
      expect(f(['ip ospf authentication null', 'ip ospf authentication key-chain K', 'no ip ospf authentication key-chain K'])).toBe(0);
      expect(f(['ip ospf authentication null'])).toBe(1);
    });
    test('NXOS-OSPF-001: "default ip ospf passive-interface" is not passive', () => {
      bothForms(`${OSPF_HEAD}${ospfPort(ind('ip ospf passive-interface', 'default ip ospf passive-interface'))}`, (c) => expect(fails(NxosOspfAuthentication, c)).toHaveLength(1));
    });
    test('NXOS-OSPF-001: "ip router ospfv3" is not an OSPFv2 instance', () => {
      const cfg = ospfPort().replace('ip router ospf 1 area 0.0.0.0', 'ip router ospfv3 1 area 0.0.0.0');
      bothForms(`${OSPF_HEAD}${cfg}`, (c) => {
        expect(fails(NxosOspfAuthentication, c)).toEqual([]);
        expect(shape(NxosOspfAuthentication, c)[0]?.message).toContain('not in an OSPFv2 instance');
      });
    });

    test('CISCO-BGP-003: ebgp-multihop exempts an individual neighbour even with "remote-as route-map" (only prefix peers lose the exemption)', () => {
      const cfg = 'router bgp 65001\n  neighbor 198.51.100.2\n    remote-as route-map PEERS\n    ebgp-multihop 5\n';
      expect(fails(CiscoBgpTtlSecurity, cfg)).toEqual([]);
    });
    test('CISCO-BGP-005: a "template peer" section marks the text as NX-OS; "log-neighbor-changes disable" under the router is not the setting', () => {
      const tpl = 'router bgp 65001\n  template peer P\n    remote-as 65002\n';
      expect(fails(CiscoBgpLogNeighborChanges, tpl).map((r) => r.message)).toEqual(['BGP neighbor-change logging is not configured. Configure "log-neighbor-changes" under "router bgp".']);
      expect(fails(CiscoBgpLogNeighborChanges, 'router bgp 65001\n  log-neighbor-changes disable\n')).toHaveLength(1);
    });
  });
});

describe('the last line wins over a later no form', () => {
  /** A whole configuration with an indented interface before the global lines, as written and flattened. */
  const config = (...lines: string[]): string => `${HOST}interface Ethernet1/1\n  description uplink\n  no shutdown\n${lines.map((l) => `${l}\n`).join('')}`;
  const flatten = (text: string): string => text.replace(/^[ \t]+/gm, '');
  const outcome = (rule: IRule, text: string) =>
    failures(rule, text, CiscoNXOSSchema).map((r) => ({ level: String(r.level), nodeId: r.nodeId, absent: r.absent === true }));

  const LOGIN = 'aaa authentication login default group TACACS';
  const cases: Array<{ rule: IRule; lines: string[]; undo: string[]; before: number; after: Array<{ level: string; nodeId: string; absent: boolean }> }> = [
    { rule: NxosSshKeyStrength, lines: ['ssh key rsa 1024'], undo: ['no ssh key rsa', 'ssh key ecdsa 256'], before: 1, after: [] },
    { rule: NxosSshAlgorithms, lines: ['ssh ciphers all'], undo: ['no ssh ciphers all'], before: 1, after: [] },
    { rule: NxosSshLoginAttempts, lines: ['ssh login-attempts 5'], undo: ['no ssh login-attempts 5'], before: 1, after: [] },
    {
      rule: NxosLoginBlockFor,
      lines: ['system login block-for 120 attempts 3 within 60'],
      undo: ['no system login block-for 120 attempts 3 within 60'],
      before: 0,
      after: [{ level: 'warning', nodeId: 'hostname leaf1', absent: true }],
    },
    {
      rule: NxosBannerRequired,
      lines: ['banner motd #Authorised access only.#'],
      undo: ['no banner motd'],
      before: 0,
      after: [{ level: 'info', nodeId: 'hostname leaf1', absent: true }],
    },
    { rule: NxosNxapiHttp, lines: ['nxapi http port 80'], undo: ['no nxapi http'], before: 1, after: [] },
    { rule: NxosNxapiTls, lines: ['nxapi ssl ciphers weak'], undo: ['no nxapi ssl ciphers weak'], before: 1, after: [] },
    { rule: NxosPasswordMinLength, lines: ['userpassphrase min-length 4 max-length 80'], undo: ['no userpassphrase min-length'], before: 1, after: [] },
    {
      rule: NxosRemoteAaaLogin,
      lines: [LOGIN],
      undo: [`no ${LOGIN}`],
      before: 0,
      after: [{ level: 'warning', nodeId: 'hostname leaf1', absent: true }],
    },
    { rule: NxosAaaNoneMethod, lines: [`${LOGIN} none`], undo: [LOGIN], before: 1, after: [] },
    {
      rule: NxosAaaAccounting,
      lines: [LOGIN, 'aaa accounting default group TACACS'],
      undo: ['no aaa accounting default group TACACS'],
      before: 0,
      after: [{ level: 'warning', nodeId: LOGIN, absent: true }],
    },
    {
      rule: NxosAaaServerKey,
      lines: ['tacacs-server key 7 "example-key"', 'tacacs-server host 192.0.2.10'],
      undo: ['no tacacs-server key 7 "example-key"'],
      before: 0,
      after: [{ level: 'error', nodeId: 'tacacs-server host 192.0.2.10', absent: false }],
    },
    { rule: NxosAaaServerKey, lines: ['tacacs-server host 192.0.2.10'], undo: ['no tacacs-server host 192.0.2.10'], before: 1, after: [] },
    {
      rule: NxosLoginFailureLog,
      lines: ['login on-failure log'],
      undo: ['no login on-failure log'],
      before: 0,
      after: [{ level: 'info', nodeId: 'hostname leaf1', absent: true }],
    },
    {
      rule: NxosSyslogServer,
      lines: ['logging server 192.0.2.20 6 use-vrf management'],
      undo: ['no logging server 192.0.2.20 6 use-vrf management'],
      before: 0,
      after: [{ level: 'warning', nodeId: 'hostname leaf1', absent: true }],
    },
    {
      rule: NxosNtpServers,
      lines: ['ntp server 192.0.2.1 use-vrf management', 'ntp server 192.0.2.2 use-vrf management'],
      undo: ['no ntp server 192.0.2.2 use-vrf management'],
      before: 0,
      after: [{ level: 'info', nodeId: 'ntp server 192.0.2.1 use-vrf management', absent: false }],
    },
    {
      rule: NxosNtpServerKeys,
      lines: ['ntp authenticate', 'ntp authentication-key 1 md5 example-key 7', 'ntp trusted-key 1', 'ntp server 192.0.2.1', 'ntp server 192.0.2.2 key 1'],
      undo: ['no ntp server 192.0.2.1'],
      before: 1,
      after: [],
    },
    { rule: NxosSnmpUserPriv, lines: ['snmp-server user u1 network-operator'], undo: ['no snmp-server user u1'], before: 1, after: [] },
    { rule: NxosSnmpCommunityAcl, lines: ['snmp-server community example-comm group network-operator'], undo: ['no snmp-server community example-comm'], before: 1, after: [] },
    {
      rule: NxosSnmpCommunityAcl,
      lines: ['snmp-server community example-comm group network-operator', 'snmp-server community example-comm use-ipv4acl SNMP-ACL'],
      undo: ['no snmp-server community example-comm use-ipv4acl SNMP-ACL'],
      before: 0,
      after: [{ level: 'warning', nodeId: 'snmp-server community ****', absent: false }],
    },
    {
      rule: NxosLogTimestamps,
      lines: ['logging timestamp milliseconds'],
      undo: ['no logging timestamp'],
      before: 0,
      after: [{ level: 'info', nodeId: 'hostname leaf1', absent: true }],
    },
    {
      rule: NxosAaaCommandAuthorization,
      lines: ['aaa authentication login default group tacacs+', 'aaa authorization commands default group tacacs+ local'],
      undo: ['no aaa authorization commands default group tacacs+ local'],
      before: 0,
      after: [{ level: 'info', nodeId: 'aaa authentication login default group tacacs+', absent: true }],
    },
    {
      rule: NxosSnmpEnforcePriv,
      lines: ['snmp-server user u1 network-operator auth sha example-auth priv aes-128 example-priv', 'snmp-server user u1 enforcePriv'],
      undo: ['no snmp-server user u1 enforcePriv'],
      before: 0,
      after: [{ level: 'info', nodeId: 'snmp-server user u1 network-operator auth sha ****', absent: true }],
    },
    {
      rule: NxosCopp,
      lines: ['copp profile strict'],
      undo: ['no copp profile strict'],
      before: 0,
      after: [{ level: 'warning', nodeId: 'hostname leaf1', absent: true }],
    },
  ];

  for (const { rule, lines, undo, before, after } of cases) {
    test(`${rule.id}: "${lines.at(-1)}" then "${undo[0]}"`, () => {
      for (const form of [(t: string) => t, flatten]) {
        expect(failures(rule, form(config(...lines)), CiscoNXOSSchema)).toHaveLength(before);
        expect(outcome(rule, form(config(...lines, ...undo)))).toEqual(after);
      }
    });
  }
});

describe('the last line of a setting wins, `no` forms included (indented and flat)', () => {
  const flatten = (config: string): string => config.replace(/^[ \t]+/gm, '');
  const withInterface = (config: string): string => `interface Ethernet1/1\n  no shutdown\n${config}`;
  const forms = (config: string): string[] => [withInterface(config), flatten(withInterface(config))];
  const HEAD = 'hostname leaf1\n';

  test('NXOS-NTP-003: a later no ntp trusted-key or no ntp authentication-key removes the key', () => {
    const keyed = `${HEAD}ntp authenticate\nntp authentication-key 42 md5 example-key\nntp trusted-key 42\nntp server 192.0.2.30 key 42\n`;
    for (const [config, expected] of [
      [keyed, 0],
      [`${keyed}no ntp trusted-key 42\n`, 1],
      [`${keyed}no ntp authentication-key 42\n`, 1],
      [`${keyed}no ntp trusted-key 42\nntp trusted-key 42\n`, 0],
      [`${keyed}no ntp authentication-key 42\nntp authentication-key 42 md5 example-key\n`, 0],
    ] as const) {
      for (const form of forms(config)) expect(failures(NxosNtpServerKeys, form, CiscoNXOSSchema)).toHaveLength(expected);
    }
  });

  test('NXOS-SNMP-002: no finding once the only community or user is removed', () => {
    const community = 'snmp-server community example-ro group network-operator\n';
    const user = 'snmp-server user monitor network-operator auth sha example-auth priv example-priv\n';
    for (const [config, expected] of [
      [`${HEAD}${community}`, 1],
      [`${HEAD}${community}no snmp-server community example-ro\n`, 0],
      [`${HEAD}${user}`, 1],
      [`${HEAD}${user}no snmp-server user monitor\n`, 0],
      [`${HEAD}${community}no snmp-server community example-ro\n${user}`, 1],
    ] as const) {
      for (const form of forms(config)) {
        expect(failures(NxosSnmpEnforcePriv, form, CiscoNXOSSchema)).toHaveLength(expected);
        if (expected === 0) expect(results(NxosSnmpEnforcePriv, form)).toEqual([]);
      }
    }
  });

  test('NXOS-MGMT-001: feature ssh after no feature ssh turns SSH back on', () => {
    for (const [config, expected] of [
      [`${HEAD}no feature ssh\n`, 0],
      [`${HEAD}no feature ssh\nfeature ssh\n`, 1],
      [`${HEAD}feature ssh\nno feature ssh\n`, 0],
    ] as const) {
      for (const form of forms(config)) expect(failures(NxosSshKeyStrength, form, CiscoNXOSSchema)).toHaveLength(expected);
    }
  });
});

describe('NET-SEC-001 node id of a line password that equals a policy phrase', () => {
  test('is masked under a line section, indented and flat', () => {
    for (const word of ['secure-mode', 'Strength-Check', 'PROMPT USERNAME']) {
      const nx = failures(CiscoNoPlaintextPasswords, `hostname leaf1\nline vty\n  password ${word}\n`, CiscoNXOSSchema);
      expect(nx.map((r) => r.nodeId)).toEqual(['password ****']);
      for (const config of [`hostname r1\nline vty 0 4\n password ${word}\n login\n`, `hostname r1\nline vty 0 4\npassword ${word}\nlogin\n`]) {
        expect(failures(CiscoNoPlaintextPasswords, config).map((r) => r.nodeId)).toEqual(['password ****']);
      }
    }
  });
});
