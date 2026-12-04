import { describe, expect, test } from 'bun:test';
import { CiscoNXOSSchema, RuleEngine, SchemaAwareParser } from '@sentriflow/core';
import type { ConfigNode, IRule } from '@sentriflow/core';
import { CiscoNoPlaintextPasswords, NxosSecretStorage } from '../src/cisco/ios-rules';
import {
  NxosConsoleExecTimeout,
  NxosLoginBlockFor,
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
