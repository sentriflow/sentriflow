// packages/core/test/secret-mask.test.ts
//
// Engine-wide secret masking: every result of every rule has its
// message and nodeId masked before it leaves the engine, fail closed.

import { describe, expect, test } from 'bun:test';
import { lexLine } from '../src';
import {
  RuleEngine,
  SchemaAwareParser,
  SECRET_MASK,
  getVendor,
  maskSecretParams,
  maskSecretText,
  maskSecretWords,
  applySuppressions,
  parseInlineDirectives,
} from '../src';
import type { ConfigNode, IRule, RuleResult } from '../src';
import { maskError } from '../src/engine/secrets/results';
import { sanitizeConfig } from '../src';
import { secretSpans } from '../src/engine/secrets/spans';
import { countBuiltinWork, expectLinearWork } from './helpers/work-counter';

const M = SECRET_MASK;

describe('maskSecretText: keyword lines', () => {
  const cases: Array<[string, string]> = [
    // Cisco IOS / NX-OS / EOS
    ['username admin password 0 Hunter2x', `username admin password 0 ${M}`],
    ['username admin privilege 15 secret 9 $9$abcdEFGH$xyz', `username admin privilege 15 secret 9 ${M}`],
    ['enable secret level 15 5 $1$abcd$efgh', `enable secret level 15 5 ${M}`],
    ['enable password Hunter2x', `enable password ${M}`],
    ['tacacs-server key 7 0822455D0A16', `tacacs-server key 7 ${M}`],
    ['radius-server host 10.0.0.5 auth-port 1812 acct-port 1813 key 0 Hunter2x', `radius-server host 10.0.0.5 auth-port 1812 acct-port 1813 key 0 ${M}`],
    ['tacacs-server host 10.1.1.2 key Hunter2x port 49 timeout 5', `tacacs-server host 10.1.1.2 key ${M}`],
    ['ip ospf message-digest-key 1 md5 7 Hunter2x', `ip ospf message-digest-key 1 md5 7 ${M}`],
    ['ntp authentication-key 1 md5 Hunter2x 7', `ntp authentication-key 1 md5 ${M}`],
    ['neighbor 10.1.1.1 password 0 Hunter2x', `neighbor 10.1.1.1 password 0 ${M}`],
    [' key-string 0 Hunter2x', ` key-string 0 ${M}`],
    ['crypto isakmp key Hunter2x address 10.1.1.1', `crypto isakmp key ${M}`],
    ['pre-shared-key address 10.2.2.2 key Hunter2x', `pre-shared-key address 10.2.2.2 key ${M}`],
    ['snmp-server community S3cretComm RO 99', `snmp-server community ${M}`],
    ['snmp-server user U G v3 auth sha AuthPw111 priv aes 128 PrivPw222 access NOACL', `snmp-server user U G v3 auth sha ${M}`],
    ['snmp-server host 10.1.1.1 version 2c S3cretComm', `snmp-server host 10.1.1.1 version 2c ${M}`],
    ['snmp-server host 10.1.1.1 vrf MGMT informs version 2c S3cretComm udp-port 162', `snmp-server host 10.1.1.1 vrf MGMT informs version 2c ${M}`],
    ['snmp-server host 10.1.1.1 S3cretComm', `snmp-server host 10.1.1.1 ${M}`],
    ['secret 1 0 Hunter2x infinite infinite', `secret 1 0 ${M}`],
    // Junos, SR OS
    ['secret "ab\\" start-time Hunter2x"', `secret ${M}`],
    ['secret Hunter1x secret Hunter2x', `secret ${M}`],
    ['authentication-key 1 key "Hunter2x" hash2 type message-digest', `authentication-key 1 key ${M}`],
    ['set system radius-server 10.1.1.2 secret "$9$abcdefgh"', `set system radius-server 10.1.1.2 secret ${M}`],
    ['set security ike policy P pre-shared-key ascii-text "$9$abcdefgh"', `set security ike policy P pre-shared-key ascii-text ${M}`],
    ['encrypted-password "$6$abcd$efgh"', `encrypted-password ${M}`],
    ['set snmp community S3cretComm authorization read-only', `set snmp community ${M}`],
    ['community "S3cretComm" r version both', `community ${M}`],
    // VRP, AOS-Switch, AOS-CX, FortiGate, MikroTik
    ['snmp-agent community read cipher %^%#abcdefgh%^%#', `snmp-agent community read cipher ${M}`],
    ['snmp-agent target-host trap address udp-domain 10.1.1.1 params securityname S3cretComm v2c', `snmp-agent target-host trap address udp-domain 10.1.1.1 params securityname ${M}`],
    ['local-user admin password irreversible-cipher $1a$abcdefgh$', `local-user admin password irreversible-cipher ${M}`],
    ['authentication-mode md5 1 cipher Hunter2x', `authentication-mode md5 1 cipher ${M}`],
    ['peer 10.1.1.1 password simple Hunter2x', `peer 10.1.1.1 password simple ${M}`],
    ['password manager user-name "manager" plaintext "Hunter2x"', `password manager user-name "manager" plaintext ${M}`],
    ['radius-server host 10.0.0.20 key "Hunter2x" dyn-authorization', `radius-server host 10.0.0.20 key ${M}`],
    ['snmpv3 user U auth sha auth-pass plaintext Hunter2x priv aes priv-pass plaintext Hunter3x', `snmpv3 user U auth sha auth-pass plaintext ${M}`],
    ['set psksecret ENC abcdefghijklmnop', `set psksecret ENC ${M}`],
    ['/user add name=admin password=Hunter2x group=full', `/user add name=admin password=${M}`],
    ['mgmt-user admin root 3d5f6a7b8c9d', `mgmt-user admin root ${M}`],
    // SNMPv3 users: Aruba WLC, Cumulus (NVUE, NCLU), EXOS, SR OS classic, VOSS
    ['snmp-server user monitor auth-prot sha AuthPw111 priv-prot AES PrivPw222', `snmp-server user monitor auth-prot sha ${M}`],
    ['nv set system snmp-server username monitor auth-sha AuthPw111 encrypt-aes PrivPw222', `nv set system snmp-server username monitor auth-sha ${M}`],
    ['net add snmp-server username u auth-md5 AuthPw111 encrypt-des PrivPw222', `net add snmp-server username u auth-md5 ${M}`],
    ['nv set system snmp-server readonly-community-v6 S3cretComm access any', `nv set system snmp-server readonly-community-v6 ${M}`],
    ['configure snmpv3 add user "monitor" authentication sha AuthPw111 privacy aes 128 PrivPw222', `configure snmpv3 add user "monitor" authentication sha ${M}`],
    ['authentication hash md5 AuthPw111 privacy des-key PrivPw222', `authentication hash md5 ${M}`],
    ['snmp-server user monitor md5 AuthPw111', `snmp-server user monitor md5 ${M}`],
    ['snmp-server user mon2 group g sha AuthPw111 aes PrivPw222', `snmp-server user mon2 group g sha ${M}`],
    // A password after a policy word is still a password: only the exact NX-OS policy commands are not
    ['password prompt example-pass', `password ${M}`],
    ['password strength-check example-pass', `password ${M}`],
    ['password secure-mode example-pass', `password ${M}`],
    ['password prompt username example-pass', `password ${M}`],
    // `password prompt` alone is not an NX-OS command (only `[no] password prompt username` is): `prompt` may be a password
    ['password prompt', `password ${M}`],
    // A secret that is a skip or storage word of another keyword or vendor
    ['snmp-server community read RO', `snmp-server community ${M}`],
    ['username admin password local role x', `username admin password ${M}`],
    ['tacacs-server host 10.1.1.1 key remote timeout 5', `tacacs-server host 10.1.1.1 key ${M}`],
    ['snmp-agent community read cipher Hunter2x', `snmp-agent community read cipher ${M}`],
    ['pre-shared-key local Hunter2x', `pre-shared-key local ${M}`],
    // More keywords
    ['standby 1 authentication text Hunter2x', `standby 1 authentication text ${M}`],
    ['standby 1 authentication md5 key-string 7 Hunter2x', `standby 1 authentication md5 key-string 7 ${M}`],
    ['vrrp 1 authentication Hunter2x', `vrrp 1 authentication ${M}`],
    ['glbp 1 authentication md5 key-string Hunter2x', `glbp 1 authentication md5 key-string ${M}`],
    ['vrrp 1 peer authentication text Hunter2x', `vrrp 1 peer authentication text ${M}`],
    ['ip nhrp authentication Hunter2x', `ip nhrp authentication ${M}`],
    ['key-octet-string Hunter2x', `key-octet-string ${M}`],
    ['key-hex-string Hunter2x', `key-hex-string ${M}`],
    ['set-key ascii 0 Hunter2x', `set-key ascii 0 ${M}`],
    ['copy ftp://user:Hunter2x@10.1.1.1/f flash:', `copy ftp://user:${M}@10.1.1.1/f flash:`],
    ['set system login user u authentication plain-text-password-value Hunter2x', `set system login user u authentication plain-text-password-value ${M}`],
    ['wpa-hexkey Hunter2x', `wpa-hexkey ${M}`],
    ['wep-key2 Hunter2x', `wep-key2 ${M}`],
    ['ikepsk Hunter2x', `ikepsk ${M}`],
    ['masterip 10.1.1.1 vlan-name V ipsec Hunter2x', `masterip 10.1.1.1 vlan-name V ipsec ${M}`],
    ['string-key Hunter2x', `string-key ${M}`],
    ['authentication-hex Hunter2x', `authentication-hex ${M}`],
    ['encryption-hex Hunter2x', `encryption-hex ${M}`],
    ['security wpa2 psk pass-phrase Hunter2x aes', `security wpa2 psk pass-phrase ${M}`],
    ['ascii-key Hunter2x', `ascii-key ${M}`],
    ['create account admin ops Hunter2x', `create account admin ops ${M}`],
    ['create netlogin local-user U Hunter2x', `create netlogin local-user U ${M}`],
    ['connectivity-association-key Hunter2x', `connectivity-association-key ${M}`],
    ['set psk Hunter2x', `set psk ${M}`],
    ['set auth-pwd Hunter2x', `set auth-pwd ${M}`],
    ['set priv-pwd Hunter2x', `set priv-pwd ${M}`],
    ['set authkey Hunter2x', `set authkey ${M}`],
    ['set enckey Hunter2x', `set enckey ${M}`],
    ['set keypass Hunter2x', `set keypass ${M}`],
    ['set password2 Hunter2x', `set password2 ${M}`],
    ['set authpwd Hunter2x', `set authpwd ${M}`],
    ['set privpwd Hunter2x', `set privpwd ${M}`],
    ['set authpasswd Hunter2x', `set authpasswd ${M}`],
    ['set passwd1 Hunter2x', `set passwd1 ${M}`],
    ['set auth-password-l2 Hunter2x', `set auth-password-l2 ${M}`],
    ['set secondary-key Hunter2x', `set secondary-key ${M}`],
    ['ip pim hello-authentication ah-md5 Hunter2x', `ip pim hello-authentication ah-md5 ${M}`],
    ['/ip ipsec peer add address=10.1.1.1 secret=Hunter2x', `/ip ipsec peer add address=10.1.1.1 secret=${M}`],
    ['/interface wireless security-profiles set [ find ] static-key-0=Hunter2x mode=x', `/interface wireless security-profiles set [ find ] static-key-0=${M}`],
    ['/ip ipsec identity add peer=p secrets=Hunter2x', `/ip ipsec identity add peer=p secrets=${M}`],
    ['/interface lte apn set pin=1234', `/interface lte apn set pin=${M}`],
    ['<entry name="admin"><phash>Hunter2x</phash></entry>', `<entry name="admin"><phash>${M}</phash></entry>`],
  ];
  for (const [input, expected] of cases) {
    test(input, () => expect(maskSecretText(input)).toBe(expected));
  }

  const untouched = [
    'interface GigabitEthernet0/1',
    'service password-encryption',
    'key chain KC',
    ' key 1',
    'crypto key generate rsa modulus 2048',
    'ssh key rsa 2048',
    'ssh key dsa',
    'ssh key dsa force',
    'ssh key ecdsa 256',
    'ssh key ecdsa 384 force',
    'password strength-check',
    'no password strength-check',
    'password secure-mode',
    'password prompt username',
    'no password prompt username',
    'no password secure-mode',
    'route-map RM permit 10',
    ' set community 65000:100 additive',
    'ip community-list standard CL permit 65000:1',
    'isis authentication mode md5 level-1',
    'aaa authentication login default group tacacs+ local',
    'authentication-mode aaa',
    'snmp-server host 10.1.1.1 use-vrf management',
    'snmp-server group G v3 priv',
    'hash sha256',
    'port trunk allow-pass vlan 10 20',
    'password manager',
    'password operator',
    'standby 1 authentication md5 key-chain KC',
    'create account admin ops',
    'set vpn ipsec authentication psk P id x',
  ];
  for (const input of untouched) {
    test(`untouched: ${input}`, () => expect(maskSecretText(input)).toBe(input));
  }

  test('blobs anywhere', () => {
    expect(maskSecretText('foo $9$abcDEF.ghi bar')).toBe(`foo ${M} bar`);
    expect(maskSecretText('x $2y$10$abcdefghijklmnop')).toBe(`x ${M}`);
    expect(maskSecretText('cipher text %^%#abc_def%^%# end')).toBe(`cipher text ${M} end`);
  });

  test('each line of a multi-line text', () => {
    expect(maskSecretText('a\nenable password Hunter2x\nb')).toBe(`a\nenable password ${M}\nb`);
  });

  test('maskSecretParams joins the visible words and one mask', () => {
    expect(maskSecretParams(['secret', 'a b', 'c'], 1)).toBe(`secret ${M}`);
    expect(maskSecretParams(['peer', '10.1.1.1', 'password', 'simple', 'x', 'y'], 4)).toBe(`peer 10.1.1.1 password simple ${M}`);
  });
});

const parse = (vendor: string, text: string): ConfigNode[] =>
  new SchemaAwareParser({ vendor: getVendor(vendor) }).parse(text);

/** A rule that is not secret aware: echoes every line into message and nodeId. */
const echo: IRule = {
  id: 'ECHO-001',
  metadata: { level: 'warning', obu: 'test', owner: 'test' },
  check: (node) => ({
    passed: false,
    message: `Line "${node.id}" (raw ${node.rawText.trim()}) has value ${node.params.slice(1).join(' ')}`,
    ruleId: 'ECHO-001',
    nodeId: node.id,
    level: 'warning',
    loc: node.loc,
  }),
};

describe('RuleEngine masks every result', () => {
  test('message and nodeId of a rule that is not secret aware', () => {
    const nodes = parse('cisco-ios', 'snmp-server community S3cretComm RO 99\nusername admin password 0 Hunter2x\nhostname R1\n');
    const results = new RuleEngine().run(nodes, [echo]).filter((r) => !r.nodeId.startsWith('virtual_root'));
    expect(results).toHaveLength(3);
    const text = JSON.stringify(results);
    expect(text).not.toContain('S3cretComm');
    expect(text).not.toContain('Hunter2x');
    expect(results[0]?.nodeId).toBe(`snmp-server community ${M}`);
    expect(results[0]?.message).toContain(`"snmp-server community ${M} RO 99"`);
    expect(results[2]?.nodeId).toBe('hostname R1');
  });

  test('prose with secret keywords is not masked', () => {
    const rule: IRule = {
      ...echo,
      check: (node) => ({
        passed: true,
        message: 'Enable secret check passed. Configure TCP MD5 ("neighbor <ip> password <key>").',
        ruleId: 'ECHO-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      }),
    };
    const [r] = new RuleEngine().run(parse('cisco-ios', 'hostname R1\n'), [rule]);
    expect(r?.message).toBe('Enable secret check passed. Configure TCP MD5 ("neighbor <ip> password <key>").');
  });

  test('SNMP community in a Junos hierarchy (no keyword on the line)', () => {
    const nodes = parse('juniper-junos', 'snmp {\n    community S3cretComm {\n        authorization read-only;\n    }\n}\n');
    const text = JSON.stringify(new RuleEngine().run(nodes, [echo]));
    expect(text).not.toContain('S3cretComm');
  });

  test('Huawei community in an snmp-agent section; a Junos community named like an access word', () => {
    const vrp = JSON.stringify(new RuleEngine().run(parse('huawei-vrp', 'snmp-agent\n community read S3cretComm\n community write cipher S3cretTwo\n'), [echo]));
    expect(vrp).not.toContain('S3cretComm');
    expect(vrp).not.toContain('S3cretTwo');
    expect(maskSecretText('community read {', { snmp: true })).toBe(`community ${M}`);
  });

  test('FortiGate SNMP community name', () => {
    const nodes = parse('fortinet-fortigate', 'config system snmp community\n    edit 1\n        set name "S3cretComm"\n    next\nend\n');
    const text = JSON.stringify(new RuleEngine().run(nodes, [echo]));
    expect(text).not.toContain('S3cretComm');
  });

  test('timeout and error logs carry masked node ids', () => {
    const logged: string[] = [];
    const slow: IRule = {
      ...echo,
      id: 'SLOW-001',
      check: (node) => {
        const end = performance.now() + 3;
        while (performance.now() < end) {
          /* spin */
        }
        if (node.id.startsWith('username')) throw new Error(`bad line ${node.id}`);
        return [];
      },
    };
    const engine = new RuleEngine({
      enableTimeoutProtection: true,
      executionOptions: {
        timeoutMs: 1,
        maxTimeouts: 100,
        onTimeout: (ruleId, nodeId) => logged.push(`timeout ${ruleId} ${nodeId}`),
        onError: (ruleId, nodeId, error) =>
          logged.push(`error ${ruleId} ${nodeId} ${error instanceof Error ? `${error.message} ${error.stack ?? ''}` : String(error)}`),
      },
    });
    const results = engine.run(parse('cisco-ios', 'snmp-server community S3cretComm RO 99\nusername admin password 0 Hunter2x\n'), [slow]);
    expect(logged.length).toBeGreaterThan(0);
    const text = JSON.stringify({ logged, results });
    expect(text).not.toContain('S3cretComm');
    expect(text).not.toContain('Hunter2x');
  });

  test('a rule that throws: the error text is masked', () => {
    const thrower: IRule = {
      ...echo,
      check: (node) => {
        throw new Error(`cannot read ${node.id}`);
      },
    };
    const results = new RuleEngine().run(parse('cisco-ios', 'enable password Hunter2x\n'), [thrower]);
    expect(JSON.stringify(results)).not.toContain('Hunter2x');
  });

  test('suppressions still match the unmasked message', () => {
    const text = '! sentriflow-disable-next-line ECHO-001:S3cretComm\nsnmp-server community S3cretComm RO 99\nsnmp-server community Other1234 RO 98\n';
    const nodes = parse('cisco-ios', text);
    const results = new RuleEngine().run(nodes, [echo]);
    const inline = parseInlineDirectives(text, getVendor('cisco-ios'));
    const { kept, suppressed } = applySuppressions(results, {
      inline,
      file: [{ file: '**', ruleId: 'ECHO-001', message: 'Other1234', reason: 'test' }],
      filePath: 'r1.cfg',
      sourceText: text,
    });
    expect(suppressed.map((s) => s.result.loc?.startLine)).toEqual([1, 2]);
    expect(kept.filter((r) => !r.nodeId.startsWith('virtual_root')).map((r) => r.loc?.startLine)).toEqual([]);
    expect(JSON.stringify(suppressed)).not.toContain('S3cretComm');
  });
});

describe('maskSecretWords keeps the words around a secret', () => {
  test('the secret words of a value, not its options', () => {
    expect(maskSecretWords('snmp-server community public RO 99')).toBe('snmp-server community public RO 99');
    expect(maskSecretWords('snmp-server community S3cret-Example RO 99')).toBe(`snmp-server community ${M} RO 99`);
    expect(maskSecretWords('tacacs-server host 10.1.1.2 key Hunter2x port 49 timeout 5')).toBe(`tacacs-server host 10.1.1.2 key ${M} port 49 timeout 5`);
    expect(maskSecretWords('snmp-server user U G v3 auth sha AuthPw111 priv aes 128 PrivPw222 access NOACL')).toBe(
      `snmp-server user U G v3 auth sha ${M} priv aes 128 ${M} access NOACL`
    );
  });

  test('a mixed-case word after the value, or unclear quoting, counts as the secret', () => {
    expect(maskSecretWords('secret ZqXV j8KwJ')).toBe(`secret ${M} ${M}`);
    expect(maskSecretWords('secret "ZqXV\\" port j8KwJ"')).not.toMatch(/ZqXV|j8KwJ/);
  });
});

describe('maskError', () => {
  const mask = (text: string): string => maskSecretText(text);
  test('an Error: message and stack', () => {
    const masked = maskError(new Error('bad line enable password Hunter2x'), mask);
    expect(masked instanceof Error && masked.message).toBe(`bad line enable password ${M}`);
    expect(JSON.stringify(masked instanceof Error ? masked.stack : '')).not.toContain('Hunter2x');
  });
  test('a thrown object or string is turned into masked text', () => {
    expect(maskError({ line: 'enable password Hunter2x' }, mask)).toBe(`{"line":"enable password ${M}"}`);
    expect(maskError('enable password Hunter2x', mask)).toBe(`enable password ${M}`);
    expect(maskError(42, mask)).toBe('42');
    expect(maskError(undefined, mask)).toBeUndefined();
  });
});

/** A rule that reports every node with a fixed text that names common words, and the node id. */
const templated = (id: string, selector: string, text: (node: ConfigNode) => string): IRule => ({
  id,
  selector,
  metadata: { level: 'warning', obu: 'test', owner: 'test' },
  check: (node) => ({ passed: false, message: text(node), remediation: text(node), ruleId: id, nodeId: node.id, level: 'warning', loc: node.loc }),
});

describe('messages are masked by the secrets of their own lines only', () => {
  const clean = 'hostname r1\nrouter bgp 65000\n neighbor 10.1.1.1 remote-as 65001\nline vty 0 4\n transport input ssh telnet\nusername ops privilege 15 secret 9 $9$abcdefgh\n';
  const weak = `${clean}username admin password admin\nusername ops2 password 0 router\nline vty 5 15\n password telnet\nip ssh key ssh\n`;
  const rules = [
    templated('T-BGP', 'router bgp', (n) => `BGP: "${n.id}" on this router has no password; the admin should set one`),
    templated('T-VTY', 'line vty', () => 'VTY allows telnet: use "transport input ssh" and an admin password'),
    templated('T-USER', 'username', (n) => `User "${n.params[1] ?? ''}" (admin, router, telnet): ${n.id}`),
  ];
  const run = (text: string): RuleResult[] => new RuleEngine().run(parse('cisco-ios', text), rules);

  test('other lines are byte-identical to an unmasked run', () => {
    const before = run(clean);
    const after = run(weak).slice(0, before.length);
    expect(after.map((r) => [r.message, r.remediation, r.nodeId])).toEqual(before.map((r) => [r.message, r.remediation, r.nodeId]));
  });

  test('the result about the secret line is masked', () => {
    const results = run(weak).filter((r) => r.ruleId === 'T-USER' || r.ruleId === 'T-VTY');
    const text = JSON.stringify(results.filter((r) => r.loc && r.loc.startLine >= 6));
    expect(text).toContain(`username ops2 password 0 ${M}`);
    expect(text).not.toContain('password 0 router');
  });

  test('a rule that judges a section: a value from below it is masked where quoted whole', () => {
    const onSnmp = templated('T-SNMP', 'snmp', (n) => `${n.id}: community "${n.children[0]?.params[1] ?? ''}" is weak; use "snmp v3" or "public-key" auth`);
    const [r] = new RuleEngine().run(parse('juniper-junos', 'snmp {\n    community S3cretComm {\n        authorization read-only;\n    }\n}\n'), [onSnmp]);
    expect(r?.message).toBe('snmp: community "****" is weak; use "snmp v3" or "public-key" auth');
  });

  test('a whole-configuration rule reporting another line masks that line', () => {
    const anchored: IRule = {
      id: 'T-GLOBAL',
      metadata: { level: 'warning', obu: 'test', owner: 'test' },
      check: (node) =>
        node.type === 'virtual_root'
          ? { passed: false, message: 'Line 2 is "enable password Hunter2x"', ruleId: 'T-GLOBAL', nodeId: 'enable password Hunter2x', level: 'warning', loc: { startLine: 1, endLine: 1 } }
          : [],
    };
    const [r] = new RuleEngine().run(parse('cisco-ios', 'hostname r1\nenable password Hunter2x\n'), [anchored]);
    expect(r?.message).toBe(`Line 2 is "enable password ${M}"`);
    expect(r?.nodeId).toBe(`enable password ${M}`);
  });

  test('PAN-OS XML: a one-line document masks only the reported node (and XML secret elements anywhere)', () => {
    const xml = '<config><mgt-config><users><entry name="admin"><phash>monitor</phash></entry></users></mgt-config><deviceconfig><system><hostname>fw1</hostname></system></deviceconfig></config>\n';
    const raw: IRule = templated('T-RAW', '', (n) => `monitor ${n.id}: ${n.rawText}`);
    const results = new RuleEngine().run(parse('paloalto-panos', xml), [raw]);
    const host = results.find((r) => r.nodeId.startsWith('hostname'));
    expect(host?.message.startsWith('monitor hostname fw1: ')).toBe(true);
    expect(host?.message).toContain(`<phash>${M}</phash>`);
    const phash = results.find((r) => r.nodeId.startsWith('phash'));
    expect(phash?.nodeId).toBe(`phash ${M}`);
    expect(phash?.message.startsWith(`${M} phash ${M}`)).toBe(true);
  });
});

describe('masking stays fast on long lines', () => {
  // Each case is a line built from `reps` copies of its unit. The time of 1x
  // against 4x is checked in the serial timing job (secret-mask.timing.test.ts);
  // here each case runs once at both sizes, and its twin counts the scanning
  // work at 1x and 4x.
  const BASE = 4_000;
  const cases: Array<[string, (reps: number) => string]> = [
    ['long keyword-like words', (r) => `${'a'.repeat(r - 10)}-key x`],
    ['many -key words', (r) => 'route-key '.repeat(Math.ceil(r / 10))],
    ['many secret keywords', (r) => 'secret Ab1x '.repeat(Math.ceil(r / 12))],
    ['many communities', (r) => `snmp-server ${'community Ab1x '.repeat(Math.ceil(r / 15))}`],
    ['many name= settings', (r) => `/snmp community add ${'name=Ab1x '.repeat(Math.ceil(r / 10))}`],
    ['many quotes', (r) => 'secret "a\\" b '.repeat(Math.ceil(r / 12))],
  ];
  const echoAll: IRule = templated('T-ECHO', '', (n) => `${n.id} ${n.rawText}`);
  for (const [name, make] of cases) {
    test(name, () => {
      const prepare = (reps: number) => {
        const line = make(reps);
        const text = Array.from({ length: 40 }, () => line).join('\n') + '\n';
        return { line, nodes: parse('cisco-ios', text) };
      };
      const small = prepare(BASE);
      const big = prepare(4 * BASE);
      let count = 0;
      const run = ({ line, nodes }: ReturnType<typeof prepare>) => {
        count = new RuleEngine().run(nodes, [echoAll]).length;
        for (let i = 0; i < 40; i++) maskSecretText(line);
      };
      run(small);
      run(big);
      expect(count).toBeGreaterThan(0);
    }, 30_000);

    test(`${name}: the scanning work is linear in the line`, () => {
      // Characters and elements the built-ins visit while the engine masks
      // its results and maskSecretText masks the line (string, regular
      // expression and array methods, iterators), at 1x and 4x: a scan from
      // every position of the line counts quadratically. The 60 s budget lets
      // such a fault, slow under the counted built-ins, fail on the count
      // rather than on Bun's 5 s default.
      expectLinearWork((reps) => {
        const line = make(reps);
        const text = Array.from({ length: 40 }, () => line).join('\n') + '\n';
        const nodes = parse('cisco-ios', text);
        return countBuiltinWork(() => {
          new RuleEngine().run(nodes, [echoAll]);
          for (let i = 0; i < 40; i++) maskSecretText(line);
        }).work;
      }, BASE);
    }, 60_000);
  }
});

describe('results are identical run after run', () => {
  test('deterministic', () => {
    const text = 'snmp-server community S3cretComm RO 99\nusername admin password 0 Hunter2x\n';
    const a: RuleResult[] = new RuleEngine().run(parse('cisco-ios', text), [echo]);
    const b: RuleResult[] = new RuleEngine().run(parse('cisco-ios', text), [echo]);
    expect(a).toEqual(b);
  });
});

describe('words that are not secret values', () => {
  // Password policy, user-level and algorithm words hold no secret; the value beside them stays masked
  const unchanged = [
    'password complexity',
    'no password complexity',
    'password all',
    'password encryption aes',
    'no password encryption aes',
    'snmp-agent usm-user v3 admin authentication-mode sha',
    'snmp-agent usm-user v3 admin authentication-mode md5 privacy-mode des56',
  ];
  for (const line of unchanged) {
    test(`keeps: ${line}`, () => {
      expect(maskSecretText(line)).toBe(line);
    });
  }

  const masked: Array<[string, string, { snmp?: boolean }?]> = [
    ['password all plaintext S3cret-Example', `password all plaintext ${M}`],
    ['password all S3cret-Example', `password all ${M}`],
    ['password complexity S3cret-Example', `password ${M}`],
    ['no password complexity S3cret-Example', `no password ${M}`],
    ['password encryption aes S3cret-Example', `password ${M}`],
    ['no password encryption aes S3cret-Example', `no password ${M}`],
    ['snmp-agent usm-user v3 admin authentication-mode sha S3cret-Example', `snmp-agent usm-user v3 admin authentication-mode sha ${M}`],
    [
      'snmp-agent usm-user v3 admin authentication-mode md5 privacy-mode des56 S3cret-Example',
      `snmp-agent usm-user v3 admin authentication-mode md5 privacy-mode des56 ${M}`,
    ],
    [
      'snmp-agent usm-user v3 admin authentication-mode sha S3cret-Example privacy-mode aes128 Example-Key-1',
      `snmp-agent usm-user v3 admin authentication-mode sha ${M}`,
    ],
    [' undo community read Example-Key-1', ` undo community read ${M}`, { snmp: true }],
    [' no community read Example-Key-1', ` no community read ${M}`, { snmp: true }],
    ['undo snmp-agent community read cipher %^%#a%^%#', `undo snmp-agent community read cipher ${M}`],
    ['undo snmp-agent community write S3cret-Example', `undo snmp-agent community write ${M}`],
  ];
  for (const [line, want, context] of masked) {
    test(`masks: ${line}`, () => {
      const got = maskSecretText(line, context);
      expect(got).toBe(want);
      expect(got).not.toContain('S3cret-Example');
      expect(got).not.toContain('Example-Key-1');
    });
  }

  // A value spelled like a user level or access word is still a value when it follows one
  const sameWord: Array<[string, string, { snmp?: boolean }?]> = [
    ['password all all', `password all ${M}`],
    ['password manager manager', `password manager ${M}`],
    ['password operator operator', `password operator ${M}`],
    ['password port-access port-access', `password port-access ${M}`],
    ['snmp-agent community read read', `snmp-agent community read ${M}`],
    [' undo community read read', ` undo community read ${M}`, { snmp: true }],
    [' community write write', ` community write ${M}`, { snmp: true }],
    // After `undo` or `no`, the one word after `community` is the community name, as before
    [' undo community read', ` undo community ${M}`, { snmp: true }],
    [' no community write', ` no community ${M}`, { snmp: true }],
    ['undo snmp-agent community read', `undo snmp-agent community ${M}`],
    ['undo snmp-agent community Example-Key-1', `undo snmp-agent community ${M}`],
  ];
  for (const [line, want, context] of sameWord) {
    test(`masks: ${line}`, () => {
      expect(maskSecretText(line, context)).toBe(want);
    });
  }

  test('a lone user level or access word is not a value', () => {
    expect(maskSecretText('password manager')).toBe('password manager');
    expect(maskSecretText('snmp-agent community read')).toBe('snmp-agent community read');
  });
});

describe('password words are plain only in top-level statements', () => {
  // `line vty 0 4` > `password all`: inside a section the word after `password` is the password
  const nestedPasswords = ['all', 'complexity', 'manager', 'operator', 'port-access', 'strength-check', 'secure-mode'];
  const nodeIds = (vendor: string, text: string): string[] =>
    new RuleEngine()
      .run(parse(vendor, text), [echo])
      .filter((r) => !r.nodeId.startsWith('virtual_root'))
      .map((r) => r.nodeId);

  for (const word of nestedPasswords) {
    test(`cisco-ios line vty: password ${word} is masked`, () => {
      const results = new RuleEngine().run(parse('cisco-ios', `line vty 0 4\n password ${word}\n login\n`), [echo]);
      const line = results.find((r) => r.loc?.startLine === 1);
      expect(line?.nodeId).toBe(`password ${M}`);
      expect(line?.message).not.toMatch(new RegExp(`\\b${word}\\b`));
    });
  }

  test('cisco-ios line con: password complexity is masked, mixed case too', () => {
    expect(nodeIds('cisco-ios', 'line con 0\n password complexity\n')).toContain(`password ${M}`);
    expect(nodeIds('cisco-ios', 'line vty 0 4\n password All\n')).toContain(`password ${M}`);
  });

  test('cisco-nxos line vty: password complexity and operator are masked', () => {
    expect(nodeIds('cisco-nxos', 'line vty\n  password complexity\n')).toContain(`password ${M}`);
    expect(nodeIds('cisco-nxos', 'line vty\n  password operator\n')).toContain(`password ${M}`);
  });

  test('arista-eos management console: password all is masked', () => {
    expect(nodeIds('arista-eos', 'management console\n   password all\n')).toContain(`password ${M}`);
  });

  test('top-level statements keep their words', () => {
    expect(nodeIds('cisco-ios', 'password encryption aes\nhostname R1\n')).toContain('password encryption aes');
    expect(nodeIds('aruba-aoscx', 'password complexity\n    minimum-length 8\n')).toContain('password complexity');
    expect(nodeIds('aruba-aosswitch', 'password all\n')).toContain('password all');
    expect(nodeIds('aruba-aosswitch', 'password manager\n')).toContain('password manager');
    expect(nodeIds('aruba-aosswitch', 'password all plaintext S3cret-Example\n')).toContain(`password all plaintext ${M}`);
    expect(nodeIds('cisco-nxos', 'password strength-check\n')).toContain('password strength-check');
  });

  test('nested context: maskSecretText and maskSecretWords', () => {
    for (const word of nestedPasswords) {
      expect(maskSecretText(`password ${word}`, { nested: true })).toBe(`password ${M}`);
      expect(maskSecretWords(`password ${word}`, { nested: true })).toBe(`password ${M}`);
      expect(maskSecretText(`password ${word}`, { nested: false })).toBe(`password ${word}`);
    }
    expect(maskSecretText('password encryption aes', { nested: true })).toBe(`password ${M}`);
    expect(maskSecretText('no password complexity', { nested: true })).toBe(`no password ${M}`);
  });

  test('unknown context: an indented line is nested', () => {
    expect(maskSecretText(' password all')).toBe(` password ${M}`);
    expect(maskSecretText('\tpassword complexity')).toBe(`\tpassword ${M}`);
    expect(maskSecretWords('  password manager')).toBe(`  password ${M}`);
    expect(maskSecretText('password all')).toBe('password all');
  });

  test('the sanitiser replaces a line password named like a policy word', () => {
    for (const word of ['all', 'complexity']) {
      const out = sanitizeConfig(`hostname R1\nline vty 0 4\n password ${word}\n login\n`, { vendorId: 'cisco-ios' }).text;
      expect(out).not.toMatch(new RegExp(`password ${word}\\b`));
    }
    expect(sanitizeConfig('password complexity\n', { vendorId: 'aruba-aoscx' }).text).toBe('password complexity\n');
  });

  test('a policy or user-level word is the secret behind any other keyword', () => {
    const cases: Array<[string, string]> = [
      ['username admin password complexity', `username admin password ${M}`],
      ['enable password all', `enable password ${M}`],
      ['username admin password all', `username admin password ${M}`],
      ['neighbor 192.0.2.1 password all', `neighbor 192.0.2.1 password ${M}`],
      ['user admin password plaintext complexity', `user admin password plaintext ${M}`],
      ['enable password encryption aes', `enable password ${M}`],
      ['snmp-server community all ro', `snmp-server community ${M}`],
      ['snmp-server community read', `snmp-server community ${M}`],
    ];
    for (const [line, want] of cases) expect(maskSecretText(line)).toBe(want);
  });

  test('the VRP community form applies only right after snmp-agent, or first in its section', () => {
    expect(maskSecretText('set snmp community read authorization read-only', { snmp: true })).toBe(`set snmp community ${M}`);
    expect(maskSecretText('set service snmp community write authorization rw', { snmp: true })).toBe(`set service snmp community ${M}`);
    expect(maskSecretText('no snmp-agent trap-community write Example-Key-1')).toBe(`no snmp-agent trap-community ${M}`);
    expect(maskSecretText('set service snmp community write network 192.0.2.0/24', { snmp: true })).toBe(`set service snmp community ${M}`);
  });

  test('quoted words are values', () => {
    expect(maskSecretText('password "all"')).toBe(`password ${M}`);
    expect(maskSecretText("password 'complexity'")).toBe(`password ${M}`);
    expect(maskSecretText('password "encryption aes"')).toBe(`password ${M}`);
    expect(maskSecretText('authentication-mode "sha"')).toBe(`authentication-mode ${M}`);
  });

  test('a mode word is plain only before a second well-formed mode', () => {
    expect(maskSecretText('snmp-agent usm-user v3 a authentication-mode sha privacy-mode none Example-Key-1')).toBe(
      `snmp-agent usm-user v3 a authentication-mode sha ${M}`
    );
    expect(maskSecretText('authentication-mode md5 privacy-mode password')).toBe(`authentication-mode md5 ${M}`);
  });
});

describe('access words are skipped once, before the community name', () => {
  // The name sits after `read|write` once; the same word after that, or before an option, is the name
  const cases: Array<[string, string, { snmp?: boolean }?]> = [
    ['snmp-agent community read read acl 2001', `snmp-agent community read ${M}`],
    ['snmp-agent community write write acl 2001', `snmp-agent community write ${M}`],
    ['snmp-agent community read cipher read acl 2001', `snmp-agent community read cipher ${M}`],
    ['snmp-agent community "read" acl 2001', `snmp-agent community ${M}`],
    [' community read read acl 2001', ` community read ${M}`, { snmp: true }],
    ['community "read" rwa version both', `community ${M}`, { snmp: true }],
    ['community read ro', `community ${M}`, { snmp: true }],
    // negated lines with a trailing word, masked from the name as before
    ['undo snmp-agent community read acl 2001', `undo snmp-agent community ${M}`],
    ['no community "read" r version both', `no community ${M}`, { snmp: true }],
    ['no community read ro', `no community ${M}`, { snmp: true }],
    [' undo community write mib-view x', ` undo community ${M}`, { snmp: true }],
  ];
  for (const [line, want, context] of cases) {
    test(`masks: ${line}`, () => {
      expect(maskSecretText(line, context)).toBe(want);
      expect(maskSecretWords(line, context)).not.toMatch(/(?:community|read|write|cipher) "?read"? (?:acl|rwa|r |ro)/);
    });
  }

  test('maskSecretWords and secretSpans name the same value', () => {
    // the secret word is masked wherever it stands, the access word spelled like it too
    expect(maskSecretWords('snmp-agent community read read acl 2001')).toBe(`snmp-agent community ${M} ${M} ${M} 2001`);
    expect(secretSpans('snmp-agent community read read acl 2001').map((s) => s.kind)).toEqual(['community', 'community']);
    expect(maskSecretWords('community "read" rwa version both', { snmp: true })).toBe(`community "${M}" ${M} version both`);
    expect(maskSecretWords('password all plaintext S3cret-Example')).toBe(`password all plaintext ${M}`);
    expect(maskSecretWords('snmp-agent usm-user v3 admin authentication-mode sha')).toBe('snmp-agent usm-user v3 admin authentication-mode sha');
    expect(secretSpans('password complexity')).toEqual([]);
    expect(secretSpans('password all').length).toBe(0);
  });

  test('an EXOS community after its access word is the value, and the access word stays masked as before', () => {
    const value = 'sxk3j8h2g5d';
    for (const line of [
      `configure snmp add community readonly ${value}`,
      `configure snmp add community readwrite "${value}"`,
      `configure snmp add community readonly encrypted ${value}`,
      `configure snmp delete community readwrite ${value}`,
      `config snmp add community readonly ${value}`,
      `CONFIGURE SNMP ADD COMMUNITY READONLY ${value}`,
    ]) {
      expect(maskSecretText(line)).not.toContain(value);
      expect(maskSecretWords(line)).not.toContain(value);
      expect(maskSecretWords(line)).not.toMatch(/read(?:only|write) /i);
      for (const keepText of [false, true]) expect(sanitizeConfig(`${line}\n`, { vendorId: 'extreme-exos', keepText }).text).not.toContain(value);
      expect(JSON.stringify(new RuleEngine().run(parse('extreme-exos', `${line}\n`), [echo]))).not.toContain(value);
    }
    // a default community there stays shown where 0.18.0 showed it: as an option word, not mixed case or after `encrypted`
    expect(maskSecretWords('configure snmp add community readonly public')).toBe(`configure snmp add community ${M} public`);
    expect(maskSecretWords('configure snmp add community readonly Private')).toBe(`configure snmp add community ${M} ${M}`);
    expect(maskSecretWords('configure snmp add community readwrite encrypted public')).toBe(`configure snmp add community ${M} encrypted ${M}`);
    expect(sanitizeConfig('configure snmp add community readwrite encrypted public\n', { vendorId: 'extreme-exos' }).text).not.toContain(' public');
    // elsewhere the word names the community, as before (`snmp-server community readonly RO`)
    expect(maskSecretWords('snmp-server community readonly RO')).toBe(`snmp-server community ${M} RO`);
    expect(maskSecretWords('configure snmp add community readonly')).toBe(`configure snmp add community ${M}`);
  });

  test('a word after the EXOS access word that starts a value of its own is that value\'s keyword', () => {
    const value = 'sxk3j8h2g5d';
    for (const form of ['password', 'key', 'secret', 'community', 'auth md5', 'encrypted', 'encrypted password', 'encrypted 7', 'encrypted encrypted']) {
      for (const access of ['readonly', 'readwrite']) {
        const line = `configure snmp add community ${access} ${form} ${value}`;
        expect({ line, words: maskSecretWords(line).includes(value) }).toEqual({ line, words: false });
        expect({ line, spans: secretSpans(line).some((s) => line.slice(s.start, s.end).includes(value)) }).toEqual({ line, spans: true });
        for (const keepText of [false, true]) {
          expect({ line, keepText, shown: sanitizeConfig(`${line}\n`, { vendorId: 'extreme-exos', keepText }).text.includes(value) }).toEqual({ line, keepText, shown: false });
        }
        expect(JSON.stringify(new RuleEngine().run(parse('extreme-exos', `${line}\n`), [echo]))).not.toContain(value);
      }
    }
    // the keyword stays a word of the line, as in 0.18.0
    expect(maskSecretWords(`configure snmp add community readonly password ${value}`)).toBe(`configure snmp add community ${M} password ${M}`);
  });

  test('the engine masks a VRP community named like its access word', () => {
    const text = JSON.stringify(
      new RuleEngine().run(parse('huawei-vrp', 'snmp-agent community read read acl 2001\nsnmp-agent community "read" acl 2001\n'), [echo])
    );
    expect(text).not.toMatch(/read read|"read" acl|\\"read\\"/);
  });
});

describe('the default SNMP communities public and private are shown', () => {
  // Well-known defaults, not secrets: a finding names them. Exact value only, in any case. The name is the one
  // word shown: the rest of the line is masked as it is for any other community in the same place.
  const shown: Array<[string, string, string, { snmp?: boolean }?]> = [
    // [line, the default word as written, maskSecretText]
    ['snmp-server community public RO 99', 'public', `snmp-server community public ${M}`],
    ['snmp-server community private RW', 'private', `snmp-server community private ${M}`],
    ['snmp-server community PUBLIC ro', 'PUBLIC', `snmp-server community PUBLIC ${M}`],
    ['snmp-server community "Private" rw', 'Private', `snmp-server community "Private" ${M}`],
    ['snmp-server host 192.0.2.1 version 2c public', 'public', 'snmp-server host 192.0.2.1 version 2c public'],
    ['snmp-agent community read public', 'public', 'snmp-agent community read public'],
    ['snmp-agent community write Private acl 2001', 'Private', `snmp-agent community write Private ${M}`],
    ['undo snmp-agent community read public', 'public', 'undo snmp-agent community read public'],
    [' undo community read public', 'public', ' undo community read public', { snmp: true }],
    [' no community read public', 'public', ' no community read public', { snmp: true }],
    ['undo snmp-agent community public', 'public', 'undo snmp-agent community public'],
    ['set snmp community public authorization read-only', 'public', `set snmp community public ${M}`],
    ['community "public" r version both', 'public', `community "public" ${M}`, { snmp: true }],
    ['community public {', 'public', 'community public {', { snmp: true }],
    ['community public;', 'public', 'community public;', { snmp: true }],
    ['set name "public"', 'public', 'set name "public"', { snmp: true }],
    ['/snmp community add addresses=::/0 name=public', 'public', '/snmp community add addresses=::/0 name=public'],
    ['nv set service snmp-server readonly-community public access any', 'public', `nv set service snmp-server readonly-community public ${M}`],
    ['<snmp-community-string>public</snmp-community-string>', 'public', '<snmp-community-string>public</snmp-community-string>'],
  ];
  for (const [line, word, text, context] of shown) {
    test(`shows the name only: ${line}`, () => {
      expect(maskSecretText(line, context)).toBe(text);
      // every other word as for a community that is not a default in the same place
      const other = line.replace(word, 'S3cretComm');
      expect(maskSecretWords(line, context)).toBe(maskSecretWords(other, context).replace(M, word));
      const at = line.indexOf(word);
      const spans = secretSpans(line, context);
      expect(spans.some((s) => s.start < at + word.length && s.end > at)).toBe(false);
      const shift = word.length - 'S3cretComm'.length;
      const otherSpans = secretSpans(other, context)
        .filter((s) => !(s.start <= at && s.end >= at + 'S3cretComm'.length))
        .map((s) => (s.start > at ? { ...s, start: s.start + shift, end: s.end + shift } : s));
      expect(spans).toEqual(otherSpans);
    });
  }

  test('a secret or word after a default name is masked as before', () => {
    expect(maskSecretText('snmp-server community public S3cret-Example')).toBe(`snmp-server community public ${M}`);
    expect(maskSecretWords('snmp-server community public S3cret-Example')).toBe(`snmp-server community public ${M}`);
    expect(maskSecretWords('snmp-server community PUBLIC view V RO MyAcl')).toBe(`snmp-server community PUBLIC view V RO ${M}`);
    expect(maskSecretText('snmp-agent community read public alias X')).toBe(`snmp-agent community read public ${M}`);
    // scanning goes on after a default name: a later keyword's value is masked
    expect(maskSecretWords('snmp-server community public key zqsecret')).toBe(`snmp-server community public key ${M}`);
    const keyed = 'snmp-server community public key zqsecret';
    expect(secretSpans(keyed).map((s) => keyed.slice(s.start, s.end))).toEqual(['zqsecret']);
  });

  test('a default word that is not the community value stays masked', () => {
    const cases: Array<[string, string]> = [
      ['/snmp community add name=public authentication-password=public', `/snmp community add name=public ${M}`],
      ['/user add name=admin password=public', `/user add name=admin password=${M}`],
      ['mgmt-user admin root public', `mgmt-user admin root ${M}`],
      ['configure snmpv3 add community "public" name "S3cret-Example" user "v1v2c_ro"', `configure snmpv3 add community ${M}`],
      ['configure snmpv3 add community "private" name "lowersecret" user "v1v2c_rw"', `configure snmpv3 add community ${M}`],
      ['set snmp v3 snmp-community public community-name S3cret-Example security-name u', `set snmp v3 snmp-community ${M}`],
      ['set snmp v3 snmp-community public security-name u', `set snmp v3 snmp-community ${M}`],
      ['snmp-server community "public\' RO', `snmp-server community ${M}`],
      ['snmp-server community "public\'', `snmp-server community ${M}`],
      ['snmp-server community public{ RO', `snmp-server community ${M}`],
      ['snmp-server community public{', `snmp-server community ${M}`],
      ['snmp-server community ""public"" RO', `snmp-server community ${M}`],
    ];
    for (const [line, want] of cases) {
      expect(maskSecretText(line)).toBe(want);
      expect(maskSecretWords(line)).not.toMatch(/authentication-password=public|password=public|root public|S3cret-Example/);
    }
    expect(maskSecretWords('configure snmpv3 add community "public" name "S3cret-Example" user "u"')).not.toContain('"public"');
    expect(secretSpans('set snmp v3 snmp-community public community-name S3cret-Example security-name u').length).toBeGreaterThan(0);
  });

  test('EXOS and Junos index forms: the engine and the sanitiser mask the index and the community', () => {
    const exos = 'configure snmpv3 add community "public" name "S3cret-Example" user "v1v2c_ro"\n';
    const junos = 'set snmp v3 snmp-community public community-name S3cret-Example security-name u\n';
    for (const [vendor, config] of [['extreme-exos', exos], ['juniper-junos', junos]] as const) {
      const results = JSON.stringify(new RuleEngine().run(parse(vendor, config), [echo]));
      expect(results, vendor).not.toContain('S3cret-Example');
      for (const keepText of [false, true]) {
        expect(sanitizeConfig(config, { vendorId: vendor, keepText }).text, vendor).not.toContain('S3cret-Example');
      }
    }
  });

  const masked: Array<[string, string, { snmp?: boolean }?]> = [
    ['snmp-server community public-ro RO', `snmp-server community ${M}`],
    ['snmp-server community public1 RO', `snmp-server community ${M}`],
    ['snmp-server community privateX RW', `snmp-server community ${M}`],
    ['snmp-server community publ1c RO', `snmp-server community ${M}`],
    ['snmp-server community "public " RO', `snmp-server community ${M}`],
    ['snmp-agent community read public-ro', `snmp-agent community read ${M}`],
    ['snmp-server host 192.0.2.1 version 2c Example-Key-1', `snmp-server host 192.0.2.1 version 2c ${M}`],
    ['set name "public-ro"', `set name ${M}`, { snmp: true }],
    ['/snmp community add name=private1', `/snmp community add name=${M}`],
    ['<snmp-community-string>public-ro</snmp-community-string>', `<snmp-community-string>${M}</snmp-community-string>`],
    // only a community: a password or key spelled like a default is a secret
    ['username admin password public', `username admin password ${M}`],
    ['tacacs-server key private', `tacacs-server key ${M}`],
    ['<phash>public</phash>', `<phash>${M}</phash>`],
  ];
  for (const [line, want, context] of masked) {
    test(`masks: ${line}`, () => {
      expect(maskSecretText(line, context)).toBe(want);
    });
  }

  test('a secret after a default community on the same line stays masked', () => {
    const line = '/snmp community add name=public authentication-password=Example-Key-1';
    expect(maskSecretText(line)).not.toContain('Example-Key-1');
    expect(maskSecretWords(line)).toBe(`/snmp community add name=public authentication-password=${M}`);
  });

  test('the engine shows a default community and masks any other', () => {
    const text = JSON.stringify(
      new RuleEngine().run(parse('cisco-ios', 'snmp-server community public RO\nsnmp-server community S3cretComm RW\n'), [echo])
    );
    expect(text).toContain('snmp-server community public RO');
    expect(text).not.toContain('S3cretComm');
  });
});

describe('every masking path agrees on nested passwords and VRP option names', () => {
  const HASH = '0123456789abcdef0123456789abcdef01234567';
  const paths = (line: string, context?: { snmp?: boolean; nested?: boolean }) => ({
    text: maskSecretText(line, context),
    words: maskSecretWords(line, context),
    spans: secretSpans(line, context).map((s) => line.slice(s.start, s.end)),
  });

  test('a line password that is not indented, sanitiser (both keepText values) and engine', () => {
    const cases: Array<[string, string]> = [
      ['cisco-ios', 'hostname r1\nline vty 0 4\npassword all\nlogin\n'],
      ['cisco-ios', 'hostname r1\nline con 0\npassword complexity\n'],
      ['arista-eos', 'hostname r1\nmanagement console\npassword all\n'],
      ['cisco-nxos', 'hostname r1\nline vty\npassword all\n'],
      ['cisco-nxos', 'hostname r1\nline console\nexec-timeout 5\npassword complexity\n'],
    ];
    for (const [vendor, config] of cases) {
      const word = /password (\w+)/.exec(config)?.[1] ?? '';
      for (const keepText of [false, true]) {
        const out = sanitizeConfig(config, { vendorId: vendor, keepText }).text;
        expect(out, `${vendor} keepText=${keepText}`).not.toMatch(new RegExp(`password ${word}\\b`));
      }
      const results = new RuleEngine().run(parse(vendor, config), [echo]).filter((r) => r.nodeId.startsWith('password'));
      expect(results.length, vendor).toBeGreaterThan(0);
      for (const r of results) {
        expect(r.nodeId).toBe(`password ${M}`);
        expect(r.message).not.toMatch(new RegExp(`\\b${word}\\b`));
      }
    }
  });

  test('nested context in every path; top level and an NX-OS file without line sections keep the word', () => {
    for (const line of ['password all', 'password complexity', 'password encryption aes']) {
      const p = paths(line, { nested: true });
      expect(p.text).toBe(`password ${M}`);
      expect(p.words).not.toBe(line);
      expect(p.spans.length).toBeGreaterThan(0);
    }
    expect(sanitizeConfig('hostname r1\npassword strength-check\n', { vendorId: 'cisco-nxos' }).text).toContain('password strength-check');
    expect(sanitizeConfig('password complexity\n    minimum-length 8\n', { vendorId: 'aruba-aoscx' }).text).toContain('password complexity');
    expect(sanitizeConfig('password all\n', { vendorId: 'aruba-aosswitch' }).text).toBe('password all\n');
  });

  test('a plain VRP line with an option word after read|write masks both words in every path', () => {
    for (const option of ['version', 'clients', 'authorization', 'acl', 'read-only', 'view']) {
      const line = `snmp-agent community read ${option}`;
      const p = paths(line);
      expect(p.text, option).toBe(`snmp-agent community ${M}`);
      expect(p.words, option).toBe(`snmp-agent community ${M} ${M}`);
      expect(p.spans, option).toContain(option);
      const inSection = paths(` community write ${option}`, { snmp: true });
      expect(inSection.words, option).toBe(` community ${M} ${M}`);
      expect(inSection.spans, option).toContain(option);
      const out = sanitizeConfig(`${line}\n`, { vendorId: 'huawei-vrp' }).text;
      expect(out, option).not.toMatch(new RegExp(`community \\S+ ${option}\\b`));
      const echoed = JSON.stringify(new RuleEngine().run(parse('huawei-vrp', `${line}\n`), [echo]));
      expect(echoed, option).not.toMatch(new RegExp(`\\b${option}\\b`));
    }
  });

  test('nested output masks at least what top-level output masks', () => {
    const hashLine = ` password operator sha1 ${HASH}`;
    for (const context of [undefined, { nested: true }]) {
      const p = paths(hashLine, context);
      expect(p.text).not.toContain(HASH);
      expect(p.words).not.toContain(HASH);
      expect(p.spans).toContain(HASH);
    }
    const plain = paths(' password manager hunter2pass');
    expect(plain.text).not.toContain('hunter2pass');
    expect(plain.words).not.toContain('hunter2pass');
    expect(plain.spans).toContain('hunter2pass');
    const results = new RuleEngine().run(parse('cisco-ios', 'line vty 0 4\n password manager hunter2pass\n'), [echo]);
    expect(JSON.stringify(results)).not.toContain('hunter2pass');
    for (const keepText of [false, true]) {
      expect(sanitizeConfig(' password operator hunter2pass\n', { vendorId: 'aruba-aosswitch', keepText }).text).not.toContain('hunter2pass');
      expect(sanitizeConfig('line vty 0 4\n password manager hunter2pass\n', { vendorId: 'cisco-ios', keepText }).text).not.toContain('hunter2pass');
    }
  });

  test('a quoted access word as the name, then a word that is not an option: both masked', () => {
    for (const line of [` community "read" ${HASH}`, `community "write" ${HASH}`]) {
      const p = paths(line, { snmp: true });
      expect(p.text).not.toContain(HASH);
      expect(p.words).not.toContain(HASH);
      expect(p.spans).toContain(HASH);
    }
    // before an option word too: the earlier reading took that word as the name (SR OS `community "read" rwa version both`)
    expect(maskSecretWords('community "read" rwa version both', { snmp: true })).toBe(`community "${M}" ${M} version both`);
  });

  test('survivors: negated VRP form only right after snmp-agent or first in its section', () => {
    expect(maskSecretText('no snmp-server community write network', { snmp: true })).toBe(`no snmp-server community ${M}`);
  });

  test('survivors: nested is kept for a line password in an SNMP section', () => {
    const ids = new RuleEngine()
      .run(parse('cisco-nxos', 'snmp-server x\n  password all\n'), [echo])
      .map((r) => r.nodeId)
      .filter((id) => id.startsWith('password'));
    expect(ids).toEqual([`password ${M}`]);
  });

  test('survivors: a quoted chained keyword or mode word is a value', () => {
    expect(maskSecretText('pre-shared-key "key" Example-Key-1')).toBe(`pre-shared-key ${M}`);
    expect(maskSecretText('authentication-mode sha "privacy-mode" des56')).toBe(`authentication-mode sha ${M}`);
  });
});

describe('nested reaches every child the result masker walks', () => {
  // Hand-built trees: the shapes no shipped parser writes for a line password, but the walk must still pass position down
  const node = (id: string, line: number, type: ConfigNode['type'], children: ConfigNode[] = []): ConfigNode => ({
    id,
    type,
    rawText: id,
    params: id.split(' '),
    words: lexLine(id).words,
    children,
    source: 'base',
    loc: { startLine: line, endLine: line },
    indent: 0,
  });
  const idsOf = (tree: ConfigNode[]): string[] =>
    new RuleEngine()
      .run(tree, [echo])
      .map((r) => r.nodeId)
      .filter((id) => id.startsWith('password'));

  test('below a comment', () => {
    expect(idsOf([node('! line vty 0 4', 0, 'comment', [node('password all', 1, 'command')])])).toEqual([`password ${M}`]);
  });

  test('below a section whose own line holds a value', () => {
    expect(idsOf([node('username admin password 0 Example-Key-1 {', 0, 'section', [node('password all', 1, 'command')])])).toEqual([
      `password ${M}`,
    ]);
  });

  test('below a bare secret keyword', () => {
    expect(idsOf([node('secret', 0, 'section', [node('password all', 1, 'command')])])).toEqual([`password ${M}`]);
  });
});

describe('no path masks less than before', () => {
  const C = 'zqcanary';
  const shows = (line: string, context?: { snmp?: boolean; nested?: boolean }): string[] => {
    const out: string[] = [];
    if (maskSecretText(line, context).includes(C)) out.push('text');
    if (maskSecretWords(line, context).includes(C)) out.push('words');
    const at = line.indexOf(C);
    if (!secretSpans(line, context).some((s) => s.start <= at && s.end >= at + C.length)) out.push('spans');
    return out;
  };

  test('a keyword at an extra value is read too', () => {
    const cases: Array<[string, { snmp?: boolean; nested?: boolean }?]> = [
      [` password all authentication-mode ${C}`],
      [` password all auth sha ${C}`],
      [`community "read" password ${C}`, { snmp: true }],
      [`snmp-agent community "read" password ${C}`],
      [` password operator community ${C}`, { snmp: true }],
    ];
    for (const [line, context] of cases) expect(shows(line, context), line).toEqual([]);
    const results = JSON.stringify(new RuleEngine().run(parse('cisco-ios', `line vty 0 4\n password all authentication-mode ${C}\n`), [echo]));
    expect(results).not.toContain(C);
  });

  test('an option word after a storage word is masked', () => {
    const cases: Array<[string, string, { snmp?: boolean }?]> = [
      ['snmp-agent community cipher acl', 'acl'],
      ['snmp-agent community simple view', 'view'],
      ['community sha acl', 'acl', { snmp: true }],
      ['trap-community cipher ro', 'ro', { snmp: true }],
    ];
    for (const [line, word, context] of cases) {
      // a 2-letter word is too short to mask in free text (as before); its span still names it
      if (word.length > 2) expect(maskSecretWords(line, context), line).not.toMatch(new RegExp(`\\b${word}$`));
      expect(secretSpans(line, context).map((s) => line.slice(s.start, s.end)), line).toContain(word);
    }
  });

  test('a value after a storage word and an own skip word is masked', () => {
    for (const store of ['plaintext', 'sha', '7', 'key', 'cipher']) {
      expect(shows(`password ${store} manager ${C}`), store).toEqual([]);
      expect(shows(` password ${store} manager ${C}`), store).toEqual([]);
    }
    for (const store of ['cipher', 'sha', 'key']) {
      expect(shows(`community ${store} read ${C}`, { snmp: true }), store).toEqual([]);
      expect(shows(`snmp-agent community ${store} read ${C}`), store).toEqual([]);
    }
    for (const keepText of [false, true]) {
      const out = sanitizeConfig(`password plaintext manager ${C}\nsnmp-agent community cipher read ${C}\n`, { vendorId: 'huawei-vrp', keepText }).text;
      expect(out).not.toContain(C);
    }
  });

  // Hand-built trees: the line-section rule reaches every top-level statement after a `line` section
  const node = (id: string, line: number, children: ConfigNode[] = []): ConfigNode => ({
    id,
    type: children.length > 0 ? 'section' : 'command',
    rawText: id,
    params: id.split(' '),
    words: lexLine(id).words,
    children,
    source: 'base',
    loc: { startLine: line, endLine: line },
    indent: 0,
  });
  const idsOf = (tree: ConfigNode[]): string[] =>
    new RuleEngine()
      .run(tree, [echo])
      .map((r) => r.nodeId)
      .filter((id) => id.startsWith('password'));

  test('line sections: management console, any case, after other statements and sections', () => {
    expect(idsOf([node('management console', 0), node('password all', 1)])).toEqual([`password ${M}`]);
    expect(idsOf([node('Line VTY 0 4', 0), node('password all', 1)])).toEqual([`password ${M}`]);
    expect(idsOf([node('line vty', 0), node('hostname r1', 1), node('password complexity', 2)])).toEqual([`password ${M}`]);
    expect(idsOf([node('line vty', 0), node('interface x', 1, [node('description d', 2)]), node('password all', 3)])).toEqual([`password ${M}`]);
    expect(idsOf([node('hostname r1', 0), node('password all', 1)])).toEqual(['password all']);
  });
});

describe('split statements and shared tokens keep base masking', () => {
  const echoed = (vendor: string, config: string) => {
    const results = new RuleEngine().run(parse(vendor, config), [echo]);
    return { ids: results.map((r) => r.nodeId), text: JSON.stringify(results) };
  };

  test('the nodes cut from a default community line mask as for any other community', () => {
    const cases: Array<[string, string, string[]]> = [
      ['juniper-junos', 'set snmp community public authorization read-only\n', ['read-only']],
      ['juniper-junos', 'set snmp community public clients 192.0.2.0/24\n', ['192.0.2.0/24']],
      ['juniper-junos', 'set snmp community public view zqview\n', ['zqview']],
      ['juniper-junos', 'set snmp community private client-list-name mgmt-hosts\n', ['mgmt-hosts', 'client-list-name']],
      ['vyos', 'set service snmp community public authorization ro\n', ['authorization']],
      ['vyos', 'set service snmp community public client 198.51.100.1\n', ['198.51.100.1']],
      ['vyos', 'set service snmp community private network 192.0.2.0/24\n', ['192.0.2.0/24']],
      ['nokia-sros', '/configure system security snmp community "public" access-permissions r\n', ['access-permissions']],
      ['nokia-sros', '/configure system security snmp community "public" version v2c\n', ['v2c']],
    ];
    for (const [vendor, config, hidden] of cases) {
      const head = echoed(vendor, config);
      const other = echoed(vendor, config.replace(/public|private/, 'S3cretComm'));
      // every node id as for a community that is not a default: only the name itself is shown
      expect(head.ids.map((id) => id.replace(/"?(?:public|private)"?/, M)), config).toEqual(other.ids);
      // messages show the words after the name no more often than for any other community
      const count = (text: string, word: string): number => text.split(word).length - 1;
      for (const word of hidden) expect(count(head.text, word), `${config} ${word}`).toBeLessThanOrEqual(count(other.text, word));
    }
  });

  test('a default word on a token another reading takes as a password stays masked', () => {
    const lines: Array<[string, string]> = [
      ['aruba-wlc', 'mgmt-user admin trap-community public\n'],
      ['extreme-exos', 'create account admin trap-community public\n'],
      ['cisco-ios', 'line vty 0 4\n password manager user-name community "public"\n'],
      ['cisco-ios', 'line vty 0 4\n password operator trap-community=public\n'],
    ];
    for (const [vendor, config] of lines) {
      expect(echoed(vendor, config).text, config).not.toMatch(/\bpublic\b/);
      for (const keepText of [false, true]) {
        // the password reading wins over the community reading, in the sanitiser too
        expect(sanitizeConfig(config, { vendorId: vendor, keepText }).text, `${config} ${keepText}`).not.toMatch(/\bpublic\b/);
      }
    }
    for (const line of ['mgmt-user admin trap-community public', ' password operator trap-community=public']) {
      expect(maskSecretWords(line)).not.toContain('public');
      const at = line.indexOf('public');
      expect(secretSpans(line).some((s) => s.start <= at && s.end >= at + 'public'.length), line).toBe(true);
    }
  });

  test('punctuation after a default name is masked with the tail, as before', () => {
    expect(maskSecretText('community=private { S3cret-Example', { snmp: true })).toBe(`community=private ${M}`);
    expect(maskSecretText('community=private { zqcanary', { snmp: true })).toBe(`community=private ${M}`);
    expect(maskSecretText('community public {', { snmp: true })).toBe('community public {');
  });

  test('the engine node id shows the name and masks the tail', () => {
    expect(echoed('cisco-ios', 'snmp-server community public RO 99\n').ids).toContain(`snmp-server community public ${M}`);
  });

  test('an extra value keeps its keyword: an index is never shown', () => {
    const line = 'snmp-community cipher read public';
    expect(maskSecretWords(line, { snmp: true })).not.toContain('public');
    expect(secretSpans(line, { snmp: true }).map((s) => line.slice(s.start, s.end))).toContain('public');
  });
});

describe('a keyword behind a value that moved is still read', () => {
  const C = 'zqcanary';
  type Context = { snmp?: boolean; nested?: boolean };
  const spans = (line: string, context?: Context): string[] => secretSpans(line, context).map((s) => line.slice(s.start, s.end));

  // Before `all` was a user level and before `undo`/`no` lines were read as the VRP form, the word after the
  // keyword was the value and the keyword behind it was read next, so its value was masked. Each row gives the
  // line, then `maskSecretText`, `maskSecretWords` and the span texts: the earlier masking of the last word,
  // with the value moved to where it now is.
  const rows: Array<[string, string, string, string[], Context?]> = [
    ['password all authentication-mode zqcanary', `password all ${M}`, `password all ${M} ${M}`, ['authentication-mode', C]],
    ['password all auth sha zqcanary', `password all ${M}`, `password all auth sha ${M}`, ['auth', C]],
    ['password all trap-community zqcanary', `password all ${M}`, `password all ${M} ${M}`, ['trap-community', C]],
    [
      'password all user-name admin authentication-mode zqcanary',
      `password all user-name ${M}`,
      `password all user-name ${M} ${M} ${M}`,
      ['admin', 'authentication-mode', C],
    ],
    ['undo snmp-agent community read auth sha zqcanary', `undo snmp-agent community read ${M}`, `undo snmp-agent community read auth sha ${M}`, ['auth', C]],
    [' no community read privacy aes zqcanary', ` no community read ${M}`, ` no community read ${M} aes ${M}`, ['privacy', C], { snmp: true }],
    [
      ' password manager authentication-mode authentication-mode zqcanary',
      ` password ${M}`,
      ` password ${M} ${M} ${M} ${M}`,
      ['manager', 'authentication-mode', 'authentication-mode', C],
    ],
    [
      ' password operator trap-community trap-community zqcanary',
      ` password ${M}`,
      ` password ${M} ${M} ${M} ${M}`,
      ['operator', 'trap-community', 'trap-community', C],
    ],
    [
      ' password port-access authentication-mode authentication-mode zqcanary',
      ` password ${M}`,
      ` password ${M} ${M} ${M} ${M}`,
      ['port-access', 'authentication-mode', 'authentication-mode', C],
    ],
  ];

  test('maskSecretText, maskSecretWords and secretSpans mask the value of that keyword', () => {
    for (const [line, text, words, parts, context] of rows) {
      expect(maskSecretText(line, context), line).toBe(text);
      expect(maskSecretWords(line, context), line).toBe(words);
      expect(spans(line, context), line).toEqual(parts);
      // in a section of its own (`password all`, `password manager`) or at top level (`undo`, `no`): never shown
      for (const nested of [true, false]) {
        const other = { ...context, nested };
        expect(maskSecretText(line, other), line).not.toContain(C);
        expect(maskSecretWords(line, other), line).not.toContain(C);
        expect(spans(line, other), line).toContain(C);
      }
    }
  });

  test('a keyword that only the earlier scan read keeps that scan going', () => {
    // `authentication-mode sha privacy-mode aes` has no value now; before, its value was `privacy-mode` and `auth sha <v>` was read
    const line = `password all authentication-mode sha privacy-mode aes auth sha ${C}`;
    expect(maskSecretWords(line)).toBe(`password all ${M} sha privacy-mode aes auth sha ${M}`);
    expect(spans(line)).toEqual(['authentication-mode', 'auth', C]);
    expect(maskSecretText(line)).toBe(`password all ${M}`);
  });

  test('the engine and the sanitiser (both keepText values)', () => {
    const cases: Array<[string, string, string, string, string]> = [
      [
        'aruba-aosswitch',
        `password all authentication-mode ${C}\n`,
        `password all ${M}`,
        `Line "password all ${M} ${M}" (raw password all ${M} ${M}) has value all ${M} ${M}`,
        'password all sfsecret-1 sfsecret-2\n',
      ],
      [
        'cisco-ios',
        `password all auth sha ${C}\n`,
        `password all ${M}`,
        `Line "password all auth sha ${M}" (raw password all auth sha ${M}) has value all auth sha ${M}`,
        'password all sfsecret-1 sha sfsecret-2\n',
      ],
      [
        'huawei-vrp',
        `undo snmp-agent community read auth sha ${C}\n`,
        `undo snmp-agent community read ${M}`,
        `Line "undo snmp-agent community read auth sha ${M}" (raw undo snmp-agent community read auth sha ${M}) has value snmp-agent community read auth sha ${M}`,
        'undo snmp-agent community read sfcommunity-1 sha sfsecret-1\n',
      ],
      [
        'huawei-vrp',
        `snmp-agent\n undo community read privacy aes ${C}\n`,
        `undo community read ${M}`,
        `Line "undo community read ${M} aes ${M}" (raw undo community read ${M} aes ${M}) has value community read ${M} aes ${M}`,
        'snmp-agent\n undo community read sfcommunity-1 aes sfsecret-1\n',
      ],
      [
        'cisco-ios',
        `snmp-server\n no community read privacy aes ${C}\n`,
        `no community read ${M}`,
        `Line "no community read ${M} aes ${M}" (raw no community read ${M} aes ${M}) has value community read ${M} aes ${M}`,
        'snmp-server\n no community read sfcommunity-1 aes sfsecret-1\n',
      ],
      [
        'cisco-ios',
        `line vty 0 4\n password manager authentication-mode authentication-mode ${C}\n`,
        `password ${M}`,
        `Line "password ${M} ${M} ${M} ${M}" (raw password ${M} ${M} ${M} ${M}) has value ${M} ${M} ${M} ${M}`,
        'line vty 0 4\n password sfsecret-1 sfsecret-2 sfsecret-2 sfsecret-3\n',
      ],
      [
        'cisco-ios',
        `line vty 0 4\n password operator trap-community trap-community ${C}\n`,
        `password ${M}`,
        `Line "password ${M} ${M} ${M} ${M}" (raw password ${M} ${M} ${M} ${M}) has value ${M} ${M} ${M} ${M}`,
        // every word of a line password is a password word, never a community
        'line vty 0 4\n password sfsecret-1 sfsecret-2 sfsecret-2 sfsecret-3\n',
      ],
    ];
    for (const [vendor, config, id, message, sanitised] of cases) {
      const results = new RuleEngine().run(parse(vendor, config), [echo]).filter((r) => !r.nodeId.startsWith('virtual_root'));
      const last = results[results.length - 1];
      expect(last?.nodeId, config).toBe(id);
      expect(last?.message, config).toBe(message);
      expect(JSON.stringify(results), config).not.toContain(C);
      for (const keepText of [false, true]) {
        expect(sanitizeConfig(config, { vendorId: vendor, keepText }).text, `${config} keepText=${keepText}`).toBe(sanitised);
      }
    }
  });

  test('after undo or no, a word that is not the access word is the name, and the word the VRP form names is masked too', () => {
    // as before: the word after `community` is masked; the lower-case word behind it was shown and is now masked as well
    expect(maskSecretText(`undo snmp-agent community cipher ${C}`)).toBe(`undo snmp-agent community ${M}`);
    expect(maskSecretWords(`undo snmp-agent community cipher ${C}`)).toBe(`undo snmp-agent community ${M} ${M}`);
    expect(spans(`undo snmp-agent community cipher ${C}`)).toEqual(['cipher', C]);
    expect(maskSecretWords(` undo community cipher ${C}`, { snmp: true })).toBe(` undo community ${M} ${M}`);
    // a default name there is not in the place of the name: masked, as before
    expect(maskSecretText('undo snmp-agent community password 0 public')).toBe(`undo snmp-agent community ${M}`);
    expect(spans('undo snmp-agent community password 0 public')).toEqual(['password', 'public']);
    expect(maskSecretWords(' no community encrypted "Private" system', { snmp: true })).toBe(` no community ${M} "${M}" system`);
    // the access word still leads to the name, and a default name after it is shown
    expect(maskSecretWords('undo snmp-agent community read cipher S3cret-Example')).toBe(`undo snmp-agent community read cipher ${M}`);
    expect(maskSecretText(' undo community read public', { snmp: true })).toBe(' undo community read public');
    const results = new RuleEngine().run(parse('huawei-vrp', `undo snmp-agent community cipher ${C}\n`), [echo]);
    expect(JSON.stringify(results)).not.toContain(C);
    for (const keepText of [false, true]) {
      expect(sanitizeConfig(`undo snmp-agent community cipher ${C}\n`, { vendorId: 'huawei-vrp', keepText }).text).toBe(
        'undo snmp-agent community sfcommunity-1 sfcommunity-2\n'
      );
    }
  });

  test('a value found only by the earlier scan is masked, never shown as a default name', () => {
    // the second `community` is the name by the VRP form; before, it was a keyword and the word behind it its value
    for (const [line, words, parts] of [
      ['undo snmp-agent community read community public', `undo snmp-agent community read community ${M}`, ['community', 'public']],
      ['undo snmp-agent community read community "Private"', `undo snmp-agent community read community "${M}"`, ['community', 'Private']],
      ['password all trap-community public', `password all ${M} ${M}`, ['trap-community', 'public']],
    ] as Array<[string, string, string[]]>) {
      expect(maskSecretText(line), line).toBe(line.replace(/(all|read) .*$/, `$1 ${M}`));
      expect(maskSecretWords(line), line).toBe(words);
      expect(spans(line), line).toEqual(parts);
    }
  });

  test('the argument of user-name, type, address, hostname or level behind the word that was the value stays masked', () => {
    // before, `all` (or the access word after `undo`/`no`) was the value and everything behind it was masked with it
    const cases: Array<[string, string, string, string[]]> = [
      ['password all plaintext user-name zqcanary password', `password all plaintext user-name ${M}`, `password all plaintext user-name ${M} password`, [C, 'password']],
      ['password all user-name Zq-Canary1 plaintext S3cret-Example', `password all user-name ${M}`, `password all user-name ${M} plaintext ${M}`, ['Zq-Canary1', 'S3cret-Example']],
      ['password all type zqcanary plaintext S3cret-Example', `password all type ${M}`, `password all type ${M} plaintext ${M}`, [C, 'S3cret-Example']],
      [
        'undo snmp-agent community read user-name zqcanary cipher S3cret-Example',
        `undo snmp-agent community read user-name ${M}`,
        `undo snmp-agent community read user-name ${M} cipher ${M}`,
        [C, 'S3cret-Example'],
      ],
    ];
    for (const [line, text, words, parts] of cases) {
      expect(maskSecretText(line), line).toBe(text);
      expect(maskSecretWords(line), line).toBe(words);
      expect(spans(line), line).toEqual(parts);
    }
    // such an argument is never a community: a default name there is masked like any other word
    expect(maskSecretWords('undo snmp-agent community read user-name public cipher S3cret-Example')).toBe(
      `undo snmp-agent community read user-name ${M} cipher ${M}`
    );
    // behind a user level that was one before, and on the VRP form itself, the argument is shown as before
    const manager = 'password manager user-name admin plaintext S3cret-Example';
    expect(maskSecretText(manager)).toBe(`password manager user-name admin plaintext ${M}`);
    const vrp = 'snmp-agent community read user-name admin cipher S3cret-Example';
    expect(maskSecretText(vrp)).toBe(`snmp-agent community read user-name admin cipher ${M}`);
    // through the engine and the sanitiser
    const config = `password all user-name ${C} plaintext S3cret-Example\n`;
    const results = new RuleEngine().run(parse('aruba-aosswitch', config), [echo]);
    expect(JSON.stringify(results)).not.toContain(C);
    for (const keepText of [false, true]) expect(sanitizeConfig(config, { vendorId: 'aruba-aosswitch', keepText }).text).not.toContain(C);
  });

  test('a default name read only by the earlier scan: a name= setting and a FortiGate name', () => {
    // the argument of `user-name` is masked whole, and the name= reading of it never shows a default name
    const setting = 'password all user-name community=public zqword';
    expect(maskSecretWords(setting, { snmp: true })).toBe(`password all user-name community=${M} ${M}`);
    expect(spans(setting, { snmp: true })).toEqual(['community=public', 'zqword']);
    // `set name <v>` behind the value now: before, it was read, and the name was masked
    const fortigate = 'password all user-name set name public';
    expect(maskSecretWords(fortigate, { snmp: true })).toBe(`password all user-name ${M} ${M} ${M}`);
    expect(spans(fortigate, { snmp: true })).toEqual(['set', 'name', 'public']);
  });

  test('a word with a whole-word reading and a name= reading is masked whole, as before', () => {
    const line = ' snmp-community "read" community community name=public';
    expect(maskSecretWords(line, { snmp: true, nested: false })).toBe(` snmp-community "${M}" community community ${M}=${M}`);
    expect(spans(line, { snmp: true, nested: false })).toEqual(['read', 'community', 'community', 'name=public']);
  });

  test('after undo or no, the word the VRP form names is read strictly: an access word behind a storage word is that name', () => {
    expect(maskSecretWords('undo snmp-agent community cipher read zqword')).toBe(`undo snmp-agent community ${M} ${M} zqword`);
    expect(spans('undo snmp-agent community cipher read zqword')).toEqual(['cipher', 'read']);
    // scanning goes on behind that name too: the keyword there was read when the form's name was the only value
    const line = 'no community secret community password zqcanary';
    expect(maskSecretWords(line, { snmp: true })).toBe(`no community secret community password ${M}`);
    expect(spans(line, { snmp: true })).toEqual(['secret', 'community', 'password', 'zqcanary']);
    expect(maskSecretText(line, { snmp: true })).toBe(`no community ${M}`);
  });

  test('the word that was the password before stays masked where it is now a word behind the value', () => {
    // before, every user level was passed over and `all` was the password; now the second `manager` is
    const cases: Array<[string, string, string[]]> = [
      ['password manager manager all "zqhcnry"', `password ${M} ${M} ${M} "${M}"`, ['manager', 'all', 'zqhcnry']],
      [' password manager all zqhcnry', ` password ${M} ${M} ${M}`, ['manager', 'all', 'zqhcnry']],
      ['password operator all', `password operator ${M}`, ['all']],
    ];
    for (const [line, words, parts] of cases) {
      expect(maskSecretWords(line), line).toBe(words);
      expect(spans(line), line).toEqual(parts);
    }
    // right after `password` at top level it is the user level: shown
    expect(maskSecretWords('password all plaintext S3cret-Example')).toBe(`password all plaintext ${M}`);
  });

  test('a FortiGate community name is passed over by both scans, as before', () => {
    // `set name <v>`: the name is the value and is not read as a keyword, so the word behind it is an option
    expect(maskSecretWords('set name encrypted zqword', { snmp: true })).toBe(`set name ${M} zqword`);
    expect(spans('set name encrypted zqword', { snmp: true })).toEqual(['encrypted']);
    expect(maskSecretText('set name encrypted zqword', { snmp: true })).toBe(`set name ${M}`);
  });

  test('the words this masking shows on purpose stay shown', () => {
    // password policy, user level and algorithm words
    for (const line of [
      'password all',
      'password complexity',
      'no password complexity',
      'password encryption aes',
      'snmp-agent usm-user v3 admin authentication-mode sha',
      'snmp-agent usm-user v3 admin authentication-mode md5',
      'snmp-agent usm-user v3 admin authentication-mode md5 privacy-mode des56',
    ]) {
      expect(maskSecretText(line), line).toBe(line);
      expect(maskSecretWords(line), line).toBe(line);
      expect(spans(line), line).toEqual([]);
    }
    expect(maskSecretText('password all plaintext S3cret-Example')).toBe(`password all plaintext ${M}`);
    expect(maskSecretWords('password all plaintext S3cret-Example')).toBe(`password all plaintext ${M}`);
    expect(spans('password all plaintext S3cret-Example')).toEqual(['S3cret-Example']);
    // the default community names, in the place of the community
    for (const [line, context] of [
      ['snmp-server community public', undefined],
      ['snmp-server host 198.51.100.1 version 2c public', undefined],
      ['snmp-agent community read private', undefined],
      [' community "public";', { snmp: true }],
    ] as Array<[string, Context | undefined]>) {
      expect(maskSecretText(line, context), line).toBe(line);
      expect(maskSecretWords(line, context), line).toBe(line);
      expect(spans(line, context), line).toEqual([]);
    }
    expect(maskSecretText('snmp-server community public RO 99')).toBe(`snmp-server community public ${M}`);
    expect(maskSecretWords('snmp-server community public RO 99')).toBe('snmp-server community public RO 99');
  });
});

describe('default community names: split statements and shared words', () => {
  const ids = (vendor: string, config: string): string[] =>
    new RuleEngine()
      .run(parse(vendor, config), [echo])
      .filter((r) => !r.nodeId.startsWith('virtual_root'))
      .map((r) => r.nodeId);
  const messages = (vendor: string, config: string): string[] =>
    new RuleEngine()
      .run(parse(vendor, config), [echo])
      .filter((r) => !r.nodeId.startsWith('virtual_root'))
      .map((r) => r.message);

  test('the nodes cut from a community line, as literal ids and messages', () => {
    // The ids and the tail message are those given before default names were shown, with only the name in
    // place of its mask (`community ****` > `community public`); the tail was `**** ****` then and still is.
    const cases: Array<[string, string, string[], string]> = [
      [
        'juniper-junos',
        'set snmp community public authorization read-only\n',
        ['snmp', 'community public', `${M} ${M}`],
        `Line "${M} ${M}" (raw set snmp community public ${M} ${M}) has value ${M}`,
      ],
      [
        'juniper-junos',
        'set snmp community public clients 192.0.2.0/24\n',
        ['snmp', 'community public', `${M} ${M}`],
        `Line "${M} ${M}" (raw set snmp community public ${M} ${M}) has value ${M}`,
      ],
      [
        'juniper-junos',
        'set snmp community public view zqview\n',
        ['snmp', 'community public', `${M} ${M}`],
        `Line "${M} ${M}" (raw set snmp community public ${M} ${M}) has value ${M}`,
      ],
      [
        'juniper-junos',
        'set snmp community private client-list-name mgmt-hosts\n',
        ['snmp', 'community private', `${M} ${M}`],
        `Line "${M} ${M}" (raw set snmp community private ${M} ${M}) has value ${M}`,
      ],
      // a community that is not a default name: the same ids, the name masked
      [
        'juniper-junos',
        'set snmp community S3cretComm view zqview\n',
        ['snmp', `community ${M}`, `${M} ${M}`],
        `Line "${M} ${M}" (raw set snmp community ${M} ${M} ${M}) has value ${M}`,
      ],
      [
        'juniper-junos',
        'set snmp community S3cretComm authorization read-only\n',
        ['snmp', `community ${M}`, `${M} ${M}`],
        `Line "${M} ${M}" (raw set snmp community ${M} ${M} ${M}) has value ${M}`,
      ],
      [
        'vyos',
        'set service snmp community public authorization ro\n',
        ['service', 'snmp', 'community public', `${M} ro`],
        `Line "${M} ro" (raw set service snmp community public ${M} ro) has value ro`,
      ],
      [
        'vyos',
        'set service snmp community public client 198.51.100.1\n',
        ['service', 'snmp', 'community public', `${M} ${M}`],
        `Line "${M} ${M}" (raw set service snmp community public ${M} ${M}) has value ${M}`,
      ],
      [
        'vyos',
        'set service snmp community private network 192.0.2.0/24\n',
        ['service', 'snmp', 'community private', `${M} ${M}`],
        `Line "${M} ${M}" (raw set service snmp community private ${M} ${M}) has value ${M}`,
      ],
      [
        'nokia-sros',
        '/configure system security snmp community "public" access-permissions r\n',
        ['configure', 'system', 'security', 'snmp', 'community "public"', `${M} r`],
        `Line "${M} r" (raw ${M} r) has value r`,
      ],
      [
        'nokia-sros',
        '/configure system security snmp community "public" version v2c\n',
        ['configure', 'system', 'security', 'snmp', 'community "public"', `${M} ${M}`],
        `Line "${M} ${M}" (raw ${M} ${M}) has value ${M}`,
      ],
    ];
    for (const [vendor, config, expected, tail] of cases) {
      expect(ids(vendor, config), config).toEqual(expected);
      expect(messages(vendor, config).at(-1), config).toBe(tail);
    }
  });

  test('a node cut from the tail of a value that is itself `community <default name>` is masked, as before', () => {
    // Decision: a node that is all part of another secret's value is masked whatever it reads as. The cut text
    // `community private` has no place of its own: it is the tail of the first community here, and the tail of a
    // password in the last case. So its id is `community ****`, as before default names were shown, and that
    // word is masked in the node's own message. The first community of the line keeps its name. Read as one
    // line, each `community` keyword has its own value, so `maskSecretWords` shows both names, and
    // `maskSecretText` masks everything behind the first.
    const cases: Array<[string, string, string[], string]> = [
      [
        'juniper-junos',
        'set snmp community public community private\n',
        ['snmp', 'community public', `community ${M}`],
        `Line "community ${M}" (raw set snmp community public community ${M}) has value ${M}`,
      ],
      [
        'juniper-junos',
        'set snmp community private community public\n',
        ['snmp', 'community private', `community ${M}`],
        `Line "community ${M}" (raw set snmp community private community ${M}) has value ${M}`,
      ],
      [
        'juniper-junos',
        'set snmp community S3cretComm community private\n',
        ['snmp', `community ${M}`, `community ${M}`],
        `Line "community ${M}" (raw set snmp community ${M} community ${M}) has value ${M}`,
      ],
      [
        'juniper-junos',
        'set snmp community public community S3cretComm\n',
        ['snmp', 'community public', `community ${M}`],
        `Line "community ${M}" (raw set snmp community public community ${M}) has value ${M}`,
      ],
      [
        'vyos',
        'set service snmp community public community private\n',
        ['service', 'snmp', 'community public', `community ${M}`],
        `Line "community ${M}" (raw set service snmp community public community ${M}) has value ${M}`,
      ],
      [
        'nokia-sros',
        '/configure system security snmp community "public" community "private"\n',
        ['configure', 'system', 'security', 'snmp', 'community "public"', `community ${M}`],
        `Line "community "${M}"" (raw community "${M}") has value ${M}`,
      ],
    ];
    for (const [vendor, config, expected, tail] of cases) {
      expect(ids(vendor, config), config).toEqual(expected);
      expect(messages(vendor, config).at(-1), config).toBe(tail);
    }
    // the tail of a password
    const usm = 'set snmp v3 usm local-engine user u authentication-sha authentication-password hunter2 community public\n';
    expect(ids('juniper-junos', usm).slice(-2)).toEqual([M, `community ${M}`]);
    expect(messages('juniper-junos', usm).at(-1)).toBe(
      `Line "community ${M}" (raw set snmp v3 usm local-engine user u authentication-sha authentication-password ${M} community ${M}) has value ${M}`
    );
    // the line read as one line
    expect(maskSecretText('set snmp community public community private')).toBe(`set snmp community public ${M}`);
    expect(maskSecretWords('set snmp community public community private')).toBe('set snmp community public community private');
    // statements of their own keep their names
    const brace = 'snmp {\n    community public;\n    community private {\n        authorization read-only;\n    }\n}\n';
    expect(ids('juniper-junos', brace)).toEqual(['snmp', 'community public', 'community private', 'authorization read-only']);
  });

  test('a word with two community readings is shown only when both show it: every path agrees', () => {
    // `snmp-community` is the host here and also a keyword whose value is an index: masked, as before
    const line = 'snmp-server host snmp-community public';
    expect(maskSecretText(line)).toBe(`snmp-server host snmp-community ${M}`);
    expect(maskSecretWords(line)).toBe(`snmp-server host snmp-community ${M}`);
    expect(secretSpans(line).map((s) => [line.slice(s.start, s.end), s.kind])).toEqual([['public', 'community']]);
    expect(ids('cisco-ios', `${line}\n`)).toEqual([`snmp-server host snmp-community ${M}`]);
    // one reading: shown in every path
    const host = 'snmp-server host 198.51.100.1 version 2c public';
    expect(maskSecretText(host)).toBe(host);
    expect(maskSecretWords(host)).toBe(host);
    expect(secretSpans(host)).toEqual([]);
    expect(ids('cisco-ios', `${host}\n`)).toEqual([host]);
  });
});

describe('a line password is masked whole in every path', () => {
  type Context = { snmp?: boolean; nested?: boolean };
  const spans = (line: string, context?: Context): string[] => secretSpans(line, context).map((s) => line.slice(s.start, s.end));

  // Inside a section the value of `password` may hold spaces (`line vty 0 4` > `password operator 52`): every
  // word from its first on is the password, a short number and a keyword too. Before, the user level was shown
  // and the number replaced; no word of it is shown now.
  const sections: Array<[string, string, string]> = [
    ['cisco-ios', 'line vty 0 4\n password operator 52\n', 'line vty 0 4\n password sfsecret-1 sfsecret-2\n'],
    ['cisco-ios', 'line vty 0 4\n password manager 7\n', 'line vty 0 4\n password sfsecret-1 sfsecret-2\n'],
    ['cisco-ios', 'line con 0\n password port-access 123\n', 'line con 0\n password sfsecret-1 sfsecret-2\n'],
    ['cisco-ios', 'interface Gi0/1\n password port-access 123\n', 'interface Gi0/1\n password sfsecret-1 sfsecret-2\n'],
    ['cisco-nxos', 'line vty\n  password operator 52\n', 'line vty\n  password sfsecret-1 sfsecret-2\n'],
    ['arista-eos', 'management console\n   password manager 7\n', 'management console\n   password sfsecret-1 sfsecret-2\n'],
    ['huawei-vrp', 'user-interface vty 0 4\n password operator 52\n', 'user-interface vty 0 4\n password sfsecret-1 sfsecret-2\n'],
    [
      'juniper-junos',
      'system {\n    login {\n        password operator 52;\n    }\n}\n',
      'system {\n    login {\n        password sfsecret-1 sfsecret-2;\n    }\n}\n',
    ],
    ['cisco-ios', 'line vty 0 4\n password foo 52\n', 'line vty 0 4\n password sfsecret-1 sfsecret-2\n'],
    ['cisco-ios', 'line vty 0 4\n password secret manager secret\n', 'line vty 0 4\n password sfsecret-1 sfsecret-2 sfsecret-1\n'],
    ['cisco-ios', 'line vty 0 4\n password my secret 9 words\n', 'line vty 0 4\n password sfsecret-1 sfsecret-2 sfsecret-3 sfsecret-4\n'],
    ['cisco-ios', 'line vty 0 4\n password snmp-server community public\n', 'line vty 0 4\n password sfsecret-1 sfsecret-2 sfsecret-3\n'],
  ];

  test('the sanitiser replaces every word of it, with both keepText values', () => {
    for (const [vendor, config, expected] of sections) {
      for (const keepText of [false, true]) {
        expect(sanitizeConfig(config, { vendorId: vendor, keepText }).text, `${config} keepText=${keepText}`).toBe(expected);
      }
    }
    // a storage word in front of the value stays, as before
    expect(sanitizeConfig('line vty 0 4\n password 7 094F471A1A0A\n login\n', { vendorId: 'cisco-ios' }).text).toMatch(/^line vty 0 4\n password 7 \S+\n login\n$/);
  });

  test('the engine: node id and message show no word of it', () => {
    for (const [vendor, config] of sections) {
      const results = new RuleEngine().run(parse(vendor, config), [echo]).filter((r) => r.nodeId.startsWith('password'));
      expect(results.length, config).toBe(1);
      const words = (/password (.*?);?\n/.exec(config)?.[1] ?? '').split(' ');
      const masks = words.map(() => M).join(' ');
      expect(results[0]?.nodeId, config).toBe(`password ${M}`);
      expect(results[0]?.message, config).toBe(`Line "password ${masks}" (raw password ${masks}${config.includes(';') ? ';' : ''}) has value ${masks}`);
    }
  });

  test('maskSecretText, maskSecretWords and secretSpans', () => {
    const rows: Array<[string, string, string, string[]]> = [
      ['password operator 52', `password ${M}`, `password ${M} ${M}`, ['operator', '52']],
      ['password manager 7', `password ${M}`, `password ${M} ${M}`, ['manager', '7']],
      ['password port-access 123', `password ${M}`, `password ${M} ${M}`, ['port-access', '123']],
      ['password my secret 9 words', `password ${M}`, `password ${M} ${M} ${M} ${M}`, ['my', 'secret', '9', 'words']],
      ['password operator community public', `password ${M}`, `password ${M} ${M} ${M}`, ['operator', 'community', 'public']],
      ['password 7 key 52', `password 7 key ${M}`, `password 7 key ${M}`, ['52']],
      // a storage word in front that stands in the password again is part of it, with every word behind it
      ['password secret manager secret', `password ${M}`, `password ${M} ${M} ${M}`, ['secret', 'manager', 'secret']],
      ['password cipher 7 zqword cipher', `password ${M}`, `password ${M} ${M} ${M} ${M}`, ['cipher', '7', 'zqword', 'cipher']],
    ];
    for (const [line, text, words, parts] of rows) {
      for (const [shape, context] of [
        [line, { nested: true }],
        [` ${line}`, undefined],
        [line, { snmp: true, nested: true }],
      ] as Array<[string, Context | undefined]>) {
        const lead = shape.startsWith(' ') ? ' ' : '';
        expect(maskSecretText(shape, context), shape).toBe(lead + text);
        expect(maskSecretWords(shape, context), shape).toBe(lead + words);
        expect(spans(shape, context), shape).toEqual(parts);
      }
    }
    // such a word is never a key number: the span says so
    expect(secretSpans('password operator 52', { nested: true }).map((s) => s.earlier ?? false)).toEqual([true, true]);
    expect(sanitizeConfig('line vty 0 4\n password "52" zqword\n', { vendorId: 'cisco-ios' }).text).toBe('line vty 0 4\n password "sfsecret-1" sfsecret-2\n');
    // at top level the first word is the user level, as before
    expect(maskSecretWords('password operator plaintext S3cret-Example', { nested: false })).toBe(`password operator plaintext ${M}`);
  });

  test('top level: a short number that the earlier reading took for a value is replaced by the sanitiser', () => {
    for (const [vendor, config, expected] of [
      ['aruba-aosswitch', 'password all authentication-mode 4\n', 'password all sfsecret-1 sfsecret-2\n'],
      ['huawei-vrp', 'undo snmp-agent community read authentication-mode 4\n', 'undo snmp-agent community read sfcommunity-1 sfsecret-1\n'],
      ['aruba-aosswitch', 'password manager manager 4\n', 'password manager sfsecret-1 sfsecret-2\n'],
    ] as Array<[string, string, string]>) {
      for (const keepText of [false, true]) expect(sanitizeConfig(config, { vendorId: vendor, keepText }).text, config).toBe(expected);
    }
  });

  test('a number in the place of a key number behind a user level is shown by maskSecretText, as behind manager', () => {
    // pinned so that a change is deliberate: the line is cut at the value, and the number is a key number by the tables
    expect(maskSecretText('password all 52 sha1 zqval')).toBe(`password all 52 sha1 ${M}`);
    expect(maskSecretText('password manager 52 sha1 zqval')).toBe(`password manager 52 sha1 ${M}`);
    expect(maskSecretText('undo snmp-agent community read 52 cipher zqval')).toBe(`undo snmp-agent community read 52 cipher ${M}`);
    // the number as the value itself is masked
    expect(maskSecretText('password all 52')).toBe(`password all ${M}`);
  });

  test('a word behind the value as it was read before is passed over by that scan too', () => {
    const line = 'complexity usm-community key=zqe2eqv name=zqe3eqv';
    expect(maskSecretWords(line)).toBe(`complexity usm-community key=${M} ${M}=${M}`);
    expect(spans(line)).toEqual(['key=zqe2eqv', 'name=zqe3eqv']);
  });
});
