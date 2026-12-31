import { describe, expect, test } from 'bun:test';
import { CiscoIOSSchema, ConfigDocument, SchemaAwareParser } from '../src';
import { extractConsistency } from '../src/consistency/extract';

function document(config: string, source: 'base' | 'snippet' = 'base', startLine = 0): ConfigDocument {
  const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema, source, startLine });
  return ConfigDocument.from({
    text: config,
    roots: parser.parse(config),
    vendor: CiscoIOSSchema,
    inputFormat: parser.getInputFormat(),
    warnings: parser.getWarnings(),
    startLine,
  });
}

function profile(...lines: string[]) {
  return extractConsistency(document(lines.join('\n')), 'cisco-ios')!;
}

const empty = { values: [], lines: [] };

describe('IOS consistency evidence', () => {
  test('normalizes explicit endpoints and inbound bindings, retaining source lines', () => {
    const read = profile(
      'hostname sample-router',
      'ntp server vrf Mgmt Time.Example. prefer',
      'ntp server vrf Mgmt time.example',
      'ip name-server vrf Mgmt 192.0.2.53 2001:DB8::53',
      'logging host 192.0.2.80 vrf Mgmt transport tcp port 5514',
      'logging 192.0.2.81',
      'radius server RAD',
      ' address ipv4 192.0.2.181 auth-port 1812 acct-port 1813',
      ' key 7 synthetic-radius-secret',
      '!',
      'tacacs-server host AUTH.Example. key 7 synthetic-tacacs-secret',
      'line vty 0 1',
      ' access-class VTY in vrf-also',
      ' ipv6 access-class VTY6 out',
    );

    expect(read).toMatchObject({
      hostname: 'sample-router',
      ntp: { values: ['time.example vrf Mgmt'], lines: [2, 3] },
      dns: { values: ['192.0.2.53 vrf Mgmt', '2001:db8:0:0:0:0:0:53 vrf Mgmt'], lines: [4] },
      syslog: { values: ['192.0.2.80 tcp 5514 vrf Mgmt', '192.0.2.81'], lines: [5, 6] },
      aaa: { values: ['radius 192.0.2.181 auth-port 1812 acct-port 1813', 'tacacs+ auth.example'], lines: [8, 11] },
      managementAcl: { values: ['vty 0-1 ipv4 VTY vrf-also'], lines: [13] },
      vtyIssues: [{
        kind: 'undefined', range: '0-1', family: 'ipv4', acl: 'VTY',
        reason: 'VTY 0–1 references IPv4 ACL VTY, which is not defined in this capture.', lines: [13],
      }],
    });
    expect(JSON.stringify(read)).not.toContain('synthetic-');
  });

  test('preserves the spelling of a reliable top-level hostname', () => {
    const read = profile('version 17.9\r', 'HoStNaMe\tSW-East_01 \r', 'hostname SW-East_01', 'end');
    expect(read.hostname).toBe('SW-East_01');
    expect(read.issues).toBeUndefined();
  });

  test('ignores hostname lookalikes in nested commands, comments, banners and secrets', () => {
    const lookalikes = [
      '! hostname synthetic-comment',
      'username operator secret 0 hostname synthetic-secret',
      'banner motd ^C',
      'hostname synthetic-banner',
      '^C',
      'interface GigabitEthernet0/1',
      ' hostname synthetic-nested',
      '!',
    ];
    expect(profile(...lookalikes).hostname).toBeUndefined();
    const read = profile(...lookalikes, 'hostname Switch-01');
    expect(read.hostname).toBe('Switch-01');
    expect(JSON.stringify(read)).not.toContain('synthetic-');
  });

  test.each([
    ['conflicting name', 'hostname OtherSwitch'],
    ['conflicting case', 'hostname switch-01'],
    ['negation', 'no hostname'],
    ['reset', 'DEFAULT hostname Switch-01'],
    ['missing argument', 'hostname'],
    ['quoted argument', 'hostname "quoted-name"'],
    ['extra argument', 'hostname Switch-01 extra-value'],
    ['file path', 'hostname /private/switch.cfg'],
    ['control character', 'hostname Switch\x1b-01'],
    ['empty domain label', 'hostname Switch..Example'],
    ['ambiguous placement', 'object-group network SERVERS\nhostname Switch-01'],
  ])('omits the hostname when another declaration is unreliable (%s)', (_condition, command) => {
    const read = profile('hostname Switch-01', 'ntp server 192.0.2.1', command);
    expect(read.hostname).toBeUndefined();
    expect(read.issues).toBeUndefined();
    expect(read.ntp?.values).toEqual(['192.0.2.1']);
  });

  test('omits hostname metadata when a parsed document includes a snippet', () => {
    const base = document('hostname Switch-01');
    const snippet = document('ntp server 192.0.2.1', 'snippet', 1);
    const mixed = ConfigDocument.from({
      roots: [...base.roots, ...snippet.roots],
      vendor: CiscoIOSSchema,
      inputFormat: 'indent',
    });
    expect(extractConsistency(mixed, 'cisco-ios')?.hostname).toBeUndefined();
  });

  test('recognizes the explicit IPv6 syslog syntax and normalizes default UDP', () => {
    const read = profile('logging host ipv6 2001:DB8::42 transport udp port 514', 'logging 2001:db8::42');
    expect(read.syslog).toEqual({ values: ['2001:db8:0:0:0:0:0:42'], lines: [1, 2] });
  });

  test('rejects a lone IPv6 colon at either end while preserving valid edge compression', () => {
    for (const invalid of ['2001:db8::53:', ':2001:db8::53']) {
      const read = profile(`ip name-server ${invalid}`);
      expect(read.dns).toBeNull();
      expect(read.issues?.dns?.lines).toEqual([1]);
    }
    const valid = profile('ip name-server ::53 2001:db8:: 2001:db8::53');
    expect(valid.dns).toEqual({
      values: ['0:0:0:0:0:0:0:53', '2001:db8:0:0:0:0:0:0', '2001:db8:0:0:0:0:0:53'],
      lines: [1],
    });
  });

  test('ignores banner bodies, indented lookalikes, ACL definitions and outbound bindings', () => {
    const read = profile(
      'banner motd ^C',
      'ntp server 192.0.2.1',
      'ip name-server 192.0.2.2',
      'logging host 192.0.2.3',
      '^C',
      'object-group network MY-GROUP',
      ' ntp server 192.0.2.4',
      '!',
      'interface GigabitEthernet0/1',
      ' ip name-server 192.0.2.5',
      ' logging host 192.0.2.6',
      '!',
      'ip access-list standard VTY',
      ' permit 192.0.2.0 0.0.0.255',
      '!',
      'line vty 0 4',
      ' access-class VTY out',
    );
    expect(read).toMatchObject({
      ntp: empty, dns: empty, syslog: empty, aaa: empty, managementAcl: empty,
      vtyIssues: [{ kind: 'missing', range: '0-4', reason: 'VTY 0–4 has no inbound access-class.', lines: [16] }],
    });
  });

  test('marks unsupported syntax, unknown placement and negations per dimension', () => {
    const read = profile(
      'object-group network MY-GROUP',
      'ntp server 192.0.2.1',
      '!',
      'line vty 0 4',
      ' no access-class VTY in',
      '!',
      'no ip name-server 192.0.2.2',
      'logging host 192.0.2.3 unrecognized-option',
      'aaa group server radius RAD',
      ' server-private 192.0.2.4 auth-port 65536 key synthetic-private-secret',
    );
    expect(read).toMatchObject({
      ntp: null, dns: null, syslog: null, aaa: null, managementAcl: null,
      issues: {
        ntp: { reason: 'Ambiguous placement of the setting.', lines: [2] },
        dns: { reason: 'Setting is negated or reset.', lines: [7] },
        syslog: { reason: 'Malformed syslog destination or unsupported option.', lines: [8] },
        aaa: { reason: 'Malformed or unsupported server-private option.', lines: [10] },
        managementAcl: { reason: 'Inbound VTY access-class is negated or reset.', lines: [5] },
      },
    });
    expect(JSON.stringify(read)).not.toContain('synthetic-private-secret');
    expect(profile('hostname sample', 'access-class VTY in').managementAcl).toBeNull();
    expect(profile('hostname sample', 'line vty 0 100000000', ' access-class VTY in').managementAcl).toBeNull();
  });

  test('combines explicit group, named and legacy AAA endpoints by protocol and port with all source lines', () => {
    const read = profile(
      'aaa group server tacacs+ SOMEGROUP',
      ' server-private 192.0.2.1 key 7 synthetic-first',
      ' server-private 192.0.2.2 single-connection timeout 5 key 6 synthetic-second',
      ' ip vrf forwarding Mgmt',
      '!',
      'tacacs-server host 192.0.2.1 key 7 synthetic-third',
      'tacacs server AUTH',
      ' address ipv4 192.0.2.2',
      '!',
      'aaa group server TACACS+ OTHER',
      ' SERVER-PRIVATE 192.0.2.1 port 0049 key 0 "synthetic fourth"',
      '!',
      'aaa group server radius RAD',
      ' server-private 192.0.2.1',
      ' server-private 192.0.2.3 acct-port 1813 auth-port 1812 retransmit 2 key synthetic-radius',
    );
    expect(read.aaa).toEqual({
      values: ['radius 192.0.2.1', 'radius 192.0.2.3 auth-port 1812 acct-port 1813',
        'tacacs+ 192.0.2.1', 'tacacs+ 192.0.2.1 port 49', 'tacacs+ 192.0.2.2'],
      lines: [2, 3, 6, 8, 11, 14, 15],
    });
    expect(JSON.stringify(read)).not.toMatch(/synthetic|SOMEGROUP|OTHER|key /);
  });

  test('a verified IOS boundary resolves global host placement but an empty interface does not', () => {
    const group = ['aaa group server tacacs+ TAC', ' server-private 192.0.2.1 key 7 synthetic', '!'];
    const host = 'tacacs-server host 192.0.2.1 key 7 synthetic';
    const ok = profile(...group, 'snmp-server view EXAMPLE iso included', '!', host);
    expect(ok.aaa).toEqual({ values: ['tacacs+ 192.0.2.1'], lines: [2, 6] });
    const ambiguous = profile(...group, 'interface Vlan1', '!', host);
    expect(ambiguous.aaa).toBeNull();
    expect(ambiguous.issues?.aaa).toMatchObject({ lines: [6] });
    expect(ambiguous.issues?.aaa?.reason).toContain('global command');
  });

  test('uses verified IOS global scope for hostname and all endpoint dimensions', () => {
    const group = ['aaa group server tacacs+ TAC', ' server-private 192.0.2.1', '!'];
    const settings = ['hostname Switch-01', 'ntp server 192.0.2.10', 'ip name-server 192.0.2.11',
      'logging host 192.0.2.12', 'tacacs-server host 192.0.2.13'];

    expect(profile(...group, 'snmp-server view EXAMPLE iso included', '!', ...settings)).toMatchObject({
      hostname: 'Switch-01',
      ntp: { values: ['192.0.2.10'], lines: [7] },
      dns: { values: ['192.0.2.11'], lines: [8] },
      syslog: { values: ['192.0.2.12'], lines: [9] },
      aaa: { values: ['tacacs+ 192.0.2.1', 'tacacs+ 192.0.2.13'], lines: [2, 10] },
      managementAcl: empty,
    });

    for (const boundary of ['snmp-server view EXAMPLE iso', 'interface Vlan1']) {
      const read = profile(...group, boundary, '!', ...settings);
      expect(read.hostname).toBeUndefined();
      expect(read.ntp).toBeNull();
      expect(read.dns).toBeNull();
      expect(read.syslog).toBeNull();
      expect(read.aaa).toBeNull();
      expect(read.issues?.ntp?.lines).toEqual([7]);
      expect(read.issues?.dns?.lines).toEqual([8]);
      expect(read.issues?.syslog?.lines).toEqual([9]);
      expect(read.issues?.aaa?.lines).toEqual([10]);
    }
  });

  test.each([
    'access-list 20 permit host 192.0.2.1',
    'access-list 20 permit 192.0.2.1',
    'access-list 20 deny any log',
    'access-list 20 permit 192.0.2.0 0.0.0.255 log',
  ])('complete standard ACL %s cannot own later management settings', (entry) => {
    const read = profile(entry, 'logging host 192.0.2.42', 'ip ssh version 2',
      'ip ssh server algorithm encryption aes128-ctr', 'snmp-server group G3 v3 priv',
      'ntp server 192.0.2.43', 'tacacs-server host 192.0.2.44', 'banner motd #Authorized access#',
      'line vty 0 4', ' transport input ssh', 'line vty 5 15', ' access-class 20 in');
    expect(read.issues).toBeUndefined();
    expect(read.syslog?.lines).toEqual([2]);
    expect(read.sshVersion?.values).toEqual(['server 2']);
    expect(read.sshCiphers?.values).toEqual(['server aes128-ctr']);
    expect(read.snmpSecurity?.values).toEqual(['group v3 priv']);
    expect(read.ntp?.lines).toEqual([6]);
    expect(read.aaa?.lines).toEqual([7]);
    expect(read.motdBanner?.lines).toEqual([8]);
    expect(read.managementAcl?.values).toEqual(['vty 5-15 ipv4 20']);
    expect(read.vtyIssues).toMatchObject([{ kind: 'missing', range: '0-4', lines: [9] }]);
  });

  test.each(['line vty 16 31', 'line aux 0', 'line con 0', 'control-plane'])(
    'a separated empty %s does not obscure explicit endpoint declarations', (mode) => {
      const read = profile('line vty 0 4', ' transport input ssh', mode, '!',
        'ntp server 192.0.2.1 prefer', 'ntp server 192.0.2.2', '!',
        'logging host 192.0.2.3', 'tacacs-server host 192.0.2.4 key 7 443311',
        'radius-server host 192.0.2.5', 'ip name-server 192.0.2.53');
      expect(read.ntp).toEqual({ values: ['192.0.2.1', '192.0.2.2'], lines: [5, 6] });
      expect(read.syslog?.lines).toEqual([8]);
      expect(read.aaa?.values).toEqual(['radius 192.0.2.5', 'tacacs+ 192.0.2.4']);
      expect(read.dns?.values).toEqual(['192.0.2.53']);
      expect(read.vtyIssues?.map(issue => issue.range)).toEqual(mode === 'line vty 16 31' ? ['0-4', '16-31'] : ['0-4']);
      expect(JSON.stringify(read)).not.toContain('443311');
    });

  test.each(['Vlan1', 'Loopback0'])('recognizes separated IOS time source %s and keyed servers in CRLF captures', source => {
    const commands = ['line vty 16 31', '!', 'ntp source ' + source, 'ntp server 192.0.2.1',
      'ntp server 192.0.2.2 key 1', 'end', ''].join('\r\n');
    const read = profile('interface Vlan1\r\n shutdown\r\n' + commands);
    expect(read.ntp?.values).toEqual(['192.0.2.1', '192.0.2.2']);
    expect(read.vtyIssues).toMatchObject([{ kind: 'missing', range: '16-31' }]);
    // With no indented body anywhere these are inferred VTY children, not top-level statements.
    expect(profile(commands).ntp).toBeNull();
  });

  test.each([
    'access-list 20 permit host 192.0.2.999',
    'access-list 20 permit host 192.0.2.1 0.0.0.0',
    'access-list 20 deny any log extra',
    'line vty 16 31\n! comment',
    'line vty 31 16\n!',
    'line vty 16 31\n!\nunknown command',
    'line vty 16 31\n!\naccess-class 20 in',
    'line vty 16 31\n!\nntp server 192.0.2.999',
    'line vty 16 31\n!\nntp source Vlan4095',
    'line vty 16 31\n!\nntp server 192.0.2.1 key 65536',
  ])('does not extend IOS endpoint placement through %s', (block) => {
    const read = profile('interface Vlan1', ' shutdown', block, 'logging host 192.0.2.2');
    expect(read.syslog).toBeNull();
    expect(read.issues?.syslog?.reason).toContain('Ambiguous placement');
  });

  test('an unclear private endpoint prevents a partial AAA vote even with a valid legacy host', () => {
    for (const declaration of [
      ' server-private 999.0.0.1 key 7 synthetic',
      ' server-private "192.0.2.2" key 7 synthetic',
      ' server-private 192.0.2.2 key 7',
      ' server-private 192.0.2.2 key',
      ' server-private 192.0.2.2 other synthetic',
      ' server-private 192.0.2.2 port 0',
      ' server-private 192.0.2.2 timeout 5 timeout 6',
      ' server-private 192.0.2.2 retransmit 3',
      ' server-private 192.0.2.2 port 49 port 50',
      ' server-private 192.0.2.2 auth-port 1812',
      ' no server-private 192.0.2.2',
      ' default server-private 192.0.2.2',
    ]) {
      const read = profile('tacacs-server host 192.0.2.1', 'aaa group server tacacs+ GROUP', declaration);
      expect(read.aaa).toBeNull();
      expect(read.issues?.aaa?.lines).toEqual([3]);
      expect(read.issues?.aaa?.reason).toContain('server-private');
      expect(JSON.stringify(read)).not.toContain('synthetic');
    }
  });

  test('a global host indented under an AAA group leaves the comparison incomplete', () => {
    const read = profile('aaa group server tacacs+ GROUP',
      ' server-private 192.0.2.2 key 7 synthetic',
      ' tacacs-server host 192.0.2.3 key 7 synthetic');
    expect(read.aaa).toBeNull();
    expect(read.issues?.aaa?.lines).toEqual([3]);
    expect(read.issues?.aaa?.reason).toContain('indentation');
  });

  test('rejects orphan, flat, malformed and reset groups without guessing the protocol', () => {
    const server = 'server-private 192.0.2.5 key 7 synthetic';
    for (const lines of [
      [server],
      ['aaa new-model', ' ' + server],
      ['aaa group tacacs+ GROUP', ' ' + server],
      ['aaa group server tacacs+ GROUP', server, 'tacacs-server host 192.0.2.5'],
      ['aaa group server tacacs+', ' ' + server],
      ['aaa group server tacacs+ GROUP extra', ' ' + server],
      ['no aaa group server tacacs+ GROUP', ' ' + server],
    ]) {
      const read = profile(...lines);
      expect(read.aaa).toBeNull();
      expect(read.issues?.aaa?.lines).toContain(lines.length === 1 ? 1 : 2);
      expect(JSON.stringify(read)).not.toContain('synthetic');
    }
  });

  test('explains malformed, repeated and unsupported named AAA addresses without command text', () => {
    const read = profile(
      'radius server FIRST',
      ' address ipv4 not-an-address',
      '!',
      'radius server SECOND',
      ' address ipv4 192.0.2.1',
      ' address ipv4 192.0.2.2',
      '!',
      'tacacs server THIRD',
      ' address ipv4 192.0.2.3 key synthetic-unsupported-key',
    );
    expect(read.aaa).toBeNull();
    expect(read.issues?.aaa).toEqual({
      reason: 'Malformed named AAA server address. Named AAA server has repeated address declarations. Unsupported named AAA server address option.',
      lines: [2, 5, 6, 9],
    });
    expect(JSON.stringify(read)).not.toContain('synthetic-unsupported-key');
  });

  test('a nested named-server address or reset invalidates a direct address without affecting other settings', () => {
    for (const prefix of ['', 'no ', 'default ']) {
      const read = profile('tacacs server AUTH', ' address ipv4 192.0.2.1',
        ' timeout 5', '  ' + prefix + 'address ipv4 192.0.2.2', '!', 'ntp server 192.0.2.3');
      expect(read.aaa).toBeNull();
      expect(read.issues?.aaa?.lines).toEqual([4]);
      expect(read.ntp?.values).toEqual(['192.0.2.3']);
    }
    const other = profile('tacacs server AUTH', ' address ipv4 192.0.2.1',
      '!', 'interface Vlan1', ' description test', '  address ipv4 192.0.2.2');
    expect(other.aaa).toEqual({ values: ['tacacs+ 192.0.2.1'], lines: [2] });
  });

  test('marks deeply nested VTY and AAA evidence as unassessed within the relevant sections', () => {
    const read = profile(
      'line vty 0 4',
      ' login',
      '  access-class TEST in',
      '!',
      'aaa group server radius R',
      ' ip vrf forwarding Mgmt',
      '  server-private 192.0.2.1 key synthetic-private-secret',
    );
    expect(read.managementAcl).toBeNull();
    expect(read.issues?.managementAcl).toEqual({
      reason: 'Ambiguous placement of a VTY access-class declaration.',
      lines: [3],
    });
    expect(read.vtyIssues).toBeUndefined();
    expect(read.aaa).toBeNull();
    expect(read.issues?.aaa).toEqual({ reason: 'Ambiguous placement of server-private. Check indentation under the AAA group.', lines: [7] });
    expect(JSON.stringify(read)).not.toContain('synthetic-private-secret');
    const unrelated = profile('interface GigabitEthernet0/1', ' description test',
      '  access-class TEST in', '  server-private 192.0.2.1 key synthetic-private-secret');
    expect(unrelated.managementAcl).toEqual(empty);
    expect(unrelated.aaa).toEqual(empty);
  });

  test('normalizes split VTY ranges and rejects conflicting bindings', () => {
    const combined = profile('line vty 0 1', ' access-class VTY in');
    const split = profile('line vty 0', ' access-class VTY in', '!', 'line vty 1', ' access-class VTY in');
    expect(combined.managementAcl?.values).toEqual(split.managementAcl?.values);
    const conflict = profile('line vty 0 1', ' access-class VTY in', '!', 'line vty 1', ' access-class OTHER in');
    expect(conflict.managementAcl).toBeNull();
    expect(conflict.issues?.managementAcl?.lines).toEqual([2, 5]);
  });

  test('reports missing and undefined coverage independently for observed VTY ranges', () => {
    const read = profile(
      'line vty 0 4',
      ' transport input ssh',
      'line vty 5 15',
      ' transport input ssh',
      ' access-class 20 in',
    );
    expect(read.managementAcl).toEqual({ values: ['vty 5-15 ipv4 20'], lines: [5] });
    expect(read.vtyIssues).toEqual([
      { kind: 'missing', range: '0-4', reason: 'VTY 0–4 has no inbound access-class.', lines: [1] },
      {
        kind: 'undefined', range: '5-15', family: 'ipv4', acl: '20',
        reason: 'VTY 5–15 references IPv4 ACL 20, which is not defined in this capture.', lines: [5],
      },
    ]);
  });

  test('keeps adjacent observed ranges separate and leaves gaps unassessed', () => {
    const read = profile('line vty 0 4', 'line vty 5 15', 'line vty 17');
    expect(read.managementAcl).toEqual(empty);
    expect(read.vtyIssues).toEqual([
      { kind: 'missing', range: '0-4', reason: 'VTY 0–4 has no inbound access-class.', lines: [1] },
      { kind: 'missing', range: '5-15', reason: 'VTY 5–15 has no inbound access-class.', lines: [2] },
      { kind: 'missing', range: '17', reason: 'VTY 17 has no inbound access-class.', lines: [3] },
    ]);
    expect(profile('hostname test').vtyIssues).toBeUndefined();
  });

  test('resolves numbered and named ACLs by exact name and family across the capture', () => {
    const read = profile(
      'line vty 0 4',
      ' ACCESS-CLASS 20 IN VRF-ALSO',
      ' IPV6 ACCESS-CLASS V6 in',
      'line vty 5',
      ' access-class Name in vrfname Mgmt',
      'line vty 6',
      ' access-class vty in',
      ' ipv6 access-class VTY in',
      'line vty 7',
      ' access-class V6 in',
      'line vty 9',
      ' access-class 101 in',
      ' ipv6 access-class other out',
      'access-list 20 permit any',
      'ip access-list standard Name',
      ' permit any',
      'ip access-list extended 101',
      ' permit ip any any',
      'ip access-list standard VTY',
      ' permit any',
      'ipv6 access-list V6',
      ' permit ipv6 any any',
    );
    expect(read.vtyIssues).toEqual([
      {
        kind: 'undefined', range: '6', family: 'ipv4', acl: 'vty',
        reason: 'VTY 6 references IPv4 ACL vty, which is not defined in this capture.', lines: [7],
      },
      {
        kind: 'undefined', range: '6', family: 'ipv6', acl: 'VTY',
        reason: 'VTY 6 references IPv6 ACL VTY, which is not defined in this capture.', lines: [8],
      },
      {
        kind: 'undefined', range: '7', family: 'ipv4', acl: 'V6',
        reason: 'VTY 7 references IPv4 ACL V6, which is not defined in this capture.', lines: [10],
      },
    ]);
  });

  test('uses the union of overlapping ranges and cites only the covering declarations', () => {
    const read = profile(
      'line vty 0 6',
      ' transport input ssh',
      'line vty 1 8',
      ' transport input ssh',
      'line vty 3 5',
      ' access-class LOCK in',
      'line vty 4 6',
      ' access-class LOCK in',
    );
    expect(read.managementAcl).toEqual({ values: ['vty 3-6 ipv4 LOCK'], lines: [6, 8] });
    expect(read.vtyIssues).toEqual([
      { kind: 'missing', range: '0-2', reason: 'VTY 0–2 has no inbound access-class.', lines: [1, 3] },
      {
        kind: 'undefined', range: '3-6', family: 'ipv4', acl: 'LOCK',
        reason: 'VTY 3–6 references IPv4 ACL LOCK, which is not defined in this capture.', lines: [6, 8],
      },
      { kind: 'missing', range: '7-8', reason: 'VTY 7–8 has no inbound access-class.', lines: [3] },
    ]);
  });

  test('reports reliable spans and families when nearby VTY bindings are ambiguous', () => {
    const read = profile(
      'line vty 0 5',
      ' access-class FIRST in',
      'line vty 2 7',
      ' access-class SECOND in',
      'line vty 9 10',
      ' access-class VTY in unsupported-option',
      'line vty 11 12',
      ' ipv6 access-class VTY6 out',
      'line vty 13',
      'access-class VTY in',
      'line vty 14',
      ' ipv6 access-class SIX in',
      ' no access-class VTY in',
    );
    expect(read.managementAcl).toBeNull();
    expect(read.vtyIssues).toMatchObject([
      { kind: 'undefined', range: '0-1', family: 'ipv4', acl: 'FIRST', lines: [2] },
      { kind: 'undefined', range: '6-7', family: 'ipv4', acl: 'SECOND', lines: [4] },
      { kind: 'missing', range: '11-12', lines: [7] },
      { kind: 'undefined', range: '14', family: 'ipv6', acl: 'SIX', lines: [12] },
    ]);
  });

  test('does not count unsupported ranges and suppresses claims where they overlap', () => {
    const read = profile(
      'line vty 0 4',
      'line vty 5 9',
      ' access-class REAL in',
      'line vty 8 150',
      ' access-class OVERLAP in',
      'line vty 151 155',
      ' transport input ssh',
    );
    expect(read.managementAcl).toBeNull();
    expect(read.vtyIssues).toMatchObject([
      { kind: 'missing', range: '0-4', lines: [1] },
      { kind: 'undefined', range: '5-7', family: 'ipv4', acl: 'REAL', lines: [3] },
    ]);
  });

  test('recognizes definitions from mixed indentation without trusting flat VTY bindings', () => {
    const read = profile(
      ' access-list 20 permit any',
      'line vty 0 4',
      ' access-class 20 in',
      'line vty 5 9',
      ' access-class NAMED in',
      ' ip access-list standard NAMED',
      '  permit any',
      'line vty 10',
      ' ipv6 access-class V6 in',
      'ipv6 access-list V6',
      'permit ipv6 any any',
      'line vty 11',
      'access-class FLAT in',
      'line vty 12',
    );
    expect(read.managementAcl).toBeNull();
    expect(read.vtyIssues).toEqual([
      { kind: 'missing', range: '12', reason: 'VTY 12 has no inbound access-class.', lines: [14] },
    ]);
  });

  test('withholds a missing issue when an unindented inbound binding may be part of a VTY body', () => {
    for (const unindented of [[], ['login local']]) {
      const read = profile('line vty 0 4', ' transport input ssh', ...unindented,
        'access-class 20 in', 'line vty 5 15', ' transport input ssh');
      expect(read.issues?.managementAcl?.lines).toEqual([unindented.length + 3]);
      expect(read.vtyIssues).toEqual([
        { kind: 'missing', range: '5-15', reason: 'VTY 5–15 has no inbound access-class.', lines: [unindented.length + 4] },
      ]);
    }
    const exited = profile('line vty 0 4', ' transport input ssh', 'exit', 'access-class 20 in');
    expect(exited.vtyIssues).toEqual([
      { kind: 'missing', range: '0-4', reason: 'VTY 0–4 has no inbound access-class.', lines: [1] },
    ]);
  });

  test('keeps unsupported platforms separate and declines snippets and incomplete banners', () => {
    const config = 'hostname sample\nntp server 192.0.2.1';
    expect(extractConsistency(document(config), 'cisco-nxos')).toBeUndefined();
    const comments = profile('! no configuration');
    expect(comments.ntp).toBeNull();
    expect(comments.issues?.ntp?.reason).toContain('no parsed');
    const snippet = extractConsistency(document(config, 'snippet'), 'cisco-ios');
    expect(snippet?.hostname).toBeUndefined();
    expect(snippet?.ntp).toBeNull();
    expect(snippet?.issues?.ntp?.reason).toContain('snippet');
    expect(extractConsistency(document(config, 'base', 8), 'cisco-ios')?.hostname).toBeUndefined();
    const vty = 'line vty 0 4\nline vty 5 15\n access-class SAMPLE in';
    expect(extractConsistency(document(vty, 'snippet'), 'cisco-ios')?.vtyIssues).toBeUndefined();
    const banner = profile('hostname sample', 'banner motd ^C', 'ntp server 192.0.2.1');
    expect(banner.hostname).toBeUndefined();
    expect(banner.ntp).toBeNull();
    expect(banner.issues?.ntp?.reason).toContain('Parser warnings');
    expect(profile('line vty 0 4', 'banner motd ^C', 'text').vtyIssues).toBeUndefined();
  });
});

describe('Inline AAA option tokens', () => {
  const endpoints = [
    ['tacacs-server host 192.0.2.1'],
    ['aaa group server tacacs+ AUTH', ' server-private 192.0.2.1'],
  ];

  test('accepts quoted numeric keys and excludes key suffixes from evidence', () => {
    for (const [...lines] of endpoints) {
      const command = lines.pop()!;
      for (const key of ['"0"', '"6"', '"7"', '0 "49"', '6 "port"', '7 "key"', 'synthetic-secret']) {
        const read = profile(...lines, `${command} port 0049 key ${key}`);
        expect(read.aaa).toEqual({ values: ['tacacs+ 192.0.2.1 port 49'], lines: [lines.length + 1] });
      }
    }
  });

  test('rejects quoted options, quoted port values and missing typed keys', () => {
    for (const [...lines] of endpoints) {
      const command = lines.pop()!;
      for (const options of ['"port" "49"', '"port" 49', 'port "49"', '"key" synthetic-secret', 'key 7']) {
        const read = profile(...lines, `${command} ${options}`);
        expect(read.aaa).toBeNull();
        expect(read.issues?.aaa?.lines).toEqual([lines.length + 1]);
      }
    }
  });
});
