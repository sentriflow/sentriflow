import { describe, expect, test } from 'bun:test';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import * as core from '../src/index';
import { MAX_LINE_COUNT, MAX_LINE_LENGTH, SANITIZE_CATEGORIES, SanitizeError, detectVendorWithConfidence, isValidVendor, sanitizeConfig } from '../src/index';
import type { SanitizeResult } from '../src/index';
import * as sanitizeIndex from '../src/sanitize';

const IOS = [
  'hostname edge-syd-01',
  'ip domain name acme.com',
  'username jsmith privilege 15 secret 5 $1$abcd$efghijklmnopqrstuvwxyz',
  'snmp-server community s3cr3tRO RO 99',
  'snmp-server community public RO',
  'interface GigabitEthernet0/0',
  ' description Uplink to ISP circuit 12345',
  ' ip address 5.6.7.1 255.255.255.252',
  'interface Loopback0',
  ' ip address 10.0.0.1 255.255.255.255',
  'ip route 0.0.0.0 0.0.0.0 5.6.7.2',
  'ntp server pool.ntp.org',
  'logging host syslog.acme.com',
  'ip name-server 8.8.8.8',
  '! managed by edge-syd-01 team',
  'end',
].join('\n');

const ios = (text: string, keepText = false): SanitizeResult => sanitizeConfig(text, { vendorId: 'cisco-ios', keepText });
const out = (vendorId: string, text: string, keepText = false): string => sanitizeConfig(text, { vendorId, keepText }).text;

/** D2.1 and D2.3 for any input: same lines and endings, spans inside the output, a second run changes nothing. */
const expectInvariants = (input: string, result: SanitizeResult, options: { vendorId?: string; keepText?: boolean }): void => {
  const before = input.split('\n');
  const after = result.text.split('\n');
  expect(after.length).toBe(before.length);
  for (let i = 0; i < before.length; i++) {
    expect((after[i] ?? '').endsWith('\r')).toBe((before[i] ?? '').endsWith('\r'));
    // leading whitespace is kept
    expect(/^\s*/.exec(after[i] ?? '')?.[0]).toBe(/^\s*/.exec(before[i] ?? '')?.[0]);
  }
  let last = { line: -1, end: 0 };
  let replacements = 0;
  for (const c of SANITIZE_CATEGORIES) replacements += result.report.counts[c].replacements;
  expect(result.spans.length).toBe(replacements);
  for (const span of result.spans) {
    const line = after[span.line] ?? '';
    expect(span.end).toBeGreaterThan(span.start);
    expect(span.end).toBeLessThanOrEqual(line.length);
    // sorted, not overlapping
    expect(span.line > last.line || span.start >= last.end).toBe(true);
    last = { line: span.line, end: span.end };
  }
  expect(new Set(result.spans.map((s) => s.line)).size).toBe(result.report.replacedLines);
  const again = sanitizeConfig(result.text, options);
  expect(again.text).toBe(result.text);
  expect(again.spans).toEqual([]);
};

describe('sanitizeConfig: proved PAN-OS CDATA password bodies', () => {
  const vendorId = 'paloalto-panos';
  const first = 'example-q7v2m9x';
  const second = 'example-z8w5r4k';

  test('masks the archived payload and keeps every XML delimiter on replay', () => {
    for (const keepText of [false, true]) {
      const options = { vendorId, keepText };
      const source = `<config>\n<password><![CDATA[${first}\n${second}]]></password>\n</config>\n`;
      const result = sanitizeConfig(source, options);
      expect(result.text).toBe('<config>\n<password><![CDATA[sfsecret-1\nsfsecret-2]]></password>\n</config>\n');
      expect(result.spans).toEqual([
        { line: 1, start: 19, end: 29, category: 'secret' },
        { line: 2, start: 0, end: 10, category: 'secret' },
      ]);
      expectInvariants(source, result, options);

      const plain = `<config>\n<password>${first}\n${second}</password>\n</config>\n`;
      const ordinary = sanitizeConfig(plain, options);
      expect(ordinary.text).toBe('<config>\n<password>sfsecret-1\nsfsecret-2</password>\n</config>\n');
      expectInvariants(plain, ordinary, options);
    }
  });

  test('keeps CRLF, quoted attributes, literal CDATA syntax and genuine siblings', () => {
    const prefix = '\uFEFF<config><password label="left>right"><![CDATA[';
    const source = [
      prefix + 'literal <example-child/> q\'word',
      `${second}]]></password><description>Example neighbor</description>`,
      '<!-- Example comment -->',
      '</config>',
    ].join('\r\n');
    for (const keepText of [false, true]) {
      const options = { vendorId, keepText };
      const result = sanitizeConfig(source, options);
      expect(result.text.split('\r\n').slice(0, 2)).toEqual([
        prefix + 'sfsecret-1',
        `sfsecret-2]]></password><description>${keepText ? 'Example neighbor' : 'sftext-1'}</description>`,
      ]);
      expect(result.spans[0]).toEqual({ line: 0, start: prefix.length, end: prefix.length + 10, category: 'secret' });
      expectInvariants(source, result, options);
    }
  });

  test('preserves established typed aliases and URL references outside the proved operand', () => {
    const options = { vendorId, keepText: true };
    const hostname = [
      '<config>', '<password><![CDATA[EXAMPLE-HOST', 'Example second]]></password>',
      '<hostname>example-host</hostname>', '<description>EXAMPLE-HOST ordinary</description>', '</config>',
    ].join('\n');
    const host = sanitizeConfig(hostname, options);
    expect(host.text.split('\n')).toEqual([
      '<config>', '<password><![CDATA[sfhost-1', 'sfsecret-1]]></password>',
      '<hostname>sfhost-1</hostname>', '<description>sfhost-1 ordinary</description>', '</config>',
    ]);
    expectInvariants(hostname, host, options);

    const url = [
      '<config>', '<password><![CDATA[ftp://ExampleUser:Example-Q7v2m9x@files.example.net/',
      'example second]]></password>', '<description>ExampleUser Example-Q7v2m9x Example ordinary</description>', '</config>',
    ].join('\n');
    const secret = sanitizeConfig(url, options);
    expect(secret.text.split('\n')).toEqual([
      '<config>', '<password><![CDATA[sfsecret-1', 'sfsecret-2]]></password>',
      '<description>sfuser-1 sfsecret-3 Example ordinary</description>', '</config>',
    ]);
    expectInvariants(url, secret, options);
  });

  test('preserves a previously collected continuation reference', () => {
    const options = { vendorId, keepText: true };
    const input = [
      '<config>', '<password><![CDATA[example opener', 'ExampleAlpha ExampleBeta',
      'example second]]></password>', '<description>ExampleAlpha ExampleBeta ordinary</description>', '</config>',
    ].join('\n');
    const result = sanitizeConfig(input, options);
    expect(result.text.split('\n')).toEqual([
      '<config>', '<password><![CDATA[sfsecret-1', 'sfsecret-2', 'sfsecret-3]]></password>',
      '<description>ExampleAlpha sfsecret-4 ordinary</description>', '</config>',
    ]);
    expectInvariants(input, result, options);
  });

  test('reserves the selected tag names independently of a same-spelling hostname', () => {
    const text = '<config>\n<hostname>password</hostname>\n' +
      '<password\n label="left>right"><![CDATA[example opener\nexample second]]></password>\n</config>';
    const options = { vendorId, keepText: true };
    const result = sanitizeConfig(text, options);
    expect(result.text).toBe('<config>\n<hostname>sfhost-1</hostname>\n' +
      '<password\n label="left>right"><![CDATA[sfsecret-1\nsfsecret-2]]></password>\n</config>');
    expectInvariants(text, result, options);
  });

  test('uses the established length fail-safe for an entire CDATA body with an oversized row', () => {
    const long = 'x'.repeat(MAX_LINE_LENGTH);
    for (const [start, end, expected] of [
      [long, 'example second', '<config>\nsftoken-1\nsfsecret-1 sfsecret-2\n<sf-secret-3>\n'],
      ['example first', long, '<config>\n<password><![CDATA[example first\nsftoken-1\n<sf-secret-1>\n'],
    ] as const) {
      const text = `<config>\n<password><![CDATA[${start}\n${end}]]></password>\n</config>\n`;
      for (const keepText of [false, true]) {
        const options = { vendorId, keepText };
        const result = sanitizeConfig(text, options);
        expect(result.text).toBe(expected);
        expectInvariants(text, result, options);
      }
    }
  });
});

describe('sanitizeConfig: the brief', () => {
  test('the worked example', () => {
    const r = sanitizeConfig(IOS, { vendorId: 'cisco-ios' });
    expect(r.text.split('\n')).toEqual([
      'hostname sfhost-1',
      'ip domain name d1.example.net',
      expect.stringMatching(/^username sfuser-1 privilege 15 secret 5 \$1\$SFsf\$[./A-Za-z0-9]{22}$/),
      'snmp-server community sfcommunity-1 RO 99',
      'snmp-server community public RO',
      'interface GigabitEthernet0/0',
      ' description sftext-1',
      ' ip address 192.0.2.1 255.255.255.252',
      'interface Loopback0',
      ' ip address 10.0.0.1 255.255.255.255',
      'ip route 0.0.0.0 0.0.0.0 192.0.2.2',
      'ntp server pool.ntp.org',
      'logging host sfhost-2.d1.example.net',
      'ip name-server 8.8.8.8',
      '! sftext-2',
      'end',
    ]);
    expect(r.report.counts.ipv4).toEqual({ values: 2, replacements: 2 });
    expect(r.report.counts['snmp-community']).toEqual({ values: 1, replacements: 1 });
    expect(r.report.counts.name).toEqual({ values: 3, replacements: 3 }); // edge-syd-01, acme.com, syslog
    expect(r.report.counts.text).toEqual({ values: 2, replacements: 2 });
    expect(r.report.counts.secret).toEqual({ values: 1, replacements: 1 });
    expect(r.report.counts.account).toEqual({ values: 1, replacements: 1 });
    expect(r.report.replacedLines).toBe(9);
    expect(r.report.lines).toBe(16);
    expect(r.report.vendor).toEqual({ id: 'cisco-ios', name: 'Cisco IOS/IOS-XE' });
    expect(r.report.notices).toEqual([]);
    for (const leak of ['edge-syd-01', 'acme', 'jsmith', 's3cr3tRO', '5.6.7', 'circuit']) expect(r.text).not.toContain(leak);
    expectInvariants(IOS, r, { vendorId: 'cisco-ios' });
  });

  test('spans locate every replacement in the output', () => {
    const r = sanitizeConfig(IOS, { vendorId: 'cisco-ios' });
    const lines = r.text.split('\n');
    expect(r.spans.filter((s) => s.line === 7).map((s) => `${s.category}:${lines[7]?.slice(s.start, s.end)}`)).toEqual(['ipv4:192.0.2.1']);
    expect(r.spans.map((s) => `${s.line}:${s.category}:${lines[s.line]?.slice(s.start, s.end)}`)).toEqual([
      '0:name:sfhost-1',
      '1:name:d1.example.net',
      '2:account:sfuser-1',
      expect.stringMatching(/^2:secret:\$1\$SFsf\$/),
      '3:snmp-community:sfcommunity-1',
      '6:text:sftext-1',
      '7:ipv4:192.0.2.1',
      '10:ipv4:192.0.2.2',
      '12:name:sfhost-2.d1.example.net',
      '14:text:sftext-2',
    ]);
  });

  test('keepText keeps descriptions and comments, still replaces values inside them', () => {
    const t = sanitizeConfig(IOS, { vendorId: 'cisco-ios', keepText: true }).text;
    expect(t).toContain(' description Uplink to ISP circuit 12345');
    expect(t).toContain('! managed by sfhost-1 team');
  });

  test('idempotent', () => {
    const once = sanitizeConfig(IOS, { vendorId: 'cisco-ios' });
    const twice = sanitizeConfig(once.text, { vendorId: 'cisco-ios' });
    expect(twice.text).toBe(once.text);
    expect(twice.spans).toEqual([]);
    for (const c of SANITIZE_CATEGORIES) expect(twice.report.counts[c]).toEqual({ values: 0, replacements: 0 });
    expect(twice.report.replacedLines).toBe(0);
  });

  test('references stay consistent', () => {
    // one host name in `hostname`, a banner, a `! device:` header and an FQDN
    const eos = [
      '! device: edge-syd-01 (DCS-7050SX-64, EOS-4.20.1F)',
      '!',
      'hostname edge-syd-01',
      'ip domain-name acme.com',
      'banner motd',
      'Welcome to edge-syd-01, authorised users only',
      'EOF',
      'logging host edge-syd-01.acme.com',
      'end',
    ].join('\n');
    const kept = sanitizeConfig(eos, { vendorId: 'arista-eos', keepText: true });
    expect(kept.text.split('\n')).toEqual([
      '! device: sfhost-1 (DCS-7050SX-64, EOS-4.20.1F)',
      '!',
      'hostname sfhost-1',
      'ip domain-name d1.example.net',
      'banner motd',
      'Welcome to sfhost-1, authorised users only',
      'EOF',
      'logging host sfhost-1.d1.example.net',
      'end',
    ]);
    expect(kept.report.counts.name).toEqual({ values: 2, replacements: 5 });
    expectInvariants(eos, kept, { vendorId: 'arista-eos', keepText: true });

    // without keepText the banner body is free text; the other three still agree
    const plain = sanitizeConfig(eos, { vendorId: 'arista-eos' });
    expect(plain.text.split('\n')).toEqual([
      '! device: sfhost-1 (DCS-7050SX-64, EOS-4.20.1F)',
      '!',
      'hostname sfhost-1',
      'ip domain-name d1.example.net',
      'banner motd',
      'sftext-1',
      'EOF',
      'logging host sfhost-1.d1.example.net',
      'end',
    ]);
    expectInvariants(eos, plain, { vendorId: 'arista-eos' });
  });

  test('multi-line secrets keep their line count', () => {
    const pemBody = ['MIIEowIBAAKCAQEA1c7mJ8bqV0pXh3kLw9ZtYf2Rr5sUuNn4Gg6HhIiJjKkLlMmN', 'nOoPpQqRrSsTtUuVvWwXxYyZz0123456789abcdefghijklmnopqrstuvwxyzABCD', 'EFGHIJKLMNOPQRSTUVWXYZ0123456789ab=='];
    const certBody = ['  30820244 308201AD A0030201 02020101 300D0609 2A864886 F70D0101 04050030', '  2B312930 27060355 04031320 494F532D 53656C66 2D536967 6E65642D 43657274', '  D697DF7F 28'];
    const iosText = [
      'crypto pki trustpoint TP-self-signed-1',
      '-----BEGIN RSA PRIVATE KEY-----',
      ...pemBody,
      '-----END RSA PRIVATE KEY-----',
      'crypto pki certificate chain TP-self-signed-1',
      ' certificate self-signed 01',
      ...certBody,
      '  \tquit',
      'end',
    ].join('\n');
    const r = ios(iosText);
    const lines = r.text.split('\n');
    expect(lines.length).toBe(iosText.split('\n').length);
    expect(lines[0]).toBe('crypto pki trustpoint TP-self-signed-1');
    expect(lines[1]).toBe('-----BEGIN RSA PRIVATE KEY-----');
    // every generated body line carries the marker (ruling A19) and keeps its shape
    for (const [k, body] of pemBody.entries()) {
      expect(lines[2 + k]).toMatch(/^SFsf[A-Za-z0-9+/]+=*$/);
      expect(lines[2 + k]?.length).toBe(body.length);
    }
    expect(lines[4]?.endsWith('==')).toBe(true);
    expect(lines[5]).toBe('-----END RSA PRIVATE KEY-----');
    expect(lines[7]).toBe(' certificate self-signed 01');
    expect(lines[8]).toMatch(/^ {2}5f5f5f5f(?: [0-9A-F]{8}){7}$/);
    expect(lines[9]).toMatch(/^ {2}5f5f5f5f(?: [0-9A-F]{8}){7}$/);
    expect(lines[10]).toMatch(/^ {2}5f5f5f5f [0-9A-F]{2}$/);
    expect(lines[11]).toBe('  \tquit');
    for (const body of [...pemBody, ...certBody]) {
      expect(r.text).not.toContain(body.trim());
      for (const group of body.trim().split(' ')) expect(r.text).not.toContain(group);
    }
    expect(r.report.counts.secret).toEqual({ values: 6, replacements: 6 });
    expectInvariants(iosText, r, { vendorId: 'cisco-ios' });

    const fgtBody = ['MIIFHzBJBgkqhkiG9w0BBQ0wPDAbBgkqhkiG9w0BBQwwDgQIabcdefghijklmnop', 'QRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQR', 'c3RhcnQ='];
    const fgtText = [
      'config vpn certificate local',
      '    edit "site-cert"',
      '        set password ENC dGhpc2lzYXNlY3JldHZhbHVlMTIzNA==',
      '        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----',
      ...fgtBody,
      '-----END ENCRYPTED PRIVATE KEY-----"',
      '        set comments "ordered by Jane',
      'renew before March"',
      '    next',
      'end',
    ].join('\n');
    const f = sanitizeConfig(fgtText, { vendorId: 'fortinet-fortigate' });
    const fl = f.text.split('\n');
    expect(fl.length).toBe(fgtText.split('\n').length);
    expect(fl[2]).toMatch(/^ {8}set password ENC SFsf[A-Za-z0-9+/]{12}$/);
    expect(fl[3]).toBe('        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----');
    expect(fl[4]).toMatch(/^SFsf[A-Za-z0-9+/]{60}$/);
    expect(fl[5]).toMatch(/^SFsf[A-Za-z0-9+/]{60}$/);
    expect(fl[6]).toMatch(/^SFsf[A-Za-z0-9+/]{3}=$/);
    expect(fl[7]).toBe('-----END ENCRYPTED PRIVATE KEY-----"');
    // a quoted value over several lines is free text: quotes and the statement stay
    expect(fl[8]).toBe('        set comments "sftext-1');
    expect(fl[9]).toBe('sftext-2"');
    expect(fl[10]).toBe('    next');
    for (const body of fgtBody) expect(f.text).not.toContain(body);
    expectInvariants(fgtText, f, { vendorId: 'fortinet-fortigate' });
  });

  test('an unknown long token is replaced', () => {
    // ruling B5: `-psk` is a keyword suffix, so the brief's `custom-vendor-psk` is a secret, not a token
    expect(sanitizeConfig('custom-vendor-blob Zx9Kq2Lm8Vb4Nc7Hd1Jf5Gs3Wp6Yt0Ra\n', { vendorId: 'cisco-ios' }).text).toBe('custom-vendor-blob sftoken-1\n');
    expect(sanitizeConfig('custom-vendor-psk Zx9Kq2Lm8Vb4Nc7Hd1Jf5Gs3Wp6Yt0Ra\n', { vendorId: 'cisco-ios' }).text).toBe('custom-vendor-psk sfsecret-1\n');
    // base64 padding belongs to the token
    expect(ios('blob-data Zx9Kq2Lm8Vb4Nc7Hd1Jf5Gs3Wp6Yt0Ra==\n').text).toBe('blob-data sftoken-1\n');
    expect(ios('fingerprint 0123456789abcdef0123456789abcdef\n').text).toBe('fingerprint sftoken-1\n');
  });

  // Review Focus 1
  test('no platform detected: sanitised with every table, with a notice', () => {
    const fragment = 'device-label core9\npassword Hunter2xyz\naddress 5.6.7.8\n';
    expect(detectVendorWithConfidence(fragment).vendor).toBeNull();
    const r = sanitizeConfig(fragment);
    expect(r.report.vendor).toBeNull();
    expect(r.report.notices).toContain('vendor-unknown');
    expect(r.text).toBe('device-label core9\npassword sfsecret-1\naddress 192.0.2.8\n');
    // every platform's rows apply: a Junos and a VOSS statement in one fragment
    const mixed = sanitizeConfig('device-label core9\nhost-name jn-core-1\nsys-name vs-core-1\n# note for Jane\n');
    expect(mixed.report.notices).toEqual(['vendor-unknown']);
    expect(mixed.text).toBe('device-label core9\nhost-name sfhost-1\nsys-name sfhost-2\n# sftext-1\n');
    // `switchname` exists only on NX-OS, so a fragment holding it is detected, and still sanitised
    const nx = sanitizeConfig('device-label core9\nswitchname nx-core-1\n');
    expect(nx.report.vendor?.id).toBe('cisco-nxos');
    expect(nx.text).toBe('device-label core9\nswitchname sfhost-1\n');
    // 'auto' is the same as leaving the vendor out
    expect(sanitizeConfig(fragment, { vendorId: 'auto' }).text).toBe(r.text);
  });

  // Review Focus 2
  test('line endings, BOM and a missing final newline are kept', () => {
    const r = sanitizeConfig('\uFEFFhostname a-b-c\r\nenable password Hunter2xyz\nend', { vendorId: 'cisco-ios' });
    expect(r.text).toBe('\uFEFFhostname sfhost-1\r\nenable password sfsecret-1\nend');
    expect(r.report.lines).toBe(3);
    // span offsets count the BOM: they index the output line
    const first = r.text.split('\n')[0] ?? '';
    expect(r.spans.filter((s) => s.line === 0).map((s) => first.slice(s.start, s.end))).toEqual(['sfhost-1']);
    const crlf = ios('hostname a-b-c\r\n\r\nenable password Hunter2xyz\r\n');
    expect(crlf.text).toBe('hostname sfhost-1\r\n\r\nenable password sfsecret-1\r\n');
    expect(crlf.report.lines).toBe(3);
    expect(ios('').text).toBe('');
    expect(ios('').report.lines).toBe(0);
    expect(ios('\n').report.lines).toBe(1);
  });

  // Review Focus 3
  test('a value that is also a configuration word is replaced only in its statement', () => {
    const r = sanitizeConfig('enable password shutdown\ninterface Gi0/1\n shutdown\n', { vendorId: 'cisco-ios' });
    expect(r.text).toBe('enable password sfsecret-1\ninterface Gi0/1\n shutdown\n');
    const h = ios('hostname interface\ninterface Gi0/1\n description to interface\n', true);
    expect(h.text).toBe('hostname sfhost-1\ninterface Gi0/1\n description to interface\n');
  });

  const large = (blocks: number, nets: number): string => {
    const lines: string[] = [];
    for (let i = 0; i < blocks; i++) {
      const a = (2 * i) % nets;
      const b = (2 * i + 1) % nets;
      lines.push(
        `interface Ethernet${i}`,
        ` description link ${i} to site`,
        ` ip address 20.${a >> 8}.${a & 255}.1 255.255.255.0`,
        ` ip helper-address 20.${b >> 8}.${b & 255}.9`,
        '!'
      );
    }
    return `${lines.join('\n')}\n`;
  };

  test(
    'linear on a large config',
    () => {
      // 50,000 lines with 12,000 distinct public /24s. The time check is in
      // sanitize-config.timing.test.ts.
      const full = large(10_000, 12_000);
      expect(full.split('\n').length).toBe(50_001);

      const r = sanitizeConfig(full, { vendorId: 'cisco-ios' });
      expect(r.report.notices).toContain('ipv4-slots-exhausted');
      expect(r.report.lines).toBe(50_000);
      expect(r.text.split('\n').length).toBe(50_001);
      expect(r.report.counts.ipv4.replacements).toBe(20_000);
      expect(r.text).not.toMatch(/\b20\.\d+\.\d+\.\d+\b/);

      // one 100,000-character line is replaced whole
      const long = ` key-data ${'Ab3 '.repeat(25_000)}`;
      expect(long.length).toBeGreaterThan(100_000);
      const l = sanitizeConfig(`hostname r1\n${long}\r\nend\n`, { vendorId: 'cisco-ios' });
      // its indentation, trailing blank and line ending stay
      expect(l.text).toBe('hostname sfhost-1\n sftoken-1 \r\nend\n');
      expect(l.report.counts.token).toEqual({ values: 1, replacements: 1 });
    },
    60_000
  );

  test('an unknown vendor id throws SanitizeError', () => {
    expect(() => sanitizeConfig('x', { vendorId: 'nope' })).toThrow(SanitizeError);
    expect(isValidVendor('nope')).toBe(false);
  });
});

describe('sanitizeConfig: secrets (D3 rules 1 and 2, D4)', () => {
  test('a whole line below a bare secret keyword is a secret (ruling A2)', () => {
    const junos = 'system {\n    radius-server {\n        10.1.1.1 {\n            secret {\n                "Hunter2 xyz";\n            }\n        }\n    }\n}\n';
    expect(out('juniper-junos', junos)).toBe(junos.replace('"Hunter2 xyz";', '"sfsecret-1";'));
    const blob = junos.replace('"Hunter2 xyz"', '"$9$abcdefgh"');
    expect(out('juniper-junos', blob)).toMatch(/\n {16}"\$9\$SFsf[A-Za-z0-9./-]{12}";\n/);
    // every token of the line; one shaped like a placeholder gets a generated one of that shape
    const two = junos.replace('"Hunter2 xyz";', 'Hunter2xyz <removed> Zx9abc;');
    expect(out('juniper-junos', two)).toBe(junos.replace('"Hunter2 xyz";', 'sfsecret-1 <sf-secret-2> sfsecret-3;'));
  });

  test('an SR OS value cut from its parent line is still replaced (ruling A2)', () => {
    // MD-CLI one-line block: the parser cuts the line into a section and its children
    const sros = 'configure {\n    system {\n        security {\n            user-params { local-user { user "ops" { password "Hunter2xyz" } } }\n        }\n    }\n}\n';
    const text = out('nokia-sros', sros);
    expect(text).not.toContain('Hunter2xyz');
    expect(text.split('\n').length).toBe(sros.split('\n').length);
    expect(text).toContain('password "sfsecret-1"');
  });

  test('a structured secret keeps its scheme, whatever its span kind (ruling A4)', () => {
    const xml = '<config>\n  <mgt-config>\n    <users>\n      <entry name="admin">\n        <phash>$1$abcd$efghijklmnopqrstuvwxyz</phash>\n      </entry>\n    </users>\n  </mgt-config>\n</config>\n';
    const text = out('paloalto-panos', xml);
    expect(text).toMatch(/<phash>\$1\$SFsf\$[./A-Za-z0-9]{22}<\/phash>/);
    expect(text.split('\n').length).toBe(xml.split('\n').length);
  });

  test('type 7 and ENC values are replaced together with their storage word', () => {
    expect(ios(' neighbor 10.0.0.2 password 7 0822455D0A16544541\n').text).toMatch(/^ neighbor 10\.0\.0\.2 password 7 5f5f5f5f[0-9A-F]{8}\n$/);
    expect(out('fortinet-fortigate', 'config system admin\n    edit "admin"\n        set password ENC dGhpc2lzYXNlY3JldHZhbHVlMTIzNDU2Nzg5MA==\n    next\nend\n')).toMatch(
      /\n {8}set password ENC SFsf[A-Za-z0-9+/]{12}\n/
    );
    // a blob outside any keyword is replaced as exactly its own text
    expect(ios('some-vendor-word $9$abcDEFghiJKL more\n').text).toMatch(/^some-vendor-word \$9\$SFsf[A-Za-z0-9./-]{12} more\n$/);
  });

  test('a value a blob runs into is still replaced wherever else it stands', () => {
    // the blob runs on into a secret XML element (also in a CDATA section, also a community) or a URL password
    for (const [vendor, text] of [
      ['cisco-nxos', 'x $9$AbCd/efgH<password>Ab12CdQq</password>\nlogging host Ab12CdQq\n'],
      ['cisco-nxos', 'x $9$AbCd/efgH<password><![CDATA[Ab12CdQq]]></password>\nlogging host Ab12CdQq\n<x>Ab12CdQq</x>\n'],
      ['cisco-ios', 'x $9$AbCd/efgH<community>Ab12CdQq</community>\nlogging host Ab12CdQq\n'],
      ['paloalto-panos', '<config>\n  <x>$9$AbCd/efgH<phash>Ab12CdQq</phash></x>\n  <y>Ab12CdQq</y>\n</config>\n'],
      ['cisco-ios', 'x $9$AbCd/efgH<password>Ab12CdQq</password>-ftp://u:Kk2Pp3Qx@h/x\nlogging host Ab12CdQq\nlogging host Kk2Pp3Qx\n'],
      ['cisco-ios', 'archive\n path $9$AbCd/efgH-ftp://u:Ab12CdQq@192.0.2.1/cfg\nlogging host Ab12CdQq\n'],
    ] as const) {
      for (const keepText of [false, true]) {
        const sanitised = sanitizeConfig(text, { vendorId: vendor, keepText }).text;
        expect({ vendor, keepText, shown: ['Ab12CdQq', 'Kk2Pp3Qx'].filter((v) => sanitised.includes(v)) }).toEqual({ vendor, keepText, shown: [] });
        expect(sanitizeConfig(sanitised, { vendorId: vendor, keepText }).text).toBe(sanitised);
      }
    }
  });

  test('kept SNMP communities, also in an XML element (ruling C4)', () => {
    expect(ios('snmp-server community Public RO\nsnmp-server community PRIVATE RW\nsnmp-server community s3cr3tRW RW\n').text).toBe(
      'snmp-server community Public RO\nsnmp-server community PRIVATE RW\nsnmp-server community sfcommunity-1 RW\n'
    );
    const xml = (c: string): string =>
      `<config>\n  <devices>\n    <entry name="localhost.localdomain">\n      <deviceconfig>\n        <system>\n          <snmp-setting>\n            <access-setting>\n              <version>\n                <v2c>\n                  <snmp-community-string>${c}</snmp-community-string>\n                </v2c>\n              </version>\n            </access-setting>\n          </snmp-setting>\n        </system>\n      </deviceconfig>\n    </entry>\n  </devices>\n</config>\n`;
    for (const kept of ['public', 'community', 'snmp', 'default', 'Private']) expect(out('paloalto-panos', xml(kept))).toBe(xml(kept));
    expect(out('paloalto-panos', xml('S3cretComm'))).toBe(xml('sfcommunity-1'));
  });

  test('statements that hold a policy word are not secrets', () => {
    const text = 'password strength-check\nno password strength-check\nip bgp-community new-format\npassword encryption aes\n';
    expect(ios(text).text).toBe(text);
  });

  test('quotes, `name=` and trailing punctuation are kept', () => {
    expect(out('mikrotik-routeros', '/user\nadd name=bob password="Hunter2 xyz" group=full\n')).toBe('/user\nadd name=sfuser-1 password="sfsecret-1" group=full\n');
    expect(out('juniper-junos', 'system {\n    root-authentication {\n        plain-text-password "Hunter2xyz";\n    }\n}\n')).toContain('        plain-text-password "sfsecret-1";\n');
  });

  test('a URL: user, password and query are replaced as exactly their own text', () => {
    const r = ios('ip http client source ftp://backup:Pw0rd9x@files.acme.com/cfg?token=abc123 now\n');
    expect(r.text).toBe('ip http client source ftp://sfuser-1:sfsecret-1@sfhost-1.d1.example.net/cfg?sftoken-1 now\n');
  });

  test('one value has one placeholder wherever it stands (D2.2)', () => {
    const r = ios('hostname edge-syd-01\nenable password edge-syd-01\nsnmp-server community edge-syd-01 RO\nusername edge-syd-01 privilege 1\n');
    expect(r.text).toBe('hostname sfhost-1\nenable password sfhost-1\nsnmp-server community sfhost-1 RO\nusername sfhost-1 privilege 1\n');
    expect(r.report.counts.name).toEqual({ values: 1, replacements: 4 });
  });

  test('a hex dump line outside any block is replaced', () => {
    const r = ios('some-key-data\n 30820244 308201AD A0030201 02020101\nend\n');
    expect(r.text).toMatch(/^some-key-data\n 5f5f5f5f [0-9A-F]{8} [0-9A-F]{8} [0-9A-F]{8}\nend\n$/);
  });
});

describe('sanitizeConfig: identity and free text (D3 rules 3 to 6)', () => {
  test('section rows get their parents from the parsed tree', () => {
    expect(out('fortinet-fortigate', 'config user local\n    edit "jsmith"\n        set type password\n    next\nend\nconfig firewall address\n    edit "jsmith"\n    next\nend\n')).toBe(
      'config user local\n    edit "sfuser-1"\n        set type password\n    next\nend\nconfig firewall address\n    edit "sfuser-1"\n    next\nend\n'
    );
    expect(out('nokia-sros', 'configure\n    system\n        name "pe-syd-01"\n    exit\nexit\n')).toBe('configure\n    system\n        name "sfhost-1"\n    exit\nexit\n');
    expect(out('mikrotik-routeros', '/system identity\nset name=core-syd-01\n/ip dns\nset servers=5.6.7.8\n')).toBe('/system identity\nset name=sfhost-1\n/ip dns\nset servers=192.0.2.8\n');
  });

  test('banner bodies are free text; the statement and the delimiter are kept', () => {
    const text = 'hostname r1-syd\nbanner motd ^C\nProperty of Acme Pty Ltd\n\n  call Jane on 0400 000 000\n^C\nbanner login #Acme staff only#\nend\n';
    expect(ios(text).text).toBe('hostname sfhost-1\nbanner motd ^C\nsftext-1\n\n  sftext-2\n^C\nbanner login #sftext-3#\nend\n');
    // kept with keepText; values inside are still replaced
    expect(ios(text.replace('call Jane', 'call r1-syd'), true).text).toBe(
      'hostname sfhost-1\nbanner motd ^C\nProperty of Acme Pty Ltd\n\n  call sfhost-1 on 0400 000 000\n^C\nbanner login #Acme staff only#\nend\n'
    );
    // text after the opening delimiter and before the closing one
    expect(ios('banner exec ^CWelcome Jane\nsecond line^C\nend\n').text).toBe('banner exec ^Csftext-1\nsftext-2^C\nend\n');
  });

  test('a quoted value over several lines is free text, or a secret when its keyword says so', () => {
    const junos = 'system {\n    login {\n        message "Property of Acme\n  call Jane";\n    }\n}\n';
    expect(out('juniper-junos', junos)).toBe('system {\n    login {\n        message "sftext-1\n  sftext-2";\n    }\n}\n');
    expect(out('juniper-junos', junos, true)).toBe(junos);
    const secret = 'config system custom\n    edit "a"\n        set password "Hunter2xyz\nsecond half"\n    next\nend\n';
    expect(out('fortinet-fortigate', secret)).toBe('config system custom\n    edit "a"\n        set password "sfsecret-1\nsfsecret-2"\n    next\nend\n');
    expect(out('fortinet-fortigate', secret, true)).toBe(out('fortinet-fortigate', secret));
    const xml = '<config>\n  <devices>\n    <entry name="localhost.localdomain">\n      <deviceconfig>\n        <system>\n          <login-banner>Property of Acme\ncall Jane</login-banner>\n        </system>\n      </deviceconfig>\n    </entry>\n  </devices>\n</config>\n';
    expect(out('paloalto-panos', xml)).toBe(xml.replace('Property of Acme', 'sftext-1').replace('call Jane', 'sftext-2'));
  });

  test('a stray quote does not swallow the lines after it', () => {
    const text = 'interface Gi0/1\n description 19" rack "A\n shutdown\ninterface Gi0/2\n description "B\n';
    expect(ios(text, true).text).toBe(text);
    // FortiGate: an open quote with no closing quote in the rest of the file is one line
    const fgt = 'config system global\n    set alias "open\n    set admintimeout 5\nend\n';
    expect(out('fortinet-fortigate', fgt)).toBe('config system global\n    set alias "sftext-1\n    set admintimeout 5\nend\n');
  });

  test('comments: free text, kept headers with their identity fields, directives', () => {
    const text = [
      '!Command: show running-config',
      '! Last configuration change at 10:00:00 UTC by jsmith',
      '! sentriflow-disable-next-line NET-SEC-001 -- agreed with Jane',
      'enable password Hunter2xyz',
      '!',
      '! ---------',
      'end',
    ].join('\n');
    expect(ios(text).text.split('\n')).toEqual(['!Command: show running-config', '! sftext-1', '! sentriflow-disable-next-line NET-SEC-001 -- sftext-2', 'enable password sfsecret-1', '!', '! ---------', 'end']);
    // a commented-out secret is still a secret when comments are kept
    expect(ios('! enable password Hunter2xyz\nend\n', true).text).toBe('! enable password sfsecret-1\nend\n');
    // a block comment over several lines
    const junos = '/* maintained by Jane\n   call 0400 000 000 */\nsystem {\n    host-name r1-syd;\n}\n';
    expect(out('juniper-junos', junos)).toBe('/* sftext-1\n   sftext-2 */\nsystem {\n    host-name sfhost-1;\n}\n');
  });

  test('addresses: public ones are mapped, the rest and the masks are kept', () => {
    const text = [
      'interface Gi0/0',
      ' ip address 5.6.7.1 255.255.255.0',
      ' ip address 10.1.1.1 255.255.255.0 secondary',
      ' ipv6 address 2a00:1450:4001::1/64',
      ' ipv6 address fe80::1 link-local',
      ' mac-address 0011.2233.4455',
      'access-list 10 permit 5.6.8.0 0.0.0.255',
      'ip route 5.6.7.128/25 5.6.7.254',
      'ntp server 192.0.2.1',
      'ntp server 8.8.8.8',
      'arp 5.6.7.9 00:11:22:33:44:55 arpa',
    ].join('\n');
    expect(ios(text).text.split('\n')).toEqual([
      'interface Gi0/0',
      // 192.0.2.0/24 is in the input, so the first free slot is the next one (ruling A5)
      ' ip address 198.51.100.1 255.255.255.0',
      ' ip address 10.1.1.1 255.255.255.0 secondary',
      ' ipv6 address 2001:db8:1::1/64',
      ' ipv6 address fe80::1 link-local',
      ' mac-address 0200.0000.0001',
      'access-list 10 permit 203.0.113.0 0.0.0.255',
      'ip route 198.51.100.128/25 198.51.100.254',
      'ntp server 192.0.2.1',
      'ntp server 8.8.8.8',
      'arp 198.51.100.9 02:00:00:00:00:01 arpa',
    ]);
    const r = ios(text);
    expect(r.report.counts.ipv4).toEqual({ values: 5, replacements: 5 });
    expect(r.report.counts.ipv6).toEqual({ values: 1, replacements: 1 });
    expect(r.report.counts.mac).toEqual({ values: 2, replacements: 2 });
    // a software version is not an address
    expect(ios('version 12.4.24.1\nboot system flash:c2900-universalk9-mz.SPA.151-4.M4.bin\n').text).toBe('version 12.4.24.1\nboot system flash:c2900-universalk9-mz.SPA.151-4.M4.bin\n');
  });

  test('names: the D9 shape, kept names, e-mail addresses', () => {
    const text = [
      'ntp server time.google.com',
      'ntp server ntp1.acme.com',
      'logging host LOGS.acme.com',
      'ip domain name acme.com',
      'snmp-server contact noc@acme.com',
      'ip host printer.branch.example 10.0.0.9',
      'boot system flash:image.bin',
      'event manager applet mail to ops@corp.org',
      'access-list 10 remark built by ops@laptop',
    ].join('\n');
    expect(ios(text, true).text.split('\n')).toEqual([
      'ntp server time.google.com',
      'ntp server sfhost-1.d1.example.net',
      // upper case is an object name by shape (ruling C5), but a domain the file declares is still a domain
      'logging host sfhost-2.d1.example.net',
      'ip domain name d1.example.net',
      'snmp-server contact sfuser-1@example.net',
      'ip host printer.branch.example 10.0.0.9',
      'boot system flash:image.bin',
      'event manager applet mail to sfuser-2@example.net',
      // a login without a dot, as a whole word
      'access-list 10 remark built by sfuser-3@example.net',
    ]);
  });
});

describe('sanitizeConfig: what the corpus showed', () => {
  test('words that only look like addresses or names are kept', () => {
    // SSH algorithm names and the VyOS version footer hold `@`, not e-mail addresses
    const text = [
      'ip ssh server algorithm kex curve25519-sha256@libssh.org ecdh-sha2-nistp256',
      'ip ssh server algorithm encryption aes256-gcm@openssh.com',
      '// vyos-config-version: "bgp@1:broadcast-relay@1:cluster@1:config-management@1"',
      // a path component is a file name, not a domain
      '! see https://docs.vendor.example/pan-os/10-0/block-and-allow-lists.html',
      // eight groups of two hex digits are a WWN
      'fcalias-member pwwn 50:06:01:60:3b:a0:12:34',
    ].join('\n');
    expect(ios(text, true).text).toBe(text);
  });

  test('a value that names its own setting or keyword is replaced only as the value', () => {
    expect(out('mikrotik-routeros', '/interface pppoe-client\nadd name=pppoe-out1 password=password user=user-1234\n/ppp secret\nadd name=x password=other-pw\n')).toBe(
      '/interface pppoe-client\nadd name=pppoe-out1 password=sfsecret-1 user=sfuser-1\n/ppp secret\nadd name=sfuser-2 password=sfsecret-2\n'
    );
    expect(ios('enable password password\nusername jsmith password 0 Zx9abcde\n').text).toBe('enable password sfsecret-1\nusername sfuser-1 password 0 sfsecret-2\n');
    // the word before a value is configuration only when it is not a value itself
    const r = ios('snmp-server user ops grp auth sha AAAABBBBCCCC1111 priv AAAABBBBCCCC1111 localizedkey\n');
    expect(r.text).not.toContain('AAAABBBBCCCC1111');
  });

  test('the Junos SECRET-DATA marker is kept, and the value before it is a secret', () => {
    const junos = 'system {\n    root-authentication {\n        encrypted-password "very-secret-encrypted-password"; ## SECRET-DATA\n    }\n    login {\n        user ops {\n            authentication {\n                encrypted-password "$6$abcdefgh$ijklmnopqrstuvwxyz0123"; ## SECRET-DATA\n            }\n        }\n    }\n}\n';
    const r = sanitizeConfig(junos, { vendorId: 'juniper-junos' });
    expect(r.text).toContain('        encrypted-password "sfsecret-1"; ## SECRET-DATA\n');
    expect(r.text).toMatch(/encrypted-password "\$6\$SFsf[./A-Za-z0-9]{4}\$[./A-Za-z0-9]{22}"; ## SECRET-DATA\n/);
    expectInvariants(junos, r, { vendorId: 'juniper-junos' });
  });

  test('a line in set form names its own path: the tree is not its context', () => {
    const panos = 'set deviceconfig system hostname fw-syd-01\nset mgt-config users admin phash $1$abcdefgh$ijklmnopqrstuvwxyz0123\nset mgt-config users jsmith phash $1$abcdefgh$ijklmnopqrstuvwxyz0124\nset mgt-config users jsmith permissions role-based superuser yes\n';
    const r = sanitizeConfig(panos, { vendorId: 'paloalto-panos' });
    const lines = r.text.split('\n');
    expect(lines[0]).toBe('set deviceconfig system hostname sfhost-1');
    expect(lines[2]).toMatch(/^set mgt-config users sfuser-1 phash \$1\$SFsf/);
    expect(lines[3]).toBe('set mgt-config users sfuser-1 permissions role-based superuser yes');
    expectInvariants(panos, r, { vendorId: 'paloalto-panos' });
  });

  test('a key number is not a secret, before or after its value is replaced', () => {
    const junos = 'set system ntp authentication-key 1 type md5\nset system ntp authentication-key 1 value Hunter2xyz\n';
    const r = sanitizeConfig(junos, { vendorId: 'juniper-junos' });
    expect(r.text).toContain('authentication-key 1 ');
    expect(r.text).not.toContain('Hunter2xyz');
    expectInvariants(junos, r, { vendorId: 'juniper-junos' });
  });

  test('a quoted value with escaped quotes over several lines is replaced once and stays stable', () => {
    const ros = '/system note\nset note="This is a \\"System Note\\" for core-syd.\\\n    second line" show-at-login=no\n/system identity\nset name=core-syd\n';
    const r = sanitizeConfig(ros, { vendorId: 'mikrotik-routeros' });
    expect(r.text).not.toContain('System Note');
    expect(r.text).not.toContain('second line');
    expect(r.text).toContain('\nset name=sfhost-1\n');
    expectInvariants(ros, r, { vendorId: 'mikrotik-routeros' });
  });
});

describe('sanitizeConfig: review round 1', () => {
  const none = (text: string, ...leaks: string[]): void => {
    for (const leak of leaks) expect(text).not.toContain(leak);
  };

  test('1: what follows the close of a wrapped value is read as the rest of the statement', () => {
    const ros =
      '/ppp secret\nadd comment="customer 4471, installed by the field team, see ticket\\\n     for details" name=larry6 password=RosPppSecret2 profile=default\n/ip ipsec identity\nadd comment="site to site tunnel, rotated every ninety day\\\n    s" peer=hq secret=RosIpsecSec1\n';
    for (const keepText of [false, true]) {
      const r = sanitizeConfig(ros, { vendorId: 'mikrotik-routeros', keepText });
      none(r.text, 'larry6', 'RosPppSecret2', 'RosIpsecSec1');
      expect(r.text).toContain('" name=sfuser-1 password=sfsecret-1 profile=default\n');
      // the `\\` that continues the line stays
      expect(r.text.split('\n')[1]?.endsWith('\\')).toBe(true);
      expect(r.text).toContain('" peer=hq secret=sfsecret-2\n');
      expectInvariants(ros, r, { vendorId: 'mikrotik-routeros', keepText });
    }
  });

  test('2: only statement lines make a word a configuration word', () => {
    const text = 'hostname edge-syd-01\nlogging origin-id string edge-syd-01\ncrypto key generate rsa label edge-syd-01\nbanner motd ^C\nedge-syd-01\n^C\n';
    expect(ios(text, true).text).toBe('hostname sfhost-1\nlogging origin-id string sfhost-1\ncrypto key generate rsa label sfhost-1\nbanner motd ^C\nsfhost-1\n^C\n');
    expect(ios(text).text).toBe('hostname sfhost-1\nlogging origin-id string sfhost-1\ncrypto key generate rsa label sfhost-1\nbanner motd ^C\nsfhost-1\n^C\n');
    const junos = 'system {\n    host-name jn-core-9;\n    login {\n        message "Welcome\njn-core-9 is private";\n    }\n}\nsnmp {\n    name jn-core-9;\n}\n';
    none(out('juniper-junos', junos, true), 'jn-core-9');
    none(out('juniper-junos', junos), 'jn-core-9');
  });

  test('2: in set form the top of the path is a configuration word', () => {
    // a value the tables take for a secret (`"system"`) must not rename the `system` hierarchy
    const junos = 'set system host-name jn-login-9\nset system login class RO allow-configuration "system"\nset system login class RO permissions view\n';
    const r = sanitizeConfig(junos, { vendorId: 'juniper-junos' });
    for (const line of r.text.split('\n').slice(0, 3)) expect(line.startsWith('set system ')).toBe(true);
    expectInvariants(junos, r, { vendorId: 'juniper-junos' });
  });

  test('3: a small number is a key id only where one stands', () => {
    const text = [
      'enable password 123',
      'enable secret 0 42',
      'username bob9 password 0 99',
      'line vty 0 4',
      ' password 007',
      'snmp-server community 161 RO',
      'key chain KC',
      ' key 7',
      '  key-string 12',
      'radius-server key 999',
      'interface Gi0/0',
      ' ip ospf authentication-key 55',
    ].join('\n');
    const r = ios(text);
    expect(r.text.split('\n')).toEqual([
      'enable password sfsecret-1',
      'enable secret 0 sfsecret-2',
      'username sfuser-1 password 0 sfsecret-3',
      'line vty 0 4',
      ' password sfsecret-4',
      'snmp-server community sfcommunity-1 RO',
      'key chain KC',
      ' key 7',
      '  key-string sfsecret-5',
      'radius-server key sfsecret-6',
      'interface Gi0/0',
      ' ip ospf authentication-key sfsecret-7',
    ]);
    expectInvariants(text, r, { vendorId: 'cisco-ios' });
    expect(out('mikrotik-routeros', '/user\nadd name=bob9 password=123 group=full\n')).toBe('/user\nadd name=sfuser-1 password=sfsecret-1 group=full\n');
    expect(out('fortinet-fortigate', 'config user local\n    edit "bob77"\n        set passwd 123\n    next\nend\n')).toContain('set passwd sfsecret-1\n');
    const junos = out('juniper-junos', 'set system root-authentication plain-text-password-value 123\nset snmp community 999 authorization read-only\n');
    expect(junos).toBe('set system root-authentication plain-text-password-value sfsecret-1\nset snmp community sfcommunity-1 authorization read-only\n');
    // key ids stay, on the first run and on the second
    const ids = 'ntp authentication-key 5 md5 NtpKey99x\nntp trusted-key 1\nntp server 10.1.1.10 key 1\ninterface Gi0/0\n ip ospf message-digest-key 1 md5 OspfMd5Key\n';
    const k = ios(ids);
    expect(k.text).toBe('ntp authentication-key 5 md5 sfsecret-1\nntp trusted-key 1\nntp server 10.1.1.10 key 1\ninterface Gi0/0\n ip ospf message-digest-key 1 md5 sfsecret-2\n');
    expectInvariants(ids, k, { vendorId: 'cisco-ios' });
    const jn = 'set system ntp authentication-key 1 type md5\nset system ntp trusted-key 1\n';
    const j = sanitizeConfig(jn, { vendorId: 'juniper-junos' });
    expect(j.text).toContain('authentication-key 1 ');
    expect(j.text).toContain('trusted-key 1\n');
    expectInvariants(jn, j, { vendorId: 'juniper-junos' });
    // an NTP key number of any length names a key (NX-OS up to 65535, IOS up to 4294967295); `key=` and words stay secrets
    const nx = 'ntp authentication-key 12345 md5 NtpKey99x\nntp trusted-key 12345\nntp server 192.0.2.2 key 12345\nntp server 192.0.2.3 use-vrf management key 4294967295 minpoll 10\nntp server 192.0.2.4 key NtpWord99\n';
    const n = sanitizeConfig(nx, { vendorId: 'cisco-nxos' });
    expect(n.text).toBe('ntp authentication-key 12345 md5 sfsecret-1\nntp trusted-key 12345\nntp server 192.0.2.2 key 12345\nntp server 192.0.2.3 use-vrf management key 4294967295 minpoll 10\nntp server 192.0.2.4 key sfsecret-2\n');
    expectInvariants(nx, n, { vendorId: 'cisco-nxos' });
    expect(sanitizeConfig(n.text, { vendorId: 'cisco-nxos' }).text).toBe(n.text);
  });

  test('4: an unbalanced quote does not hide the statements after it', () => {
    const asa = 'ASA Version 9.8(2)\nhostname asa-fw-9\ninterface GigabitEthernet0/0\n description "Outside link\n nameif outside\nenable password AsaEnable9 encrypted\nusername asauser9 password AsaUserPw9 encrypted\nsnmp-server location "DC1"\nsnmp-server community AsaComm99\n';
    for (const keepText of [false, true]) {
      const r = sanitizeConfig(asa, { keepText });
      expect(r.report.notices).toEqual(['vendor-unknown']);
      none(r.text, 'AsaEnable9', 'asauser9', 'AsaUserPw9', 'AsaComm99', 'asa-fw-9');
      if (!keepText) none(r.text, 'DC1', 'Outside link');
      expectInvariants(asa, r, { keepText });
    }
    expect(sanitizeConfig(asa, { keepText: true }).text).toContain('enable password sfsecret-1 encrypted\nusername sfuser-1 password sfsecret-2 encrypted\n');
    const fgt = 'config system global\n    set alias "open\n    set password AfterStray9\n    set alias "FG-ALIAS-SECRET"\nend\n';
    for (const keepText of [false, true]) {
      const r = sanitizeConfig(fgt, { vendorId: 'fortinet-fortigate', keepText });
      none(r.text, 'AfterStray9');
      if (!keepText) none(r.text, 'FG-ALIAS-SECRET');
      expectInvariants(fgt, r, { vendorId: 'fortinet-fortigate', keepText });
    }
  });

  test('5: an address glued to a name is still an address', () => {
    expect(ios('ip prefix-list H_44.55.66.7 permit 198.18.0.7/32\nobject-group network NET_44.55.66.0_24\nroute-map deny_export_2.2.2.2 permit 10\n', true).text).toBe(
      'ip prefix-list H_192.0.2.7 permit 198.18.0.7/32\nobject-group network NET_192.0.2.0_24\nroute-map deny_export_198.51.100.2 permit 10\n'
    );
    none(out('juniper-junos', 'security {\n    address-book {\n        address sfw_source_prefix_172.80.0.0/12 172.80.0.0/12;\n    }\n}\n'), '172.80');
    none(out('fortinet-fortigate', 'config firewall address\n    edit "srv_141.142.143.150"\n    next\nend\n'), '141.142.143');
    none(out('paloalto-panos', '<config>\n  <address>\n    <entry name="H_171.172.173.180"/>\n  </address>\n</config>\n'), '171.172.173');
    // a software version is still not an address
    const versions = '! image (vEOS, EOS-4.21.1.1F)\nversion 12.4.24.1\nboot system flash:asdm-7.8.2.151.bin\n';
    expect(ios(versions, true).text).toBe(versions);
  });

  test('6: URL credentials are two whole values up to the last @', () => {
    const text = 'archive\n path ftp://bkuser:P@ssw0rd9@198.51.100.9/cfg\n path scp://bkuser2:Pa/ss99@files.corp-x.com/cfg\n';
    const r = ios(text);
    expect(r.text).toBe('archive\n path ftp://sfuser-1:sfsecret-1@198.51.100.9/cfg\n path scp://sfuser-2:sfsecret-2@sfhost-1.d1.example.net/cfg\n');
    expect(r.report.counts.secret).toEqual({ values: 2, replacements: 2 });
    expectInvariants(text, r, { vendorId: 'cisco-ios' });
    expect(ios('! copy run ftp://u9:Pw99xyz@10.2.3.4/\n', true).text).toBe('! copy run ftp://sfuser-1:sfsecret-1@10.2.3.4/\n');
  });

  test('7: one-line banners are free text', () => {
    const junos = 'system {\n    host-name jn-core-9;\n    login {\n        message "Property of JunoCorp, call Bob";\n        announcement "JunoCorp maintenance Friday";\n    }\n}\n';
    expect(out('juniper-junos', junos)).toBe('system {\n    host-name sfhost-1;\n    login {\n        message "sftext-1";\n        announcement "sftext-2";\n    }\n}\n');
    expect(out('juniper-junos', junos, true)).toContain('message "Property of JunoCorp, call Bob";');
    expect(out('juniper-junos', 'set system login message "Property of JunoCorp"\nset system login announcement "Friday"\n')).toBe('set system login message "sftext-1"\nset system login announcement "sftext-2"\n');
    expect(out('huawei-vrp', 'sysname hw-core-1\nheader login information "HwCorp property"\nheader shell information "Call Wang"\n')).toBe(
      'sysname sfhost-1\nheader login information "sftext-1"\nheader shell information "sftext-2"\n'
    );
  });

  test('8: with keepText only a real directive comment skips rule 2', () => {
    const text = '! old: enable password CommPw9 (see sentriflow-notes)\n! sentriflow-disable-next-line NET-SEC-001 -- password ok\nend\n';
    const t = ios(text, true).text;
    none(t, 'CommPw9');
    expect(t).toContain('! sentriflow-disable-next-line NET-SEC-001 -- password ok\n');
  });

  test('9: a host name is found in any letter case', () => {
    const text = 'hostname edge-syd-01\nip domain name acme.com\nlogging origin-id string EDGE-SYD-01\nip host Edge-Syd-01.Acme.com 10.0.0.1\n';
    const r = ios(text);
    expect(r.text).toBe('hostname sfhost-1\nip domain name d1.example.net\nlogging origin-id string sfhost-1\nip host sfhost-1.d1.example.net 10.0.0.1\n');
    expectInvariants(text, r, { vendorId: 'cisco-ios' });
  });

  test('10: free text is not kept for looking like a placeholder', () => {
    expect(ios('interface Gi0/0\n description <Uplink to Acme HQ call Jane>\n description ${SITE} uplink for Jane\nenable password <MyS3cretPw>\n').text).toBe(
      'interface Gi0/0\n description sftext-1\n description sftext-2\nenable password <sf-secret-1>\n'
    );
    // one word left by another tool is still kept
    expect(ios('interface Gi0/0\n description <removed>\n').text).toBe('interface Gi0/0\n description <removed>\n');
  });

  test('11: an IPv4 address inside an IPv6 one is mapped', () => {
    expect(ios('router bgp 1\n neighbor ::FFFF:44.55.66.77 remote-as 2\n neighbor 44.55.66.77 remote-as 2\n neighbor ::ffff:10.1.1.1 remote-as 3\n').text).toBe(
      'router bgp 1\n neighbor ::FFFF:192.0.2.77 remote-as 2\n neighbor 192.0.2.77 remote-as 2\n neighbor ::ffff:10.1.1.1 remote-as 3\n'
    );
  });

  test('12: a value continued on the next line with a backslash', () => {
    const ros =
      '/interface wireless security-profiles\nadd mode=dynamic-keys name=prof1 wpa2-pre-shared-key=\\\n    WpaKeyOnNextLine9\n/ppp secret\nadd name=mona7 password=RosSplitSecretThatIsWrapp\\\n    edByExport99 service=pppoe\n';
    const r = sanitizeConfig(ros, { vendorId: 'mikrotik-routeros' });
    expect(r.text).toBe(
      '/interface wireless security-profiles\nadd mode=dynamic-keys name=prof1 wpa2-pre-shared-key=\\\n    sfsecret-1\n/ppp secret\nadd name=sfuser-1 password=sfsecret-2\\\n    sfsecret-3 sfsecret-4\n'
    );
    expectInvariants(ros, r, { vendorId: 'mikrotik-routeros' });
  });

  test('a secret setting on a wrapped RouterOS statement is replaced everywhere it occurs', () => {
    for (const keepText of [false, true]) {
      for (const eol of ['\n', '\r\n']) {
        for (const value of ['example-second-key', '"example-second-key"']) {
          const text = [
            '/interface wireless security-profiles',
            'add name=prof1 mode=dynamic-keys wpa-pre-shared-key=example-first-key \\',
            `    wpa2-pre-shared-key=${value} supplicant-identity=example-router`,
            '/system script',
            'add name=note source="wifi key is example-second-key"',
          ].join(eol);
          const options = { vendorId: 'mikrotik-routeros', keepText };
          const result = sanitizeConfig(text, options);
          none(result.text, 'example-first-key', 'example-second-key');
          expect(result.text).toContain(`wpa2-pre-shared-key=${value.replace('example-second-key', 'sfsecret-2')} supplicant-identity=example-router`);
          expect(result.text).toContain('source="wifi key is sfsecret-2"');
          expectInvariants(text, result, options);
        }
      }
    }
  });

  test('a split RouterOS password stays masked while another setting on its last line is collected', () => {
    const text = '/user add name=admin password=example-first\\\n    example-tail xauth-password=example-next-key\n/system script\nadd name=note source="key is example-next-key"';
    for (const keepText of [false, true]) {
      const result = out('mikrotik-routeros', text, keepText);
      none(result, 'example-first', 'example-tail', 'example-next-key');
      expect(result).toContain('source="key is sfsecret-');
    }
  });

  test('an assignment can still be part of a split or unterminated RouterOS password', () => {
    for (const start of ['example-first\\', '"example-first \\']) {
      const text = `/user add name=admin password=${start}\n    group=example-tail address=192.0.2.0/24`;
      for (const keepText of [false, true]) none(out('mikrotik-routeros', text, keepText), 'example-first', 'example-tail');
    }
  });

  test('a second split RouterOS setting masks its prefix in earlier and later script text', () => {
    for (const keepText of [false, true]) {
      for (const eol of ['\n', '\r\n']) {
        const reference = '/system script add name=note source="key is example-next-key"';
        const text = [
          reference,
          '/user add name=admin password=example-first\\',
          '    example-tail xauth-password=example-next-key\\',
          '    example-last',
          reference,
        ].join(eol);
        const options = { vendorId: 'mikrotik-routeros', keepText };
        const result = sanitizeConfig(text, options);
        none(result.text, 'example-first', 'example-tail', 'example-next-key', 'example-last');
        expect(result.text.match(/source="key is sfsecret-\d+"/g)).toHaveLength(2);
        expectInvariants(text, result, options);
      }
    }
  });

  test('a RouterOS comment after a split password is masked once as a whole setting', () => {
    for (const keepText of [false, true]) {
      for (const comment of ['example-note', '"example-note"', '"example-note two"']) {
        const text = `/user add name=admin password=example-first\\\n    example-tail comment=${comment}`;
        const options = { vendorId: 'mikrotik-routeros', keepText };
        const result = sanitizeConfig(text, options);
        expect(result.text).toBe('/user add name=admin password=sfsecret-1\\\n    sfsecret-2 sfsecret-3');
        expectInvariants(text, result, options);
      }
    }
  });

  test('a URL comment after a split RouterOS password becomes one stable replacement', () => {
    const lines = [
      '/user add name=admin password=example-q7v2m9x\\',
      '  example-z8w5r4k comment="ftp://admin:example-x5r7c9z@host.example.net"',
    ];
    for (const eol of ['\n', '\r\n']) {
      const text = lines.join(eol);
      for (const vendorId of ['mikrotik-routeros', 'auto']) {
        for (const keepText of [false, true]) {
          const options = { vendorId, keepText };
          const first = sanitizeConfig(text, options);
          expect(first.text).toBe(['/user add name=admin password=sfsecret-1\\', '  sfsecret-2 sfsecret-3'].join(eol));
          expect(first.spans).toEqual([
            { line: 0, start: 30, end: 40, category: 'secret' },
            { line: 1, start: 2, end: 12, category: 'secret' },
            { line: 1, start: 13, end: 23, category: 'secret' },
          ]);
          expect(first.report.notices).toEqual(vendorId === 'auto' ? ['vendor-unknown'] : []);
          expectInvariants(text, first, options);
        }
      }
    }
  });

  test('a RouterOS wrap with unknown vendor keeps its quoted comment covered', () => {
    const lines = [
      '/user add name=admin password=example-q7v2m9x \\',
      '  comment="example-note" xauth-password=example-z8w5r4k \\',
    ];
    for (const eol of ['\n', '\r\n']) {
      const text = lines.join(eol);
      expect(detectVendorWithConfidence(text).vendor).toBeNull();
      for (const keepText of [false, true]) {
        const options = { vendorId: 'auto', keepText };
        const first = sanitizeConfig(text, options);
        expect(first.text).toBe(['/user add name=admin password=sfsecret-1 \\', '  sfsecret-2 sfsecret-3 \\'].join(eol));
        expect(first.spans).toEqual([
          { line: 0, start: 30, end: 40, category: 'secret' },
          { line: 1, start: 2, end: 12, category: 'secret' },
          { line: 1, start: 13, end: 23, category: 'secret' },
        ]);
        expect(first.report).toMatchObject({ vendor: null, notices: ['vendor-unknown'] });
        expectInvariants(text, first, options);

        const explicitOptions = { vendorId: 'mikrotik-routeros', keepText };
        const explicit = sanitizeConfig(text, explicitOptions);
        const comment = keepText ? 'example-note' : 'sftext-1';
        expect(explicit.text).toBe([
          '/user add name=admin password=sfsecret-1 \\',
          '  comment="' + comment + '" xauth-password=sfsecret-2 \\',
        ].join(eol));
        expectInvariants(text, explicit, explicitOptions);
      }
    }
  });

  test('a second quoted split RouterOS password preserves its opening and closing quotes', () => {
    const lines = [
      '/user add name=admin password=example-q7v2m9x\\',
      '  example-z8w5r4k comment="example-note" xauth-password="example-r3w5p8y\\',
      '  example-6vq8t2z"',
    ];
    for (const eol of ['\n', '\r\n']) {
      const text = lines.join(eol);
      for (const vendorId of ['mikrotik-routeros', 'auto']) {
        for (const keepText of [false, true]) {
          const options = { vendorId, keepText };
          const first = sanitizeConfig(text, options);
          expect(first.text).toBe([
            '/user add name=admin password=sfsecret-1\\',
            '  sfsecret-2 sfsecret-3 xauth-password="sfsecret-4\\',
            '  sfsecret-5"',
          ].join(eol));
          expect(first.spans).toEqual([
            { line: 0, start: 30, end: 40, category: 'secret' },
            { line: 1, start: 2, end: 12, category: 'secret' },
            { line: 1, start: 13, end: 23, category: 'secret' },
            { line: 1, start: 40, end: 50, category: 'secret' },
            { line: 2, start: 2, end: 12, category: 'secret' },
          ]);
          expect(first.report.notices).toEqual(vendorId === 'auto' ? ['vendor-unknown'] : []);
          expectInvariants(text, first, options);
        }
      }
    }
  });

  test('RouterOS continuation formatting keeps URL values and matching credential references masked', () => {
    const probes = [
      {
        before: [
          ':put "example-x5r7c9z"',
          '/user add name=admin password=example-q7v2m9x\\',
          '  example-z8w5r4k comment="ftp://admin:example-x5r7c9z@host.example.net"',
          ':put "example-x5r7c9z"',
        ],
        after: [
          ':put "sfsecret-1"',
          '/user add name=admin password=sfsecret-2\\',
          '  sfsecret-3 sfsecret-4',
          ':put "sfsecret-1"',
        ],
      },
      {
        before: [
          ':put "xauth-password"',
          '/user add name=admin password=xauth-password',
          '/user add name=admin password=example-q7v2m9x\\',
          '  example-z8w5r4k comment="example-note" xauth-password="example-r3w5p8y\\',
          '  example-6vq8t2z"',
          ':put "xauth-password"',
        ],
        after: [
          ':put "sfsecret-1"',
          '/user add name=admin password=sfsecret-1',
          '/user add name=admin password=sfsecret-2\\',
          '  sfsecret-3 sfsecret-4 xauth-password="sfsecret-5\\',
          '  sfsecret-6"',
          ':put "sfsecret-1"',
        ],
      },
    ];
    for (const { before, after } of probes) {
      for (const eol of ['\n', '\r\n']) {
        const text = before.join(eol);
        for (const vendorId of ['mikrotik-routeros', 'auto']) {
          for (const keepText of [false, true]) {
            const options = { vendorId, keepText };
            const result = sanitizeConfig(text, options);
            expect(result.text).toBe(after.join(eol));
            expect(result.spans[0]).toEqual({ line: 0, start: 6, end: 16, category: 'secret' });
            expect(result.spans.at(-1)).toEqual({ line: after.length - 1, start: 6, end: 16, category: 'secret' });
            expect(result.report.notices).toEqual(vendorId === 'auto' ? ['vendor-unknown'] : []);
            expectInvariants(text, result, options);
          }
        }
      }
    }
  });

  test('an escaped join on a RouterOS user command keeps the inherited URL masks', () => {
    const lines = [
      '/user add name=admin password=example-q7v2m9x' + '\\'.repeat(2),
      '  example-z8w5r4k comment="ftp://admin:example-x5r7c9z@host.example.net"',
    ];
    const head = '/user add name=admin password=sfsecret-1\\';
    for (const eol of ['\n', '\r\n']) {
      for (const vendorId of ['mikrotik-routeros', 'auto']) {
        for (const keepText of [false, true]) {
          const options = { vendorId, keepText };
          const first = sanitizeConfig(lines.join(eol), options);
          expect(first.text).toBe([head, '  sfsecret-2 sfsecret-3sfsecret-4sfsecret-5'].join(eol));
          const again = sanitizeConfig(first.text, options);
          expect(again.text).toBe([head, '  sfsecret-2 sfsecret-6'].join(eol));
          expect(again.spans).toEqual([{ line: 1, start: 13, end: 23, category: 'secret' }]);
        }
      }
    }
  });

  test('a quoted RouterOS setting keeps the inherited coverage when either join is escaped', () => {
    for (const [outer, inner] of [[2, 1], [1, 2], [1, 4]] as const) {
      const lines = [
        '/user add name=admin password=example-q7v2m9x' + '\\'.repeat(outer),
        '  example-z8w5r4k comment="example-note" xauth-password="example-r3w5p8y' + '\\'.repeat(inner),
        '  example-6vq8t2z"',
      ];
      for (const eol of ['\n', '\r\n']) {
        const text = lines.join(eol);
        for (const vendorId of ['mikrotik-routeros', 'auto']) {
          for (const keepText of [false, true]) {
            const options = { vendorId, keepText };
            const first = sanitizeConfig(text, options);
            expect(first.text).toBe([
              '/user add name=admin password=sfsecret-1\\',
              '  sfsecret-2 sfsecret-3 sfsecret-4\\',
              '  sfsecret-5"',
            ].join(eol));
            expect(first.spans[3]).toEqual({ line: 1, start: 24, end: 34, category: 'secret' });
            expectInvariants(text, first, options);
          }
        }
      }
    }
  });

  test('an odd run of RouterOS backslashes still has an unescaped terminal join', () => {
    const text = [
      '/user add name=admin password=example-q7v2m9x' + '\\'.repeat(3),
      '  example-z8w5r4k comment="example-note" xauth-password="example-r3w5p8y' + '\\'.repeat(3),
      '  example-6vq8t2z"',
    ].join('\r\n');
    const options = { vendorId: 'mikrotik-routeros', keepText: true };
    const first = sanitizeConfig(text, options);
    expect(first.text).toBe([
      '/user add name=admin password=sfsecret-1\\',
      '  sfsecret-2 sfsecret-3 xauth-password="sfsecret-4\\',
      '  sfsecret-5"',
    ].join('\r\n'));
    expectInvariants(text, first, options);
  });

  test('13: a bare CR ends a line and stays', () => {
    const text = 'hostname a-b-c\renable password Hunter2xyz\r\nusername carl9 secret Zzz99zzz\rinterface Gi0/0\r description to Jane\r';
    const r = ios(text);
    expect(r.text).toBe('hostname sfhost-1\renable password sfsecret-1\r\nusername sfuser-1 secret sfsecret-2\rinterface Gi0/0\r description sftext-1\r');
    expect(r.report.lines).toBe(5);
    expect(r.spans.map((s) => s.line)).toEqual([0, 1, 2, 2, 4]);
    const again = ios(r.text);
    expect(again.text).toBe(r.text);
    expect(again.spans).toEqual([]);
  });

  test('14: every element of a one-line XML document is read', () => {
    const xml =
      '<config>\n  <mgt-config><users><entry name="ivan3"><phash>$1$abcdefgh$ijklmnopqrstuvwxyz0123</phash></entry><entry name="judy4"><phash>$1$abcdefgh$ijklmnopqrstuvwxyz0124</phash></entry><entry name="admin"><phash>*</phash></entry></users></mgt-config>\n  <devices><entry name="localhost.localdomain"><deviceconfig><system><hostname>pa-fw-7</hostname><snmp-setting><snmp-system><location>Floor 2 Queen St</location><contact>Harry</contact></snmp-system></snmp-setting></system></deviceconfig>\n    <vsys><entry name="vsys1"><address><entry name="H_171.172.173.180"><ip-netmask>171.172.173.180</ip-netmask><description>server of Harry</description></entry></address></entry></vsys>\n  </entry></devices>\n</config>\n';
    const r = sanitizeConfig(xml, { vendorId: 'paloalto-panos' });
    none(r.text, 'ivan3', 'judy4', 'pa-fw-7', 'Queen', 'Harry', '171.172.173');
    expect(r.text).toContain('<entry name="sfuser-1">');
    expect(r.text).toContain('<entry name="sfuser-2">');
    expect(r.text).toContain('<entry name="admin">');
    expect(r.text).toContain('<entry name="vsys1">');
    expect(r.text).toContain('<entry name="localhost.localdomain">');
    expect(r.text).toContain('<hostname>sfhost-1</hostname>');
    expectInvariants(xml, r, { vendorId: 'paloalto-panos' });
  });

  test('17: accounts in more statements', () => {
    expect(out('fortinet-fortigate', 'config system admin\n    edit "fgadmin7"\n        set accprofile "super_admin"\n    next\n    edit "admin"\n    next\nend\n')).toBe(
      'config system admin\n    edit "sfuser-1"\n        set accprofile "super_admin"\n    next\n    edit "admin"\n    next\nend\n'
    );
    expect(out('mikrotik-routeros', '/ppp secret\nadd name=larry6 service=pppoe\n/tool e-mail\nset address=10.0.0.5 user=mailuser9\n')).toBe(
      '/ppp secret\nadd name=sfuser-1 service=pppoe\n/tool e-mail\nset address=10.0.0.5 user=sfuser-2\n'
    );
    expect(ios('ip http client username webuser9\nip http client password WebPw99x\n').text).toBe('ip http client username sfuser-1\nip http client password sfsecret-1\n');
    expect(ios('ip ftp username ftpuser9\n').text).toBe('ip ftp username sfuser-1\n');
  });
});

describe('sanitizeConfig: review round 2', () => {
  test('an uncertain detection applies every platform\'s table', () => {
    // generic IOS-like commands only: low confidence, so statements of other platforms are still read
    const low = 'hostname frag-host-1\ninterface Vlan1\n shutdown\nhost-name jn-core-9\nusername "fraguser1" password "FragPw777"\nuser-name "aosuser1"\n';
    const detected = detectVendorWithConfidence(low);
    expect({ id: detected.vendor?.id, confidence: detected.confidence }).toEqual({ id: 'cisco-ios', confidence: 'low' });
    const r = sanitizeConfig(low);
    expect(r.text).toBe('hostname sfhost-1\ninterface Vlan1\n shutdown\nhost-name sfhost-2\nusername "sfuser-1" password "sfsecret-1"\nuser-name "sfuser-2"\n');
    // the report still names what was detected, and there is no new notice
    expect(r.report.vendor).toEqual({ id: 'cisco-ios', name: 'Cisco IOS/IOS-XE' });
    expect(r.report.notices).toEqual([]);
    expectInvariants(low, r, {});
    expect(sanitizeConfig(low, { vendorId: 'auto' }).text).toBe(r.text);
    // an explicit vendor is taken at its word, except for the host-name and `username` statements
    // of the other platforms, which are read everywhere (Task 5: one changed line in the corpus)
    expect(sanitizeConfig(low, { vendorId: 'cisco-ios' }).text).toBe(
      'hostname sfhost-1\ninterface Vlan1\n shutdown\nhost-name sfhost-2\nusername "sfuser-1" password "sfsecret-1"\nuser-name "aosuser1"\n'
    );
    // the review's fragment holds `sysname`, which detection reads as Huawei VRP with HIGH confidence:
    // the Cisco `hostname` and `username` lines in it are still read
    const fragment = 'device-label core9\npassword FragPw12345\nhostname frag-host-1\nsysname frag-host-2\nusername "fraguser1" privilege 15\n';
    expect(detectVendorWithConfidence(fragment).confidence).toBe('high');
    expect(sanitizeConfig(fragment).text).toBe('device-label core9\npassword sfsecret-1\nhostname sfhost-1\nsysname sfhost-2\nusername "sfuser-1" privilege 15\n');
  });

  /** Exact output, and a second run that replaces nothing. */
  const exact = (vendorId: string, input: string, expected: string): void => {
    const r = sanitizeConfig(input, { vendorId });
    expect(r.text).toBe(expected);
    expectInvariants(input, r, { vendorId });
  };

  test('keyword tables still apply on a line that starts with markup', () => {
    // a value is replaced inside its quotes; the `"`, `/>` and `>` that close the tag stay
    exact(
      'paloalto-panos',
      '<config>\n  <snmp-setting>\n    <entry name="x9entry" password="AttrPw999" secret="AttrSec88"/>\n  </snmp-setting>\n</config>\n',
      '<config>\n  <snmp-setting>\n    <entry name="x9entry" password="sfsecret-1" secret="sfsecret-2"/>\n  </snmp-setting>\n</config>\n'
    );
    exact('paloalto-panos', '<config>\n  <entry name="x9entry" password="AttrPw999" secret="AttrSec88"/>\n</config>\n', '<config>\n  <entry name="x9entry" password="sfsecret-1" secret="sfsecret-2"/>\n</config>\n');
    exact(
      'paloalto-panos',
      '<config>\n  <wpa-passphrase>ElemPass777</wpa-passphrase> password TrailPw777\n</config>\n',
      '<config>\n  <wpa-passphrase>sfsecret-1</wpa-passphrase> password sfsecret-2\n</config>\n'
    );
    exact('cisco-ios', '<enable password XmlIosPw9>\n', '<enable password sfsecret-1>\n');
    exact('cisco-ios', '<x key=\'It"s9secret\'>\n', '<x key=\'sfsecret-1\'>\n');
    // the case behind the exemption: an attribute on an SNMP line is not an SNMP `name=` setting
    const snmp = '<config>\n  <devices><entry name="localhost.localdomain"><deviceconfig><system><snmp-setting><snmp-system><location>Floor 2</location></snmp-system></snmp-setting></system></deviceconfig></entry></devices>\n</config>\n';
    exact('paloalto-panos', snmp, snmp.replace('Floor 2', 'sftext-1'));
    expect(out('paloalto-panos', snmp, true)).toBe(snmp);
  });

  test('only the `name` attribute itself is skipped: a community after it is still one', () => {
    exact('cisco-ios', '<a name="n1" snmp-server community RoLeak56 RO>\n', '<a name="n1" snmp-server community sfcommunity-1 RO>\n');
    exact(
      'paloalto-panos',
      '<config>\n  <snmp-setting>\n    <entry name="x" community="CommLeak9" password="Pw8888">\n    </entry>\n  </snmp-setting>\n</config>\n',
      '<config>\n  <snmp-setting>\n    <entry name="x" community="sfcommunity-1" password="sfsecret-1">\n    </entry>\n  </snmp-setting>\n</config>\n'
    );
    // a `name` attribute is never read as a community, whatever the element; the tag keeps its shape
    exact('cisco-ios', '<snmp-community name="PubComm77"/> snmp-server community Other99x RO\n', '<snmp-community name="PubComm77"/> snmp-server community sfcommunity-1 RO\n');
  });

  test('the labels of a name map without regard to letter case', () => {
    const r = ios('ip domain name acme.com\nlogging host log.ACME.com\nlogging host Log.acme.Com\nntp server LOG.acme.com\n');
    expect(r.text).toBe('ip domain name d1.example.net\nlogging host sfhost-1.d1.example.net\nlogging host sfhost-1.d1.example.net\nntp server sfhost-1.d1.example.net\n');
    expect(r.report.counts.name).toEqual({ values: 2, replacements: 4 });
  });
});

describe('sanitizeConfig: fail safe (D2.4)', () => {
  test('a parse crash falls back to every table, with a notice; the input is never the output', () => {
    // more lines than the parser reads
    const text = `${'!\n'.repeat(MAX_LINE_COUNT)}hostname edge-syd-01\nenable password Hunter2xyz\nsysname hw-core-1\n`;
    const r = sanitizeConfig(text, { vendorId: 'cisco-ios' });
    expect(r.report.notices).toEqual(['parse-failed']);
    expect(r.report.vendor).toEqual({ id: 'cisco-ios', name: 'Cisco IOS/IOS-XE' });
    expect(r.text.endsWith('hostname sfhost-1\nenable password sfsecret-1\nsysname sfhost-2\n')).toBe(true);
    expect(r.text.split('\n').length).toBe(text.split('\n').length);
  }, 60_000);

  test('the report and the errors hold no input value', () => {
    const r = sanitizeConfig(IOS, { vendorId: 'cisco-ios' });
    const report = JSON.stringify(r.report) + JSON.stringify(r.spans);
    for (const leak of ['edge-syd-01', 'acme', 'jsmith', 's3cr3tRO', '5.6.7', 'circuit', 'Uplink']) expect(report).not.toContain(leak);
    expect(Object.keys(r.report.counts).sort()).toEqual([...SANITIZE_CATEGORIES].sort());
    let message = '';
    try {
      sanitizeConfig('hostname edge-syd-01', { vendorId: 'no-such-vendor-edge-syd-01' });
    } catch (error) {
      message = error instanceof Error ? error.message : '';
    }
    expect(message).not.toBe('');
    expect(message).not.toContain('edge-syd-01');
  });

  test('a name left by another tool is kept and not counted', () => {
    const text = 'hostname <removed>\nusername xxxx privilege 15\nip domain name ${DOMAIN}\n';
    const r = ios(text);
    expect(r.text).toBe(text);
    expect(r.spans).toEqual([]);
  });

  test('a value shaped like a placeholder is replaced where a secret stands (final review)', () => {
    // each of these can be a real password: `$WINTER_2024`, `xxxx`, `removed`, `<anything>`
    const text = [
      'hostname router',
      'enable password $WINTER_2024',
      'username bob secret xxxx',
      'username eve password 0 removed',
      'snmp-server community <ourCommunity> RO',
      'enable secret ****',
      'tacacs-server key ${TACACS_KEY}',
      'ntp authentication-key 1 md5 %CENSORED%',
      'line vty 0 4',
      ' password REDACTED',
      'archive',
      ' path scp://backup:xxxxxx@10.0.0.9/r1',
      '',
    ].join('\n');
    const r = ios(text);
    expect(r.text).toBe(
      [
        'hostname router',
        'enable password $SF_SECRET_1',
        'username sfuser-1 secret $SF_SECRET_2',
        'username sfuser-2 password 0 $SF_SECRET_3',
        'snmp-server community <sf-secret-4> RO',
        'enable secret $SF_SECRET_5',
        'tacacs-server key $SF_SECRET_6',
        'ntp authentication-key 1 md5 $SF_SECRET_7',
        'line vty 0 4',
        ' password $SF_SECRET_8',
        'archive',
        ' path scp://sfuser-3:$SF_SECRET_9@10.0.0.9/r1',
        '',
      ].join('\n')
    );
    expect(r.report.counts.secret.values + r.report.counts['snmp-community'].values).toBe(9);
    for (const v of ['$WINTER_2024', 'xxxx', 'removed', '<ourCommunity>', '****', 'TACACS_KEY', 'CENSORED', 'REDACTED']) expect(r.text).not.toContain(v);
    // a second pass replaces nothing, and numbering goes on after the highest number present
    const again = ios(r.text);
    expect(again.text).toBe(r.text);
    expect(again.spans).toEqual([]);
    expect(ios(`${r.text}enable password $OTHER_ONE\n`).text).toBe(`${r.text}enable password $SF_SECRET_10\n`);
    expectInvariants(text, r, { vendorId: 'cisco-ios' });
  });

  test('a placeholder-shaped secret is replaced in name=value, quoted and XML positions; the same value maps to one placeholder', () => {
    const ros = '/interface pppoe-client\nadd name=pppoe-out1 password=$UMMER2024 user=admin\n/ppp secret\nadd name=admin password=$UMMER2024\n';
    expect(out('mikrotik-routeros', ros)).toBe(ros.split('$UMMER2024').join('$SF_SECRET_1'));
    const junos = 'system {\n    root-authentication {\n        plain-text-password-value "<changeme>";\n    }\n}\n';
    expect(out('juniper-junos', junos)).toBe(junos.replace('<changeme>', '<sf-secret-1>'));
    const xml = '<config>\n  <users>\n    <entry name="admin">\n      <phash>xxxxxxxx</phash>\n    </entry>\n  </users>\n</config>\n';
    expect(out('paloalto-panos', xml)).toBe(xml.replace('xxxxxxxx', '$SF_SECRET_1'));
    for (const [vendor, text] of [['mikrotik-routeros', ros], ['juniper-junos', junos], ['paloalto-panos', xml]] as const) {
      const once = sanitizeConfig(text, { vendorId: vendor });
      expect(sanitizeConfig(once.text, { vendorId: vendor }).spans).toEqual([]);
    }
  });
});

describe('sanitizeConfig: every fixture', () => {
  const fixtures = join(import.meta.dir, 'fixtures');
  const files: string[] = [];
  for (const dir of readdirSync(fixtures, { withFileTypes: true })) {
    if (!dir.isDirectory()) continue;
    // files only: `sanitize/` holds the planted recall fixtures in a directory of its own
    for (const f of readdirSync(join(fixtures, dir.name), { withFileTypes: true })) if (f.isFile()) files.push(join(dir.name, f.name));
  }

  test('there are fixtures to read', () => {
    expect(files.length).toBeGreaterThan(100);
  });

  for (const keepText of [false, true]) {
    test(`same lines, located spans and a stable second run (keepText: ${keepText})`, () => {
      for (const file of files) {
        const input = readFileSync(join(fixtures, file), 'utf-8');
        const vendor = file.split('/')[0] ?? '';
        const options = { ...(isValidVendor(vendor) ? { vendorId: vendor } : {}), keepText };
        let result: SanitizeResult;
        try {
          result = sanitizeConfig(input, options);
          expectInvariants(input, result, options);
        } catch (error) {
          throw new Error(`${file}: ${error instanceof Error ? error.message : 'failed'}`);
        }
        // detection is the same after sanitising (what Task 5 checks over the corpus)
        if (!keepText) {
          const before = detectVendorWithConfidence(input);
          const after = detectVendorWithConfidence(result.text);
          expect({ file, id: after.vendor?.id, confidence: after.confidence }).toEqual({ file, id: before.vendor?.id, confidence: before.confidence });
        }
      }
    }, 120_000);
  }
});

describe('sanitizeConfig: corpus parity (Task 5)', () => {
  /** Exact output, and a second run that replaces nothing. */
  const exact = (vendorId: string, input: string, expected: string, keepText = false): void => {
    const r = sanitizeConfig(input, { vendorId, keepText });
    expect(r.text).toBe(expected);
    expectInvariants(input, r, { vendorId, keepText });
  };

  test('a set-form line is never the bare value of a keyword above it', () => {
    exact(
      'juniper-junos',
      'set security ike policy P1 pre-shared-key ascii-text "psk-one-77"\nset security ike policy P1 pre-shared-key hexadecimal "f00ba4f00ba4"\nset security ike policy P1 mode main\n',
      'set security ike policy P1 pre-shared-key ascii-text "sfsecret-1"\nset security ike policy P1 pre-shared-key hexadecimal "sfsecret-2"\nset security ike policy P1 mode main\n'
    );
    exact(
      'juniper-junos',
      'set snmp community Comm9zz routing-instance MGMT\nset snmp community Comm9zz routing-instance MGMT clients 192.0.2.0/24\n',
      'set snmp community sfcommunity-1 routing-instance MGMT\nset snmp community sfcommunity-1 routing-instance MGMT clients 192.0.2.0/24\n'
    );
  });

  test('a line below a bare keyword keeps the keywords it names its values with', () => {
    exact(
      'juniper-junos',
      'security {\n    macsec {\n        connectivity-association CA1 {\n            pre-shared-key {\n                ckn abcd1234abcd1234;\n                cak "Cak-Value-991"; ## SECRET-DATA\n            }\n        }\n    }\n}\n',
      'security {\n    macsec {\n        connectivity-association CA1 {\n            pre-shared-key {\n                ckn sfsecret-1;\n                cak "sfsecret-2"; ## SECRET-DATA\n            }\n        }\n    }\n}\n'
    );
    // a value alone below the keyword is still a secret, every word of it
    exact('juniper-junos', 'system {\n    secret {\n        "Bare-Value-55";\n    }\n}\n', 'system {\n    secret {\n        "sfsecret-1";\n    }\n}\n');
    // `file` names what follows it
    exact('vyos', 'vpn {\n    key {\n        file Dtls-Site9.key\n    }\n}\n', 'vpn {\n    key {\n        file sfsecret-1\n    }\n}\n');
  });

  test('a statement after a block comment on its line is not kept unread', () => {
    exact(
      'juniper-junos',
      'system {\n    /* ask Jane */ login { message "Call Jane Doe 555-0100"; } services { ssh; }\n}\n',
      'system {\n    /* sftext-1 */ login { message "sftext-2"; } services { ssh; }\n}\n'
    );
    exact(
      'juniper-junos',
      'system {\n    /* note */ radius-server { 10.0.0.1 secret "Inline-Secret-9"; }\n}\n',
      'system {\n    /* note */ radius-server { 10.0.0.1 secret "sfsecret-1"; }\n}\n',
      true
    );
  });

  test('free text in quotes that its statement closes is replaced inside the quotes (one-line brace documents)', () => {
    exact(
      'juniper-junos',
      'interfaces { ge-0/0/0 { description "uplink; to {core}"; unit 0 { family inet { address 10.0.0.1/24; } } } }\n',
      'interfaces { ge-0/0/0 { description "sftext-1"; unit 0 { family inet { address 10.0.0.1/24; } } } }\n'
    );
    exact('vyos', 'interfaces { ethernet eth0 {\n        description \'WAN { uplink }\' } }\n', 'interfaces { ethernet eth0 {\n        description \'sftext-1\' } }\n');
    // free text that is not closed by its statement still runs to the end of the line
    exact('cisco-ios', 'interface Gi0/1\n description "core" link, call Bob\n', 'interface Gi0/1\n description sftext-1\n');
  });

  test('a block comment keeps what closes it', () => {
    exact('juniper-junos', 'system {\n    /* call Jane before changes */;\n    services;\n}\n', 'system {\n    /* sftext-1 */;\n    services;\n}\n');
  });

  test('policy words after a secret keyword stay (NOT_A_SECRET from the corpus run)', () => {
    const kept = [
      ['juniper-junos', 'set system authentication-order password\nset system authentication-order radius\n'],
      ['juniper-junos', 'system {\n    authentication-order [ password radius ];\n    login {\n        class ops {\n            permissions [ secret trace view ];\n        }\n        password {\n            minimum-length 12;\n            format sha512;\n        }\n    }\n}\n'],
      ['juniper-junos', 'set system login password minimum-length 12\nset system login password change-type character-sets\nset system ntp authentication-key 1 type md5\n'],
      ['juniper-junos', 'set policy-options policy-statement IMPORT term TAG-COMMUNITY from route-filter 10.30.1.0/24 exact\nset policy-options policy-statement IMPORT term TAG-COMMUNITY then community add GOLD\nset policy-options community CUST-Z-community members target:65000:100\n'],
      ['juniper-junos', 'policy-options {\n    policy-statement IMPORT {\n        term TAG-COMMUNITY {\n            from community GOLD;\n            then accept;\n        }\n    }\n    community CUST-Z-community members target:65000:100;\n}\n'],
      ['huawei-vrp', 'sysname r1\naaa\n local-aaa-user password policy administrator\n  password expire 0\n  password history record number 0\n  undo password alert original\n'],
      ['cisco-ios', 'mpls ldp password required for LDP_PEERS\ncrypto key pubkey-chain rsa\n'],
      ['arista-eos', 'management security\n   password encryption-key common\n'],
      ['paloalto-panos', 'set deviceconfig setting management api key lifetime 43200\n'],
    ] as const;
    for (const [vendorId, input] of kept) {
      const r = sanitizeConfig(input, { vendorId });
      expect({ input, secrets: r.report.counts.secret.replacements + r.report.counts['snmp-community'].replacements }).toEqual({ input, secrets: 0 });
    }
    // the same keywords with a value are still secrets
    exact('arista-eos', 'management security\n   password encryption-key Zeta-Key-4471\n', 'management security\n   password encryption-key sfsecret-1\n');
    exact('juniper-junos', 'set system ntp authentication-key 1 value "Ntp-Value-88"\n', 'set system ntp authentication-key 1 value "sfsecret-1"\n');
  });

  test('option words the tables take for a value stay', () => {
    exact(
      'aruba-aoscx',
      'user deploy authorized-key ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7Zq9Lm2Xk4Tn8Vw1Rb6Yd3Hs5Jf0Gp deploy@build9\n',
      'user sfuser-1 authorized-key ssh-rsa sfsecret-1 sfsecret-2\n'
    );
    exact(
      'aruba-aosswitch',
      'encrypted-password manager user-name "manager" U2FsdGVkX1Zq9Lm2Xk4Tn8Vw1Rb6Yd3Hs5Jf0GpQ7c=\nsnmp-server community "public" manager\n',
      'encrypted-password manager user-name "manager" sfsecret-1\nsnmp-server community "public" manager\n'
    );
    const nxos = sanitizeConfig('snmp-server user admin network-admin auth md5 0x8b12d70e21bd0d7844982cf0a3319275 priv 0x8b12d70e21bd0d7844982cf0a3319275 localizedkey engineID 128:0:0:9:3:44:171:93\n', { vendorId: 'cisco-nxos' }).text;
    expect(nxos).toContain(' localizedkey engineID ');
    expect(nxos).not.toContain('8b12d70e21bd0d7844982cf0a3319275');
    expect(nxos).not.toContain('128:0:0:9:3:44:171:93');
  });

  test('a FortiOS host name that is a keyword of a `config` path is replaced in its own statement only', () => {
    exact(
      'fortinet-fortigate',
      'config system global\n    set hostname "policy"\nend\nconfig firewall policy\n    edit 1\n        set action deny\n    next\nend\n',
      'config system global\n    set hostname "sfhost-1"\nend\nconfig firewall policy\n    edit 1\n        set action deny\n    next\nend\n'
    );
  });

  test('dotted built-in names of a platform are not domain names', () => {
    const fortigate = 'config firewall policy\n    edit 1\n        set srcintf "ssl.root"\n        set dstaddr "default.fqdn"\n        set logtraffic-start traffic.statistics\n        set dstaddr2 "portal.acme-corp.com"\n    next\nend\n';
    exact('fortinet-fortigate', fortigate, fortigate.replace('portal.acme-corp.com', 'sfhost-1.d1.example.net'));
    const vyos = 'system {\n    sysctl {\n        custom net.ipv4.conf.eth0.forwarding {\n            value 1\n        }\n    }\n}\n';
    exact('vyos', vyos, vyos);
  });

  test('long names are not unknown tokens: interfaces, policies, descriptions', () => {
    const input = [
      'interface TenGigabitEthernet1/1/21',
      ' description P2P_UPLINK_TO_DC9-SPINE7_Ethernet4',
      ' ip access-group ACL-ZF-INTERNET-IN_Ethernet2 in',
      'interface FiftyGigabitEthernet1/0/0',
      ' service-policy input METRO_QRS_EVPN_VPWS_PPPoE_GROUP_3',
      'crypto pki trustpoint TP-self-signed-4471120993',
      'route-map RoutesOutExt-default-DCX1_2-30 permit 10',
      'event manager environment _ref Kq7ZpL2mWv9RtY4kHs8NcB3dXa5Ue1Gf',
      '',
    ].join('\n');
    const r = sanitizeConfig(input, { vendorId: 'cisco-ios', keepText: true });
    expect(r.text).toBe(input.replace('Kq7ZpL2mWv9RtY4kHs8NcB3dXa5Ue1Gf', 'sftoken-1'));
    expectInvariants(input, r, { vendorId: 'cisco-ios', keepText: true });
  });
});

describe('sanitizeConfig: Task 5 review round 1', () => {
  const both = (vendorId: string, input: string, gone: readonly string[], stays: readonly string[] = []): void => {
    for (const keepText of [false, true]) {
      const r = sanitizeConfig(input, { vendorId, keepText });
      for (const value of gone) expect({ keepText, value, leaked: r.text.includes(value) }).toEqual({ keepText, value, leaked: false });
      for (const value of stays) expect({ keepText, value, kept: r.text.includes(value) }).toEqual({ keepText, value, kept: true });
      expectInvariants(input, r, { vendorId, keepText });
    }
  };

  test('a policy statement drops the secret rule for itself only, not for its line', () => {
    both(
      'juniper-junos',
      'system { authentication-order [ password radius ]; root-authentication { encrypted-password "$6$Qx7Zp$Kq7ZpL2mWv9RtY4kHs8NcB3dXa5Ue1Gf"; } radius-server { 10.0.0.9 secret "Rad-Sec-8812"; } }\n',
      ['Kq7ZpL2mWv9RtY4kHs8NcB3dXa5Ue1Gf', 'Rad-Sec-8812'],
      ['authentication-order [ password radius ];']
    );
    both(
      'juniper-junos',
      'system { login { class ops { permissions all; } user bob { authentication { encrypted-password "$6$Ab$PlantedHashValue9x"; } } } }\n',
      ['PlantedHashValue9x'],
      ['permissions all;']
    );
    both('juniper-junos', 'policy-options { community GOLD members 65000:1; } protocols { bgp { group G { authentication-key "BgpKey-5511"; } } }\n', ['BgpKey-5511'], ['community GOLD members']);
  });

  test('`mpls ldp password option` holds a password', () => {
    both('cisco-ios', 'hostname r1\nmpls ldp password option 1 for LDP_PEERS 0 LdpLeak771\nmpls ldp password option 2 for LDP_X 7 0822455D0A16\n', ['LdpLeak771', '0822455D0A16']);
    both('cisco-ios', 'hostname r1\nmpls ldp password required for LDP_PEERS\n', [], ['mpls ldp password required for LDP_PEERS']);
  });

  test('an option word is kept only in the statement that has it as an option', () => {
    both('cisco-ios', 'hostname r1\nusername bob secret 0 engineID\nsnmp-server community SystemOwner RO\nenable secret 0 !#\n', ['secret 0 engineID', 'community SystemOwner', 'secret 0 !#']);
    both('cisco-ios', 'hostname r1\nusername bob password 0 ssh-rsa\n', ['password 0 ssh-rsa']);
    both('arista-eos', 'hostname r1\nusername bob sshkey ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7Zq9Lm2Xk4Tn8Vw1Rb6Yd3Hs5Jf0Gp bob@lap\n', ['AAAAB3NzaC1yc2EAAAADAQABAAABAQC7Zq9Lm2Xk4Tn8Vw1Rb6Yd3Hs5Jf0Gp'], ['sshkey ssh-rsa ']);
  });

  test('a line below a bare secret keyword is a secret, every word but the keywords that name its values (ruling A2)', () => {
    both('juniper-junos', 'system {\n    secret {\n        Bare9Value77 key Other8Value66;\n    }\n}\n', ['Bare9Value77', 'Other8Value66'], [' key ']);
  });

  // The time check is in sanitize-config.timing.test.ts.
  test('a deep one-line brace document is read in time linear in its depth', () => {
    const text = `system { host-name r1; }\n${`${'a { '.repeat(3600)}${'}'.repeat(10)}\n`.repeat(40)}`;
    expect(sanitizeConfig(text, { vendorId: 'juniper-junos' }).report.lines).toBe(41);
  }, 60_000);
});

describe('public API (ruling A11)', () => {
  test('sanitize/index.ts exports exactly the listed names', () => {
    expect(Object.keys(sanitizeIndex).sort()).toEqual(['SANITIZE_CATEGORIES', 'SanitizeError', 'sanitizeConfig']);
  });

  test('the package exports them and none of the internals', () => {
    expect(core.sanitizeConfig).toBe(sanitizeIndex.sanitizeConfig);
    expect(core.SANITIZE_CATEGORIES).toBe(sanitizeIndex.SANITIZE_CATEGORIES);
    expect(core.SanitizeError).toBe(sanitizeIndex.SanitizeError);
    for (const internal of ['Placeholders', 'AddressMap', 'identityValues', 'isOwnPlaceholder', 'isBlobText', 'tokenize', 'KEPT_COMMENT', 'NOT_A_SECRET']) {
      expect(internal in core).toBe(false);
    }
    // the masking and placeholder internals the sanitiser is built on stay inside the package (final review)
    for (const internal of ['secretSpans', 'lineSecretContexts', 'PLACEHOLDER_PATTERNS']) expect({ internal, exported: internal in core }).toEqual({ internal, exported: false });
    // rules-default's isPlaceholderSecret delegates to this one
    expect(typeof core.isPlaceholderValue).toBe('function');
  });
});
