import { expect, test } from 'bun:test';
import {
  analyzeConsistency, ConfigDocument, consistencyDimensions, ConsistencyPolicyError, evaluateConsistencyPolicy,
  extractConsistency, getVendor, isNoticeDimension, noticeKeysFor, noticeModes, parsePolicyDocument,
  SchemaAwareParser, sshCipherNames, sshMacNames, type ConsistencyPolicy, type ConsistencyVendor, type PeerPolicy,
} from '@sentriflow/core';
import { editPolicy } from '../src/consistency/editorModel';
import { editableSettings, settingsFor, type EditorInput, type EditorSetting, type EditorTarget } from '../src/consistency/editorTypes';

const exact = (text: string): EditorInput => ({mode: 'exact', text});
const blank: PeerPolicy = {version: 2, grouping: {by: 'directory'}, platforms: {}};
const target = (vendor: ConsistencyVendor, dimension: EditorSetting): EditorTarget =>
  ({vendor, dimension, scope: 'group', group: 'campus'});

const samples: [ConsistencyVendor, string[], Partial<Record<EditorSetting, string>>][] = [
  ['cisco-ios', [
    'hostname sw1', 'banner login #Private notice#', 'banner motd #Private notice#', 'banner exec #Private notice#',
    'aaa group server tacacs+ CAMPUS', ' server-private 192.0.2.1 key 7 private-key', '!',
    'tacacs-server host 192.0.2.1 key 7 private-key',
    'ip ssh version 2', 'ip ssh client algorithm encryption aes256-ctr aes128-ctr',
    'ip ssh server algorithm encryption aes128-ctr aes256-ctr', 'ip ssh server algorithm mac hmac-sha2-512',
    'line vty 0 4', ' access-class Management in', ' exec-timeout 1 15', ' session-timeout 2 output',
    'line vty 5 15', ' access-class Management in',
  ], {
    aaa: 'TACACS+ 192.0.2.1', managementAcl: 'vty 0-4 ipv4 Management\nvty 5-15 ipv4 Management',
    loginBanner: 'Private notice', motdBanner: 'Private notice', execBanner: 'Private notice',
    sshVersion: 'server 2', sshCiphers: 'server AES128-CTR AES256-CTR\nclient aes256-ctr aes128-ctr',
    sshMacs: 'server hmac-sha2-512', sessionTimeout: 'vty 0-4 exec-timeout 75s\nvty 0-4 session-timeout 120s output',
  }],
  ['cisco-nxos', [
    'hostname nexus', 'radius-server host 192.0.2.2 auth-port 1812', 'banner motd #Private notice#',
    'ssh ciphers aes256-ctr aes128-ctr', 'ssh cipher-mode strong', 'ssh macs all', 'line vty', ' exec-timeout 10',
  ], {
    aaa: 'radius 192.0.2.2 auth-port 01812', motdBanner: 'Private notice', sshMacs: 'server all',
    sshCiphers: 'server mode strong\nserver aes256-ctr aes128-ctr', sessionTimeout: 'vty exec-timeout 600s',
  }],
  ['arista-eos', [
    'hostname leaf', 'tacacs-server host AAA.example. key 7 private-key vrf Auth',
    'banner login', 'Private notice', 'EOF', 'banner motd', 'Private notice', 'EOF',
    'management ssh', '   cipher aes128-ctr', '   mac hmac-sha2-256', '   idle-timeout 10',
  ], {
    aaa: 'tacacs+ aaa.EXAMPLE vrf Auth', loginBanner: 'Private notice', motdBanner: 'Private notice',
    sshCiphers: 'server aes128-ctr', sshMacs: 'server hmac-sha2-256', sessionTimeout: 'ssh idle-timeout 600s',
  }],
  ['juniper-junos', [
    'set system host-name junos', 'set system radius-server 192.0.2.2 port 1812',
    'set system login message "Private notice"', 'set system login announcement "Private notice"',
    'set system services ssh protocol-version v2', 'set system services ssh ciphers aes128-ctr',
    'set system services ssh macs hmac-sha2-256', 'set system login class Operations idle-timeout 5',
  ], {
    aaa: 'radius 192.0.2.2 auth-port 1812', loginBanner: 'Private notice', execBanner: 'Private notice', sshVersion: 'server 2',
    sshCiphers: 'server aes128-ctr', sshMacs: 'server hmac-sha2-256', sessionTimeout: 'login-class Operations 300s',
  }],
  ['fortinet-fortigate', [
    'config system global', 'set pre-login-banner enable', 'set post-login-banner disable', 'set admin-ssh-v1 disable',
    'set ssh-enc-algo aes256-ctr', 'set ssh-cbc-cipher disable', 'set ssh-mac-algo hmac-sha2-256',
    'set ssh-hmac-md5 disable', 'set admintimeout 5', 'end',
    'config system replacemsg admin "pre_admin-disclaimer-text"', 'set buffer "Private notice"', 'end',
    'config system replacemsg admin "post_admin-disclaimer-text"', 'set buffer "Private notice"', 'end',
    'config user tacacs+', 'edit "AUTH"', 'set server 192.0.2.3', 'set port 49', 'next', 'end',
  ], {
    aaa: 'tacacs+ 192.0.2.3 port 49', loginBanner: 'Private notice', execBanner: 'Private notice',
    bannerDisplay: 'pre-login enabled\npost-login disabled', sshVersion: 'server 2', sessionTimeout: 'admin 300s',
    sshCiphers: 'server aes256-ctr\nserver cbc disabled', sshMacs: 'server hmac-md5 disabled\nserver hmac-sha2-256',
  }],
  ['mikrotik-routeros', [
    '/system identity set name=branch', '/system note set note="Private notice" show-at-login=yes',
    '/radius add address=192.0.2.4@Mgmt service=login authentication-port=1812 accounting-port=1813 secret="private-key"',
    '/ip ssh set strong-crypto=yes',
  ], {
    aaa: 'RADIUS 192.0.2.4 acct-port 1813 auth-port 1812 vrf Mgmt', loginBanner: 'Private notice',
    bannerDisplay: 'show-at-login enabled', sshCrypto: 'strong-crypto enabled',
  }],
];

test.each(samples)('authored P1 settings match native %s captures and round-trip without banner text or keys',
  (vendor, lines, typed) => {
    const schema = getVendor(vendor);
    const parser = new SchemaAwareParser({vendor: schema});
    const text = lines.join('\n');
    const profile = extractConsistency(ConfigDocument.from({
      vendor: schema, text, roots: parser.parse(text), inputFormat: parser.getInputFormat(), warnings: parser.getWarnings(),
    }), vendor)!;
    const report = analyzeConsistency([{vendor, deviceId: 'sample', profile}]);
    const supported = settingsFor(vendor);
    // The endpoint and access-method fixtures exercise the other six settings separately.
    expect(['ntp', 'dns', 'syslog', 'aaaAuthentication', 'aaaAuthorization', 'snmpSecurity', ...Object.keys(typed)].sort())
      .toEqual(supported.sort());
    let draft: ConsistencyPolicy = {version: 1, vendor, expected: {}};
    for (const dimension of editableSettings) {
      if (!supported.includes(dimension)) {
        expect(consistencyDimensions(vendor)).not.toContain(dimension);
        expect(() => editPolicy(blank, target(vendor, dimension), {mode: 'absent', text: ''})).toThrow(ConsistencyPolicyError);
        continue;
      }
      const entered = typed[dimension];
      if (!entered) continue;
      const input = {...exact(entered), noticeText: isNoticeDimension(dimension)};
      draft = editPolicy(draft, {...target(vendor, dimension), scope: 'platform'}, input) as ConsistencyPolicy;
      const expected = draft.expected[dimension]!;
      expect(profile[dimension]?.values).toEqual(expected);
      const observed = editPolicy(blank, target(vendor, dimension), exact(expected.join('\n'))) as PeerPolicy;
      expect(observed.platforms[vendor]?.groups.campus?.[dimension]).toEqual(expected);
      expect(parsePolicyDocument(JSON.stringify(observed))).toEqual(observed);
    }
    expect(evaluateConsistencyPolicy(report, draft).status).toBe('pass');
    expect(parsePolicyDocument(JSON.stringify(draft))).toEqual(draft);
    expect(JSON.stringify(draft)).not.toMatch(/Private notice|private-key/);
  });

test('custom banners use the capture normalization and only store the selected fingerprint', () => {
  const body = 'Private notice for sw1\nSite: London';
  const control = target('cisco-ios', 'loginBanner');
  for (const noticeMode of noticeModes) {
    const policy = editPolicy(blank, control, {
      ...exact('\r\nPrivate notice for sw1  \r\nSite: London \t\r\n'), noticeText: true, noticeMode, hostname: ' sw1 ',
    }) as PeerPolicy;
    expect(policy.platforms['cisco-ios']?.groups.campus?.loginBanner).toEqual([noticeKeysFor(body, 'sw1')[noticeMode]]);
    expect(JSON.stringify(policy)).not.toMatch(/Private notice|London|sw1/);
  }
  for (const text of ['', ' ', 'n'.repeat(65537), 'Private notice\u202e']) {
    expect(() => editPolicy(blank, control, {...exact(text), noticeText: true})).toThrow(ConsistencyPolicyError);
  }
  for (const hostname of [undefined, 'a..b', 'name with spaces']) {
    expect(() => editPolicy(blank, control, {...exact(body), noticeText: true, noticeMode: 'hostname', hostname})).toThrow(/hostname/);
  }
  expect(() => editPolicy(blank, control, exact(body))).toThrow(ConsistencyPolicyError);
});

test('every offered SSH algorithm is recognized, with order preserved inside each role', () => {
  for (const [dimension, values] of [['sshCiphers', sshCipherNames], ['sshMacs', sshMacNames]] as const) {
    const control = target('cisco-ios', dimension);
    expect(values.length).toBe(new Set(values).size);
    for (const algorithm of values) {
      const policy = editPolicy(blank, control, exact('server ' + algorithm)) as PeerPolicy;
      expect(policy.platforms['cisco-ios']?.groups.campus?.[dimension]).toEqual(['server ' + algorithm]);
    }
  }
});

const invalid: [ConsistencyVendor, EditorSetting, string][] = [
  ['cisco-ios', 'managementAcl', 'vty 0-4 ipv4 20\nvty 4-15 ipv4 30'],
  ['cisco-ios', 'managementAcl', 'vty 0-100 ipv4 20'],
  ['cisco-ios', 'managementAcl', 'vty 5-4 ipv4 20'],
  ['cisco-ios', 'aaa', 'tacacs+ 192.0.2.4 key 7 private-key'],
  ['cisco-ios', 'aaa', 'radius 192.0.2.4 vrf localhost'],
  ['juniper-junos', 'aaa', 'radius 192.0.2.4 auth-port 70000'],
  ['mikrotik-routeros', 'aaa', 'radius host.example'],
  ['mikrotik-routeros', 'aaa', 'tacacs+ 192.0.2.4'],
  ['fortinet-fortigate', 'aaa', 'tacacs+ 192.0.2.4 vrf Auth'],
  ['fortinet-fortigate', 'aaa', 'radius 192.0.2.4 acct-port 1813'],
  ['cisco-ios', 'sessionTimeout', 'vty 0-4 exec-timeout 600s\nvty 3-15 exec-timeout 300s'],
  ['cisco-nxos', 'sessionTimeout', 'vty 0-4 exec-timeout 600s'],
  ['fortinet-fortigate', 'sessionTimeout', 'admin 61s'],
  ['fortinet-fortigate', 'sessionTimeout', 'admin 300s\nadmin 600s'],
  ['juniper-junos', 'sessionTimeout', 'login-class Ops 61s'],
  ['arista-eos', 'sshCiphers', 'client aes128-ctr'],
  ['cisco-ios', 'sshCiphers', 'server aes256-ctr\nserver aes128-ctr'],
  ['cisco-nxos', 'sshMacs', 'server all hmac-sha2-256'],
  ['cisco-ios', 'sshMacs', 'server hmac-sha2-256 hmac-sha2-256'],
  ['cisco-ios', 'sshVersion', 'server 1\nserver 2'],
  ['fortinet-fortigate', 'bannerDisplay', 'pre-login enabled\npre-login disabled'],
  ['mikrotik-routeros', 'sshCrypto', 'strong-crypto enabled\nstrong-crypto disabled'],
];

test.each(invalid)('rejects invalid, overlapping or contradictory %s %s rows without echoing sensitive input',
  (vendor, dimension, text) => {
    const attempt = () => editPolicy(blank, target(vendor, dimension), exact(text));
    expect(attempt).toThrow(ConsistencyPolicyError);
    expect(attempt).not.toThrow(/private-key/);
  });

test.each(samples)('both notice storage options preserve decisions across all supported %s notice settings', (vendor) => {
  for (const dimension of consistencyDimensions(vendor).filter(isNoticeDimension)) {
    const selected = target(vendor, dimension);
    for (const noticeMode of noticeModes) {
      const input = {mode:'exact',text:'Access to sw1\nSite: North', noticeMode, noticeText:true,
        hostname:'sw1',templateName:'Corporate notice',storeText:true} satisfies EditorInput;
      const approved = editPolicy(blank, selected, input);
      const [template] = approved.noticeTemplates!;
      const key = noticeKeysFor(input.text, 'sw1')[noticeMode];
      expect(template).toEqual({fingerprint:key,name:input.templateName,text:input.text,
        ...(noticeMode.includes('hostname') && {hostname:'sw1'})});
      const privatePolicy = editPolicy(approved, selected, {...exact(key),templateName:input.templateName, storeText:false});
      expect(privatePolicy).toEqual({...approved, noticeTemplates:[{name:input.templateName, fingerprint:key}]});
      expect(JSON.stringify(privatePolicy)).not.toMatch(/sw1|North/);
      expect(() => editPolicy(privatePolicy, selected, {...exact(key), templateName:'Original', storeText:true})).toThrow(/Load or enter/);
      expect(editPolicy(privatePolicy, selected, {mode:'clear',text:''})).toEqual(blank);
    }
  }
});
