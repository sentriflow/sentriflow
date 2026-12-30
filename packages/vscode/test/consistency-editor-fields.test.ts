import { expect, test } from 'bun:test';
import { Script } from 'node:vm';
import { normalizePolicyRows, type ConsistencyDimension, type ConsistencyVendor } from '@sentriflow/core';
import { fieldsScript } from '../src/consistency/editorFields';

// Exercise the same webview codec as the installed extension, without a VS Code dependency.
const { encodePolicyRow, decodePolicyRow } = new Script(fieldsScript + '\n({encodePolicyRow,decodePolicyRow})')
  .runInNewContext({ byId: () => ({ addEventListener() {} }) });

const samples: [ConsistencyVendor, ConsistencyDimension, string[]][] = [
  ['cisco-ios', 'aaa', ['radius 192.0.2.1 auth-port 1812 acct-port 1813', 'tacacs+ router.example port 49']],
  ['cisco-nxos', 'aaa', ['tacacs+ 192.0.2.4 vrf Mgmt']],
  ['cisco-ios', 'managementAcl', ['vty 0-4 ipv4 20 vrf-also', 'vty 5 ipv6 Office vrfname Customer']],
  ['cisco-ios', 'sessionTimeout', ['console 0 absolute-timeout 0s', 'vty 0-4 exec-timeout 631s', 'vty 5 session-timeout 600s output']],
  ['cisco-nxos', 'sessionTimeout', ['vty exec-timeout 600s']],
  ['arista-eos', 'sessionTimeout', ['ssh idle-timeout 3600s', 'console idle-timeout 240s']],
  ['juniper-junos', 'sessionTimeout', ['login-class Support 900s']],
  ['fortinet-fortigate', 'sessionTimeout', ['admin 120s', 'admin-profile Support 600s']],
  ['fortinet-fortigate', 'bannerDisplay', ['pre-login enabled', 'post-login disabled']],
  ['mikrotik-routeros', 'bannerDisplay', ['show-at-login enabled']],
  ['arista-eos', 'sshMacs', ['server hmac-md5 hmac-sha2-256']],
  ['juniper-junos', 'sshVersion', ['server 1 2']],
  ['mikrotik-routeros', 'sshCrypto', ['strong-crypto enabled']],
  ['cisco-ios', 'sshCiphers', ['client aes128-ctr aes256-ctr', 'server aes256-ctr aes128-ctr']],
  ['cisco-nxos', 'sshCiphers', ['server mode strong', 'server all']],
  ['fortinet-fortigate', 'sshCiphers', ['server cbc disabled', 'server aes256-ctr']],
  ['fortinet-fortigate', 'sshMacs', ['server hmac-md5 disabled', 'server hmac-sha2-512 hmac-sha2-256']],
];

test.each(samples)('the %s %s form preserves the full normalized requirement', (vendor, dimension, values) => {
  const roundTrip = values.map(value => encodePolicyRow(decodePolicyRow(value, dimension, vendor), dimension, vendor));
  expect(roundTrip).toEqual(values);
  expect(normalizePolicyRows(vendor, dimension, roundTrip)).toEqual([...values].sort());
});

test('unfinished form rows and extra commands in an atomic field must block staging', () => {
  for (const [dimension, partial] of [
    ['aaa', { scope: 'radius', address: 'router.example auth-port 1812' }],
    ['aaa', { scope: 'tacacs+', address: '' }],
    ['managementAcl', { first: '0-4', family: 'ipv4', acl: '20' }],
    ['managementAcl', { first: '0', family: 'ipv4', acl: '20', option: 'vrfname' }],
    ['sessionTimeout', { scope: 'vty', first: '4', command: 'exec-timeout', minutes: '1', seconds: '75' }],
    ['sshMacs', { scope: 'client', names: ['hmac-sha2-256', ''] }],
  ] as const) {
    const encoded = encodePolicyRow(partial, dimension, 'cisco-ios');
    expect(() => normalizePolicyRows('cisco-ios', dimension, [encoded])).toThrow();
  }
});
