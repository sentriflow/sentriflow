import { expect, test } from 'bun:test';
import {
  analyzeConsistency, ConfigDocument, ConsistencyPolicyError, evaluateConsistencyPolicy, evaluatePeerPolicy,
  extractConsistency, getVendor, parsePolicyDocument, SchemaAwareParser,
  type ConsistencyPolicy, type ConsistencyVendor, type PeerPolicy,
} from '@sentriflow/core';
import { editPolicy } from '../src/consistency/editorModel';
import { settingsFor } from '../src/consistency/editorTypes';

const dimensions = ['aaaAuthentication', 'aaaAuthorization', 'snmpSecurity'] as const;
type AccessSetting = typeof dimensions[number];
const samples: [ConsistencyVendor, string[], Record<AccessSetting, string>][] = [
  ['cisco-ios', [
    'aaa new-model', 'aaa authentication login default group CAMPUS local',
    'aaa authorization exec default group CAMPUS local', 'snmp-server group OBSERVERS v3 priv',
  ], {
    aaaAuthentication: 'login default group CAMPUS local',
    aaaAuthorization: 'exec default group CAMPUS local',
    snmpSecurity: 'group v3 priv',
  }],
  ['cisco-nxos', [
    'aaa authentication login default group radius local', 'aaa authorization commands default group radius local',
    'snmp-server globalEnforcePriv',
  ], {
    aaaAuthentication: 'login default group radius local',
    aaaAuthorization: 'commands default group radius local',
    snmpSecurity: 'v3 enforce-privacy',
  }],
  ['arista-eos', [
    'aaa authentication login default group tacacs+ local', 'aaa authorization commands all default group tacacs+ local',
    'snmp-server group OBSERVERS v3 priv',
  ], {
    aaaAuthentication: 'login default group tacacs+ local',
    aaaAuthorization: 'commands all default group tacacs+ local',
    snmpSecurity: 'group v3 priv',
  }],
  ['juniper-junos', [
    'set system authentication-order [radius password]', 'set system login class Operations permissions [view network]',
    'set snmp v3 vacm access group OBSERVERS default-context-prefix security-model usm security-level privacy read-view view',
  ], {
    aaaAuthentication: 'login radius local',
    aaaAuthorization: 'login-class Operations permissions network view',
    snmpSecurity: 'v3 auth-priv',
  }],
  ['fortinet-fortigate', [
    'config system admin', 'edit "Operators"', 'set remote-auth enable', 'set accprofile-override enable', 'next', 'end',
    'config system snmp sysinfo', 'set status enable', 'end',
  ], {
    aaaAuthentication: 'login remote',
    aaaAuthorization: 'exec remote',
    snmpSecurity: 'agent enabled',
  }],
  ['mikrotik-routeros', [
    '/user aaa set use-radius=yes default-group=read', '/snmp set enabled=yes trap-version=3',
  ], {
    aaaAuthentication: 'local then radius',
    aaaAuthorization: 'radius group\nlocal group\nradius default group read',
    snmpSecurity: 'traps v3\nagent enabled',
  }],
];

test.each(samples)('typed and observed AAA and SNMP policies round-trip against native %s captures', (vendor, lines, typed) => {
  const schema = getVendor(vendor);
  const parser = new SchemaAwareParser({ vendor: schema });
  const text = lines.join('\n');
  const profile = extractConsistency(ConfigDocument.from({
    vendor: schema, text, roots: parser.parse(text), inputFormat: parser.getInputFormat(), warnings: parser.getWarnings(),
  }), vendor)!;
  const report = analyzeConsistency([{ vendor, group: 'campus', deviceId: 'campus/sample.cfg', profile }]);
  let platform: ConsistencyPolicy = { version: 1, vendor, expected: {} };
  let peer: PeerPolicy = { version: 2, grouping: { by: 'directory' }, platforms: {} };
  for (const dimension of dimensions) {
    expect(settingsFor(vendor)).toContain(dimension);
    const target = { vendor, group: 'campus', dimension };
    platform = editPolicy(platform, { ...target, scope: 'platform' }, {
      mode: 'exact', text: typed[dimension],
    }) as ConsistencyPolicy;
    const observed = profile[dimension]!;
    expect(observed.lines.some(line => line > 0)).toBe(true);
    expect(platform.expected[dimension]).toEqual(observed.values);
    peer = editPolicy(peer, { ...target, scope: 'group' }, {
      mode: 'exact', text: observed.values.join('\n'),
    }) as PeerPolicy;
  }
  expect(peer.platforms[vendor]?.groups.campus).toEqual(platform.expected);
  for (const draft of [platform, peer]) {
    const json = JSON.stringify(draft);
    expect(json).not.toMatch(/OBSERVERS|Operators/);
    expect(parsePolicyDocument(json)).toEqual(draft);
  }
  expect(evaluateConsistencyPolicy(report, platform).status).toBe('pass');
  expect(evaluatePeerPolicy(report, peer).status).toBe('pass');
});

const invalid: [ConsistencyVendor, AccessSetting, string][] = [
  ['cisco-ios', 'aaaAuthentication', 'login default group CAMPUS local\nlogin default local'],
  ['cisco-nxos', 'aaaAuthorization', 'commands default group radius local\ncommands default local'],
  ['arista-eos', 'snmpSecurity', 'snmp-server group OBSERVERS v3 priv'],
  ['juniper-junos', 'aaaAuthentication', 'login radius local\nlogin local radius'],
  ['fortinet-fortigate', 'snmpSecurity', 'agent enabled\nagent disabled'],
  ['mikrotik-routeros', 'aaaAuthorization', 'radius default group read\nradius default group write'],
];

test.each(invalid)('rejects invalid %s %s requirements without echoing raw values', (vendor, dimension, text) => {
  const attempt = () => editPolicy({ version: 1, vendor, expected: {} }, {
    vendor, dimension, scope: 'platform', group: 'campus',
  }, { mode: 'exact', text });
  expect(attempt).toThrow(ConsistencyPolicyError);
  expect(attempt).not.toThrow(/OBSERVERS|CAMPUS|radius|agent disabled/);
});
