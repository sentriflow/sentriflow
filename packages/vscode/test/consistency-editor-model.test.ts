import { expect, test } from 'bun:test';
import {
  analyzeConsistency, ConfigDocument, ConsistencyPolicyError, extractConsistency, getVendor, parsePolicyDocument,
  SchemaAwareParser, type ConsistencyDevice, type ConsistencyProfile, type ConsistencyVendor, type PeerPolicy,
} from '@sentriflow/core';
import { editPolicy, editorImpact, policyChanges } from '../src/consistency/editorModel';
import type { EditorTarget } from '../src/consistency/editorTypes';

const blank: PeerPolicy = { version: 2, grouping: { by: 'directory' }, platforms: {} };
const exact = (text: string) => ({ mode: 'exact' as const, text });
const absent = { mode: 'absent' as const, text: '' };
const clear = { mode: 'clear' as const, text: '' };
const campus: EditorTarget = { vendor: 'cisco-ios', group: 'campus', dimension: 'ntp', scope: 'group' };

const captures = [
  ['cisco-ios', ['hostname ios-01', 'ntp server Time.Example.', 'ip name-server 192.0.2.53', 'logging host 192.0.2.80']],
  ['cisco-nxos', ['switchname nxos-01', 'ntp server Time.Example.', 'ip name-server 192.0.2.53', 'logging server 192.0.2.80']],
  ['arista-eos', ['hostname eos-01', 'ntp server Time.Example.', 'ip name-server 192.0.2.53', 'logging host 192.0.2.80']],
  ['juniper-junos', ['set system host-name junos-01', 'set system ntp server Time.Example.',
    'set system name-server 192.0.2.53', 'set system syslog host 192.0.2.80 any notice']],
  ['fortinet-fortigate', ['config system ntp', 'set ntpsync enable', 'set type custom', 'config ntpserver', 'edit 1',
    'set server Time.Example.', 'next', 'end', 'end', 'config system dns', 'set primary 192.0.2.53', 'end',
    'config log syslogd setting', 'set status enable', 'set server 192.0.2.80', 'end']],
  ['mikrotik-routeros', ['# RouterOS 6.49', '/system identity set name=routeros-01',
    '/system ntp client set enabled=yes server-dns-names=Time.Example.', '/ip dns set servers=192.0.2.53',
    '/system logging action set 3 remote=192.0.2.80 remote-port=514']],
] satisfies [ConsistencyVendor, string[]][];

test.each(captures)('authors and evaluates NTP, DNS, and syslog beside a parsed %s capture', (vendor, config) => {
  const schema = getVendor(vendor);
  const parser = new SchemaAwareParser({ vendor: schema });
  const text = config.join('\n');
  const profile = extractConsistency(ConfigDocument.from({
    vendor: schema, text, roots: parser.parse(text), inputFormat: parser.getInputFormat(), warnings: parser.getWarnings(),
  }), vendor)!;
  const report = analyzeConsistency([{ deviceId: 'capture', vendor, group: 'campus', profile }]);
  const input: Record<'ntp' | 'dns' | 'syslog', [string, string, string]> = {
    ntp: ['TIME.example.', 'time.example', 'time2.example'],
    dns: ['192.0.2.53', '192.0.2.53', '192.0.2.54'],
    syslog: ['192.0.2.80 udp 0514', '192.0.2.80', '192.0.2.81'],
  };
  for (const dimension of ['ntp', 'dns', 'syslog'] as const) {
    const target = { ...campus, vendor, dimension };
    const [typed, normalized, unseen] = input[dimension];
    const matching = editPolicy(blank, target, exact(typed));
    const impact = editorImpact(report, blank, matching, dimension);
    expect(impact.before).toMatchObject({ matched: 0, untargeted: 1, exitCode: 0 });
    expect(impact.after).toMatchObject({ matched: 1, untargeted: 0, exitCode: 0 });
    expect(impact.rows).toMatchObject([{
      deviceId: 'capture', before: 'unchecked', after: 'matched', observed: [normalized], expected: [normalized],
      lines: profile[dimension]?.lines,
    }]);
    expect(impact.rows[0]?.lines.length).toBeGreaterThan(0);

    const differing = editPolicy(matching, target, exact(`${typed}\n${unseen}`));
    expect(parsePolicyDocument(JSON.stringify(differing))).toEqual(differing);
    expect(editorImpact(report, matching, differing, dimension)).toMatchObject({
      after: { matched: 0, mismatched: 1, exitCode: 1 },
      rows: [{ before: 'matched', after: 'mismatched', expected: [normalized, unseen].sort() }],
    });
  }
});

const inherited: PeerPolicy = {
  version: 2,
  grouping: { by: 'directory', members: [{ path: 'campus/campus-01.cfg' }] },
  platforms: {
    'cisco-ios': {
      expected: { ntp: ['192.0.2.10'], dns: [] },
      groups: { branch: { ntp: ['192.0.2.20'], syslog: [] } },
    },
    'arista-eos': { expected: { aaa: ['radius radius.example'] }, groups: {} },
  },
};

test('keeps global defaults, entire group overrides, explicit absence, and inheritance distinct', () => {
  const untouched = structuredClone(inherited);
  const requireAbsence = editPolicy(inherited, campus, absent);
  expect(policyChanges(inherited, requireAbsence)).toEqual([{
    vendor: 'cisco-ios', group: 'campus', dimension: 'ntp', before: undefined, after: [], inherited: ['192.0.2.10'],
  }]);
  expect(editPolicy(requireAbsence, campus, clear)).toEqual(inherited);
  const branch = { ...campus, group: 'branch' };
  const inheritBranch = editPolicy(requireAbsence, branch, clear);
  expect(policyChanges(requireAbsence, inheritBranch)).toMatchObject([{
    group: 'branch', dimension: 'ntp', before: ['192.0.2.20'], after: undefined, inherited: ['192.0.2.10'],
  }]);
  expect(inheritBranch).toMatchObject({
    grouping: untouched.grouping,
    platforms: { 'cisco-ios': { expected: { ntp: ['192.0.2.10'], dns: [] }, groups: { campus: { ntp: [] }, branch: { syslog: [] } } },
      'arista-eos': untouched.platforms['arista-eos'] },
  });
  const clearDefault = editPolicy(requireAbsence, { ...campus, scope: 'platform' }, clear);
  expect(clearDefault).toMatchObject({ platforms: { 'cisco-ios': { expected: { dns: [] }, groups: { campus: { ntp: [] } } } } });
  expect(policyChanges(requireAbsence, clearDefault)).toEqual([{
    vendor: 'cisco-ios', group: undefined, dimension: 'ntp', before: ['192.0.2.10'], after: undefined,
  }]);
  expect(inherited).toEqual(untouched);
  expect(editPolicy(editPolicy(blank, campus, absent), campus, clear)).toEqual(blank);
  expect(policyChanges(inherited, blank)).toEqual(expect.arrayContaining([
    { vendor: 'arista-eos', group: undefined, dimension: 'aaa', before: ['radius radius.example'], after: undefined },
    { vendor: 'cisco-ios', group: 'branch', dimension: 'syslog', before: [], after: undefined },
  ]));
});

const empty = { values: [], lines: [] };
function device(deviceId: string, ntp: string[], dns: ConsistencyProfile['dns'] = empty): ConsistencyDevice {
  return {
    deviceId, vendor: 'cisco-ios', group: 'campus',
    profile: { ntp: { values: ntp, lines: ntp.length ? [4] : [] }, dns, syslog: empty, aaa: empty, managementAcl: empty,
      issues: { dns: { reason: 'DNS configuration is unresolved.', lines: [8] } } },
  };
}

test('partitions whole-policy device transitions and retains evidence for unassessed and unchanged devices', () => {
  const report = analyzeConsistency([
    device('stayed', ['192.0.2.10']),
    device('migrated', ['192.0.2.11']),
    device('dns-mismatch', ['192.0.2.11'], { values: ['192.0.2.53'], lines: [7] }),
    device('dns-unknown', ['192.0.2.11'], null),
    { ...device('branch', ['192.0.2.20']), group: 'branch' },
    { ...device('unchecked', []), vendor: 'juniper-junos' },
    { deviceId: 'missing', excluded: 'Capture is unavailable.' },
  ]);
  const draft = editPolicy(inherited, { ...campus, scope: 'platform' }, exact('192.0.2.11'));
  const result = editorImpact(report, inherited, draft, 'ntp');
  expect(result.before).toEqual({ matched: 2, mismatched: 2, unassessed: 1, untargeted: 1, exitCode: 2, gaps: 2 });
  expect(result.after).toEqual(result.before);
  const rows = Object.fromEntries(result.rows.map(row => [row.deviceId, row]));
  expect(rows).toMatchObject({
    stayed: { before: 'matched', after: 'mismatched', observed: ['192.0.2.10'], expected: ['192.0.2.11'], lines: [4] },
    migrated: { before: 'mismatched', after: 'matched' },
    'dns-mismatch': { before: 'mismatched', after: 'mismatched' },
    'dns-unknown': { before: 'unassessed', after: 'unassessed', reason: 'DNS configuration is unresolved.' },
    branch: { before: 'matched', after: 'matched', expected: ['192.0.2.20'] },
    unchecked: { before: 'unchecked', after: 'unchecked' },
  });
  const dns = editorImpact(report, inherited, draft, 'dns');
  expect(dns.rows.find(row => row.deviceId === 'dns-unknown')).toMatchObject({ lines: [8], reason: 'DNS configuration is unresolved.' });
});

test('keeps version 1 platform scope and supports clearing its last rule in memory', () => {
  const policy = { version: 1 as const, vendor: 'cisco-ios' as const, expected: { ntp: [] } };
  const report = analyzeConsistency([device('absent', []), device('configured', ['192.0.2.10']),
    { ...device('other-vendor', []), vendor: 'arista-eos' }]);
  const target = { ...campus, scope: 'platform' as const };
  const emptied = editPolicy(policy, target, clear);
  expect(emptied).toEqual({ version: 1, vendor: 'cisco-ios', expected: {} });
  expect(editorImpact(report, policy, emptied, 'ntp')).toMatchObject({
    before: { matched: 1, mismatched: 1, untargeted: 1, exitCode: 1 },
    after: { matched: 0, mismatched: 0, untargeted: 3, exitCode: 0 },
    rows: [
      { deviceId: 'other-vendor', before: 'unchecked', after: 'unchecked' },
      { deviceId: 'absent', before: 'matched', after: 'unchecked', observed: [] },
      { deviceId: 'configured', before: 'mismatched', after: 'unchecked', lines: [4] },
    ],
  });
  expect(editPolicy(emptied, target, absent)).toEqual(policy);
  expect(() => editPolicy(policy, campus, clear)).toThrow(ConsistencyPolicyError);
  expect(() => editPolicy(policy, { ...target, vendor: 'arista-eos' }, absent)).toThrow(ConsistencyPolicyError);
});

test('normalizes repeated endpoints and rejects oversized, empty, or unsafe drafts', () => {
  const dns = { ...campus, dimension: 'dns' as const };
  const draft = editPolicy(blank, dns, exact('  2001:DB8::53\tvrf Mgmt \r\n\r\n2001:db8:0:0:0:0:0:53 vrf Mgmt'));
  expect(draft).toMatchObject({ platforms: { 'cisco-ios': { groups: { campus: { dns: ['2001:db8:0:0:0:0:0:53 vrf Mgmt'] } } } } });
  for (const input of [' \r\n\t', 'dns.example', '192.0.2.53\x1b', '192.0.2.53\u200b', 'x'.repeat(513),
    '192.0.2.53\n'.repeat(257), 'x'.repeat(200000)]) {
    expect(() => editPolicy(blank, dns, exact(input))).toThrow(ConsistencyPolicyError);
  }
  expect(() => editPolicy(blank, { ...campus, dimension: 'syslog' }, exact('log.example tcp 70000'))).toThrow(ConsistencyPolicyError);
  expect(() => editPolicy(blank, { ...campus, group: '__proto__' }, absent)).toThrow(ConsistencyPolicyError);
  expect(editPolicy(blank, { ...campus, group: 'toString' }, absent)).toMatchObject({
    platforms: { 'cisco-ios': { groups: { toString: { ntp: [] } } } },
  });
});
