import { expect, test } from 'bun:test';
import {
  analyzeConsistency,
  ConsistencyPolicyError,
  evaluateConsistencyPolicy,
  parseConsistencyPolicy,
  type ConsistencyDevice,
  type ConsistencyProfile,
} from '../src';

const document = (expected: unknown) => JSON.stringify({ version: 1, vendor: 'cisco-ios', expected });

test('parses canonical endpoint sets independent of array order', () => {
  const expected = {
    ntp: ['time.example vrf Mgmt', '192.0.2.2'],
    dns: ['2001:db8:0:0:0:0:0:53'],
    syslog: ['192.0.2.50 tcp 5514 vrf Mgmt', '192.0.2.51 udp 5515', '192.0.2.52 tcp'],
    aaa: ['radius 192.0.2.10 auth-port 1812 acct-port 1813', 'tacacs+ auth.example port 49'],
    managementAcl: ['vty 0-4 ipv4 ADMIN vrfname Mgmt', 'vty 0 ipv6 ADMIN6 vrf-also'],
  };
  expect(parseConsistencyPolicy(document(expected))).toEqual({
    version: 1, vendor: 'cisco-ios',
    expected: { ...expected, ntp: ['192.0.2.2', 'time.example vrf Mgmt'], managementAcl: [...expected.managementAcl].sort() },
  });
  expect(parseConsistencyPolicy(document({ ntp: [] })).expected).toEqual({ ntp: [] });
});

test('rejects malformed, executable, noncanonical and duplicate inputs with safe errors', () => {
  for (const text of [
    '{',
    '[]',
    document({}),
    document({ private: ['synthetic-secret'] }),
    document({ ntp: 'time.example' }),
    document({ ntp: ['time.example', 'time.example'] }),
    document({ ntp: ['TIME.EXAMPLE.'] }),
    document({ ntp: ['time.example\n'] }),
    document({ dns: ['dns.example'] }),
    document({ syslog: ['192.0.2.50 udp 514'] }),
    document({ aaa: ['radius 192.0.2.10 key synthetic-secret'] }),
    document({ managementAcl: ['vty 0-4 ipv4 ADMIN', 'vty 5 ipv4 ADMIN'] }),
    document({ managementAcl: ['vty 0-4 ipv4 ADMIN', 'vty 2 ipv4 OTHER'] }),
    '{"version":0,"version":1,"vendor":"cisco-ios","expected":{"ntp":[]}}',
    '{"version":1,"vendor":"cisco-ios","expected":{"\\u006etp":[],"ntp":[]}}',
    '{"version":1,"vendor":"cisco-ios","expected":{"ntp":[]},"script":"synthetic-secret"}',
  ]) {
    expect(() => parseConsistencyPolicy(text)).toThrow(ConsistencyPolicyError);
    try {
      parseConsistencyPolicy(text);
    } catch (error) {
      expect(String(error)).not.toContain('synthetic-secret');
    }
  }
});

const policy = parseConsistencyPolicy(document({ ntp: ['192.0.2.1'] }));
const peer = (deviceId: string, last: number, group = 'edge'): ConsistencyDevice => {
  const profile: ConsistencyProfile = {
    ntp: { values: [`192.0.2.${last}`], lines: [8] }, dns: null, syslog: null, aaa: null, managementAcl: null,
  };
  return { group, vendor: 'cisco-ios', profile, deviceId };
};

test('checks one device, two devices and a tie across groups without inferring intent', () => {
  const peers = [
    peer('a', 1, 'one'),
    peer('b', 2, 'two'), peer('c', 1, 'two'),
    peer('d', 1, 'tie'), peer('e', 1, 'tie'), peer('f', 2, 'tie'), peer('g', 2, 'tie'),
  ];
  expect(evaluateConsistencyPolicy(analyzeConsistency(peers.slice(0, 1)), policy).status).toBe('pass');
  const result = evaluateConsistencyPolicy(analyzeConsistency(peers), policy);
  expect(result.status).toBe('mismatch');
  expect(result.mismatches).toEqual(
    ([['tie', 'f'], ['tie', 'g'], ['two', 'b']] as const).map(([group, deviceId]) => ({
      group, deviceId, dimension: 'ntp', expected: ['192.0.2.1'], actual: ['192.0.2.2'], lines: [8],
    })),
  );
});

test('reports insufficient coverage alongside mismatches and preserves source evidence', () => {
  const known = peer('known', 2);
  const unknown = peer('unknown', 1);
  unknown.profile!.ntp = null;
  unknown.profile!.issues = { ntp: { reason: 'Unsupported NTP syntax', lines: [17] } };
  const excluded = { deviceId: 'missing', excluded: 'missing' };
  const result = evaluateConsistencyPolicy(analyzeConsistency([known, unknown, excluded]), policy);
  expect(result.status).toBe('incomplete');
  expect(result.mismatches).toHaveLength(1);
  expect(result.unassessed).toEqual([
    { deviceId: 'missing', reason: 'missing', lines: [] },
    { group: 'edge', deviceId: 'unknown', dimension: 'ntp', reason: 'Unsupported NTP syntax', lines: [17] },
  ]);
  expect(evaluateConsistencyPolicy(analyzeConsistency([]), policy).status).toBe('incomplete');
});

test('rejects an empty policy supplied directly to the evaluator', () => {
  const report = analyzeConsistency([peer('a', 1)]);
  expect(() => evaluateConsistencyPolicy(report, { ...policy, expected: {} })).toThrow(ConsistencyPolicyError);
});

test('platform policies reject unrelated settings and cannot pass without matching peers', () => {
  const parse = (vendor: string, expected: unknown) => parseConsistencyPolicy(JSON.stringify({ version: 1, vendor, expected }));
  for (const vendor of ['cisco-nxos', 'arista-eos', 'juniper-junos', 'fortinet-fortigate', 'mikrotik-routeros']) {
    expect(() => parse(vendor, { managementAcl: [] })).toThrow(ConsistencyPolicyError);
    const policy = parse(vendor, { aaa: ['radius aaa.example vrf mgmt'] });
    const result = evaluateConsistencyPolicy(analyzeConsistency([]), policy);
    expect(result.status).toBe('incomplete');
    expect(result.unassessed[0]?.reason).toContain('no eligible');
  }
  for (const vendor of ['cisco-ios', 'constructor', '__proto__', 'unknown']) {
    expect(() => parse(vendor, { aaa: ['radius aaa.example vrf mgmt'] })).toThrow(ConsistencyPolicyError);
  }
});

test('a recognised peer group outside policy scope is advisory, while an unrecognised one remains incomplete', () => {
  const compare = (vendor: string) => evaluateConsistencyPolicy(
    analyzeConsistency([peer('expected', 1), { ...peer('other', 2), vendor }]), policy);
  expect(compare('juniper-junos').status).toBe('pass');
  expect(compare('other-os').status).toBe('incomplete');
});
