import { expect, test } from 'bun:test';
import { analyzeConsistency, formatConsistency } from '../src/consistency/analyze';
import { agreementLevel, type ConsistencyDevice, type ConsistencyProfile } from '../src/consistency/types';

function peer(deviceId: string, values: string[] | null, group?: string, vendor = 'cisco-ios'): ConsistencyDevice {
  const profile: ConsistencyProfile = {
    ntp: values === null ? null : { values, lines: values.length ? [8, 6, 6] : [] },
    dns: { values: [], lines: [] },
    aaa: null, syslog: null, managementAcl: null,
  };
  return { deviceId, vendor, profile, group };
}

test('one vote per device, independent settings, deduplicated set values, deterministic evidence', () => {
  const peers = [peer('b', ['t2', 't1', 't1']), peer('a', ['t1', 't2']), peer('c', ['t3']), peer('d', null)];
  const report = analyzeConsistency(peers);
  expect(report).toEqual(analyzeConsistency([...peers].reverse()));
  expect(report.groups[0]!.checks[0]).toEqual({
    dimension: 'ntp', compared: 3, status: 'outliers', unknown: ['d'], agreement: 'Weak',
    majority: { count: 2, values: ['t1', 't2'] },
    outliers: [{ deviceId: 'c', values: ['t3'], lines: [6, 8] }],
    variants: [
      { values: ['t1', 't2'], devices: [{ deviceId: 'a', lines: [6, 8] }, { deviceId: 'b', lines: [6, 8] }] },
      { values: ['t3'], devices: [{ deviceId: 'c', lines: [6, 8] }] },
    ],
    frequencies: [{ value: 't1', count: 2 }, { value: 't2', count: 2 }, { value: 't3', count: 1 }],
    unassessed: [{ deviceId: 'd', reason: 'No reliable observation is available.', lines: [] }],
  });
  expect(report.groups[0]!.checks[1]).toMatchObject({ compared: 4, status: 'consistent', majority: { count: 4, values: [] } });
  expect(report.groups[0]!.checks[2]).toMatchObject({ compared: 0, status: 'insufficient' });
  expect(peers[0]!.profile!.ntp!.values).toEqual(['t2', 't1', 't1']);
  expect(formatConsistency(report)).toContain('Weak agreement · 3/4 comparable');
  expect(formatConsistency(report)).toContain('"c" (lines 6, 8)');
});

test('absence is evidence of an omitted setting, ambiguous observations cannot vote', () => {
  const peers = [peer('a', []), peer('b', []), peer('c', ['time']), peer('d', null)];
  peers[3]!.profile!.issues = { ntp: { reason: 'Setting is negated or reset.', lines: [11, 9, 11] } };
  const report = analyzeConsistency(peers);
  expect(report.groups[0]!.checks[0]).toMatchObject({
    compared: 3, majority: { count: 2, values: [] }, unknown: ['d'], outliers: [{ deviceId: 'c' }],
    variants: [
      { values: [], devices: [{ deviceId: 'a', lines: [] }, { deviceId: 'b', lines: [] }] },
      { values: ['time'], devices: [{ deviceId: 'c', lines: [6, 8] }] },
    ],
    frequencies: [{ value: 'time', count: 1 }],
    unassessed: [{ deviceId: 'd', reason: 'Setting is negated or reset.', lines: [9, 11] }],
  });
  expect(formatConsistency(report)).toContain('Could not interpret "d" (lines 9, 11) — "Setting is negated or reset."');
  const missing = analyzeConsistency([peer('a', ['time']), peer('b', ['time']), peer('c', [])]);
  expect(missing.groups[0]!.checks[0]!.outliers).toEqual([{ deviceId: 'c', lines: [], values: [] }]);
  expect(formatConsistency(missing)).toContain('"c" — no explicit setting');
});

test('neither a plurality nor a tie implies a majority, and two peers are insufficient', () => {
  for (const names of ['aabbbcc', 'aabc', 'aabb', 'abc', 'aa', 'a']) {
    const peers = [...names].map((name, index) => peer(String(index), [name]));
    const check = analyzeConsistency(peers).groups[0]!.checks[0]!;
    expect(check.status).toBe(peers.length < 3 ? 'insufficient' : 'no-majority');
    expect(check.majority).toBeUndefined();
    expect(check.agreement).toBeUndefined();
    expect(check.outliers).toEqual([]);
    expect(check.variants.flatMap((variant) => variant.devices).length).toBe(peers.length);
  }
});

test.each([
  [3, 3, 'Unanimous'],
  [2, 2, undefined],
  [95, 100, 'Strong'],
  [94, 100, 'High'],
  [80, 100, 'High'],
  [79, 100, 'Weak'],
  [51, 100, 'Weak'],
  [50, 100, undefined],
] as const)('classifies exact agreement for %i of %i votes', (count, compared, expected) => {
  expect(agreementLevel(count, compared)).toBe(expected);
});

test('retains every variant and per-device frequency in a 404-peer report', () => {
  const peers = Array.from({ length: 404 }, (_, i) => {
    const values = i < 231 ? ['preferred', 'shared', 'shared'] : ['shared', `other-${i}`];
    return peer(`peer-${String(i).padStart(3, '0')}`, values);
  });
  const report = analyzeConsistency(peers);
  const check = report.groups[0]!.checks[0]!;
  expect(check.majority).toEqual({ count: 231, values: ['preferred', 'shared'] });
  expect(check.frequencies.slice(0, 2)).toEqual([{ value: 'shared', count: 404 }, { value: 'preferred', count: 231 }]);
  expect(check.variants).toHaveLength(174);
  expect(check.outliers).toHaveLength(173);
  expect(report).toEqual(analyzeConsistency(peers.reverse()));
  expect(formatConsistency(report)).toContain('NTP servers: majority, 231/404 agree (173 outliers)');
});

test('prints variants and frequencies even without a majority', () => {
  const report = analyzeConsistency([peer('a', ['time-a']), peer('b', ['time-b']), peer('c', [])]);
  const text = formatConsistency(report);
  expect(text).toContain('NTP servers: no majority (3 comparable)');
  expect(text).toContain('Variant 1/3 — no explicit setting');
  expect(text).toContain('"time-a" — 1/3');
  expect(text).toContain('"b" (lines 6, 8) — "time-b"');
});

test('vendor and group isolate populations, ambiguous identities and excluded peers cannot sway results', () => {
  const report = analyzeConsistency([
    peer('a', ['t1'], 'one'), peer('b', ['t1'], 'one'), peer('c', ['t2'], 'two'),
    peer('d', ['t2'], 'one', 'second-os'), peer('dup', ['t3'], 'one'), peer('dup', ['t3'], 'one'),
    { ...peer('partial', ['t3'], 'one'), excluded: 'partial' },
    { deviceId: 'other', vendor: 'unsupported' },
  ]);
  expect(report.groups.map((g) => [g.group, g.vendor, g.devices])).toEqual([
    ['one', 'cisco-ios', 2], ['one', 'second-os', 1], ['two', 'cisco-ios', 1],
  ]);
  expect(report.groups.every((group) => group.checks.every(({ status }) => status === 'insufficient'))).toBe(true);
  expect(report.excluded.map(({ deviceId }) => deviceId)).toEqual(['dup', 'other', 'partial']);
});

test('report escapes terminal controls in file labels and never claims success for zero peers', () => {
  const output = formatConsistency(analyzeConsistency([{ deviceId: 'edge\n\x1b[0m\u202e', excluded: 'partial' }]));
  expect(output).toContain('No eligible peers');
  expect(output).toContain('edge\\n\\u001b[0m\\u202e');
});

test('per-range VTY evidence survives exclusions and small groups without multiplying device votes', () => {
  const device = peer('edge', []);
  device.profile!.managementAcl = { values: ['vty 5-15 ipv4 20'], lines: [12] };
  device.profile!.vtyIssues = [
    { kind: 'missing', range: '0-2', reason: 'VTY 0–2 has no inbound access-class.', lines: [4, 4] },
    { kind: 'missing', range: '3-4', reason: 'VTY 3–4 has no inbound access-class.', lines: [7] },
    { kind: 'undefined', range: '5-15', family: 'ipv4', acl: '20', reason: 'ACL 20 is undefined.', lines: [12] },
  ];
  const report = analyzeConsistency([device, { ...device, deviceId: 'stale', excluded: 'stale' }]);
  const checks = report.groups[0]!.checks;
  expect(checks.filter(check => check.vtyIssues)).toHaveLength(1);
  const acl = checks.find(check => check.dimension === 'managementAcl')!;
  expect(acl).toMatchObject({ compared: 1, status: 'insufficient', variants: [{ values: ['vty 5-15 ipv4 20'] }] });
  expect(acl.vtyIssues).toHaveLength(3);
  expect(acl.vtyIssues?.[0]).toMatchObject({ deviceId: 'edge', lines: [4] });
  const text = formatConsistency(report);
  expect(text).toContain('Missing inbound ACL — 1 device\n');
  expect(text).toContain('"edge" (line 7) — "VTY 3–4 has no inbound access-class."');
  expect(text).toContain('Undefined ACL in capture — 1 device\n');
});
