import { expect, test } from 'bun:test';
import { analyzeConsistency } from '../src/consistency/analyze';
import { buildPolicyImpact, getPolicyImpactEvidence } from '../src/consistency/impact';
import { evaluatePeerPolicy, parsePeerPolicy } from '../src/consistency/peer-policy';
import { evaluateConsistencyPolicy, parseConsistencyPolicy } from '../src/consistency/policy';
import type { ConsistencyProfile } from '../src/consistency/types';

const empty = { values: [], lines: [] };
function profile(ntp: string, dns: ConsistencyProfile['dns'] = empty): ConsistencyProfile {
  return {
    ntp: { values: [ntp], lines: [4] }, dns, syslog: empty, aaa: empty, managementAcl: empty,
    issues: { dns: { lines: [8], reason: 'Unresolved DNS configuration' } },
  };
}

test('partitions targeted devices once while preserving every setting outcome', () => {
  const vendor = 'cisco-ios';
  const group = 'campus';
  const report = analyzeConsistency([
    { vendor, group, deviceId: 'matched', profile: profile('192.0.2.1') },
    { vendor, group, deviceId: 'mismatch', profile: profile('192.0.2.2', { lines: [7], values: ['192.0.2.53'] }) },
    { vendor, group, deviceId: 'unknown', profile: profile('192.0.2.3', null) },
    { vendor: 'juniper-junos', group, deviceId: 'untargeted', profile: profile('192.0.2.1') },
    { deviceId: 'missing', excluded: 'capture is unavailable' },
  ]);
  const policy = parseConsistencyPolicy(JSON.stringify({ version: 1, vendor, expected: { ntp: ['192.0.2.1'], dns: [] } }));
  const result = evaluateConsistencyPolicy(report, policy);
  const impact = buildPolicyImpact(report, result);
  expect(impact).toEqual({
    status: 'incomplete', exitCode: 2, devices: 3, matched: 1, mismatched: 1, unassessed: 1, untargeted: 1,
    rows: [
      { vendor, group, dimension: 'ntp', matched: 1, mismatched: 2, unassessed: 0 },
      { vendor, group, dimension: 'dns', matched: 1, mismatched: 1, unassessed: 1 },
    ],
    gaps: [{ deviceId: 'missing', lines: [], reason: 'capture is unavailable' }],
  });
  const [ntp, dns] = impact.rows;
  expect(getPolicyImpactEvidence(report, result, ntp!, 'matched')).toEqual([
    { vendor, group, dimension: 'ntp', deviceId: 'matched', lines: [4] },
  ]);
  expect(getPolicyImpactEvidence(report, result, ntp!, 'mismatched')).toEqual([
    { vendor, group, dimension: 'ntp', deviceId: 'mismatch', lines: [4] },
    { vendor, group, dimension: 'ntp', deviceId: 'unknown', lines: [4] },
  ]);
  expect(getPolicyImpactEvidence(report, result, dns!, 'unassessed')).toEqual([
    { vendor, group, dimension: 'dns', deviceId: 'unknown', lines: [8], reason: 'Unresolved DNS configuration' },
  ]);
});

test('uses effective group expectations and separates missing platform and group coverage', () => {
  const vendor = 'cisco-ios';
  const report = analyzeConsistency([
    { vendor, group: 'branch', deviceId: 'branch', profile: profile('192.0.2.2') },
    { vendor, group: 'campus', deviceId: 'campus', profile: profile('192.0.2.1') },
  ]);
  const policy = parsePeerPolicy(JSON.stringify({
    version: 2, grouping: { by: 'platform' },
    platforms: {
      [vendor]: { expected: { ntp: ['192.0.2.1'] }, groups: {
        branch: { ntp: ['192.0.2.2'], sshVersion: [] },
        missing: { ntp: [] },
      } },
      'juniper-junos': { expected: { ntp: [] } },
    },
  }));
  const result = evaluatePeerPolicy(report, policy);
  const impact = buildPolicyImpact(report, result);
  expect(impact).toEqual({
    status: 'incomplete', exitCode: 2, devices: 2, matched: 1, mismatched: 0, unassessed: 1, untargeted: 0,
    rows: [
      { vendor, group: 'branch', dimension: 'ntp', matched: 1, mismatched: 0, unassessed: 0 },
      { vendor, group: 'branch', dimension: 'sshVersion', matched: 0, mismatched: 0, unassessed: 1 },
      { vendor, group: 'campus', dimension: 'ntp', matched: 1, mismatched: 0, unassessed: 0 },
    ],
    gaps: [
      { vendor, group: 'missing', lines: [], reason: 'no eligible captures for the expected peer group' },
      { vendor: 'juniper-junos', lines: [], reason: 'no eligible captures for the expected platform' },
    ],
  });
  expect(getPolicyImpactEvidence(report, result, impact.rows[1]!, 'unassessed')).toEqual([
    { vendor, group: 'branch', dimension: 'sshVersion', deviceId: 'branch', lines: [], reason: 'check unavailable' },
  ]);
});

test('retains unassessed counts when a legacy caller cannot supply any device IDs', () => {
  const vendor = 'cisco-ios';
  const report = { excluded: [], groups: [{ vendor, group: 'campus', devices: 2, checks: [] }] };
  const policy = parseConsistencyPolicy(JSON.stringify({ version: 1, vendor, expected: { sshVersion: [] } }));
  const result = evaluateConsistencyPolicy(report, policy);
  const impact = buildPolicyImpact(report, result);
  expect(impact).toMatchObject({
    status: 'incomplete', devices: 2, matched: 0, mismatched: 0, unassessed: 2,
    rows: [{ vendor, group: 'campus', dimension: 'sshVersion', unassessed: 2 }],
  });
  expect(getPolicyImpactEvidence(report, result, impact.rows[0]!, 'unassessed')).toHaveLength(2);
});
