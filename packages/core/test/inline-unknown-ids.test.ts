// packages/core/test/inline-unknown-ids.test.ts
//
// An inline directive naming a rule id that no loaded rule has suppresses
// nothing; with `knownRuleIds`, parseInlineDirectives says so, so a typo in a
// directive is not mistaken for an accepted finding.

import { describe, expect, test } from 'bun:test';
import { getVendor, parseInlineDirectives } from '../src';

const ios = getVendor('cisco-ios');
const KNOWN: ReadonlySet<string> = new Set(['NET-AAA-003', 'NET-SNMP-002']);

const unknown = (warnings: readonly string[]): string[] => warnings.filter((w) => w.includes('unknown rule ID'));

describe('unknown rule ids in inline directives', () => {
  test('an unknown id is reported with its line and kind', () => {
    const out = parseInlineDirectives('! sentriflow-disable NOPE-001 NET-AAA-003\nhostname r1\n', ios, {
      knownRuleIds: new Set(['NET-AAA-003']),
    });
    expect(unknown(out.warnings)).toEqual(['line 1: unknown rule ID "NOPE-001" in sentriflow-disable']);
    // the directive is still returned; the unknown id just matches nothing
    expect(out.directives.map((d) => d.ruleIds)).toEqual([['NOPE-001', 'NET-AAA-003']]);
    // the range warning names the known id only: one warning per mistake
    expect(out.warnings.filter((w) => w.includes('no matching sentriflow-enable'))).toEqual([
      'line 1: sentriflow-disable NET-AAA-003 has no matching sentriflow-enable; it applies to the end of the file',
    ]);
  });

  test('each kind names itself, on its own 1-based line', () => {
    const text = [
      '! sentriflow-disable-file NOPE-003 -- header',
      'hostname r1',
      '! sentriflow-disable-next-line NOPE-002',
      'enable password cisco',
      '! sentriflow-disable NOPE-004',
      'snmp-server community Xy7-monitoring RO',
      '! sentriflow-enable NOPE-004',
    ].join('\n');
    expect(unknown(parseInlineDirectives(text, ios, { knownRuleIds: KNOWN }).warnings)).toEqual([
      'line 1: unknown rule ID "NOPE-003" in sentriflow-disable-file',
      'line 3: unknown rule ID "NOPE-002" in sentriflow-disable-next-line',
      'line 5: unknown rule ID "NOPE-004" in sentriflow-disable',
      'line 7: unknown rule ID "NOPE-004" in sentriflow-enable',
    ]);
    // a matched disable/enable pair of an unknown id adds no range warning
    expect(parseInlineDirectives(text, ios, { knownRuleIds: KNOWN }).warnings).toHaveLength(4);
  });

  test('a range of an unknown id still closes, by a bare or a named enable: only the unknown-id warning', () => {
    for (const enable of ['! sentriflow-enable', '! sentriflow-enable NOPE-1']) {
      const text = ['! sentriflow-disable NOPE-1', 'hostname r1', enable].join('\n');
      const warnings = parseInlineDirectives(text, ios, { knownRuleIds: KNOWN }).warnings;
      const named = enable.endsWith('NOPE-1') ? ['line 3: unknown rule ID "NOPE-1" in sentriflow-enable'] : [];
      expect({ enable, warnings }).toEqual({ enable, warnings: ['line 1: unknown rule ID "NOPE-1" in sentriflow-disable', ...named] });
      // as without knownRuleIds: no range warning at all
      expect(parseInlineDirectives(text, ios).warnings).toEqual([]);
    }
    // a bare enable closes known and unknown ids alike; one with nothing open is still reported
    const mixed = [
      '! sentriflow-disable NOPE-1 NET-AAA-003',
      'hostname r1',
      '! sentriflow-enable',
      '! sentriflow-enable',
    ].join('\n');
    expect(parseInlineDirectives(mixed, ios, { knownRuleIds: KNOWN }).warnings).toEqual([
      'line 1: unknown rule ID "NOPE-1" in sentriflow-disable',
      'line 4: sentriflow-enable has no matching sentriflow-disable',
    ]);
    // an enable naming a known id that is not open is reported; the unknown one beside it only as unknown
    const stray = '! sentriflow-disable NOPE-1\nhostname r1\n! sentriflow-enable NOPE-2 NET-AAA-003\n';
    expect(parseInlineDirectives(stray, ios, { knownRuleIds: KNOWN }).warnings).toEqual([
      'line 1: unknown rule ID "NOPE-1" in sentriflow-disable',
      'line 3: unknown rule ID "NOPE-2" in sentriflow-enable',
      'line 3: sentriflow-enable NET-AAA-003 has no matching sentriflow-disable',
    ]);
  });

  test('a trailing sentriflow-disable-line names its kind too', () => {
    const junos = getVendor('juniper-junos');
    const text = 'system {\n    host-name r1; # sentriflow-disable-line NOPE-005\n}\n';
    expect(unknown(parseInlineDirectives(text, junos, { knownRuleIds: KNOWN }).warnings)).toEqual([
      'line 2: unknown rule ID "NOPE-005" in sentriflow-disable-line',
    ]);
  });

  test('no warning for known ids in any case, for RULE:word, or for an enable without ids', () => {
    const text = [
      '! sentriflow-disable net-aaa-003 -- lower case',
      '! sentriflow-disable-next-line NET-AAA-003:enable',
      'enable password cisco',
      '! sentriflow-enable',
      'hostname r1',
    ].join('\n');
    expect(parseInlineDirectives(text, ios, { knownRuleIds: KNOWN }).warnings).toEqual([]);
  });

  test('RULE:word of an unknown rule is reported once, by its rule id', () => {
    const text = '! sentriflow-disable-next-line NOPE-001:telnet NOPE-001:ssh NOPE-001\nline vty 0 4\n';
    expect(unknown(parseInlineDirectives(text, ios, { knownRuleIds: KNOWN }).warnings)).toEqual([
      'line 1: unknown rule ID "NOPE-001" in sentriflow-disable-next-line',
    ]);
  });

  test('without knownRuleIds nothing is reported, as before', () => {
    const text = '! sentriflow-disable-next-line NOPE-002\nhostname r1\n! sentriflow-disable-file NOPE-003\n';
    expect(unknown(parseInlineDirectives(text, ios).warnings)).toEqual([]);
    const ranges = '! sentriflow-disable NOPE-001\nhostname r1\n';
    expect(parseInlineDirectives(ranges, ios).warnings).toEqual([
      'line 1: sentriflow-disable NOPE-001 has no matching sentriflow-enable; it applies to the end of the file',
    ]);
  });

  test('malformed and misplaced directives keep their own warning only', () => {
    const text = [
      'hostname r1',
      '! sentriflow-disable-nextline NOPE-001',
      '! sentriflow-disable-file NOPE-003',
    ].join('\n');
    expect(parseInlineDirectives(text, ios, { knownRuleIds: KNOWN }).warnings).toEqual([
      'line 2: unknown directive "sentriflow-disable-nextline"',
      'line 3: sentriflow-disable-file must come before the first configuration line; ignored',
    ]);
  });
});
