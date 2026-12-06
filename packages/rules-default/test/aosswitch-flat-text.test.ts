// packages/rules-default/test/aosswitch-flat-text.test.ts
//
// In flattened AOS-Switch text a global statement such as `ip ssh` used to
// take the unindented lines after it as its body, and a `vlan` or
// `interface` without an indented body took the global statements after it,
// so rules reading top-level statements did not see `no ip ssh` or
// `no web-management` there. They read them now.

import { describe, expect, test } from 'bun:test';
import { runExample } from '../examples';
import { AosSwitchSshEnabled, HttpDisabled } from '../src/aruba/aosswitch-rules';

const REPRO = 'hostname "SW1"\nip ssh\nmodule 1 type j9728a\nno ip ssh\nno web-management\n';

const MIXED =
  'interface 1\n   name "uplink"\n   exit\n' +
  'vlan 1\n   name "DEFAULT_VLAN"\n   untagged 1-24\n   exit\n' +
  'interface 2\nno ip ssh\nno web-management\n';

describe('AOS-Switch flat text: rules read top-level statements', () => {
  test('AOSSW-SEC-003 fails on the review repro at the no ip ssh line', () => {
    const results = runExample(AosSwitchSshEnabled, 'aosswitch', REPRO);
    const failed = results.filter((r) => !r.passed);
    expect(failed).toHaveLength(1);
    expect(failed[0]?.level).toBe('error');
    expect(failed[0]?.loc?.startLine).toBe(3);
  });

  test('ARU-HTTP-001 passes on the review repro', () => {
    const results = runExample(HttpDisabled, 'aosswitch', REPRO);
    expect(results.some((r) => r.passed)).toBe(true);
    expect(results.filter((r) => !r.passed)).toEqual([]);
  });

  test('AOSSW-SEC-003 fails at no ip ssh after a body-less interface', () => {
    const failed = runExample(AosSwitchSshEnabled, 'aosswitch', MIXED).filter((r) => !r.passed);
    expect(failed).toHaveLength(1);
    expect(failed[0]?.level).toBe('error');
    expect(failed[0]?.loc?.startLine).toBe(8);
  });

  test('ARU-HTTP-001 passes on no web-management after a body-less interface', () => {
    const results = runExample(HttpDisabled, 'aosswitch', MIXED);
    expect(results.some((r) => r.passed)).toBe(true);
    expect(results.filter((r) => !r.passed)).toEqual([]);
  });
});
