// packages/cli/test/vendor-warning.test.ts
//
// Set-form text that holds only statements VyOS and JunOS both write is still
// read as JunOS, but the CLI warns that the vendor is a guess.

import { afterEach, beforeEach, describe, expect, spyOn, test } from 'bun:test';
import { detectVendorForFile } from '../src/scanFile';

let errors: string[] = [];
let spy: ReturnType<typeof spyOn>;

beforeEach(() => {
  errors = [];
  spy = spyOn(console, 'error').mockImplementation((...args: unknown[]) => {
    errors.push(args.map(String).join(' '));
  });
});
afterEach(() => spy.mockRestore());

describe('low-confidence warning for shared-only set text', () => {
  test('warns, and still picks JunOS', () => {
    const r = detectVendorForFile('set system host-name r1\nset system name-server 192.0.2.53\n', 'r1.cfg', false);
    expect(r.vendor?.id).toBe('juniper-junos');
    expect(errors).toEqual([
      'Warning: low-confidence vendor detection for r1.cfg: Juniper JunOS ' +
        '(Set-form statements that both JunOS and VyOS/EdgeOS write, with no marker for either; assuming JunOS, but it may be VyOS). ' +
        'Use -v <vendor> to set it explicitly.',
    ]);
  });

  test('--quiet suppresses the warning', () => {
    detectVendorForFile('set system host-name r1\n', 'r1.cfg', true);
    expect(errors).toEqual([]);
  });

  test.each([
    'set system host-name r1\nset version 23.4R1\n',
    'set system host-name r1\nset interfaces ethernet eth0 address dhcp\n',
  ])('no warning when a marker is present', (text) => {
    expect(detectVendorForFile(text, 'r1.cfg', false).vendor).not.toBeNull();
    expect(errors).toEqual([]);
  });
});

describe('requested vendor detection evidence', () => {
  test.each([false, true])('prints the advisory runner and one-based evidence with quiet=%s', (quiet) => {
    const detected = detectVendorForFile('frr version 9.1\r\n/interface ethernet\r\n', 'mixed.cfg', quiet, true);
    expect(detected.vendor?.id).toBe('cumulus-linux');
    expect(errors).toEqual([
      'Vendor detection for mixed.cfg: NVIDIA Cumulus Linux (cumulus-linux)\n' +
        '  Advisory runner-up: MikroTik RouterOS (mikrotik-routeros)\n' +
        '  frr config (cumulus-linux/frr-config) [line 1]\n' +
        '  interface path (mikrotik-routeros/interface-path) [line 2]',
    ]);
  });

  test('keeps the ordinary unknown-vendor warning ahead of the requested reason', () => {
    const content = 'ordinary text\n';
    const ordinary = detectVendorForFile(content, 'unknown.cfg', true);
    expect(ordinary.vendor).toBeNull();
    expect(errors).toHaveLength(1);
    expect(errors[0]).toContain('Warning: could not auto-detect vendor for unknown.cfg');
    const warnings = errors;
    errors = [];
    expect(detectVendorForFile(content, 'unknown.cfg', true, true)).toEqual(ordinary);
    expect(errors[0]).toBe(warnings[0]);
    expect(errors[1]).toContain('Vendor detection for unknown.cfg: No vendor-specific syntax recognised');
    expect(errors[1]).not.toContain(content.trim());
  });
});
