// packages/cli/test/vendor-warning.test.ts
//
// Set-form text that holds only statements VyOS and JunOS both write is still
// read as JunOS, but the CLI warns that the vendor is a guess (gecko#60).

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
    expect(errors).toHaveLength(1);
    expect(errors[0]).toContain('low-confidence vendor detection for r1.cfg: Juniper');
    expect(errors[0]).toContain('-v <vendor>');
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
