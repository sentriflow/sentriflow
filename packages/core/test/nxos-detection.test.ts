import { describe, expect, test } from 'bun:test';
import {
  CiscoNXOSSchema,
  NXOS_STATEMENT_MARKERS,
  detectVendor,
  detectVendorWithConfidence,
} from '../src/parser/vendors';

describe('NX-OS-only statements identify NX-OS', () => {
  const positives = [
    'hostname leaf1\nswitchname leaf1\n',
    'hostname leaf1\ncopp profile strict\n',
    'hostname leaf1\nnxapi http port 80\n',
    'hostname leaf1\nnxapi ssl protocols TLSv1.2\n',
    'hostname leaf1\nuserpassphrase min-length 12 max-length 80\n',
    'hostname leaf1\nno password strength-check\n',
    'hostname leaf1\npassword strength-check\n',
  ];
  for (const config of positives) {
    test(JSON.stringify(config), () => {
      expect(detectVendorWithConfidence(config)).toMatchObject({
        vendor: CiscoNXOSSchema,
        confidence: 'high',
      });
      expect(detectVendor(config)).toBe(CiscoNXOSSchema);
    });
  }

  test('IOS statements stay IOS', () => {
    const a = 'hostname r1\npassword encryption aes\nline vty 0 4\n password 7 0822455D0A16\n';
    const b = 'hostname r1\nline vty 0 4\n exec-timeout 10 0\n';
    expect(detectVendorWithConfidence(a).vendor?.id).toBe('cisco-ios');
    expect(detectVendorWithConfidence(b).vendor?.id).toBe('cisco-ios');
  });

  test('shared marker list matches single statements', () => {
    expect(NXOS_STATEMENT_MARKERS.some((p) => p.test('version 10.4(5) Bios:version 01.11'))).toBe(true);
    expect(NXOS_STATEMENT_MARKERS.some((p) => p.test('version 15.2'))).toBe(false);
    expect(NXOS_STATEMENT_MARKERS.some((p) => p.test('nxapi sandbox'))).toBe(false);
  });
});
