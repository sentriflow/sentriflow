import { describe, expect, test } from 'bun:test';
import {
  CiscoIOSSchema,
  CumulusLinuxSchema,
  detectVendor,
  detectVendorWithConfidence,
  HuaweiVRPSchema,
  JuniperJunOSSchema,
  NokiaSROSSchema,
  PaloAltoPANOSSchema,
  VyOSSchema,
} from '../src/parser/vendors';
import {
  detectVendor as compatible,
  detectVendorWithConfidence as withConfidence,
} from '../src/parser/vendors/detectionDefault';

describe('ordinary named vendor gates', () => {
  test('the confidence veto precedes terminal XML and compatibility bypasses the veto', () => {
    const dual = '<?xml version="1.0"?><configuration><deviceconfig/></configuration>';
    expect(withConfidence(dual)).toEqual({
      vendor: null,
      confidence: 'none',
      reason: 'Looks like Juniper JunOS XML, which is not yet supported',
    });
    expect(compatible(dual)).toBe(PaloAltoPANOSSchema);
  });

  test('unknown XML resolves terminally before fixed stages or weak IOS', () => {
    const unknown = '<?xml version="1.0"?><sample>\n/configure system name "example"\nhostname example\n</sample>';
    expect(withConfidence(unknown)).toEqual({
      vendor: null,
      confidence: 'none',
      reason: 'XML configuration not recognised; only PAN-OS XML is supported',
    });
    expect(compatible(unknown)).toBe(CiscoIOSSchema);
  });

  test('the Nokia leading marker wins ahead of the VyOS footer and later line-based markers', () => {
    const early = '/configure system name "example"\n';
    const footer = 'frr version 9.1\n// vyos-config-version: test\n';
    expect(withConfidence(early + footer).vendor).toBe(NokiaSROSSchema);
    expect(compatible(early + footer)).toBe(NokiaSROSSchema);
    expect(compatible(footer)).toBe(VyOSSchema);
  });

  test('a VyOS footer starts within the last 4,000 UTF-16 units to outrank a Junos body', () => {
    const body = 'system {\n host-name example;\n}\n';
    const marker = '// vyos-config-version: test\n';
    const footer = (marker + '🌐'.repeat(1500)).padEnd(4000, 'x');
    expect(withConfidence(body + footer).vendor).toBe(VyOSSchema);
    expect(compatible(body + footer + 'x')).toBe(JuniperJunOSSchema);
  });

  test('the bounded sample retains both a leading header and the later configuration', () => {
    const preamble = '# inventory line\r\n'.repeat(150);
    const body = 'net add interface swp1\r\n';
    expect(compatible(preamble + body)).toBe(CumulusLinuxSchema);
    expect(compatible('# TiMOS-B-23.10.R1\r\n' + preamble + body)).toBe(NokiaSROSSchema);

    const tooLong = '# '.padEnd(256 * 1024, 'x') + '\r\n';
    expect(withConfidence(tooLong + body).vendor).toBeNull();
  });

  test('the shared-set gate falls between the two fixed rank ranges', () => {
    const shared = 'set system host-name example\n';
    const prior = 'frr version 9.1\n';
    const later = 'return\n';
    expect(compatible(prior + shared + later)).toBe(CumulusLinuxSchema);
    expect(compatible(later)).toBe(HuaweiVRPSchema);
    expect(withConfidence(shared + later).vendor).toBe(JuniperJunOSSchema);
    expect(withConfidence(shared + later).confidence).toBe('low');
    expect(withConfidence(shared + later)).toEqual(detectVendorWithConfidence(shared + later));
  });

  test('the shared resolver uses the first specific statement beyond the sample', () => {
    const prefix = 'set system host-name example\n'.repeat(100);
    const junos = 'set interfaces ge-0/0/0 description example\n';
    const vyos = 'set interfaces ethernet eth0 address dhcp\n';
    for (const [text, vendor] of [
      [prefix + junos + vyos, JuniperJunOSSchema],
      [prefix + vyos + junos, VyOSSchema],
    ] as const) {
      expect(withConfidence(text)).toEqual(detectVendorWithConfidence(text));
      expect(withConfidence(text).vendor).toBe(vendor);
      expect(compatible(text)).toBe(vendor);
    }
  });

  test('the unshared set tail requires a set-form sample and follows the last fixed range', () => {
    const late = 'set interfaces ethernet eth0 address dhcp\n';
    const setLine = 'set load-balancing wan rule 1 description example\n';
    const setPrefix = setLine.repeat(100);
    expect(compatible('return\n' + setPrefix + late)).toBe(HuaweiVRPSchema);
    expect(withConfidence(setPrefix + late).vendor).toBe(VyOSSchema);
    expect(withConfidence('ordinary fields\n'.repeat(150) + late).vendor).toBeNull();
    expect(withConfidence(setLine.repeat(Math.ceil(1024 * 1024 / setLine.length)) + late).vendor).toBeNull();
    const oversizedLine = 'set' + ' '.repeat(253) + 'interfaces ethernet eth0 address dhcp\n';
    expect(withConfidence(setPrefix + oversizedLine).vendor).toBeNull();
  });

  test('IOS strong, weak and empty confidence keep their exact public results', () => {
    for (const text of ['version 15.1\n', 'hostname example\n', '']) {
      expect(withConfidence(text)).toEqual(detectVendorWithConfidence(text));
      expect(compatible(text)).toBe(detectVendor(text));
    }
  });
});
