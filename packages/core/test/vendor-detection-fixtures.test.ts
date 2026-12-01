import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync, statSync } from 'fs';
import { join } from 'path';
import {
  detectVendor,
  detectVendorWithConfidence,
} from '../src/parser/vendors';

const FIXTURES = join(import.meta.dir, 'fixtures');

/** Fixture directory -> expected vendor id ('none' = no supported schema) */
const DIR_TO_VENDOR: Record<string, string> = {
  'arista-eos': 'arista-eos',
  'aruba-aoscx': 'aruba-aoscx',
  'aruba-aosswitch': 'aruba-aosswitch',
  'aruba-wlc': 'aruba-wlc',
  'cisco-asa': 'none',
  'cisco-ios': 'cisco-ios',
  'cisco-nxos': 'cisco-nxos',
  'cumulus-linux': 'cumulus-linux',
  'extreme-exos': 'extreme-exos',
  'extreme-voss': 'extreme-voss',
  'fortinet-fortigate': 'fortinet-fortigate',
  'huawei-vrp': 'huawei-vrp',
  'juniper-junos': 'juniper-junos',
  'mikrotik-routeros': 'mikrotik-routeros',
  'nokia-sros': 'nokia-sros',
  'paloalto-panos': 'paloalto-panos',
  vyos: 'vyos',
};

describe('vendor detection over fixtures', () => {
  test('every fixture directory is mapped', () => {
    const dirs = readdirSync(FIXTURES).filter((d) =>
      statSync(join(FIXTURES, d)).isDirectory()
    );
    expect(dirs.filter((d) => !(d in DIR_TO_VENDOR))).toEqual([]);
  });

  for (const [dir, expected] of Object.entries(DIR_TO_VENDOR)) {
    const dirPath = join(FIXTURES, dir);
    for (const file of readdirSync(dirPath).filter((f) => f.endsWith('.txt'))) {
      test(`${dir}/${file} -> ${expected}`, () => {
        const content = readFileSync(join(dirPath, file), 'utf-8');
        const result = detectVendorWithConfidence(content);
        expect(result.vendor?.id ?? 'none').toBe(expected);
        if (expected === 'none') expect(result.confidence).toBe('none');
      });
    }
  }
});

describe('detectVendorWithConfidence', () => {
  test('unrecognised text is none, while detectVendor keeps IOS fallback', () => {
    const r = detectVendorWithConfidence('lorem ipsum dolor sit amet');
    expect(r.vendor).toBeNull();
    expect(r.confidence).toBe('none');
    expect(r.reason.length).toBeGreaterThan(0);
    expect(detectVendor('lorem ipsum dolor sit amet').id).toBe('cisco-ios');
  });

  test('IOS-XR snippet is none, not IOS', () => {
    const r = detectVendorWithConfidence(
      '!! IOS XR Configuration 7.3.1\nhostname xr1\ninterface TenGigE0/0/0/0\n ipv4 address 10.0.0.1 255.255.255.0\n!\nroute-policy PASS\n  pass\nend-policy\n'
    );
    expect(r.vendor).toBeNull();
    expect(r.confidence).toBe('none');
  });

  test('short Arista EOS snippets are detected', () => {
    for (const snippet of [
      'hostname sw1\ninterface Ethernet1\n   no switchport\n',
      'interface Management1\n   ip address 10.0.0.2/24\n',
      'username admin privilege 15 role network-admin secret sha512 x\n',
    ]) {
      expect(detectVendorWithConfidence(snippet).vendor?.id).toBe('arista-eos');
    }
  });

  test('generic IOS-like text is low confidence', () => {
    const r = detectVendorWithConfidence('hostname R1\n');
    expect(r.vendor?.id).toBe('cisco-ios');
    expect(r.confidence).toBe('low');
  });

  test('strong IOS markers are high confidence', () => {
    const r = detectVendorWithConfidence(
      'Building configuration...\nservice timestamps debug datetime\nhostname R1\n'
    );
    expect(r.vendor?.id).toBe('cisco-ios');
    expect(r.confidence).toBe('high');
  });
});
