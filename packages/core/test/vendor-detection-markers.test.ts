import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'fs';
import { join } from 'path';
import { detectVendorWithConfidence } from '../src/parser/vendors';

const FIXTURES = join(import.meta.dir, 'fixtures');

const fixtureFiles = (dir: string): string[] =>
  readdirSync(join(FIXTURES, dir))
    .filter((f) => f.endsWith('.txt'))
    .map((f) => join(FIXTURES, dir, f));

describe('vendor detection markers', () => {
  test('brace-form VyOS without semicolons is VyOS', () => {
    const config =
      'interfaces {\n    loopback lo {\n    }\n}\nsystem {\n    host-name vyos1\n    login {\n        user vyos {\n            authentication {\n                encrypted-password "*"\n            }\n        }\n    }\n    ntp {\n        server 192.0.2.1 {\n        }\n    }\n}\n';
    const result = detectVendorWithConfidence(config);
    expect(result.vendor?.id).toBe('vyos');
    expect(result.confidence).toBe('high');
  });

  test('brace-form Junos stays Junos', () => {
    const config = 'system {\n    host-name r1;\n}\ninterfaces {\n    lo0 {\n        unit 0;\n    }\n}\n';
    expect(detectVendorWithConfidence(config).vendor?.id).toBe('juniper-junos');

    // A `;` statement followed by a trailing comment still ends in `;` (Junos
    // writes `## SECRET-DATA` after encrypted secrets)
    const trailing = [
      'system {\n    host-name r1; ## a comment\n}\n',
      'system {\n    login {\n        user ops {\n            authentication {\n                encrypted-password "$6$Example"; ## SECRET-DATA\n            }\n        }\n    }\n}\n',
    ];
    for (const text of trailing) {
      expect(detectVendorWithConfidence(text).vendor?.id).toBe('juniper-junos');
    }

    for (const [dir, expected] of [
      ['juniper-junos', 'juniper-junos'],
      ['nokia-sros', 'nokia-sros'],
    ] as const) {
      for (const file of fixtureFiles(dir)) {
        const result = detectVendorWithConfidence(readFileSync(file, 'utf-8'));
        expect({ file, vendor: result.vendor?.id }).toEqual({ file, vendor: expected });
      }
    }
  });

  test('Dell OS9 is recognised and not run as IOS', () => {
    const config =
      'Current Configuration ...\n!\nboot system stack-unit 1 primary system://A\n!\nhostname s4048\n!\nstack-unit 1 provision S4048-ON\n!\ninterface fortyGigE 1/49\n no ip address\n shutdown\n!\nservice timestamps log datetime\n';
    const result = detectVendorWithConfidence(config);
    expect(result.vendor).toBeNull();
    expect(result.confidence).toBe('none');
    expect(result.reason).toContain('Dell EMC Networking OS9');
  });

  test('IOS with service timestamps stays IOS', () => {
    const result = detectVendorWithConfidence('version 17.9\nservice timestamps log datetime msec\nhostname R1\n');
    expect(result.vendor?.id).toBe('cisco-ios');
    expect(result.confidence).toBe('high');
  });

  test('an ArubaOS version line is ArubaOS', () => {
    const result = detectVendorWithConfidence(
      'version 8.10\nhostname "mc1"\ninterface gigabitethernet 0/0/0\n description uplink\n'
    );
    expect(result.vendor?.id).toBe('aruba-wlc');
    expect(result.confidence).toBe('high');

    expect(detectVendorWithConfidence('version 6.5\nhostname "mc1"\n').vendor?.id).toBe('aruba-wlc');
    expect(detectVendorWithConfidence('version 12.4\nhostname R1\n').vendor?.id).toBe('cisco-ios');
    expect(detectVendorWithConfidence('version 9.3(8)\nhostname n1\n').vendor?.id).not.toBe('aruba-wlc');
  });

  test('a ProCurve editor header with a two-letter part number is AOS-Switch', () => {
    const result = detectVendorWithConfidence(
      'Running configuration:\n\n; JL322A Configuration Editor; Created on release #WC.16.11.0028\n\nhostname "SW1"\ninclude-credentials\n'
    );
    expect(result.vendor?.id).toBe('aruba-aosswitch');
    expect(result.confidence).toBe('high');
  });
});
