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

  describe('each Dell OS9 marker alone', () => {
    const ios = 'hostname s4048\n!\nservice timestamps log datetime\n!\n';
    for (const marker of [
      'boot system stack-unit 1 primary system://A',
      'boot system stack-unit all primary system: A:',
      'stack-unit 1 provision S4048-ON',
      'interface fortyGigE 1/49\n no ip address',
      'interface fortyGigE 1/1/1\n shutdown',
    ]) {
      test(marker.split('\n')[0] as string, () => {
        const result = detectVendorWithConfidence(`${ios}${marker}\n`);
        expect(result.vendor).toBeNull();
        expect(result.reason).toContain('Dell EMC Networking OS9');
      });
    }

    test('boot system stack-unit takes a unit number or the word all', () => {
      for (const text of [
        'service timestamps log datetime\nboot system stack-unit allx primary system: A:\n',
        'service timestamps log datetime\nboot system stack-unit primary system: A:\n',
      ]) {
        expect(detectVendorWithConfidence(text).vendor?.id).toBe('cisco-ios');
      }
    });

    test('fortyGigE is the OS9 spelling only as an unindented, case-exact interface statement', () => {
      for (const text of [
        'service timestamps log datetime\ninterface GigabitEthernet0/1\n description to interface fortyGigE 1/49\n',
        'service timestamps log datetime\ninterface FortyGigE 1/49\n shutdown\n',
        'service timestamps log datetime\ninterface FortyGigabitEthernet1/1/1\n shutdown\n',
        'service timestamps log datetime\nboot system flash:c3750e.bin\nswitch 1 provision ws-c3750x-48p\n',
      ]) {
        expect(detectVendorWithConfidence(text).vendor?.id).toBe('cisco-ios');
      }
    });
  });

  test('the ArubaOS version line is a bare two-part 6.x or 8.x version', () => {
    expect(detectVendorWithConfidence('version 8.4(2)\nfeature ospf\n').vendor?.id).toBe('cisco-nxos');
    expect(detectVendorWithConfidence('version 6.2(12)\nfeature ospf\n').vendor?.id).toBe('cisco-nxos');
    for (const text of ['version 7.4\nhostname R1\n', 'version 9.1\nhostname R1\n', 'version 8.10.0\nhostname R1\n', 'version 8.123\nhostname R1\n']) {
      expect(detectVendorWithConfidence(text).vendor?.id).not.toBe('aruba-wlc');
    }
    // Trailing blanks and CRLF line ends are still a bare version line
    expect(detectVendorWithConfidence('version 8.10  \r\nhostname "mc1"\r\n').vendor?.id).toBe('aruba-wlc');
  });

  test('a ProCurve editor header with a one-letter part number is AOS-Switch', () => {
    const result = detectVendorWithConfidence(
      'Running configuration:\n\n; J9729A Configuration Editor; Created on release #WB.16.10.0009\n\nhostname "SW1"\n'
    );
    expect(result.vendor?.id).toBe('aruba-aosswitch');
  });

  describe('brace-form VyOS needs each of its conditions', () => {
    test('openers with no leaf statement stay Junos', () => {
      const text = 'system {\n    services {\n        ssh {\n        }\n    }\n}\n';
      expect(detectVendorWithConfidence(text).vendor?.id).toBe('juniper-junos');
    });

    test('a comment line ending in `;` does not make VyOS text Junos', () => {
      for (const comment of [
        '# allow ssh from the jump host;',
        '// allow ssh from the jump host;',
        '/* allow ssh from the jump host;\n         * and from the backup host;\n         */',
      ]) {
        const text = `interfaces {\n    loopback lo {\n        ${comment}\n        address 192.0.2.1/32\n    }\n}\n`;
        expect(detectVendorWithConfidence(text).vendor?.id).toBe('vyos');
      }
    });

    test('an indented opener is not a VyOS top-level block', () => {
      const text = 'groups {\n    system {\n        host-name r1\n    }\n}\n';
      expect(detectVendorWithConfidence(text).vendor?.id).toBe('juniper-junos');
    });

    test('a `;` before a slash-star or `//` comment still ends a Junos statement', () => {
      for (const tail of ['/* c */', '// c']) {
        const text = `system {\n    host-name r1; ${tail}\n}\n`;
        expect(detectVendorWithConfidence(text).vendor?.id).toBe('juniper-junos');
      }
    });

    test('a long statement cut by the detection sample is not a leaf', () => {
      const text = `system {\n    login {\n        message "${'x'.repeat(2100)}";\n    }\n}\n`;
      expect(detectVendorWithConfidence(text).vendor?.id).toBe('juniper-junos');
    });
  });
});
