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
  'cisco-iosxr': 'none',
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
    for (const file of readdirSync(dirPath).filter((f) => f.endsWith('.txt') || f.endsWith('.xml'))) {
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

  test('IOS-XR route-target blocks are none, not IOS (gecko#43)', () => {
    const r = detectVendorWithConfidence(
      'hostname xr1\nvrf blue\n!\nrouter bgp 65001\n vrf blue\n  address-family ipv4 unicast\n   import route-target\n    65000:100\n   !\n   export route-target\n    65000:100\n   !\n'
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
  test('IOS-XR-only syntax is none, not IOS (gecko#81)', () => {
    for (const snippet of [
      '!RANCID-CONTENT-TYPE: cisco-xr\nhostname r1\n',
      'RP/0/RP0/CPU0:r1#show running-config\nhostname r1\n',
      '!! Last configuration change at Mon Jan  5 2026 by admin\nhostname r1\n',
      'hostname r1\nrouter static\n address-family ipv4 unicast\n  0.0.0.0/0 192.0.2.1\n',
      'router bgp 1\n neighbor 192.0.2.2\n  remote-as 2\n  address-family ipv4 unicast\n   route-policy PASS in\n',
      'route-policy PASS\n  pass\n',
      'prefix-set NETS\n  10.0.0.0/8 le 24\n',
      'ipv4 access-list ACL1\n 10 permit ipv4 any any\n',
      'interface Loopback0\n ipv4 address 192.0.2.1 255.255.255.255\n',
      'interface MgmtEth0/RP0/CPU0/0\n shutdown\n',
      'interface Bundle-Ether1\n shutdown\n',
      'hostname r1\nssh server v2\n',
      'username admin\n group root-lr\n',
    ]) {
      const r = detectVendorWithConfidence(snippet);
      expect({ snippet, vendor: r.vendor?.id ?? 'none' }).toEqual({ snippet, vendor: 'none' });
      expect(r.reason).toContain('IOS-XR');
    }
  });

  test('IOS-XR markers do not catch similar syntax of supported vendors', () => {
    expect(
      detectVendorWithConfidence('sysname R1\nroute-policy RP permit node 10\n').vendor?.id
    ).toBe('huawei-vrp');
    expect(
      detectVendorWithConfidence('hostname R1\ninterface Loopback0\n ip address 192.0.2.1 255.255.255.255\n')
        .vendor?.id
    ).toBe('cisco-ios');
  });

  test('Nokia SR OS MD-CLI flat `/configure` lines are SR OS (gecko#81)', () => {
    const r = detectVendorWithConfidence(
      '/configure system name "pe1"\n/configure port 1/1/c1 admin-state enable\n'
    );
    expect(r.vendor?.id).toBe('nokia-sros');
    expect(r.confidence).toBe('high');
    // `info full-context` as the CLI shows it, indented
    expect(
      detectVendorWithConfidence('    /configure port 1/1/c1 admin-state enable\n    /configure system name "pe1"\n')
        .vendor?.id
    ).toBe('nokia-sros');
    expect(detectVendorWithConfidence('# TiMOS-B-23.10.R1 both/x86_64\n').vendor?.id).toBe(
      'nokia-sros'
    );
  });
});
describe('captures that start with a `<...>` prompt or wrapper are not XML (gecko#48)', () => {
  const fixture = (dir: string, file: string): string => readFileSync(join(FIXTURES, dir, file), 'utf-8');

  test('a Huawei VRP capture starting with the user-view prompt is VRP', () => {
    const vrp = fixture('huawei-vrp', 'basic-config.txt');
    for (const prompt of [
      '<HUAWEI>display current-configuration\n',
      '<Core-SW01>dis cur\n',
      '<HUAWEI>\n<HUAWEI>display current-configuration\n',
    ]) {
      const r = detectVendorWithConfidence(prompt + vrp);
      expect(r.vendor?.id).toBe('huawei-vrp');
      expect(r.confidence).toBe('high');
    }
  });

  test('an IOS configuration wrapped in <pre> is IOS', () => {
    const ios = fixture('cisco-ios', 'comprehensive-router.txt');
    for (const text of [`<pre>\n${ios}`, `<pre>\n${ios}</pre>\n`, `<pre>\n${ios.slice(0, 600)}\n</pre>\n`]) {
      const r = detectVendorWithConfidence(text);
      expect(r.vendor?.id).toBe('cisco-ios');
      expect(r.confidence).toBe('high');
    }
  });
});

describe('VyOS versus JunOS when the file starts with a firewall block (gecko#43)', () => {
  const pad = (n: number): string =>
    Array.from({ length: n }, (_, i) => `            address 192.0.2.${i + 1}`).join('\n');

  test('a VyOS version footer wins over a JunOS-looking start', () => {
    const head = `firewall {\n    group {\n        foo {\n${pad(120)}\n        }\n    }\n}\n`;
    for (const footer of [
      '// Warning: Do not remove the following line.\n// vyos-config-version: "firewall@5:system@21"\n// Release version: 1.3.4\n',
      '/* Warning: Do not remove the following line. */\n/* === vyatta-config-version: "firewall@5:system@9" === */\n/* Release version: 1.2.5 */\n',
    ]) {
      const r = detectVendorWithConfidence(`${head}system {\n    host-name r1\n}\n${footer}`);
      expect(r.vendor?.id).toBe('vyos');
      expect(r.confidence).toBe('high');
    }
  });

  test('VyOS firewall groups and numbered rules are VyOS without a footer', () => {
    const groups = `firewall {\n    all-ping enable\n    group {\n        address-group PEERS {\n${pad(3)}\n        }\n    }\n}\n`;
    const rules =
      'firewall {\n    ipv4 {\n        forward {\n            filter {\n                rule 1 {\n                    action "accept"\n                }\n            }\n        }\n    }\n}\n';
    expect(detectVendorWithConfidence(groups).vendor?.id).toBe('vyos');
    expect(detectVendorWithConfidence(rules).vendor?.id).toBe('vyos');
  });

  test('a JunOS firewall filter stays JunOS', () => {
    const junos =
      'firewall {\n    family inet {\n        filter PROTECT-RE {\n            term 1 {\n                from {\n                    source-address {\n                        192.0.2.0/24;\n                    }\n                }\n                then accept;\n            }\n        }\n    }\n}\n';
    expect(detectVendorWithConfidence(junos).vendor?.id).toBe('juniper-junos');
  });
});
describe('Nokia SR OS MD-CLI without the TiMOS header is not JunOS', () => {
  test('root `configure {` brace text is SR OS', () => {
    const r = detectVendorWithConfidence(
      'configure {\n    system {\n        name "pe1"\n        security { telnet-server false }\n    }\n    policy-options { policy-statement "X" { default-action { action-type accept } } }\n    router "Base" { bgp { } }\n}\n'
    );
    expect(r.vendor?.id).toBe('nokia-sros');
    expect(r.confidence).toBe('high');
  });

  test('`info` output below `configure` is SR OS', () => {
    const r = detectVendorWithConfidence(
      '    port 1/1/c1/1 {\n        admin-state enable\n        description "to-P1"\n    }\n    router "Base" {\n        autonomous-system 65001\n    }\n'
    );
    expect(r.vendor?.id).toBe('nokia-sros');
  });

  test('`info` output taken below the root is SR OS, not JunOS', () => {
    const system = detectVendorWithConfidence(
      'system {\n    name "pe1"\n    security {\n        telnet-server false\n    }\n}\n'
    );
    expect(system.vendor?.id).toBe('nokia-sros');
    const iface = detectVendorWithConfidence(
      'interface "system" {\n    ipv4 {\n        primary {\n            address 10.0.0.1\n            prefix-length 32\n        }\n    }\n}\n'
    );
    expect(iface.vendor?.id).toBe('nokia-sros');
    const bgp = detectVendorWithConfidence(
      'bgp {\n    group "ebgp" {\n        peer-as 65002\n    }\n    neighbor "192.0.2.1" {\n        group "ebgp"\n    }\n}\n'
    );
    expect(bgp.vendor?.id).toBe('nokia-sros');
  });

  test('JunOS with quoted values and `;` stays JunOS', () => {
    const r = detectVendorWithConfidence(
      'system {\n    host-name "r1";\n    login {\n        message "authorised use only";\n    }\n}\ninterfaces {\n    ge-0/0/0 {\n        description "uplink";\n    }\n}\n'
    );
    expect(r.vendor?.id).toBe('juniper-junos');
  });

  test('JunOS brace text with the same stanza names stays JunOS', () => {
    const r = detectVendorWithConfidence(
      'system {\n    host-name r1;\n}\npolicy-options {\n    policy-statement X {\n        then accept;\n    }\n}\nrouting-instances {\n    Base {\n        instance-type vrf;\n    }\n}\n'
    );
    expect(r.vendor?.id).toBe('juniper-junos');
  });
});

describe('a long comment preamble does not hide the configuration (gecko#43)', () => {
  // Oxidized backups put `show version` and inventory output, as comments,
  // before the configuration.
  const preamble = (leader: string, chars: number): string => {
    const lines: string[] = [];
    let length = 0;
    for (let i = 0; length < chars; i++) {
      const line = `${leader} Slot ${i}  Model XYZ-${i}  Serial ABC${i}  Uptime 12 days, 3 hours`;
      lines.push(line);
      length += line.length + 1;
    }
    return `${lines.join('\n')}\n`;
  };

  const AOSCX =
    'Current configuration:\n!\n!Version ArubaOS-CX FL.10.10.1100\nhostname sw1\ninterface 1/1/1\n    no shutdown\n    vlan access 10\n';
  const JUNOS = 'version 23.4R2.13;\nsystem {\n    host-name r1;\n}\n';
  const ROUTEROS = '/interface bridge\nadd name=bridge1\n/ip address\nadd address=192.0.2.1/24 interface=bridge1\n';
  const AOS_SWITCH =
    'Running configuration:\n\n; JL322A Configuration Editor; Created on release #WC.16.11.0028\n\nhostname "sw1"\nvlan 1\n   name "DEFAULT_VLAN"\n   untagged 1-48\n   exit\n';

  test.each([
    ['aruba-aoscx', '!', 16000, AOSCX],
    ['juniper-junos', '#', 7000, JUNOS],
    ['mikrotik-routeros', '#', 6000, ROUTEROS],
    ['aruba-aosswitch', '!', 1900, AOS_SWITCH],
  ])('%s after %s comments (%d characters)', (vendor, leader, chars, config) => {
    const r = detectVendorWithConfidence(preamble(leader, chars) + config);
    expect(r.vendor?.id).toBe(vendor);
    expect(r.confidence).toBe('high');
  });

  test('blank, `;` and `//` lines are part of the preamble', () => {
    const mixed = `${preamble(';', 1500)}\n${preamble('//', 1500)}\n\n`;
    expect(detectVendorWithConfidence(mixed + JUNOS).vendor?.id).toBe('juniper-junos');
  });

  test('a marker in the preamble still counts', () => {
    const r = detectVendorWithConfidence(`# TiMOS-B-23.10.R1 both/x86_64 Nokia 7750 SR\n${preamble('#', 4000)}${JUNOS}`);
    expect(r.vendor?.id).toBe('nokia-sros');
  });

  test('at most 256 KB of preamble is skipped', () => {
    const r = detectVendorWithConfidence(preamble('!', 300 * 1024) + AOSCX);
    expect(r.vendor).toBeNull();
  });
});

describe('ArubaOS controller service aliases (gecko#43)', () => {
  test('a configuration that opens with `netservice` lines is Aruba WLC', () => {
    const services = Array.from({ length: 60 }, (_, i) => `netservice svc-app${i} tcp ${5000 + i} `).join('\n');
    const r = detectVendorWithConfidence(`!\nip nat pool localip 0.0.0.0 0.0.0.0 \naaa tacacs-accounting \n!\n${services}\n`);
    expect(r.vendor?.id).toBe('aruba-wlc');
    expect(r.confidence).toBe('high');
  });
});

describe('the NX-OS version statement is NX-OS, not IOS (gecko#43)', () => {
  test('`version 10.4(5)` is NX-OS', () => {
    const r = detectVendorWithConfidence('version 10.4(5) Bios:version 01.11\nhostname n1\nclock timezone CST 1 0\n');
    expect(r.vendor?.id).toBe('cisco-nxos');
    expect(r.confidence).toBe('high');
  });

  test('`version 15.2` stays IOS', () => {
    expect(detectVendorWithConfidence('version 15.2\nhostname r1\n').vendor?.id).toBe('cisco-ios');
  });
});
