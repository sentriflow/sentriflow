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
  'cumulus-nvue-yaml': 'none',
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

/** Fixture directories that hold no vendor's configurations: `sanitize` (sanitize-recall.test.ts checks its detection). */
const NOT_VENDOR_DIRS: ReadonlySet<string> = new Set(['sanitize']);

describe('vendor detection over fixtures', () => {
  test('every fixture directory is mapped', () => {
    const dirs = readdirSync(FIXTURES).filter((d) =>
      statSync(join(FIXTURES, d)).isDirectory()
    );
    expect(dirs.filter((d) => !(d in DIR_TO_VENDOR) && !NOT_VENDOR_DIRS.has(d))).toEqual([]);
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

describe('the detection sample ends on a whole line (gecko#60)', () => {
  // 2000 characters end right after `interface Ethernet1` of `interface Ethernet1/0`; the half line
  // matched the Arista pattern for `interface Ethernet<n>`, so the answer depended on the length of
  // the lines before it (the corpus file that showed it flipped when its descriptions were replaced)
  const head = 'version 15.1\nhostname r1\n';
  const cutAt = 2000 - 'interface Ethernet1'.length;
  const text = `${head}${'!\n'.repeat((cutAt - head.length) / 2)}interface Ethernet1/0\n ip address 10.0.0.1 255.255.255.0\n!\nend\n`;

  test('the cut falls inside the interface name', () => {
    expect(text.slice(0, 2000).endsWith('interface Ethernet1')).toBe(true);
  });

  test('a line cut in half is not read', () => {
    expect(detectVendorWithConfidence(text).vendor?.id).toBe('cisco-ios');
    expect(detectVendor(text).id).toBe('cisco-ios');
  });

  test('one line shorter or longer, the answer is the same', () => {
    for (const pad of ['', '!\n', '!!\n', 'service timestamps log datetime msec\n']) {
      expect(detectVendorWithConfidence(`${head}${pad}${text.slice(head.length)}`).vendor?.id).toBe('cisco-ios');
    }
  });
});

describe('a long last line of the detection sample is still read (gecko#60)', () => {
  const high = (text: string, id: string): void => {
    const r = detectVendorWithConfidence(text);
    expect({ id: r.vendor?.id, confidence: r.confidence }).toEqual({ id, confidence: 'high' });
  };

  test('PAN-OS XML written on one long line after its declaration', () => {
    const entries = Array.from({ length: 60 }, (_, i) => `<entry name="addr-${i}"><ip-netmask>10.0.${i}.0/24</ip-netmask></entry>`).join('');
    const xml = `<?xml version="1.0"?>\n<config version="10.1.0" urldb="paloaltonetworks"><mgt-config><users><entry name="admin"><phash>x</phash></entry></users></mgt-config><devices><entry name="localhost.localdomain"><deviceconfig><system><hostname>fw1</hostname></system></deviceconfig><vsys><entry name="vsys1"><address>${entries}</address></entry></vsys></entry></devices></config>\n`;
    high(xml, 'paloalto-panos');
    high(xml.replace(/\n/g, '\r\n'), 'paloalto-panos');
  });

  test('FortiGate header and a 3,200-character config line', () => {
    high(`#config-version=FGT60F-7.2.5-FW-build1517-230606:opmode=0:vdom=0:user=admin\n#conf_file_ver=1\n#buildno=1517\nconfig system global ${'set x y '.repeat(400)}\n`, 'fortinet-fortigate');
  });

  test('RouterOS header and a 2,100-character comment', () => {
    high(`# jan/01/2026 by RouterOS 7.10\n# software id = ABCD-1234\n/ip address add address=10.0.0.1/24 interface=ether1 comment="${'x'.repeat(2100)}"\n/system identity set name=r1\n`, 'mikrotik-routeros');
  });

  test('CRLF: a line cut in half near the end of the sample is still not read', () => {
    const head = 'version 15.1\r\nhostname r1\r\n';
    const cutAt = 2000 - 'interface Ethernet1'.length;
    const filler = '!\r\n'.repeat(Math.floor((cutAt - head.length) / 3));
    const text = `${head}${filler}${'!'.repeat(cutAt - head.length - filler.length)}\r\ninterface Ethernet1/0\r\n ip address 10.0.0.1 255.255.255.0\r\n!\r\nend\r\n`;
    expect(detectVendorWithConfidence(text).vendor?.id).toBe('cisco-ios');
  });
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

describe('Cumulus Linux NVUE startup.yaml (gecko#60)', () => {
  const REASON =
    'Looks like Cumulus Linux NVUE startup.yaml (export it with "nv config show -o commands"), which is not yet supported';
  const yaml = readFileSync(join(FIXTURES, 'cumulus-nvue-yaml', 'startup-yaml.txt'), 'utf-8');

  test('NVUE startup.yaml is reported as unsupported', () => {
    for (const text of [yaml, yaml.replace(/\n/g, '\r\n')]) {
      const r = detectVendorWithConfidence(text);
      expect(r.vendor).toBeNull();
      expect(r.confidence).toBe('none');
      expect(r.reason).toBe(REASON);
    }
  });

  test('the Cumulus Linux fixtures still detect as cumulus-linux', () => {
    const dir = join(FIXTURES, 'cumulus-linux');
    const files = readdirSync(dir);
    expect(files.length).toBeGreaterThan(0);
    for (const file of files) {
      expect(detectVendorWithConfidence(readFileSync(join(dir, file), 'utf-8')).vendor?.id).toBe('cumulus-linux');
    }
  });

  test('a lone "-" line before "header:" in an IOS banner is not startup.yaml', () => {
    const ios = [
      'version 15.2',
      'hostname r1',
      'banner motd ^C',
      '-',
      'header: authorised access only',
      '-',
      'set:',
      '^C',
      'interface GigabitEthernet0/1',
      ' ip address 192.0.2.1 255.255.255.0',
      '',
    ].join('\n');
    for (const text of [ios, ios.replace(/\n/g, '\r\n')]) {
      expect(detectVendorWithConfidence(text).vendor?.id).toBe('cisco-ios');
    }
  });
});

describe('EdgeOS set exports that start with a long `set firewall` block (gecko#60)', () => {
  const fixture = (dir: string, file: string): string => readFileSync(join(FIXTURES, dir, file), 'utf-8');
  /** `set` lines both CLIs accept, with no VyOS or JunOS marker. */
  const shared = (n: number): string =>
    Array.from({ length: n }, (_, i) => `set system login user u${i} full-name "User ${i}"`).join('\n');

  test.each(['edgeos-long-firewall-set.txt', 'edgeos-show-configuration-commands.txt'])(
    'vyos/%s is VyOS with high confidence',
    (file) => {
      const text = fixture('vyos', file);
      for (const variant of [text, text.replace(/\n/g, '\r\n')]) {
        const r = detectVendorWithConfidence(variant);
        expect(r.vendor?.id).toBe('vyos');
        expect(r.confidence).toBe('high');
        expect(detectVendor(variant).id).toBe('vyos');
      }
    }
  );

  test('a short EdgeOS export starting with `set firewall all-ping enable` is VyOS', () => {
    const r = detectVendorWithConfidence(
      'set firewall all-ping enable\nset firewall broadcast-ping disable\nset system host-name ubnt\n'
    );
    expect(r.vendor?.id).toBe('vyos');
    expect(r.confidence).toBe('high');
  });

  test.each([
    'set firewall all-ping enable',
    'set firewall broadcast-ping disable',
    'set firewall group address-group BLOCK address 192.0.2.1',
    'set firewall ipv6-receive-redirects disable',
    'set firewall ipv6-src-route disable',
    'set firewall ip-src-route disable',
    'set firewall log-martians enable',
    'set firewall receive-redirects disable',
    'set firewall send-redirects enable',
    'set firewall source-validation disable',
    'set firewall syn-cookies enable',
    'set firewall twa-hazards-protection disable',
    'set firewall options mss-clamp mss 1412',
    'set firewall ipv6-name WANv6_IN default-action drop',
    'set firewall modify PBR rule 10 action modify',
    "set firewall global-options all-ping 'enable'",
    "set firewall ipv4 forward filter rule 10 action 'accept'",
    'set service gui https-port 443',
    'set service ubnt-discover disable',
    'set service unms disable',
    'set service nat rule 5001 type masquerade',
    'set interfaces switch switch0 address 192.0.2.1/24',
    'set system offload hwnat enable',
    'set port-forward auto-firewall enable',
    'set interfaces loopback lo',
    "set service snmp community public authorization 'ro'",
    'set service dhcp-server disabled false',
    "set system login user ops authentication plaintext-password 'x'",
    'set system syslog global facility all level notice',
    'set system config-management commit-revisions 100',
    "set nat destination rule 10 inbound-interface name 'eth0'",
  ])('`%s` is VyOS', (line) => {
    expect(detectVendorWithConfidence(`${line}\nset system host-name r1\n`).vendor?.id).toBe('vyos');
  });

  test('every JunOS set fixture stays JunOS', () => {
    const files = readdirSync(join(FIXTURES, 'juniper-junos')).filter((f) => f.endsWith('-set.txt'));
    expect(files.length).toBeGreaterThan(0);
    for (const file of files) {
      const r = detectVendorWithConfidence(fixture('juniper-junos', file));
      expect({ file, vendor: r.vendor?.id }).toEqual({ file, vendor: 'juniper-junos' });
      expect(r.confidence).toBe('high');
    }
  });

  test('a JunOS set config that starts with `set firewall family inet filter` is JunOS', () => {
    const filter = Array.from(
      { length: 40 },
      (_, i) => `set firewall family inet filter PROTECT-RE term T${i} from source-address 192.0.2.${i}/32`
    ).join('\n');
    for (const rest of ['', 'set system host-name r1\nset interfaces lo0 unit 0 family inet filter input PROTECT-RE\n']) {
      const r = detectVendorWithConfidence(`${filter}\n${rest}`);
      expect(r.vendor?.id).toBe('juniper-junos');
      expect(r.confidence).toBe('high');
    }
    for (const line of ['set firewall filter F term 1 then accept', 'set firewall policer P then discard']) {
      expect(detectVendorWithConfidence(`${line}\n`).vendor?.id).toBe('juniper-junos');
    }
  });

  test('PAN-OS service objects with EdgeOS service names are not VyOS', () => {
    expect(detectVendorWithConfidence('set service gui protocol tcp port 8443\n').vendor?.id).toBe('paloalto-panos');
  });

  test('`set` lines both CLIs accept, with no marker for either, stay JunOS', () => {
    for (const text of [
      'set system host-name r1\nset system name-server 192.0.2.53\n',
      'set system host-name r1\nset protocols ospf area 0.0.0.0 interface all\n',
      `${shared(100)}\n`,
    ]) {
      const r = detectVendorWithConfidence(text);
      expect(r.vendor?.id).toBe('juniper-junos');
    }
  });

  test('shared-only set text is JunOS at low confidence; a marker makes it high', () => {
    for (const text of [
      'set system host-name r1\nset system name-server 192.0.2.53\n',
      `${shared(100)}\n`,
      `${shared(100)}\n`.replace(/\n/g, '\r\n'),
    ]) {
      const r = detectVendorWithConfidence(text);
      expect(r.vendor?.id).toBe('juniper-junos');
      expect(r.confidence).toBe('low');
      expect(r.reason).toContain('VyOS');
      expect(detectVendor(text).id).toBe('juniper-junos');
    }
    const junos = detectVendorWithConfidence('set system host-name r1\nset version 23.4R1\n');
    expect([junos.vendor?.id, junos.confidence]).toEqual(['juniper-junos', 'high']);
    const junosFar = detectVendorWithConfidence(`${shared(100)}\nset security zones security-zone trust\n`);
    expect([junosFar.vendor?.id, junosFar.confidence]).toEqual(['juniper-junos', 'high']);
    const vyos = detectVendorWithConfidence('set system host-name r1\nset interfaces ethernet eth0 address dhcp\n');
    expect([vyos.vendor?.id, vyos.confidence]).toEqual(['vyos', 'high']);
    const vyosFar = detectVendorWithConfidence(`${shared(100)}\nset interfaces ethernet eth0 address dhcp\n`);
    expect([vyosFar.vendor?.id, vyosFar.confidence]).toEqual(['vyos', 'high']);
  });

  test('brace-form JunOS stays high confidence', () => {
    const r = detectVendorWithConfidence('system {\n    host-name r1;\n}\n');
    expect([r.vendor?.id, r.confidence]).toEqual(['juniper-junos', 'high']);
  });

  test('a marker after the detection sample decides a set-form file', () => {
    const vyos = detectVendorWithConfidence(`${shared(100)}\nset interfaces ethernet eth0 address dhcp\n`);
    expect(vyos.vendor?.id).toBe('vyos');
    expect(vyos.confidence).toBe('high');
    const junos = detectVendorWithConfidence(`${shared(100)}\nset interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24\n`);
    expect(junos.vendor?.id).toBe('juniper-junos');
    // The first marker decides
    expect(
      detectVendorWithConfidence(`${shared(100)}\nset firewall group address-group A address 192.0.2.1\nset version 23.4R1\n`)
        .vendor?.id
    ).toBe('vyos');
  });

  test('the scan past the sample is bounded', () => {
    /** VyOS-like lines no marker matches, so the scan runs past the sample */
    const unmarked = (n: number): string =>
      Array.from({ length: n }, (_, i) => `set load-balancing wan rule ${i} description "rule ${i}"`).join('\n');
    const marker = 'set interfaces ethernet eth0 address dhcp';
    expect(detectVendorWithConfidence(`${unmarked(100)}\n${marker}\n`).vendor?.id).toBe('vyos');
    expect(detectVendorWithConfidence(`${unmarked(100)}\n`).vendor).toBeNull();
    const far = unmarked(Math.ceil((1024 * 1024) / 40));
    expect(far.length).toBeGreaterThan(1024 * 1024);
    expect(detectVendorWithConfidence(`${far}\n${marker}\n`).vendor).toBeNull();
  });
});

describe('PAN-OS service objects named ssh are not a VyOS marker', () => {
  test('a PAN-OS set fragment with `set service ssh protocol` is not detected as VyOS', () => {
    const tags = Array.from({ length: 80 }, (_, i) => `set tag t${i} color color1`).join('\n');
    const text = `${tags}\nset service ssh protocol tcp port 22\n`;
    expect(detectVendorWithConfidence(text).vendor?.id).not.toBe('vyos');
  });

  test('a VyOS `set service ssh port` line is still a VyOS marker', () => {
    expect(detectVendorWithConfidence('set service ssh port 22\n').vendor?.id).toBe('vyos');
  });
});
