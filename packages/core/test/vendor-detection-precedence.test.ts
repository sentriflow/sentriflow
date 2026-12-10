import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { detectVendor, detectVendorWithConfidence } from '../src';
import {
  high, outerDecisions, rankedDecisions, unidentified, unsupported, weakIos, type DetectionTuple,
} from './fixtures/vendor-detection-witnesses';

function expectDetection(text: string, expected: DetectionTuple): void {
  const { vendor, confidence, reason } = detectVendorWithConfidence(text);
  expect({ vendor: vendor?.id ?? null, confidence, reason, fallbackVendor: detectVendor(text).id }).toEqual(expected);
}

describe('the current detector decision inventory', () => {
  test('the audit covers the 166 ordered decisions and the later fallback stages', () => {
    expect(rankedDecisions).toHaveLength(166);
    expect(rankedDecisions.filter(({ vendor }) => vendor !== null)).toHaveLength(164);
    expect(rankedDecisions.filter(({ vendor }) => vendor === null).map(({ rank, id }) => [rank, id])).toEqual([
      [1, 'xml-terminal'],
      [59, 'shared-junos-vyos-set'],
    ]);
    expect(rankedDecisions.at(-1)?.id).toBe('huawei-vrp/return');
    const counts = new Map<string, number>();
    for (const { vendor } of rankedDecisions) {
      if (vendor) counts.set(vendor, (counts.get(vendor) ?? 0) + 1);
    }
    expect(Object.fromEntries(counts)).toEqual({
      'arista-eos': 16,
      'aruba-aoscx': 5,
      'aruba-aosswitch': 6,
      'aruba-wlc': 7,
      'cisco-nxos': 6,
      'cumulus-linux': 11,
      'extreme-exos': 15,
      'extreme-voss': 15,
      'fortinet-fortigate': 9,
      'huawei-vrp': 20,
      'juniper-junos': 4,
      'mikrotik-routeros': 13,
      'nokia-sros': 17,
      'paloalto-panos': 9,
      vyos: 11,
    });

    const ids = [...rankedDecisions, ...outerDecisions].map(({ id }) => id);
    for (const row of [...rankedDecisions, ...outerDecisions]) {
      expect(row.witnesses.some(({ firstDecision }) => firstDecision === row.id)).toBe(true);
      for (const witness of row.witnesses) {
        expect(ids).toContain(witness.firstDecision);
        expect(witness.markers.length).toBeGreaterThan(0);
      }
    }
    expect(new Set(ids).size).toBe(ids.length);
  });

  test('compound rows retain separate constituent IDs', () => {
    const compoundIds = [
      'cumulus-linux/bridge-vids-and-pvid',
      'mikrotik-routeros/path-and-properties',
      'fortinet-fortigate/config-edit-next',
      'fortinet-fortigate/config-set-end',
      'paloalto-panos/network-contents',
      'paloalto-panos/security-or-nat-rules',
      'paloalto-panos/profile-contents',
      'vyos/service-contents',
      'vyos/nat-rule',
      'vyos/ethernet-block',
      'vyos/firewall-contents',
      'vyos/ha-vrrp',
      'vyos/vpn-ipsec',
      'vyos/static-route-block',
      'vyos/brace-export-comment',
      'vyos/brace-leaf-without-semicolon',
      'aruba-aosswitch/vlan-with-members',
      'extreme-voss/router-isis-spbm',
      'nokia-sros/configure-router',
      'nokia-sros/port-admin-state',
      'nokia-sros/router-interface',
      'nokia-sros/system-name',
      'nokia-sros/policy-statement',
      'nokia-sros/ip-filter',
      'nokia-sros/card-mda',
      'nokia-sros/log-settings',
      'nokia-sros/bgp-group',
      'huawei-vrp/aaa-block',
    ];
    const missingConstituents = compoundIds.filter((id) => {
      const row = rankedDecisions.find((candidate) => candidate.id === id);
      return !row?.witnesses.every(({ markers }) => new Set(markers).size > 1 && !markers.includes(id));
    });
    expect(missingConstituents).toEqual([]);
  });

  // The current public APIs do not report a winning row. The audited row and
  // constituent IDs stay alongside the expected result for the next task.
  for (const row of [...rankedDecisions, ...outerDecisions]) {
    for (const [index, { name, text, expected }] of row.witnesses.entries()) {
      test(`${row.id} witness ${index + 1} (${name})`, () => {
        expectDetection(text, expected);
      });
    }
  }
});

describe('both detector APIs on tracked configuration files', () => {
  const fixtures = [
    ['arista-eos/basic-config.txt', high('arista-eos')],
    ['aruba-aoscx/basic-interface.txt', high('aruba-aoscx')],
    ['aruba-aosswitch/basic-vlan.txt', high('aruba-aosswitch')],
    ['aruba-wlc/ssid-profiles.txt', high('aruba-wlc')],
    ['cisco-asa/comprehensive-asa.txt', unsupported('Cisco ASA')],
    ['cisco-ios/basic-interface.txt', high('cisco-ios')],
    ['cisco-iosxr/bgp-route-policy.txt', unsupported('Cisco IOS-XR')],
    ['cisco-nxos/feature-config.txt', high('cisco-nxos')],
    ['cumulus-linux/nclu-commands.txt', high('cumulus-linux')],
    ['cumulus-nvue-yaml/startup-yaml.txt', unsupported('Cumulus Linux NVUE startup.yaml (export it with "nv config show -o commands")')],
    ['extreme-exos/basic-config.txt', high('extreme-exos')],
    ['extreme-voss/basic-config.txt', high('extreme-voss')],
    ['fortinet-fortigate/basic-config.txt', high('fortinet-fortigate')],
    ['huawei-vrp/basic-config.txt', high('huawei-vrp')],
    ['juniper-junos/basic-interface-set.txt', high('juniper-junos')],
    ['juniper-junos/basic-interface.txt', high('juniper-junos')],
    ['mikrotik-routeros/basic-config.txt', high('mikrotik-routeros')],
    ['nokia-sros/classic-display-config.txt', high('nokia-sros')],
    ['nokia-sros/md-cli-full-context.txt', high('nokia-sros')],
    ['paloalto-panos/basic-config.xml', high('paloalto-panos')],
    ['paloalto-panos/basic-config-set.txt', high('paloalto-panos')],
    ['vyos/basic-config-set.txt', high('vyos')],
    ['vyos/basic-config.txt', high('vyos')],
  ] as const;

  for (const [path, expected] of fixtures) {
    test(path, () => {
      expectDetection(readFileSync(join(import.meta.dir, 'fixtures', path), 'utf8'), expected);
    });
  }
});

describe('legacy precedence and sampling boundaries', () => {
  test('unsupported NVUE veto and CLI compatibility choose independently', () => {
    expectDetection(
      '- set:\n    system:\n      hostname: example\nnet add interface swp1\n',
      unsupported('Cumulus Linux NVUE startup.yaml (export it with "nv config show -o commands")', 'cumulus-linux'),
    );
  });

  test('PAN-OS service object wins over the separate VyOS service line in either order', () => {
    const panos = 'set service gui protocol tcp port 8443\n';
    const vyos = 'set service ssh port 22\n';
    expectDetection(panos + vyos, high('paloalto-panos'));
    expectDetection(vyos + panos, high('paloalto-panos'));
  });

  test('Cumulus FRR precedes the adjacent RouterOS decision in either order', () => {
    const frr = 'frr version 9.1\n';
    const routerOs = '/interface ethernet\n';
    expectDetection(frr + routerOs, high('cumulus-linux'));
    expectDetection(routerOs + frr, high('cumulus-linux'));
  });

  test('the long preamble keeps its beginning and the configuration after it', () => {
    const preamble = '# inventory line with no vendor marker\n'.repeat(150);
    const configuration = 'net add interface swp1\n';
    expectDetection(preamble + configuration, high('cumulus-linux'));
    expectDetection('# TiMOS-B-23.10.R1\n' + preamble + configuration, high('nokia-sros'));
  });

  test('a configuration beyond the preamble line-start limit stays unidentified', () => {
    const preamble = `# ${'x'.repeat(256 * 1024)}\n`;
    expectDetection(preamble + 'net add interface swp1\n', unidentified);
  });

  test('the VyOS footer takes precedence over a Junos-style body', () => {
    const body = 'system {\n host-name example;\n}\n';
    expectDetection(body, high('juniper-junos'));
    expectDetection(`${body}// vyos-config-version: "example"\n`, high('vyos'));
  });

  test('SR OS recognises separate full-context and classic exports', () => {
    const fullContext = '/configure system name "example"\n';
    const classic = 'configure\n    router "Base"\n    exit\nexit all\n';
    expectDetection(fullContext, high('nokia-sros'));
    expectDetection(classic, high('nokia-sros'));
  });

  test('cutting off an interface suffix does not create an Arista marker', () => {
    const ios = 'version 15.1\nhostname example\n';
    const prefix = 'interface Ethernet1';
    const remaining = 2000 - prefix.length - ios.length;
    const leftoverLine = remaining % 2 === 0 ? '' : '!!\n';
    const padding = leftoverLine + '!\n'.repeat((remaining - leftoverLine.length) / 2);
    const text = `${ios}${padding}${prefix}/0\n ip address 192.0.2.1 255.255.255.0\n`;
    expect(text.slice(0, 2000).endsWith(prefix)).toBe(true);
    expectDetection(text, high('cisco-ios'));
  });

  test('the set-form extension stops at one MiB', () => {
    const unmarked = 'set load-balancing wan rule 1 description example\n';
    const prefix = unmarked.repeat(Math.ceil(1024 * 1024 / unmarked.length));
    expectDetection(prefix + 'set interfaces ethernet eth0 address dhcp\n', unidentified);
  });

  test('legacy default chooses IOS only for the compatibility result on empty text', () => {
    expectDetection('', unidentified);
    expectDetection('hostname example\n', weakIos);
  });
});
