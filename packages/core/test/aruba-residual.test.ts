import { expect, test } from 'bun:test';
import { ConfigDocument } from '../src';
import { parsedDocument } from './helpers/every-path';

const cx = 'aruba-aoscx';
const sw = 'aruba-aosswitch';

test.each([
  [cx, 'ssh server vrf external', 'no ssh server vrf default'],
  [cx, 'snmp-server vrf default', 'ip dns server-address 192.0.2.1'],
  [cx, 'spanning-tree mode rpvst', 'spanning-tree'],
  [cx, 'spanning-tree bpdu-guard timeout 300', 'port-access port-security'],
  [sw, 'console idle-timeout serial-usb 3600', 'no cdp run'],
  [sw, 'logging command', 'include-credentials'],
])('%s recognizes the command after %s for rules only', (vendor, header, command) => {
  const doc = parsedDocument(vendor, 'vlan 10\n   name example\n' + header + '\n' + command);
  const line = doc.topLevel().at(-1)!;
  expect(line.id).toBe(command);
  expect(doc.uncertainTopLevel(line)).toBe(true);
  expect(doc.hasGlobalBoundary(line)).toBe(true);
});

const firewall = 'interface vlan 1\n   shutdown\nntp server 192.0.2.1\nip mobile domain default\n!\nfirewall\n   amsdu\n   cp-bandwidth-contract arp-traffic 3906\n!\n';
const contract = 'cp-bandwidth-contract cpbwc-ipv6-telnet pps 320';

test('complete WLC contract declarations after a firewall body retain masking uncertainty', () => {
  const doc = parsedDocument('aruba-wlc', firewall + contract + '\ncp-bandwidth-contract cpbwc-ipv4-dns pps 128');
  const lines = doc.topLevel().slice(-2);
  expect(lines[0]?.id).toBe(contract);
  for (const line of lines) {
    expect(doc.uncertainTopLevel(line)).toBe(true);
    expect(doc.hasGlobalBoundary(line)).toBe(true);
  }
});

test.each([
  'cp-bandwidth-contract arp-traffic 3906',
  'cp-bandwidth-contract cpbwc-ipv4-dns pps 0',
  'cp-bandwidth-contract cpbwc-ipv4-dns pps 128 extra',
  'password example-private',
])('a non-declaration stops WLC contract evidence at %s', line => {
  const doc = parsedDocument('aruba-wlc', firewall + line + '\n' + contract);
  expect(doc.hasGlobalBoundary(doc.topLevel().at(-1)!)).toBe(false);
});

test.each([
  [cx, 'ssh server vrf'],
  [cx, 'snmp-server vrf default extra'],
  [cx, 'spanning-tree bpdu-guard timeout 0'],
  [cx, 'spanning-tree mode rpvst extra'],
  [sw, 'console idle-timeout serial-usb -1'],
  [sw, 'logging command extra'],
  [sw, 'snmp-server vrf default'],
  [cx, 'logging command'],
])('%s rejects incomplete or foreign settings after %s', (vendor, header) => {
  const doc = parsedDocument(vendor, 'vlan 10\n   name example\n' + header + '\nhostname leaf');
  const line = doc.byFirstWord('hostname')[0]!;
  expect(doc.hasGlobalBoundary(line)).toBe(false);
});

test.each(['clipped', 'missing first', 'stale', 'missing delimiter'])(
  'a %s firewall body cannot certify the following WLC contract',
  variant => {
    const text = firewall + contract;
    const original = parsedDocument('aruba-wlc', text);
    const roots = structuredClone([...original.roots]);
    const block = roots.flatMap(root => root.type === 'virtual_root' ? root.children : [root])
      .find(node => node.id === 'firewall')!;
    expect(block.children).toHaveLength(2);
    if (variant === 'clipped') block.children.pop();
    if (variant === 'missing first') block.children.shift();
    let source = text;
    if (variant === 'stale') source = text.replace('arp-traffic 3906', 'arp-traffic 3907');
    if (variant === 'missing delimiter') source = text.replace('3906\n!', '3906\n ');
    const copy = ConfigDocument.from({ roots, text: source, vendor: original.vendor });
    const line = copy.topLevel().at(-1)!;
    expect(line.id).toBe(contract);
    expect(copy.hasGlobalBoundary(line)).toBe(false);
  },
);

test.each([1, 256000, 256001, 999999])('WLC rate %i governs the entire following run', rate => {
  const doc = parsedDocument('aruba-wlc', firewall + contract.replace('320', String(rate)) + '\n' + contract);
  expect(doc.topLevel().slice(-2).map(n => doc.hasGlobalBoundary(n))).toEqual([rate <= 256000, rate <= 256000]);
});

test.each([
  [sw, 'console idle-timeout serial-usb 0', true],
  [sw, 'console idle-timeout serial-usb 7200', true],
  [sw, 'console idle-timeout serial-usb 7201', false],
  [cx, 'spanning-tree bpdu-guard timeout 65535', true],
  [cx, 'spanning-tree bpdu-guard timeout 65536', false],
] as const)('bounds %s timeout %s', (vendor, header, valid) => {
  const doc = parsedDocument(vendor, 'vlan 10\n   name example\n' + header + '\nhostname leaf');
  expect(doc.hasGlobalBoundary(doc.byFirstWord('hostname')[0]!)).toBe(valid);
});

test('an empty firewall cannot extend earlier evidence', () => {
  const text = firewall.replace('   amsdu\n   cp-bandwidth-contract arp-traffic 3906\n', '');
  const doc = parsedDocument('aruba-wlc', text + contract.replace('320', '0') + '\n' + contract);
  expect(doc.topLevel().slice(-2).map(n => doc.hasGlobalBoundary(n))).toEqual([false, false]);
});
