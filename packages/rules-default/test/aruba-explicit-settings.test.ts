import { expect, test } from 'bun:test';
import { ConfigDocument, getVendor, RuleEngine } from '@sentriflow/core';
import { parseExample, runExample } from '../examples';
import { AosSwitchSpanningTree, AosSwitchMgmtVlanIp } from '../src/aruba/aosswitch-rules';
import { WlcArmProfile } from '../src/aruba/wlc-rules';

const stp = (text: string) => runExample(AosSwitchSpanningTree, 'aosswitch', text);
const mgmt = (text: string) => runExample(AosSwitchMgmtVlanIp, 'aosswitch', text);
const arm = (text: string) => runExample(WlcArmProfile, 'arubawlc', text);

test('only the final explicit global spanning tree setting counts', () => {
  expect(stp('spanning-tree\nNO  spanning-tree\nspanning-tree Trk1 priority 4\n')).toMatchObject([
    { passed: false, level: 'warning', loc: { startLine: 1 } },
  ]);
  expect(stp('no spanning-tree\nspanning-tree\n')).toMatchObject([{ passed: true }]);
  expect(stp('spanning-tree config-name "no spanning-tree"\nno spanning-tree 1 bpdu-protection\n')).toEqual([]);
  expect(stp('vlan 10\n   no spanning-tree\n   exit\n')).toEqual([]);
});

test('only the designated management VLAN is checked, by ID or name', () => {
  const vlans = 'vlan 20\n   name "Ops"\n   no ip address\n   exit\nvlan 21\n   ip address dhcp-bootp\n   exit\n';
  expect(mgmt(vlans)).toEqual([]);
  expect(mgmt(vlans + 'management-vlan "Ops"\n')).toMatchObject([
    { passed: false, level: 'info', loc: { startLine: 0 } },
  ]);
  expect(mgmt('management-vlan 21\n' + vlans)).toMatchObject([{ passed: true }]);
  expect(mgmt(vlans + 'management-vlan 20\nno management-vlan 20\n')).toEqual([]);
  expect(mgmt(vlans + 'management-vlan 22\n')).toEqual([]);
});

test('custom ARM profiles need an explicit radio reference, in either order', () => {
  const profiles = 'rf arm-profile "East Hall"\n!\nrf arm-profile "East"\n!\n';
  for (const band of ['a', 'g', 'a-secondary', '-6ghz']) {
    const radio = `rf dot11${band}-radio-profile "Office"\n   arm-profile "East Hall"\n!\n`;
    for (const text of [profiles + radio, radio + profiles]) {
      expect(arm(text).map((r) => r.passed)).toEqual([true, false]);
    }
  }
  expect(arm('rf arm-profile "Default-a"\n!\nrf arm-profile default-g\n!\nrf arm-profile default\n!\n')).toEqual([]);
  expect(arm(profiles + 'ap-group "Other"\n   arm-profile "East"\n!\n').map((r) => r.passed)).toEqual([false, false]);
});

test('reopened VLANs retain their name and address until explicitly changed', () => {
  const initial = 'vlan 20\n   name "Ops"\n   exit\nmanagement-vlan Ops\n';
  const addressed = initial + 'vlan 20\n   ip address dhcp-bootp\n   exit\n';
  expect(mgmt(addressed)).toMatchObject([{ passed: true }]);
  expect(mgmt(addressed + 'vlan 20\n   tagged 1\n   exit\n')).toMatchObject([{ passed: true }]);
  expect(mgmt(addressed + 'vlan 20\n   no ip address\n   exit\n')).toMatchObject([{ passed: false }]);
  expect(mgmt(addressed + 'vlan 20\n   name "Other"\n   exit\n')).toEqual([]);
  expect(mgmt('management-vlan 20\nvlan 20\n   ip address dhcp-bootp\n   exit\nvlan 20\n   no ip address\n   exit\n'))
    .toMatchObject([{ passed: false }]);
});

test('deleting a VLAN clears its name, address and original location before the ID is reused', () => {
  const original = 'vlan 20\n   name "Ops"\n   ip address dhcp-bootp\n   exit\n';
  const removed = original + 'NO  VLAN 20\n';
  expect(mgmt(removed + 'management-vlan 20\n')).toEqual([]);
  const recreated = removed + 'vlan 20\n   tagged 1\n   exit\n';
  expect(mgmt(recreated + 'management-vlan Ops\n')).toEqual([]);
  expect(mgmt(recreated + 'management-vlan 20\n')).toMatchObject([
    { passed: false, level: 'info', loc: { startLine: 5 } },
  ]);
  expect(mgmt(recreated + 'vlan 20\n   name "New"\n   ip address dhcp-bootp\n   exit\nmanagement-vlan New\n'))
    .toMatchObject([{ passed: true, loc: { startLine: 5 } }]);
  for (const other of ['no vlan 21', 'no vlan 200', 'no vlan 20 tagged 1', 'no vlan 20-21', '   no vlan 20']) {
    expect(mgmt(original + other + '\nmanagement-vlan Ops\n')).toMatchObject([{ passed: true, loc: { startLine: 0 } }]);
  }
});

test('reopened radios replace or clear only their own ARM assignment', () => {
  const initial = 'rf arm-profile East\n!\nrf arm-profile West\n!\nrf dot11a-radio-profile R\n   arm-profile East\n!\n';
  const cleared = 'rf dot11a-radio-profile R\n   no arm-profile\n!\n';
  const states = (text: string) => arm(text).map((r) => r.passed);
  expect(states(initial + cleared)).toEqual([false, false]);
  expect(states(initial + 'rf dot11a-radio-profile R\n   arm-profile West\n!\n')).toEqual([false, true]);
  expect(states(initial + 'rf dot11a-radio-profile R\n   channel 36\n!\n')).toEqual([true, false]);
  expect(states(initial + 'rf dot11g-radio-profile R\n   arm-profile East\n!\n' + cleared)).toEqual([true, false]);
  expect(states(initial + 'rf dot11a-radio-profile r\n   arm-profile East\n!\n' + cleared)).toEqual([true, false]);
});

test('reopened ARM profiles give one result at the first declaration of each exact name', () => {
  const profiles = 'rf arm-profile East\n   assignment single-band\n!\nrf arm-profile "East"\n   client-aware\n!\n';
  expect(arm(profiles)).toMatchObject([{ passed: false, loc: { startLine: 0 } }]);
  const radio = 'rf dot11a-radio-profile R\n   arm-profile East\n!\n';
  expect(arm(profiles + radio)).toMatchObject([{ passed: true, loc: { startLine: 0 } }]);
  expect(arm(profiles + 'rf arm-profile east\n!\n' + radio)).toMatchObject([
    { passed: true, loc: { startLine: 0 } },
    { passed: false, loc: { startLine: 6 } },
  ]);
});

const radioProfiles = 'rf arm-profile "East Hall"\n!\nrf arm-profile West\n!\n';
const eastRadio = 'rf dot11a-radio-profile Office\narm-profile "East Hall"\n!\n';
const references = (radios: string) => arm(radioProfiles + radios).map((r) => r.passed);

test.each(['a-secondary', '-6GHz'])('flat dot11%s assignments belong to their own radio across repeated blocks', (band) => {
  const radio = 'rf dot11' + band + '-radio-profile "Office"\n';
  const westRadio = radio + 'arm-profile West\n!\n';
  expect(references(westRadio)).toEqual([false, true]);
  expect(references(eastRadio + westRadio)).toEqual([true, true]);
  expect(references(eastRadio + westRadio + radio + 'no arm-profile\n!\n')).toEqual([true, false]);
  expect(references(westRadio + radio + 'arm-profile "East Hall"\n!\n')).toEqual([true, false]);
  const channel = band === 'a-secondary' ? 36 : 5;
  expect(references(radio + `channel ${channel}\narm-profile West\n!\n`)).toEqual([false, true]);
  expect(references('rf arm-profile Other\n   client-aware\n!\n' + westRadio)).toEqual([false, true, false]);
});

test('flat 6 GHz options before the ARM assignment keep the radio in scope', () => {
  const radio = 'rf dot11-6ghz-radio-profile "Lab 6"\n6ghz-dot11k-enable\n6ghz-rrm-ie-profile "Lab RRM"\n';
  expect(references(radio + 'arm-profile West\n!\n')).toEqual([false, true]);
});

test('flat radio assignments stop at separators, other commands and unsupported profile headers', () => {
  for (const boundary of [
    '!', 'exit', 'ap-group Office', 'rf optimization-profile Q', 'rf dot11-60ghz-radio-profile Q',
    'rf dot11b-radio-profile Q', 'rf dot11-6ghz-radio-profile-extra Q', 'rf dot11-6ghz-radio-profile Q extra',
    'rf dot11-6ghz-radio-profile "unclosed', 'hostname controller',
  ]) {
    const prefix = eastRadio.slice(0, -2) + boundary + '\n';
    expect([boundary, references(prefix + 'arm-profile West\n!\n')]).toEqual([boundary, [true, false]]);
    expect([boundary, references(prefix + 'no arm-profile\n!\n')]).toEqual([boundary, [true, false]]);
  }
  expect(references(eastRadio + 'arm-profile West\n!\n')).toEqual([true, false]);
  expect(references('banner motd #\nrf dot11-6ghz-radio-profile Q\narm-profile West\n#\n')).toEqual([false, false]);
});

test('incomplete or near-miss ARM settings cannot replace an explicit radio assignment', () => {
  for (const invalid of ['no arm-profile-extra', 'no arm-profile West extra', 'arm-profile West extra', 'arm-profile "West']) {
    expect(references(eastRadio.slice(0, -2) + invalid + '\n!\n')).toEqual([true, false]);
  }
});

test('blank lines inside an indented radio keep its assignments, while a visible separator ends it', () => {
  const fromSource = (text: string) => {
    const roots = parseExample('arubawlc', text);
    const doc = ConfigDocument.from({ roots, text, vendor: getVendor('aruba-wlc') });
    return new RuleEngine().run(doc, [WlcArmProfile]).map((r) => r.passed);
  };
  for (const band of ['a', 'g', 'a-secondary', '-6ghz']) {
    const header = 'rf arm-profile East\n!\nrf dot11' + band + '-radio-profile R\n';
    const added = header + '\n   arm-profile East\n!\n';
    const removed = header + '   arm-profile East\n   \n   no arm-profile\n!\n';
    expect(arm(added).map((r) => r.passed)).toEqual([true]);
    expect(arm(removed).map((r) => r.passed)).toEqual([false]);
    expect(fromSource(added)).toEqual([true]);
    expect(fromSource(removed)).toEqual([false]);
    expect(fromSource(header + '!\n   arm-profile East\n!\n')).toEqual([false]);
    expect(fromSource(header + '   arm-profile East\n!\n   no arm-profile\n!\n')).toEqual([true]);
    expect(fromSource(header + '\narm-profile East\n!\n')).toEqual([false]);
  }
});
