import { describe, expect, test } from 'bun:test';
import { CiscoNXOSSchema } from '@sentriflow/core';
import { CdpDisabledOnExternal, LldpDisabledOnExternal } from '../src/cisco/ios-rules';
import { failures } from './helpers/rule-test';

// NX-OS is inferred from NX-OS-only top-level statements, not only `feature`,
// so short configurations without `feature` read the NX-OS global state.
const wan = 'interface Ethernet1/1\n  description WAN:ISP:Circuit123\n  no switchport\n  no shutdown\n  ip address 203.0.113.1/30\n';

describe('NX-OS global-state inference without a feature line', () => {
  for (const marker of [
    'switchname leaf1',
    'copp profile strict',
    'nxapi http port 80',
    'userpassphrase min-length 12 max-length 80',
    'no password strength-check',
    'version 10.4(5) Bios:version 01.11',
  ]) {
    test(`${marker}: top-level "no cdp enable" is the NX-OS global off`, () => {
      const cfg = `hostname leaf1\n${marker}\nno cdp enable\n${wan}`;
      expect(failures(CdpDisabledOnExternal, cfg, CiscoNXOSSchema)).toHaveLength(0);
      expect(failures(CdpDisabledOnExternal, `hostname leaf1\n${marker}\n${wan}`, CiscoNXOSSchema)).toHaveLength(1);
    });
  }

  test('without feature lldp, NX-OS LLDP is off', () => {
    const cfg = `hostname leaf1\nswitchname leaf1\n${wan}`;
    expect(failures(LldpDisabledOnExternal, cfg, CiscoNXOSSchema)).toHaveLength(0);
  });

  test('explicit IOS "cdp run" still wins', () => {
    const cfg = `hostname leaf1\nswitchname leaf1\ncdp run\n${wan}`;
    expect(failures(CdpDisabledOnExternal, cfg, CiscoNXOSSchema)).toHaveLength(1);
  });
});

describe('NX-OS global state in unindented text', () => {
  test('a global "no cdp enable" after a feature line is the NX-OS global off', () => {
    const flatWan = 'interface Ethernet1/1\ndescription WAN:ISP:Circuit123\nno switchport\nno shutdown\nip address 203.0.113.1/30\n';
    expect(failures(CdpDisabledOnExternal, `hostname leaf1\nfeature lldp\nno cdp enable\n${flatWan}`, CiscoNXOSSchema)).toHaveLength(0);
    expect(failures(CdpDisabledOnExternal, `feature lldp\nno cdp enable\n${flatWan}`, CiscoNXOSSchema)).toHaveLength(0);
    expect(failures(CdpDisabledOnExternal, `hostname leaf1\nfeature lldp\n${flatWan}`, CiscoNXOSSchema)).toHaveLength(1);
  });

  test('a global "no cdp enable" after a role policy sub-mode is the NX-OS global off', () => {
    const flatWan = 'interface Ethernet1/1\ndescription WAN:ISP:Circuit123\nno switchport\nno shutdown\nip address 203.0.113.1/30\n';
    for (const [mode, permit] of [
      ['interface policy deny', 'permit interface Ethernet1/1'],
      ['vlan policy deny', 'permit vlan 10'],
      ['vrf policy deny', 'permit vrf blue'],
    ]) {
      const role = `hostname h\nfeature lldp\nrole name R\nrule 1 permit read\n${mode}\n${permit}\n`;
      expect(failures(CdpDisabledOnExternal, `${role}no cdp enable\n${flatWan}`, CiscoNXOSSchema)).toHaveLength(0);
      expect(failures(CdpDisabledOnExternal, `${role}${flatWan}`, CiscoNXOSSchema)).toHaveLength(1);
    }
  });
});
