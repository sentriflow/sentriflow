import { describe, expect, test } from 'bun:test';
import { ArubaWLCSchema, RuleEngine, SchemaAwareParser } from '@sentriflow/core';
import type { IRule } from '@sentriflow/core';
import { WlcRadioArmProfile, WlcVapAaaProfile, WlcVapSsidProfile, WlcVapVlan } from '../src/aruba';

const run = (rule: IRule, config: string) => {
  const parser = new SchemaAwareParser({ vendor: ArubaWLCSchema });
  return new RuleEngine().run(parser.parse(config), [rule]).filter((result) => result.ruleId === rule.id);
};

const vap = (settings: string[] = []) => ['wlan virtual-ap "lab"', ...settings.map((setting) => `   ${setting}`), '!', ''].join('\n');

describe('ArubaOS virtual AP assignments', () => {
  for (const [command, rule] of [['aaa-profile', WlcVapAaaProfile], ['ssid-profile', WlcVapSsidProfile]] as const) {
    test(`${command} uses the built-in default for omission or reset`, () => {
      for (const settings of [[], [`${command} "Custom"`, `no ${command}`], [`${command}-other "Custom"`]]) {
        expect(run(rule, vap(settings))).toEqual([expect.objectContaining({ passed: true, message: expect.stringContaining('"default" (implicit)') })]);
      }
    });

    test(`${command} reads a named binding without requiring a local profile definition`, () => {
      for (const name of ['default', 'Inherited', '"Office  Primary"']) {
        expect(run(rule, vap([`${command.toUpperCase()} ${name}`]))).toEqual([
          expect.objectContaining({ passed: true, message: expect.stringContaining(`"${name.replaceAll('"', '')}"`) }),
        ]);
      }
    });

    test(`${command} reports malformed assignments at the exact setting`, () => {
      for (const setting of [command, `${command} ""`, `${command} "Unclosed`, `${command} two names`]) {
        expect(run(rule, vap([`${command} default`, setting]))).toEqual([
          expect.objectContaining({ passed: false, level: 'error', nodeId: setting }),
        ]);
      }
    });
  }

  test('VLAN mobility alone leaves the default VLAN assignment', () => {
    for (const settings of [[], ['vlan-mobility'], ['vlan 20', 'no vlan', 'vlan-mobility']]) {
      expect(run(WlcVapVlan, vap(settings))).toEqual([
        expect.objectContaining({ passed: true, message: expect.stringContaining('default VLAN 1') }),
      ]);
    }
  });

  test('An explicit VLAN accepts IDs or names including homogeneous lists', () => {
    for (const value of ['1', '20,4094', 'Guest-VLAN', 'Guest-VLAN,Staff-VLAN']) {
      expect(run(WlcVapVlan, vap([`vlan ${value}`, 'vlan-mobility']))).toEqual([
        expect.objectContaining({ passed: true, message: expect.stringContaining(`"${value}"`) }),
      ]);
    }
  });

  test('an adjacent flat VLAN is ambiguous unless a profile boundary separates it', () => {
    const flat = 'wlan virtual-ap "lab"\naaa-profile "corp"\nssid-profile "staff"\n';
    for (const setting of ['vlan 20', 'vlan 4095']) {
      expect(run(WlcVapVlan, flat + setting + '\n!\n')).toEqual([
        expect.objectContaining({ passed: false, level: 'info', nodeId: setting, message: expect.stringContaining('unindented') }),
      ]);
    }
    expect(run(WlcVapVlan, flat + '!\nvlan 20\n')).toEqual([
      expect.objectContaining({ passed: true, message: expect.stringContaining('default VLAN 1') }),
    ]);
    expect(run(WlcVapVlan, 'wlan virtual-ap "lab"\n   ssid-profile "staff"\nvlan 20\n')[0]?.passed).toBe(true);
  });

  test('VLAN mobility cannot cover a malformed explicit VLAN list', () => {
    for (const setting of ['vlan', 'vlan ""', 'vlan 0', 'vlan 4095', 'vlan 20,Guest', 'vlan 20,,30']) {
      expect(run(WlcVapVlan, vap([setting, 'vlan-mobility']))).toEqual([
        expect.objectContaining({ passed: false, level: 'warning', nodeId: setting }),
      ]);
    }
  });
});

describe('ArubaOS ARM assignments', () => {
  test('2.4 and 5 GHz profiles can use their documented defaults', () => {
    const config = `rf dot11a-radio-profile "5GHz"
   beacon-period 100
!
rf dot11g-radio-profile "2.4GHz"
   arm-profile "Old"
   no arm-profile
!
rf dot11a-secondary-radio-profile "Secondary"
!
`;
    const results = run(WlcRadioArmProfile, config);
    expect(results).toHaveLength(3);
    expect(results.every((result) => result.passed && result.message.includes('documented default'))).toBe(true);
  });

  test('60 GHz and unrelated dot11 commands are outside ARM assignment scope', () => {
    const config = `rf dot11-60GHz-radio-profile "Sixty"
   channel 2
!
rf dot11-unrelated "contains-radio-profile"
!
`;
    expect(run(WlcRadioArmProfile, config)).toEqual([]);
  });

  test('6 GHz omissions and invalid values remain distinguishable', () => {
    const config = `rf dot11-6ghz-radio-profile "Omitted"
   arm-profile-other "Ignored"
!
rf dot11-6ghz-radio-profile "Reset"
   arm-profile "Old"
   no arm-profile
!
rf dot11-6ghz-radio-profile "Malformed"
   arm-profile ""
!
`;
    expect(run(WlcRadioArmProfile, config)).toEqual([
      expect.objectContaining({ passed: false, level: 'info', nodeId: 'rf dot11-6ghz-radio-profile "Omitted"', message: expect.stringContaining('Verify the effective') }),
      expect.objectContaining({ passed: false, level: 'info', nodeId: 'rf dot11-6ghz-radio-profile "Reset"', message: expect.stringContaining('Verify the effective') }),
      expect.objectContaining({ passed: false, level: 'info', nodeId: 'arm-profile ""', message: expect.stringContaining('must name one ARM profile') }),
    ]);
  });

  test('Flat 6 GHz assignments stay within their own radio profile', () => {
    const config = `rf dot11a-radio-profile "Legacy"
beacon-period 100
rf dot11-6ghz-radio-profile "Modern"
beacon-period 100
arm-profile "New ARM"
!
rf dot11-6ghz-radio-profile "Empty"
!
arm-profile "Outside"
`;
    expect(run(WlcRadioArmProfile, config)).toEqual([
      expect.objectContaining({ passed: true, nodeId: 'rf dot11a-radio-profile "Legacy"', message: expect.stringContaining('documented default') }),
      expect.objectContaining({ passed: true, nodeId: 'rf dot11-6ghz-radio-profile "Modern"', message: expect.stringContaining('"New ARM"') }),
      expect.objectContaining({ passed: false, nodeId: 'rf dot11-6ghz-radio-profile "Empty"', message: expect.stringContaining('Verify the effective') }),
    ]);
  });
});
