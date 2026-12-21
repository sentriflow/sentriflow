import { describe, expect, test } from 'bun:test';
import {
  ArubaAOSCXSchema,
  ArubaAOSSwitchSchema,
  ArubaWLCSchema,
  RuleEngine,
  RuleSet,
  scan,
  SchemaAwareParser,
  type IRule,
  type VendorSchema,
} from '@sentriflow/core';
import {
  AaaAccountingEnabled,
  AaaConfigured,
  AosCxLoginLockout,
  AosCxNativeVlanNotDefault,
  AosCxVsxKeepaliveVrf,
  AosSwitchVlanHasPorts,
  RadiusKeyConfigured,
} from '../src/aruba';

const CX = 'hostname core-sw-01\ninterface 1/1/1\n    no shutdown\n';
const SW = 'hostname "SW1"\nmodule 1 type j9728a\n';
const WLC = 'wlan ssid-profile "corp"\n    essid "corp"\n!\n';

const run = (rule: IRule, config: string, vendor: VendorSchema = ArubaAOSCXSchema) =>
  new RuleEngine().run(new SchemaAwareParser({ vendor }).parse(config), [rule]);
const findings = (rule: IRule, config: string, vendor?: VendorSchema) =>
  run(rule, config, vendor).filter((result) => !result.passed);

describe('Aruba management AAA', () => {
  test('AOS-CX separates a local database entry from a remote server group', () => {
    for (const method of ['local', 'group', 'group local', 'group LOCAL']) {
      const login = `${CX}aaa authentication login default ${method}\n`;
      expect(findings(AaaConfigured, login)).toHaveLength(1);
      expect(run(AaaAccountingEnabled, login)).toEqual([]);
    }

    const remote = `${CX}aaa authentication login ssh group aaa-west local\n`;
    expect(run(AaaConfigured, remote).map((result) => result.passed)).toEqual([true]);
    expect(findings(AaaAccountingEnabled, remote)).toHaveLength(1);

    const nonManagement = `${CX}aaa authentication login port-access group radius\n`;
    expect(findings(AaaConfigured, nonManagement)).toHaveLength(1);
    expect(run(AaaAccountingEnabled, nonManagement)).toEqual([]);
    expect(findings(AosCxLoginLockout, nonManagement)).toHaveLength(1);
  });

  test('AOS-CX remote management accounting requires a server group in all-mgmt', () => {
    const config = `${CX}aaa authentication login default group radius local\n`;
    for (const accounting of [
      'all-mgmt default start-stop local',
      'all-mgmt default start-stop group local',
      'port-access start-stop group radius',
      'all-mgmt port-access start-stop group radius',
    ]) {
      expect(findings(AaaAccountingEnabled, `${config}aaa accounting ${accounting}\n`)).toHaveLength(1);
    }
    expect(run(AaaAccountingEnabled, `${config}aaa accounting all-mgmt default start-stop group radius local\n`)
      .map((result) => result.passed)).toEqual([true]);
  });

  test('AOS-Switch recognizes management methods and rejects unrelated AAA forms', () => {
    const w = ArubaAOSSwitchSchema;
    for (const auth of [
      'login default group tacacs',
      'port-access eap-radius',
      'ssh login local',
      'ssh enable local',
      'web login tacacs local',
      'ssh client certificate radius',
    ]) {
      const config = `${SW}aaa authentication ${auth}\n`;
      expect(findings(AaaConfigured, config, w)).toHaveLength(1);
      expect(run(AaaAccountingEnabled, config, w)).toEqual([]);
    }

    const config = `${SW}aaa authentication rest enable radius server-group corp local\n`;
    expect(run(AaaConfigured, config, w).map((result) => result.passed)).toEqual([true]);
    expect(findings(AaaAccountingEnabled, `${config}aaa accounting network start-stop radius\n`, w)).toHaveLength(1);
    expect(findings(AaaAccountingEnabled, `${config}aaa accounting exec session-id radius\n`, w)).toHaveLength(1);
    expect(run(AaaAccountingEnabled, `${config}aaa accounting exec start-stop syslog\n`, w)
      .map((result) => result.passed)).toEqual([true]);
    expect(findings(AaaConfigured, `${CX}aaa authentication ssh login tacacs local\n`)).toHaveLength(1);
  });

  test('ArubaOS requires enabled management authentication and an external group', () => {
    const profile = `${WLC}aaa authentication mgmt\n`;
    for (const body of [
      '    server-group "corp"\n',
      '    enable\n    server-group "Internal"\n',
      '    enable\n    server-group\n',
      '    enable\n    server-group " "\n',
      '    enable\n    server-group "unclosed\n',
      '    enable\n    server-group "corp"\n    no enable\n',
    ]) {
      expect(findings(AaaConfigured, profile + body, ArubaWLCSchema)).toHaveLength(1);
    }
    const enabled = `${profile}    server-group "corp"\n    enable\n`;
    expect(run(AaaConfigured, enabled, ArubaWLCSchema).map((result) => result.passed)).toEqual([true]);
    expect(run(AaaAccountingEnabled, enabled, ArubaWLCSchema)).toEqual([]);
  });
});

describe('ARU-MGMT-004 local login lockout', () => {
  test('remote login makes the local limit inapplicable, including with local fallback', () => {
    const remote = `${CX}aaa authentication login ssh group tacacs local\n`;
    expect(run(AosCxLoginLockout, remote)).toEqual([]);
    const limit = 'aaa authentication limit-login-attempts 3 lockout-time 300';
    expect(findings(AosCxLoginLockout, `${remote}${limit}\n`).map((result) => result.nodeId)).toEqual([limit]);
  });

  test('local login still requires a valid threshold of 1 through 5', () => {
    const local = `${CX}aaa authentication login default group local\n`;
    expect(findings(AosCxLoginLockout, local).map((result) => result.absent)).toEqual([true]);
    for (const attempts of ['0', '6', '3x']) {
      expect(findings(AosCxLoginLockout, `${local}aaa authentication limit-login-attempts ${attempts} lockout-time 300\n`))
        .toHaveLength(1);
    }
    expect(run(AosCxLoginLockout, `${local}aaa authentication limit-login-attempts 1 lockout-time 300\n`)
      .map((result) => result.passed)).toEqual([true]);
  });
});

describe('ARU-RAD-001 AOS-CX RadSec', () => {
  test('requires a key for a plain RADIUS host even alongside RadSec', () => {
    const radsec = 'radius-server host 192.0.2.30 tls vrf mgmt';
    const keyless = 'radius-server host 192.0.2.31 vrf tls';
    expect(run(RadiusKeyConfigured, 'radius-server host 192.0.2.30 tls\n').map((result) => result.passed)).toEqual([true]);
    expect(run(RadiusKeyConfigured, `${radsec}\n`).map((result) => result.passed)).toEqual([true]);
    expect(findings(RadiusKeyConfigured, `${CX}${radsec}\n${keyless}\n`).map((result) => result.nodeId)).toEqual([keyless]);
  });

  test('recognizes the AOS-CX transport option only in its command position and family', () => {
    expect(findings(RadiusKeyConfigured, 'radius-server host tls\n')).toHaveLength(1);
    const tls = 'radius-server host 192.0.2.30 tls\n';
    const rules = new RuleSet([RadiusKeyConfigured]);
    expect(scan(tls, { rules, vendor: ArubaAOSCXSchema }).results.map((result) => result.passed)).toEqual([true]);
    expect(scan(tls, { rules, vendor: ArubaAOSSwitchSchema }).results.map((result) => result.passed)).toEqual([false]);
    expect(findings(RadiusKeyConfigured, SW + tls, ArubaAOSSwitchSchema)).toHaveLength(1);
  });
});

describe('Aruba switching and VSX', () => {
  test('AOS-CX defaults unconfigured trunk native VLAN to 1', () => {
    const config = `interface 1/1/49
    no routing
    vlan trunk allowed 1,10
interface 1/1/50
    no routing
    vlan trunk native 1 tag
interface lag 256 multi-chassis
    vlan trunk allowed all
interface lag 21
    vlan trunk native 99
interface 1/1/51
    vlan access 10
interface 1/1/52
    routing
interface 1/1/53
    vlan trunk allowed-extra 10
interface 1/1/54
    vlan trunk native 1extra
`;
    expect(findings(AosCxNativeVlanNotDefault, config).map((result) => result.nodeId))
      .toEqual(['interface 1/1/49', 'interface 1/1/50', 'interface lag 256 multi-chassis']);
  });

  test('AOS-Switch recognizes valid VLAN member lists and ignores incomplete identifiers', () => {
    const config = `${SW}vlan 1
   exit
vlan 20
   untagged B21-B24
   exit
vlan 21
   tagged none
   tagged 1/A1-1/A4, Trk3-Trk6
   exit
vlan 22
   tagged 4trailing, B21-, 1/short, Trk
   no untagged 24
   exit
vlan 23 tagged 2/7
vlan 24
   untagged 4-1
   exit
vlan 25
   untagged 1-4,24
   exit
`;
    expect(findings(AosSwitchVlanHasPorts, config, ArubaAOSSwitchSchema).map((result) => result.nodeId))
      .toEqual(['vlan 22', 'vlan 24']);
  });

  test('VSX accepts the implicit default VRF and explicit VRFs', () => {
    const config = 'vsx\n    role primary\n    inter-switch-link lag 256\n';
    for (const vrf of ['', ' vrf default', ' vrf mgmt', ' vrf keepalive']) {
      expect(run(AosCxVsxKeepaliveVrf, `${config}    keepalive peer 192.0.2.2 source 192.0.2.1${vrf}\n`)
        .map((result) => result.passed)).toEqual([true]);
    }
    expect(findings(AosCxVsxKeepaliveVrf, `${config}    keepalive hello-interval 1\n`)
      .map((result) => result.nodeId)).toEqual(['vsx']);
    expect(findings(AosCxVsxKeepaliveVrf, `${config}    keepalive peer 192.0.2.2\n`)).toHaveLength(1);
  });
});
