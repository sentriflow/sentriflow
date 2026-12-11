// packages/rules-default/test/aosswitch-flat-text.test.ts
//
// In flattened AOS-Switch text a global statement such as `ip ssh` used to
// take the unindented lines after it as its body, and a `vlan` or
// `interface` without an indented body took the global statements after it,
// so rules reading top-level statements did not see `no ip ssh` or
// `no web-management` there. They read them now.

import { describe, expect, test } from 'bun:test';
import { RuleEngine } from '@sentriflow/core';
import { parseExample, runExample } from '../examples';
import { getRulesByArubaVendor } from '../src/aruba';
import { AosSwitchSshEnabled, HttpDisabled } from '../src/aruba/aosswitch-rules';

const REPRO = 'hostname "SW1"\nip ssh\nmodule 1 type j9728a\nno ip ssh\nno web-management\n';

// Device output whose tree changed (see the core test of the same name).
const DEVICE_OPTIONS = `; J9850A Configuration Editor; Created on release #KB.16.11.0001
hostname "SW1"
module 1 type j9728a
ip ssh
ip ssh filetransfer
ip ssh timeout 60
dhcp-snooping
dhcp-snooping authorized-server 192.0.2.5
dhcp-snooping vlan 1 10
dhcp-snooping trust 24
vlan 1
   name "DEFAULT_VLAN"
   untagged 1-24
   ip address dhcp-bootp
   exit
no web-management
`;

const DEVICE_WRAPPED_HASH = `hostname "SW1"
module 1 type j9728a
include-credentials
password manager user-name "manager" sha1
 "0000000000000000000000000000000000000000"
password minimum-length 8
time timezone -480
aaa authentication local-user "backup" group "backup" password sha1
 "0000000000000000000000000000000000000000"
aaa authorization commands local
no tftp server
no telnet-server
vlan 1
   name "DEFAULT_VLAN"
   untagged 1-24
   exit
no ip ssh
`;

const DEVICE_STACKED = `
; hpStack_WC Configuration Editor; Created on release #WC.16.06.0000x
; Ver #13:03.f8.1c.9b.3f.bf.bb.ef.7c.59.fc.6b.fb.9f.fc.ff.ff.37.ef:49

stacking
   member 1 type "JL320A" mac-address 00005e-005300
   member 1 flexible-module A type JL081A
   exit
hostname "switch"
fault-finder multicast-storm sensitivity high action warn-and-disable
fault-finder multicast-storm 1/1 action warn-and-disable 100 percent 20
fault-finder multicast-storm 1/2 action warn-and-disable 100 percent 20
fault-finder multicast-storm 1/3 action warn-and-disable 100 percent 20
fault-finder multicast-storm 1/4 action warn-and-disable 100 percent 20
fault-finder multicast-storm 1/5 action warn-and-disable 100 percent 20
fault-finder multicast-storm 1/7 action warn-and-disable 10 pps 100
fault-finder multicast-storm 1/8 action warn-and-disable 10 percent 20
fault-finder multicast-storm 1/9 action warn-and-disable 10 percent 20
snmp-server community "public" unrestricted
oobm
   ip address dhcp-bootp
   member 1
      ip address dhcp-bootp
      exit

`;

/** Every AOS-Switch rule result, as `id outcome line` (0-based), sorted. */
const allResults = (text: string): string[] =>
  new RuleEngine()
    .run(parseExample('aosswitch', text), getRulesByArubaVendor('aruba-aosswitch'))
    .map((r) => `${r.ruleId} ${r.passed ? 'pass' : r.level} ${r.loc?.startLine ?? -1}`)
    .sort();

const MIXED =
  'interface 1\n   name "uplink"\n   exit\n' +
  'vlan 1\n   name "DEFAULT_VLAN"\n   untagged 1-24\n   exit\n' +
  'interface 2\nno ip ssh\nno web-management\n';

describe('AOS-Switch flat text: rules read top-level statements', () => {
  test('AOSSW-SEC-003 fails on the reported example at the no ip ssh line', () => {
    const results = runExample(AosSwitchSshEnabled, 'aosswitch', REPRO);
    const failed = results.filter((r) => !r.passed);
    expect(failed).toHaveLength(1);
    expect(failed[0]?.level).toBe('error');
    expect(failed[0]?.loc?.startLine).toBe(3);
  });

  test('ARU-HTTP-001 passes on the reported example', () => {
    const results = runExample(HttpDisabled, 'aosswitch', REPRO);
    expect(results.some((r) => r.passed)).toBe(true);
    expect(results.filter((r) => !r.passed)).toEqual([]);
  });

  test('AOSSW-SEC-003 fails at no ip ssh after a body-less interface', () => {
    const failed = runExample(AosSwitchSshEnabled, 'aosswitch', MIXED).filter((r) => !r.passed);
    expect(failed).toHaveLength(1);
    expect(failed[0]?.level).toBe('error');
    expect(failed[0]?.loc?.startLine).toBe(8);
  });

  test('ARU-HTTP-001 passes on no web-management after a body-less interface', () => {
    const results = runExample(HttpDisabled, 'aosswitch', MIXED);
    expect(results.some((r) => r.passed)).toBe(true);
    expect(results.filter((r) => !r.passed)).toEqual([]);
  });
});

describe('AOS-Switch device output: rule results after the fix', () => {
  test('options after a bare ip ssh or dhcp-snooping preserve the VLAN address', () => {
    expect(allResults(DEVICE_OPTIONS)).toEqual([
      'AOSSW-L2-001 pass 10',
      'AOSSW-L2-002 pass 10',
      'AOSSW-MGMT-001 pass 10',
      'AOSSW-MGMT-002 warning 1',
      'AOSSW-SEC-003 pass 1',
      'AOSSW-SEC-004 pass 1',
      'AOSSW-TIME-001 warning 1',
      'ARU-AAA-001 warning 1',
      'ARU-HTTP-001 pass 15',
      'ARU-LOG-001 warning 1',
      'ARU-SEC-003 warning 1',
      'NET-IP-001 pass 13',
    ]);
  });

  test('a wrapped hash: no telnet-server is read, so ARU-SEC-003 passes', () => {
    expect(allResults(DEVICE_WRAPPED_HASH)).toEqual([
      'AOSSW-L2-001 pass 12',
      'AOSSW-L2-002 pass 12',
      'AOSSW-MGMT-001 pass 12',
      'AOSSW-MGMT-002 warning 0',
      'AOSSW-SEC-001 pass 0',
      'AOSSW-SEC-002 warning 0',
      'AOSSW-SEC-003 error 16',
      'AOSSW-SEC-004 pass 0',
      'AOSSW-TIME-001 warning 0',
      'ARU-AAA-001 warning 0',
      'ARU-HTTP-001 warning 0',
      'ARU-LOG-001 warning 0',
      'ARU-SEC-003 pass 11',
    ]);
  });

  test('the stacked listing: the platform-gated rules now run', () => {
    expect(allResults(DEVICE_STACKED)).toEqual([
      'AOSSW-MGMT-002 warning 4',
      'AOSSW-SEC-003 pass 4',
      'AOSSW-SEC-004 pass 4',
      'AOSSW-TIME-001 warning 4',
      'ARU-AAA-001 warning 4',
      'ARU-HTTP-001 warning 4',
      'ARU-LOG-001 warning 4',
      'ARU-SEC-002 error 18',
      'ARU-SEC-003 warning 4',
      'NET-IP-001 pass 20',
      'NET-IP-001 pass 22',
    ]);
  });
});
