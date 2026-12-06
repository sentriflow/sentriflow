// packages/rules-default/test/aruba-platform.test.ts
// The Aruba platform is the one with the most markers among the top-level
// statements; on a tie, the platform of the first marker.

import { describe, expect, test } from 'bun:test';
import type { Context } from '@sentriflow/core';
import { indexOf } from '../src/aruba/ported-shared';
import { allRules } from '../src/index';
import { parseExample, runExample, type ExampleVendor } from '../examples';

const platformOf = (vendor: ExampleVendor, text: string) => {
    const ast = parseExample(vendor, text);
    return indexOf({ getAst: () => ast } as Context)?.platform;
};

const ruleOf = (id: string) => {
    const rule = allRules.find((r) => r.id === id);
    if (!rule) throw new Error(`missing rule ${id}`);
    return rule;
};

describe('Aruba platform recognition', () => {
    test('AOS-Switch markers outnumber one AOS-CX-looking line', () => {
        const config =
            'hostname "SW1"\nssh server vrf mgmt\nmodule 1 type j9728a\nno telnet-server\nno web-management\nno ip ssh\n';
        expect(platformOf('aosswitch', config)).toBe('aosswitch');
        const results = runExample(ruleOf('AOSSW-SEC-003'), 'aosswitch', config);
        expect(results.map((r) => ({ passed: r.passed, level: r.level, line: r.loc?.startLine }))).toEqual([
            { passed: false, level: 'error', line: 5 },
        ]);
    });

    test('an AOS-CX file with one AOS-Switch-looking line stays AOS-CX', () => {
        const config =
            'hostname core1\ninterface mgmt\n    no shutdown\n    ip dhcp\nssh server vrf mgmt\nhttps-server vrf mgmt\ninterface 1/1/1\n    no shutdown\nno telnet-server\n';
        expect(platformOf('aoscx', config)).toBe('aoscx');
    });

    test('a tie keeps the first marker', () => {
        expect(platformOf('aosswitch', 'ssh server vrf mgmt\nmodule 1 type j9728a\n')).toBe('aoscx');
        expect(platformOf('aosswitch', 'module 1 type j9728a\nssh server vrf mgmt\n')).toBe('aosswitch');
    });

    test('a tie between three platforms goes to the tied platform whose first marker comes first', () => {
        // One AOS-CX marker first, then two AOS-Switch and two WLC markers.
        expect(
            platformOf(
                'aosswitch',
                'ssh server vrf mgmt\nmodule 1 type j9728a\nwlan ssid-profile "corp"\nno telnet-server\nap-group "default"\n'
            )
        ).toBe('aosswitch');
        expect(
            platformOf(
                'aosswitch',
                'ssh server vrf mgmt\nwlan ssid-profile "corp"\nmodule 1 type j9728a\nno telnet-server\nap-group "default"\n'
            )
        ).toBe('wlc');
    });

    test('a first marker outnumbered by two lines of another platform loses', () => {
        // The count decides, not the order: two AOS-CX lines outweigh one AOS-Switch marker before them.
        expect(platformOf('aosswitch', 'module 1 type j9728a\nssh server vrf mgmt\nhttps-server vrf mgmt\n')).toBe('aoscx');
    });

    test('each AOS-Switch vlan with member ports counts as one marker', () => {
        const vlans =
            'vlan 10\n   untagged 1-4\n   exit\nvlan 20\n   tagged 1-4\n   exit\nvlan 30\n   no untagged 5\n   exit\n';
        expect(platformOf('aosswitch', `ssh server vrf mgmt\nhttps-server vrf mgmt\n${vlans}`)).toBe('aosswitch');
        // Member lines are not counted one by one: one vlan with three members is one marker.
        expect(
            platformOf(
                'aosswitch',
                'ssh server vrf mgmt\nhttps-server vrf mgmt\nvlan 10\n   untagged 1\n   tagged 2\n   untagged 3\n   exit\n'
            )
        ).toBe('aoscx');
    });

    test('an ArubaOS controller with interface mgmt is recognised from its WLC markers', () => {
        const mgmt = 'interface mgmt\n    ip address 192.0.2.10 255.255.255.0\n!\n';
        expect(
            platformOf('arubawlc', `${mgmt}wlan ssid-profile "corp"\n    essid "corp"\n!\nap-group "default"\n    virtual-ap "corp"\n!\n`)
        ).toBe('wlc');
        // One WLC marker against interface mgmt is a tie, which the first marker decides.
        expect(platformOf('arubawlc', `${mgmt}wlan ssid-profile "corp"\n    essid "corp"\n!\n`)).toBe('aoscx');
    });

    test('no marker gives no platform', () => {
        expect(platformOf('aosswitch', 'hostname x\n')).toBeUndefined();
    });
});
