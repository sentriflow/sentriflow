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

    test('no marker gives no platform', () => {
        expect(platformOf('aosswitch', 'hostname x\n')).toBeUndefined();
    });
});
