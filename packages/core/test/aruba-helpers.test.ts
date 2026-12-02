// Aruba AOS-CX helpers used by the rules ported from the former commercial set
// (decision 0001 S3b).

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { ArubaAOSCXSchema } from '../src/parser/vendors';
import { hasAosCxStormControl } from '../src/helpers/aruba';

const iface = (body: string) => {
    const node = new SchemaAwareParser({ vendor: ArubaAOSCXSchema }).parse(`interface 1/1/1\n${body}`)[0];
    if (!node) throw new Error('no interface parsed');
    return node;
};

describe('hasAosCxStormControl', () => {
    test('reads the AOS-CX rate-limit commands', () => {
        expect(hasAosCxStormControl(iface('    rate-limit broadcast 1000 kbps\n'))).toBe(true);
        expect(hasAosCxStormControl(iface('    rate-limit multicast 5 percent\n'))).toBe(true);
        expect(hasAosCxStormControl(iface('    rate-limit unknown-unicast 100 pps\n'))).toBe(true);
    });

    test('is false without a flood limit', () => {
        expect(hasAosCxStormControl(iface('    no shutdown\n    vlan access 10\n'))).toBe(false);
    });
});
