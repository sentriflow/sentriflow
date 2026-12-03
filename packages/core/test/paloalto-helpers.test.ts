// PAN-OS rule helpers read `any` inside a member list (gecko#60).

import { describe, expect, test } from 'bun:test';
import { PaloAltoPANOSSchema, SchemaAwareParser } from '../src';
import type { ConfigNode } from '../src';
import {
    getApplications,
    hasAnyApplication,
    hasAnyDestination,
    hasAnyService,
    hasAnySource,
} from '../src/helpers/paloalto/helpers';

const findById = (nodes: ConfigNode[], id: string): ConfigNode | undefined => {
    for (const node of nodes) {
        if (node.id === id) return node;
        const hit = findById(node.children ?? [], id);
        if (hit) return hit;
    }
    return undefined;
};

const ruleWith = (lines: string[]): ConfigNode => {
    const config = `rulebase {\n security {\n  rules {\n   r1 {\n${lines.join('\n')}\n   }\n  }\n }\n}`;
    const rule = findById(new SchemaAwareParser({ vendor: PaloAltoPANOSSchema }).parse(config), 'r1');
    if (!rule) throw new Error('rule r1 not found');
    return rule;
};

describe('PAN-OS helpers: member lists', () => {
    test('getApplications returns the members of a bracket list', () => {
        expect(getApplications(ruleWith(['application [ any web-browsing ];']))).toEqual(['any', 'web-browsing']);
        expect(getApplications(ruleWith(['application web-browsing;']))).toEqual(['web-browsing']);
        expect(getApplications(ruleWith(['application [ "ssl" web-browsing ];']))).toEqual(['ssl', 'web-browsing']);
    });

    test('hasAny* find any inside a list', () => {
        expect(hasAnyApplication(ruleWith(['application [ any web-browsing ];']))).toBe(true);
        expect(hasAnySource(ruleWith(['source [ any 10.0.0.0/8 ];']))).toBe(true);
        expect(hasAnySource(ruleWith(['source [ 10.0.0.0/8 192.0.2.0/24 ];']))).toBe(false);
        expect(hasAnyDestination(ruleWith(['destination [ 0.0.0.0/0 192.0.2.0/24 ];']))).toBe(true);
        expect(hasAnyService(ruleWith(['service [ application-default any ];']))).toBe(true);
        expect(hasAnyService(ruleWith(['service [ application-default ];']))).toBe(false);
    });
});
