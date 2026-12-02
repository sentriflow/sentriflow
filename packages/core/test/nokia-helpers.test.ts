// Nokia SR OS helpers against classic CLI and MD-CLI configurations.

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { NokiaSROSSchema } from '../src/parser/vendors';
import type { ConfigNode } from '../src/types/ConfigNode';
import { getIpAddress, hasIpAddress } from '../src/helpers/nokia';

const parse = (config: string): ConfigNode[] => new SchemaAwareParser({ vendor: NokiaSROSSchema }).parse(config);

/** The first node, depth first, whose id starts with `prefix`. */
const findNode = (nodes: ConfigNode[], prefix: string): ConfigNode | undefined => {
    for (const node of nodes) {
        if (node.id.startsWith(prefix)) return node;
        const found = findNode(node.children, prefix);
        if (found) return found;
    }
    return undefined;
};

const find = (nodes: ConfigNode[], prefix: string): ConfigNode => {
    const node = findNode(nodes, prefix);
    if (!node) throw new Error(`no ${prefix} node`);
    return node;
};

describe('Nokia interface addresses', () => {
    test('classic CLI: address directly under the interface', () => {
        const ifc = find(parse('configure\n    router Base\n        interface "to-P1"\n            address 10.0.0.1/31\n        exit\n    exit\nexit\n'), 'interface');
        expect(hasIpAddress(ifc)).toBe(true);
        expect(getIpAddress(ifc)).toBe('10.0.0.1/31');
    });

    test('classic CLI: ipv6 address', () => {
        const ifc = find(parse('configure\n    router Base\n        interface "to-P1"\n            ipv6\n                address 2001:db8::1/64\n            exit\n        exit\n    exit\nexit\n'), 'interface');
        expect(hasIpAddress(ifc)).toBe(true);
        expect(getIpAddress(ifc)).toBe('2001:db8::1/64');
    });

    test('MD-CLI: ipv4 primary address and prefix-length', () => {
        const ifc = find(parse('configure {\n    router "Base" {\n        interface "to-P1" {\n            ipv4 {\n                primary {\n                    address 10.0.0.1\n                    prefix-length 31\n                }\n            }\n        }\n    }\n}\n'), 'interface');
        expect(hasIpAddress(ifc)).toBe(true);
        expect(getIpAddress(ifc)).toBe('10.0.0.1/31');
    });

    test('MD-CLI: ipv6 address with its prefix-length', () => {
        const ifc = find(parse('configure {\n    router "Base" {\n        interface "to-P1" {\n            ipv6 {\n                address 2001:db8::1 {\n                    prefix-length 64\n                }\n            }\n        }\n    }\n}\n'), 'interface');
        expect(hasIpAddress(ifc)).toBe(true);
        expect(getIpAddress(ifc)).toBe('2001:db8::1/64');
    });

    test('no address: neither form', () => {
        const ifc = find(parse('configure {\n    router "Base" {\n        interface "to-P1" {\n            port 1/1/1\n            ipv4 {\n                icmp { }\n            }\n        }\n    }\n}\n'), 'interface');
        expect(hasIpAddress(ifc)).toBe(false);
        expect(getIpAddress(ifc)).toBeUndefined();
    });
});
