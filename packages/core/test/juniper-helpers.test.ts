// Juniper JunOS helpers used by the rules ported from the former commercial set
// (decision 0001 S3b): brace display and set-format forms of the same statement.

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { JuniperJunOSSchema } from '../src/parser/vendors';
import type { ConfigNode } from '../src/types/ConfigNode';
import {
    bgpPeerHas,
    findStanza,
    getAuthenticationOrder,
    getBgpPeers,
    getNtpServersWithoutKey,
    hasBgpPrefixLimit,
    hasHttpWebManagement,
    hasIsisInterfaceAuth,
    hasIsisLevelHelloAuth,
    hasRpfCheck,
    isAuxPortDisabled,
    isSshV2Only,
} from '../src/helpers/juniper';

const parse = (config: string): ConfigNode[] => new SchemaAwareParser({ vendor: JuniperJunOSSchema }).parse(config);

/** Follow a path of exact node ids from the top level. */
const at = (config: string, ...ids: string[]): ConfigNode => {
    let level = parse(config);
    let node: ConfigNode | undefined;
    for (const id of ids) {
        node = level.find((n) => n.id === id);
        if (!node) throw new Error(`no node ${id}`);
        level = node.children;
    }
    if (!node) throw new Error('empty path');
    return node;
};

describe('JunOS management helpers', () => {
    test('getAuthenticationOrder reads bracket lists and single methods', () => {
        expect(getAuthenticationOrder(at('system {\n    authentication-order [ tacplus password ];\n}', 'system'))).toEqual([
            'tacplus',
            'password',
        ]);
        expect(getAuthenticationOrder(at('set system authentication-order radius', 'system'))).toEqual(['radius']);
        expect(getAuthenticationOrder(at('system {\n    host-name r1;\n}', 'system'))).toEqual([]);
    });

    test('getNtpServersWithoutKey judges each address once, in both formats', () => {
        const brace = at(
            'system {\n    ntp {\n        server 192.0.2.1 key 1 prefer;\n        server 192.0.2.2;\n    }\n}',
            'system',
            'ntp'
        );
        expect(getNtpServersWithoutKey(brace)).toEqual(['192.0.2.2']);
        const set = at(
            ['set system ntp server 192.0.2.1 key 1', 'set system ntp server 192.0.2.1 prefer'].join('\n'),
            'system',
            'ntp'
        );
        expect(getNtpServersWithoutKey(set)).toEqual([]);
    });

    test('hasHttpWebManagement does not take https for http', () => {
        const services = (body: string) => at(`system {\n    services {\n        web-management {\n${body}\n        }\n    }\n}`, 'system', 'services');
        expect(hasHttpWebManagement(services('            https {\n                system-generated-certificate;\n            }'))).toBe(false);
        expect(hasHttpWebManagement(services('            http;'))).toBe(true);
    });

    test('isAuxPortDisabled: an unconfigured auxiliary port is fine', () => {
        expect(isAuxPortDisabled(at('system {\n    host-name r1;\n}', 'system'))).toBe(true);
        expect(isAuxPortDisabled(at('set system ports auxiliary type vt100', 'system'))).toBe(false);
        expect(isAuxPortDisabled(at('set system ports auxiliary disable', 'system'))).toBe(true);
    });
});

describe('JunOS routing helpers', () => {
    test('hasIsisInterfaceAuth reads per-level hello authentication', () => {
        const isis = at(
            'set protocols isis interface ge-0/0/0.0 level 2 hello-authentication-key "$9$abc"',
            'protocols',
            'isis'
        );
        const iface = findStanza(isis, 'interface ge-0/0/0.0');
        expect(iface && hasIsisInterfaceAuth(iface)).toBe(true);
    });

    test('hasIsisLevelHelloAuth honours no-hello-authentication', () => {
        const isis = (extra: string) =>
            at(['set protocols isis level 2 authentication-key "$9$abc"', ...extra.split('\n').filter(Boolean)].join('\n'), 'protocols', 'isis');
        expect(hasIsisLevelHelloAuth(isis(''))).toBe(true);
        expect(hasIsisLevelHelloAuth(isis('set protocols isis level 2 no-hello-authentication'))).toBe(false);
    });

    test('hasRpfCheck accepts family inet6', () => {
        const unit = at('set interfaces xe-0/0/0 unit 0 family inet6 rpf-check', 'interfaces', 'xe-0/0/0', 'unit 0');
        expect(hasRpfCheck(unit)).toBe(true);
    });

    test('hasBgpPrefixLimit accepts prefix-limit and accepted-prefix-limit in both formats', () => {
        const group = (line: string) => at(`set protocols bgp group T ${line}`, 'protocols', 'bgp', 'group T');
        expect(hasBgpPrefixLimit(group('family inet unicast prefix-limit maximum 1000'))).toBe(true);
        expect(hasBgpPrefixLimit(group('family inet6 unicast accepted-prefix-limit maximum 100'))).toBe(true);
        expect(hasBgpPrefixLimit(group('family inet unicast'))).toBe(false);
    });

    test('getBgpPeers lists neighbors with their inherited levels', () => {
        const bgp = at(
            `protocols {
    bgp {
        authentication-key "$9$abc";
        group T {
            type external;
            neighbor 198.51.100.1;
        }
        group DYN {
            type internal;
            allow 10.0.0.0/24;
        }
    }
}`,
            'protocols',
            'bgp'
        );
        const peers = getBgpPeers(bgp);
        expect(peers.map((p) => [p.group, p.neighbor, p.external])).toEqual([
            ['T', '198.51.100.1', true],
            ['DYN', undefined, false],
        ]);
        expect(peers.every((p) => bgpPeerHas(p, 'authentication-key'))).toBe(true);
        expect(peers.some((p) => bgpPeerHas(p, 'import '))).toBe(false);
    });

    test('bgpPeerHas: a trailing space matches the whole word, also a set-format list merged under it', () => {
        // Two "import" set lines are merged into one "import" node holding both policy names.
        const merged = at(
            'set protocols bgp group T type external\nset protocols bgp group T import A\nset protocols bgp group T import B\nset protocols bgp group T neighbor 198.51.100.1',
            'protocols',
            'bgp'
        );
        const brace = at('protocols {\n    bgp {\n        group T {\n            type external;\n            import [ A B ];\n            neighbor 198.51.100.1;\n        }\n    }\n}', 'protocols', 'bgp');
        for (const bgp of [merged, brace]) {
            const [peer] = getBgpPeers(bgp);
            expect(peer && bgpPeerHas(peer, 'import ')).toBe(true);
            expect(peer && bgpPeerHas(peer, 'export ')).toBe(false);
        }
        // Without a trailing space the prefix still matches longer keywords.
        const chain = at('set protocols bgp group T authentication-key-chain KC', 'protocols', 'bgp');
        const [peer] = getBgpPeers(chain);
        expect(peer && bgpPeerHas(peer, 'authentication-key')).toBe(true);
        // "import " does not match an unrelated longer keyword.
        const other = at('set protocols bgp group T import-rib X', 'protocols', 'bgp');
        const [p2] = getBgpPeers(other);
        expect(p2 && bgpPeerHas(p2, 'import ')).toBe(false);
    });
});

describe('isSshV2Only (gecko#63)', () => {
    const services = (config: string) => at(config, 'system', 'services');

    test('SSH without protocol-version accepts only v2 (the default since Junos OS 11.4)', () => {
        expect(isSshV2Only(services('system {\n    services {\n        ssh;\n    }\n}'))).toBe(true);
        expect(isSshV2Only(services('system {\n    services {\n        ssh {\n            root-login deny;\n        }\n    }\n}'))).toBe(true);
        expect(isSshV2Only(services('set system services ssh root-login deny'))).toBe(true);
        expect(isSshV2Only(services('set system services ssh protocol-version v2'))).toBe(true);
    });

    test('any protocol-version that lists v1 is not v2-only, in brace and set format', () => {
        for (const config of [
            'system {\n    services {\n        ssh {\n            protocol-version v1;\n        }\n    }\n}',
            'system {\n    services {\n        ssh {\n            protocol-version [ v1 v2 ];\n        }\n    }\n}',
            'set system services ssh protocol-version v1',
            'set system services ssh protocol-version [ v1 v2 ]',
            'set system services ssh protocol-version v2\nset system services ssh protocol-version v1',
        ]) {
            expect(isSshV2Only(services(config))).toBe(false);
        }
    });

    test('no SSH service is not "SSH v2 only"', () => {
        expect(isSshV2Only(services('system {\n    services {\n        telnet;\n    }\n}'))).toBe(false);
    });
});
