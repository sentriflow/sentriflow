// Nokia SR OS helpers against classic CLI and MD-CLI configurations.

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { NokiaSROSSchema } from '../src/parser/vendors';
import type { ConfigNode } from '../src/types/ConfigNode';
import {
    getAdminState,
    getBgpRouterId,
    getCustomerId,
    getDescription,
    getIpAddress,
    getPortAssignment,
    getPortMode,
    getSapId,
    getSystemName,
    getUrpfMode,
    hasCpmFilterDefaultDrop,
    hasCustomer,
    hasDefaultSnmpCommunity,
    hasIpAddress,
    hasIpFilter,
    hasMafDefaultDeny,
    hasNtpServer,
    hasPortAssignment,
    hasSap,
    hasSnmpV3Privacy,
    hasSshV2,
    hasTacacsConfig,
    isAdminStateDisabled,
    isAdminStateEnabled,
    isBgpExternalGroup,
    isEnabled,
    isPhysicalPort,
    isShutdown,
    isSshEnabled,
    isTelnetEnabled,
} from '../src/helpers/nokia';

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

describe('Nokia service customers', () => {
    test('classic CLI: customer in the service header', () => {
        const vpls = find(parse('configure\n    service\n        vpls 1000 customer 100 create\n            admin-state enable\n        exit\n    exit\nexit\n'), 'vpls');
        expect(hasCustomer(vpls)).toBe(true);
        expect(getCustomerId(vpls)).toBe('100');
    });

    test('classic CLI: name before customer in the header (SR OS 16+)', () => {
        const nodes = parse('configure\n    service\n        vprn 100 name "cust-a" customer 1 create\n        exit\n        vpls 200 name "l2-a" customer 7 create\n        exit\n    exit\nexit\n');
        const vprn = find(nodes, 'vprn');
        expect(hasCustomer(vprn)).toBe(true);
        expect(getCustomerId(vprn)).toBe('1');
        const vpls = find(nodes, 'vpls');
        expect(hasCustomer(vpls)).toBe(true);
        expect(getCustomerId(vpls)).toBe('7');
    });

    test('classic CLI: the word customer inside a quoted name is not a customer', () => {
        const vpls = find(parse('configure\n    service\n        vpls 200 name "customer 9" create\n        exit\n    exit\nexit\n'), 'vpls');
        expect(hasCustomer(vpls)).toBe(false);
        expect(getCustomerId(vpls)).toBeUndefined();
    });

    test('MD-CLI: customer command, quoted', () => {
        const vprn = find(parse('configure {\n    service {\n        vprn "CUST-A" {\n            customer "1"\n        }\n    }\n}\n'), 'vprn');
        expect(hasCustomer(vprn)).toBe(true);
        expect(getCustomerId(vprn)).toBe('1');
    });

    test('no customer', () => {
        const vpls = find(parse('configure {\n    service {\n        vpls "V1" {\n            admin-state enable\n        }\n    }\n}\n'), 'vpls');
        expect(hasCustomer(vpls)).toBe(false);
        expect(getCustomerId(vpls)).toBeUndefined();
    });
});

describe('Nokia administrative state', () => {
    const block = (body: string): ConfigNode => find(parse(`configure\n    router Base\n        bgp\n${body}        exit\n    exit\nexit\n`), 'bgp');

    test('classic CLI: no shutdown is enabled, shutdown is disabled', () => {
        const on = block('            no shutdown\n');
        expect(getAdminState(on)).toBe('enable');
        expect(isAdminStateEnabled(on)).toBe(true);
        expect(isAdminStateDisabled(on)).toBe(false);

        const off = block('            shutdown\n');
        expect(getAdminState(off)).toBe('disable');
        expect(isAdminStateEnabled(off, true)).toBe(false);
        expect(isAdminStateDisabled(off)).toBe(true);
    });

    test('MD-CLI: admin-state enable and disable', () => {
        const on = find(parse('configure {\n    router "Base" {\n        bgp {\n            admin-state enable\n        }\n    }\n}\n'), 'bgp');
        expect(getAdminState(on)).toBe('enable');
        const off = find(parse('configure {\n    router "Base" {\n        bgp {\n            admin-state disable\n        }\n    }\n}\n'), 'bgp');
        expect(getAdminState(off)).toBe('disable');
        expect(isAdminStateEnabled(off, true)).toBe(false);
    });

    test('neither form: the caller\'s documented default', () => {
        const unset = block('            router-id 10.0.0.1\n');
        expect(getAdminState(unset)).toBeUndefined();
        expect(isAdminStateEnabled(unset)).toBe(false);
        expect(isAdminStateEnabled(unset, true)).toBe(true);
        expect(isAdminStateDisabled(unset)).toBe(false);
    });

    test('a nested shutdown does not set the block\'s state', () => {
        const bgp = block('            group "G"\n                shutdown\n            exit\n');
        expect(getAdminState(bgp)).toBeUndefined();
    });
});

describe('Nokia physical port names', () => {
    test('slot/mda/port, connectors, breakout, XIOM and Ethernet satellite ports', () => {
        for (const name of ['1/1/1', '1/2/3', '1/1/1.1', '1/1/c1', '1/1/c1/1', '2/1/c10/4', '1/x1/1/1', '1/x1/1/c1/1', 'esat-1/1/1', 'esat-1/1/u4', 'esat-1/1/c1/1']) {
            expect({ name, physical: isPhysicalPort(name) }).toEqual({ name, physical: true });
        }
    });

    test('LAGs, PXC sub-ports, APS groups and names are not physical ports', () => {
        for (const name of ['lag-1', 'lag 1', 'pxc-1.a', 'aps-1', 'system', '"to-P1"', '1/1', 'A/gnss']) {
            expect({ name, physical: isPhysicalPort(name) }).toEqual({ name, physical: false });
        }
    });
});

describe('Nokia port and SAP references with breakout port names', () => {
    test('MD-CLI interface port and SAP on a breakout port', () => {
        const ifc = find(parse('configure {\n    router "Base" {\n        interface "to-P1" {\n            port 1/1/c1/1\n        }\n    }\n}\n'), 'interface');
        expect(getPortAssignment(ifc)).toBe('1/1/c1/1');
        const svc = find(parse('configure\n    service\n        ies 10 customer 1 create\n            interface "to-CE1" create\n                sap 1/1/c5/1:200 create\n                exit\n            exit\n        exit\n    exit\nexit\n'), 'interface');
        expect(getSapId(svc)).toBe('1/1/c5/1:200');
    });
});

describe('Nokia SSH server state', () => {
    const security = (body: string): ConfigNode => find(parse(`configure {\n    system {\n        security {\n${body}        }\n    }\n}\n`), 'security');

    test('on by default (MD-CLI server-admin-state enable, classic no server-shutdown)', () => {
        expect(isSshEnabled(security(''))).toBe(true);
        expect(isSshEnabled(security('            ssh {\n                preserve-key true\n            }\n'))).toBe(true);
        expect(isSshEnabled(security('            ssh {\n                server-admin-state enable\n            }\n'))).toBe(true);
    });

    test('off when the SSH server is disabled', () => {
        expect(isSshEnabled(security('            ssh {\n                server-admin-state disable\n            }\n'))).toBe(false);
        const classic = find(parse('configure\n    system\n        security\n            ssh\n                server-shutdown\n            exit\n        exit\n    exit\nexit\n'), 'security');
        expect(isSshEnabled(classic)).toBe(false);
    });
});

describe('Nokia Telnet server', () => {
    const security = (body: string): ConfigNode =>
        find(parse(`configure\n    system\n        security\n${body}        exit\n    exit\nexit\n`), 'security');

    test('classic: bare telnet-server or telnet6-server enables it', () => {
        expect(isTelnetEnabled(security('            telnet-server\n'))).toBe(true);
        expect(isTelnetEnabled(security('            telnet6-server\n'))).toBe(true);
    });

    test('classic: no telnet-server, or no line (the default), is off', () => {
        expect(isTelnetEnabled(security('            no telnet-server\n'))).toBe(false);
        expect(isTelnetEnabled(security('            ftp-server\n'))).toBe(false);
    });

    test('MD-CLI: telnet-server true enables it; false (the default) does not', () => {
        const md = (value: string): ConfigNode =>
            find(parse(`configure {\n    system {\n        security {\n            telnet-server ${value}\n        }\n    }\n}\n`), 'security');
        expect(isTelnetEnabled(md('true'))).toBe(true);
        expect(isTelnetEnabled(md('false'))).toBe(false);
    });
});

// A statement written with two spaces or a tab between its words is the
// statement written with one: the helpers read `id`, where each run of spaces
// and tabs outside quoted strings is one space. Quoted values keep their spacing.
describe('respaced statements', () => {
    const SEPARATORS = [
        ['two spaces', '  '],
        ['a tab', '\t'],
    ] as const;

    for (const [label, s] of SEPARATORS) {
        describe(`words separated by ${label}`, () => {
            test('administrative state: no shutdown, shutdown, admin-state', () => {
                const classic = (body: string): ConfigNode =>
                    find(parse(`configure\n    router Base\n        bgp\n${body}        exit\n    exit\nexit\n`), 'bgp');
                expect(getAdminState(classic(`            no${s}shutdown\n`))).toBe('enable');
                expect(getAdminState(classic('            shutdown\n'))).toBe('disable');
                const md = (value: string): ConfigNode =>
                    find(parse(`configure {\n    router "Base" {\n        bgp {\n            admin-state${s}${value}\n        }\n    }\n}\n`), 'bgp');
                expect(getAdminState(md('enable'))).toBe('enable');
                expect(isAdminStateEnabled(md('enable'))).toBe(true);
                expect(isEnabled(md('enable'))).toBe(true);
                expect(getAdminState(md('disable'))).toBe('disable');
                expect(isAdminStateDisabled(md('disable'))).toBe(true);
                const shut = classic(`            shutdown${s}\n`);
                expect(isShutdown(shut)).toBe(true);
                expect(isEnabled(shut)).toBe(false);
            });

            test('port mode: mode network, mode access', () => {
                const port = (mode: string): ConfigNode =>
                    find(parse(`configure\n    port 1/1/1\n        ethernet\n            mode${s}${mode}\n        exit\n    exit\nexit\n`), 'port');
                expect(getPortMode(port('network'))).toBe('network');
                expect(getPortMode(port('access'))).toBe('access');
            });

            test('description and system name: a quoted value keeps its own spacing', () => {
                const port = find(parse(`configure {\n    port 1/1/1 {\n        description${s}"to  core${s}1"\n    }\n}\n`), 'port');
                expect(getDescription(port)).toBe(`to  core${s}1`);
                const bare = find(parse(`configure {\n    port 1/1/1 {\n        description${s}uplink\n    }\n}\n`), 'port');
                expect(getDescription(bare)).toBe('uplink');
                const system = find(parse(`configure {\n    system {\n        name${s}"pe  1"\n    }\n}\n`), 'system');
                expect(getSystemName(system)).toBe('pe  1');
            });

            test('address, port and SAP readers', () => {
                const classic = find(parse(`configure\n    router Base\n        interface${s}"to-P1"\n            address${s}192.0.2.1/31\n            port${s}1/1/c1/1\n        exit\n    exit\nexit\n`), 'interface');
                expect(hasIpAddress(classic)).toBe(true);
                expect(getIpAddress(classic)).toBe('192.0.2.1/31');
                expect(hasPortAssignment(classic)).toBe(true);
                expect(getPortAssignment(classic)).toBe('1/1/c1/1');
                const md = find(parse(`configure {\n    router "Base" {\n        interface "to-P1" {\n            ipv4 {\n                primary {\n                    address${s}198.51.100.1\n                    prefix-length${s}31\n                }\n            }\n        }\n    }\n}\n`), 'interface');
                expect(getIpAddress(md)).toBe('198.51.100.1/31');
                const svc = find(parse(`configure\n    service\n        ies 10 customer 1 create\n            interface "to-CE1" create\n                sap${s}1/1/c5/1:200${s}create\n                exit\n            exit\n        exit\n    exit\nexit\n`), 'interface');
                expect(hasSap(svc)).toBe(true);
                expect(getSapId(svc)).toBe('1/1/c5/1:200');
            });

            test('router-id, customer, NTP server', () => {
                const bgp = find(parse(`configure {\n    router "Base" {\n        bgp {\n            router-id${s}192.0.2.9\n        }\n    }\n}\n`), 'bgp');
                expect(getBgpRouterId(bgp)).toBe('192.0.2.9');
                const vprn = find(parse(`configure {\n    service {\n        vprn "CUST-A" {\n            customer${s}"1"\n        }\n    }\n}\n`), 'vprn');
                expect(hasCustomer(vprn)).toBe(true);
                expect(getCustomerId(vprn)).toBe('1');
                const ntp = find(parse(`configure {\n    system {\n        time {\n            ntp {\n                server${s}192.0.2.123${s}router-instance${s}"Base" { }\n            }\n        }\n    }\n}\n`), 'ntp');
                expect(hasNtpServer(ntp)).toBe(true);
            });

            test('SSH and Telnet server state', () => {
                const ssh = find(parse(`configure {\n    system {\n        security {\n            ssh {\n                server-admin-state${s}disable\n            }\n        }\n    }\n}\n`), 'security');
                expect(isSshEnabled(ssh)).toBe(false);
                const telnet = find(parse(`configure {\n    system {\n        security {\n            telnet-server${s}true\n        }\n    }\n}\n`), 'security');
                expect(isTelnetEnabled(telnet)).toBe(true);
            });

            test('TACACS+, SNMPv3 privacy, default communities', () => {
                const tacacs = find(parse(`configure\n    system\n        security\n            aaa\n                remote-servers\n                    tacplus${s}server 1 address 192.0.2.5\n                exit\n            exit\n        exit\n    exit\nexit\n`), 'security');
                expect(hasTacacsConfig(tacacs)).toBe(true);
                const usm = find(parse(`configure {\n    system {\n        security {\n            snmp {\n                access group "g" {\n                    security-level${s}privacy\n                }\n            }\n        }\n    }\n}\n`), 'security');
                expect(hasSnmpV3Privacy(usm)).toBe(true);
                const community = find(parse(`configure\n    system\n        security\n            snmp\n                community${s}public r version both\n            exit\n        exit\n    exit\nexit\n`), 'security');
                expect(hasDefaultSnmpCommunity(community)).toBe(true);
            });

            test('SSH version 2, MAF and CPM default actions, external BGP groups', () => {
                const ssh = find(parse(`configure\n    system\n        security\n            ssh\n                version${s}2\n            exit\n        exit\n    exit\nexit\n`), 'security');
                expect(hasSshV2(ssh)).toBe(true);
                const maf = find(parse(`configure\n    system\n        security\n            management-access-filter\n                ip-filter\n                    default-action${s}deny\n                exit\n            exit\n        exit\n    exit\nexit\n`), 'security');
                expect(hasMafDefaultDeny(maf)).toBe(true);
                const cpm = find(parse(`configure {\n    system {\n        security {\n            cpm-filter {\n                default-action${s}drop\n            }\n        }\n    }\n}\n`), 'security');
                expect(hasCpmFilterDefaultDrop(cpm)).toBe(true);
                const group = find(parse(`configure {\n    router "Base" {\n        bgp {\n            group "EBGP" {\n                type${s}external\n            }\n        }\n    }\n}\n`), 'group');
                expect(isBgpExternalGroup(group)).toBe(true);
            });

            test('uRPF mode and ingress filters', () => {
                const ifc = find(parse(`configure {\n    router "Base" {\n        interface "to-P1" {\n            ipv4 {\n                urpf-check {\n                    mode${s}strict\n                }\n            }\n        }\n    }\n}\n`), 'interface');
                expect(getUrpfMode(ifc)).toBe('strict');
                const loose = find(parse(`configure\n    router Base\n        interface "to-P1"\n            urpf-check${s}mode${s}loose\n        exit\n    exit\nexit\n`), 'interface');
                expect(getUrpfMode(loose)).toBe('loose');
                const filtered = find(parse(`configure\n    service\n        ies 10 customer 1 create\n            interface "to-CE1" create\n                sap 1/1/1:200 create\n                    ingress${s}filter ip 10\n                exit\n            exit\n        exit\n    exit\nexit\n`), 'interface');
                expect(hasIpFilter(filtered)).toBe(true);
            });
        });
    }

    test('a message body line that holds tacacs counts where the parser puts it, as before', () => {
        const security = find(parse('configure\n    system\n        security\n            pre-login-message "Authorized use only\nall  sessions are tacacs  logged\n"\n        exit\n    exit\nexit\n'), 'security');
        expect(hasTacacsConfig(security)).toBe(false);
        const nodes = parse('configure\n    system\n        security\n            pre-login-message "Authorized use only\n            all  sessions are tacacs  logged\n            "\n        exit\n    exit\nexit\n');
        expect(hasTacacsConfig(find(nodes, 'security'))).toBe(true);
    });
});

// A statement written after the `{` of a block on the block's line is a child
// of that block with its own `id`; 0.16.0 read the child's line, which is the
// whole block, and missed each of these.
describe('statements of a block written on one line', () => {
    test('shutdown', () => {
        const bgp = find(parse('configure {\n    router "Base" {\n        bgp { shutdown }\n    }\n}\n'), 'bgp');
        expect(isShutdown(bgp)).toBe(true);
    });

    test('port mode', () => {
        const port = find(parse('configure {\n    port 1/1/1 {\n        ethernet { mode network }\n    }\n}\n'), 'port');
        expect(getPortMode(port)).toBe('network');
    });

    test('interface port and address', () => {
        const ifc = find(parse('configure {\n    router "Base" {\n        interface "to-P1" { port 1/1/1 }\n    }\n}\n'), 'interface');
        expect(hasPortAssignment(ifc)).toBe(true);
        expect(getPortAssignment(ifc)).toBe('1/1/1');
        const addressed = find(parse('configure {\n    router "Base" {\n        interface "to-P2" { address 192.0.2.1/31 }\n    }\n}\n'), 'interface');
        expect(hasIpAddress(addressed)).toBe(true);
        expect(getIpAddress(addressed)).toBe('192.0.2.1/31');
    });

    test('SAP', () => {
        const ifc = find(parse('configure {\n    service {\n        ies "10" {\n            interface "to-CE1" { sap 1/1/1:200 { } }\n        }\n    }\n}\n'), 'interface');
        expect(hasSap(ifc)).toBe(true);
        expect(getSapId(ifc)).toBe('1/1/1:200');
    });

    test('customer', () => {
        const vprn = find(parse('configure {\n    service {\n        vprn "CUST-A" { customer "1" }\n    }\n}\n'), 'vprn');
        expect(hasCustomer(vprn)).toBe(true);
        expect(getCustomerId(vprn)).toBe('1');
    });
});
