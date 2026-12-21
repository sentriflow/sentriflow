import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser, RuleEngine, CiscoNXOSSchema } from '@sentriflow/core';
import {
    // Layer 2 Trunk
    TrunkNoDTP,
    TrunkNativeVlanNotOne,
    TrunkAllowedVlans,
    // Layer 2 Access
    AccessExplicitMode,
    AccessVlanNotOne,
    AccessBpduGuard,
    // VTP
    VtpConfiguration,
    // Management
    VtyNoTelnet,
    VtyExecTimeout,
    CiscoOspfInterfaceAuthentication,
    NoHttpServer,
    // Routing
    OspfRouterId,
    BgpRouterId,
    BgpAllNeighborsShutdown,
    CiscoBgpLogNeighborChanges,
    // SNMP
    SnmpNoDefaultCommunity,
    SnmpNoRwAccess,
    // CDP/LLDP
    CdpDisabledOnExternal,
    LldpDisabledOnExternal,
    // FHRP
    FhrpAuthentication,
    // Service Hardening
    NoIpSourceRoute,
    EnableSecretStrong,
    CiscoNoPlaintextPasswords,
    CiscoNoPlaintextUsernamePasswords,
    NxosTelnetFeature,
    // All
    allCiscoRules,
} from '../src/cisco/ios-rules';
import { getRulesByVendor } from '../src/index';
import { failures, fixture, lineOf } from './helpers/rule-test';

// ============================================================================
// Layer 2 Trunk Port Tests
// ============================================================================

describe('Layer 2 Trunk Rules', () => {
    const parser = new SchemaAwareParser();
    const engine = new RuleEngine();

    describe('NET-TRUNK-001: DTP Disabled on Non-Cisco Devices', () => {
        const rules = [TrunkNoDTP];

        test('should fail when trunk to server missing switchport nonegotiate', () => {
            const config = `
interface GigabitEthernet0/1
 description SERVER:ESX-HOST01:vmnic0
 switchport mode trunk
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-TRUNK-001');
            expect(failures[0]?.message).toContain('non-Cisco');
        });

        test('should pass when trunk to server has switchport nonegotiate', () => {
            const config = `
interface GigabitEthernet0/1
 description SERVER:ESX-HOST01:vmnic0
 switchport mode trunk
 switchport nonegotiate
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });

        test('should pass when trunk to Cisco switch (uplink) without nonegotiate', () => {
            const config = `
interface GigabitEthernet0/1
 description UPLINK:CORE-SW01:Gi1/0/1
 switchport mode trunk
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });

        test('should pass when trunk to Cisco switch (downlink) without nonegotiate', () => {
            const config = `
interface GigabitEthernet0/1
 description DOWNLINK:ACCESS-SW01:Gi0/1
 switchport mode trunk
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });

        test('should skip shutdown interfaces', () => {
            const config = `
interface GigabitEthernet0/1
 description SERVER:ESX-HOST01:vmnic0
 switchport mode trunk
 shutdown
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });

        test('should skip non-physical interfaces', () => {
            const config = `
interface Vlan100
 ip address 10.0.0.1 255.255.255.0
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });
    });

    describe('NET-TRUNK-002: Native VLAN Not 1', () => {
        const rules = [TrunkNativeVlanNotOne];

        test('should fail when trunk uses default native VLAN 1', () => {
            const config = `
interface GigabitEthernet0/1
 switchport mode trunk
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-TRUNK-002');
            expect(failures[0]?.message).toContain('default native VLAN 1');
        });

        test('should fail when trunk explicitly uses native VLAN 1', () => {
            const config = `
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk native vlan 1
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.message).toContain('explicitly uses native VLAN 1');
        });

        test('should pass when trunk uses non-1 native VLAN', () => {
            const config = `
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk native vlan 999
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });
    });

    describe('NET-TRUNK-003: Allowed VLAN List', () => {
        const rules = [TrunkAllowedVlans];

        test('should fail when trunk has no allowed VLAN list', () => {
            const config = `
interface GigabitEthernet0/1
 switchport mode trunk
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-TRUNK-003');
            expect(failures[0]?.message).toContain('allows all VLANs');
        });

        test('should fail when trunk explicitly allows all VLANs', () => {
            const config = `
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk allowed vlan all
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.message).toContain('explicitly allows all VLANs');
        });

        test('should pass when trunk has explicit VLAN list', () => {
            const config = `
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk allowed vlan 10,20,30,100-110
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });
    });
});

// ============================================================================
// Layer 2 Access Port Tests
// ============================================================================

describe('Layer 2 Access Rules', () => {
    const parser = new SchemaAwareParser();
    const engine = new RuleEngine();

    describe('NET-ACCESS-001: Explicit Access Mode', () => {
        const rules = [AccessExplicitMode];

        test('should fail when access VLAN set without explicit mode', () => {
            const config = `
interface GigabitEthernet0/1
 switchport access vlan 100
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-ACCESS-001');
            expect(failures[0]?.message).toContain('no explicit mode');
        });

        test('should pass when explicit access mode is set', () => {
            const config = `
interface GigabitEthernet0/1
 switchport mode access
 switchport access vlan 100
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });
    });

    describe('NET-ACCESS-002: VLAN Not 1', () => {
        const rules = [AccessVlanNotOne];

        test('should fail when access port has no VLAN (defaults to 1)', () => {
            const config = `
interface GigabitEthernet0/1
 switchport mode access
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-ACCESS-002');
            expect(failures[0]?.message).toContain('default VLAN 1');
        });

        test('should fail when access port explicitly uses VLAN 1', () => {
            const config = `
interface GigabitEthernet0/1
 switchport mode access
 switchport access vlan 1
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.message).toContain('explicitly uses VLAN 1');
        });

        test('should pass when access port uses non-1 VLAN', () => {
            const config = `
interface GigabitEthernet0/1
 switchport mode access
 switchport access vlan 100
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });
    });

    describe('NET-ACCESS-004: BPDU Guard on PortFast', () => {
        const rules = [AccessBpduGuard];

        test('should fail when PortFast enabled without BPDU Guard', () => {
            const config = `
interface GigabitEthernet0/1
 switchport mode access
 spanning-tree portfast
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-ACCESS-004');
            expect(failures[0]?.message).toContain('PortFast but no BPDU Guard');
        });

        test('should pass when PortFast has BPDU Guard', () => {
            const config = `
interface GigabitEthernet0/1
 switchport mode access
 spanning-tree portfast
 spanning-tree bpduguard enable
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });

        test('should skip interfaces without PortFast', () => {
            const config = `
interface GigabitEthernet0/1
 switchport mode access
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });
    });
});

// ============================================================================
// VTP Tests
// ============================================================================

describe('VTP Rules (NET-VLAN-004)', () => {
    const parser = new SchemaAwareParser();
    const engine = new RuleEngine();
    const rules = [VtpConfiguration];

    test('should fail when VTP version 1 is configured', () => {
        const config = `
vtp domain CORP
vtp mode server
vtp version 1
`;
        const nodes = parser.parse(config);
        const results = engine.run(nodes, rules);
        const failures = results.filter(r => !r.passed);

        expect(failures).toHaveLength(1);
        expect(failures[0]?.ruleId).toBe('NET-VLAN-004');
        expect(failures[0]?.message).toContain('version 1');
    });

    test('should pass when VTP version 2 is configured', () => {
        const config = `
vtp domain CORP
vtp mode transparent
vtp version 2
`;
        const nodes = parser.parse(config);
        const results = engine.run(nodes, rules);
        const failures = results.filter(r => !r.passed);

        expect(failures).toHaveLength(0);
    });

    test('should pass when VTP version 3 is configured', () => {
        const config = `
vtp domain CORP
vtp mode server
vtp version 3
`;
        const nodes = parser.parse(config);
        const results = engine.run(nodes, rules);
        const failures = results.filter(r => !r.passed);

        expect(failures).toHaveLength(0);
    });
});

// ============================================================================
// Management Plane Tests
// ============================================================================

describe('Management Plane Rules', () => {
    const parser = new SchemaAwareParser();
    const engine = new RuleEngine();

    describe('NET-MGMT-001: SSH Only', () => {
        const rules = [VtyNoTelnet];

        test('points explicit Telnet at the transport input line', () => {
            const nodes = parser.parse('line vty 0 4\n transport input telnet ssh\n');
            const failures = engine.run(nodes, rules).filter(r => !r.passed);
            expect(failures).toHaveLength(1);
            expect(failures[0]?.level).toBe('error');
            expect(failures[0]?.loc?.startLine).toBe(1);
        });

        test('points a transport list without SSH at the transport input line', () => {
            const nodes = parser.parse('line vty 0 4\n transport input none\n');
            const failures = engine.run(nodes, rules).filter(r => !r.passed);
            expect(failures).toHaveLength(1);
            expect(failures[0]?.level).toBe('error');
            expect(failures[0]?.loc?.startLine).toBe(1);
        });

        test('keeps the line vty location when transport input is missing', () => {
            const nodes = parser.parse('line vty 0 4\n login local\n');
            const failures = engine.run(nodes, rules).filter(r => !r.passed);
            expect(failures).toHaveLength(1);
            expect(failures[0]?.level).toBe('warning');
            expect(failures[0]?.loc?.startLine).toBe(0);
        });

        test('should fail when VTY allows telnet', () => {
            const config = `
line vty 0 4
 transport input telnet
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-MGMT-001');
            expect(failures[0]?.message).toContain('Telnet');
        });

        test('should fail when VTY allows all transports', () => {
            const config = `
line vty 0 4
 transport input all
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
        });

        test('should fail when VTY allows both SSH and telnet', () => {
            const config = `
line vty 0 4
 transport input ssh telnet
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
        });

        test('should warn when VTY has no transport input configured', () => {
            const config = `
line vty 0 4
 password cisco
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.message).toContain('no transport input');
            expect(failures[0]?.level).toBe('warning');
        });

        test('should pass when VTY uses SSH only', () => {
            const config = `
line vty 0 4
 transport input ssh
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });
    });

    describe('NET-MGMT-003: Exec Timeout', () => {
        const rules = [VtyExecTimeout];

        test('should pass when VTY has no exec-timeout (IOS default is 10 minutes)', () => {
            const config = `
line vty 0 4
 transport input ssh
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });

        test('should fail when exec-timeout is disabled (0)', () => {
            const config = `
line vty 0 4
 exec-timeout 0 0
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.message).toContain('disabled');
        });

        test('should fail when exec-timeout exceeds 15 minutes', () => {
            const config = `
line vty 0 4
 exec-timeout 30 0
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.message).toContain('exceeds maximum 15 minutes');
        });

        test('should use singular units: 15 minutes 1 second, 1 minute 900 seconds', () => {
            const message = (line: string) =>
                engine.run(parser.parse(`\nline vty 0 4\n ${line}\n`), rules).filter(r => !r.passed)[0]?.message;
            expect(message('exec-timeout 15 1')).toBe('VTY exec-timeout of 15 minutes 1 second exceeds maximum 15 minutes.');
            expect(message('exec-timeout 1 900')).toBe('VTY exec-timeout of 1 minute 900 seconds exceeds maximum 15 minutes.');
        });

        test('should pass when exec-timeout is within limits', () => {
            const config = `
line vty 0 4
 exec-timeout 10 0
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });

        test('reads the seconds and reports the exec-timeout line', () => {
            const out = failures(VtyExecTimeout, fixture('cisco/exec-timeout.cfg'));
            expect(out.map((r) => r.loc?.startLine)).toEqual([6, 9, 12]);
            expect(out.map((r) => r.message)).toEqual([
                'VTY exec-timeout of 15 minutes 30 seconds exceeds maximum 15 minutes.',
                'VTY exec-timeout is disabled (0). Configure a timeout (max 15 minutes).',
                'VTY exec-timeout is disabled (0). Configure a timeout (max 15 minutes).',
            ]);
        });

        test('15 minutes is the limit; over it the message names minutes only when seconds are 0', () => {
            expect(failures(VtyExecTimeout, 'line vty 0 4\n exec-timeout 15 0\n')).toEqual([]);
            expect(failures(VtyExecTimeout, 'line vty 0 4\n exec-timeout 16 0\n').map((r) => r.message)).toEqual([
                'VTY exec-timeout of 16 minutes exceeds maximum 15 minutes.',
            ]);
        });

        test('NX-OS: exec-timeout 0 is disabled, exec-timeout 10 passes', () => {
            expect(failures(VtyExecTimeout, 'line vty\n  exec-timeout 0\n', CiscoNXOSSchema)).toHaveLength(1);
            expect(failures(VtyExecTimeout, 'line vty\n  exec-timeout 10\n', CiscoNXOSSchema)).toEqual([]);
        });
    });

    describe('NET-MGMT-005: No HTTP Server', () => {
        const rules = [NoHttpServer];

        test('should fail when HTTP server is enabled', () => {
            const config = `
ip http server
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-MGMT-005');
            expect(failures[0]?.message).toContain('HTTP server is enabled');
        });

        test('should fail when HTTPS server is enabled', () => {
            const config = `
ip http secure-server
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.message).toContain('HTTPS server is enabled');
        });

        test('should pass when both HTTP and HTTPS are disabled', () => {
            const config = `
no ip http server
no ip http secure-server
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });
    });
});

// ============================================================================
// Routing Protocol Tests
// ============================================================================

describe('Routing Protocol Rules', () => {
    const parser = new SchemaAwareParser();
    const engine = new RuleEngine();

    describe('NET-ROUTE-001 / NET-ROUTE-006: Router-ID Required', () => {
        test('should fail when OSPF has no router-id', () => {
            const config = `
router ospf 1
 network 10.0.0.0 0.0.0.255 area 0
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, [OspfRouterId]);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-ROUTE-001');
            expect(failures[0]?.message).toContain('missing explicit router-id');
        });

        test('should pass when OSPF has router-id', () => {
            const config = `
router ospf 1
 router-id 10.255.0.1
 network 10.0.0.0 0.0.0.255 area 0
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, [OspfRouterId]);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });

        test('should fail when BGP has no router-id', () => {
            const config = `
router bgp 65000
 neighbor 192.168.1.1 remote-as 65001
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, [BgpRouterId]);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-ROUTE-006');
            expect(failures[0]?.message).toContain('missing explicit router-id');
        });

        test('should pass when BGP has router-id', () => {
            const config = `
router bgp 65000
 bgp router-id 10.255.0.1
 neighbor 192.168.1.1 remote-as 65001
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, [BgpRouterId]);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });
    });

    describe('NET-ROUTE-005: BGP All Neighbors Shutdown', () => {
        const rules = [BgpAllNeighborsShutdown];

        test('should fail when all BGP neighbors are shutdown', () => {
            const config = `
router bgp 65000
 bgp router-id 10.255.0.1
 neighbor 192.168.1.1 remote-as 65001
 neighbor 192.168.1.1 shutdown
 neighbor 192.168.2.1 remote-as 65002
 neighbor 192.168.2.1 shutdown
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-ROUTE-005');
            expect(failures[0]?.message).toContain('all');
            expect(failures[0]?.message).toContain('shutdown');
        });

        test('should pass when at least one BGP neighbor is active', () => {
            const config = `
router bgp 65000
 bgp router-id 10.255.0.1
 neighbor 192.168.1.1 remote-as 65001
 neighbor 192.168.1.1 shutdown
 neighbor 192.168.2.1 remote-as 65002
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });

        test('should pass when no neighbors are shutdown', () => {
            const config = `
router bgp 65000
 bgp router-id 10.255.0.1
 neighbor 192.168.1.1 remote-as 65001
 neighbor 192.168.2.1 remote-as 65002
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });

        test('should pass when no neighbors configured', () => {
            const config = `
router bgp 65000
 bgp router-id 10.255.0.1
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });
    });
});

// ============================================================================
// SNMP Security Tests
// ============================================================================

describe('SNMP Security Rules', () => {
    const parser = new SchemaAwareParser();
    const engine = new RuleEngine();

    describe('NET-SNMP-002: No Default Community Strings', () => {
        const rules = [SnmpNoDefaultCommunity];

        test('should fail when using "public" community', () => {
            const config = `
snmp-server community public RO
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-SNMP-002');
            expect(failures[0]?.message).toContain('Default SNMP community string "public"'); // a default name is shown
        });

        test('a community that is not a default is not reported and never echoed', () => {
            const results = engine.run(parser.parse('\nsnmp-server community S3cret-Example RO\n'), rules);
            expect(results.filter(r => !r.passed)).toHaveLength(0);
            expect(JSON.stringify(results)).not.toContain('S3cret-Example');
        });

        test('should fail when using "private" community', () => {
            const config = `
snmp-server community private RW
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.message).toContain('Default SNMP community string "private"');
        });

        test('should pass when using custom community string', () => {
            const config = `
snmp-server community C0mpl3xStr1ng! RO SNMP-ACL
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });
    });

    describe('NET-SNMP-004: No RW Access', () => {
        const rules = [SnmpNoRwAccess];

        test('should fail when SNMP RW is configured', () => {
            const config = `
snmp-server community secretstring RW
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-SNMP-004');
            expect(failures[0]?.message).toContain('RW');
        });

        test('should pass when SNMP is RO only', () => {
            const config = `
snmp-server community secretstring RO
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });
    });
});

// ============================================================================
// CDP/LLDP Tests
// ============================================================================

describe('CDP/LLDP Rules', () => {
    const parser = new SchemaAwareParser();
    const engine = new RuleEngine();

    describe('NET-SVC-005: CDP Disabled on External', () => {
        const rules = [CdpDisabledOnExternal];

        test('should fail when external interface has CDP enabled', () => {
            const config = `
interface GigabitEthernet0/0
 description WAN:ISP:Circuit123
 ip address 203.0.113.1 255.255.255.252
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-SVC-005');
            expect(failures[0]?.message).toContain('External interface');
        });

        test('should pass when external interface has CDP disabled', () => {
            const config = `
interface GigabitEthernet0/0
 description WAN:ISP:Circuit123
 ip address 203.0.113.1 255.255.255.252
 no cdp enable
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });

        test('should allow CDP on phone ports', () => {
            const config = `
interface GigabitEthernet0/1
 description ENDPOINT:PHONE-FLOOR1
 switchport mode access
 switchport voice vlan 200
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });

        test('should fail on Aruba AP ports (uses LLDP, not CDP)', () => {
            const config = `
interface GigabitEthernet0/1
 description ENDPOINT:ARUBA-AP-FLOOR1
 switchport mode access
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.message).toContain('Aruba AP');
        });
    });

    describe('NET-SVC-006: LLDP Disabled on External', () => {
        const rules = [LldpDisabledOnExternal];

        test('should fail when external interface has LLDP enabled', () => {
            const config = `
interface GigabitEthernet0/0
 description WAN:ISP:Circuit123
 ip address 203.0.113.1 255.255.255.252
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-SVC-006');
        });

        test('should pass when external interface has LLDP disabled', () => {
            const config = `
interface GigabitEthernet0/0
 description WAN:ISP:Circuit123
 ip address 203.0.113.1 255.255.255.252
 no lldp transmit
 no lldp receive
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });

        test('should fail on Cisco AP ports (uses CDP, not LLDP)', () => {
            const config = `
interface GigabitEthernet0/1
 description ENDPOINT:CISCO-AP-FLOOR1
 switchport mode trunk
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.message).toContain('Cisco AP');
        });
    });
});

// Global CDP/LLDP state. Sources and quotes: docs/vendor-defaults.md.
describe('CDP/LLDP rules: global state', () => {
    const ios = new SchemaAwareParser();
    const nxos = new SchemaAwareParser({ vendor: CiscoNXOSSchema });
    const engine = new RuleEngine();
    const fails = (rule: typeof CdpDisabledOnExternal, config: string, isNxos = false) =>
        engine.run((isNxos ? nxos : ios).parse(config), [rule]).filter((r) => r.ruleId === rule.id && !r.passed);
    const wan = (extra = '') => `interface GigabitEthernet0/0\n description WAN:ISP:Circuit123\n ip address 203.0.113.1 255.255.255.252\n${extra}`;
    const nxWan = `interface Ethernet1/1\n  description WAN:ISP:Circuit123\n  no switchport\n  ip address 203.0.113.1/30\n`;

    test('NET-SVC-005: IOS "no cdp run" means no findings', () => {
        expect(fails(CdpDisabledOnExternal, `no cdp run\n${wan()}`)).toHaveLength(0);
    });
    test('NET-SVC-005: IOS "no cdp run" after the interfaces still counts', () => {
        expect(fails(CdpDisabledOnExternal, `${wan()}!\nno cdp run\n`)).toHaveLength(0);
    });
    test('NET-SVC-005: IOS with CDP on (explicit "cdp run" or absent) and no "no cdp enable" still fails', () => {
        expect(fails(CdpDisabledOnExternal, `cdp run\n${wan()}`)).toHaveLength(1);
        expect(fails(CdpDisabledOnExternal, wan())).toHaveLength(1);
        expect(fails(CdpDisabledOnExternal, wan())[0]?.level).toBe('warning');
    });
    test('NET-SVC-005: NX-OS top-level "no cdp enable" means no findings; otherwise it fails', () => {
        expect(fails(CdpDisabledOnExternal, `feature ssh\nno cdp enable\n${nxWan}`, true)).toHaveLength(0);
        expect(fails(CdpDisabledOnExternal, `feature ssh\n${nxWan}`, true)).toHaveLength(1);
    });
    test('NET-SVC-005: "no cdp enable" at top level is not an IOS global off (a top-level "no cdp run" next to "feature" is read as IOS, see below)', () => {
        expect(fails(CdpDisabledOnExternal, `no cdp enable\n${wan()}`)).toHaveLength(1);
    });

    test('NET-SVC-005: an IOS config with a top-level "feature" line and "no cdp run" is still IOS and stays silent', () => {
        expect(fails(CdpDisabledOnExternal, `feature ssh\nno cdp run\n${wan()}`)).toHaveLength(0);
    });
    test('NET-SVC-006: explicit IOS "lldp run" / "no lldp run" win over a top-level "feature" line', () => {
        const on = fails(LldpDisabledOnExternal, `feature ssh\nlldp run\n${wan()}`);
        expect(on).toHaveLength(1);
        expect(on[0]?.level).toBe('warning');
        expect(fails(LldpDisabledOnExternal, `feature ssh\nno lldp run\n${wan()}`)).toHaveLength(0);
    });
    test('NET-SVC-005: an IOS config with a top-level "feature" line and "cdp run" still fails at warning', () => {
        const f = fails(CdpDisabledOnExternal, `feature ssh\ncdp run\n${wan()}`);
        expect(f).toHaveLength(1);
        expect(f[0]?.level).toBe('warning');
    });

    test('NET-SVC-006: IOS "no lldp run" means no findings', () => {
        expect(fails(LldpDisabledOnExternal, `no lldp run\n${wan()}`)).toHaveLength(0);
    });
    test('NET-SVC-006: IOS "lldp run" with the interface setting missing still fails at warning', () => {
        const f = fails(LldpDisabledOnExternal, `lldp run\n${wan()}`);
        expect(f).toHaveLength(1);
        expect(f[0]?.level).toBe('warning');
        expect(fails(LldpDisabledOnExternal, `lldp run\n${wan(' no lldp transmit\n no lldp receive\n')}`)).toHaveLength(0);
    });
    test('NET-SVC-006: IOS with no global LLDP line is reported at info because the default depends on the platform', () => {
        const f = fails(LldpDisabledOnExternal, wan());
        expect(f).toHaveLength(1);
        expect(f[0]?.level).toBe('info');
        expect(f[0]?.message).toContain('platform');
    });
    test('NET-SVC-006: NX-OS without "feature lldp" means no findings; with it the rule fails at warning', () => {
        expect(fails(LldpDisabledOnExternal, `feature ssh\n${nxWan}`, true)).toHaveLength(0);
        const f = fails(LldpDisabledOnExternal, `feature ssh\nfeature lldp\n${nxWan}`, true);
        expect(f).toHaveLength(1);
        expect(f[0]?.level).toBe('warning');
    });
});

// ============================================================================
// FHRP Tests
// ============================================================================

describe('FHRP Rules (NET-FHRP-002)', () => {
    const parser = new SchemaAwareParser();
    const engine = new RuleEngine();
    const rules = [FhrpAuthentication];

    test('should fail when HSRP has no authentication', () => {
        const config = `
interface Vlan100
 ip address 10.10.100.2 255.255.255.0
 standby 100 ip 10.10.100.1
 standby 100 priority 110
`;
        const nodes = parser.parse(config);
        const results = engine.run(nodes, rules);
        const failures = results.filter(r => !r.passed);

        expect(failures).toHaveLength(1);
        expect(failures[0]?.ruleId).toBe('NET-FHRP-002');
        expect(failures[0]?.message).toContain('HSRP group 100 on interface "Vlan100" has no authentication line');
    });

    test('should pass when HSRP has authentication', () => {
        const config = `
interface Vlan100
 ip address 10.10.100.2 255.255.255.0
 standby version 2
 standby 100 ip 10.10.100.1
 standby 100 priority 110
 standby 100 authentication md5 key-string SecretKey
`;
        const nodes = parser.parse(config);
        const results = engine.run(nodes, rules);
        const failures = results.filter(r => !r.passed);

        expect(failures).toHaveLength(0);
    });

    test('should skip interfaces without HSRP', () => {
        const config = `
interface Vlan100
 ip address 10.10.100.1 255.255.255.0
`;
        const nodes = parser.parse(config);
        const results = engine.run(nodes, rules);
        const failures = results.filter(r => !r.passed);

        expect(failures).toHaveLength(0);
    });
});

// ============================================================================
// Service Hardening Tests
// ============================================================================

describe('Service Hardening Rules', () => {
    const parser = new SchemaAwareParser();
    const engine = new RuleEngine();

    describe('NET-SVC-002: No IP Source-Route', () => {
        const rules = [NoIpSourceRoute];

        test('should fail when ip source-route is enabled', () => {
            const config = `
ip source-route
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-SVC-002');
        });

        test('should pass when ip source-route is disabled', () => {
            const config = `
no ip source-route
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });
    });

    describe('NET-AAA-003: Enable Secret Strong', () => {
        const rules = [EnableSecretStrong];

        test('should fail when enable password is used', () => {
            const config = `
enable password cisco123
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-AAA-003');
            expect(failures[0]?.message).toContain('enable secret');
        });

        test('should fail when enable password type 7 is used', () => {
            const config = `
enable password 7 094F471A1A0A
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(1);
            expect(failures[0]?.message).toContain('type 7');
        });

        test('should pass when enable secret is used', () => {
            const config = `
enable secret 9 $9$encrypted$hash
`;
            const nodes = parser.parse(config);
            const results = engine.run(nodes, rules);
            const failures = results.filter(r => !r.passed);

            expect(failures).toHaveLength(0);
        });
    });
});

// ============================================================================
// Integration Test
// ============================================================================

describe('Cisco Rules Integration', () => {
    const parser = new SchemaAwareParser();
    const engine = new RuleEngine();

    test('allCiscoRules array should contain all expected rules', () => {
        // 23 open rules (NET-VLAN-001 removed) + NET-ACCESS-005 (was the JSON rule JSON-CISCO-002) + 14 ported rules
        // + 5 reference rules on the symbol table
        // + 2 secret storage rules
        // + 2 more ported rules
        // + CISCO-MGMT-009
        expect(allCiscoRules.length).toBe(48);
    });

    test('compliant configuration should pass all rules', () => {
        const config = `
!
vtp domain CORP-NETWORK
vtp mode transparent
vtp version 3
!
udld aggressive
!
no ip source-route
no ip http server
no ip http secure-server
!
enable secret 9 $9$encrypted$hash
!
interface GigabitEthernet0/1
 description UPLINK:CORE-SW01:Gi1/0/1
 switchport mode trunk
 switchport trunk native vlan 999
 switchport trunk allowed vlan 10,20,30
!
interface GigabitEthernet0/2
 description ENDPOINT:VLAN100-FLOOR1
 switchport mode access
 switchport access vlan 100
 spanning-tree portfast
 spanning-tree bpduguard enable
 no cdp enable
 no lldp transmit
 no lldp receive
!
interface Vlan100
 ip address 10.10.100.2 255.255.255.0
 standby version 2
 standby 100 ip 10.10.100.1
 standby 100 authentication md5 key-string Secret
!
router ospf 1
 router-id 10.255.0.1
 network 10.0.0.0 0.0.0.255 area 0
!
router bgp 65000
 bgp router-id 10.255.0.1
 neighbor 192.168.1.1 remote-as 65001
 neighbor 192.168.1.1 password 7 0822455D0A16
!
ip access-list standard SNMP-ACL
 permit 10.255.0.10
ip access-list standard VTY-ACL
 permit 10.255.0.0 0.0.0.255
!
snmp-server community C0mpl3xStr1ng RO SNMP-ACL
!
line vty 0 4
 transport input ssh
 exec-timeout 10 0
 access-class VTY-ACL in
!
`;
        const nodes = parser.parse(config);
        const results = engine.run(nodes, allCiscoRules);
        const failures = results.filter(r => !r.passed);

        // Should have no errors
        const errors = failures.filter(f => f.level === 'error');
        expect(errors).toHaveLength(0);
    });

    test('non-compliant configuration should detect issues with kept rules', () => {
        const config = `
!
enable password cisco123
!
interface GigabitEthernet0/1
 description SERVER:ESX-HOST01:vmnic0
 switchport mode trunk
!
interface GigabitEthernet0/2
 switchport mode access
 switchport access vlan 1
!
`;
        const nodes = parser.parse(config);
        const results = engine.run(nodes, allCiscoRules);
        const failures = results.filter(r => !r.passed);

        // Should detect issues from the 3 kept rules
        expect(failures.length).toBeGreaterThan(0);

        // Verify specific violations from kept rules are detected
        const ruleIds = new Set(failures.map(f => f.ruleId));
        // NET-TRUNK-001: DTP on trunk (kept)
        expect(ruleIds.has('NET-TRUNK-001')).toBe(true);
        // NET-AAA-003: Enable password instead of secret (kept)
        expect(ruleIds.has('NET-AAA-003')).toBe(true);
    });
});

// ============================================================================
// Plaintext / Type 7 Password Rules (NET-SEC-001, NET-SEC-004)
// ============================================================================

describe('Password Storage Rules', () => {
    const parser = new SchemaAwareParser();
    const engine = new RuleEngine();
    const failuresOf = (rule: typeof CiscoNoPlaintextPasswords, config: string) =>
        engine.run(parser.parse(config), [rule]).filter((r) => !r.passed);

    describe('NET-SEC-001: line / bare password', () => {
        test('fails for plaintext vty line password (no "cannot be encrypted" pass)', () => {
            const failures = failuresOf(CiscoNoPlaintextPasswords, `
line vty 0 4
 password cisco123
 login
`);
            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-SEC-001');
            expect(failures[0]?.message).toContain('login local');
        });

        test('fails for console line password type 0', () => {
            expect(failuresOf(CiscoNoPlaintextPasswords, `
line console 0
 password 0 cisco123
`)).toHaveLength(1);
        });

        test.each([
            'line con 0',
            'line console 0',
            'line aux 0',
            'line tty 1 8',
            'line vty 0 4',
            'LINE CON 0',
            'line 1',
        ])('uses the line-password message under "%s"', (header) => {
            const failures = failuresOf(CiscoNoPlaintextPasswords, `
${header}
 password cisco123
`);
            expect(failures).toHaveLength(1);
            expect(failures[0]?.message).toContain('login local');
        });

        test('does not treat a non-line section as a line', () => {
            const failures = failuresOf(CiscoNoPlaintextPasswords, `
line-protocol-group 1
 password cisco123
`);
            expect(failures.every((f) => !f.message.includes('login local'))).toBe(true);
        });

        test('fails for type 7 line password (reversible)', () => {
            const failures = failuresOf(CiscoNoPlaintextPasswords, `
line vty 0 4
 password 7 070C285F4D06
`);
            expect(failures).toHaveLength(1);
            expect(failures[0]?.message).toContain('type 7');
        });

        test('passes when line uses local/AAA login and has no password', () => {
            expect(failuresOf(CiscoNoPlaintextPasswords, `
line vty 0 4
 login local
 transport input ssh
`)).toHaveLength(0);
        });

        test('ignores "password encryption aes"', () => {
            expect(failuresOf(CiscoNoPlaintextPasswords, `
password encryption aes
`)).toHaveLength(0);
        });

        // NX-OS stores BGP neighbour keys as type 3 or 7, with no stronger form.
        test('NX-OS: a type 3 key in a BGP neighbour section is not judged', () => {
            expect(failures(CiscoNoPlaintextPasswords, fixture('nxos/telnet-bgp.cfg'), CiscoNXOSSchema)).toEqual([]);
        });

        test('NX-OS: a cleartext key in a BGP neighbour section is still an error', () => {
            const out = failures(CiscoNoPlaintextPasswords, `router bgp 64512
  neighbor 10.0.0.2
    remote-as 64512
    password 0 Cleartext1
`, CiscoNXOSSchema);
            expect(out.map((r) => r.level)).toEqual(['error']);
        });

        test('NX-OS: a type 7 key in a BGP neighbour section or a template peer is not judged', () => {
            expect(failures(CiscoNoPlaintextPasswords, `router bgp 64512
  neighbor 10.0.0.2
    remote-as 64512
    password 7 0822455D0A16
`, CiscoNXOSSchema)).toEqual([]);
            expect(failures(CiscoNoPlaintextPasswords, `router bgp 64512
  template peer T
    remote-as 64513
    password 7 0822455D0A16
`, CiscoNXOSSchema)).toEqual([]);
        });

        test('IOS: a type 7 key in a peer-session template is still an error (IOS has type 6)', () => {
            const out = failures(CiscoNoPlaintextPasswords, `router bgp 65000
 template peer-session S
  password 7 0822455D0A16
`);
            expect(out.map((r) => r.level)).toEqual(['error']);
        });
    });

    describe('NET-SEC-004: username password', () => {
        test.each([
            ['plaintext', 'username admin password cisco123'],
            ['plaintext with privilege', 'username admin privilege 15 password cisco123'],
            ['explicit type 0', 'username admin privilege 15 password 0 cisco123'],
            ['type 7', 'username admin password 7 0822455D0A16'],
        ])('fails for %s', (_name, line) => {
            const failures = failuresOf(CiscoNoPlaintextUsernamePasswords, `\n${line}\n`);
            expect(failures).toHaveLength(1);
            expect(failures[0]?.ruleId).toBe('NET-SEC-004');
            expect(failures[0]?.message).toContain('secret');
        });

        test('type 7 message states service password-encryption does not help', () => {
            const failures = failuresOf(CiscoNoPlaintextUsernamePasswords, `
service password-encryption
username admin password 7 0822455D0A16
`);
            expect(failures).toHaveLength(1);
            expect(failures[0]?.message).toContain('service password-encryption');
        });

        test.each([
            'username admin secret 9 $9$abcdefghijklmnop$qrstuvwxyz0123456789',
            'username admin privilege 15 algorithm-type scrypt secret cisco123',
            'username admin password 8 $8$abcdefghijklmnop$qrstuvwxyz0123456789',
        ])('passes for %s', (line) => {
            expect(failuresOf(CiscoNoPlaintextUsernamePasswords, `\n${line}\n`)).toHaveLength(0);
        });

        test('nopassword is an error: the user logs in without a password', () => {
            const failures = failuresOf(CiscoNoPlaintextUsernamePasswords, '\nusername guest nopassword\n');
            expect(failures.map((r) => r.level)).toEqual(['error']);
        });
    });
});

// Defaults verified against Cisco documentation (docs/vendor-defaults.md).
describe('Cisco rules: verified defaults', () => {
    const failing = (rule: typeof VtyExecTimeout, config: string, nxos = false) => {
        const parser = nxos ? new SchemaAwareParser({ vendor: CiscoNXOSSchema }) : new SchemaAwareParser();
        return new RuleEngine().run(parser.parse(config), [rule]).filter((r) => r.ruleId === rule.id && !r.passed);
    };

    test('NET-MGMT-003: NX-OS vty exec-timeout defaults to 30 minutes, over the limit', () => {
        const absent = failing(VtyExecTimeout, 'feature ssh\nline vty\n  session-limit 5\n', true);
        expect(absent).toHaveLength(1);
        expect(absent[0]?.message).toContain('30 minutes');
        expect(failing(VtyExecTimeout, 'feature ssh\nline vty\n  exec-timeout 10\n', true)).toEqual([]);
        // IOS: no line means the 10-minute default.
        expect(failing(VtyExecTimeout, 'line vty 0 4\n login local\n')).toEqual([]);
    });

    test('CISCO-CTRL-002: description text does not count as OSPF or its authentication', () => {
        const noOspf = 'interface GigabitEthernet0/1\n description OSPF area auth via ip ospf authentication\n ip address 10.0.0.1 255.255.255.252\n';
        expect(failing(CiscoOspfInterfaceAuthentication, noOspf)).toEqual([]);
        const unauthenticated = 'interface GigabitEthernet0/1\n description ip ospf authentication message-digest\n ip ospf 1 area 0\n';
        expect(failing(CiscoOspfInterfaceAuthentication, unauthenticated)).toHaveLength(1);
        const authenticated = 'interface GigabitEthernet0/1\n description area auth uplink\n ip ospf 1 area 0\n ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 7 0822455D0A16\n';
        expect(failing(CiscoOspfInterfaceAuthentication, authenticated)).toEqual([]);
    });
});

describe('CISCO-BGP-005: BGP neighbour-change logging', () => {
    const parser = new SchemaAwareParser();
    const engine = new RuleEngine();
    const run = (config: string) =>
        engine.run(parser.parse(config), [CiscoBgpLogNeighborChanges]).filter((r) => !r.passed);
    const base = 'router bgp 64512\n bgp router-id 192.0.2.1\n';

    test('explicit "bgp log-neighbor-changes" passes when a destination keeps the messages', () => {
        expect(run(`${base} bgp log-neighbor-changes\nlogging buffered 16384\n`)).toHaveLength(0);
    });
    test('explicit "no bgp log-neighbor-changes" is reported at info with the explicit-off message', () => {
        const f = run(`${base} no bgp log-neighbor-changes\n`);
        expect(f).toHaveLength(1);
        expect(f[0]?.level).toBe('info');
        expect(f[0]?.message).toContain('not logged');
        expect(f[0]?.message).not.toContain('not consistent on whether this is logged by default');
    });
    test('neither line: reported at info and the message says the default not consistent on whether this is logged by default', () => {
        const f = run(base);
        expect(f).toHaveLength(1);
        expect(f[0]?.level).toBe('info');
        expect(f[0]?.message).toContain('not consistent on whether this is logged by default');
    });
});

describe('CISCO-BGP-005: IOS needs a destination that keeps the neighbour-change messages', () => {
    const parser = new SchemaAwareParser();
    const engine = new RuleEngine();
    const results = (config: string) => engine.run(parser.parse(config), [CiscoBgpLogNeighborChanges]);
    const run = (config: string) => results(config).filter((r) => !r.passed);
    // The shape of the batfish example network's IOS 15.2 border routers:
    // "bgp log-neighbor-changes", and "logging synchronous" only under the lines.
    const bgp = `version 15.2
hostname border1
!
router bgp 65001
 bgp log-neighbor-changes
 neighbor 192.0.2.2 remote-as 65002
!
line con 0
 logging synchronous
line vty 0 4
 logging synchronous
 login
!
`;
    const LOST = (why: string) =>
        `BGP neighbor changes are logged ("bgp log-neighbor-changes"), but the configuration has no logging buffer or syslog host line that keeps the messages (%BGP-5-ADJCHANGE, level 5): ${why}. Configure "logging buffered" or "logging host <address>" with a level of at least 5 (notifications).`;
    const DEFAULT_BUFFER = 'there is no "logging buffered" line, and whether the buffer is on by default varies by platform (off on most)';

    test('no logging destination line: reported (the device-written batfish border routers passed before)', () => {
        expect(run(bgp).map((r) => [r.level, r.message])).toEqual([['info', LOST(`${DEFAULT_BUFFER}, and no "logging host" is configured`)]]);
        // the console and terminal lines display messages and keep none
        expect(run(`${bgp}logging console debugging\nlogging monitor informational\n`)).toHaveLength(1);
    });

    test('every destination negated is reported, and "no logging on" overrides the buffer and the hosts', () => {
        const negated = `${bgp}no logging on\nno logging console\nno logging monitor\nno logging buffered\n`;
        expect(run(negated).map((r) => r.message)).toEqual([LOST('"no logging on" sends messages to the console only')]);
        expect(run(`${bgp}logging buffered 16384 informational\nlogging host 192.0.2.10\nno logging on\n`)).toHaveLength(1);
        expect(run(`${bgp}no logging on\nlogging on\nlogging host 192.0.2.10\n`)).toEqual([]);
        expect(run(`${bgp}no logging buffered\n`).map((r) => r.message)).toEqual([
            LOST('"no logging buffered" turns the buffer off, and no "logging host" is configured'),
        ]);
    });

    test('the buffer counts at its default level or at level 5 to 7', () => {
        for (const line of ['logging buffered', 'logging buffered 16384', 'logging buffered 16384 informational', 'logging buffered notifications', 'logging buffered 5']) {
            expect(run(`${bgp}${line}\n`)).toEqual([]);
        }
        expect(results(`${bgp}logging buffered 16384\n`).filter((r) => r.passed).map((r) => r.message)).toEqual([
            'BGP log-neighbor-changes is enabled, and the logging buffer keeps the messages.',
        ]);
        expect(run(`${bgp}logging buffered 16384 warnings\n`).map((r) => r.message)).toEqual([
            LOST('"logging buffered" keeps messages up to level 4 only, and no "logging host" is configured'),
        ]);
        expect(run(`${bgp}logging buffered 3\n`)).toHaveLength(1);
        // the later line wins
        expect(run(`${bgp}logging buffered warnings\nlogging buffered debugging\n`)).toEqual([]);
    });

    test('IOS discriminators can exclude BGP neighbor-change messages from a destination', () => {
        const drop = 'logging discriminator D1 mnemonics drops ^ADJCHANGE$\n';
        const buffer = 'logging buffered discriminator D1 informational\n';
        const host = 'logging host 192.0.2.10 discriminator D1\n';
        for (const dest of [buffer, host, buffer + host]) {
            expect(run(`${bgp}${drop}${dest}`)).toMatchObject([
                { level: 'info', message: expect.stringContaining('discriminator "D1" filters %BGP-5-ADJCHANGE') },
            ]);
        }
        expect(run(`${bgp}${drop}${buffer}logging host 192.0.2.11\n`)).toEqual([]);
        expect(run(`${bgp}${drop}logging host 192.0.2.10 vrf filtered\n`)).toEqual([]);
        const inVrfs = `${bgp}${drop}logging host 192.0.2.10 vrf management\nlogging host 192.0.2.10 vrf audit discriminator D1\n`;
        expect(run(inVrfs)).toEqual([]);
        expect(run(`${inVrfs}no logging host 192.0.2.10 vrf management\n`)[0]?.message).toContain('discriminator "D1" filters');
        expect(run(`${bgp}${drop.replace('drops', 'includes')}${buffer}`)).toEqual([]);
        expect(run(`${bgp}${drop.replace('mnemonics drops ^ADJCHANGE$', 'facility includes LINK')}${host}`)).toHaveLength(1);
        expect(run(`${bgp}${drop.replace('mnemonics drops ^ADJCHANGE$', 'severity drops 5')}${host}`)).toHaveLength(1);
        expect(run(`${bgp}${drop}${buffer}logging buffered notifications\n`)).toEqual([]);
    });

    test('an unresolved IOS filter leaves delivery unverified when it is the only destination', () => {
        const host = 'logging host ipv6 2001:db8::20 discriminator D1\n';
        expect(run(`${bgp}${host}`)[0]?.message).toContain('delivery unverified');
        expect(run(`${bgp}logging discriminator D1 msg-body drops Hold\n${host}`)[0]?.message).toContain('delivery unverified');
        expect(run(`${bgp}logging discriminator D1 mnemonics drops [Aa]DJCHANGE\n${host}`)[0]?.message).toContain('delivery unverified');
        expect(run(`${bgp}logging buffered informational\nlogging buffered filtered\n`)[0]?.message).toContain('delivery unverified');
        expect(run(`${bgp}${host}logging buffered notifications\n`)).toEqual([]);
        expect(run(`${bgp}logging discriminator OTHER mnemonics drops ADJCHANGE\nlogging buffered notifications\n`)).toEqual([]);
    });

    test('a syslog host counts at the default trap level (6) or a trap level of 5 to 7', () => {
        // as3core1 of the batfish example network: two hosts, no "logging trap"
        expect(run(`${bgp}logging host 192.0.2.10\nlogging host 198.51.100.10\n`)).toEqual([]);
        expect(results(`${bgp}logging host 192.0.2.10\n`).filter((r) => r.passed).map((r) => r.message)).toEqual([
            'BGP log-neighbor-changes is enabled, and a syslog host keeps the messages.',
        ]);
        expect(run(`${bgp}logging host 192.0.2.10 vrf Mgmt-intf\nlogging trap notifications\n`)).toEqual([]);
        expect(run(`${bgp}logging host ipv6 2001:db8::10\n`)).toEqual([]);
        // the older "logging <address>" form
        expect(run(`${bgp}logging 192.0.2.10\n`)).toEqual([]);
    });

    test('the older "logging <host>" form counts a dotted host name or an IPv6 address, never a keyword', () => {
        // a false info before: only an IPv4 address was read
        expect(run(`${bgp}logging syslog.example.com\n`)).toEqual([]);
        expect(run(`${bgp}logging Syslog.Example.com\nlogging trap notifications\n`)).toEqual([]);
        expect(run(`${bgp}logging 2001:db8::10\n`)).toEqual([]);
        expect(run(`${bgp}logging syslog.example.com\nno logging syslog.example.com\n`)).toHaveLength(1);
        // keywords and single words are not hosts
        for (const line of ['logging synchronous', 'logging origin-id hostname', 'logging source-interface Loopback0', 'logging userinfo', 'logging syslogsrv', 'logging 10.1.1']) {
            expect(run(`${bgp}${line}\n`)).toHaveLength(1);
        }
    });

    test('a syslog host keeps the messages unless "logging trap" is below 5', () => {
        expect(run(`${bgp}logging host 192.0.2.10\nlogging trap warnings\n`).map((r) => r.message)).toEqual([
            LOST(`${DEFAULT_BUFFER}, and "logging trap" sends messages up to level 4 only`),
        ]);
        expect(run(`${bgp}logging host 192.0.2.10\nno logging host 192.0.2.10\n`)).toHaveLength(1);
        expect(run(`${bgp}logging host 192.0.2.10\nlogging trap warnings\nlogging buffered informational\n`)).toEqual([]);
    });

    const TRAP_OFF =
        '"no logging trap" is read as turning logging to the syslog hosts off: Cisco\'s Catalyst switch configuration guides say it disables logging to syslog servers, while the ESM command reference says it returns the host level to its default';
    const LOST_TRAP = (why: string) =>
        `BGP neighbor changes are logged ("bgp log-neighbor-changes"), but the configuration has no logging buffer or syslog host line that keeps the messages (%BGP-5-ADJCHANGE, level 5): ${why}. Configure "logging buffered" with a level of at least 5 (notifications), or replace "no logging trap" with "logging trap notifications" or a less severe level.`;

    test('"no logging trap" beside a host: the hosts are not read as keeping the messages (it passed before)', () => {
        expect(run(`${bgp}logging host 192.0.2.10\nno logging trap\n`).map((r) => [r.level, r.message])).toEqual([['info', LOST_TRAP(`${DEFAULT_BUFFER}, and ${TRAP_OFF}`)]]);
        // after a level below 5 too, and in the older "logging <address>" form
        expect(run(`${bgp}logging host 192.0.2.10\nlogging trap warnings\nno logging trap\n`).map((r) => r.message)).toEqual([LOST_TRAP(`${DEFAULT_BUFFER}, and ${TRAP_OFF}`)]);
        expect(run(`${bgp}no logging trap\nlogging 198.51.100.10\nno logging buffered\n`).map((r) => r.message)).toEqual([
            LOST_TRAP(`"no logging buffered" turns the buffer off, and ${TRAP_OFF}`),
        ]);
    });

    test('"no logging trap" leaves the buffer judged, and a later "logging trap" line restores the hosts', () => {
        expect(results(`${bgp}logging host 192.0.2.10\nno logging trap\nlogging buffered 16384 informational\n`).map((r) => [r.passed, r.message])).toEqual([
            [true, 'BGP log-neighbor-changes is enabled, and the logging buffer keeps the messages.'],
        ]);
        expect(run(`${bgp}logging host 192.0.2.10\nno logging trap\nlogging trap notifications\n`)).toEqual([]);
        expect(run(`${bgp}logging host 192.0.2.10\nno logging trap\nlogging trap\n`)).toEqual([]);
        // without a host the finding is about the missing host, as before
        expect(run(`${bgp}no logging trap\n`).map((r) => r.message)).toEqual([LOST(`${DEFAULT_BUFFER}, and no "logging host" is configured`)]);
    });

    test('the unspecified address (0.0.0.0, ::) is not a syslog host (it counted before)', () => {
        const UNSPECIFIED = (address: string) => LOST(`${DEFAULT_BUFFER}, and the only syslog host given is the unspecified address ${address}, which names no host`);
        for (const [line, address] of [
            ['logging ::', '::'],
            ['logging 0.0.0.0', '0.0.0.0'],
            ['logging host 0.0.0.0', '0.0.0.0'],
            ['logging host ipv6 ::', '::'],
            ['logging host ipv6 0:0:0:0:0:0:0:0', '0:0:0:0:0:0:0:0'],
        ] as const) {
            expect(run(`${bgp}${line}\n`).map((r) => r.message)).toEqual([UNSPECIFIED(address)]);
        }
        // removed again: no host at all
        expect(run(`${bgp}logging 0.0.0.0\nno logging 0.0.0.0\n`).map((r) => r.message)).toEqual([LOST(`${DEFAULT_BUFFER}, and no "logging host" is configured`)]);
        // a real host beside it still keeps the messages; addresses that only contain zeros are hosts
        expect(run(`${bgp}logging host 0.0.0.0\nlogging host 192.0.2.10\n`)).toEqual([]);
        expect(run(`${bgp}logging host ipv6 2001:db8::10\nlogging ::\n`)).toEqual([]);
        expect(run(`${bgp}logging 10.0.0.1\n`)).toEqual([]);
        expect(run(`${bgp}logging host ipv6 ::1\n`)).toEqual([]);
    });
});

// ============================================================================
// CISCO-MGMT-009: NX-OS "feature telnet"
// ============================================================================

describe('CISCO-MGMT-009: NX-OS Telnet feature', () => {
    const message =
        'The Telnet server is enabled ("feature telnet"). Telnet sends credentials in clear text: run "no feature telnet" and use SSH ("feature ssh").';

    test('"feature telnet" fails at its own line', () => {
        const config = fixture('nxos/telnet-bgp.cfg');
        const out = failures(NxosTelnetFeature, config, CiscoNXOSSchema);
        expect(out).toHaveLength(1);
        expect(out[0]?.loc?.startLine).toBe(lineOf(config, 'feature telnet'));
        expect(out[0]?.loc?.startLine).toBe(1);
        expect(out[0]?.level).toBe('error');
        expect(out[0]?.message).toBe(message);
    });

    test('"no feature telnet" is not reported', () => {
        expect(failures(NxosTelnetFeature, 'hostname core-sw-01\nno feature telnet\nfeature ssh\n', CiscoNXOSSchema)).toEqual([]);
    });

    test('other features pass, and are evaluated', () => {
        const config = 'hostname core-sw-01\nfeature ssh\nfeature bgp\n';
        expect(failures(NxosTelnetFeature, config, CiscoNXOSSchema)).toEqual([]);
        const results = new RuleEngine().run(new SchemaAwareParser({ vendor: CiscoNXOSSchema }).parse(config), [NxosTelnetFeature]);
        expect(results.filter((r) => r.ruleId === 'CISCO-MGMT-009' && r.passed)).toHaveLength(2);
    });

    test('is a cisco-nxos rule only', () => {
        expect(getRulesByVendor('cisco-ios').some((r) => r.id === 'CISCO-MGMT-009')).toBe(false);
        expect(getRulesByVendor('cisco-nxos').some((r) => r.id === 'CISCO-MGMT-009')).toBe(true);
    });
});
