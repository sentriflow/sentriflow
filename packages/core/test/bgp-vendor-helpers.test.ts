// Helpers added for the ported Cisco IOS / Arista EOS rules: BGP neighbor resolution with peer-group
// inheritance, and two Arista helpers that missed current EOS syntax.

import { describe, expect, test } from 'bun:test';
import { AristaEOSSchema, CiscoNXOSSchema, SchemaAwareParser } from '../src';
import type { ConfigNode } from '../src';
import { findBgpNeighborCommand, resolveBgpNeighbors } from '../src/helpers/common';
import { cisco, arista } from '../src/helpers';

const iosNode = (config: string): ConfigNode => {
    const node = new SchemaAwareParser().parse(config)[0];
    if (!node) throw new Error('empty parse');
    return node;
};
const eosNode = (config: string): ConfigNode => {
    const first = new SchemaAwareParser({ vendor: AristaEOSSchema }).parse(config)[0];
    // A lone top-level command can come back wrapped in a virtual root.
    const node = first?.type === 'virtual_root' ? first.children[0] : first;
    if (!node) throw new Error('empty parse');
    return node;
};
const nxosNode = (config: string): ConfigNode => {
    const node = new SchemaAwareParser({ vendor: CiscoNXOSSchema }).parse(config)[0];
    if (!node) throw new Error('empty parse');
    return node;
};

describe('resolveBgpNeighbors', () => {
    test('IOS: a member inherits its peer-group lines; address-family lines are included', () => {
        const table = resolveBgpNeighbors(
            iosNode(`router bgp 65000
 neighbor PG peer-group
 neighbor PG remote-as 65001
 neighbor PG password s3cret
 neighbor 192.0.2.1 peer-group PG
 neighbor 192.0.2.2 remote-as 65000
 address-family ipv4
  neighbor 192.0.2.2 maximum-prefix 100
 exit-address-family
`)
        );
        expect([...table.neighbors.keys()].sort()).toEqual(['192.0.2.1', '192.0.2.2']);
        expect([...table.peerGroups.keys()]).toEqual(['PG']);
        expect([...table.peerGroupOf]).toEqual([['192.0.2.1', 'PG']]);

        const member = table.neighbors.get('192.0.2.1') ?? [];
        expect(findBgpNeighborCommand(member, 'password')?.id).toBe('neighbor PG password s3cret');
        expect(findBgpNeighborCommand(member, 'remote-as')?.params[3]).toBe('65001');

        const direct = table.neighbors.get('192.0.2.2') ?? [];
        expect(findBgpNeighborCommand(direct, 'maximum-prefix')).toBeDefined();
        expect(findBgpNeighborCommand(direct, 'password')).toBeUndefined();
    });

    test('EOS: "peer group" (two words) defines and assigns groups', () => {
        const table = resolveBgpNeighbors(
            eosNode(`router bgp 65000
   neighbor EVPN peer group
   neighbor EVPN remote-as 65100
   neighbor EVPN ttl maximum-hops 1
   neighbor 10.0.0.1 peer group EVPN
   vrf RED
      neighbor 10.9.9.9 remote-as 65200
`)
        );
        expect([...table.neighbors.keys()].sort()).toEqual(['10.0.0.1', '10.9.9.9']);
        const member = table.neighbors.get('10.0.0.1') ?? [];
        expect(findBgpNeighborCommand(member, 'ttl', 'maximum-hops')).toBeDefined();
        expect(findBgpNeighborCommand(member, 'ttl', 'maximum')).toBeUndefined();
    });

    test('negated lines are ignored and keyword matching is exact, not a substring', () => {
        const table = resolveBgpNeighbors(
            iosNode(`router bgp 65000
 neighbor 192.0.2.1 remote-as 65001
 neighbor 192.0.2.1 description password-less peer
 no neighbor 192.0.2.1 password x
`)
        );
        const cmds = table.neighbors.get('192.0.2.1') ?? [];
        expect(findBgpNeighborCommand(cmds, 'password')).toBeUndefined();
    });

    test('IOS: peer-session and peer-policy templates apply to neighbors that inherit them', () => {
        const table = resolveBgpNeighbors(
            iosNode(`router bgp 65001
 template peer-session EBGP
  remote-as 65002
  password 7 0822455D0A16
  ttl-security hops 1
 exit-peer-session
 template peer-policy EBGP-POL
  maximum-prefix 1000
 exit-peer-policy
 neighbor 198.51.100.1 inherit peer-session EBGP
 address-family ipv4
  neighbor 198.51.100.1 activate
  neighbor 198.51.100.1 inherit peer-policy EBGP-POL
 exit-address-family
`)
        );
        expect([...table.neighbors.keys()]).toEqual(['198.51.100.1']);
        const lines = table.neighbors.get('198.51.100.1') ?? [];
        expect(findBgpNeighborCommand(lines, 'remote-as')?.params[3]).toBe('65002');
        const password = findBgpNeighborCommand(lines, 'password');
        // Template lines are presented in neighbor form and keep the template line's location.
        expect(password?.params).toEqual(['neighbor', '198.51.100.1', 'password', '7', '0822455D0A16']);
        expect(password?.loc.startLine).toBe(3);
        expect(findBgpNeighborCommand(lines, 'ttl-security')).toBeDefined();
        expect(findBgpNeighborCommand(lines, 'maximum-prefix')?.params[3]).toBe('1000');
    });

    test('IOS: templates inherit from templates (nested, with sequence numbers); cycles terminate', () => {
        const table = resolveBgpNeighbors(
            iosNode(`router bgp 65001
 template peer-session BASE
  password 7 0822455D0A16
  inherit peer-session LOOP
 exit-peer-session
 template peer-session EDGE
  inherit peer-session BASE
  remote-as 65002
 exit-peer-session
 template peer-session LOOP
  inherit peer-session EDGE
 exit-peer-session
 template peer-policy LIMITS
  maximum-prefix 500
 exit-peer-policy
 template peer-policy EDGE-POL
  inherit peer-policy LIMITS 10
 exit-peer-policy
 neighbor 192.0.2.1 inherit peer-session EDGE
 neighbor 192.0.2.2 remote-as 65003
 address-family ipv4
  neighbor 192.0.2.1 inherit peer-policy EDGE-POL
 exit-address-family
`)
        );
        const edge = table.neighbors.get('192.0.2.1') ?? [];
        expect(findBgpNeighborCommand(edge, 'remote-as')?.params[3]).toBe('65002');
        expect(findBgpNeighborCommand(edge, 'password')).toBeDefined();
        expect(findBgpNeighborCommand(edge, 'maximum-prefix')?.params[3]).toBe('500');
        const plain = table.neighbors.get('192.0.2.2') ?? [];
        expect(findBgpNeighborCommand(plain, 'password')).toBeUndefined();
    });

    test('IPv6 neighbor keys are case- and form-insensitive', () => {
        const table = resolveBgpNeighbors(
            iosNode(`router bgp 65001
 neighbor 2001:DB8::2 remote-as 65003
 neighbor 2001:DB8::2 password 7 0822455D0A16
 address-family ipv6
  neighbor 2001:db8:0:0::2 activate
  neighbor 2001:0db8::0002 maximum-prefix 100
 exit-address-family
`)
        );
        expect([...table.neighbors.keys()]).toEqual(['2001:db8::2']);
        const lines = table.neighbors.get('2001:db8::2') ?? [];
        expect(findBgpNeighborCommand(lines, 'password')).toBeDefined();
        expect(findBgpNeighborCommand(lines, 'maximum-prefix')).toBeDefined();
    });

    test('a node without children yields empty tables', () => {
        const table = resolveBgpNeighbors(iosNode('router bgp 65000\n'));
        expect(table.neighbors.size).toBe(0);
        expect(table.peerGroups.size).toBe(0);
    });

    test('is exposed through the cisco and arista namespaces', () => {
        expect(cisco.resolveBgpNeighbors).toBe(resolveBgpNeighbors);
        expect(arista.resolveBgpNeighbors).toBe(resolveBgpNeighbors);
    });
});

describe('resolveBgpNeighbors: NX-OS neighbour sections and template peer', () => {
    test('a neighbor section keeps its header first and adds its lines, address-family included, in neighbor form', () => {
        const table = resolveBgpNeighbors(
            nxosNode(`router bgp 64512
  neighbor 198.51.100.1
    remote-as 64513
    password 3 5b4e2a8c1f0d9e7a
    address-family ipv4 unicast
      maximum-prefix 1000
`)
        );
        const ids = table.neighbors.get('198.51.100.1')?.map((l) => l.id) ?? [];
        expect(ids[0]).toBe('neighbor 198.51.100.1');
        expect(ids).toContain('neighbor 198.51.100.1 remote-as 64513');
        expect(ids).toContain('neighbor 198.51.100.1 password 3 5b4e2a8c1f0d9e7a');
        expect(ids).toContain('neighbor 198.51.100.1 address-family ipv4 unicast');
        expect(ids).toContain('neighbor 198.51.100.1 maximum-prefix 1000');
    });

    test('"inherit peer" applies a template peer', () => {
        const table = resolveBgpNeighbors(
            nxosNode(`router bgp 64512
  template peer EBGP
    remote-as 64513
    password 3 abc
  neighbor 198.51.100.1
    inherit peer EBGP
`)
        );
        const lines = table.neighbors.get('198.51.100.1') ?? [];
        expect(findBgpNeighborCommand(lines, 'remote-as')?.params[3]).toBe('64513');
        expect(findBgpNeighborCommand(lines, 'password')).toBeDefined();
    });

    test('a template peer passes on the template peer-session it inherits', () => {
        const table = resolveBgpNeighbors(
            nxosNode(`router bgp 64512
  template peer-session S
    password 3 abc
  template peer P
    remote-as 64513
    inherit peer-session S
  neighbor 198.51.100.1
    inherit peer P
`)
        );
        const lines = table.neighbors.get('198.51.100.1') ?? [];
        expect(findBgpNeighborCommand(lines, 'remote-as')?.params[3]).toBe('64513');
        expect(findBgpNeighborCommand(lines, 'password')).toBeDefined();
    });

    test('IOS single-line neighbors resolve as before', () => {
        const table = resolveBgpNeighbors(iosNode('router bgp 65000\n neighbor 192.0.2.1 remote-as 65001\n'));
        expect(table.neighbors.get('192.0.2.1')?.map((l) => l.id)).toEqual(['neighbor 192.0.2.1 remote-as 65001']);
    });
});

describe('arista.hasVrrpAuthentication', () => {
    test('accepts the current "vrrp N peer authentication" form and the older form', () => {
        expect(arista.hasVrrpAuthentication(eosNode('interface Vlan10\n   vrrp 1 peer authentication text k\n'))).toBe(true);
        expect(arista.hasVrrpAuthentication(eosNode('interface Vlan10\n   vrrp 1 authentication text k\n'))).toBe(true);
        expect(arista.hasVrrpAuthentication(eosNode('interface Vlan10\n   vrrp 1 ipv4 10.0.0.1\n'))).toBe(false);
    });
});

describe('arista.hasBgpGracefulRestart', () => {
    test('accepts the EOS "graceful-restart" command and the "bgp graceful-restart" form', () => {
        expect(arista.hasBgpGracefulRestart(eosNode('router bgp 65000\n   graceful-restart\n'))).toBe(true);
        expect(arista.hasBgpGracefulRestart(eosNode('router bgp 65000\n   graceful-restart restart-time 300\n'))).toBe(true);
        expect(arista.hasBgpGracefulRestart(eosNode('router bgp 65000\n   bgp graceful-restart\n'))).toBe(true);
        expect(arista.hasBgpGracefulRestart(eosNode('router bgp 65000\n   graceful-restart-helper\n'))).toBe(false);
        expect(arista.hasBgpGracefulRestart(eosNode('router bgp 65000\n   router-id 1.1.1.1\n'))).toBe(false);
    });
});

describe('arista.hasPlaintextPassword', () => {
    test('a typed (hashed) enable password is not cleartext; an untyped or type 0 one is', () => {
        expect(arista.hasPlaintextPassword(eosNode('enable password sha512 $6$abc$def\n'))).toBe(false);
        expect(arista.hasPlaintextPassword(eosNode('enable password 5 $1$abc$def\n'))).toBe(false);
        expect(arista.hasPlaintextPassword(eosNode('enable password Cleartext1\n'))).toBe(true);
        expect(arista.hasPlaintextPassword(eosNode('enable password 0 Cleartext1\n'))).toBe(true);
        expect(arista.hasPlaintextPassword(eosNode('username a secret 0 Cleartext1\n'))).toBe(true);
    });

    test('the password helpers also read a programmatic node without recorded words', () => {
        const node = eosNode('username netops role network-admin secret sha512 $6$example\n');
        expect(arista.hasStrongPasswordEncryption({ ...node, words: [] })).toBe(true);
        expect(arista.hasStrongPasswordEncryption({ ...node, id: 'enable secret sha512 "unclosed', words: [] })).toBe(false);
        expect(arista.hasPlaintextPassword({ ...node, id: 'enable password 0 ExampleKey', words: [] })).toBe(true);
    });
});

describe('arista.hasHttpsTransport', () => {
    test('reads protocol https and transport https, not their "no" forms', () => {
        expect(arista.hasHttpsTransport(eosNode('management api http-commands\n   protocol https\n'))).toBe(true);
        expect(arista.hasHttpsTransport(eosNode('management api http-commands\n   protocol https port 8443\n'))).toBe(true);
        expect(arista.hasHttpsTransport(eosNode('management api http-commands\n   transport https\n'))).toBe(true);
        expect(arista.hasHttpsTransport(eosNode('management api http-commands\n   no protocol https\n'))).toBe(false);
        expect(arista.hasHttpsTransport(eosNode('management api http-commands\n   no transport https\n'))).toBe(false);
        expect(arista.hasHttpsTransport(eosNode('management api http-commands\n   protocol http\n'))).toBe(false);
    });
});

describe('arista.isExternalInterface', () => {
    const withDescription = (text: string) => eosNode(`interface Ethernet1\n   description ${text}\n`);

    test('matches whole description words, also when joined by "_" or "-"', () => {
        expect(arista.isExternalInterface(withDescription('Internet transit'))).toBe(true);
        expect(arista.isExternalInterface(withDescription('WAN_ISP-A'))).toBe(true);
        expect(arista.isExternalInterface(withDescription('eBGP peering to AS64500'))).toBe(true);
    });

    test('numbered keywords still match ("WAN1", "ISP2")', () => {
        expect(arista.isExternalInterface(withDescription('WAN1 - Comcast'))).toBe(true);
        expect(arista.isExternalInterface(withDescription('ISP2 backup'))).toBe(true);
    });

    test('a fabric uplink or a word containing a keyword is not external', () => {
        expect(arista.isExternalInterface(withDescription('P2P_UPLINK_TO_DC1-SPINE1_Ethernet6'))).toBe(false);
        expect(arista.isExternalInterface(withDescription('display wall'))).toBe(false);
        expect(arista.isExternalInterface(eosNode('interface Ethernet1\n   no switchport\n'))).toBe(false);
    });
});

describe('cisco.isWanInterface / cisco.isExternalFacing', () => {
    const withDescription = (text: string) => iosNode(`interface GigabitEthernet0/0\n description ${text}\n`);

    test('match whole description words, also when joined by "_" or "-"', () => {
        expect(cisco.isWanInterface(withDescription('WAN: ISP-A'))).toBe(true);
        expect(cisco.isWanInterface(withDescription('INTERNET_EDGE'))).toBe(true);
        expect(cisco.isWanInterface(withDescription('to border router'))).toBe(true);
        expect(cisco.isExternalFacing(withDescription('WAN: ISP-A'))).toBe(true);
        expect(cisco.isExternalFacing(withDescription('DMZ-SERVERS'))).toBe(true);
        expect(cisco.isExternalFacing(withDescription('Internet transit'))).toBe(true);
    });

    test('numbered keywords still match ("WAN1", "ISP2", "WAN-1", "ISP_A")', () => {
        for (const text of ['WAN1 - Comcast circuit 12345', 'ISP2 backup', 'WAN-1', 'ISP_A', '2ISP uplink']) {
            expect(cisco.isWanInterface(withDescription(text))).toBe(true);
            expect(cisco.isExternalFacing(withDescription(text))).toBe(true);
        }
        expect(cisco.isExternalFacing(withDescription('DMZ2-SERVERS'))).toBe(true);
        expect(cisco.isWanInterface(withDescription('EDGE01'))).toBe(true);
    });

    test('a word that merely contains a keyword is not a sign', () => {
        const lan = withDescription('Uplink to DISPLAY-WALL controller (knowledge base lan)');
        expect(cisco.isWanInterface(lan)).toBe(false);
        expect(cisco.isExternalFacing(lan)).toBe(false);
        expect(cisco.isWanInterface(withDescription('swan-lake printers'))).toBe(false);
        expect(cisco.isExternalFacing(withDescription('crisp-lab'))).toBe(false);
        expect(cisco.isWanInterface(withDescription('swan2-lake printers'))).toBe(false);
        expect(cisco.isExternalFacing(withDescription('crisp2-lab display3'))).toBe(false);
        expect(cisco.isWanInterface(iosNode('interface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n'))).toBe(false);
    });
});
