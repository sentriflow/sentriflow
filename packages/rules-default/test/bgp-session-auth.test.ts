// BGP session authentication by session type (gecko#43): eBGP peers without
// TCP-AO or TCP MD5 are warnings (BCP 194 / RFC 7454 section 5.1); iBGP peers
// without it are info hints. TCP-AO counts as authentication.

import { describe, expect, test } from 'bun:test';
import { AristaEOSSchema, CiscoNXOSSchema, RuleEngine, SchemaAwareParser, ruleAppliesToVendor } from '@sentriflow/core';
import type { IRule, RuleResult, VendorSchema } from '@sentriflow/core';
import { CiscoBgpNeighborAuthentication, CiscoBgpTtlSecurity } from '../src/cisco/ios-rules';
import { EosBgpNeighborAuthentication, EosBgpTtlSecurity } from '../src/arista/eos-rules';
import { fixture, lineOf } from './helpers/rule-test';

const failures = (rule: IRule, config: string, vendor?: VendorSchema): RuleResult[] => {
    const nodes = (vendor ? new SchemaAwareParser({ vendor }) : new SchemaAwareParser()).parse(config);
    return new RuleEngine()
        .run(nodes, [rule])
        .filter((r) => r.ruleId === rule.id && !r.passed);
};
const summary = (results: RuleResult[]): string[] => results.map((r) => `${r.level} ${r.message}`);

describe('CISCO-BGP-002: BGP session authentication by session type', () => {
    const ios = (config: string) => failures(CiscoBgpNeighborAuthentication, config);

    test('an eBGP peer without authentication is a warning that names TCP-AO and MD5', () => {
        const out = ios(`router bgp 65000
 neighbor 192.0.2.1 remote-as 65001
`);
        expect(summary(out)).toEqual([
            'warning eBGP neighbor 192.0.2.1 (AS 65001) has no session authentication. Configure TCP-AO ("neighbor 192.0.2.1 ao <key-chain>") or TCP MD5 ("neighbor 192.0.2.1 password <key>") on the neighbor, its peer-group or peer-session template.',
        ]);
        expect(out[0]?.loc?.startLine).toBe(1); // 0-based: the neighbor line
    });

    test('an iBGP peer without authentication is an info hint', () => {
        const out = ios(`router bgp 65000
 neighbor 10.0.0.2 remote-as 65000
 neighbor 10.0.0.2 update-source Loopback0
`);
        expect(summary(out)).toEqual([
            'info iBGP neighbor 10.0.0.2 has no session authentication. Optional inside one AS; consider TCP-AO ("neighbor 10.0.0.2 ao <key-chain>") or TCP MD5 ("neighbor 10.0.0.2 password <key>").',
        ]);
    });

    test('remote-as inherited from a peer-group decides the session type', () => {
        const out = ios(`router bgp 65000
 neighbor IBGP peer-group
 neighbor IBGP remote-as 65000
 neighbor EBGP peer-group
 neighbor EBGP remote-as 64999
 neighbor 10.0.0.2 peer-group IBGP
 neighbor 192.0.2.1 peer-group EBGP
`);
        expect(out.map((r) => `${r.level} ${r.message.split(' has ')[0]}`)).toEqual([
            'info iBGP neighbor 10.0.0.2',
            'warning eBGP neighbor 192.0.2.1 (AS 64999)',
        ]);
    });

    test('remote-as inherited from a peer-session template decides the session type', () => {
        const out = ios(`router bgp 65000
 template peer-session CORE
  remote-as 65000
  update-source Loopback0
 exit-peer-session
 neighbor 10.0.0.3 inherit peer-session CORE
`);
        expect(out.map((r) => r.level)).toEqual(['info']);
    });

    test('TCP-AO on the neighbor, its peer-group or its peer-session template is authentication', () => {
        expect(
            ios(`router bgp 65000
 neighbor 192.0.2.1 remote-as 65001
 neighbor 192.0.2.1 ao BGP-KEYS include-tcp-options
 neighbor EBGP peer-group
 neighbor EBGP remote-as 65002
 neighbor EBGP ao BGP-KEYS
 neighbor 192.0.2.5 peer-group EBGP
 template peer-session AO
  ao BGP-KEYS include-tcp-options accept-ao-mismatch-connections
 exit-peer-session
 neighbor 192.0.2.9 remote-as 65003
 neighbor 192.0.2.9 inherit peer-session AO
`)
        ).toEqual([]);
    });

    test('an MD5 password from a peer-session template still counts', () => {
        expect(
            ios(`router bgp 65000
 template peer-session EBGP
  password 7 0822455D0A16
 exit-peer-session
 neighbor 192.0.2.1 remote-as 65001
 neighbor 192.0.2.1 inherit peer-session EBGP
`)
        ).toEqual([]);
    });

    test('local-as sets the AS the session is judged against', () => {
        const out = ios(`router bgp 65000
 neighbor 10.0.0.2 remote-as 65100
 neighbor 10.0.0.2 local-as 65100
 neighbor 192.0.2.1 remote-as 65000
 neighbor 192.0.2.1 local-as 65200 no-prepend replace-as
`);
        expect(out.map((r) => `${r.level} ${r.message.split(' has ')[0]}`)).toEqual([
            'info iBGP neighbor 10.0.0.2',
            'warning eBGP neighbor 192.0.2.1 (AS 65000)',
        ]);
    });

    test('asdot and asplain notations of the same AS are iBGP', () => {
        const out = ios(`router bgp 1.10
 neighbor 10.0.0.2 remote-as 65546
`);
        expect(out.map((r) => r.level)).toEqual(['info']);
    });

    test('a confederation peer (another member AS) is a warning, labelled as such', () => {
        const out = ios(`router bgp 65001
 bgp confederation identifier 100
 bgp confederation peers 65002 65003
 neighbor 10.0.0.2 remote-as 65002
`);
        expect(summary(out)).toEqual([
            'warning Confederation eBGP neighbor 10.0.0.2 (member AS 65002) has no session authentication. Configure TCP-AO ("neighbor 10.0.0.2 ao <key-chain>") or TCP MD5 ("neighbor 10.0.0.2 password <key>") on the neighbor, its peer-group or peer-session template.',
        ]);
    });

    test('per-VRF address-family neighbors are judged too', () => {
        const out = ios(`router bgp 65000
 address-family ipv4 vrf CUST-A
  neighbor 203.0.113.2 remote-as 65010
  neighbor 203.0.113.2 activate
  neighbor 10.9.9.9 remote-as 65000
  neighbor 10.9.9.9 activate
 exit-address-family
`);
        expect(out.map((r) => `${r.level} ${r.message.split(' has ')[0]}`)).toEqual([
            'warning eBGP neighbor 203.0.113.2 (AS 65010)',
            'info iBGP neighbor 10.9.9.9',
        ]);
    });

    test('local-as on a neighbor in a VRF address family applies to that neighbor', () => {
        // IOS / IOS XE have no VRF-wide local AS: "neighbor ... local-as" is the per-VRF form.
        const out = ios(`router bgp 65000
 address-family ipv4 vrf CUST-A
  neighbor 10.1.0.1 remote-as 65000
  neighbor 10.1.0.1 local-as 65500 no-prepend replace-as
  neighbor 10.1.0.2 remote-as 65500
  neighbor 10.1.0.2 local-as 65500
 exit-address-family
`);
        expect(out.map((r) => `${r.level} ${r.message.split(' has ')[0]}`)).toEqual([
            'warning eBGP neighbor 10.1.0.1 (AS 65000)',
            'info iBGP neighbor 10.1.0.2',
        ]);
    });

    test('a session type that cannot be determined is treated as eBGP', () => {
        const out = ios(`router bgp 65000
 neighbor 192.0.2.1 remote-as BOGUS
`);
        expect(out.map((r) => r.level)).toEqual(['warning']);
        expect(out[0]?.message).toStartWith(
            'BGP neighbor 192.0.2.1 (session type unknown, treated as eBGP) has no session authentication.'
        );
    });
});

describe('ARISTA-BGP-001: BGP session authentication by session type', () => {
    const eos = (config: string) => failures(EosBgpNeighborAuthentication, config, AristaEOSSchema);

    test('an eBGP peer without authentication is a warning that names TCP-AO and MD5', () => {
        const out = eos(`router bgp 65101
   neighbor 192.0.2.1 remote-as 65001
`);
        expect(summary(out)).toEqual([
            'warning eBGP neighbor 192.0.2.1 (AS 65001) has no session authentication. Configure TCP MD5 ("neighbor 192.0.2.1 password <key>") or TCP-AO ("neighbor 192.0.2.1 password shared-secret profile <profile> algorithm aes-128-cmac-96") on the neighbor or its peer group.',
        ]);
        expect(out[0]?.loc?.startLine).toBe(1); // 0-based: the neighbor line
    });

    test('an iBGP peer group without authentication gives info hints for its members', () => {
        const out = eos(`router bgp 65101
   neighbor EVPN-OVERLAY peer group
   neighbor EVPN-OVERLAY remote-as 65101
   neighbor EVPN-OVERLAY update-source Loopback0
   neighbor 10.255.0.1 peer group EVPN-OVERLAY
   neighbor 10.255.0.2 peer group EVPN-OVERLAY
`);
        expect(summary(out)).toEqual([
            'info iBGP neighbor 10.255.0.1 has no session authentication. Optional inside one AS; consider TCP MD5 ("neighbor 10.255.0.1 password <key>") or TCP-AO ("neighbor 10.255.0.1 password shared-secret profile <profile> algorithm aes-128-cmac-96").',
            'info iBGP neighbor 10.255.0.2 has no session authentication. Optional inside one AS; consider TCP MD5 ("neighbor 10.255.0.2 password <key>") or TCP-AO ("neighbor 10.255.0.2 password shared-secret profile <profile> algorithm aes-128-cmac-96").',
        ]);
    });

    test('TCP-AO (password shared-secret profile) on the neighbor or its peer group is authentication', () => {
        expect(
            eos(`router bgp 65101
   neighbor UNDERLAY peer group
   neighbor UNDERLAY remote-as 65001
   neighbor UNDERLAY password shared-secret profile BGP algorithm hmac-sha1-96
   neighbor 192.0.2.1 peer group UNDERLAY
   neighbor 192.0.2.5 remote-as 65002
   neighbor 192.0.2.5 password shared-secret profile BGP algorithm aes-128-cmac-96
   neighbor 192.0.2.9 remote-as 65003
   neighbor 192.0.2.9 password 7 Q4fqtbqcZ7oQuKfuWtNGRQ==
`)
        ).toEqual([]);
    });

    test('a neighbor remote-as overrides the one of its peer group', () => {
        const out = eos(`router bgp 65101
   neighbor SPINES peer group
   neighbor SPINES remote-as 65101
   neighbor 192.0.2.1 peer group SPINES
   neighbor 192.0.2.1 remote-as 65200
`);
        expect(out.map((r) => `${r.level} ${r.message.split(' has ')[0]}`)).toEqual([
            'warning eBGP neighbor 192.0.2.1 (AS 65200)',
        ]);
    });

    test('local-as sets the AS the session is judged against', () => {
        const out = eos(`router bgp 65101
   neighbor 10.0.0.2 remote-as 65300
   neighbor 10.0.0.2 local-as 65300 no-prepend replace-as
`);
        expect(out.map((r) => r.level)).toEqual(['info']);
    });

    test('a confederation peer is a warning, labelled as such', () => {
        const out = eos(`router bgp 65001
   bgp confederation identifier 100
   bgp confederation peers 65002-65004
   neighbor 10.0.0.2 remote-as 65003
`);
        expect(out.map((r) => `${r.level} ${r.message.split(' has ')[0]}`)).toEqual([
            'warning Confederation eBGP neighbor 10.0.0.2 (member AS 65003)',
        ]);
    });

    test('VRF neighbors are judged too', () => {
        const out = eos(`router bgp 65101
   vrf TENANT-A
      neighbor 203.0.113.2 remote-as 65010
      neighbor 10.0.0.9 remote-as 65101
`);
        expect(out.map((r) => `${r.level} ${r.message.split(' has ')[0]}`)).toEqual([
            'warning eBGP neighbor 203.0.113.2 (AS 65010)',
            'info iBGP neighbor 10.0.0.9',
        ]);
    });

    test('a VRF local-as is the AS the VRF neighbors are judged against', () => {
        const out = eos(`router bgp 65000
   vrf TEN
      local-as 65500
      neighbor 10.1.0.1 remote-as 65000
      neighbor 10.1.0.2 remote-as 65500
`);
        expect(out.map((r) => `${r.level} ${r.message.split(' has ')[0]}`)).toEqual([
            'warning eBGP neighbor 10.1.0.1 (AS 65000)',
            'info iBGP neighbor 10.1.0.2',
        ]);
    });

    test('a VRF local-as applies to its own VRF only', () => {
        const out = eos(`router bgp 65000
   neighbor 10.0.0.1 remote-as 65000
   vrf TEN
      local-as 65500
      neighbor 10.1.0.1 remote-as 65500
   vrf OTHER
      neighbor 10.2.0.1 remote-as 65000
      neighbor 10.2.0.2 remote-as 65500
`);
        expect(out.map((r) => `${r.level} ${r.message.split(' has ')[0]}`)).toEqual([
            'info iBGP neighbor 10.0.0.1',
            'info iBGP neighbor 10.1.0.1',
            'info iBGP neighbor 10.2.0.1',
            'warning eBGP neighbor 10.2.0.2 (AS 65500)',
        ]);
    });

    test('a neighbor local-as overrides the VRF local-as', () => {
        const out = eos(`router bgp 65000
   vrf TEN
      local-as 65500
      neighbor 10.1.0.3 remote-as 65300
      neighbor 10.1.0.3 local-as 65300 no-prepend replace-as
`);
        expect(out.map((r) => r.level)).toEqual(['info']);
    });

    test('a VRF neighbor in a global peer group is judged against the VRF local-as', () => {
        const out = eos(`router bgp 65000
   neighbor TENANT peer group
   neighbor TENANT remote-as 65500
   vrf TEN
      local-as 65500
      neighbor 10.1.0.4 peer group TENANT
`);
        expect(out.map((r) => `${r.level} ${r.message.split(' has ')[0]}`)).toEqual(['info iBGP neighbor 10.1.0.4']);
    });

    test('"remote-as internal" is not an EOS form: session type unknown, treated as eBGP', () => {
        const out = eos(`router bgp 65000
   neighbor 10.0.0.1 remote-as internal
`);
        expect(out.map((r) => r.level)).toEqual(['warning']);
        expect(out[0]?.message).toStartWith('BGP neighbor 10.0.0.1 (session type unknown, treated as eBGP)');
    });
});

// NX-OS configures a neighbor as a section ("neighbor <ip>" with "remote-as" and
// "password" under it) and shares settings through "template peer" and
// "template peer-session" (gecko#60, Gap 3).
describe('CISCO-BGP-002 on NX-OS', () => {
    const nxos = (config: string) => failures(CiscoBgpNeighborAuthentication, config, CiscoNXOSSchema);

    test('an eBGP neighbor section without a password is a warning on its neighbor line', () => {
        const cfg = fixture('nxos/telnet-bgp.cfg');
        const out = nxos(cfg);
        expect(summary(out)).toEqual([
            'warning eBGP neighbor 198.51.100.1 (AS 64513) has no session authentication. Configure TCP MD5 ("password <key>") under "neighbor 198.51.100.1", its "template peer" or "template peer-session".',
        ]);
        expect(lineOf(cfg, 'neighbor 198.51.100.1')).toBe(6);
        expect(out[0]?.loc?.startLine).toBe(lineOf(cfg, 'neighbor 198.51.100.1'));
    });

    test('an iBGP neighbor section without a password is an info hint', () => {
        expect(
            summary(
                nxos(`router bgp 64512
  neighbor 10.0.0.2
    remote-as 64512
    address-family ipv4 unicast
`)
            )
        ).toEqual([
            'info iBGP neighbor 10.0.0.2 has no session authentication. Optional inside one AS; consider TCP MD5 ("password <key>").',
        ]);
    });

    test('a password from a template peer counts', () => {
        expect(
            nxos(`router bgp 64512
  template peer EBGP
    remote-as 64513
    password 3 5b4e2a8c1f0d9e7a
  neighbor 198.51.100.1
    inherit peer EBGP
`)
        ).toEqual([]);
    });

    test('a password from a template peer-session inherited by a template peer counts', () => {
        expect(
            nxos(`router bgp 64512
  template peer-session SESS
    password 3 5b4e2a8c1f0d9e7a
  template peer EBGP
    remote-as 64513
    inherit peer-session SESS
  neighbor 198.51.100.1
    inherit peer EBGP
`)
        ).toEqual([]);
    });

    test('a neighbor section under a vrf is judged too', () => {
        const cfg = `router bgp 64512
  vrf RED
    neighbor 192.0.2.9
      remote-as 64600
`;
        const out = nxos(cfg);
        expect(out.map((r) => r.level)).toEqual(['warning']);
        expect(out[0]?.loc?.startLine).toBe(lineOf(cfg, 'neighbor 192.0.2.9'));
    });

    test('"neighbor <ip> remote-as <as>" with the password under it is authenticated', () => {
        expect(
            nxos(`router bgp 64512
  neighbor 192.0.2.5 remote-as 64513
    password 3 5b4e2a8c1f0d9e7a
`)
        ).toEqual([]);
    });

    test('applies to NX-OS', () => {
        expect(ruleAppliesToVendor(CiscoBgpNeighborAuthentication, 'cisco-nxos')).toBe(true);
    });
});

// The TTL-security rules list single-hop eBGP peers by the same session type as
// the authentication rules (local-as and asdot included).
describe('CISCO-BGP-003 / ARISTA-BGP-002: eBGP by session type', () => {
    const ttlPeers = (rule: IRule, config: string, vendor?: VendorSchema): string[] =>
        failures(rule, config, vendor).map((r) => /neighbor (\S+)|peer (\S+)/.exec(r.message)?.slice(1).find(Boolean) ?? '');

    test('IOS: a neighbor local-as decides whether the session is eBGP', () => {
        expect(
            ttlPeers(
                CiscoBgpTtlSecurity,
                `router bgp 65000
 neighbor 10.0.0.1 remote-as 65000
 neighbor 10.0.0.1 local-as 65100
 neighbor 10.0.0.2 remote-as 65100
 neighbor 10.0.0.2 local-as 65100
 neighbor 10.0.0.3 remote-as 0.65000
`
            )
        ).toEqual(['10.0.0.1']);
    });

    test('EOS: a neighbor local-as and a VRF local-as decide whether the session is eBGP', () => {
        expect(
            ttlPeers(
                EosBgpTtlSecurity,
                `router bgp 65000
   neighbor 10.0.0.1 remote-as 65000
   neighbor 10.0.0.1 local-as 65100 no-prepend replace-as
   neighbor 10.0.0.2 remote-as 65100
   neighbor 10.0.0.2 local-as 65100 no-prepend replace-as
   vrf TEN
      local-as 65500
      neighbor 10.1.0.1 remote-as 65000
      neighbor 10.1.0.2 remote-as 65500
`,
                AristaEOSSchema
            )
        ).toEqual(['10.0.0.1', '10.1.0.1']);
    });
});
