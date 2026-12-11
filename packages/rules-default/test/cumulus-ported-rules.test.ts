// packages/rules-default/test/cumulus-ported-rules.test.ts
// Cumulus Linux ported rules.
// Basic fail/pass fixtures live in fixture-coverage.test.ts; this file covers
// defaults, context-dependent cases and the corrections made while porting.

import { describe, test, expect } from 'bun:test';
import { SchemaAwareParser, CumulusLinuxSchema, RuleEngine } from '@sentriflow/core';
import type { IRule, RuleResult } from '@sentriflow/core';
import {
  allCumulusRules,
  CumulusManagementVrf,
  CumulusUplinkMtu,
  CumulusRootGuard,
  CumulusAvoidDefaultVlan,
  CumulusMlagPeerConfig,
  CumulusMlagSysMacRange,
  CumulusMlagBondClagId,
  CumulusMlagVrr,
  CumulusBgpBfd,
  CumulusBgpMultipath,
  CumulusEvpnLoopbackTunnelip,
  CumulusVniSecuritySettings,
  CumulusVniBpduFilter,
  CumulusVniVxlanId,
  CumulusEvpnAnycastIp,
  CumulusStormControl,
} from '../src/cumulus/cumulus-rules';

const run = (rule: IRule, config: string): RuleResult[] =>
  new RuleEngine()
    .run(new SchemaAwareParser({ vendor: CumulusLinuxSchema }).parse(config), [rule])
    .filter((r) => r.ruleId === rule.id);

const failures = (rule: IRule, config: string): RuleResult[] => run(rule, config).filter((r) => !r.passed);

const lineOf = (config: string, needle: string): number => config.split('\n').findIndex((l) => l.includes(needle));

describe('Cumulus ported rules: registration', () => {
  test('all ported rules are exported in allCumulusRules', () => {
    const ids = new Set(allCumulusRules.map((r) => r.id));
    for (const id of [
      'CUM-MGMT-001', 'CUM-IF-004', 'CUM-IF-005', 'CUM-VLAN-003',
      'CUM-MLAG-002', 'CUM-MLAG-003', 'CUM-MLAG-004', 'CUM-MLAG-005',
      'CUM-BGP-004', 'CUM-BGP-005',
      'CUM-EVPN-001', 'CUM-EVPN-002', 'CUM-EVPN-003', 'CUM-EVPN-004', 'CUM-EVPN-005',
      'CUM-DATA-001',
    ]) {
      expect(ids.has(id)).toBe(true);
    }
  });
});

describe('CUM-MGMT-001: management VRF', () => {
  test('eth0 without vrf mgmt fails as absent config at the iface line', () => {
    const config = `auto eth0
iface eth0 inet dhcp
    address 192.168.0.11/24`;
    const f = failures(CumulusManagementVrf, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.loc?.startLine).toBe(1);
  });

  test('eth0 in another VRF fails at the vrf line', () => {
    const config = `iface eth0 inet dhcp
    vrf mgmtx`;
    const f = failures(CumulusManagementVrf, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(1);
    expect(f[0]?.absent).toBeUndefined();
  });

  test('other interfaces are not judged', () => {
    expect(failures(CumulusManagementVrf, `iface swp1\n    alias x`)).toEqual([]);
    expect(failures(CumulusManagementVrf, `iface mgmt\n    vrf-table auto`)).toEqual([]);
  });
});

describe('CUM-IF-004: uplink MTU', () => {
  test('an absent MTU passes (ifupdown2 default 9216)', () => {
    expect(failures(CumulusUplinkMtu, `iface swp51\n    alias Uplink`)).toEqual([]);
  });

  test('uplink names match whole names only', () => {
    expect(failures(CumulusUplinkMtu, `iface swp150\n    mtu 1500`)).toEqual([]);
    expect(failures(CumulusUplinkMtu, `iface swp52s1\n    mtu 1500`)).toHaveLength(1);
  });

  test('a low MTU is reported at the mtu line', () => {
    const config = `iface swp51\n    alias Uplink\n    mtu 1500`;
    const f = failures(CumulusUplinkMtu, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(2);
  });
});

describe('CUM-IF-005: root guard', () => {
  test('reads mstpctl-portrestrrole, not restricted TCN', () => {
    expect(failures(CumulusRootGuard, `iface swp10\n    bridge-access 100\n    mstpctl-portrestrtcn yes`)).toHaveLength(1);
    expect(failures(CumulusRootGuard, `iface swp10\n    bridge-access 100\n    mstpctl-portrestrrole yes`)).toEqual([]);
  });

  test('an access port with BPDU guard needs no root guard', () => {
    expect(failures(CumulusRootGuard, `iface swp10\n    bridge-access 100\n    mstpctl-bpduguard yes`)).toEqual([]);
  });

  test('explicit restrrole no is reported at its line', () => {
    const f = failures(CumulusRootGuard, `iface swp10\n    bridge-access 100\n    mstpctl-portrestrrole no`);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(2);
  });
});

describe('CUM-VLAN-003: default VLAN 1', () => {
  test('VLAN 1 inside a bridge-vids range is found', () => {
    const f = failures(CumulusAvoidDefaultVlan, `iface br_default\n    bridge-vlan-aware yes\n    bridge-vids 1-20`);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(2);
  });

  test('bridge-vids 10-20 or 11 do not contain VLAN 1', () => {
    expect(failures(CumulusAvoidDefaultVlan, `iface br_default\n    bridge-vids 10-20 11 100`)).toEqual([]);
  });

  test('bridge-access 10 and bridge-access 100 are not VLAN 1', () => {
    expect(failures(CumulusAvoidDefaultVlan, `iface swp1\n    bridge-access 10`)).toEqual([]);
    expect(failures(CumulusAvoidDefaultVlan, `iface swp1\n    bridge-access 100`)).toEqual([]);
  });

  test('bridge-pvid 1 alone (the default native VLAN) passes', () => {
    expect(failures(CumulusAvoidDefaultVlan, `iface br_default\n    bridge-vids 10 20\n    bridge-pvid 1`)).toEqual([]);
  });
});

describe('CUM-MLAG-002 / CUM-MLAG-003: peerlink.4094', () => {
  test('missing settings are listed once, as absent config', () => {
    const f = failures(CumulusMlagPeerConfig, `iface peerlink.4094\n    clagd-peer-ip linklocal`);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.message).toContain('clagd-backup-ip');
    expect(f[0]?.message).toContain('clagd-sys-mac');
  });

  test('backup IP without a VRF is accepted (VRF is optional)', () => {
    const config = `iface peerlink.4094
    clagd-peer-ip linklocal
    clagd-backup-ip 10.10.10.2
    clagd-sys-mac 44:38:39:FF:00:AA`;
    expect(failures(CumulusMlagPeerConfig, config)).toEqual([]);
  });

  test('only peerlink.4094 itself is judged', () => {
    expect(failures(CumulusMlagPeerConfig, `iface peerlink.40945\n    alias x`)).toEqual([]);
  });

  test('system MAC must be a full MAC in 44:38:39:ff:xx:xx', () => {
    expect(failures(CumulusMlagSysMacRange, `iface peerlink.4094\n    clagd-sys-mac 44:38:39:FF:00:AA`)).toEqual([]);
    expect(failures(CumulusMlagSysMacRange, `iface peerlink.4094\n    clagd-sys-mac 44:38:39:ff:`)).toHaveLength(1);
    expect(failures(CumulusMlagSysMacRange, `iface peerlink.4094\n    clagd-sys-mac 44:38:39:be:ef:aa`)).toHaveLength(1);
  });
});

describe('CUM-MLAG-004: clag-id range', () => {
  test('clag-id 0 (MLAG disabled on the bond) and 65535 are valid', () => {
    expect(failures(CumulusMlagBondClagId, `iface bond1\n    bond-slaves swp1\n    clag-id 0`)).toEqual([]);
    expect(failures(CumulusMlagBondClagId, `iface server01\n    bond-slaves swp1\n    clag-id 65535`)).toEqual([]);
  });

  test('out-of-range and non-numeric clag-id fail at the clag-id line, any bond name', () => {
    const f = failures(CumulusMlagBondClagId, `iface server01\n    bond-slaves swp1\n    clag-id 65536`);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(2);
    expect(failures(CumulusMlagBondClagId, `iface bond1\n    clag-id abc`)).toHaveLength(1);
  });
});

describe('CUM-MLAG-005: VRR on SVIs', () => {
  test('is not judged without MLAG peering in the configuration', () => {
    expect(failures(CumulusMlagVrr, `iface vlan10\n    address 10.1.10.2/24`)).toEqual([]);
  });

  test('VRRP is an accepted alternative to VRR', () => {
    const config = `iface peerlink.4094
    clagd-peer-ip linklocal

iface vlan10
    address 10.1.10.2/24
    vrrp 1 10.1.10.1/24`;
    expect(failures(CumulusMlagVrr, config)).toEqual([]);
  });
});

describe('CUM-BGP-004: BFD per neighbor', () => {
  test('a neighbor inherits BFD from its peer group', () => {
    const config = `router bgp 65101
 neighbor fabric peer-group
 neighbor fabric remote-as external
 neighbor fabric bfd 4 400 400
 neighbor swp51 interface peer-group fabric
 neighbor 10.0.0.1 remote-as 65200`;
    const f = failures(CumulusBgpBfd, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.message).toContain('10.0.0.1');
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'neighbor 10.0.0.1'));
  });

  test('no neighbors: nothing to judge', () => {
    expect(failures(CumulusBgpBfd, `router bgp 65101\n bgp router-id 10.0.0.1`)).toEqual([]);
  });
});

describe('CUM-BGP-005: multipath', () => {
  test('default multipath (64 paths) passes; iBGP-only does not need multipath-relax', () => {
    const config = `router bgp 65101
 neighbor 10.0.0.2 remote-as 65101`;
    expect(failures(CumulusBgpMultipath, config)).toEqual([]);
  });

  test('multipath compares FRR AS numbers by value in plain and dotted notation', () => {
    const scan = (local: string, remote: string) =>
      failures(CumulusBgpMultipath, `router bgp ${local}\n neighbor 192.0.2.1 remote-as ${remote}`);
    for (const [local, remote] of [['1.10', '65546'], ['65546', '1.10'], ['0.64512', '64512']] as const) {
      expect(scan(local, remote)).toHaveLength(0);
    }
    for (const remote of ['1.11', '0.64512', '65535.65535']) {
      expect(scan('1.10', remote)).toHaveLength(1);
    }
    for (const remote of ['065546', '1.010', '1.65536', '65536.0', '4294967296', '12junk', '0']) {
      expect(scan('65546', remote)).toHaveLength(0);
    }
    expect(scan('1.65536', '65546')).toHaveLength(0);
  });

  test('eBGP without multipath-relax is an absent-config hint', () => {
    const config = `router bgp 65101
 neighbor swp51 interface remote-as external`;
    const f = failures(CumulusBgpMultipath, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.level).toBe('info');
  });

  test('maximum-paths 1 is found under address-family even when the parser nests it', () => {
    const config = `router bgp 65101
 bgp bestpath as-path multipath-relax
 neighbor swp51 interface remote-as external
 address-family ipv4 unicast
  redistribute connected
  maximum-paths 1
 exit-address-family`;
    const f = failures(CumulusBgpMultipath, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(lineOf(config, 'maximum-paths 1'));
  });

  test('maximum-paths 16 is fine', () => {
    const config = `router bgp 65101
 bgp bestpath as-path multipath-relax
 neighbor swp51 interface remote-as external
 address-family ipv4 unicast
  maximum-paths 16
 exit-address-family`;
    expect(failures(CumulusBgpMultipath, config)).toEqual([]);
  });
});

describe('CUM-EVPN rules', () => {
  test('EVPN-001: a loopback without VXLAN in the configuration is not judged', () => {
    expect(failures(CumulusEvpnLoopbackTunnelip, `iface lo inet loopback\n    address 10.0.0.11/32`)).toEqual([]);
  });

  test('EVPN-001: tunnel IP on the VXLAN device is accepted', () => {
    const config = `iface lo inet loopback
    address 10.0.0.11/32

iface vxlan48
    bridge-vlan-vni-map 10=10 20=20
    vxlan-local-tunnelip 10.0.0.11`;
    expect(failures(CumulusEvpnLoopbackTunnelip, config)).toEqual([]);
  });

  test('EVPN-002: absent learning/BPDU guard is an info hint, ARP suppression default on', () => {
    const f = failures(CumulusVniSecuritySettings, `iface vni10\n    vxlan-id 10`);
    expect(f).toHaveLength(1);
    expect(f[0]?.level).toBe('info');
    expect(f[0]?.absent).toBe(true);
    expect(f[0]?.message).not.toContain('arp');
  });

  test('EVPN-002: static VXLAN (vxlan-remoteip) keeps data-plane learning', () => {
    const config = `iface vni10
    vxlan-id 10
    vxlan-remoteip 10.0.0.12
    bridge-learning on
    mstpctl-bpduguard yes`;
    expect(failures(CumulusVniSecuritySettings, config)).toEqual([]);
  });

  test('EVPN-002: VXLAN devices are found by their settings, not only by name', () => {
    const config = `iface vxlan48
    bridge-vlan-vni-map 10=10
    bridge-learning on
    mstpctl-bpduguard yes`;
    const f = failures(CumulusVniSecuritySettings, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(2);
  });

  test('EVPN-003: absent BPDU filter is an info hint', () => {
    const f = failures(CumulusVniBpduFilter, `iface vni10\n    vxlan-id 10`);
    expect(f).toHaveLength(1);
    expect(f[0]?.absent).toBe(true);
  });

  test('EVPN-004: a single VXLAN device uses a VNI map instead of vxlan-id', () => {
    expect(failures(CumulusVniVxlanId, `iface vni48\n    bridge-vlan-vni-map 10=10`)).toEqual([]);
  });

  test('EVPN-005: not judged without MLAG', () => {
    const config = `iface lo inet loopback
    vxlan-local-tunnelip 10.0.0.11

iface vni10
    vxlan-id 10`;
    expect(failures(CumulusEvpnAnycastIp, config)).toEqual([]);
  });
});

describe('CUM-DATA-001: storm control (NVUE / switchd.conf)', () => {
  test('access port without storm control fails at the access line', () => {
    const config = `nv set interface swp1 bridge domain br_default access 10
nv set interface swp2 bridge domain br_default access 10
nv set interface swp2 storm-control broadcast 400`;
    const f = failures(CumulusStormControl, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.loc?.startLine).toBe(0);
    expect(f[0]?.message).toContain('swp1');
  });

  test('interface ranges are expanded on both sides', () => {
    const config = `nv set interface swp1-4,swp6 bridge domain br_default access 10
nv set interface swp1-3 storm-control broadcast 400
nv set interface swp6 storm-control unknown-unicast 2000`;
    const f = failures(CumulusStormControl, config);
    expect(f).toHaveLength(1);
    expect(f[0]?.message).toContain('swp4');
    expect(f[0]?.message).not.toContain('swp1,');
  });

  test('switchd.conf storm_control lines count; a value of 0 disables', () => {
    const on = `nv set interface swp4 bridge domain br_default access 10
interface.swp4.storm_control.broadcast = 400`;
    expect(failures(CumulusStormControl, on)).toEqual([]);
    const off = `nv set interface swp4 bridge domain br_default access 10
interface.swp4.storm_control.broadcast = 0`;
    expect(failures(CumulusStormControl, off)).toHaveLength(1);
  });

  test('storm control requires a whole decimal rate token in NVUE and switchd settings', () => {
    const access = 'nv set interface swp4 bridge domain br_default access 10';
    for (const setting of ['nv set interface swp4 storm-control multicast ', 'interface.swp4.storm_control.multicast = ']) {
      for (const rate of ['12junk', '12.5', '12e3', '0x12', '-12']) {
        expect(failures(CumulusStormControl, access + '\n' + setting + rate)).toHaveLength(1);
      }
      expect(failures(CumulusStormControl, access + '\n' + setting + '00400')).toEqual([]);
    }
  });

  test('ifupdown2 stanzas are not judged (storm control is not set there)', () => {
    expect(run(CumulusStormControl, `iface swp1\n    bridge-access 10`)).toEqual([]);
  });
});
