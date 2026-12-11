// packages/rules-default/test/vyos-rules.test.ts

import { describe, test, expect } from 'bun:test';
import { SchemaAwareParser, VyOSSchema, RuleEngine } from '@sentriflow/core';
import {
  allVyosRules,
  VyosPppoePassword,
  VyosDynamicDnsPassword,
  VyosHostnameRequired,
  VyosNtpRequired,
  VyosSyslogRequired,
  VyosUserAuthRequired,
  VyosNameServersRequired,
  VyosSshRequired,
  VyosNoPlaintextPassword,
  VyosSshKeyAuth,
  VyosSshNonDefaultPort,
  VyosInterfaceDescription,
  VyosInterfaceAddress,
  VyosFirewallDefaultAction,
  VyosFirewallRuleAction,
  VyosFirewallStateful,
  VyosNatOutboundInterface,
  VyosNatTranslation,
  VyosIpsecStrongEncryption,
  VyosWireGuardAllowedIps,
  VyosBgpRouterId,
  VyosBgpNeighborDescription,
  VyosOspfAreaInterfaces,
  VyosVrrpPreemptDelay,
  VyosSnmpDefaultCommunity,
} from '../src/vyos/vyos-rules';
import { failures as failuresOf, fixture, lineOf } from './helpers/rule-test';

const parseVyos = (config: string) => {
  const parser = new SchemaAwareParser({ vendor: VyOSSchema });
  return parser.parse(config);
};

const runRule = (rule: typeof VyosHostnameRequired, config: string) => {
  const ast = parseVyos(config);
  const engine = new RuleEngine();
  return engine.run(ast, [rule]);
};

// ============================================================================
// System Rules Tests
// ============================================================================

describe('VyOS System Rules', () => {
  describe('VYOS-SYS-001: Hostname Required', () => {
    test('should fail when hostname is missing', () => {
      const config = `system {
    name-server 8.8.8.8
}`;
      const results = runRule(VyosHostnameRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('host-name');
    });

    test('should pass when hostname is configured', () => {
      const config = `system {
    host-name vyos-router
    name-server 8.8.8.8
}`;
      const results = runRule(VyosHostnameRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('VYOS-SYS-002: NTP Required', () => {
    test('should fail when NTP is missing', () => {
      const config = `system {
    host-name vyos-router
}`;
      const results = runRule(VyosNtpRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('NTP');
    });

    test('should pass when NTP is configured with server', () => {
      const config = `system {
    host-name vyos-router
    ntp {
        server 0.pool.ntp.org {
        }
    }
}`;
      const results = runRule(VyosNtpRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should fail when NTP block exists but no server', () => {
      const config = `system {
    host-name vyos-router
    ntp {
    }
}`;
      const results = runRule(VyosNtpRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('no servers');
    });
  });

  describe('VYOS-SYS-003: Syslog Required', () => {
    test('should fail when syslog is missing', () => {
      const config = `system {
    host-name vyos-router
}`;
      const results = runRule(VyosSyslogRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('syslog');
    });

    test('should pass when syslog is configured', () => {
      const config = `system {
    host-name vyos-router
    syslog {
        host 10.0.0.100 {
            facility all {
                level warning
            }
        }
    }
}`;
      const results = runRule(VyosSyslogRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('VYOS-SYS-004: User Authentication Required', () => {
    test('should fail when user has no authentication', () => {
      const config = `system {
    login {
        user admin {
            full-name "Admin User"
        }
    }
}`;
      const results = runRule(VyosUserAuthRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('authentication');
    });

    test('should pass when user has encrypted-password', () => {
      const config = `system {
    login {
        user admin {
            authentication {
                encrypted-password "$6$rounds=656000$..."
            }
            full-name "Admin User"
        }
    }
}`;
      const results = runRule(VyosUserAuthRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should pass when user has public-keys', () => {
      const config = `system {
    login {
        user admin {
            authentication {
                public-keys admin@example.com {
                    key "AAAAB3NzaC1yc2..."
                    type ssh-rsa
                }
            }
        }
    }
}`;
      const results = runRule(VyosUserAuthRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    const PLAINTEXT_ONLY =
      'User "ops" has only a plaintext-password, which VyOS replaces with encrypted-password on commit; store the hashed encrypted-password (or SSH public-keys) in the configuration.';
    const NO_CREDENTIAL = 'User "empty" has no password or SSH keys configured.';

    test('names a plaintext-only password; an empty encrypted-password is no password (brace)', () => {
      const config = fixture('vyos/sys004-plaintext.conf');
      const results = failuresOf(VyosUserAuthRequired, config, VyOSSchema);
      expect(results.map((r) => [r.loc?.startLine, r.message])).toEqual([
        [lineOf(config, 'user ops'), PLAINTEXT_ONLY],
        [lineOf(config, 'user empty'), NO_CREDENTIAL],
      ]);
    });

    test('names a plaintext-only password; an empty plaintext-password is no password (set)', () => {
      const config = fixture('vyos/sys004-plaintext-set.conf');
      const results = failuresOf(VyosUserAuthRequired, config, VyOSSchema);
      expect(results.map((r) => [r.loc?.startLine, r.message])).toEqual([
        [1, PLAINTEXT_ONLY],
        [2, NO_CREDENTIAL],
      ]);
    });

    test('never says a plaintext-only user has no password', () => {
      for (const path of ['vyos/sys004-plaintext.conf', 'vyos/sys004-plaintext-set.conf']) {
        const ops = failuresOf(VyosUserAuthRequired, fixture(path), VyOSSchema).filter((r) =>
          r.message.includes('"ops"')
        );
        expect(ops).toHaveLength(1);
        for (const r of ops) expect(r.message).not.toContain('no password');
      }
    });

    test('an empty encrypted-password with no keys fails', () => {
      const config = "set system login user ops authentication encrypted-password ''";
      expect(failuresOf(VyosUserAuthRequired, config, VyOSSchema).map((r) => r.message)).toEqual([
        'User "ops" has no password or SSH keys configured.',
      ]);
    });
  });

  describe('VYOS-SYS-005: Name Servers Recommended', () => {
    test('should report when name servers are missing', () => {
      const config = `system {
    host-name vyos-router
}`;
      const results = runRule(VyosNameServersRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('name servers');
    });

    test('should pass when name servers are configured', () => {
      const config = `system {
    host-name vyos-router
    name-server 8.8.8.8
    name-server 8.8.4.4
}`;
      const results = runRule(VyosNameServersRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Service Rules Tests
// ============================================================================

describe('VyOS Service Rules', () => {
  describe('VYOS-SVC-001: SSH Required', () => {
    test('should fail when SSH is not configured', () => {
      const config = `service {
    dhcp-server {
    }
}`;
      const results = runRule(VyosSshRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('SSH');
    });

    test('should pass when SSH is configured', () => {
      const config = `service {
    ssh {
        port 22
    }
}`;
      const results = runRule(VyosSshRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('VYOS-SVC-002: SSH Key Auth Recommended', () => {
    test('should report when password auth is not disabled', () => {
      const config = `service {
    ssh {
        port 22
    }
}`;
      const results = runRule(VyosSshKeyAuth, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('password authentication');
    });

    test('should pass when password auth is disabled', () => {
      const config = `service {
    ssh {
        port 22
        disable-password-authentication
    }
}`;
      const results = runRule(VyosSshKeyAuth, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('VYOS-SVC-003: SSH Non-Default Port', () => {
    test('should report when using default port 22', () => {
      const config = `service {
    ssh {
        port 22
    }
}`;
      const results = runRule(VyosSshNonDefaultPort, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('standard port 22');
    });

    test('should pass when using non-default port', () => {
      const config = `service {
    ssh {
        port 2222
    }
}`;
      const results = runRule(VyosSshNonDefaultPort, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Interface Rules Tests
// ============================================================================

describe('VyOS Interface Rules', () => {
  describe('VYOS-IF-001: Interface Description', () => {
    test('should fail when ethernet interface has no description', () => {
      const config = `interfaces {
    ethernet eth0 {
        address 192.168.1.1/24
    }
}`;
      const results = runRule(VyosInterfaceDescription, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('description');
    });

    test('should pass when ethernet interface has description', () => {
      const config = `interfaces {
    ethernet eth0 {
        address 192.168.1.1/24
        description "WAN Interface"
    }
}`;
      const results = runRule(VyosInterfaceDescription, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should skip disabled interfaces', () => {
      const config = `interfaces {
    ethernet eth0 {
        disable
    }
}`;
      const results = runRule(VyosInterfaceDescription, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('VYOS-IF-002: Interface Address', () => {
    test('should report when interface has no address', () => {
      const config = `interfaces {
    ethernet eth0 {
        description "WAN Interface"
    }
}`;
      const results = runRule(VyosInterfaceAddress, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('address');
    });

    test('should pass when interface has static address', () => {
      const config = `interfaces {
    ethernet eth0 {
        address 192.168.1.1/24
        description "WAN Interface"
    }
}`;
      const results = runRule(VyosInterfaceAddress, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should pass when interface has DHCP', () => {
      const config = `interfaces {
    ethernet eth0 {
        address dhcp
        description "WAN Interface"
    }
}`;
      const results = runRule(VyosInterfaceAddress, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    describe('member ports', () => {
      const ifaces = (cfg: string) =>
        failuresOf(VyosInterfaceAddress, cfg, VyOSSchema).map((r) => r.message);

      test('EdgeOS export: switch0 members eth1-eth4 get no address finding; VYOS-IF-001 still judges members', () => {
        const config = fixture('../../../core/test/fixtures/vyos/edgeos-show-configuration-commands.txt');
        const msgs = ifaces(config);
        for (const n of ['eth1', 'eth2', 'eth3', 'eth4']) {
          expect(msgs.some((m) => m.includes(`"${n}"`))).toBe(false);
        }
        // VYOS-IF-001 is unchanged: a member port without a description is still judged.
        const bare = `set interfaces switch switch0 switch-port interface eth1
set interfaces ethernet eth1 duplex auto
`;
        const desc = failuresOf(VyosInterfaceDescription, bare, VyOSSchema).map((r) => r.message);
        expect(desc.length).toBe(1);
        expect(desc[0]).toContain('"eth1"');
      });

      test('switch-port member in brace form', () => {
        const config = `interfaces {
    ethernet eth1 {
        duplex auto
    }
    switch switch0 {
        switch-port {
            interface eth1
        }
    }
}`;
        expect(ifaces(config)).toEqual([]);
      });

      test('bond member, VyOS 1.4 set form', () => {
        const config = `set interfaces bonding bond0 member interface eth1
set interfaces ethernet eth1 duplex auto
`;
        expect(ifaces(config)).toEqual([]);
      });

      test('bond-group member, set form', () => {
        const config = `set interfaces ethernet eth1 bond-group bond0
`;
        expect(ifaces(config)).toEqual([]);
      });

      test('bridge-group member, set and brace form', () => {
        expect(ifaces(`set interfaces ethernet eth1 bridge-group bridge br0
`)).toEqual([]);
        expect(
          ifaces(`interfaces {
    ethernet eth1 {
        bridge-group {
            bridge br0
        }
    }
}`)
        ).toEqual([]);
      });

      test('bridge member interface, set and brace form', () => {
        expect(ifaces(`set interfaces bridge br0 member interface eth1
set interfaces ethernet eth1 duplex auto
`)).toEqual([]);
        expect(
          ifaces(`interfaces {
    bridge br0 {
        member {
            interface eth1
        }
    }
    ethernet eth1 {
        duplex auto
    }
}`)
        ).toEqual([]);
      });

      test('a standalone ethernet with no address is still reported', () => {
        const config = `set interfaces switch switch0 switch-port interface eth1
set interfaces ethernet eth1 duplex auto
set interfaces ethernet eth5 duplex auto
`;
        const msgs = ifaces(config);
        expect(msgs.length).toBe(1);
        expect(msgs[0]).toContain('"eth5"');
      });
    });
  });
});

// ============================================================================
// Firewall Rules Tests
// ============================================================================

describe('VyOS Firewall Rules', () => {
  describe('VYOS-FW-001: Firewall Default Action', () => {
    test('should fail when a custom ruleset defaults to accept', () => {
      const config = `firewall {
    name WAN_IN {
        default-action accept
        rule 10 {
            action drop
        }
    }
}`;
      const results = runRule(VyosFirewallDefaultAction, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('default-action accept');
    });

    test('should pass when a ruleset has no default-action (VyOS drops in a custom rule set)', () => {
      const config = `firewall {
    name WAN_IN {
        rule 10 {
            action accept
        }
    }
}`;
      const results = runRule(VyosFirewallDefaultAction, config);
      expect(results.filter((r) => !r.passed).length).toBe(0);
      expect(results.length).toBe(1);
    });

    test('should pass when ruleset has default-action drop', () => {
      const config = `firewall {
    name WAN_IN {
        default-action drop
        rule 10 {
            action accept
        }
    }
}`;
      const results = runRule(VyosFirewallDefaultAction, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('VYOS-FW-002: Firewall Rule Action Required', () => {
    test('should fail when rule has no action', () => {
      const config = `firewall {
    name WAN_IN {
        default-action drop
        rule 10 {
            description "Missing action"
            protocol tcp
        }
    }
}`;
      const results = runRule(VyosFirewallRuleAction, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('no action');
    });

    test('should pass when all rules have actions', () => {
      const config = `firewall {
    name WAN_IN {
        default-action drop
        rule 10 {
            action accept
            description "Allow established"
        }
        rule 20 {
            action drop
            description "Drop invalid"
        }
    }
}`;
      const results = runRule(VyosFirewallRuleAction, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('VYOS-FW-003: Stateful Firewall Recommended', () => {
    test('should report when no stateful rules exist', () => {
      const config = `firewall {
    name WAN_IN {
        default-action drop
        rule 10 {
            action accept
            protocol tcp
            destination {
                port 80
            }
        }
    }
}`;
      const results = runRule(VyosFirewallStateful, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('stateful');
    });

    test('should pass when stateful rules exist', () => {
      const config = `firewall {
    name WAN_IN {
        default-action drop
        rule 10 {
            action accept
            state {
                established enable
                related enable
            }
        }
    }
}`;
      const results = runRule(VyosFirewallStateful, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should pass when state-policy is configured', () => {
      const config = `firewall {
    state-policy {
        established {
            action accept
        }
        related {
            action accept
        }
    }
}`;
      const results = runRule(VyosFirewallStateful, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// NAT Rules Tests
// ============================================================================

describe('VyOS NAT Rules', () => {
  describe('VYOS-NAT-001: NAT Outbound Interface', () => {
    test('should fail when source NAT rule has no outbound-interface', () => {
      const config = `nat {
    source {
        rule 100 {
            source {
                address 10.0.0.0/24
            }
            translation {
                address masquerade
            }
        }
    }
}`;
      const results = runRule(VyosNatOutboundInterface, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('outbound-interface');
    });

    test('should pass when source NAT rule has outbound-interface', () => {
      const config = `nat {
    source {
        rule 100 {
            outbound-interface eth0
            source {
                address 10.0.0.0/24
            }
            translation {
                address masquerade
            }
        }
    }
}`;
      const results = runRule(VyosNatOutboundInterface, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('VYOS-NAT-002: NAT Translation Required', () => {
    test('should fail when NAT rule has no translation', () => {
      const config = `nat {
    source {
        rule 100 {
            outbound-interface eth0
            source {
                address 10.0.0.0/24
            }
        }
    }
}`;
      const results = runRule(VyosNatTranslation, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('translation');
    });

    test('should pass when NAT rule has translation', () => {
      const config = `nat {
    source {
        rule 100 {
            outbound-interface eth0
            translation {
                address masquerade
            }
        }
    }
}`;
      const results = runRule(VyosNatTranslation, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('exclude rules need no translation (brace and set)', () => {
      for (const path of ['vyos/nat-exclude.conf', 'vyos/nat-exclude-set.conf']) {
        expect(failuresOf(VyosNatTranslation, fixture(path), VyOSSchema)).toEqual([]);
      }
    });

    test('a rule with neither translation nor exclude still fails', () => {
      const config = "set nat source rule 30 outbound-interface name 'eth0'";
      expect(failuresOf(VyosNatTranslation, config, VyOSSchema).map((r) => r.message)).toEqual([
        'Source NAT rule 30 missing translation configuration.',
      ]);
    });

    test('a load-balance rule with a backend needs no translation', () => {
      const config = 'set nat destination rule 40 load-balance backend 10.0.0.10';
      expect(failuresOf(VyosNatTranslation, config, VyOSSchema)).toEqual([]);
    });
  });
});

// ============================================================================
// VPN Rules Tests
// ============================================================================

describe('VyOS VPN Rules', () => {
  describe('VYOS-VPN-001: IPsec Strong Encryption', () => {
    test('should fail when using weak DES encryption', () => {
      const config = `vpn {
    ipsec {
        ike-group IKE-GROUP {
            proposal 1 {
                encryption des
                hash sha1
            }
        }
    }
}`;
      const results = runRule(VyosIpsecStrongEncryption, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('DES');
    });

    test('should pass when using AES encryption', () => {
      const config = `vpn {
    ipsec {
        ike-group IKE-GROUP {
            proposal 1 {
                encryption aes256
                hash sha256
            }
        }
    }
}`;
      const results = runRule(VyosIpsecStrongEncryption, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('VYOS-VPN-002: WireGuard Allowed IPs', () => {
    test('should fail when WireGuard peer has no allowed-ips', () => {
      const config = `interfaces {
    wireguard wg0 {
        address 10.10.10.1/24
        peer CLIENT1 {
            public-key "abc123..."
        }
    }
}`;
      const results = runRule(VyosWireGuardAllowedIps, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('allowed-ips');
    });

    test('should pass when WireGuard peer has allowed-ips', () => {
      const config = `interfaces {
    wireguard wg0 {
        address 10.10.10.1/24
        peer CLIENT1 {
            allowed-ips 10.10.10.2/32
            public-key "abc123..."
        }
    }
}`;
      const results = runRule(VyosWireGuardAllowedIps, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Routing Protocol Rules Tests
// ============================================================================

describe('VyOS Routing Protocol Rules', () => {
  describe('VYOS-BGP-001: BGP Router-ID Required', () => {
    test('should warn when BGP has no router-id in parameters', () => {
      const config = `protocols {
    bgp 65000 {
        neighbor 192.168.1.1 {
            remote-as 65001
        }
    }
}`;
      const results = runRule(VyosBgpRouterId, config);
      expect(results.map(r => r.passed)).toEqual([false]);
    });

    test('should pass when BGP has router-id in parameters', () => {
      const config = `protocols {
    bgp 65000 {
        parameters {
            router-id 10.255.0.1
        }
        neighbor 192.168.1.1 {
            remote-as 65001
        }
    }
}`;
      const results = runRule(VyosBgpRouterId, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('VYOS-BGP-002: BGP Neighbor Description', () => {
    test('should report when BGP neighbor has no description', () => {
      const config = `protocols {
    bgp 65000 {
        neighbor 192.168.1.1 {
            remote-as 65001
        }
    }
}`;
      const results = runRule(VyosBgpNeighborDescription, config);
      expect(results.map(r => r.passed)).toEqual([false]);
    });

    test('should pass when BGP neighbor has description', () => {
      const config = `protocols {
    bgp 65000 {
        neighbor 192.168.1.1 {
            description "ISP Uplink"
            remote-as 65001
        }
    }
}`;
      const results = runRule(VyosBgpNeighborDescription, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('VYOS-OSPF-001: OSPF Area Interfaces', () => {
    test('should fail when OSPF area has no interfaces', () => {
      const config = `protocols {
    ospf {
        area 0 {
        }
    }
}`;
      const results = runRule(VyosOspfAreaInterfaces, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('no interfaces');
    });

    test('should pass when OSPF area has interfaces', () => {
      const config = `protocols {
    ospf {
        area 0 {
            interface eth0
            interface eth1
        }
    }
}`;
      const results = runRule(VyosOspfAreaInterfaces, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should pass when OSPF has direct interfaces', () => {
      const config = `protocols {
    ospf {
        interface eth0 {
            area 0
        }
    }
}`;
      const results = runRule(VyosOspfAreaInterfaces, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// High Availability Rules Tests
// ============================================================================

describe('VyOS HA Rules', () => {
  describe('VYOS-HA-001: VRRP Preempt Delay', () => {
    test('should report when VRRP group has no preempt-delay', () => {
      const config = `high-availability {
    vrrp {
        group LAN {
            interface eth1
            virtual-address 10.0.0.1/24
            vrid 10
        }
    }
}`;
      const results = runRule(VyosVrrpPreemptDelay, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('preempt-delay');
    });

    test('should pass when VRRP group has preempt-delay', () => {
      const config = `high-availability {
    vrrp {
        group LAN {
            interface eth1
            preempt-delay 180
            virtual-address 10.0.0.1/24
            vrid 10
        }
    }
}`;
      const results = runRule(VyosVrrpPreemptDelay, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Rules Export Tests
// ============================================================================

describe('VyOS Rules Export', () => {
  test('should export all VyOS rules', () => {
    expect(allVyosRules.length).toBeGreaterThan(0);
    expect(allVyosRules.length).toBe(25);
  });

  test('should have unique rule IDs', () => {
    const ids = allVyosRules.map((r) => r.id);
    const uniqueIds = new Set(ids);
    expect(uniqueIds.size).toBe(ids.length);
  });

  test('all rules should have required metadata', () => {
    for (const rule of allVyosRules) {
      expect(rule.id).toMatch(/^VYOS-/);
      expect(rule.metadata.level).toBeDefined();
      expect(rule.metadata.obu).toBeDefined();
      expect(rule.metadata.owner).toBeDefined();
      expect(rule.vendor).toBe('vyos');
    }
  });
});

describe('VyOS and EdgeOS provider passwords', () => {
  const findings = (text: string) => new RuleEngine().run(parseVyos(text), allVyosRules)
    .filter((r) => !r.passed && ['VYOS-SEC-002', 'VYOS-SEC-003'].includes(r.ruleId));

  test('direct checks mask values that resemble password policy commands', () => {
    for (const [rule, path] of [
      [VyosPppoePassword, 'interfaces pppoe pppoe0 authentication'],
      [VyosDynamicDnsPassword, 'service dns dynamic name sample'],
    ] as const) {
      for (const value of ['strength-check', 'secure-mode', 'complexity', 'all']) {
        const [root] = parseVyos(`set ${path} password '${value}'`);
        if (!root) throw new Error('Expected a provider configuration');
        expect(rule.check(root, {})).toEqual([
          expect.objectContaining({ passed: false, nodeId: 'password ****' }),
        ]);
      }
    }
  });

  test('reports each provider password once at the set line without repeating its value', () => {
    const rows = [
      'interfaces ethernet eth0 vif 2 pppoe 0',
      'interfaces pppoe pppoe0 authentication',
      'service dns dynamic interface pppoe0 service custom-noip',
      'service dns dynamic name example',
    ];
    const results = findings(rows.map((path) => `set ${path} password 'SampleValue-729'`).join('\n'));
    expect(results.map((r) => [r.ruleId, r.loc?.startLine])).toEqual([
      ['VYOS-SEC-002', 0], ['VYOS-SEC-002', 1], ['VYOS-SEC-003', 2], ['VYOS-SEC-003', 3],
    ]);
    expect(JSON.stringify(results)).not.toContain('SampleValue');
  });

  test('reads brace exports and excludes unrelated credentials and redactions', () => {
    const text = `interfaces {
    ethernet eth0 {
        pppoe 0 {
            password "SampleValue-729"
        }
    }
}
service {
    dns {
        dynamic {
            interface eth0 {
                service example {
                    password "AnotherValue-729"
                }
            }
        }
    }
}`;
    const results = findings(text);
    expect(results.map((r) => r.loc?.startLine)).toEqual([3, 12]);
    expect(JSON.stringify(results)).not.toMatch(/SampleValue|AnotherValue/);
    expect(findings(text.replace('SampleValue-729', '******').replace('AnotherValue-729', ''))).toEqual([]);
    expect(findings('set interfaces ethernet eth0 description "pppoe 0 password sample"\nset service ssh password sample\nset service dns forwarding password sample')).toEqual([]);
  });
});

describe('VYOS-SEC-001 plaintext password', () => {
  const failures = (config: string) =>
    runRule(VyosNoPlaintextPassword, config).filter((r) => !r.passed);
  const user = (line: string) => `system {
    login {
        user vyos {
            authentication {
                encrypted-password $6$abc$hash
                ${line}
            }
        }
    }
}
`;

  test('does not flag an empty quoted plaintext-password', () => {
    expect(failures(user('plaintext-password ""'))).toHaveLength(0);
  });

  test('does not flag an empty single-quoted plaintext-password', () => {
    expect(failures(user("plaintext-password ''"))).toHaveLength(0);
  });

  test('does not flag a bare plaintext-password with no value', () => {
    expect(failures(user('plaintext-password'))).toHaveLength(0);
  });

  test('flags a non-empty plaintext-password', () => {
    expect(failures(user('plaintext-password "hunter2"'))).toHaveLength(1);
    expect(failures(user('plaintext-password hunter2'))).toHaveLength(1);
  });
});

describe('VYOS-SNMP-001: well-known SNMP community', () => {
  // A default community name is shown as written; any other name is masked
  const message = (name: string): string =>
    `SNMP community "${name}" is a well-known default. Use a unique community, or SNMPv3, and restrict which hosts may use it.`;
  const MESSAGE = message('public');
  const run = (config: string) => failuresOf(VyosSnmpDefaultCommunity, config, VyOSSchema);
  /** The same configuration with a name that is not a default in place of each default name. */
  const other = (config: string): string => config.replace(/public|private/gi, 'S3cret-Example');
  /** Whether any result of the rule on `config` carries the name that is not a default. */
  const leaks = (config: string) =>
    JSON.stringify(new RuleEngine().run(new SchemaAwareParser({ vendor: VyOSSchema }).parse(config), [VyosSnmpDefaultCommunity])).match(
      /S3cret-Example/
    );

  test('reports each public and private community in set form, at its line', () => {
    const config = fixture('vyos/snmp-public-set.conf');
    expect(run(config).map((r) => [r.loc?.startLine, r.message])).toEqual([
      [lineOf(config, 'community public'), MESSAGE],
      [lineOf(config, 'community private'), message('private')],
    ]);
    expect(lineOf(config, 'community public')).toBe(1);
    expect(lineOf(config, 'community private')).toBe(3);
    expect(leaks(other(config))).toBeNull();
  });

  test('reports a community in brace form', () => {
    const config = fixture('vyos/snmp-public.conf');
    expect(run(config).map((r) => [r.loc?.startLine, r.message])).toEqual([
      [lineOf(config, 'community public'), MESSAGE],
    ]);
    expect(leaks(other(config))).toBeNull();
  });

  test('reports a quoted community', () => {
    expect(run(fixture('vyos/snmp-quoted-set.conf')).map((r) => r.message)).toEqual([MESSAGE]);
    const brace = 'service {\n    snmp {\n        community "public" {\n            authorization ro\n        }\n    }\n}\n';
    expect(run(brace).map((r) => r.message)).toEqual([MESSAGE]);
    expect(leaks(other(brace))).toBeNull();
  });

  test('reports any letter case, naming the default as written; any other name is never echoed', () => {
    for (const [config, name] of [
      ["set service snmp community PUBLIC authorization 'ro'\n", 'PUBLIC'],
      ["set service snmp community Public authorization 'ro'\r\n", 'Public'],
      ["set service snmp community PRIVATE authorization 'rw'\r\n", 'PRIVATE'],
      ['service {\r\n    snmp {\r\n        community "Public" {\r\n            authorization ro\r\n        }\r\n    }\r\n}\r\n', 'Public'],
    ] as const) {
      expect(run(config).map((r) => r.message)).toEqual([message(name)]);
      expect(leaks(other(config))).toBeNull();
    }
  });

  test('delivers the whole message when the first set line is network, client or authorization', () => {
    for (const rest of ["network '10.0.0.0/8'", "client '10.1.1.1'", "authorization 'ro'"]) {
      const config = `set service snmp community public ${rest}\n`;
      expect(run(config).map((r) => r.message)).toEqual([MESSAGE]);
      expect(leaks(other(config))).toBeNull();
    }
  });

  test('delivers the whole message for a brace community with network or client first', () => {
    for (const rest of ['network 10.0.0.0/8', 'client 10.1.1.1']) {
      const config = `service {\n    snmp {\n        community public {\n            ${rest}\n        }\n    }\n}\n`;
      expect(run(config).map((r) => r.message)).toEqual([MESSAGE]);
      expect(leaks(other(config))).toBeNull();
    }
  });

  test('passes a unique, restricted community and a config without snmp', () => {
    const results = (config: string) =>
      new RuleEngine().run(new SchemaAwareParser({ vendor: VyOSSchema }).parse(config), [VyosSnmpDefaultCommunity]);
    const unique = results("set service snmp community Xk7ro-unique network '192.0.2.0/24'\n");
    expect(unique.filter((r) => !r.passed)).toEqual([]);
    expect(unique.filter((r) => r.passed)).toHaveLength(1);
    const none = results("set service ssh port '2222'\n");
    expect(none.filter((r) => !r.passed)).toEqual([]);
    expect(none.filter((r) => r.passed)).toHaveLength(1);
  });
});

// ============================================================================
// Top-level stanzas only
// ============================================================================

describe('VyOS rules judge only the top-level stanza their selector names', () => {
  /** Every result of `rule` on `config` (passed and failed). */
  const resultsOf = (rule: typeof VyosSshRequired, config: string) =>
    runRule(rule, config).filter((r) => r.ruleId === rule.id);
  /** The rules whose selector names a top-level stanza (all but VYOS-SEC-001). */
  const gated = allVyosRules.filter((rule) => rule !== VyosNoPlaintextPassword);
  const failingOf = (config: string) =>
    new RuleEngine().run(parseVyos(config), gated).filter((r) => !r.passed);

  // The EdgeOS lines of the report: a dynamic DNS service named custom-noip.
  const DDNS_SET = 'set service dns dynamic interface pppoe0 service custom-noip host-name home.example.net';
  const SSH_SET = [
    'set service ssh listen-address 192.168.2.1',
    'set service ssh port 22',
    'set service ssh protocol-version v2',
  ];
  const DDNS_BRACE = [
    '    dns {',
    '        dynamic {',
    '            interface pppoe0 {',
    '                service custom-noip {',
    '                    host-name home.example.net',
    '                }',
    '            }',
    '        }',
    '    }',
  ];
  const SSH_BRACE = ['    ssh {', '        listen-address 192.168.2.1', '        port 22', '        protocol-version v2', '    }'];
  const brace = (...blocks: string[][]) => ['service {', ...blocks.flat(), '}', ''].join('\n');
  const reported = {
    'set, dns first': [DDNS_SET, ...SSH_SET, ''].join('\n'),
    'set, dns last': [...SSH_SET, DDNS_SET, ''].join('\n'),
    'brace, dns first': brace(DDNS_BRACE, SSH_BRACE),
    'brace, dns last': brace(SSH_BRACE, DDNS_BRACE),
  };

  for (const [form, config] of Object.entries(reported)) {
    test(`VYOS-SVC-001 passes once on the reported EdgeOS lines (${form})`, () => {
      const results = resultsOf(VyosSshRequired, config);
      expect(results.map((r) => [r.passed, r.nodeId])).toEqual([[true, 'service']]);
    });

    test(`every service rule gives one result on the reported EdgeOS lines (${form})`, () => {
      for (const rule of [VyosSshRequired, VyosSshKeyAuth, VyosSshNonDefaultPort, VyosSnmpDefaultCommunity]) {
        expect(resultsOf(rule, config)).toHaveLength(1);
      }
    });
  }

  test('VYOS-SVC-001 reports a missing ssh once, absent, on the top-level service line (brace)', () => {
    const config = brace(DDNS_BRACE);
    const failures = failuresOf(VyosSshRequired, config, VyOSSchema);
    expect(failures.map((r) => [r.loc?.startLine, r.nodeId, r.absent])).toEqual([[0, 'service', true]]);
    expect(lineOf(config, 'service custom-noip')).toBe(4);
  });

  test('VYOS-SVC-001 reports a missing ssh once, absent, on the first service line (set)', () => {
    const config = ['set service gui https-port 443', DDNS_SET, 'set system host-name er', ''].join('\n');
    const failures = failuresOf(VyosSshRequired, config, VyOSSchema);
    expect(failures.map((r) => [r.loc?.startLine, r.nodeId, r.absent])).toEqual([[0, 'service', true]]);
    expect(lineOf(config, 'custom-noip')).toBe(1);
  });

  test('VYOS-SVC-001 reports a missing ssh once when the dynamic DNS line is the only service line (set)', () => {
    // The top-level service stanza starts on its first set line, here the
    // dynamic DNS line, so the absent finding is anchored there.
    const config = [DDNS_SET, 'set system host-name er', ''].join('\n');
    const failures = failuresOf(VyosSshRequired, config, VyOSSchema);
    expect(failures.map((r) => [r.loc?.startLine, r.nodeId, r.absent])).toEqual([[0, 'service', true]]);
  });

  // VyOS 1.4+ config-sync names the sections to copy to the secondary router
  // (service config-sync section <system|service|protocols|firewall|...>).
  // Each section node has a top-level stanza's name and holds none of its settings.
  const CONFIG_SYNC_BRACE = `service {
    config-sync {
        mode load
        secondary {
            address 192.0.2.2
            key xxxxxx
        }
        section {
            firewall
            interfaces {
                ethernet
                wireguard
            }
            nat
            protocols {
                bgp
                ospf
                static
            }
            service {
                dhcp-server
                ntp
            }
            system {
                login
                time-zone
            }
            vpn
        }
    }
    ssh {
        port 2222
        disable-password-authentication
    }
}
system {
    host-name vyos-a
    name-server 1.1.1.1
    ntp {
        server 0.pool.ntp.org
    }
    syslog {
        global {
            facility all {
                level notice
            }
        }
    }
}
`;
  const CONFIG_SYNC_SET = `set service config-sync mode load
set service config-sync secondary address 192.0.2.2
set service config-sync section firewall
set service config-sync section interfaces ethernet
set service config-sync section interfaces wireguard
set service config-sync section nat
set service config-sync section protocols bgp
set service config-sync section protocols ospf
set service config-sync section service dhcp-server
set service config-sync section service ntp
set service config-sync section system login
set service config-sync section system time-zone
set service config-sync section vpn
set service ssh port 2222
set service ssh disable-password-authentication
set system host-name vyos-a
set system name-server 1.1.1.1
set system ntp server 0.pool.ntp.org
set system syslog global facility all level notice
`;

  test('config-sync sections are not judged as system, service or protocols stanzas', () => {
    expect(failingOf(CONFIG_SYNC_BRACE).map((r) => r.ruleId)).toEqual([]);
    expect(failingOf(CONFIG_SYNC_SET).map((r) => r.ruleId)).toEqual([]);
  });

  test('rules on interfaces, firewall, nat, vpn and protocols give no result for config-sync sections alone', () => {
    // No top-level interfaces, firewall, nat, vpn or protocols stanza: nothing to judge.
    for (const config of [CONFIG_SYNC_BRACE, CONFIG_SYNC_SET]) {
      for (const rule of [
        VyosInterfaceDescription,
        VyosInterfaceAddress,
        VyosWireGuardAllowedIps,
        VyosFirewallDefaultAction,
        VyosFirewallRuleAction,
        VyosFirewallStateful,
        VyosNatOutboundInterface,
        VyosNatTranslation,
        VyosIpsecStrongEncryption,
        VyosBgpRouterId,
        VyosBgpNeighborDescription,
        VyosOspfAreaInterfaces,
      ]) {
        expect([rule.id, resultsOf(rule, config)]).toEqual([rule.id, []]);
      }
    }
  });

  test('system rules judge the top-level system stanza once beside config-sync', () => {
    for (const config of [CONFIG_SYNC_BRACE, CONFIG_SYNC_SET]) {
      for (const rule of [VyosHostnameRequired, VyosNtpRequired, VyosSyslogRequired, VyosUserAuthRequired, VyosNameServersRequired]) {
        expect(resultsOf(rule, config).map((r) => [r.ruleId, r.passed, r.nodeId])).toEqual([[rule.id, true, 'system']]);
      }
    }
  });

  // A zone's "from <zone> firewall name <ruleset>" only names the ruleset
  // defined under the top-level firewall stanza.
  const ZONE_POLICY = {
    'EdgeOS brace': `firewall {
    name WAN_LAN {
        default-action drop
        rule 10 {
            action accept
            state {
                established enable
            }
        }
    }
}
zone-policy {
    zone LAN {
        default-action drop
        from WAN {
            firewall {
                name WAN_LAN
            }
        }
        interface eth1
    }
}
`,
    'EdgeOS set': `set firewall name WAN_LAN default-action drop
set firewall name WAN_LAN rule 10 action accept
set firewall name WAN_LAN rule 10 state established enable
set zone-policy zone LAN default-action drop
set zone-policy zone LAN from WAN firewall name WAN_LAN
set zone-policy zone LAN interface eth1
`,
    'VyOS 1.4 set': `set firewall ipv4 name WAN-LAN default-action drop
set firewall ipv4 name WAN-LAN rule 10 action accept
set firewall ipv4 name WAN-LAN rule 10 state established
set firewall zone LAN default-action drop
set firewall zone LAN from WAN firewall name WAN-LAN
set firewall zone LAN member interface eth1
set firewall zone WAN from LAN firewall name LAN-WAN
set firewall zone WAN member interface eth0
`,
  };

  for (const [form, config] of Object.entries(ZONE_POLICY)) {
    test(`firewall rules do not judge a zone's firewall reference (${form})`, () => {
      for (const rule of [VyosFirewallDefaultAction, VyosFirewallRuleAction, VyosFirewallStateful]) {
        const results = resultsOf(rule, config);
        expect([rule.id, results.filter((r) => !r.passed)]).toEqual([rule.id, []]);
        expect([rule.id, results.map((r) => r.nodeId)]).toEqual([rule.id, ['firewall']]);
      }
    });
  }

  test('NAT rules do not judge the EdgeOS service nat stanza', () => {
    // EdgeOS keeps NAT under "service nat rule <n>", which these rules do not read.
    const config = `set service nat rule 5010 description masquerade-wan
set service nat rule 5010 outbound-interface eth0
set service nat rule 5010 type masquerade
`;
    expect(resultsOf(VyosNatOutboundInterface, config)).toEqual([]);
    expect(resultsOf(VyosNatTranslation, config)).toEqual([]);
  });

  test('BGP rules still judge the protocols stanza of a VRF', () => {
    const set = `set protocols bgp system-as 65001
set protocols bgp parameters router-id 10.0.0.1
set protocols bgp neighbor 10.0.0.2 remote-as 65002
set protocols bgp neighbor 10.0.0.2 description upstream
set vrf name RED table 100
set vrf name RED protocols bgp system-as 65001
set vrf name RED protocols bgp neighbor 10.1.0.2 remote-as 65003
`;
    const brace = `protocols {
    bgp {
        neighbor 10.0.0.2 {
            description upstream
            remote-as 65002
        }
        parameters {
            router-id 10.0.0.1
        }
        system-as 65001
    }
}
vrf {
    name RED {
        protocols {
            bgp {
                neighbor 10.1.0.2 {
                    remote-as 65003
                }
                system-as 65001
            }
        }
        table 100
    }
}
`;
    for (const config of [set, brace]) {
      expect(failuresOf(VyosBgpRouterId, config, VyOSSchema).map((r) => [r.loc?.startLine, r.nodeId])).toEqual([
        [lineOf(config, set === config ? 'RED protocols bgp system-as' : '            bgp {'), 'bgp'],
      ]);
      expect(failuresOf(VyosBgpNeighborDescription, config, VyOSSchema).map((r) => r.nodeId)).toEqual(['neighbor 10.1.0.2']);
    }
  });

  test('VYOS-HA-001 does not judge a nested high-availability node (synthetic: VyOS never nests it)', () => {
    const config = `service {
    config-sync {
        section {
            high-availability {
                vrrp {
                    group LAN {
                        interface eth1
                        vrid 10
                    }
                }
            }
        }
    }
}
`;
    expect(resultsOf(VyosVrrpPreemptDelay, config)).toEqual([]);
  });
});

// VyOS 1.3 uses protocols bgp <asn>. Since 1.4 the AS is a system-as leaf.
// Explicitly exercise both parser layouts, including the offending physical lines.
describe('VyOS release-specific CLI layouts', () => {
  for (const [format, config] of [
    ['set', `set protocols bgp 64512 parameters router-id 192.0.2.1
set protocols bgp 64512 neighbor 192.0.2.2 remote-as 64513
set protocols bgp 64512 neighbor 192.0.2.3 description upstream`],
    ['brace', `protocols {
    bgp 64512 {
        parameters {
            router-id 192.0.2.1
        }
        neighbor 192.0.2.2 {
            remote-as 64513
        }
        neighbor 192.0.2.3 {
            description upstream
        }
    }
}`],
  ] as const) {
    test(`1.3 BGP ID and peer descriptions in ${format}`, () => {
      expect(runRule(VyosBgpRouterId, config).map(r => r.message)).toEqual(['BGP router-id is configured.']);
      expect(failuresOf(VyosBgpNeighborDescription, config, VyOSSchema).map(r => r.loc?.startLine))
        .toEqual([lineOf(config, 'neighbor 192.0.2.2')]);
    });
  }

  test('legacy set BGP instances do not share parameters or peers', () => {
    const config = `set protocols bgp 64512 parameters router-id 192.0.2.1
set protocols bgp 64513 neighbor 192.0.2.2 remote-as 64512`;
    for (const rule of [VyosBgpRouterId, VyosBgpNeighborDescription]) {
      expect(failuresOf(rule, config, VyOSSchema).map(r => r.loc?.startLine)).toEqual([1]);
    }
  });

  for (const config of [
    `set high-availability vrrp group A no-preempt
set high-availability vrrp group B vrid 2`,
    `high-availability {
    vrrp {
        group A {
            no-preempt
        }
        group B {
            vrid 2
        }
    }
}`,
  ]) {
    test(`no-preempt exempts only its own group in ${config.split(' ')[0]}`, () => {
      expect(failuresOf(VyosVrrpPreemptDelay, config, VyOSSchema).map(r => r.nodeId)).toEqual(['group B']);
    });
  }

  for (const config of [
    `set protocols ospf interface eth0 area 000
set protocols ospf area 0.0.0.0 authentication plaintext-password
set protocols ospf area 1 authentication plaintext-password
set vrf name RED protocols ospf area 0 authentication plaintext-password`,
    `protocols {
    ospf {
        interface eth0 {
            area 0.0.0.0
        }
        area 000 {
            authentication plaintext-password
        }
        area 1 {
            authentication plaintext-password
        }
    }
}
vrf {
    name RED {
        protocols {
            ospf {
                area 0 {
                    authentication plaintext-password
                }
            }
        }
    }
}`,
  ]) {
    test(`interface area assignments are local to each OSPF instance in ${config.split(' ')[0]}`, () => {
      expect(failuresOf(VyosOspfAreaInterfaces, config, VyOSSchema).map(r => r.nodeId)).toEqual(['area 1', 'area 0']);
    });
  }
});

describe('VyOS service, firewall and proposal syntax', () => {
  // Build a single path both as show configuration commands and as a brace export.
  function formats(parents: string[], leaves: string[]) {
    return [
      leaves.map(leaf => 'set ' + [...parents, leaf].join(' ')).join('\n'),
      [...parents.map((p, i) => '    '.repeat(i) + p + ' {'),
       ...leaves.map(l => '    '.repeat(parents.length) + l),
       ...parents.map((_, i) => '    '.repeat(parents.length - i - 1) + '}')].join('\n'),
    ];
  }
  const cases: [typeof VyosHostnameRequired, string[], string[], boolean][] = [
    [VyosNtpRequired, ['service', 'ntp'], ['listen-address 192.0.2.1'], false],
    [VyosNtpRequired, ['service', 'ntp'], ['server 192.0.2.1'], true],
    [VyosSshNonDefaultPort, ['service', 'ssh'], ['port 2222', 'port 22'], false],
    [VyosSshNonDefaultPort, ['service', 'ssh'], ['port 22', 'port 2222'], false],
    [VyosSshNonDefaultPort, ['service', 'ssh'], ['port 2222', 'port 2022'], true],
    [VyosFirewallRuleAction, ['firewall', 'ipv6-name F', 'rule 1'], ['description test'], false],
    [VyosFirewallRuleAction, ['firewall', 'ipv4', 'name F', 'rule 1'], ['description test'], false],
    [VyosFirewallRuleAction, ['firewall', 'ipv6', 'name F', 'rule 1'], ['action jump'], true],
    [VyosFirewallRuleAction, ['firewall', 'name F', 'rule 1'], ['action jump'], false],
    [VyosFirewallRuleAction, ['firewall', 'name F', 'rule 1'], ['action undropped'], false],
    [VyosFirewallRuleAction, ['firewall', 'bridge', 'name F', 'rule 1'], ['action reject'], false],
    [VyosFirewallRuleAction, ['firewall', 'bridge', 'name F', 'rule 1'], ['action queue'], true],
    [VyosBgpRouterId, ['protocols', "bgp '64512'", 'neighbor 192.0.2.2'], ['remote-as 64513'], false],
    [VyosBgpNeighborDescription, ['protocols', 'bgp "64512"', 'neighbor 192.0.2.2'], ['remote-as 64513'], false],
    [VyosBgpRouterId, ['protocols', 'bgp "64512"', 'parameters'], ['router-id 192.0.2.1'], true],
    [VyosBgpRouterId, ['protocols', 'bgp', 'parameters'], ['router-id-extra 12'], false],
    [VyosBgpNeighborDescription, ['protocols', 'bgp', 'neighbor 192.0.2.2'], ['description-extra extra'], false],
    [VyosVrrpPreemptDelay, ['high-availability', 'vrrp', 'group G'], ['preempt-delay-extra 12'], false],
    [VyosFirewallStateful, ['firewall', 'name F', 'rule 1'], ['description "state inspection"'], false],
    [VyosFirewallStateful, ['firewall', 'name F', 'rule 1', 'state'], ['new disable'], false],
    [VyosFirewallStateful, ['firewall', 'name F', 'rule 1', 'state'], ['established disable'], false],
    [VyosFirewallStateful, ['firewall', 'name F', 'rule 1', 'state'], ['related enable'], true],
    [VyosFirewallStateful, ['firewall', 'ipv4', 'name F', 'rule 1'], ['state new'], false],
    [VyosFirewallStateful, ['firewall', 'ipv4', 'name F', 'rule 1'], ['state related'], true],
    [VyosFirewallStateful, ['firewall', 'ipv6', 'name F', 'rule 1'], ['action accept'], false],
    [VyosIpsecStrongEncryption, ['vpn', 'ipsec', 'ike-group WAN', 'proposal 1'], ['description encryption'], true],
    [VyosIpsecStrongEncryption, ['vpn', 'ipsec', 'esp-group WAN', 'proposal 1'], ['encryption 3des'], false],
  ];
  for (const [rule, parents, leaves, passed] of cases) {
    test([rule.id, ...parents, ...leaves].join(' '), () => {
      for (const config of formats(parents, leaves)) {
        expect(runRule(rule, config).map(r => r.passed)).toEqual([passed]);
      }
    });
  }

  test('SSH port 22 accepts decimal padding and reports the listener line', () => {
    for (const config of formats(['service', 'ssh'], ['port 2222', 'port 00022', 'port 022'])) {
      expect(failuresOf(VyosSshNonDefaultPort, config, VyOSSchema).map(r => r.loc?.startLine))
        .toEqual([lineOf(config, 'port 00022')]);
    }
    for (const config of formats(['service', 'ssh'], ['port 220', 'port 22x', 'port 0x16'])) {
      expect(failuresOf(VyosSshNonDefaultPort, config, VyOSSchema)).toEqual([]);
    }
  });

  test('modern global state-policy is recognized alongside a named chain', () => {
    const chain = formats(['firewall', 'ipv4', 'name F', 'rule 1'], ['action accept']);
    const policy = formats(['firewall', 'global-options', 'state-policy', 'established'], ['action accept']);
    const brace = chain[1]!.slice(0, -1) + policy[1]!.slice('firewall {'.length);
    for (const config of [chain[0] + '\n' + policy[0], brace]) {
      expect(runRule(VyosFirewallStateful, config).map(r => r.message)).toEqual(['Firewall state-policy is configured.']);
    }
  });

  test('unrelated service fragment does not imply missing NTP', () => {
    expect(runRule(VyosNtpRequired, 'set service ssh port 2222')).toEqual([]);
  });
});
