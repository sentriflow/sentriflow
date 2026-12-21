// packages/rules-default/test/juniper-rules.test.ts

import { describe, test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import { SchemaAwareParser, JuniperJunOSSchema, RuleEngine } from '@sentriflow/core';
import type { IRule, RuleResult } from '@sentriflow/core';
import {
  allJuniperRules,
  RootAuthRequired,
  JunosBgpRouterId,
  JunosFirewallDefaultDeny,
  JunosInsecureServices,
  JunosSshRootLogin,
  JunosAaaRequired,
  JunosSnmpV3Required,
  JunosNtpAuthentication,
  JunosOspfAreaInterfaces,
  JunosConsoleSecurity,
  JunosIsisAuthentication,
  JunosBfdRecommended,
  JunosUrpfRecommended,
  JunosBgpAuthentication,
  JunosBgpPrefixLimit,
  JunosBgpPolicies,
  JunosRpkiValidation,
  JunosGracefulRestart,
  JunosProtectRe,
  JunosIkeDhGroup,
  JunosIpsecEncryption,
  JunosFlowMonitoring,
  JunosNonstopRouting,
  JunosLoginRetryOptions,
  JunosHostInboundAll,
} from '../src/juniper/junos-rules';
import { failures, fixture } from './helpers/rule-test';

const parseJunos = (config: string) => {
  const parser = new SchemaAwareParser({ vendor: JuniperJunOSSchema });
  return parser.parse(config);
};

const runRule = (rule: typeof RootAuthRequired, config: string) => {
  const ast = parseJunos(config);
  const engine = new RuleEngine();
  return engine.run(ast, [rule]);
};

// ============================================================================
// System Security Rules Tests
// ============================================================================

describe('JUN-OSPF-001 OSPF area attachments', () => {
  test('a backbone virtual link counts in brace and set formats', () => {
    const link = 'virtual-link neighbor-id 192.0.2.2 transit-area 0.0.0.1';
    const config = `protocols { ospf { area 0.0.0.0 { ${link}; } area 0.0.0.1 { interface ge-0/0/0.0; } } }`;
    const set = `set protocols ospf area 0.0.0.0 ${link}\nset protocols ospf area 0.0.0.1 interface ge-0/0/0.0`;
    for (const c of [config, set]) {
      expect(failures(JunosOspfAreaInterfaces, c, JuniperJunOSSchema)).toEqual([]);
    }
    for (const c of [config.replace(link, 'authentication-type md5'), config.replace('area 0.0.0.0 {', 'area 0.0.0.2 {'),
      set.replace(`area 0.0.0.0 ${link}`, 'area 0.0.0.0 authentication-type md5'),
      set.replace('area 0.0.0.0', 'area 0.0.0.2')]) {
      expect(failures(JunosOspfAreaInterfaces, c, JuniperJunOSSchema)).toHaveLength(1);
    }
    const inactive = config.replace(link, `inactive: ${link}`);
    expect(failures(JunosOspfAreaInterfaces, inactive, JuniperJunOSSchema)).toHaveLength(1);
  });
});

describe('Juniper System Rules', () => {
  describe('JUN-SYS-001: Root Authentication Required', () => {
    test('should fail when root-authentication is missing', () => {
      const config = `system {
    host-name router1;
}`;
      const results = runRule(RootAuthRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('root-authentication');
    });

    test('should pass when root-authentication has encrypted-password', () => {
      const config = `system {
    host-name router1;
    root-authentication {
        encrypted-password "$6$abc123";
    }
}`;
      const results = runRule(RootAuthRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should pass when root-authentication has only an ssh-ed25519 key', () => {
      const config = `system {
    root-authentication {
        ssh-ed25519 "ssh-ed25519 AAAA... root@host";
    }
}`;
      const failures = runRule(RootAuthRequired, config).filter((r) => !r.passed);
      expect(failures).toEqual([]);
    });

    test('should pass when root-authentication has ssh-rsa key', () => {
      const config = `system {
    host-name router1;
    root-authentication {
        ssh-rsa "ssh-rsa AAAA...";
    }
}`;
      const results = runRule(RootAuthRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Routing Protocol Rules Tests
// ============================================================================

describe('Juniper Routing Rules', () => {
  describe('JUN-BGP-001: Router-ID Required', () => {
    test('should fail when router-id is missing', () => {
      const config = `routing-options {
    autonomous-system 65000;
}`;
      const results = runRule(JunosBgpRouterId, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when router-id is configured', () => {
      const config = `routing-options {
    router-id 192.168.255.1;
    autonomous-system 65000;
}`;
      const results = runRule(JunosBgpRouterId, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Firewall Rules Tests
// ============================================================================

describe('Juniper Firewall Rules', () => {
  describe('JUN-FW-001: Default Deny Required', () => {
    test('should fail when filter has no default deny', () => {
      const config = `firewall {
    family inet {
        filter PROTECT-RE {
            term ALLOW-SSH {
                from {
                    protocol tcp;
                    destination-port ssh;
                }
                then accept;
            }
        }
    }
}`;
      const results = runRule(JunosFirewallDefaultDeny, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      // JunOS ends every filter with an implicit discard: a conditional last term is only a hint.
      expect(failures[0]?.level).toBe('info');
      expect(failures[0]?.message).toContain('implicit discard');
    });

    test('should warn when the last term accepts all remaining traffic', () => {
      const brace = `firewall {
    family inet {
        filter EDGE {
            term BLOCK-TELNET {
                from {
                    protocol tcp;
                    destination-port telnet;
                }
                then discard;
            }
            term REST {
                then accept;
            }
        }
    }
}`;
      const set = [
        'set firewall family inet filter EDGE term BLOCK-TELNET from protocol tcp',
        'set firewall family inet filter EDGE term BLOCK-TELNET from destination-port telnet',
        'set firewall family inet filter EDGE term BLOCK-TELNET then discard',
        'set firewall family inet filter EDGE term REST then accept',
      ].join('\n');
      for (const config of [brace, set]) {
        const failures = runRule(JunosFirewallDefaultDeny, config).filter((r) => !r.passed);
        expect(failures.map((r) => [r.level, r.message])).toEqual([
          ['warning', 'Filter "filter EDGE" ends with term "term REST", which accepts all remaining traffic.'],
        ]);
      }
    });

    test('should warn when the last term accepts implicitly (no terminating action)', () => {
      const brace = `firewall {
    family inet {
        filter F1 {
            term BLOCK {
                from {
                    protocol tcp;
                }
                then discard;
            }
            term LAST {
                then {
                    count c1;
                }
            }
        }
        filter F2 {
            term LAST {
                then count c2;
            }
        }
        filter F3 {
            term BLOCK {
                from {
                    protocol tcp;
                }
                then discard;
            }
            term LAST;
        }
    }
}`;
      const set = [
        'set firewall family inet filter F1 term BLOCK from protocol tcp',
        'set firewall family inet filter F1 term BLOCK then discard',
        'set firewall family inet filter F1 term LAST then count c1',
        'set firewall family inet filter F2 term LAST then count c2',
        'set firewall family inet filter F3 term BLOCK from protocol tcp',
        'set firewall family inet filter F3 term BLOCK then discard',
        'set firewall family inet filter F3 term LAST',
      ].join('\n');
      for (const config of [brace, set]) {
        const failures = runRule(JunosFirewallDefaultDeny, config).filter((r) => !r.passed);
        expect(failures.map((r) => [r.level, r.message])).toEqual([
          ['warning', 'Filter "filter F1" ends with term "term LAST", which accepts all remaining traffic.'],
          ['warning', 'Filter "filter F2" ends with term "term LAST", which accepts all remaining traffic.'],
          ['warning', 'Filter "filter F3" ends with term "term LAST", which accepts all remaining traffic.'],
        ]);
      }
    });

    test('should not call a last term with a non-accept terminating action accept-all', () => {
      const brace = `firewall {
    family inet {
        filter F1 {
            term LAST {
                then {
                    count c1;
                    routing-instance SCRUB;
                }
            }
        }
        filter F2 {
            term LAST {
                then logical-system LS1;
            }
        }
    }
}`;
      const set = [
        'set firewall family inet filter F1 term LAST then count c1',
        'set firewall family inet filter F1 term LAST then routing-instance SCRUB',
        'set firewall family inet filter F2 term LAST then logical-system LS1',
      ].join('\n');
      for (const config of [brace, set]) {
        const failures = runRule(JunosFirewallDefaultDeny, config).filter((r) => !r.passed);
        expect(failures.map((r) => r.level)).toEqual(['info', 'info']);
      }
    });

    test('should pass when filter ends with discard', () => {
      const config = `firewall {
    family inet {
        filter PROTECT-RE {
            term ALLOW-SSH {
                from {
                    protocol tcp;
                    destination-port ssh;
                }
                then accept;
            }
            term DEFAULT-DENY {
                then discard;
            }
        }
    }
}`;
      const results = runRule(JunosFirewallDefaultDeny, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Integration Tests
// ============================================================================

describe('Juniper Rules Integration', () => {
  test('allJuniperRules array should contain expected rules', () => {
    expect(allJuniperRules.length).toBe(43);

    const ruleIds = allJuniperRules.map((r) => r.id);
    expect(ruleIds).toContain('JUN-SYS-001');
    expect(ruleIds).toContain('JUN-BGP-001');
    expect(ruleIds).toContain('JUN-FW-001');
  });

  test('should parse and validate Juniper fixture file', () => {
    const fixturePath = join(__dirname, '../../core/test/fixtures/juniper-junos/bgp-config.txt');
    const config = readFileSync(fixturePath, 'utf-8');

    const ast = parseJunos(config);
    expect(ast.length).toBeGreaterThan(0);

    const engine = new RuleEngine();
    const results = engine.run(ast, allJuniperRules);

    // Should have some results (pass or fail)
    expect(results.length).toBeGreaterThan(0);
  });
});

// ============================================================================
// Ported rules
// ============================================================================

const fails = (rule: IRule, config: string): RuleResult[] =>
  runRule(rule, config).filter((r) => !r.passed && r.ruleId === rule.id);
const messages = (rule: IRule, config: string): string[] => fails(rule, config).map((r) => r.message);

describe('Juniper ported rules', () => {
  test('JUN-MGMT-002: telnet is left to JSON-JUNOS-002; https is not http', () => {
    const config = `system {
    services {
        telnet;
        web-management {
            https {
                system-generated-certificate;
            }
        }
    }
}`;
    expect(fails(JunosInsecureServices, config)).toEqual([]);
    const withFinger = config.replace('telnet;', 'telnet;\n        finger;\n        xnm-clear-text;');
    expect(messages(JunosInsecureServices, withFinger)).toEqual([
      'Insecure services enabled: finger, xnm-clear-text. These should be disabled.',
    ]);
  });

  test('JUN-MGMT-003: deny-password passes; no SSH service is JUN-SYS-002, not this rule', () => {
    const denyPassword = `system {
    services {
        ssh {
            root-login deny-password;
        }
    }
}`;
    expect(fails(JunosSshRootLogin, denyPassword)).toEqual([]);
    expect(fails(JunosSshRootLogin, 'system {\n    host-name r1;\n}')).toEqual([]);
    expect(fails(JunosSshRootLogin, 'set system services ssh root-login deny')).toEqual([]);
  });

  test('JUN-MGMT-003: explicit "root-login allow" is an error; unset is an info hint (default deny-password)', () => {
    const allow = fails(JunosSshRootLogin, 'system {\n    services {\n        ssh {\n            root-login allow;\n        }\n    }\n}');
    expect(allow.map((r) => r.level)).toEqual(['error']);
    expect(allow[0]?.message).toContain('root-login allow');
    expect(fails(JunosSshRootLogin, 'set system services ssh root-login allow').map((r) => r.level)).toEqual(['error']);
    // Unset: deny-password on most systems, deny on MX from 17.4R1, but allow on
    // MX240/480/960/2010/2020 before 17.4R1, so the rule asks for an explicit value.
    for (const unset of ['system {\n    services {\n        ssh;\n    }\n}', 'set system services ssh protocol-version v2']) {
      const hint = fails(JunosSshRootLogin, unset);
      expect(hint.map((r) => r.level)).toEqual(['info']);
      expect(hint[0]?.message).toContain('deny-password');
    }
  });

  test('JUN-MGMT-009: JunOS disconnects after 3 tries by default but locks no account without lockout-period', () => {
    const noLockout = `system {
    login {
        retry-options {
            tries-before-disconnect 3;
        }
    }
}`;
    expect(messages(JunosLoginRetryOptions, noLockout)).toEqual([
      'Login lockout not configured: JunOS disconnects after 3 failed tries by default (tries-before-disconnect) but locks no account without retry-options lockout-period.',
    ]);
    expect(fails(JunosLoginRetryOptions, 'system {\n    host-name r1;\n}')).toHaveLength(1);
    expect(fails(JunosLoginRetryOptions, 'set system login retry-options lockout-period 10')).toEqual([]);
  });

  test('JUN-MGMT-003 / JUN-MGMT-009: a configuration group is not the system stanza', () => {
    const config = `groups {
    re0 {
        system {
            host-name r1-re0;
            services {
                ssh;
            }
        }
    }
}
system {
    login {
        retry-options {
            tries-before-disconnect 3;
            lockout-period 10;
        }
    }
    services {
        ssh {
            root-login deny;
        }
    }
}`;
    expect(fails(JunosSshRootLogin, config)).toEqual([]);
    expect(fails(JunosLoginRetryOptions, config)).toEqual([]);
  });

  test('JUN-MGMT-004: authentication-order must use the configured servers', () => {
    const servers = `    radius-server {
        192.0.2.20 secret "$9$abc";
    }
}`;
    expect(messages(JunosAaaRequired, `system {\n    authentication-order password;\n${servers}`)).toEqual([
      'authentication-order (password) does not use the configured RADIUS servers.',
    ]);
    expect(fails(JunosAaaRequired, `system {\n    authentication-order [ radius password ];\n${servers}`)).toEqual([]);
  });

  test('JUN-MGMT-005: a community beside SNMPv3 is still reported', () => {
    const config = `snmp {
    community s3cret {
        authorization read-only;
    }
    v3 {
        usm {
            local-engine {
                user nms;
            }
        }
    }
}`;
    expect(messages(JunosSnmpV3Required, config)).toEqual([
      'SNMP community (v1/v2c) still configured although SNMPv3 is also configured; the community is sent in plain text. Remove it and use SNMPv3 with authPriv.',
    ]);
  });

  test('JUN-MGMT-006: missing NTP is JUN-SYS-004; every server needs a key', () => {
    expect(fails(JunosNtpAuthentication, 'system {\n    host-name r1;\n}')).toEqual([]);
    const config = `system {
    ntp {
        authentication-key 1 type sha256 value "$9$abc";
        server 192.0.2.1 key 1;
        server 192.0.2.2;
        trusted-key 1;
    }
}`;
    expect(messages(JunosNtpAuthentication, config)).toEqual([
      'NTP server(s) without an authentication key: 192.0.2.2. Add "key <id>" to each server.',
    ]);
    const setFormat = [
      'set system ntp authentication-key 1 type sha256 value "$9$abc"',
      'set system ntp server 192.0.2.1 key 1',
      'set system ntp server 192.0.2.1 prefer',
      'set system ntp trusted-key 1',
    ].join('\n');
    expect(fails(JunosNtpAuthentication, setFormat)).toEqual([]);
  });

  test('JUN-MGMT-008: a system ports header preserves both paths', () => {
    expect(messages(JunosConsoleSecurity, 'system ports { console log-out-on-disconnect; auxiliary type vt100; }')).toEqual([
      'Auxiliary port configured but not disabled.',
    ]);
  });

  test('JUN-MGMT-008: flattened and repeated ports are read together', () => {
    expect(messages(JunosConsoleSecurity, 'system { ports console log-out-on-disconnect; ports auxiliary disable; }')).toEqual([]);
    expect(messages(JunosConsoleSecurity, 'system { ports { console log-out-on-disconnect; } ports { auxiliary type vt100; } }')).toEqual([
      'Auxiliary port configured but not disabled.',
    ]);
  });

  test('JUN-MGMT-008: one-line port settings are evaluated independently', () => {
    const ports = (aux: string) =>
      `system {\n    ports {\n        console log-out-on-disconnect;\n        ${aux}\n    }\n}`;
    expect(messages(JunosConsoleSecurity, ports('auxiliary type vt100;'))).toEqual([
      'Auxiliary port configured but not disabled.',
    ]);
    expect(messages(JunosConsoleSecurity, ports('auxiliary disable;'))).toEqual([]);
    expect(messages(JunosConsoleSecurity, ports('auxiliary type vt100;\n        auxiliary disable;'))).toEqual([]);
  });

  test('JUN-MGMT-008: an unconfigured auxiliary port is not a finding', () => {
    expect(messages(JunosConsoleSecurity, 'system {\n    host-name r1;\n}')).toEqual([
      'Console log-out-on-disconnect not configured.',
    ]);
  });

  test('JUN-CTRL-002: level authentication covers hellos unless no-hello-authentication', () => {
    const config = (level: string) => `protocols {
    isis {
        level 2 {
            authentication-key "$9$abc";
            authentication-type md5;
${level}        }
        interface ge-0/0/0.0;
    }
}`;
    expect(fails(JunosIsisAuthentication, config(''))).toEqual([]);
    expect(messages(JunosIsisAuthentication, config('            no-hello-authentication;\n'))).toEqual([
      'IS-IS interface ge-0/0/0.0 has no hello-authentication.',
    ]);
  });

  test('JUN-CTRL-003: BFD on a BGP group counts', () => {
    const config = `protocols {
    bgp {
        group IBGP {
            type internal;
            bfd-liveness-detection {
                minimum-interval 300;
            }
            neighbor 10.255.0.2;
        }
    }
}`;
    expect(fails(JunosBfdRecommended, config)).toEqual([]);
  });

  test('JUN-DATA-002: switches and management ports are not asked for uRPF; inet6 counts', () => {
    const switchConfig = `interfaces {
    ge-0/0/1 {
        unit 0 {
            family ethernet-switching {
                vlan {
                    members USERS;
                }
            }
        }
    }
    em0 {
        unit 0 {
            family inet {
                address 192.0.2.10/24;
            }
        }
    }
}`;
    expect(fails(JunosUrpfRecommended, switchConfig)).toEqual([]);
    const inet6 = `interfaces {
    xe-0/0/0 {
        unit 0 {
            family inet6 {
                rpf-check;
                address 2001:db8::1/64;
            }
        }
    }
}`;
    expect(fails(JunosUrpfRecommended, inet6)).toEqual([]);
  });

  test('JUN-BGP-003: keys are inherited from protocols bgp and set per neighbor', () => {
    const inherited = `protocols {
    bgp {
        authentication-key "$9$abc";
        group IBGP {
            type internal;
            neighbor 10.255.0.2;
        }
    }
}`;
    expect(fails(JunosBgpAuthentication, inherited)).toEqual([]);
    const perNeighbor = `protocols {
    bgp {
        group IBGP {
            type internal;
            neighbor 10.255.0.2 {
                authentication-key "$9$abc";
            }
            neighbor 10.255.0.3;
        }
    }
}`;
    expect(messages(JunosBgpAuthentication, perNeighbor)).toEqual([
      'BGP neighbor 10.255.0.3 in group IBGP has no authentication.',
    ]);
  });

  test('JUN-BGP-005: a neighbor family replaces the group family; accepted-prefix-limit counts', () => {
    const config = `protocols {
    bgp {
        group TRANSIT {
            type external;
            family inet {
                unicast {
                    accepted-prefix-limit {
                        maximum 1000000;
                    }
                }
            }
            peer-as 64999;
            neighbor 198.51.100.1;
            neighbor 198.51.100.5 {
                family inet {
                    unicast;
                }
            }
        }
        group IBGP {
            type internal;
            neighbor 10.255.0.2;
        }
    }
}`;
    expect(messages(JunosBgpPrefixLimit, config)).toEqual([
      'eBGP group TRANSIT: neighbor 198.51.100.5 has no prefix-limit configured.',
    ]);
  });

  test('JUN-BGP-006: policies are inherited; import and export are both required', () => {
    const config = `protocols {
    bgp {
        import BGP-IN;
        group TRANSIT {
            type external;
            peer-as 64999;
            neighbor 198.51.100.1;
        }
    }
}`;
    expect(messages(JunosBgpPolicies, config)).toEqual(['eBGP group TRANSIT has no export policy configured.']);
  });

  test('JUN-BGP-006: "defaults ebgp no-policy" reject replaces the accept-all default (20.3R1+)', () => {
    const brace = `protocols {
    bgp {
        defaults {
            ebgp {
                no-policy {
                    receive reject-always;
                }
            }
        }
        group TRANSIT {
            type external;
            neighbor 198.51.100.1;
        }
    }
}`;
    expect(messages(JunosBgpPolicies, brace)).toEqual(['eBGP group TRANSIT has no export policy configured.']);
    const set = [
      'set protocols bgp defaults ebgp no-policy receive reject',
      'set protocols bgp defaults ebgp no-policy advertise reject',
      'set protocols bgp group TRANSIT type external',
      'set protocols bgp group TRANSIT neighbor 198.51.100.1',
    ].join('\n');
    expect(fails(JunosBgpPolicies, set)).toEqual([]);
    // "accept" is the default behaviour and does not count.
    expect(fails(JunosBgpPolicies, set.replace(/ reject$/gm, ' accept'))).toHaveLength(2);
  });

  test('JUN-BGP-006: two import set lines give the same result as the brace list', () => {
    const brace = `protocols {
    bgp {
        group TRANSIT {
            type external;
            import [ RPKI-CHECK TRANSIT-IN ];
            export TRANSIT-OUT;
            peer-as 64500;
            neighbor 203.0.113.2;
        }
    }
}`;
    const set = [
      'set protocols bgp group TRANSIT type external',
      'set protocols bgp group TRANSIT import RPKI-CHECK',
      'set protocols bgp group TRANSIT import TRANSIT-IN',
      'set protocols bgp group TRANSIT export TRANSIT-OUT',
      'set protocols bgp group TRANSIT peer-as 64500',
      'set protocols bgp group TRANSIT neighbor 203.0.113.2',
    ].join('\n');
    expect(fails(JunosBgpPolicies, brace)).toEqual([]);
    expect(fails(JunosBgpPolicies, set)).toEqual([]);
    // Two export lines and no import: only the import finding, in both formats.
    const setExports = set.replace(/import (RPKI-CHECK|TRANSIT-IN)/g, 'export $1');
    expect(messages(JunosBgpPolicies, setExports)).toEqual(['eBGP group TRANSIT has no import policy configured.']);
  });

  test('JUN-BGP-007: only routers with an eBGP peer in a public AS, routing instances included', () => {
    const privatePeer = `routing-options {
    autonomous-system 65000;
}
protocols {
    bgp {
        group FABRIC {
            type external;
            peer-as 65001;
            neighbor 10.0.0.1;
        }
    }
}`;
    expect(fails(JunosRpkiValidation, privatePeer)).toEqual([]);
    const vrfTransit = `routing-options {
    autonomous-system 65000;
}
routing-instances {
    INTERNET {
        instance-type vrf;
        protocols {
            bgp {
                group TRANSIT {
                    type external;
                    neighbor 198.51.100.1 {
                        peer-as 3356;
                    }
                }
            }
        }
    }
}`;
    expect(fails(JunosRpkiValidation, vrfTransit)).toHaveLength(1);
  });

  test('JUN-BGP-008 / JUN-HA-001: graceful restart and NSR are mutually exclusive', () => {
    const nsr = `chassis {
    redundancy {
        graceful-switchover;
    }
}
routing-options {
    nonstop-routing;
}
protocols {
    bgp {
        group IBGP {
            type internal;
            neighbor 10.255.0.2;
        }
    }
}`;
    expect(fails(JunosGracefulRestart, nsr)).toEqual([]);
    expect(fails(JunosNonstopRouting, nsr)).toEqual([]);
    // a single Routing Engine (no GRES) has no use for NSR; no BGP, no GR finding
    const single = 'routing-options {\n    autonomous-system 65000;\n}';
    expect(fails(JunosNonstopRouting, single)).toEqual([]);
    expect(fails(JunosGracefulRestart, single)).toEqual([]);
  });

  test('JUN-RE-001: input-list and the set-format filter are accepted', () => {
    const inputList = `interfaces {
    lo0 {
        unit 0 {
            family inet {
                filter {
                    input-list [ ACCEPT-SSH DISCARD-ALL ];
                }
            }
        }
    }
}`;
    expect(fails(JunosProtectRe, inputList)).toEqual([]);
    expect(fails(JunosProtectRe, 'set interfaces lo0 unit 0 family inet filter input PROTECT-RE')).toEqual([]);
    expect(fails(JunosProtectRe, 'set interfaces lo0 unit 0 family inet filter output COUNT')).toHaveLength(1);
  });

  test('JUN-RE-001: per-interface top-level stanzas are judged once, together', () => {
    const geStanzas = `interfaces ge-0/0/0 {
    unit 0 {
        family {
            inet {
                address 192.168.1.1/30;
            }
        }
    }
}
interfaces ge-0/0/1 {
    unit 0 {
        family {
            inet {
                address 192.168.2.1/30;
            }
        }
    }
}
security {
    zones {
        security-zone trust {
            interfaces ge-0/0/0 {
                host-inbound-traffic {
                    system-services all;
                }
            }
        }
    }
}
`;
    const missing = fails(JunosProtectRe, geStanzas);
    expect(missing.map((r) => r.nodeId)).toEqual(['interfaces ge-0/0/0']);

    const inline = `${geStanzas}interfaces lo0 { unit 0 { family inet { filter { input PROTECT-RE; } } } }\n`;
    expect(fails(JunosProtectRe, inline)).toEqual([]);

    const splitFamily = `${geStanzas}interfaces lo0 {
    unit 0 {
        family {
            inet {
                filter {
                    input PROTECT-RE;
                }
            }
        }
    }
}
`;
    expect(fails(JunosProtectRe, splitFamily)).toEqual([]);
  });

  test('JUN-RE-001: the filter must be an input filter on lo0 unit 0 family inet', () => {
    const wrapped = (body: string) => `interfaces ge-0/0/0 {
    unit 0;
}
${body}`;
    expect(fails(JunosProtectRe, wrapped('interfaces lo0 { unit 0 { family inet { filter { output COUNT; } } } }\n'))).toHaveLength(1);
    expect(fails(JunosProtectRe, wrapped('interfaces lo0 { unit 1 { family inet { filter { input PROTECT-RE; } } } }\n'))).toHaveLength(1);
    expect(fails(JunosProtectRe, wrapped('interfaces lo0 { unit 0 { family inet6 { filter { input PROTECT-RE6; } } } }\n'))).toHaveLength(1);
    expect(fails(JunosProtectRe, wrapped('interfaces ge-0/0/1 { unit 0 { family inet { filter { input EDGE; } } } }\n'))).toHaveLength(1);
  });

  test('JUN-VPN-001 / JUN-VPN-002: predefined proposal sets with weak algorithms', () => {
    const config = `security {
    ike {
        proposal IKE-P1 {
            dh-group group19;
        }
        policy IKE-POL {
            mode main;
            proposal-set standard;
            pre-shared-key ascii-text "$9$abc";
        }
    }
    ipsec {
        proposal GCM128 {
            encryption-algorithm aes-128-gcm;
        }
        proposal CBC128 {
            encryption-algorithm aes-128-cbc;
        }
        policy IPSEC-POL {
            proposal-set compatible;
        }
    }
}`;
    expect(messages(JunosIkeDhGroup, config)).toEqual([
      'IKE policy "IKE-POL" uses "proposal-set standard" (DH group 1 or 2).',
    ]);
    // AES-128 is not weak in either mode; the compatible set holds 3DES and DES proposals.
    expect(messages(JunosIpsecEncryption, config)).toEqual([
      'IPsec policy "IPSEC-POL" uses "proposal-set compatible", whose proposals by name use 3DES or DES (nopfs-esp-3des-sha, nopfs-esp-3des-md5, nopfs-esp-des-sha, nopfs-esp-des-md5). Use AES (CBC or GCM).',
    ]);
  });

  test('JUN-LOG-003: forwarding-options inside a routing instance is not evaluated', () => {
    const config = `routing-instances {
    CUST {
        forwarding-options {
            dhcp-relay {
                group RELAY;
            }
        }
    }
}`;
    expect(fails(JunosFlowMonitoring, config)).toEqual([]);
  });
});

describe('JUN-ZONE-004: host-inbound-traffic accepts all services or protocols', () => {
  const run = (config: string) => failures(JunosHostInboundAll, config, JuniperJunOSSchema);
  const summary = (config: string) => run(config).map((r) => ({ line: r.loc?.startLine, level: r.level, message: r.message }));

  test('brace form: interface-level and zone-level "all", each at its "all" line', () => {
    expect(summary(fixture('junos/host-inbound-all.conf'))).toEqual([
      {
        line: 7,
        level: 'warning',
        message:
          'Interface ge-0/0/0.0 in zone "untrust" accepts every host-inbound system service ("system-services all"). List only the services it needs, such as ssh and ping.',
      },
      {
        line: 10,
        level: 'warning',
        message:
          'Interface ge-0/0/0.0 in zone "untrust" accepts every host-inbound routing protocol ("protocols all"). List only the protocols that run on it, such as bgp and ospf.',
      },
      {
        line: 19,
        level: 'info',
        message:
          'Zone "trust" accepts every host-inbound system service ("system-services all"). List only the services it needs, such as ssh and ping.',
      },
    ]);
  });

  test('set form: single values are statements, "all" plus "ssh except" is a section', () => {
    expect(summary(fixture('junos/host-inbound-all-set.conf'))).toEqual([
      {
        line: 1,
        level: 'warning',
        message:
          'Interface ge-0/0/0.0 in zone "untrust" accepts every host-inbound system service ("system-services all"). List only the services it needs, such as ssh and ping.',
      },
      {
        line: 2,
        level: 'warning',
        message:
          'Interface ge-0/0/0.0 in zone "untrust" accepts every host-inbound routing protocol ("protocols all"). List only the protocols that run on it, such as bgp and ospf.',
      },
      {
        line: 3,
        level: 'info',
        message:
          'Zone "trust" accepts every host-inbound system service except those marked "except" ("system-services all"). List only the services it needs, such as ssh and ping.',
      },
    ]);
  });

  test('brace form: "ssh { except; }" beside "all" is an exception', () => {
    const config = `security {
    zones {
        security-zone trust {
            host-inbound-traffic {
                system-services {
                    all;
                    ssh {
                        except;
                    }
                }
            }
        }
    }
}`;
    expect(summary(config)).toEqual([
      {
        line: 5,
        level: 'info',
        message:
          'Zone "trust" accepts every host-inbound system service except those marked "except" ("system-services all"). List only the services it needs, such as ssh and ping.',
      },
    ]);
  });

  test('every finding has the nodeId "<kw> all" in brace and set form', () => {
    const brace = run(fixture('junos/host-inbound-all.conf')).map((r) => r.nodeId);
    const set = run(fixture('junos/host-inbound-all-set.conf')).map((r) => r.nodeId);
    expect(brace).toEqual(['system-services all', 'protocols all', 'system-services all']);
    expect(set).toEqual(brace);
  });

  describe('level: info unless the zone name matches /untrust|external|internet/i (as JUN-ZONE-003)', () => {
    const levels = (config: string) => run(config).map((r) => ({ line: r.loc?.startLine, level: r.level }));

    test('a zone named trust, and an interface in it, report info', () => {
      const config = [
        'set security zones security-zone trust host-inbound-traffic system-services all',
        'set security zones security-zone trust interfaces ge-0/0/1.0 host-inbound-traffic protocols all',
      ].join('\n');
      expect(levels(config)).toEqual([
        { line: 0, level: 'info' },
        { line: 1, level: 'info' },
      ]);
    });

    test('a zone named untrust, and an interface in it, stay warning', () => {
      const config = [
        'set security zones security-zone untrust host-inbound-traffic protocols all',
        'set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services all',
      ].join('\n');
      expect(levels(config)).toEqual([
        { line: 0, level: 'warning' },
        { line: 1, level: 'warning' },
      ]);
    });

    test('Internet and EXTERNAL zone names match regardless of case', () => {
      const config = [
        'set security zones security-zone Internet-Edge host-inbound-traffic system-services all',
        'set security zones security-zone EXTERNAL host-inbound-traffic system-services all',
        'set security zones security-zone dmz host-inbound-traffic system-services all',
      ].join('\n');
      expect(levels(config).map((f) => f.level)).toEqual(['warning', 'warning', 'info']);
    });

    test('"all" with an exception: info on trust, warning on untrust', () => {
      const config = [
        'set security zones security-zone trust host-inbound-traffic system-services all',
        'set security zones security-zone trust host-inbound-traffic system-services ssh except',
        'set security zones security-zone untrust host-inbound-traffic system-services all',
        'set security zones security-zone untrust host-inbound-traffic system-services telnet except',
      ].join('\n');
      expect(run(config).map((r) => ({ level: r.level, except: r.message.includes('except those marked "except"') }))).toEqual([
        { level: 'info', except: true },
        { level: 'warning', except: true },
      ]);
    });
  });

  test('functional-zone management', () => {
    const config = `security {
    zones {
        functional-zone management {
            host-inbound-traffic {
                system-services {
                    all;
                }
            }
        }
    }
}`;
    expect(summary(config)).toEqual([
      {
        line: 5,
        level: 'info',
        message:
          'Functional zone "management" accepts every host-inbound system service ("system-services all"). List only the services it needs, such as ssh and ping.',
      },
    ]);
  });

  test('a zone under logical-systems is reported once', () => {
    const config = `logical-systems LS1 {
    security {
        zones {
            security-zone untrust {
                host-inbound-traffic {
                    system-services {
                        all;
                    }
                }
            }
        }
    }
}`;
    expect(run(config)).toHaveLength(1);
  });

  test('specific services pass; no zones gives one pass', () => {
    const specific = `security {
    zones {
        security-zone untrust {
            host-inbound-traffic {
                system-services {
                    ssh;
                    ping;
                }
            }
        }
    }
}`;
    expect(run(specific)).toEqual([]);
    const noZones = `security {
    policies {
        default-policy {
            deny-all;
        }
    }
}`;
    const results = runRule(JunosHostInboundAll, noZones).filter((r) => r.ruleId === JunosHostInboundAll.id);
    expect(results).toHaveLength(1);
    expect(results[0]?.passed).toBe(true);
  });
});
