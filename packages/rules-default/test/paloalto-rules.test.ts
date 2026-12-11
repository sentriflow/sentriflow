// packages/rules-default/test/paloalto-rules.test.ts

import { describe, test, expect } from 'bun:test';
import { SchemaAwareParser, PaloAltoPANOSSchema, RuleEngine } from '@sentriflow/core';
import { braceAstToSet } from '../../core/test/helpers/brace-to-set';
import { braceAstToXml } from '../../core/test/helpers/brace-to-xml';
import type { IRule } from '@sentriflow/core';
import { failures, fixture, lineOf } from './helpers/rule-test';
import {
  allPaloAltoRules,
  HostnameRequired,
  NtpRequired,
  DnsRequired,
  ManagementAccessRestricted,
  LoginBannerRequired,
  SecurityRuleLogging,
  SecurityProfileRequired,
  NoAnyApplication,
  NoOverlyPermissiveRules,
  SecurityRuleDescription,
  ZoneProtectionRequired,
  WildfireRequired,
  UrlFilteringRequired,
  AntiVirusRequired,
  AntiSpywareRequired,
  VulnerabilityProtectionRequired,
  NatRuleDescription,
  HARecommended,
  ZoneFloodProtection,
  PasswordComplexityRequired,
  DecryptionTlsMinVersion,
  IkeCryptoStrong,
  IpsecCryptoStrong,
  VirtualRouterDefaultRoute,
  HABackupLinks,
  HAMonitoring,
  LogForwardingRequired,
  ContentUpdatesScheduled,
  FileBlockingRequired,
  PanMgmtServiceCleartext,
} from '../src/paloalto/panos-rules';

const parsePanos = (config: string) => {
  const parser = new SchemaAwareParser({ vendor: PaloAltoPANOSSchema });
  return parser.parse(config);
};

const runRule = (rule: IRule, config: string) => {
  const ast = parsePanos(config);
  const engine = new RuleEngine();
  return engine.run(ast, [rule]);
};

// ============================================================================
// System Rules Tests
// ============================================================================

describe('Palo Alto System Rules', () => {
  describe('PAN-SYS-001: Hostname Required', () => {
    test('should fail when hostname is missing', () => {
      const config = `deviceconfig {
    system {
        ip-address 192.168.1.1;
    }
}`;
      const results = runRule(HostnameRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('hostname');
    });

    test('should pass when hostname is configured', () => {
      const config = `deviceconfig {
    system {
        hostname firewall-01;
        ip-address 192.168.1.1;
    }
}`;
      const results = runRule(HostnameRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('PAN-SYS-002: NTP Required', () => {
    test('should fail when NTP is not configured', () => {
      const config = `deviceconfig {
    system {
        hostname firewall-01;
    }
}`;
      const results = runRule(NtpRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('NTP');
    });

    test('should pass when NTP servers are configured', () => {
      const config = `deviceconfig {
    system {
        hostname firewall-01;
        ntp-servers {
            primary-ntp-server {
                ntp-server-address 0.pool.ntp.org;
            }
        }
    }
}`;
      const results = runRule(NtpRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('PAN-SYS-003: DNS Required', () => {
    test('should fail when DNS is not configured', () => {
      const config = `deviceconfig {
    system {
        hostname firewall-01;
    }
}`;
      const results = runRule(DnsRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when DNS servers are configured', () => {
      const config = `deviceconfig {
    system {
        hostname firewall-01;
        dns-setting {
            servers {
                primary 8.8.8.8;
            }
        }
    }
}`;
      const results = runRule(DnsRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('PAN-SYS-004: Management Access Restricted', () => {
    test('should fail when permitted-ip is not configured', () => {
      const config = `deviceconfig {
    system {
        hostname firewall-01;
    }
}`;
      const results = runRule(ManagementAccessRestricted, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('permitted-ip');
    });

    test('should pass when permitted-ip is configured', () => {
      const config = `deviceconfig {
    system {
        hostname firewall-01;
        permitted-ip {
            192.168.1.0/24;
            10.0.0.0/8;
        }
    }
}`;
      const results = runRule(ManagementAccessRestricted, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('PAN-SYS-005: Login Banner Required', () => {
    test('should report when login-banner is missing', () => {
      const config = `deviceconfig {
    system {
        hostname firewall-01;
    }
}`;
      const results = runRule(LoginBannerRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when login-banner is configured', () => {
      const config = `deviceconfig {
    system {
        hostname firewall-01;
        login-banner "Authorized access only";
    }
}`;
      const results = runRule(LoginBannerRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Security Policy Rules Tests
// ============================================================================

describe('Palo Alto Security Policy Rules', () => {
  describe('PAN-SEC-001: Security Rule Logging', () => {
    test('should fail when log-end is disabled ("log-end no")', () => {
      const config = `rulebase {
    security {
        rules {
            allow-web {
                from trust;
                to untrust;
                action allow;
                log-end no;
            }
        }
    }
}`;
      const results = runRule(SecurityRuleLogging, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('log-end');
      const set = [
        'set rulebase security rules allow-web from trust',
        'set rulebase security rules allow-web action allow',
        'set rulebase security rules allow-web log-end no',
      ].join('\n');
      expect(runRule(SecurityRuleLogging, set).filter((r) => !r.passed)).toHaveLength(1);
    });

    test('should pass when log-end is absent (PAN-OS logs at session end by default)', () => {
      const config = `rulebase {
    security {
        rules {
            allow-web {
                from trust;
                to untrust;
                action allow;
            }
        }
    }
}`;
      expect(runRule(SecurityRuleLogging, config).filter((r) => !r.passed)).toEqual([]);
      const set = 'set rulebase security rules allow-web action allow';
      expect(runRule(SecurityRuleLogging, set).filter((r) => !r.passed)).toEqual([]);
    });

    test('should pass when log-end is enabled', () => {
      const config = `rulebase {
    security {
        rules {
            allow-web {
                from trust;
                to untrust;
                action allow;
                log-end yes;
            }
        }
    }
}`;
      const results = runRule(SecurityRuleLogging, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('PAN-SEC-002: Security Profile Required', () => {
    test('should fail when allow rule has no security profile', () => {
      const config = `rulebase {
    security {
        rules {
            allow-web {
                from trust;
                to untrust;
                action allow;
                log-end yes;
            }
        }
    }
}`;
      const results = runRule(SecurityProfileRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('security profiles');
    });

    test('should pass when security profile is attached', () => {
      const config = `rulebase {
    security {
        rules {
            allow-web {
                from trust;
                to untrust;
                action allow;
                log-end yes;
                profile-setting {
                    group best-practices;
                }
            }
        }
    }
}`;
      const results = runRule(SecurityProfileRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should not apply to deny rules', () => {
      const config = `rulebase {
    security {
        rules {
            block-bad {
                from any;
                to any;
                action deny;
                log-end yes;
            }
        }
    }
}`;
      const results = runRule(SecurityProfileRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('PAN-SEC-003: No Any Application', () => {
    test('should warn when rule uses any application', () => {
      const config = `rulebase {
    security {
        rules {
            allow-all-apps {
                from trust;
                to untrust;
                application any;
                action allow;
                log-end yes;
            }
        }
    }
}`;
      const results = runRule(NoAnyApplication, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('any');
    });

    test('should pass when specific applications are used', () => {
      const config = `rulebase {
    security {
        rules {
            allow-web {
                from trust;
                to untrust;
                application web-browsing;
                application ssl;
                action allow;
                log-end yes;
            }
        }
    }
}`;
      const results = runRule(NoAnyApplication, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('PAN-SEC-004: No Overly Permissive Rules', () => {
    test('should error on any-any-any rule', () => {
      const config = `rulebase {
    security {
        rules {
            allow-everything {
                from any;
                to any;
                source any;
                destination any;
                application any;
                service any;
                action allow;
            }
        }
    }
}`;
      const results = runRule(NoOverlyPermissiveRules, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('overly permissive');
    });

    test('should pass when rule is specific', () => {
      const config = `rulebase {
    security {
        rules {
            allow-specific {
                from trust;
                to untrust;
                source 10.0.0.0/8;
                destination web-servers;
                application web-browsing;
                service application-default;
                action allow;
            }
        }
    }
}`;
      const results = runRule(NoOverlyPermissiveRules, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('PAN-SEC-005: Security Rule Description', () => {
    test('should warn when description is missing', () => {
      const config = `rulebase {
    security {
        rules {
            allow-web {
                from trust;
                to untrust;
                action allow;
                log-end yes;
            }
        }
    }
}`;
      const results = runRule(SecurityRuleDescription, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when description exists', () => {
      const config = `rulebase {
    security {
        rules {
            allow-web {
                description "Allow web traffic from trust zone";
                from trust;
                to untrust;
                action allow;
                log-end yes;
            }
        }
    }
}`;
      const results = runRule(SecurityRuleDescription, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Zone Rules Tests
// ============================================================================

describe('Palo Alto Zone Rules', () => {
  describe('PAN-ZONE-001: Zone Protection Required', () => {
    test('should fail when zone has no protection profile', () => {
      const config = `zone {
    trust {
        network {
            layer3 ethernet1/2;
        }
    }
    untrust {
        network {
            layer3 ethernet1/1;
        }
    }
}`;
      const results = runRule(ZoneProtectionRequired, config);
      const failures = results.filter((r) => !r.passed);
      // One finding per zone
      expect(failures.map((r) => r.nodeId)).toEqual(['trust', 'untrust']);
      expect(failures[0]?.message).toContain('Zone Protection Profile');
    });

    test('should pass when all zones have protection profiles (under the zone network block)', () => {
      const config = `zone {
    trust {
        network {
            layer3 ethernet1/2;
            zone-protection-profile strict-protection;
        }
    }
    untrust {
        network {
            layer3 [ ethernet1/1 ];
            zone-protection-profile external-protection;
            enable-packet-buffer-protection yes;
        }
        enable-user-identification no;
    }
}`;
      const results = runRule(ZoneProtectionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('also accepts a profile written directly under the zone', () => {
      const config = `zone {
    trust {
        network {
            layer3 ethernet1/2;
        }
        zone-protection-profile strict-protection;
    }
    untrust {
        network {
            layer3 ethernet1/1;
        }
        zone-protection-profile external-protection;
    }
}`;
      const results = runRule(ZoneProtectionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Profile Rules Tests
// ============================================================================

describe('Palo Alto Profile Rules', () => {
  describe('PAN-PROF-001: WildFire Required', () => {
    test('should warn when WildFire is not configured', () => {
      const config = `profiles {
    virus {
        default {
        }
    }
}`;
      const results = runRule(WildfireRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('WildFire');
    });

    test('should pass when WildFire is configured', () => {
      const config = `profiles {
    wildfire-analysis {
        default {
            rules {
                forward-all {
                    application any;
                }
            }
        }
    }
}`;
      const results = runRule(WildfireRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('PAN-PROF-002: URL Filtering Required', () => {
    test('should warn when URL Filtering is not configured', () => {
      const config = `profiles {
    virus {
        default {
        }
    }
}`;
      const results = runRule(UrlFilteringRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when URL Filtering is configured', () => {
      const config = `profiles {
    url-filtering {
        strict {
            block {
                malware;
                phishing;
            }
        }
    }
}`;
      const results = runRule(UrlFilteringRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('PAN-PROF-003: Anti-Virus Required', () => {
    test('should warn when AV is not configured', () => {
      const config = `profiles {
    spyware {
        default {
        }
    }
}`;
      const results = runRule(AntiVirusRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when AV is configured', () => {
      const config = `profiles {
    virus {
        strict {
            decoder {
                ftp {
                    action reset-both;
                }
            }
        }
    }
}`;
      const results = runRule(AntiVirusRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('PAN-PROF-004: Anti-Spyware Required', () => {
    test('should pass when Anti-Spyware is configured', () => {
      const config = `profiles {
    spyware {
        strict {
            rules {
                block-critical {
                    severity critical;
                    action reset-both;
                }
            }
        }
    }
}`;
      const results = runRule(AntiSpywareRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('PAN-PROF-005: Vulnerability Protection Required', () => {
    test('should pass when Vulnerability Protection is configured', () => {
      const config = `profiles {
    vulnerability {
        strict {
            rules {
                block-critical-high {
                    severity critical;
                    severity high;
                    action reset-both;
                }
            }
        }
    }
}`;
      const results = runRule(VulnerabilityProtectionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// NAT Rules Tests
// ============================================================================

describe('Palo Alto NAT Rules', () => {
  describe('PAN-NAT-001: NAT Rule Description', () => {
    test('should warn when NAT rule has no description', () => {
      const config = `rulebase {
    nat {
        rules {
            outbound-nat {
                from trust;
                to untrust;
            }
        }
    }
}`;
      const results = runRule(NatRuleDescription, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when NAT rule has description', () => {
      const config = `rulebase {
    nat {
        rules {
            outbound-nat {
                description "Outbound NAT for internal networks";
                from trust;
                to untrust;
            }
        }
    }
}`;
      const results = runRule(NatRuleDescription, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// HA Rules Tests
// ============================================================================

describe('Palo Alto HA Rules', () => {
  describe('PAN-HA-001: HA Recommended', () => {
    test('should inform when HA is not configured', () => {
      const config = `deviceconfig {
    system {
        hostname firewall-01;
    }
}`;
      const results = runRule(HARecommended, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('High Availability');
    });

    test('should pass when HA is configured', () => {
      const config = `deviceconfig {
    system {
        hostname firewall-01;
    }
    high-availability {
        interface {
            ha1 {
                port ethernet1/15;
            }
        }
        enabled yes;
        group {
            group-id 1;
            peer-ip 192.0.2.2;
        }
    }
}`;
      const results = runRule(HARecommended, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// All Rules Export Test
// ============================================================================

describe('Palo Alto Rules Export', () => {
  test('should export all Palo Alto rules', () => {
    expect(allPaloAltoRules.length).toBeGreaterThan(0);
    expect(allPaloAltoRules.every((r) => r.id.startsWith('PAN-'))).toBe(true);
  });

  test('should have unique rule IDs', () => {
    const ids = allPaloAltoRules.map((r) => r.id);
    const uniqueIds = new Set(ids);
    expect(uniqueIds.size).toBe(ids.length);
  });

  test('all rules should have required metadata', () => {
    for (const rule of allPaloAltoRules) {
      expect(rule.id).toBeDefined();
      expect(rule.selector).toBeDefined();
      expect(rule.metadata).toBeDefined();
      expect(rule.metadata.level).toBeDefined();
      expect(rule.metadata.obu).toBeDefined();
      expect(rule.metadata.owner).toBeDefined();
      expect(rule.check).toBeDefined();
    }
  });
});

// ============================================================================
// Ported rules: PAN-OS defaults
// ============================================================================

describe('Palo Alto ported rules: PAN-OS defaults', () => {
  const failuresOf = (rule: IRule, config: string) => runRule(rule, config).filter((r) => !r.passed);

  test('PAN-MGMT-001: password complexity is off unless enabled', () => {
    expect(failuresOf(PasswordComplexityRequired, `mgt-config {
    users { admin { permissions { role-based { superuser yes; } } } }
}`).map((r) => r.level)).toEqual(['error']);
    expect(failuresOf(PasswordComplexityRequired, `mgt-config {
    password-complexity { enabled no; minimum-length 15; }
}`).map((r) => r.level)).toEqual(['error']);
  });

  test('PAN-DEC-001: an unset min-version is the default tls1-0, with RC4 and 3DES allowed', () => {
    const failures = failuresOf(DecryptionTlsMinVersion, `profiles {
    decryption {
        cli-made { ssl-forward-proxy { block-expired-certificate yes; } }
    }
}`);
    expect(failures.map((r) => r.level)).toEqual(['error']);
    expect(failures[0]?.message).toContain('tls1-0');
    expect(failures[0]?.message).toContain('enc-algo-rc4');
  });

  test('PAN-DEC-001: RC4 and 3DES are blocked by the firewall from a TLS 1.2 minimum', () => {
    expect(failuresOf(DecryptionTlsMinVersion, `profiles {
    decryption {
        gui-made { ssl-protocol-settings { min-version tls1-2; max-version max; enc-algo-rc4 yes; enc-algo-3des yes; } }
    }
}`)).toEqual([]);
    expect(failuresOf(DecryptionTlsMinVersion, `profiles {
    decryption {
        legacy { ssl-protocol-settings { min-version tls1-1; enc-algo-rc4 no; enc-algo-3des yes; } }
    }
}`)[0]?.message).toContain('enc-algo-3des');
  });

  test('PAN-MGMT-001: an unset minimum length is an info hint (no documented default)', () => {
    expect(failuresOf(PasswordComplexityRequired, `mgt-config {
    password-complexity { enabled yes; }
}`).map((r) => r.level)).toEqual(['info']);
  });

  test('PAN-DOS-001: an unset SYN flood setting is an info hint; enable no is a warning', () => {
    const failures = failuresOf(ZoneFloodProtection, `network {
    profiles {
        zone-protection-profile {
            cli-made { scan { 8001 { action { alert; } } } }
            red-only { flood { tcp-syn { red { alarm-rate 10000; activate-rate 10000; maximal-rate 40000; } } } }
            syn-off { flood { tcp-syn { enable no; } } }
        }
    }
}`);
    expect(failures.map((r) => `${r.nodeId} ${r.level}`)).toEqual(['cli-made info', 'red-only info', 'syn-off warning']);
  });

  test('PAN-VPN-001: weak profiles no gateway uses are not judged', () => {
    const config = `network {
    ike {
        crypto-profiles {
            ike-crypto-profiles {
                default { encryption [ aes-128-cbc 3des ]; hash sha1; dh-group group2; }
            }
        }
    }
}`;
    expect(failuresOf(IkeCryptoStrong, config)).toEqual([]);
  });

  test('PAN-VPN-001: ikev2-preferred without an IKEv2 profile uses "default"', () => {
    const config = `network {
    ike {
        crypto-profiles {
            ike-crypto-profiles {
                default { encryption [ aes-128-cbc 3des ]; hash sha1; dh-group group2; }
                strong { encryption aes-256-cbc; hash sha256; dh-group group14; }
            }
        }
        gateway {
            hq { protocol { version ikev2-preferred; ikev1 { ike-crypto-profile strong; } } }
        }
    }
}`;
    expect(failuresOf(IkeCryptoStrong, config).map((r) => r.nodeId)).toEqual(['default']);
  });

  test('PAN-HA-002/003: HA that is not enabled is not judged', () => {
    const config = `deviceconfig {
    high-availability {
        enabled no;
        group { group-id 1; peer-ip 10.255.0.2; }
    }
}`;
    expect(failuresOf(HABackupLinks, config)).toEqual([]);
    expect(failuresOf(HAMonitoring, config)).toEqual([]);
  });

  test('PAN-HA-002/003: a group without "enabled yes" is not HA on, as for PAN-HA-001 (no default is documented)', () => {
    const config = `deviceconfig {
    high-availability {
        group { group-id 1; peer-ip 10.255.0.2; }
    }
}`;
    for (const rule of [HABackupLinks, HAMonitoring]) {
      const results = runRule(rule, config);
      expect(results.map((r) => [r.passed, r.message])).toEqual([
        [true, 'High Availability is not enabled ("enabled yes" is not set); not judged.'],
      ]);
    }
    expect(failuresOf(HARecommended, config).map((r) => r.message)).toEqual([
      'High Availability is configured but "enabled yes" is not set, so HA is not confirmed on. Consider HA for production deployments.',
    ]);
  });

  test('PAN-HA-003: link and path monitoring are off unless enabled', () => {
    const config = `deviceconfig {
    high-availability {
        enabled yes;
        group {
            group-id 1;
            monitoring {
                link-monitoring { link-group { uplinks { interface [ ethernet1/1 ]; } } }
                path-monitoring { path-group { virtual-router { default { destination-ip-group { isp { destination-ip [ 192.0.2.1 ]; } } } } } }
            }
        }
    }
}`;
    expect(failuresOf(HAMonitoring, config)).toHaveLength(1);
  });

  test('PAN-HA-002/003: pre-8.1 group entries are read', () => {
    const config = `deviceconfig {
    high-availability {
        enabled yes;
        group {
            1 {
                election-option { heartbeat-backup yes; }
                monitoring { path-monitoring { enabled yes; path-group { virtual-router { default { destination-ip-group { isp { destination-ip [ 192.0.2.1 ]; } } } } } } }
            }
        }
    }
}`;
    expect(failuresOf(HABackupLinks, config)).toEqual([]);
    expect(failuresOf(HAMonitoring, config)).toEqual([]);
  });

  test('PAN-LOG-001: no log forwarding fails; forwarding in a vsys counts', () => {
    expect(failuresOf(LogForwardingRequired, `shared {
    application { }
}`)).toHaveLength(1);
    expect(failuresOf(LogForwardingRequired, `shared {
    application { }
}
vsys {
    vsys1 {
        log-settings { profiles { fwd { match-list { threats { log-type threat; send-to-panorama yes; } } } } }
    }
}`)).toEqual([]);
  });

  test('PAN-UPD-001: a WildFire schedule that is not real time is an info hint', () => {
    const failures = failuresOf(ContentUpdatesScheduled, `deviceconfig {
    system {
        update-schedule {
            threats { recurring { hourly { at 5; action download-and-install; } } }
            anti-virus { recurring { hourly { at 10; action download-and-install; } } }
            wildfire { recurring { every-min { action download-and-install; } } }
        }
    }
}`);
    expect(failures.map((r) => r.level)).toEqual(['info']);
  });

  test('PAN-MGMT-001/PAN-UPD-001: settings a Panorama template leaves out are not required', () => {
    const config = `template {
    branch {
        config {
            mgt-config { users { ops { permissions { role-based { superuser yes; } } } } }
            devices {
                localhost.localdomain {
                    deviceconfig { system { hostname branch-fw; } }
                }
            }
        }
    }
}`;
    expect(failuresOf(PasswordComplexityRequired, config)).toEqual([]);
    expect(failuresOf(ContentUpdatesScheduled, config)).toEqual([]);
  });

  test('PAN-PROF-006: network and log-forwarding profiles blocks are not judged', () => {
    const config = `network {
    profiles {
        interface-management-profile { mgmt { https yes; } }
    }
}
shared {
    log-settings { profiles { fwd { match-list { traffic { log-type traffic; send-syslog siem; } } } } }
}`;
    expect(failuresOf(FileBlockingRequired, config)).toEqual([]);
  });

  test('PAN-PROF-006: a reference to a predefined File Blocking profile counts', () => {
    const config = `profiles {
    virus { strict-av { decoder { http { action reset-both; } } } }
}
profile-group {
    best-practice { virus [ strict-av ]; file-blocking [ "strict file blocking" ]; }
}`;
    expect(failuresOf(FileBlockingRequired, config)).toEqual([]);
  });
});

describe('Palo Alto profile rules: where profiles live (PAN-PROF-001..006)', () => {
  const profileRules = [
    WildfireRequired,
    UrlFilteringRequired,
    AntiVirusRequired,
    AntiSpywareRequired,
    VulnerabilityProtectionRequired,
    FileBlockingRequired,
  ];
  const failuresOf = (config: string) =>
    profileRules.flatMap((rule) => runRule(rule, config)).filter((r) => !r.passed);

  test('network, log-settings and rule profiles blocks are not security profile blocks', () => {
    const config = `network {
    profiles {
        interface-management-profile { mgmt { https yes; } }
        zone-protection-profile { strict { scan { 8001 { action { alert; } } } } }
    }
}
shared {
    log-settings {
        profiles { fwd { match-list { traffic { log-type traffic; send-syslog siem; } } } }
    }
}
rulebase {
    security {
        rules {
            web {
                action allow;
                profile-setting { profiles { url-filtering [ default ]; } }
            }
        }
    }
}`;
    expect(failuresOf(config)).toEqual([]);
  });

  test('references to built-in profiles count, from a rule or a profile group', () => {
    const config = `profiles {
    data-filtering { pci { rules { cc { data-object credit-card; } } } }
}
profile-group {
    best-practice {
        virus [ default ];
        spyware [ strict ];
        vulnerability [ strict ];
        wildfire-analysis [ default ];
    }
}
rulebase {
    security {
        rules {
            web {
                action allow;
                profile-setting { profiles { url-filtering [ default ]; file-blocking [ "strict file blocking" ]; } }
            }
        }
    }
}`;
    expect(failuresOf(config)).toEqual([]);
  });

  test('a security profiles block with no profile of a type, used nowhere, fails', () => {
    const config = `profiles {
    data-filtering { pci { rules { cc { data-object credit-card; } } } }
}`;
    expect(failuresOf(config).map((r) => r.ruleId).sort()).toEqual([
      'PAN-PROF-001',
      'PAN-PROF-002',
      'PAN-PROF-003',
      'PAN-PROF-004',
      'PAN-PROF-005',
      'PAN-PROF-006',
    ]);
  });
});

describe('PAN-SEC-003 / PAN-SEC-004: any inside a member list', () => {
  for (const file of ['any-list.conf', 'any-list-set.conf', 'any-list.xml']) {
    test(`${file}: allow-web is reported by both rules`, () => {
      const cfg = fixture(`paloalto/${file}`);
      expect(failures(NoAnyApplication, cfg, PaloAltoPANOSSchema).map((r) => r.message).sort()).toEqual([
        'Allow rule "allow-dns" uses "any" application. Consider specifying applications for better security posture.',
        'Allow rule "allow-web" uses "any" application. Consider specifying applications for better security posture.',
      ]);
      expect(failures(NoOverlyPermissiveRules, cfg, PaloAltoPANOSSchema).map((r) => r.message)).toEqual([
        'Rule "allow-web" allows any source to any destination. Consider restricting.',
      ]);
    });
  }

  const wrap = (lines: string[]) =>
    `rulebase {\n  security {\n    rules {\n      r1 {\n${lines.map((l) => `        ${l}`).join('\n')}\n      }\n    }\n  }\n}`;

  test('a list without any passes PAN-SEC-003', () => {
    const cfg = wrap(['application [ web-browsing ssl ];', 'action allow;']);
    expect(failures(NoAnyApplication, cfg, PaloAltoPANOSSchema)).toEqual([]);
  });

  test('PAN-SEC-004: any source in a list, any destination, any service', () => {
    const cfg = wrap(['source [ any 10.0.0.0/8 ];', 'destination any;', 'service any;', 'action allow;']);
    expect(failures(NoOverlyPermissiveRules, cfg, PaloAltoPANOSSchema).map((r) => r.message)).toEqual([
      'Rule "r1" is overly permissive: any source, any destination, any service.',
    ]);
  });
});

describe('PAN-MGMT-004: Telnet and HTTP on the management interface', () => {
  const TELNET =
    'The management interface accepts Telnet ("disable-telnet no"). Telnet sends credentials in clear text: set "disable-telnet yes" and use SSH.';
  const HTTP =
    'The management interface accepts HTTP ("disable-http no"). HTTP sends credentials in clear text: set "disable-http yes" and use HTTPS.';

  for (const file of ['mgmt.conf', 'mgmt-set.conf', 'mgmt.xml', 'service-set.conf']) {
    test(`${file}: Telnet and HTTP are reported at their own lines`, () => {
      const cfg = fixture(`paloalto/${file}`);
      const found = failures(PanMgmtServiceCleartext, cfg, PaloAltoPANOSSchema);
      expect(found.map((r) => [r.message, r.loc?.startLine])).toEqual([
        [TELNET, lineOf(cfg, 'disable-telnet')],
        [HTTP, lineOf(cfg, 'disable-http')],
      ]);
    });
  }

  const run = (cfg: string) => new RuleEngine().run(parsePanos(cfg), [PanMgmtServiceCleartext]);
  const service = (lines: string[]) =>
    `deviceconfig {\n  system {\n    service {\n${lines.map((l) => `      ${l}`).join('\n')}\n    }\n  }\n}`;

  test('yes and yes pass once', () => {
    const results = run(service(['disable-telnet yes;', 'disable-http yes;']));
    expect(results.filter((r) => !r.passed)).toEqual([]);
    expect(results.filter((r) => r.passed)).toHaveLength(1);
  });

  test('no service stanza passes once', () => {
    const results = run('deviceconfig {\n  system {\n    hostname fw1;\n  }\n}');
    expect(results.filter((r) => !r.passed)).toEqual([]);
    expect(results.filter((r) => r.passed)).toHaveLength(1);
  });

  test('disable-https no and disable-ssh no alone are not Telnet or HTTP', () => {
    const cfg = service(['disable-https no;', 'disable-ssh no;']);
    expect(failures(PanMgmtServiceCleartext, cfg, PaloAltoPANOSSchema)).toEqual([]);
  });

  test('a Panorama template that pushes no is reported', () => {
    const cfg = [
      'template {',
      '  lab {',
      '    config {',
      '      devices {',
      '        localhost.localdomain {',
      '          deviceconfig {',
      '            system {',
      '              service {',
      '                disable-telnet no;',
      '              }',
      '            }',
      '          }',
      '        }',
      '      }',
      '    }',
      '  }',
      '}',
    ].join('\n');
    const found = failures(PanMgmtServiceCleartext, cfg, PaloAltoPANOSSchema);
    expect(found.map((r) => r.message)).toEqual([TELNET]);
  });
});

describe('PAN-OS route destinations and exact profile references', () => {
  function formats(braces: string) {
    const ast = parsePanos(braces);
    const xml = braceAstToXml(ast);
    if (xml === null) throw new Error('The PAN-OS fixture cannot be represented as XML');
    return [braces, braceAstToSet(ast), xml];
  }

  test('the destination determines the default route, independently of its name', () => {
    const config = `network {
      virtual-router {
        office { routing-table { ip { static-route { "ISP north" { destination 0.0.0.0/0; } } } } }
        lab { routing-table { ip { static-route { nondefault { destination 198.51.100.0/24; } } } } }
        guest { routing-table { ip { static-route { default { nexthop { ip-address 192.0.2.1; } } } } } }
      }
    }`;
    for (const text of formats(config)) {
      const results = runRule(VirtualRouterDefaultRoute, text).filter((r) => !r.passed);
      expect(results.map((r) => r.nodeId)).toEqual(['lab', 'guest']);
    }
  });

  for (const [rule, type] of [[IkeCryptoStrong, 'ike'], [IpsecCryptoStrong, 'ipsec']] as const) {
    test(`${rule.id} preserves case and whitespace in profile references`, () => {
      const weak = type === 'ike' ? 'encryption des;' : 'esp { encryption des; }';
      const gateway = type === 'ike' ? 'gateway { peer { protocol { ikev1 { ike-crypto-profile "external  team"; } } } }' : '';
      const tunnel = type === 'ipsec' ? 'tunnel { ipsec { peer { auto-key { ipsec-crypto-profile "external  team"; } } } }' : '';
      const config = `network {
        ike {
          crypto-profiles {
            ${type}-crypto-profiles {
              external { ${weak} }
              "external  team" { ${weak} }
              "external team" { ${weak} }
              "External  team" { ${weak} }
            }
          }
          ${gateway}
        }
        ${tunnel}
      }`;
      for (const text of formats(config)) {
        const results = runRule(rule, text).filter((r) => !r.passed);
        expect(results.map((r) => r.nodeId.replaceAll('"', ''))).toEqual(['external  team']);
      }
    });
  }
});
