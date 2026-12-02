// Findings about a present-but-wrong child must point at that child's line;
// findings about a missing child point at the parent's header line only.

import { describe, test, expect } from 'bun:test';
import {
  JuniperJunOSSchema,
  PaloAltoPANOSSchema,
  HuaweiVRPSchema,
  RuleEngine,
  SchemaAwareParser,
} from '@sentriflow/core';
import type { IRule, VendorSchema } from '@sentriflow/core';
import { SecurityRuleLogging, ZoneProtectionRequired, HostnameRequired } from '../src/paloalto/panos-rules';
import { allJuniperRules } from '../src/juniper/junos-rules';
import { allHuaweiRules } from '../src/huawei/vrp-rules';

const failing = (vendor: VendorSchema, rule: IRule, config: string) =>
  new RuleEngine()
    .run(new SchemaAwareParser({ vendor }).parse(config), [rule])
    .filter((r) => !r.passed);

const lineOf = (config: string, needle: string): number =>
  config.split('\n').findIndex((l) => l.includes(needle));

describe('precise finding locations', () => {
  test('PAN-SEC-001 reports each rule with log-end disabled at its own line (gecko#62)', () => {
    const config = `rulebase {
    security {
        rules {
            good {
                action allow;
                log-end yes;
            }
            bad-one {
                action allow;
                log-end no;
            }
            bad-two {
                action allow;
                log-end no;
            }
        }
    }
}
`;
    const results = failing(PaloAltoPANOSSchema, SecurityRuleLogging, config);
    expect(results).toHaveLength(2);
    const one = lineOf(config, 'bad-one');
    const two = lineOf(config, 'bad-two');
    expect(results.map((r) => r.loc)).toEqual([
      { startLine: one, endLine: one },
      { startLine: two, endLine: two },
    ]);
    expect(results.map((r) => r.nodeId)).toEqual(['bad-one', 'bad-two']);
    expect(results[0]?.message).toContain('bad-one');
    expect(results[0]?.message).not.toContain('bad-two');
  });

  test('PAN-ZONE-001 points at each zone without a protection profile', () => {
    const config = `zone {
    trust {
        network {
            layer3 ethernet1/3;
            zone-protection-profile strict;
        }
    }
    untrust {
        network {
            layer3 ethernet1/1;
        }
    }
    dmz {
        network {
            layer3 ethernet1/2;
        }
    }
}
`;
    const results = failing(PaloAltoPANOSSchema, ZoneProtectionRequired, config);
    expect(results).toHaveLength(2);
    const untrust = lineOf(config, 'untrust {');
    const dmz = lineOf(config, 'dmz {');
    expect(results.map((r) => r.loc)).toEqual([
      { startLine: untrust, endLine: untrust },
      { startLine: dmz, endLine: dmz },
    ]);
  });

  test('PAN-SYS-001 points at the system stanza when hostname is missing', () => {
    const config = `deviceconfig {
    system {
        timezone UTC;
    }
}
`;
    const results = failing(PaloAltoPANOSSchema, HostnameRequired, config);
    const line = lineOf(config, 'system {');
    expect(results[0]?.loc).toEqual({ startLine: line, endLine: line });
  });

  test('JUN-SYS-001 points at root-authentication when it has no credential', () => {
    const config = `system {
    host-name r1;
    root-authentication {
        /* empty */
    }
}
`;
    const rule = allJuniperRules.find((r) => r.id === 'JUN-SYS-001');
    expect(rule).toBeDefined();
    const results = failing(JuniperJunOSSchema, rule!, config);
    expect(results.length).toBeGreaterThan(0);
    const line = lineOf(config, 'root-authentication');
    expect(results[0]?.loc).toEqual({ startLine: line, endLine: line });
  });

  test('JUN-VPN-002 / JUN-VPN-003 point at each offending proposal, policy and gateway', () => {
    const config = `security {
    ike {
        gateway GW-OK {
            ike-policy P;
            dead-peer-detection {
                probe-idle-tunnel;
            }
        }
        gateway GW-NO-DPD {
            ike-policy P;
        }
    }
    ipsec {
        proposal WEAK {
            encryption-algorithm 3des-cbc;
        }
        proposal STRONG {
            encryption-algorithm aes-256-gcm;
        }
        policy OLD {
            proposal-set standard;
        }
    }
}
`;
    const vpn2 = allJuniperRules.find((r) => r.id === 'JUN-VPN-002');
    const vpn3 = allJuniperRules.find((r) => r.id === 'JUN-VPN-003');
    expect(vpn2 && vpn3).toBeDefined();
    const at = (needle: string) => {
      const line = lineOf(config, needle);
      return { startLine: line, endLine: line };
    };
    const enc = failing(JuniperJunOSSchema, vpn2!, config);
    expect(enc.map((r) => r.loc)).toEqual([at('proposal WEAK'), at('proposal-set standard')]);
    expect(enc.map((r) => r.message)).toEqual([
      'IPsec proposal "WEAK" uses weak encryption (3des-cbc). Use AES-256-CBC or AES-256-GCM.',
      'IPsec policy "OLD" uses "proposal-set standard" (DES/3DES). Use AES-256-CBC or AES-256-GCM.',
    ]);
    const dpd = failing(JuniperJunOSSchema, vpn3!, config);
    expect(dpd.map((r) => r.loc)).toEqual([at('gateway GW-NO-DPD')]);
    expect(dpd[0]?.message).toBe('IKE gateway "GW-NO-DPD" has no dead-peer-detection configured.');
  });

  test('HUAWEI-VTY-002 points at the telnet protocol line', () => {
    const config = `user-interface vty 0 4
 authentication-mode aaa
 protocol inbound telnet
#
`;
    const rule = allHuaweiRules.find((r) => r.id === 'HUAWEI-VTY-002');
    expect(rule).toBeDefined();
    const results = failing(HuaweiVRPSchema, rule!, config);
    expect(results).toHaveLength(1);
    const line = lineOf(config, 'protocol inbound telnet');
    expect(results[0]?.loc).toEqual({ startLine: line, endLine: line });
  });
});
