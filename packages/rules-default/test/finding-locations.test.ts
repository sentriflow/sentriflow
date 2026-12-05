// Findings about a present-but-wrong child must point at that child's line;
// findings about a missing child point at the parent's header line only.

import { describe, test, expect } from 'bun:test';
import {
  JuniperJunOSSchema,
  PaloAltoPANOSSchema,
  HuaweiVRPSchema,
  RuleEngine,
  SchemaAwareParser,
  VyOSSchema,
} from '@sentriflow/core';
import type { IRule, VendorSchema } from '@sentriflow/core';
import { SecurityRuleLogging, ZoneProtectionRequired, HostnameRequired } from '../src/paloalto/panos-rules';
import { allJuniperRules } from '../src/juniper/junos-rules';
import { allHuaweiRules } from '../src/huawei/vrp-rules';
import {
  VyosHostnameRequired,
  VyosNtpRequired,
  VyosSyslogRequired,
  VyosNameServersRequired,
  VyosNoPlaintextPassword,
  VyosSshRequired,
  VyosSshKeyAuth,
  VyosSshNonDefaultPort,
  VyosFirewallStateful,
  VyosBgpRouterId,
  VyosOspfAreaInterfaces,
} from '../src/vyos/vyos-rules';
import { failures, fixture } from './helpers/rule-test';

const failing = (vendor: VendorSchema, rule: IRule, config: string) =>
  new RuleEngine()
    .run(new SchemaAwareParser({ vendor }).parse(config), [rule])
    .filter((r) => !r.passed);

const lineOf = (config: string, needle: string): number =>
  config.split('\n').findIndex((l) => l.includes(needle));

describe('precise finding locations', () => {
  test('PAN-SEC-001 reports each rule with log-end disabled at its own line', () => {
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
      'IPsec proposal "WEAK" uses 3des-cbc (3DES). Use AES (CBC or GCM).',
      'IPsec policy "OLD" uses "proposal-set standard", which by name includes a 3DES proposal (g2-esp-3des-sha) beside an AES-128 one (g2-esp-aes128-sha). Use AES (CBC or GCM).',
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

describe('VyOS findings point at the offending statement', () => {
  // [rule, needle in the set file, needle in the brace file]
  const cases: [IRule, string, string][] = [
    [VyosNtpRequired, 'set system ntp', '    ntp {'],
    [VyosNoPlaintextPassword, 'plaintext-password', 'plaintext-password'],
    [VyosSshKeyAuth, 'set service ssh port', '    ssh {'],
    [VyosSshNonDefaultPort, 'set service ssh port', '        port 22'],
    [VyosBgpRouterId, 'set protocols bgp system-as', '    bgp {'],
  ];

  for (const [path, column] of [
    ['vyos/anchors-set.conf', 1],
    ['vyos/anchors.conf', 2],
  ] as const) {
    test(`${path}: each finding is on its own statement`, () => {
      const config = fixture(path);
      for (const c of cases) {
        const [rule] = c;
        const line = lineOf(config, c[column]);
        expect(line).toBeGreaterThanOrEqual(0);
        const results = failures(rule, config, VyOSSchema);
        expect(results.map((r) => [r.ruleId, r.loc])).toEqual([[rule.id, { startLine: line, endLine: line }]]);
      }
    });

    test(`${path}: VYOS-SEC-001 masks the password in its nodeId`, () => {
      const [result] = failures(VyosNoPlaintextPassword, fixture(path), VyOSSchema);
      expect(result?.nodeId).toContain('****');
      expect(result?.nodeId).not.toContain('S3cret');
    });
  }

  test('anchored nodeIds are the same in set and brace form', () => {
    const nodeIds = (path: string) =>
      cases.map(([rule]) => failures(rule, fixture(path), VyOSSchema).map((r) => r.nodeId));
    expect(nodeIds('vyos/anchors-set.conf')).toEqual(nodeIds('vyos/anchors.conf'));
    expect(nodeIds('vyos/anchors.conf')).toEqual([['ntp'], ['plaintext-password ****'], ['ssh'], ['port 22'], ['bgp']]);
  });

  test('VYOS-FW-003 marks its finding absent', () => {
    const results = failures(VyosFirewallStateful, fixture('vyos/anchors-set.conf'), VyOSSchema);
    expect(results).toHaveLength(1);
    expect(results[0]?.absent).toBe(true);
  });

  test('missing system settings and a missing SSH service are absent', () => {
    for (const rule of [VyosHostnameRequired, VyosNtpRequired, VyosSyslogRequired, VyosNameServersRequired]) {
      const results = failures(rule, 'set system time-zone UTC', VyOSSchema);
      expect(results.map((r) => [r.ruleId, r.absent])).toEqual([[rule.id, true]]);
    }
    const ssh = failures(VyosSshRequired, 'set service dns forwarding listen-address 10.0.0.1', VyOSSchema);
    expect(ssh.map((r) => [r.ruleId, r.absent])).toEqual([['VYOS-SVC-001', true]]);
  });

  test('VYOS-OSPF-001 points at the ospf stanza', () => {
    const config = 'set protocols static route 0.0.0.0/0 next-hop 192.0.2.1\nset protocols ospf parameters router-id 192.0.2.1';
    const results = failures(VyosOspfAreaInterfaces, config, VyOSSchema);
    expect(results.map((r) => r.loc?.startLine)).toEqual([1]);
  });

  test('VYOS-SVC-003 points at the ssh stanza when no port is set', () => {
    // Only SVC-003's line is asserted: as ssh's only statement,
    // disable-password-authentication collapses into the ssh node, so
    // VYOS-SVC-002 also fails here (a known set-form false positive).
    const config = 'set service dns forwarding listen-address 10.0.0.1\nset service ssh disable-password-authentication';
    const results = failures(VyosSshNonDefaultPort, config, VyOSSchema);
    expect(results.map((r) => r.loc?.startLine)).toEqual([1]);
  });
});
