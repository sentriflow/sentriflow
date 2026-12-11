// packages/rules-default/test/nested-stanzas.test.ts
//
// A rule's selector matches at any depth, so a rule on a top-level stanza
// also runs on stanzas of the same name inside Junos `groups`,
// `logical-systems` and `routing-instances`, and inside a Panorama
// `template`. These tests pin, per rule, which of those it judges.

import { describe, test, expect } from 'bun:test';
import { JuniperJunOSSchema, PaloAltoPANOSSchema, RuleEngine, SchemaAwareParser } from '@sentriflow/core';
import type { IRule, RuleResult } from '@sentriflow/core';
import {
  RootAuthRequired,
  SshServiceRequired,
  SyslogRequired,
  NtpRequired,
  JunosBgpRouterId,
  JunosBgpAsNumber,
  JunosOspfAreaInterfaces,
  JunosPolicyAction,
  JunosFirewallDefaultDeny,
  JunosSnmpNoCommunity,
  JunosInsecureServices,
  JunosIsisAuthentication,
  JunosBfdRecommended,
  JunosBgpAuthentication,
  JunosBgpPrefixLimit,
  JunosBgpPolicies,
  JunosZoneScreens,
  JunosHostInboundAll,
  JunosIkeDpd,
} from '../src/juniper/junos-rules';
import {
  HostnameRequired,
  NtpRequired as PanNtpRequired,
  DnsRequired,
  ManagementAccessRestricted,
  LoginBannerRequired,
  HARecommended,
  LogForwardingRequired,
  PanMgmtServiceCleartext,
} from '../src/paloalto/panos-rules';
import { juniperJsonRules } from '../src/json';
import { failures, lineOf } from './helpers/rule-test';

const jsonRule = (id: string): IRule => {
  const rule = juniperJsonRules.find((r) => r.id === id);
  if (!rule) throw new Error(`${id} is not a Juniper JSON rule`);
  return rule;
};

/** One stanza written in both Junos forms: set lines (without `set`) and a brace block. */
interface Stanza {
  set: string[];
  brace: string;
}

const indent = (text: string): string =>
  text
    .split('\n')
    .map((line) => `    ${line}`)
    .join('\n');

type Form = 'set' | 'brace';
const FORMS: readonly Form[] = ['set', 'brace'];

/** `stanza` under the blocks of `path` (`[]` is the top level), in one form. */
const under = (path: string[], stanza: Stanza, form: Form): string =>
  form === 'set'
    ? stanza.set.map((line) => `set ${[...path, line].join(' ')}`).join('\n')
    : path.reduceRight((inner, name) => `${name} {\n${indent(inner)}\n}`, stanza.brace);

const junosFailures = (rule: IRule, config: string): RuleResult[] => failures(rule, config, JuniperJunOSSchema);

const GROUP = ['groups', 'g1'];
const LOGICAL_SYSTEM = ['logical-systems', 'LS1'];
const ROUTING_INSTANCE = ['routing-instances', 'RED'];
const LS_ROUTING_INSTANCE = [...LOGICAL_SYSTEM, ...ROUTING_INSTANCE];
const TENANT = ['tenants', 'T1'];
const TENANT_ROUTING_INSTANCE = [...TENANT, ...ROUTING_INSTANCE];

// ============================================================================
// Junos: the system stanza
// ============================================================================

const COMPLETE_SYSTEM: Stanza = {
  set: [
    'system host-name r1',
    'system root-authentication encrypted-password "$6$examplehash"',
    'system services ssh',
    'system syslog host 192.0.2.10 any notice',
    'system syslog file messages any notice',
    'system ntp server 192.0.2.20',
    'system login message "Authorised use only"',
  ],
  brace: `system {
    host-name r1;
    root-authentication {
        encrypted-password "$6$examplehash";
    }
    services {
        ssh;
    }
    syslog {
        host 192.0.2.10 {
            any notice;
        }
        file messages {
            any notice;
        }
    }
    ntp {
        server 192.0.2.20;
    }
    login {
        message "Authorised use only";
    }
}`,
};

const BARE_SYSTEM: Stanza = {
  set: ['system host-name r1'],
  brace: `system {
    host-name r1;
}`,
};

const NAME_SERVER_ONLY: Stanza = {
  set: ['system name-server 10.0.0.9'],
  brace: `system {
    name-server {
        10.0.0.9;
    }
}`,
};

const INSTANCE_DHCP: Stanza = {
  set: ['system services dhcp-local-server group CLIENTS interface ge-0/0/1.0'],
  brace: `system {
    services {
        dhcp-local-server {
            group CLIENTS {
                interface ge-0/0/1.0;
            }
        }
    }
}`,
};

const SYSTEM_RULES: ReadonlyArray<readonly [string, IRule]> = [
  ['JUN-SYS-001', RootAuthRequired],
  ['JUN-SYS-002', SshServiceRequired],
  ['JUN-SYS-003', SyslogRequired],
  ['JUN-SYS-004', NtpRequired],
  ['JSON-JUNOS-003', jsonRule('JSON-JUNOS-003')],
  ['JSON-JUNOS-005', jsonRule('JSON-JUNOS-005')],
];

describe('Junos rules on the system stanza judge only the top-level one', () => {
  test('the rc.2 reproduction: a group with a name server and a complete system give no finding', () => {
    const config = ['set groups g1 system name-server 10.0.0.9', under([], COMPLETE_SYSTEM, 'set')].join('\n');
    for (const [, rule] of SYSTEM_RULES) expect(junosFailures(rule, config)).toEqual([]);
  });

  for (const [id, rule] of SYSTEM_RULES) {
    for (const form of FORMS) {
      test(`${id} (${form}): a system stanza in a group, a logical system or a routing instance is not judged`, () => {
        const config = [
          under(GROUP, NAME_SERVER_ONLY, form),
          under(LOGICAL_SYSTEM, NAME_SERVER_ONLY, form),
          under(ROUTING_INSTANCE, INSTANCE_DHCP, form),
          under([], COMPLETE_SYSTEM, form),
        ].join('\n');
        expect(junosFailures(rule, config)).toEqual([]);
      });

      test(`${id} (${form}): a missing setting is reported once, on the top-level stanza`, () => {
        const top = under([], BARE_SYSTEM, form);
        const config = [under(GROUP, NAME_SERVER_ONLY, form), under(LOGICAL_SYSTEM, NAME_SERVER_ONLY, form), top].join('\n');
        const found = junosFailures(rule, config);
        expect(found).toHaveLength(1);
        const topLine = config.split('\n').length - top.split('\n').length;
        expect(found[0]?.loc?.startLine).toBe(topLine);
      });
    }
  }

  test('only an applied group supplies the device system stanza', () => {
    const unused = 'set groups g1 system host-name r1';
    const applied = unused + '\nset apply-groups g1';
    for (const [id, rule] of SYSTEM_RULES) {
      expect(junosFailures(rule, unused)).toEqual([]);
      expect(junosFailures(rule, applied)).toMatchObject([{ ruleId: id, loc: { startLine: 0 } }]);
    }
  });
});

// ============================================================================
// Junos: routing protocols, per instance
// ============================================================================

/** A protocols stanza that every routing protocol rule below reports. */
const PROTOCOLS: Stanza = {
  set: [
    'protocols bgp group TRANSIT type external',
    'protocols bgp group TRANSIT neighbor 192.0.2.1 peer-as 64513',
    'protocols isis interface ge-0/0/0.0 point-to-point',
    'protocols ospf area 0.0.0.0 interface ge-0/0/1.0 metric 10',
    'protocols ospf area 0.0.0.1 area-range 10.1.0.0/16',
  ],
  brace: `protocols {
    bgp {
        group TRANSIT {
            type external;
            neighbor 192.0.2.1 {
                peer-as 64513;
            }
        }
    }
    isis {
        interface ge-0/0/0.0 {
            point-to-point;
        }
    }
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/1.0 {
                metric 10;
            }
        }
        area 0.0.0.1 {
            area-range 10.1.0.0/16;
        }
    }
}`,
};

/** A zone that lists the protocols it accepts: a `protocols` node that is no routing stanza. */
const ZONE_PROTOCOLS: Stanza = {
  set: [
    'security zones security-zone trust host-inbound-traffic protocols bgp',
    'security zones security-zone trust host-inbound-traffic protocols ospf',
    'security zones security-zone trust host-inbound-traffic protocols isis',
  ],
  brace: `security {
    zones {
        security-zone trust {
            host-inbound-traffic {
                protocols {
                    bgp;
                    ospf;
                    isis;
                }
            }
        }
    }
}`,
};

/** Rule, and the number of findings it gives for one PROTOCOLS stanza. */
const PROTOCOL_RULES: ReadonlyArray<readonly [string, IRule, number]> = [
  ['JUN-OSPF-001', JunosOspfAreaInterfaces, 1],
  ['JUN-CTRL-002', JunosIsisAuthentication, 1],
  ['JUN-CTRL-003', JunosBfdRecommended, 1],
  ['JUN-BGP-003', JunosBgpAuthentication, 1],
  ['JUN-BGP-005', JunosBgpPrefixLimit, 1],
  ['JUN-BGP-006', JunosBgpPolicies, 2],
  ['JSON-JUNOS-004', jsonRule('JSON-JUNOS-004'), 1],
];

describe('Junos routing protocol rules judge each instance, not groups', () => {
  for (const [id, rule, count] of PROTOCOL_RULES) {
    for (const form of FORMS) {
      test(`${id} (${form}): the top-level protocols stanza is judged`, () => {
        expect(junosFailures(rule, under([], PROTOCOLS, form))).toHaveLength(count);
      });

      test(`${id} (${form}): a protocols stanza in a group is not judged`, () => {
        expect(junosFailures(rule, under(GROUP, PROTOCOLS, form))).toEqual([]);
      });

      test(`${id} (${form}): a logical system and a routing instance are each judged`, () => {
        expect(junosFailures(rule, under(LOGICAL_SYSTEM, PROTOCOLS, form))).toHaveLength(count);
        expect(junosFailures(rule, under(ROUTING_INSTANCE, PROTOCOLS, form))).toHaveLength(count);
        expect(junosFailures(rule, under(LS_ROUTING_INSTANCE, PROTOCOLS, form))).toHaveLength(count);
      });

      test(`${id} (${form}): an SRX tenant system and its routing instance are each judged`, () => {
        expect(junosFailures(rule, under(TENANT, PROTOCOLS, form))).toHaveLength(count);
        expect(junosFailures(rule, under(TENANT_ROUTING_INSTANCE, PROTOCOLS, form))).toHaveLength(count);
      });

      test(`${id} (${form}): group, logical system and top level together report the two instances`, () => {
        const config = [under(GROUP, PROTOCOLS, form), under(LOGICAL_SYSTEM, PROTOCOLS, form), under([], PROTOCOLS, form)].join('\n');
        const found = junosFailures(rule, config);
        expect(found).toHaveLength(2 * count);
        const groupLines = under(GROUP, PROTOCOLS, form).split('\n').length;
        for (const finding of found) expect(finding.loc?.startLine).toBeGreaterThanOrEqual(groupLines);
      });

      test(`${id} (${form}): the protocols a security zone accepts are not a routing stanza`, () => {
        expect(junosFailures(rule, under([], ZONE_PROTOCOLS, form))).toEqual([]);
      });
    }
  }
});

// ============================================================================
// Junos: other stanzas that a group holds only part of
// ============================================================================

const IBGP: Stanza = {
  set: ['protocols bgp group INTERNAL type internal'],
  brace: `protocols {
    bgp {
        group INTERNAL {
            type internal;
        }
    }
}`,
};

const ROUTING_OPTIONS: Stanza = {
  set: ['routing-options static route 0.0.0.0/0 next-hop 192.0.2.1'],
  brace: `routing-options {
    static {
        route 0.0.0.0/0 next-hop 192.0.2.1;
    }
}`,
};

const FIREWALL: Stanza = {
  set: ['firewall family inet filter EDGE term ALLOW then accept'],
  brace: `firewall {
    family inet {
        filter EDGE {
            term ALLOW {
                then accept;
            }
        }
    }
}`,
};

const POLICY: Stanza = {
  set: ['policy-options policy-statement EXPORT term T1 from protocol bgp'],
  brace: `policy-options {
    policy-statement EXPORT {
        term T1 {
            from protocol bgp;
        }
    }
}`,
};

const UNTRUST_ZONE: Stanza = {
  set: ['security zones security-zone untrust interfaces ge-0/0/0.0'],
  brace: `security {
    zones {
        security-zone untrust {
            interfaces {
                ge-0/0/0.0;
            }
        }
    }
}`,
};

const IKE_GATEWAY: Stanza = {
  set: ['security ike gateway GW1 address 192.0.2.1'],
  brace: `security {
    ike {
        gateway GW1 {
            address 192.0.2.1;
        }
    }
}`,
};

/** Rule, a stanza it reports once, and configuration the finding depends on elsewhere. */
const PARTIAL_IN_GROUP: ReadonlyArray<readonly [string, IRule, Stanza, Stanza | undefined]> = [
  ['JUN-BGP-001', JunosBgpRouterId, ROUTING_OPTIONS, undefined],
  ['JUN-BGP-002', JunosBgpAsNumber, ROUTING_OPTIONS, IBGP],
  ['JUN-FW-001', JunosFirewallDefaultDeny, FIREWALL, undefined],
  ['JUN-POL-001', JunosPolicyAction, POLICY, undefined],
  ['JUN-ZONE-003', JunosZoneScreens, UNTRUST_ZONE, undefined],
  ['JUN-VPN-003', JunosIkeDpd, IKE_GATEWAY, undefined],
];

describe('Junos rules that report a missing statement do not judge group content', () => {
  for (const [id, rule, stanza, needs] of PARTIAL_IN_GROUP) {
    for (const form of FORMS) {
      const rest = needs ? [under([], needs, form)] : [];

      test(`${id} (${form}): the top-level stanza is judged`, () => {
        expect(junosFailures(rule, [under([], stanza, form), ...rest].join('\n'))).toHaveLength(1);
      });

      test(`${id} (${form}): the same stanza in a group is not judged`, () => {
        expect(junosFailures(rule, [under(GROUP, stanza, form), ...rest].join('\n'))).toEqual([]);
      });

      test(`${id} (${form}): a logical system's own stanza is judged`, () => {
        // What the stanza depends on sits in the same logical system: JUN-BGP-002
        // judges a stanza only where BGP runs in that instance.
        const both: Stanza = needs ? { set: [...stanza.set, ...needs.set], brace: `${stanza.brace}\n${needs.brace}` } : stanza;
        const config = under(LOGICAL_SYSTEM, both, form);
        const found = junosFailures(rule, config);
        expect(found).toHaveLength(1);
        expect(found[0]?.loc?.startLine).toBeLessThan(under(LOGICAL_SYSTEM, stanza, form).split('\n').length);
      });
    }
  }
});

// ============================================================================
// Junos: a statement that is written is reported wherever it is written
// ============================================================================

const PUBLIC_COMMUNITY: Stanza = {
  set: ['snmp community public authorization read-only'],
  brace: `snmp {
    community public {
        authorization read-only;
    }
}`,
};

const TELNET: Stanza = {
  set: ['system services telnet'],
  brace: `system {
    services {
        telnet;
    }
}`,
};

const FTP: Stanza = {
  set: ['system services ftp'],
  brace: `system {
    services {
        ftp;
    }
}`,
};

const HOST_INBOUND_ALL: Stanza = {
  set: ['security zones security-zone trust host-inbound-traffic system-services all'],
  brace: `security {
    zones {
        security-zone trust {
            host-inbound-traffic {
                system-services {
                    all;
                }
            }
        }
    }
}`,
};

const WRITTEN_STATEMENTS: ReadonlyArray<readonly [string, IRule, Stanza]> = [
  ['JUN-SNMP-001', JunosSnmpNoCommunity, PUBLIC_COMMUNITY],
  ['JUN-MGMT-002', JunosInsecureServices, FTP],
  ['JSON-JUNOS-002', jsonRule('JSON-JUNOS-002'), TELNET],
  ['JUN-ZONE-004', JunosHostInboundAll, HOST_INBOUND_ALL],
];

describe('Junos rules that report a written statement still judge group content', () => {
  for (const [id, rule, stanza] of WRITTEN_STATEMENTS) {
    for (const form of FORMS) {
      test(`${id} (${form}): the statement is reported in a group and at the top level`, () => {
        expect(junosFailures(rule, under(GROUP, stanza, form))).toHaveLength(1);
        expect(junosFailures(rule, under([], stanza, form))).toHaveLength(1);
      });
    }
  }

  for (const form of FORMS) {
    test(`JUN-SNMP-001 (${form}): a default community under a logical system is reported`, () => {
      expect(junosFailures(JunosSnmpNoCommunity, under(LOGICAL_SYSTEM, PUBLIC_COMMUNITY, form))).toHaveLength(1);
    });
  }
});

// ============================================================================
// PAN-OS: Panorama templates
// ============================================================================

const panFailures = (rule: IRule, config: string): RuleResult[] => failures(rule, config, PaloAltoPANOSSchema);

/** A firewall's own configuration that passes every rule below. */
const COMPLETE_FIREWALL_SET = [
  'set deviceconfig system hostname fw1',
  'set deviceconfig system ntp-servers primary-ntp-server ntp-server-address 192.0.2.20',
  'set deviceconfig system dns-setting servers primary 192.0.2.53',
  'set deviceconfig system permitted-ip 192.0.2.0/24',
  'set deviceconfig system login-banner "Authorised use only"',
  'set deviceconfig high-availability enabled yes',
  'set deviceconfig high-availability group peer-ip 192.0.2.2',
  'set shared log-settings system match-list all send-syslog siem',
].join('\n');

const COMPLETE_FIREWALL_BRACE = `deviceconfig {
    system {
        hostname fw1;
        ntp-servers {
            primary-ntp-server {
                ntp-server-address 192.0.2.20;
            }
        }
        dns-setting {
            servers {
                primary 192.0.2.53;
            }
        }
        permitted-ip {
            192.0.2.0/24;
        }
        login-banner "Authorised use only";
    }
    high-availability {
        enabled yes;
        group {
            peer-ip 192.0.2.2;
        }
    }
}
shared {
    log-settings {
        system {
            match-list {
                all {
                    send-syslog siem;
                }
            }
        }
    }
}`;

/** A firewall's own configuration that fails every rule below. */
const BARE_FIREWALL_SET = ['set deviceconfig system timezone UTC', 'set shared log-settings config match-list all filter "All Logs"'].join('\n');

const BARE_FIREWALL_BRACE = `deviceconfig {
    system {
        timezone UTC;
    }
}
shared {
    log-settings {
        config {
            match-list {
                all {
                    filter "All Logs";
                }
            }
        }
    }
}`;

/** The same bare configuration as a running-config.xml of a firewall. */
const BARE_FIREWALL_XML = `<?xml version="1.0"?>
<config version="11.1.0" urldb="paloaltonetworks">
  <shared>
    <log-settings>
      <config>
        <match-list>
          <entry name="all">
            <filter>All Logs</filter>
          </entry>
        </match-list>
      </config>
    </log-settings>
  </shared>
  <devices>
    <entry name="localhost.localdomain">
      <deviceconfig>
        <system>
          <timezone>UTC</timezone>
        </system>
      </deviceconfig>
    </entry>
  </devices>
</config>`;

/** The brace display of a firewall, with the device's stanzas under `config devices <name>`. */
const BARE_FIREWALL_CONFIG_BRACE = `config {
    devices {
        localhost.localdomain {
            deviceconfig {
                system {
                    timezone UTC;
                }
            }
        }
    }
    shared {
        log-settings {
            config {
                match-list {
                    all {
                        filter "All Logs";
                    }
                }
            }
        }
    }
}`;

/** A template that pushes one system setting and a log setting that forwards nothing. */
const TEMPLATE_SET = [
  'set template T1 config deviceconfig system timezone UTC',
  'set template T1 config shared log-settings config match-list all filter "All Logs"',
].join('\n');

const TEMPLATE_BRACE = `template {
    T1 {
        config {
            devices {
                localhost.localdomain {
                    deviceconfig {
                        system {
                            timezone UTC;
                        }
                    }
                }
            }
            shared {
                log-settings {
                    config {
                        match-list {
                            all {
                                filter "All Logs";
                            }
                        }
                    }
                }
            }
        }
    }
}`;

const TEMPLATE_STACK_BRACE = TEMPLATE_BRACE.replace('template {', 'template-stack {');

/** A Panorama running-config.xml: its own complete settings, and the template. */
const PANORAMA_XML = `<?xml version="1.0"?>
<config version="11.1.0" urldb="paloaltonetworks">
  <shared>
    <log-settings>
      <system>
        <match-list>
          <entry name="all">
            <send-syslog>
              <member>siem</member>
            </send-syslog>
          </entry>
        </match-list>
      </system>
    </log-settings>
  </shared>
  <devices>
    <entry name="localhost.localdomain">
      <deviceconfig>
        <system>
          <hostname>panorama1</hostname>
          <ntp-servers>
            <primary-ntp-server>
              <ntp-server-address>192.0.2.20</ntp-server-address>
            </primary-ntp-server>
          </ntp-servers>
          <dns-setting>
            <servers>
              <primary>192.0.2.53</primary>
            </servers>
          </dns-setting>
          <permitted-ip>
            <entry name="192.0.2.0/24"/>
          </permitted-ip>
          <login-banner>Authorised use only</login-banner>
        </system>
        <high-availability>
          <enabled>yes</enabled>
          <peer>
            <ip-address>192.0.2.2</ip-address>
          </peer>
        </high-availability>
      </deviceconfig>
      <template>
        <entry name="T1">
          <config>
            <shared>
              <log-settings>
                <config>
                  <match-list>
                    <entry name="all">
                      <filter>All Logs</filter>
                    </entry>
                  </match-list>
                </config>
              </log-settings>
            </shared>
            <devices>
              <entry name="localhost.localdomain">
                <deviceconfig>
                  <system>
                    <timezone>UTC</timezone>
                  </system>
                </deviceconfig>
              </entry>
            </devices>
          </config>
        </entry>
      </template>
    </entry>
  </devices>
</config>`;

const TEMPLATE_RULES: ReadonlyArray<readonly [string, IRule]> = [
  ['PAN-SYS-001', HostnameRequired],
  ['PAN-SYS-002', PanNtpRequired],
  ['PAN-SYS-003', DnsRequired],
  ['PAN-SYS-004', ManagementAccessRestricted],
  ['PAN-SYS-005', LoginBannerRequired],
  ['PAN-HA-001', HARecommended],
  ['PAN-LOG-001', LogForwardingRequired],
];

describe('PAN-OS rules on device settings do not judge a Panorama template', () => {
  test('the rc.2 reproduction: a template that sets a timezone gives no finding', () => {
    const config = ['set template T1 config deviceconfig system timezone UTC', COMPLETE_FIREWALL_SET].join('\n');
    for (const [, rule] of TEMPLATE_RULES) expect(panFailures(rule, config)).toEqual([]);
  });

  for (const [id, rule] of TEMPLATE_RULES) {
    test(`${id}: a firewall configuration without a template is still reported, in set, brace and XML form`, () => {
      for (const config of [BARE_FIREWALL_SET, BARE_FIREWALL_BRACE, BARE_FIREWALL_CONFIG_BRACE, BARE_FIREWALL_XML]) {
        expect(panFailures(rule, config)).toHaveLength(1);
      }
    });

    test(`${id}: a template is not judged, in set and brace form, nor a template stack`, () => {
      for (const config of [TEMPLATE_SET, TEMPLATE_BRACE, TEMPLATE_STACK_BRACE]) {
        expect(panFailures(rule, config)).toEqual([]);
      }
    });

    test(`${id}: a template beside complete device settings gives no finding`, () => {
      expect(panFailures(rule, [TEMPLATE_SET, COMPLETE_FIREWALL_SET].join('\n'))).toEqual([]);
      expect(panFailures(rule, [TEMPLATE_BRACE, COMPLETE_FIREWALL_BRACE].join('\n'))).toEqual([]);
      expect(panFailures(rule, PANORAMA_XML)).toEqual([]);
    });

    test(`${id}: a missing device setting is reported once, on the device's own stanza, not on the template`, () => {
      const config = [TEMPLATE_BRACE, BARE_FIREWALL_BRACE].join('\n');
      const found = panFailures(rule, config);
      expect(found).toHaveLength(1);
      expect(found[0]?.loc?.startLine).toBeGreaterThanOrEqual(TEMPLATE_BRACE.split('\n').length);
    });
  }

  test('PAN-HA-001: Panorama HA has no group; its peer HA IP address is what makes the pair', () => {
    const passes = new RuleEngine()
      .run(new SchemaAwareParser({ vendor: PaloAltoPANOSSchema }).parse(PANORAMA_XML), [HARecommended])
      .filter((r) => r.ruleId === 'PAN-HA-001');
    expect(passes.filter((r) => !r.passed)).toEqual([]);
    expect(passes.map((r) => r.message)).toContain('High Availability is enabled and a peer is configured.');
    const withoutPeer = PANORAMA_XML.replace('          <peer>\n            <ip-address>192.0.2.2</ip-address>\n          </peer>\n', '');
    expect(withoutPeer).not.toBe(PANORAMA_XML);
    expect(panFailures(HARecommended, withoutPeer)).toHaveLength(1);
  });

  test('PAN-MGMT-004: a statement a template writes is still reported', () => {
    const config = 'set template T1 config deviceconfig system service disable-telnet no';
    const found = panFailures(PanMgmtServiceCleartext, config);
    expect(found).toHaveLength(1);
    expect(found[0]?.loc?.startLine).toBe(lineOf(config, 'disable-telnet'));
  });
});
