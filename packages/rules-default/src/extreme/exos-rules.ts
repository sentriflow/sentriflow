// packages/rules-default/src/extreme/exos-rules.ts
// Extreme Networks ExtremeXOS (EXOS) specific rules

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context, Tag, Word } from '@sentriflow/core';
import { defineFact, documentOf, lexLine, locOf } from '@sentriflow/core';
import { isExosLag, getExosLagMasterPort } from '@sentriflow/core/helpers/extreme';

// ============================================================================
// Whole-configuration checks
// ============================================================================
//
// An EXOS configuration is a flat list of commands, and most EXOS rules judge
// the configuration as a whole: a global setting (`enable dos-protect`,
// `disable telnet`), or settings that refer to each other by name (a BGP
// neighbor and its peer group, an EAPS domain and its control VLAN). Such a
// rule has no selector, reads every command once per configuration, and
// reports from its first command: one result per offender at the offender's
// own line, or, for a setting that is absent, one result marked `absent` at a
// sensible anchor. An absent setting is judged by the ExtremeXOS/Switch Engine
// default recorded in docs/vendor-defaults.md; where the configuration file
// cannot show the setting, the absent case is an info hint.

const EXOS_TAGS = (...labels: string[]): Tag[] => labels.map((label) => ({ type: 'general', label }));

type Level = RuleResult['level'];

interface ExosLine {
  node: ConfigNode;
  /** Command text, trimmed. */
  text: string;
}

interface ExosIndex {
  lines: ExosLine[];
  /** First command of the configuration: the rules below report from it. */
  anchor: ConfigNode | undefined;
}

const exosIndexFact = defineFact('extreme-exos/index', (doc): ExosIndex => {
  const lines: ExosLine[] = doc.statements().map((node) => ({ node, text: node.id.trim() }));
  return { lines, anchor: lines[0]?.node };
});

const exosIndexOf = (context: Context | undefined): ExosIndex | undefined => documentOf(context)?.memo(exosIndexFact);

const passAt = (ruleId: string, node: ConfigNode, message: string): RuleResult => ({
  passed: true,
  message,
  ruleId,
  nodeId: node.id,
  level: 'info',
  loc: locOf(node),
});

const failAt = (ruleId: string, at: ConfigNode, level: Level, message: string, absent = false): RuleResult => ({
  passed: false,
  message,
  ruleId,
  nodeId: at.id,
  level,
  loc: locOf(at),
  ...(absent ? { absent: true } : {}),
});

/**
 * Check of a rule that judges the whole configuration. The rule has
 * `scope: 'config'`, so the engine calls it once, at the first command; the
 * check also judges only there, so a direct call on another node answers
 * nothing.
 */
const judgedOnce = (judge: (index: ExosIndex, anchor: ConfigNode) => RuleResult[]) =>
  (node: ConfigNode, context: Context): RuleCheckResult => {
    const index = exosIndexOf(context);
    if (!index || index.anchor !== node) return [];
    return judge(index, node);
  };

const matching = (index: ExosIndex, pattern: RegExp): ExosLine[] => index.lines.filter((l) => pattern.test(l.text));

const lastMatching = (index: ExosIndex, pattern: RegExp): ExosLine | undefined => {
  const all = matching(index, pattern);
  return all[all.length - 1];
};

/** EXOS object names may be quoted; compare them unquoted and lower-cased. */
const exosName = (raw: string): string => raw.replace(/^["']|["']$/g, '').toLowerCase();

/** `configure [vlan] <name> add ports <ports> [untagged]`: untagged member ports outside the Default VLAN. */
const VLAN_ADD_PORTS = /^configure\s+(?:vlan\s+)?(\S+)\s+add\s+ports\s+\S+(.*)$/i;

const accessPortLines = (index: ExosIndex): ExosLine[] =>
  index.lines.filter((l) => {
    const m = l.text.match(VLAN_ADD_PORTS);
    if (!m?.[1]) return false;
    return exosName(m[1]) !== 'default' && !/\btagged\b/i.test(m[2] ?? '');
  });

/**
 * Rules for access-port protections apply when untagged ports are assigned
 * to a VLAN other than Default (ports in Default are the factory state).
 */
const firstAccessPort = (index: ExosIndex): ConfigNode | undefined => accessPortLines(index)[0]?.node;

// ============================================================================
// System Configuration Rules
// ============================================================================

/**
 * EXOS-SYS-001: SNMP sysname must be configured
 *
 * The sysName defaults to the model name of the device.
 */
export const ExosSysnameRequired: IRule = {
  id: 'EXOS-SYS-001',
  vendor: 'extreme-exos',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure sysname using: configure snmp sysname "<name>"',
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-SYS-001';
    const sysname = lastMatching(index, /^configure\s+snmp\s+sysname\s+\S/i);
    if (!sysname) {
      return [
        failAt(
          id,
          anchor,
          'warning',
          'SNMP sysname is not configured; it defaults to the model name of the device. Device identification is important.',
          true
        ),
      ];
    }
    const name = sysname.text.match(/sysname\s+["']?([^"'\s]+)["']?/i)?.[1] ?? 'configured';
    return [passAt(id, sysname.node, `SNMP sysname is configured: ${name}`)];
  }),
};

/** `configure sntp-client [primary | secondary] <host>` (older releases wrote `... server <host>`). */
const SNTP_SERVER = /^configure\s+sntp-client\s+(?:primary|secondary)\s+(?:server\s+)?\S+/i;
/** `configure ntp server add <host>`. */
const NTP_SERVER = /^configure\s+ntp\s+server\s+add\s+\S+/i;

/**
 * EXOS-SYS-002: SNTP must be configured for time synchronization
 *
 * An SNTP server (`configure sntp-client primary <host>`) or an NTP server
 * (`configure ntp server add <host>`) gives the switch a time source; none is
 * configured by default.
 */
export const ExosSntpRequired: IRule = {
  id: 'EXOS-SYS-002',
  vendor: 'extreme-exos',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure SNTP using: configure sntp-client primary <ip> vr VR-Mgmt (or NTP: configure ntp server add <ip> vr VR-Mgmt)',
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-SYS-002';
    const server = matching(index, SNTP_SERVER)[0] ?? matching(index, NTP_SERVER)[0];
    if (!server) {
      return [failAt(id, anchor, 'warning', 'No SNTP or NTP server is configured. Time synchronization is critical for logging.', true)];
    }
    return [passAt(id, server.node, 'A time server is configured.')];
  }),
};

/**
 * EXOS-SYS-003: SNTP client should be enabled
 *
 * Configured servers are queried only once the client runs: `enable
 * sntp-client` for SNTP, `enable ntp` for NTP (disabled by default). The rule
 * judges configurations that configure SNTP or NTP; EXOS-SYS-002 reports a
 * configuration with no time source.
 */
export const ExosSntpEnabled: IRule = {
  id: 'EXOS-SYS-003',
  vendor: 'extreme-exos',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable SNTP client: enable sntp-client (for NTP servers: enable ntp)',
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-SYS-003';
    const sntpServer = matching(index, SNTP_SERVER)[0];
    const ntpServer = matching(index, NTP_SERVER)[0];
    const sntp = lastMatching(index, /^(?:enable|disable)\s+sntp-client\s*$/i);
    const ntp = lastMatching(index, /^(?:enable|disable)\s+ntp\s*$/i);

    const on = [sntp, ntp].find((l) => l !== undefined && /^enable/i.test(l.text));
    if (on) return [passAt(id, on.node, 'A time synchronization client is enabled.')];
    if (!sntpServer && !ntpServer && !sntp && !ntp) {
      return [passAt(id, anchor, 'SNTP and NTP are not configured (a missing time source is reported by EXOS-SYS-002).')];
    }

    const results: RuleResult[] = [];
    if (sntp) {
      results.push(failAt(id, sntp.node, 'warning', 'The SNTP client is disabled; the switch clock is not synchronized.'));
    } else if (sntpServer) {
      results.push(
        failAt(id, sntpServer.node, 'warning', 'SNTP servers are configured, but the SNTP client is not enabled: enable sntp-client.', true)
      );
    }
    if (ntp) {
      results.push(failAt(id, ntp.node, 'warning', 'NTP is disabled; the switch clock is not synchronized.'));
    } else if (ntpServer) {
      results.push(
        failAt(id, ntpServer.node, 'warning', 'NTP servers are configured, but NTP is not enabled (disabled by default): enable ntp.', true)
      );
    }
    return results;
  }),
};

/**
 * EXOS-SYS-004: Syslog should be configured for centralized logging
 *
 * `configure syslog add` adds a remote server; messages are sent to it only
 * after `enable syslog` (remote logging is disabled by default).
 */
export const ExosSyslogRequired: IRule = {
  id: 'EXOS-SYS-004',
  vendor: 'extreme-exos',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure syslog: configure syslog add <ip>:<port> vr VR-Mgmt local0, then enable syslog',
    security: {
      cwe: ['CWE-778'],
    },
    tags: [
      { type: 'general', label: 'logging' },
      { type: 'general', label: 'monitoring' },
    ],
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-SYS-004';
    const server = matching(index, /^configure\s+syslog\s+add\s+\S+/i)[0];
    if (!server) {
      return [failAt(id, anchor, 'warning', 'Remote syslog is not configured. Centralized logging is recommended.', true)];
    }
    const state = lastMatching(index, /^(?:enable|disable)\s+syslog\s*$/i);
    if (!state) {
      return [
        failAt(
          id,
          server.node,
          'warning',
          'A remote syslog server is configured, but remote logging is disabled by default: enable syslog.',
          true
        ),
      ];
    }
    if (/^disable/i.test(state.text)) {
      return [failAt(id, state.node, 'warning', 'Remote syslog is disabled; messages are not sent to the configured servers.')];
    }
    return [passAt(id, server.node, 'Remote syslog is configured and enabled.')];
  }),
};

// ============================================================================
// Security Rules
// ============================================================================

/**
 * EXOS-SEC-001: SSH2 should be enabled
 *
 * The SSH2 server is disabled by default.
 */
export const ExosSsh2Enabled: IRule = {
  id: 'EXOS-SEC-001',
  vendor: 'extreme-exos',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable SSH2: enable ssh2',
    security: {
      cwe: ['CWE-319'],
    },
    tags: [
      { type: 'general', label: 'encryption' },
      { type: 'general', label: 'management-plane' },
    ],
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-SEC-001';
    const last = lastMatching(index, /^(?:enable|disable)\s+ssh2(?:\s|$)/i);
    if (!last) {
      return [failAt(id, anchor, 'warning', 'SSH2 is not enabled (disabled by default). Secure management access is recommended.', true)];
    }
    if (/^disable/i.test(last.text)) {
      return [failAt(id, last.node, 'warning', 'SSH2 is disabled. Secure management access is recommended.')];
    }
    return [passAt(id, last.node, 'SSH2 is enabled for secure management.')];
  }),
};

/**
 * EXOS-SEC-002: Telnet should be disabled
 *
 * The Telnet server is enabled by default, so a configuration without
 * `disable telnet` accepts Telnet. The last statement wins.
 */
export const ExosTelnetDisabled: IRule = {
  id: 'EXOS-SEC-002',
  vendor: 'extreme-exos',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable telnet: disable telnet',
    security: {
      cwe: ['CWE-319'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: [
      { type: 'general', label: 'cleartext-transmission' },
      { type: 'general', label: 'management-plane' },
    ],
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-SEC-002';
    const last = lastMatching(index, /^(?:enable|disable)\s+telnet\s*$/i);
    if (!last) {
      return [failAt(id, anchor, 'warning', 'Telnet is not disabled (enabled by default). Use SSH2 for secure management.', true)];
    }
    if (/^enable/i.test(last.text)) {
      return [failAt(id, last.node, 'warning', 'Telnet is enabled. Use SSH2 for secure management.')];
    }
    return [passAt(id, last.node, 'Telnet is disabled.')];
  }),
};

/** RADIUS servers for switch management: `configure radius [mgmt-access] [primary | secondary | <index>] server ...`. */
const RADIUS_MGMT_SERVER = /^configure\s+radius\s+(?:mgmt-access\s+)?(?:primary|secondary|\d+)\s+server\s+\S+/i;
const TACACS_SERVER = /^configure\s+tacacs\s+(?:primary|secondary)\s+server\s+\S+/i;

/**
 * EXOS-SEC-003: RADIUS or TACACS should be configured for AAA
 *
 * Management logins use RADIUS once a server is configured and `enable radius`
 * (or `enable radius mgmt-access`) is set, or TACACS+ with `enable tacacs`;
 * both clients are disabled by default. `enable radius netlogin` covers
 * network login only.
 */
export const ExosAaaRequired: IRule = {
  id: 'EXOS-SEC-003',
  vendor: 'extreme-exos',
  category: 'Authentication',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure RADIUS: configure radius mgmt-access primary server <ip> client-ip <ip> vr VR-Mgmt and enable radius mgmt-access, OR configure tacacs primary server <ip> client-ip <ip> vr VR-Mgmt and enable tacacs',
    security: {
      cwe: ['CWE-287'],
    },
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-SEC-003';
    const radius = matching(index, RADIUS_MGMT_SERVER);
    const tacacs = matching(index, TACACS_SERVER);
    const radiusState = lastMatching(index, /^(?:enable|disable)\s+radius(?:\s+mgmt-access)?\s*$/i);
    const tacacsState = lastMatching(index, /^(?:enable|disable)\s+tacacs\s*$/i);
    const isOn = (l: ExosLine | undefined): boolean => l !== undefined && /^enable/i.test(l.text);

    if (radius[0] && isOn(radiusState)) return [passAt(id, radius[0].node, 'AAA (RADIUS) is configured for management access.')];
    if (tacacs[0] && isOn(tacacsState)) return [passAt(id, tacacs[0].node, 'AAA (TACACS+) is configured for management access.')];

    const off = (radius[0] ? radiusState : undefined) ?? (tacacs[0] ? tacacsState : undefined);
    if (off) {
      return [failAt(id, off.node, 'info', 'AAA (RADIUS/TACACS+) servers are configured, but management authentication is disabled.')];
    }
    const server = matching(index, new RegExp(`${RADIUS_MGMT_SERVER.source}|${TACACS_SERVER.source}`, 'i'))[0];
    if (server) {
      return [
        failAt(
          id,
          server.node,
          'info',
          'An AAA (RADIUS/TACACS+) server is configured, but the client is not enabled (disabled by default): enable radius mgmt-access or enable tacacs.',
          true
        ),
      ];
    }
    return [
      failAt(id, anchor, 'info', 'AAA (RADIUS/TACACS) is not configured for management access. Centralized authentication is recommended.', true),
    ];
  }),
};

// ============================================================================
// VLAN Rules
// ============================================================================

const vlanCreateWords = (node: ConfigNode): readonly Word[] =>
  node.words?.length ? node.words : lexLine(node.id).words;

/** An unquoted VID or comma-separated list of VIDs and ranges can stand in for a VLAN name. */
const isVlanIdList = (word: Word | undefined): boolean =>
  word !== undefined && !word.quoted && /^\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*$/.test(word.text);

/**
 * EXOS-VLAN-001: VLANs should have meaningful names
 */
export const ExosVlanNaming: IRule = {
  id: 'EXOS-VLAN-001',
  selector: 'create vlan',
  vendor: 'extreme-exos',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Use descriptive VLAN names: create vlan "<meaningful-name>" tag <id>',
  },
  check: (node: ConfigNode): RuleResult => {
    const id = 'EXOS-VLAN-001';
    const name = vlanCreateWords(node)[2];
    if (isVlanIdList(name)) return passAt(id, node, 'VLANs are created by ID.');
    if (!name?.text) return failAt(id, node, 'info', 'VLAN name not found in command.');

    const genericNames = ['vlan', 'default', 'temp', 'test', 'new'];
    if (genericNames.includes(name.text.toLowerCase()) || /^vlan\d+$/i.test(name.text)) {
      return failAt(id, node, 'info', `VLAN has generic name: "${name.text}". Use a descriptive name.`);
    }
    return passAt(id, node, `VLAN has descriptive name: "${name.text}"`);
  },
};

/** Read keyword/value pairs after the name so a description cannot supply a tag. */
const inlineVlanTag = (words: readonly Word[]): number | undefined => {
  for (let i = 3; i + 1 < words.length; i += 2) {
    const keyword = words[i];
    const value = words[i + 1];
    if (keyword?.quoted || keyword?.text.toLowerCase() !== 'tag') continue;
    if (value && !value.quoted && /^\d+$/.test(value.text)) return Number(value.text);
  }
  return undefined;
};

/** `configure [vlan] <name> tag <id>`: a tag set after `create vlan <name>`. */
const configuredVlanTag = (index: ExosIndex | undefined, name: string): number | undefined => {
  for (const line of index?.lines ?? []) {
    const match = /^configure\s+(?:vlan\s+)?(\S+)\s+tag\s+(\d+)(?=\s|$)/i.exec(line.text);
    if (match?.[1] && match[2] && exosName(match[1]) === name) return Number(match[2]);
  }
  return undefined;
};

/**
 * EXOS-VLAN-002: VLANs should have a tag assigned on creation, by a VID list
 * or a `tag` argument, or by a separate `configure vlan <name> tag <id>` command.
 */
export const ExosVlanTagRequired: IRule = {
  id: 'EXOS-VLAN-002',
  selector: 'create vlan',
  vendor: 'extreme-exos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'For a named VLAN that needs a tag, run configure vlan "<name>" tag <id>.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const id = 'EXOS-VLAN-002';
    const words = vlanCreateWords(node);
    const name = words[2];
    if (isVlanIdList(name)) return passAt(id, node, 'VLAN IDs are assigned by the create command.');

    const normalizedName = name?.text.toLowerCase();
    const configuredTag = normalizedName ? configuredVlanTag(exosIndexOf(context), normalizedName) : undefined;
    const tag = configuredTag ?? inlineVlanTag(words);
    if (tag !== undefined) return passAt(id, node, `VLAN has tag ${tag} assigned.`);
    if (normalizedName === 'default') return passAt(id, node, 'Default VLAN does not require explicit tag.');
    return failAt(id, node, 'warning', 'VLAN is created without a tag. Assign a tag for inter-switch communication.');
  },
};

// ============================================================================
// LAG/Sharing Rules
// ============================================================================

/**
 * EXOS-LAG-001: LAG should use LACP for dynamic aggregation
 */
export const ExosLagLacp: IRule = {
  id: 'EXOS-LAG-001',
  selector: 'enable sharing',
  vendor: 'extreme-exos',
  category: 'Link-Aggregation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure LACP for LAG: enable sharing <port> grouping <ports> lacp',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isExosLag(node)) {
      return {
        passed: true,
        message: 'Not a LAG configuration.',
        ruleId: 'EXOS-LAG-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const hasLacp = /\blacp\b/i.test(node.id);
    const masterPort = getExosLagMasterPort(node);

    if (!hasLacp) {
      return {
        passed: false,
        message: `LAG on port ${masterPort} is not using LACP. Dynamic LACP is recommended.`,
        ruleId: 'EXOS-LAG-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `LAG on port ${masterPort} is using LACP.`,
      ruleId: 'EXOS-LAG-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// EAPS Rules
// ============================================================================

/**
 * EXOS-EAPS-001: EAPS should have control VLAN configured
 *
 * Each EAPS domain needs one control VLAN; a domain does not run until it has
 * one. Judged for every `create eaps <name>` domain.
 */
export const ExosEapsControlVlan: IRule = {
  id: 'EXOS-EAPS-001',
  vendor: 'extreme-exos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure EAPS control VLAN: configure eaps <name> add control vlan <vlan>',
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-EAPS-001';
    const domains = index.lines.flatMap((l) => {
      const name = l.text.match(/^create\s+eaps\s+(\S+)\s*$/i)?.[1];
      return name ? [{ line: l, name }] : [];
    });
    if (domains.length === 0) return [passAt(id, anchor, 'EAPS is not configured.')];

    const withControl = new Set(
      index.lines.flatMap((l) => {
        const name = l.text.match(/^configure\s+eaps\s+(\S+)\s+add\s+control\s+(?:vlan\s+)?\S+/i)?.[1];
        return name ? [exosName(name)] : [];
      })
    );
    const results = domains
      .filter((d) => !withControl.has(exosName(d.name)))
      .map((d) =>
        failAt(id, d.line.node, 'error', `EAPS domain ${d.name} has no control VLAN; the domain does not run without one.`)
      );
    return results.length > 0 ? results : [passAt(id, domains[0]?.line.node ?? anchor, 'Every EAPS domain has a control VLAN.')];
  }),
};

// ============================================================================
// Stacking Rules
// ============================================================================

/**
 * EXOS-STACK-001: Stacking should have priority configured for master election
 *
 * Stacking settings (stacking mode, slot number, node priority) are stored in
 * the NVRAM of each node, not in the configuration file, so a saved
 * configuration cannot show them and the rule cannot fail on one. It judges
 * only a configuration that contains stacking commands (a provisioning
 * script): without a numeric node priority, the priority is automatic (the
 * master-capable node with the lowest slot number becomes master).
 */
export const ExosStackingPriority: IRule = {
  id: 'EXOS-STACK-001',
  vendor: 'extreme-exos',
  category: 'High-Availability',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure stacking priority: configure stacking [node-address <mac> | slot <slot>] priority <1-100>; check it with "show stacking configuration"',
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-STACK-001';
    const stacking = matching(index, /^(?:enable|configure)\s+stacking(?:\s|$)/i)[0];
    if (!stacking) {
      return [
        passAt(
          id,
          anchor,
          'No stacking commands in this configuration: stacking settings, including node priority, are stored in the NVRAM of each node, not in the configuration file. Check them with "show stacking configuration".'
        ),
      ];
    }
    const priorities = matching(index, /^configure\s+stacking\s+(?:(?:node-address|slot)\s+\S+\s+)?priority\s+\S+/i);
    const numeric = priorities.find((l) => /\bpriority\s+\d+\s*$/i.test(l.text));
    if (numeric) return [passAt(id, numeric.node, 'Stacking node priority is configured.')];
    const automatic = priorities[priorities.length - 1];
    if (automatic) {
      return [
        failAt(id, automatic.node, 'info', 'Stacking priority is automatic: the master-capable node with the lowest slot number becomes master.'),
      ];
    }
    return [
      failAt(
        id,
        stacking.node,
        'info',
        'Stacking is configured without a node priority; the default is automatic (the master-capable node with the lowest slot number becomes master).',
        true
      ),
    ];
  }),
};

// ============================================================================
// MLAG Rules
// ============================================================================

/**
 * EXOS-MLAG-001: MLAG peer should have ISC configured
 *
 * An MLAG peer (`create mlag peer <name>`) reaches its peer switch over the
 * Inter-Switch Connection at the address set by
 * `configure mlag peer <name> ipaddress <ip>`; without it the peers exchange
 * no keep-alives and checkpoint no state. Judged for every created peer.
 */
export const ExosMlagIsc: IRule = {
  id: 'EXOS-MLAG-001',
  vendor: 'extreme-exos',
  category: 'High-Availability',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure MLAG ISC: configure mlag peer <name> ipaddress <ip> vr VR-Default',
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-MLAG-001';
    const peers = index.lines.flatMap((l) => {
      const name = l.text.match(/^create\s+mlag\s+peer\s+(\S+)/i)?.[1];
      return name ? [{ line: l, name }] : [];
    });
    if (peers.length === 0) return [passAt(id, anchor, 'MLAG is not configured.')];

    const withAddress = new Set(
      index.lines.flatMap((l) => {
        const name = l.text.match(/^configure\s+mlag\s+peer\s+(\S+)\s+ipaddress\s+\S+/i)?.[1];
        return name ? [exosName(name)] : [];
      })
    );
    const results = peers
      .filter((p) => !withAddress.has(exosName(p.name)))
      .map((p) =>
        failAt(
          id,
          p.line.node,
          'error',
          `MLAG peer ${p.name} has no peer IP address; the Inter-Switch Connection cannot exchange keep-alives or checkpoint state.`
        )
      );
    return results.length > 0 ? results : [passAt(id, peers[0]?.line.node ?? anchor, 'Every MLAG peer has a peer IP address.')];
  }),
};

// ============================================================================
// Ported rules
// ============================================================================

// ---------------------------------------------------------------------------
// Management plane
// ---------------------------------------------------------------------------

const MAX_IDLE_MINUTES = 10;
const DEFAULT_CLI_IDLE_MINUTES = 20;

/**
 * EXOS-MGMT-004: Idle management sessions should time out
 *
 * The CLI idle timer is enabled by default with a 20-minute timeout
 * (`configure cli idle-timeout`, `configure idletimeout` before 30.3); SSH2
 * sessions follow it unless `configure ssh2 idletimeout` sets their own value.
 * Both values are in minutes.
 */
export const ExosIdleTimeout: IRule = {
  id: 'EXOS-MGMT-004',
  vendor: 'extreme-exos',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: `Set idle timeouts of at most ${MAX_IDLE_MINUTES} minutes: configure cli idle-timeout ${MAX_IDLE_MINUTES} (before 30.3: configure idletimeout ${MAX_IDLE_MINUTES}); keep the idle timer enabled and do not set "configure ssh2 idletimeout none".`,
    security: {
      cwe: ['CWE-613'],
    },
    tags: EXOS_TAGS('session-management', 'management-plane'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-MGMT-004';
    const results: RuleResult[] = [];

    const timer = lastMatching(index, /^(?:enable|disable)\s+(?:cli\s+)?idle-?timeout\s*$/i);
    if (timer && /^disable/i.test(timer.text)) {
      results.push(failAt(id, timer.node, 'warning', 'The CLI idle timer is disabled: console and Telnet sessions never time out, SSH2 sessions only after 60 minutes.'));
    }

    const cli = lastMatching(index, /^configure\s+(?:cli\s+idle-timeout|idletimeout)\s+\d+/i);
    const cliValue = cli?.text.match(/(?:idle-timeout|idletimeout)\s+(\d+)/i)?.[1];
    const cliMinutes = cliValue === undefined ? undefined : Number(cliValue);
    if (cli && cliMinutes !== undefined && cliMinutes > MAX_IDLE_MINUTES) {
      results.push(failAt(id, cli.node, 'warning', `CLI idle timeout is ${cliMinutes} minutes; the recommended maximum is ${MAX_IDLE_MINUTES}.`));
    }

    const ssh = lastMatching(index, /^configure\s+ssh2\s+idletimeout\s+\S+/i);
    const sshValue = ssh?.text.match(/idletimeout\s+(\S+)/i)?.[1]?.toLowerCase();
    if (ssh && sshValue === 'none') {
      results.push(failAt(id, ssh.node, 'warning', 'SSH2 idle timeout is disabled (none).'));
    } else if (ssh && sshValue !== undefined && Number(sshValue) > MAX_IDLE_MINUTES) {
      results.push(failAt(id, ssh.node, 'warning', `SSH2 idle timeout is ${sshValue} minutes; the recommended maximum is ${MAX_IDLE_MINUTES}.`));
    }

    if (!cli && results.length === 0) {
      results.push(
        failAt(
          id,
          anchor,
          'warning',
          `CLI idle timeout is not configured; the default of ${DEFAULT_CLI_IDLE_MINUTES} minutes exceeds the recommended maximum of ${MAX_IDLE_MINUTES}.`,
          true
        )
      );
    }

    return results.length > 0 ? results : [passAt(id, cli?.node ?? anchor, 'Idle management sessions time out.')];
  }),
};

/**
 * EXOS-MGMT-007: SNMPv3 users should use authentication and privacy
 *
 * `configure snmpv3 add user` defaults to no authentication and no privacy;
 * `privacy` without an algorithm is 56-bit DES. A saved configuration writes
 * the secrets as `authentication encrypted sha ...`, so the algorithm is
 * looked up after the `encrypted`/`hex`/`localized-key` markers.
 */
export const ExosSnmpv3UserSecurity: IRule = {
  id: 'EXOS-MGMT-007',
  vendor: 'extreme-exos',
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure SNMPv3 users with authentication and AES privacy: configure snmpv3 add user <name> authentication sha <pass> privacy aes 128 <pass>',
    security: {
      cwe: ['CWE-319'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: EXOS_TAGS('snmp', 'encryption', 'management-plane'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-MGMT-007';
    const users = matching(index, /^configure\s+snmpv3\s+add\s+user\s+/i).filter((l) => !/\bclone-from\b/i.test(l.text));
    if (users.length === 0) return [passAt(id, anchor, 'No SNMPv3 users are configured.')];

    const results: RuleResult[] = [];
    for (const l of users) {
      const tokens = l.text.split(/\s+/).map((t) => t.toLowerCase());
      const name = l.text.split(/\s+/)[4] ?? 'unknown';
      const authAt = tokens.indexOf('authentication');
      const privAt = tokens.indexOf('privacy');
      if (authAt < 0 || privAt < 0) {
        results.push(failAt(id, l.node, 'error', `SNMPv3 user ${name} has no ${authAt < 0 ? 'authentication or privacy' : 'privacy (encryption)'}.`));
        continue;
      }
      const algorithm = tokens.slice(privAt + 1).find((t) => !['encrypted', 'hex', 'localized-key'].includes(t));
      if (algorithm !== 'aes' && algorithm !== '3des') {
        results.push(failAt(id, l.node, 'warning', `SNMPv3 user ${name} uses DES privacy (the default); use AES.`));
      }
    }
    return results.length > 0 ? results : [passAt(id, anchor, 'SNMPv3 users use authentication and privacy.')];
  }),
};

/**
 * EXOS-MGMT-008: SNMPv1/v2c access should be disabled
 *
 * `enable snmp access` (all versions) or `enable snmp access snmp-v1v2c` turns
 * v1/v2c on; the last statement wins. The default depends on the release:
 * ExtremeXOS 16.1 enables both SNMP versions and 22.1 disables both
 * (ExtremeXOS 16.1 and 22.1 User Guides, "Enabling and Disabling SNMPv1/v2c and
 * SNMPv3"), and the release cannot be read from the configuration, so a
 * configuration with neither line gets an info hint, marked absent, that names
 * both defaults.
 */
export const ExosSnmpV1V2cDisabled: IRule = {
  id: 'EXOS-MGMT-008',
  vendor: 'extreme-exos',
  category: 'Service-Hardening',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable SNMPv1/v2c: disable snmp access snmp-v1v2c (use SNMPv3 with authentication and privacy)',
    security: {
      cwe: ['CWE-319'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: EXOS_TAGS('snmp', 'cleartext-transmission'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-MGMT-008';
    const last = lastMatching(index, /^(?:enable|disable)\s+snmp\s+access(?:\s+snmp-v1v2c)?\s*$/i);
    if (last && /^enable/i.test(last.text)) {
      return [failAt(id, last.node, 'error', 'SNMPv1/v2c access is enabled; community strings travel in cleartext. Disable it and use SNMPv3.')];
    }
    if (!last) {
      return [
        failAt(
          id,
          anchor,
          'info',
          'No line enables or disables SNMPv1/v2c access ("enable snmp access" or "disable snmp access", with or without "snmp-v1v2c"). ExtremeXOS 16.1 enables both SNMP versions by default and 22.1 disables both, so whether SNMPv1/v2c is on depends on the release. Run "disable snmp access snmp-v1v2c" to be sure.',
          true
        ),
      ];
    }
    return [passAt(id, last.node, 'SNMPv1/v2c access is disabled.')];
  }),
};

/**
 * EXOS-MGMT-009: Accounts should lock out after failed logins
 *
 * By default three failed logins end the session but never lock the account;
 * `configure account [all | <name>] password-policy lockout-on-login-failures on`
 * locks it.
 */
export const ExosLoginLockout: IRule = {
  id: 'EXOS-MGMT-009',
  vendor: 'extreme-exos',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable account lockout: configure account all password-policy lockout-on-login-failures on',
    security: {
      cwe: ['CWE-307'],
    },
    tags: EXOS_TAGS('authentication', 'brute-force-protection'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-MGMT-009';
    const results: RuleResult[] = [];
    let enabled: ConfigNode | undefined;
    for (const line of index.lines) {
      const state = /^configure\s+account\s+\S+\s+password-policy\s+lockout-on-login-failures\s+(on|off)$/i
        .exec(line.text)?.[1]?.toLowerCase();
      if (state === 'off') {
        results.push(failAt(id, line.node, 'warning', `Account lockout is turned off: ${line.text}`));
      } else if (state === 'on') {
        enabled ??= line.node;
      }
    }
    if (results.length > 0) return results;
    if (enabled) return [passAt(id, enabled, 'Accounts lock out after failed logins.')];
    return [failAt(id, anchor, 'warning', 'Account lockout after failed logins is not configured (by default accounts are never locked out).', true)];
  }),
};

/**
 * EXOS-MGMT-010: A pre-login banner should be configured
 *
 * `configure banner` (or `configure banner before-login`) sets the pre-login
 * banner. The banner is written to the configuration file only with
 * `save-to-configuration`; otherwise it lives in non-volatile memory, so an
 * absent banner is an info hint.
 */
export const ExosLoginBanner: IRule = {
  id: 'EXOS-MGMT-010',
  vendor: 'extreme-exos',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure a pre-login legal banner and keep it in the configuration: configure banner before-login save-to-configuration',
    tags: EXOS_TAGS('legal', 'management-plane'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-MGMT-010';
    const banners = matching(index, /^configure\s+banner\b/i);
    const beforeLogin = banners.find((l) => !/\bafter-login\b/i.test(l.text));
    if (beforeLogin) return [passAt(id, beforeLogin.node, 'A pre-login banner is configured.')];
    const afterLogin = banners[0];
    if (afterLogin) {
      return [failAt(id, afterLogin.node, 'warning', 'Only an after-login banner is configured; the legal warning must be shown before login.')];
    }
    return [
      failAt(
        id,
        anchor,
        'info',
        'No pre-login banner is in this configuration. A banner saved without save-to-configuration is kept only in non-volatile memory; check it with "show banner".',
        true
      ),
    ];
  }),
};

// ---------------------------------------------------------------------------
// Control plane
// ---------------------------------------------------------------------------

/**
 * EXOS-CTRL-001: DoS protection should be enabled
 *
 * DoS protection is disabled by default; `enable dos-protect simulated` only
 * measures traffic and creates no ACLs.
 */
export const ExosDosProtection: IRule = {
  id: 'EXOS-CTRL-001',
  vendor: 'extreme-exos',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable DoS protection: enable dos-protect',
    security: {
      cwe: ['CWE-770'],
    },
    tags: EXOS_TAGS('dos-protection', 'control-plane'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-CTRL-001';
    const last = lastMatching(index, /^(?:enable|disable)\s+dos-protect(?:\s+simulated)?\s*$/i);
    if (!last) {
      return [failAt(id, anchor, 'warning', 'DoS protection is not enabled (disabled by default).', true)];
    }
    if (/^disable/i.test(last.text)) {
      return [failAt(id, last.node, 'warning', 'DoS protection is disabled.')];
    }
    if (/\bsimulated\b/i.test(last.text)) {
      return [failAt(id, last.node, 'warning', 'DoS protection runs in simulated mode, which creates no ACLs.')];
    }
    return [passAt(id, last.node, 'DoS protection is enabled.')];
  }),
};

/**
 * EXOS-CTRL-003: Access ports should limit MAC learning
 *
 * Learning is unlimited by default. A limit is set per port and VLAN
 * (`configure ports <ports> [tagged [<tag>]] vlan <vlan> limit-learning <n>` or
 * `lock-learning`) or with MAC locking (`enable mac-locking ports`).
 */
export const ExosMacLearningLimit: IRule = {
  id: 'EXOS-CTRL-003',
  vendor: 'extreme-exos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Limit MAC learning on access ports: configure ports <ports> vlan <vlan> limit-learning <n> action blackhole (or enable mac-locking ports <ports>)',
    security: {
      cwe: ['CWE-284'],
    },
    tags: EXOS_TAGS('port-security', 'mac-flooding'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-CTRL-003';
    const access = firstAccessPort(index);
    if (!access) return [passAt(id, anchor, 'No untagged access ports outside the Default VLAN.')];
    const limit = index.lines.find(
      (l) =>
        /^configure\s+ports\s+\S+\s+(?:tagged\s+(?:\S+\s+)?)?vlan\s+\S+\s+(?:limit-learning|lock-learning)(?=\s|$)/i.test(l.text) ||
        /^enable\s+mac-locking\s+ports\s+\S+/i.test(l.text)
    );
    if (limit) return [passAt(id, limit.node, 'MAC learning is limited on ports.')];
    return [failAt(id, access, 'info', 'Access ports learn an unlimited number of MAC addresses (no limit-learning, lock-learning or MAC locking).', true)];
  }),
};

/**
 * EXOS-CTRL-004: MAC locking must be enabled globally and on ports
 *
 * MAC locking works only when enabled both on the switch (`enable
 * mac-locking`) and on the port (`enable mac-locking ports`); it is disabled
 * by default. Configurations without MAC locking are judged by EXOS-CTRL-003.
 */
export const ExosMacLocking: IRule = {
  id: 'EXOS-CTRL-004',
  vendor: 'extreme-exos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable MAC locking on the switch and on the access ports: enable mac-locking; enable mac-locking ports <ports>',
    security: {
      cwe: ['CWE-284'],
    },
    tags: EXOS_TAGS('mac-security', 'port-security'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-CTRL-004';
    const ports = matching(index, /^enable\s+mac-locking\s+ports\s+\S+/i);
    const global = lastMatching(index, /^(?:enable|disable)\s+mac-locking\s*$/i);
    const globalOn = global !== undefined && /^enable/i.test(global.text);
    if (ports.length > 0 && !globalOn) {
      return ports.map((l) => failAt(id, l.node, 'info', 'MAC locking is enabled on ports but not on the switch (enable mac-locking), so it has no effect.'));
    }
    if (globalOn && global && ports.length === 0) {
      return [failAt(id, global.node, 'info', 'MAC locking is enabled on the switch but on no port.')];
    }
    if (globalOn) return [passAt(id, global?.node ?? anchor, 'MAC locking is enabled on the switch and on ports.')];
    return [passAt(id, anchor, 'MAC locking is not configured (MAC learning limits are judged by EXOS-CTRL-003).')];
  }),
};

// ---------------------------------------------------------------------------
// Data plane (access ports)
// ---------------------------------------------------------------------------

/**
 * EXOS-DATA-002: DHCP snooping should be enabled
 *
 * DHCP snooping is disabled by default. `violation-action none` snoops but
 * lets rogue server packets through.
 */
export const ExosDhcpSnooping: IRule = {
  id: 'EXOS-DATA-002',
  vendor: 'extreme-exos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable DHCP snooping on access VLANs: enable ip-security dhcp-snooping vlan <vlan> ports <ports> violation-action drop-packet',
    security: {
      cwe: ['CWE-290'],
    },
    tags: EXOS_TAGS('dhcp-snooping', 'data-plane', 'spoofing-prevention'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-DATA-002';
    const snooping = matching(index, /^enable\s+ip-security\s+dhcp-snooping\s+/i);
    const results = snooping
      .filter((l) => /\bviolation-action\s+none\b/i.test(l.text))
      .map((l) => failAt(id, l.node, 'warning', 'DHCP snooping uses violation-action none, so rogue DHCP server packets are not dropped.'));
    if (results.length > 0) return results;
    const first = snooping[0];
    if (first) return [passAt(id, first.node, 'DHCP snooping is enabled.')];
    const access = firstAccessPort(index);
    if (!access) return [passAt(id, anchor, 'No untagged access ports outside the Default VLAN.')];
    return [failAt(id, access, 'warning', 'DHCP snooping is not enabled (disabled by default); rogue DHCP servers are not blocked.', true)];
  }),
};

/**
 * EXOS-DATA-003: DHCP snooping needs trusted ports or trusted servers
 *
 * With DHCP snooping on, server packets are accepted only from trusted ports
 * (`configure trusted-ports <ports> trust-for dhcp-server`) or trusted servers
 * (`configure trusted-servers vlan <vlan> add server <ip> trust-for dhcp-server`).
 */
export const ExosDhcpTrustedPorts: IRule = {
  id: 'EXOS-DATA-003',
  vendor: 'extreme-exos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Trust the uplink toward the DHCP server: configure trusted-ports <ports> trust-for dhcp-server (or configure trusted-servers vlan <vlan> add server <ip> trust-for dhcp-server)',
    security: {
      cwe: ['CWE-290'],
    },
    tags: EXOS_TAGS('dhcp-snooping', 'data-plane'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-DATA-003';
    const snooping = matching(index, /^enable\s+ip-security\s+dhcp-snooping\s+/i)[0];
    if (!snooping) return [passAt(id, anchor, 'DHCP snooping is not enabled.')];
    const trusted = index.lines.find(
      (l) =>
        /^configure\s+trusted-ports\s+\S+\s+trust-for\s+dhcp-server\b/i.test(l.text) ||
        /^configure\s+trusted-servers\s+.*\badd\s+server\s+\S+\s+trust-for\s+dhcp-server\b/i.test(l.text)
    );
    if (trusted) return [passAt(id, trusted.node, 'DHCP snooping has trusted ports or servers.')];
    return [failAt(id, snooping.node, 'warning', 'DHCP snooping is enabled but no trusted port or trusted DHCP server is configured.', true)];
  }),
};

/**
 * EXOS-DATA-004: ARP validation should be enabled
 *
 * EXOS calls dynamic ARP inspection "ARP validation"
 * (`enable ip-security arp validation ... violation-action ...`); it is
 * disabled by default.
 */
export const ExosArpValidation: IRule = {
  id: 'EXOS-DATA-004',
  vendor: 'extreme-exos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable ARP validation on access VLANs: enable ip-security arp validation vlan <vlan> ports <ports> violation-action drop-packet',
    security: {
      cwe: ['CWE-290'],
    },
    tags: EXOS_TAGS('arp-inspection', 'data-plane', 'spoofing-prevention'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-DATA-004';
    const validation = matching(index, /^enable\s+ip-security\s+arp\s+validation\b/i)[0];
    if (validation) return [passAt(id, validation.node, 'ARP validation is enabled.')];
    const access = firstAccessPort(index);
    if (!access) return [passAt(id, anchor, 'No untagged access ports outside the Default VLAN.')];
    return [failAt(id, access, 'warning', 'ARP validation is not enabled (disabled by default); ARP spoofing is not blocked.', true)];
  }),
};

/**
 * EXOS-DATA-005: Source IP lockdown should be enabled
 *
 * EXOS's IP source guard is source IP lockdown
 * (`enable ip-security source-ip-lockdown ports <ports>`), disabled by default.
 */
export const ExosSourceIpLockdown: IRule = {
  id: 'EXOS-DATA-005',
  vendor: 'extreme-exos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable source IP lockdown on DHCP client ports: enable ip-security source-ip-lockdown ports <ports>',
    security: {
      cwe: ['CWE-290'],
    },
    tags: EXOS_TAGS('ip-source-guard', 'data-plane', 'spoofing-prevention'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-DATA-005';
    const lockdown = matching(index, /^enable\s+ip-security\s+source-ip-lockdown\s+ports\s+\S+/i)[0];
    if (lockdown) return [passAt(id, lockdown.node, 'Source IP lockdown is enabled.')];
    const access = firstAccessPort(index);
    if (!access) return [passAt(id, anchor, 'No untagged access ports outside the Default VLAN.')];
    return [failAt(id, access, 'warning', 'Source IP lockdown is not enabled (disabled by default); IP spoofing is not blocked.', true)];
  }),
};

// ---------------------------------------------------------------------------
// BGP
// ---------------------------------------------------------------------------

interface ExosBgpNeighbor {
  address: string;
  node: ConfigNode;
  remoteAs: string | undefined;
  group: string | undefined;
}

interface ExosBgp {
  /** First BGP command: absent BGP settings report here. */
  first: ConfigNode | undefined;
  localAs: string | undefined;
  neighbors: ExosBgpNeighbor[];
  groupRemoteAs: Map<string, string>;
}

const BGP_LINE = /^(?:create\s+bgp\s+neighbor|configure\s+bgp\s+as-number|enable\s+bgp\s*$)/i;

const exosBgp = (index: ExosIndex): ExosBgp => {
  const neighbors = new Map<string, ExosBgpNeighbor>();
  const groupRemoteAs = new Map<string, string>();
  let localAs: string | undefined;
  for (const l of index.lines) {
    const asn = l.text.match(/^configure\s+bgp\s+as-number\s+(\S+)/i);
    if (asn?.[1]) localAs = asn[1];
    const created = l.text.match(/^create\s+bgp\s+neighbor\s+(\S+)\s+(remote-as-number|peer-group)\s+(\S+)/i);
    if (created?.[1] && created[2] && created[3]) {
      const byAs = created[2].toLowerCase() === 'remote-as-number';
      neighbors.set(created[1].toLowerCase(), {
        address: created[1],
        node: l.node,
        remoteAs: byAs ? created[3] : undefined,
        group: byAs ? undefined : exosName(created[3]),
      });
    }
    const joined = l.text.match(/^configure\s+bgp\s+neighbor\s+(\S+)\s+peer-group\s+(\S+)/i);
    const member = joined?.[1] ? neighbors.get(joined[1].toLowerCase()) : undefined;
    if (member && joined?.[2]) member.group = joined[2].toLowerCase() === 'none' ? undefined : exosName(joined[2]);
    const groupAs = l.text.match(/^configure\s+bgp\s+peer-group\s+(\S+)\s+remote-as-number\s+(\S+)/i);
    if (groupAs?.[1] && groupAs[2]) groupRemoteAs.set(exosName(groupAs[1]), groupAs[2]);
  }
  return { first: matching(index, BGP_LINE)[0]?.node, localAs, neighbors: [...neighbors.values()], groupRemoteAs };
};

/**
 * Value of a per-neighbor BGP setting `configure bgp [neighbor <addr|all> |
 * peer-group <name>] {address-family <af>} <keyword> <value>`: the
 * neighbor's own setting, else its peer group's, else `neighbor all`.
 * The last statement of each scope wins.
 */
const bgpSetting = (index: ExosIndex, neighbor: ExosBgpNeighbor, keyword: string): string | undefined => {
  const pattern = new RegExp(
    `^configure\\s+bgp\\s+(neighbor|peer-group)\\s+(\\S+)\\s+(?:address-family\\s+\\S+\\s+)?${keyword}\\s+(\\S+)`,
    'i'
  );
  let own: string | undefined;
  let group: string | undefined;
  let all: string | undefined;
  for (const l of index.lines) {
    const m = l.text.match(pattern);
    if (!m?.[1] || !m[2] || !m[3]) continue;
    const scope = m[1].toLowerCase();
    const target = exosName(m[2]);
    if (scope === 'neighbor' && target === neighbor.address.toLowerCase()) own = m[3];
    else if (scope === 'neighbor' && target === 'all') all = m[3];
    else if (scope === 'peer-group' && target === neighbor.group) group = m[3];
  }
  return own ?? group ?? all;
};

/** iBGP only when both AS numbers are known and equal; anything else is judged as eBGP. */
const isIbgp = (bgp: ExosBgp, neighbor: ExosBgpNeighbor): boolean => {
  const remote = neighbor.remoteAs ?? (neighbor.group ? bgp.groupRemoteAs.get(neighbor.group) : undefined);
  return remote !== undefined && bgp.localAs !== undefined && remote === bgp.localAs;
};

/**
 * EXOS-BGP-001: BGP neighbors should use MD5 authentication
 *
 * Neighbors are created with `create bgp neighbor <addr> remote-AS-number`
 * (or `peer-group`); the password comes from `configure bgp neighbor
 * <addr|all> password` or the neighbor's peer group.
 */
export const ExosBgpAuthentication: IRule = {
  id: 'EXOS-BGP-001',
  vendor: 'extreme-exos',
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure BGP authentication: configure bgp neighbor <ip> password <password> (or configure bgp peer-group <name> password <password>)',
    security: {
      cwe: ['CWE-306'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
    },
    tags: EXOS_TAGS('bgp', 'authentication', 'routing-security'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-BGP-001';
    const bgp = exosBgp(index);
    if (bgp.neighbors.length === 0) return [passAt(id, anchor, 'No BGP neighbors are configured.')];
    const results = bgp.neighbors
      .filter((n) => {
        const password = bgpSetting(index, n, 'password');
        return password === undefined || password.toLowerCase() === 'none';
      })
      .map((n) => failAt(id, n.node, 'error', `BGP neighbor ${n.address} has no MD5 password.`));
    return results.length > 0 ? results : [passAt(id, bgp.first ?? anchor, 'All BGP neighbors use MD5 authentication.')];
  }),
};

/**
 * EXOS-BGP-002: eBGP neighbors should have a maximum-prefix limit
 *
 * No limit applies by default; `maximum-prefix 0` disables the limit.
 */
export const ExosBgpMaxPrefix: IRule = {
  id: 'EXOS-BGP-002',
  vendor: 'extreme-exos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure a prefix limit: configure bgp neighbor <ip> maximum-prefix <limit> threshold <pct> (or on the peer group)',
    security: {
      cwe: ['CWE-770'],
    },
    tags: EXOS_TAGS('bgp', 'resource-exhaustion', 'routing-security'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-BGP-002';
    const bgp = exosBgp(index);
    const ebgp = bgp.neighbors.filter((n) => !isIbgp(bgp, n));
    if (ebgp.length === 0) return [passAt(id, anchor, 'No eBGP neighbors are configured.')];
    const results = ebgp
      .filter((n) => {
        const limit = bgpSetting(index, n, 'maximum-prefix');
        return limit === undefined || Number(limit) === 0;
      })
      .map((n) => failAt(id, n.node, 'warning', `eBGP neighbor ${n.address} has no maximum-prefix limit.`));
    return results.length > 0 ? results : [passAt(id, bgp.first ?? anchor, 'eBGP neighbors have maximum-prefix limits.')];
  }),
};

/**
 * EXOS-BGP-003: eBGP neighbors should filter received routes
 *
 * The inbound filter is `configure bgp neighbor <addr> route-policy in
 * <policy>` (or on the peer group); `route-policy in none` removes it.
 */
export const ExosBgpRoutePolicy: IRule = {
  id: 'EXOS-BGP-003',
  vendor: 'extreme-exos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Filter received routes: configure bgp neighbor <ip> route-policy in <policy> (or on the peer group)',
    security: {
      cwe: ['CWE-284'],
    },
    tags: EXOS_TAGS('bgp', 'route-filtering', 'routing-security'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-BGP-003';
    const bgp = exosBgp(index);
    const ebgp = bgp.neighbors.filter((n) => !isIbgp(bgp, n));
    if (ebgp.length === 0) return [passAt(id, anchor, 'No eBGP neighbors are configured.')];
    const results = ebgp
      .filter((n) => {
        const policy = bgpSetting(index, n, 'route-policy\\s+in');
        return policy === undefined || policy.toLowerCase() === 'none';
      })
      .map((n) => failAt(id, n.node, 'warning', `eBGP neighbor ${n.address} has no inbound route policy.`));
    return results.length > 0 ? results : [passAt(id, bgp.first ?? anchor, 'eBGP neighbors have inbound route policies.')];
  }),
};

/**
 * EXOS-BGP-004: BGP router ID should be configured
 *
 * The local AS number and router ID must be configured before `enable bgp`;
 * `configure bgp routerid 0.0.0.0` removes the router ID.
 */
export const ExosBgpRouterId: IRule = {
  id: 'EXOS-BGP-004',
  vendor: 'extreme-exos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure the BGP router ID: configure bgp routerid <ip>',
    tags: EXOS_TAGS('bgp', 'routing-stability'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-BGP-004';
    const bgp = exosBgp(index);
    if (!bgp.first) return [passAt(id, anchor, 'BGP is not configured.')];
    const routerId = lastMatching(index, /^configure\s+bgp\s+routerid\s+\S+/i);
    if (!routerId) return [failAt(id, bgp.first, 'warning', 'BGP router ID is not configured.', true)];
    if (/\s0\.0\.0\.0\s*$/.test(routerId.text)) {
      return [failAt(id, routerId.node, 'warning', 'BGP router ID is 0.0.0.0 (removed).')];
    }
    return [passAt(id, routerId.node, 'BGP router ID is configured.')];
  }),
};

/**
 * EXOS-BGP-005: BGP graceful restart should be enabled
 *
 * `configure bgp restart` defaults to none (graceful restart disabled).
 */
export const ExosBgpGracefulRestart: IRule = {
  id: 'EXOS-BGP-005',
  vendor: 'extreme-exos',
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable graceful restart (with BGP disabled): configure bgp restart both',
    tags: EXOS_TAGS('bgp', 'high-availability'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-BGP-005';
    const bgp = exosBgp(index);
    if (!bgp.first) return [passAt(id, anchor, 'BGP is not configured.')];
    const restart = lastMatching(index, /^configure\s+bgp\s+restart\s+(?:none|planned|unplanned|both|aware-only)\s*$/i);
    if (!restart) return [failAt(id, bgp.first, 'info', 'BGP graceful restart is not configured (default none).', true)];
    if (/\snone\s*$/i.test(restart.text)) return [failAt(id, restart.node, 'info', 'BGP graceful restart is disabled.')];
    return [passAt(id, restart.node, 'BGP graceful restart is configured.')];
  }),
};

// ---------------------------------------------------------------------------
// OSPF
// ---------------------------------------------------------------------------

interface ExosOspfInterface {
  vlan: string;
  area: string;
  passive: boolean;
  node: ConfigNode;
}

const ospfInterfaceFrom = ({ text, node }: ExosLine): ExosOspfInterface | undefined => {
  const m = text.match(/^configure\s+ospf\s+add\s+vlan\s+(\S+)\s+area\s+(\S+)(.*)$/i);
  if (!m?.[1] || !m[2]) return;
  return { vlan: exosName(m[1]), area: m[2], passive: /\bpassive\b/i.test(m[3] ?? ''), node };
};

const exosOspfInterfaces = (index: ExosIndex): ExosOspfInterface[] =>
  index.lines.flatMap((line) => ospfInterfaceFrom(line) ?? []);

type OspfAuth = 'md5' | 'simple-password' | 'none';

interface OspfAuthSetting {
  order: number;
  mode: OspfAuth;
}

const ospfAuthMode = (options: string): OspfAuth | undefined => {
  if (/^none$/i.test(options)) return 'none';
  // Only inspect the command prefix. Quoting and escaping in a key must never
  // change which type of authentication we report.
  if (/^(?:encrypted\s+)?simple-password(?:\s|$)/i.test(options)) return 'simple-password';
  if (/^(?:encrypted\s+)?md5\s+\d+\s+\S/i.test(options)) return 'md5';
  return undefined;
};

/** Index the last setting in each scope so a bulk change costs one lookup per VLAN. */
const exosOspfAuthentication = (index: ExosIndex) => {
  const members: Array<ExosOspfInterface & { order: number }> = [];
  const areas = new Map<string, OspfAuthSetting>();
  const vlans = new Map<string, OspfAuthSetting>();
  for (const [order, line] of index.lines.entries()) {
    const intf = ospfInterfaceFrom(line);
    if (intf) {
      if (!intf.passive) members.push({ ...intf, order });
      continue;
    }
    const m = line.text.match(/^configure\s+ospf\s+(vlan|area)\s+(\S+)\s+authentication\s+(.+)$/i);
    if (!m?.[1] || !m[2] || !m[3]) continue;
    const mode = ospfAuthMode(m[3]);
    const settings = m[1].toLowerCase() === 'area' ? areas : vlans;
    if (mode) settings.set(exosName(m[2]), { order, mode });
  }

  return members.map(({ vlan, area, node, order }) => {
    // Only commands issued after the VLAN joined can apply. The most recent wins.
    let last: OspfAuthSetting = { order, mode: 'none' };
    for (const setting of [areas.get(exosName(area)), vlans.get('all'), vlans.get(vlan)]) {
      if (setting && setting.order > last.order) last = setting;
    }
    return { vlan, node, auth: last.mode };
  });
};

/**
 * EXOS-OSPF-001: OSPF interfaces should use MD5 authentication
 *
 * Evaluate authentication commands in order against VLANs already added to
 * OSPF. Passive interfaces send no hellos and are skipped.
 */
export const ExosOspfAuthentication: IRule = {
  id: 'EXOS-OSPF-001',
  vendor: 'extreme-exos',
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'After adding the VLAN to OSPF, configure its authentication with configure ospf vlan <vlan> authentication md5 <key-id> <key>. Coordinate the change with the peer.',
    security: {
      cwe: ['CWE-306'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
    },
    tags: EXOS_TAGS('ospf', 'authentication', 'routing-security'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-OSPF-001';
    const active = exosOspfAuthentication(index);
    if (active.length === 0) return [passAt(id, anchor, 'No active OSPF interfaces are configured.')];
    const results: RuleResult[] = [];
    for (const intf of active) {
      if (intf.auth === 'simple-password') {
        results.push(failAt(id, intf.node, 'error', `OSPF VLAN ${intf.vlan} uses cleartext simple-password authentication; use MD5.`));
      } else if (intf.auth === 'none') {
        results.push(failAt(id, intf.node, 'error', `OSPF VLAN ${intf.vlan} has no authentication.`));
      }
    }
    return results.length > 0 ? results : [passAt(id, active[0]?.node ?? anchor, 'Active OSPF interfaces use MD5 authentication.')];
  }),
};

/**
 * EXOS-OSPF-002: OSPF router ID should be set explicitly
 *
 * The default is `automatic` (the highest interface address), which Extreme
 * recommends against.
 */
export const ExosOspfRouterId: IRule = {
  id: 'EXOS-OSPF-002',
  vendor: 'extreme-exos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure the OSPF router ID: configure ospf routerid <ip>',
    tags: EXOS_TAGS('ospf', 'routing-stability'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-OSPF-002';
    const first = exosOspfInterfaces(index)[0]?.node ?? matching(index, /^enable\s+ospf\s*$/i)[0]?.node;
    if (!first) return [passAt(id, anchor, 'OSPF is not configured.')];
    const routerId = lastMatching(index, /^configure\s+ospf\s+routerid\s+\S+/i);
    if (!routerId) return [failAt(id, first, 'warning', 'OSPF router ID is not configured (default automatic).', true)];
    if (/\s(?:automatic|0\.0\.0\.0)\s*$/i.test(routerId.text)) {
      return [failAt(id, routerId.node, 'warning', 'OSPF router ID is chosen automatically; set it explicitly.')];
    }
    return [passAt(id, routerId.node, 'OSPF router ID is configured.')];
  }),
};

/**
 * EXOS-OSPF-003: Host-facing OSPF VLANs should be passive
 *
 * `configure ospf add vlan all` without `passive` runs OSPF hellos on every
 * VLAN; when no OSPF VLAN is passive the rule gives a hint.
 */
export const ExosOspfPassive: IRule = {
  id: 'EXOS-OSPF-003',
  vendor: 'extreme-exos',
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Add host-facing VLANs as passive: configure ospf add vlan <vlan> area <area> passive',
    security: {
      cwe: ['CWE-284'],
    },
    tags: EXOS_TAGS('ospf', 'routing-security'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-OSPF-003';
    const interfaces = exosOspfInterfaces(index);
    const first = interfaces[0];
    if (!first) return [passAt(id, anchor, 'No OSPF interfaces are configured.')];
    const allActive = interfaces.filter((i) => i.vlan === 'all' && !i.passive);
    if (allActive.length > 0) {
      return allActive.map((i) => failAt(id, i.node, 'info', 'OSPF is enabled on all VLANs, including host-facing ones; add those as passive.'));
    }
    const passive = interfaces.find((i) => i.passive);
    if (passive) return [passAt(id, passive.node, 'Some OSPF VLANs are passive.')];
    return [failAt(id, first.node, 'info', 'No OSPF VLAN is passive; add host-facing VLANs as passive.', true)];
  }),
};

// ---------------------------------------------------------------------------
// Monitoring and network access control
// ---------------------------------------------------------------------------

/**
 * EXOS-SYS-005: sFlow should be enabled with a collector
 *
 * sFlow is disabled by default; sampled packets go nowhere without
 * `configure sflow collector`.
 */
export const ExosSflow: IRule = {
  id: 'EXOS-SYS-005',
  vendor: 'extreme-exos',
  category: 'Logging',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable sFlow: configure sflow collector <ip> port <port> vr VR-Default; enable sflow; enable sflow ports <ports>',
    tags: EXOS_TAGS('monitoring', 'traffic-analysis'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-SYS-005';
    const enabled = lastMatching(index, /^(?:enable|disable)\s+sflow\s*$/i);
    if (!enabled || /^disable/i.test(enabled.text)) {
      return [failAt(id, enabled?.node ?? anchor, 'info', 'sFlow is not enabled (disabled by default).', !enabled)];
    }
    if (!matching(index, /^configure\s+sflow\s+collector\s+/i)[0]) {
      return [failAt(id, enabled.node, 'info', 'sFlow is enabled but no collector is configured.', true)];
    }
    return [passAt(id, enabled.node, 'sFlow is enabled with a collector.')];
  }),
};

/** `enable netlogin <methods>` (not `enable netlogin ports ...`) that includes dot1x. */
const isGlobalDot1x = (text: string): boolean => {
  const tokens = text.toLowerCase().split(/\s+/);
  if (tokens[0] !== 'enable' || tokens[1] !== 'netlogin') return false;
  const methods = tokens.slice(2);
  return methods.includes('dot1x') && methods.every((t) => t === 'dot1x' || t === 'mac' || t === 'web-based');
};

const isPortDot1x = (text: string): boolean => /^enable\s+netlogin\s+ports\s+\S+\s+(?:\S+\s+)*?dot1x\b/i.test(text);

/**
 * EXOS-NAC-001: 802.1X network login should be enabled
 *
 * All network login methods are disabled by default. The rule applies when
 * the switch has untagged access ports outside the Default VLAN.
 */
export const ExosDot1xEnabled: IRule = {
  id: 'EXOS-NAC-001',
  vendor: 'extreme-exos',
  category: 'Authentication',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable 802.1X network login: enable netlogin dot1x; enable netlogin ports <ports> dot1x',
    security: {
      cwe: ['CWE-287'],
    },
    tags: EXOS_TAGS('802.1x', 'network-access-control'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-NAC-001';
    const dot1x = index.lines.find((l) => isGlobalDot1x(l.text));
    if (dot1x) return [passAt(id, dot1x.node, '802.1X network login is enabled.')];
    const access = firstAccessPort(index);
    if (!access) return [passAt(id, anchor, 'No untagged access ports outside the Default VLAN.')];
    return [failAt(id, access, 'info', '802.1X network login is not enabled (disabled by default).', true)];
  }),
};

/**
 * EXOS-NAC-002: 802.1X must be enabled both globally and on ports
 *
 * Network login takes effect on a port only when the method is enabled on
 * the switch (`enable netlogin dot1x`) and on the port (`enable netlogin
 * ports <ports> dot1x`).
 */
export const ExosNetloginPorts: IRule = {
  id: 'EXOS-NAC-002',
  vendor: 'extreme-exos',
  category: 'Authentication',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable 802.1X on the switch and on access ports: enable netlogin dot1x; enable netlogin ports <ports> dot1x',
    security: {
      cwe: ['CWE-287'],
    },
    tags: EXOS_TAGS('802.1x', 'network-access-control'),
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const id = 'EXOS-NAC-002';
    const global = index.lines.find((l) => isGlobalDot1x(l.text));
    const ports = index.lines.filter((l) => isPortDot1x(l.text));
    if (ports.length > 0 && !global) {
      return ports.map((l) => failAt(id, l.node, 'info', '802.1X is enabled on ports but not on the switch (enable netlogin dot1x), so it has no effect.'));
    }
    if (global && ports.length === 0) {
      return [failAt(id, global.node, 'info', '802.1X is enabled on the switch but on no port (enable netlogin ports <ports> dot1x).', true)];
    }
    if (global) return [passAt(id, ports[0]?.node ?? global.node, '802.1X is enabled on the switch and on ports.')];
    return [passAt(id, anchor, '802.1X is not configured (judged by EXOS-NAC-001).')];
  }),
};

// ============================================================================
// Export all EXOS rules
// ============================================================================

export const allExosRules: IRule[] = [
  ExosSysnameRequired,
  ExosSntpRequired,
  ExosSntpEnabled,
  ExosSyslogRequired,
  ExosSsh2Enabled,
  ExosTelnetDisabled,
  ExosAaaRequired,
  ExosVlanNaming,
  ExosVlanTagRequired,
  ExosLagLacp,
  ExosEapsControlVlan,
  ExosStackingPriority,
  ExosMlagIsc,
  // Ported rules
  ExosIdleTimeout,
  ExosSnmpv3UserSecurity,
  ExosSnmpV1V2cDisabled,
  ExosLoginLockout,
  ExosLoginBanner,
  ExosDosProtection,
  ExosMacLearningLimit,
  ExosMacLocking,
  ExosDhcpSnooping,
  ExosDhcpTrustedPorts,
  ExosArpValidation,
  ExosSourceIpLockdown,
  ExosBgpAuthentication,
  ExosBgpMaxPrefix,
  ExosBgpRoutePolicy,
  ExosBgpRouterId,
  ExosBgpGracefulRestart,
  ExosOspfAuthentication,
  ExosOspfRouterId,
  ExosOspfPassive,
  ExosSflow,
  ExosDot1xEnabled,
  ExosNetloginPorts,
];
