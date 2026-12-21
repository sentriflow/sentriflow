// packages/rules-default/src/aruba/aosswitch-rules.ts
// Aruba AOS-Switch (ProVision) specific rules for ProCurve/Aruba legacy switches

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context } from '@sentriflow/core';
import {
  parseInteger,
  isDefaultVlan,
  startsWithIgnoreCase,
  includesIgnoreCase,
} from '@sentriflow/core';
import {
  getChildCommand,
  getAosSwitchVlanName,
} from '@sentriflow/core/helpers/aruba';
import {
  configWide,
  descendantsOf,
  failAbsent,
  failAt,
  generalTags,
  indexOf,
  NTP_SERVER,
  passAt,
  SNTP_SERVER,
  textOf,
} from './ported-shared';
import {
  isPlaceholderSecret,
  judgeWholeConfig,
  maskedFindingPath,
  walkStatements,
  type SecretFinding,
} from '../common/secret-storage';

// =============================================================================
// VLAN Rules
// =============================================================================

/**
 * AOSSW-L2-001: VLANs should have descriptive names.
 */
export const AosSwitchVlanName: IRule = {
  id: 'AOSSW-L2-001',
  selector: 'vlan',
  vendor: 'aruba-aosswitch',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add a name to VLANs for documentation using "name <vlan-name>".',
  },
  check: (node: ConfigNode): RuleResult => {
    const match = node.id.match(/vlan\s+(\d+)/i);
    const vlanIdStr = match?.[1];
    if (!vlanIdStr) {
      return { passed: true, message: 'Not a VLAN definition.', ruleId: 'AOSSW-L2-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const vlanId = parseInteger(vlanIdStr);

    // Skip VLAN 1 (default)
    if (vlanId === null || isDefaultVlan(vlanId)) {
      return { passed: true, message: 'Default VLAN 1.', ruleId: 'AOSSW-L2-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const vlanName = getAosSwitchVlanName(node);
    if (!vlanName) {
      return {
        passed: false,
        message: `VLAN ${vlanId} has no name configured.`,
        ruleId: 'AOSSW-L2-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `VLAN ${vlanId} has name "${vlanName}".`,
      ruleId: 'AOSSW-L2-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/** Check membership without expanding ranges or inferring a switch's port topology. */
const hasPortAssignment = (line: string): boolean => {
  const list = /^(?:tagged|untagged)\s+(.+)$/.exec(line)?.[1];
  return list?.split(',').some((entry) => {
    // Port numbers, chassis slots, stack members and trunk names.
    const range = /^(trk|(?:\d+\/)?[a-z]?)(\d+)(?:\s*-\s*(trk|(?:\d+\/)?[a-z]?)(\d+))?$/.exec(entry.trim());
    if (!range) return false;
    const [, startType, start, endType, end] = range;
    if (endType === undefined) return true;
    if ((startType === 'trk') !== (endType === 'trk')) return false;
    return startType !== endType || Number(start) <= Number(end);
  }) ?? false;
};

/**
 * AOSSW-L2-002: VLANs should have ports assigned.
 */
export const AosSwitchVlanHasPorts: IRule = {
  id: 'AOSSW-L2-002',
  selector: 'vlan',
  vendor: 'aruba-aosswitch',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add ports to VLAN using "tagged" or "untagged" commands.',
  },
  check: (node: ConfigNode): RuleResult => {
    const header = textOf(node);
    const match = /^vlan (\d+)(?: |$)/.exec(header);
    if (!match) {
      return { passed: true, message: 'Not a VLAN definition.', ruleId: 'AOSSW-L2-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const vlanId = Number(match[1]);

    // Skip VLAN 1 (usually has all unassigned ports)
    if (isDefaultVlan(vlanId)) {
      return { passed: true, message: 'Default VLAN 1.', ruleId: 'AOSSW-L2-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const inline = header.slice(match[0].length);
    if (!hasPortAssignment(inline) && !node.children.some((child) => hasPortAssignment(textOf(child)))) {
      return {
        passed: false,
        message: `VLAN ${vlanId} has no ports assigned.`,
        ruleId: 'AOSSW-L2-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `VLAN ${vlanId} has ports assigned.`,
      ruleId: 'AOSSW-L2-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// =============================================================================
// Security Rules
// =============================================================================

/**
 * The statements the device wrote at the start of a line, in order. The parser
 * nests the lines after a block starter under it and keeps some indented lines
 * at the top level, so the tree does not say what is top-level; the indentation
 * of the raw line does (a block body is indented in every export).
 */
const unindentedLines = (statements: ConfigNode[]): ConfigNode[] =>
  statements
    .flatMap((statement) => [statement, ...descendantsOf(statement)])
    .filter((node) => node.type !== 'virtual_root' && !/^\s/.test(node.rawText));

/**
 * Whether the configuration shows credentials. By default the switch keeps
 * usernames and passwords apart from the configuration file; the top-level
 * `include-credentials` shows them, and `no include-credentials` hides them
 * again, so the last of the two decides. Only the bare command is read.
 */
const credentialsShown = (statements: ConfigNode[]): boolean => {
  let shown = false;
  for (const statement of statements) {
    const text = textOf(statement);
    if (text === 'include-credentials') shown = true;
    else if (text === 'no include-credentials') shown = false;
  }
  return shown;
};

/**
 * Check of AOSSW-SEC-001 and AOSSW-SEC-002. It judges only a configuration that
 * has `include-credentials`: without it the password lines are not written, so
 * their absence says nothing. With it, a top-level `password <kind> ...` line
 * (`encrypted-password <kind> ...` after `encrypt-credentials`, as real
 * exports write it) shows the password is set; none means it is not.
 */
const passwordCheck = (id: string, kind: 'manager' | 'operator', level: RuleResult['level']) => {
  const shown = new RegExp(`^(?:encrypted-)?password ${kind}(?: |$)`);
  return configWide('aosswitch', (all, anchor, context: Context) => {
    const statements = unindentedLines(all);
    if (!credentialsShown(statements)) return [];
    const found = statements.find((s) => shown.test(textOf(s)));
    // Anchored at the first statement: the core masks the word after `encrypted-password` in a message.
    if (found) return passAt(id, anchor, `${kind === 'manager' ? 'Manager' : 'Operator'} password is configured.`, context);
    return failAbsent(
      id,
      anchor,
      `No ${kind} password is configured, although "include-credentials" makes the configuration show the passwords that are set. Set one with "password ${kind}".`,
      level, context
    );
  });
};

/**
 * AOSSW-SEC-001: A manager password should be configured.
 * Applies to: AOS-Switch. Judged only when the configuration has
 * `include-credentials` (see `passwordCheck`).
 */
export const AosSwitchManagerPassword: IRule = {
  id: 'AOSSW-SEC-001',
  vendor: 'aruba-aosswitch',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure a manager password for administrative access.',
    security: {
      cwe: ['CWE-306'],
    },
  },
  scope: 'config',
  check: passwordCheck('AOSSW-SEC-001', 'manager', 'error'),
};

/**
 * AOSSW-SEC-002: An operator password should be configured.
 * Applies to: AOS-Switch. Judged only when the configuration has
 * `include-credentials` (see `passwordCheck`).
 */
export const AosSwitchOperatorPassword: IRule = {
  id: 'AOSSW-SEC-002',
  vendor: 'aruba-aosswitch',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure an operator password for read-only access.',
    security: {
      cwe: ['CWE-306'],
    },
  },
  scope: 'config',
  check: passwordCheck('AOSSW-SEC-002', 'operator', 'warning'),
};

/**
 * AOSSW-SEC-003: SSH should be enabled.
 * Applies to: AOS-Switch.
 *
 * The SSH server is on by default and the configuration shows only
 * `no ip ssh` when it is off (docs/vendor-defaults.md), so that line fails and
 * a recognised AOS-Switch configuration without it passes.
 */
export const AosSwitchSshEnabled: IRule = {
  id: 'AOSSW-SEC-003',
  vendor: 'aruba-aosswitch',
  category: 'Session-Management',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Remove "no ip ssh" (or enter "ip ssh") so the SSH server runs, and disable Telnet ("no telnet-server").',
    security: {
      cwe: ['CWE-319'],
    },
  },
  scope: 'config',
  check: configWide('aosswitch', (statements, anchor, context: Context) => {
    const disabled = statements.find((s) => textOf(s) === 'no ip ssh');
    if (disabled) {
      return failAt(
        'AOSSW-SEC-003',
        disabled,
        'SSH server is disabled ("no ip ssh"). Enable it with "ip ssh" and disable Telnet.',
        'error'
      );
    }
    return passAt('AOSSW-SEC-003', anchor, 'SSH server is on (the AOS-Switch default).', context);
  }),
};

// =============================================================================
// Spanning Tree Rules
// =============================================================================

/**
 * AOSSW-STP-001: Spanning tree should be enabled.
 */
export const AosSwitchSpanningTree: IRule = {
  id: 'AOSSW-STP-001',
  scope: 'config',
  vendor: 'aruba-aosswitch',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable spanning-tree for loop prevention.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const index = indexOf(context);
    if (!index || index.statements[0] !== node || (index.platform && index.platform !== 'aosswitch')) return [];
    const setting = unindentedLines(index.statements).findLast((line) => /^(no )?spanning-tree$/.test(textOf(line)));
    if (!setting) return [];
    return textOf(setting) === 'no spanning-tree'
      ? failAt('AOSSW-STP-001', setting, 'Spanning-tree is disabled. Enable for loop prevention.', 'warning')
      : passAt('AOSSW-STP-001', setting, 'Spanning-tree is enabled.', context);
  },
};

// =============================================================================
// Trunk (LAG) Rules
// =============================================================================

/**
 * AOSSW-TRUNK-001: Trunks should use LACP.
 */
export const AosSwitchTrunkLacp: IRule = {
  id: 'AOSSW-TRUNK-001',
  selector: 'trunk',
  vendor: 'aruba-aosswitch',
  category: 'Link-Aggregation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure trunk with LACP for dynamic aggregation: "trunk <ports> <name> lacp".',
  },
  check: (node: ConfigNode): RuleResult => {
    const nodeId = node.id;

    if (!includesIgnoreCase(nodeId, 'lacp')) {
      return {
        passed: false,
        message: 'Trunk is not using LACP. Consider using LACP for dynamic link aggregation.',
        ruleId: 'AOSSW-TRUNK-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Trunk is using LACP.',
      ruleId: 'AOSSW-TRUNK-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// =============================================================================
// Management Rules
// =============================================================================

/**
 * AOSSW-MGMT-001: Management VLAN should have IP address.
 */
export const AosSwitchMgmtVlanIp: IRule = {
  id: 'AOSSW-MGMT-001',
  scope: 'config',
  vendor: 'aruba-aosswitch',
  category: 'IP-Addressing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure IP address on management VLAN for remote access.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const index = indexOf(context);
    if (!index || index.statements[0] !== node || (index.platform && index.platform !== 'aosswitch')) return [];
    const lines = unindentedLines(index.statements);
    const setting = lines.findLast((line) => /^(no )?management-vlan( |$)/.test(textOf(line)));
    if (!setting || setting.params.length !== 2 || textOf(setting).startsWith('no ')) return [];
    const target = setting.params[1]?.toLowerCase();
    if (!target) return [];
    const vlans = new Map<string, { block: ConfigNode; name?: string; address?: ConfigNode }>();
    for (const line of lines) {
      const deleted = /^no vlan (\d+)$/.exec(textOf(line))?.[1];
      if (deleted) {
        vlans.delete(deleted);
        continue;
      }
      const id = line.params[1];
      if (!id || !/^vlan \d+$/.test(textOf(line))) continue;
      const vlan = vlans.get(id) ?? { block: line };
      for (const child of line.children) {
        const text = textOf(child);
        if (/^name /.test(text)) vlan.name = child.params[1]?.toLowerCase();
        if (text === 'no name') delete vlan.name;
        if (/^(no ip address|ip address .+)$/.test(text)) vlan.address = child;
      }
      vlans.set(id, vlan);
    }
    const selected = /^\d+$/.test(target) ? vlans.get(target) : [...vlans.values()].find((vlan) => vlan.name === target);
    if (!selected) return [];
    const { block: vlan, address } = selected;
    return address && !textOf(address).startsWith('no ')
      ? passAt('AOSSW-MGMT-001', vlan, 'Management VLAN has an IPv4 address setting.', context)
      : failAt('AOSSW-MGMT-001', vlan, 'Management VLAN has no IPv4 address setting.', 'info');
  },
};

/** A top-level console timer line: `[no] console inactivity-timer <minutes>` or `[no] console idle-timeout <seconds>`. */
const CONSOLE_TIMER = /^(no )?console (inactivity-timer|idle-timeout)(?: (\d+))?$/;

/**
 * AOSSW-MGMT-002: Console idle timeout should be configured.
 * Applies to: AOS-Switch.
 *
 * Reads the top-level `console inactivity-timer <minutes>` (the command the
 * hardening guide names) and `console idle-timeout <seconds>` (the form in
 * exports). The last line of each command counts; the `no` form and 0 turn it
 * off. A timeout in force on either command passes. A timer line that is off
 * fails at that line; a recognised AOS-Switch configuration with no timer line
 * fails once, marked absent. `console idle-timeout serial-usb <seconds>` is the
 * timer of the serial and USB console only and is not read. A fragment with no
 * AOS-Switch marker and no timer line gets no result.
 */
export const AosSwitchConsoleTimeout: IRule = {
  id: 'AOSSW-MGMT-002',
  vendor: 'aruba-aosswitch',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure a console inactivity timer, for example "console inactivity-timer 5".',
    security: {
      cwe: ['CWE-613'],
    },
  },
  scope: 'config',
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const index = indexOf(context);
    const anchor = index?.statements[0];
    if (!index || anchor !== node) return [];

    // Last line of each command; `inForce` is its value in minutes or seconds.
    const last = new Map<string, { statement: ConfigNode; inForce: boolean }>();
    let lastLine: ConfigNode | undefined;
    for (const statement of unindentedLines(index.statements)) {
      const match = textOf(statement).match(CONSOLE_TIMER);
      const command = match?.[2];
      if (!match || !command) continue;
      last.set(command, { statement, inForce: !match[1] && Number(match[3] ?? '0') > 0 });
      lastLine = statement;
    }
    if (index.platform !== 'aosswitch' && !(index.platform === undefined && lastLine)) return [];

    const inForce = [...last.values()].filter((t) => t.inForce);
    const chosen = inForce[inForce.length - 1] ?? undefined;
    if (chosen) {
      return passAt('AOSSW-MGMT-002', chosen.statement, `A console timeout is configured ("${textOf(chosen.statement)}").`, context);
    }
    if (lastLine) {
      return failAt(
        'AOSSW-MGMT-002',
        lastLine,
        `The console timeout is turned off ("${textOf(lastLine)}"). Set "console inactivity-timer 5" so an idle console session closes.`,
        'warning'
      );
    }
    return failAbsent(
      'AOSSW-MGMT-002',
      anchor,
      'No console timeout is configured ("console inactivity-timer" or "console idle-timeout"), so an idle console session may stay open. Set "console inactivity-timer 5".',
      'warning', context
    );
  },
};

// =============================================================================
// Time Synchronization Rules
// =============================================================================

/** SNTP modes that learn the server without a configured address. */
const SNTP_LEARNED_MODE = /^sntp (dhcp|broadcast)$/;
/** TimeP with a DHCP-provided or configured server. */
const TIMEP = /^ip timep (dhcp|manual \S+)/;

/**
 * AOSSW-TIME-001: Time synchronization should be configured.
 * Applies to: AOS-Switch.
 *
 * A time server is `ntp server <address>`,
 * `sntp server priority <n> <address>` or `sntp server <address>`, also where the parser nests it under
 * the block before it (`timesync ntp`). SNTP that learns its server by DHCP or
 * broadcast (`timesync sntp` with `sntp dhcp` or `sntp broadcast`) and TimeP
 * (`ip timep dhcp` or `ip timep manual <address>`) also pass. A recognised
 * AOS-Switch configuration with none of these fails once, marked absent.
 * Whether SNTP servers are in use is ARU-NTP-002's.
 */
export const AosSwitchTimesync: IRule = {
  id: 'AOSSW-TIME-001',
  vendor: 'aruba-aosswitch',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation:
      'Configure a time server: "sntp server priority 1 <address>" with "timesync sntp" and "sntp unicast", or "ntp server <address>".',
  },
  scope: 'config',
  check: configWide('aosswitch', (statements, anchor, context: Context) => {
    // The parser nests the unindented lines after a top-level block such as
    // `timesync ntp` (`ntp server`, `ip timep`) under it, so read one level down.
    const lines = statements.flatMap((s) => [s, ...s.children]);
    const server = lines.find((s) => NTP_SERVER.test(textOf(s)) || SNTP_SERVER.test(textOf(s)));
    if (server) return passAt('AOSSW-TIME-001', server, 'Time server is configured.', context);
    const sntpMode = statements.some((s) => textOf(s) === 'timesync sntp')
      ? statements.find((s) => SNTP_LEARNED_MODE.test(textOf(s)))
      : undefined;
    if (sntpMode) return passAt('AOSSW-TIME-001', sntpMode, 'SNTP learns its time server by DHCP or broadcast.', context);
    const timep = lines.find((s) => TIMEP.test(textOf(s)));
    if (timep) return passAt('AOSSW-TIME-001', timep, 'TimeP time synchronization is configured.', context);
    return failAbsent(
      'AOSSW-TIME-001',
      anchor,
      'No time server is configured ("ntp server <address>" or "sntp server priority <n> <address>").',
      'warning', context
    );
  }),
};

// =============================================================================
// Ported rules
// =============================================================================

/**
 * ARU-HTTP-001: HTTP server should be disabled in favor of HTTPS.
 *
 * AOS-Switch: plaintext web management (WebAgent over HTTP, port 80) is on by
 * default; "no web-management" (or "no web-management plaintext") turns it
 * off. AOS-CX has no HTTP server and ArubaOS serves its web UI over HTTPS, so
 * the rule applies to AOS-Switch only.
 */
export const HttpDisabled: IRule = {
  id: 'ARU-HTTP-001',
  vendor: 'aruba-aosswitch',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable plaintext web management and use HTTPS only: "no web-management plaintext" (or "no web-management") and "web-management ssl".',
    security: {
      cwe: ['CWE-319'],
    },
    tags: generalTags('cleartext', 'web-management'),
  },
  scope: 'config',
  check: configWide('aosswitch', (statements, anchor, context: Context) => {
    const disabled = statements.find((s) => ['no web-management', 'no web-management plaintext'].includes(textOf(s)));
    if (disabled) return passAt('ARU-HTTP-001', disabled, 'Plaintext web management (HTTP) is disabled.', context);
    const enabled = statements.find((s) => textOf(s) === 'web-management' || textOf(s) === 'web-management plaintext');
    if (enabled) {
      return failAt('ARU-HTTP-001', enabled, 'Plaintext web management (HTTP) is enabled. Disable it and use HTTPS only.', 'warning');
    }
    return failAbsent(
      'ARU-HTTP-001',
      anchor,
      'Plaintext web management (HTTP, port 80) is enabled by default; the configuration does not disable it. Use "no web-management plaintext" and HTTPS.',
      'warning', context
    );
  }),
};

// =============================================================================
// Secret storage
// =============================================================================

/** Keywords that take one argument: their argument is a name or a number, never a secret keyword. */
const AOSSW_ARGUMENT_KEYWORDS: ReadonlySet<string> = new Set([
  'host',
  'user-name',
  'identity',
  'supplicant',
  'key-id',
  'authentication-mode',
  'key-chain',
  'key',
  'ckn',
]);

/** The plain-text credential an AOS-Switch line carries, if any. */
const aosSwitchPlainSecret = (node: ConfigNode, ancestors: readonly ConfigNode[]): { label: string; index: number } | null => {
  const p = node.params.map((w) => w.toLowerCase());
  const [p0, p1] = p;
  // Index of the word after keyword `word`, looking at keyword positions only:
  // the argument of "user-name", "identity", "host" ... is a name, so a user
  // named "plaintext" or an identity named "secret" is skipped.
  const after = (word: string, from = 1): number => {
    for (let i = from; i < p.length; i++) {
      if (p[i] === word) return i + 1 < p.length ? i + 1 : -1;
      if (AOSSW_ARGUMENT_KEYWORDS.has(p[i] ?? '')) i++;
    }
    return -1;
  };
  let index = -1;
  let label = '';
  if (p0 === 'radius-server' || p0 === 'tacacs-server') {
    index = after('key');
    label = p0 === 'radius-server' ? 'RADIUS key' : 'TACACS+ key';
  } else if (p0 === 'sntp') {
    index = after('key-value');
    label = 'SNTP authentication key';
  } else if (p0 === 'aaa' && p1 === 'port-access') {
    index = after('secret', 2);
    label = '802.1X supplicant secret';
  } else if (p0 === 'key-string' && ancestors.some((a) => startsWithIgnoreCase(a.id, 'key-chain'))) {
    index = after('key-string', 0);
    label = 'Key chain key-string';
  } else if (p0 === 'key-chain') {
    // One-line form: key-chain "<name>" key <id> key-string <value>
    index = after('key-string', 0);
    label = 'Key chain key-string';
  } else if (p.includes('pre-shared-key')) {
    index = after('cak', p.indexOf('pre-shared-key') + 1);
    label = 'MACsec CAK';
  } else if (p0 === 'password') {
    index = after('plaintext', 2);
    label = `Local ${p1 ?? ''} password`.replace(/\s+/g, ' ');
  }
  return index < 0 ? null : { label, index };
};

/**
 * AOSSW-SEC-004: credentials shown in the configuration must be encrypted
 * (Aruba AOS-Switch).
 *
 * With "include-credentials" the switch writes RADIUS/TACACS+ keys, the SNTP
 * key, 802.1X secrets, key-chain keys, the MACsec CAK and local passwords
 * into the configuration; without "encrypt-credentials" they appear in plain
 * text ("key", "key-value", "secret", "key-string", "cak", "plaintext")
 * instead of their "encrypted-..." forms.
 */
export const AosSwitchSecretStorage: IRule = {
  id: 'AOSSW-SEC-004',
  vendor: 'aruba-aosswitch',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Credentials in the configuration must be encrypted ("encrypt-credentials"), not plain text',
    remediation:
      'Enable credential encryption with a site-specific key: "encrypt-credentials pre-shared-key plaintext <key>" (or "hex <64-hex>"); without a pre-shared key the switch uses a key common to all Aruba switches. Keys are then stored as "encrypted-key", "encrypted-secret" and "encrypted-password". Alternatively keep credentials out of the configuration with "no include-credentials".',
    security: {
      cwe: ['CWE-256'],
    },
    tags: generalTags('password-storage', 'cleartext', 'encryption'),
  },
  scope: 'config',
  check: judgeWholeConfig('AOSSW-SEC-004', 'No credential is stored in plain text.', (ast, scope, context) => {
    const findings: SecretFinding[] = [];
    let encrypted = false;
    walkStatements(ast, (node, ancestors) => {
      if (/^encrypt-credentials\b/i.test(node.id)) {
        encrypted = true;
        return;
      }
      const secret = aosSwitchPlainSecret(node, ancestors);
      const value = secret ? node.params[secret.index] : undefined;
      if (!secret || value === undefined || isPlaceholderSecret(value)) return;
      // Fail closed: the mask runs from the value (or a secret before it) to the end of the line
      const masked = maskedFindingPath([node], 0, secret.index, context);
      findings.push({
        node,
        level: 'error',
        message: `${secret.label} is stored in plain text: "${masked}". Enable "encrypt-credentials" with a site pre-shared key so it is stored encrypted.`,
        masked,
      });
    });
    if (!encrypted && !scope.snippet) {
      for (const f of findings) f.message += ' This configuration has no "encrypt-credentials".';
    }
    return findings;
  }),
};

// =============================================================================
// Export all AOS-Switch rules
// =============================================================================

export const allAosSwitchRules: IRule[] = [
  AosSwitchVlanName,
  AosSwitchVlanHasPorts,
  AosSwitchManagerPassword,
  AosSwitchOperatorPassword,
  AosSwitchSshEnabled,
  AosSwitchSpanningTree,
  AosSwitchTrunkLacp,
  AosSwitchMgmtVlanIp,
  AosSwitchConsoleTimeout,
  AosSwitchTimesync,
  // Ported rules
  HttpDisabled,
  // Secret storage
  AosSwitchSecretStorage,
];
