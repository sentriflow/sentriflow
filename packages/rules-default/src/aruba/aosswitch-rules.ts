// packages/rules-default/src/aruba/aosswitch-rules.ts
// Aruba AOS-Switch (ProVision) specific rules for ProCurve/Aruba legacy switches

import type { IRule, ConfigNode, RuleResult, Context } from '@sentriflow/core';
import {
  parseInteger,
  isDefaultVlan,
  startsWithIgnoreCase,
  includesIgnoreCase,
} from '@sentriflow/core';
import {
  hasChildCommand,
  getChildCommand,
  getAosSwitchVlanName,
  getVlanTaggedPorts,
  getVlanUntaggedPorts,
} from '@sentriflow/core/helpers/aruba';
import { configWide, failAbsent, failAt, generalTags, NTP_SERVER, passAt, SNTP_SERVER, textOf } from './ported-shared';
import {
  isPlaceholderSecret,
  judgeWholeConfig,
  maskSecretLine,
  maskSecretParams,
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
    const match = node.id.match(/vlan\s+(\d+)/i);
    const vlanIdStr = match?.[1];
    if (!vlanIdStr) {
      return { passed: true, message: 'Not a VLAN definition.', ruleId: 'AOSSW-L2-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const vlanId = parseInteger(vlanIdStr);

    // Skip VLAN 1 (usually has all unassigned ports)
    if (vlanId === null || isDefaultVlan(vlanId)) {
      return { passed: true, message: 'Default VLAN 1.', ruleId: 'AOSSW-L2-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const tagged = getVlanTaggedPorts(node);
    const untagged = getVlanUntaggedPorts(node);

    if (tagged.length === 0 && untagged.length === 0) {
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
      message: `VLAN ${vlanId} has ${tagged.length} tagged and ${untagged.length} untagged ports.`,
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
 * AOSSW-SEC-001: Manager password must be configured.
 */
export const AosSwitchManagerPassword: IRule = {
  id: 'AOSSW-SEC-001',
  selector: 'password',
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
  check: (node: ConfigNode): RuleResult => {
    const nodeId = node.id;

    if (startsWithIgnoreCase(nodeId, 'password manager')) {
      return {
        passed: true,
        message: 'Manager password is configured.',
        ruleId: 'AOSSW-SEC-001',
        nodeId: maskSecretLine(node),
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Password configuration found.',
      ruleId: 'AOSSW-SEC-001',
      nodeId: maskSecretLine(node),
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * AOSSW-SEC-002: Operator password should be configured.
 */
export const AosSwitchOperatorPassword: IRule = {
  id: 'AOSSW-SEC-002',
  selector: 'password',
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
  check: (node: ConfigNode): RuleResult => {
    const nodeId = node.id;

    if (startsWithIgnoreCase(nodeId, 'password operator')) {
      return {
        passed: true,
        message: 'Operator password is configured.',
        ruleId: 'AOSSW-SEC-002',
        nodeId: maskSecretLine(node),
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Password configuration found.',
      ruleId: 'AOSSW-SEC-002',
      nodeId: maskSecretLine(node),
      level: 'info',
      loc: node.loc,
    };
  },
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
  check: configWide('aosswitch', (statements, anchor) => {
    const disabled = statements.find((s) => textOf(s) === 'no ip ssh');
    if (disabled) {
      return failAt(
        'AOSSW-SEC-003',
        disabled,
        'SSH server is disabled ("no ip ssh"). Enable it with "ip ssh" and disable Telnet.',
        'error'
      );
    }
    return passAt('AOSSW-SEC-003', anchor, 'SSH server is on (the AOS-Switch default).');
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
  selector: 'spanning-tree',
  vendor: 'aruba-aosswitch',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable spanning-tree for loop prevention.',
  },
  check: (node: ConfigNode): RuleResult => {
    const nodeId = node.id;

    // Check for no spanning-tree
    if (includesIgnoreCase(nodeId, 'no spanning-tree')) {
      return {
        passed: false,
        message: 'Spanning-tree is disabled. Enable for loop prevention.',
        ruleId: 'AOSSW-STP-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Spanning-tree is configured.',
      ruleId: 'AOSSW-STP-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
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
  selector: 'vlan',
  vendor: 'aruba-aosswitch',
  category: 'IP-Addressing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure IP address on management VLAN for remote access.',
  },
  check: (node: ConfigNode): RuleResult => {
    const match = node.id.match(/vlan\s+(\d+)/i);
    if (!match) {
      return { passed: true, message: 'Not a VLAN definition.', ruleId: 'AOSSW-MGMT-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // Check if VLAN has IP address
    if (hasChildCommand(node, 'ip address')) {
      return {
        passed: true,
        message: 'VLAN has IP address configured for management.',
        ruleId: 'AOSSW-MGMT-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'VLAN checked for management IP.',
      ruleId: 'AOSSW-MGMT-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * AOSSW-MGMT-002: Console idle timeout should be configured.
 */
export const AosSwitchConsoleTimeout: IRule = {
  id: 'AOSSW-MGMT-002',
  selector: 'console',
  vendor: 'aruba-aosswitch',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure console idle-timeout for security.',
    security: {
      cwe: ['CWE-613'],
    },
  },
  check: (node: ConfigNode): RuleResult => {
    const nodeId = node.id;

    if (includesIgnoreCase(nodeId, 'idle-timeout')) {
      // Check if timeout is 0 (disabled)
      const match = node.id.match(/idle-timeout\s+(\d+)/i);
      const timeoutValue = match?.[1];
      const timeout = timeoutValue ? parseInteger(timeoutValue) : null;
      if (timeout === 0) {
        return {
          passed: false,
          message: 'Console idle-timeout is disabled. Enable for security.',
          ruleId: 'AOSSW-MGMT-002',
          nodeId: node.id,
          level: 'warning',
          loc: node.loc,
        };
      }

      return {
        passed: true,
        message: 'Console idle-timeout is configured.',
        ruleId: 'AOSSW-MGMT-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Console configuration found.',
      ruleId: 'AOSSW-MGMT-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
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
  check: configWide('aosswitch', (statements, anchor) => {
    // The parser nests the unindented lines after a top-level block such as
    // `timesync ntp` (`ntp server`, `ip timep`) under it, so read one level down.
    const lines = statements.flatMap((s) => [s, ...s.children]);
    const server = lines.find((s) => NTP_SERVER.test(textOf(s)) || SNTP_SERVER.test(textOf(s)));
    if (server) return passAt('AOSSW-TIME-001', server, 'Time server is configured.');
    const sntpMode = statements.some((s) => textOf(s) === 'timesync sntp')
      ? statements.find((s) => SNTP_LEARNED_MODE.test(textOf(s)))
      : undefined;
    if (sntpMode) return passAt('AOSSW-TIME-001', sntpMode, 'SNTP learns its time server by DHCP or broadcast.');
    const timep = lines.find((s) => TIMEP.test(textOf(s)));
    if (timep) return passAt('AOSSW-TIME-001', timep, 'TimeP time synchronization is configured.');
    return failAbsent(
      'AOSSW-TIME-001',
      anchor,
      'No time server is configured ("ntp server <address>" or "sntp server priority <n> <address>").',
      'warning'
    );
  }),
};

// =============================================================================
// Rules ported from the former commercial set (decision 0001 S3b)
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
  check: configWide('aosswitch', (statements, anchor) => {
    const disabled = statements.find((s) => ['no web-management', 'no web-management plaintext'].includes(textOf(s)));
    if (disabled) return passAt('ARU-HTTP-001', disabled, 'Plaintext web management (HTTP) is disabled.');
    const enabled = statements.find((s) => textOf(s) === 'web-management' || textOf(s) === 'web-management plaintext');
    if (enabled) {
      return failAt('ARU-HTTP-001', enabled, 'Plaintext web management (HTTP) is enabled. Disable it and use HTTPS only.', 'warning');
    }
    return failAbsent(
      'ARU-HTTP-001',
      anchor,
      'Plaintext web management (HTTP, port 80) is enabled by default; the configuration does not disable it. Use "no web-management plaintext" and HTTPS.',
      'warning'
    );
  }),
};

// =============================================================================
// Secret storage (gecko#60)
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
  check: judgeWholeConfig('AOSSW-SEC-004', 'No credential is stored in plain text.', (ast, scope) => {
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
      // Fail closed: the mask runs from the value to the end of the line
      const masked = maskSecretParams(node.params, secret.index);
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
  // Ported from the former commercial set (decision 0001 S3b)
  HttpDisabled,
  // Secret storage (gecko#60)
  AosSwitchSecretStorage,
];
