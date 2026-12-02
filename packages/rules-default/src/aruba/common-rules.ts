// packages/rules-default/src/aruba/common-rules.ts
// Common rules applicable to all Aruba platforms (AOS-CX, AOS-Switch, WLC)

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context } from '@sentriflow/core';
import { hasChildCommand, getChildCommand, findStanzas } from '@sentriflow/core/helpers/aruba';
import { failAbsent, failAt, generalTags, indexOf, passAt, textOf, wordsOf } from './ported-shared';
import { maskSecretLine } from '../common/secret-storage';

// =============================================================================
// Security Rules
// =============================================================================

/**
 * ARU-SEC-001: SSH must be enabled for secure management access.
 * Applies to: AOS-CX, AOS-Switch
 */
export const SshEnabled: IRule = {
  id: 'ARU-SEC-001',
  selector: 'ssh',
  vendor: ['aruba-aoscx', 'aruba-aosswitch', 'aruba-wlc'],
  category: 'Session-Management',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable SSH server for secure remote management. Disable telnet if enabled.',
    security: {
      cwe: ['CWE-319'],
    },
    tags: [
      { type: 'general', label: 'management-access' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    // If we found an 'ssh' node, SSH is likely configured
    const nodeId = node.id.toLowerCase();

    // Check for SSH server enabled patterns
    if (
      nodeId.includes('ssh server') ||
      nodeId === 'ip ssh' ||
      nodeId.includes('ssh server-enabled')
    ) {
      return {
        passed: true,
        message: 'SSH is enabled.',
        ruleId: 'ARU-SEC-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'SSH configuration found.',
      ruleId: 'ARU-SEC-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * ARU-SEC-002: SNMP community string must not be default values.
 * Applies to: AOS-CX, AOS-Switch, WLC
 */
export const SnmpNotDefault: IRule = {
  id: 'ARU-SEC-002',
  selector: 'snmp-server',
  vendor: ['aruba-aoscx', 'aruba-aosswitch', 'aruba-wlc'],
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Change SNMP community string from default "public" or "private" values.',
    security: {
      cwe: ['CWE-798'],
      cvssScore: 5.9,
    },
    tags: [
      { type: 'general', label: 'snmp' },
      { type: 'general', label: 'default-credentials' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    const nodeId = node.id.toLowerCase();

    // Check for default community strings
    if (nodeId.includes('community')) {
      const match = node.id.match(/community\s+["']?(\w+)["']?/i);
      const community = match?.[1]?.toLowerCase();

      if (community && (community === 'public' || community === 'private')) {
        return {
          passed: false,
          message: `Default SNMP community "${community}" detected. Use a complex community string.`,
          ruleId: 'ARU-SEC-002',
          nodeId: node.id,
          level: 'error',
          loc: node.loc,
        };
      }
    }

    return {
      passed: true,
      message: 'SNMP community is not a default value.',
      ruleId: 'ARU-SEC-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * ARU-SEC-003: Telnet should be disabled in favor of SSH.
 * Applies to: AOS-CX, AOS-Switch, ArubaOS (WLC)
 *
 * A statement that starts with "telnet" (AOS-Switch "telnet-server", AOS-CX
 * "telnet server vrf <vrf>", ArubaOS "telnet cli") enables Telnet and fails.
 * AOS-Switch runs the Telnet server by default and writes "no telnet-server"
 * when it is off, so an AOS-Switch configuration with neither line fails once,
 * marked absent (docs/vendor-defaults.md). Telnet is off by default on AOS-CX
 * and ArubaOS, so an absent setting passes there.
 */
export const TelnetDisabled: IRule = {
  id: 'ARU-SEC-003',
  vendor: ['aruba-aoscx', 'aruba-aosswitch', 'aruba-wlc'],
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable telnet and use SSH for secure remote management (AOS-Switch: "no telnet-server").',
    security: {
      cwe: ['CWE-319'],
      cvssScore: 7.5,
    },
    tags: [
      { type: 'general', label: 'cleartext' },
      { type: 'general', label: 'insecure-protocol' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const text = textOf(node);

    if (text.startsWith('telnet')) {
      return failAt('ARU-SEC-003', node, 'Telnet is enabled. Consider disabling and using SSH instead.', 'warning');
    }
    if (/^no telnet-server\b/.test(text)) {
      return passAt('ARU-SEC-003', node, 'Telnet server is disabled.');
    }

    // AOS-Switch default: judged once, at the first statement, when neither
    // "telnet-server" nor "no telnet-server" is present.
    const index = indexOf(context);
    if (!index || index.statements[0] !== node || index.platform !== 'aosswitch') return [];
    const configured = index.statements.some((s) => /^(no )?telnet-server\b/.test(textOf(s)));
    if (configured) return [];
    return failAbsent(
      'ARU-SEC-003',
      node,
      'Telnet is enabled by default on AOS-Switch; the configuration does not disable it. Use "no telnet-server" and SSH.',
      'warning'
    );
  },
};

// =============================================================================
// NTP/Time Rules
// =============================================================================

/**
 * ARU-NTP-001: NTP server must be configured for time synchronization.
 * Applies to: AOS-CX, AOS-Switch, WLC
 */
export const NtpConfigured: IRule = {
  id: 'ARU-NTP-001',
  selector: 'ntp',
  vendor: ['aruba-aoscx', 'aruba-aosswitch', 'aruba-wlc'],
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure NTP server for accurate time synchronization.',
    security: {
      cwe: ['CWE-778'],
    },
    tags: [
      { type: 'general', label: 'time-sync' },
      { type: 'general', label: 'logging' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    const nodeId = node.id.toLowerCase();

    // Check for NTP server configuration
    if (nodeId.includes('ntp server') || nodeId.includes('ntp enable')) {
      return {
        passed: true,
        message: 'NTP is configured.',
        ruleId: 'ARU-NTP-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'NTP configuration found.',
      ruleId: 'ARU-NTP-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * ARU-NTP-002: SNTP configuration check for AOS-Switch.
 * Applies to: AOS-Switch
 */
export const SntpConfigured: IRule = {
  id: 'ARU-NTP-002',
  selector: 'sntp',
  vendor: ['aruba-aoscx', 'aruba-aosswitch', 'aruba-wlc'],
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure SNTP server for time synchronization.',
  },
  check: (node: ConfigNode): RuleResult => {
    const nodeId = node.id.toLowerCase();

    if (nodeId.includes('sntp server') || nodeId.includes('sntp unicast')) {
      return {
        passed: true,
        message: 'SNTP is configured.',
        ruleId: 'ARU-NTP-002',
        nodeId: maskSecretLine(node),
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'SNTP configuration found.',
      ruleId: 'ARU-NTP-002',
      nodeId: maskSecretLine(node),
      level: 'info',
      loc: node.loc,
    };
  },
};

// =============================================================================
// Logging Rules
// =============================================================================

/**
 * ARU-LOG-001: Logging/syslog must be configured.
 * Applies to: AOS-CX, AOS-Switch, WLC
 */
export const LoggingConfigured: IRule = {
  id: 'ARU-LOG-001',
  selector: 'logging',
  vendor: ['aruba-aoscx', 'aruba-aosswitch', 'aruba-wlc'],
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure logging to a syslog server for audit trails and troubleshooting.',
    security: {
      cwe: ['CWE-778'],
    },
    tags: [
      { type: 'general', label: 'logging' },
      { type: 'general', label: 'audit' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    const nodeId = node.id.toLowerCase();

    // Check for logging server or destination
    if (
      nodeId.match(/logging\s+\d+\.\d+\.\d+\.\d+/) ||
      nodeId.includes('logging host') ||
      nodeId.includes('logging server')
    ) {
      return {
        passed: true,
        message: 'Logging server is configured.',
        ruleId: 'ARU-LOG-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Logging configuration found.',
      ruleId: 'ARU-LOG-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// =============================================================================
// AAA Rules
// =============================================================================

/**
 * ARU-AAA-001: AAA authentication should be configured.
 * Applies to: AOS-CX, AOS-Switch, WLC
 */
export const AaaConfigured: IRule = {
  id: 'ARU-AAA-001',
  selector: 'aaa',
  vendor: ['aruba-aoscx', 'aruba-aosswitch', 'aruba-wlc'],
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure AAA authentication using RADIUS or TACACS+ for centralized user management.',
    security: {
      cwe: ['CWE-287'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'aaa' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    const nodeId = node.id.toLowerCase();

    // Check for AAA authentication configuration
    if (
      nodeId.includes('aaa authentication') ||
      nodeId.includes('aaa group server') ||
      nodeId.includes('aaa profile')
    ) {
      return {
        passed: true,
        message: 'AAA authentication is configured.',
        ruleId: 'ARU-AAA-001',
        nodeId: maskSecretLine(node),
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'AAA configuration found.',
      ruleId: 'ARU-AAA-001',
      nodeId: maskSecretLine(node),
      level: 'info',
      loc: node.loc,
    };
  },
};

// =============================================================================
// RADIUS/TACACS+ Rules
// =============================================================================

/**
 * Whether a `radius-server` / `tacacs-server` statement lacks its shared
 * secret. Only `host` statements name a server (`key`, `timeout`, ... are
 * settings). A host has its key inline (AOS-CX `key ciphertext|plaintext <k>`,
 * AOS-Switch `key "<k>"`), as a `key` child, or from a global
 * `<kind>-server key` statement (top level, or nested under a host line when
 * the text has no indentation). Undefined for a statement that is not a host.
 */
const serverKeyMissing = (
  node: ConfigNode,
  context: Context | undefined,
  kind: 'radius' | 'tacacs'
): boolean | undefined => {
  const words = wordsOf(node);
  if (words[0] !== `${kind}-server` || words[1] !== 'host') return undefined;
  // AOS-Switch with `encrypt-credentials` writes `encrypted-key` instead of `key`
  const rest = words.slice(2);
  if (rest.includes('key') || rest.includes('encrypted-key') || hasChildCommand(node, 'key')) return false;
  const globalKeys = [`${kind}-server key `, `${kind}-server encrypted-key `];
  const isGlobalKey = (s: ConfigNode): boolean => globalKeys.some((g) => textOf(s).startsWith(g));
  // Text with no indented line at all nests the global key line under the
  // host line above it, so look one level down as well.
  return !indexOf(context)?.statements.some((s) => isGlobalKey(s) || s.children.some(isGlobalKey));
};

/**
 * ARU-RAD-001: RADIUS server must have a key configured.
 * Applies to: AOS-CX, AOS-Switch, WLC
 */
export const RadiusKeyConfigured: IRule = {
  id: 'ARU-RAD-001',
  selector: 'radius-server',
  vendor: ['aruba-aoscx', 'aruba-aosswitch', 'aruba-wlc'],
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure a shared secret key for RADIUS server communication.',
    security: {
      cwe: ['CWE-798'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'radius' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const missing = serverKeyMissing(node, context, 'radius');
    if (missing === undefined) {
      return passAt('ARU-RAD-001', node, 'Not a RADIUS server host statement.');
    }

    if (missing) {
      return {
        passed: false,
        message: 'RADIUS server missing shared secret key.',
        ruleId: 'ARU-RAD-001',
        nodeId: maskSecretLine(node),
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'RADIUS server has key configured.',
      ruleId: 'ARU-RAD-001',
      nodeId: maskSecretLine(node),
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * ARU-TAC-001: TACACS+ server must have a key configured.
 * Applies to: AOS-CX, AOS-Switch
 */
export const TacacsKeyConfigured: IRule = {
  id: 'ARU-TAC-001',
  selector: 'tacacs-server',
  vendor: ['aruba-aoscx', 'aruba-aosswitch', 'aruba-wlc'],
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure a shared secret key for TACACS+ server communication.',
    security: {
      cwe: ['CWE-798'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'tacacs' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const missing = serverKeyMissing(node, context, 'tacacs');
    if (missing === undefined) {
      return passAt('ARU-TAC-001', node, 'Not a TACACS+ server host statement.');
    }

    if (missing) {
      return {
        passed: false,
        message: 'TACACS+ server missing shared secret key.',
        ruleId: 'ARU-TAC-001',
        nodeId: maskSecretLine(node),
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'TACACS+ server has key configured.',
      ruleId: 'ARU-TAC-001',
      nodeId: maskSecretLine(node),
      level: 'info',
      loc: node.loc,
    };
  },
};

// =============================================================================
// Rules ported from the former commercial set (decision 0001 S3b)
// =============================================================================

/**
 * Login authentication that uses a remote server: AOS-CX
 * `aaa authentication login <list> group ...`, AOS-Switch
 * `aaa authentication <access> login|enable tacacs|radius ...`.
 */
const isRemoteAuthentication = (node: ConfigNode): boolean => {
  const words = wordsOf(node);
  if (words[0] !== 'aaa' || words[1] !== 'authentication') return false;
  return words[2] === 'login' ? words.includes('group') : words.slice(3).some((w) => w === 'tacacs' || w === 'radius');
};

/** Accounting sent to a server: AOS-CX `... group <name>`, AOS-Switch `... tacacs|radius|syslog`. */
const isRemoteAccounting = (node: ConfigNode): boolean => {
  const words = wordsOf(node);
  if (words[0] !== 'aaa' || words[1] !== 'accounting') return false;
  return words.slice(2).some((w) => w === 'group' || w === 'tacacs' || w === 'radius' || w === 'syslog');
};

/**
 * ARU-AAA-003: AAA accounting should be enabled.
 *
 * Judged when login authentication uses a remote server: without accounting
 * to a server, AOS-CX keeps its (always-on) local accounting only and
 * AOS-Switch keeps none. Reported once, at the first remote authentication
 * statement.
 */
export const AaaAccountingEnabled: IRule = {
  id: 'ARU-AAA-003',
  selector: 'aaa authentication',
  vendor: ['aruba-aoscx', 'aruba-aosswitch'],
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable AAA accounting: "aaa accounting all-mgmt default start-stop group <server-group>".',
    security: {
      cwe: ['CWE-778'],
    },
    tags: generalTags('logging', 'audit', 'aaa'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const index = indexOf(context);
    if (!index?.platform || !isRemoteAuthentication(node)) return [];
    if (index.statements.find(isRemoteAuthentication) !== node) return [];
    const accounting = index.statements.find(isRemoteAccounting);
    if (accounting) return passAt('ARU-AAA-003', accounting, 'AAA accounting is sent to a server.');
    return failAt(
      'ARU-AAA-003',
      node,
      'Login authentication uses a remote server, but no "aaa accounting" sends records to one; accounting stays on the switch (or is off).',
      'warning'
    );
  },
};

// =============================================================================
// Export all common Aruba rules
// =============================================================================

export const allArubaCommonRules: IRule[] = [
  SshEnabled,
  SnmpNotDefault,
  TelnetDisabled,
  NtpConfigured,
  SntpConfigured,
  LoggingConfigured,
  AaaConfigured,
  RadiusKeyConfigured,
  TacacsKeyConfigured,
  // Ported from the former commercial set (decision 0001 S3b)
  AaaAccountingEnabled,
];
