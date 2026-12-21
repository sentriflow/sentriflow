// packages/rules-default/src/aruba/common-rules.ts
// Common rules applicable to all Aruba platforms (AOS-CX, AOS-Switch, WLC)

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context } from '@sentriflow/core';
import { documentOf } from '@sentriflow/core';
import { hasChildCommand, getChildCommand, findStanzas } from '@sentriflow/core/helpers/aruba';
import {
  configWide,
  configWideOn,
  failAbsent,
  failAt,
  generalTags,
  indexOf,
  isAosCxRemoteLogin,
  NTP_SERVER,
  passAt,
  SNTP_SERVER,
  textOf,
  usesAosCxRemoteManagementGroup,
  wordsOf,
} from './ported-shared';
import { maskSecretLine } from '../common/secret-storage';

// =============================================================================
// Security Rules
// =============================================================================

/**
 * ARU-SEC-001: SSH must be enabled for secure management access.
 * Applies to: AOS-CX.
 *
 * AOS-CX writes `ssh server vrf <vrf>` for each VRF the SSH server runs on, so
 * a recognised AOS-CX configuration with none fails once, marked absent
 * (docs/vendor-defaults.md). A `warning`, not an `error`: whether a factory
 * default writes `ssh server vrf mgmt` is unconfirmed (docs/corpus-results.md).
 * AOS-Switch `no ip ssh` is AOSSW-SEC-003's; ArubaOS (WLC) runs SSH by default
 * and is not judged.
 */
export const SshEnabled: IRule = {
  id: 'ARU-SEC-001',
  vendor: 'aruba-aoscx',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable the SSH server on the management VRF ("ssh server vrf mgmt") and disable Telnet if it is enabled.',
    security: {
      cwe: ['CWE-319'],
    },
    tags: [
      { type: 'general', label: 'management-access' },
      { type: 'general', label: 'encryption' },
    ],
  },
  scope: 'config',
  check: configWide('aoscx', (statements, anchor, context: Context) => {
    const enabled = statements.find((s) => /^ssh server vrf \S+$/.test(textOf(s)));
    if (enabled) return passAt('ARU-SEC-001', enabled, 'SSH server is enabled on a VRF.', context);
    return failAbsent(
      'ARU-SEC-001',
      anchor,
      'SSH server is not enabled on any VRF (no "ssh server vrf <vrf>"). Enable it on the management VRF.',
      'warning', context
    );
  }),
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
      return passAt('ARU-SEC-003', node, 'Telnet server is disabled.', context);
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
      'warning', context
    );
  },
};

// =============================================================================
// NTP/Time Rules
// =============================================================================

/**
 * ARU-NTP-001: NTP server must be configured for time synchronization.
 * Applies to: AOS-CX, ArubaOS (WLC).
 *
 * A recognised configuration with no `ntp server <address>` fails once, marked
 * absent. AOS-Switch time servers are AOSSW-TIME-001's.
 */
export const NtpConfigured: IRule = {
  id: 'ARU-NTP-001',
  vendor: ['aruba-aoscx', 'aruba-wlc'],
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
  scope: 'config',
  check: configWideOn(['aoscx', 'wlc'], (_platform, statements, anchor, context: Context) => {
    const server = statements.find((s) => NTP_SERVER.test(textOf(s)));
    if (server) return passAt('ARU-NTP-001', server, 'NTP server is configured.', context);
    return failAbsent('ARU-NTP-001', anchor, 'No NTP server is configured ("ntp server <address>").', 'warning', context);
  }),
};

/**
 * ARU-NTP-002: SNTP servers should be in use.
 * Applies to: AOS-Switch.
 *
 * `sntp server priority <n> <address>` servers are used only with
 * `timesync sntp` and `sntp unicast`; without either, the first server fails.
 * A configuration with no SNTP server gets no result (AOSSW-TIME-001 reports
 * a missing time server).
 */
export const SntpConfigured: IRule = {
  id: 'ARU-NTP-002',
  vendor: 'aruba-aosswitch',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "timesync sntp" and "sntp unicast" so the configured SNTP servers are used.',
  },
  scope: 'config',
  check: configWide('aosswitch', (statements, _p1, context: Context) => {
    const server = statements.find((s) => SNTP_SERVER.test(textOf(s)));
    if (!server) return [];
    const has = (text: string): boolean => statements.some((s) => textOf(s) === text);
    if (has('timesync sntp') && has('sntp unicast')) return passAt('ARU-NTP-002', server, 'SNTP servers are in use.', context);
    return failAt(
      'ARU-NTP-002',
      server,
      'SNTP servers are configured but not used: add "timesync sntp" and "sntp unicast".',
      'warning'
    );
  }),
};

// =============================================================================
// Logging Rules
// =============================================================================

/**
 * ARU-LOG-001: Logging/syslog must be configured.
 * Applies to: AOS-CX, AOS-Switch, ArubaOS (WLC).
 *
 * A remote syslog server is `logging <address>`: an IPv4 or IPv6 address or a
 * dotted host name (keyword forms such as `logging facility` have no dot). A
 * recognised configuration with none fails once, marked absent.
 */
export const LoggingConfigured: IRule = {
  id: 'ARU-LOG-001',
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
  scope: 'config',
  check: configWideOn(['aoscx', 'aosswitch', 'wlc'], (_platform, statements, anchor, context: Context) => {
    const server = statements.find((s) => /^logging \S*[.:]/.test(textOf(s)));
    if (server) return passAt('ARU-LOG-001', server, 'Remote syslog server is configured.', context);
    return failAbsent('ARU-LOG-001', anchor, 'No remote syslog server is configured ("logging <address>").', 'warning', context);
  }),
};

// =============================================================================
// AAA Rules
// =============================================================================

const isAosSwitchRemoteLogin = (node: ConfigNode): boolean => {
  const [aaa, authentication, access, action, method] = wordsOf(node);
  return aaa === 'aaa' && authentication === 'authentication' &&
    ['console', 'rest', 'telnet', 'ssh', 'web'].includes(access ?? '') &&
    (action === 'login' || action === 'enable') &&
    (method === 'radius' || (method === 'tacacs' && access !== 'web'));
};

/** ArubaOS uses the selected management server group only when the profile is enabled. */
const isWlcManagementServerGroup = (node: ConfigNode): boolean => {
  if (textOf(node) !== 'aaa authentication mgmt') return false;
  const state = node.children.map(textOf).findLast((line) => line === 'enable' || line === 'no enable');
  if (state !== 'enable') return false;
  const serverGroup = node.children.map(textOf).findLast((line) => /^(?:no )?server-group(?: |$)/.test(line));
  const match = /^server-group (?:"([^"]+)"|'([^']+)'|([^\s"']+))$/.exec(serverGroup ?? '');
  const group = (match?.[1] ?? match?.[2] ?? match?.[3])?.trim();
  return Boolean(group && group !== 'internal');
};

const remoteLoginByPlatform = {
  aoscx: isAosCxRemoteLogin,
  aosswitch: isAosSwitchRemoteLogin,
  wlc: isWlcManagementServerGroup,
};

/**
 * ARU-AAA-001: AAA authentication should be configured.
 * Applies to: AOS-CX, AOS-Switch, ArubaOS (WLC).
 *
 * Passes at the first login authentication that uses a RADIUS or TACACS+
 * server (AOS-CX, AOS-Switch) or at an enabled `aaa authentication mgmt` block
 * with an external server group (ArubaOS). A recognised configuration with neither fails
 * once, marked absent.
 */
export const AaaConfigured: IRule = {
  id: 'ARU-AAA-001',
  vendor: ['aruba-aoscx', 'aruba-aosswitch', 'aruba-wlc'],
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure management login authentication using a RADIUS or TACACS+ server group. On ArubaOS, enable the management authentication profile.',
    security: {
      cwe: ['CWE-287'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'aaa' },
    ],
  },
  scope: 'config',
  check: configWideOn(['aoscx', 'aosswitch', 'wlc'], (platform, statements, anchor, context: Context) => {
    const remote = statements.find(remoteLoginByPlatform[platform]);
    if (remote) return passAt('ARU-AAA-001', remote, 'Management logins use a remote authentication server.', context);
    return failAbsent(
      'ARU-AAA-001',
      anchor,
      'Management logins use local accounts only; configure RADIUS or TACACS+ authentication.',
      'warning', context
    );
  }),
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
    remediation: 'Set a per-server or global RADIUS shared key for hosts that require a configured key.',
    security: {
      cwe: ['CWE-798'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'radius' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (/^radius-server host \S+ tls(?: |$)/.test(textOf(node))) {
      const platform = documentOf(context)?.vendor?.id ?? indexOf(context)?.platform;
      // The exact RadSec syntax also identifies the transport in a bare AOS-CX fragment.
      if (platform === undefined || platform === 'aruba-aoscx' || platform === 'aoscx') {
        return passAt('ARU-RAD-001', node, 'RadSec uses its protocol-defined shared key.', context);
      }
    }

    const missing = serverKeyMissing(node, context, 'radius');
    if (missing === undefined) {
      return passAt('ARU-RAD-001', node, 'Not a RADIUS server host statement.', context);
    }

    if (missing) {
      return {
        passed: false,
        message: 'RADIUS server missing shared secret key.',
        ruleId: 'ARU-RAD-001',
        nodeId: maskSecretLine(node, context),
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'RADIUS server has key configured.',
      ruleId: 'ARU-RAD-001',
      nodeId: maskSecretLine(node, context),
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
      return passAt('ARU-TAC-001', node, 'Not a TACACS+ server host statement.', context);
    }

    if (missing) {
      return {
        passed: false,
        message: 'TACACS+ server missing shared secret key.',
        ruleId: 'ARU-TAC-001',
        nodeId: maskSecretLine(node, context),
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'TACACS+ server has key configured.',
      ruleId: 'ARU-TAC-001',
      nodeId: maskSecretLine(node, context),
      level: 'info',
      loc: node.loc,
    };
  },
};

// =============================================================================
// Ported rules
// =============================================================================

const isAosCxRemoteAccounting = (node: ConfigNode): boolean => {
  const [aaa, accounting, scope, connectionType, record, ...method] = wordsOf(node);
  return aaa === 'aaa' && accounting === 'accounting' && scope === 'all-mgmt' &&
    record === 'start-stop' && usesAosCxRemoteManagementGroup(connectionType, method);
};

const isAosSwitchRemoteAccounting = (node: ConfigNode): boolean => {
  const [aaa, accounting, scope, record, method] = wordsOf(node);
  return aaa === 'aaa' && accounting === 'accounting' &&
    (scope === 'exec' || scope === 'commands' || scope === 'system') &&
    (record === 'start-stop' || record === 'stop-only' || record === 'interim-update') &&
    (method === 'radius' || method === 'tacacs' || method === 'syslog');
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
  scope: 'config',
  vendor: ['aruba-aoscx', 'aruba-aosswitch'],
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Send management accounting to a server using "aaa accounting all-mgmt" on AOS-CX or "aaa accounting exec" on AOS-Switch.',
    security: {
      cwe: ['CWE-778'],
    },
    tags: generalTags('logging', 'audit', 'aaa'),
  },
  check: configWideOn(['aoscx', 'aosswitch'], (platform, statements, _anchor, context) => {
    const remoteLogin = statements.find(remoteLoginByPlatform[platform]);
    if (!remoteLogin) return [];
    const accounting = statements.find(platform === 'aoscx' ? isAosCxRemoteAccounting : isAosSwitchRemoteAccounting);
    if (accounting) return passAt('ARU-AAA-003', accounting, 'AAA accounting is sent to a server.', context);
    return failAt(
      'ARU-AAA-003',
      remoteLogin,
      'Login authentication uses a remote server, but no AAA management accounting is sent to a server.',
      'warning'
    );
  }),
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
  // Ported rules
  AaaAccountingEnabled,
];
