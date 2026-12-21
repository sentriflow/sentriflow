// packages/rules-default/src/fortinet/fortigate-rules.ts
// Fortinet FortiGate (FortiOS) specific rules

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context } from '@sentriflow/core';
import {
  defineFact,
  documentOf,
  equalsIgnoreCase,
  isFeatureEnabled,
  isFeatureDisabled,
  lexLine,
  parseInteger,
  locOf,
  maskToPrefix,
  numToIp,
  parseIp,
  prefixToMask,
  toRuleResults,
} from '@sentriflow/core';
import {
  findConfigSection,
  getEditEntries,
  getEditEntryName,
  getSetValue,
  hasSetValue,
  getSetValues,
  isPolicyAccept,
  isPolicyDisabled,
  getEffectiveSetting,
  hasAnySrcAddr,
  hasAnyDstAddr,
  hasAnyService,
  hasSecurityProfile,
  getInterfaceIpv6AllowAccess,
  getTelnetAccessSettings,
  isHAEnabled,
  isSuperAdmin,
  FORTINET_VENDOR_DEFAULTS,
  hasWeakSnmpCommunity,
  isWeakSslVersion,
  isPfsEnabled,
} from '@sentriflow/core/helpers/fortinet';

/**
 * A failed result for one offending entry, anchored on its header line.
 * Aggregate rules return one of these per offender.
 */
const offenderResult = (
  ruleId: string,
  offender: ConfigNode,
  message: string,
  level: RuleResult['level']
): RuleResult => ({
  passed: false,
  message,
  ruleId,
  nodeId: offender.id,
  level,
  loc: locOf(offender),
});

// ============================================================================
// Absent blocks
// ============================================================================
// Plain `show` leaves out a block whose settings are all at their defaults
// (no `config system password-policy` while the policy is disabled). Rules
// that judge a whole block by its FortiOS defaults (judgedByDefaults) also run
// when the block is absent: they report once, at `config system global`. A
// file without `config system global` (also looked for under `config global`
// in a VDOM layout) is a fragment, not a full `show`, so an absent block there
// is not evidence of anything and gets no result.

const normaliseId = (node: ConfigNode): string => node.id.trim().replace(/\s+/g, ' ').toLowerCase();

interface BlockIndex {
  /** Normalised ids of every config block, at any depth. */
  blocks: Set<string>;
  /** `config system global`, which reports for absent blocks; none in a fragment. */
  anchor: ConfigNode | undefined;
}

const blocksFact = defineFact('fortinet-fortigate/blocks', (doc): BlockIndex => {
  const blocks = new Set<string>();
  let global: ConfigNode | undefined;
  const visit = (node: ConfigNode): void => {
    const id = normaliseId(node);
    if (id.startsWith('config ')) {
      blocks.add(id);
      if (id === 'config system global') global ??= node;
    }
    for (const child of node.children) visit(child);
  };
  for (const node of doc.roots) visit(node);
  return { blocks, anchor: global };
});

const blockIndexOf = (context: Context | undefined): BlockIndex | undefined => documentOf(context)?.memo(blocksFact);

/**
 * Check of a rule that judges a whole block (`blocks[0]`, or any of its
 * alternatives) by its FortiOS defaults. Such rules select every config block:
 * the block itself is judged where it appears; when the configuration has
 * `config system global` but none of `blocks`, global judges an empty block
 * (all defaults) and says so in its failures. Every other node gets no result.
 */
const judgedByDefaults = (
  blocks: readonly [string, ...string[]],
  judge: (node: ConfigNode) => RuleCheckResult
) => {
  const wanted = blocks.map((b) => b.toLowerCase());
  return (node: ConfigNode, context?: Context): RuleCheckResult => {
    if (wanted.includes(normaliseId(node))) return judge(node);
    const index = blockIndexOf(context);
    if (!index || index.anchor !== node || wanted.some((b) => index.blocks.has(b))) return [];
    const note = `(${blocks[0]} is not in the configuration; FortiOS defaults apply.)`;
    return toRuleResults(judge({ ...node, children: [] })).map((r) =>
      r.passed ? r : { ...r, message: `${r.message}\n${note}`, absent: true }
    );
  };
};

// ============================================================================
// System Security Rules
// ============================================================================

/**
 * FGT-SYS-001: Hostname must be configured
 */
export const HostnameRequired: IRule = {
  id: 'FGT-SYS-001',
  selector: 'config system global',
  vendor: 'fortinet-fortigate',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure hostname under "config system global" using "set hostname <name>".',
  },
  check: (node: ConfigNode): RuleResult => {
    const hostname = readScalarSetting(node, 'hostname');
    if (!hostname) {
      return {
        passed: false,
        message: 'System hostname is not configured.',
        ruleId: 'FGT-SYS-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Hostname is configured.',
      ruleId: 'FGT-SYS-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// A command sequence may reopen a numbered entry. Replay scalar settings
// in order within one table and scope. edit 0 allocates a new entry each time.
// Keep the original edit as the anchor and never mutate the parsed tree.
const numberedEntries = (entries: ConfigNode[]): ConfigNode[] => {
  const groups = new Map<string | ConfigNode, ConfigNode>();
  for (const entry of entries) {
    const name = getEditEntryName(entry);
    const key = /^[1-9]\d*$/.test(name) ? name : entry;
    const existing = groups.get(key);
    if (existing) {
      for (const field of entry.children) existing.children.push(field);
    } else {
      groups.set(key, { ...entry, children: [...entry.children] });
    }
  }
  return [...groups.values()];
};

const ntpServerEntries = (node: ConfigNode): ConfigNode[] =>
  numberedEntries(node.children.flatMap((child) =>
    normaliseId(child) === 'config ntpserver' ? getEditEntries(child) : /^edit\s/i.test(child.id) ? [child] : []));

/**
 * FGT-SYS-002: NTP must be configured for time synchronization
 *
 * FortiOS defaults (CLI Reference 6.4-7.6) are `ntpsync disable` and `type
 * fortiguard` (FortiGuard servers, nothing to list); plain `show` omits both,
 * so a synchronising unit shows `set ntpsync enable`. An absent or disabled
 * ntpsync, or `type custom` without servers, fails.
 */
export const NtpRequired: IRule = {
  id: 'FGT-SYS-002',
  selector: 'config',
  vendor: 'fortinet-fortigate',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure NTP servers under "config system ntp" using "set ntpsync enable" and adding NTP servers.',
  },
  check: judgedByDefaults(['config system ntp'], (node: ConfigNode): RuleResult => {
    const ntpsync = readOrderedSetting(node, 'ntpsync', 'system ntp');
    if (!isFeatureEnabled(ntpsync.value)) {
      const note = ntpsync.explicit ? '' : ' (ntpsync is not set; the FortiOS default is disable)';
      return {
        passed: false,
        message: `NTP synchronization is not enabled${note}. Time synchronization is critical for logging and certificate validation.`,
        ruleId: 'FGT-SYS-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    const type = readScalarDefault(node, 'type', 'system ntp') ?? 'fortiguard';
    if (equalsIgnoreCase(type, 'fortiguard')) {
      return {
        passed: true,
        message: 'NTP synchronization uses FortiGuard servers.',
        ruleId: 'FGT-SYS-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Custom servers live under "config ntpserver", in one or more subsections
    const hasServer = ntpServerEntries(node).some((entry) => !!readScalarSetting(entry, 'server'));
    if (!hasServer) {
      return {
        passed: false,
        message: `NTP type is ${type} but no NTP servers are configured.`,
        ruleId: 'FGT-SYS-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'NTP servers are configured.',
      ruleId: 'FGT-SYS-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  }),
};

// Test the hexadecimal IPv6 form emitted by FortiOS, including :: compression.
const isConfiguredIpv6 = (address: string): boolean => {
  const halves = address.split('::');
  const groups = halves.flatMap((half) => half ? half.split(':') : []);
  const fits = halves.length === 1 ? groups.length === 8 : halves.length === 2 && groups.length < 8;
  return fits && groups.every((group) => /^[\da-f]{1,4}$/.test(group)) && /[1-9a-f]/.test(address);
};

// Later scalar commands replace earlier values in a CLI block. An unset HA
// mode returns to standalone, and unset heartbeat encryption returns to disable.
const readScalarSetting = (
  node: ConfigNode,
  key: string,
): string | undefined => {
  const children = node.children ?? [];
  for (let index = children.length - 1; index >= 0; index--) {
    const child = children[index];
    if (!child) continue;
    const words = child.words?.length ? child.words : lexLine(child.id).words;
    const [verb, field, value] = words;
    if (field?.text.toLowerCase() !== key) continue;
    const operation = verb?.text.toLowerCase();
    if (operation === 'unset' && words.length === 2) return undefined;
    if (operation === 'set' && words.length === 3) return value?.text.trim();
  }
  return undefined;
};

const readOrderedSetting = (node: ConfigNode, key: string, path: string) => {
  const value = readScalarSetting(node, key);
  return { value: value ?? FORTINET_VENDOR_DEFAULTS[path]?.[key], explicit: value !== undefined };
};

const readScalarDefault = (node: ConfigNode, key: string, path: string): string | undefined =>
  readScalarSetting(node, key) ?? FORTINET_VENDOR_DEFAULTS[path]?.[key];

/**
 * FortiOS defaults of the `config system global` settings that FGT-SYS-007,
 * FGT-SYS-008, FGT-SYS-010 and FGT-MGMT-010 judge when they are absent. The
 * Default column gives the same value in the 6.4.16, 7.0.0, 7.2.0, 7.4.0,
 * 7.6.0 and 8.0.0 CLI references (docs/vendor-defaults.md).
 */
const GLOBAL_HARDENING_DEFAULTS = {
  'ssl-static-key-ciphers': 'enable',
  'dh-params': '2048',
  'post-login-banner': 'disable',
  'admin-sport': '443',
  'admin-ssh-port': '22',
  'admin-port': '80',
  'admin-telnet-port': '23',
} as const;

/** A value written in decimal digits only, as a number; null for anything else. */
const strictInteger = (value: string | undefined): number | null =>
  value !== undefined && /^\d{1,9}$/.test(value.trim()) ? Number(value.trim()) : null;

/** The node is the block itself, not a longer id that merely starts with it. */
const isBlock = (node: ConfigNode, block: string): boolean => normaliseId(node) === block;

/**
 * FGT-SYS-003: DNS servers must be configured
 */
export const DnsRequired: IRule = {
  id: 'FGT-SYS-003',
  selector: 'config system dns',
  vendor: 'fortinet-fortigate',
  category: 'IP-Addressing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure a primary DNS server under "config system dns" using "set primary" or "set ip6-primary".',
  },
  check: (node: ConfigNode): RuleResult | RuleResult[] => {
    if (normaliseId(node) !== 'config system dns') return [];
    const primary = readScalarSetting(node, 'primary');
    const configured = !!(primary && primary !== '0.0.0.0') || isConfiguredIpv6(readScalarSetting(node, 'ip6-primary')?.toLowerCase() ?? '');
    return fgtResult(
      'FGT-SYS-003', node, configured,
      configured ? 'DNS servers are configured.' : 'Primary DNS server is not configured.',
      'warning',
    );
  },
};

/**
 * FortiOS defaults of an access profile's idle timeout settings: the
 * override is off and the profile timeout is 10 minutes, and 0 means the
 * session never times out (CLI Reference 6.4.0-8.0.0, config system
 * accprofile; docs/vendor-defaults.md).
 */
const ACCPROFILE_TIMEOUT_DEFAULTS = { 'admintimeout-override': 'disable', admintimeout: '10' } as const;

/**
 * An idle timeout as written: the values of the last direct `set` line
 * joined, or `fallback` after a bare `unset` or without a line. It is a
 * number of minutes only as a single value of decimal digits (strictInteger),
 * so neither `10abc` nor `10 20` is read as minutes.
 */
const readTimeout = (node: ConfigNode, key: string, fallback: string): { value: string; explicit: boolean; minutes: number | null } => {
  const words = readSettingWords(node, key);
  const value = words?.join(' ') ?? fallback;
  return { value, explicit: words !== undefined, minutes: words && words.length > 1 ? null : strictInteger(value) };
};

/**
 * FGT-SYS-004 for `config system accprofile`: each profile whose last direct
 * `admintimeout-override` is enabled replaces the global idle timeout with its
 * own `admintimeout` (last direct set or unset, default 10). One warning per
 * profile whose value is above 15 minutes, 0 (never times out) or not a
 * single value of decimal digits (readTimeout); profiles without the override
 * are not judged.
 */
const judgeProfileTimeouts = (node: ConfigNode): RuleCheckResult => {
  const findings: RuleResult[] = [];
  for (const profile of getEditEntries(node)) {
    const override = readScalarSetting(profile, 'admintimeout-override') ?? ACCPROFILE_TIMEOUT_DEFAULTS['admintimeout-override'];
    if (!isFeatureEnabled(override)) continue;
    const { value, minutes } = readTimeout(profile, 'admintimeout', ACCPROFILE_TIMEOUT_DEFAULTS.admintimeout);
    if (minutes !== null && minutes >= 1 && minutes <= 15) continue;
    const name = getEditEntryName(profile);
    const timeout = minutes === null
      ? `"${value}", which is not a number of minutes`
      : minutes === 0 ? '0, which FortiOS treats as never timing out' : `${minutes} minutes`;
    findings.push(offenderResult(
      'FGT-SYS-004',
      profile,
      `Access profile "${name}" overrides the global admin idle timeout (admintimeout-override enable) with admintimeout ${timeout}. Reduce it to 15 minutes or less.`,
      'warning'
    ));
  }
  if (findings.length > 0) return findings;
  return fgtResult('FGT-SYS-004', node, true, 'No access profile overrides the admin idle timeout with more than 15 minutes.', 'info');
};

/**
 * FGT-SYS-004: Admin idle timeout should be at most 15 minutes
 *
 * FortiOS default admintimeout is 5 minutes. The last direct `set` or `unset`
 * of admintimeout wins and an unset returns to the default, so an absent
 * setting passes. A value above 15 minutes fails, and so do 0, which is below
 * the 1 to 480 range of the 6.4.16 to 8.0.0 CLI references, and a value that
 * is not a single value of decimal digits (readTimeout: `10abc` and `10 20`
 * are not 10). Access profiles that override the global timeout are judged
 * at their `edit` lines (judgeProfileTimeouts).
 */
export const AdminTimeoutRequired: IRule = {
  id: 'FGT-SYS-004',
  selector: 'config system global',
  selectors: ['config system accprofile'],
  vendor: 'fortinet-fortigate',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Set the admin idle timeout to 15 minutes or less under "config system global" using "set admintimeout <minutes>", and in each access profile with "set admintimeout-override enable" set "admintimeout" to between 1 and 15 minutes.',
    security: {
      cwe: ['CWE-613'],
    },
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const id = normaliseId(node);
    if (id.startsWith('config system accprofile')) {
      return id === 'config system accprofile' ? judgeProfileTimeouts(node) : [];
    }
    const setting = readTimeout(node, 'admintimeout', FORTINET_VENDOR_DEFAULTS['system global']?.admintimeout ?? '5');
    const timeoutMinutes = setting.minutes;
    if (timeoutMinutes === null || timeoutMinutes < 1 || timeoutMinutes > 15) {
      const value = timeoutMinutes === null
        ? `"${setting.value}", which is not a number of minutes. Set it to between 1 and 15 minutes.`
        : timeoutMinutes === 0
          ? '0, which is outside the FortiOS range of 1 to 480 minutes. Set it to between 1 and 15 minutes.'
          : `${timeoutMinutes} minutes. Reduce it to 15 minutes or less.`;
      return {
        passed: false,
        message: `Admin timeout is set to ${value}`,
        ruleId: 'FGT-SYS-004',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Admin timeout is ${timeoutMinutes} minutes${setting.explicit ? '' : ' (FortiOS default)'}.`,
      ruleId: 'FGT-SYS-004',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * FGT-SYS-005: Admin lockout threshold should be 5 or less and strong crypto enabled
 *
 * Judges only these two `config system global` settings; the password policy
 * itself (`config system password-policy`) is FGT-MGMT-004. admin-lockout-threshold defaults to 3 and strong-crypto to enable (FortiOS
 * CLI Reference 6.4-7.6), so absent settings pass; an explicit weaker
 * threshold or "strong-crypto disable" is an error.
 */
export const PasswordPolicyRequired: IRule = {
  id: 'FGT-SYS-005',
  selector: 'config system global',
  vendor: 'fortinet-fortigate',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Under "config system global" set "admin-lockout-threshold" to 5 or less and "strong-crypto" to enable.',
    security: {
      cwe: ['CWE-307', 'CWE-327'],
    },
  },
  check: (node: ConfigNode): RuleResult => {
    const issues: string[] = [];

    const lockout = readOrderedSetting(node, 'admin-lockout-threshold', 'system global');
    const lockoutValue = lockout.value === undefined ? null : parseInteger(lockout.value);
    if (lockoutValue === null || lockoutValue > 5) {
      issues.push(`Admin lockout threshold is ${lockout.value ?? 'invalid'}; it should be 5 or less failed attempts.`);
    }

    const strong = readOrderedSetting(node, 'strong-crypto', 'system global');
    if (!isFeatureEnabled(strong.value)) {
      issues.push('Strong crypto should be enabled ("set strong-crypto enable") for secure communications.');
    }

    if (issues.length > 0) {
      return {
        passed: false,
        message: issues.join('\n'),
        ruleId: 'FGT-SYS-005',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Admin lockout threshold is ${lockoutValue}${lockout.explicit ? '' : ' (FortiOS default)'}; strong crypto is enabled${strong.explicit ? '' : ' (FortiOS default)'}.`,
      ruleId: 'FGT-SYS-005',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * FGT-SYS-006: Pre-login banner should be configured
 */
export const PreLoginBannerRequired: IRule = {
  id: 'FGT-SYS-006',
  selector: 'config system global',
  vendor: 'fortinet-fortigate',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure pre-login banner under "config system global" using "set pre-login-banner enable".',
  },
  check: (node: ConfigNode): RuleResult => {
    const banner = readScalarSetting(node, 'pre-login-banner');
    if (!isFeatureEnabled(banner)) {
      return {
        passed: false,
        message: 'Pre-login banner is not enabled. Consider adding a legal warning banner.',
        ruleId: 'FGT-SYS-006',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Pre-login banner is enabled.',
      ruleId: 'FGT-SYS-006',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * FGT-SYS-007: Static key ciphers should be disabled
 *
 * ssl-static-key-ciphers defaults to enable (CLI Reference 6.4.16-8.0.0), so
 * an absent setting fails like an explicit enable. Fortinet's hardening guide
 * sets it to disable next to strong-crypto and dh-params.
 */
export const StaticKeyCiphersDisabled: IRule = {
  id: 'FGT-SYS-007',
  selector: 'config system global',
  vendor: 'fortinet-fortigate',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'SSL/TLS sessions that the FortiGate terminates should not use static key cipher suites.',
    remediation: 'Under "config system global" use "set ssl-static-key-ciphers disable".',
    security: {
      cwe: ['CWE-327'],
    },
    tags: [
      { type: 'general', label: 'hardening' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    if (!isBlock(node, 'config system global')) return [];
    const value = readScalarSetting(node, 'ssl-static-key-ciphers');
    if (isFeatureDisabled(value ?? GLOBAL_HARDENING_DEFAULTS['ssl-static-key-ciphers'])) {
      return fgtResult('FGT-SYS-007', node, true, 'Static key ciphers are disabled for SSL/TLS.', 'info');
    }
    const state = value === undefined ? 'is not set (the FortiOS default is enable)' : `is ${value}`;
    return fgtResult(
      'FGT-SYS-007',
      node,
      false,
      `ssl-static-key-ciphers ${state}: SSL/TLS sessions on the FortiGate can use static key cipher suites such as AES128-SHA and AES256-SHA256. Set "ssl-static-key-ciphers disable".`,
      'warning'
    );
  },
};

/**
 * FGT-SYS-008: Diffie-Hellman exchanges should use at least 2048 bits
 *
 * dh-params offers 1024 to 8192 bits and defaults to 2048 (CLI Reference
 * 6.4.16-8.0.0), so an absent setting passes. Fortinet's hardening guide sets
 * 8192; only values below 2048, or a value that is not a number, fail.
 */
export const DhParamsMinimum: IRule = {
  id: 'FGT-SYS-008',
  selector: 'config system global',
  vendor: 'fortinet-fortigate',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Diffie-Hellman exchanges for HTTPS and SSH should use at least 2048 bits.',
    remediation: 'Under "config system global" set "dh-params" to 2048 or more; Fortinet\'s hardening guide uses "set dh-params 8192".',
    security: {
      cwe: ['CWE-326'],
    },
    tags: [
      { type: 'general', label: 'hardening' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    if (!isBlock(node, 'config system global')) return [];
    const value = readScalarSetting(node, 'dh-params');
    const bits = strictInteger(value ?? GLOBAL_HARDENING_DEFAULTS['dh-params']);
    if (bits === null) {
      return fgtResult('FGT-SYS-008', node, false, `dh-params is ${value}, which is not a number of bits. Set "dh-params" to 2048 or more.`, 'warning');
    }
    if (bits < 2048) {
      return fgtResult(
        'FGT-SYS-008',
        node,
        false,
        `dh-params is ${bits}: Diffie-Hellman exchanges for HTTPS and SSH use fewer than 2048 bits. Set "dh-params" to 2048 or more (Fortinet's hardening guide uses 8192).`,
        'warning'
      );
    }
    const note = value === undefined ? ' (FortiOS default)' : '';
    return fgtResult('FGT-SYS-008', node, true, `Diffie-Hellman exchanges use ${bits} bits${note}.`, 'info');
  },
};

/**
 * FGT-SYS-010: Post-login banner should be configured
 *
 * post-login-banner defaults to disable (CLI Reference 6.4.16-8.0.0).
 */
export const PostLoginBannerRequired: IRule = {
  id: 'FGT-SYS-010',
  selector: 'config system global',
  vendor: 'fortinet-fortigate',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Administrators should accept a disclaimer after logging in.',
    remediation: 'Configure the post-login banner under "config system global" using "set post-login-banner enable", and its text in "config system replacemsg admin post_admin-disclaimer-text".',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    if (!isBlock(node, 'config system global')) return [];
    const banner = readScalarSetting(node, 'post-login-banner');
    if (!isFeatureEnabled(banner ?? GLOBAL_HARDENING_DEFAULTS['post-login-banner'])) {
      const state = banner === undefined ? 'is not set (the FortiOS default is disable)' : `is ${banner}`;
      return fgtResult(
        'FGT-SYS-010',
        node,
        false,
        `post-login-banner ${state}. Consider a disclaimer that administrators accept after logging in.`,
        'info'
      );
    }
    return fgtResult('FGT-SYS-010', node, true, 'Post-login banner is enabled.', 'info');
  },
};

// ============================================================================
// Admin User Rules
// ============================================================================

/**
 * The words after `key` on the last direct `set <key> <value>...` line of
 * `node`, or undefined when the last direct line is `unset <key>` or there is
 * none (the FortiOS default applies).
 */
const readSettingWords = (node: ConfigNode, key: string): string[] | undefined => {
  const children = node.children ?? [];
  for (let index = children.length - 1; index >= 0; index--) {
    const child = children[index];
    if (!child) continue;
    const words = child.words?.length ? child.words : lexLine(child.id).words;
    const [verb, field, ...values] = words;
    if (field?.text.toLowerCase() !== key) continue;
    const operation = verb?.text.toLowerCase();
    if (operation === 'unset' && values.length === 0) return undefined;
    if (operation === 'set' && values.length > 0) return values.map((value) => value.text);
  }
  return undefined;
};

/**
 * Whether a trusted host value admits every address: an IPv4 mask of
 * `0.0.0.0` or `/0`, an IPv6 prefix length of `/0`, or an empty value, which
 * leaves the default. The FortiOS defaults, `0.0.0.0 0.0.0.0` and `::/0`, are
 * such values (CLI Reference 7.4-7.6).
 */
const admitsAnyAddress = (value: readonly string[]): boolean => {
  const parts = value.join(' ').split(/[\s/]+/).filter(Boolean);
  const mask = parts[1];
  return parts.length === 0 || mask === '0' || mask === '0.0.0.0';
};

/** The address families in which an account's trusted hosts hold a restricting value. */
interface TrustedHostFamilies {
  ipv4: boolean;
  ipv6: boolean;
}

const TRUSTED_HOST_SLOTS: readonly number[] = Array.from({ length: 10 }, (_, i) => i + 1);

/**
 * The families in which an admin entry is limited to trusted hosts: some
 * trusthost1-10 (IPv4) or ip6-trusthost1-10 (IPv6) holds a value that does
 * not admit every address.
 */
const adminTrustedHosts = (admin: ConfigNode): TrustedHostFamilies => {
  const restricts = (key: string): boolean => {
    const value = readSettingWords(admin, key);
    return value !== undefined && !admitsAnyAddress(value);
  };
  return {
    ipv4: TRUSTED_HOST_SLOTS.some((slot) => restricts(`trusthost${slot}`)),
    ipv6: TRUSTED_HOST_SLOTS.some((slot) => restricts(`ip6-trusthost${slot}`)),
  };
};

/** The defaults of an API user's `config trusthost` entry values (CLI Reference 6.4.16-8.0.0). */
const API_TRUSTHOST_DEFAULTS: Readonly<Record<'ipv4-trusthost' | 'ipv6-trusthost', string>> = {
  'ipv4-trusthost': '0.0.0.0 0.0.0.0',
  'ipv6-trusthost': '::/0',
};

/**
 * The trusted hosts of a `config system api-user` entry: the `edit` entries
 * of its `config trusthost` tables, each of `type` ipv4-trusthost (the
 * default) read from `ipv4-trusthost`, or ipv6-trusthost read from
 * `ipv6-trusthost` (API_TRUSTHOST_DEFAULTS). An entry of any other type
 * restricts nothing. Each entry is an address the user is accepted from, so
 * an entry whose value admits every address is listed in `open`, with its
 * family and value: the 8.0.0 REST API administrator guide says "Allow all
 * (0.0.0.0/0) is not allowed".
 */
const apiUserTrustedHosts = (user: ConfigNode): TrustedHostFamilies & { entries: number; open: string[]; openFamilies: Set<string> } => {
  const entries = user.children
    .filter((child) => normaliseId(child) === 'config trusthost')
    .flatMap((table) => getEditEntries(table));
  const families = { ipv4: false, ipv6: false, entries: entries.length, open: [] as string[], openFamilies: new Set<string>() };
  for (const entry of entries) {
    const type = (readScalarSetting(entry, 'type') ?? 'ipv4-trusthost').toLowerCase();
    if (type !== 'ipv4-trusthost' && type !== 'ipv6-trusthost') continue;
    const value = readSettingWords(entry, type);
    if (value === undefined || admitsAnyAddress(value)) {
      const written = value?.join(' ').trim();
      const shown = value === undefined
        ? `${type} not set, so the default ${API_TRUSTHOST_DEFAULTS[type]}`
        : `${type} ${written || '"" (empty, so the default)'}`;
      families.open.push(`entry ${getEditEntryName(entry)} (${shown})`);
      families.openFamilies.add(type === 'ipv4-trusthost' ? 'IPv4' : 'IPv6');
      continue;
    }
    if (type === 'ipv4-trusthost') families.ipv4 = true;
    else families.ipv6 = true;
  }
  return families;
};

/**
 * An account restricted only in IPv6. Fortinet documents that an IPv4-only
 * list blocks IPv6 logins, not the reverse, so IPv4 logins are not shown to
 * be restricted: an info finding, not a pass.
 */
const ipv6OnlyFinding = (account: ConfigNode, label: string, ipv4Settings: string): RuleResult =>
  offenderResult(
    'FGT-ADMIN-001',
    account,
    `${label} is limited only by IPv6 trusted hosts, and no ${ipv4Settings} restricts IPv4. Fortinet documents that an IPv4-only list blocks IPv6 logins, but no Fortinet document read says the reverse, so IPv4 logins are not shown to be restricted. Add IPv4 trusted hosts.`,
    'info'
  );

/**
 * FGT-ADMIN-001 for `config system api-user`: one finding per REST API user
 * without an IPv4 trusted host that restricts its source (an error when no
 * family is restricted, info when only IPv6 is), or with a trusted host entry
 * that admits every address beside restricting ones (an error).
 */
const judgeApiUsers = (node: ConfigNode): RuleCheckResult => {
  const users = getEditEntries(node);
  if (users.length === 0) return fgtResult('FGT-ADMIN-001', node, true, 'No API users configured.', 'info');
  const findings: RuleResult[] = [];
  for (const user of users) {
    const families = apiUserTrustedHosts(user);
    const label = `API user "${getEditEntryName(user)}"`;
    if (!families.ipv4 && !families.ipv6) {
      const open = families.entries === 0
        ? 'it has no "config trusthost" entry'
        : 'every "config trusthost" entry is unset or admits any address';
      findings.push(offenderResult('FGT-ADMIN-001', user, `${label} has no trusted host restrictions: ${open}, so the account itself does not limit where its API key can be used from.`, 'error'));
      continue;
    }
    if (families.open.length > 0) {
      const scope = [...families.openFamilies].join(' and ');
      findings.push(offenderResult(
        'FGT-ADMIN-001',
        user,
        `${label} has a "config trusthost" entry that admits every ${scope} address: ${families.open.join('; ')}. Each entry adds addresses the API key is accepted from, so such an entry may defeat the user's other entries for ${scope} access, and Fortinet's REST API administrator guide says "Allow all (0.0.0.0/0)" is not allowed. Delete the entry or narrow it to the hosts that call the API.`,
        'error'
      ));
      continue;
    }
    if (families.ipv4) continue;
    findings.push(ipv6OnlyFinding(user, label, 'ipv4-trusthost entry'));
  }
  if (findings.length > 0) return findings;
  return fgtResult('FGT-ADMIN-001', node, true, 'All API users have trusted host restrictions configured.', 'info');
};

/**
 * FGT-ADMIN-001: Admin users should have trusted host restrictions
 *
 * Judges `config system admin` entries and, through judgeApiUsers, `config
 * system api-user` entries. `config system sso-admin` is not read: a Fortinet
 * tip says SSO administrators cannot have trusted hosts of their own.
 */
export const AdminTrustedHostRequired: IRule = {
  id: 'FGT-ADMIN-001',
  selector: 'config system admin',
  selectors: ['config system api-user'],
  vendor: 'fortinet-fortigate',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure trusted hosts for each admin user using "set trusthost1", "set trusthost2", etc., and "set ip6-trusthost1" etc. for administrators who connect over IPv6. For each API user, add entries under "config trusthost" with "set ipv4-trusthost" (and "set type ipv6-trusthost" with "set ipv6-trusthost" for IPv6 clients).',
    security: {
      cwe: ['CWE-284'],
    },
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const block = normaliseId(node);
    if (block === 'config system api-user') return judgeApiUsers(node);
    if (block !== 'config system admin') return [];
    const admins = getEditEntries(node);
    if (admins.length === 0) {
      return {
        passed: true,
        message: 'No admin users configured.',
        ruleId: 'FGT-ADMIN-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];
    for (const admin of admins) {
      const families = adminTrustedHosts(admin);
      if (families.ipv4) continue;

      const adminName = getEditEntryName(admin);
      const superAdmin = equalsIgnoreCase(readScalarSetting(admin, 'accprofile') ?? '', 'super_admin');
      if (families.ipv6) {
        findings.push(ipv6OnlyFinding(admin, `${superAdmin ? 'Super admin' : 'Admin'} "${adminName}"`, 'trusthost1-10 setting'));
        continue;
      }
      const open = 'every trusthost1-10 and ip6-trusthost1-10 setting is unset or admits any address, so the account can log in from any IPv4 or IPv6 address';
      // Super_admin without trusted hosts is a security risk
      if (superAdmin) {
        findings.push(offenderResult('FGT-ADMIN-001', admin, `Super admin "${adminName}" has no trusted host restrictions: ${open}. This is a critical security issue.`, 'error'));
      } else {
        findings.push(offenderResult('FGT-ADMIN-001', admin, `Admin "${adminName}" has no trusted host restrictions: ${open}.`, 'error'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All admin users have trusted host restrictions configured.',
      ruleId: 'FGT-ADMIN-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * FGT-ADMIN-002: Super admin count should be limited
 */
export const LimitSuperAdmins: IRule = {
  id: 'FGT-ADMIN-002',
  selector: 'config system admin',
  vendor: 'fortinet-fortigate',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Limit the number of super_admin accounts. Use role-based access profiles for regular administration.',
    security: {
      cwe: ['CWE-269'],
    },
  },
  check: (node: ConfigNode): RuleResult => {
    const admins = getEditEntries(node);
    const superAdmins = admins.filter((admin) => isSuperAdmin(admin));

    if (superAdmins.length > 3) {
      const names = superAdmins.map((a) => getEditEntryName(a)).join(', ');
      return {
        passed: false,
        message: `Found ${superAdmins.length} super_admin accounts (${names}). Consider reducing to limit privilege exposure.`,
        ruleId: 'FGT-ADMIN-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Super admin count is acceptable (${superAdmins.length}).`,
      ruleId: 'FGT-ADMIN-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * FGT-ADMIN-003: The factory default administrator name should not be used
 *
 * A FortiGate ships with one super_admin account called admin. Each `edit`
 * entry whose unquoted name equals admin, ignoring case, is reported.
 */
export const DefaultAdminNameUnused: IRule = {
  id: 'FGT-ADMIN-003',
  selector: 'config system admin',
  vendor: 'fortinet-fortigate',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'No administrator account should keep the factory default name admin.',
    remediation: 'Create a named super_admin account, log in with it, then rename or delete the account called "admin".',
    security: {
      cwe: ['CWE-1392'],
    },
    tags: [
      { type: 'general', label: 'hardening' },
      { type: 'general', label: 'default-credentials' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    if (!isBlock(node, 'config system admin')) return [];
    const findings: RuleResult[] = [];
    for (const admin of getEditEntries(node)) {
      const words = admin.words?.length ? admin.words : lexLine(admin.id).words;
      const name = words.length === 2 ? words[1]?.text : undefined;
      if (name === undefined || !equalsIgnoreCase(name, 'admin')) continue;
      const compared = name === 'admin' ? '' : ' (names are compared ignoring case)';
      findings.push(
        offenderResult(
          'FGT-ADMIN-003',
          admin,
          `Administrator account "${name}" uses the factory default name admin${compared}. Use a named super_admin account and rename or delete this one.`,
          'warning'
        )
      );
    }
    if (findings.length > 0) return findings;
    return fgtResult('FGT-ADMIN-003', node, true, 'No administrator account uses the factory default name admin.', 'info');
  },
};

// ============================================================================
// Interface Security Rules
// ============================================================================

/**
 * FGT-IF-001: Telnet should not be allowed on interfaces
 */
export const NoTelnetAccess: IRule = {
  id: 'FGT-IF-001',
  selector: 'config system interface',
  vendor: 'fortinet-fortigate',
  category: 'Service-Hardening',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Remove "telnet" from allowaccess on all interfaces. Use SSH instead.',
    security: {
      cwe: ['CWE-319'],
    },
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const interfaces = getEditEntries(node);
    const findings: RuleResult[] = [];

    for (const iface of interfaces) {
      const settings = getTelnetAccessSettings(iface);
      if (settings.length > 0) {
        const ifName = getEditEntryName(iface);
        findings.push(offenderResult('FGT-IF-001', iface, `Interface "${ifName}" allows Telnet access ("${settings.join('", "')}"). Telnet is insecure and should be disabled.`, 'error'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'No interfaces have Telnet access enabled.',
      ruleId: 'FGT-IF-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * The management-access settings of an interface edit entry that allow HTTP:
 * its own `allowaccess`, the `allowaccess` of any `config secondaryip` entry,
 * and `ip6-allowaccess` carried through its `config ipv6` blocks. Each list is
 * read in order: `set` and `select` replace it, `append` adds to it,
 * `unselect` removes values and `unset` clears it.
 */
const httpAccessSettings = (iface: ConfigNode): string[] => {
  const allowsHttp = (entry: ConfigNode): boolean => readListSetting(entry, 'allowaccess')?.includes('http') ?? false;
  const settings: string[] = [];
  if (allowsHttp(iface)) settings.push('allowaccess');
  const secondary = iface.children
    .filter((child) => normaliseId(child) === 'config secondaryip')
    .flatMap((section) => getEditEntries(section));
  if (secondary.some(allowsHttp)) settings.push('secondaryip allowaccess');
  if (getInterfaceIpv6AllowAccess(iface).includes('http')) settings.push('ip6-allowaccess');
  return settings;
};

/**
 * Whether HTTP administration only redirects to HTTPS: `admin-https-redirect`
 * in `config system global`, found at any depth (also under `config global`
 * in a VDOM export), last direct set or unset. Its default is enable in the
 * 6.4.16 to 8.0.0 CLI references and disable in the 6.0 reference, and the
 * 6.2 references give none, so an unset value counts as enable only when the
 * header shows FortiOS 6.4 or later (releaseOf). `reason` completes the message.
 */
const httpRedirect = (context: Context | undefined): { on: boolean; reason: string } => {
  const global = blockIndexOf(context)?.anchor;
  if (!global) {
    return { on: false, reason: 'admin-https-redirect is not known because config system global is not in the configuration' };
  }
  const value = readScalarSetting(global, 'admin-https-redirect');
  if (value !== undefined) {
    return isFeatureEnabled(value)
      ? { on: true, reason: `admin-https-redirect ${value}` }
      : { on: false, reason: `admin-https-redirect is ${value}, so HTTP administration is not redirected to HTTPS` };
  }
  const release = releaseOf(context);
  if (release === undefined) {
    return {
      on: false,
      reason: 'admin-https-redirect is not set and the configuration does not show its FortiOS release: the default is enable from 6.4 but disable in the 6.0 reference',
    };
  }
  if (release.major > 6 || (release.major === 6 && release.minor >= 4)) {
    return { on: true, reason: `admin-https-redirect is not set; the ${releaseName(release)} default is enable` };
  }
  return {
    on: false,
    reason: `admin-https-redirect is not set, and on ${releaseName(release)} its default is not shown to be enable (enable from 6.4; the 6.0 reference gives disable)`,
  };
};

/**
 * FGT-IF-002: HTTP management should be avoided (use HTTPS)
 *
 * One finding per interface that allows HTTP (httpAccessSettings): info when
 * HTTP administration only redirects to HTTPS (httpRedirect), else a warning.
 */
export const NoHttpManagement: IRule = {
  id: 'FGT-IF-002',
  selector: 'config system interface',
  vendor: 'fortinet-fortigate',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Remove "http" from the interface allowaccess, the allowaccess of each secondary IP and ip6-allowaccess. Use HTTPS for web management.',
    security: {
      cwe: ['CWE-319'],
    },
  },
  check: (node: ConfigNode, context?: Context): RuleCheckResult => {
    const interfaces = getEditEntries(node);
    const findings: RuleResult[] = [];
    let redirect: { on: boolean; reason: string } | undefined;

    for (const iface of interfaces) {
      const settings = httpAccessSettings(iface);
      if (settings.length === 0) continue;
      redirect ??= httpRedirect(context);
      const access = `Interface "${getEditEntryName(iface)}" allows HTTP access ("${settings.join('", "')}")`;
      findings.push(
        redirect.on
          ? offenderResult('FGT-IF-002', iface, `${access}, where HTTP administration only redirects to HTTPS (${redirect.reason}). Remove "http" from the interface so that it does not answer HTTP at all.`, 'info')
          : offenderResult('FGT-IF-002', iface, `${access}; ${redirect.reason}. Use HTTPS instead for secure management.`, 'warning')
      );
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'No interfaces have HTTP access enabled.',
      ruleId: 'FGT-IF-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * FGT-IF-003: Interfaces should have descriptions
 */
export const InterfaceDescriptionRequired: IRule = {
  id: 'FGT-IF-003',
  selector: 'config system interface',
  vendor: 'fortinet-fortigate',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add description to all interfaces using "set description".',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const interfaces = getEditEntries(node);
    const findings: RuleResult[] = [];

    for (const iface of interfaces) {
      const description = getSetValue(iface, 'description');
      const alias = getSetValue(iface, 'alias');
      if (!description && !alias) {
        const ifName = getEditEntryName(iface);
        // Skip system interfaces like modem, ssl.root, etc.
        if (!/^(modem|ssl\.|npu\d|internal\d)/.test(ifName)) {
          findings.push(offenderResult('FGT-IF-003', iface, `Interface "${ifName}" has no description or alias.`, 'info'));
        }
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All interfaces have descriptions.',
      ruleId: 'FGT-IF-003',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Firewall Policy Rules
// ============================================================================

/**
 * FGT-POL-001: Firewall policies should not have traffic logging disabled
 *
 * FortiOS defaults `logtraffic` to `utm` (security-event logging), and plain
 * `show` output omits defaults, so an absent `set logtraffic` is not a
 * violation. Only an explicit `set logtraffic disable` fails.
 */
export const PolicyLoggingRequired: IRule = {
  id: 'FGT-POL-001',
  selector: 'config firewall policy',
  vendor: 'fortinet-fortigate',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Remove "set logtraffic disable" from firewall policies, or set "set logtraffic all" (all sessions) or "set logtraffic utm" (security events only).',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const policies = getEditEntries(node);
    if (policies.length === 0) {
      return {
        passed: true,
        message: 'No firewall policies configured.',
        ruleId: 'FGT-POL-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];
    const defaulted: string[] = [];
    for (const policy of policies) {
      if (isPolicyDisabled(policy)) continue;

      const policyId = getEditEntryName(policy);
      const logging = getEffectiveSetting(policy, 'logtraffic');
      if (logging.value !== undefined && isFeatureDisabled(logging.value)) {
        findings.push(offenderResult('FGT-POL-001', policy, `Policy ${policyId} does not have logging enabled.`, 'warning'));
      } else if (!logging.explicit) {
        defaulted.push(policyId);
      }
    }

    if (findings.length > 0) return findings;

    const note =
      defaulted.length > 0
        ? ` logtraffic not set on policy ${defaulted.join(', ')}; FortiOS default is utm (security events only). Set 'logtraffic all' for full traffic logging if required.`
        : '';
    return {
      passed: true,
      message: `No firewall policy has logging disabled.${note}`,
      ruleId: 'FGT-POL-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * FGT-POL-002: Accept policies should have UTM/security profiles attached
 */
export const PolicySecurityProfileRequired: IRule = {
  id: 'FGT-POL-002',
  selector: 'config firewall policy',
  vendor: 'fortinet-fortigate',
  category: 'Security-Profiles',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Attach UTM profiles (AV, IPS, Web Filter, Application Control) to all accept policies.',
    security: {
      cwe: ['CWE-693'],
    },
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const policies = getEditEntries(node);
    if (policies.length === 0) {
      return {
        passed: true,
        message: 'No firewall policies configured.',
        ruleId: 'FGT-POL-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];
    for (const policy of policies) {
      if (isPolicyDisabled(policy)) continue;
      if (!isPolicyAccept(policy)) continue;

      if (!hasSecurityProfile(policy)) {
        const policyId = getEditEntryName(policy);
        findings.push(offenderResult('FGT-POL-002', policy, `Accept policy ${policyId} does not have UTM/security profiles attached.`, 'error'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All accept policies have security profiles attached.',
      ruleId: 'FGT-POL-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * FGT-POL-003: Avoid using "all" for source and destination addresses
 */
export const NoOverlyPermissivePolicies: IRule = {
  id: 'FGT-POL-003',
  selector: 'config firewall policy',
  vendor: 'fortinet-fortigate',
  category: 'Network-Segmentation',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Avoid policies with srcaddr "all" AND dstaddr "all". Use specific address objects.',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const policies = getEditEntries(node);
    if (policies.length === 0) {
      return {
        passed: true,
        message: 'No firewall policies configured.',
        ruleId: 'FGT-POL-003',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];
    for (const policy of policies) {
      if (isPolicyDisabled(policy)) continue;
      if (!isPolicyAccept(policy)) continue;

      const anySource = hasAnySrcAddr(policy);
      const anyDest = hasAnyDstAddr(policy);
      const anyService = hasAnyService(policy);

      if (anySource && anyDest && anyService) {
        const policyId = getEditEntryName(policy);
        findings.push(offenderResult('FGT-POL-003', policy, `Policy ${policyId} is overly permissive: all sources, all destinations, all services.`, 'error'));
      } else if (anySource && anyDest) {
        const policyId = getEditEntryName(policy);
        findings.push(offenderResult('FGT-POL-003', policy, `Policy ${policyId} allows all sources to all destinations. Consider restricting.`, 'error'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'No overly permissive policies found.',
      ruleId: 'FGT-POL-003',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * FGT-POL-004: Firewall policies should have comments/names
 */
export const PolicyCommentRequired: IRule = {
  id: 'FGT-POL-004',
  selector: 'config firewall policy',
  vendor: 'fortinet-fortigate',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add comments to all firewall policies using "set comments" or "set name".',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const policies = getEditEntries(node);
    if (policies.length === 0) {
      return {
        passed: true,
        message: 'No firewall policies configured.',
        ruleId: 'FGT-POL-004',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];
    for (const policy of policies) {
      if (isPolicyDisabled(policy)) continue;

      const name = getSetValue(policy, 'name');
      const comments = getSetValue(policy, 'comments');
      if (!name && !comments) {
        const policyId = getEditEntryName(policy);
        findings.push(offenderResult('FGT-POL-004', policy, `Policy ${policyId} does not have a name or comment.`, 'info'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All firewall policies have comments or names.',
      ruleId: 'FGT-POL-004',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * Policy actions that let matching traffic through: `accept`, and `ipsec`
 * (a policy-based IPsec VPN policy) in `config firewall policy`. The NGFW
 * table `config firewall security-policy` offers accept and deny. Both
 * tables default to deny (FortiOS CLI Reference 7.4-7.6).
 */
const PASSING_POLICY_ACTIONS: ReadonlySet<string> = new Set(['accept', 'ipsec']);

/**
 * Predefined FortiOS services that match a whole protocol, keyed by the
 * lower-case name `readListSetting` returns: ALL (any protocol), ALL_TCP and
 * ALL_UDP (every TCP or UDP destination port). Only these exact names count.
 */
const BROAD_SERVICES: ReadonlyMap<string, string> = new Map([
  ['all', '"ALL" (any protocol)'],
  ['all_tcp', '"ALL_TCP" (every TCP port)'],
  ['all_udp', '"ALL_UDP" (every UDP port)'],
]);

/** Service groups and custom services of one VDOM (undefined: outside `config vdom`), by lower-case name. */
interface ServiceTables {
  groups: Map<string, ConfigNode>;
  customs: Map<string, ConfigNode>;
}

const serviceTablesFact = defineFact('fortinet-fortigate/service-tables', (doc): Map<string | undefined, ServiceTables> => {
  const scopes = new Map<string | undefined, ServiceTables>();
  const tablesOf = (vdom: string | undefined): ServiceTables => {
    const known = scopes.get(vdom);
    if (known) return known;
    const created: ServiceTables = { groups: new Map(), customs: new Map() };
    scopes.set(vdom, created);
    return created;
  };
  const visit = (node: ConfigNode, vdom: string | undefined): void => {
    const id = normaliseId(node);
    if (id === 'config vdom') {
      for (const entry of getEditEntries(node)) {
        for (const child of entry.children) visit(child, getEditEntryName(entry));
      }
      return;
    }
    if (id === 'config firewall service group' || id === 'config firewall service custom') {
      const table = id.endsWith('group') ? tablesOf(vdom).groups : tablesOf(vdom).customs;
      for (const entry of getEditEntries(node)) table.set(getEditEntryName(entry).toLowerCase(), entry);
      return;
    }
    for (const child of node.children) visit(child, vdom);
  };
  for (const root of doc.roots) visit(root, undefined);
  return scopes;
});

/**
 * Whether the destination ranges of a `tcp-portrange`, `udp-portrange`,
 * `sctp-portrange` or `udplite-portrange` list (`<low>[-<high>][:<source
 * range>]` each, FortiOS 6.0 CLI reference) together cover ports 1 to 65535.
 * The source range is not read.
 */
const coversEveryPort = (ranges: readonly string[]): boolean => {
  const spans = ranges
    .flatMap((range): Array<readonly [number, number]> => {
      const match = /^(\d{1,5})(?:-(\d{1,5}))?(?::.*)?$/.exec(range);
      if (!match?.[1]) return [];
      const low = Number(match[1]);
      const high = match[2] === undefined ? low : Number(match[2]);
      return low <= high && high <= 65535 ? [[low, high]] : [];
    })
    .sort((a, b) => a[0] - b[0]);
  let next = 1;
  for (const [low, high] of spans) {
    if (low > next) return false;
    next = Math.max(next, high + 1);
  }
  return next > 65535;
};

/**
 * The `protocol-number` values of a `protocol IP` custom service that match
 * as much as ALL, ALL_TCP or ALL_UDP, or every port of SCTP (132) or UDP-Lite
 * (136), as a port range covering every port does (IANA protocol numbers).
 */
const IP_PROTOCOL_BREADTH: ReadonlyMap<number, string> = new Map([
  [0, 'every IP protocol, as ALL does'],
  [6, 'every TCP port, as ALL_TCP does'],
  [17, 'every UDP port, as ALL_UDP does'],
  [132, 'every SCTP port'],
  [136, 'every UDP-Lite port'],
]);

/**
 * The port range settings of a TCP/UDP/SCTP custom service, with the protocol
 * names used in findings: TCP, UDP and SCTP (6.0.0 to 8.0.0 references), and
 * UDP-Lite (7.6.0 and later references).
 */
const PORT_RANGE_PROTOCOLS: ReadonlyArray<readonly [string, string]> = [
  ['tcp', 'TCP'],
  ['udp', 'UDP'],
  ['sctp', 'SCTP'],
  ['udplite', 'UDP-Lite'],
];

/**
 * How a `config firewall service custom` entry is as wide as ALL, ALL_TCP or
 * ALL_UDP, when it has no `iprange` or `fqdn` and is not a web proxy service:
 * `protocol IP` with `protocol-number` unset or 0 (the default, CLI Reference
 * 7.6.0) is every IP protocol, as ALL is, and with 6 (TCP), 17 (UDP), 132
 * (SCTP) or 136 (UDP-Lite) every port of that protocol (IP_PROTOCOL_BREADTH); with
 * `protocol` TCP/UDP/SCTP (the default; TCP/UDP/UDP-Lite/SCTP in 7.6 and
 * later), a port range of PORT_RANGE_PROTOCOLS that covers every destination
 * port, which opens that protocol as ALL_TCP and ALL_UDP open theirs.
 */
const customServiceBreadth = (entry: ConfigNode): string | undefined => {
  if (['proxy', 'explicit-proxy'].some((key) => isFeatureEnabled(readScalarSetting(entry, key)))) return undefined;
  const iprange = readScalarSetting(entry, 'iprange');
  if ((iprange && iprange !== '0.0.0.0') || readScalarSetting(entry, 'fqdn')) return undefined;
  const protocol = (readScalarSetting(entry, 'protocol') ?? 'TCP/UDP/SCTP').toLowerCase();
  if (protocol === 'ip') {
    const number = readScalarSetting(entry, 'protocol-number');
    const covers = IP_PROTOCOL_BREADTH.get(number === undefined ? 0 : (strictInteger(number) ?? -1));
    if (!covers) return undefined;
    return `${covers} (protocol IP, ${number === undefined ? 'protocol-number unset, default 0' : `protocol-number ${number}`})`;
  }
  if (!protocol.startsWith('tcp/udp/')) return undefined;
  const wide = PORT_RANGE_PROTOCOLS.flatMap(([proto, label]) => {
    const ranges = readListSetting(entry, `${proto}-portrange`) ?? [];
    return coversEveryPort(ranges) ? [{ label, setting: `${proto}-portrange ${ranges.join(' ')}` }] : [];
  });
  const last = wide[wide.length - 1];
  if (!last) return undefined;
  const labels = wide.length === 1 ? last.label : `${wide.slice(0, -1).map((w) => w.label).join(', ')} and ${last.label}`;
  return `every ${labels} destination port (${wide.map((w) => w.setting).join(', ')})`;
};

type ServiceLookup = (table: keyof ServiceTables, name: string) => ConfigNode | undefined;

/**
 * Why a service name matches as much as ALL, ALL_TCP or ALL_UDP: the
 * predefined name itself, a custom service as wide as one, or a service group
 * that holds either, nested groups included. `path` holds the groups being
 * opened, so a group that contains itself is not followed again.
 */
const broadService = (name: string, lookup: ServiceLookup, path: Set<string>): string | undefined => {
  const predefined = BROAD_SERVICES.get(name);
  if (predefined) return `the ${predefined} service`;
  const group = lookup('groups', name);
  if (group) {
    if (path.has(name)) return undefined;
    path.add(name);
    let inner: string | undefined;
    for (const member of readListSetting(group, 'member') ?? []) {
      inner = broadService(member, lookup, path);
      if (inner) break;
    }
    path.delete(name);
    return inner && `service group "${getEditEntryName(group)}", which holds ${inner}`;
  }
  const custom = lookup('customs', name);
  const breadth = custom ? customServiceBreadth(custom) : undefined;
  return custom && breadth ? `custom service "${getEditEntryName(custom)}", which covers ${breadth}` : undefined;
};

/** Security-policy settings that name applications, whose default ports the policy can enforce. */
const usesInternetService = (policy: ConfigNode): boolean =>
  ['internet-service', 'internet-service6'].some((key) => isFeatureEnabled(readScalarSetting(policy, key)));

const APPLICATION_MATCH_KEYS = ['application', 'app-category', 'app-group'] as const;

/**
 * FGT-POL-005: Policies using the ALL, ALL_TCP or ALL_UDP service should be reviewed
 *
 * Judges `config firewall policy` (and the legacy tables its prefix matches),
 * `config firewall security-policy`, and `config firewall consolidated policy`
 * (consolidated mode in 6.2 and 6.4.0, with the same status, action, service
 * and service-negate settings as the policy table; its references give no
 * defaults, so the policy table's apply for status and service-negate. An
 * entry with no action that would otherwise be reported gets an `info`, as
 * does one with neither action nor service, whose defaults are both unknown). The last direct `set` or `unset` of
 * status, action and service-negate wins (defaults enable, deny and disable);
 * the service list is read in order, with quoted names kept whole. With
 * service-negate enabled the policy matches every service not listed, so it
 * is broad unless the list holds ALL (CLI Reference 7.4-7.6, both tables).
 * Service groups and custom services of the policy's VDOM are opened
 * (broadService). A security policy with neither a service nor an
 * application, application category or application group, and no Internet
 * Service, gets an `info`, also when it names a URL category: no Fortinet
 * page read says what it matches. One that names an application and no
 * service passes, whatever `enforce-default-app-port` and the VDOM's
 * `default-app-port-as-service` say: with enforcement off, a Fortinet tip says
 * the policy needs a service and matches the application on any port.
 */
export const NoAnyServicePolicy: IRule = {
  id: 'FGT-POL-005',
  selector: 'config firewall policy',
  selectors: ['config firewall security-policy', 'config firewall consolidated policy'],
  vendor: 'fortinet-fortigate',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Replace the "ALL", "ALL_TCP" and "ALL_UDP" services, and service groups or custom services that cover as much, with specific services or service groups for better control; list the allowed services directly instead of negating the service list; and give each NGFW security policy the services or applications it should allow.',
  },
  check: (node: ConfigNode, context?: Context): RuleCheckResult => {
    const table = normaliseId(node);
    const security = table.startsWith('config firewall security-policy');
    const kind = security ? 'Security policy' : table.startsWith('config firewall consolidated policy') ? 'Consolidated policy' : 'Policy';
    const policies = getEditEntries(node);
    if (policies.length === 0) {
      return {
        passed: true,
        message: 'No firewall policies configured.',
        ruleId: 'FGT-POL-005',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const vdom = vdomOf(node, context);
    const scopes = documentOf(context)?.memo(serviceTablesFact);
    const lookup: ServiceLookup = (table, name) =>
      scopes?.get(vdom)?.[table].get(name) ?? (vdom === undefined ? undefined : scopes?.get(undefined)?.[table].get(name));

    const findings: RuleResult[] = [];
    for (const policy of policies) {
      if (isFeatureDisabled(readScalarSetting(policy, 'status'))) continue;
      const actionSet = readScalarSetting(policy, 'action');
      // The consolidated policy references (6.2.9, 6.4.0) give no default action, so deny is not assumed there.
      const unknownAction = kind === 'Consolidated policy' && actionSet === undefined;
      const action = (actionSet ?? 'deny').toLowerCase();
      if (!unknownAction && !PASSING_POLICY_ACTIONS.has(action)) continue;

      const services = readListSetting(policy, 'service') ?? [];
      const policyId = getEditEntryName(policy);
      if (unknownAction && services.length === 0 && !usesInternetService(policy)) {
        findings.push(offenderResult('FGT-POL-005', policy, `${kind} ${policyId} has no effective action or service list. The FortiOS 6.2.9 and 6.4.0 CLI references give neither default, so the rule could not confirm whether the entry allows traffic or which services it matches. Check the effective action and services on the device.`, 'info'));
        continue;
      }
      const unconfirmed = (what: string, advice: string): RuleResult =>
        offenderResult(
          'FGT-POL-005',
          policy,
          `${kind} ${policyId} ${what}, but it sets no action, and the consolidated policy references read (6.2.9 and 6.4.0) give no default action, so the rule could not confirm whether it allows that traffic. Set "action" explicitly, and ${advice}.`,
          'info'
        );
      if (isFeatureEnabled(readScalarSetting(policy, 'service-negate'))) {
        // A negated list matches every service it does not name; a negated ALL matches none.
        if (!services.includes('all')) {
          findings.push(unknownAction
            ? unconfirmed('negates its service list (service-negate enable), so it matches every service except the ones listed', 'consider listing the allowed services without negation')
            : offenderResult('FGT-POL-005', policy, `${kind} ${policyId} (action ${action}) negates its service list (service-negate enable), so it allows every service except the ones listed. Consider listing the allowed services without negation.`, 'warning'));
        }
        continue;
      }
      if (kind === 'Consolidated policy' && services.length === 0 && !usesInternetService(policy)) {
        findings.push(offenderResult('FGT-POL-005', policy, `${kind} ${policyId} (action ${action}) has no service list. The consolidated policy references give no default service. Verify the effective services on the device.`, 'info'));
        continue;
      }
      if (security && services.length === 0) {
        const named = APPLICATION_MATCH_KEYS.some((key) => (readListSetting(policy, key) ?? []).length > 0);
        const urls = (readListSetting(policy, 'url-category') ?? []).length > 0;
        const internet = usesInternetService(policy);
        if (!named && !internet) {
          findings.push(offenderResult('FGT-POL-005', policy, urls
            ? `${kind} ${policyId} (action ${action}) names a URL category but no service and no application, application category or application group. No Fortinet document read says which services a policy that matches only by URL category allows; with no application there are no default ports to enforce, so it may allow every service. Name the services or applications it should allow.`
            : `${kind} ${policyId} (action ${action}) names no service and no application, application category, application group or URL category. No Fortinet document read says what such a policy matches; with Service at App Default and no application there are no default ports to enforce, so it may allow every service. Name the services or applications it should allow.`, 'info'));
        }
        continue;
      }
      const broad = services.flatMap((service) => BROAD_SERVICES.get(service) ?? []);
      const clauses = broad.length === 0 ? [] : [`the ${broad.length === 1 ? `${broad.join('')} service` : `${broad.slice(0, -1).join(', ')} and ${broad.slice(-1).join('')} services`}`];
      for (const service of services) {
        if (BROAD_SERVICES.has(service)) continue;
        const resolved = broadService(service, lookup, new Set());
        if (resolved) clauses.push(resolved);
      }
      if (clauses.length > 0) {
        findings.push(unknownAction
          ? unconfirmed(`uses ${clauses.join('; it also uses ')}`, 'consider specifying exact services')
          : offenderResult('FGT-POL-005', policy, `${kind} ${policyId} (action ${action}) uses ${clauses.join('; it also uses ')}. Consider specifying exact services.`, 'warning'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'No policy uses the "ALL", "ALL_TCP" or "ALL_UDP" service or a service group or custom service as wide as one, negates a service list that lacks "ALL", or (security policies) names neither a service nor an application, with or without a URL category.',
      ruleId: 'FGT-POL-005',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// High Availability Rules
// ============================================================================

/**
 * FGT-HA-001: HA should be configured for production firewalls
 */
export const HARecommended: IRule = {
  id: 'FGT-HA-001',
  selector: 'config',
  vendor: 'fortinet-fortigate',
  category: 'High-Availability',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Consider configuring HA (Active-Passive or Active-Active) for production environments.',
  },
  check: judgedByDefaults(['config system ha'], (node: ConfigNode): RuleResult => {
    const mode = readScalarSetting(node, 'mode');
    if (!mode || equalsIgnoreCase(mode, 'standalone')) {
      return {
        passed: false,
        message: 'High Availability is not configured. Consider HA for production deployments.',
        ruleId: 'FGT-HA-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `High Availability is configured (mode: ${mode}).`,
      ruleId: 'FGT-HA-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  }),
};

/**
 * FGT-HA-002: HA encryption should be enabled
 */
export const HAEncryptionRequired: IRule = {
  id: 'FGT-HA-002',
  selector: 'config system ha',
  vendor: 'fortinet-fortigate',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable HA heartbeat encryption using "set encryption enable" under "config system ha".',
  },
  check: (node: ConfigNode): RuleResult | RuleResult[] => {
    if (normaliseId(node) !== 'config system ha') return [];
    const mode = readScalarSetting(node, 'mode');
    if (!mode || equalsIgnoreCase(mode, 'standalone')) {
      return {
        passed: true,
        message: 'HA not configured, encryption check not applicable.',
        ruleId: 'FGT-HA-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const encryption = readScalarSetting(node, 'encryption');
    if (!isFeatureEnabled(encryption)) {
      return {
        passed: false,
        message: 'HA heartbeat encryption is not enabled. Enable to protect HA communications.',
        ruleId: 'FGT-HA-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'HA encryption is enabled.',
      ruleId: 'FGT-HA-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// VPN Rules
// ============================================================================

/**
 * FGT-VPN-001: IPsec VPN should use strong encryption
 */
export const VpnStrongEncryption: IRule = {
  id: 'FGT-VPN-001',
  selector: 'config vpn ipsec phase1-interface',
  selectors: ['config vpn ipsec phase1'],
  vendor: 'fortinet-fortigate',
  category: 'VPN',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Use AES256 or AES128 for IPsec encryption. Avoid DES, 3DES, and weak algorithms.',
    security: {
      cwe: ['CWE-327'],
    },
  },
  check: (node: ConfigNode): RuleCheckResult => {
    // The engine dispatches by prefix, so require a complete Phase 1 header.
    const header = normaliseId(node);
    if (header !== 'config vpn ipsec phase1' && header !== 'config vpn ipsec phase1-interface') return [];

    const tunnels = getEditEntries(node);
    if (tunnels.length === 0) {
      return {
        passed: true,
        message: 'No IPsec tunnels configured.',
        ruleId: 'FGT-VPN-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];
    const weakAlgorithms = ['des', '3des', 'null'];

    for (const tunnel of tunnels) {
      const tunnelName = getEditEntryName(tunnel);
      const proposal = getSetValues(tunnel, 'proposal');

      const weak = proposal.filter((prop) => {
        const propLower = prop.toLowerCase();
        return weakAlgorithms.some((w) => propLower.includes(w));
      });
      if (weak.length > 0) {
        findings.push(offenderResult('FGT-VPN-001', tunnel, `IPsec tunnel "${tunnelName}" uses weak encryption algorithm: ${weak.join(', ')}`, 'error'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All IPsec tunnels use strong encryption.',
      ruleId: 'FGT-VPN-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * FGT-VPN-002: IPsec VPN should have DPD (Dead Peer Detection) enabled
 * FortiOS defaults to `on-demand` in both Phase 1 tables, so only explicit
 * disabled values fail.
 */
export const VpnDpdEnabled: IRule = {
  id: 'FGT-VPN-002',
  selector: 'config vpn ipsec phase1-interface',
  selectors: ['config vpn ipsec phase1'],
  vendor: 'fortinet-fortigate',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable DPD for IPsec tunnels using "set dpd on-demand" or "set dpd on-idle".',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    // The engine dispatches by prefix, so require a complete Phase 1 header.
    const header = normaliseId(node);
    if (header !== 'config vpn ipsec phase1' && header !== 'config vpn ipsec phase1-interface') return [];

    const tunnels = getEditEntries(node);
    if (tunnels.length === 0) {
      return {
        passed: true,
        message: 'No IPsec tunnels configured.',
        ruleId: 'FGT-VPN-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];
    for (const tunnel of tunnels) {
      const tunnelName = getEditEntryName(tunnel);
      const dpd = getSetValue(tunnel, 'dpd') ?? 'on-demand';
      if (isFeatureDisabled(dpd)) {
        findings.push(offenderResult('FGT-VPN-002', tunnel, `IPsec tunnel "${tunnelName}" does not have DPD enabled.`, 'warning'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All IPsec tunnels have DPD enabled.',
      ruleId: 'FGT-VPN-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Logging Rules
// ============================================================================

/**
 * FGT-LOG-001: Syslog should be configured for centralized logging
 */
export const SyslogRequired: IRule = {
  id: 'FGT-LOG-001',
  selector: 'config',
  vendor: 'fortinet-fortigate',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure syslog server for centralized logging under "config log syslogd setting".',
  },
  check: judgedByDefaults(['config log syslogd setting'], (node: ConfigNode): RuleResult => {
    const status = readScalarSetting(node, 'status');
    if (!isFeatureEnabled(status)) {
      return {
        passed: false,
        message: 'Syslog is not enabled. Configure centralized logging for security monitoring.',
        ruleId: 'FGT-LOG-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    const server = readScalarSetting(node, 'server');
    if (!server || server === '0.0.0.0') {
      return {
        passed: false,
        message: 'Syslog is enabled but no server is configured.',
        ruleId: 'FGT-LOG-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Syslog is configured for centralized logging.',
      ruleId: 'FGT-LOG-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  }),
};

/** Syslog destinations: `enc-algorithm` defaults to disable (no TLS) and applies to reliable (TCP) syslog only. */
const SYSLOG_DESTINATION = /^config log syslogd[234]? (?:setting|override-setting)$/;
/**
 * FortiAnalyzer destinations: `enc-algorithm` defaults to high and has no
 * disable in the 6.0.5 to 8.0.0 references, though earlier releases accepted
 * `set enc-algorithm disable` (Fortinet technical tip 97435); `reliable`
 * defaults to disable.
 */
const FORTIANALYZER_DESTINATION = /^config log fortianalyzer[23]? (?:setting|override-setting)$/;
/** FortiAnalyzer Cloud: `enc-algorithm` as for FortiAnalyzer, and no `reliable` setting (CLI reference 6.4.16, 7.6.0, 8.0.0). */
const FORTIANALYZER_CLOUD_DESTINATION = 'config log fortianalyzer-cloud setting';
/**
 * FortiCloud (`fortiguard`): `enc-algorithm` (high-medium, high or low;
 * default high) and `ssl-min-proto-version`, with no `reliable` and no
 * `certificate-verification` setting (CLI reference 6.4.16 to 8.0.0).
 */
const FORTICLOUD_DESTINATION = 'config log fortiguard setting';
/** WebTrends: only `status` and `server`, no encryption setting (CLI reference 6.4.16 to 8.0.0). */
const WEBTRENDS_DESTINATION = 'config log webtrends setting';
/**
 * The VDOM override blocks of FortiAnalyzer Cloud (only `status`) and
 * FortiCloud (`override`, `status`, and upload, priority and rate settings):
 * neither has an encryption setting (CLI reference 6.4.16, 7.6.0, 8.0.0).
 */
const CLOUD_OVERRIDE_DESTINATION = /^config log (?:fortianalyzer-cloud|fortiguard) override-setting$/;

/**
 * FGT-LOG-002 for an enabled cloud override block (CLOUD_OVERRIDE_DESTINATION):
 * an `info` pass when the VDOM does not use it (destinationNotInUse, the
 * switches FGT-LOG-003 reads), otherwise an `info` that the encryption of the
 * VDOM's logs could not be confirmed, since the block has no setting for it.
 */
const cloudOverrideResult = (node: ConfigNode, block: string, context: Context | undefined): RuleResult => {
  const id = 'FGT-LOG-002';
  const index = documentOf(context)?.memo(logDevicesFact);
  const device = index?.devices.find((d) => d.node === node);
  const where = device?.vdom === undefined ? '' : ` in VDOM "${device.vdom}"`;
  const unused = index && device ? destinationNotInUse(index, device.vdom, device) : undefined;
  if (unused) return fgtResult(id, node, true, `Log destination "${block}"${where} has status enable but ${unused}, so it sends no logs to judge.`, 'info');
  const inEffect = index && device ? overrideInEffect(index, device.vdom, device.slot) : undefined;
  const destination = block.includes('fortianalyzer-cloud') ? 'FortiAnalyzer Cloud' : 'FortiCloud';
  return fgtResult(
    id,
    node,
    false,
    `Log destination "${block}"${where} is enabled${inEffect ? ` and in use (${inEffect})` : ''}, but the FortiOS CLI reference gives this override block no encryption setting, so the rule could not confirm that the ${destination} logs it sends are encrypted in transit.`,
    'info'
  );
};

/** The documented minimum protocol spellings, ignoring case. */
const WEAK_LOG_TLS_VERSIONS: ReadonlySet<string> = new Set(['sslv3', 'tlsv1', 'tlsv1-1']);
const STRONG_LOG_TLS_VERSIONS: ReadonlySet<string> = new Set(['tlsv1-2', 'tlsv1-3']);

/**
 * The destination's minimum protocol, or the global value when the destination
 * inherits it. Missing global values take the documented TLSv1-2 default.
 * An unrecognized explicit value leaves the effective floor unconfirmed.
 */
const logTlsConcern = (node: ConfigNode, context: Context | undefined): { text: string; level: 'warning' | 'info' } | undefined => {
  const own = readScalarSetting(node, 'ssl-min-proto-version');
  const inherits = own === undefined || equalsIgnoreCase(own, 'default');
  const global = inherits ? blockIndexOf(context)?.anchor : undefined;
  const protocol = inherits ? global && readScalarSetting(global, 'ssl-min-proto-version') : own;
  if (protocol === undefined || STRONG_LOG_TLS_VERSIONS.has(protocol.toLowerCase())) return undefined;
  if (WEAK_LOG_TLS_VERSIONS.has(protocol.toLowerCase())) {
    const value = own === undefined ? 'is not set, and its default' : own;
    const basis = inherits
      ? `ssl-min-proto-version ${value} follows ssl-min-proto-version ${protocol} in config system global`
      : `ssl-min-proto-version ${protocol}`;
    return { text: `accepts protocol versions below TLS 1.2 (${basis})`, level: 'warning' };
  }
  const source = inherits
    ? 'inherits an unrecognized ssl-min-proto-version from "config system global"'
    : 'sets its ssl-min-proto-version to an unrecognized value';
  return { text: `${source}, so its minimum TLS version could not be confirmed`, level: 'info' };
};

/**
 * FGT-LOG-002: Remote log transmission should be encrypted
 *
 * FortiOS 6.4-8.0 CLI reference: every destination's `status` defaults to
 * disable. Syslog `enc-algorithm` ("reliable syslogging with TLS encryption")
 * defaults to disable and `mode` to udp, so an enabled syslog destination
 * passes only with `mode reliable` and high or high-medium. FortiAnalyzer
 * `enc-algorithm` defaults to high (options high-medium, high, low) and
 * `reliable` to disable; the FortiAnalyzer administration guide says logs go
 * over UDP 514 unencrypted in the default configuration and that
 * `set reliable enable` secures them, so an enabled FortiAnalyzer passes only
 * with reliable on and an algorithm other than low. FortiAnalyzer Cloud and
 * FortiCloud have no `reliable` setting: low fails, any other value gets an
 * `info` that encryption could not be confirmed. An `enc-algorithm` that
 * turns encryption off (`disable`, which older releases accepted for
 * FortiAnalyzer, or another off value) fails on every destination.
 * `certificate-verification` (FortiAnalyzer and FortiAnalyzer Cloud, default
 * enable in the 6.4.16 to 8.0.0 references) turned off, and a minimum
 * protocol below TLS 1.2 (logTlsConcern), fail where the destination encrypts.
 * WebTrends has no encryption setting, so an enabled WebTrends destination
 * fails. The VDOM override blocks of FortiAnalyzer Cloud and FortiCloud have
 * no encryption setting either: an enabled one in use gets an `info`
 * (cloudOverrideResult).
 */
export const LogTransportEncrypted: IRule = {
  id: 'FGT-LOG-002',
  selector: 'config log syslogd',
  selectors: ['config log fortianalyzer', 'config log fortiguard', 'config log webtrends'],
  vendor: 'fortinet-fortigate',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Logs sent to syslog servers, FortiAnalyzer, FortiCloud and WebTrends should travel over an encrypted connection.',
    remediation: 'For syslog, use "set mode reliable" with "set enc-algorithm high" (or high-medium) and import the CA that signed the server certificate. For FortiAnalyzer, use "set reliable enable", keep "enc-algorithm high" (the default) or high-medium, and keep "certificate-verification enable" (the default). Keep "ssl-min-proto-version" at TLSv1-2 or later, on the destination or, for "default", in "config system global". WebTrends has no encryption setting: send those logs to an encrypted destination instead, or over a VPN.',
    security: {
      cwe: ['CWE-319', 'CWE-326'],
    },
    tags: [
      { type: 'general', label: 'logging' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: (node: ConfigNode, context?: Context): RuleResult | RuleResult[] => {
    const id = 'FGT-LOG-002';
    const block = normaliseId(node);
    const syslog = SYSLOG_DESTINATION.test(block);
    const cloud = block === FORTIANALYZER_CLOUD_DESTINATION;
    const fortiCloud = block === FORTICLOUD_DESTINATION;
    const webTrends = block === WEBTRENDS_DESTINATION;
    const fortiAnalyzer = FORTIANALYZER_DESTINATION.test(block);
    const cloudOverride = CLOUD_OVERRIDE_DESTINATION.test(block);
    if (!syslog && !cloud && !fortiCloud && !webTrends && !fortiAnalyzer && !cloudOverride) return [];
    if (!isFeatureEnabled(readScalarSetting(node, 'status'))) {
      return fgtResult(id, node, true, `Log destination "${block}" is not enabled (status defaults to disable).`, 'info');
    }
    if (cloudOverride) return cloudOverrideResult(node, block, context);
    if (webTrends) {
      return fgtResult(
        id,
        node,
        false,
        `Log destination "${block}" is enabled, and the FortiOS CLI reference gives WebTrends logging no encryption setting (only status and server), so the rule cannot show that these logs are encrypted in transit. Send them to a destination that encrypts, such as reliable syslog with TLS, or carry them over a VPN.`,
        'warning'
      );
    }
    const explicit = readScalarSetting(node, 'enc-algorithm');
    const algorithm = explicit ?? (syslog ? 'disable' : 'high');
    const note = explicit === undefined ? ', the FortiOS default' : '';
    const weak = equalsIgnoreCase(algorithm, 'low');
    const off = isFeatureDisabled(algorithm);
    const unencrypted = `turns SSL encryption off (enc-algorithm ${algorithm}, a value that earlier FortiOS releases accepted)`;

    // What weakens an encrypted channel: low ciphers, an unverified server, a protocol below TLS 1.2.
    const channel: string[] = [];
    const fixes: string[] = [];
    if (weak) {
      channel.push(`accepts low-strength ciphers (enc-algorithm ${algorithm})`);
      fixes.push('enc-algorithm high or high-medium');
    }
    const verification = fortiAnalyzer || cloud ? readScalarSetting(node, 'certificate-verification') : undefined;
    if (verification !== undefined && isFeatureDisabled(verification)) {
      channel.push(`does not verify the collector's certificate (certificate-verification ${verification}), so it does not confirm whom it sends logs to`);
      fixes.push('certificate-verification enable');
    }
    const tls = logTlsConcern(node, context);
    if (tls?.level === 'warning') {
      channel.push(tls.text);
      fixes.push('ssl-min-proto-version TLSv1-2 or later');
    }
    const tlsUnconfirmed = () => tls?.level === 'info'
      ? fgtResult(id, node, false, `Log destination "${block}" ${tls.text}. Check the device export and use a documented value such as TLSv1-2.`, 'info')
      : undefined;
    const channelFinding = (): RuleResult =>
      fgtResult(id, node, false, `Log destination "${block}" ${channel.join('; it also ')}. Use ${fixes.join(', ')}.`, 'warning');

    if (syslog) {
      if (off) {
        return fgtResult(id, node, false, `Log destination "${block}" sends logs without TLS (enc-algorithm ${algorithm}${note}). Use reliable (TCP) syslog with enc-algorithm high or high-medium.`, 'warning');
      }
      const modeSet = readScalarSetting(node, 'mode');
      const mode = modeSet ?? 'udp';
      if (!equalsIgnoreCase(mode, 'reliable')) {
        return fgtResult(
          id,
          node,
          false,
          `Log destination "${block}" sends logs without TLS: enc-algorithm ${algorithm} is set, but mode is ${mode}${modeSet === undefined ? ' (the FortiOS default)' : ''}, and FortiOS describes enc-algorithm as TLS for reliable syslog over TCP. Set mode reliable with enc-algorithm high or high-medium.`,
          'warning'
        );
      }
      if (channel.length > 0) return channelFinding();
      return tlsUnconfirmed() ?? fgtResult(id, node, true, `Log destination "${block}" sends logs over TLS (mode reliable, enc-algorithm ${algorithm}).`, 'info');
    }

    if (cloud || fortiCloud) {
      if (off) return fgtResult(id, node, false, `Log destination "${block}" ${unencrypted}. Use enc-algorithm high or high-medium.`, 'warning');
      if (channel.length > 0) return channelFinding();
      const tlsFinding = tlsUnconfirmed();
      if (tlsFinding) return tlsFinding;
      const unconfirmed = cloud
        ? 'FortiAnalyzer Cloud has no reliable setting in the FortiOS CLI reference, and Fortinet\'s documents disagree on whether FortiAnalyzer log traffic is encrypted without it'
        : 'FortiCloud has no reliable setting in the FortiOS CLI reference, and the Fortinet sentence that says FortiCloud traffic is encrypted by default says the same of FortiAnalyzer, which the FortiAnalyzer administration guide contradicts';
      return fgtResult(
        id,
        node,
        false,
        `Log destination "${block}" uses enc-algorithm ${algorithm}${note}, but the rule could not confirm that its logs are encrypted in transit: ${unconfirmed}.`,
        'info'
      );
    }

    const reliable = readScalarSetting(node, 'reliable');
    const missing: string[] = [];
    if (!isFeatureEnabled(reliable)) {
      missing.push(`does not use reliable logging (reliable ${reliable ?? 'disable'}${reliable === undefined ? ', the FortiOS default' : ''}), and Fortinet's FortiAnalyzer administration guide says logs then go over UDP 514 without encryption`);
    }
    if (off) missing.push(unencrypted);
    missing.push(...channel);
    if (missing.length > 0) {
      const reliableOff = !isFeatureEnabled(reliable);
      const steps = [
        ...(reliableOff ? ['set reliable enable'] : []),
        ...(weak || off ? ['use enc-algorithm high or high-medium'] : reliableOff ? ['keep enc-algorithm high or high-medium'] : []),
      ];
      const more = fixes.filter((fix) => !fix.startsWith('enc-algorithm'));
      const fix = steps.length > 0 ? `${steps.join(' and ')}${more.length > 0 ? `, with ${more.join(' and ')}` : ''}` : `use ${more.join(' and ')}`;
      return fgtResult(id, node, false, `Log destination "${block}" ${missing.join('; it also ')}. ${fix.charAt(0).toUpperCase()}${fix.slice(1)}.`, 'warning');
    }
    return tlsUnconfirmed() ?? fgtResult(id, node, true, `Log destination "${block}" uses reliable logging with enc-algorithm ${algorithm}${note}.`, 'info');
  },
};

/** Event log switches FGT-LOG-003 requires, with what each records. All default to enable. */
const REQUIRED_EVENT_LOGS: ReadonlyArray<readonly [string, string]> = [
  ['event', 'event logging'],
  ['system', 'system event logging'],
  ['user', 'user authentication event logging'],
];

/** FGT-LOG-003: one `config log eventfilter` block, or an empty one at `config system global` when none is present. */
const eventFilterCheck = judgedByDefaults(['config log eventfilter'], (node: ConfigNode): RuleResult => {
  const off = REQUIRED_EVENT_LOGS.filter(([key]) => isFeatureDisabled(readScalarSetting(node, key)));
  if (off.length > 0) {
    const list = off.map(([key, label]) => `${label} (${key})`).join(', ');
    return fgtResult('FGT-LOG-003', node, false, `Event logging is turned off: ${list}.`, 'warning');
  }
  const defaulted = REQUIRED_EVENT_LOGS.every(([key]) => readScalarSetting(node, key) === undefined);
  return fgtResult(
    'FGT-LOG-003',
    node,
    true,
    `Event, system and user authentication event logging are enabled${defaulted ? ' (FortiOS defaults)' : ''}.`,
    'info'
  );
});

/**
 * Log devices that keep records. `memory` and `disk` are local and their
 * `status` defaults (enable and disable) are marked "Values may differ between
 * models" in the FortiOS 6.4.16, 7.6.0 and 8.0.0 CLI references; every remote
 * destination defaults to disable. The null device is not a log device: its
 * statistics are not saved. FortiAnalyzer, syslog and WebTrends send to their
 * `server`, which has no default (7.6.0 references), so they
 * need one; the unspecified address (0.0.0.0, RFC 1122 3.2.1.3; ::, RFC 4291
 * 2.5.2) names no host, so it is none. FortiAnalyzer Cloud and FortiCloud
 * (`fortiguard`) have no server setting.
 */
type LogDeviceKind = 'memory' | 'disk' | 'remote';

/** Each log device block, its kind, and whether it needs a `server`. */
const LOG_DEVICE_BLOCKS: ReadonlyArray<readonly [RegExp, LogDeviceKind, boolean]> = [
  [/^config log memory setting$/, 'memory', false],
  [/^config log disk setting$/, 'disk', false],
  [/^config log (?:fortianalyzer[23]?|syslogd[234]?) (?:setting|override-setting)$/, 'remote', true],
  [/^config log (?:fortianalyzer-cloud|fortiguard) (?:setting|override-setting)$/, 'remote', false],
  [/^config log webtrends setting$/, 'remote', true],
];

interface LogDevice {
  kind: LogDeviceKind;
  node: ConfigNode;
  /** The VDOM whose `edit` under `config vdom` holds the block; undefined elsewhere. */
  vdom: string | undefined;
  /** The last direct `set status` value; undefined when unset (the default applies). */
  status: string | undefined;
  /** A destination that needs a `server` and has none (the last direct set or unset; empty, quotes only or UNSPECIFIED_ADDRESS is none). */
  serverless: boolean;
  /** The `server` value without quotes; undefined when unset or empty. */
  server: string | undefined;
  /** The destination's word in the block id, such as `memory`, `fortianalyzer2` or `syslogd`. */
  slot: string;
  /** An `override-setting` block, which a VDOM uses instead of the global `setting` block while its override is on. */
  override: boolean;
}

/** The unspecified address, IPv4 0.0.0.0 or IPv6 :: (or 0:0:0:0:0:0:0:0), which names no host. */
const UNSPECIFIED_ADDRESS = /^(?:0{1,3}(?:\.0{1,3}){3}|(?=[0:]*::)[0:]+|0{1,4}(?::0{1,4}){7})$/;

/** A block that decides how log devices are used: `config log setting`, or a log filter. */
interface LogBlock {
  node: ConfigNode;
  vdom: string | undefined;
}

interface LogDeviceIndex {
  devices: LogDevice[];
  /** The VDOM names under `config vdom`; empty in a configuration without VDOMs. */
  vdoms: string[];
  /** `config log setting` blocks, which hold `faz-override` and `syslog-override`. */
  settings: LogBlock[];
  /** Log filters, `config log <destination> filter` and `override-filter`, by normalised id. */
  filters: Map<string, LogBlock[]>;
}

const LOG_FILTER_BLOCK = /^config log [a-z0-9-]+ (?:filter|override-filter)$/;

const logDevicesFact = defineFact('fortinet-fortigate/log-devices', (doc): LogDeviceIndex => {
  const devices: LogDevice[] = [];
  const vdoms = new Set<string>();
  const settings: LogBlock[] = [];
  const filters = new Map<string, LogBlock[]>();
  const visit = (node: ConfigNode, vdom: string | undefined): void => {
    const id = normaliseId(node);
    if (id === 'config vdom') {
      for (const entry of getEditEntries(node)) {
        const name = getEditEntryName(entry);
        vdoms.add(name);
        for (const child of entry.children) visit(child, name);
      }
      return;
    }
    const block = LOG_DEVICE_BLOCKS.find(([pattern]) => pattern.test(id));
    if (block) {
      const [, kind, needsServer] = block;
      const server = readScalarSetting(node, 'server')?.replace(/^["']|["']$/g, '').trim() || undefined;
      const serverless = needsServer && (server === undefined || UNSPECIFIED_ADDRESS.test(server));
      const [, slot = '', type = ''] = /^config log (\S+) (\S+)$/.exec(id) ?? [];
      devices.push({ kind, node, vdom, status: readScalarSetting(node, 'status'), serverless, server, slot, override: type === 'override-setting' });
      return;
    }
    if (id === 'config log setting') {
      settings.push({ node, vdom });
      return;
    }
    if (LOG_FILTER_BLOCK.test(id)) {
      filters.set(id, [...(filters.get(id) ?? []), { node, vdom }]);
      return;
    }
    for (const child of node.children) visit(child, vdom);
  };
  for (const root of doc.roots) visit(root, undefined);
  return { devices, vdoms: [...vdoms], settings, filters };
});

/** The last direct `set` with one value or `unset` of `key` across blocks read in order, as if they were one block. */
const readAcrossBlocks = (blocks: readonly LogBlock[], key: string): string | undefined => {
  const first = blocks[0];
  return first ? readScalarSetting({ ...first.node, children: blocks.flatMap((block) => block.node.children) }, key) : undefined;
};

/**
 * Destinations a VDOM can take from its own `override-setting` blocks instead
 * of the global `setting` blocks, with the `config log setting` switch that
 * makes it do so (7.6.0 CLI reference: `faz-override` and `syslog-override`,
 * default disable; the 7.6.0 cloud logging guide uses `faz-override` for
 * FortiAnalyzer Cloud too). FortiCloud (`fortiguard`) has no such switch:
 * its override-setting block carries `override` (default disable).
 */
const OVERRIDABLE_DESTINATIONS: ReadonlyArray<readonly [RegExp, string | undefined]> = [
  [/^fortianalyzer(?:[23]|-cloud)?$/, 'faz-override'],
  [/^syslogd[234]?$/, 'syslog-override'],
  [/^fortiguard$/, undefined],
];

/**
 * Why a scope uses its own override-setting block for a destination, or
 * undefined when it uses the global block: the destination's switch in the
 * scope's `config log setting`, or the `override` setting of the scope's own
 * override-setting block for it (FortiCloud; FortiAnalyzer and syslog in the
 * 6.0 references, before the 6.2 switches). Every switch defaults to disable.
 */
const overrideInEffect = (index: LogDeviceIndex, scope: string | undefined, slot: string): string | undefined => {
  const family = OVERRIDABLE_DESTINATIONS.find(([pattern]) => pattern.test(slot))?.[1];
  if (family && isFeatureEnabled(readAcrossBlocks(index.settings.filter((b) => b.vdom === scope), family))) {
    return `${family} is enabled in "config log setting"`;
  }
  const own = index.devices.filter((d) => d.override && d.slot === slot && d.vdom === scope);
  if (isFeatureEnabled(readAcrossBlocks(own, 'override'))) return `config log ${slot} override-setting has override enable`;
  return undefined;
};

/** Why an enabled remote destination is not in use in a scope; undefined when it is. */
const destinationNotInUse = (index: LogDeviceIndex, scope: string | undefined, device: LogDevice): string | undefined => {
  const overridable = OVERRIDABLE_DESTINATIONS.find(([pattern]) => pattern.test(device.slot));
  if (device.kind !== 'remote' || !overridable) return undefined;
  const inEffect = overrideInEffect(index, scope, device.slot);
  if (device.override) {
    if (inEffect) return undefined;
    const family = overridable[1];
    return family
      ? `is not used, because ${family} is not enabled in "config log setting" (default disable)`
      : 'is not used, because its override setting is not enabled (default disable)';
  }
  return inEffect ? `does not apply, because ${inEffect}, which sends these logs to the override-setting blocks instead` : undefined;
};

/** Log filter severities by rank, most severe first (7.6.0 CLI references for the log filters). */
const LOG_SEVERITY_RANK: ReadonlyMap<string, number> = new Map(
  ['emergency', 'alert', 'critical', 'error', 'warning', 'notification', 'information', 'debug'].map((severity, rank) => [severity, rank])
);
const INFORMATION_RANK = 6;

const logFilterBlocks = (index: LogDeviceIndex, scope: string | undefined, block: string): LogBlock[] => {
  const all = index.filters.get(block) ?? [];
  const own = all.filter((entry) => entry.vdom === scope);
  return own.length > 0 ? own : all.filter((entry) => entry.vdom === undefined);
};

interface DroppingFilter {
  block: string;
  severity: string;
  node: ConfigNode;
  vdom: string | undefined;
}

/**
 * The filter of a destination in a scope when its `severity` keeps only
 * levels above `information`, which drops information-level events such as
 * administrator logins and configuration changes (7.6.0 log message
 * reference, 32001 and 44547); undefined otherwise. The filter is
 * `config log <slot> filter` (`override-filter` for an override-setting
 * block) in the scope's VDOM, or else outside `config vdom`; the last direct
 * `severity` wins, and it defaults to information (7.6.0 references).
 */
const droppingFilter = (index: LogDeviceIndex, scope: string | undefined, slot: string, override: boolean): DroppingFilter | undefined => {
  const block = `config log ${slot} ${override ? 'override-filter' : 'filter'}`;
  const blocks = logFilterBlocks(index, scope, block);
  const severity = readAcrossBlocks(blocks, 'severity')?.toLowerCase();
  const rank = severity === undefined ? undefined : LOG_SEVERITY_RANK.get(severity);
  const last = blocks[blocks.length - 1];
  if (severity === undefined || rank === undefined || rank >= INFORMATION_RANK || !last) return undefined;
  return { block, severity, node: last.node, vdom: last.vdom };
};

const filterReason = (filter: DroppingFilter): string =>
  `its filter keeps only messages of severity ${filter.severity} and above (${filter.block} severity ${filter.severity}), so it drops information-level events`;

interface UnconfirmedLogFilter extends LogBlock {
  text: string;
}

/** A filter expression that may affect event records, or a severity outside the documented values. */
const unconfirmedLogFilter = (index: LogDeviceIndex, scope: string | undefined, slot: string, override: boolean): UnconfirmedLogFilter | undefined => {
  const block = `config log ${slot} ${override ? 'override-filter' : 'filter'}`;
  const blocks = logFilterBlocks(index, scope, block);
  const last = blocks.at(-1);
  if (!last) return undefined;
  const severity = readAcrossBlocks(blocks, 'severity');
  if (severity !== undefined && !LOG_SEVERITY_RANK.has(severity.toLowerCase())) {
    return { ...last, text: `${block} sets an unrecognized severity` };
  }
  if (readAcrossBlocks(blocks, 'filter')) {
    return { ...last, text: `${block} has a legacy filter expression that may affect event logging` };
  }
  const edits = blocks.flatMap(({ node }) => node.children
    .filter((child) => normaliseId(child) === 'config free-style')
    .flatMap(getEditEntries));
  const eventFilter = numberedEntries(edits).find((entry) => {
    const category = readScalarSetting(entry, 'category');
    return (!category || equalsIgnoreCase(category, 'event')) && !!readScalarSetting(entry, 'filter');
  });
  if (eventFilter) {
    const mode = readScalarSetting(eventFilter, 'filter-type')?.toLowerCase();
    const operation = mode === 'include' || mode === 'exclude' ? ` (${mode})` : '';
    return { node: eventFilter, vdom: last.vdom, text: `${block} has a free-style filter${operation} that may affect event logging` };
  }
  return undefined;
};

/** The FortiOS release of the configuration and, when it is unknown, why; for the memory filter default. */
interface ReleaseView {
  release: FortiosRelease | undefined;
  unknownReason: string;
}

/**
 * Why the memory filter's severity cannot be taken as information, or
 * undefined when it can: no `severity` line in the memory filter of the scope
 * (read as droppingFilter does), on FortiOS 7.0 or later or an unknown
 * release. The 7.6.0 CLI reference gives the default as information, but
 * Fortinet's tip "No memory logs seen in FortiGate" (FortiOS 7.0 and above)
 * says memory logging keeps only warning and above by default from 7.0. Before
 * 7.0 the tip does not apply and the default is information.
 */
const memoryFilterDispute = (index: LogDeviceIndex, scope: string | undefined, view: ReleaseView): string | undefined => {
  const blocks = logFilterBlocks(index, scope, 'config log memory filter');
  if (readAcrossBlocks(blocks, 'severity') !== undefined) return undefined;
  if (view.release && view.release.major < 7) return undefined;
  const release = view.release ? `this configuration is ${releaseName(view.release)}` : view.unknownReason;
  return `config log memory filter sets no severity, and Fortinet's documents disagree on its default from FortiOS 7.0 (the 7.6.0 CLI reference gives information; a Fortinet technical tip says memory logging keeps only warning and above unless severity is set to information); ${release}`;
};

const LOCAL_LOG_DEVICES: ReadonlyArray<readonly [LogDeviceKind, string]> = [
  ['memory', 'config log memory setting'],
  ['disk', 'config log disk setting'],
];

const NO_REMOTE_LOGGING =
  'no remote log destination (FortiAnalyzer, FortiAnalyzer Cloud, syslog, FortiCloud or WebTrends) has status enable (each defaults to disable)';

/** NO_REMOTE_LOGGING, naming the enabled destinations that keep nothing and why, grouped by reason. */
const noRemoteLogging = (notKept: ReadonlyArray<readonly [string, string]>): string => {
  const reasons = new Map<string, string>(notKept);
  if (reasons.size === 0) return NO_REMOTE_LOGGING;
  const byReason = new Map<string, string[]>();
  for (const [name, reason] of reasons) byReason.set(reason, [...(byReason.get(reason) ?? []), name]);
  const parts = [...byReason].map(([reason, names]) => `${names.join(', ')} ${names.length === 1 ? 'has' : 'have'} status enable but ${reason}`);
  return `${NO_REMOTE_LOGGING} in a form that keeps records: ${parts.join('; ')}`;
};

/** Why an enabled device keeps no records in a scope: not in use, no server, or a filter above information. */
const whyNotKept = (index: LogDeviceIndex, scope: string | undefined, device: LogDevice): string | undefined => {
  const unused = destinationNotInUse(index, scope, device);
  if (unused) return unused;
  if (device.serverless) {
    return device.server === undefined ? 'no server (server has no default)' : `server ${device.server}, the unspecified address, which names no host`;
  }
  const filter = droppingFilter(index, scope, device.slot, device.override);
  return filter ? filterReason(filter) : undefined;
};

/** How a local log device (memory or disk) stands in a scope when it keeps no records. */
type LocalState =
  | { state: 'off' | 'filtered' | 'uncertain-filter'; text: string; node: ConfigNode; vdom: string | undefined }
  | { state: 'absent' | 'unset' | 'disputed'; text: string; node: ConfigNode | undefined; vdom: string | undefined };

const localState = (index: LogDeviceIndex, scope: string | undefined, seen: readonly LogDevice[], kind: LogDeviceKind, block: string, view: ReleaseView): LocalState => {
  const blocks = seen.filter((d) => d.kind === kind);
  const at = blocks.find((d) => d.vdom === scope) ?? blocks[0];
  if (at && blocks.every((d) => isFeatureDisabled(d.status))) {
    return { state: 'off', text: `${kind} logging is off (status disable)`, node: at.node, vdom: at.vdom };
  }
  const filter = droppingFilter(index, scope, kind, false);
  if (filter) {
    const text = `${kind} logging drops information-level events (${filter.block} severity ${filter.severity} keeps only that severity and above)`;
    return { state: 'filtered', text, node: at?.node ?? filter.node, vdom: at?.vdom ?? filter.vdom };
  }
  if (!at) return { state: 'absent', text: `${block} is not in the configuration`, node: undefined, vdom: undefined };
  const enabled = blocks.find((d) => isFeatureEnabled(d.status));
  const dispute = kind === 'memory' ? memoryFilterDispute(index, scope, view) : undefined;
  if (enabled) {
    const uncertain = unconfirmedLogFilter(index, scope, kind, false);
    if (uncertain) {
      const details = dispute ? `${uncertain.text}. Also, ${dispute}` : uncertain.text;
      return { ...uncertain, state: 'uncertain-filter', text: `${block} has status enable, but ${details}` };
    }
    if (dispute) return { state: 'disputed', text: `${block} has status enable, but ${dispute}`, node: enabled.node, vdom: enabled.vdom };
  }
  const unset = blocks.find((d) => !isFeatureDisabled(d.status)) ?? at;
  return { state: 'unset', text: `${block} does not set status`, node: unset.node, vdom: unset.vdom };
};

/**
 * FGT-LOG-003: whether a log device keeps records, judged once per VDOM (once
 * for a configuration without VDOMs). A VDOM sees the `setting` blocks
 * outside `config vdom` and its own blocks; its override-setting blocks are
 * only its own. A device with `status enable` keeps records unless it is a
 * remote destination not in use (destinationNotInUse), one that needs a
 * server and has none (serverless), or one whose filter drops
 * information-level events (droppingFilter). A filter expression that can
 * affect events, or an unrecognized filter severity, leaves retention
 * unconfirmed for that device. If no device can be confirmed, the rule
 * reports uncertainty as `info`, including model-dependent local defaults.
 * A `warning` requires memory and disk each to be off or filtered and no
 * usable remote destination. Returns the findings and the blocks found on.
 */
const judgeLogDevices = (anchor: ConfigNode, index: LogDeviceIndex, view: ReleaseView): { findings: RuleResult[]; on: string[] } => {
  const id = 'FGT-LOG-003';
  const findings: RuleResult[] = [];
  const on = new Set<string>();
  const scopes: (string | undefined)[] = index.vdoms.length > 0 ? index.vdoms : [undefined];
  for (const scope of scopes) {
    const seen = index.devices.filter((d) => (d.override ? d.vdom === scope : d.vdom === undefined || d.vdom === scope));
    const enabled = seen.filter((d) => isFeatureEnabled(d.status)).map((device) => {
      const reason = whyNotKept(index, scope, device);
      const filter = reason ? undefined : unconfirmedLogFilter(index, scope, device.slot, device.override);
      return { device, reason, filter };
    });
    const kept = enabled.filter(({ device, reason, filter }) =>
      !reason && !filter && (device.kind !== 'memory' || !memoryFilterDispute(index, scope, view)));
    if (kept.length > 0) {
      for (const { device } of kept) on.add(normaliseId(device.node));
      continue;
    }
    const remoteNotKept = enabled.flatMap(({ device, reason }) =>
      device.kind === 'remote' && reason ? [[normaliseId(device.node), reason] as const] : []);
    const remoteUnconfirmed = enabled.flatMap(({ device, filter }) =>
      device.kind === 'remote' && filter
        ? [{ ...filter, text: `${normaliseId(device.node)} has status enable, but ${filter.text}` }]
        : []);
    const remoteNote = noRemoteLogging(remoteNotKept);
    const filtered = remoteNotKept.some(([, reason]) => reason.startsWith('its filter'));
    const locals = LOCAL_LOG_DEVICES.map(([kind, block]) => localState(index, scope, seen, kind, block, view));
    const where = scope === undefined ? '' : ` in VDOM "${scope}"`;
    const localUnconfirmed = locals.filter((l) => l.state !== 'off' && l.state !== 'filtered');
    const unconfirmed = [...localUnconfirmed, ...remoteUnconfirmed];
    if (unconfirmed.length > 0) {
      const notes = locals.filter((l) => l.state === 'filtered').map((l) => `; ${l.text}`).join('');
      const models = localUnconfirmed.some((l) => l.state === 'absent' || l.state === 'unset')
        ? ', and the FortiOS CLI reference says the default status of memory and disk logging differs between FortiGate models'
        : '';
      const uncertainFilter = remoteUnconfirmed.length > 0 || localUnconfirmed.some((l) => l.state === 'uncertain-filter');
      const fix = uncertainFilter
        ? ' Check the effective filter on the device and verify that a log destination retains the required event records.'
        : localUnconfirmed.some((l) => l.state === 'disputed')
          ? ' Under "config log memory filter", set "severity information", or set "status enable" on another log device that should keep the records.'
          : ' Set "status enable" on the log device that should keep the records.';
      const remote = remoteUnconfirmed.length > 0 ? '' : `, and ${remoteNote}`;
      const message = `Could not confirm that a log device keeps records${where}: ${unconfirmed.map((l) => l.text).join(' and ')}${models}${notes}${remote}.${fix}`;
      const at = unconfirmed.find((l) => l.node)?.node;
      findings.push(at ? offenderResult(id, at, message, 'info') : { ...offenderResult(id, anchor, message, 'info'), absent: true });
      continue;
    }
    const subject = scope === undefined ? 'no log device' : `in VDOM "${scope}", no log device`;
    const local = locals.every((l) => l.state === 'off')
      ? 'memory and disk logging are off (status disable)'
      : locals.map((l) => l.text).join(', ');
    const advice = filtered || locals.some((l) => l.state === 'filtered')
      ? 'Enable memory or disk logging, or a remote destination such as FortiAnalyzer or syslog, with a filter severity of information or debug.'
      : 'Enable memory or disk logging, or a remote destination such as FortiAnalyzer or syslog.';
    const text = `${subject} keeps records: ${local}, and ${remoteNote}; the null device keeps no records. ${advice}`;
    const at = locals.find((l) => l.vdom === scope) ?? locals[0];
    findings.push(offenderResult(id, at?.node ?? anchor, `${text.charAt(0).toUpperCase()}${text.slice(1)}`, 'warning'));
  }
  return { findings, on: [...on] };
};

/**
 * FGT-LOG-003: Event logging should be enabled, and a log device should keep the records
 *
 * `config log eventfilter` `event`, `system` and `user` default to enable
 * (FortiOS 6.4-8.0 CLI reference), so an absent block passes at
 * `config system global`; an explicit disable fails at the block. In a full
 * configuration (one with `config system global`), the first
 * `config system global` also judges the log devices (judgeLogDevices).
 * Memory logging with no memory filter `severity` counts only on a release
 * known to be before 7.0 (memoryFilterDispute).
 */
export const EventLoggingEnabled: IRule = {
  id: 'FGT-LOG-003',
  selector: 'config log eventfilter',
  selectors: ['config system global'],
  vendor: 'fortinet-fortigate',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Event, system and user authentication event logging should stay enabled, and at least one log device should keep the records.',
    remediation: 'Under "config log eventfilter" set "event enable", "system enable" and "user enable" (or unset them to restore the enabled defaults). Set "status enable" on at least one log device: "config log memory setting", "config log disk setting", or a remote destination such as "config log fortianalyzer setting" or "config log syslogd setting". Keep the device\'s filter "severity" at information or debug (for memory logging on FortiOS 7.0 and later, set it explicitly), and in a VDOM with "faz-override" or "syslog-override" enabled, configure its "override-setting" blocks. If a destination has a free-style event filter or legacy filter expression, verify that it retains the required event records.',
    security: {
      cwe: ['CWE-778'],
    },
    tags: [
      { type: 'general', label: 'logging' },
      { type: 'general', label: 'audit' },
    ],
  },
  check: (node: ConfigNode, context?: Context): RuleCheckResult => {
    const events = toRuleResults(eventFilterCheck(node, context));
    const index = blockIndexOf(context);
    const devices = documentOf(context)?.memo(logDevicesFact);
    if (!devices || !index?.anchor || index.anchor !== node) return events;
    const { findings, on } = judgeLogDevices(node, devices, { release: releaseOf(context), unknownReason: unknownReleaseReason(context) });
    if (findings.length > 0) return findings;
    const kept = `${on.join(', ')} ${on.length === 1 ? 'has' : 'have'} status enable`;
    const message = events.some((r) => r.passed)
      ? `Event, system and user authentication event logging are enabled (FortiOS defaults), and a log device keeps records: ${kept}.`
      : `A log device keeps records: ${kept}.`;
    return fgtResult('FGT-LOG-003', node, true, message, 'info');
  },
};

// ============================================================================
// Security Profile Rules
// ============================================================================

/**
 * FGT-PROF-001: Antivirus profile should be configured
 */
export const AntivirusProfileRequired: IRule = {
  id: 'FGT-PROF-001',
  selector: 'config antivirus profile',
  vendor: 'fortinet-fortigate',
  category: 'Security-Profiles',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure at least one antivirus profile for malware protection.',
    security: {
      cwe: ['CWE-693'],
    },
  },
  check: (node: ConfigNode): RuleResult => {
    const profiles = getEditEntries(node);
    if (profiles.length === 0) {
      return {
        passed: false,
        message: 'No antivirus profiles are configured.',
        ruleId: 'FGT-PROF-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `${profiles.length} antivirus profile(s) configured.`,
      ruleId: 'FGT-PROF-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * FGT-PROF-002: IPS sensor should be configured
 */
export const IpsSensorRequired: IRule = {
  id: 'FGT-PROF-002',
  selector: 'config ips sensor',
  vendor: 'fortinet-fortigate',
  category: 'Security-Profiles',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure at least one IPS sensor for intrusion prevention.',
    security: {
      cwe: ['CWE-693'],
    },
  },
  check: (node: ConfigNode): RuleResult => {
    const sensors = getEditEntries(node);
    if (sensors.length === 0) {
      return {
        passed: false,
        message: 'No IPS sensors are configured.',
        ruleId: 'FGT-PROF-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `${sensors.length} IPS sensor(s) configured.`,
      ruleId: 'FGT-PROF-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * FGT-PROF-004: Application control list should be configured
 */
export const ApplicationListRequired: IRule = {
  id: 'FGT-PROF-004',
  selector: 'config application list',
  vendor: 'fortinet-fortigate',
  category: 'Security-Profiles',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure at least one application control list for application visibility and control.',
    security: {
      cwe: ['CWE-693'],
    },
  },
  check: (node: ConfigNode): RuleResult => {
    const lists = getEditEntries(node);
    if (lists.length === 0) {
      return {
        passed: false,
        message: 'No application control lists are configured.',
        ruleId: 'FGT-PROF-004',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `${lists.length} application control list(s) configured.`,
      ruleId: 'FGT-PROF-004',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Ported rules
//
// Plain `show` output omits settings that are at their default value (only
// `show full-configuration` prints them), so an absent setting is judged by
// its FortiOS default (FORTINET_VENDOR_DEFAULTS, from the CLI Reference; see
// docs/vendor-defaults.md). Where the default changed between FortiOS
// releases, an absent setting is reported at info level with a hint to set the
// value explicitly.
// ============================================================================

type FgtLevel = 'error' | 'warning' | 'info';

const fgtResult = (
  ruleId: string,
  node: ConfigNode,
  passed: boolean,
  message: string,
  level: FgtLevel
): RuleResult => ({
  passed,
  message,
  ruleId,
  nodeId: node.id,
  level: passed ? 'info' : level,
  loc: node.loc,
});

/** Effective value of a setting: explicit `set` value or the FortiOS default for that config path. */
const effective = (node: ConfigNode, key: string, configPath: string): string | undefined =>
  getEffectiveSetting(node, key, undefined, configPath).value;

/** Integer value of a setting, falling back to its FortiOS default. */
const effectiveInteger = (node: ConfigNode, key: string, configPath: string): number | null => {
  const value = effective(node, key, configPath);
  return value === undefined ? null : parseInteger(value);
};

/** Apply FortiOS list commands in order, keeping an unset distinct from an explicit empty list. */
const readListSetting = (node: ConfigNode, key: string, defaults?: readonly string[]): string[] | undefined => {
  const reset = () => defaults ? new Set(defaults) : undefined;
  let values = reset();
  for (const child of node.children) {
    const words = child.words?.length ? child.words : lexLine(child.id).words;
    const [verb, field, ...args] = words;
    if (field?.text.toLowerCase() !== key) continue;
    const operation = verb?.text.toLowerCase();
    if (operation === 'unset' && args.length === 0) values = reset();
    if (args.length === 0) continue;
    const items = args.map((arg) => {
      const value = arg.text.trim().replace(/,$/, '');
      return key === 'source-interface' ? value : value.toLowerCase();
    }).filter(Boolean);
    if (operation === 'set' || operation === 'select') values = new Set(items);
    if (operation === 'append') {
      values ??= new Set();
      for (const item of items) values.add(item);
    }
    if (operation === 'unselect') {
      for (const item of items) values?.delete(item);
    }
  }
  return values && [...values];
};

/** Management protocols that should not be reachable on an internet-facing interface. */
const WAN_MANAGEMENT_PROTOCOLS: ReadonlySet<string> = new Set(['https', 'http', 'ssh', 'telnet', 'snmp']);

/** SSL inspection subsections that carry their own min-allowed-ssl-version. */
const SSL_INSPECTION_SECTIONS = ['ssl', 'https', 'ftps', 'imaps', 'pop3s', 'smtps', 'dot'] as const;

const WEAK_DH_GROUPS: ReadonlySet<number> = new Set([1, 2, 5]);
const WEAK_SSL_VPN_VERSIONS: ReadonlySet<string> = new Set(['ssl-3.0', 'tls1-0', 'tls1-1']);

/**
 * FGT-HARD-002: USB auto-install must be disabled
 * FortiOS reads USB auto-install from "config system auto-install"
 * (auto-install-config, auto-install-image); both default to disable (CLI
 * Reference 6.4-7.6), so plain `show` prints an enabled one.
 */
export const UsbAutoInstallDisabled: IRule = {
  id: 'FGT-HARD-002',
  selector: 'config system auto-install',
  vendor: 'fortinet-fortigate',
  category: 'Service-Hardening',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable USB auto-install under "config system auto-install" using "set auto-install-config disable" and "set auto-install-image disable".',
    security: {
      cwe: ['CWE-284'],
    },
    tags: [
      { type: 'general', label: 'hardening' },
      { type: 'general', label: 'physical-security' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    const enabled = ['auto-install-config', 'auto-install-image'].filter((key) =>
      isFeatureEnabled(effective(node, key, 'system auto-install'))
    );
    if (enabled.length > 0) {
      const defaulted = enabled.filter((key) => !hasSetValue(node, key));
      const note = defaulted.length > 0 ? ` (${defaulted.join(', ')}: FortiOS default when not set)` : '';
      return fgtResult(
        'FGT-HARD-002',
        node,
        false,
        `USB auto-install is enabled: ${enabled.join(', ')}${note}. This allows firmware/config installation via USB which is a security risk.`,
        'error'
      );
    }
    return fgtResult('FGT-HARD-002', node, true, 'USB auto-install is disabled.', 'info');
  },
};

/**
 * FGT-HARD-004: Admin maintainer account should be disabled
 * admin-maintainer defaults to enable on FortiOS 6.4-7.2.3; 7.2.4 removed the
 * maintainer account and the setting. An explicit enable is a warning; an
 * absent setting is an info hint, since it depends on the release.
 */
export const AdminMaintainerDisabled: IRule = {
  id: 'FGT-HARD-004',
  selector: 'config system global',
  vendor: 'fortinet-fortigate',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable maintainer account under "config system global" using "set admin-maintainer disable".',
    security: {
      cwe: ['CWE-284'],
    },
    tags: [
      { type: 'general', label: 'hardening' },
      { type: 'general', label: 'access-control' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    const maintainer = readScalarSetting(node, 'admin-maintainer');
    if (maintainer === undefined) {
      return fgtResult(
        'FGT-HARD-004',
        node,
        false,
        'admin-maintainer is not set: the maintainer account is enabled by default on FortiOS 6.4 to 7.2.3 and removed in 7.2.4 and later. On releases before 7.2.4, set "admin-maintainer disable".',
        'info'
      );
    }
    if (!equalsIgnoreCase(maintainer, 'disable')) {
      return fgtResult(
        'FGT-HARD-004',
        node,
        false,
        'Admin maintainer account is enabled. Consider disabling for enhanced security in compliance-sensitive environments.',
        'warning'
      );
    }
    return fgtResult('FGT-HARD-004', node, true, 'Admin maintainer account is disabled.', 'info');
  },
};

/**
 * FGT-HARD-006: Private data encryption should be enabled
 * FortiOS default is disable.
 */
export const PrivateDataEncryptionEnabled: IRule = {
  id: 'FGT-HARD-006',
  selector: 'config system global',
  vendor: 'fortinet-fortigate',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable private data encryption under "config system global" using "set private-data-encryption enable".',
    security: {
      cwe: ['CWE-311'],
    },
    tags: [
      { type: 'general', label: 'encryption' },
      { type: 'general', label: 'data-protection' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    if (!isFeatureEnabled(effective(node, 'private-data-encryption', 'system global'))) {
      return fgtResult(
        'FGT-HARD-006',
        node,
        false,
        'Private data encryption is not enabled. Passwords and keys stored on device may be at risk.',
        'warning'
      );
    }
    return fgtResult('FGT-HARD-006', node, true, 'Private data encryption is enabled.', 'info');
  },
};

/**
 * FGT-MGMT-004: Administrator password policy must be enabled and properly configured
 * Defaults: status disable, minimum-length 8, character-class minimums 0.
 */
export const PasswordPolicyEnabled: IRule = {
  id: 'FGT-MGMT-004',
  selector: 'config',
  vendor: 'fortinet-fortigate',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure strong password policy with minimum length 12, complexity requirements, and expiration.',
    security: {
      cwe: ['CWE-521'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'password-policy' },
    ],
  },
  check: judgedByDefaults(['config system password-policy'], (node: ConfigNode): RuleResult => {
    const path = 'system password-policy';
    if (!isFeatureEnabled(readScalarDefault(node, 'status', path))) {
      return fgtResult(
        'FGT-MGMT-004',
        node,
        false,
        'Password policy is not enabled. Enable under "config system password-policy" with "set status enable".',
        'error'
      );
    }

    const scope = readListSetting(node, 'apply-to', ['admin-password']);
    if (scope?.length === 1 && equalsIgnoreCase(scope[0] ?? '', 'ipsec-preshared-key')) {
      return fgtResult(
        'FGT-MGMT-004',
        node,
        false,
        'Password policy applies only to IPsec pre-shared keys. Include "admin-password" in "set apply-to" to cover administrator passwords.',
        'error'
      );
    }

    const issues: string[] = [];
    const minimumLength = parseInteger(readScalarDefault(node, 'minimum-length', path) ?? '');
    if (minimumLength === null) {
      issues.push('Minimum password length is not a valid number.');
    } else if (minimumLength < 12) {
      const note = readScalarSetting(node, 'minimum-length') !== undefined ? '' : ' (FortiOS default)';
      issues.push(`Minimum password length is ${minimumLength}${note}. Should be at least 12 characters.`);
    }

    const classes: ReadonlyArray<readonly [string, string]> = [
      ['min-upper-case-letter', 'uppercase letter'],
      ['min-lower-case-letter', 'lowercase letter'],
      ['min-number', 'number'],
      ['min-non-alphanumeric', 'special character'],
    ];
    for (const [key, label] of classes) {
      const value = parseInteger(readScalarDefault(node, key, path) ?? '');
      if (value === null || value < 1) {
        issues.push(`Password policy should require at least 1 ${label}.`);
      }
    }

    if (issues.length > 0) {
      return fgtResult('FGT-MGMT-004', node, false, issues.join('\n'), 'warning');
    }
    return fgtResult('FGT-MGMT-004', node, true, 'Password policy is properly configured.', 'info');
  }),
};

/**
 * FGT-MGMT-005: Admin lockout duration must not be too short
 * The lockout threshold is checked by FGT-SYS-005. Default duration is 60 s.
 */
export const AdminLockoutConfigured: IRule = {
  id: 'FGT-MGMT-005',
  selector: 'config system global',
  vendor: 'fortinet-fortigate',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure admin lockout under "config system global" with "set admin-lockout-threshold 3" and "set admin-lockout-duration 300".',
    security: {
      cwe: ['CWE-307'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'brute-force-protection' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    const duration = effectiveInteger(node, 'admin-lockout-duration', 'system global');
    if (duration === null || duration < 60) {
      return fgtResult(
        'FGT-MGMT-005',
        node,
        false,
        `Admin lockout duration is ${duration ?? 'invalid'} seconds. Should be at least 60 seconds.`,
        'error'
      );
    }
    return fgtResult('FGT-MGMT-005', node, true, `Admin lockout duration is ${duration} seconds.`, 'info');
  },
};

/**
 * FGT-MGMT-006: Two-factor authentication should be enabled for admins
 * Default two-factor is disable. Remote-auth admins are not judged: their
 * second factor may be enforced by the RADIUS/LDAP/TACACS+ server.
 */
export const Admin2FARequired: IRule = {
  id: 'FGT-MGMT-006',
  selector: 'config system admin',
  vendor: 'fortinet-fortigate',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable two-factor authentication for all admin accounts using "set two-factor fortitoken" or "set two-factor email".',
    security: {
      cwe: ['CWE-308'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'mfa' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const admins = getEditEntries(node);
    if (admins.length === 0) {
      return fgtResult('FGT-MGMT-006', node, true, 'No admin users configured.', 'info');
    }

    const findings: RuleResult[] = [];
    const remote: string[] = [];
    for (const admin of admins) {
      const name = getEditEntryName(admin);
      if (isFeatureEnabled(readScalarDefault(admin, 'remote-auth', 'system admin'))) {
        remote.push(name);
        continue;
      }
      if (isFeatureDisabled(readScalarDefault(admin, 'two-factor', 'system admin'))) {
        const role = equalsIgnoreCase(readScalarSetting(admin, 'accprofile') ?? '', 'super_admin') ? ' (super_admin)' : '';
        findings.push(
          offenderResult(
            'FGT-MGMT-006',
            admin,
            `Admin account "${name}"${role} does not have two-factor authentication enabled. Enable MFA for enhanced security.`,
            'warning'
          )
        );
      }
    }

    if (findings.length > 0) return findings;
    const note =
      remote.length > 0 ? ` Remote-auth admins (${remote.join(', ')}) rely on the authentication server for MFA.` : '';
    return fgtResult('FGT-MGMT-006', node, true, `All local admin accounts have two-factor authentication enabled.${note}`, 'info');
  },
};

/**
 * FGT-MGMT-009: SNMP community strings must not use default/weak values
 */
export const SnmpSecurityRequired: IRule = {
  id: 'FGT-MGMT-009',
  selector: 'config system snmp community',
  vendor: 'fortinet-fortigate',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Use SNMPv3 with auth-priv security level. If SNMPv2c is required, use strong non-default community strings.',
    security: {
      cwe: ['CWE-798'],
      cvssScore: 7.5,
    },
    tags: [
      { type: 'general', label: 'snmp' },
      { type: 'general', label: 'default-credentials' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const communities = getEditEntries(node);
    if (communities.length === 0) {
      return fgtResult('FGT-MGMT-009', node, true, 'No SNMPv2c communities configured (consider using SNMPv3).', 'info');
    }

    const findings: RuleResult[] = [];
    for (const community of communities) {
      if (isFeatureDisabled(effective(community, 'status', 'system snmp community'))) continue;
      if (hasWeakSnmpCommunity(community)) {
        const name = getSetValue(community, 'name') ?? getEditEntryName(community);
        findings.push(offenderResult('FGT-MGMT-009', community, `Weak/default SNMP community string "${name}". Use a strong unique community string or upgrade to SNMPv3.`, 'error'));
      }
    }

    if (findings.length > 0) return findings;
    return fgtResult('FGT-MGMT-009', node, true, 'SNMP community strings do not use default/weak values.', 'info');
  },
};

/**
 * FGT-MGMT-009B: SNMPv3 users should use auth-priv security level
 * Default security-level is no-auth-no-priv.
 */
export const Snmpv3SecurityLevel: IRule = {
  id: 'FGT-MGMT-009B',
  selector: 'config system snmp user',
  vendor: 'fortinet-fortigate',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure SNMPv3 users with "set security-level auth-priv" for authentication and encryption.',
    security: {
      cwe: ['CWE-319'],
    },
    tags: [
      { type: 'general', label: 'snmp' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const users = getEditEntries(node);
    if (users.length === 0) {
      return fgtResult('FGT-MGMT-009B', node, true, 'No SNMPv3 users configured.', 'info');
    }

    const findings: RuleResult[] = [];
    for (const user of users) {
      if (isFeatureDisabled(effective(user, 'status', 'system snmp user'))) continue;
      const level = effective(user, 'security-level', 'system snmp user');
      if (!equalsIgnoreCase(level ?? '', 'auth-priv')) {
        findings.push(
          offenderResult(
            'FGT-MGMT-009B',
            user,
            `SNMPv3 user "${getEditEntryName(user)}" uses security level ${level ?? 'unknown'}, not auth-priv. Use auth-priv for authentication and encryption.`,
            'warning'
          )
        );
      }
    }

    if (findings.length > 0) return findings;
    return fgtResult('FGT-MGMT-009B', node, true, 'All SNMPv3 users have auth-priv security level.', 'info');
  },
};

/** SNMPv1 and SNMPv2c switches of an SNMP community; all default to enable. */
const SNMP_V1_V2C_SWITCHES = ['query-v1-status', 'query-v2c-status', 'trap-v1-status', 'trap-v2c-status'] as const;

/** The last `config system snmp sysinfo` block, which holds the SNMP agent's status. */
const snmpSysinfoFact = defineFact('fortinet-fortigate/snmp-sysinfo', (doc): ConfigNode | undefined => {
  let sysinfo: ConfigNode | undefined;
  const visit = (node: ConfigNode): void => {
    if (normaliseId(node) === 'config system snmp sysinfo') sysinfo = node;
    for (const child of node.children) visit(child);
  };
  for (const node of doc.roots) visit(node);
  return sysinfo;
});

/**
 * State of the SNMP agent (`config system snmp sysinfo` `status`, default
 * disable). An absent sysinfo block is the default only in a full `show`
 * (one with `config system global`); in a fragment the state is unknown.
 */
const snmpAgentState = (context: Context | undefined): { state: 'enabled' | 'disabled' | 'unknown'; explicit: boolean } => {
  const sysinfo = documentOf(context)?.memo(snmpSysinfoFact);
  const status = sysinfo ? readScalarSetting(sysinfo, 'status') : undefined;
  if (status !== undefined) return { state: isFeatureEnabled(status) ? 'enabled' : 'disabled', explicit: true };
  return { state: sysinfo || blockIndexOf(context)?.anchor ? 'disabled' : 'unknown', explicit: false };
};

/**
 * FGT-MGMT-011: SNMP communities should not use SNMPv1 or SNMPv2c
 *
 * FortiOS 6.4-8.0 CLI reference: a community's status and its v1/v2c query
 * and trap switches default to enable; the SNMP agent (sysinfo status)
 * defaults to disable. With the agent disabled the finding is info-level.
 * FGT-MGMT-009 judges community names; this rule judges protocol versions.
 */
export const SnmpV1V2cDisabled: IRule = {
  id: 'FGT-MGMT-011',
  selector: 'config system snmp community',
  vendor: 'fortinet-fortigate',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'SNMP communities should not use SNMPv1 or SNMPv2c for queries or traps.',
    remediation: 'Monitor through SNMPv3 users ("config system snmp user" with "set security-level auth-priv"), then delete the community or set query-v1-status, query-v2c-status, trap-v1-status and trap-v2c-status to disable.',
    security: {
      cwe: ['CWE-319'],
    },
    tags: [
      { type: 'general', label: 'snmp' },
      { type: 'general', label: 'cleartext' },
    ],
  },
  check: (node: ConfigNode, context?: Context): RuleCheckResult => {
    if (normaliseId(node) !== 'config system snmp community') return [];
    const communities = getEditEntries(node);
    if (communities.length === 0) {
      return fgtResult('FGT-MGMT-011', node, true, 'No SNMP communities configured.', 'info');
    }

    const agent = snmpAgentState(context);
    const findings: RuleResult[] = [];
    for (const community of communities) {
      if (isFeatureDisabled(readScalarSetting(community, 'status'))) continue;
      const enabled = SNMP_V1_V2C_SWITCHES.filter((key) => !isFeatureDisabled(readScalarSetting(community, key)));
      if (enabled.length === 0) continue;
      const defaulted = enabled.some((key) => readScalarSetting(community, key) === undefined);
      const list = `${enabled.join(', ')}${defaulted ? '; unset switches default to enable' : ''}`;
      // What the enabled switches cover: queries (query-*), traps (trap-*) or both.
      const uses = [
        enabled.some((key) => key.startsWith('query-')) ? 'queries' : '',
        enabled.some((key) => key.startsWith('trap-')) ? 'traps' : '',
      ].filter(Boolean).join(' and ');
      // The community name is the community string, a credential: name the entry, not the string.
      const entry = `SNMP community entry ${getEditEntryName(community)}`;
      if (agent.state === 'disabled') {
        const source = agent.explicit ? 'sysinfo status disable' : 'sysinfo status unset, the FortiOS default is disable';
        findings.push(offenderResult('FGT-MGMT-011', community, `${entry} has SNMPv1/v2c ${uses} enabled (${list}), but the SNMP agent is off (${source}). They take effect once the agent is enabled; use SNMPv3 instead.`, 'info'));
        continue;
      }
      const note = agent.state === 'unknown' ? ' The file has no config system snmp sysinfo, so whether the SNMP agent is on is unknown.' : '';
      findings.push(offenderResult('FGT-MGMT-011', community, `${entry} uses SNMPv1/v2c for ${uses}, which carry the community string in clear text (${list}). Use SNMPv3 users instead.${note}`, 'warning'));
    }

    if (findings.length > 0) return findings;
    return fgtResult('FGT-MGMT-011', node, true, 'No enabled SNMP community uses SNMPv1 or SNMPv2c.', 'info');
  },
};

/**
 * FGT-AUTH-001: LDAP servers should use LDAPS or STARTTLS
 *
 * FortiOS 6.4-8.0 CLI reference: `secure` defaults to disable (no TLS),
 * `server-identity-check` to enable and `ca-cert` to empty. An entry fails
 * without starttls/ldaps, or with TLS but no CA certificate (the 8.0.0 LDAP
 * server guide: no certificate validation; a Fortinet tip: releases before
 * 7.4.4 accept any server) or the identity check explicitly disabled.
 */
export const LdapSecureConnection: IRule = {
  id: 'FGT-AUTH-001',
  selector: 'config user ldap',
  vendor: 'fortinet-fortigate',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'LDAP servers should be reached over LDAPS or STARTTLS with a CA certificate and the server identity check.',
    remediation: 'Under "config user ldap", set "secure ldaps" (port 636) or "secure starttls" on each server, select the issuing CA with "set ca-cert", and keep "server-identity-check enable".',
    security: {
      cwe: ['CWE-319', 'CWE-297'],
    },
    tags: [
      { type: 'general', label: 'ldap' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    if (normaliseId(node) !== 'config user ldap') return [];
    const servers = getEditEntries(node);
    if (servers.length === 0) {
      return fgtResult('FGT-AUTH-001', node, true, 'No LDAP servers configured.', 'info');
    }

    const findings: RuleResult[] = [];
    for (const server of servers) {
      const name = getEditEntryName(server);
      const secure = readScalarSetting(server, 'secure');
      const mode = secure ?? 'disable';
      if (!equalsIgnoreCase(mode, 'ldaps') && !equalsIgnoreCase(mode, 'starttls')) {
        const note = secure === undefined ? ' (FortiOS default)' : '';
        findings.push(offenderResult('FGT-AUTH-001', server, `LDAP server "${name}" connects without TLS: secure is ${mode}${note}. Set secure to ldaps or starttls.`, 'warning'));
        continue;
      }
      // An empty or unset ca-cert (the default) means no CA certificate is chosen.
      const caCert = (readScalarSetting(server, 'ca-cert') ?? '').replace(/^["']|["']$/g, '').trim();
      const identityOff = isFeatureDisabled(readScalarSetting(server, 'server-identity-check'));
      if (caCert === '' && identityOff) {
        findings.push(offenderResult('FGT-AUTH-001', server, `LDAP server "${name}" uses ${mode} with no CA certificate (ca-cert is not set) and server-identity-check disabled, so neither the certificate's issuer nor the server's name or address is checked. Set ca-cert and enable server-identity-check.`, 'warning'));
      } else if (caCert === '') {
        findings.push(offenderResult('FGT-AUTH-001', server, `LDAP server "${name}" uses ${mode} with no CA certificate (ca-cert is not set), so the server certificate is not checked against a CA certificate; FortiOS releases before 7.4.4 then accept any server. Set ca-cert to the CA that issued the server certificate.`, 'warning'));
      } else if (identityOff) {
        findings.push(offenderResult('FGT-AUTH-001', server, `LDAP server "${name}" uses ${mode}, but server-identity-check is disabled, so the server's name or address is not checked against its certificate.`, 'warning'));
      }
    }

    if (findings.length > 0) return findings;
    return fgtResult('FGT-AUTH-001', node, true, 'All LDAP servers use LDAPS or STARTTLS with a CA certificate (ca-cert) and the server identity check.', 'info');
  },
};

/**
 * FGT-MGMT-010: HTTPS, SSH, HTTP and Telnet administrative access should not use the default ports
 *
 * admin-sport defaults to 443, admin-ssh-port to 22, admin-port (HTTP) to 80
 * and admin-telnet-port to 23 (CLI Reference 6.4.16-8.0.0), so absent
 * settings are on the default ports. Whether a service is allowed on any
 * interface is not judged here (FGT-IF-001, FGT-IF-002).
 */
export const AdminDefaultPorts: IRule = {
  id: 'FGT-MGMT-010',
  selector: 'config system global',
  vendor: 'fortinet-fortigate',
  category: 'Service-Hardening',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    description: 'HTTPS, SSH, HTTP and Telnet administrative access should listen on non-default ports.',
    remediation: 'Under "config system global" move administrative access to unused non-standard ports, for example "set admin-sport 8443", "set admin-ssh-port 2222", "set admin-port 8081" and "set admin-telnet-port 2323", or turn HTTP and Telnet administration off on every interface.',
    security: {
      cwe: ['CWE-1188'],
    },
    tags: [
      { type: 'general', label: 'hardening' },
      { type: 'general', label: 'management' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    if (!isBlock(node, 'config system global')) return [];
    const services = [
      ['HTTPS', 'admin-sport'],
      ['SSH', 'admin-ssh-port'],
      ['HTTP', 'admin-port'],
      ['Telnet', 'admin-telnet-port'],
    ] as const;
    const onDefault: string[] = [];
    const moved: string[] = [];
    for (const [service, key] of services) {
      const value = readScalarSetting(node, key);
      const port = value ?? GLOBAL_HARDENING_DEFAULTS[key];
      if (strictInteger(port) === Number(GLOBAL_HARDENING_DEFAULTS[key])) {
        onDefault.push(`${service} ${GLOBAL_HARDENING_DEFAULTS[key]} (${value === undefined ? `${key} not set; FortiOS default` : key})`);
      } else {
        moved.push(`${service} ${port}`);
      }
    }
    if (onDefault.length > 0) {
      return fgtResult(
        'FGT-MGMT-010',
        node,
        false,
        `Administrative access is on the default port${onDefault.length > 1 ? 's' : ''}: ${onDefault.join('; ')}. Consider non-standard ports for administrative access.`,
        'info'
      );
    }
    return fgtResult('FGT-MGMT-010', node, true, `Administrative access is on non-default ports: ${moved.join(', ')}.`, 'info');
  },
};

/** A FortiOS release, as written in the configuration file's header. */
interface FortiosRelease {
  major: number;
  minor: number;
  patch: number;
}

/** The release in a header: `<model>-7.4.7-FW-build2731-...`, or `<model> v6.2.3,build1066,...` in older files. */
const HEADER_RELEASE = /(?:-|\sv)(\d{1,2})\.(\d{1,2})\.(\d{1,4})(?:-FW-build|,build)/;

/** The `#config-version=` header of a configuration file and the release read from it. */
interface ConfigHeader {
  /** Whether a `#config-version=` line comes before the first `config` line. */
  present: boolean;
  release: FortiosRelease | undefined;
}

/**
 * The FortiOS release in the `#config-version=` line that a FortiGate writes
 * at the top of a configuration file, read from the document's text. The
 * release is undefined when the engine was given a parsed tree without its
 * text, when no header comes before the first `config` line, or when the
 * header holds a release in neither HEADER_RELEASE form (`present` tells the
 * last case apart).
 */
const releaseFact = defineFact('fortinet-fortigate/release', (doc): ConfigHeader => {
  for (const line of doc.lines()) {
    const text = line.trim();
    if (/^config\s/i.test(text)) break;
    if (!/^#config-version=/i.test(text)) continue;
    const match = HEADER_RELEASE.exec(text.slice('#config-version='.length).split(':')[0] ?? '');
    if (!match?.[1] || !match[2] || !match[3]) return { present: true, release: undefined };
    return { present: true, release: { major: Number(match[1]), minor: Number(match[2]), patch: Number(match[3]) } };
  }
  return { present: false, release: undefined };
});

const releaseOf = (context: Context | undefined): FortiosRelease | undefined => documentOf(context)?.memo(releaseFact).release;

/** Why the release is unknown, for messages: no header, or a header whose release could not be read. */
const unknownReleaseReason = (context: Context | undefined): string =>
  documentOf(context)?.memo(releaseFact).present
    ? 'the FortiOS release could not be read from its "#config-version=" header'
    : 'the configuration does not show its FortiOS release (no "#config-version=" header)';

const releaseName = (release: FortiosRelease): string => `FortiOS ${release.major}.${release.minor}.${release.patch}`;

/** admin-https-ssl-versions values older than TLS 1.2 (sslv3 and tlsv1-0 are gone from the 6.2.16 and later references). */
const WEAK_ADMIN_TLS_VERSIONS: ReadonlySet<string> = new Set(['sslv3', 'tlsv1-0', 'tlsv1-1']);

/**
 * The default admin-https-ssl-versions list of a release: tlsv1-2 tlsv1-3 in
 * the 7.0.0-8.0.0 references, tlsv1-1 tlsv1-2 tlsv1-3 in 6.4.16, and
 * tlsv1-1 tlsv1-2 in 6.0.0. The 6.2 references give none; 6.2 takes the 6.0
 * list, and either neighbour's list holds the same one weak version. The
 * 5.2, 5.4.8 and 5.6.10 references give tlsv1-1 tlsv1-2, as Fortinet
 * technical note 98750 does for 5.2.2, which added the setting. Before 5.2.2
 * there is no list (docs/vendor-defaults.md).
 */
const adminTlsDefault = (release: FortiosRelease): readonly string[] | undefined => {
  if (release.major >= 7) return ['tlsv1-2', 'tlsv1-3'];
  if (release.major === 6) return release.minor >= 4 ? ['tlsv1-1', 'tlsv1-2', 'tlsv1-3'] : ['tlsv1-1', 'tlsv1-2'];
  if (release.major === 5 && (release.minor > 2 || (release.minor === 2 && release.patch >= 2))) return ['tlsv1-1', 'tlsv1-2'];
  return undefined;
};

/**
 * Whether a list setting is only edited: an `append` or `unselect` line with
 * values comes after the last bare `unset`, and no `set` or `select` line
 * with values does, so the lines edit the default list rather than replace
 * it.
 */
const listOnlyEdited = (node: ConfigNode, key: string): boolean => {
  let state: 'none' | 'edited' | 'written' = 'none';
  for (const child of node.children) {
    const words = child.words?.length ? child.words : lexLine(child.id).words;
    const [verb, field, ...args] = words;
    if (field?.text.toLowerCase() !== key) continue;
    const operation = verb?.text.toLowerCase();
    if (operation === 'unset' && args.length === 0) state = 'none';
    if ((operation === 'set' || operation === 'select') && args.length > 0) state = 'written';
    if ((operation === 'append' || operation === 'unselect') && args.length > 0 && state === 'none') state = 'edited';
  }
  return state === 'edited';
};

/**
 * FGT-MGMT-012: HTTPS administrative access should allow only TLS 1.2 and later
 *
 * The admin guide (7.0.0-8.0.0, "FortiGate encryption algorithm cipher
 * suites") says that with strong-crypto enabled only TLS 1.2 and 1.3 are
 * allowed, so on 7.0 and later, or an unknown release, a weak version in
 * admin-https-ssl-versions is a warning only when strong-crypto is disabled,
 * and an info note otherwise. No such page covers earlier releases, so there
 * it is a warning either way. The default list depends on the release read
 * from the header (releaseFact): tlsv1-2 tlsv1-3 in the 7.0.0-8.0.0
 * references, so an absent list passes on 7.0 and later; it includes tlsv1-1
 * before 7.0 (6.0 and 6.4.16 references), so an absent list is a warning
 * there; with the release unknown it is an info finding. With a known
 * default (adminTlsDefault, from 5.2.2), append and unselect lines before
 * any set edit that default, as on the device. Without one (an unknown
 * release, or one before 5.2.2), such lines edit a list the rule does not
 * hold (listOnlyEdited): the list counts as not set unless an appended weak
 * version remains in it, and the finding is an info that says the list was
 * only edited.
 */
export const AdminHttpsTlsVersions: IRule = {
  id: 'FGT-MGMT-012',
  selector: 'config system global',
  vendor: 'fortinet-fortigate',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'HTTPS administrative access should not allow TLS versions older than 1.2.',
    remediation: 'Under "config system global" use "set admin-https-ssl-versions tlsv1-2 tlsv1-3" and keep "strong-crypto" enabled.',
    security: {
      cwe: ['CWE-327'],
    },
    tags: [
      { type: 'general', label: 'management' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: (node: ConfigNode, context?: Context): RuleCheckResult => {
    if (!isBlock(node, 'config system global')) return [];
    const release = releaseOf(context);
    const listDefault = release && adminTlsDefault(release);
    const written = readListSetting(node, 'admin-https-ssl-versions');
    // Without a known default, append and unselect lines alone edit a list the rule does not hold.
    const editsOnly = listDefault === undefined && listOnlyEdited(node, 'admin-https-ssl-versions');
    const keepsWeak = written?.some((version) => WEAK_ADMIN_TLS_VERSIONS.has(version)) ?? false;
    const versions = listDefault
      ? readListSetting(node, 'admin-https-ssl-versions', listDefault)
      : editsOnly && !keepsWeak ? undefined : written;
    // No line, or only edits that leave the default as it is: the list is not set.
    const atDefault = written === undefined
      && (versions === undefined || (listDefault !== undefined && versions.length === listDefault.length && versions.every((v) => listDefault.includes(v))));
    const strong = readOrderedSetting(node, 'strong-crypto', 'system global');
    const strongOn = isFeatureEnabled(strong.value);
    const strongNote = strong.explicit ? '' : ' (FortiOS default)';
    const fix = 'Set "admin-https-ssl-versions tlsv1-2 tlsv1-3".';

    if (versions === undefined || atDefault) {
      if (release === undefined || editsOnly) {
        const subject = editsOnly
          ? 'admin-https-ssl-versions is not set, only edited by append or unselect lines,'
          : 'admin-https-ssl-versions is not set,';
        const basis = release === undefined
          ? `${unknownReleaseReason(context)}: the default${editsOnly ? ' those lines edit' : ''} is tlsv1-2 tlsv1-3 on FortiOS 7.0 and later but includes tlsv1-1 before 7.0`
          : `a Fortinet note says the setting was added in FortiOS 5.2.2, so the list those lines edit on ${releaseName(release)} is not known`;
        return fgtResult('FGT-MGMT-012', node, false, `${subject} and ${basis}. ${fix}`, 'info');
      }
      if (listDefault === undefined) {
        // Before 5.2.2 the setting did not exist (note 98750), so there is no default list to name.
        return fgtResult(
          'FGT-MGMT-012',
          node,
          false,
          `admin-https-ssl-versions is not set, and a Fortinet note says the setting was added in FortiOS 5.2.2, so ${releaseName(release)} has no such list and the rule cannot show that HTTPS administration is limited to TLS 1.2 and later. Upgrade to a release that has the setting, then set "admin-https-ssl-versions tlsv1-2 tlsv1-3".`,
          'warning'
        );
      }
      if (release.major < 7) {
        return fgtResult(
          'FGT-MGMT-012',
          node,
          false,
          `admin-https-ssl-versions is not set, so ${releaseName(release)} uses its default list, which includes tlsv1-1 before FortiOS 7.0; no Fortinet document for these releases says that strong-crypto removes it. ${fix}`,
          'warning'
        );
      }
      return fgtResult(
        'FGT-MGMT-012',
        node,
        true,
        `admin-https-ssl-versions is not set; the ${releaseName(release)} default is tlsv1-2 tlsv1-3.`,
        'info'
      );
    }

    if (versions.length === 0) {
      return fgtResult(
        'FGT-MGMT-012',
        node,
        false,
        'The commands leave an empty admin-https-ssl-versions list when applied in order. The effective HTTPS versions could not be confirmed. Check whether FortiOS accepted these commands and verify the resulting list on the device.',
        'info'
      );
    }
    const weak = versions.filter((version) => WEAK_ADMIN_TLS_VERSIONS.has(version));
    if (weak.length === 0) {
      return fgtResult('FGT-MGMT-012', node, true, 'admin-https-ssl-versions allows no version older than TLS 1.2.', 'info');
    }
    if (!strongOn) {
      return fgtResult(
        'FGT-MGMT-012',
        node,
        false,
        `HTTPS administrative access allows ${weak.join(', ')} (admin-https-ssl-versions) while "strong-crypto ${strong.value ?? ''}" is set. ${fix}`,
        'warning'
      );
    }
    if (release !== undefined && release.major < 7) {
      return fgtResult(
        'FGT-MGMT-012',
        node,
        false,
        `HTTPS administrative access allows ${weak.join(', ')} (admin-https-ssl-versions) on ${releaseName(release)}. The Fortinet documents that say strong-crypto limits HTTPS administration to TLS 1.2 and 1.3 cover FortiOS 7.0 and later. ${fix}`,
        'warning'
      );
    }
    return fgtResult(
      'FGT-MGMT-012',
      node,
      false,
      `admin-https-ssl-versions lists ${weak.join(', ')}. With strong-crypto enabled${strongNote}, FortiOS 7.0 and later allow only TLS 1.2 and 1.3 for HTTPS administration, so these versions apply only if strong-crypto is disabled. ${fix}`,
      'info'
    );
  },
};

/**
 * FGT-SSL-002: SSL inspection profile must use strong protocol settings
 * The default min-allowed-ssl-version is tls-1.1 on FortiOS 7.2-7.6; the 6.4
 * and 7.0 CLI references do not list the setting. An absent value is an
 * info-level hint, not an error.
 */
export const SslProfileStrongProtocol: IRule = {
  id: 'FGT-SSL-002',
  selector: 'config firewall ssl-ssh-profile',
  vendor: 'fortinet-fortigate',
  category: 'Security-Profiles',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure SSL profiles with "set min-allowed-ssl-version tls-1.2". Block weak ciphers and expired/revoked certificates.',
    security: {
      cwe: ['CWE-326'],
    },
    tags: [
      { type: 'general', label: 'ssl' },
      { type: 'general', label: 'encryption' },
      { type: 'general', label: 'tls' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    const profiles = getEditEntries(node);
    if (profiles.length === 0) {
      return fgtResult('FGT-SSL-002', node, true, 'No SSL-SSH profiles configured.', 'info');
    }

    const weak: string[] = [];
    const unset: string[] = [];
    for (const profile of profiles) {
      const name = getEditEntryName(profile);
      if (equalsIgnoreCase(name, 'no-inspection')) continue;

      const sections = SSL_INSPECTION_SECTIONS.map((s) => findConfigSection(profile, s)).filter(
        (s): s is ConfigNode => s !== undefined && !isFeatureDisabled(readScalarSetting(s, 'status'))
      );
      const versions = sections.map((s) => readScalarSetting(s, 'min-allowed-ssl-version'));
      const weakVersions = [...new Set(versions.filter((v): v is string => isWeakSslVersion(v)))];
      if (weakVersions.length > 0) {
        weak.push(`SSL profile "${name}" allows weak TLS version: ${weakVersions.join(', ')}. Use tls-1.2 or higher.`);
      } else if (sections.length === 0 || versions.some((v) => v === undefined)) {
        unset.push(name);
      }
    }

    const hint =
      unset.length > 0
        ? `SSL profile(s) ${unset.map((n) => `"${n}"`).join(', ')} have no explicit minimum for one or more inspection protocols. Check "show full-configuration" for the protocol and FortiOS release. Set "min-allowed-ssl-version tls-1.2" where supported.`
        : '';
    if (weak.length > 0) {
      return fgtResult('FGT-SSL-002', node, false, [...weak, ...(hint ? [hint] : [])].join('\n'), 'error');
    }
    if (hint) {
      return fgtResult('FGT-SSL-002', node, false, hint, 'info');
    }
    return fgtResult('FGT-SSL-002', node, true, 'All SSL profiles use strong protocol settings.', 'info');
  },
};

/**
 * FGT-DOS-001: DoS policies should be configured for WAN interfaces
 * Anomaly defaults: status disable, action pass.
 */
export const DosPolicyRequired: IRule = {
  id: 'FGT-DOS-001',
  selector: 'config',
  vendor: 'fortinet-fortigate',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure DoS policies with anomaly detection for internet-facing interfaces.',
    security: {
      cwe: ['CWE-400'],
    },
    tags: [
      { type: 'general', label: 'dos' },
      { type: 'general', label: 'ddos' },
      { type: 'general', label: 'availability' },
    ],
  },
  check: judgedByDefaults(['config firewall DoS-policy', 'config firewall DoS-policy6'], (node: ConfigNode): RuleCheckResult => {
    const policies = getEditEntries(node);
    if (policies.length === 0) {
      return fgtResult(
        'FGT-DOS-001',
        node,
        false,
        'No DoS policies are configured. Configure DoS protection for internet-facing interfaces.',
        'warning'
      );
    }

    const anomalyPath = 'firewall DoS-policy anomaly';
    const critical: ReadonlySet<string> = new Set(['tcp_syn_flood', 'udp_flood', 'icmp_flood']);
    const findings: RuleResult[] = [];
    for (const policy of policies) {
      if (isFeatureDisabled(readScalarDefault(policy, 'status', 'firewall DoS-policy'))) continue;
      const policyName = getEditEntryName(policy);
      const section = findConfigSection(policy, 'anomaly');
      const anomalies = section ? getEditEntries(section) : [];
      const enabled = anomalies.filter((a) => isFeatureEnabled(readScalarDefault(a, 'status', anomalyPath)));
      if (enabled.length === 0) {
        findings.push(offenderResult('FGT-DOS-001', policy, `DoS policy "${policyName}" has no anomaly detection enabled.`, 'warning'));
        continue;
      }
      const issues: string[] = [];
      for (const anomaly of enabled) {
        const anomalyName = getEditEntryName(anomaly).toLowerCase();
        if (!critical.has(anomalyName)) continue;
        const action = readScalarDefault(anomaly, 'action', anomalyPath) ?? 'pass';
        if (!equalsIgnoreCase(action, 'block')) {
          issues.push(`DoS policy "${policyName}": ${anomalyName} is set to ${action}. Consider blocking.`);
        }
      }
      if (issues.length > 0) findings.push(offenderResult('FGT-DOS-001', policy, issues.join(' '), 'warning'));
    }

    if (findings.length > 0) return findings;
    return fgtResult(
      'FGT-DOS-001',
      node,
      true,
      `${policies.length} DoS policy(ies) configured with anomaly detection.`,
      'info'
    );
  }),
};

/**
 * FGT-SDW-002: SD-WAN should have health checks configured
 * SD-WAN status defaults to disable.
 */
export const SdwanHealthCheckRequired: IRule = {
  id: 'FGT-SDW-002',
  selector: 'config system sdwan',
  vendor: 'fortinet-fortigate',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure SD-WAN health checks for each member to monitor link quality.',
  },
  check: (node: ConfigNode): RuleResult => {
    if (!isFeatureEnabled(effective(node, 'status', 'system sdwan'))) {
      return fgtResult('FGT-SDW-002', node, true, 'SD-WAN is not enabled.', 'info');
    }

    const membersSection = findConfigSection(node, 'members');
    const healthSection = findConfigSection(node, 'health-check');
    const members = membersSection ? getEditEntries(membersSection) : [];
    const healthChecks = healthSection ? getEditEntries(healthSection) : [];

    if (members.length > 0 && healthChecks.length === 0) {
      return fgtResult(
        'FGT-SDW-002',
        node,
        false,
        'SD-WAN has members configured but no health checks. Configure health checks for link monitoring.',
        'warning'
      );
    }
    return fgtResult(
      'FGT-SDW-002',
      node,
      true,
      `SD-WAN configured with ${healthChecks.length} health check(s) and ${members.length} member(s).`,
      'info'
    );
  },
};

/**
 * FGT-VPN-003: IPsec VPN should use IKEv2
 * Default ike-version is 1.
 */
export const VpnIkeVersion2: IRule = {
  id: 'FGT-VPN-003',
  selector: 'config vpn ipsec phase1-interface',
  vendor: 'fortinet-fortigate',
  category: 'VPN',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure IPsec tunnels with "set ike-version 2" for improved security and performance.',
    security: {
      cwe: ['CWE-327'],
    },
    tags: [
      { type: 'general', label: 'vpn' },
      { type: 'general', label: 'ipsec' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const tunnels = getEditEntries(node);
    if (tunnels.length === 0) {
      return fgtResult('FGT-VPN-003', node, true, 'No IPsec tunnels configured.', 'info');
    }

    const findings: RuleResult[] = [];
    for (const tunnel of tunnels) {
      if (effectiveInteger(tunnel, 'ike-version', 'vpn ipsec phase1-interface') !== 2) {
        const note = hasSetValue(tunnel, 'ike-version') ? '' : ' (ike-version is not set; the FortiOS default is 1)';
        findings.push(
          offenderResult(
            'FGT-VPN-003',
            tunnel,
            `IPsec tunnel "${getEditEntryName(tunnel)}" uses IKEv1${note}. Upgrade to IKEv2 for better security.`,
            'warning'
          )
        );
      }
    }

    if (findings.length > 0) return findings;
    return fgtResult('FGT-VPN-003', node, true, 'All IPsec tunnels use IKEv2.', 'info');
  },
};

/**
 * FGT-VPN-004: IPsec Phase 1 should avoid DH groups 1, 2, and 5.
 */
export const VpnStrongDhGroup: IRule = {
  id: 'FGT-VPN-004',
  selector: 'config vpn ipsec phase1-interface',
  vendor: 'fortinet-fortigate',
  category: 'VPN',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure a shared Phase 1 DH group, such as group 20 or 21. Remove groups 1, 2, and 5.',
    security: {
      cwe: ['CWE-327'],
      cvssScore: 7.4,
    },
    tags: [
      { type: 'general', label: 'vpn' },
      { type: 'general', label: 'ipsec' },
      { type: 'general', label: 'cryptography' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const tunnels = getEditEntries(node);
    if (tunnels.length === 0) {
      return fgtResult('FGT-VPN-004', node, true, 'No IPsec tunnels configured.', 'info');
    }

    const findings: RuleResult[] = [];
    const tunnelsWithoutGroups: string[] = [];
    for (const tunnel of tunnels) {
      const name = getEditEntryName(tunnel);
      const groups = getSetValues(tunnel, 'dhgrp')
        .map((g) => parseInteger(g))
        .filter((g): g is number => g !== null);
      if (groups.length === 0) {
        tunnelsWithoutGroups.push(name);
        continue;
      }
      const weak = groups.filter((g) => WEAK_DH_GROUPS.has(g));
      if (weak.length > 0) {
        const message = `IPsec tunnel "${name}" uses weak DH group(s): ${weak.join(', ')}. Use group 20 or 21 if both peers support it.`;
        findings.push(offenderResult('FGT-VPN-004', tunnel, message, 'error'));
      }
    }

    if (findings.length > 0) return findings;
    const note = tunnelsWithoutGroups.length > 0
      ? ` Verify the effective dhgrp for ${tunnelsWithoutGroups.map((name) => `"${name}"`).join(', ')}. FortiOS 7.6.0 used group 14 by default.`
      : '';
    return fgtResult('FGT-VPN-004', node, true, `No IPsec tunnel explicitly lists DH groups 1, 2, or 5.${note}`, 'info');
  },
};

/**
 * FGT-VPN-005: IPsec Phase 2 should have PFS enabled
 * PFS defaults to enable for route-based and policy-based tunnels.
 */
export const VpnPfsEnabled: IRule = {
  id: 'FGT-VPN-005',
  selector: 'config vpn ipsec phase2-interface',
  selectors: ['config vpn ipsec phase2'],
  vendor: 'fortinet-fortigate',
  category: 'VPN',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable Perfect Forward Secrecy (PFS) in Phase 2 using "set pfs enable".',
    security: {
      cwe: ['CWE-326'],
    },
    tags: [
      { type: 'general', label: 'vpn' },
      { type: 'general', label: 'ipsec' },
      { type: 'general', label: 'pfs' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    // The engine dispatches by prefix, so require a complete Phase 2 header.
    const header = normaliseId(node);
    if (header !== 'config vpn ipsec phase2' && header !== 'config vpn ipsec phase2-interface') return [];

    const tunnels = getEditEntries(node);
    if (tunnels.length === 0) {
      return fgtResult('FGT-VPN-005', node, true, 'No IPsec Phase 2 tunnels configured.', 'info');
    }

    const findings = tunnels
      .filter((t) => !isPfsEnabled(t))
      .map((t) =>
        offenderResult(
          'FGT-VPN-005',
          t,
          `IPsec Phase 2 tunnel "${getEditEntryName(t)}" does not have PFS enabled. Enable PFS for better security.`,
          'warning'
        )
      );
    if (findings.length > 0) return findings;
    return fgtResult('FGT-VPN-005', node, true, 'All IPsec Phase 2 tunnels have PFS enabled.', 'info');
  },
};

/**
 * FGT-VPN-006: SSL VPN should use strong protocol settings
 * Only judged when SSL VPN listens on an interface (source-interface set).
 * Defaults: login-attempt-limit 2, idle-timeout 300 s.
 */
export const SslVpnStrongSettings: IRule = {
  id: 'FGT-VPN-006',
  selector: 'config vpn ssl settings',
  vendor: 'fortinet-fortigate',
  category: 'VPN',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure SSL VPN with "set ssl-min-proto-ver tls1-2" and enable login attempt limits.',
    security: {
      cwe: ['CWE-326', 'CWE-307'],
    },
    tags: [
      { type: 'general', label: 'vpn' },
      { type: 'general', label: 'ssl' },
      { type: 'general', label: 'remote-access' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    const path = 'vpn ssl settings';
    if (isFeatureDisabled(readScalarDefault(node, 'status', path)) || !readListSetting(node, 'source-interface')?.length) {
      return fgtResult('FGT-VPN-006', node, true, 'SSL VPN is not listening on any interface.', 'info');
    }

    const issues: string[] = [];
    const minProto = readScalarSetting(node, 'ssl-min-proto-ver');
    if (minProto && WEAK_SSL_VPN_VERSIONS.has(minProto.toLowerCase())) {
      issues.push(`SSL VPN minimum protocol version is ${minProto}. Use tls1-2 or higher.`);
    }

    const attempts = parseInteger(readScalarDefault(node, 'login-attempt-limit', path) ?? '');
    if (attempts === null || attempts === 0 || attempts > 5) {
      issues.push(`SSL VPN login attempt limit is ${attempts === 0 ? '0 (unlimited)' : String(attempts)}. Configure 5 or fewer attempts.`);
    }

    const idle = parseInteger(readScalarDefault(node, 'idle-timeout', path) ?? '');
    if (idle === 0) {
      issues.push('SSL VPN idle timeout is disabled (0). Configure 300-600 seconds.');
    } else if (idle !== null && idle > 600) {
      issues.push(`SSL VPN idle timeout is ${idle} seconds. Consider reducing to 300-600 seconds.`);
    }

    if (issues.length > 0) {
      return fgtResult('FGT-VPN-006', node, false, issues.join('\n'), 'error');
    }
    const note = minProto ? '' : ' ssl-min-proto-ver is not set; the FortiOS default is tls1-2.';
    return fgtResult('FGT-VPN-006', node, true, `SSL VPN settings are properly configured.${note}`, 'info');
  },
};

/**
 * FGT-NET-003: WAN interfaces should not have management access enabled
 */
export const NoWanManagementAccess: IRule = {
  id: 'FGT-NET-003',
  selector: 'config system interface',
  vendor: 'fortinet-fortigate',
  category: 'Service-Hardening',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Remove HTTPS, SSH, and other management protocols from WAN interface allowaccess.',
    security: {
      cwe: ['CWE-284'],
      cvssScore: 8.6,
    },
    tags: [
      { type: 'general', label: 'management' },
      { type: 'general', label: 'access-control' },
      { type: 'general', label: 'wan' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const findings: RuleResult[] = [];
    for (const iface of getEditEntries(node)) {
      if (!equalsIgnoreCase(readScalarDefault(iface, 'role', 'system interface') ?? '', 'wan')) continue;
      const mgmt = (readListSetting(iface, 'allowaccess') ?? []).filter((a) => WAN_MANAGEMENT_PROTOCOLS.has(a.toLowerCase()));
      if (mgmt.length > 0) {
        findings.push(offenderResult('FGT-NET-003', iface, `WAN interface "${getEditEntryName(iface)}" has management protocols enabled: ${mgmt.join(', ')}`, 'error'));
      }
    }

    if (findings.length > 0) return findings;
    return fgtResult('FGT-NET-003', node, true, 'No WAN interfaces have management access enabled.', 'info');
  },
};

/**
 * FGT-NET-004: Zones should block intra-zone traffic
 *
 * FortiOS 6.4-8.0 CLI reference: `intrazone` defaults to deny. An explicit
 * allow is a warning, or info while the zone has fewer than two interfaces
 * (the setting governs traffic between different member interfaces).
 */
export const ZoneIntrazoneDeny: IRule = {
  id: 'FGT-NET-004',
  selector: 'config system zone',
  vendor: 'fortinet-fortigate',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Zones should block traffic between their member interfaces unless a policy allows it.',
    remediation: 'Set "intrazone deny" on the zone and add firewall policies with the zone as both source and destination for the traffic that must pass between its interfaces.',
    security: {
      cwe: ['CWE-284'],
    },
    tags: [
      { type: 'general', label: 'segmentation' },
      { type: 'general', label: 'zone' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    if (normaliseId(node) !== 'config system zone') return [];
    const zones = getEditEntries(node);
    if (zones.length === 0) {
      return fgtResult('FGT-NET-004', node, true, 'No zones configured.', 'info');
    }

    const findings: RuleResult[] = [];
    for (const zone of zones) {
      if (!equalsIgnoreCase(readScalarSetting(zone, 'intrazone') ?? 'deny', 'allow')) continue;
      const name = getEditEntryName(zone);
      const members = readListSetting(zone, 'interface')?.length ?? 0;
      if (members < 2) {
        findings.push(offenderResult('FGT-NET-004', zone, `Zone "${name}" has intrazone allow but ${members} interface(s); it will let traffic pass between interfaces once a second one joins.`, 'info'));
        continue;
      }
      findings.push(offenderResult('FGT-NET-004', zone, `Zone "${name}" allows traffic between its ${members} interfaces without a firewall policy (intrazone allow).`, 'warning'));
    }

    if (findings.length > 0) return findings;
    return fgtResult('FGT-NET-004', node, true, 'No zone allows traffic between its interfaces (intrazone deny).', 'info');
  },
};

/**
 * FGT-POL-006: Accept policies with security profiles should have SSL inspection
 * Default ssl-ssh-profile is "no-inspection".
 */
export const PolicySslInspectionRequired: IRule = {
  id: 'FGT-POL-006',
  selector: 'config firewall policy',
  vendor: 'fortinet-fortigate',
  category: 'Security-Profiles',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Attach SSL-SSH inspection profile to policies for encrypted traffic visibility.',
    security: {
      cwe: ['CWE-693'],
    },
    tags: [
      { type: 'general', label: 'ssl-inspection' },
      { type: 'general', label: 'visibility' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const policies = getEditEntries(node);
    if (policies.length === 0) {
      return fgtResult('FGT-POL-006', node, true, 'No firewall policies configured.', 'info');
    }

    const findings: RuleResult[] = [];
    for (const policy of policies) {
      if (isPolicyDisabled(policy)) continue;
      if (!isPolicyAccept(policy)) continue;
      // Only policies with other security profiles (security inspection is intended)
      if (!hasSecurityProfile(policy)) continue;

      const profile = effective(policy, 'ssl-ssh-profile', 'firewall policy');
      if (!profile || equalsIgnoreCase(profile, 'no-inspection')) {
        findings.push(offenderResult('FGT-POL-006', policy, `Accept policy ${getEditEntryName(policy)} has security profiles but no SSL inspection profile.`, 'warning'));
      }
    }

    if (findings.length > 0) return findings;
    return fgtResult('FGT-POL-006', node, true, 'Policies with security profiles have SSL inspection attached.', 'info');
  },
};

// ============================================================================
// Authenticated time and routing sources
// ============================================================================

/**
 * True when the last direct `set <key> <value...>` or `unset <key>` leaves a
 * value. Secrets print as `ENC <cipher>`, so the value may span several words.
 */
const hasSecretSetting = (node: ConfigNode, key: string): boolean => {
  const children = node.children ?? [];
  for (let index = children.length - 1; index >= 0; index--) {
    const child = children[index];
    if (!child) continue;
    const words = child.words?.length ? child.words : lexLine(child.id).words;
    const [verb, field, ...values] = words;
    if (field?.text.toLowerCase() !== key) continue;
    const operation = verb?.text.toLowerCase();
    if (operation === 'unset' && values.length === 0) return false;
    if (operation === 'set') return values.some((value) => value.text.trim() !== '');
  }
  return false;
};

/** The largest `key-id` that the 6.4.16 to 8.0.0 CLI references accept for an NTP server. */
const NTP_KEY_ID_MAX = 4294967295;

/**
 * Why an NTP server's `key-id` names no usable key, for a message, or
 * undefined. The last direct `set key-id` or `unset key-id` decides; unset
 * is the default 0 (7.6.0 and 8.0.0 references). 0 names no key: NTP key IDs
 * run from 1 (ntp.org authentication support page), and in RFC 5905's code
 * skeleton an association is authenticated only with a nonzero key ID. A
 * value that is not one whole number from 0 to NTP_KEY_ID_MAX is no key ID.
 */
const unusableNtpKeyId = (entry: ConfigNode): string | undefined => {
  const words = readSettingWords(entry, 'key-id');
  if (words === undefined) return 'key-id is not set (the FortiOS default is 0)';
  const text = words.join(' ');
  const value = words.length === 1 && /^\d{1,10}$/.test(text) ? Number(text) : null;
  if (value === 0) return `key-id is ${text}`;
  if (value === null || value > NTP_KEY_ID_MAX) return `key-id is "${text}", which is not a whole number from 0 to ${NTP_KEY_ID_MAX} as the FortiOS CLI reference requires, so it is not a usable key ID`;
  return undefined;
};

/**
 * Whether a release's NTP server entries default to MD5 when `key-type` is
 * not set. 'MD5': the 7.4.4, 7.4.8, 7.6.0, 7.6.1, 7.6.3 and 8.0.0 CLI
 * references give `key-type` in `config ntpserver` the default MD5, and
 * Fortinet technical tip 225968 says only MD5 exists before 6.2.0.
 * 'disputed': the 6.2.16, 6.4.16, 7.0.0, 7.2.0 to 7.2.14, 7.4.0 and 7.4.3
 * references have no per-server `key-type` and describe authentication as
 * MD5 for NTPv3 and SHA1 for NTPv4, while the same tip says `key-type` takes
 * MD5 or SHA1 from 6.2.0 and defaults to MD5. Unknown release: undefined.
 */
const ntpKeyTypeDefault = (release: FortiosRelease | undefined): 'MD5' | 'disputed' | undefined => {
  if (release === undefined) return undefined;
  const { major, minor, patch } = release;
  if (major > 7 || (major === 7 && minor >= 6) || (major === 7 && minor === 4 && patch >= 4)) return 'MD5';
  if (major < 6 || (major === 6 && minor < 2)) return 'MD5';
  return 'disputed';
};

const NON_MD5_NTP_KEY_TYPES: ReadonlySet<string> = new Set(['SHA1', 'SHA256', 'AES128']);

/**
 * Whether an authenticated NTP server entry uses MD5, which RFC 8573
 * deprecates for NTP: the clause for the message, the finding's level and
 * what to do, or undefined when it uses another type. `ntpv3 enable` means
 * MD5 whatever `key-type` says: tip 225968 says NTPv3 supports only MD5 and
 * that SHA1 and SHA256 do not work with it. Otherwise the last direct
 * `key-type` decides, and without one the release's default
 * (ntpKeyTypeDefault) does, with an `info` when the release is unknown or
 * its sources disagree.
 */
const ntpMd5 = (entry: ConfigNode, context: Context | undefined): { text: string; level: FgtLevel; fix: string } | undefined => {
  const release = releaseOf(context);
  const keyType = readScalarSetting(entry, 'key-type');
  const ntpv3 = readScalarSetting(entry, 'ntpv3');
  if (isFeatureEnabled(ntpv3)) {
    const fix = ntpKeyTypeFix(release, true);
    if (keyType !== undefined && !equalsIgnoreCase(keyType, 'md5')) {
      const setting = NON_MD5_NTP_KEY_TYPES.has(keyType.toUpperCase()) ? `key-type ${keyType}` : 'unrecognized key-type';
      return { text: `uses NTPv3 (ntpv3 ${ntpv3}), which supports only MD5 authentication, so its ${setting} does not work`, level: 'warning', fix };
    }
    return { text: `authenticates with MD5 (ntpv3 ${ntpv3}, and NTPv3 supports only MD5)`, level: 'warning', fix };
  }
  const fix = ntpKeyTypeFix(release, false);
  if (keyType !== undefined) return equalsIgnoreCase(keyType, 'md5') ? { text: `authenticates with MD5 (key-type ${keyType})`, level: 'warning', fix } : undefined;
  const fallback = ntpKeyTypeDefault(release);
  if (release === undefined || fallback === undefined) {
    return {
      text: `may authenticate with MD5 (key-type is not set and ${unknownReleaseReason(context)}: the default is MD5 from FortiOS 7.4.4 and 7.6.0, while for earlier releases Fortinet's documents differ)`,
      level: 'info',
      fix,
    };
  }
  if (fallback === 'MD5') return { text: `authenticates with MD5 (key-type is not set, and the ${releaseName(release)} default is MD5)`, level: 'warning', fix };
  return {
    text: `may authenticate with MD5 (key-type is not set, and for ${releaseName(release)} Fortinet's documents differ: the CLI reference gives MD5 for NTPv3 and SHA1 for NTPv4, the default, while a Fortinet technical tip says the default key-type is MD5)`,
    level: 'info',
    fix,
  };
};

/** Explicit key types outside the published options leave authentication unconfirmed. */
const unconfirmedNtpKeyType = (entry: ConfigNode, context: Context | undefined): string | undefined => {
  const keyType = readScalarSetting(entry, 'key-type')?.toUpperCase();
  if (keyType === undefined || keyType === 'MD5') return undefined;
  if (!NON_MD5_NTP_KEY_TYPES.has(keyType)) return 'sets an unrecognized key-type';
  const release = releaseOf(context);
  if (release === undefined) {
    return keyType === 'AES128' ? `sets key-type AES128, which the FortiOS 8.0 CLI reference documents, and ${unknownReleaseReason(context)}` : undefined;
  }
  const beforeSha1 = release.major < 6 || (release.major === 6 && release.minor < 2);
  const beforeSha256 = beforeSha1 || ntpKeyTypeDefault(release) === 'disputed';
  if (beforeSha1 || (keyType === 'SHA256' && beforeSha256) || (keyType === 'AES128' && release.major < 8)) {
    return `sets key-type ${keyType}, which is outside the documented options for ${releaseName(release)}`;
  }
  return undefined;
};

/**
 * What to do about an MD5 key on a release, for messages. Tip 225968: before
 * 6.2.0 only MD5 exists and there is no `key-type`; from 6.2.0 to 7.4.3
 * MD5 and SHA1, where the CLI references tie SHA1 to NTPv4 (`ntpv3
 * disable`, the default); from 7.4.4 also SHA256. The 8.0.0 reference adds
 * AES128.
 */
const ntpKeyTypeFix = (release: FortiosRelease | undefined, ntpv3On: boolean): string => {
  if (release !== undefined && (release.major < 6 || (release.major === 6 && release.minor < 2))) {
    return `${releaseName(release)} offers only MD5 for NTP authentication (Fortinet's tip says key types other than MD5 arrived in 6.2.0), so a stronger key needs an upgrade.`;
  }
  if (release !== undefined && ntpKeyTypeDefault(release) === 'disputed') {
    return `On ${releaseName(release)}, ${ntpv3On ? 'set "ntpv3 disable"' : 'keep NTPv4 ("ntpv3 disable", the default)'} and authenticate with SHA1, which the CLI reference ties to NTPv4 and which Fortinet's tip says "key-type SHA1" selects; use the same type on the server.`;
  }
  if (release !== undefined) {
    const types = release.major >= 8 ? '"key-type SHA256" or "key-type AES128"' : '"key-type SHA256"';
    return `${ntpv3On ? 'Set "ntpv3 disable" and set' : 'Set'} ${types}, the same type as on the server.`;
  }
  return `${ntpv3On ? 'Set "ntpv3 disable" and set' : 'Set'} "key-type SHA256" (FortiOS 7.4.4 and later; 8.0 also offers AES128), or authenticate with SHA1 over NTPv4 on 6.2 to 7.4.3, the same type as on the server; releases before 6.2 offer only MD5.`;
};

/**
 * FGT-SYS-009: NTP servers should be authenticated
 *
 * Per-server `authentication` (default disable), `key` and `key-id` sit in
 * each `config ntpserver` entry (CLI Reference 6.2-8.0), and every direct
 * `config ntpserver` subsection is read, with entries placed directly in the
 * block. `key-id` must name a usable key (unusableNtpKeyId), and the key type
 * must be supported and stronger than MD5. They serve custom servers only, and the
 * block-level key settings serve the FortiGate's own NTP server
 * (server-mode). No Fortinet document read offers or describes
 * authentication of the FortiGuard servers, so `type fortiguard` (the
 * default) with synchronization on gets an info finding instead of a pass.
 */
export const NtpServerAuthentication: IRule = {
  id: 'FGT-SYS-009',
  selector: 'config system ntp',
  vendor: 'fortinet-fortigate',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'NTP servers should be authenticated with a shared key.',
    remediation:
      'Use custom NTP servers that support authentication: under "config system ntp" set "type custom", then under "config ntpserver" set "authentication enable", "key" and a "key-id" from 1 on each server entry, matching the key configured on the NTP server, and avoid MD5: keep "ntpv3 disable" and use "key-type SHA256" from FortiOS 7.4.4 (AES128 is also offered on 8.0), or SHA1 over NTPv4 on 6.2 to 7.4.3. Releases before 6.2 offer only MD5. FortiOS has no key setting for the FortiGuard servers.',
    security: {
      cwe: ['CWE-345'],
    },
  },
  check: (node: ConfigNode, context?: Context): RuleCheckResult => {
    if (normaliseId(node) !== 'config system ntp') return [];
    const id = 'FGT-SYS-009';
    if (!isFeatureEnabled(readScalarDefault(node, 'ntpsync', 'system ntp'))) {
      return fgtResult(id, node, true, 'NTP synchronization is not enabled (FGT-SYS-002 reports this), so server authentication is not judged.', 'info');
    }
    const typeSetting = readScalarSetting(node, 'type');
    const type = readScalarDefault(node, 'type', 'system ntp') ?? 'fortiguard';
    if (equalsIgnoreCase(type, 'fortiguard')) {
      const source = typeSetting === undefined ? 'type is not set; the FortiOS default is fortiguard' : `type ${typeSetting}`;
      return fgtResult(
        id,
        node,
        false,
        `NTP synchronizes with the FortiGuard servers (${source}). FortiOS offers no authentication setting for them: the per-server key settings under "config ntpserver" apply only to custom servers, so this time source cannot be shown to be authenticated. To authenticate time, use "set type custom" with servers that share a key.`,
        'info'
      );
    }

    const entries = ntpServerEntries(node);
    const findings: RuleResult[] = [];
    let servers = 0;
    for (const entry of entries) {
      const server = readScalarSetting(entry, 'server');
      if (!server) continue;
      servers++;
      const label = `NTP server ${server} (entry ${getEditEntryName(entry)})`;
      const authentication = readScalarSetting(entry, 'authentication');
      if (!isFeatureEnabled(authentication)) {
        const note = authentication === undefined ? ' (authentication is not set; the FortiOS default is disable)' : '';
        findings.push(offenderResult(id, entry, `${label} is not authenticated${note}. Set "authentication enable" with a key and key-id that the server shares.`, 'warning'));
        continue;
      }
      if (!hasSecretSetting(entry, 'key')) {
        findings.push(offenderResult(id, entry, `${label} has authentication enabled but no key is set.`, 'warning'));
        continue;
      }
      const keyId = unusableNtpKeyId(entry);
      const md5 = ntpMd5(entry, context);
      if (keyId) {
        const also = md5 ? ` The entry also ${md5.text}, and RFC 8573 deprecates MD5 for NTP. ${md5.fix}` : '';
        findings.push(
          offenderResult(
            id,
            entry,
            `${label} has authentication enabled and a key, but ${keyId}. NTP key IDs start at 1, and RFC 5905 authenticates only with a nonzero key ID. Set "key-id" to the ID that the server gives this key.${also}`,
            'warning'
          )
        );
      } else if (md5) {
        findings.push(offenderResult(id, entry, `${label} ${md5.text}, and RFC 8573 deprecates MD5 for NTP authentication. ${md5.fix}`, md5.level));
      } else {
        const unconfirmed = unconfirmedNtpKeyType(entry, context);
        if (unconfirmed) {
          findings.push(offenderResult(id, entry, `${label} ${unconfirmed}. The rule could not confirm which authentication type the device uses. Check the export and use a type documented for the FortiOS release that also matches the server.`, 'info'));
        }
      }
    }

    if (findings.length > 0) return findings;
    if (servers === 0) {
      return fgtResult(id, node, true, 'No custom NTP server is configured (FGT-SYS-002 reports this), so server authentication is not judged.', 'info');
    }
    return fgtResult(id, node, true, 'Every custom NTP server has authentication enabled with a key, a nonzero key-id and a key type other than MD5 (key values are not checked).', 'info');
  },
};

/** An IPv4 address and mask as unsigned 32-bit numbers. */
interface Ipv4Prefix {
  address: number;
  mask: number;
}

/**
 * The last direct `set <key> <a.b.c.d> <mask>` (or `<a.b.c.d>/<len>`,
 * `<a.b.c.d>/<mask>`, or a bare address as a host) of a node; an
 * `unset <key>` clears it.
 */
const readIpv4Setting = (node: ConfigNode, key: string): Ipv4Prefix | undefined => {
  const children = node.children ?? [];
  for (let index = children.length - 1; index >= 0; index--) {
    const child = children[index];
    if (!child) continue;
    const words = child.words?.length ? child.words : lexLine(child.id).words;
    const [verb, field, ...values] = words;
    if (field?.text.toLowerCase() !== key) continue;
    const operation = verb?.text.toLowerCase();
    if (operation === 'unset' && values.length === 0) return undefined;
    if (operation !== 'set') continue;
    const [first, second] = values.map((value) => value.text.trim());
    if (!first || values.length > 2) return undefined;
    const [host, length] = second === undefined ? first.split('/') : [first];
    const address = parseIp(host ?? '');
    if (address === null) return undefined;
    if (second !== undefined) {
      const mask = parseIp(second);
      return mask === null ? undefined : { address, mask };
    }
    if (length === undefined) return { address, mask: 0xffffffff };
    if (length.includes('.')) {
      const mask = parseIp(length);
      return mask === null ? undefined : { address, mask };
    }
    const bits = /^\d{1,2}$/.test(length) ? Number(length) : NaN;
    return bits >= 0 && bits <= 32 ? { address, mask: prefixToMask(bits) } : undefined;
  }
  return undefined;
};

const prefixContains = (prefix: Ipv4Prefix, address: number): boolean =>
  ((prefix.address ^ address) & prefix.mask) >>> 0 === 0;

interface FgtInterface {
  /** The name as written after `edit`. */
  name: string;
  /** The VDOM named by `set vdom`, when there is one. */
  vdom: string | undefined;
  /** Static IPv4 addresses: `set ip` and each `config secondaryip` entry. */
  addresses: number[];
  /** `set type loopback`. */
  loopback: boolean;
  /** The addressing mode when the address is assigned at run time (`dhcp`, `pppoe`, `pppoa`); the default is static. */
  dynamic: string | undefined;
}

/** Addressing modes of `config system interface` that get the address at run time (CLI reference 7.6.0). */
const DYNAMIC_ADDRESS_MODES: ReadonlySet<string> = new Set(['dhcp', 'pppoe', 'pppoa']);

interface InterfaceTable {
  /** Whether the configuration has a `config system interface` block. */
  present: boolean;
  /** Interfaces by lower-case name. */
  byName: Map<string, FgtInterface>;
}

const interfacesFact = defineFact('fortinet-fortigate/interfaces', (doc): InterfaceTable => {
  const byName = new Map<string, FgtInterface>();
  let present = false;
  const addressOf = (entry: ConfigNode): number[] => {
    const own = readIpv4Setting(entry, 'ip');
    return own && own.address !== 0 ? [own.address] : [];
  };
  const visit = (node: ConfigNode): void => {
    if (normaliseId(node) === 'config system interface') {
      present = true;
      for (const entry of getEditEntries(node)) {
        const secondary = findConfigSection(entry, 'secondaryip');
        const addresses = [...addressOf(entry), ...(secondary ? getEditEntries(secondary).flatMap(addressOf) : [])];
        const name = getEditEntryName(entry);
        const mode = (readScalarSetting(entry, 'mode') ?? 'static').toLowerCase();
        byName.set(name.toLowerCase(), {
          name,
          vdom: readScalarSetting(entry, 'vdom'),
          addresses,
          loopback: equalsIgnoreCase(readScalarSetting(entry, 'type') ?? '', 'loopback'),
          dynamic: DYNAMIC_ADDRESS_MODES.has(mode) ? mode : undefined,
        });
      }
      return;
    }
    for (const child of node.children) visit(child);
  };
  for (const node of doc.roots) visit(node);
  return { present, byName };
});

/** The VDOM a block belongs to: the `edit <name>` under `config vdom` that holds it, if any. */
const vdomOf = (node: ConfigNode, context: Context | undefined): string | undefined => {
  const path = documentOf(context)?.ancestors(node) ?? [];
  for (let index = 0; index + 1 < path.length; index++) {
    const block = path[index];
    const entry = path[index + 1];
    if (block && entry && normaliseId(block) === 'config vdom' && /^edit\s/i.test(entry.id.trim())) {
      return getEditEntryName(entry);
    }
  }
  return undefined;
};

/** OSPF area ids are dotted quads; a plain number is read as one. */
const normaliseArea = (area: string): string =>
  /^\d+$/.test(area) ? numToIp(Number(area) >>> 0) : area.trim().toLowerCase();

/** OSPF authentication types that use a cryptographic digest (`md5` before 7.0.1, `message-digest` after). */
const OSPF_DIGEST_AUTH: ReadonlySet<string> = new Set(['md5', 'message-digest']);

/** Plain words for a non-digest OSPF authentication type. */
const ospfWeakness = (type: string): string => (type === 'text' ? 'plain-text authentication' : 'no authentication');

/** The FortiOS default `prefix` of a `config network` entry, 0.0.0.0 0.0.0.0 (CLI Reference 6.4-8.0). */
const DEFAULT_OSPF_NETWORK: Ipv4Prefix = { address: 0, mask: 0 };

/** A setting's last direct single value with surrounding quotes removed; empty counts as unset. */
const readNamedSetting = (node: ConfigNode, key: string): string | undefined =>
  readScalarSetting(node, key)?.replace(/^["']|["']$/g, '').trim() || undefined;

/**
 * Whether an `ospf-interface` entry holds a message-digest key: a
 * `config md5-keys` entry with a `key-string` (CLI Reference 6.4.16, 7.6.0),
 * a `keychain` (7.6.0) or `md5-keychain` (6.4.16), or a 6.0-style
 * `set md5-key <id> <key>` line (6.0 reference); a `set md5-keys` line is
 * accepted too. Key values are never read.
 */
const hasOspfDigestKey = (entry: ConfigNode): boolean => {
  const keys = findConfigSection(entry, 'md5-keys');
  if (keys && getEditEntries(keys).some((key) => readSettingWords(key, 'key-string') !== undefined)) return true;
  if (readNamedSetting(entry, 'keychain') || readNamedSetting(entry, 'md5-keychain')) return true;
  return ['md5-key', 'md5-keys'].some((key) => readSettingWords(entry, key) !== undefined);
};

/** Why an interface without a key fails, for FGT-ROUTE-001 messages. */
const OSPF_NO_KEY = 'no "config md5-keys" entry with a key-string, keychain, md5-keychain or md5-key, so it holds no shared secret; Fortinet\'s troubleshooting tip shows such an interface sending hellos with key ID 0';

/**
 * FGT-ROUTE-001: OSPF should use message-digest authentication
 *
 * OSPF runs on the interfaces whose addresses fall in a `config network`
 * prefix, in that entry's area. A prefix with mask 0.0.0.0, including the
 * default prefix of an entry without one, holds every address: Fortinet's
 * technical tips use it to enable OSPF on all interfaces, so it also holds an
 * interface that gets its address by DHCP, PPPoE or PPPoA. An interface takes the authentication of its
 * `config ospf-interface` entry, or its area's when the entry has none (the
 * default) or there is no entry. Both settings default to none (CLI Reference
 * 6.4-8.0). An interface judged message-digest also needs a key in its own
 * entry (hasOspfDigestKey); keys are set per interface, so one without an
 * entry has none. Passive interfaces send no hellos and are not judged.
 * Loopbacks are not judged unless their entry sets a network type: a Fortinet
 * tip says OSPF treats them as stub networks advertised as host routes (RFC
 * 2328), on which no adjacency forms. No Fortinet page says what `status
 * disable` does to an entry, so such an entry is read as absent.
 */
export const OspfAuthentication: IRule = {
  id: 'FGT-ROUTE-001',
  selector: 'config router ospf',
  vendor: 'fortinet-fortigate',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'OSPF interfaces should use message-digest authentication with a key on each interface.',
    remediation:
      'Under "config router ospf", set "authentication message-digest" (FortiOS 7.0.0 and earlier: "md5") on each area or "config ospf-interface" entry, with keys in "config md5-keys" or a "keychain" that the neighbors share.',
    security: {
      cwe: ['CWE-306', 'CWE-319'],
    },
  },
  check: (node: ConfigNode, context?: Context): RuleCheckResult => {
    if (normaliseId(node) !== 'config router ospf') return [];
    const id = 'FGT-ROUTE-001';
    const sectionEntries = (name: string): ConfigNode[] => {
      const section = findConfigSection(node, name);
      return section ? getEditEntries(section) : [];
    };

    const areaTypes = new Map<string, string>();
    for (const area of sectionEntries('area')) {
      areaTypes.set(normaliseArea(getEditEntryName(area)), (readScalarSetting(area, 'authentication') ?? 'none').toLowerCase());
    }
    const areaType = (area: string): string => areaTypes.get(area) ?? 'none';
    const isDigest = (type: string): boolean => OSPF_DIGEST_AUTH.has(type);

    const networks = sectionEntries('network').flatMap((entry) => {
      // No prefix line, or a last `unset prefix`: the default 0.0.0.0 0.0.0.0.
      const defaulted = readSettingWords(entry, 'prefix') === undefined;
      const prefix = defaulted ? DEFAULT_OSPF_NETWORK : readIpv4Setting(entry, 'prefix');
      if (!prefix) return [];
      return [{ entry, prefix, defaulted, area: normaliseArea(readScalarSetting(entry, 'area') ?? '0.0.0.0') }];
    });
    if (networks.length === 0) {
      return fgtResult(id, node, true, 'OSPF is not in use: no "config network" entry enables it on any interface, so authentication is not judged.', 'info');
    }

    const passive = new Set(readListSetting(node, 'passive-interface') ?? []);
    const table = documentOf(context)?.memo(interfacesFact);
    const vdom = vdomOf(node, context);
    const inVdom = (iface: FgtInterface): boolean => vdom === undefined || iface.vdom === undefined || iface.vdom === vdom;
    const interfaceOf = (name: string): FgtInterface | undefined => {
      const iface = table?.byName.get(name);
      return iface && inVdom(iface) ? iface : undefined;
    };
    const holdsAll = networks.some((n) => n.prefix.mask === 0);
    // A network holds an interface by one of its addresses, or holds every address and so one assigned at run time.
    const holds = (prefix: Ipv4Prefix, addresses: readonly number[], dynamic: boolean): boolean =>
      (dynamic && prefix.mask === 0) || addresses.some((a) => prefixContains(prefix, a));
    const areasOf = (addresses: readonly number[], dynamic: boolean): string[] =>
      [...new Set(networks.filter((n) => holds(n.prefix, addresses, dynamic)).map((n) => n.area))];
    const anyDigestArea = networks.some((n) => isDigest(areaType(n.area)));
    const weakAreas = [...new Set(networks.map((n) => n.area))].filter((area) => !isDigest(areaType(area)));

    const findings: RuleResult[] = [];
    const withEntry = new Set<string>();
    // Interfaces whose entry has status disable: read as having no entry.
    const disabledEntry = new Map<string, string>();
    const loopbacks = new Set<string>();
    // How many interfaces (or, in a fragment, network entries) were judged, for the pass message.
    let judged = 0;
    for (const entry of sectionEntries('ospf-interface')) {
      const interfaceName = readScalarSetting(entry, 'interface');
      if (!interfaceName) continue;
      const ifName = interfaceName.toLowerCase();
      if (isFeatureDisabled(readScalarSetting(entry, 'status'))) {
        disabledEntry.set(ifName, interfaceName);
        continue;
      }
      withEntry.add(ifName);
      if (passive.has(ifName)) continue;
      const iface = interfaceOf(ifName);
      if (iface?.loopback && readScalarSetting(entry, 'network-type') === undefined) {
        loopbacks.add(iface.name);
        continue;
      }
      const own = (readScalarSetting(entry, 'authentication') ?? 'none').toLowerCase();
      const label = `OSPF interface "${getEditEntryName(entry)}" (${interfaceName})`;
      const keyed = hasOspfDigestKey(entry);
      if (isDigest(own)) {
        judged++;
        if (!keyed) findings.push(offenderResult(id, entry, `${label} uses ${own} authentication but has ${OSPF_NO_KEY}. Add a key that its neighbors share.`, 'warning'));
        continue;
      }
      if (own === 'text') {
        judged++;
        findings.push(offenderResult(id, entry, `${label} uses plain-text authentication ("authentication text"), which sends the password in clear. Use message-digest authentication.`, 'warning'));
        continue;
      }
      const ip = readIpv4Setting(entry, 'ip');
      const ownAddress = ip && ip.address !== 0 ? ip.address : undefined;
      const addresses = ownAddress !== undefined ? [ownAddress] : iface ? iface.addresses : [];
      const dynamic = ownAddress === undefined && iface?.dynamic !== undefined && holdsAll;
      if (addresses.length > 0 || dynamic) {
        const areas = areasOf(addresses, dynamic);
        if (areas.length > 0) judged++;
        const weak = areas.filter((area) => !isDigest(areaType(area)));
        if (weak.length > 0) {
          const named = weak.map((area) => `area ${area} (${ospfWeakness(areaType(area))})`).join(', ');
          findings.push(offenderResult(id, entry, `${label} sets no authentication of its own, so it takes the authentication of ${named}. Use message-digest authentication on the entry or the area.`, 'warning'));
        } else if (areas.length > 0 && !keyed) {
          const named = areas.map((area) => `area ${area}`).join(', ');
          findings.push(offenderResult(id, entry, `${label} takes message-digest authentication from ${named} but has ${OSPF_NO_KEY}. Add a key that its neighbors share.`, 'warning'));
        }
      } else if (!anyDigestArea) {
        judged++;
        findings.push(offenderResult(id, entry, `${label} sets no authentication of its own, and no area of this OSPF instance uses message-digest authentication (the interface's address is not in the configuration, so its area is not known).`, 'warning'));
      } else if (!keyed) {
        judged++;
        findings.push(offenderResult(id, entry, `${label} sets no authentication of its own and has ${OSPF_NO_KEY}. Its address is not in the configuration, so its area is not known; set message-digest authentication with a key on the entry.`, 'warning'));
      } else {
        judged++;
        if (weakAreas.length > 0) {
          const named = weakAreas.map((area) => `area ${area} (${ospfWeakness(areaType(area))})`).join(', ');
          findings.push(offenderResult(id, entry, `${label} has a key but sets no authentication of its own, and its address is not in the configuration, so its area could not be determined; not every area of this OSPF instance uses message-digest authentication: ${named}. Set message-digest authentication on the entry.`, 'info'));
        }
      }
    }

    const disabledNote = (names: readonly string[]): string =>
      names.length === 0 ? '' : ` (the "config ospf-interface" entry of ${names.join(', ')} has status disable, which the rule reads as no entry)`;
    for (const network of networks) {
      const type = areaType(network.area);
      const digest = isDigest(type);
      const scope = network.prefix.mask !== 0 ? '' : `, all interfaces${network.defaulted ? '; prefix not set, FortiOS default 0.0.0.0 0.0.0.0' : ''}`;
      const where = `OSPF network ${numToIp(network.prefix.address)}/${maskToPrefix(network.prefix.mask)} (entry ${getEditEntryName(network.entry)}${scope}) in area ${network.area}, which uses ${digest ? `${type} authentication` : ospfWeakness(type)},`;
      if (table?.present) {
        const covered = [...table.byName.entries()]
          .filter(([name, iface]) => !withEntry.has(name) && !passive.has(name) && inVdom(iface) && holds(network.prefix, iface.addresses, iface.dynamic !== undefined));
        for (const [, iface] of covered) if (iface.loopback) loopbacks.add(iface.name);
        const included = covered.filter(([, iface]) => !iface.loopback);
        const members = included.map(([, iface]) =>
          iface.dynamic !== undefined && !iface.addresses.some((a) => prefixContains(network.prefix, a)) ? `${iface.name} (mode ${iface.dynamic})` : iface.name);
        judged += members.length;
        if (members.length === 0) continue;
        const note = disabledNote(included.filter(([name]) => disabledEntry.has(name)).map(([, iface]) => iface.name));
        if (!digest) {
          findings.push(offenderResult(id, network.entry, `${where} covers interface(s) ${members.join(', ')}, which have no "config ospf-interface" entry to set authentication${note}.`, 'warning'));
        } else {
          findings.push(offenderResult(id, network.entry, `${where} covers interface(s) ${members.join(', ')}, which have no "config ospf-interface" entry and so ${OSPF_NO_KEY.replace('so it holds', 'so they hold')}${note}. Add an entry with a key for each.`, 'warning'));
        }
      } else if (withEntry.size === 0) {
        judged++;
        const note = disabledNote([...disabledEntry.values()]);
        if (!digest) {
          findings.push(offenderResult(id, network.entry, `${where} and no "config ospf-interface" entry sets authentication${note}.`, 'warning'));
        } else {
          findings.push(offenderResult(id, network.entry, `${where} but no "config ospf-interface" entry sets a key for its interfaces${note}: OSPF keys are set per interface, and Fortinet's troubleshooting tip shows an interface without one sending hellos with key ID 0.`, 'warning'));
        }
      }
    }

    if (findings.length > 0) return findings;
    const skipped = loopbacks.size === 0
      ? ''
      : ` Loopback interface(s) ${[...loopbacks].join(', ')} are not judged: OSPF advertises a loopback as a host route, and no neighbor forms on it.`;
    if (judged === 0) {
      return fgtResult(id, node, true, `No OSPF interface was found to judge: no interface outside passive-interface has an address in a "config network" prefix, or gets one by DHCP or PPPoE under a network that holds every address.${skipped}`, 'info');
    }
    return fgtResult(id, node, true, `Every OSPF interface found uses message-digest authentication, from its own entry or its area, and has a key of its own (key values are not checked).${skipped}`, 'info');
  },
};

// ============================================================================
// Export all FortiGate rules
// ============================================================================

export const allFortinetRules: IRule[] = [
  HostnameRequired,
  NtpRequired,
  DnsRequired,
  AdminTimeoutRequired,
  PasswordPolicyRequired,
  PreLoginBannerRequired,
  StaticKeyCiphersDisabled,
  DhParamsMinimum,
  PostLoginBannerRequired,
  AdminTrustedHostRequired,
  LimitSuperAdmins,
  DefaultAdminNameUnused,
  NoTelnetAccess,
  NoHttpManagement,
  InterfaceDescriptionRequired,
  PolicyLoggingRequired,
  PolicySecurityProfileRequired,
  NoOverlyPermissivePolicies,
  PolicyCommentRequired,
  NoAnyServicePolicy,
  HARecommended,
  HAEncryptionRequired,
  VpnStrongEncryption,
  VpnDpdEnabled,
  SyslogRequired,
  LogTransportEncrypted,
  EventLoggingEnabled,
  AntivirusProfileRequired,
  IpsSensorRequired,
  ApplicationListRequired,
  UsbAutoInstallDisabled,
  AdminMaintainerDisabled,
  PrivateDataEncryptionEnabled,
  PasswordPolicyEnabled,
  AdminLockoutConfigured,
  Admin2FARequired,
  SnmpSecurityRequired,
  Snmpv3SecurityLevel,
  AdminDefaultPorts,
  AdminHttpsTlsVersions,
  SnmpV1V2cDisabled,
  LdapSecureConnection,
  SslProfileStrongProtocol,
  DosPolicyRequired,
  SdwanHealthCheckRequired,
  VpnIkeVersion2,
  VpnStrongDhGroup,
  VpnPfsEnabled,
  SslVpnStrongSettings,
  NoWanManagementAccess,
  ZoneIntrazoneDeny,
  PolicySslInspectionRequired,
  NtpServerAuthentication,
  OspfAuthentication,
];
