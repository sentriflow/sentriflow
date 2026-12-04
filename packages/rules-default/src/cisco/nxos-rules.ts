// packages/rules-default/src/cisco/nxos-rules.ts
// Cisco NX-OS specific rules

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context, Tag } from '@sentriflow/core';
import { locOf, parseInteger } from '@sentriflow/core';
import { maskSecretLine } from '../common/secret-storage';

// ============================================================================
// Whole-configuration checks
// ============================================================================
//
// Many NX-OS settings are single global statements (`ssh login-attempts 3`,
// `system login block-for ...`), left out of `show running-config` while at
// their default. A rule that judges such a setting has no selector, reads the
// top-level statements once per configuration and reports from the first
// statement: one result per offender at the offender's own line, or, for a
// setting that is absent, one result marked `absent` at the first statement.
// Absence is judged only on a whole configuration: one with a top-level
// `hostname`, `switchname` or `version` line that is not an editor selection.
// A pasted fragment is not reported as "not configured".

type Level = RuleResult['level'];

interface NxosLine {
  node: ConfigNode;
  /** Statement text, trimmed. */
  text: string;
}

interface NxosIndex {
  /** Top-level statements in order: commands inside virtual_root runs, and top-level sections. */
  top: NxosLine[];
  /** First statement of the configuration: whole-configuration rules report from it. */
  anchor: ConfigNode | undefined;
  /** A top-level hostname, switchname or version line, and the configuration is not a snippet. */
  whole: boolean;
}

const nxosIndexCache = new WeakMap<ConfigNode[], NxosIndex>();

const WHOLE_MARKER = /^(?:hostname|switchname|version)\s+\S/i;

const buildNxosIndex = (ast: ConfigNode[]): NxosIndex => {
  const top: NxosLine[] = [];
  for (const node of ast) {
    if (node.type === 'comment') continue;
    if (node.type === 'virtual_root') {
      for (const child of node.children) {
        if (child.type !== 'comment') top.push({ node: child, text: child.id.trim() });
      }
      continue;
    }
    top.push({ node, text: node.id.trim() });
  }
  const anchor = top[0]?.node;
  const whole = anchor !== undefined && anchor.source !== 'snippet' && top.some((l) => WHOLE_MARKER.test(l.text));
  return { top, anchor, whole };
};

const nxosIndexOf = (context: Context | undefined): NxosIndex | undefined => {
  const ast = context?.getAst?.();
  if (!ast) return undefined;
  let index = nxosIndexCache.get(ast);
  if (!index) {
    index = buildNxosIndex(ast);
    nxosIndexCache.set(ast, index);
  }
  return index;
};

/**
 * Check of a rule that judges the whole configuration. It runs on every node
 * (no selector) but judges only at the first statement, so it reports once.
 */
const judgedOnce =
  (judge: (index: NxosIndex, anchor: ConfigNode) => RuleResult[]) =>
  (node: ConfigNode, context: Context): RuleCheckResult => {
    const index = nxosIndexOf(context);
    if (!index || index.anchor !== node) return [];
    return judge(index, node);
  };

const topMatching = (index: NxosIndex, pattern: RegExp): NxosLine[] => index.top.filter((l) => pattern.test(l.text));

const passAt = (ruleId: string, node: ConfigNode, message: string): RuleResult => ({
  passed: true,
  message,
  ruleId,
  nodeId: maskSecretLine(node),
  level: 'info',
  loc: locOf(node),
});

const failAt = (ruleId: string, node: ConfigNode, level: Level, message: string, absent?: boolean): RuleResult => ({
  passed: false,
  message,
  ruleId,
  nodeId: maskSecretLine(node),
  level,
  loc: locOf(node),
  ...(absent === true ? { absent: true } : {}),
});

const tags = (...labels: string[]): Tag[] => labels.map((label) => ({ type: 'general', label }));

// ============================================================================
// Management plane: SSH and sessions
// ============================================================================

/** `ssh key {dsa | rsa [bits] | ecdsa [bits]} [force]`; `ssh key rsa export ...` is not a key. */
const SSH_KEY = /^ssh\s+key\s+(rsa|dsa|ecdsa)\b/i;

/**
 * NXOS-MGMT-001: SSH server key must be RSA of at least 2048 bits or ECDSA
 *
 * The default server key is RSA with 1024 bits; a DSA key is always 1024 bits
 * and DSA is deprecated from 10.6(1)F. With no `ssh key` line the switch uses
 * its default key, which is an info hint on a whole configuration where SSH is
 * not disabled.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-ssh-and-telnet.html
 */
export const NxosSshKeyStrength: IRule = {
  id: 'NXOS-MGMT-001',
  vendor: 'cisco-nxos',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'SSH server key must be RSA of at least 2048 bits or ECDSA (NX-OS)',
    remediation:
      'Disable SSH ("no feature ssh"), generate an RSA key of 2048 bits or more ("ssh key rsa 2048 force") or an ECDSA key ("ssh key ecdsa 256 force"), then enable SSH again ("feature ssh").',
    security: { cwe: ['CWE-326'] },
    tags: tags('ssh', 'encryption', 'management'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-MGMT-001';
    const keys = topMatching(index, SSH_KEY).filter((l) => !/\bexport\b/i.test(l.text));
    if (keys.length === 0) {
      if (index.whole && topMatching(index, /^no\s+feature\s+ssh\s*$/i).length === 0) {
        return [
          failAt(
            id,
            anchor,
            'info',
            'No "ssh key" line: the switch uses its default server key, RSA 1024 bits.',
            true
          ),
        ];
      }
      return [passAt(id, anchor, 'No SSH server key is configured here.')];
    }
    const results: RuleResult[] = [];
    for (const key of keys) {
      const m = key.text.match(/^ssh\s+key\s+(\S+)(?:\s+(\d+))?/i);
      const type = m?.[1]?.toLowerCase();
      if (type === 'dsa') {
        results.push(failAt(id, key.node, 'warning', 'The SSH server key is DSA, which is always 1024 bits and deprecated: use RSA of 2048 bits or more, or ECDSA.'));
      } else if (type === 'rsa') {
        const bits = m?.[2] === undefined ? null : parseInteger(m[2]);
        if (bits === null || bits < 2048) {
          results.push(
            failAt(id, key.node, 'warning', `The SSH server key is RSA of ${bits ?? 1024} bits: use 2048 bits or more, or ECDSA.`)
          );
        }
      }
    }
    if (results.length > 0) return results;
    const first = keys[0];
    return [passAt(id, first ? first.node : anchor, 'The SSH server key is RSA of 2048 bits or more, or ECDSA.')];
  }),
};

/**
 * NXOS-MGMT-002: SSH must not enable all or weak algorithms
 *
 * NX-OS offers only strong SSH algorithms by default; `ssh ciphers all`,
 * `ssh kexalgos all` and `ssh macs all` allow every supported algorithm, and
 * `ssh cipher-mode weak` (deprecated from 10.6(1)F) allows weak ciphers.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-ssh-and-telnet.html
 */
export const NxosSshAlgorithms: IRule = {
  id: 'NXOS-MGMT-002',
  vendor: 'cisco-nxos',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'SSH must not enable all or weak algorithms (NX-OS)',
    remediation:
      'Remove "ssh ciphers all", "ssh kexalgos all", "ssh macs all" and "ssh cipher-mode weak" so the switch offers only its strong default algorithms; name a single algorithm only where a client needs it.',
    security: { cwe: ['CWE-327'] },
    tags: tags('ssh', 'encryption'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-MGMT-002';
    const weak = topMatching(index, /^ssh\s+(?:(?:ciphers|kexalgos|macs)\s+all|cipher-mode\s+weak)\s*$/i);
    if (weak.length === 0) return [passAt(id, anchor, 'SSH offers only its default or named algorithms.')];
    return weak.map((l) =>
      failAt(id, l.node, 'warning', `"${l.text}" lets SSH negotiate weak algorithms: keep the strong defaults.`)
    );
  }),
};

/**
 * NXOS-MGMT-003: SSH must allow at most 3 login attempts
 *
 * `ssh login-attempts <number>` sets the attempts per SSH session (1 to 10);
 * the default is 3.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-ssh-and-telnet.html
 */
export const NxosSshLoginAttempts: IRule = {
  id: 'NXOS-MGMT-003',
  vendor: 'cisco-nxos',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'SSH must allow at most 3 login attempts (NX-OS)',
    remediation: 'Set "ssh login-attempts 3" or lower (3 is the default).',
    security: { cwe: ['CWE-307'] },
    tags: tags('ssh', 'brute-force'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-MGMT-003';
    const line = topMatching(index, /^ssh\s+login-attempts\s+\d+\s*$/i).pop();
    if (!line) return [passAt(id, anchor, 'SSH login attempts are at the default of 3.')];
    const attempts = parseInteger(line.text.match(/(\d+)\s*$/)?.[1] ?? '');
    if (attempts !== null && attempts > 3) {
      return [failAt(id, line.node, 'warning', `SSH allows ${attempts} login attempts per session: set 3 or fewer.`)];
    }
    return [passAt(id, line.node, 'SSH allows at most 3 login attempts.')];
  }),
};

/**
 * NXOS-MGMT-004: Repeated failed logins must start a quiet period
 *
 * `system login block-for <seconds> attempts <tries> within <seconds>` (written
 * `login block-for ...` before the rename) denies Telnet and SSH logins for a
 * quiet period after repeated failures. Without it, failed logins are never
 * blocked.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-aaa.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/config/b_n9k_config_commands_1063/m_s_cmds.html
 */
export const NxosLoginBlockFor: IRule = {
  id: 'NXOS-MGMT-004',
  vendor: 'cisco-nxos',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Repeated failed logins must start a quiet period (NX-OS)',
    remediation:
      'Configure "system login block-for <seconds> attempts <tries> within <seconds>" (written "login block-for ..." on releases before the rename), for example "system login block-for 120 attempts 3 within 60".',
    security: { cwe: ['CWE-307'] },
    tags: tags('login', 'brute-force'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-MGMT-004';
    const line = topMatching(index, /^(?:system\s+)?login\s+block-for\s+\d+\s+attempts\s+\d+\s+within\s+\d+/i)[0];
    if (line) return [passAt(id, line.node, 'Repeated failed logins start a quiet period.')];
    if (index.whole) {
      return [
        failAt(
          id,
          anchor,
          'warning',
          'No "system login block-for" is configured: repeated failed Telnet and SSH logins are never blocked.',
          true
        ),
      ];
    }
    return [passAt(id, anchor, 'Not a whole configuration: the login quiet period is not judged.')];
  }),
};

/** The `line console` and `line vty` stanzas themselves, not another line whose name starts the same. */
const LINE_CONSOLE = /^line\s+console\s*$/i;
const LINE_VTY = /^line\s+vty\s*$/i;

/**
 * NXOS-MGMT-005: Console sessions must time out within 15 minutes
 *
 * `exec-timeout <minutes>` under `line console` (0 to 525600) ends an idle
 * session; 0 disables the timeout and the default is 30 minutes.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/105x/configuration/fundamentals/cisco-nexus-9000-series-nx-os-fundamentals-configuration-guide-release-105x/m-configuring-terninal-settings.html
 */
export const NxosConsoleExecTimeout: IRule = {
  id: 'NXOS-MGMT-005',
  selector: 'line console',
  vendor: 'cisco-nxos',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Console sessions must time out within 15 minutes (NX-OS)',
    remediation:
      'Configure "exec-timeout <minutes>" under "line console" with 15 minutes or less (the NX-OS default is 30; 0 disables the timeout).',
    security: { cwe: ['CWE-613'] },
    tags: tags('session-management', 'timeout', 'console'),
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const id = 'NXOS-MGMT-005';
    if (!LINE_CONSOLE.test(node.id.trim())) return [];
    const timeout = node.children.filter((c) => /^exec-timeout\b/i.test(c.id.trim())).pop();
    if (!timeout) {
      return failAt(id, node, 'warning', 'The console has no exec-timeout: idle sessions end after the default 30 minutes.');
    }
    const minutes = parseInteger(timeout.params[1] ?? '');
    if (minutes === 0) {
      return failAt(id, timeout, 'warning', 'The console exec-timeout is 0, which disables the timeout: set 15 minutes or less.');
    }
    if (minutes !== null && minutes > 15) {
      return failAt(id, timeout, 'warning', `The console exec-timeout is ${minutes} minutes: set 15 minutes or less.`);
    }
    return passAt(id, timeout, 'The console exec-timeout is 15 minutes or less.');
  },
};

/** `[ip] access-class <acl> in` (the running configuration omits `ip`). */
const VTY_ACCESS_CLASS_IN = /^(?:ip\s+)?access-class\s+\S+\s+in\s*$/i;

/**
 * NXOS-MGMT-006: VTY lines must restrict sources with an inbound access class
 *
 * `ip access-class <acl> in` under `line vty` restricts incoming connections to
 * all VTY lines; `ipv6 access-class <acl> in` covers IPv6 only.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-ip-acls.html
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 */
export const NxosVtyAccessClass: IRule = {
  id: 'NXOS-MGMT-006',
  selector: 'line vty',
  vendor: 'cisco-nxos',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'VTY lines must restrict sources with an inbound access class (NX-OS)',
    remediation:
      'Define an ACL of management hosts and apply it under "line vty" with "ip access-class <acl> in" (shown as "access-class <acl> in" in the running configuration); add "ipv6 access-class <acl> in" when the switch is managed over IPv6.',
    security: { cwe: ['CWE-284'] },
    tags: tags('management', 'access-control', 'vty'),
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const id = 'NXOS-MGMT-006';
    if (!LINE_VTY.test(node.id.trim())) return [];
    const ipv4 = node.children.find((c) => VTY_ACCESS_CLASS_IN.test(c.id.trim()));
    if (ipv4) return passAt(id, ipv4, 'VTY lines accept connections only from the sources the access class permits.');
    const ipv6Only = node.children.some((c) => /^ipv6\s+access-class\s+\S+\s+in\s*$/i.test(c.id.trim()));
    return failAt(
      id,
      node,
      'warning',
      ipv6Only
        ? 'VTY lines have only an IPv6 access class: IPv4 management connections are accepted from any source.'
        : 'VTY lines have no inbound access class: management connections are accepted from any source.'
    );
  },
};

export const allNxosRules: IRule[] = [
  NxosSshKeyStrength,
  NxosSshAlgorithms,
  NxosSshLoginAttempts,
  NxosLoginBlockFor,
  NxosConsoleExecTimeout,
  NxosVtyAccessClass,
];
