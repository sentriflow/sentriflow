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

// ============================================================================
// Management plane: banners and NX-API
// ============================================================================

/**
 * NXOS-MGMT-007: A login banner (MOTD) must be configured
 *
 * `banner motd <delimiter><message><delimiter>` sets the message shown at
 * login; the default text is "User Access Verification".
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/105x/configuration/fundamentals/cisco-nexus-9000-series-nx-os-fundamentals-configuration-guide-release-105x/m-basic-device-management.html
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 */
export const NxosBannerRequired: IRule = {
  id: 'NXOS-MGMT-007',
  vendor: 'cisco-nxos',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    description: 'A login banner (MOTD) must be configured (NX-OS)',
    remediation:
      'Configure a warning banner with "banner motd #<text>#" that says the system is for authorised use only; agree the wording with legal counsel.',
    tags: tags('banner', 'legal', 'management'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-MGMT-007';
    const banner = topMatching(index, /^banner\s+motd\b/i)[0];
    if (banner) return [passAt(id, banner.node, 'A MOTD banner is configured.')];
    if (index.whole) {
      return [
        failAt(
          id,
          anchor,
          'info',
          'No "banner motd" is configured: logins show the default "User Access Verification" text.',
          true
        ),
      ];
    }
    return [passAt(id, anchor, 'Not a whole configuration: the MOTD banner is not judged.')];
  }),
};

/**
 * NXOS-MGMT-008: The MOTD banner must not name the platform or software version
 *
 * A login banner should not carry the router name, model, software or
 * ownership, which a malicious user can abuse.
 *
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 */
export const NxosBannerDisclosure: IRule = {
  id: 'NXOS-MGMT-008',
  selector: 'banner motd',
  vendor: 'cisco-nxos',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'The MOTD banner must not name the platform or software version (NX-OS)',
    remediation:
      'Remove vendor, model, software and host details from "banner motd"; keep a generic legal warning.',
    security: { cwe: ['CWE-200'] },
    tags: tags('banner', 'information-disclosure'),
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const id = 'NXOS-MGMT-008';
    if (!/^banner\s+motd\b/i.test(node.id.trim())) return [];
    if (/\b(?:cisco|nexus|nx-os|nxos)\b|\bversion\s+\d+\.\d+/i.test(node.rawText)) {
      return failAt(
        id,
        node,
        'warning',
        'The MOTD banner names the platform or software version: keep it a generic legal warning.'
      );
    }
    return passAt(id, node, 'The MOTD banner does not name the platform or software version.');
  },
};

/**
 * NXOS-MGMT-009: NX-API must not listen on HTTP
 *
 * NX-API listens on HTTPS port 443 by default and HTTP port 80 is disabled;
 * `nxapi http port <port>` enables the clear-text listener, and NX-API uses
 * HTTP basic authentication.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/programmability/cisco-nexus-9000-series-nx-os-programmability-guide-106x/m-nx-api-cli.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/config/b_n9k_config_commands_1063/m_n_cmds.html
 */
export const NxosNxapiHttp: IRule = {
  id: 'NXOS-MGMT-009',
  vendor: 'cisco-nxos',
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'NX-API must not listen on HTTP (NX-OS)',
    remediation:
      'Remove the HTTP listener ("no nxapi http") and use NX-API over HTTPS only ("nxapi https port 443"); NX-API sends the username and password with every request.',
    security: { cwe: ['CWE-319'] },
    tags: tags('nxapi', 'cleartext', 'management'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-MGMT-009';
    const http = topMatching(index, /^nxapi\s+http\s+port\s+\d+/i);
    if (http.length === 0) return [passAt(id, anchor, 'NX-API does not listen on HTTP.')];
    return http.map((l) =>
      failAt(id, l.node, 'error', 'NX-API listens on HTTP: the username and password cross the network in clear text.')
    );
  }),
};

/** TLS versions that are no longer acceptable (compared whole, so TLSv1.2 never matches TLSv1). */
const OLD_TLS: ReadonlySet<string> = new Set(['tlsv1', 'tlsv1.0', 'tlsv1.1']);

/**
 * NXOS-MGMT-010: NX-API must not enable weak TLS ciphers or versions
 *
 * Weak ciphers are disabled by default and only TLSv1.2 is enabled by default;
 * `nxapi ssl ciphers weak` and a `nxapi ssl protocols` list with TLSv1.0 or
 * TLSv1.1 change that. Some releases print the commands with a hyphen
 * (`nxapi ssl-ciphers weak`).
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/programmability/cisco-nexus-9000-series-nx-os-programmability-guide-106x/m-nx-api-cli.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/config/b_n9k_config_commands_1063/m_n_cmds.html
 */
export const NxosNxapiTls: IRule = {
  id: 'NXOS-MGMT-010',
  vendor: 'cisco-nxos',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'NX-API must not enable weak TLS ciphers or versions (NX-OS)',
    remediation:
      'Remove "nxapi ssl ciphers weak" and set "nxapi ssl protocols TLSv1.2 TLSv1.3" (TLSv1.2 alone is the default).',
    security: { cwe: ['CWE-327'] },
    tags: tags('nxapi', 'tls', 'encryption'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-MGMT-010';
    const results: RuleResult[] = [];
    for (const l of index.top) {
      if (/^nxapi\s+ssl[\s-]ciphers\s+weak\s*$/i.test(l.text)) {
        results.push(failAt(id, l.node, 'warning', 'NX-API allows weak TLS ciphers: remove "nxapi ssl ciphers weak".'));
        continue;
      }
      const list = l.text.match(/^nxapi\s+ssl[\s-]protocols\s+(.+)$/i)?.[1];
      if (list && list.split(/\s+/).some((t) => OLD_TLS.has(t.toLowerCase()))) {
        results.push(failAt(id, l.node, 'warning', 'NX-API enables TLS 1.0 or 1.1: allow TLSv1.2 and TLSv1.3 only.'));
      }
    }
    if (results.length > 0) return results;
    return [passAt(id, anchor, 'NX-API allows no weak TLS ciphers or versions.')];
  }),
};

// ============================================================================
// Local passwords
// ============================================================================

/**
 * NXOS-AAA-001: Password strength checking must not be disabled
 *
 * Password-strength checking is enabled by default; `no password
 * strength-check` disables it, and existing passwords are not re-checked when
 * it is enabled again.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-user-accounts-and-rbac.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/config/b_n9k_config_commands_1063/m_p_cmds.html
 */
export const NxosPasswordStrengthCheck: IRule = {
  id: 'NXOS-AAA-001',
  vendor: 'cisco-nxos',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Password strength checking must not be disabled (NX-OS)',
    remediation:
      'Enable password strength checking ("password strength-check"; it is on by default), then reset local passwords set while it was off: existing passwords are not re-checked.',
    security: { cwe: ['CWE-521'] },
    tags: tags('password', 'local-accounts'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-AAA-001';
    const line = topMatching(index, /^(?:no\s+)?password\s+strength-check\s*$/i).pop();
    if (line && /^no\s/i.test(line.text)) {
      return [failAt(id, line.node, 'warning', 'Password strength checking is disabled: weak local passwords are accepted.')];
    }
    return [passAt(id, line ? line.node : anchor, 'Password strength checking is enabled.')];
  }),
};

/**
 * NXOS-AAA-002: Minimum password length must be at least 8 characters
 *
 * `userpassphrase min-length <min-len> max-length <max-len>` sets the length
 * limits of local user passwords; the hardening guide counts a password with
 * fewer than eight characters as weak.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/config/b_n9k_config_commands_1063/m_u_cmds.html
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 */
export const NxosPasswordMinLength: IRule = {
  id: 'NXOS-AAA-002',
  vendor: 'cisco-nxos',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Minimum password length must be at least 8 characters (NX-OS)',
    remediation: 'Set "userpassphrase min-length 8" or more (with "max-length" as needed).',
    security: { cwe: ['CWE-521'] },
    tags: tags('password', 'local-accounts'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-AAA-002';
    const line = topMatching(index, /^userpassphrase\b.*\bmin-length\s+\d+/i).pop();
    if (!line) return [passAt(id, anchor, 'No minimum password length below 8 is configured.')];
    const length = parseInteger(line.text.match(/\bmin-length\s+(\d+)/i)?.[1] ?? '');
    if (length !== null && length < 8) {
      return [failAt(id, line.node, 'warning', `The minimum password length is ${length}: set 8 or more.`)];
    }
    return [passAt(id, line.node, 'The minimum password length is 8 or more.')];
  }),
};

// ============================================================================
// AAA servers, accounting and login logging
// ============================================================================

const LOGIN_GROUP = /^aaa\s+authentication\s+login\s+default\s+group\s+(\S+)/i;

/** The first `aaa authentication login default group <g> ...` line and its first group name. */
const loginGroup = (index: NxosIndex): { line: NxosLine; group: string } | undefined => {
  for (const line of index.top) {
    const group = line.text.match(LOGIN_GROUP)?.[1];
    if (group) return { line, group };
  }
  return undefined;
};

/**
 * NXOS-AAA-003: Login must use a TACACS+ or RADIUS server group
 *
 * The default login authentication method is local. `aaa authentication login
 * default group <group>` sends logins to a TACACS+ or RADIUS server group; the
 * local accounts remain the fallback when no server answers.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-aaa.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-tacacs.html
 */
export const NxosRemoteAaaLogin: IRule = {
  id: 'NXOS-AAA-003',
  vendor: 'cisco-nxos',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Login must use a TACACS+ or RADIUS server group (NX-OS)',
    remediation:
      'Define a TACACS+ or RADIUS server group ("aaa group server tacacs+ <group>") and use it for login ("aaa authentication login default group <group>"); local accounts remain the fallback when no server answers.',
    security: { cwe: ['CWE-1390'] },
    tags: tags('aaa', 'tacacs', 'radius'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-AAA-003';
    const login = loginGroup(index);
    if (login) return [passAt(id, login.line.node, `Login authenticates against the "${login.group}" server group.`)];
    if (index.whole) {
      return [
        failAt(
          id,
          anchor,
          'warning',
          'No "aaa authentication login default group" is configured: login uses only local accounts.',
          true
        ),
      ];
    }
    return [passAt(id, anchor, 'Not a whole configuration: the login method is not judged.')];
  }),
};

/**
 * NXOS-AAA-004: Login authentication must not fall back to no authentication
 *
 * With `none` in the method list, "no authentication is performed if you are
 * unable to authenticate using AAA group g1". Without it the switch falls
 * back to local accounts.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-aaa.html
 */
export const NxosAaaNoneMethod: IRule = {
  id: 'NXOS-AAA-004',
  vendor: 'cisco-nxos',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Login authentication must not fall back to no authentication (NX-OS)',
    remediation:
      'Remove "none" from "aaa authentication login default|console ..."; without it the switch falls back to local accounts when no AAA server answers.',
    security: { cwe: ['CWE-287'] },
    tags: tags('aaa', 'login'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-AAA-004';
    const offenders = topMatching(index, /^aaa\s+authentication\s+login\s+(?:default|console)\b/i).filter((l) =>
      l.text.toLowerCase().split(/\s+/).slice(4).includes('none')
    );
    if (offenders.length === 0) return [passAt(id, anchor, 'No login method list ends in "none".')];
    return offenders.map((l) =>
      failAt(id, l.node, 'error', `"${l.text}" lets anyone log in without authentication when the servers do not answer: remove "none".`)
    );
  }),
};

/**
 * NXOS-AAA-005: AAA accounting must be sent to a server group
 *
 * `aaa accounting default group <group>` sends information about each EXEC and
 * configuration command to the TACACS+ and RADIUS servers; the default
 * accounting method is local. Judged only when login uses a server group
 * (NXOS-AAA-003 covers the rest).
 *
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-aaa.html
 */
export const NxosAaaAccounting: IRule = {
  id: 'NXOS-AAA-005',
  vendor: 'cisco-nxos',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'AAA accounting must be sent to a server group (NX-OS)',
    remediation:
      'Configure "aaa accounting default group <group>" so every command entered is recorded on the AAA servers.',
    tags: tags('aaa', 'accounting'),
  },
  check: judgedOnce((index) => {
    const id = 'NXOS-AAA-005';
    const login = loginGroup(index);
    if (!login) return [];
    const accounting = topMatching(index, /^aaa\s+accounting\s+default\s+group\s+\S+/i)[0];
    if (accounting) return [passAt(id, accounting.node, 'AAA accounting is sent to a server group.')];
    return [
      failAt(
        id,
        login.line.node,
        'warning',
        `Login uses the "${login.group}" server group but no "aaa accounting default group" is configured: commands entered are not recorded on the AAA servers.`,
        true
      ),
    ];
  }),
};

/**
 * NXOS-AAA-006: Commands must be authorised by TACACS+ when TACACS+ handles login
 *
 * Command authorization sends each EXEC and configuration command to the
 * TACACS+ server, which permits or denies it: `aaa authorization commands
 * default group <group> [local]` and `aaa authorization config-commands default
 * group <group> [local]`. RADIUS has no command authorization, so only a
 * TACACS+ login group is judged.
 *
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-tacacs.html
 */
export const NxosAaaCommandAuthorization: IRule = {
  id: 'NXOS-AAA-006',
  vendor: 'cisco-nxos',
  category: 'Authentication',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Commands must be authorised by TACACS+ when TACACS+ handles login (NX-OS)',
    remediation:
      'Configure "aaa authorization commands default group <group> local" and "aaa authorization config-commands default group <group> local".',
    security: { cwe: ['CWE-862'] },
    tags: tags('aaa', 'tacacs', 'authorization'),
  },
  check: judgedOnce((index) => {
    const id = 'NXOS-AAA-006';
    const login = loginGroup(index);
    if (!login) return [];
    const tacacs =
      login.group.toLowerCase() === 'tacacs+' ||
      index.top.some((l) => l.text.match(/^aaa\s+group\s+server\s+tacacs\+\s+(\S+)/i)?.[1] === login.group);
    if (!tacacs) return [];
    const authz = topMatching(index, /^aaa\s+authorization\s+(?:config-)?commands\s+default\s+group\s+\S+/i)[0];
    if (authz) return [passAt(id, authz.node, 'Commands are authorised by a server group.')];
    return [
      failAt(
        id,
        login.line.node,
        'info',
        `Login uses the TACACS+ group "${login.group}" but no "aaa authorization commands default group" is configured: the TACACS+ server does not authorise each command.`,
        true
      ),
    ];
  }),
};

/**
 * NXOS-AAA-007: TACACS+ and RADIUS servers must have a shared key
 *
 * "You must configure the TACACS+ secret key to authenticate the switch to the
 * TACACS+ server", and RADIUS likewise: a global `tacacs-server key` or
 * `radius-server key`, or `key <key>` on the `host` line. `key radsec` (RadSec
 * servers) counts as a key. Messages never echo configuration values.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-tacacs.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-radius.html
 */
export const NxosAaaServerKey: IRule = {
  id: 'NXOS-AAA-007',
  vendor: 'cisco-nxos',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'TACACS+ and RADIUS servers must have a shared key (NX-OS)',
    remediation:
      'Configure a key for every server: a global "tacacs-server key <key>" or "radius-server key <key>", or "key <key>" on each "tacacs-server host" or "radius-server host" line.',
    security: { cwe: ['CWE-319'] },
    tags: tags('aaa', 'tacacs', 'radius'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-AAA-007';
    const results: RuleResult[] = [];
    for (const protocol of ['tacacs', 'radius']) {
      if (index.top.some((l) => new RegExp(`^${protocol}-server\\s+key\\s+\\S`, 'i').test(l.text))) continue;
      // A host can have one line per option (RadSec: key, tls client-trustpoint, tls idle-timeout):
      // judge each host once, keyed when any of its lines has a key, reported at its first line.
      const hosts = new Map<string, { first: NxosLine; keyed: boolean }>();
      for (const l of index.top) {
        const words = l.text.split(/\s+/);
        const host = words[2];
        if (words[0]?.toLowerCase() !== `${protocol}-server` || words[1]?.toLowerCase() !== 'host' || !host) continue;
        const keyed = words.some((w) => w.toLowerCase() === 'key');
        const seen = hosts.get(host);
        if (seen) seen.keyed ||= keyed;
        else hosts.set(host, { first: l, keyed });
      }
      for (const [host, { first, keyed }] of hosts) {
        if (keyed) continue;
        results.push(
          failAt(
            id,
            first.node,
            'error',
            `The ${protocol === 'tacacs' ? 'TACACS+' : 'RADIUS'} server ${host} has no key and no global "${protocol}-server key" is set: the switch cannot authenticate to it.`
          )
        );
      }
    }
    if (results.length > 0) return results;
    return [passAt(id, anchor, 'Every TACACS+ and RADIUS server has a key.')];
  }),
};

/**
 * NXOS-AAA-008: Failed login attempts must be logged
 *
 * `login on-failure log` "logs all failed authentication messages to the
 * configured syslog server only if the logging level is set to 6", so it needs
 * `logging level authpriv 6` as well.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-aaa.html
 */
export const NxosLoginFailureLog: IRule = {
  id: 'NXOS-AAA-008',
  vendor: 'cisco-nxos',
  category: 'Logging',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Failed login attempts must be logged (NX-OS)',
    remediation:
      'Configure "login on-failure log" and "logging level authpriv 6" so failed logins reach the syslog server.',
    tags: tags('aaa', 'logging', 'login'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-AAA-008';
    const line = topMatching(index, /^login\s+on-failure\s+log\s*$/i)[0];
    if (line) return [passAt(id, line.node, 'Failed logins are logged.')];
    if (index.whole) {
      return [
        failAt(
          id,
          anchor,
          'info',
          'No "login on-failure log" is configured: failed logins are not logged (it needs "logging level authpriv 6" too).',
          true
        ),
      ];
    }
    return [passAt(id, anchor, 'Not a whole configuration: failed-login logging is not judged.')];
  }),
};

// ============================================================================
// Logging and NTP
// ============================================================================

/** The last `[no] <name>` line wins; a `no` form returns the setting to its default. */
const lastSetting = (index: NxosIndex, name: RegExp): NxosLine | undefined => {
  const lines = topMatching(index, new RegExp(`^(?:no\\s+)?${name.source}`, 'i'));
  const last = lines[lines.length - 1];
  return last && !/^no\s/i.test(last.text) ? last : undefined;
};

/** `logging server <host> [<severity> [use-vrf <vrf>]]`; `logging server dns-refresh-interval` is not a server. */
const loggingServers = (index: NxosIndex): NxosLine[] =>
  topMatching(index, /^logging\s+server\s+(?!dns-refresh-interval\b)\S+/i);

/** Severity written right after the host (0 to 7), if any. */
const serverSeverity = (line: NxosLine): number | undefined => {
  const word = line.text.split(/\s+/)[3];
  const n = word !== undefined && /^\d+$/.test(word) ? parseInteger(word) : null;
  return n === null || n === undefined ? undefined : n;
};

/** Severity 0 to 3 sends emergencies, alerts, critical and error messages only: no warnings, no login events. */
const MIN_USEFUL_SEVERITY = 4;

/**
 * NXOS-LOG-001: System messages must be sent to a remote syslog server
 *
 * Syslog server logging is disabled until `logging server` is configured. A
 * server limited to severity 0 to 3 receives almost nothing, so it does not count.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/106x/config-guides/sys-mgmt/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-release-106x/m-configuring-system-message-logging-10x.html
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 */
export const NxosSyslogServer: IRule = {
  id: 'NXOS-LOG-001',
  vendor: 'cisco-nxos',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'System messages must be sent to a remote syslog server (NX-OS)',
    remediation:
      'Configure "logging server <host> [<severity>] use-vrf <vrf>", for example "logging server 192.0.2.20 6 use-vrf management".',
    tags: tags('logging', 'syslog'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-LOG-001';
    const servers = loggingServers(index);
    const useful = servers.find((l) => (serverSeverity(l) ?? MIN_USEFUL_SEVERITY) >= MIN_USEFUL_SEVERITY);
    if (useful) return [passAt(id, useful.node, 'System messages are sent to a remote syslog server.')];
    if (servers.length > 0) {
      return servers.map((l) =>
        failAt(
          id,
          l.node,
          'warning',
          `This syslog server is limited to severity ${serverSeverity(l)}: warnings and login events never reach it. Use severity 4 to 6.`
        )
      );
    }
    if (index.whole) {
      return [failAt(id, anchor, 'warning', 'No "logging server" is configured: system messages stay on the switch.', true)];
    }
    return [passAt(id, anchor, 'Not a whole configuration: the syslog server is not judged.')];
  }),
};

/**
 * NXOS-LOG-002: Log timestamps must have millisecond precision
 *
 * "By default, the units are seconds." `logging timestamp seconds` is the
 * default and is not printed by the device.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/106x/config-guides/sys-mgmt/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-release-106x/m-configuring-system-message-logging-10x.html
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 */
export const NxosLogTimestamps: IRule = {
  id: 'NXOS-LOG-002',
  vendor: 'cisco-nxos',
  category: 'Logging',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Log timestamps must have millisecond precision (NX-OS)',
    remediation: 'Configure "logging timestamp milliseconds".',
    tags: tags('logging', 'timestamp'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-LOG-002';
    const line = lastSetting(index, /logging\s+timestamp\s+\S+/);
    const unit = line?.text.split(/\s+/)[2]?.toLowerCase();
    if (line && (unit === 'milliseconds' || unit === 'microseconds')) {
      return [passAt(id, line.node, 'Log timestamps have sub-second precision.')];
    }
    if (line) return [failAt(id, line.node, 'info', 'Log timestamps are in seconds: events from different devices cannot be ordered closely.')];
    if (index.whole) {
      return [failAt(id, anchor, 'info', 'No "logging timestamp" is configured: the default is seconds.', true)];
    }
    return [passAt(id, anchor, 'Not a whole configuration: the log timestamp unit is not judged.')];
  }),
};

/**
 * NXOS-LOG-003: Remote logging must use a fixed source interface
 *
 * Judged only when a syslog server is configured.
 *
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/106x/config-guides/sys-mgmt/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-release-106x/m-configuring-system-message-logging-10x.html
 */
export const NxosLogSourceInterface: IRule = {
  id: 'NXOS-LOG-003',
  vendor: 'cisco-nxos',
  category: 'Logging',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Remote logging must use a fixed source interface (NX-OS)',
    remediation:
      'Configure "logging source-interface <interface>", for example "logging source-interface loopback 0".',
    tags: tags('logging', 'syslog', 'source-interface'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-LOG-003';
    const first = loggingServers(index)[0];
    if (!first) return [];
    const line = lastSetting(index, /logging\s+source-interface\b/);
    if (line) return [passAt(id, line.node, 'Remote logging uses a fixed source interface.')];
    if (index.whole) {
      return [
        failAt(
          id,
          first.node,
          'info',
          'No "logging source-interface" is configured: the source address of log messages follows the outgoing interface.',
          true
        ),
      ];
    }
    return [passAt(id, anchor, 'Not a whole configuration: the logging source interface is not judged.')];
  }),
};

/** `ntp server|peer <host> [key <id>] [use-vrf <vrf>] ...` */
const ntpSources = (index: NxosIndex): NxosLine[] => topMatching(index, /^ntp\s+(?:server|peer)\s+\S+/i);

/** Key id written as `key <id>` after the host (a host named "key" is words[2], not read). */
const ntpKeyId = (line: NxosLine): number | undefined => {
  const words = line.text.split(/\s+/);
  const at = words.findIndex((w, i) => i > 2 && w.toLowerCase() === 'key');
  const id = at < 0 ? undefined : words[at + 1];
  const n = id !== undefined && /^\d+$/.test(id) ? parseInteger(id) : null;
  return n === null || n === undefined ? undefined : n;
};

/** Numbers written after a command, for example the ids of `ntp trusted-key 42`. */
const idsOf = (index: NxosIndex, pattern: RegExp, firstOnly: boolean): Set<number> => {
  const ids = new Set<number>();
  for (const l of topMatching(index, pattern)) {
    const words = l.text.split(/\s+/).slice(2);
    for (const w of firstOnly ? words.slice(0, 1) : words) {
      const n = /^\d+$/.test(w) ? parseInteger(w) : null;
      if (n !== null) ids.add(n);
    }
  }
  return ids;
};

/**
 * NXOS-NTP-001: At least two NTP servers must be configured
 *
 * Servers and peers both count; the same address in two lines is one source.
 *
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/106x/config-guides/sys-mgmt/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-release-106x/m-configuring-ntp-10x.html
 */
export const NxosNtpServers: IRule = {
  id: 'NXOS-NTP-001',
  vendor: 'cisco-nxos',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'At least two NTP servers must be configured (NX-OS)',
    remediation: 'Configure two or more NTP servers, each with "ntp server <ip> use-vrf <vrf>".',
    tags: tags('ntp', 'time'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-NTP-001';
    const sources = ntpSources(index);
    const distinct = new Set(sources.map((l) => l.text.split(/\s+/)[2]?.toLowerCase()));
    const first = sources[0];
    if (first && distinct.size >= 2) return [passAt(id, first.node, 'Two or more NTP time sources are configured.')];
    if (first) {
      return [failAt(id, first.node, 'info', 'Only one NTP time source is configured: there is no redundancy if it fails or is wrong.')];
    }
    if (index.whole) {
      return [failAt(id, anchor, 'warning', 'No NTP server is configured: the clock, and so the log times, can drift.', true)];
    }
    return [passAt(id, anchor, 'Not a whole configuration: NTP servers are not judged.')];
  }),
};

/**
 * NXOS-NTP-002: NTP authentication must be enabled
 *
 * "NTP authentication is disabled by default." With `ntp authenticate` the
 * device synchronizes only to a source carrying a key named by `ntp trusted-key`,
 * so authentication with no trusted key does not protect anything.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/106x/config-guides/sys-mgmt/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-release-106x/m-configuring-ntp-10x.html
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 */
export const NxosNtpAuthenticate: IRule = {
  id: 'NXOS-NTP-002',
  vendor: 'cisco-nxos',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'NTP authentication must be enabled (NX-OS)',
    remediation:
      'Define a key ("ntp authentication-key <id> md5 <key>" or "aes128cmac"), trust it ("ntp trusted-key <id>"), name it on each server ("ntp server <ip> key <id>"), and turn checking on with "ntp authenticate".',
    security: { cwe: ['CWE-345'] },
    tags: tags('ntp', 'authentication'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-NTP-002';
    const first = ntpSources(index)[0];
    if (!first) return [];
    const line = lastSetting(index, /ntp\s+authenticate\s*$/);
    if (!line) {
      if (index.whole) {
        return [failAt(id, first.node, 'warning', 'NTP authentication is not enabled: any source can set the clock.', true)];
      }
      return [passAt(id, anchor, 'Not a whole configuration: NTP authentication is not judged.')];
    }
    if (index.whole && idsOf(index, /^ntp\s+trusted-key\s+\S+/i, false).size === 0) {
      return [
        failAt(
          id,
          line.node,
          'warning',
          'NTP authentication is on but no "ntp trusted-key" is configured: no source can be trusted, so the switch cannot synchronize.'
        ),
      ];
    }
    return [passAt(id, line.node, 'NTP authentication is enabled.')];
  }),
};

/**
 * NXOS-NTP-003: Each NTP server must use a trusted authentication key
 *
 * `ntp authenticate` does not authenticate `ntp server` and `ntp peer`
 * associations: "Any ntp server or ntp peer commands that do not specify the
 * key keyword will continue to operate without authentication."
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/106x/config-guides/sys-mgmt/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-release-106x/m-configuring-ntp-10x.html
 */
export const NxosNtpServerKeys: IRule = {
  id: 'NXOS-NTP-003',
  vendor: 'cisco-nxos',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Each NTP server must use a trusted authentication key (NX-OS)',
    remediation:
      'Add "key <id>" to every "ntp server" and "ntp peer" line, with "ntp trusted-key <id>" and "ntp authentication-key <id> ..." for that id.',
    security: { cwe: ['CWE-345'] },
    tags: tags('ntp', 'authentication', 'keys'),
  },
  check: judgedOnce((index, anchor) => {
    const id = 'NXOS-NTP-003';
    if (!lastSetting(index, /ntp\s+authenticate\s*$/)) return [];
    const sources = ntpSources(index);
    const trusted = idsOf(index, /^ntp\s+trusted-key\s+\S+/i, false);
    const defined = idsOf(index, /^ntp\s+authentication-key\s+\S+/i, true);
    const results: RuleResult[] = [];
    for (const l of sources) {
      const key = ntpKeyId(l);
      let problem: string | undefined;
      if (key === undefined) problem = 'has no "key": it will continue to operate without authentication.';
      else if (index.whole && !trusted.has(key)) problem = `uses key ${key}, which is not named by any "ntp trusted-key".`;
      else if (index.whole && !defined.has(key)) problem = `uses key ${key}, which has no "ntp authentication-key" line.`;
      if (problem) results.push(failAt(id, l.node, 'warning', `This NTP source ${problem}`));
    }
    const first = sources[0];
    if (results.length > 0) return results;
    return [passAt(id, first ? first.node : anchor, 'Every NTP source uses a trusted authentication key.')];
  }),
};

export const allNxosRules: IRule[] = [
  NxosSshKeyStrength,
  NxosSshAlgorithms,
  NxosSshLoginAttempts,
  NxosLoginBlockFor,
  NxosConsoleExecTimeout,
  NxosVtyAccessClass,
  NxosBannerRequired,
  NxosBannerDisclosure,
  NxosNxapiHttp,
  NxosNxapiTls,
  NxosPasswordStrengthCheck,
  NxosPasswordMinLength,
  NxosRemoteAaaLogin,
  NxosAaaNoneMethod,
  NxosAaaAccounting,
  NxosAaaCommandAuthorization,
  NxosAaaServerKey,
  NxosLoginFailureLog,
  NxosSyslogServer,
  NxosLogTimestamps,
  NxosLogSourceInterface,
  NxosNtpServers,
  NxosNtpAuthenticate,
  NxosNtpServerKeys,
];
