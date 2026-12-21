// packages/rules-default/src/cisco/nxos-rules.ts
// Cisco NX-OS specific rules

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context, Tag } from '@sentriflow/core';
import { defineFact, documentOf, locOf, parseInteger } from '@sentriflow/core';
import { isLoopbackInterface, isNxosInterfaceEnabled } from '@sentriflow/core/helpers/cisco';
import { maskSecretLine } from '../common/secret-storage';
import { isTopLevel } from '../common/top-level';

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

const WHOLE_MARKER = /^(?:hostname|switchname|version)\s+\S/i;

const nxosIndexFact = defineFact('cisco-nxos/index', (doc): NxosIndex => {
  const top: NxosLine[] = doc.topLevel().map((node) => ({ node, text: node.id.trim() }));
  const anchor = top[0]?.node;
  const whole = anchor !== undefined && anchor.source !== 'snippet' && top.some((l) => WHOLE_MARKER.test(l.text));
  return { top, anchor, whole };
});

const nxosIndexOf = (context: Context | undefined): NxosIndex | undefined => documentOf(context)?.memo(nxosIndexFact);

/**
 * Check of a rule that judges the whole configuration. It runs on every node
 * (no selector) but judges only at the first statement, so it reports once.
 */
const judgedOnce =
  (judge: (index: NxosIndex, anchor: ConfigNode, context: Context) => RuleResult[]) =>
  (node: ConfigNode, context: Context): RuleCheckResult => {
    const index = nxosIndexOf(context);
    if (!index || index.anchor !== node) return [];
    return judge(index, node, context);
  };

const topMatching = (index: NxosIndex, pattern: RegExp): NxosLine[] => index.top.filter((l) => pattern.test(l.text));

const NO_FORM = /^no\s/i;

/**
 * Last line wins: of the top-level `[no] <name> ...` lines of one setting, the
 * last decides, and a `no` form returns the setting to its default. `key` names
 * the setting from the words of a line without its `no` (one setting when
 * omitted: a server or user name makes one setting per server or user); a `no`
 * form whose key is `undefined` clears every setting of `name`, and a line
 * whose key is `undefined` is otherwise ignored. Returns the deciding lines that
 * are not `no` forms, in configuration order.
 */
const lastSettings = (index: NxosIndex, name: RegExp, key: (words: string[]) => string | undefined = () => ''): NxosLine[] => {
  const pattern = new RegExp(`^(?:no\\s+)?${name.source}`, 'i');
  const last = new Map<string, NxosLine>();
  for (const l of index.top) {
    if (!pattern.test(l.text)) continue;
    const negated = NO_FORM.test(l.text);
    const k = key(l.text.replace(/^no\s+/i, '').split(/\s+/));
    if (k === undefined) {
      if (negated) last.clear();
      continue;
    }
    last.delete(k);
    last.set(k, l);
  }
  return [...last.values()].filter((l) => !NO_FORM.test(l.text));
};

/** The last `[no] <name>` line wins; a `no` form returns the setting to its default. */
const lastSetting = (index: NxosIndex, name: RegExp): NxosLine | undefined => lastSettings(index, name)[0];

/**
 * The top-level `<name> ...` lines that no later `no <name> ...` line with the same key removes, in
 * configuration order: for objects such as servers that several lines can configure.
 */
const liveLines = (index: NxosIndex, name: RegExp, key: (words: string[]) => string | undefined): NxosLine[] => {
  const pattern = new RegExp(`^(?:no\\s+)?${name.source}`, 'i');
  let live: Array<{ line: NxosLine; key: string | undefined }> = [];
  for (const l of index.top) {
    if (!pattern.test(l.text)) continue;
    const k = key(l.text.replace(/^no\s+/i, '').split(/\s+/));
    if (NO_FORM.test(l.text)) live = live.filter((x) => x.key !== k);
    else live.push({ line: l, key: k });
  }
  return live.map((x) => x.line);
};

const passAt = (ruleId: string, node: ConfigNode, message: string, context: Context | undefined): RuleResult => ({
  passed: true,
  message,
  ruleId,
  nodeId: maskSecretLine(node, context),
  level: 'info',
  loc: locOf(node),
});

const failAt = (ruleId: string, node: ConfigNode, level: Level, message: string, context: Context | undefined, absent?: boolean): RuleResult => ({
  passed: false,
  message,
  ruleId,
  nodeId: maskSecretLine(node, context),
  level,
  loc: locOf(node),
  ...(absent === true ? { absent: true } : {}),
});

const tags = (...labels: string[]): Tag[] => labels.map((label) => ({ type: 'general', label }));

// ============================================================================
// Management plane: SSH and sessions
// ============================================================================

/** `ssh key {dsa | rsa [bits] | ecdsa [bits]} [force]`; `ssh key rsa export ...` is not a key. */
const SSH_KEY_TYPES: ReadonlySet<string> = new Set(['rsa', 'dsa', 'ecdsa']);

/** One setting per key type; `no ssh key` without a type removes every key; an `export` line is a setting of its own. */
const sshKeyOf = (words: string[]): string | undefined => {
  if (words.some((w) => w.toLowerCase() === 'export')) return 'export';
  const type = words[2]?.toLowerCase();
  return type !== undefined && SSH_KEY_TYPES.has(type) ? type : undefined;
};

/**
 * NXOS-MGMT-001: SSH server key must be RSA of at least 2048 bits or ECDSA
 *
 * The default server key is RSA with 1024 bits; a DSA key is always 1024 bits
 * and DSA is deprecated from 10.6(1)F. With no `ssh key` line the switch uses
 * its default key, which is an info hint on a whole configuration where SSH is
 * not disabled. The last `[no] ssh key <type>` line of a key type wins.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-ssh-and-telnet.html
 */
export const NxosSshKeyStrength: IRule = {
  id: 'NXOS-MGMT-001',
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-MGMT-001';
    const keys = lastSettings(index, /ssh\s+key(?:\s|$)/, sshKeyOf).filter((l) => !/\bexport\b/i.test(l.text));
    if (keys.length === 0) {
      // the last `[no] feature ssh` line decides whether SSH is off
      const feature = topMatching(index, /^(?:no\s+)?feature\s+ssh\s*$/i).pop();
      if (index.whole && !(feature && NO_FORM.test(feature.text))) {
        return [
          failAt(
            id,
            anchor,
            'info',
            'No "ssh key" line: the switch uses its default server key, RSA 1024 bits.', context,
            true
          ),
        ];
      }
      return [passAt(id, anchor, 'No SSH server key is configured here.', context)];
    }
    const results: RuleResult[] = [];
    for (const key of keys) {
      const m = key.text.match(/^ssh\s+key\s+(\S+)(?:\s+(\d+))?/i);
      const type = m?.[1]?.toLowerCase();
      if (type === 'dsa') {
        results.push(failAt(id, key.node, 'warning', 'The SSH server key is DSA, which is always 1024 bits and deprecated: use RSA of 2048 bits or more, or ECDSA.', context));
      } else if (type === 'rsa') {
        const bits = m?.[2] === undefined ? null : parseInteger(m[2]);
        if (bits === null || bits < 2048) {
          results.push(
            failAt(id, key.node, 'warning', `The SSH server key is RSA of ${bits ?? 1024} bits: use 2048 bits or more, or ECDSA.`, context)
          );
        }
      }
    }
    if (results.length > 0) return results;
    const first = keys[0];
    return [passAt(id, first ? first.node : anchor, 'The SSH server key is RSA of 2048 bits or more, or ECDSA.', context)];
  }),
};

/**
 * NXOS-MGMT-002: SSH must not enable all or weak algorithms
 *
 * NX-OS offers only strong SSH algorithms by default; `ssh ciphers all`,
 * `ssh kexalgos all` and `ssh macs all` allow every supported algorithm, and
 * `ssh cipher-mode weak` (deprecated from 10.6(1)F) allows weak ciphers. The
 * last line of each of the four commands, `no` form included, wins.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-ssh-and-telnet.html
 */
export const NxosSshAlgorithms: IRule = {
  id: 'NXOS-MGMT-002',
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-MGMT-002';
    const weak = lastSettings(index, /ssh\s+(?:ciphers|kexalgos|macs|cipher-mode)(?:\s|$)/, (words) => words[1]?.toLowerCase()).filter((l) =>
      /^ssh\s+(?:(?:ciphers|kexalgos|macs)\s+all|cipher-mode\s+weak)\s*$/i.test(l.text)
    );
    if (weak.length === 0) return [passAt(id, anchor, 'SSH offers only its default or named algorithms.', context)];
    return weak.map((l) =>
      failAt(id, l.node, 'warning', `"${l.text}" lets SSH negotiate weak algorithms: keep the strong defaults.`, context)
    );
  }),
};

/**
 * NXOS-MGMT-003: SSH must allow at most 3 login attempts
 *
 * `ssh login-attempts <number>` sets the attempts per SSH session (1 to 10);
 * the default is 3. The last line wins; `no ssh login-attempts` restores the
 * default.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-ssh-and-telnet.html
 */
export const NxosSshLoginAttempts: IRule = {
  id: 'NXOS-MGMT-003',
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-MGMT-003';
    const line = lastSetting(index, /ssh\s+login-attempts(?:\s|$)/);
    if (!line) return [passAt(id, anchor, 'SSH login attempts are at the default of 3.', context)];
    const attempts = parseInteger(line.text.match(/^ssh\s+login-attempts\s+(\d+)\s*$/i)?.[1] ?? '');
    if (attempts !== null && attempts > 3) {
      return [failAt(id, line.node, 'warning', `SSH allows ${attempts} login attempts per session: set 3 or fewer.`, context)];
    }
    return [passAt(id, line.node, 'SSH allows at most 3 login attempts.', context)];
  }),
};

/**
 * NXOS-MGMT-004: Repeated failed logins must start a quiet period
 *
 * `system login block-for <seconds> attempts <tries> within <seconds>` (written
 * `login block-for ...` before the rename) denies Telnet and SSH logins for a
 * quiet period after repeated failures. Without it, failed logins are never
 * blocked. The last line, of either spelling, wins over a `no` form.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-aaa.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/config/b_n9k_config_commands_1063/m_s_cmds.html
 */
export const NxosLoginBlockFor: IRule = {
  id: 'NXOS-MGMT-004',
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-MGMT-004';
    const setting = lastSetting(index, /(?:system\s+)?login\s+block-for(?:\s|$)/);
    const line = setting && /^(?:system\s+)?login\s+block-for\s+\d+\s+attempts\s+\d+\s+within\s+\d+/i.test(setting.text) ? setting : undefined;
    if (line) return [passAt(id, line.node, 'Repeated failed logins start a quiet period.', context)];
    if (index.whole) {
      return [
        failAt(
          id,
          anchor,
          'warning',
          'No "system login block-for" is configured: repeated failed Telnet and SSH logins are never blocked.', context,
          true
        ),
      ];
    }
    return [passAt(id, anchor, 'Not a whole configuration: the login quiet period is not judged.', context)];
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
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const id = 'NXOS-MGMT-005';
    if (!LINE_CONSOLE.test(node.id.trim())) return [];
    const timeout = node.children.filter((c) => /^exec-timeout\b/i.test(c.id.trim())).pop();
    if (!timeout) {
      return failAt(id, node, 'warning', 'The console has no exec-timeout: idle sessions end after the default 30 minutes.', context);
    }
    const minutes = parseInteger(timeout.params[1] ?? '');
    if (minutes === 0) {
      return failAt(id, timeout, 'warning', 'The console exec-timeout is 0, which disables the timeout: set 15 minutes or less.', context);
    }
    if (minutes !== null && minutes > 15) {
      return failAt(id, timeout, 'warning', `The console exec-timeout is ${minutes} minutes: set 15 minutes or less.`, context);
    }
    return passAt(id, timeout, 'The console exec-timeout is 15 minutes or less.', context);
  },
};

/** `[ip] access-class <acl> in` (the running configuration omits `ip`). */
const VTY_ACCESS_CLASS_IN = /^(?:ip\s+)?access-class\s+\S+\s+in\s*$/i;

/**
 * NXOS-MGMT-006: VTY lines must restrict sources with an inbound access class
 *
 * `ip access-class <acl> in` under `line vty` restricts incoming connections to
 * all VTY lines; `ipv6 access-class <acl> in` applies to IPv6 only.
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
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const id = 'NXOS-MGMT-006';
    if (!LINE_VTY.test(node.id.trim())) return [];
    const ipv4 = node.children.find((c) => VTY_ACCESS_CLASS_IN.test(c.id.trim()));
    if (ipv4) return passAt(id, ipv4, 'VTY lines accept connections only from the sources the access class permits.', context);
    const ipv6Only = node.children.some((c) => /^ipv6\s+access-class\s+\S+\s+in\s*$/i.test(c.id.trim()));
    return failAt(
      id,
      node,
      'warning',
      ipv6Only
        ? 'VTY lines have only an IPv6 access class: IPv4 management connections are accepted from any source.'
        : 'VTY lines have no inbound access class: management connections are accepted from any source.', context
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
 * login; the default text is "User Access Verification". A later `no banner
 * motd` removes it.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/105x/configuration/fundamentals/cisco-nexus-9000-series-nx-os-fundamentals-configuration-guide-release-105x/m-basic-device-management.html
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 */
export const NxosBannerRequired: IRule = {
  id: 'NXOS-MGMT-007',
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-MGMT-007';
    const banner = lastSetting(index, /banner\s+motd\b/);
    if (banner) return [passAt(id, banner.node, 'A MOTD banner is configured.', context)];
    if (index.whole) {
      return [
        failAt(
          id,
          anchor,
          'info',
          'No "banner motd" is configured: logins show the default "User Access Verification" text.', context,
          true
        ),
      ];
    }
    return [passAt(id, anchor, 'Not a whole configuration: the MOTD banner is not judged.', context)];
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
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const id = 'NXOS-MGMT-008';
    if (!/^banner\s+motd\b/i.test(node.id.trim())) return [];
    if (/\b(?:cisco|nexus|nx-os|nxos)\b|\bversion\s+\d+\.\d+/i.test(node.rawText)) {
      return failAt(
        id,
        node,
        'warning',
        'The MOTD banner names the platform or software version: keep it a generic legal warning.', context
      );
    }
    return passAt(id, node, 'The MOTD banner does not name the platform or software version.', context);
  },
};

/**
 * NXOS-MGMT-009: NX-API must not listen on HTTP
 *
 * NX-API listens on HTTPS port 443 by default and HTTP port 80 is disabled;
 * `nxapi http port <port>` enables the clear-text listener, and NX-API uses
 * HTTP basic authentication. The last line wins, so a later `no nxapi http`
 * removes the listener.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/programmability/cisco-nexus-9000-series-nx-os-programmability-guide-106x/m-nx-api-cli.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/config/b_n9k_config_commands_1063/m_n_cmds.html
 */
export const NxosNxapiHttp: IRule = {
  id: 'NXOS-MGMT-009',
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-MGMT-009';
    const http = lastSetting(index, /nxapi\s+http(?:\s|$)/);
    if (!http || !/^nxapi\s+http\s+port\s+\d+/i.test(http.text)) return [passAt(id, anchor, 'NX-API does not listen on HTTP.', context)];
    return [failAt(id, http.node, 'error', 'NX-API listens on HTTP: the username and password cross the network in clear text.', context)];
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
 * (`nxapi ssl-ciphers weak`). The last line of each command, `no` form
 * included, wins.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/programmability/cisco-nexus-9000-series-nx-os-programmability-guide-106x/m-nx-api-cli.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/config/b_n9k_config_commands_1063/m_n_cmds.html
 */
export const NxosNxapiTls: IRule = {
  id: 'NXOS-MGMT-010',
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-MGMT-010';
    const results: RuleResult[] = [];
    const settings = [lastSetting(index, /nxapi\s+ssl[\s-]ciphers\s+weak\s*$/), lastSetting(index, /nxapi\s+ssl[\s-]protocols(?:\s|$)/)]
      .filter((l): l is NxosLine => l !== undefined)
      .sort((a, b) => index.top.indexOf(a) - index.top.indexOf(b));
    for (const l of settings) {
      if (/^nxapi\s+ssl[\s-]ciphers\s+weak\s*$/i.test(l.text)) {
        results.push(failAt(id, l.node, 'warning', 'NX-API allows weak TLS ciphers: remove "nxapi ssl ciphers weak".', context));
        continue;
      }
      const list = l.text.match(/^nxapi\s+ssl[\s-]protocols\s+(.+)$/i)?.[1];
      if (list && list.split(/\s+/).some((t) => OLD_TLS.has(t.toLowerCase()))) {
        results.push(failAt(id, l.node, 'warning', 'NX-API enables TLS 1.0 or 1.1: allow TLSv1.2 and TLSv1.3 only.', context));
      }
    }
    if (results.length > 0) return results;
    return [passAt(id, anchor, 'NX-API allows no weak TLS ciphers or versions.', context)];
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
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-AAA-001';
    const line = topMatching(index, /^(?:no\s+)?password\s+strength-check\s*$/i).pop();
    if (line && /^no\s/i.test(line.text)) {
      return [failAt(id, line.node, 'warning', 'Password strength checking is disabled: weak local passwords are accepted.', context)];
    }
    return [passAt(id, line ? line.node : anchor, 'Password strength checking is enabled.', context)];
  }),
};

/**
 * NXOS-AAA-002: Minimum password length must be at least 8 characters
 *
 * `userpassphrase min-length <min-len> max-length <max-len>` sets the length
 * limits of local user passwords; the hardening guide counts a password with
 * fewer than eight characters as weak. The last line that sets `min-length`
 * wins, so a later `no userpassphrase min-length` restores the default.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/config/b_n9k_config_commands_1063/m_u_cmds.html
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 */
export const NxosPasswordMinLength: IRule = {
  id: 'NXOS-AAA-002',
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-AAA-002';
    const line = lastSetting(index, /userpassphrase\b.*\bmin-length\b/);
    if (!line) return [passAt(id, anchor, 'No minimum password length below 8 is configured.', context)];
    const length = parseInteger(line.text.match(/\bmin-length\s+(\d+)/i)?.[1] ?? '');
    if (length !== null && length < 8) {
      return [failAt(id, line.node, 'warning', `The minimum password length is ${length}: set 8 or more.`, context)];
    }
    return [passAt(id, line.node, 'The minimum password length is 8 or more.', context)];
  }),
};

// ============================================================================
// AAA servers, accounting and login logging
// ============================================================================

const LOGIN_GROUP = /^aaa\s+authentication\s+login\s+default\s+group\s+(\S+)/i;

/** The deciding `aaa authentication login default ...` line (the last one wins) when it names a group, and its first group name. */
const loginGroup = (index: NxosIndex): { line: NxosLine; group: string } | undefined => {
  const line = lastSetting(index, /aaa\s+authentication\s+login\s+default(?:\s|$)/);
  const group = line?.text.match(LOGIN_GROUP)?.[1];
  return line && group ? { line, group } : undefined;
};

/**
 * NXOS-AAA-003: Login must use a TACACS+ or RADIUS server group
 *
 * The default login authentication method is local. `aaa authentication login
 * default group <group>` sends logins to a TACACS+ or RADIUS server group; the
 * local accounts remain the fallback when no server answers. The last login
 * line wins.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-aaa.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-tacacs.html
 */
export const NxosRemoteAaaLogin: IRule = {
  id: 'NXOS-AAA-003',
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-AAA-003';
    const login = loginGroup(index);
    if (login) return [passAt(id, login.line.node, `Login authenticates against the "${login.group}" server group.`, context)];
    if (index.whole) {
      return [
        failAt(
          id,
          anchor,
          'warning',
          'No "aaa authentication login default group" is configured: login uses only local accounts.', context,
          true
        ),
      ];
    }
    return [passAt(id, anchor, 'Not a whole configuration: the login method is not judged.', context)];
  }),
};

/**
 * NXOS-AAA-004: Login authentication must not fall back to no authentication
 *
 * With `none` in the method list, "no authentication is performed if you are
 * unable to authenticate using AAA group g1". Without it the switch falls
 * back to local accounts. The last `default` and the last `console` line
 * win.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-aaa.html
 */
export const NxosAaaNoneMethod: IRule = {
  id: 'NXOS-AAA-004',
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-AAA-004';
    const offenders = lastSettings(index, /aaa\s+authentication\s+login\s+(?:default|console)\b/, (words) => words[3]?.toLowerCase()).filter((l) =>
      l.text.toLowerCase().split(/\s+/).slice(4).includes('none')
    );
    if (offenders.length === 0) return [passAt(id, anchor, 'No login method list ends in "none".', context)];
    return offenders.map((l) =>
      failAt(id, l.node, 'error', `"${l.text}" lets anyone log in without authentication when the servers do not answer: remove "none".`, context)
    );
  }),
};

/**
 * NXOS-AAA-005: AAA accounting must be sent to a server group
 *
 * `aaa accounting default group <group>` sends information about each EXEC and
 * configuration command to the TACACS+ and RADIUS servers; the default
 * accounting method is local. Judged only when login uses a server group
 * (NXOS-AAA-003 reports the rest), and a missing accounting line only on a
 * whole configuration. The last `aaa accounting default` line wins.
 *
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-aaa.html
 */
export const NxosAaaAccounting: IRule = {
  id: 'NXOS-AAA-005',
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-AAA-005';
    const login = loginGroup(index);
    if (!login) return [];
    const accounting = lastSetting(index, /aaa\s+accounting\s+default(?:\s|$)/);
    if (accounting && /^aaa\s+accounting\s+default\s+group\s+\S+/i.test(accounting.text)) {
      return [passAt(id, accounting.node, 'AAA accounting is sent to a server group.', context)];
    }
    if (!index.whole) return [passAt(id, anchor, 'Not a whole configuration: AAA accounting is not judged.', context)];
    return [
      failAt(
        id,
        login.line.node,
        'warning',
        `Login uses the "${login.group}" server group but no "aaa accounting default group" is configured: commands entered are not recorded on the AAA servers.`, context,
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
 * TACACS+ login group is judged, and a missing authorization line only on a
 * whole configuration.
 *
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-tacacs.html
 */
export const NxosAaaCommandAuthorization: IRule = {
  id: 'NXOS-AAA-006',
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-AAA-006';
    const login = loginGroup(index);
    if (!login) return [];
    const tacacs =
      login.group.toLowerCase() === 'tacacs+' ||
      index.top.some((l) => l.text.match(/^aaa\s+group\s+server\s+tacacs\+\s+(\S+)/i)?.[1] === login.group);
    if (!tacacs) return [];
    const authz = lastSettings(index, /aaa\s+authorization\s+(?:config-)?commands\s+default(?:\s|$)/, (words) => words[2]?.toLowerCase()).find((l) =>
      /^aaa\s+authorization\s+(?:config-)?commands\s+default\s+group\s+\S+/i.test(l.text)
    );
    if (authz) return [passAt(id, authz.node, 'Commands are authorised by a server group.', context)];
    if (!index.whole) return [passAt(id, anchor, 'Not a whole configuration: command authorization is not judged.', context)];
    return [
      failAt(
        id,
        login.line.node,
        'info',
        `Login uses the TACACS+ group "${login.group}" but no "aaa authorization commands default group" is configured: the TACACS+ server does not authorise each command.`, context,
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
 * servers) counts as a key. Under `tacacs-server secure tls`, hosts with
 * `tls client-trustpoint <name>` use certificate authentication instead.
 * The last `[no] <protocol>-server key` line wins, and a bare
 * `no <protocol>-server host <host>` removes the host. Without a key on its
 * lines, a host of a fragment is not judged: the global key may be elsewhere.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-tacacs.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-radius.html
 */
export const NxosAaaServerKey: IRule = {
  id: 'NXOS-AAA-007',
  scope: 'config',
  vendor: 'cisco-nxos',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'NX-OS AAA servers must have a shared key or use certificate-based TACACS+ over TLS',
    remediation:
      'Configure a global or per-host key for RADIUS and TACACS+, or enable "tacacs-server secure tls" and configure "tls client-trustpoint <trustpoint>" on each certificate-based TACACS+ host.',
    security: { cwe: ['CWE-319'] },
    tags: tags('aaa', 'tacacs', 'radius'),
  },
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-AAA-007';
    const results: RuleResult[] = [];
    const tacacsTls = lastSetting(index, /tacacs-server\s+secure\s+tls$/) !== undefined;
    const hasKeyValue = (node: ConfigNode, at: number): boolean => {
      const value = node.words[at];
      return value !== undefined && value.text !== '' &&
        (value.quoted || !/^[067]$/.test(value.text) || Boolean(node.params[at + 1]));
    };
    for (const protocol of ['tacacs', 'radius'] as const) {
      const globalKey = lastSetting(index, protocol === 'tacacs' ? /tacacs-server\s+key(?:\s|$)/ : /radius-server\s+key(?:\s|$)/);
      if (globalKey && hasKeyValue(globalKey.node, 2)) continue;
      // A host can have one line per option. Report it at its first line.
      const hosts = new Map<string, { first: NxosLine; keyed: boolean; trustpoint: boolean }>();
      for (const l of index.top) {
        const negated = NO_FORM.test(l.text);
        const offset = negated ? 1 : 0;
        const words = l.node.params.slice(offset);
        const host = words[2];
        if (words[0]?.toLowerCase() !== `${protocol}-server` || words[1]?.toLowerCase() !== 'host' || !host) continue;
        if (negated && words.length === 3) {
          hosts.delete(host);
          continue;
        }
        const seen = hosts.get(host);
        if (!seen && negated) continue;
        const settings = seen ?? { first: l, keyed: false, trustpoint: false };
        if (words[3]?.toLowerCase() === 'tls') {
          if (words[4]?.toLowerCase() === 'client-trustpoint' && (negated || words[5])) settings.trustpoint = !negated;
        } else {
          const key = l.node.words.findIndex((w, i) => i >= offset + 3 && !w.quoted && w.text.toLowerCase() === 'key');
          if (key !== -1 && (negated || hasKeyValue(l.node, key + 1))) settings.keyed = !negated;
        }
        hosts.set(host, settings);
      }
      const name = protocol === 'tacacs' ? 'TACACS+' : 'RADIUS';
      for (const [host, { first, keyed, trustpoint }] of hosts) {
        if (keyed || (protocol === 'tacacs' && tacacsTls && trustpoint)) continue;
        results.push(
          index.whole
            ? failAt(
                id,
                first.node,
                'error',
                `The ${name} server ${host} has no key and no global "${protocol}-server key" is set: the switch cannot authenticate to it.`, context
              )
            : passAt(
                id,
                first.node,
                `The ${name} server ${host} has no key on its lines, and the global "${protocol}-server key" is not in this text, so it is not judged.`, context
              )
        );
      }
    }
    if (results.length > 0) return results;
    return [passAt(id, anchor, 'Every RADIUS and TACACS+ server has a shared key or uses certificate-based TACACS+ over TLS.', context)];
  }),
};

/**
 * NXOS-AAA-008: Failed login attempts must be logged
 *
 * `login on-failure log` "logs all failed authentication messages to the
 * configured syslog server only if the logging level is set to 6", so it needs
 * `logging level authpriv 6` as well. A later `no login on-failure log`
 * removes it.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-aaa.html
 */
export const NxosLoginFailureLog: IRule = {
  id: 'NXOS-AAA-008',
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-AAA-008';
    const line = lastSetting(index, /login\s+on-failure\s+log\s*$/);
    if (line) return [passAt(id, line.node, 'Failed logins are logged.', context)];
    if (index.whole) {
      return [
        failAt(
          id,
          anchor,
          'info',
          'No "login on-failure log" is configured: failed logins are not logged (it needs "logging level authpriv 6" too).', context,
          true
        ),
      ];
    }
    return [passAt(id, anchor, 'Not a whole configuration: failed-login logging is not judged.', context)];
  }),
};

// ============================================================================
// Logging and NTP
// ============================================================================

/**
 * `logging server <host> [<severity> [use-vrf <vrf>]]`; `logging server dns-refresh-interval` is not a server.
 * A later `no logging server <host>` removes the host's lines.
 */
const loggingServers = (index: NxosIndex): NxosLine[] =>
  liveLines(index, /logging\s+server\s+(?!dns-refresh-interval\b)\S+/, (words) => words[2]?.toLowerCase());

/**
 * NXOS-LOG-001: System messages must be sent to a remote syslog server
 *
 * Syslog server logging is disabled until `logging server` is configured.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/106x/config-guides/sys-mgmt/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-release-106x/m-configuring-system-message-logging-10x.html
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 */
export const NxosSyslogServer: IRule = {
  id: 'NXOS-LOG-001',
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-LOG-001';
    const servers = loggingServers(index);
    const first = servers[0];
    if (first) return [passAt(id, first.node, 'System messages are sent to a remote syslog server.', context)];
    if (index.whole) {
      return [failAt(id, anchor, 'warning', 'No "logging server" is configured: system messages stay on the switch.', context, true)];
    }
    return [passAt(id, anchor, 'Not a whole configuration: the syslog server is not judged.', context)];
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
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-LOG-002';
    const line = lastSetting(index, /logging\s+timestamp(?:\s|$)/);
    const unit = line?.text.split(/\s+/)[2]?.toLowerCase();
    if (line && (unit === 'milliseconds' || unit === 'microseconds')) {
      return [passAt(id, line.node, 'Log timestamps have sub-second precision.', context)];
    }
    if (line) return [failAt(id, line.node, 'info', 'Log timestamps are in seconds: events from different devices cannot be ordered closely.', context)];
    if (index.whole) {
      return [failAt(id, anchor, 'info', 'No "logging timestamp" is configured: the default is seconds.', context, true)];
    }
    return [passAt(id, anchor, 'Not a whole configuration: the log timestamp unit is not judged.', context)];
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
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-LOG-003';
    const first = loggingServers(index)[0];
    if (!first) return [];
    const line = lastSetting(index, /logging\s+source-interface\b/);
    if (line) return [passAt(id, line.node, 'Remote logging uses a fixed source interface.', context)];
    if (index.whole) {
      return [
        failAt(
          id,
          first.node,
          'info',
          'No "logging source-interface" is configured: the source address of log messages follows the outgoing interface.', context,
          true
        ),
      ];
    }
    return [passAt(id, anchor, 'Not a whole configuration: the logging source interface is not judged.', context)];
  }),
};

/** `ntp server|peer <host> [key <id>] [use-vrf <vrf>] ...`; a later `no ntp server|peer <host>` removes the host's lines. */
const ntpSources = (index: NxosIndex): NxosLine[] =>
  liveLines(index, /ntp\s+(?:server|peer)\s+\S+/, (words) => words[2]?.toLowerCase());

/** Key id written as `key <id>` after the host (a host named "key" is words[2], not read). */
const ntpKeyId = (line: NxosLine): number | undefined => {
  const words = line.text.split(/\s+/);
  const at = words.findIndex((w, i) => i > 2 && w.toLowerCase() === 'key');
  const id = at < 0 ? undefined : words[at + 1];
  const n = id !== undefined && /^\d+$/.test(id) ? parseInteger(id) : null;
  return n === null || n === undefined ? undefined : n;
};

/** Numbers written after a command, for example the ids of `ntp trusted-key 42`; a later `no` form removes its ids. */
const idsOf = (index: NxosIndex, pattern: RegExp, firstOnly: boolean): Set<number> => {
  const ids = new Set<number>();
  for (const l of topMatching(index, pattern)) {
    const negated = NO_FORM.test(l.text);
    const words = l.text.replace(/^no\s+/i, '').split(/\s+/).slice(2);
    for (const w of firstOnly ? words.slice(0, 1) : words) {
      const n = /^\d+$/.test(w) ? parseInteger(w) : null;
      if (n === null) continue;
      if (negated) ids.delete(n);
      else ids.add(n);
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
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-NTP-001';
    const sources = ntpSources(index);
    const distinct = new Set(sources.map((l) => l.text.split(/\s+/)[2]?.toLowerCase()));
    const first = sources[0];
    if (first && distinct.size >= 2) return [passAt(id, first.node, 'Two or more NTP time sources are configured.', context)];
    if (first) {
      return [failAt(id, first.node, 'info', 'Only one NTP time source is configured: there is no redundancy if it fails or is wrong.', context)];
    }
    if (index.whole) {
      return [failAt(id, anchor, 'warning', 'No NTP server is configured: the clock, and so the log times, can drift.', context, true)];
    }
    return [passAt(id, anchor, 'Not a whole configuration: NTP servers are not judged.', context)];
  }),
};

/**
 * NXOS-NTP-002: NTP authentication must be enabled
 *
 * "NTP authentication is disabled by default." Judged only when an `ntp server`
 * or `ntp peer` exists. `ntp authenticate` does not authenticate configured
 * associations by itself: NXOS-NTP-003 judges each source line.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/106x/config-guides/sys-mgmt/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-release-106x/m-configuring-ntp-10x.html
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 */
export const NxosNtpAuthenticate: IRule = {
  id: 'NXOS-NTP-002',
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-NTP-002';
    const first = ntpSources(index)[0];
    if (!first) return [];
    const line = lastSetting(index, /ntp\s+authenticate\s*$/);
    if (!line) {
      if (index.whole) {
        return [failAt(id, first.node, 'warning', 'An NTP source is configured and global NTP authentication is disabled.', context, true)];
      }
      return [passAt(id, anchor, 'Not a whole configuration: NTP authentication is not judged.', context)];
    }
    return [passAt(id, line.node, 'NTP authentication is enabled.', context)];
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
  scope: 'config',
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
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-NTP-003';
    if (!lastSetting(index, /ntp\s+authenticate\s*$/)) return [];
    const sources = ntpSources(index);
    const trusted = idsOf(index, /^(?:no\s+)?ntp\s+trusted-key\s+\S+/i, false);
    const defined = idsOf(index, /^(?:no\s+)?ntp\s+authentication-key\s+\S+/i, true);
    const results: RuleResult[] = [];
    for (const l of sources) {
      const key = ntpKeyId(l);
      let problem: string | undefined;
      if (key === undefined) problem = 'has no "key": it will continue to operate without authentication.';
      else if (index.whole && !trusted.has(key)) problem = `uses key ${key}, which is not named by any "ntp trusted-key".`;
      else if (index.whole && !defined.has(key)) problem = `uses key ${key}, which has no "ntp authentication-key" line.`;
      if (problem) results.push(failAt(id, l.node, 'warning', `This NTP source ${problem}`, context));
    }
    const first = sources[0];
    if (results.length > 0) return results;
    return [passAt(id, first ? first.node : anchor, 'Every NTP source uses a trusted authentication key.', context)];
  }),
};

// ============================================================================
// SNMP and control-plane policing
// ============================================================================

/** Words after `snmp-server user <name>`, lower-cased: the group, `auth ...`, `priv ...`, `enforcePriv`, ACLs. */
const snmpUserWords = (node: ConfigNode): string[] => node.params.slice(3).map((w) => w.toLowerCase());

/** `snmp-server user <name> enforcePriv` and `... use-ipv4acl|use-ipv6acl <acl>` are options of a user, not a definition. */
const isSnmpUserDefinition = (words: string[]): boolean => {
  const first = words[0];
  if (words.length === 1 && first === 'enforcepriv') return false;
  return first !== 'use-ipv4acl' && first !== 'use-ipv6acl';
};

const SNMP_USER_PRIV_ABSENT = 'This SNMPv3 user has neither authentication nor privacy.';
const SNMP_USER_AUTH_ONLY = 'This SNMPv3 user has authentication but no privacy: its messages are not encrypted.';
const SNMP_AUTH_ALGORITHM = /^(?:md5|sha(?:-\d+)?)$/;

/**
 * The users defined by top-level `snmp-server user <name> ...` lines, by exact (case-sensitive) name, with their
 * lines in order. `no snmp-server user <name>` removes the user and its earlier lines.
 */
const snmpUsers = (index: NxosIndex): Map<string, NxosLine[]> => {
  const users = new Map<string, NxosLine[]>();
  for (const l of topMatching(index, /^no\s+snmp-server\s+user\s+\S|^snmp-server\s+user\s+\S/i)) {
    if (NO_FORM.test(l.text)) {
      const removed = l.node.params[3];
      if (removed !== undefined && l.node.params.length === 4) users.delete(removed);
      continue;
    }
    const name = l.node.params[2];
    if (name === undefined || !isSnmpUserDefinition(snmpUserWords(l.node))) continue;
    const lines = users.get(name);
    if (lines) lines.push(l);
    else users.set(name, [l]);
  }
  return users;
};

/**
 * What one user line gives: `auth <algorithm> <passphrase>` is the authentication
 * (the algorithm word tells it from a group named `auth`), and `priv` counts only
 * after that passphrase.
 */
const snmpLevel = (node: ConfigNode): 'none' | 'auth' | 'authpriv' => {
  const words = snmpUserWords(node);
  const authAt = words.findIndex((w, i) => w === 'auth' && SNMP_AUTH_ALGORITHM.test(words[i + 1] ?? '') && words.length >= i + 3);
  if (authAt < 0) return 'none';
  return words.slice(authAt + 3).includes('priv') ? 'authpriv' : 'auth';
};

/**
 * NXOS-SNMP-001: SNMPv3 users must use authentication and privacy
 *
 * `snmp-server user <name> [<group>] [auth {md5 | sha | sha-256} <passphrase>
 * [priv [aes-128] <passphrase>]]`. A user with `auth` and `priv` has the authPriv
 * security level, "authentication and encryption". A user can have several lines
 * ("Assign SNMPv3 Users to Multiple Roles": `snmp-server user Admin superuser`
 * next to its authPriv line), so the lines of one user are grouped by exact name:
 * the user passes when any of its lines has `auth` and then `priv`, and is
 * reported once, at its first line, otherwise. A role-only line makes the user
 * exist but proves nothing. Keywords are matched per word, so a group or
 * passphrase named like a keyword proves nothing. `enforcePriv` and ACL lines are
 * options, not definitions. Messages and node ids never carry a passphrase.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/106x/config-guides/sys-mgmt/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-release-106x/m-simple_network_management_protocol.html
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 */
export const NxosSnmpUserPriv: IRule = {
  id: 'NXOS-SNMP-001',
  scope: 'config',
  vendor: 'cisco-nxos',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'SNMPv3 users must use authentication and privacy (NX-OS)',
    remediation:
      'Configure each SNMPv3 user with authentication and privacy: "snmp-server user <name> <group> auth sha <auth-passphrase> priv aes-128 <priv-passphrase>".',
    security: { cwe: ['CWE-319'] },
    tags: tags('snmp', 'encryption', 'management'),
  },
  check: judgedOnce((index, _p1, context: Context) => {
    const id = 'NXOS-SNMP-001';
    const results: RuleResult[] = [];
    for (const lines of snmpUsers(index).values()) {
      const first = lines[0];
      if (!first) continue;
      const levels = lines.map((l) => snmpLevel(l.node));
      if (levels.includes('authpriv')) {
        results.push(passAt(id, (lines[levels.indexOf('authpriv')] ?? first).node, 'This SNMPv3 user uses authentication and privacy.', context));
      } else if (levels.includes('auth')) {
        results.push(failAt(id, first.node, 'warning', SNMP_USER_AUTH_ONLY, context));
      } else {
        results.push(failAt(id, first.node, 'warning', SNMP_USER_PRIV_ABSENT, context));
      }
    }
    return results;
  }),
};

/**
 * The first `snmp-server user|community` line that no later `no snmp-server user <name>` or
 * `no snmp-server community <name>` removes; undefined when every user and community was removed.
 */
const firstLiveSnmpLine = (index: NxosIndex): NxosLine | undefined => {
  let live: Array<{ line: NxosLine; kind: string; name: string | undefined }> = [];
  for (const l of topMatching(index, /^(?:no\s+)?snmp-server\s+(?:user|community)\s+\S/i)) {
    const negated = NO_FORM.test(l.text);
    const params = negated ? l.node.params.slice(1) : l.node.params;
    const kind = params[1]?.toLowerCase() ?? '';
    const name = params[2];
    if (!negated) live.push({ line: l, kind, name });
    else {
      // a `no` form with an ACL keyword removes only the ACL of a community; any other removes the user or community
      const removes = kind === 'community' ? !communityHasAcl(params.slice(3)) : params.length === 3;
      if (removes) live = live.filter((x) => !(x.kind === kind && x.name === name));
    }
  }
  return live[0]?.line;
};

const SNMP_ENFORCE_FAIL =
  'SNMPv3 privacy is not enforced: the agent accepts messages without authentication and encryption.';

/**
 * NXOS-SNMP-002: SNMP must require privacy for every SNMPv3 message
 *
 * "By default, the SNMP agent in Cisco NX-OS accepts SNMPv3 messages without
 * authentication and encryption." `snmp-server globalEnforcePriv` enforces
 * privacy for all users; `snmp-server user <name> enforcePriv` does it for one
 * user. Judged only when an `snmp-server user` or `snmp-server community` line
 * exists, and absence only on a whole configuration. The last `[no]
 * snmp-server globalEnforcePriv` line wins. A community makes the global line
 * the only pass: the local accounts are SNMPv3 users of the agent whether or not
 * a `snmp-server user` line is printed, so per-user lines leave some unenforced.
 * With users only, every user defined by a `snmp-server user` line needs an
 * `enforcePriv` line (a lone `enforcePriv` line defines no user), and the last
 * `[no] snmp-server user <name> enforcePriv` line of a user wins.
 *
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/106x/config-guides/sys-mgmt/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-release-106x/m-simple_network_management_protocol.html
 */
export const NxosSnmpEnforcePriv: IRule = {
  id: 'NXOS-SNMP-002',
  scope: 'config',
  vendor: 'cisco-nxos',
  category: 'Protocol-Security',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    description: 'SNMP must require privacy for every SNMPv3 message (NX-OS)',
    remediation: 'Configure "snmp-server globalEnforcePriv" (or "snmp-server user <name> enforcePriv" for each user).',
    security: { cwe: ['CWE-319'] },
    tags: tags('snmp', 'encryption', 'management'),
  },
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-SNMP-002';
    const first = firstLiveSnmpLine(index);
    if (!first) return [];
    // the last `[no] snmp-server globalEnforcePriv` line wins
    const globals = topMatching(index, /^(?:no\s+)?snmp-server\s+globalEnforcePriv(?=\s|$)/i);
    const last = globals[globals.length - 1];
    if (last && !/^no\s/i.test(last.text)) {
      return [passAt(id, last.node, 'Privacy is enforced for every SNMPv3 message ("snmp-server globalEnforcePriv").', context)];
    }
    // with a community, only the global line passes: per-user lines leave the default local users unenforced
    const hasCommunity = snmpCommunities(index).size > 0;
    if (!hasCommunity) {
      const defined = [...snmpUsers(index).keys()];
      const enforced = new Map<string, NxosLine>();
      // the last `[no] snmp-server user <name> enforcePriv` line of a user wins
      for (const l of topMatching(index, /^(?:no\s+)?snmp-server\s+user\s+\S/i)) {
        const negated = NO_FORM.test(l.text);
        const params = negated ? l.node.params.slice(1) : l.node.params;
        const name = params[2];
        if (name === undefined || params.length !== 4 || params[3]?.toLowerCase() !== 'enforcepriv') continue;
        if (negated) enforced.delete(name);
        else if (!enforced.has(name)) enforced.set(name, l);
      }
      const proof = defined.length > 0 ? enforced.get(defined[0] ?? '') : undefined;
      if (proof && defined.every((name) => enforced.has(name))) {
        return [passAt(id, proof.node, 'Privacy is enforced for every SNMPv3 user.', context)];
      }
    }
    if (!index.whole) return [passAt(id, anchor, 'Not a whole configuration: SNMPv3 privacy enforcement is not judged.', context)];
    return [failAt(id, first.node, 'info', SNMP_ENFORCE_FAIL, context, true)];
  }),
};

const SNMP_ACL_WORDS: ReadonlySet<string> = new Set(['use-acl', 'use-ipv4acl', 'use-ipv6acl']);

/** True when the words after a community name carry an ACL keyword; the value after `group` is a role name, not a keyword. */
const communityHasAcl = (after: string[]): boolean => {
  const words = after.map((w) => w.toLowerCase());
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    if (w === 'group') i++;
    else if (w !== undefined && SNMP_ACL_WORDS.has(w)) return true;
  }
  return false;
};

/**
 * The communities of the top-level `snmp-server community <name> ...` lines, by exact name, each with its first
 * line and whether a line restricts it by an ACL. A later `no snmp-server community <name> <acl keyword> ...`
 * removes the ACL, and any other `no snmp-server community <name> ...` the community.
 */
const snmpCommunities = (index: NxosIndex): Map<string, { first: NxosLine; restricted: boolean }> => {
  const communities = new Map<string, { first: NxosLine; restricted: boolean }>();
  for (const l of topMatching(index, /^(?:no\s+)?snmp-server\s+community\s+\S/i)) {
    const at = NO_FORM.test(l.text) ? 3 : 2;
    const name = l.node.params[at] ?? '';
    const restricted = communityHasAcl(l.node.params.slice(at + 1));
    const seen = communities.get(name);
    if (at === 3) {
      if (restricted && seen) seen.restricted = false;
      else if (!restricted) communities.delete(name);
    } else if (seen) seen.restricted ||= restricted;
    else communities.set(name, { first: l, restricted });
  }
  return communities;
};

/**
 * NXOS-SNMP-003: SNMP communities must be restricted by an ACL
 *
 * "an ACL should be applied that further restricts SNMP access". The ACL is
 * applied with `snmp-server community <name> use-ipv4acl <acl>` (`use-acl` on
 * older releases, `use-ipv6acl` for IPv6), and `show running-config` prints it as
 * a line of its own, so the lines of one community are grouped by its exact name
 * and the community is judged once, at its first line. A later `no` form
 * removes the ACL or the community (see snmpCommunities).
 *
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/106x/config-guides/sys-mgmt/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-release-106x/m-simple_network_management_protocol.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/config/b_n9k_config_commands_1063/m_s_cmds.html
 */
export const NxosSnmpCommunityAcl: IRule = {
  id: 'NXOS-SNMP-003',
  scope: 'config',
  vendor: 'cisco-nxos',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'SNMP communities must be restricted by an ACL (NX-OS)',
    remediation:
      'Restrict each community to its management hosts with "snmp-server community <name> use-ipv4acl <acl>" ("use-acl" on older releases), or move to SNMPv3.',
    security: { cwe: ['CWE-284'] },
    tags: tags('snmp', 'access-control', 'management'),
  },
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-SNMP-003';
    const communities = snmpCommunities(index);
    const results: RuleResult[] = [];
    for (const { first, restricted } of communities.values()) {
      if (!restricted) {
        results.push(
          failAt(id, first.node, 'warning', 'This SNMP community is not restricted by an ACL: any host that knows the community string can use it.', context)
        );
      }
    }
    if (results.length > 0) return results;
    return [
      passAt(id, anchor, communities.size === 0 ? 'No SNMP community is configured.' : 'Every SNMP community is restricted by an ACL.', context),
    ];
  }),
};

const COPP_PROFILE = /^copp\s+profile\s+(?:strict|moderate|lenient|dense)(?=\s|$)/i;
const CONTROL_PLANE_POLICY = /^service-policy\s+input\s+\S+/i;

/**
 * NXOS-CTRL-001: Control-plane policing must be applied
 *
 * "Strict policing is not applied by default when using POAP", and "If you
 * select the skip option and do not configure CoPP protection, your Cisco NX-OS
 * device can be vulnerable to DoS attacks". A policy is applied by `copp profile
 * {strict | moderate | lenient | dense}`, or by `service-policy input <policy>`
 * under `control-plane`, the last line of each winning over its `no` form.
 * Absence is judged only on a whole configuration.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-copp.html
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 */
export const NxosCopp: IRule = {
  id: 'NXOS-CTRL-001',
  scope: 'config',
  vendor: 'cisco-nxos',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Control-plane policing must be applied (NX-OS)',
    remediation:
      'Apply a CoPP policy: "copp profile strict" (or moderate, lenient, dense), or a "policy-map type control-plane" applied with "service-policy input <policy>" under "control-plane".',
    security: { cwe: ['CWE-400'] },
    tags: tags('copp', 'control-plane', 'dos'),
  },
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-CTRL-001';
    const profile = lastSetting(index, /copp\s+profile(?:\s|$)/);
    if (profile && COPP_PROFILE.test(profile.text)) return [passAt(id, profile.node, 'A CoPP policy is applied.', context)];
    const plane = topMatching(index, /^control-plane\s*$/i).find((l) => {
      const policy = l.node.children.filter((c) => /^(?:no\s+)?service-policy\s+input(?:\s|$)/i.test(c.id.trim())).pop();
      return policy !== undefined && CONTROL_PLANE_POLICY.test(policy.id.trim());
    });
    if (plane) return [passAt(id, plane.node, 'A CoPP policy is applied.', context)];
    if (!index.whole) return [passAt(id, anchor, 'Not a whole configuration: control-plane policing is not judged.', context)];
    return [
      failAt(id, anchor, 'warning', 'No CoPP policy is applied: the control plane can be vulnerable to denial-of-service attacks.', context, true),
    ];
  }),
};

// ============================================================================
// Layer 2, data plane and anti-spoofing
// ============================================================================

const interfaceName = (node: ConfigNode): string => node.id.trim().replace(/^interface\s+/i, '');
const childrenMatching = (node: ConfigNode, pattern: RegExp): ConfigNode[] => node.children.filter((c) => pattern.test(c.id.trim()));
const hasChildMatching = (node: ConfigNode, pattern: RegExp): boolean => node.children.some((c) => pattern.test(c.id.trim()));

/** The last top-level statement matching `pattern` (which allows a leading `no`) is not a `no` form. */
const topIsOn = (index: NxosIndex | undefined, pattern: RegExp): boolean => {
  const last = index ? topMatching(index, pattern).pop() : undefined;
  return last !== undefined && !NO_FORM.test(last.text);
};

const SYSTEM_DEFAULT_SWITCHPORT = /^(?:no\s+)?system\s+default\s+switchport\s*$/i;
const EDGE_DEFAULT = /^(?:no\s+)?spanning-tree\s+port\s+type\s+edge\s+default\s*$/i;
const EDGE_BPDUGUARD_DEFAULT = /^(?:no\s+)?spanning-tree\s+port\s+type\s+edge\s+bpduguard\s+default\s*$/i;

/** A child `ip address <address>`: a Layer 3 interface. */
const isLayer3 = (node: ConfigNode): boolean => hasChildMatching(node, /^ip\s+address\s+\S+/i);

/**
 * A Layer 2 port: a `switchport` line, or no `no switchport` line and
 * `system default switchport`, for a port that is not routed (no subinterface,
 * address or `vrf member`).
 */
const isLayer2Port = (node: ConfigNode, index: NxosIndex | undefined): boolean => {
  if (hasChildMatching(node, /^no\s+switchport\s*$/i) || /\.\d+$/.test(interfaceName(node))) return false;
  if (hasChildMatching(node, /^switchport(?:\s|$)/i)) return true;
  return topIsOn(index, SYSTEM_DEFAULT_SWITCHPORT) && !isLayer3(node) && !hasChildMatching(node, /^vrf\s+member\s+\S/i);
};

/**
 * An enabled Layer 2 `interface Ethernet...` or `interface port-channel...`
 * that is a spanning-tree edge port: it has `spanning-tree port type edge
 * [trunk]`, or the global `spanning-tree port type edge default` makes it one
 * (it is not a trunk and not `normal` or `network`).
 */
const isEdgePort = (node: ConfigNode, index: NxosIndex | undefined): boolean => {
  if (!/^(?:ethernet|port-channel)\d/i.test(interfaceName(node))) return false;
  if (!isNxosInterfaceEnabled(node) || !isLayer2Port(node, index)) return false;
  // The STP guide: "edge" alone enables edge behavior on the access port, "edge trunk" on a trunk,
  // and the global default applies to "all access ports connected to Layer 2 hosts".
  const accessMode = !hasChildMatching(node, /^switchport\s+mode\s+(?!access\s*$|private-vlan\s+host\s*$)/i);
  if (hasChildMatching(node, /^spanning-tree\s+port\s+type\s+edge\s+trunk\s*$/i)) return true;
  if (hasChildMatching(node, /^spanning-tree\s+port\s+type\s+edge\s*$/i)) return accessMode;
  return topIsOn(index, EDGE_DEFAULT) && accessMode && !hasChildMatching(node, /^spanning-tree\s+port\s+type\s+(?:normal|network)(?:\s|$)/i);
};

/**
 * A Fabric Extender host interface, `Ethernet<100-199>/<slot>/<port>`: "All Fabric
 * Extender host interfaces run as spanning tree edge ports with BPDU Guard enabled"
 * and "You cannot disable BPDU Guard on the host interfaces of the Fabric Extender"
 * (Cisco Nexus 2000 Series FEX configuration guide for Nexus 9000, 10.6(x), overview).
 */
const isFexHostInterface = (node: ConfigNode): boolean => /^ethernet1\d\d\/\d+\/\d+$/i.test(interfaceName(node));

/** `ip local-proxy-arp [reachable | no-hw-flooding | hw-flooding]`, optionally negated. */
const LOCAL_PROXY_ARP = /^(?:no\s+)?ip\s+local-proxy-arp(?:\s+(?:reachable|no-hw-flooding|hw-flooding))*\s*$/i;

/**
 * NXOS-L2-001: Spanning-tree edge ports must have BPDU Guard
 *
 * BPDU Guard is disabled by default, globally and per interface. An edge port
 * is an enabled Layer 2 Ethernet or port-channel interface with `spanning-tree
 * port type edge [trunk]`, or an access port under `spanning-tree port type edge
 * default`. It passes with `spanning-tree bpduguard enable` or the global
 * `spanning-tree port type edge bpduguard default`; `spanning-tree bpduguard
 * disable` on the port is reported at that line (the last of the two lines wins).
 * A port without either is reported only on a whole configuration: in a
 * fragment the global default may be elsewhere.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/105x/configuration/layer-2-switching/cisco-nexus-9000-series-nx-os-layer-2-switching-configuration-guide-105x/m-configuring-stp-extensions.html
 */
export const NxosBpduGuard: IRule = {
  id: 'NXOS-L2-001',
  selector: 'interface',
  vendor: 'cisco-nxos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'Spanning-tree edge ports must have BPDU Guard (NX-OS)',
    remediation:
      'Enable BPDU Guard on edge ports: "spanning-tree port type edge bpduguard default" for all edge ports, or "spanning-tree bpduguard enable" on the interface.',
    tags: tags('spanning-tree', 'bpdu-guard', 'layer2'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const id = 'NXOS-L2-001';
    const index = nxosIndexOf(context);
    if (!isEdgePort(node, index)) {
      return passAt(id, node, 'This interface is not an enabled Layer 2 edge port: BPDU Guard is not judged.', context);
    }
    if (isFexHostInterface(node)) {
      return passAt(id, node, 'Fabric Extender host interfaces always run BPDU Guard, which cannot be disabled.', context);
    }
    const setting = childrenMatching(node, /^spanning-tree\s+bpduguard\s+(?:enable|disable)\s*$/i).pop();
    if (setting) {
      return /disable$/i.test(setting.id.trim())
        ? failAt(id, setting, 'warning', 'BPDU Guard is disabled on this edge port: remove "spanning-tree bpduguard disable" or use "spanning-tree bpduguard enable".', context)
        : passAt(id, setting, 'BPDU Guard is enabled on this edge port.', context);
    }
    if (topIsOn(index, EDGE_BPDUGUARD_DEFAULT)) {
      return passAt(id, node, 'BPDU Guard is enabled on edge ports by "spanning-tree port type edge bpduguard default".', context);
    }
    if (index?.whole !== true) {
      return passAt(
        id,
        node,
        'This edge port has no "spanning-tree bpduguard enable", and the global "spanning-tree port type edge bpduguard default" is not in this text, so BPDU Guard is not judged.', context
      );
    }
    return failAt(id, node, 'warning', 'This edge port has no BPDU Guard, per interface or by default.', context);
  },
};

/**
 * NXOS-L2-002: Spanning-tree edge ports should limit broadcast storms
 *
 * Traffic storm control is disabled by default. `storm-control {broadcast |
 * multicast | unicast} level <percent>` on an edge port (see NXOS-L2-001)
 * limits that kind of traffic; no level is published for a safe value, so a
 * missing level is an info.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m_configuring_traffic_storm_control.html
 */
export const NxosStormControl: IRule = {
  id: 'NXOS-L2-002',
  selector: 'interface',
  vendor: 'cisco-nxos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'Spanning-tree edge ports should limit broadcast storms (NX-OS)',
    remediation:
      'Configure traffic storm control on edge ports, for example "storm-control broadcast level 1.00" and "storm-control multicast level 1.00", with levels chosen from measured traffic.',
    tags: tags('storm-control', 'broadcast', 'layer2'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const id = 'NXOS-L2-002';
    if (!isEdgePort(node, nxosIndexOf(context))) {
      return passAt(id, node, 'This interface is not an enabled Layer 2 edge port: storm control is not judged.', context);
    }
    const levels = childrenMatching(node, /^storm-control\s+(?:broadcast|multicast|unicast)\s+level\b/i);
    // "100 percent means no traffic storm control" ([STORM]); a non-numeric first value (pps, bps) is a limit.
    const unlimited = (c: ConfigNode): boolean => Number(c.id.trim().split(/\s+/)[3]) >= 100;
    const limit = levels.find((c) => !unlimited(c));
    if (limit) return passAt(id, limit, 'This edge port has a storm-control level.', context);
    if (levels.length > 0) {
      return levels.map((c) =>
        failAt(id, c, 'info', 'This storm-control level is 100 percent, which means no traffic storm control: set a lower level.', context)
      );
    }
    return failAt(id, node, 'info', 'This edge port has no storm-control level: broadcast, multicast and unicast traffic is not rate limited.', context);
  },
};

/**
 * NXOS-L2-003: A vPC domain must have a peer-keepalive link
 *
 * "The system cannot bring up the vPC Peer-Link unless the peer-keepalive link
 * is already up and running." `peer-keepalive destination <ip> [source <ip>]
 * [vrf <vrf>]` under `vpc domain <id>` configures it. Judged where a domain is
 * declared.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/105x/configuration/interfaces/cisco-nexus-9000-series-nx-os-interfaces-configuration-guide-release-105x/m_configuring_vpcs_9x.html
 */
export const NxosVpcPeerKeepalive: IRule = {
  id: 'NXOS-L2-003',
  selector: 'vpc domain',
  vendor: 'cisco-nxos',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'A vPC domain must have a peer-keepalive link (NX-OS)',
    remediation:
      'Configure "peer-keepalive destination <peer-ip> source <local-ip> vrf <vrf>" under "vpc domain <id>", preferably in a VRF of its own.',
    tags: tags('vpc', 'peer-keepalive', 'high-availability'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const id = 'NXOS-L2-003';
    if (!/^vpc\s+domain\s+\d+/i.test(node.id.trim())) return [];
    const keepalive = childrenMatching(node, /^peer-keepalive\s+destination\s+\S+/i)[0];
    if (keepalive) return passAt(id, keepalive, 'This vPC domain has a peer-keepalive destination.', context);
    return failAt(
      id,
      node,
      'warning',
      'This vPC domain has no peer-keepalive destination: the vPC peer-link cannot come up without the peer-keepalive link.', context
    );
  },
};

/**
 * NXOS-DATA-001: IP source routing must be disabled
 *
 * "IP source routing, which is enabled by default in all Cisco NX-OS releases,
 * is disabled through the no ip source-route global configuration command." The
 * last `ip source-route` or `no ip source-route` line wins; with neither line
 * source routing is on, judged on a whole configuration.
 *
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/config/b_n9k_config_commands_1063/m_i_cmds.html
 */
export const NxosSourceRoute: IRule = {
  id: 'NXOS-DATA-001',
  scope: 'config',
  vendor: 'cisco-nxos',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'IP source routing must be disabled (NX-OS)',
    remediation: 'Configure "no ip source-route" (IP source routing is enabled by default on NX-OS).',
    security: { cwe: ['CWE-284'] },
    tags: tags('source-routing', 'hardening'),
  },
  check: judgedOnce((index, anchor, context: Context) => {
    const id = 'NXOS-DATA-001';
    const line = topMatching(index, /^(?:no\s+)?ip\s+source-route\s*$/i).pop();
    if (line) {
      return [
        NO_FORM.test(line.text)
          ? passAt(id, line.node, 'IP source routing is disabled ("no ip source-route").', context)
          : failAt(id, line.node, 'warning', 'IP source routing is enabled: configure "no ip source-route".', context),
      ];
    }
    if (index.whole) {
      return [failAt(id, anchor, 'warning', 'No "no ip source-route" is configured: IP source routing is enabled by default.', context, true)];
    }
    return [passAt(id, anchor, 'Not a whole configuration: IP source routing is not judged.', context)];
  }),
};

/**
 * NXOS-DATA-002: Layer 3 interfaces must not send ICMP redirects
 *
 * "By default, Cisco NX-OS sends a redirect message", and `show running-config`
 * prints `no ip redirects` but not the default. Judged on enabled Layer 3
 * interfaces (a child `ip address`) other than loopback and mgmt0, and other
 * than those with `ip local-proxy-arp`, where redirects are disabled
 * (NXOS-DATA-003 reports that line). The last `ip redirects` or `no ip
 * redirects` line wins.
 *
 * Source: https://www.cisco.com/c/en/us/about/security-center/securing-nx-os.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/unicast-routing-configuration/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide/m-n9k-configuring-ipv4-93x.html
 */
export const NxosIcmpRedirects: IRule = {
  id: 'NXOS-DATA-002',
  selector: 'interface',
  vendor: 'cisco-nxos',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Layer 3 interfaces must not send ICMP redirects (NX-OS)',
    remediation: 'Configure "no ip redirects" on every Layer 3 interface (NX-OS sends ICMP redirects by default).',
    security: { cwe: ['CWE-284'] },
    tags: tags('icmp', 'redirects', 'hardening'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const id = 'NXOS-DATA-002';
    if (
      !isNxosInterfaceEnabled(node) ||
      !isLayer3(node) ||
      /^(?:loopback|mgmt)/i.test(interfaceName(node)) ||
      childrenMatching(node, LOCAL_PROXY_ARP).some((c) => !NO_FORM.test(c.id.trim()))
    ) {
      return passAt(
        id,
        node,
        'This is not an enabled Layer 3 interface (loopback, management and local-proxy-ARP interfaces excluded): ICMP redirects are not judged.', context
      );
    }
    const setting = childrenMatching(node, /^(?:no\s+)?ip\s+redirects\s*$/i).pop();
    if (setting && NO_FORM.test(setting.id.trim())) return passAt(id, setting, 'ICMP redirects are disabled on this interface.', context);
    return failAt(id, setting ?? node, 'warning', 'This Layer 3 interface sends ICMP redirects: configure "no ip redirects".', context);
  },
};

/**
 * NXOS-DATA-003: Proxy ARP must not be enabled on interfaces
 *
 * Proxy ARP is disabled by default; `ip proxy-arp` and `ip local-proxy-arp` on
 * an interface enable it. Judged on enabled interfaces, one finding per
 * command at its line; the last of `ip proxy-arp` and `no ip proxy-arp` (and of
 * the local form) wins.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/unicast-routing-configuration/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide/m-n9k-configuring-ipv4-93x.html
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/config/b_n9k_config_commands_1063/m_i_cmds.html
 */
export const NxosProxyArp: IRule = {
  id: 'NXOS-DATA-003',
  selector: 'interface',
  vendor: 'cisco-nxos',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Proxy ARP must not be enabled on interfaces (NX-OS)',
    remediation: 'Remove "ip proxy-arp" and "ip local-proxy-arp" from the interface; proxy ARP is disabled by default on NX-OS.',
    security: { cwe: ['CWE-290'] },
    tags: tags('proxy-arp', 'arp', 'hardening'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const id = 'NXOS-DATA-003';
    if (!isNxosInterfaceEnabled(node)) return passAt(id, node, 'This interface is not enabled: proxy ARP is not judged.', context);
    const enabled = [/^(?:no\s+)?ip\s+proxy-arp\s*$/i, LOCAL_PROXY_ARP]
      .map((pattern) => childrenMatching(node, pattern).pop())
      .filter((c): c is ConfigNode => c !== undefined && !NO_FORM.test(c.id.trim()))
      .sort((a, b) => node.children.indexOf(a) - node.children.indexOf(b));
    if (enabled.length === 0) return passAt(id, node, 'Proxy ARP is not enabled on this interface.', context);
    return enabled.map((c) =>
      failAt(id, c, 'warning', `"${c.id.trim()}" enables proxy ARP on this interface: remove it (proxy ARP is disabled by default).`, context)
    );
  },
};

// ============================================================================
// Routing protocol authentication (OSPF, EIGRP, HSRP)
// ============================================================================

/** An OSPF area id as a dotted quad: an integer 0..4294967295 or a dotted quad (itself); `undefined` for anything else. */
const ospfArea = (text: string): string | undefined => {
  if (/^\d{1,10}$/.test(text)) {
    const n = Number(text);
    return n > 0xffffffff ? undefined : [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
  }
  const quad = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  return quad && quad.slice(1).every((octet) => Number(octet) <= 255) ? text : undefined;
};

const ROUTER_BLOCK = /^router\s+(ospf|eigrp)\s+(\S+)\s*$/i;
const ROUTER_OSPF = /^router\s+ospf\s+\S+\s*$/i;
const VRF_SECTION = /^vrf\s+(\S+)\s*$/i;

/**
 * The top-level `router <kind> <tag>` section (`router ospfv3` never matches); with `vrf`,
 * its child section `vrf <vrf>` instead. Tags and VRF names are case-sensitive.
 */
const routerBlock = (top: readonly ConfigNode[], kind: 'ospf' | 'eigrp', tag: string, vrf: string | undefined): ConfigNode | undefined => {
  const block = top.find((n) => {
    const m = ROUTER_BLOCK.exec(n.id.trim());
    return m?.[1]?.toLowerCase() === kind && m[2] === tag;
  });
  if (!block || vrf === undefined) return block;
  return block.children.find((c) => VRF_SECTION.exec(c.id.trim())?.[1] === vrf);
};

/** The VRF of an interface: its last `vrf member <vrf>` child. */
const interfaceVrf = (node: ConfigNode): string | undefined =>
  node.children.map((c) => /^vrf\s+member\s+(\S+)/i.exec(c.id.trim())?.[1]).filter((v): v is string => v !== undefined).pop();

/** The children of `node` that match `pattern`, with the match (the pattern's first group must take part). */
const matchingChildren = (node: ConfigNode, pattern: RegExp): Array<{ line: ConfigNode; m: RegExpExecArray }> =>
  node.children.flatMap((line) => {
    const m = pattern.exec(line.id.trim());
    return m ? [{ line, m }] : [];
  });

/**
 * Where the settings of routing process `kind` <tag> for an interface in `vrf` live: the router block
 * (`router`) and the section the interface uses (`scope`: the router block, or its `vrf` section), with
 * the words naming it in messages. A text that lacks the router block is a fragment unless it is a
 * whole configuration: what a router block would say is then unknown, not absent.
 */
const processScope = (context: Context | undefined, kind: 'ospf' | 'eigrp', tag: string, vrf: string | undefined) => {
  const top = documentOf(context)?.topLevel() ?? [];
  const router = routerBlock(top, kind, tag, undefined);
  return {
    router,
    scope: vrf === undefined ? router : routerBlock(top, kind, tag, vrf),
    where: vrf === undefined ? `"router ${kind} ${tag}"` : `"vrf ${vrf}" of "router ${kind} ${tag}"`,
    fragment: router === undefined && !nxosIndexOf(context)?.whole,
  };
};

const NOT_JUDGED_DOWN = (what: string): string => `This interface is not enabled, or is a loopback: its ${what} is not judged.`;

// ---------------------------------------------------------------------------
// OSPF
// ---------------------------------------------------------------------------

const OSPF_MEMBERSHIP = /^ip\s+router\s+ospf\s+(\S+)\s+area\s+(\S+)/i;
const OSPF_IF_AUTH = /^(no\s+)?ip\s+ospf\s+authentication(?:\s+(\S+).*)?$/i;
const OSPF_IF_PASSIVE = /^(no\s+|default\s+)?ip\s+ospf\s+passive-interface\s*$/i;
const PASSIVE_DEFAULT = /^(?:no\s+)?passive-interface\s+default\s*$/i;
const AREA_AUTH = /^(no\s+)?area\s+(\S+)\s+authentication(?:\s+(\S+))?\s*$/i;

interface OspfInterfaceAuth {
  state: 'none' | 'clear' | 'strong' | 'null';
  /** The line that decides the state. */
  line: ConfigNode | undefined;
}

/**
 * The OSPF authentication an interface sets for itself, from its `ip ospf authentication [message-digest |
 * key-chain <name> | null]` lines, in order: the last mode line wins (`no` clears it), a key chain
 * makes the mode message-digest (a bare line next to it is not clear text), `null` switches
 * authentication off and a key chain after it switches it on again. `ip ospf authentication-key` and
 * `ip ospf message-digest-key` are keys, not settings of the mode.
 */
const ospfInterfaceAuth = (node: ConfigNode): OspfInterfaceAuth => {
  let mode: 'clear' | 'md' | 'null' | undefined;
  let modeLine: ConfigNode | undefined;
  let chain: ConfigNode | undefined;
  for (const { line, m } of matchingChildren(node, OSPF_IF_AUTH)) {
    const negated = m[1] !== undefined;
    const word = m[2]?.toLowerCase();
    if (word === 'key-chain') {
      chain = negated ? undefined : line;
      if (!negated && mode === 'null') [mode, modeLine] = [undefined, undefined];
    } else if (negated) {
      [mode, modeLine] = [undefined, undefined];
    } else {
      mode = word === undefined ? 'clear' : word === 'null' ? 'null' : 'md';
      modeLine = line;
      if (mode === 'null') chain = undefined;
    }
  }
  if (chain) return { state: 'strong', line: chain };
  if (mode === 'md') return { state: 'strong', line: modeLine };
  return mode === undefined ? { state: 'none', line: undefined } : { state: mode, line: modeLine };
};

interface AreaAuth {
  /** The area id as written. */
  area: string;
  line: ConfigNode;
  on: boolean;
  /** `area <id> authentication` without `message-digest`: clear text. */
  bare: boolean;
}

/** The `area <id> authentication` setting of each area in a router or VRF section, the last line of an area winning. */
const areaAuthOf = (section: ConfigNode): Map<string, AreaAuth> => {
  const out = new Map<string, AreaAuth>();
  for (const { line, m } of matchingChildren(section, AREA_AUTH)) {
    const area = m[2] ?? '';
    const on = m[1] === undefined;
    out.set(ospfArea(area) ?? area, { area, line, on, bare: on && m[3] === undefined });
  }
  return out;
};

/**
 * Whether the interface is passive for OSPF: its last `ip ospf passive-interface` / `no ip ospf passive-interface`
 * line decides (`default ...` removes the line), else the last `[no] passive-interface default` of the VRF
 * section, else of the router block ("overridden by the VRF or interface command mode configuration").
 */
const isOspfPassive = (node: ConfigNode, scope: ConfigNode | undefined, router: ConfigNode | undefined): boolean => {
  let state: boolean | undefined;
  for (const { m } of matchingChildren(node, OSPF_IF_PASSIVE)) {
    const prefix = m[1]?.trim().toLowerCase();
    state = prefix === undefined ? true : prefix === 'no' ? false : undefined;
  }
  if (state !== undefined) return state;
  for (const section of [scope, router]) {
    const last = section ? childrenMatching(section, PASSIVE_DEFAULT).pop() : undefined;
    if (last) return !NO_FORM.test(last.id.trim());
  }
  return false;
};

/**
 * NXOS-OSPF-001: OSPF interfaces must authenticate their adjacencies
 *
 * An enabled, non-loopback interface with `ip router ospf <tag> area <area>` is
 * judged once per instance. It is authenticated by its own `ip ospf
 * authentication` setting (an interface setting overrides the area's, and
 * `null` switches it off), else by `area <area> authentication` under `router
 * ospf <tag>` (or its `vrf` section for an interface in a VRF), area ids
 * compared as numbers (`0` is `0.0.0.0`). A passive interface forms no
 * adjacency and is not judged. Without the router block in the text, area
 * authentication is not judged unless the text is a whole configuration.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/unicast-routing-configuration/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide/m_configuring_ospfv2.html
 */
export const NxosOspfAuthentication: IRule = {
  id: 'NXOS-OSPF-001',
  selector: 'interface',
  vendor: 'cisco-nxos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'OSPF interfaces must authenticate their adjacencies (NX-OS)',
    remediation:
      'Authenticate OSPF with "area <area-id> authentication message-digest" under "router ospf <tag>" and "ip ospf message-digest-key <id> md5 <key>" on each interface, or with "ip ospf authentication message-digest" (or "ip ospf authentication key-chain <name>") on the interface.',
    security: { cwe: ['CWE-306'] },
    tags: tags('ospf', 'authentication', 'routing'),
  },
  check: (node: ConfigNode, context?: Context): RuleCheckResult => {
    const id = 'NXOS-OSPF-001';
    if (!isNxosInterfaceEnabled(node) || isLoopbackInterface(node.id)) return passAt(id, node, NOT_JUDGED_DOWN('OSPF authentication'), context);
    const instances = matchingChildren(node, OSPF_MEMBERSHIP);
    if (instances.length === 0) {
      return passAt(id, node, 'This interface is not in an OSPFv2 instance ("ip router ospf <tag> area <area>"): OSPF authentication is not judged.', context);
    }
    const vrf = interfaceVrf(node);
    const own = ospfInterfaceAuth(node);
    return instances.map(({ m }): RuleResult => {
      const tag = m[1] ?? '';
      const areaText = m[2] ?? '';
      const { router, scope, where, fragment } = processScope(context, 'ospf', tag, vrf);
      if (isOspfPassive(node, scope, router)) {
        return passAt(id, node, `This interface is passive for OSPF instance ${tag}, so no adjacency forms: authentication is not judged.`, context);
      }
      if (own.state === 'null') {
        return failAt(
          id,
          node,
          'warning',
          `"ip ospf authentication null" switches OSPF authentication off on this interface (instance ${tag}, area ${areaText}), overriding any area authentication.`, context
        );
      }
      if (own.line) return passAt(id, own.line, 'This interface sets its own OSPF authentication mode (keys are not checked).', context);
      if (fragment) return passAt(id, node, `"router ospf ${tag}" is not in this text, so area authentication is not judged.`, context);
      const set = scope ? areaAuthOf(scope).get(ospfArea(areaText) ?? areaText) : undefined;
      if (set?.on) return passAt(id, set.line, `Area ${areaText} sets OSPF authentication for this interface under ${where} (keys are not checked).`, context);
      return failAt(
        id,
        node,
        'warning',
        `OSPF adjacencies of instance ${tag}, area ${areaText} on this interface are not authenticated: configure "ip ospf authentication message-digest" here or "area ${areaText} authentication message-digest" under ${where}.`, context
      );
    });
  },
};

/**
 * NXOS-OSPF-002: OSPF must not use clear-text authentication
 *
 * "Simple password authentication uses a simple clear-text password that is
 * sent as part of the OSPFv2 message". An interface whose effective setting is
 * a bare `ip ospf authentication` (no `message-digest` or `key-chain`) is
 * reported at that line; so is each `area <id> authentication` line without
 * `message-digest` under `router ospf <tag>` or its `vrf` sections. Messages
 * never repeat an `ip ospf authentication-key` value.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/unicast-routing-configuration/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide/m_configuring_ospfv2.html
 */
export const NxosOspfCleartext: IRule = {
  id: 'NXOS-OSPF-002',
  selectors: ['interface', 'router ospf'],
  vendor: 'cisco-nxos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'OSPF must not use clear-text authentication (NX-OS)',
    remediation:
      'Use message-digest or key-chain authentication ("area <area-id> authentication message-digest", "ip ospf authentication message-digest" or "ip ospf authentication key-chain <name>") and remove "ip ospf authentication-key".',
    security: { cwe: ['CWE-319'] },
    tags: tags('ospf', 'clear-text', 'authentication'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const id = 'NXOS-OSPF-002';
    const text = node.id.trim();
    if (/^interface\s+\S/i.test(text)) {
      const { state, line } = ospfInterfaceAuth(node);
      if (state === 'clear' && line) {
        return failAt(
          id,
          line,
          'warning',
          'This interface uses clear-text OSPF authentication ("ip ospf authentication" without "message-digest" or "key-chain"): use "ip ospf authentication message-digest" or "ip ospf authentication key-chain <name>".', context
        );
      }
      return passAt(id, node, 'This interface has no clear-text "ip ospf authentication" line.', context);
    }
    if (!ROUTER_OSPF.test(text)) return [];
    const clear = [node, ...node.children.filter((c) => VRF_SECTION.test(c.id.trim()))]
      .flatMap((section) => [...areaAuthOf(section).values()])
      .filter((a) => a.bare);
    if (clear.length === 0) return passAt(id, node, 'No area of this OSPF instance uses clear-text authentication.', context);
    return clear.map((a) =>
      failAt(id, a.line, 'warning', `Area ${a.area} uses clear-text OSPF authentication: configure "area ${a.area} authentication message-digest".`, context)
    );
  },
};

/**
 * NXOS-OSPF-003: OSPF must log adjacency changes
 *
 * `log-adjacency-changes [detail]` under `router ospf <tag>` "generates a
 * system message whenever a neighbor changes state"; it is not a default.
 * Judged for each top-level `router ospf <tag>` block (never `router
 * ospfv3`); the last of the line and its `no` form wins.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/unicast-routing-configuration/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide/m_configuring_ospfv2.html
 */
export const NxosOspfLogAdjacency: IRule = {
  id: 'NXOS-OSPF-003',
  selector: 'router ospf',
  at: 'top',
  vendor: 'cisco-nxos',
  category: 'Logging',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'OSPF must log adjacency changes (NX-OS)',
    remediation: 'Configure "log-adjacency-changes" under "router ospf <tag>".',
    tags: tags('ospf', 'logging', 'adjacency'),
  },
  check: (node: ConfigNode, context?: Context): RuleCheckResult => {
    const id = 'NXOS-OSPF-003';
    if (!ROUTER_OSPF.test(node.id.trim()) || !isTopLevel(node, context)) return [];
    const setting = childrenMatching(node, /^(?:no\s+)?log-adjacency-changes(?:\s|$)/i).pop();
    if (setting && !NO_FORM.test(setting.id.trim())) return passAt(id, setting, 'OSPF adjacency changes are logged.', context);
    return failAt(id, node, 'info', `OSPF adjacency changes are not logged: configure "log-adjacency-changes" under "${node.id.trim()}".`, context);
  },
};

// ---------------------------------------------------------------------------
// EIGRP
// ---------------------------------------------------------------------------

const EIGRP_MEMBERSHIP = /^ip\s+router\s+eigrp\s+(\S+)/i;
const EIGRP_IF_AUTH = /^(no\s+)?ip\s+authentication\s+mode\s+eigrp\s+(\S+)\s+md5\s*$/i;
const EIGRP_IF_PASSIVE = /^(no\s+)?ip\s+passive-interface\s+eigrp\s+(\S+)\s*$/i;
const EIGRP_MODE = /^(?:no\s+)?authentication\s+mode\s+md5\s*$/i;
const EIGRP_IPV4_AF = /^address-family\s+ipv4\s+unicast\s*$/i;

/** The last line of `node` matching `pattern` (tag in group 2) for `tag`, and whether it is not a `no` form. */
const lastForTag = (node: ConfigNode, pattern: RegExp, tag: string): { line: ConfigNode; on: boolean } | undefined => {
  const last = matchingChildren(node, pattern).filter(({ m }) => m[2] === tag).pop();
  return last && { line: last.line, on: last.m[1] === undefined };
};

/**
 * NXOS-EIGRP-001: EIGRP interfaces must authenticate their neighbours
 *
 * An enabled, non-loopback interface with `ip router eigrp <tag>` is judged
 * once per instance (IPv6 EIGRP is not). It is authenticated by `ip
 * authentication mode eigrp <tag> md5` on the interface (the last line of
 * that tag wins; "interface EIGRP authentication configuration overrides the
 * EIGRP process-level authentication"), else by `authentication mode md5`
 * under `router eigrp <tag>` (its `vrf` section for an interface in a VRF),
 * in the `address-family ipv4 unicast` section when that has a line, else in
 * the section itself. A passive interface forms no neighbour and is not
 * judged. Without the router block in the text, process authentication is not
 * judged unless the text is a whole configuration.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/unicast-routing-configuration/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide/m-n9k-configuring-eigrp-93x.html
 */
export const NxosEigrpAuthentication: IRule = {
  id: 'NXOS-EIGRP-001',
  selector: 'interface',
  vendor: 'cisco-nxos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'EIGRP interfaces must authenticate their neighbours (NX-OS)',
    remediation:
      'Configure EIGRP MD5 authentication: "authentication mode md5" and "authentication key-chain <name>" under "router eigrp <tag>" (or its address family or VRF), or "ip authentication mode eigrp <tag> md5" and "ip authentication key-chain eigrp <tag> <name>" on the interface.',
    security: { cwe: ['CWE-306'] },
    tags: tags('eigrp', 'authentication', 'routing'),
  },
  check: (node: ConfigNode, context?: Context): RuleCheckResult => {
    const id = 'NXOS-EIGRP-001';
    if (!isNxosInterfaceEnabled(node) || isLoopbackInterface(node.id)) return passAt(id, node, NOT_JUDGED_DOWN('EIGRP authentication'), context);
    const instances = matchingChildren(node, EIGRP_MEMBERSHIP);
    if (instances.length === 0) {
      return passAt(id, node, 'This interface is not in an EIGRP instance ("ip router eigrp <tag>"): EIGRP authentication is not judged.', context);
    }
    const vrf = interfaceVrf(node);
    return instances.map(({ m }): RuleResult => {
      const tag = m[1] ?? '';
      if (lastForTag(node, EIGRP_IF_PASSIVE, tag)?.on) {
        return passAt(id, node, `This interface is passive for EIGRP instance ${tag}, so no neighbour forms: authentication is not judged.`, context);
      }
      const own = lastForTag(node, EIGRP_IF_AUTH, tag);
      if (own?.on) return passAt(id, own.line, `This interface sets MD5 authentication mode for EIGRP instance ${tag} ("ip authentication mode eigrp ${tag} md5"; the key chain is not checked).`, context);
      const { scope, where, fragment } = processScope(context, 'eigrp', tag, vrf);
      if (fragment) return passAt(id, node, `"router eigrp ${tag}" is not in this text, so process authentication is not judged.`, context);
      // the address family decides when it has a line, else the section itself
      const af = scope?.children.find((c) => EIGRP_IPV4_AF.test(c.id.trim()));
      for (const [section, place] of [
        [af, `${where} address-family ipv4 unicast`],
        [scope, where],
      ] as const) {
        const setting = section ? childrenMatching(section, EIGRP_MODE).pop() : undefined;
        if (!setting) continue;
        if (NO_FORM.test(setting.id.trim())) break;
        return passAt(id, setting, `EIGRP instance ${tag} sets MD5 authentication mode ("authentication mode md5") for this interface, under ${place} (the key chain is not checked).`, context);
      }
      return failAt(
        id,
        node,
        'warning',
        `EIGRP neighbours of instance ${tag} on this interface are not authenticated: configure "authentication mode md5" under ${where}, or "ip authentication mode eigrp ${tag} md5" here.`, context
      );
    });
  },
};

// ---------------------------------------------------------------------------
// HSRP
// ---------------------------------------------------------------------------

const HSRP_GROUP = /^hsrp\s+\d+(?:\s|$)/i;
const FHRP_GROUP = /^(?:hsrp\s+\d|vrrp\s|vrrpv3\s)/i;
const HSRP_AUTH = /^authentication\s+(text|md5)(?:\s|$)/i;
const HSRP_NO_AUTH = /^no\s+authentication(?:\s|$)/i;

/**
 * NXOS-FHRP-001: HSRP groups must use MD5 authentication
 *
 * "If you have not configured authentication", the group uses the clear-text
 * string "cisco" (RFC 2281). A group is a `hsrp <number> [ipv4 | ipv6]` line
 * (`hsrp version 2` is not one). Its authentication is the last `authentication
 * {text | md5} ...` line of the group (`no authentication ...` clears it): `md5`
 * passes, `text` is reported at that line, none at the group line. In text
 * with the indentation lost, the lines up to the next group are the group's.
 * One finding per group; no key is repeated.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/unicast-routing-configuration/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide/m_configuring_hsrp.html
 */
export const NxosHsrpMd5: IRule = {
  id: 'NXOS-FHRP-001',
  selector: 'interface',
  vendor: 'cisco-nxos',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'HSRP groups must use MD5 authentication (NX-OS)',
    remediation:
      'Configure "authentication md5 key-chain <name>" (or "authentication md5 key-string <key>") in each "hsrp <group>", with the same key on every group member. MD5 authentication needs HSRP version 2 ("hsrp version 2" on the interface); changing the version reinitializes the groups, so plan the change.',
    security: { cwe: ['CWE-306'] },
    tags: tags('hsrp', 'authentication', 'first-hop-redundancy'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const id = 'NXOS-FHRP-001';
    if (!isNxosInterfaceEnabled(node)) return passAt(id, node, 'This interface is not enabled: its HSRP groups are not judged.', context);
    const groups = node.children.filter((c) => HSRP_GROUP.test(c.id.trim()));
    if (groups.length === 0) return passAt(id, node, 'This interface has no HSRP group.', context);
    return groups.map((group): RuleResult => {
      const from = node.children.indexOf(group) + 1;
      // in text without indentation the group's lines run to the next group of any first-hop protocol
      const stop = node.children.findIndex((c, j) => j >= from && FHRP_GROUP.test(c.id.trim()));
      const to = stop < 0 ? node.children.length : stop;
      let setting: { kind: string; line: ConfigNode } | undefined;
      for (const line of [...group.children, ...node.children.slice(from, to)]) {
        const text = line.id.trim();
        const m = HSRP_AUTH.exec(text);
        if (m?.[1]) setting = { kind: m[1].toLowerCase(), line };
        else if (HSRP_NO_AUTH.test(text)) setting = undefined;
      }
      const name = group.id.trim();
      if (setting?.kind === 'md5') return passAt(id, setting.line, `HSRP "${name}" has MD5 authentication configured (the key is not checked).`, context);
      if (setting) return failAt(id, setting.line, 'warning', `HSRP "${name}" uses clear-text authentication: configure "authentication md5 key-chain <name>".`, context);
      return failAt(
        id,
        group,
        'warning',
        `HSRP "${name}" has no authentication, so it uses the default clear-text string "cisco": configure "authentication md5 key-chain <name>".`, context
      );
    });
  },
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
  NxosSnmpUserPriv,
  NxosSnmpEnforcePriv,
  NxosSnmpCommunityAcl,
  NxosCopp,
  NxosBpduGuard,
  NxosStormControl,
  NxosVpcPeerKeepalive,
  NxosSourceRoute,
  NxosIcmpRedirects,
  NxosProxyArp,
  NxosOspfAuthentication,
  NxosOspfCleartext,
  NxosOspfLogAdjacency,
  NxosEigrpAuthentication,
  NxosHsrpMd5,
];
