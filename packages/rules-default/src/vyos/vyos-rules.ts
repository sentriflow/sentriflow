// packages/rules-default/src/vyos/vyos-rules.ts
// VyOS/EdgeOS specific rules

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context } from '@sentriflow/core';
import { equalsIgnoreCase, startsWithIgnoreCase, locOf } from '@sentriflow/core';
import {
  hasChildCommand,
  findStanza,
  findStanzas,
  findStanzasByPrefix,
  isDisabled,
  isPhysicalVyosPort,
  isLoopback,
  getEthernetInterfaces,
  getFirewallRules,
  hasSyslogConfig,
  getLoginConfig,
  getUserConfigs,
  getSshConfig,
  hasSshService,
} from '@sentriflow/core/helpers/vyos';
import { isPlaceholderSecret, maskedOwnLine, maskSecretLine, walkStatements } from '../common/secret-storage';
import { isTopLevel } from '../common/top-level';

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

/**
 * A failed result for a setting that is absent: anchored on `anchor` (the
 * block that should hold it) and marked absent, so a SARIF fingerprint does
 * not hash the anchor line's unrelated text.
 */
const absentResult = (
  ruleId: string,
  anchor: ConfigNode,
  message: string,
  level: RuleResult['level']
): RuleResult => ({ ...offenderResult(ruleId, anchor, message, level), absent: true });

/** `text` without one pair of surrounding matching quotes, trimmed: `'x'` is `x`, `""` is empty. */
const unquote = (text: string): string => text.replace(/^(["'])(.*)\1$/, '$2').trim();

/**
 * The first child of `stanza` that starts with the one-word `keyword` and has
 * a value that is not empty once unquoted. VyOS exports empty values such as
 * `plaintext-password ""`; they hold nothing.
 */
const valueChild = (stanza: ConfigNode, keyword: string): ConfigNode | undefined =>
  stanza.children.find(
    (child) => startsWithIgnoreCase(child.id, keyword) && unquote(child.params.slice(1).join(' ')) !== ''
  );

/** Whether `stanza` has a `keyword` child with a non-empty value (see `valueChild`). */
const hasValue = (stanza: ConfigNode, keyword: string): boolean => valueChild(stanza, keyword) !== undefined;

const hasNamedValue = (stanza: ConfigNode, keyword: string): boolean =>
  stanza.children.some(child => child.params[0]?.toLowerCase() === keyword && unquote(child.params.slice(1).join(' ')) !== '');

// Every rule below except VYOS-SEC-001 judges a whole top-level stanza
// (`system`, `service`, `interfaces`, `firewall`, `nat`, `vpn`, `protocols`,
// `high-availability`). The engine also runs it on nested nodes of the same
// name, which hold none of that stanza's settings: an EdgeOS dynamic DNS
// `service dns dynamic interface <if> service <name>`, a zone's `from <zone>
// firewall name <ruleset>`, VyOS 1.4 `service config-sync section <name>`.
// For those a rule returns no result: `if (!isTopLevel(node, context)) return [];`.

/**
 * Whether a routing protocol rule judges this `protocols` node: the top-level
 * stanza, or a VRF's (`vrf name <name> protocols`), which holds that VRF's own
 * routing protocol instances. Other nested `protocols` nodes, such as
 * `service config-sync section protocols`, only name a section.
 */
const isProtocolsStanza = (node: ConfigNode, context: Context): boolean =>
  isTopLevel(node, context) ||
  (context.getAst?.() ?? []).some(
    (top) =>
      equalsIgnoreCase(top.id.trim(), 'vrf') &&
      top.children.some((vrf) => startsWithIgnoreCase(vrf.id, 'name ') && vrf.children.includes(node))
  );

// ============================================================================
// System Security Rules
// ============================================================================

/**
 * VYOS-SYS-001: System must have a hostname configured
 */
export const VyosHostnameRequired: IRule = {
  id: 'VYOS-SYS-001',
  selector: 'system',
  vendor: 'vyos',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "host-name" under system stanza.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    const hasHostname = hasChildCommand(node, 'host-name');
    if (!hasHostname) {
      return absentResult('VYOS-SYS-001', node, 'System missing host-name configuration.', 'warning');
    }

    return {
      passed: true,
      message: 'Hostname is configured.',
      ruleId: 'VYOS-SYS-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * VYOS-SYS-002: System must have NTP configured
 */
export const VyosNtpRequired: IRule = {
  id: 'VYOS-SYS-002',
  selector: 'system',
  selectors: ['service'],
  vendor: 'vyos',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure NTP servers under "service ntp server <address>" (VyOS 1.4+) or "system ntp server <address>" (1.3 and earlier).',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    const roots = context.getAst?.() ?? [];
    const system = equalsIgnoreCase(node.id, 'system') ? node : roots.find(n => equalsIgnoreCase(n.id, 'system'));
    const service = roots.find(n => equalsIgnoreCase(n.id, 'service'));
    const serviceNtp = service && findStanza(service, 'ntp');
    // With both roots the system invocation owns the result. A service-only
    // fragment supplies enough evidence only when it actually includes NTP.
    if (node !== system && (system || node !== service || !serviceNtp)) return [];
    const ntp = (system && findStanza(system, 'ntp')) ?? serviceNtp;
    if (!ntp) {
      return absentResult('VYOS-SYS-002', node, 'System missing NTP configuration.', 'warning');
    }
    if (!hasChildCommand(ntp, 'server')) {
      return offenderResult('VYOS-SYS-002', ntp, 'NTP configured but no servers defined.', 'warning');
    }

    return {
      passed: true,
      message: 'NTP is properly configured.',
      ruleId: 'VYOS-SYS-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * VYOS-SYS-003: Syslog must be configured
 */
export const VyosSyslogRequired: IRule = {
  id: 'VYOS-SYS-003',
  selector: 'system',
  vendor: 'vyos',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "syslog" under system stanza with remote host or local file.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    if (!hasSyslogConfig(node)) {
      return absentResult('VYOS-SYS-003', node, 'System missing syslog configuration.', 'warning');
    }

    return {
      passed: true,
      message: 'Syslog is configured.',
      ruleId: 'VYOS-SYS-003',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * VYOS-SYS-004: Users must have authentication configured
 */
export const VyosUserAuthRequired: IRule = {
  id: 'VYOS-SYS-004',
  selector: 'system',
  vendor: 'vyos',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure authentication (encrypted-password or public-keys) for all users.',
    security: {
      cwe: ['CWE-306'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    const login = getLoginConfig(node);
    if (!login) {
      return {
        passed: true,
        message: 'No login configuration found.',
        ruleId: 'VYOS-SYS-004',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const users = getUserConfigs(login);
    if (users.length === 0) {
      return {
        passed: true,
        message: 'No users configured.',
        ruleId: 'VYOS-SYS-004',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];

    for (const user of users) {
      // Check for authentication stanza
      const auth = findStanza(user, 'authentication');
      if (!auth) {
        const username = user.id.split(/\s+/)[1] || user.id;
        findings.push(offenderResult('VYOS-SYS-004', user, `User "${username}" has no authentication configured.`, 'error'));
        continue;
      }

      // A non-empty encrypted-password or public-keys. An empty
      // `encrypted-password ""` is no password.
      const hasPassword = hasValue(auth, 'encrypted-password');
      const hasPublicKeys = hasChildCommand(auth, 'public-keys');

      if (!hasPassword && !hasPublicKeys) {
        const username = user.id.split(/\s+/)[1] || user.id;
        // A plaintext-password is replaced by encrypted-password on commit, so
        // the user has a password that the saved configuration does not hold.
        const message = hasValue(auth, 'plaintext-password')
          ? `User "${username}" has only a plaintext-password, which VyOS replaces with encrypted-password on commit; store the hashed encrypted-password (or SSH public-keys) in the configuration.`
          : `User "${username}" has no password or SSH keys configured.`;
        findings.push(offenderResult('VYOS-SYS-004', user, message, 'error'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All users have authentication configured.',
      ruleId: 'VYOS-SYS-004',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * VYOS-SEC-001: Plaintext passwords should not appear in configuration.
 * In VyOS, plaintext-password is only used during configuration entry.
 * Saved configs should only contain encrypted-password with hashes.
 */
export const VyosNoPlaintextPassword: IRule = {
  id: 'VYOS-SEC-001',
  selector: 'authentication',
  vendor: 'vyos',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Use "encrypted-password" with a pre-hashed password, or let VyOS hash it during configuration.',
    security: {
      cwe: ['CWE-256'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    // Check if plaintext-password appears in the config
    // This shouldn't happen in a properly saved config
    // VyOS exports an empty `plaintext-password ""` next to `encrypted-password`;
    // only a non-empty value is a cleartext secret.
    const plaintext = valueChild(node, 'plaintext-password');

    if (plaintext) {
      // Anchored on the password line, so its nodeId is masked.
      return {
        ...offenderResult(
          'VYOS-SEC-001',
          plaintext,
          'Plaintext password found in configuration. VyOS should store hashed passwords only.',
          'error'
        ),
        nodeId: maskSecretLine(plaintext, context),
      };
    }

    return {
      passed: true,
      message: 'No plaintext passwords in configuration.',
      ruleId: 'VYOS-SEC-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// A provider client needs a reusable credential. A local account hash is
// not a substitute. Match only complete provider paths, in either export form.
const providerPasswords = (
  root: ConfigNode, context: Context, ruleId: string, provider: string, paths: readonly string[][]
): RuleResult[] => {
  if (!isTopLevel(root, context)) return [];
  const failures: RuleResult[] = [];
  let checked = false;
  walkStatements([root], (node, ancestors) => {
    if (node.params[0]?.toLowerCase() !== 'password') return;
    const path = ancestors.flatMap((parent) => parent.params);
    if (!paths.some((pattern) => pattern.length === path.length &&
      pattern.every((part, i) => part === '*' || part === path[i]?.toLowerCase()))) return;
    checked = true;
    const value = unquote(node.params.slice(1).join(' '));
    if (!value || isPlaceholderSecret(value)) return;
    failures.push({
      ...offenderResult(ruleId, node, `${provider} password is visible in the configuration.`, 'warning'),
      nodeId: maskedOwnLine(node, 1, context),
    });
  });
  if (!checked || failures.length) return failures;
  return [{
    passed: true, ruleId, level: 'info', nodeId: root.id, loc: root.loc,
    message: `No visible ${provider} password in the checked settings.`,
  }];
};

export const VyosPppoePassword: IRule = {
  id: 'VYOS-SEC-002',
  selector: 'interfaces',
  vendor: 'vyos',
  category: 'Authentication',
  metadata: {
    level: 'warning', obu: 'Security', owner: 'SecOps',
    remediation: 'Restrict access to configuration backups. Remove the PPPoE password from shared copies and rotate it with the provider if exposed.',
    security: { cwe: ['CWE-256'] },
  },
  check: (node, context) => providerPasswords(node, context, 'VYOS-SEC-002', 'PPPoE', [
    ['interfaces', 'pppoe', '*', 'authentication'],
    ['interfaces', 'ethernet', '*', 'pppoe', '*'],
    ['interfaces', 'ethernet', '*', 'vif', '*', 'pppoe', '*'],
  ]),
};

export const VyosDynamicDnsPassword: IRule = {
  id: 'VYOS-SEC-003',
  selector: 'service',
  vendor: 'vyos',
  category: 'Authentication',
  metadata: {
    level: 'warning', obu: 'Security', owner: 'SecOps',
    remediation: 'Redact the dynamic DNS credential from shared copies. Rotate exposed credentials and restrict provider tokens to the records they update.',
    security: { cwe: ['CWE-256'] },
  },
  check: (node, context) => providerPasswords(node, context, 'VYOS-SEC-003', 'Dynamic DNS', [
    ['service', 'dns', 'dynamic', 'name', '*'],
    ['service', 'dns', 'dynamic', 'interface', '*', 'service', '*'],
  ]),
};

/**
 * VYOS-SYS-005: Name servers should be configured
 */
export const VyosNameServersRequired: IRule = {
  id: 'VYOS-SYS-005',
  selector: 'system',
  vendor: 'vyos',
  category: 'IP-Addressing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "name-server" under system stanza.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    const hasNameServer = hasChildCommand(node, 'name-server');
    if (!hasNameServer) {
      return absentResult('VYOS-SYS-005', node, 'System has no name servers configured.', 'info');
    }

    return {
      passed: true,
      message: 'Name servers are configured.',
      ruleId: 'VYOS-SYS-005',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Service Rules
// ============================================================================

/**
 * VYOS-SVC-001: SSH service must be enabled
 */
export const VyosSshRequired: IRule = {
  id: 'VYOS-SVC-001',
  selector: 'service',
  vendor: 'vyos',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure "service ssh" for remote management.',
    security: {
      cwe: ['CWE-319'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    if (!hasSshService(node)) {
      return absentResult('VYOS-SVC-001', node, 'SSH service is not configured.', 'warning');
    }

    return {
      passed: true,
      message: 'SSH service is configured.',
      ruleId: 'VYOS-SVC-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * VYOS-SVC-002: SSH should disable password authentication (prefer keys)
 */
export const VyosSshKeyAuth: IRule = {
  id: 'VYOS-SVC-002',
  selector: 'service',
  vendor: 'vyos',
  category: 'Session-Management',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Consider disabling password authentication: "set service ssh disable-password-authentication".',
    security: {
      cwe: ['CWE-309'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    const ssh = getSshConfig(node);
    if (!ssh) {
      return {
        passed: true,
        message: 'SSH service not configured.',
        ruleId: 'VYOS-SVC-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const disablePassword = hasChildCommand(ssh, 'disable-password-authentication');
    if (!disablePassword) {
      return offenderResult('VYOS-SVC-002', ssh, 'SSH password authentication is enabled. Consider using SSH keys only.', 'info');
    }

    return {
      passed: true,
      message: 'SSH password authentication is disabled.',
      ruleId: 'VYOS-SVC-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * VYOS-SVC-003: SSH should not use default port 22
 */
export const VyosSshNonDefaultPort: IRule = {
  id: 'VYOS-SVC-003',
  selector: 'service',
  vendor: 'vyos',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Consider using a non-standard SSH port: "set service ssh port <port>".',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    const ssh = getSshConfig(node);
    if (!ssh) {
      return {
        passed: true,
        message: 'SSH service not configured.',
        ruleId: 'VYOS-SVC-003',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // The VyOS SSH port is multi-valued. Any explicit listener on 22 counts.
    const ports = ssh.children.filter(child => child.params[0]?.toLowerCase() === 'port');
    if (!ports.length) {
      return offenderResult('VYOS-SVC-003', ssh, 'SSH using default port 22. Consider using a non-standard port.', 'info');
    }
    const portCmd = ports.find(child => /^0*22$/.test(unquote(child.params[1] ?? '')));
    if (portCmd) {
      return offenderResult('VYOS-SVC-003', portCmd, 'SSH configured on standard port 22. Consider using a non-standard port.', 'info');
    }

    return {
      passed: true,
      message: 'SSH using non-default port.',
      ruleId: 'VYOS-SVC-003',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Interface Rules
// ============================================================================

/**
 * VYOS-IF-001: Physical interfaces should have descriptions
 */
export const VyosInterfaceDescription: IRule = {
  id: 'VYOS-IF-001',
  selector: 'interfaces',
  vendor: 'vyos',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "description" to each physical interface.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    const findings: RuleResult[] = [];
    const ethernetInterfaces = getEthernetInterfaces(node);

    for (const iface of ethernetInterfaces) {
      // Skip disabled interfaces
      if (isDisabled(iface)) {
        continue;
      }

      const hasDesc = hasChildCommand(iface, 'description');
      if (!hasDesc) {
        const ifaceName = iface.id.split(/\s+/).pop() || iface.id;
        findings.push(offenderResult('VYOS-IF-001', iface, `Interface "${ifaceName}" missing description.`, 'warning'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All physical interfaces have descriptions.',
      ruleId: 'VYOS-IF-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * Names (lower case) of the ports that another interface owns: bond and bridge
 * members ("member interface ethX", VyOS 1.4) and EdgeOS switch ports
 * ("switch switchN switch-port interface ethX"). A member carries no address of
 * its own. Membership is declared on the owner, so the whole `interfaces`
 * subtree is read. Set form nests "switch switch0" one level deeper than brace
 * form does, hence the walk instead of fixed paths.
 */
const memberPortNames = (interfaces: ConfigNode): Set<string> => {
  const names = new Set<string>();
  const visit = (parent: ConfigNode): void => {
    const owner = parent.id.toLowerCase();
    const holdsMembers = owner === 'member' || owner === 'switch-port';
    for (const child of parent.children) {
      if (holdsMembers) {
        const name = /^interface\s+(\S+)/i.exec(child.id)?.[1];
        if (name) names.add(name.toLowerCase());
      }
      visit(child);
    }
  };
  visit(interfaces);
  return names;
};

/**
 * VYOS-IF-002: Interfaces should have explicit addresses or DHCP
 */
export const VyosInterfaceAddress: IRule = {
  id: 'VYOS-IF-002',
  selector: 'interfaces',
  vendor: 'vyos',
  category: 'IP-Addressing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "address" (static IP or dhcp) for each active interface.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    const findings: RuleResult[] = [];
    const ethernetInterfaces = getEthernetInterfaces(node);

    const members = memberPortNames(node);

    for (const iface of ethernetInterfaces) {
      // Skip disabled interfaces
      if (isDisabled(iface)) {
        continue;
      }

      // Addressed on VLAN sub-interfaces (vif, vif-s), or a member of a bond,
      // bridge or switch, which carries no address of its own.
      const name = (iface.id.split(/\s+/).pop() ?? iface.id).toLowerCase();
      if (
        members.has(name) ||
        hasChildCommand(iface, 'bond-group') ||
        hasChildCommand(iface, 'bridge-group') ||
        iface.children.some((c) => /^vif(-s)?\s/i.test(c.id))
      ) {
        continue;
      }

      const hasAddress = hasChildCommand(iface, 'address');
      if (!hasAddress) {
        const ifaceName = iface.id.split(/\s+/).pop() || iface.id;
        findings.push(offenderResult('VYOS-IF-002', iface, `Interface "${ifaceName}" has no address configured.`, 'info'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All active interfaces have addresses configured.',
      ruleId: 'VYOS-IF-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Firewall Rules
// ============================================================================

/**
 * The custom rulesets of a `firewall` block: `name <x>` and `ipv6-name <x>`
 * (VyOS 1.3) and `ipv4`/`ipv6`/`bridge` > `name <x>` (VyOS 1.4 and later). The base
 * chains of 1.4 (`forward`, `input`, `output` > `filter`) are not rulesets
 * of this kind: their default action is accept when unset.
 */
type NamedChain = { ruleset: ConfigNode; layout: 'legacy' | 'ip' | 'bridge' };
const customRulesets = (firewall: ConfigNode): NamedChain[] => {
  const isRuleset = (n: ConfigNode, pattern: RegExp): boolean => pattern.test(n.id.trim());
  const found: NamedChain[] = [];
  for (const child of firewall.children) {
    if (isRuleset(child, /^(?:name|ipv6-name)\s+\S+$/i)) found.push({ ruleset: child, layout: 'legacy' });
    else if (isRuleset(child, /^(?:ipv[46]|bridge)$/i)) {
      for (const inner of child.children) if (isRuleset(inner, /^name\s+\S+$/i)) found.push({ ruleset: inner, layout: equalsIgnoreCase(child.id, 'bridge') ? 'bridge' : 'ip' });
    } else if (isRuleset(child, /^bridge\s+name$/i)) {
      // set-format input: the parser keeps `bridge name` as one section whose children are the rulesets
      for (const ruleset of child.children) found.push({ ruleset, layout: 'bridge' });
    }
  }
  return found;
};

/** The ruleset's last `default-action` line and its value without quotes, lower-cased (a later line overrides an earlier one). */
const lastDefaultAction = (ruleset: ConfigNode): { node: ConfigNode; action: string } | undefined => {
  let last: { node: ConfigNode; action: string } | undefined;
  for (const child of ruleset.children) {
    const m = /^default-action\s+['"]?([^'"\s]+)['"]?$/i.exec(child.id.trim());
    if (m?.[1]) last = { node: child, action: m[1].toLowerCase() };
  }
  return last;
};

/**
 * VYOS-FW-001: Firewall rulesets should not default to accept
 *
 * `default-action accept` in a custom ruleset lets every packet that matches
 * no rule through. A ruleset without `default-action` is not reported: a
 * custom rule set drops then. Sources: docs.vyos.io (1.4 and later,
 * firewall/ipv4, ipv6 and bridge pages): "If you do not configure the default
 * action, the firewall uses accept in a base rule set and drop in a custom rule
 * set"; VyOS 1.3: vyos/vyatta-cfg-firewall, branch equuleus,
 * templates/firewall/{name,ipv6-name}/node.tag/default-action/node.def,
 * `default: "drop"` (the 1.3 documentation states no default).
 */
export const VyosFirewallDefaultAction: IRule = {
  id: 'VYOS-FW-001',
  selector: 'firewall',
  vendor: 'vyos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Set "default-action drop" or "default-action reject" for each firewall ruleset, or remove the "default-action accept" line.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    const rulesets = customRulesets(node);
    if (rulesets.length === 0) {
      return {
        passed: true,
        message: 'No custom firewall rulesets configured.',
        ruleId: 'VYOS-FW-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];
    for (const { ruleset } of rulesets) {
      const last = lastDefaultAction(ruleset);
      if (last?.action === 'accept') {
        const rulesetName = ruleset.id.split(/\s+/)[1] || ruleset.id;
        findings.push(
          offenderResult(
            'VYOS-FW-001',
            last.node,
            `Firewall ruleset "${rulesetName}" has default-action accept: traffic that matches no rule is allowed. Use default-action drop or reject.`,
            'warning'
          )
        );
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'No custom firewall ruleset has default-action accept (a custom rule set drops when none is set).',
      ruleId: 'VYOS-FW-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

const legacyFirewallActions = new Set(['accept', 'drop', 'reject']);
const bridgeFirewallActions = new Set(['accept', 'continue', 'drop', 'jump', 'queue', 'return']);
const ipFirewallActions = new Set([...bridgeFirewallActions, 'reject']);
const firewallActions = { legacy: legacyFirewallActions, ip: ipFirewallActions, bridge: bridgeFirewallActions };

/**
 * VYOS-FW-002: Firewall rules should have explicit actions
 */
export const VyosFirewallRuleAction: IRule = {
  id: 'VYOS-FW-002',
  selector: 'firewall',
  vendor: 'vyos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Set an explicit action supported by the firewall chain and VyOS release.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    const rulesets = customRulesets(node);
    if (rulesets.length === 0) {
      return {
        passed: true,
        message: 'No firewall rulesets configured.',
        ruleId: 'VYOS-FW-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];

    for (const { ruleset, layout } of rulesets) {
      const rulesetName = ruleset.id.split(/\s+/)[1] || ruleset.id;
      const rules = getFirewallRules(ruleset);
      const actions = firewallActions[layout];
      for (const rule of rules) {
        const action = rule.children.findLast(child => child.params[0]?.toLowerCase() === 'action');
        if (!action || action.params.length !== 2 || !actions.has(unquote(action.params[1] ?? '').toLowerCase())) {
          const ruleNum = rule.id.split(/\s+/)[1] || rule.id;
          findings.push(offenderResult('VYOS-FW-002', rule, `Firewall "${rulesetName}" rule ${ruleNum} has no action defined.`, 'error'));
        }
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All firewall rules have explicit actions.',
      ruleId: 'VYOS-FW-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * VYOS-FW-003: Stateful firewall should be enabled (established/related)
 */
export const VyosFirewallStateful: IRule = {
  id: 'VYOS-FW-003',
  selector: 'firewall',
  vendor: 'vyos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure state-policy or add rules to accept established and related connections.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    // Check for state-policy configuration (VyOS 1.3+)
    const global = findStanza(node, 'global-options');
    const statePolicy = findStanza(node, 'state-policy') ?? (global && findStanza(global, 'state-policy'));
    if (statePolicy) {
      return {
        passed: true,
        message: 'Firewall state-policy is configured.',
        ruleId: 'VYOS-FW-003',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Check rulesets for established/related rules
    const rulesets = customRulesets(node);
    if (rulesets.length === 0) {
      return {
        passed: true,
        message: 'No firewall rulesets configured.',
        ruleId: 'VYOS-FW-003',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    let hasStatefulRules = false;
    for (const { ruleset, layout } of rulesets) {
      const rules = getFirewallRules(ruleset);
      for (const rule of rules) {
        if (isDisabled(rule)) continue;
        const hasState = rule.children.some(child => {
          if (child.params[0]?.toLowerCase() !== 'state') return false;
          const states = child.params.length === 1 ? child.children.map(c => c.params) : [child.params.slice(1)];
          return states.some(tokens =>
            /^(established|related)$/i.test(unquote(tokens[0] ?? '')) &&
            (layout === 'legacy' ? equalsIgnoreCase(unquote(tokens[1] ?? ''), 'enable') : tokens.length === 1)
          );
        });
        if (hasState) {
          hasStatefulRules = true;
          break;
        }
      }
      if (hasStatefulRules) break;
    }

    if (!hasStatefulRules) {
      return absentResult('VYOS-FW-003', node, 'No stateful firewall rules (established/related) found. Consider adding state-policy.', 'info');
    }

    return {
      passed: true,
      message: 'Stateful firewall rules are configured.',
      ruleId: 'VYOS-FW-003',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// NAT Rules
// ============================================================================

/**
 * VYOS-NAT-001: NAT rules should have outbound-interface specified
 */
export const VyosNatOutboundInterface: IRule = {
  id: 'VYOS-NAT-001',
  selector: 'nat',
  vendor: 'vyos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "outbound-interface" for source NAT rules.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    const source = findStanza(node, 'source');
    if (!source) {
      return {
        passed: true,
        message: 'No source NAT configured.',
        ruleId: 'VYOS-NAT-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const rules = findStanzasByPrefix(source, 'rule');
    if (rules.length === 0) {
      return {
        passed: true,
        message: 'No source NAT rules configured.',
        ruleId: 'VYOS-NAT-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];

    for (const rule of rules) {
      const hasOutboundInterface = hasChildCommand(rule, 'outbound-interface');
      if (!hasOutboundInterface) {
        const ruleNum = rule.id.split(/\s+/)[1] || rule.id;
        findings.push(offenderResult('VYOS-NAT-001', rule, `Source NAT rule ${ruleNum} missing outbound-interface.`, 'warning'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All source NAT rules have outbound-interface configured.',
      ruleId: 'VYOS-NAT-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * Whether a NAT rule needs no translation: an `exclude` rule, or one that
 * load-balances to a `backend` (vyos-1x `nat.py` commit check).
 */
const translationNotRequired = (rule: ConfigNode): boolean => {
  if (hasChildCommand(rule, 'exclude')) return true;
  const loadBalance = findStanza(rule, 'load-balance');
  return loadBalance !== undefined && hasChildCommand(loadBalance, 'backend');
};

/**
 * VYOS-NAT-002: NAT rules should have translation configured
 */
export const VyosNatTranslation: IRule = {
  id: 'VYOS-NAT-002',
  selector: 'nat',
  vendor: 'vyos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "translation address" for NAT rules (e.g., masquerade or static IP).',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    const findings: RuleResult[] = [];

    // Check source NAT
    const source = findStanza(node, 'source');
    if (source) {
      const rules = findStanzasByPrefix(source, 'rule');
      for (const rule of rules) {
        if (translationNotRequired(rule)) continue;
        const hasTranslation = hasChildCommand(rule, 'translation');
        if (!hasTranslation) {
          const ruleNum = rule.id.split(/\s+/)[1] || rule.id;
          findings.push(offenderResult('VYOS-NAT-002', rule, `Source NAT rule ${ruleNum} missing translation configuration.`, 'error'));
        }
      }
    }

    // Check destination NAT
    const destination = findStanza(node, 'destination');
    if (destination) {
      const rules = findStanzasByPrefix(destination, 'rule');
      for (const rule of rules) {
        if (translationNotRequired(rule)) continue;
        const hasTranslation = hasChildCommand(rule, 'translation');
        if (!hasTranslation) {
          const ruleNum = rule.id.split(/\s+/)[1] || rule.id;
          findings.push(offenderResult('VYOS-NAT-002', rule, `Destination NAT rule ${ruleNum} missing translation configuration.`, 'error'));
        }
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All NAT rules have translation configured.',
      ruleId: 'VYOS-NAT-002',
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
 * VYOS-VPN-001: IPsec IKE group should use strong encryption
 */
export const VyosIpsecStrongEncryption: IRule = {
  id: 'VYOS-VPN-001',
  selector: 'vpn',
  vendor: 'vyos',
  category: 'VPN',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Use AES-256 or AES-128 encryption. Avoid DES and 3DES.',
    security: {
      cwe: ['CWE-327'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    const ipsec = findStanza(node, 'ipsec');
    if (!ipsec) {
      return {
        passed: true,
        message: 'No IPsec VPN configured.',
        ruleId: 'VYOS-VPN-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Check IKE groups
    const ikeGroups = findStanzasByPrefix(ipsec, 'ike-group');
    const espGroups = findStanzasByPrefix(ipsec, 'esp-group');
    const findings: RuleResult[] = [];

    const checkWeakEncryption = (groupNode: ConfigNode, groupType: string) => {
      const proposals = findStanzasByPrefix(groupNode, 'proposal');
      for (const proposal of proposals) {
        for (const child of proposal.children) {
          if (child.params[0]?.toLowerCase() !== 'encryption' || child.params.length !== 2) continue;
          const value = unquote(child.params[1] ?? '').toLowerCase();
          if (value === 'des' || value === '3des') {
            const groupName = groupNode.id.split(/\s+/)[1] || groupNode.id;
            const algorithm = value === 'des' ? 'weak DES' : 'deprecated 3DES';
            findings.push(offenderResult('VYOS-VPN-001', child, `${groupType} "${groupName}" uses ${algorithm} encryption.`, 'warning'));
          }
        }
      }
    };

    for (const group of ikeGroups) {
      checkWeakEncryption(group, 'IKE group');
    }

    for (const group of espGroups) {
      checkWeakEncryption(group, 'ESP group');
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'IPsec encryption settings are acceptable.',
      ruleId: 'VYOS-VPN-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * VYOS-VPN-002: WireGuard peers should have allowed-ips configured
 */
export const VyosWireGuardAllowedIps: IRule = {
  id: 'VYOS-VPN-002',
  selector: 'interfaces',
  vendor: 'vyos',
  category: 'Routing',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure "allowed-ips" for each WireGuard peer.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    const wgInterfaces = findStanzasByPrefix(node, 'wireguard');
    if (wgInterfaces.length === 0) {
      return {
        passed: true,
        message: 'No WireGuard interfaces configured.',
        ruleId: 'VYOS-VPN-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];

    for (const wgIface of wgInterfaces) {
      const peers = findStanzasByPrefix(wgIface, 'peer');
      for (const peer of peers) {
        const hasAllowedIps = hasChildCommand(peer, 'allowed-ips');
        if (!hasAllowedIps) {
          const peerName = peer.id.split(/\s+/)[1] || peer.id;
          const ifaceName = wgIface.id.split(/\s+/)[1] || wgIface.id;
          findings.push(offenderResult('VYOS-VPN-002', peer, `WireGuard ${ifaceName} peer "${peerName}" missing allowed-ips.`, 'error'));
        }
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All WireGuard peers have allowed-ips configured.',
      ruleId: 'VYOS-VPN-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Routing Protocol Rules
// ============================================================================

// 1.3 exports "bgp <asn>" in braces and a numeric child of bgp in set
// format. 1.4 puts system-as and the protocol settings directly under bgp.
const bgpInstances = (protocols: ConfigNode): ConfigNode[] =>
  protocols.children.flatMap((child) => {
    if (child.params.length === 2 && child.params[0]?.toLowerCase() === 'bgp' && /^\d+$/.test(child.params[1] ?? '')) return [child];
    if (!equalsIgnoreCase(child.id, 'bgp')) return [];
    const legacy = child.children.filter(n => n.params.length === 1 && /^\d+$/.test(n.params[0] ?? ''));
    return legacy.length ? legacy : [child];
  });

/**
 * VYOS-BGP-001: BGP must have router-id configured
 */
export const VyosBgpRouterId: IRule = {
  id: 'VYOS-BGP-001',
  selector: 'protocols',
  vendor: 'vyos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "parameters router-id" under BGP stanza.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isProtocolsStanza(node, context)) return [];
    const instances = bgpInstances(node);
    if (!instances.length) {
      return {
        passed: true,
        message: 'BGP not configured.',
        ruleId: 'VYOS-BGP-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];
    for (const bgp of instances) {
      const anchor = findStanza(bgp, 'parameters') ?? bgp;
      if (!hasNamedValue(anchor, 'router-id')) {
        findings.push(offenderResult('VYOS-BGP-001', anchor, 'BGP missing explicit router-id.', 'warning'));
      }
    }
    if (findings.length) return findings;

    return {
      passed: true,
      message: 'BGP router-id is configured.',
      ruleId: 'VYOS-BGP-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * VYOS-BGP-002: BGP neighbors should have description
 */
export const VyosBgpNeighborDescription: IRule = {
  id: 'VYOS-BGP-002',
  selector: 'protocols',
  vendor: 'vyos',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "description" to each BGP neighbor.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isProtocolsStanza(node, context)) return [];
    const instances = bgpInstances(node);
    if (!instances.length) {
      return {
        passed: true,
        message: 'BGP not configured.',
        ruleId: 'VYOS-BGP-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const neighbors = instances.flatMap(bgp => findStanzasByPrefix(bgp, 'neighbor '));
    if (neighbors.length === 0) {
      return {
        passed: true,
        message: 'No BGP neighbors configured.',
        ruleId: 'VYOS-BGP-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];

    for (const neighbor of neighbors) {
      const hasDesc = hasNamedValue(neighbor, 'description');
      if (!hasDesc) {
        const neighborAddr = neighbor.id.split(/\s+/)[1] || neighbor.id;
        findings.push(offenderResult('VYOS-BGP-002', neighbor, `BGP neighbor "${neighborAddr}" missing description.`, 'info'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All BGP neighbors have descriptions.',
      ruleId: 'VYOS-BGP-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// OSPF area IDs are 32-bit integers written as decimal or dotted quads.
const ospfAreaKey = (node: ConfigNode): string => {
  const value = unquote(node.params[1] ?? '');
  if (/^\d+$/.test(value) && Number(value) <= 0xffffffff) return String(Number(value));
  const parts = value.split('.');
  if (parts.length === 4 && parts.every(p => /^\d{1,3}$/.test(p) && Number(p) <= 255)) {
    return String(parts.reduce((id, part) => id * 256 + Number(part), 0));
  }
  return value;
};

/**
 * VYOS-OSPF-001: OSPF areas should have interfaces assigned
 */
export const VyosOspfAreaInterfaces: IRule = {
  id: 'VYOS-OSPF-001',
  selector: 'protocols',
  vendor: 'vyos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure interfaces under each OSPF area or use "interface" directly under OSPF.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isProtocolsStanza(node, context)) return [];
    const ospf = findStanza(node, 'ospf');
    if (!ospf) {
      return {
        passed: true,
        message: 'OSPF not configured.',
        ruleId: 'VYOS-OSPF-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Check for interfaces directly under OSPF or under areas
    const interfaces = findStanzasByPrefix(ospf, 'interface ');
    const assigned = new Set(interfaces.flatMap(iface =>
      findStanzasByPrefix(iface, 'area ').map(ospfAreaKey)
    ));
    const areas = findStanzasByPrefix(ospf, 'area ');

    if (!interfaces.length && areas.length === 0) {
      return offenderResult('VYOS-OSPF-001', ospf, 'OSPF configured but no interfaces or areas defined.', 'warning');
    }

    // Check areas for interfaces or networks
    const findings: RuleResult[] = [];
    for (const area of areas) {
      const hasInterface = hasChildCommand(area, 'interface');
      const hasNetwork = hasChildCommand(area, 'network');
      if (!hasInterface && !hasNetwork && !assigned.has(ospfAreaKey(area))) {
        const areaId = area.id.split(/\s+/)[1] || area.id;
        findings.push(offenderResult('VYOS-OSPF-001', area, `OSPF area "${areaId}" has no interfaces or networks configured.`, 'warning'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'OSPF has interfaces configured.',
      ruleId: 'VYOS-OSPF-001',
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
 * VYOS-HA-001: VRRP groups should have preempt delay configured
 */
export const VyosVrrpPreemptDelay: IRule = {
  id: 'VYOS-HA-001',
  selector: 'high-availability',
  vendor: 'vyos',
  category: 'High-Availability',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "preempt-delay" in VRRP groups to prevent flapping.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    const vrrp = findStanza(node, 'vrrp');
    if (!vrrp) {
      return {
        passed: true,
        message: 'VRRP not configured.',
        ruleId: 'VYOS-HA-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const groups = findStanzasByPrefix(vrrp, 'group');
    if (groups.length === 0) {
      return {
        passed: true,
        message: 'No VRRP groups configured.',
        ruleId: 'VYOS-HA-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];

    for (const group of groups) {
      if (findStanza(group, 'no-preempt')) continue;
      const hasPreemptDelay = hasNamedValue(group, 'preempt-delay');
      if (!hasPreemptDelay) {
        const groupName = group.id.split(/\s+/)[1] || group.id;
        findings.push(offenderResult('VYOS-HA-001', group, `VRRP group "${groupName}" has no preempt-delay configured.`, 'info'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'No preempting VRRP group is missing a preempt-delay.',
      ruleId: 'VYOS-HA-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// SNMP Rules
// ============================================================================
/**
 * VYOS-SNMP-001: An SNMP community must not be named `public` or `private`.
 * One finding per community, at its line. The message is built from the name
 * as written so the engine's secret mask applies to it.
 */
export const VyosSnmpDefaultCommunity: IRule = {
  id: 'VYOS-SNMP-001',
  selector: 'service',
  vendor: 'vyos',
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Delete the community ("delete service snmp community <name>"), use a unique string restricted with "network <prefix>" or "client <address>", or move to SNMPv3 ("service snmp v3").',
    security: {
      cwe: ['CWE-798'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) return [];
    const snmp = findStanza(node, 'snmp');
    const findings: RuleResult[] = [];

    for (const child of snmp?.children ?? []) {
      if (child.params[0]?.toLowerCase() !== 'community') continue;
      const name = unquote(child.params[1] ?? '');
      const lower = name.toLowerCase();
      if (lower !== 'public' && lower !== 'private') continue;
      findings.push(
        offenderResult(
          'VYOS-SNMP-001',
          child,
          `SNMP community "${name}" is a well-known default. Use a unique community, or SNMPv3, and restrict which hosts may use it.`,
          'error'
        )
      );
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'No SNMP community uses a well-known name.',
      ruleId: 'VYOS-SNMP-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Export all VyOS rules
// ============================================================================

export const allVyosRules: IRule[] = [
  VyosHostnameRequired,
  VyosNtpRequired,
  VyosSyslogRequired,
  VyosUserAuthRequired,
  VyosNoPlaintextPassword,
  VyosPppoePassword,
  VyosDynamicDnsPassword,
  VyosNameServersRequired,
  VyosSshRequired,
  VyosSshKeyAuth,
  VyosSshNonDefaultPort,
  VyosInterfaceDescription,
  VyosInterfaceAddress,
  VyosFirewallDefaultAction,
  VyosFirewallRuleAction,
  VyosFirewallStateful,
  VyosNatOutboundInterface,
  VyosNatTranslation,
  VyosIpsecStrongEncryption,
  VyosWireGuardAllowedIps,
  VyosBgpRouterId,
  VyosBgpNeighborDescription,
  VyosOspfAreaInterfaces,
  VyosVrrpPreemptDelay,
  VyosSnmpDefaultCommunity,
];
