// packages/rules-default/src/paloalto/panos-rules.ts
// Palo Alto PAN-OS specific rules

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context } from '@sentriflow/core';
import { ConfigDocument, documentOf, locOf } from '@sentriflow/core';
import {
  hasChildCommand,
  findStanza,
  findStanzas,
  getSecurityRules,
  getNatRules,
  hasLogging,
  hasSecurityProfile,
  isAllowRule,
  hasAnyApplication,
  hasAnySource,
  hasAnyDestination,
  hasAnyService,
  isRuleDisabled,
  hasZoneProtectionProfile,
} from '@sentriflow/core/helpers/paloalto';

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

const generalTags = (...labels: string[]) => labels.map((label) => ({ type: 'general' as const, label }));

const passResult = (ruleId: string, node: ConfigNode, message: string): RuleResult => ({
  passed: true,
  message,
  ruleId,
  nodeId: node.id,
  level: 'info',
  loc: node.loc,
});

/** First word of a statement or block name, lower-cased and unquoted. */
const keywordOf = (node: ConfigNode): string => (node.params[0] ?? node.id).toLowerCase();

/** Direct child block or statement whose first word is `name`. */
const childNamed = (node: ConfigNode | undefined, name: string): ConfigNode | undefined =>
  node?.children.find((child) => keywordOf(child) === name);

/**
 * Values of a statement, with PAN-OS list brackets removed:
 * `hash [ sha1 sha256 ];` gives ['sha1', 'sha256'].
 */
const valuesOf = (statement: ConfigNode): string[] =>
  statement.params
    .slice(1)
    .join(' ')
    .replace(/[[\]]/g, ' ')
    .split(/\s+/)
    .filter((value) => value.length > 0)
    .map((value) => value.toLowerCase());

/** First value of the child statement `name`, lower-cased. */
const valueOf = (node: ConfigNode | undefined, name: string): string | undefined => {
  const statement = childNamed(node, name);
  return statement ? valuesOf(statement)[0] : undefined;
};

/** All descendants of `nodes` (depth first). */
const descendantsOf = (nodes: ConfigNode[]): ConfigNode[] => {
  const out: ConfigNode[] = [];
  const visit = (list: ConfigNode[]): void => {
    for (const child of list) {
      out.push(child);
      visit(child.children);
    }
  };
  visit(nodes);
  return out;
};

/** The blocks enclosing `node`, outermost first ([] at the top level, or without the AST). */
const enclosingBlocks = (node: ConfigNode, context: Context | undefined): readonly ConfigNode[] =>
  documentOf(context)?.ancestors(node) ?? [];

/**
 * True inside a Panorama template or template stack. A template holds only
 * the settings it pushes; anything it leaves out stays as configured on the
 * firewall. A rule that reports a missing device setting (hostname, NTP,
 * DNS, ...) therefore does not judge a template: see TEMPLATE_CONTENT. A rule
 * that reports a statement that is written (PAN-MGMT-004) still reports it in
 * a template. The device's own stanza is not always a top-level node (a
 * running-config.xml nests `deviceconfig` under `config devices <name>`), so
 * these rules test for a template, not for the top level.
 */
const inTemplate = (node: ConfigNode, context: Context | undefined): boolean =>
  enclosingBlocks(node, context).some((a) => ['template', 'template-stack'].includes(keywordOf(a)));

const TEMPLATE_CONTENT = 'Panorama template content is not judged as the device configuration.';

// ============================================================================
// System Security Rules
// ============================================================================

/**
 * PAN-SYS-001: Hostname must be configured
 */
export const HostnameRequired: IRule = {
  id: 'PAN-SYS-001',
  selector: 'deviceconfig',
  vendor: 'paloalto-panos',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure hostname under deviceconfig > system.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (inTemplate(node, context)) {
      return passResult('PAN-SYS-001', node, TEMPLATE_CONTENT);
    }
    const system = findStanza(node, 'system');
    if (!system) {
      return {
        passed: false,
        message: 'Device configuration missing system stanza.',
        ruleId: 'PAN-SYS-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    const hasHostname = hasChildCommand(system, 'hostname');
    if (!hasHostname) {
      return {
        passed: false,
        message: 'System hostname is not configured.',
        ruleId: 'PAN-SYS-001',
        nodeId: node.id,
        level: 'warning',
        loc: locOf(system),
      };
    }

    return {
      passed: true,
      message: 'Hostname is configured.',
      ruleId: 'PAN-SYS-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * PAN-SYS-002: NTP must be configured for time synchronization
 */
export const NtpRequired: IRule = {
  id: 'PAN-SYS-002',
  selector: 'deviceconfig',
  vendor: 'paloalto-panos',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure NTP servers under deviceconfig > system > ntp-servers.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (inTemplate(node, context)) {
      return passResult('PAN-SYS-002', node, TEMPLATE_CONTENT);
    }
    const system = findStanza(node, 'system');
    if (!system) {
      return {
        passed: false,
        message: 'Device configuration missing system stanza.',
        ruleId: 'PAN-SYS-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    const ntp = findStanza(system, 'ntp-servers');
    if (!ntp || ntp.children.length === 0) {
      return {
        passed: false,
        message: 'NTP servers are not configured. Time synchronization is critical for logging and certificate validation.',
        ruleId: 'PAN-SYS-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'NTP servers are configured.',
      ruleId: 'PAN-SYS-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * PAN-SYS-003: DNS servers must be configured
 */
export const DnsRequired: IRule = {
  id: 'PAN-SYS-003',
  selector: 'deviceconfig',
  vendor: 'paloalto-panos',
  category: 'IP-Addressing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure DNS servers under deviceconfig > system > dns-setting.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (inTemplate(node, context)) {
      return passResult('PAN-SYS-003', node, TEMPLATE_CONTENT);
    }
    const system = findStanza(node, 'system');
    if (!system) {
      return {
        passed: false,
        message: 'Device configuration missing system stanza.',
        ruleId: 'PAN-SYS-003',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    const dns = findStanza(system, 'dns-setting');
    if (!dns) {
      return {
        passed: false,
        message: 'DNS settings are not configured.',
        ruleId: 'PAN-SYS-003',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    const servers = findStanza(dns, 'servers');
    if (!servers || servers.children.length === 0) {
      return {
        passed: false,
        message: 'No DNS servers configured.',
        ruleId: 'PAN-SYS-003',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'DNS servers are configured.',
      ruleId: 'PAN-SYS-003',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * A permitted-ip entry that matches every address: a /0 prefix whatever its
 * address bits (0.0.0.0/0, 192.0.2.1/0, ::/0, 2001:db8::/0) or `any`. Entries
 * that only together cover every address (0.0.0.0/1 and 128.0.0.0/1) are not
 * combined.
 */
const UNRESTRICTED_ENTRY = /^(?:\d{1,3}(?:\.\d{1,3}){3}\/0+|[0-9a-f:.]*:[0-9a-f:.]*\/0+|any)$/i;

/**
 * The first entry of a permitted-ip list that allows every address (the list
 * is then not a restriction), with the node that holds it. Entries are blocks
 * (brace and XML display), a value list or the statement itself (set display).
 * Entries are addresses, never object names, so nothing needs resolving.
 */
const openPermittedEntry = (list: ConfigNode | undefined): { entry: string; node: ConfigNode } | undefined => {
  if (!list) return undefined;
  const tokensOf = (n: ConfigNode): string[] => n.params.join(' ').replace(/[[\]]/g, ' ').split(/\s+/).filter(Boolean);
  const holders = [list, ...list.children];
  for (const holder of holders) {
    const tokens = holder === list ? valuesOf(list) : tokensOf(holder);
    const entry = tokens.find((t) => UNRESTRICTED_ENTRY.test(t));
    if (entry) return { entry, node: holder };
  }
  return undefined;
};

/**
 * PAN-SYS-004: Management interface access should be restricted
 */
export const ManagementAccessRestricted: IRule = {
  id: 'PAN-SYS-004',
  selector: 'deviceconfig',
  vendor: 'paloalto-panos',
  category: 'Session-Management',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure permitted-ip under deviceconfig > system > permitted-ip to restrict management access.',
    security: {
      cwe: ['CWE-284'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const template = inTemplate(node, context);
    const system = findStanza(node, 'system');
    const open = system ? openPermittedEntry(childNamed(system, 'permitted-ip')) : undefined;
    if (open) {
      return {
        passed: false,
        message: `permitted-ip allows every address ("${open.entry}"), so management access is not restricted. List only the addresses of firewall administrators.`,
        ruleId: 'PAN-SYS-004',
        nodeId: open.node.id,
        level: 'error',
        loc: locOf(open.node),
      };
    }
    if (template) {
      return passResult('PAN-SYS-004', node, TEMPLATE_CONTENT);
    }
    if (!system) {
      return {
        passed: true,
        message: 'System configuration not present.',
        ruleId: 'PAN-SYS-004',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const permittedIp = childNamed(system, 'permitted-ip');
    if (!permittedIp || (permittedIp.children.length === 0 && valuesOf(permittedIp).length === 0)) {
      return {
        passed: false,
        message: 'Management access is not restricted. Configure permitted-ip to limit access to trusted networks.',
        ruleId: 'PAN-SYS-004',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Management access is restricted via permitted-ip.',
      ruleId: 'PAN-SYS-004',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * PAN-SYS-005: Login banner should be configured
 */
export const LoginBannerRequired: IRule = {
  id: 'PAN-SYS-005',
  selector: 'deviceconfig',
  vendor: 'paloalto-panos',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure login-banner under deviceconfig > system.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (inTemplate(node, context)) {
      return passResult('PAN-SYS-005', node, TEMPLATE_CONTENT);
    }
    const system = findStanza(node, 'system');
    if (!system) {
      return {
        passed: true,
        message: 'System configuration not present.',
        ruleId: 'PAN-SYS-005',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const hasBanner = hasChildCommand(system, 'login-banner');
    if (!hasBanner) {
      return {
        passed: false,
        message: 'Login banner is not configured. Consider adding a legal warning banner.',
        ruleId: 'PAN-SYS-005',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Login banner is configured.',
      ruleId: 'PAN-SYS-005',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Security Policy Rules
// ============================================================================

/**
 * PAN-SEC-001: Security rules should have logging enabled
 */
export const SecurityRuleLogging: IRule = {
  id: 'PAN-SEC-001',
  selector: 'rulebase',
  vendor: 'paloalto-panos',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Log at session end on all security rules: remove "log-end no" (PAN-OS logs at session end by default) or set "log-end yes".',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const rules = getSecurityRules(node);
    if (rules.length === 0) {
      return {
        passed: true,
        message: 'No security rules configured.',
        ruleId: 'PAN-SEC-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];

    for (const rule of rules) {
      if (isRuleDisabled(rule)) continue;

      // An absent log-end is the PAN-OS default, logging at session end.
      const logging = hasLogging(rule);
      if (!logging.logEnd) {
        findings.push(offenderResult('PAN-SEC-001', rule, `Rule "${rule.id}" has log-end disabled ("log-end no").`, 'warning'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All security rules have logging enabled.',
      ruleId: 'PAN-SEC-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * PAN-SEC-002: Allow rules should have security profiles attached
 */
export const SecurityProfileRequired: IRule = {
  id: 'PAN-SEC-002',
  selector: 'rulebase',
  vendor: 'paloalto-panos',
  category: 'Security-Profiles',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Attach security profile group (AV, Anti-Spyware, Vulnerability, URL Filtering, WildFire) to all allow rules.',
    security: {
      cwe: ['CWE-693'],
    },
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const rules = getSecurityRules(node);
    if (rules.length === 0) {
      return {
        passed: true,
        message: 'No security rules configured.',
        ruleId: 'PAN-SEC-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];

    for (const rule of rules) {
      if (isRuleDisabled(rule)) continue;
      if (!isAllowRule(rule)) continue;

      if (!hasSecurityProfile(rule)) {
        findings.push(offenderResult('PAN-SEC-002', rule, `Allow rule "${rule.id}" does not have security profiles attached.`, 'error'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All allow rules have security profiles attached.',
      ruleId: 'PAN-SEC-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * PAN-SEC-003: Avoid using "any" application in allow rules
 */
export const NoAnyApplication: IRule = {
  id: 'PAN-SEC-003',
  selector: 'rulebase',
  vendor: 'paloalto-panos',
  category: 'Security-Profiles',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Replace "any" application with specific applications or application groups for better visibility and control.',
    security: {
      cwe: ['CWE-284'],
    },
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const rules = getSecurityRules(node);
    if (rules.length === 0) {
      return {
        passed: true,
        message: 'No security rules configured.',
        ruleId: 'PAN-SEC-003',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];

    for (const rule of rules) {
      if (isRuleDisabled(rule)) continue;
      if (!isAllowRule(rule)) continue;

      if (hasAnyApplication(rule)) {
        findings.push(offenderResult('PAN-SEC-003', rule, `Allow rule "${rule.id}" uses "any" application. Consider specifying applications for better security posture.`, 'warning'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'No rules use "any" application.',
      ruleId: 'PAN-SEC-003',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * PAN-SEC-004: Overly permissive rules (any source, any destination, any service)
 */
export const NoOverlyPermissiveRules: IRule = {
  id: 'PAN-SEC-004',
  selector: 'rulebase',
  vendor: 'paloalto-panos',
  category: 'Security-Profiles',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Avoid rules with "any" source AND "any" destination AND "any" service. Use specific objects.',
    security: {
      cwe: ['CWE-284'],
    },
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const rules = getSecurityRules(node);
    if (rules.length === 0) {
      return {
        passed: true,
        message: 'No security rules configured.',
        ruleId: 'PAN-SEC-004',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];

    for (const rule of rules) {
      if (isRuleDisabled(rule)) continue;
      if (!isAllowRule(rule)) continue;

      const anySource = hasAnySource(rule);
      const anyDest = hasAnyDestination(rule);
      const anyService = hasAnyService(rule);

      if (anySource && anyDest && anyService) {
        findings.push(offenderResult('PAN-SEC-004', rule, `Rule "${rule.id}" is overly permissive: any source, any destination, any service.`, 'error'));
      } else if (anySource && anyDest) {
        findings.push(offenderResult('PAN-SEC-004', rule, `Rule "${rule.id}" allows any source to any destination. Consider restricting.`, 'error'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'No overly permissive rules found.',
      ruleId: 'PAN-SEC-004',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * PAN-SEC-005: Security rules should have descriptions
 */
export const SecurityRuleDescription: IRule = {
  id: 'PAN-SEC-005',
  selector: 'rulebase',
  vendor: 'paloalto-panos',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add a description to each security rule explaining its purpose.',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const rules = getSecurityRules(node);
    if (rules.length === 0) {
      return {
        passed: true,
        message: 'No security rules configured.',
        ruleId: 'PAN-SEC-005',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];

    for (const rule of rules) {
      if (isRuleDisabled(rule)) continue;

      if (!hasChildCommand(rule, 'description')) {
        findings.push(offenderResult('PAN-SEC-005', rule, `Rule "${rule.id}" does not have a description.`, 'info'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All security rules have descriptions.',
      ruleId: 'PAN-SEC-005',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Zone Rules
// ============================================================================

/**
 * PAN-ZONE-001: Zones should have zone protection profiles
 */
export const ZoneProtectionRequired: IRule = {
  id: 'PAN-ZONE-001',
  selector: 'zone',
  vendor: 'paloalto-panos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Apply a Zone Protection Profile to each zone to protect against flood attacks and reconnaissance.',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const findings: RuleResult[] = [];

    // Iterate through all zone definitions
    for (const zone of node.children) {
      if (!hasZoneProtectionProfile(zone)) {
        findings.push(offenderResult('PAN-ZONE-001', zone, `Zone "${zone.id}" does not have a Zone Protection Profile applied.`, 'error'));
      }
    }

    if (findings.length > 0) return findings;

    if (node.children.length === 0) {
      return {
        passed: true,
        message: 'No zones configured.',
        ruleId: 'PAN-ZONE-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'All zones have Zone Protection Profiles applied.',
      ruleId: 'PAN-ZONE-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Profile Rules
// ============================================================================

/**
 * `profiles` blocks that are not security profile containers: interface,
 * zone protection and monitor profiles (network), log forwarding profiles
 * (log-settings), and the profile list of a security rule (profile-setting).
 */
const NON_SECURITY_PROFILE_PARENTS = new Set(['network', 'log-settings', 'profile-setting']);

/** True for a security profiles container (in shared, a vsys, a device group, or at the top level). */
const isSecurityProfilesBlock = (doc: ConfigDocument, node: ConfigNode): boolean => {
  const parent = doc.ancestors(node)?.at(-1);
  return !parent || !NON_SECURITY_PROFILE_PARENTS.has(keywordOf(parent));
};

/** A statement or block naming at least one profile (`virus [ default ];` or `virus { corp-av {...} }`). */
const namesProfile = (node: ConfigNode | undefined): boolean =>
  node !== undefined && (node.children.length > 0 || valuesOf(node).length > 0);

/**
 * Whether a security profile of `type` (virus, spyware, vulnerability,
 * url-filtering, wildfire-analysis, file-blocking) is available: defined in a
 * security profiles container, or referenced from a security rule or a
 * profile group. References count because the predefined profiles
 * ("default", "strict", "basic file blocking", ...) are not in the
 * configuration.
 */
const securityProfileAvailable = (doc: ConfigDocument, type: string): boolean =>
  descendantsOf(doc.roots).some((n) => {
    const keyword = keywordOf(n);
    if (keyword === 'profiles' && n.children.length > 0 && isSecurityProfilesBlock(doc, n)) {
      return namesProfile(childNamed(n, type));
    }
    if (keyword === 'profile-group') {
      return n.children.some((group) => namesProfile(childNamed(group, type)));
    }
    if (keyword === 'profile-setting') {
      return namesProfile(childNamed(childNamed(n, 'profiles'), type));
    }
    return false;
  });

/**
 * Shared check for "at least one <type> profile": judged once per security
 * profiles container, so `profiles` blocks under network, log-settings or a
 * rule are not reported.
 */
const checkProfileType = (
  ruleId: string,
  type: string,
  node: ConfigNode,
  context: Context,
  failMessage: string,
  passMessage: string
): RuleResult => {
  // Without the AST, the node stands for the whole configuration.
  const doc = documentOf(context) ?? ConfigDocument.of([node]);
  if (!isSecurityProfilesBlock(doc, node)) {
    return passResult(ruleId, node, 'Not a security profiles block.');
  }
  if (securityProfileAvailable(doc, type)) {
    return passResult(ruleId, node, passMessage);
  }
  return {
    passed: false,
    message: failMessage,
    ruleId,
    nodeId: node.id,
    level: 'warning',
    loc: node.loc,
  };
};


/**
 * PAN-PROF-001: WildFire analysis profile should be configured
 */
export const WildfireRequired: IRule = {
  id: 'PAN-PROF-001',
  selector: 'profiles',
  vendor: 'paloalto-panos',
  category: 'Security-Profiles',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure at least one WildFire Analysis profile for advanced malware detection.',
    security: {
      cwe: ['CWE-693'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleResult =>
    checkProfileType(
      'PAN-PROF-001',
      'wildfire-analysis',
      node,
      context,
      'No WildFire Analysis profile is configured. WildFire provides cloud-based malware analysis.',
      'WildFire Analysis profile is configured.'
    ),
};

/**
 * PAN-PROF-002: URL Filtering profile should be configured
 */
export const UrlFilteringRequired: IRule = {
  id: 'PAN-PROF-002',
  selector: 'profiles',
  vendor: 'paloalto-panos',
  category: 'Security-Profiles',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure at least one URL Filtering profile for web security.',
    security: {
      cwe: ['CWE-693'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleResult =>
    checkProfileType(
      'PAN-PROF-002',
      'url-filtering',
      node,
      context,
      'No URL Filtering profile is configured.',
      'URL Filtering profile is configured.'
    ),
};

/**
 * PAN-PROF-003: Anti-Virus profile should be configured
 */
export const AntiVirusRequired: IRule = {
  id: 'PAN-PROF-003',
  selector: 'profiles',
  vendor: 'paloalto-panos',
  category: 'Security-Profiles',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure at least one Anti-Virus profile.',
    security: {
      cwe: ['CWE-693'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleResult =>
    checkProfileType(
      'PAN-PROF-003',
      'virus',
      node,
      context,
      'No Anti-Virus profile is configured.',
      'Anti-Virus profile is configured.'
    ),
};

/**
 * PAN-PROF-004: Anti-Spyware profile should be configured
 */
export const AntiSpywareRequired: IRule = {
  id: 'PAN-PROF-004',
  selector: 'profiles',
  vendor: 'paloalto-panos',
  category: 'Security-Profiles',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure at least one Anti-Spyware profile for C2 and spyware detection.',
    security: {
      cwe: ['CWE-693'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleResult =>
    checkProfileType(
      'PAN-PROF-004',
      'spyware',
      node,
      context,
      'No Anti-Spyware profile is configured.',
      'Anti-Spyware profile is configured.'
    ),
};

/**
 * PAN-PROF-005: Vulnerability Protection profile should be configured
 */
export const VulnerabilityProtectionRequired: IRule = {
  id: 'PAN-PROF-005',
  selector: 'profiles',
  vendor: 'paloalto-panos',
  category: 'Security-Profiles',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure at least one Vulnerability Protection profile for IPS functionality.',
    security: {
      cwe: ['CWE-693'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleResult =>
    checkProfileType(
      'PAN-PROF-005',
      'vulnerability',
      node,
      context,
      'No Vulnerability Protection profile is configured.',
      'Vulnerability Protection profile is configured.'
    ),
};

// ============================================================================
// NAT Rules
// ============================================================================

/**
 * PAN-NAT-001: NAT rules should have descriptions
 */
export const NatRuleDescription: IRule = {
  id: 'PAN-NAT-001',
  selector: 'rulebase',
  vendor: 'paloalto-panos',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add a description to each NAT rule explaining its purpose.',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const rules = getNatRules(node);
    if (rules.length === 0) {
      return {
        passed: true,
        message: 'No NAT rules configured.',
        ruleId: 'PAN-NAT-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];

    for (const rule of rules) {
      if (!hasChildCommand(rule, 'description')) {
        findings.push(offenderResult('PAN-NAT-001', rule, `NAT rule "${rule.id}" does not have a description.`, 'info'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All NAT rules have descriptions.',
      ruleId: 'PAN-NAT-001',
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
 * The state of `enabled` in an HA block: the value of its last `enabled`
 * statement (a set script can repeat it, and the last one is what the device
 * runs), lower-cased, or undefined when there is none. No Palo Alto page
 * documents a default for `enabled`, and the setup steps say "Select Enable
 * HA", so an absent `enabled` is not HA on.
 */
const haEnabledValue = (ha: ConfigNode): string | undefined => {
  const statements = ha.children.filter((c) => keywordOf(c) === 'enabled');
  const last = statements.at(-1);
  return last ? valuesOf(last)[0] : undefined;
};

/**
 * The one definition of "HA is on" that PAN-HA-001, PAN-HA-002 and PAN-HA-003
 * share: an `enabled yes` statement (the last one wins) in the
 * `high-availability` block of the `deviceconfig`.
 */
const haIsOn = (deviceconfig: ConfigNode): ConfigNode | undefined => {
  const ha = childNamed(deviceconfig, 'high-availability');
  return ha && haEnabledValue(ha) === 'yes' ? ha : undefined;
};

/** Why `haIsOn` is false, in words, for the rules that skip an HA block that is not on. */
const haOffReason = (deviceconfig: ConfigNode): string => {
  const ha = childNamed(deviceconfig, 'high-availability');
  if (!ha || ha.children.length === 0) return 'High Availability is not configured';
  return haEnabledValue(ha) === 'no'
    ? 'High Availability is disabled ("enabled no")'
    : 'High Availability is not enabled ("enabled yes" is not set)';
};

/** A non-empty value of the statement `name` under `block`, in any of the spellings in `names`. */
const hasValueFor = (block: ConfigNode | undefined, ...names: string[]): boolean =>
  block !== undefined && names.some((name) => (valueOf(block, name) ?? '') !== '');

/**
 * True when the HA block names a peer.
 *
 * Firewall: every `group` names one with `peer-ip`: one `group` block with
 * `group-id` and `peer-ip` (PAN-OS 8.1 and later; the pan-os-python `peer_ip`
 * path is `group/peer-ip` from 8.1.0, `group/entry <id>/peer-ip` before) or
 * one block per group id (earlier releases).
 *
 * Panorama has no group: its High Availability setup has the fields Enable HA
 * and "Peer HA IP Address" (Panorama > High Availability, PAN-OS 11.2 web
 * interface help). No Palo Alto reference that I could read prints the node
 * for that field. The one source is a community Panorama export, nihole/PAY
 * `device/example1/device.txt`, which sets `deviceconfig high-availability
 * peer ip-address <ip>` together with `peer encryption enabled yes` (the
 * help's "Enable Encryption"), `enabled yes` and `election-option priority`.
 * So without a group only `peer` > `ip-address` counts (brace `peer {
 * ip-address X; }`, XML `<peer><ip-address>`, set `peer ip-address X`).
 */
const haHasPeer = (ha: ConfigNode): boolean => {
  const group = childNamed(ha, 'group');
  if (!group) {
    const peer = childNamed(ha, 'peer');
    // `peer ip-address X` as one statement (set display) or a block
    const inline = peer && peer.params[1]?.toLowerCase() === 'ip-address' && (peer.params[2] ?? '') !== '';
    if (inline) return true;
    // a block statement `ip-address X;`, or the set display's `ip-address` section holding the address
    const address = childNamed(peer, 'ip-address');
    return address !== undefined && (valuesOf(address).length > 0 || address.children.some((c) => c.params.join('') !== ''));
  }
  const flat = group.children.some((c) => ['group-id', 'peer-ip'].includes(keywordOf(c)));
  if (flat) return hasValueFor(group, 'peer-ip');
  const entries = group.children.filter((c) => c.children.length > 0);
  return entries.length > 0 && entries.every((entry) => hasValueFor(entry, 'peer-ip'));
};

/**
 * PAN-HA-001: HA should be configured for production firewalls
 *
 * HA counts only when it is on ("enabled yes", the last such statement) and a
 * peer is named. The Palo Alto steps for an HA pair are "Enable HA" and the
 * "Peer HA1 IP Address" (the peer HA IP address on Panorama).
 */
export const HARecommended: IRule = {
  id: 'PAN-HA-001',
  selector: 'deviceconfig',
  vendor: 'paloalto-panos',
  category: 'High-Availability',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Consider configuring High Availability (Active/Passive or Active/Active) for production environments.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (inTemplate(node, context)) {
      return passResult('PAN-HA-001', node, TEMPLATE_CONTENT);
    }
    const ha = findStanza(node, 'high-availability');
    const notHa = (message: string): RuleResult => ({
      passed: false,
      message,
      ruleId: 'PAN-HA-001',
      nodeId: node.id,
      level: 'info',
      loc: ha ? locOf(ha) : node.loc,
    });
    if (!ha || ha.children.length === 0) {
      return notHa('High Availability is not configured. Consider HA for production deployments.');
    }

    const enabled = haEnabledValue(ha);
    if (enabled === 'no') {
      return notHa('High Availability is configured but disabled ("enabled no"). Consider HA for production deployments.');
    }
    if (enabled !== 'yes') {
      return notHa('High Availability is configured but "enabled yes" is not set, so HA is not confirmed on. Consider HA for production deployments.');
    }
    if (!haHasPeer(ha)) {
      return notHa('High Availability is enabled but no peer is set ("peer-ip" under "group", or "peer" > "ip-address" on Panorama), so there is no HA pair. Consider HA for production deployments.');
    }

    return passResult('PAN-HA-001', node, 'High Availability is enabled and a peer is configured.');
  },
};

// ============================================================================
// Network Rules
// ============================================================================

/**
 * PAN-NET-001: Virtual routers should have a default route
 */
export const VirtualRouterDefaultRoute: IRule = {
  id: 'PAN-NET-001',
  selector: 'network',
  vendor: 'paloalto-panos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure a default route (0.0.0.0/0) in each virtual router.',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const virtualRouter = findStanza(node, 'virtual-router');
    if (!virtualRouter) {
      return {
        passed: true,
        message: 'No virtual routers configured.',
        ruleId: 'PAN-NET-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];

    for (const vr of virtualRouter.children) {
      const routingTable = findStanza(vr, 'routing-table');
      if (!routingTable) {
        findings.push(offenderResult('PAN-NET-001', vr, `Virtual router "${vr.id}" has no routing table configured.`, 'warning'));
        continue;
      }

      // Check for static routes with default
      const staticRoutes = findStanza(routingTable, 'ip');
      if (staticRoutes) {
        const staticRoute = findStanza(staticRoutes, 'static-route');
        if (staticRoute) {
          const hasDefault = staticRoute.children.some((route) => {
            const destination = childNamed(route, 'destination');
            return destination?.params.length === 2 && destination.params[1] === '0.0.0.0/0';
          });
          if (hasDefault) {
            continue; // Has default route
          }
        }
      }

      // Check for dynamic routing protocols (which may provide default)
      const protocol = findStanza(vr, 'protocol');
      if (protocol) {
        const hasBgp = findStanza(protocol, 'bgp');
        const hasOspf = findStanza(protocol, 'ospf');
        if (hasBgp || hasOspf) {
          continue; // May receive default via dynamic routing
        }
      }

      findings.push(offenderResult('PAN-NET-001', vr, `Virtual router "${vr.id}" may not have a default route configured.`, 'warning'));
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'Virtual routers have default routes configured.',
      ruleId: 'PAN-NET-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Ported rules
// ============================================================================
//
// Absent settings are judged by their PAN-OS default: `show config running`
// and the set display only list what was configured.

/**
 * PAN-MGMT-001: Password complexity should be enabled
 *
 * Minimum password complexity lives under `mgt-config password-complexity`.
 * It is off unless `enabled yes` is set (see docs/vendor-defaults.md).
 * PAN-OS documents no default minimum length, so an unset one is an info hint.
 */
export const PasswordComplexityRequired: IRule = {
  id: 'PAN-MGMT-001',
  selector: 'mgt-config',
  vendor: 'paloalto-panos',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Enable minimum password complexity: set mgt-config password-complexity enabled yes, with minimum-length 12 or more.',
    security: {
      cwe: ['CWE-521'],
    },
    tags: generalTags('authentication', 'hardening'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const complexity = childNamed(node, 'password-complexity');
    if (!complexity && inTemplate(node, context)) {
      return passResult('PAN-MGMT-001', node, 'Panorama template does not push password complexity.');
    }
    if (!complexity || valueOf(complexity, 'enabled') !== 'yes') {
      return {
        passed: false,
        message: 'Password complexity is not enabled (mgt-config password-complexity enabled yes). Configure strong password requirements.',
        ruleId: 'PAN-MGMT-001',
        nodeId: node.id,
        level: 'error',
        loc: locOf(complexity ?? node),
      };
    }

    const lengthValue = valueOf(complexity, 'minimum-length');
    if (lengthValue === undefined) {
      return {
        passed: false,
        message: 'Password complexity does not set minimum-length. Set "minimum-length 12" or more.',
        ruleId: 'PAN-MGMT-001',
        nodeId: node.id,
        level: 'info',
        loc: locOf(complexity),
      };
    }
    const minLength = Number.parseInt(lengthValue, 10);
    if (Number.isNaN(minLength) || minLength < 12) {
      return {
        passed: false,
        message: `Password minimum length is ${lengthValue}. Best practice recommends at least 12 characters.`,
        ruleId: 'PAN-MGMT-001',
        nodeId: node.id,
        level: 'warning',
        loc: locOf(childNamed(complexity, 'minimum-length') ?? complexity),
      };
    }

    return passResult('PAN-MGMT-001', node, 'Password complexity is enabled with a minimum length of at least 12.');
  },
};

const DEFAULT_SNMP_COMMUNITIES = new Set(['public', 'private', 'community']);

/**
 * PAN-MGMT-002: SNMP should use SNMPv3 and avoid default community strings
 */
export const SnmpSecurityRequired: IRule = {
  id: 'PAN-MGMT-002',
  selector: 'deviceconfig',
  vendor: 'paloalto-panos',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Use SNMPv3 with authentication and encryption. Avoid default community strings like "public".',
    security: {
      cwe: ['CWE-798'],
    },
    tags: generalTags('snmp', 'hardening'),
  },
  check: (node: ConfigNode): RuleResult => {
    const version = childNamed(
      childNamed(childNamed(findStanza(node, 'system'), 'snmp-setting'), 'access-setting'),
      'version'
    );
    const v2c = childNamed(version, 'v2c');
    if (!v2c) {
      return passResult('PAN-MGMT-002', node, 'SNMP v2c is not configured.');
    }

    const issues = ['SNMP v2c is configured; its community string is sent in clear text. Use SNMPv3.'];
    const community = valueOf(v2c, 'snmp-community-string');
    if (community !== undefined && DEFAULT_SNMP_COMMUNITIES.has(community)) {
      issues.unshift(`SNMP uses the default community string "${community}".`);
    }

    return {
      passed: false,
      message: issues.join('\n'),
      ruleId: 'PAN-MGMT-002',
      nodeId: node.id,
      level: 'warning',
      loc: locOf(v2c),
    };
  },
};

/**
 * PAN-MGMT-003: Interface management profiles should not enable insecure services
 *
 * Every service in an interface management profile is off unless set to yes.
 */
export const InterfaceManagementSecure: IRule = {
  id: 'PAN-MGMT-003',
  selector: 'network',
  vendor: 'paloalto-panos',
  category: 'Service-Hardening',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable HTTP and Telnet in interface management profiles. Use HTTPS and SSH only.',
    security: {
      cwe: ['CWE-319'],
    },
    tags: generalTags('cleartext', 'hardening'),
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const profiles = childNamed(childNamed(node, 'profiles'), 'interface-management-profile');
    if (!profiles) {
      return passResult('PAN-MGMT-003', node, 'No interface management profiles configured.');
    }

    const findings: RuleResult[] = [];
    for (const profile of profiles.children) {
      const insecure = ['http', 'telnet'].filter((service) => valueOf(profile, service) === 'yes');
      if (insecure.length > 0) {
        const names = insecure.map((s) => s.toUpperCase()).join(' and ');
        findings.push(
          offenderResult(
            'PAN-MGMT-003',
            profile,
            `Interface management profile "${profile.id}" enables ${names}. Use HTTPS and SSH instead.`,
            'error'
          )
        );
      }
    }

    if (findings.length > 0) return findings;
    return passResult('PAN-MGMT-003', node, 'Interface management profiles use secure protocols only.');
  },
};

/**
 * PAN-MGMT-004: The management interface must not accept Telnet or HTTP
 *
 * `deviceconfig system service disable-telnet no` / `disable-http no` turn the
 * clear-text services on. The rule reports only an explicit `no`; an absent
 * statement passes. Interface management profiles are PAN-MGMT-003's.
 */
export const PanMgmtServiceCleartext: IRule = {
  id: 'PAN-MGMT-004',
  selector: 'deviceconfig',
  vendor: 'paloalto-panos',
  category: 'Service-Hardening',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Set "deviceconfig system service disable-telnet yes" and "disable-http yes" (Device > Setup > Interfaces > Management: clear Telnet and HTTP). Manage the firewall over SSH and HTTPS.',
    security: {
      cwe: ['CWE-319'],
    },
    tags: generalTags('cleartext', 'hardening'),
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const service = childNamed(childNamed(node, 'system'), 'service');
    const findings: RuleResult[] = [];

    const telnet = childNamed(service, 'disable-telnet');
    if (telnet && valuesOf(telnet)[0] === 'no') {
      findings.push(
        offenderResult(
          'PAN-MGMT-004',
          telnet,
          'The management interface accepts Telnet ("disable-telnet no"). Telnet sends credentials in clear text: set "disable-telnet yes" and use SSH.',
          'error'
        )
      );
    }

    const http = childNamed(service, 'disable-http');
    if (http && valuesOf(http)[0] === 'no') {
      findings.push(
        offenderResult(
          'PAN-MGMT-004',
          http,
          'The management interface accepts HTTP ("disable-http no"). HTTP sends credentials in clear text: set "disable-http yes" and use HTTPS.',
          'error'
        )
      );
    }

    if (findings.length > 0) return findings;
    return passResult('PAN-MGMT-004', node, 'The management interface does not accept Telnet or HTTP.');
  },
};

// ============================================================================
// SSL/TLS Decryption Rules
// ============================================================================

const WEAK_TLS_VERSIONS = new Set(['sslv3', 'tls1-0', 'tls1-1']);

/**
 * PAN-DEC-001: Decryption profiles should enforce TLS 1.2 minimum
 *
 * An unset min-version is the PAN-OS default, tls1-0. RC4 and 3DES are
 * allowed unless set to no, but the firewall blocks both itself when the
 * minimum version is TLS 1.2 or later, so they are reported only below that
 * (see docs/vendor-defaults.md).
 */
export const DecryptionTlsMinVersion: IRule = {
  id: 'PAN-DEC-001',
  selector: 'profiles',
  vendor: 'paloalto-panos',
  category: 'Security-Profiles',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Set min-version tls1-2 in the decryption profile ssl-protocol-settings, and set enc-algo-rc4 and enc-algo-3des to no.',
    security: {
      cwe: ['CWE-326'],
    },
    tags: generalTags('encryption', 'tls'),
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const decryption = childNamed(node, 'decryption');
    if (!decryption) {
      return passResult('PAN-DEC-001', node, 'No decryption profiles configured.');
    }

    const findings: RuleResult[] = [];
    for (const profile of decryption.children) {
      const settings = childNamed(profile, 'ssl-protocol-settings');
      const setVersion = valueOf(settings, 'min-version');
      const minVersion = setVersion ?? 'tls1-0';
      if (!WEAK_TLS_VERSIONS.has(minVersion)) continue;

      const shown = setVersion === undefined ? 'tls1-0 (min-version not set; the default)' : `${minVersion} (min-version)`;
      const weakCiphers = ['enc-algo-rc4', 'enc-algo-3des'].filter((key) => valueOf(settings, key) !== 'no');
      const ciphers = weakCiphers.length > 0 ? ` and weak ciphers (${weakCiphers.join(', ')})` : '';
      findings.push(
        offenderResult(
          'PAN-DEC-001',
          profile,
          `Decryption profile "${profile.id}" allows ${shown}${ciphers}. Set "min-version tls1-2" or later.`,
          'error'
        )
      );
    }

    if (findings.length > 0) return findings;
    return passResult('PAN-DEC-001', node, 'Decryption profiles use secure TLS settings.');
  },
};

/**
 * PAN-DEC-002: Decryption rules should have descriptions
 */
export const DecryptionRuleDescription: IRule = {
  id: 'PAN-DEC-002',
  selector: 'rulebase',
  vendor: 'paloalto-panos',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add descriptions to decryption rules explaining their purpose.',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const rules = childNamed(childNamed(node, 'decryption'), 'rules')?.children ?? [];
    if (rules.length === 0) {
      return passResult('PAN-DEC-002', node, 'No decryption rules configured.');
    }

    const findings: RuleResult[] = [];
    for (const rule of rules) {
      if (!childNamed(rule, 'description')) {
        findings.push(offenderResult('PAN-DEC-002', rule, `Decryption rule "${rule.id}" does not have a description.`, 'info'));
      }
    }

    if (findings.length > 0) return findings;
    return passResult('PAN-DEC-002', node, 'All decryption rules have descriptions.');
  },
};

// ============================================================================
// VPN Security Rules
// ============================================================================

/** Name of a block, unquoted and lower-cased. */
const nameOf = (node: ConfigNode): string => keywordOf(node);

/**
 * Crypto profiles in use: every `<refKeyword> NAME` statement in the
 * configuration, plus "default" when a user of the profile does not name one
 * (PAN-OS then applies the predefined "default" profile).
 */
const usedProfileNames = (ast: ConfigNode[], refKeyword: string, implicitDefault: boolean): Set<string> => {
  const used = new Set<string>();
  for (const node of descendantsOf(ast)) {
    if (node.children.length === 0 && keywordOf(node) === refKeyword) {
      // A quoted reference is one case-sensitive name, even when it contains spaces.
      const name = node.params[1];
      if (name) used.add(name);
    }
  }
  if (implicitDefault) used.add('default');
  return used;
};

/** IKE versions a gateway negotiates (ikev1 unless `protocol version` says otherwise). */
const ikeVersionsOf = (gateway: ConfigNode): string[] => {
  const version = valueOf(childNamed(gateway, 'protocol'), 'version');
  if (version === 'ikev2') return ['ikev2'];
  if (version === 'ikev2-preferred') return ['ikev1', 'ikev2'];
  return ['ikev1'];
};

const WEAK_IKE_DH = new Set(['group1', 'group2', 'group5']);
const WEAK_IKE_HASH = new Set(['md5', 'sha1']);
const WEAK_IKE_ENCRYPTION = new Set(['des', '3des']);

/**
 * PAN-VPN-001: IKE crypto profiles should use strong algorithms
 *
 * Only profiles used by an IKE gateway are judged: the predefined "default"
 * profile (3DES, SHA-1, group 2) is in every configuration, and is used by a
 * gateway that names no profile.
 */
export const IkeCryptoStrong: IRule = {
  id: 'PAN-VPN-001',
  selector: 'network',
  vendor: 'paloalto-panos',
  category: 'VPN',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Use AES-256 encryption, SHA-256+ hashing, and DH group 14+ in IKE crypto profiles.',
    security: {
      cwe: ['CWE-327'],
    },
    tags: generalTags('encryption', 'vpn'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const ike = childNamed(node, 'ike');
    const profiles = childNamed(childNamed(ike, 'crypto-profiles'), 'ike-crypto-profiles');
    if (!profiles) {
      return passResult('PAN-VPN-001', node, 'No IKE crypto profiles configured.');
    }

    const gateways = childNamed(ike, 'gateway')?.children ?? [];
    const implicitDefault = gateways.some((gateway) =>
      ikeVersionsOf(gateway).some(
        (version) => valueOf(childNamed(childNamed(gateway, 'protocol'), version), 'ike-crypto-profile') === undefined
      )
    );
    const used = usedProfileNames(context.getAst?.() ?? [node], 'ike-crypto-profile', implicitDefault);

    const findings: RuleResult[] = [];
    for (const profile of profiles.children) {
      const profileName = profile.params[0];
      if (!profileName || !used.has(profileName)) continue;

      const issues: string[] = [];
      const dhGroups = childNamed(profile, 'dh-group');
      const hashes = childNamed(profile, 'hash');
      const encryptions = childNamed(profile, 'encryption');
      if (dhGroups && valuesOf(dhGroups).some((v) => WEAK_IKE_DH.has(v))) {
        issues.push('weak DH groups (group1, group2 or group5)');
      }
      if (hashes && valuesOf(hashes).some((v) => WEAK_IKE_HASH.has(v))) {
        issues.push('weak hash algorithms (MD5 or SHA-1)');
      }
      if (encryptions && valuesOf(encryptions).some((v) => WEAK_IKE_ENCRYPTION.has(v))) {
        issues.push('weak encryption (DES or 3DES)');
      }

      if (issues.length > 0) {
        findings.push(offenderResult('PAN-VPN-001', profile, `IKE crypto profile "${profile.id}" uses ${issues.join(', ')}. Use AES, SHA-256 or stronger and DH group 14 or higher.`, 'error'));
      }
    }

    if (findings.length > 0) return findings;
    return passResult('PAN-VPN-001', node, 'IKE crypto profiles in use have strong algorithms.');
  },
};

const WEAK_ESP_ENCRYPTION = new Set(['des', '3des', 'null']);

/**
 * PAN-VPN-002: IPSec crypto profiles should use strong algorithms
 *
 * Only profiles used by a tunnel are judged; an auto-key tunnel that names
 * no profile uses the predefined "default" profile (which includes 3DES).
 */
export const IpsecCryptoStrong: IRule = {
  id: 'PAN-VPN-002',
  selector: 'network',
  vendor: 'paloalto-panos',
  category: 'VPN',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Use AES-GCM encryption in IPSec crypto profiles for authenticated encryption.',
    security: {
      cwe: ['CWE-327'],
    },
    tags: generalTags('encryption', 'vpn'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const profiles = childNamed(childNamed(childNamed(node, 'ike'), 'crypto-profiles'), 'ipsec-crypto-profiles');
    if (!profiles) {
      return passResult('PAN-VPN-002', node, 'No IPSec crypto profiles configured.');
    }

    const tunnels = childNamed(childNamed(node, 'tunnel'), 'ipsec')?.children ?? [];
    const implicitDefault = tunnels.some((tunnel) => {
      const autoKey = childNamed(tunnel, 'auto-key');
      return autoKey !== undefined && valueOf(autoKey, 'ipsec-crypto-profile') === undefined;
    });
    const used = usedProfileNames(context.getAst?.() ?? [node], 'ipsec-crypto-profile', implicitDefault);

    const findings: RuleResult[] = [];
    for (const profile of profiles.children) {
      const profileName = profile.params[0];
      if (!profileName || !used.has(profileName)) continue;
      const encryption = childNamed(childNamed(profile, 'esp'), 'encryption');
      if (encryption && valuesOf(encryption).some((v) => WEAK_ESP_ENCRYPTION.has(v))) {
        findings.push(
          offenderResult('PAN-VPN-002', profile, `IPSec crypto profile "${profile.id}" uses weak encryption (DES, 3DES or NULL).`, 'error')
        );
      }
    }

    if (findings.length > 0) return findings;
    return passResult('PAN-VPN-002', node, 'IPSec crypto profiles in use have strong algorithms.');
  },
};

// ============================================================================
// Zone Protection Detailed Rules
// ============================================================================

/** Zone protection profiles under `network profiles`. */
const zoneProtectionProfiles = (node: ConfigNode): ConfigNode[] =>
  childNamed(node, 'zone-protection-profile')?.children ?? [];

/**
 * PAN-DOS-001: Zone protection profiles should have flood protection enabled
 *
 * `flood tcp-syn enable no` is a warning. PAN-OS documents no default for
 * `enable`, and the web interface writes it explicitly, so a profile that
 * leaves it unset gets an info hint (see docs/vendor-defaults.md).
 */
export const ZoneFloodProtection: IRule = {
  id: 'PAN-DOS-001',
  selector: 'profiles',
  vendor: 'paloalto-panos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable flood protection (SYN, UDP, ICMP) in Zone Protection Profiles.',
    security: {
      cwe: ['CWE-770'],
    },
    tags: generalTags('dos', 'availability'),
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const profiles = zoneProtectionProfiles(node);
    if (profiles.length === 0) {
      return passResult('PAN-DOS-001', node, 'No zone protection profiles configured.');
    }

    const findings: RuleResult[] = [];
    for (const profile of profiles) {
      const synEnable = valueOf(childNamed(childNamed(profile, 'flood'), 'tcp-syn'), 'enable');
      if (synEnable === 'no') {
        findings.push(
          offenderResult('PAN-DOS-001', profile, `Zone Protection Profile "${profile.id}" disables SYN flood protection.`, 'warning')
        );
      } else if (synEnable !== 'yes') {
        findings.push(
          offenderResult(
            'PAN-DOS-001',
            profile,
            `Zone Protection Profile "${profile.id}" does not set SYN flood protection; set "flood tcp-syn enable yes" explicitly.`,
            'info'
          )
        );
      }
    }

    if (findings.length > 0) return findings;
    return passResult('PAN-DOS-001', node, 'Zone protection profiles enable SYN flood protection.');
  },
};

/**
 * Reconnaissance protection entries in a profile's `scan` block (8001 TCP
 * port scan, 8002 host sweep, 8003 UDP port scan) that act on a scan: the
 * action defaults to alert; `allow` takes no action.
 */
const activeScanEntries = (profile: ConfigNode): ConfigNode[] =>
  (childNamed(profile, 'scan')?.children ?? []).filter((entry) => {
    if (keywordOf(entry) === 'white-list') return false;
    const action = childNamed(entry, 'action');
    if (!action) return true;
    const value = action.children.length > 0 ? action.children.map(keywordOf)[0] : valuesOf(action)[0];
    return value !== 'allow';
  });

/**
 * PAN-DOS-002: Zone protection profiles should have reconnaissance protection
 */
export const ZoneReconProtection: IRule = {
  id: 'PAN-DOS-002',
  selector: 'profiles',
  vendor: 'paloalto-panos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable reconnaissance protection (port scans, host sweeps) in Zone Protection Profiles.',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const profiles = zoneProtectionProfiles(node);
    if (profiles.length === 0) {
      return passResult('PAN-DOS-002', node, 'No zone protection profiles configured.');
    }

    const findings: RuleResult[] = [];
    for (const profile of profiles) {
      if (activeScanEntries(profile).length === 0) {
        findings.push(
          offenderResult(
            'PAN-DOS-002',
            profile,
            `Zone Protection Profile "${profile.id}" does not have reconnaissance protection enabled.`,
            'warning'
          )
        );
      }
    }

    if (findings.length > 0) return findings;
    return passResult('PAN-DOS-002', node, 'Zone protection profiles have reconnaissance protection enabled.');
  },
};

// ============================================================================
// User-ID Security Rules
// ============================================================================

/** Zone names that suggest an untrusted, external zone (whole words). */
const UNTRUST_ZONE_WORDS = new Set(['untrust', 'untrusted', 'external', 'internet', 'outside', 'wan']);

const looksUntrusted = (zoneName: string): boolean =>
  zoneName
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .some((word) => UNTRUST_ZONE_WORDS.has(word.replace(/\d+$/, '')));

/**
 * PAN-UID-001: User-ID should not be enabled on untrust zones
 */
export const UserIdUntrustZone: IRule = {
  id: 'PAN-UID-001',
  selector: 'zone',
  vendor: 'paloalto-panos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable User-ID on untrust/external zones to prevent credential exposure.',
    security: {
      cwe: ['CWE-200'],
    },
    tags: generalTags('user-id', 'exposure'),
  },
  check: (node: ConfigNode): RuleCheckResult => {
    if (node.children.length === 0) {
      return passResult('PAN-UID-001', node, 'No zones configured.');
    }

    const findings: RuleResult[] = [];
    for (const zone of node.children) {
      const userId =
        valueOf(zone, 'enable-user-identification') ?? valueOf(childNamed(zone, 'network'), 'enable-user-identification');
      if (userId === 'yes' && looksUntrusted(nameOf(zone))) {
        findings.push(
          offenderResult(
            'PAN-UID-001',
            zone,
            `Zone "${zone.id}" appears to be an untrust zone but has User-ID enabled. This exposes credentials to external networks.`,
            'error'
          )
        );
      }
    }

    if (findings.length > 0) return findings;
    return passResult('PAN-UID-001', node, 'User-ID is not enabled on untrust zones.');
  },
};

// ============================================================================
// High Availability Detailed Rules
// ============================================================================

/**
 * `deviceconfig high-availability` when HA is on (`haIsOn`, as for PAN-HA-001)
 * and has a group, the block these rules read links and monitoring from.
 */
const enabledHa = (deviceconfig: ConfigNode): ConfigNode | undefined => {
  const ha = haIsOn(deviceconfig);
  return ha && childNamed(ha, 'group') ? ha : undefined;
};

/** The message of PAN-HA-002 and PAN-HA-003 when they have nothing to judge. */
const haNotJudged = (deviceconfig: ConfigNode): string =>
  haIsOn(deviceconfig) ? 'High Availability has no "group" block; not judged.' : `${haOffReason(deviceconfig)}; not judged.`;

/**
 * A block of the HA group: `group { NAME {...} }` on PAN-OS 8.1 and later,
 * `group { <id> { NAME {...} } }` before.
 */
const haGroupBlock = (ha: ConfigNode, name: string): ConfigNode | undefined => {
  const group = childNamed(ha, 'group');
  if (!group) return undefined;
  return childNamed(group, name) ?? group.children.map((entry) => childNamed(entry, name)).find((b) => b !== undefined);
};

/**
 * PAN-HA-002: HA should have backup links configured
 *
 * Either an HA1 backup link or heartbeat backup (over the management port)
 * keeps the peers from losing each other, and splitting, when HA1 fails.
 */
export const HABackupLinks: IRule = {
  id: 'PAN-HA-002',
  selector: 'deviceconfig',
  vendor: 'paloalto-panos',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure an HA1-backup link, or enable heartbeat-backup in the HA election options.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ha = enabledHa(node);
    if (!ha) {
      return passResult('PAN-HA-002', node, haNotJudged(node));
    }

    const ha1Backup = childNamed(childNamed(ha, 'interface'), 'ha1-backup');
    const heartbeatBackup = valueOf(haGroupBlock(ha, 'election-option'), 'heartbeat-backup') === 'yes';
    if ((ha1Backup && ha1Backup.children.length > 0) || heartbeatBackup) {
      return passResult('PAN-HA-002', node, 'HA control link has a backup.');
    }

    return {
      passed: false,
      message: 'Neither an HA1-backup link nor heartbeat backup is configured; losing HA1 can make both peers active.',
      ruleId: 'PAN-HA-002',
      nodeId: node.id,
      level: 'warning',
      loc: locOf(ha),
    };
  },
};

/** A link or path group that is not switched off (`enabled` defaults to yes). */
const isOn = (block: ConfigNode | undefined): block is ConfigNode =>
  block !== undefined && valueOf(block, 'enabled') !== 'no';

/** Link and path monitoring are off unless `enabled yes`. */
const isEnabled = (block: ConfigNode | undefined): block is ConfigNode =>
  block !== undefined && valueOf(block, 'enabled') === 'yes';

/**
 * PAN-HA-003: HA should have link or path monitoring configured
 *
 * Without either, a failover happens only when the active peer itself fails,
 * not when its links or upstream paths do.
 */
export const HAMonitoring: IRule = {
  id: 'PAN-HA-003',
  selector: 'deviceconfig',
  vendor: 'paloalto-panos',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure link-monitoring and path-monitoring for automatic failover.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ha = enabledHa(node);
    if (!ha) {
      return passResult('PAN-HA-003', node, haNotJudged(node));
    }

    const monitoring = haGroupBlock(ha, 'monitoring');
    const linkMonitoring = childNamed(monitoring, 'link-monitoring');
    const pathMonitoring = childNamed(monitoring, 'path-monitoring');
    const hasLinks =
      isEnabled(linkMonitoring) &&
      (childNamed(linkMonitoring, 'link-group')?.children ?? []).some(
        (group) => isOn(group) && childNamed(group, 'interface') !== undefined
      );
    const hasPaths =
      isEnabled(pathMonitoring) && (childNamed(pathMonitoring, 'path-group')?.children ?? []).some((group) => group.children.length > 0);

    if (hasLinks || hasPaths) {
      return passResult('PAN-HA-003', node, 'HA link or path monitoring is configured.');
    }

    return {
      passed: false,
      message: 'Neither link monitoring nor path monitoring is configured; HA fails over only when the active peer itself fails.',
      ruleId: 'PAN-HA-003',
      nodeId: node.id,
      level: 'warning',
      loc: locOf(ha),
    };
  },
};

// ============================================================================
// Logging and Monitoring Rules
// ============================================================================

/** Statements that forward logs off the device to a syslog server, HTTP server (SIEM) or Panorama. */
const forwardsLogs = (statement: ConfigNode): boolean => {
  if (statement.children.length > 0) return false;
  const keyword = keywordOf(statement);
  if (keyword === 'send-syslog' || keyword === 'send-http') return valuesOf(statement).length > 0;
  return keyword === 'send-to-panorama' && valuesOf(statement)[0] === 'yes';
};

/**
 * PAN-LOG-001: Log forwarding should be configured for centralized logging
 *
 * PAN-OS keeps logs on the device unless a log forwarding profile or a
 * device log setting (system, config, User-ID, ...) forwards them. Forwarding
 * in `shared` or in a vsys counts.
 */
export const LogForwardingRequired: IRule = {
  id: 'PAN-LOG-001',
  selector: 'shared',
  vendor: 'paloalto-panos',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure log forwarding to syslog server, Panorama, or SIEM for centralized logging.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (inTemplate(node, context)) {
      return passResult('PAN-LOG-001', node, TEMPLATE_CONTENT);
    }
    const logSettings = descendantsOf(context.getAst?.() ?? [node]).filter(
      (n) => n.children.length > 0 && keywordOf(n) === 'log-settings'
    );
    if (logSettings.some((settings) => descendantsOf(settings.children).some(forwardsLogs))) {
      return passResult('PAN-LOG-001', node, 'Log forwarding is configured.');
    }

    return {
      passed: false,
      message: 'Logs are not forwarded off the device. Forward logs to a syslog server, Panorama or a SIEM.',
      ruleId: 'PAN-LOG-001',
      nodeId: node.id,
      level: 'warning',
      loc: locOf(childNamed(node, 'log-settings') ?? node),
    };
  },
};

// ============================================================================
// Content Update Rules
// ============================================================================

/**
 * The recurrence chosen for a content type in `update-schedule`, if any
 * (`none` is no schedule). The set display writes a lone choice as one
 * statement (`recurring real-time`), the brace display as a block.
 */
const scheduleOf = (updateSchedule: ConfigNode | undefined, contentType: string): string | undefined => {
  const recurring = childNamed(childNamed(updateSchedule, contentType), 'recurring');
  if (!recurring) return undefined;
  const choices = recurring.children.length > 0 ? recurring.children.map(keywordOf) : valuesOf(recurring);
  const recurrence = choices.find((k) => k !== 'sync-to-peer' && k !== 'threshold');
  return recurrence === 'none' ? undefined : recurrence;
};

/**
 * The `action` of the schedule of a content type (`download-and-install` or
 * `download-only`), lower-cased: the last `action` of the recurrence, as a
 * statement of its block (brace and XML display) or a word of the statement
 * itself (set display). Undefined when the recurrence has none.
 * Palo Alto: "Download Only" downloads the scheduled update, which then must be
 * installed manually; "Download and Install" installs it.
 */
const actionOf = (updateSchedule: ConfigNode | undefined, contentType: string): string | undefined => {
  const recurring = childNamed(childNamed(updateSchedule, contentType), 'recurring');
  if (!recurring) return undefined;
  const tokens = descendantsOf([recurring])
    .flatMap((n) => n.params.join(' ').replace(/[[\]]/g, ' ').split(/\s+/))
    .map((t) => t.toLowerCase());
  const at = tokens.lastIndexOf('action');
  return at >= 0 ? tokens[at + 1] : undefined;
};

/**
 * PAN-UPD-001: Dynamic content updates should be scheduled
 *
 * A schedule with `action download-only` for threats, anti-virus or WildFire
 * is reported like a missing one: the content is downloaded and must be
 * installed manually. A recurrence with no `action` is reported too (PAN-OS
 * documents no default); WildFire `real-time` has no action.
 */
export const ContentUpdatesScheduled: IRule = {
  id: 'PAN-UPD-001',
  selector: 'deviceconfig',
  vendor: 'paloalto-panos',
  category: 'Security-Profiles',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Schedule automatic updates for Threat Prevention, Antivirus, and WildFire content.',
    security: {
      cwe: ['CWE-693'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const system = findStanza(node, 'system');
    if (!system) {
      return passResult('PAN-UPD-001', node, 'System configuration not present.');
    }

    const updateSchedule = childNamed(system, 'update-schedule');
    if (!updateSchedule && inTemplate(node, context)) {
      return passResult('PAN-UPD-001', node, 'Panorama template does not push update schedules.');
    }
    const contentTypes: ReadonlyArray<readonly [string, string]> = [
      ['threats', 'Threat Prevention (Apps + Threats)'],
      ['anti-virus', 'Antivirus'],
      ['wildfire', 'WildFire'],
    ];
    const missing = contentTypes
      .filter(([type]) => scheduleOf(updateSchedule, type) === undefined)
      .map(([, label]) => label);

    const scheduled = contentTypes.filter(([type]) => scheduleOf(updateSchedule, type) !== undefined);
    const downloadOnly = scheduled
      .filter(([type]) => actionOf(updateSchedule, type) === 'download-only')
      .map(([, label]) => label);
    const noAction = scheduled
      .filter(([type]) => scheduleOf(updateSchedule, type) !== 'real-time' && actionOf(updateSchedule, type) === undefined)
      .map(([, label]) => label);

    if (missing.length > 0 || downloadOnly.length > 0 || noAction.length > 0) {
      const parts: string[] = [];
      if (missing.length > 0) parts.push(`Content updates are not scheduled for: ${missing.join(', ')}.`);
      if (downloadOnly.length > 0) {
        parts.push(
          `Content updates are downloaded but not installed automatically ("action download-only") for: ${downloadOnly.join(', ')}. Use "download-and-install".`
        );
      }
      if (noAction.length > 0) {
        parts.push(
          `Content updates have no "action" set for: ${noAction.join(', ')}. PAN-OS documents no default, so whether they are installed is not known. Set "download-and-install".`
        );
      }
      return {
        passed: false,
        message: parts.join(' '),
        ruleId: 'PAN-UPD-001',
        nodeId: node.id,
        level: 'warning',
        loc: locOf(updateSchedule ?? system),
      };
    }

    if (scheduleOf(updateSchedule, 'wildfire') !== 'real-time') {
      return {
        passed: false,
        message: 'WildFire updates are scheduled but not in real time. Consider "wildfire recurring real-time" (PAN-OS 10.0 and later).',
        ruleId: 'PAN-UPD-001',
        nodeId: node.id,
        level: 'info',
        loc: locOf(childNamed(updateSchedule, 'wildfire') ?? system),
      };
    }

    return passResult('PAN-UPD-001', node, 'Content updates are properly scheduled.');
  },
};

// ============================================================================
// Additional Profile Rules
// ============================================================================

/**
 * PAN-PROF-006: File Blocking profile should be configured
 *
 * A File Blocking profile defined anywhere, or a reference to one (the
 * predefined "basic file blocking" and "strict file blocking" are not in the
 * configuration), satisfies the rule.
 */
export const FileBlockingRequired: IRule = {
  id: 'PAN-PROF-006',
  selector: 'profiles',
  vendor: 'paloalto-panos',
  category: 'Security-Profiles',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure at least one File Blocking profile to block dangerous file types.',
    security: {
      cwe: ['CWE-693'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleResult =>
    checkProfileType(
      'PAN-PROF-006',
      'file-blocking',
      node,
      context,
      'No File Blocking profile is configured. Consider blocking dangerous file types (exe, dll, bat, etc.).',
      'File Blocking profile is configured.'
    ),
};

// ============================================================================
// Export all Palo Alto PAN-OS rules
// ============================================================================

export const allPaloAltoRules: IRule[] = [
  HostnameRequired,
  NtpRequired,
  DnsRequired,
  ManagementAccessRestricted,
  LoginBannerRequired,
  SecurityRuleLogging,
  SecurityProfileRequired,
  NoAnyApplication,
  NoOverlyPermissiveRules,
  SecurityRuleDescription,
  ZoneProtectionRequired,
  WildfireRequired,
  UrlFilteringRequired,
  AntiVirusRequired,
  AntiSpywareRequired,
  VulnerabilityProtectionRequired,
  NatRuleDescription,
  HARecommended,
  VirtualRouterDefaultRoute,
  // Ported rules
  PasswordComplexityRequired,
  SnmpSecurityRequired,
  InterfaceManagementSecure,
  PanMgmtServiceCleartext,
  DecryptionTlsMinVersion,
  DecryptionRuleDescription,
  IkeCryptoStrong,
  IpsecCryptoStrong,
  ZoneFloodProtection,
  ZoneReconProtection,
  UserIdUntrustZone,
  HABackupLinks,
  HAMonitoring,
  LogForwardingRequired,
  ContentUpdatesScheduled,
  FileBlockingRequired,
];
