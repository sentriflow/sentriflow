// packages/rules-default/src/nokia/sros-rules.ts
// Nokia SR OS specific rules

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context } from '@sentriflow/core';
import { startsWithIgnoreCase, locOf, defineFact, documentOf, ConfigDocument, lexLine } from '@sentriflow/core';
import {
  hasChildCommand,
  getChildCommand,
  getAdminState,
  isAdminStateEnabled,
  isAdminStateDisabled,
  isEnabled,
  isPhysicalPort,
  isLagPort,
  isSystemInterface,
  hasDescription,
  getDescription,
  getSystemName,
  hasIpAddress,
  getIpAddress,
  hasBgpRouterId,
  getBgpRouterId,
  hasSap,
  isSnmpEnabled,
  hasNtpServer,
  isSshEnabled,
  isTelnetEnabled,
  hasAuthentication,
  getInterfaceName,
  getRouterName,
  hasPeerDescription,
  getServiceType,
  getServiceId,
  hasCustomer,
} from '@sentriflow/core/helpers/nokia';
import { absentFinding, judgeOnce } from '../common/whole-config';
import {
  ANY_WORD,
  isPlaceholderSecret,
  judgeWholeConfig,
  maskedFindingPath,
  maskSecretLine,
  NUMBER,
  quotedOwnWords,
  secretValueEnd,
  walkStatements,
  type SecretFinding,
  type Trailer,
} from '../common/secret-storage';

// ============================================================================
// Configuration tree helpers
// ============================================================================

/** A node's parent in the parsed configuration (undefined at the top level or without an AST). */
const parsedParentOf = (context: Context | undefined, node: ConfigNode): ConfigNode | undefined =>
  documentOf(context)?.enclosing(node);

/**
 * Whether a node sits directly under a parent whose first word is one of
 * `parents` (or at the top level, or without an AST to tell). The same
 * keyword elsewhere only references the object (`group "X"` under an MD-CLI
 * BGP neighbor) or configures something else.
 */
const isDefinedUnder = (
  context: Context | undefined,
  node: ConfigNode,
  parents: readonly string[]
): boolean => {
  const parent = parsedParentOf(context, node);
  if (!parent) return true;
  return parents.includes((parent.id.split(/\s+/)[0] ?? '').toLowerCase());
};

/**
 * The base router blocks (`router`, `router Base`, `router "Base"`) at the
 * top level or under `configure`; classic output can repeat the block.
 */
const baseRoutersFact = defineFact('nokia-sros/base-routers', (doc): ConfigNode[] => {
  const found: ConfigNode[] = [];
  const walk = (nodes: readonly ConfigNode[]): void => {
    for (const n of nodes) {
      if (n.type === 'virtual_root' || /^configure$/i.test(n.id.trim())) walk(n.children);
      else if (/^router(\s+"?base"?)?$/i.test(n.id.trim())) found.push(n);
    }
  };
  walk(doc.roots);
  return found;
});

/** Passing result for a node that references, rather than defines, what a rule checks. */
const referencePass = (ruleId: string, node: ConfigNode, message: string): RuleResult => ({
  passed: true,
  message,
  ruleId,
  nodeId: node.id,
  level: 'info',
  loc: node.loc,
});

// ============================================================================
// System Configuration Rules
// ============================================================================

/**
 * Every `system` block defined under `configure` (or at the top level).
 * Classic CLI `admin display-config` writes one `system` section per topic
 * (system, security, login control, ...), so a setting in any of them counts.
 */
const systemBlocksFact = defineFact('nokia-sros/system-blocks', (doc): ConfigNode[] => {
  const found: ConfigNode[] = [];
  const walk = (n: ConfigNode): void => {
    if (n.type === 'section' && /^system$/i.test(n.id) && isDefinedUnder({ doc }, n, ['configure'])) {
      found.push(n);
    }
    n.children.forEach(walk);
  };
  doc.roots.forEach(walk);
  return found;
});

/**
 * The node's system configuration: every `system` block defined under
 * `configure` (or at the top level). Without an AST, only `node`.
 */
const systemBlocksOf = (context: Context | undefined, node: ConfigNode): ConfigNode[] => {
  const doc = documentOf(context);
  if (!doc) return [node];
  const blocks = doc.memo(systemBlocksFact);
  return blocks.includes(node) ? blocks : [node];
};

/**
 * Passing result for a block after the first of the merged system context:
 * the first block reports the verdict for all of them.
 */
const mergedPass = (ruleId: string, node: ConfigNode, first: ConfigNode): RuleResult => ({
  passed: true,
  message: `Judged with the first block (line ${first.loc.startLine + 1}).`,
  ruleId,
  nodeId: node.id,
  level: 'info',
  loc: node.loc,
});

/**
 * NOKIA-SYS-001: System name must be configured
 */
export const SystemNameRequired: IRule = {
  id: 'NOKIA-SYS-001',
  selector: 'system',
  vendor: 'nokia-sros',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure system name using: system > name "<hostname>"',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    // The node's system is configured under configure; `service > system`
    // holds service-wide settings
    if (!isDefinedUnder(context, node, ['configure'])) {
      return referencePass('NOKIA-SYS-001', node, 'Not the system configuration.');
    }

    // Judge the merged system context once, at its first block
    const blocks = systemBlocksOf(context, node);
    const first = blocks[0] ?? node;
    if (first !== node) return mergedPass('NOKIA-SYS-001', node, first);

    const name = blocks.map(getSystemName).find((n) => n !== undefined && n.length > 0);
    if (!name) {
      return {
        passed: false,
        message: 'System name is not configured.',
        ruleId: 'NOKIA-SYS-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `System name is configured: ${name}`,
      ruleId: 'NOKIA-SYS-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * NOKIA-SYS-002: SNMP should be enabled with proper configuration
 */
export const SnmpConfigured: IRule = {
  id: 'NOKIA-SYS-002',
  selector: 'snmp',
  vendor: 'nokia-sros',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure SNMP with admin-state enable for network monitoring.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    // `snmp` under security (communities, USM, views), a local user or a
    // VPRN configures SNMP access, not the SNMP agent
    const parent = parsedParentOf(context, node);
    const parentWord = (parent?.id.split(/\s+/)[0] ?? '').toLowerCase();
    if (['security', 'user', 'vprn'].includes(parentWord)) {
      return referencePass('NOKIA-SYS-002', node, 'SNMP access settings, not the SNMP agent.');
    }

    // The SNMP agent is enabled by default (MD-CLI `admin-state enable`,
    // classic `no shutdown`; docs/vendor-defaults.md)
    const state = getAdminState(node);
    if (state === 'disable') {
      return {
        passed: false,
        message: 'SNMP is not enabled. Enable for network monitoring.',
        ruleId: 'NOKIA-SYS-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: state ? 'SNMP is enabled.' : 'SNMP is enabled (default admin-state enable).',
      ruleId: 'NOKIA-SYS-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * NOKIA-SYS-003: NTP should be enabled with a server for time synchronization
 *
 * Judges the `system time ntp` block: NTP runs only with `admin-state enable`
 * (MD-CLI default: disable; classic `no shutdown`) and needs a `server` as its
 * time source. A whole configuration with no `time ntp` block at all gets one
 * absent warning at its first statement. Whole means a `system` block that
 * names the node (`name "PE1"`), or a `system` > `security` block with the node's local users (`user-params`,
 * classic `user "<name>"`): the lab exports of SR OS 26.3 in the corpus have no
 * node name but always have the users. An editor selection (source `snippet`) is
 * never whole.
 */
export const NtpRequired: IRule = {
  id: 'NOKIA-SYS-003',
  scope: 'config',
  vendor: 'nokia-sros',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Enable NTP with a time source: time > ntp > admin-state enable (classic: no shutdown) and server <ip-address>',
  },
  check: judgeOnce(
    (_statements, anchor, context) => {
      const tree = treeOf(context, anchor);
      const ntpBlocks = tree.lines.filter(
        (n) => keyOf(n).toLowerCase() === 'ntp' && parentWord(tree, n) === 'time' && grandparentWord(tree, tree.parent.get(n)) === 'system'
      );
      const first = ntpBlocks[0];
      if (!first) {
        const sntp = tree.lines.some(
          (n) => keyOf(n).toLowerCase() === 'sntp' && parentWord(tree, n) === 'time' && grandparentWord(tree, tree.parent.get(n)) === 'system'
        );
        return absentFinding(
          'NOKIA-SYS-003',
          anchor,
          'warning',
          sntp
            ? 'NTP is not configured ("system time ntp" is missing); the "system time sntp" block is SNTP, which this rule does not count as NTP. Time synchronization is critical for logging and security.'
            : 'NTP is not configured ("system time ntp" is missing). Time synchronization is critical for logging and security.', context
        );
      }
      // The last administrative state line decides, else the MD-CLI default (disable)
      let enabled = false;
      for (const block of ntpBlocks) enabled = lastAdminState(tree, block) ?? enabled;
      if (!enabled) {
        return nfail(
          'NOKIA-SYS-003',
          first,
          'warning',
          'NTP is configured but not enabled: "admin-state enable" (classic CLI: "no shutdown") is not set under "time ntp", so the node does not synchronise its clock.', context
        );
      }
      if (!ntpBlocks.some((block) => kidsOf(tree, block).some((c) => wordOf(c) === 'server'))) {
        return nfail('NOKIA-SYS-003', first, 'warning', 'NTP is enabled but no "server" is configured under "time ntp", so it has no time source.', context);
      }
      return npass('NOKIA-SYS-003', first, 'NTP is enabled and a server is configured.', context);
    },
    {
      wholeMarker: /^name\s+\S/i,
      markerParent: /^system$/i,
      // Every node also exports its local users under `system security`: MD-CLI `user-params`, classic `user "<name>"`
      alsoMarkers: [{ marker: /^(?:user-params|user\s+\S+)$/i, parent: /^security$/i, grandparent: /^system$/i }],
      searchNested: true,
    }
  ),
};

// ============================================================================
// Port Configuration Rules
// ============================================================================

/**
 * A port is configured in its own block directly under `configure`;
 * `port 1/1/1` under a router interface or a LAG (a block in MD-CLI) only
 * references it.
 */
const isPortReference = (context: Context | undefined, node: ConfigNode): boolean =>
  node.type !== 'section' || !isDefinedUnder(context, node, ['configure']);

/**
 * NOKIA-PORT-001: Physical ports should have descriptions
 */
export const PortDescriptionRequired: IRule = {
  id: 'NOKIA-PORT-001',
  selector: 'port',
  vendor: 'nokia-sros',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add description to port: port X/Y/Z > description "<description>"',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const portName = node.id.replace(/^port\s+/i, '').trim();

    // `port 1/1/1` under a router interface or LAG references a port; only
    // the port's own configuration block can carry its description
    if (isPortReference(context, node)) {
      return referencePass('NOKIA-PORT-001', node, 'Port reference, not a port configuration block.');
    }

    // Only check physical ports
    if (!isPhysicalPort(portName)) {
      return {
        passed: true,
        message: 'Not a physical port, description optional.',
        ruleId: 'NOKIA-PORT-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // A connector in breakout mode carries no traffic itself; its breakout
    // ports (`1/1/c1/1`) are described
    const breakout = node.children.find((child) => /^connector$/i.test(child.id));
    if (breakout?.children.some((child) => /^breakout\s/i.test(child.id))) {
      return {
        passed: true,
        message: `Port ${portName} is a breakout connector; its breakout ports carry the descriptions.`,
        ruleId: 'NOKIA-PORT-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Skip disabled ports: MD-CLI `admin-state disable`, classic `shutdown`,
    // or no state at all (ports are disabled until enabled;
    // docs/vendor-defaults.md)
    const state = getAdminState(node);
    if (state !== 'enable') {
      return {
        passed: true,
        message: state
          ? 'Port is disabled, description optional.'
          : 'Port is disabled (no admin-state: ports are disabled until enabled), description optional.',
        ruleId: 'NOKIA-PORT-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!hasDescription(node)) {
      return {
        passed: false,
        message: `Port ${portName} is enabled but has no description.`,
        ruleId: 'NOKIA-PORT-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Port ${portName} has description: ${getDescription(node)}`,
      ruleId: 'NOKIA-PORT-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * NOKIA-PORT-002: Physical ports should have admin-state explicitly configured
 */
export const PortAdminStateRequired: IRule = {
  id: 'NOKIA-PORT-002',
  selector: 'port',
  vendor: 'nokia-sros',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure admin-state for port: port X/Y/Z > admin-state enable',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const portName = node.id.replace(/^port\s+/i, '').trim();

    if (isPortReference(context, node)) {
      return referencePass('NOKIA-PORT-002', node, 'Port reference, not a port configuration block.');
    }

    // Only check physical ports
    if (!isPhysicalPort(portName)) {
      return {
        passed: true,
        message: 'Not a physical port.',
        ruleId: 'NOKIA-PORT-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // MD-CLI `admin-state`, classic CLI `[no] shutdown`
    if (getAdminState(node) === undefined) {
      return {
        passed: false,
        message: `Port ${portName} does not have explicit admin-state configuration.`,
        ruleId: 'NOKIA-PORT-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Port ${portName} has admin-state configured.`,
      ruleId: 'NOKIA-PORT-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Router Interface Rules
// ============================================================================

/**
 * An `interface` under a protocol (OSPF area, MPLS, RSVP, LDP, IS-IS, ...)
 * only enables the protocol on a router interface; interfaces themselves are
 * configured under `router`, `vprn` or `ies`.
 */
const isProtocolInterfaceReference = (context: Context | undefined, node: ConfigNode): boolean => {
  const parent = parsedParentOf(context, node);
  if (!parent) return false;
  const word = (parent.id.split(/\s+/)[0] ?? '').toLowerCase();
  return !['router', 'vprn', 'ies'].includes(word);
};

/** Passing result for an interface reference under a protocol. */
const protocolReferencePass = (ruleId: string, node: ConfigNode): RuleResult => ({
  passed: true,
  message: 'Protocol interface reference, not a router or service interface.',
  ruleId,
  nodeId: node.id,
  level: 'info',
  loc: node.loc,
});

/**
 * NOKIA-IF-001: Router interfaces should have descriptions
 */
export const InterfaceDescriptionRequired: IRule = {
  id: 'NOKIA-IF-001',
  selector: 'interface',
  vendor: 'nokia-sros',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add description to interface: interface "<name>" > description "<description>"',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const interfaceName = getInterfaceName(node);

    if (isProtocolInterfaceReference(context, node)) {
      return protocolReferencePass('NOKIA-IF-001', node);
    }

    // Skip system interfaces
    if (isSystemInterface(interfaceName)) {
      return {
        passed: true,
        message: 'System interface, description optional.',
        ruleId: 'NOKIA-IF-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Skip disabled interfaces
    if (isAdminStateDisabled(node)) {
      return {
        passed: true,
        message: 'Interface is disabled, description optional.',
        ruleId: 'NOKIA-IF-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!hasDescription(node)) {
      return {
        passed: false,
        message: `Interface "${interfaceName}" has no description.`,
        ruleId: 'NOKIA-IF-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Interface "${interfaceName}" has description.`,
      ruleId: 'NOKIA-IF-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * Classic CLI sets unnumbered directly. MD-CLI names the source under ipv4 > unnumbered:
 * `ip-int-name`, `ip-address` or, outside a VPRN, `system` (Nokia SR OS 25.10 YANG).
 */
const unnumberedSource = (node: ConfigNode): string | undefined => {
  const classic = node.children.find((child) => /^unnumbered\s+\S/i.test(child.id));
  const ipv4 = node.children.find((child) => /^ipv4$/i.test(child.id));
  const unnumbered = ipv4?.children.find((child) => /^unnumbered$/i.test(child.id));
  if (!classic && unnumbered?.children.some((child) => /^system$/i.test(child.id))) return 'system';
  const setting = classic ?? unnumbered?.children.find((child) => /^(?:ip-int-name|ip-address)\s+\S/i.test(child.id));
  if (!setting) return undefined;
  const words = setting.words?.length ? setting.words : lexLine(setting.id).words;
  return words[1]?.text;
};

/**
 * NOKIA-IF-002: Router interfaces should have local or unnumbered addressing configured
 */
export const InterfaceAddressRequired: IRule = {
  id: 'NOKIA-IF-002',
  selector: 'interface',
  vendor: 'nokia-sros',
  category: 'IP-Addressing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation:
      'Configure a local address with address <ip-prefix> (classic CLI) or ipv4 > primary > address <ip> and prefix-length <n> (MD-CLI). For an unnumbered link, use unnumbered <source> (classic CLI) or ipv4 > unnumbered > interface-name <source> (MD-CLI).',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const interfaceName = getInterfaceName(node);

    if (isProtocolInterfaceReference(context, node)) {
      return protocolReferencePass('NOKIA-IF-002', node);
    }

    // Skip disabled interfaces
    if (isAdminStateDisabled(node)) {
      return {
        passed: true,
        message: 'Interface is disabled, address configuration optional.',
        ruleId: 'NOKIA-IF-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!hasIpAddress(node)) {
      const source = unnumberedSource(node);
      if (source) {
        return referencePass('NOKIA-IF-002', node, `Interface "${interfaceName}" is unnumbered and uses "${source}" as its address source.`);
      }
      return {
        passed: false,
        message: `Interface "${interfaceName}" has no IP address configured.`,
        ruleId: 'NOKIA-IF-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Interface "${interfaceName}" has IP address: ${getIpAddress(node)}`,
      ruleId: 'NOKIA-IF-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// BGP Configuration Rules
// ============================================================================

/**
 * BGP routing instances live under a router or VPRN; `bgp` in a VPLS or
 * Epipe configures BGP auto-discovery/signalling for that service.
 */
const BGP_INSTANCE_PARENTS = ['router', 'vprn'] as const;

/**
 * NOKIA-BGP-001: BGP should have router-id configured
 */
export const BgpRouterIdRequired: IRule = {
  id: 'NOKIA-BGP-001',
  selector: 'bgp',
  vendor: 'nokia-sros',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure BGP router-id: bgp > router-id <ip-address>, or router-id on the router or VPRN',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isDefinedUnder(context, node, BGP_INSTANCE_PARENTS)) {
      return referencePass('NOKIA-BGP-001', node, 'Not a BGP routing instance.');
    }

    // Skip if BGP is disabled
    if (isAdminStateDisabled(node)) {
      return {
        passed: true,
        message: 'BGP is disabled.',
        ruleId: 'NOKIA-BGP-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // BGP uses its own router-id, else the router's (or VPRN's); a VPRN
    // without one inherits the base router's.
    const parent = parsedParentOf(context, node);
    const isVprn = (parent?.id.split(/\s+/)[0] ?? '').toLowerCase() === 'vprn';
    const baseRouters = (isVprn && documentOf(context)?.memo(baseRoutersFact)) || [];
    const routerIdSource = [node, parent, ...baseRouters].find(
      (source): source is ConfigNode => source !== undefined && hasBgpRouterId(source)
    );

    if (!routerIdSource) {
      return {
        passed: false,
        message: 'BGP router-id is not configured. Configure a stable router-id.',
        ruleId: 'NOKIA-BGP-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `BGP router-id is configured: ${getBgpRouterId(routerIdSource)}`,
      ruleId: 'NOKIA-BGP-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * NOKIA-BGP-002: BGP should be explicitly enabled
 */
export const BgpAdminStateRequired: IRule = {
  id: 'NOKIA-BGP-002',
  selector: 'bgp',
  vendor: 'nokia-sros',
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable BGP: bgp > admin-state enable',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isDefinedUnder(context, node, BGP_INSTANCE_PARENTS)) {
      return referencePass('NOKIA-BGP-002', node, 'Not a BGP routing instance.');
    }

    // BGP is enabled by default (MD-CLI `admin-state enable`;
    // docs/vendor-defaults.md); classic CLI always shows `[no] shutdown`
    const state = getAdminState(node);
    if (state === 'disable') {
      return {
        passed: false,
        message: 'BGP admin-state is not enabled.',
        ruleId: 'NOKIA-BGP-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: state ? 'BGP is enabled.' : 'BGP is enabled (default admin-state enable).',
      ruleId: 'NOKIA-BGP-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * NOKIA-BGP-003: BGP groups should have descriptions
 */
export const BgpGroupDescriptionRequired: IRule = {
  id: 'NOKIA-BGP-003',
  selector: 'group',
  vendor: 'nokia-sros',
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add description to BGP group: group "<name>" > description "<description>"',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    // A BGP group is defined under bgp; `group "X"` under an MD-CLI neighbor
    // only references it, and other protocols (RIP, ...) have groups too
    if (!isDefinedUnder(context, node, ['bgp'])) {
      return referencePass('NOKIA-BGP-003', node, 'Not a BGP group definition.');
    }

    if (!hasDescription(node)) {
      const groupName = node.id.replace(/^group\s+/i, '').trim();
      return {
        passed: false,
        message: `BGP group ${groupName} has no description.`,
        ruleId: 'NOKIA-BGP-003',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'BGP group has description.',
      ruleId: 'NOKIA-BGP-003',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// OSPF Configuration Rules
// ============================================================================

/**
 * NOKIA-OSPF-001: OSPF should be explicitly enabled
 */
export const OspfAdminStateRequired: IRule = {
  id: 'NOKIA-OSPF-001',
  selector: 'ospf',
  vendor: 'nokia-sros',
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable OSPF: ospf > admin-state enable',
  },
  check: (node: ConfigNode): RuleResult => {
    if (!isAdminStateEnabled(node)) {
      return {
        passed: false,
        message: 'OSPF admin-state is not enabled.',
        ruleId: 'NOKIA-OSPF-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'OSPF is enabled.',
      ruleId: 'NOKIA-OSPF-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * NOKIA-OSPF-002: OSPF areas should have at least one interface
 */
export const OspfAreaInterfaceRequired: IRule = {
  id: 'NOKIA-OSPF-002',
  selector: 'area',
  vendor: 'nokia-sros',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add interface to OSPF area: area X.X.X.X > interface "<name>"',
  },
  check: (node: ConfigNode): RuleResult => {
    const areaId = node.id.replace(/^area\s+/i, '').trim();

    const hasInterface = node.children.some((child) => startsWithIgnoreCase(child.id, 'interface'));

    if (!hasInterface) {
      return {
        passed: false,
        message: `OSPF area ${areaId} has no interfaces configured.`,
        ruleId: 'NOKIA-OSPF-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `OSPF area ${areaId} has interfaces configured.`,
      ruleId: 'NOKIA-OSPF-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Service Configuration Rules
// ============================================================================

/**
 * Services are defined under `service`; `vpls "<name>"` under a VPRN or IES
 * interface only binds that interface to a routed VPLS.
 */
const isServiceReference = (context: Context | undefined, node: ConfigNode): boolean =>
  !isDefinedUnder(context, node, ['service']);

const SERVICE_REFERENCE_MESSAGE = 'Service reference, not a service definition.';

/** A service's number (classic CLI `vpls 100`) or quoted name (MD-CLI `vpls "CUST-A"`). */
const serviceLabel = (node: ConfigNode): string =>
  getServiceId(node) ?? node.id.match(/^\S+\s+("[^"]*"|\S+)/)?.[1] ?? node.id;

/**
 * NOKIA-SVC-001: Services should have customer ID configured
 */
export const ServiceCustomerRequired: IRule = {
  id: 'NOKIA-SVC-001',
  selector: 'vpls',
  vendor: 'nokia-sros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Assign customer to service: vpls <id> > customer <customer-id>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const serviceId = serviceLabel(node);

    if (isServiceReference(context, node)) {
      return referencePass('NOKIA-SVC-001', node, SERVICE_REFERENCE_MESSAGE);
    }

    if (!hasCustomer(node)) {
      return {
        passed: false,
        message: `VPLS ${serviceId} does not have a customer assigned.`,
        ruleId: 'NOKIA-SVC-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `VPLS ${serviceId} has customer assigned.`,
      ruleId: 'NOKIA-SVC-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * NOKIA-SVC-002: VPRN services should have customer ID configured
 */
export const VprnCustomerRequired: IRule = {
  id: 'NOKIA-SVC-002',
  selector: 'vprn',
  vendor: 'nokia-sros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Assign customer to service: vprn <id> > customer <customer-id>',
  },
  check: (node: ConfigNode): RuleResult => {
    const serviceId = serviceLabel(node);

    if (!hasCustomer(node)) {
      return {
        passed: false,
        message: `VPRN ${serviceId} does not have a customer assigned.`,
        ruleId: 'NOKIA-SVC-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `VPRN ${serviceId} has customer assigned.`,
      ruleId: 'NOKIA-SVC-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * NOKIA-SVC-003: Services should have admin-state enabled
 */
export const ServiceAdminStateRequired: IRule = {
  id: 'NOKIA-SVC-003',
  selector: 'vpls',
  vendor: 'nokia-sros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable service: <service-type> <id> > admin-state enable',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const serviceId = serviceLabel(node);
    const serviceType = getServiceType(node);

    if (isServiceReference(context, node)) {
      return referencePass('NOKIA-SVC-003', node, SERVICE_REFERENCE_MESSAGE);
    }

    if (!isAdminStateEnabled(node)) {
      return {
        passed: false,
        message: `${serviceType?.toUpperCase() || 'Service'} ${serviceId} is not enabled.`,
        ruleId: 'NOKIA-SVC-003',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `${serviceType?.toUpperCase() || 'Service'} ${serviceId} is enabled.`,
      ruleId: 'NOKIA-SVC-003',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * NOKIA-SVC-004: Services should have at least one SAP configured
 */
export const ServiceSapRequired: IRule = {
  id: 'NOKIA-SVC-004',
  selector: 'vpls',
  vendor: 'nokia-sros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add SAP to service: vpls <id> > sap <port>:<vlan>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const serviceId = serviceLabel(node);

    if (isServiceReference(context, node)) {
      return referencePass('NOKIA-SVC-004', node, SERVICE_REFERENCE_MESSAGE);
    }

    // Skip disabled services
    if (isAdminStateDisabled(node)) {
      return {
        passed: true,
        message: 'Service is disabled.',
        ruleId: 'NOKIA-SVC-004',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!hasSap(node)) {
      return {
        passed: false,
        message: `VPLS ${serviceId} has no SAPs configured.`,
        ruleId: 'NOKIA-SVC-004',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `VPLS ${serviceId} has SAPs configured.`,
      ruleId: 'NOKIA-SVC-004',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Security Configuration Rules
// ============================================================================

interface SecurityBlocks {
  list: ConfigNode[];
  set: Set<ConfigNode>;
}

/**
 * The `security` sections of the merged system context, collected once per
 * configuration: collecting them for each one made NOKIA-SEC-001 quadratic.
 * The first system block asked about decides the merge, as it always has:
 * the slot is filled by the first call.
 */
/** The document of the context; without a tree, a document of the one node, which a check may judge on its own. */
const docOf = (context: Context | undefined, node: ConfigNode): ConfigDocument => documentOf(context) ?? ConfigDocument.of([node]);

const securityBlocksFact = defineFact('nokia-sros/security-blocks', (): { blocks?: SecurityBlocks } => ({}));

const securityBlocksOf = (context: Context | undefined, system: ConfigNode): SecurityBlocks => {
  const slot = docOf(context, system).memo(securityBlocksFact);
  if (!slot.blocks) {
    const list = systemBlocksOf(context, system)
      .flatMap((block) => block.children)
      .filter((child) => child.type === 'section' && /^security$/i.test(child.id));
    slot.blocks = { list, set: new Set(list) };
  }
  return slot.blocks;
};

/**
 * NOKIA-SEC-001: SSH should be enabled for secure management
 */
export const SshEnabled: IRule = {
  id: 'NOKIA-SEC-001',
  selector: 'security',
  vendor: 'nokia-sros',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable SSH for secure management access.',
    security: {
      cwe: ['CWE-319'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    // The security blocks of the merged system context are judged together,
    // once, at the first of them
    const parent = parsedParentOf(context, node);
    const securityBlocks = parent ? securityBlocksOf(context, parent) : undefined;
    const group = securityBlocks?.set.has(node) ? securityBlocks.list : [node];
    const first = group[0] ?? node;
    if (first !== node) return mergedPass('NOKIA-SEC-001', node, first);

    // The SSH server is on unless disabled (MD-CLI `server-admin-state
    // disable`, classic `server-shutdown`) in any of the blocks
    if (!group.every((block) => isSshEnabled(block))) {
      return {
        passed: false,
        message: 'SSH does not appear to be enabled. Enable SSH for secure management.',
        ruleId: 'NOKIA-SEC-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    const explicit = group.some((block) =>
      block.children
        .filter((child) => /^ssh$/i.test(child.id))
        .some((ssh) => ssh.children.some((child) => /^(server-admin-state\s+enable|no\s+server-shutdown)$/i.test(child.id)))
    );
    return {
      passed: true,
      message: explicit ? 'SSH is enabled.' : 'SSH is enabled (default server-admin-state enable).',
      ruleId: 'NOKIA-SEC-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * NOKIA-SEC-002: Telnet should be disabled
 */
export const TelnetDisabled: IRule = {
  id: 'NOKIA-SEC-002',
  selector: 'security',
  vendor: 'nokia-sros',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable Telnet for security. Use SSH instead.',
    security: {
      cwe: ['CWE-319'],
    },
  },
  check: (node: ConfigNode): RuleResult => {
    if (isTelnetEnabled(node)) {
      return {
        passed: false,
        message: 'Telnet appears to be enabled. Disable Telnet and use SSH for security.',
        ruleId: 'NOKIA-SEC-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Telnet is not enabled.',
      ruleId: 'NOKIA-SEC-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// LAG Configuration Rules
// ============================================================================

/** A LAG is defined under configure; `lag` under an MC-LAG peer only references it. */
const isLagReference = (context: Context | undefined, node: ConfigNode): boolean =>
  !isDefinedUnder(context, node, ['configure']);

/**
 * NOKIA-LAG-001: LAGs should have descriptions
 */
export const LagDescriptionRequired: IRule = {
  id: 'NOKIA-LAG-001',
  selector: 'lag',
  vendor: 'nokia-sros',
  category: 'Link-Aggregation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add description to LAG: lag <id> > description "<description>"',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const lagId = node.id.replace(/^lag\s+/i, '').trim();

    if (isLagReference(context, node)) {
      return referencePass('NOKIA-LAG-001', node, 'LAG reference, not a LAG definition.');
    }

    // Skip disabled LAGs
    if (isAdminStateDisabled(node)) {
      return {
        passed: true,
        message: 'LAG is disabled, description optional.',
        ruleId: 'NOKIA-LAG-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!hasDescription(node)) {
      return {
        passed: false,
        message: `LAG ${lagId} has no description.`,
        ruleId: 'NOKIA-LAG-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `LAG ${lagId} has description.`,
      ruleId: 'NOKIA-LAG-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * NOKIA-LAG-002: LAGs should have admin-state enabled
 */
export const LagAdminStateRequired: IRule = {
  id: 'NOKIA-LAG-002',
  selector: 'lag',
  vendor: 'nokia-sros',
  category: 'Link-Aggregation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable LAG: lag <id> > admin-state enable',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const lagId = node.id.replace(/^lag\s+/i, '').trim();

    if (isLagReference(context, node)) {
      return referencePass('NOKIA-LAG-002', node, 'LAG reference, not a LAG definition.');
    }

    if (!isAdminStateEnabled(node)) {
      return {
        passed: false,
        message: `LAG ${lagId} is not enabled.`,
        ruleId: 'NOKIA-LAG-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `LAG ${lagId} is enabled.`,
      ruleId: 'NOKIA-LAG-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Logging Configuration Rules
// ============================================================================

/**
 * NOKIA-LOG-001: Log destinations should be configured
 */
export const LogConfigured: IRule = {
  id: 'NOKIA-LOG-001',
  selector: 'log',
  vendor: 'nokia-sros',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure logging destinations: log > log-id <id>, syslog <id>, or snmp-trap-group <id>',
    security: {
      cwe: ['CWE-778'],
    },
    tags: [
      { type: 'general', label: 'logging' },
      { type: 'general', label: 'audit' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    // Logging is configured under configure; `log <id>` in a filter entry
    // only names the log that entry's matches go to
    if (!isDefinedUnder(context, node, ['configure'])) {
      return referencePass('NOKIA-LOG-001', node, 'Not the logging configuration.');
    }

    const hasLogDestination = node.children.some(
      (child) =>
        startsWithIgnoreCase(child.id, 'log-id') ||
        startsWithIgnoreCase(child.id, 'syslog') ||
        startsWithIgnoreCase(child.id, 'snmp-trap-group') ||
        startsWithIgnoreCase(child.id, 'file-id')
    );

    if (!hasLogDestination) {
      return {
        passed: false,
        message: 'No logging destinations configured. Configure logging for security and troubleshooting.',
        ruleId: 'NOKIA-LOG-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Logging destinations are configured.',
      ruleId: 'NOKIA-LOG-001',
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
// These rules read a tree rebuilt from line indentation (`treeOf`), which is
// the same for MD-CLI and classic CLI output. They were written when the SR OS
// schema did not keep the hierarchy; the parsed tree now matches this one for
// displayed configurations (MD-CLI braces, classic indentation and `exit`).
//
// Defaults are those of the SR OS 25.10 MD-CLI and classic CLI command
// references (docs/vendor-defaults.md, Nokia SR OS). In MD-CLI output an
// element at its default is not shown; classic output always shows
// `shutdown` / `no shutdown`.

/**
 * The statement's words (`id`: each run of spaces and tabs outside quoted
 * strings is one space) without a trailing `{`. The parser leaves the MD-CLI
 * `{` out of `id` in brace input; a line that ends in `{` in indentation input
 * keeps it there. No regex: one anchored at the end (`/\s*\{\s*$/`) is retried
 * at every position of a whitespace run, which is quadratic in a run inside a
 * quoted string of up to MAX_LINE_LENGTH.
 */
const keyOf = (node: ConfigNode): string =>
  node.id.endsWith('{') ? node.id.slice(0, -1).trimEnd() : node.id;

/** First word of a line, lower-cased. */
const wordOf = (node: ConfigNode): string => (keyOf(node).split(/\s+/)[0] ?? '').toLowerCase();

/** Second word of a line, without quotes (`group "EBGP"` -> `EBGP`). */
const nameOf = (node: ConfigNode): string => (keyOf(node).split(/\s+/)[1] ?? '').replace(/^"|"$/g, '');

const isCloser = (text: string): boolean => text === '}' || /^exit(\s+all)?$/i.test(text);

interface IndentTree {
  parent: Map<ConfigNode, ConfigNode | undefined>;
  children: Map<ConfigNode, ConfigNode[]>;
  /** Every line in configuration order. */
  lines: ConfigNode[];
}

const buildTree = (roots: ConfigNode[]): IndentTree => {
  const lines: ConfigNode[] = [];
  // A statement written after the `{` of a block on the block's own line
  // (`group "OLD" { admin-state disable }`) has the block's line and indent:
  // nesting by indent would make it a statement of the enclosing block. It
  // belongs to the block the parser put it in, and it opens no block for the
  // lines that follow. Rebuilt `info full-context` paths also share a line,
  // one level deeper each, so only a statement no deeper than its block counts.
  // A block opened that way keeps the statements of its later lines too
  // (`bgp { group "EBGP" {` then `admin-state disable`).
  const inline = new Map<ConfigNode, ConfigNode>();
  const collect = (n: ConfigNode, block?: ConfigNode): void => {
    const counted = n.type !== 'virtual_root' && n.type !== 'comment' && !isCloser(n.id);
    if (counted) {
      lines.push(n);
      if (block && (inline.has(block) || (block.loc.startLine === n.loc.startLine && block.indent >= n.indent))) inline.set(n, block);
    }
    for (const child of n.children) collect(child, counted ? n : block);
  };
  for (const root of roots) collect(root);
  lines.sort((a, b) => a.loc.startLine - b.loc.startLine);
  const parent = new Map<ConfigNode, ConfigNode | undefined>();
  const children = new Map<ConfigNode, ConfigNode[]>();
  const adopt = (up: ConfigNode, line: ConfigNode): void => {
    const siblings = children.get(up);
    if (siblings) siblings.push(line);
    else children.set(up, [line]);
  };
  const stack: ConfigNode[] = [];
  for (const line of lines) {
    const block = inline.get(line);
    if (block) {
      parent.set(line, block);
      adopt(block, line);
      continue;
    }
    while (stack.length > 0 && (stack[stack.length - 1]?.indent ?? -1) >= line.indent) stack.pop();
    const up = stack[stack.length - 1];
    parent.set(line, up);
    if (up) adopt(up, line);
    stack.push(line);
  }
  return { parent, children, lines };
};

const treeFact = defineFact('nokia-sros/tree', (doc): IndentTree => buildTree(doc.roots));

/** The configuration as a tree rebuilt from indentation. */
const treeOf = (context: Context | undefined, node: ConfigNode): IndentTree => docOf(context, node).memo(treeFact);

const kidsOf = (tree: IndentTree, node: ConfigNode): ConfigNode[] => tree.children.get(node) ?? [];

const descendantsOf = (tree: IndentTree, node: ConfigNode): ConfigNode[] =>
  kidsOf(tree, node).flatMap((child) => [child, ...descendantsOf(tree, child)]);

const parentWord = (tree: IndentTree, node: ConfigNode): string => {
  const up = tree.parent.get(node);
  return up ? wordOf(up) : '';
};

/** First word of the parent of `node` (`undefined` node: empty). */
const grandparentWord = (tree: IndentTree, node: ConfigNode | undefined): string => (node ? parentWord(tree, node) : '');

const childWithWord = (tree: IndentTree, node: ConfigNode, word: string): ConfigNode | undefined =>
  kidsOf(tree, node).find((c) => wordOf(c) === word);

/** Value after a child's first word (`peer-as 65001` -> `65001`), unquoted. */
const childValue = (tree: IndentTree, node: ConfigNode, word: string): string | undefined => {
  const child = childWithWord(tree, node, word);
  return child ? nameOf(child) || undefined : undefined;
};

/**
 * Administrative state: `admin-state enable|disable` (MD-CLI) or
 * `[no] shutdown` (classic) among the children, else `defaultEnabled`.
 */
const adminEnabled = (tree: IndentTree, node: ConfigNode, defaultEnabled: boolean): boolean => {
  for (const child of kidsOf(tree, node)) {
    const text = keyOf(child).toLowerCase();
    if (text === 'admin-state enable' || text === 'admin-state up' || text === 'no shutdown') return true;
    if (text === 'admin-state disable' || text === 'admin-state down' || text === 'shutdown') return false;
  }
  return defaultEnabled;
};

/** The last administrative state line among the children (`admin-state enable|disable`, `[no] shutdown`), if any. */
const lastAdminState = (tree: IndentTree, node: ConfigNode): boolean | undefined => {
  let state: boolean | undefined;
  for (const child of kidsOf(tree, node)) {
    const text = keyOf(child).toLowerCase();
    if (text === 'admin-state enable' || text === 'admin-state up' || text === 'no shutdown') state = true;
    else if (text === 'admin-state disable' || text === 'admin-state down' || text === 'shutdown') state = false;
  }
  return state;
};

/** A boolean leaf that is present and not `false` (`passive`, `passive true`). */
const flagSet = (tree: IndentTree, node: ConfigNode, word: string): boolean => {
  const child = childWithWord(tree, node, word);
  return child !== undefined && !/\sfalse$/i.test(keyOf(child));
};

const AUTH_WORDS = new Set(['authentication-key', 'authentication-keychain', 'auth-keychain', 'message-digest-key']);

const hasAuthChild = (tree: IndentTree, node: ConfigNode): boolean =>
  kidsOf(tree, node).some((c) => AUTH_WORDS.has(wordOf(c)));

const nfail = (
  ruleId: string,
  node: ConfigNode,
  level: 'error' | 'warning' | 'info',
  message: string,
  context: Context | undefined,
  absent?: boolean
): RuleResult => ({
  passed: false,
  message,
  ruleId,
  nodeId: maskSecretLine(node, context),
  level,
  loc: locOf(node),
  ...(absent ? { absent: true } : {}),
});

const npass = (ruleId: string, node: ConfigNode, message: string, context: Context | undefined): RuleResult => ({
  passed: true,
  message,
  ruleId,
  nodeId: maskSecretLine(node, context),
  level: 'info',
  loc: node.loc,
});

/** `system security` (not another block named security). */
const isSystemSecurity = (tree: IndentTree, node: ConfigNode): boolean =>
  keyOf(node).toLowerCase() === 'security' && parentWord(tree, node) === 'system';

// ----------------------------------------------------------------------------
// Management plane
// ----------------------------------------------------------------------------

/**
 * NOKIA-MGMT-001: Remote AAA (TACACS+ preferred) should be configured
 *
 * Looks for `tacplus`, `radius` or `ldap` under `system security` (classic)
 * or `system security aaa remote-servers` (MD-CLI).
 */
export const AaaWithTacacsRequired: IRule = {
  id: 'NOKIA-MGMT-001',
  selector: 'security',
  vendor: 'nokia-sros',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure TACACS+ for centralized authentication: system > security > aaa > remote-servers > tacplus',
    security: {
      cwe: ['CWE-287'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'management-plane' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (!isSystemSecurity(tree, node)) return [];
    const words = new Set(descendantsOf(tree, node).map(wordOf));
    if (words.has('tacplus')) return npass('NOKIA-MGMT-001', node, 'TACACS+ authentication is configured.', context);
    if (words.has('radius') || words.has('ldap')) {
      return npass('NOKIA-MGMT-001', node, 'RADIUS or LDAP is configured. Consider TACACS+ for command-level authorization.', context);
    }
    return nfail(
      'NOKIA-MGMT-001',
      node,
      'warning',
      'AAA remote authentication (TACACS+, RADIUS or LDAP) is not configured. Use TACACS+ for command authorization.', context,
      true
    );
  },
};

const WEAK_SSH_CIPHERS = new Set(['3des-cbc', 'blowfish-cbc', 'cast128-cbc', 'arcfour', 'rijndael-cbc']);

const systemSecurityFact = defineFact('nokia-sros/system-security', (doc): ConfigNode[] => {
  const tree = doc.memo(treeFact);
  return tree.lines.filter((n) => isSystemSecurity(tree, n));
});


/**
 * Whether the `ssh` blocks (in configuration order) turn the SSH server off: the
 * last of `server-admin-state enable|disable` (MD-CLI, default enable) and
 * `[no] server-shutdown` (classic, default no server-shutdown) decides, across
 * all of them (docs/vendor-defaults.md).
 */
const sshServerDisabled = (tree: IndentTree, sshBlocks: readonly ConfigNode[]): boolean => {
  let disabled = false;
  for (const ssh of sshBlocks) {
    for (const child of kidsOf(tree, ssh)) {
      const text = keyOf(child).toLowerCase().replace(/\s+/g, ' ');
      if (text === 'server-admin-state disable' || text === 'server-shutdown') disabled = true;
      else if (text === 'server-admin-state enable' || text === 'no server-shutdown') disabled = false;
    }
  }
  return disabled;
};

const SSH_DEFAULT_LIST =
  'the SR OS default list includes 3des-cbc and CBC ciphers. Configure server-cipher-list with aes*-ctr ciphers only.';

/**
 * NOKIA-MGMT-002: SSH should run version 2 with strong ciphers
 *
 * Reports an explicit `version 1` / `version 1-2` and each weak cipher in the
 * server cipher list. Without a server cipher list, or without an `ssh` block
 * in `system security`, SR OS uses its default list, which includes 3des-cbc;
 * that is a warning unless the SSH server is disabled. The `system security`
 * blocks of the configuration are judged together, at the first of them.
 */
export const SshV2Required: IRule = {
  id: 'NOKIA-MGMT-002',
  selector: 'security',
  vendor: 'nokia-sros',
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure SSH v2 only with strong ciphers: list only aes*-ctr ciphers in server-cipher-list(-v2); remove 3des-cbc, blowfish-cbc, arcfour.',
    security: {
      cwe: ['CWE-327'],
    },
    tags: [
      { type: 'general', label: 'encryption' },
      { type: 'general', label: 'management-plane' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (!isSystemSecurity(tree, node)) return [];
    const blocks = docOf(context, node).memo(systemSecurityFact);
    const first = blocks[0] ?? node;
    if (first !== node) return mergedPass('NOKIA-MGMT-002', node, first);
    const sshBlocks = blocks.flatMap((block) => kidsOf(tree, block).filter((c) => keyOf(c).toLowerCase() === 'ssh'));
    const serverOff = sshServerDisabled(tree, sshBlocks);
    const findings: RuleResult[] = [];
    if (sshBlocks.length === 0) {
      findings.push(
        nfail(
          'NOKIA-MGMT-002',
          node,
          'warning',
          `No SSH server cipher list is configured ("system security" has no "ssh" block); ${SSH_DEFAULT_LIST}`, context,
          true
        )
      );
    }
    // The last `version` line of all ssh blocks decides; a cipher list in any ssh block is the list in use
    const version = sshBlocks.flatMap((ssh) => kidsOf(tree, ssh).filter((c) => wordOf(c) === 'version')).pop();
    if (version && /^version\s+1(-2)?$/i.test(keyOf(version))) {
      findings.push(nfail('NOKIA-MGMT-002', version, 'error', 'SSH version 1 is enabled. SSHv1 is insecure and must be disabled.', context));
    }
    const lists = sshBlocks.flatMap((ssh) => kidsOf(tree, ssh).filter((c) => /^server-cipher-list(-v2)?$/.test(wordOf(c))));
    const firstSsh = sshBlocks[0];
    if (firstSsh && lists.length === 0) {
      findings.push(
        nfail('NOKIA-MGMT-002', firstSsh, 'warning', `No SSH server cipher list is configured; ${SSH_DEFAULT_LIST}`, context, true)
      );
    }
    for (const list of lists) {
      for (const cipher of kidsOf(tree, list).filter((c) => wordOf(c) === 'cipher')) {
        const name = (/\bname\s+(\S+)/i.exec(keyOf(cipher))?.[1] ?? childValue(tree, cipher, 'name'))?.toLowerCase();
        if (name !== undefined && WEAK_SSH_CIPHERS.has(name)) {
          findings.push(nfail('NOKIA-MGMT-002', cipher, 'error', `Weak SSH cipher ${name} is in the server cipher list. Remove it.`, context));
        }
      }
    }
    // A disabled SSH server does not use a default list: only its explicit settings are reported
    const kept = serverOff ? findings.filter((f) => f.absent !== true) : findings;
    if (kept.length > 0) return kept;
    if (serverOff) {
      return npass(
        'NOKIA-MGMT-002',
        node,
        'The SSH server is disabled ("server-admin-state disable" or "server-shutdown"), so no cipher list is in use.', context
      );
    }
    return npass('NOKIA-MGMT-002', node, 'SSH v2 is configured with appropriate ciphers.', context);
  },
};

interface SnmpState {
  /** An `snmp` block with children is administratively disabled. */
  snmpDisabled: boolean;
  /** Some line sets `security-level privacy`. */
  privacy: boolean;
}

/**
 * Whole-configuration SNMP state, computed once per document: computing it for
 * each `community` line made NOKIA-MGMT-003 quadratic in the communities.
 */
const snmpStateFact = defineFact('nokia-sros/snmp-state', (doc): SnmpState => {
  const tree = doc.memo(treeFact);
  return {
    snmpDisabled: tree.lines.some((n) => wordOf(n) === 'snmp' && kidsOf(tree, n).length > 0 && !adminEnabled(tree, n, true)),
    privacy: tree.lines.some((n) => /\bsecurity-level\s+privacy\b/i.test(keyOf(n))),
  };
});

/**
 * Whether an SNMP community line stores its string hashed: `community "<hash>"
 * hash2 ...` (also `hash`, or `custom`). SR OS saves community strings in this
 * form, so only a community without the keyword can be read as a name.
 */
const isHashedCommunity = (node: ConfigNode): boolean => {
  const rest = keyOf(node).replace(/^community\s+(?:"[^"]*"|\S+)/i, '');
  return /(?:^|\s)(?:hash2?|custom)(?:\s|$)/i.test(rest);
};

/**
 * NOKIA-MGMT-003: SNMP communities should not be used without SNMPv3 privacy
 *
 * Judges each SNMP community (a `community` under an `snmp` block, not a
 * BGP policy community). SR OS saves a community string hashed (`hash`,
 * `hash2`, `custom`), so the default-name check (`public`, `private`) applies
 * only to a community saved without one of them.
 */
export const SnmpV3Required: IRule = {
  id: 'NOKIA-MGMT-003',
  selector: 'community',
  vendor: 'nokia-sros',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure SNMPv3 with authentication and privacy: snmp > access > security-level privacy',
    security: {
      cwe: ['CWE-319', 'CWE-798'],
    },
    tags: [
      { type: 'general', label: 'encryption' },
      { type: 'general', label: 'management-plane' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (parentWord(tree, node) !== 'snmp') return [];
    const { snmpDisabled, privacy } = docOf(context, node).memo(snmpStateFact);
    if (snmpDisabled) return npass('NOKIA-MGMT-003', node, 'SNMP agent is disabled.', context);
    const name = nameOf(node);
    if (!isHashedCommunity(node) && /^(public|private)$/i.test(name)) {
      return nfail('NOKIA-MGMT-003', node, 'error', `Default SNMP community string "${name}" is configured. Remove it and use SNMPv3.`, context);
    }
    if (!privacy) {
      return nfail('NOKIA-MGMT-003', node, 'warning', 'SNMPv1/v2c community is configured without SNMPv3 privacy. Configure security-level privacy for auth+encryption.', context);
    }
    return npass('NOKIA-MGMT-003', node, 'SNMP is configured with appropriate security.', context);
  },
};

/**
 * NOKIA-MGMT-004: NTP should authenticate its servers
 *
 * Judged when NTP is enabled (MD-CLI default: disabled): each server needs a
 * key (`key-id`, classic `key <id>`, or a keychain), and authentication-check
 * (default: true) must not be turned off.
 */
export const NtpAuthenticationRequired: IRule = {
  id: 'NOKIA-MGMT-004',
  selector: 'ntp',
  vendor: 'nokia-sros',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure NTP with authentication: ntp > authentication-key <id> type message-digest key "<key>", and server <ip> key-id <id>',
    security: {
      cwe: ['CWE-290'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'management-plane' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (keyOf(node).toLowerCase() !== 'ntp' || parentWord(tree, node) !== 'time') return [];
    if (!adminEnabled(tree, node, false)) return npass('NOKIA-MGMT-004', node, 'NTP is not enabled.', context);
    const findings: RuleResult[] = [];
    for (const child of kidsOf(tree, node)) {
      const text = keyOf(child);
      if (/^(authentication-check\s+false|no\s+authentication-check)$/i.test(text)) {
        findings.push(nfail('NOKIA-MGMT-004', child, 'warning', 'NTP authentication-check is disabled; unauthenticated NTP packets are accepted.', context));
      }
      if (wordOf(child) === 'server') {
        const keyed =
          /\bkey(-id)?\s+\d+/i.test(text) ||
          kidsOf(tree, child).some((k) => ['key-id', 'authentication-keychain'].includes(wordOf(k)));
        if (!keyed) {
          findings.push(nfail('NOKIA-MGMT-004', child, 'warning', `NTP server ${nameOf(child)} does not use an authentication key.`, context));
        }
      }
    }
    return findings.length > 0 ? findings : npass('NOKIA-MGMT-004', node, 'NTP authentication is configured.', context);
  },
};

/** A filter block that is enabled (`defaultEnabled` when not set) and has entries or a drop default. */
const filterEffective = (tree: IndentTree, filter: ConfigNode, defaultEnabled: boolean): boolean =>
  adminEnabled(tree, filter, defaultEnabled) &&
  descendantsOf(tree, filter).some((n) => wordOf(n) === 'entry' || /^default-action\s+(drop|deny|reject)\b/i.test(keyOf(n)));

const FILTER_WORDS = new Set(['ip-filter', 'ipv6-filter', 'mac-filter']);

/**
 * NOKIA-MGMT-005: Management access filters should be configured
 */
export const ManagementAccessFilterRequired: IRule = {
  id: 'NOKIA-MGMT-005',
  selector: 'security',
  vendor: 'nokia-sros',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure management access filters: security > management-access-filter > ip-filter with entries and default-action drop',
    security: {
      cwe: ['CWE-284'],
    },
    tags: [
      { type: 'general', label: 'access-control' },
      { type: 'general', label: 'management-plane' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (!isSystemSecurity(tree, node)) return [];
    const maf = childWithWord(tree, node, 'management-access-filter');
    const effective =
      maf !== undefined && kidsOf(tree, maf).some((f) => FILTER_WORDS.has(wordOf(f)) && filterEffective(tree, f, true));
    if (!effective) {
      return nfail(
        'NOKIA-MGMT-005',
        maf ?? node,
        'warning',
        'Management access filter is not configured (or has no entries). Restrict management access to authorized sources.', context,
        maf === undefined
      );
    }
    return npass('NOKIA-MGMT-005', node, 'Management access filter is configured.', context);
  },
};

// ----------------------------------------------------------------------------
// Control plane: IGP and label distribution authentication
// ----------------------------------------------------------------------------

/**
 * NOKIA-CTRL-001: OSPF interfaces should use authentication
 *
 * Judged when OSPF is enabled (MD-CLI default: disabled). One finding per
 * OSPF interface without a key or keychain; passive interfaces and the
 * system interface form no adjacency and are skipped.
 */
export const OspfAuthenticationRequired: IRule = {
  id: 'NOKIA-CTRL-001',
  selector: 'ospf',
  vendor: 'nokia-sros',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Configure OSPF authentication using keychains: ospf > area > interface > authentication-keychain "<name>" (classic: auth-keychain)',
    security: {
      cwe: ['CWE-287'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'control-plane' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (!/^ospf(\s+\d+)?$/i.test(keyOf(node))) return [];
    if (!adminEnabled(tree, node, false)) return npass('NOKIA-CTRL-001', node, 'OSPF is not enabled.', context);
    const interfaces = kidsOf(tree, node)
      .filter((a) => wordOf(a) === 'area')
      .flatMap((a) => kidsOf(tree, a).filter((i) => wordOf(i) === 'interface'));
    const findings = interfaces
      .filter((i) => !/^system$/i.test(nameOf(i)) && !flagSet(tree, i, 'passive') && adminEnabled(tree, i, true))
      .filter((i) => !hasAuthChild(tree, i) && !hasAuthChild(tree, node))
      .map((i) => nfail('NOKIA-CTRL-001', i, 'warning', `OSPF interface "${nameOf(i)}" has no authentication. Configure an authentication keychain or message-digest key.`, context));
    return findings.length > 0 ? findings : npass('NOKIA-CTRL-001', node, 'OSPF interfaces have authentication configured.', context);
  },
};

/** Authentication of an IGP/LDP instance anywhere below it. */
const instanceAuthCheck = (
  ruleId: string,
  pattern: RegExp,
  protocol: string,
  defaultEnabled: boolean,
  extraWords: readonly string[],
  applies?: (tree: IndentTree, node: ConfigNode) => boolean
) => (node: ConfigNode, context: Context): RuleCheckResult => {
  const tree = treeOf(context, node);
  if (!pattern.test(keyOf(node))) return [];
  if (!adminEnabled(tree, node, defaultEnabled)) return npass(ruleId, node, `${protocol} is not enabled.`, context);
  if (applies && !applies(tree, node)) return npass(ruleId, node, `${protocol} has no sessions configured.`, context);
  const words = new Set([...AUTH_WORDS, ...extraWords]);
  if (!descendantsOf(tree, node).some((n) => words.has(wordOf(n)))) {
    return nfail(ruleId, node, 'warning', `${protocol} is enabled without authentication. Configure an authentication key or keychain.`, context);
  }
  return npass(ruleId, node, `${protocol} authentication is configured.`, context);
};

/**
 * NOKIA-CTRL-002: IS-IS should use authentication
 * (instance, level or hello authentication; MD-CLI default: disabled).
 */
export const IsisAuthenticationRequired: IRule = {
  id: 'NOKIA-CTRL-002',
  selector: 'isis',
  vendor: 'nokia-sros',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Configure IS-IS authentication: isis > level 1/2 > authentication-keychain "<name>" (classic: auth-keychain)',
    security: {
      cwe: ['CWE-287'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'control-plane' },
    ],
  },
  check: instanceAuthCheck('NOKIA-CTRL-002', /^isis(\s+\d+)?$/i, 'IS-IS', false, ['hello-authentication-key', 'hello-auth-keychain', 'hello-authentication-keychain']),
};

/**
 * NOKIA-CTRL-003: LDP sessions should use authentication
 * (MD-CLI default: enabled; judged when LDP has interfaces or targeted sessions).
 */
export const LdpAuthenticationRequired: IRule = {
  id: 'NOKIA-CTRL-003',
  selector: 'ldp',
  vendor: 'nokia-sros',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation:
      'Configure LDP authentication: ldp > tcp-session-parameters > peer-transport <ip> > authentication-key (classic: peer-parameters peer <ip> authentication-key)',
    security: {
      cwe: ['CWE-287'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'control-plane' },
    ],
  },
  check: instanceAuthCheck('NOKIA-CTRL-003', /^ldp$/i, 'LDP', true, [], (tree, node) =>
    kidsOf(tree, node).some((c) => ['interface-parameters', 'targeted-session'].includes(wordOf(c)))
  ),
};

/**
 * NOKIA-CTRL-004: RSVP interfaces should use authentication
 *
 * Judged when RSVP is enabled (MD-CLI default: disabled); one finding per
 * RSVP interface without a key or keychain (the system interface is skipped).
 */
export const RsvpAuthenticationRequired: IRule = {
  id: 'NOKIA-CTRL-004',
  selector: 'rsvp',
  vendor: 'nokia-sros',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Configure RSVP authentication: rsvp > interface > authentication-key or authentication-keychain "<name>"',
    security: {
      cwe: ['CWE-287'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'control-plane' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (keyOf(node).toLowerCase() !== 'rsvp') return [];
    if (!adminEnabled(tree, node, false)) return npass('NOKIA-CTRL-004', node, 'RSVP is not enabled.', context);
    const findings = kidsOf(tree, node)
      .filter((i) => wordOf(i) === 'interface' && !/^system$/i.test(nameOf(i)) && adminEnabled(tree, i, true))
      .filter((i) => !hasAuthChild(tree, i))
      .map((i) => nfail('NOKIA-CTRL-004', i, 'warning', `RSVP interface "${nameOf(i)}" has no authentication. Configure an authentication key or keychain.`, context));
    return findings.length > 0 ? findings : npass('NOKIA-CTRL-004', node, 'RSVP interfaces have authentication configured.', context);
  },
};

// ----------------------------------------------------------------------------
// BGP
// ----------------------------------------------------------------------------

interface BgpNeighbor {
  node: ConfigNode;
  address: string;
  group: ConfigNode | undefined;
}

/** A BGP instance (`bgp` under a router or VPRN, with configuration below it). */
const isBgpInstance = (tree: IndentTree, node: ConfigNode): boolean =>
  keyOf(node).toLowerCase() === 'bgp' && ['router', 'vprn'].includes(parentWord(tree, node));

/**
 * Neighbors of a BGP instance with their group: MD-CLI lists `neighbor`
 * beside `group` and names the group inside; classic nests `neighbor`
 * inside `group`.
 */
const bgpNeighborsOf = (tree: IndentTree, bgp: ConfigNode): BgpNeighbor[] => {
  const groups = kidsOf(tree, bgp).filter((c) => wordOf(c) === 'group');
  const byName = new Map(groups.map((g) => [nameOf(g).toLowerCase(), g] as const));
  const neighbors: BgpNeighbor[] = [];
  for (const n of kidsOf(tree, bgp).filter((c) => wordOf(c) === 'neighbor')) {
    const groupName = childValue(tree, n, 'group')?.toLowerCase();
    neighbors.push({ node: n, address: nameOf(n), group: groupName ? byName.get(groupName) : undefined });
  }
  for (const g of groups) {
    for (const n of kidsOf(tree, g).filter((c) => wordOf(c) === 'neighbor')) {
      neighbors.push({ node: n, address: nameOf(n), group: g });
    }
  }
  return neighbors;
};

/** Neighbor, then group, then instance: the levels SR OS inherits BGP settings from. */
const bgpLevels = (bgp: ConfigNode, neighbor: BgpNeighbor): ConfigNode[] =>
  [neighbor.node, neighbor.group, bgp].filter((n): n is ConfigNode => n !== undefined);

const bgpSetting = (tree: IndentTree, levels: ConfigNode[], word: string): ConfigNode | undefined =>
  levels.map((l) => childWithWord(tree, l, word)).find((c) => c !== undefined);

/** The local AS: `local-as` at any level, else the router's `autonomous-system`. */
const localAsOf = (tree: IndentTree, bgp: ConfigNode, levels: ConfigNode[]): string | undefined => {
  const local = bgpSetting(tree, levels, 'local-as');
  if (local) return nameOf(local) || childValue(tree, local, 'as-number');
  const router = tree.parent.get(bgp);
  return router ? childValue(tree, router, 'autonomous-system') : undefined;
};

/** External neighbor: `type external`, or a peer-as that differs from the local AS. */
const isExternalNeighbor = (tree: IndentTree, bgp: ConfigNode, neighbor: BgpNeighbor): boolean => {
  const levels = bgpLevels(bgp, neighbor).slice(0, 2);
  const type = bgpSetting(tree, levels, 'type');
  if (type) return nameOf(type).toLowerCase() === 'external';
  const peerAs = bgpSetting(tree, levels, 'peer-as');
  const localAs = localAsOf(tree, bgp, bgpLevels(bgp, neighbor));
  return peerAs !== undefined && localAs !== undefined && nameOf(peerAs) !== localAs;
};

const perNeighbor = (
  ruleId: string,
  judge: (tree: IndentTree, bgp: ConfigNode, neighbor: BgpNeighbor, context: Context) => RuleResult | undefined,
  passMessage: string
) => (node: ConfigNode, context: Context): RuleCheckResult => {
  const tree = treeOf(context, node);
  if (!isBgpInstance(tree, node)) return [];
  if (!adminEnabled(tree, node, true)) return npass(ruleId, node, 'BGP is not enabled.', context);
  // A shut-down neighbor, or one in a shut-down group, has no session.
  const findings = bgpNeighborsOf(tree, node)
    .filter((n) => adminEnabled(tree, n.node, true) && (!n.group || adminEnabled(tree, n.group, true)))
    .map((n) => judge(tree, node, n, context))
    .filter((r): r is RuleResult => r !== undefined);
  return findings.length > 0 ? findings : npass(ruleId, node, passMessage, context);
};

/**
 * NOKIA-BGP-005: BGP graceful restart should be configured
 */
export const BgpGracefulRestartRecommended: IRule = {
  id: 'NOKIA-BGP-005',
  selector: 'bgp',
  vendor: 'nokia-sros',
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure BGP graceful restart: bgp > graceful-restart',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (!isBgpInstance(tree, node)) return [];
    if (!adminEnabled(tree, node, true)) return npass('NOKIA-BGP-005', node, 'BGP is not enabled.', context);
    if (!descendantsOf(tree, node).some((n) => wordOf(n) === 'graceful-restart')) {
      return nfail('NOKIA-BGP-005', node, 'info', 'BGP graceful restart is not configured. Consider enabling for high availability.', context, true);
    }
    return npass('NOKIA-BGP-005', node, 'BGP graceful restart is configured.', context);
  },
};

/**
 * NOKIA-BGP-006: BGP neighbors should use authentication
 * (formerly NOKIA-BGP-001; that id is taken by another rule
 * here). External neighbors without a key are warnings, internal ones
 * info.
 */
export const BgpAuthenticationRequired: IRule = {
  id: 'NOKIA-BGP-006',
  selector: 'bgp',
  vendor: 'nokia-sros',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Configure BGP authentication: bgp > group > authentication-keychain "<name>" or authentication-key (classic: auth-keychain)',
    security: {
      cwe: ['CWE-287'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'bgp' },
    ],
  },
  check: perNeighbor(
    'NOKIA-BGP-006',
    (tree, bgp, n, context: Context) => {
      if (bgpLevels(bgp, n).some((l) => hasAuthChild(tree, l))) return undefined;
      const external = isExternalNeighbor(tree, bgp, n);
      return nfail(
        'NOKIA-BGP-006',
        n.node,
        external ? 'warning' : 'info',
        `${external ? 'External' : 'Internal'} BGP neighbor ${n.address} has no authentication at neighbor, group or BGP level.`, context
      );
    },
    'BGP neighbors have authentication configured.'
  ),
};

/**
 * NOKIA-BGP-007: External BGP neighbors should use TTL security (GTSM)
 * (formerly NOKIA-BGP-002).
 */
export const BgpTtlSecurityRequired: IRule = {
  id: 'NOKIA-BGP-007',
  selector: 'bgp',
  vendor: 'nokia-sros',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Configure BGP TTL security: bgp > group > ttl-security 255',
    security: {
      cwe: ['CWE-290'],
    },
    tags: [
      { type: 'general', label: 'spoofing-protection' },
      { type: 'general', label: 'bgp' },
    ],
  },
  check: perNeighbor(
    'NOKIA-BGP-007',
    (tree, bgp, n, context: Context) => {
      if (!isExternalNeighbor(tree, bgp, n)) return undefined;
      if (bgpSetting(tree, bgpLevels(bgp, n).slice(0, 2), 'ttl-security')) return undefined;
      return nfail('NOKIA-BGP-007', n.node, 'warning', `External BGP neighbor ${n.address} does not have TTL security (GTSM) configured.`, context);
    },
    'External BGP neighbors have TTL security configured.'
  ),
};

/**
 * NOKIA-BGP-008: External BGP neighbors should have an import policy
 * (formerly NOKIA-BGP-003).
 *
 * Without an import policy, SR OS 19.5.R1 and later reject all routes from
 * external peers (`ebgp-default-reject-policy import`, default true), so
 * the absent policy is an info hint; with the default reject turned off it
 * is a warning.
 */
export const BgpPrefixFilteringRequired: IRule = {
  id: 'NOKIA-BGP-008',
  selector: 'bgp',
  vendor: 'nokia-sros',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Configure BGP prefix filtering: bgp > group > import > policy',
    security: {
      cwe: ['CWE-20'],
    },
    tags: [
      { type: 'general', label: 'input-validation' },
      { type: 'general', label: 'bgp' },
    ],
  },
  check: perNeighbor(
    'NOKIA-BGP-008',
    (tree, bgp, n, context: Context) => {
      if (!isExternalNeighbor(tree, bgp, n)) return undefined;
      const levels = bgpLevels(bgp, n);
      if (bgpSetting(tree, levels, 'import')) return undefined;
      const reject = bgpSetting(tree, levels, 'ebgp-default-reject-policy');
      const rejectOff =
        reject !== undefined &&
        (/\bimport\s+false\b/i.test(keyOf(reject)) || kidsOf(tree, reject).some((c) => /^import\s+false$/i.test(keyOf(c))));
      return rejectOff
        ? nfail('NOKIA-BGP-008', n.node, 'warning', `External BGP neighbor ${n.address} has no import policy and the default reject policy is off: all received prefixes are accepted.`, context)
        : nfail(
            'NOKIA-BGP-008',
            n.node,
            'info',
            `External BGP neighbor ${n.address} has no import policy. SR OS 19.5.R1 and later reject its routes by default; earlier releases accept all. Configure an import policy that filters prefixes.`, context,
            true
          );
    },
    'External BGP neighbors have import policies.'
  ),
};

/**
 * NOKIA-BGP-009: External BGP neighbors should have prefix limits
 * (formerly NOKIA-BGP-004).
 */
export const BgpMaxPrefixRequired: IRule = {
  id: 'NOKIA-BGP-009',
  selector: 'bgp',
  vendor: 'nokia-sros',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Configure BGP max-prefix: group or neighbor > prefix-limit <family> maximum <value>',
    security: {
      cwe: ['CWE-770'],
    },
    tags: [
      { type: 'general', label: 'resource-exhaustion' },
      { type: 'general', label: 'bgp' },
    ],
  },
  check: perNeighbor(
    'NOKIA-BGP-009',
    (tree, bgp, n, context: Context) => {
      if (!isExternalNeighbor(tree, bgp, n)) return undefined;
      if (bgpSetting(tree, bgpLevels(bgp, n).slice(0, 2), 'prefix-limit')) return undefined;
      return nfail('NOKIA-BGP-009', n.node, 'warning', `External BGP neighbor ${n.address} does not have prefix-limit configured. Protect against route table exhaustion.`, context);
    },
    'External BGP neighbors have prefix limits.'
  ),
};

// ----------------------------------------------------------------------------
// CPM filters and router interfaces
// ----------------------------------------------------------------------------

/**
 * NOKIA-CPM-001: A CPM filter should be configured and enabled
 *
 * An `ip-filter` / `ipv6-filter` / `mac-filter` under `cpm-filter` that is
 * enabled (default: disabled) and has entries.
 */
export const CpmFilterRequired: IRule = {
  id: 'NOKIA-CPM-001',
  selector: 'security',
  vendor: 'nokia-sros',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure CPM filter: system > security > cpm-filter > ip-filter with entries, admin-state enable and default-action drop',
    security: {
      cwe: ['CWE-284'],
    },
    tags: [
      { type: 'general', label: 'access-control' },
      { type: 'general', label: 'control-plane' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (!isSystemSecurity(tree, node)) return [];
    const cpm = childWithWord(tree, node, 'cpm-filter');
    if (!cpm) {
      return nfail('NOKIA-CPM-001', node, 'warning', 'CPM filter is not configured. Protect the control plane from unauthorized access.', context, true);
    }
    if (!kidsOf(tree, cpm).some((f) => FILTER_WORDS.has(wordOf(f)) && filterEffective(tree, f, false))) {
      return nfail('NOKIA-CPM-001', cpm, 'warning', 'CPM filter has no enabled filter with entries (a CPM filter is disabled by default).', context);
    }
    return npass('NOKIA-CPM-001', node, 'CPM filter is configured.', context);
  },
};

/**
 * NOKIA-CPM-003: CPM filter default-action should be drop (default: accept)
 */
export const CpmFilterDefaultDrop: IRule = {
  id: 'NOKIA-CPM-003',
  selector: 'cpm-filter',
  vendor: 'nokia-sros',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure CPM filter with default-action drop: cpm-filter > default-action drop',
    security: {
      cwe: ['CWE-284'],
    },
    tags: [
      { type: 'general', label: 'access-control' },
      { type: 'general', label: 'control-plane' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (keyOf(node).toLowerCase() !== 'cpm-filter') return [];
    const action = childWithWord(tree, node, 'default-action');
    if (action && /^default-action\s+drop$/i.test(keyOf(action))) {
      return npass('NOKIA-CPM-003', node, 'CPM filter has default-action drop configured.', context);
    }
    if (action) {
      return nfail('NOKIA-CPM-003', action, 'warning', 'CPM filter default-action is accept. Configure an explicit deny-all policy (default-action drop).', context);
    }
    return nfail('NOKIA-CPM-003', node, 'warning', 'CPM filter has no default-action, so the default (accept) applies. Configure default-action drop.', context, true);
  },
};

/**
 * A routed interface (under `router`, `vprn` or `ies`) that carries traffic:
 * not the system interface, not a loopback, not administratively disabled.
 */
const isTransitInterface = (tree: IndentTree, node: ConfigNode): boolean =>
  wordOf(node) === 'interface' &&
  ['router', 'vprn', 'ies'].includes(parentWord(tree, node)) &&
  !/^system$/i.test(nameOf(node)) &&
  !flagSet(tree, node, 'loopback') &&
  adminEnabled(tree, node, true);

/**
 * NOKIA-CPM-002: Router interfaces should have a CPU protection policy
 */
export const ProtocolProtectionRecommended: IRule = {
  id: 'NOKIA-CPM-002',
  selector: 'interface',
  vendor: 'nokia-sros',
  category: 'Service-Hardening',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Apply a CPU protection policy: interface > cpu-protection <policy-id>',
    security: {
      cwe: ['CWE-770'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (!isTransitInterface(tree, node)) return [];
    if (!childWithWord(tree, node, 'cpu-protection')) {
      return nfail('NOKIA-CPM-002', node, 'info', `Interface "${nameOf(node)}" has no CPU protection policy. Consider applying cpu-protection.`, context);
    }
    return npass('NOKIA-CPM-002', node, `Interface "${nameOf(node)}" has a CPU protection policy.`, context);
  },
};

/**
 * NOKIA-DATA-001: Router interfaces should have an ingress IP filter
 */
export const IpFilterRequired: IRule = {
  id: 'NOKIA-DATA-001',
  selector: 'interface',
  vendor: 'nokia-sros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Apply IP filter to interface: interface > ingress > filter ip <filter-id>',
    security: {
      cwe: ['CWE-284'],
    },
    tags: [
      { type: 'general', label: 'access-control' },
      { type: 'general', label: 'data-plane' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (!isTransitInterface(tree, node)) return [];
    const ingress = childWithWord(tree, node, 'ingress');
    const filtered =
      ingress !== undefined &&
      descendantsOf(tree, ingress).some((n) => /^filter\s+ipv?6?\s+\S/i.test(keyOf(n)) || (/^ipv?6?\s+\S/i.test(keyOf(n)) && parentWord(tree, n) === 'filter'));
    if (!filtered) {
      return nfail('NOKIA-DATA-001', node, 'info', `Interface "${nameOf(node)}" does not have an ingress IP filter. Consider adding ACLs for traffic filtering.`, context);
    }
    return npass('NOKIA-DATA-001', node, `Interface "${nameOf(node)}" has an ingress IP filter.`, context);
  },
};

/**
 * NOKIA-URPF-001: Router interfaces should have uRPF enabled
 */
export const UrpfRequired: IRule = {
  id: 'NOKIA-URPF-001',
  selector: 'interface',
  vendor: 'nokia-sros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Enable uRPF: interface > ipv4 > urpf-check > mode strict|loose (classic: interface > urpf-check)',
    security: {
      cwe: ['CWE-290'],
    },
    tags: [
      { type: 'general', label: 'spoofing-protection' },
      { type: 'general', label: 'data-plane' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (!isTransitInterface(tree, node)) return [];
    if (!descendantsOf(tree, node).some((n) => wordOf(n) === 'urpf-check')) {
      return nfail('NOKIA-URPF-001', node, 'info', `Interface "${nameOf(node)}" does not have uRPF configured. Consider enabling for anti-spoofing.`, context);
    }
    return npass('NOKIA-URPF-001', node, `Interface "${nameOf(node)}" has uRPF enabled.`, context);
  },
};

// ----------------------------------------------------------------------------
// Services, high availability, logging
// ----------------------------------------------------------------------------

/** A VPRN service block (under `service`). */
const isVprnService = (tree: IndentTree, node: ConfigNode): boolean =>
  wordOf(node) === 'vprn' && parentWord(tree, node) === 'service';

/**
 * NOKIA-VPRN-001: VPRN should have a route distinguisher and route targets
 * (top level or under bgp-ipvpn; vrf-target, vrf-import or vrf-export).
 */
export const VprnIsolationRequired: IRule = {
  id: 'NOKIA-VPRN-001',
  selector: 'vprn',
  vendor: 'nokia-sros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure VPRN with route-distinguisher and vrf-target for proper isolation',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (!isVprnService(tree, node)) return [];
    const words = new Set(descendantsOf(tree, node).map(wordOf));
    const missing = [
      words.has('route-distinguisher') ? '' : 'route-distinguisher',
      ['vrf-target', 'vrf-import', 'vrf-export'].some((w) => words.has(w)) ? '' : 'vrf-target',
    ].filter(Boolean);
    if (missing.length > 0) {
      return nfail('NOKIA-VPRN-001', node, 'warning', `VPRN ${nameOf(node)} does not have ${missing.join(' or ')} configured.`, context);
    }
    return npass('NOKIA-VPRN-001', node, `VPRN ${nameOf(node)} has proper isolation configured.`, context);
  },
};

/**
 * NOKIA-VPRN-002: GRT leaking should be controlled by an export policy
 */
export const VprnGrtLeakingWarning: IRule = {
  id: 'NOKIA-VPRN-002',
  selector: 'vprn',
  vendor: 'nokia-sros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Review GRT leaking configuration and apply policy controls: grt-leaking > export-grt > policy',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (!isVprnService(tree, node)) return [];
    const leaking = descendantsOf(tree, node).find((n) => wordOf(n) === 'grt-leaking');
    if (leaking && !descendantsOf(tree, leaking).some((n) => wordOf(n) === 'export-grt')) {
      return nfail('NOKIA-VPRN-002', leaking, 'info', `VPRN ${nameOf(node)} leaks routes to/from the GRT without an export-grt policy. Ensure policy controls are in place.`, context);
    }
    return npass('NOKIA-VPRN-002', node, `VPRN ${nameOf(node)} has no uncontrolled GRT leaking.`, context);
  },
};

/**
 * NOKIA-HA-001: Multi-chassis peers should use authentication
 */
export const McLagAuthenticationRequired: IRule = {
  id: 'NOKIA-HA-001',
  selector: 'peer',
  vendor: 'nokia-sros',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Configure MC-LAG authentication: redundancy > multi-chassis > peer > authentication-key',
    security: {
      cwe: ['CWE-287'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'high-availability' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (parentWord(tree, node) !== 'multi-chassis') return [];
    // MD-CLI default: admin-state disable.
    if (!adminEnabled(tree, node, false)) return npass('NOKIA-HA-001', node, 'Multi-chassis peer is disabled.', context);
    if (!childWithWord(tree, node, 'authentication-key')) {
      return nfail('NOKIA-HA-001', node, 'warning', `Multi-chassis peer ${nameOf(node)} does not have authentication configured. Configure authentication-key.`, context);
    }
    return npass('NOKIA-HA-001', node, 'Multi-chassis peer authentication is configured.', context);
  },
};

/**
 * NOKIA-HA-002: BFD should be enabled for BGP
 */
export const BfdRecommended: IRule = {
  id: 'NOKIA-HA-002',
  selector: 'bgp',
  vendor: 'nokia-sros',
  category: 'High-Availability',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable BFD for BGP: bgp > group > bfd-liveness true (classic: bfd-enable)',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (!isBgpInstance(tree, node)) return [];
    if (!adminEnabled(tree, node, true)) return npass('NOKIA-HA-002', node, 'BGP is not enabled.', context);
    const bfd = descendantsOf(tree, node).some(
      (n) => wordOf(n) === 'bfd-enable' || (wordOf(n) === 'bfd-liveness' && !/\sfalse$/i.test(keyOf(n)))
    );
    if (!bfd) {
      return nfail('NOKIA-HA-002', node, 'info', 'BFD is not configured for BGP. Consider enabling for fast failure detection.', context, true);
    }
    return npass('NOKIA-HA-002', node, 'BFD is configured for BGP.', context);
  },
};

/** The `log` configuration block (not an ACL entry's `log <id>`). */
const isLogBlock = (tree: IndentTree, node: ConfigNode): boolean =>
  keyOf(node).toLowerCase() === 'log' && kidsOf(tree, node).length > 0;

const logBlockCheck = (ruleId: string, words: readonly string[], missing: string, present: string) =>
  (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (!isLogBlock(tree, node)) return [];
    if (!kidsOf(tree, node).some((c) => words.includes(wordOf(c)))) return nfail(ruleId, node, 'info', missing, context, true);
    return npass(ruleId, node, present, context);
  };

/**
 * NOKIA-LOG-002: SNMP trap group should be configured
 */
export const SnmpTrapRequired: IRule = {
  id: 'NOKIA-LOG-002',
  selector: 'log',
  vendor: 'nokia-sros',
  category: 'Logging',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure SNMP traps: log > snmp-trap-group <id> > trap-target',
  },
  check: logBlockCheck('NOKIA-LOG-002', ['snmp-trap-group'], 'SNMP trap group is not configured. Consider configuring for event notification.', 'SNMP trap group is configured.'),
};

/**
 * NOKIA-LOG-003: Event control should be configured
 * (classic `event-control`, MD-CLI `log-events`).
 */
export const EventControlRequired: IRule = {
  id: 'NOKIA-LOG-003',
  selector: 'log',
  vendor: 'nokia-sros',
  category: 'Logging',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure event control: log > log-events (classic: event-control) for security events',
  },
  check: logBlockCheck('NOKIA-LOG-003', ['event-control', 'log-events'], 'Event control is not configured. Consider configuring for log filtering.', 'Event control is configured.'),
};

/**
 * NOKIA-LOG-004: Accounting logs should be configured
 */
export const AccountingRequired: IRule = {
  id: 'NOKIA-LOG-004',
  selector: 'log',
  vendor: 'nokia-sros',
  category: 'Logging',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure accounting: log > accounting-policy <id>',
    security: {
      cwe: ['CWE-778'],
    },
    tags: [
      { type: 'general', label: 'logging' },
      { type: 'general', label: 'audit' },
    ],
  },
  check: logBlockCheck('NOKIA-LOG-004', ['accounting-policy'], 'Accounting policy is not configured. Consider enabling for auditing.', 'Accounting policy is configured.'),
};

/**
 * NOKIA-LAG-003: LAGs should run LACP
 * (formerly NOKIA-LAG-001; that id is taken by another rule
 * here). A LAG without `lacp` is static.
 */
export const LagLacpRequired: IRule = {
  id: 'NOKIA-LAG-003',
  selector: 'lag',
  vendor: 'nokia-sros',
  category: 'Link-Aggregation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable LACP on LAG: lag <id> > lacp > mode active',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const tree = treeOf(context, node);
    if (!/^lag\s+\S+/i.test(keyOf(node)) || !['configure', ''].includes(parentWord(tree, node))) return [];
    if (kidsOf(tree, node).length === 0) return [];
    const lagId = nameOf(node);
    // MD-CLI default: admin-state disable.
    if (!adminEnabled(tree, node, false)) return npass('NOKIA-LAG-003', node, 'LAG is disabled.', context);
    if (!childWithWord(tree, node, 'lacp')) {
      return nfail('NOKIA-LAG-003', node, 'warning', `LAG ${lagId} does not have LACP configured (static LAG).`, context);
    }
    return npass('NOKIA-LAG-003', node, `LAG ${lagId} has LACP configured.`, context);
  },
};

// ============================================================================
// Secret storage
// ============================================================================

/** Leaves whose value is a secret saved with a hash/hash2/custom suffix. */
const NOKIA_SECRET_LEAVES: ReadonlySet<string> = new Set([
  'authentication-key',
  'hello-authentication-key',
  'secret',
  'pre-shared-key',
  'cak',
]);

const NOKIA_SUFFIXES: ReadonlySet<string> = new Set(['hash', 'hash2', 'hash3', 'custom']);

/** MD-CLI hashed value: one word and the suffix, inside the quotes ("<hash> hash2"). */
const NOKIA_HASHED_VALUE = /^\S+\s(?:hash|hash2|hash3|custom)$/i;

/**
 * Words a classic CLI secret may be followed by on its line: the suffix,
 * then options (RADIUS/TACACS+ `server`, NTP `authentication-key`, keychain
 * and MACsec `entry`, IPsec `key ... reference`).
 */
const NOKIA_TRAILERS: readonly Trailer[] = [
  ['hash'],
  ['hash2'],
  ['hash3'],
  ['custom'],
  ['port', NUMBER],
  ['auth-port', NUMBER],
  ['acct-port', NUMBER],
  ['type', ANY_WORD],
  ['tls-client-profile', ANY_WORD],
  ['authenticator', ANY_WORD],
  ['coa-only'],
  ['pending-requests-limit', NUMBER],
  ['algorithm', ANY_WORD],
  ['ckn', ANY_WORD],
  ['reference', NUMBER],
  ['create'],
];

/**
 * Keywords whose next word names an object, or is free text: a secret
 * keyword right after one is a name (`user "secret"`), not a leaf.
 */
const NOKIA_NAMING: ReadonlySet<string> = new Set([
  'user',
  'group',
  'interface',
  'server',
  'policy-statement',
  'prefix-list',
  'keychain',
  'template',
  'profile',
  'policy',
  'filter',
  'community',
  'customer',
  'description',
  'name',
]);

/** A secret value: index `index` of the path, ending before `end` (exclusive; a finding masks to the end of the line). */
interface NokiaSecretSpan {
  index: number;
  end: number;
}

/**
 * The secret value in `t` (the statement's path, ancestors first) in the
 * statement's own words (index >= `own`), or null. User passwords (bcrypt or
 * PBKDF2 hashes) and SNMP communities are not judged.
 *
 * The keyword must be the leaf being set: not an object's name (`user
 * "secret"`), and with its value last on the statement apart from the suffix
 * and trailing options, unless the value is quoted (a quoted value split by
 * an escaped quote is masked to the end of the line).
 */
const nokiaSecretSpan = (
  t: readonly string[],
  own: number,
  section: boolean,
  quoted: (i: number) => boolean
): NokiaSecretSpan | null => {
  const leaf = (v: number): NokiaSecretSpan | null => {
    if (NOKIA_NAMING.has(t[v - 2] ?? '') && !NOKIA_NAMING.has(t[v - 3] ?? '')) return null;
    const end = secretValueEnd(t, v, NOKIA_TRAILERS);
    return end === v + 1 || quoted(v) ? { index: v, end } : null;
  };
  for (let v = Math.max(own, 1); v < t.length; v++) {
    const kw = t[v - 1];
    if (kw === undefined) continue;
    let span: NokiaSecretSpan | null = null;
    if (NOKIA_SECRET_LEAVES.has(kw)) {
      // NTP "authentication-key <id> key ..." names a key id first
      if (kw === 'authentication-key' && /^\d+$/.test(t[v] ?? '') && (t[v + 1] === 'key' || (section && v + 1 === t.length))) continue;
      // MACsec "static-cak pre-shared-key <index>": a list index (1 or 2); the secret is its "cak"
      if (kw === 'pre-shared-key' && t[v - 2] === 'static-cak') continue;
      span = leaf(v);
    } else if (kw === 'md5' && t[v - 3] === 'message-digest-key') {
      span = leaf(v); // OSPF "message-digest-key N md5 ..."
    } else if (kw === 'key' && (t[v - 3] === 'authentication-key' || t[v - 3] === 'entry')) {
      span = leaf(v); // NTP key, keychain entry
    }
    if (span) return span;
  }
  return null;
};

/**
 * NOKIA-SEC-003: secrets must be saved hashed (hash, hash2 or custom), not in
 * clear text (Nokia SR OS).
 *
 * SR OS saves secrets with a hash/hash2/custom suffix (classic CLI: after
 * the quoted value; MD-CLI: inside the quotes) unless the management
 * interface's write algorithm is "cleartext". A value without the suffix,
 * and "write-algorithm cleartext" itself, are reported.
 */
export const NokiaSecretStorage: IRule = {
  id: 'NOKIA-SEC-003',
  scope: 'config',
  vendor: 'nokia-sros',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Secrets must be saved with a hash, hash2 or custom suffix, not in clear text',
    remediation:
      'Do not save secrets with the "cleartext" write algorithm. Set the management interface hash control to write hash2 (or custom with a site key), for example classic "configure system security hash-control read-version all write-version 2", then save the configuration so keys are stored as "<value>" hash2.',
    security: {
      cwe: ['CWE-256'],
    },
    tags: [
      { type: 'general', label: 'password-storage' },
      { type: 'general', label: 'cleartext' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: judgeWholeConfig('NOKIA-SEC-003', 'Every secret is saved hashed.', (ast, _scope, context) => {
    const findings: SecretFinding[] = [];
    walkStatements(ast, (node, ancestors) => {
      const lower = node.params.map((w) => w.toLowerCase());
      const wa = lower.indexOf('write-algorithm');
      if (wa >= 0 && lower[wa + 1] === 'cleartext') {
        findings.push({
          node,
          level: 'error',
          message: 'The management interface saves secrets in clear text ("write-algorithm cleartext"). Write hash2 or custom instead.',
          masked: node.id,
        });
        return;
      }
      // The path without the leading "configure" gives the finding its context
      const path = [...ancestors.flatMap((a) => a.params), ...node.params];
      const start = Math.max(0, path.findIndex((w) => !/^\/?configure$/i.test(w)));
      const words = path.slice(start);
      const own = Math.max(0, path.length - node.params.length - start);
      const lowerWords = words.map((w) => w.toLowerCase());
      // Where the statement's own words start in `words` (negative when "configure" itself is cut off)
      const ownAt = path.length - node.params.length - start;
      const span = nokiaSecretSpan(lowerWords, own, node.children.length > 0, quotedOwnWords(node, ownAt));
      const value = span ? words[span.index] : undefined;
      if (!span || value === undefined) return;
      const single = span.end === span.index + 1;
      if (single && isPlaceholderSecret(value)) return;
      // Classic CLI: the suffix follows the quoted value; MD-CLI: it is inside the quotes
      if ((single && NOKIA_SUFFIXES.has(lowerWords[span.index + 1] ?? '')) || NOKIA_HASHED_VALUE.test(value)) return;
      // Each statement of the path masked by its own reading, the offending one from its value; the
      // leading "configure" words are left out as above
      const masked = maskedFindingPath([...ancestors, node], start, span.index, context);
      findings.push({
        node,
        level: 'error',
        message: `Secret saved in clear text (no hash, hash2 or custom suffix): "${masked}". Write secrets with hash2 or custom and save the configuration again.`,
        masked,
      });
    });
    return findings;
  }),
};

// ============================================================================
// Export all rules
// ============================================================================

export const allNokiaRules: IRule[] = [
  SystemNameRequired,
  SnmpConfigured,
  NtpRequired,
  PortDescriptionRequired,
  PortAdminStateRequired,
  InterfaceDescriptionRequired,
  InterfaceAddressRequired,
  BgpRouterIdRequired,
  BgpAdminStateRequired,
  BgpGroupDescriptionRequired,
  OspfAdminStateRequired,
  OspfAreaInterfaceRequired,
  ServiceCustomerRequired,
  VprnCustomerRequired,
  ServiceAdminStateRequired,
  ServiceSapRequired,
  SshEnabled,
  TelnetDisabled,
  LagDescriptionRequired,
  LagAdminStateRequired,
  LogConfigured,
  // Ported rules
  AaaWithTacacsRequired,
  SshV2Required,
  SnmpV3Required,
  NtpAuthenticationRequired,
  ManagementAccessFilterRequired,
  OspfAuthenticationRequired,
  IsisAuthenticationRequired,
  LdpAuthenticationRequired,
  RsvpAuthenticationRequired,
  BgpGracefulRestartRecommended,
  BgpAuthenticationRequired,
  BgpTtlSecurityRequired,
  BgpPrefixFilteringRequired,
  BgpMaxPrefixRequired,
  CpmFilterRequired,
  ProtocolProtectionRecommended,
  CpmFilterDefaultDrop,
  IpFilterRequired,
  UrpfRequired,
  VprnIsolationRequired,
  VprnGrtLeakingWarning,
  McLagAuthenticationRequired,
  BfdRecommended,
  SnmpTrapRequired,
  EventControlRequired,
  AccountingRequired,
  LagLacpRequired,
  NokiaSecretStorage,
];
