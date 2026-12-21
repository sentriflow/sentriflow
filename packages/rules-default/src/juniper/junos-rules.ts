// packages/rules-default/src/juniper/junos-rules.ts
// Juniper JunOS specific rules

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context } from '@sentriflow/core';
import { defineFact, documentOf, equalsIgnoreCase, startsWithIgnoreCase, includesIgnoreCase, locOf } from '@sentriflow/core';
import {
  hasChildCommand,
  getChildCommand,
  getChildCommands,
  findStanza,
  findStanzas,
  getInterfaceUnits,
  isDisabled,
  isPhysicalJunosPort,
  isLoopback,
  parseJunosAddress,
  getTermAction,
  isFilterTermDrop,
  getInsecureServices,
  hasTacacsServer,
  hasRadiusServer,
  getAuthenticationOrder,
  hasNtpAuthentication,
  getNtpServersWithoutKey,
  hasConsoleLogoutOnDisconnect,
  isAuxPortDisabled,
  hasLoginLockout,
  hasIsisInterfaceAuth,
  hasIsisLevelHelloAuth,
  hasBfd,
  hasRpfCheck,
  getBgpPeers,
  bgpPeerHas,
  hasBgpFamily,
  hasBgpPrefixLimit,
  getRpkiValidation,
  hasGracefulRestart,
  hasNsr,
  hasGres,
  hasZoneScreen,
  hasDpdEnabled,
  hasFlowMonitoring,
  hasOspfInterfaceAuth,
  hasSecurityZones,
  hasSecurityPolicies,
  getSecurityLog,
  hasRemoteSyslog,
  junosStatements,
} from '@sentriflow/core/helpers/juniper';
import type { JunosBgpPeer, JunosStatement } from '@sentriflow/core/helpers/juniper';
import {
  ANY_WORD,
  isPlaceholderSecret,
  judgeWholeConfig,
  maskedFindingPath,
  quotedOwnWords,
  secretValueEnd,
  walkStatements,
  type SecretFinding,
  type Trailer,
} from '../common/secret-storage';
// The engine runs a rule on every node whose id starts with its selector, at
// any depth. A stanza of the same name also sits inside `groups <name>`,
// `logical-systems <name>`, `routing-instances <name>` and security zones, so
// each rule says which of them it judges:
//
// - A rule on a stanza the device has once (`system`, `chassis`, ...) judges
//   the top-level one only: `isTopLevel`.
// - A rule on routing protocols judges each instance: `isRoutingProtocolsStanza`.
// - A rule that reports a missing statement never judges `groups` content
//   (`inGroup`). A group holds part of a stanza, and what `apply-groups`
//   adds to the configuration is not worked out, so a statement missing from
//   the group is not missing from the device. A rule that reports a statement
//   that is written (a default community, a clear-text service) still reports
//   it in a group.
import { isTopLevel } from '../common/top-level';

const idIs = (node: ConfigNode | undefined, name: string): boolean =>
  node !== undefined && equalsIgnoreCase(node.id.trim(), name);

/** The blocks enclosing `node`, outermost first ([] at the top level, or without the AST). */
const enclosingBlocks = (node: ConfigNode, context: Context | undefined): readonly ConfigNode[] =>
  documentOf(context)?.ancestors(node) ?? [];

/** True for a node inside a configuration group (`groups <name> ...`). */
const inGroup = (node: ConfigNode, context: Context | undefined): boolean =>
  idIs(enclosingBlocks(node, context)[0], 'groups');

/**
 * True for a `protocols` stanza that holds an instance's routing protocols:
 * the top-level one, a logical system's (`logical-systems <name> protocols`),
 * an SRX tenant system's (`tenants <name> protocols`) or a routing instance's
 * (`routing-instances <name> protocols`, also inside a logical system or a
 * tenant system). Each runs its own BGP, OSPF and IS-IS, so each is judged on
 * its own. A `protocols` node in a group is not judged (see `inGroup`), and
 * one elsewhere is no routing stanza: `host-inbound-traffic protocols` in a
 * security zone lists the protocols the zone accepts.
 */
const isRoutingProtocolsStanza = (node: ConfigNode, context: Context | undefined): boolean => {
  if (isTopLevel(node, context)) return true;
  let path = enclosingBlocks(node, context);
  if ((idIs(path[0], 'logical-systems') || idIs(path[0], 'tenants')) && path.length >= 2) path = path.slice(2);
  return path.length === 0 || (path.length === 2 && idIs(path[0], 'routing-instances'));
};

const NOT_TOP_LEVEL_SYSTEM = 'Not the top-level system stanza.';
const NOT_ROUTING_PROTOCOLS = 'Not the protocols stanza of the device, a logical system, a tenant system or a routing instance.';
const GROUP_CONTENT = 'Configuration group content is not judged.';

/**
 * A statement's text without the `protect:` prefix Junos prints on protected
 * statements ("All protected hierarchies or statements are prefixed with a
 * protect: string", Junos CLI guide, Protecting the Junos OS Configuration).
 */
const bareId = (node: ConfigNode): string => node.id.trim().replace(/^protect:\s+/i, '');

/** Children that are `<keyword>` blocks or one-line `<keyword> ...` statements, `protect:` or not. */
const statementsNamed = (nodes: readonly ConfigNode[], keyword: string): ConfigNode[] => {
  const pattern = new RegExp(`^${keyword}(\\s|;|$)`, 'i');
  return nodes.filter((child) => pattern.test(bareId(child)));
};

/**
 * True when a `keyword` statement directly under `node` (a block, a one-line
 * statement or set lines, written out by junosStatements) matches the
 * pattern. Only the `keyword` statements are written out, so the cost does
 * not grow with the rest of the stanza (thousands of static routes).
 */
const hasStatement = (node: ConfigNode, keyword: string, pattern: RegExp): boolean =>
  junosStatements(statementsNamed(node.children, keyword)).some((statement) => pattern.test(statement.path));

/** A name without the double quotes Junos writes around a name with spaces. */
const unquote = (name: string): string => name.replace(/^"(.*)"$/, '$1');

/** A statement name in a path: a quoted name with spaces, or one word. */
const NAME = '("[^"]*"|\\S+)';
const BGP_LOCAL_AS = new RegExp(`^protocols bgp local-as \\S+`, 'i');
const BGP_GROUP = new RegExp(`^protocols bgp group ${NAME}(?: (.*))?$`, 'i');

/**
 * True when every BGP session of an instance takes its AS from `local-as`:
 * `local-as` at the `bgp` level, or on every group, or, for a group without
 * one, on every neighbour of that group (a group with no neighbour needs its
 * own). `nodes` are the statements of the instance. False without groups.
 * The `local-as` reference lists the bgp, group and neighbor levels.
 */
const bgpLocalAsEverywhere = (nodes: readonly ConfigNode[]): boolean => {
  const paths = junosStatements(statementsNamed(nodes, 'protocols'))
    .map((statement) => statement.path)
    .filter((path) => /^protocols bgp(\s|$)/i.test(path));
  if (paths.some((path) => BGP_LOCAL_AS.test(path))) return true;
  const groups = new Map<string, { local: boolean; neighbors: Map<string, boolean> }>();
  for (const path of paths) {
    const match = path.match(BGP_GROUP);
    const name = match?.[1];
    if (!name) continue;
    const group = groups.get(name) ?? { local: false, neighbors: new Map<string, boolean>() };
    groups.set(name, group);
    const rest = match[2] ?? '';
    if (/^local-as \S+/i.test(rest)) group.local = true;
    const neighbor = rest.match(/^neighbor (\S+)(?: (.*))?$/i);
    if (neighbor?.[1]) {
      const local = /^local-as \S+/i.test(neighbor[2] ?? '');
      group.neighbors.set(neighbor[1], (group.neighbors.get(neighbor[1]) ?? false) || local);
    }
  }
  if (groups.size === 0) return false;
  return [...groups.values()].every(
    (group) => group.local || (group.neighbors.size > 0 && [...group.neighbors.values()].every(Boolean))
  );
};

const LOCAL_AS_ADVICE =
  "Juniper's local-as reference advises also setting routing-options autonomous-system, because some BGP features use that number even when the sessions take their AS from local-as.";

/** The device's statements: the document's top-level statements ([] without the AST). */
const topLevelNodes = (context: Context): readonly ConfigNode[] => documentOf(context)?.topLevel() ?? [];

/**
 * The routing protocols an instance runs: the first word of each statement
 * in its `protocols` block (`bgp`, `ospf`, `ospf3`, ...), and of one-line
 * `protocols bgp ...;` statements. `nodes` are the statements of the instance
 * (the top level, a logical system or a routing instance). An `inactive:` or
 * deactivated protocol is not in the tree.
 */
const instanceProtocols = (nodes: readonly ConfigNode[]): Set<string> => {
  const found = new Set<string>();
  for (const node of nodes) {
    const text = bareId(node);
    const oneLine = text.match(/^protocols\s+([\w-]+)/i)?.[1];
    if (oneLine) {
      found.add(oneLine.toLowerCase());
      continue;
    }
    if (!/^protocols;?$/i.test(text)) continue;
    for (const child of node.children) {
      const word = bareId(child).match(/^[\w-]+/)?.[0];
      if (word) found.add(word.toLowerCase());
    }
  }
  return found;
};

/**
 * Where a `routing-options` stanza outside configuration groups sits.
 * `instance`: a routing instance's (`routing-instances <name>
 * routing-options`, also inside a logical system, a tenant system or a
 * dynamic profile, whose `routing-instances "$junos-routing-instance"` is
 * the template of a subscriber's routing instance). `main`: the top-level
 * stanza, a logical system's or a tenant system's, or one elsewhere.
 * `siblings` are the statements of the same instance (its `protocols`),
 * `device` is true for a main stanza among the device's own statements, and
 * `outer` for an instance the statements of the device or the logical system
 * whose number it uses (none for a tenant system).
 */
interface RoutingOptionsPlace {
  kind: 'main' | 'instance';
  siblings: readonly ConfigNode[];
  device: boolean;
  /** Instance name for messages: "CUST", "CUST (logical system LS1)". */
  name: string;
  outer?: readonly ConfigNode[];
  /** "the top-level routing-options" or "the routing-options of logical system LS1". */
  outerLabel: string;
}

/**
 * State of the routing-options rules, a fact of the document: the memo of
 * each outer statement list and of each main stanza is filled by the first
 * check that asks, so a check costs no more when the device's statements,
 * its routing-options stanzas or its routing instances number in thousands.
 */
interface RoutingRun {
  /** The device's statements (`topLevelNodes`). */
  topLevel: readonly ConfigNode[];
  /** Per outer statement list (the device's, a logical system's): whether a routing-options there sets autonomous-system. */
  outerAs: Map<readonly ConfigNode[], boolean>;
  /** Per statement list of a main stanza: what JUN-BGP-002 judges it by. */
  mainBgp: Map<readonly ConfigNode[], MainBgp>;
}

const newRoutingRun = (topLevel: readonly ConfigNode[]): RoutingRun => ({ topLevel, outerAs: new Map(), mainBgp: new Map() });

const routingRunFact = defineFact('juniper/routing-run', (doc) => newRoutingRun(doc.topLevel()));

const routingRun = (context: Context): RoutingRun => {
  const doc = documentOf(context);
  return doc ? doc.memo(routingRunFact) : newRoutingRun([]);
};

const routingInstancesIn = (nodes: readonly ConfigNode[]): ConfigNode[] =>
  nodes
    .filter((n) => equalsIgnoreCase(bareId(n), 'routing-instances'))
    .flatMap((n) => n.children.filter((c) => c.type !== 'comment'));

/** The routing instances defined beside a main stanza; the device's include those its dynamic profiles create. */
const instancesBeside = (siblings: readonly ConfigNode[], device: boolean): ConfigNode[] => {
  const profiles = device ? siblings.filter((n) => equalsIgnoreCase(bareId(n), 'dynamic-profiles')).flatMap((n) => n.children) : [];
  return [...routingInstancesIn(siblings), ...profiles.flatMap((profile) => routingInstancesIn(profile.children))];
};

const routingOptionsPlace = (node: ConfigNode, context: Context): RoutingOptionsPlace => {
  const path = enclosingBlocks(node, context).filter((n) => n.type !== 'virtual_root');
  const run = routingRun(context);
  const place: RoutingOptionsPlace = { kind: 'main', siblings: [], device: false, name: '', outerLabel: 'the top-level routing-options' };
  let prefix: ConfigNode[] = [];
  let rest = path;
  const head = path[0] ? bareId(path[0]).toLowerCase() : '';
  if ((head === 'logical-systems' || head === 'tenants' || head === 'dynamic-profiles') && path.length >= 2) {
    prefix = path.slice(0, 2);
    rest = path.slice(2);
  }
  const system = prefix[1];
  const systemName = system ? bareId(system) : '';
  const systemLabel =
    head === 'tenants' ? `tenant system ${systemName}` : head === 'dynamic-profiles' ? `dynamic profile ${systemName}` : `logical system ${systemName}`;
  // A logical system has its own main instance; a dynamic profile's routing
  // instance is created on the device, beside the top-level one.
  const ownMain = head === 'logical-systems';
  const outer = ownMain && system ? system.children : run.topLevel;
  const instanceNode = rest[1];
  if (rest.length === 2 && instanceNode && equalsIgnoreCase(bareId(rest[0] ?? instanceNode), 'routing-instances')) {
    return {
      kind: 'instance',
      siblings: instanceNode.children,
      device: false,
      name: system ? `${bareId(instanceNode)} (${systemLabel})` : bareId(instanceNode),
      outer: head === 'tenants' ? undefined : outer,
      outerLabel: ownMain ? `the routing-options of ${systemLabel}` : 'the top-level routing-options',
    };
  }
  const parent = path.at(-1);
  return { ...place, siblings: parent ? parent.children : run.topLevel, device: !parent };
};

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
// System Security Rules
// ============================================================================

/**
 * JUN-SYS-001: Root authentication must be configured
 */
export const RootAuthRequired: IRule = {
  id: 'JUN-SYS-001',
  selector: 'system',
  vendor: 'juniper-junos',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure "root-authentication" under system stanza with encrypted-password or ssh-rsa/ssh-ecdsa/ssh-ed25519.',
    security: {
      cwe: ['CWE-306'],
      cvssScore: 9.8,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'hardening' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-SYS-001', node, NOT_TOP_LEVEL_SYSTEM);
    }
    const rootAuth = findStanza(node, 'root-authentication');
    if (!rootAuth) {
      return {
        passed: false,
        message: 'System missing root-authentication configuration.',
        ruleId: 'JUN-SYS-001',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    // Check for encrypted-password or ssh-rsa
    const hasPassword = hasChildCommand(rootAuth, 'encrypted-password');
    const hasSshKey =
      hasChildCommand(rootAuth, 'ssh-rsa') ||
      hasChildCommand(rootAuth, 'ssh-ecdsa') ||
      hasChildCommand(rootAuth, 'ssh-ed25519');

    if (!hasPassword && !hasSshKey) {
      return {
        passed: false,
        message: 'Root authentication has no password or SSH key configured.',
        ruleId: 'JUN-SYS-001',
        nodeId: node.id,
        level: 'error',
        loc: locOf(rootAuth),
      };
    }

    return {
      passed: true,
      message: 'Root authentication is properly configured.',
      ruleId: 'JUN-SYS-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * JUN-SYS-002: SSH service must be enabled under system services
 */
export const SshServiceRequired: IRule = {
  id: 'JUN-SYS-002',
  selector: 'system',
  vendor: 'juniper-junos',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure "services { ssh; }" under system stanza.',
    security: {
      cwe: ['CWE-319'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-SYS-002', node, NOT_TOP_LEVEL_SYSTEM);
    }
    const services = findStanza(node, 'services');
    if (!services) {
      return {
        passed: false,
        message: 'System missing services configuration.',
        ruleId: 'JUN-SYS-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    const hasSsh = hasChildCommand(services, 'ssh');
    if (!hasSsh) {
      return {
        passed: false,
        message: 'SSH service is not enabled. Configure "ssh" under services.',
        ruleId: 'JUN-SYS-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'SSH service is enabled.',
      ruleId: 'JUN-SYS-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * JUN-SYS-003: Syslog must be configured
 */
export const SyslogRequired: IRule = {
  id: 'JUN-SYS-003',
  selector: 'system',
  vendor: 'juniper-junos',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "syslog" under system stanza with appropriate log destinations.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-SYS-003', node, NOT_TOP_LEVEL_SYSTEM);
    }
    const syslog = findStanza(node, 'syslog');
    if (!syslog) {
      return {
        passed: false,
        message: 'System missing syslog configuration.',
        ruleId: 'JUN-SYS-003',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    // Check for at least one log destination (file or host)
    const hasFile = hasChildCommand(syslog, 'file');
    const hasHost = hasChildCommand(syslog, 'host');

    if (!hasFile && !hasHost) {
      return {
        passed: false,
        message: 'Syslog configured but no log destinations (file or host) defined.',
        ruleId: 'JUN-SYS-003',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Syslog is properly configured.',
      ruleId: 'JUN-SYS-003',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * JUN-SYS-004: NTP must be configured
 */
export const NtpRequired: IRule = {
  id: 'JUN-SYS-004',
  selector: 'system',
  vendor: 'juniper-junos',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "ntp" under system stanza with at least one NTP server.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-SYS-004', node, NOT_TOP_LEVEL_SYSTEM);
    }
    const ntp = findStanza(node, 'ntp');
    if (!ntp) {
      return {
        passed: false,
        message: 'System missing NTP configuration.',
        ruleId: 'JUN-SYS-004',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    // Check for at least one server
    const hasServer = hasChildCommand(ntp, 'server');
    if (!hasServer) {
      return {
        passed: false,
        message: 'NTP configured but no servers defined.',
        ruleId: 'JUN-SYS-004',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'NTP is properly configured.',
      ruleId: 'JUN-SYS-004',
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
 * JUN-IF-001: Physical interfaces should have descriptions
 */
export const JunosInterfaceDescription: IRule = {
  id: 'JUN-IF-001',
  selector: 'interfaces',
  vendor: 'juniper-junos',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "description" to each physical interface.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    // Only the top-level "interfaces" stanza defines interfaces; nested ones
    // (security zones, protocols) only reference them.
    const doc = documentOf(context);
    if (doc && doc.parentOf(node) !== null) {
      return { passed: true, message: 'Interface references, not definitions.', ruleId: 'JUN-IF-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const findings: RuleResult[] = [];

    for (const child of node.children) {
      const ifaceName = child.id;

      // Only check physical interfaces
      if (!isPhysicalJunosPort(ifaceName)) {
        continue;
      }

      // Skip disabled interfaces
      if (isDisabled(child)) {
        continue;
      }

      const hasDesc = hasChildCommand(child, 'description');
      if (!hasDesc) {
        findings.push(offenderResult('JUN-IF-001', child, `Interface "${ifaceName}" missing description.`, 'warning'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All physical interfaces have descriptions.',
      ruleId: 'JUN-IF-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Routing Protocol Rules
// ============================================================================

/**
 * JUN-BGP-001: BGP must have router-id configured in routing-options
 */
export const JunosBgpRouterId: IRule = {
  id: 'JUN-BGP-001',
  selector: 'routing-options',
  vendor: 'juniper-junos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "router-id" under routing-options stanza.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (inGroup(node, context)) {
      return passResult('JUN-BGP-001', node, GROUP_CONTENT);
    }
    const hasRouterId = hasStatement(node, 'router-id', /^router-id \S+/i);
    const place = routingOptionsPlace(node, context);
    if (place.kind === 'instance') {
      // Juniper: "You must configure a router-id in order for BGP and OSPF to
      // function in a routing instance"; the main instance's is not inherited
      // for OSPFv3 or IPv6 BGP (CLI reference, router-id).
      const protocols = instanceProtocols(place.siblings);
      const running = (
        [
          ['bgp', 'BGP'],
          ['ospf', 'OSPF'],
          ['ospf3', 'OSPFv3'],
        ] as const
      )
        .filter(([word]) => protocols.has(word))
        .map(([, label]) => label);
      if (running.length === 0) {
        return passResult('JUN-BGP-001', node, `Routing instance ${place.name} runs no BGP, OSPF or OSPFv3, so its router-id is not judged.`);
      }
      if (!hasRouterId) {
        return failResult(
          'JUN-BGP-001',
          node,
          `Routing instance ${place.name} runs ${running.join(' and ')} but has no router-id in its routing-options. Configure one in the instance.`,
          'warning'
        );
      }
      return passResult('JUN-BGP-001', node, 'Router-id is configured.');
    }
    if (!hasRouterId) {
      return {
        passed: false,
        message: 'Routing-options missing explicit router-id.',
        ruleId: 'JUN-BGP-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Router-id is configured.',
      ruleId: 'JUN-BGP-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/** True when a routing-options stanza sets autonomous-system. */
const setsAs = (stanza: ConfigNode): boolean => hasStatement(stanza, 'autonomous-system', /^autonomous-system \S+/i);

/** Whether a routing-options stanza in `outer` (the device's or a logical system's statements) sets autonomous-system, read once per run. */
const outerSetsAs = (run: RoutingRun, outer: readonly ConfigNode[]): boolean => {
  let sets = run.outerAs.get(outer);
  if (sets === undefined) {
    sets = statementsNamed(outer, 'routing-options').some((stanza) => setsAs(stanza) || /^routing-options autonomous-system \S+/i.test(bareId(stanza)));
    run.outerAs.set(outer, sets);
  }
  return sets;
};

/** What JUN-BGP-002 judges the main routing-options stanzas of one statement list by. */
interface MainBgp {
  /** BGP runs in the statements themselves. */
  ownBgp: boolean;
  /** BGP runs in a routing instance defined beside them. */
  bgpInstances: boolean;
  /** Routing instances running BGP without routing-options of their own, and their names. */
  relying: ConfigNode[];
  names: string;
  /** Every BGP session involved takes its AS from local-as; worked out when first needed. */
  localAsOnly?: boolean;
}

/** The MainBgp of a main stanza's statements, read once per run. */
const mainBgpOf = (run: RoutingRun, place: RoutingOptionsPlace): MainBgp => {
  let main = run.mainBgp.get(place.siblings);
  if (!main) {
    const bgpInstances = instancesBeside(place.siblings, place.device).filter((instance) => instanceProtocols(instance.children).has('bgp'));
    // Instances with routing-options of their own are judged at that stanza.
    const relying = bgpInstances.filter((instance) => statementsNamed(instance.children, 'routing-options').length === 0);
    main = {
      ownBgp: instanceProtocols(place.siblings).has('bgp'),
      bgpInstances: bgpInstances.length > 0,
      relying,
      names: relying.map((instance) => bareId(instance)).join(', '),
    };
    run.mainBgp.set(place.siblings, main);
  }
  return main;
};

/**
 * JUN-BGP-002: BGP must have autonomous-system configured
 */
export const JunosBgpAsNumber: IRule = {
  id: 'JUN-BGP-002',
  selector: 'routing-options',
  vendor: 'juniper-junos',
  category: 'Routing',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "autonomous-system" under routing-options stanza.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (inGroup(node, context)) {
      return passResult('JUN-BGP-002', node, GROUP_CONTENT);
    }
    const ast = context.getAst?.();
    if (!ast) {
      return { passed: true, message: 'Cannot check without AST context.', ruleId: 'JUN-BGP-002', nodeId: node.id, level: 'info', loc: node.loc };
    }
    // BGP runs where a `protocols` block of the device, a logical system or a
    // routing instance has `bgp`; an SRX zone's `host-inbound-traffic
    // protocols { bgp; }` only accepts BGP traffic.
    const place = routingOptionsPlace(node, context);
    const run = routingRun(context);
    if (place.kind === 'instance') {
      if (!instanceProtocols(place.siblings).has('bgp')) {
        return passResult('JUN-BGP-002', node, `Routing instance ${place.name} runs no BGP.`);
      }
      if (setsAs(node)) return passResult('JUN-BGP-002', node, 'Autonomous-system is configured.');
      // A routing instance without its own number uses the main instance's
      // ("the global AS number defined in the master instance", Juniper,
      // Autonomous Systems for BGP Sessions).
      if (place.outer && outerSetsAs(run, place.outer)) {
        return passResult('JUN-BGP-002', node, `Routing instance ${place.name} sets no autonomous-system; the one in ${place.outerLabel} applies.`);
      }
      // Sessions that all take their AS from local-as run (Junos commits it),
      // but Juniper advises setting the global number too.
      if (bgpLocalAsEverywhere(place.siblings)) {
        return failResult(
          'JUN-BGP-002',
          node,
          place.outer
            ? `BGP in routing instance ${place.name} takes its AS from local-as, and autonomous-system is set neither in its routing-options nor in ${place.outerLabel}. ${LOCAL_AS_ADVICE}`
            : `BGP in routing instance ${place.name} takes its AS from local-as, and its routing-options has no autonomous-system. ${LOCAL_AS_ADVICE}`,
          'info'
        );
      }
      // The device's number is not taken for a tenant system's routing instance.
      if (!place.outer) {
        return failResult('JUN-BGP-002', node, `BGP runs in routing instance ${place.name} but its routing-options has no autonomous-system.`, 'error');
      }
      return failResult(
        'JUN-BGP-002',
        node,
        `BGP runs in routing instance ${place.name} but autonomous-system is set neither in its routing-options nor in ${place.outerLabel}.`,
        'error'
      );
    }
    const main = mainBgpOf(run, place);
    const { ownBgp, relying, names } = main;
    if (!ownBgp && relying.length === 0) {
      return passResult(
        'JUN-BGP-002',
        node,
        main.bgpInstances ? 'BGP runs only in routing instances with routing-options of their own, which are judged there.' : 'BGP not configured.'
      );
    }
    if (!setsAs(node)) {
      main.localAsOnly ??= (!ownBgp || bgpLocalAsEverywhere(place.siblings)) && relying.every((instance) => bgpLocalAsEverywhere(instance.children));
      if (main.localAsOnly) {
        return failResult(
          'JUN-BGP-002',
          node,
          ownBgp
            ? `BGP takes its AS from local-as, and autonomous-system is not defined in routing-options. ${LOCAL_AS_ADVICE}`
            : `BGP runs in routing instance ${names} without routing-options of its own and takes its AS from local-as, and autonomous-system is not defined in routing-options. ${LOCAL_AS_ADVICE}`,
          'info'
        );
      }
      return failResult(
        'JUN-BGP-002',
        node,
        ownBgp
          ? 'BGP configured but autonomous-system not defined in routing-options.'
          : `BGP runs in routing instance ${names} without routing-options of its own, but autonomous-system is not defined in routing-options.`,
        'error'
      );
    }

    return {
      passed: true,
      message: 'Autonomous-system is configured.',
      ruleId: 'JUN-BGP-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * JUN-OSPF-001: OSPF areas should have interfaces assigned
 */
export const JunosOspfAreaInterfaces: IRule = {
  id: 'JUN-OSPF-001',
  selector: 'protocols',
  vendor: 'juniper-junos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure an interface in each OSPF area, or a virtual link in the backbone area when it is reached through a transit area.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isRoutingProtocolsStanza(node, context)) {
      return passResult('JUN-OSPF-001', node, NOT_ROUTING_PROTOCOLS);
    }
    const ospf = findStanza(node, 'ospf');
    if (!ospf) {
      return { passed: true, message: 'OSPF not configured.', ruleId: 'JUN-OSPF-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const areas = findStanzas(ospf, /^area/i);
    if (areas.length === 0) {
      return {
        passed: false,
        message: 'OSPF configured but no areas defined.',
        ruleId: 'JUN-OSPF-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];
    for (const area of areas) {
      const hasInterface = hasChildCommand(area, 'interface ');
      const backbone = /^area (?:0|0\.0\.0\.0)$/i.test(area.id);
      const hasVirtualLink = backbone &&
        hasStatement(area, 'virtual-link', /^virtual-link neighbor-id \S+ transit-area \S+/i);
      if (!hasInterface && !hasVirtualLink) {
        findings.push(offenderResult('JUN-OSPF-001', area, `OSPF area "${area.id}" has no interfaces configured.`, 'warning'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All OSPF areas have an interface or a backbone virtual link configured.',
      ruleId: 'JUN-OSPF-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Policy Rules
// ============================================================================

/**
 * JUN-POL-001: Policy statements should have explicit accept/reject actions
 */
export const JunosPolicyAction: IRule = {
  id: 'JUN-POL-001',
  selector: 'policy-options',
  vendor: 'juniper-junos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Ensure all policy-statement terms have explicit "then accept" or "then reject" actions.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (inGroup(node, context)) {
      return passResult('JUN-POL-001', node, GROUP_CONTENT);
    }
    const policyStatements = findStanzas(node, /^policy-statement/i);
    if (policyStatements.length === 0) {
      return { passed: true, message: 'No policy statements configured.', ruleId: 'JUN-POL-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const findings: RuleResult[] = [];

    for (const policy of policyStatements) {
      const terms = findStanzas(policy, /^term/i);

      // Check if policy has any terms
      if (terms.length === 0) {
        // Policy without terms - check for a direct "then" (stanza or "then accept" command)
        const hasThen = policy.children.some((c) => /^then(\s|;|$)/i.test(c.id.trim()));
        if (!hasThen) {
          findings.push(offenderResult('JUN-POL-001', policy, `Policy "${policy.id}" has no terms and no default action.`, 'warning'));
        }
        continue;
      }

      // Check each term for action
      for (const term of terms) {
        const action = getTermAction(term);
        if (!action) {
          findings.push(offenderResult('JUN-POL-001', term, `Policy "${policy.id}" term "${term.id}" has no explicit action.`, 'warning'));
        }
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All policy statements have explicit actions.',
      ruleId: 'JUN-POL-001',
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
 * True for a filter term without match conditions ("from") that accepts every
 * packet reaching it. A term whose actions include no terminating action
 * (only count, log, syslog, ..., or no "then" at all) accepts by default, so
 * it is accept-all unless it has a terminating action other than accept
 * (discard, reject, logical-system, routing-instance, topology) or a
 * flow-control "next" action. A term that calls another filter is not.
 */
const NON_ACCEPT_TERMINATING_ACTION = /^(discard|reject|logical-system|routing-instance|topology|next)(\s|$)/i;

const isAcceptAllTerm = (term: ConfigNode): boolean => {
  if (term.children.some((c) => /^(from|filter)(\s|$)/i.test(c.id.trim()))) return false;
  const actions: string[] = [];
  for (const c of term.children) {
    const id = c.id.trim();
    const inline = /^then\s+(.+?);?$/i.exec(id);
    if (inline?.[1]) actions.push(inline[1]);
    else if (/^then$/i.test(id)) actions.push(...c.children.map((a) => a.id.trim()));
  }
  return !actions.some((a) => NON_ACCEPT_TERMINATING_ACTION.test(a));
};

/**
 * JUN-FW-001: Firewall filters should have a default deny term
 */
export const JunosFirewallDefaultDeny: IRule = {
  id: 'JUN-FW-001',
  selector: 'firewall',
  vendor: 'juniper-junos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'End each filter with an explicit "then discard" (or "then reject") term, with count or syslog to see what it drops. JunOS discards unmatched packets implicitly, but a final term without match conditions that accepts lets all remaining traffic through.',
    security: {
      cwe: ['CWE-284'],
    },
    tags: [
      { type: 'general', label: 'firewall' },
      { type: 'general', label: 'deny-by-default' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (inGroup(node, context)) {
      return passResult('JUN-FW-001', node, GROUP_CONTENT);
    }
    // Find all filters (could be under family inet, family inet6, or directly)
    const findFilters = (n: ConfigNode): ConfigNode[] => {
      const filters: ConfigNode[] = [];
      for (const child of n.children) {
        if (startsWithIgnoreCase(child.id, 'filter')) {
          filters.push(child);
        }
        if (startsWithIgnoreCase(child.id, 'family')) {
          filters.push(...findFilters(child));
        }
      }
      return filters;
    };

    const filters = findFilters(node);
    if (filters.length === 0) {
      return { passed: true, message: 'No firewall filters configured.', ruleId: 'JUN-FW-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const findings: RuleResult[] = [];

    for (const filter of filters) {
      const terms = findStanzas(filter, /^term/i);
      if (terms.length === 0) {
        continue;
      }

      // Check if last term is a deny
      const lastTerm = terms[terms.length - 1];
      if (!lastTerm) {
        continue;
      }
      if (isFilterTermDrop(lastTerm)) {
        continue;
      }
      // Every JunOS filter ends with an implicit discard; only a last term that
      // matches everything and accepts lets unmatched traffic through.
      if (isAcceptAllTerm(lastTerm)) {
        findings.push(
          offenderResult('JUN-FW-001', filter, `Filter "${filter.id}" ends with term "${lastTerm.id}", which accepts all remaining traffic.`, 'warning')
        );
      } else {
        findings.push(
          offenderResult(
            'JUN-FW-001',
            filter,
            `Filter "${filter.id}" has no explicit final deny term; unmatched packets hit the implicit discard. Add a final "then discard" term with count or syslog to see them.`,
            'info'
          )
        );
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'All firewall filters have default deny.',
      ruleId: 'JUN-FW-001',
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
 * JUN-SNMP-001: SNMP community should not be public/private
 */
export const JunosSnmpNoCommunity: IRule = {
  id: 'JUN-SNMP-001',
  junosView: 'physical',
  selector: 'snmp',
  vendor: 'juniper-junos',
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Use complex community strings or migrate to SNMPv3.',
    security: {
      cwe: ['CWE-798'],
    },
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const communities = findStanzas(node, /^community/i);
    if (communities.length === 0) {
      return { passed: true, message: 'No SNMP communities configured.', ruleId: 'JUN-SNMP-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const findings: RuleResult[] = [];

    for (const comm of communities) {
      // Extract community name from "community <name>"
      const name = comm.id.split(/\s+/)[1]?.toLowerCase();
      if (name === 'public' || name === 'private') {
        findings.push(offenderResult('JUN-SNMP-001', comm, `Default SNMP community "${name}" detected.`, 'error'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'SNMP communities are not default values.',
      ruleId: 'JUN-SNMP-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Protocol Security Rules
// ============================================================================

// ============================================================================
// Ported rules
// ============================================================================

const generalTags = (...labels: string[]) => labels.map((label) => ({ type: 'general' as const, label }));

const passResult = (ruleId: string, node: ConfigNode, message: string): RuleResult => ({
  passed: true,
  message,
  ruleId,
  nodeId: node.id,
  level: 'info',
  loc: node.loc,
});

const failResult = (
  ruleId: string,
  node: ConfigNode,
  message: string,
  level: RuleResult['level']
): RuleResult => ({
  passed: false,
  message,
  ruleId,
  nodeId: node.id,
  level,
  loc: node.loc,
});

/** Top-level stanza by name (e.g. "chassis", "protocols"). */
const topLevelStanza = (context: Context, name: string): ConfigNode | undefined =>
  context.getAst?.()?.find((n) => equalsIgnoreCase(n.id.trim(), name));

/**
 * True for a public AS number. Private (RFC 6996), documentation (RFC 5398) and
 * reserved numbers are not public. Accepts asplain and asdot ("1.10").
 */
const isPublicAsn = (asn: string): boolean => {
  const dot = asn.match(/^(\d+)\.(\d+)$/);
  const value = dot?.[1] && dot[2] ? Number(dot[1]) * 65536 + Number(dot[2]) : Number(asn);
  if (!Number.isInteger(value) || value <= 0) return false;
  if (value === 23456 || (value >= 64496 && value <= 131071)) return false; // AS_TRANS, doc, private, reserved
  if (value >= 4200000000) return false; // 4-byte private and reserved
  return value <= 4294967295;
};

/** Peer AS of a BGP peer, from the most specific level that sets it. */
const bgpPeerAs = (peer: JunosBgpPeer): string | undefined => {
  for (const level of peer.levels) {
    const peerAs = getChildCommand(level, 'peer-as ');
    const value = peerAs?.id.trim().split(/\s+/)[1];
    if (value) return value.replace(/;$/, '');
  }
  return undefined;
};

/** Peers that exist: neighbors, and groups that accept dynamic peers ("allow"). */
const activeBgpPeers = (bgp: ConfigNode): JunosBgpPeer[] =>
  getBgpPeers(bgp).filter((p) => p.neighborNode || hasChildCommand(p.groupNode, 'allow'));

/**
 * Findings for peers that fail a check: one at the group when none
 * of its peers comply, otherwise one at each neighbor that does not.
 */
const groupPeerFindings = (
  ruleId: string,
  peers: JunosBgpPeer[],
  failing: JunosBgpPeer[],
  what: string,
  level: RuleResult['level'] = 'warning'
): RuleResult[] => {
  const findings: RuleResult[] = [];
  const groups = [...new Set(failing.map((p) => p.group))];
  for (const group of groups) {
    const all = peers.filter((p) => p.group === group);
    const bad = failing.filter((p) => p.group === group);
    const groupNode = bad[0]?.groupNode;
    if (bad.length === all.length && groupNode) {
      findings.push(offenderResult(ruleId, groupNode, `eBGP group ${group} has ${what}.`, level));
      continue;
    }
    for (const peer of bad) {
      findings.push(
        offenderResult(ruleId, peer.neighborNode ?? peer.groupNode, `eBGP group ${group}: neighbor ${peer.neighbor ?? '(dynamic)'} has ${what}.`, level)
      );
    }
  }
  return findings;
};

/**
 * JUN-MGMT-002: Disable clear-text management services
 */
export const JunosInsecureServices: IRule = {
  id: 'JUN-MGMT-002',
  junosView: 'physical',
  selector: 'system',
  vendor: 'juniper-junos',
  category: 'Service-Hardening',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Delete insecure services: finger, ftp, xnm-clear-text, web-management http.',
    security: {
      cwe: ['CWE-319'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: generalTags('hardening', 'clear-text'),
  },
  check: (node: ConfigNode): RuleResult => {
    const services = findStanza(node, 'services');
    if (!services) {
      return passResult('JUN-MGMT-002', node, 'No services stanza configured.');
    }
    // Telnet is reported by JSON-JUNOS-002.
    const insecure = getInsecureServices(services).filter((s) => s !== 'telnet');
    if (insecure.length > 0) {
      return failResult(
        'JUN-MGMT-002',
        node,
        `Insecure services enabled: ${insecure.join(', ')}. These should be disabled.`,
        'error'
      );
    }
    return passResult('JUN-MGMT-002', node, 'No insecure services detected.');
  },
};

/**
 * JUN-MGMT-003: SSH must not accept root password logins
 */
export const JunosSshRootLogin: IRule = {
  id: 'JUN-MGMT-003',
  selector: 'system',
  vendor: 'juniper-junos',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure "root-login deny" (or "deny-password", which still accepts key logins) under system services ssh explicitly; never "root-login allow".',
    security: {
      cwe: ['CWE-250'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: generalTags('ssh', 'hardening', 'authentication'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-MGMT-003', node, 'Not the top-level system stanza.');
    }
    // Blocks, one-line statements and set lines alike; the last root-login wins.
    const statements = junosStatements(statementsNamed(node.children, 'services'));
    // A missing SSH service is reported by JUN-SYS-002, SSHv1 by JSON-JUNOS-001.
    if (!statements.some((statement) => /^services ssh(\s|$)/i.test(statement.path))) {
      return passResult('JUN-MGMT-003', node, 'SSH service not configured.');
    }
    let last: JunosStatement | undefined;
    for (const statement of statements) {
      if (/^services ssh root-login [\w-]+$/i.test(statement.path)) last = statement;
    }
    const rootLogin = last?.path.split(' ').at(-1)?.toLowerCase();
    if (rootLogin === 'allow') {
      return offenderResult(
        'JUN-MGMT-003',
        last?.nodes.at(-1) ?? node,
        'SSH accepts root logins with a password ("root-login allow"). Configure "root-login deny".',
        'error'
      );
    }
    if (rootLogin === undefined) {
      // The default differs by platform and release (docs/vendor-defaults.md).
      return failResult(
        'JUN-MGMT-003',
        node,
        'SSH root-login is not set. The JunOS default is deny-password (deny on MX Series from 17.4R1), but MX240/MX480/MX960/MX2010/MX2020 before 17.4R1 allowed root password logins. Configure "root-login deny" explicitly.',
        'info'
      );
    }
    if (rootLogin === 'deny-password') {
      // deny-password refuses root logins only for methods that need a password.
      return passResult('JUN-MGMT-003', node, 'SSH root password logins are denied (root-login deny-password); key logins remain possible.');
    }
    if (rootLogin === 'deny') {
      return passResult('JUN-MGMT-003', node, 'SSH root logins are denied (root-login deny).');
    }
    return passResult('JUN-MGMT-003', node, `SSH root-login is ${rootLogin}.`);
  },
};

/**
 * JUN-MGMT-004: AAA with TACACS+/RADIUS should be configured and used
 */
export const JunosAaaRequired: IRule = {
  id: 'JUN-MGMT-004',
  selector: 'system',
  vendor: 'juniper-junos',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure TACACS+ or RADIUS servers and list them in authentication-order for centralized AAA.',
    security: {
      cwe: ['CWE-287'],
    },
    tags: generalTags('authentication', 'aaa'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-MGMT-004', node, 'Not the top-level system stanza.');
    }
    const hasTacacs = hasTacacsServer(node);
    const hasRadius = hasRadiusServer(node);
    if (!hasTacacs && !hasRadius) {
      return failResult(
        'JUN-MGMT-004',
        node,
        'No centralized AAA (TACACS+ or RADIUS) configured. Consider implementing for centralized authentication.',
        'warning'
      );
    }
    const order = getAuthenticationOrder(node);
    if (order.length === 0) {
      return failResult(
        'JUN-MGMT-004',
        node,
        'AAA servers configured but authentication-order not set, so only local passwords are used. Configure authentication-order.',
        'warning'
      );
    }
    if (!(hasTacacs && order.includes('tacplus')) && !(hasRadius && order.includes('radius'))) {
      return failResult(
        'JUN-MGMT-004',
        node,
        `authentication-order (${order.join(' ')}) does not use the configured ${hasTacacs ? 'TACACS+' : 'RADIUS'} servers.`,
        'warning'
      );
    }
    return passResult('JUN-MGMT-004', node, 'Centralized AAA is properly configured with authentication-order.');
  },
};

/**
 * JUN-MGMT-005: SNMPv3 should be used instead of v1/v2c communities
 */
export const JunosSnmpV3Required: IRule = {
  id: 'JUN-MGMT-005',
  junosView: 'physical',
  selector: 'snmp',
  vendor: 'juniper-junos',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure SNMPv3 with authPriv security level. Remove SNMPv1/v2c communities.',
    security: {
      cwe: ['CWE-319'],
    },
    tags: generalTags('snmp', 'encryption'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    // A community is a written statement, so a configuration group's is reported too.
    const path = enclosingBlocks(node, context);
    const grouped = path.length === 2 && idIs(path[0], 'groups');
    if (!isTopLevel(node, context) && !grouped) {
      return passResult('JUN-MGMT-005', node, 'Not the top-level snmp stanza or a configuration group.');
    }
    // One finding per community, at its line. Default community names
    // ("public", "private") are reported by JUN-SNMP-001.
    const communities = node.children.filter((child) => /^community\s+\S/i.test(bareId(child)));
    if (communities.length === 0) {
      return passResult('JUN-MGMT-005', node, 'No SNMPv1/v2c communities configured.');
    }
    const snmpStanzas = grouped ? [node, ...statementsNamed(topLevelNodes(context), 'snmp')] : [node];
    const v3 = snmpStanzas.some((snmp) => statementsNamed(snmp.children, 'v3').length > 0);
    const message = v3
      ? 'SNMP community (v1/v2c) still configured although SNMPv3 is also configured; the community is sent in plain text. Remove it and use SNMPv3 with authPriv.'
      : 'SNMP community (v1/v2c) configured without SNMPv3. Migrate to SNMPv3 with authPriv.';
    return communities.map((community) => offenderResult('JUN-MGMT-005', community, message, 'warning'));
  },
};

/**
 * JUN-MGMT-006: NTP servers must be authenticated
 */
export const JunosNtpAuthentication: IRule = {
  id: 'JUN-MGMT-006',
  selector: 'system',
  vendor: 'juniper-junos',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Configure NTP authentication-key and trusted-key, and reference the key on each server ("server <ip> key <id>").',
    security: {
      cwe: ['CWE-294'],
    },
    tags: generalTags('ntp', 'time-sync', 'authentication'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-MGMT-006', node, 'Not the top-level system stanza.');
    }
    const ntp = findStanza(node, 'ntp');
    // Missing NTP or servers is reported by JUN-SYS-004.
    if (!ntp || !hasChildCommand(ntp, 'server')) {
      return passResult('JUN-MGMT-006', node, 'No NTP servers configured.');
    }
    if (!hasNtpAuthentication(ntp)) {
      return failResult(
        'JUN-MGMT-006',
        node,
        'NTP configured without authentication. Configure authentication-key and trusted-key.',
        'warning'
      );
    }
    const unkeyed = getNtpServersWithoutKey(ntp);
    if (unkeyed.length > 0) {
      return failResult(
        'JUN-MGMT-006',
        node,
        `NTP server(s) without an authentication key: ${unkeyed.join(', ')}. Add "key <id>" to each server.`,
        'warning'
      );
    }
    return passResult('JUN-MGMT-006', node, 'NTP is properly configured with authentication.');
  },
};

/**
 * JUN-MGMT-008: Console and auxiliary port security
 */
export const JunosConsoleSecurity: IRule = {
  id: 'JUN-MGMT-008',
  selector: 'system',
  vendor: 'juniper-junos',
  category: 'Session-Management',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure console log-out-on-disconnect and disable the auxiliary port if not used.',
    security: {
      cwe: ['CWE-613'],
    },
    tags: generalTags('console', 'hardening'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-MGMT-008', node, 'Not the top-level system stanza.');
    }
    const issues: string[] = [];
    if (!hasConsoleLogoutOnDisconnect(node)) {
      issues.push('Console log-out-on-disconnect not configured');
    }
    if (!isAuxPortDisabled(node)) {
      issues.push('Auxiliary port configured but not disabled');
    }
    if (issues.length > 0) {
      return failResult('JUN-MGMT-008', node, issues.join('. ') + '.', 'info');
    }
    return passResult('JUN-MGMT-008', node, 'Console and auxiliary port security configured.');
  },
};

/**
 * JUN-MGMT-009: Login retry limits should be configured: failed logins lock the
 * account (retry-options lockout-period)
 */
export const JunosLoginRetryOptions: IRule = {
  id: 'JUN-MGMT-009',
  selector: 'system',
  vendor: 'juniper-junos',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure "retry-options lockout-period <minutes>" (and tries-before-disconnect) under system login. JunOS disconnects after 3 failed tries by default but locks no account.',
    security: {
      cwe: ['CWE-307'],
    },
    tags: generalTags('authentication', 'brute-force'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-MGMT-009', node, 'Not the top-level system stanza.');
    }
    if (!hasLoginLockout(node)) {
      return failResult(
        'JUN-MGMT-009',
        node,
        'Login lockout not configured: JunOS disconnects after 3 failed tries by default (tries-before-disconnect) but locks no account without retry-options lockout-period.',
        'warning'
      );
    }
    return passResult('JUN-MGMT-009', node, 'Login lockout is configured.');
  },
};

/**
 * JUN-CTRL-002: IS-IS hello authentication should be configured
 */
export const JunosIsisAuthentication: IRule = {
  id: 'JUN-CTRL-002',
  selector: 'protocols',
  vendor: 'juniper-junos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation:
      'Configure IS-IS hello authentication: "level <n> authentication-key" under protocols isis, or "level <n> hello-authentication-key" on each interface.',
    security: {
      cwe: ['CWE-287'],
    },
    tags: generalTags('routing', 'authentication', 'isis'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isRoutingProtocolsStanza(node, context)) {
      return passResult('JUN-CTRL-002', node, NOT_ROUTING_PROTOCOLS);
    }
    const isis = findStanza(node, 'isis');
    if (!isis) {
      return passResult('JUN-CTRL-002', node, 'IS-IS not configured.');
    }
    if (hasIsisLevelHelloAuth(isis)) {
      return passResult('JUN-CTRL-002', node, 'IS-IS level authentication covers hellos on all interfaces.');
    }
    const findings: RuleResult[] = [];
    for (const iface of findStanzas(isis, /^interface\s/i)) {
      const ifaceName = iface.id.replace(/^interface\s+/i, '').trim();
      // Loopback and passive interfaces form no adjacency.
      if (isLoopback(ifaceName) || hasChildCommand(iface, 'passive') || isDisabled(iface)) continue;
      if (!hasIsisInterfaceAuth(iface)) {
        findings.push(offenderResult('JUN-CTRL-002', iface, `IS-IS interface ${ifaceName} has no hello-authentication.`, 'warning'));
      }
    }
    if (findings.length > 0) return findings;
    return passResult('JUN-CTRL-002', node, 'All IS-IS interfaces have authentication configured.');
  },
};

/**
 * JUN-CTRL-003: BFD should be configured for fast failure detection
 */
export const JunosBfdRecommended: IRule = {
  id: 'JUN-CTRL-003',
  selector: 'protocols',
  vendor: 'juniper-junos',
  category: 'High-Availability',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure BFD (bfd-liveness-detection) for routing protocol adjacencies.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isRoutingProtocolsStanza(node, context)) {
      return passResult('JUN-CTRL-003', node, NOT_ROUTING_PROTOCOLS);
    }
    const bgp = findStanza(node, 'bgp');
    const ospf = findStanza(node, 'ospf');
    const isis = findStanza(node, 'isis');
    if (!bgp && !ospf && !isis) {
      return passResult('JUN-CTRL-003', node, 'No routing protocols configured.');
    }

    const candidates: ConfigNode[] = [];
    if (bgp) {
      candidates.push(bgp);
      for (const group of findStanzas(bgp, /^group\s/i)) {
        candidates.push(group, ...findStanzas(group, /^neighbor\s/i));
      }
    }
    if (ospf) {
      for (const area of findStanzas(ospf, /^area\s/i)) {
        candidates.push(...findStanzas(area, /^interface\s/i));
      }
    }
    if (isis) {
      candidates.push(...findStanzas(isis, /^interface\s/i));
    }

    if (!candidates.some((c) => hasBfd(c))) {
      return failResult(
        'JUN-CTRL-003',
        node,
        'BFD (Bidirectional Forwarding Detection) not configured. Consider enabling for sub-second failure detection.',
        'info'
      );
    }
    return passResult('JUN-CTRL-003', node, 'BFD is configured for routing protocols.');
  },
};

/** Management interfaces (em0, fxp0, me0, vme) carry no transit traffic. */
const isManagementPort = (name: string): boolean => /^(em|fxp|me|vme)\d*/i.test(name);

/**
 * JUN-DATA-002: uRPF should be enabled on routed interfaces
 */
export const JunosUrpfRecommended: IRule = {
  id: 'JUN-DATA-002',
  selector: 'interfaces',
  vendor: 'juniper-junos',
  category: 'Protocol-Security',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable rpf-check under family inet/inet6 on external interfaces to prevent IP spoofing.',
    security: {
      cwe: ['CWE-346'],
    },
    tags: generalTags('spoofing', 'ip-security'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-DATA-002', node, 'Interface references, not definitions.');
    }
    let routedUnits = 0;
    for (const iface of node.children) {
      if (!isPhysicalJunosPort(iface.id) || isManagementPort(iface.id) || isDisabled(iface)) continue;
      for (const unit of getInterfaceUnits(iface)) {
        if (!findStanza(unit, 'family inet') && !findStanza(unit, 'family inet6')) continue;
        routedUnits++;
        if (hasRpfCheck(unit)) {
          return passResult('JUN-DATA-002', node, 'uRPF is configured on interfaces.');
        }
      }
    }
    if (routedUnits === 0) {
      return passResult('JUN-DATA-002', node, 'No routed physical interfaces.');
    }
    return failResult(
      'JUN-DATA-002',
      node,
      'No uRPF (rpf-check) configured on interfaces. Consider enabling to prevent IP spoofing.',
      'info'
    );
  },
};

/**
 * JUN-DATA-003: TCP/IP security options should be configured
 */
export const JunosTcpIpOptions: IRule = {
  id: 'JUN-DATA-003',
  selector: 'system',
  vendor: 'juniper-junos',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure internet-options with no-source-quench and tcp-drop-synfin-set.',
    security: {
      cwe: ['CWE-400'],
    },
    tags: generalTags('tcp', 'ip-security'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-DATA-003', node, 'Not the top-level system stanza.');
    }
    const internetOptions = findStanzas(node, /^internet-options$/i);
    if (!internetOptions.length) {
      return failResult(
        'JUN-DATA-003',
        node,
        'System internet-options not configured. Configure TCP/IP security settings.',
        'warning'
      );
    }
    // JunOS defaults: source-quench is honoured, SYN+FIN packets are accepted.
    const flags = new Set(internetOptions.flatMap((block) => block.children.map((child) => child.id.trim().toLowerCase())));
    const missing = ['no-source-quench', 'tcp-drop-synfin-set'].filter((option) => !flags.has(option));
    const problems = missing.length ? [`TCP/IP security options missing: ${missing.map((o) => `${o} not configured`).join(', ')}.`] : [];
    if (flags.has('source-quench') && flags.has('no-source-quench')) {
      problems.push('The source-quench and no-source-quench settings conflict. Check the effective configuration on the device.');
    }
    if (problems.length > 0) {
      return failResult(
        'JUN-DATA-003',
        node,
        problems.join(' '),
        'warning'
      );
    }
    return passResult('JUN-DATA-003', node, 'TCP/IP security options are properly configured.');
  },
};

/**
 * JUN-BGP-003: BGP peers should have MD5 authentication
 */
export const JunosBgpAuthentication: IRule = {
  id: 'JUN-BGP-003',
  selector: 'protocols',
  vendor: 'juniper-junos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Configure authentication-key or authentication-key-chain for all BGP neighbors.',
    security: {
      cwe: ['CWE-287'],
    },
    tags: generalTags('bgp', 'authentication', 'routing'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isRoutingProtocolsStanza(node, context)) {
      return passResult('JUN-BGP-003', node, NOT_ROUTING_PROTOCOLS);
    }
    const bgp = findStanza(node, 'bgp');
    if (!bgp) {
      return passResult('JUN-BGP-003', node, 'BGP not configured.');
    }
    const findings = activeBgpPeers(bgp)
      .filter((peer) => !bgpPeerHas(peer, 'authentication-key'))
      .map((peer) =>
        offenderResult(
          'JUN-BGP-003',
          peer.neighborNode ?? peer.groupNode,
          peer.neighbor
            ? `BGP neighbor ${peer.neighbor} in group ${peer.group} has no authentication.`
            : `BGP group ${peer.group} (dynamic peers) has no authentication.`,
          'warning'
        )
      );
    if (findings.length > 0) return findings;
    return passResult('JUN-BGP-003', node, 'All BGP peers have authentication configured.');
  },
};

/**
 * JUN-BGP-005: eBGP peers should have prefix limits
 */
export const JunosBgpPrefixLimit: IRule = {
  id: 'JUN-BGP-005',
  selector: 'protocols',
  vendor: 'juniper-junos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation:
      'Configure prefix-limit (or accepted-prefix-limit) under family inet/inet6 unicast to prevent route table exhaustion.',
    security: {
      cwe: ['CWE-770'],
    },
    tags: generalTags('bgp', 'dos', 'routing'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isRoutingProtocolsStanza(node, context)) {
      return passResult('JUN-BGP-005', node, NOT_ROUTING_PROTOCOLS);
    }
    const bgp = findStanza(node, 'bgp');
    if (!bgp) {
      return passResult('JUN-BGP-005', node, 'BGP not configured.');
    }
    const external = activeBgpPeers(bgp).filter((p) => p.external);
    // Family statements do not merge: the most specific level with any applies.
    const failing = external.filter((peer) => {
      const level = peer.levels.find((l) => hasBgpFamily(l));
      return !level || !hasBgpPrefixLimit(level);
    });
    if (failing.length > 0) {
      return groupPeerFindings('JUN-BGP-005', external, failing, 'no prefix-limit configured');
    }
    return passResult('JUN-BGP-005', node, 'eBGP groups have prefix limits configured.');
  },
};

/**
 * True when "defaults ebgp no-policy" rejects routes in a direction for eBGP
 * peers without a policy ("receive reject", "advertise reject-always"). The
 * statement may be written as nested blocks, one-liners or set lines.
 */
const ebgpNoPolicyRejects = (bgp: ConfigNode, direction: 'receive' | 'advertise'): boolean => {
  const statements: string[] = [];
  const walk = (node: ConfigNode, path: string): void => {
    const here = `${path} ${node.id.trim().replace(/;$/, '')}`.trim();
    if (node.children.length === 0) statements.push(here);
    for (const child of node.children) walk(child, here);
  };
  for (const defaults of bgp.children.filter((c) => /^defaults(\s|$)/i.test(c.id.trim()))) walk(defaults, '');
  const pattern = new RegExp(`^defaults\\s+ebgp\\s+no-policy\\s+${direction}\\s+(reject|reject-always)$`, 'i');
  return statements.some((s) => pattern.test(s.replace(/\s+/g, ' ')));
};

/**
 * JUN-BGP-006: eBGP peers should have import and export policies
 */
export const JunosBgpPolicies: IRule = {
  id: 'JUN-BGP-006',
  selector: 'protocols',
  vendor: 'juniper-junos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Configure import and export policies to filter bogon prefixes and prevent route leaks.',
    security: {
      cwe: ['CWE-284'],
    },
    tags: generalTags('bgp', 'filtering', 'routing'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isRoutingProtocolsStanza(node, context)) {
      return passResult('JUN-BGP-006', node, NOT_ROUTING_PROTOCOLS);
    }
    const bgp = findStanza(node, 'bgp');
    if (!bgp) {
      return passResult('JUN-BGP-006', node, 'BGP not configured.');
    }
    // Without policies JunOS accepts every eBGP route and advertises all active BGP
    // routes, unless "defaults ebgp no-policy" (20.3R1+) rejects them instead.
    const external = activeBgpPeers(bgp).filter((p) => p.external);
    const findings: RuleResult[] = [];
    // "import " / "export " match the keyword only, also a set-format list merged under it.
    for (const [direction, noPolicy, what] of [
      ['import ', 'receive', 'no import policy configured'],
      ['export ', 'advertise', 'no export policy configured'],
    ] as const) {
      if (ebgpNoPolicyRejects(bgp, noPolicy)) continue;
      const failing = external.filter((peer) => !bgpPeerHas(peer, direction));
      if (failing.length > 0) findings.push(...groupPeerFindings('JUN-BGP-006', external, failing, what));
    }
    if (findings.length > 0) return findings;
    return passResult('JUN-BGP-006', node, 'eBGP groups have policies configured.');
  },
};

/**
 * JUN-BGP-007: RPKI validation should be configured
 */
export const JunosRpkiValidation: IRule = {
  id: 'JUN-BGP-007',
  selector: 'routing-options',
  vendor: 'juniper-junos',
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Configure RPKI validation with validation group to verify route origin.',
    security: {
      cwe: ['CWE-346'],
    },
    tags: generalTags('bgp', 'rpki', 'origin-validation'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const doc = documentOf(context);
    if (!doc || doc.parentOf(node) !== null) {
      return passResult('JUN-BGP-007', node, 'Not the top-level routing-options stanza.');
    }
    // Origin validation matters for routes learned from the Internet: only routers
    // with an eBGP peer in a public AS are checked (not private-AS fabrics).
    let publicPeer = false;
    const visit = (nodes: ConfigNode[]): void => {
      for (const n of nodes) {
        if (publicPeer) return;
        const bgp = equalsIgnoreCase(n.id.trim(), 'protocols') ? findStanza(n, 'bgp') : undefined;
        if (bgp) {
          publicPeer = activeBgpPeers(bgp).some((p) => {
            const peerAs = bgpPeerAs(p);
            return p.external && peerAs !== undefined && isPublicAsn(peerAs);
          });
        }
        visit(n.children);
      }
    };
    visit(doc.roots);
    if (!publicPeer) {
      return passResult('JUN-BGP-007', node, 'No eBGP peer in a public AS.');
    }
    // Origin validation needs data: a session to an RPKI cache server
    // (`validation group <g> session <address>`) or static records.
    const validation = getRpkiValidation(node);
    if (validation.session) {
      return passResult(
        'JUN-BGP-007',
        node,
        `RPKI validation has a cache server session (group ${validation.session.group} session ${validation.session.address}).`
      );
    }
    if (validation.staticRecords) {
      return passResult('JUN-BGP-007', node, 'RPKI validation has static records ("validation static record").');
    }
    if (validation.configured) {
      return failResult(
        'JUN-BGP-007',
        node,
        'The validation statement under routing-options has no RPKI cache server session ("group <name> session <address>") and no static record. Configure a session to an RPKI cache server.',
        'info'
      );
    }
    return failResult(
      'JUN-BGP-007',
      node,
      'RPKI validation not configured. Consider implementing for BGP route origin validation.',
      'info'
    );
  },
};

/**
 * JUN-BGP-008: Graceful restart should be configured
 */
export const JunosGracefulRestart: IRule = {
  id: 'JUN-BGP-008',
  selector: 'routing-options',
  vendor: 'juniper-junos',
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure graceful-restart under routing-options for non-disruptive failover.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-BGP-008', node, 'Not the top-level routing-options stanza.');
    }
    const protocols = topLevelStanza(context, 'protocols');
    if (!protocols || !findStanza(protocols, 'bgp')) {
      return passResult('JUN-BGP-008', node, 'BGP not configured.');
    }
    // Graceful restart and nonstop routing are mutually exclusive in JunOS.
    if (hasGracefulRestart(node) || hasNsr(node)) {
      return passResult('JUN-BGP-008', node, 'Graceful restart (or nonstop routing) is configured.');
    }
    return failResult(
      'JUN-BGP-008',
      node,
      'Graceful restart not configured. Consider enabling for non-disruptive failover.',
      'info'
    );
  },
};

/** A top-level `interfaces { }` container or per-interface `interfaces <name> { }` stanza. */
const INTERFACES_STANZA = /^interfaces(\s|$)/i;

/** The path an lo0 input filter sits under, as tokens. */
const LO0_FILTER_PATH = ['interfaces', 'lo0', 'unit', '0', 'family', 'inet', 'filter'];

/**
 * Whether lo0 unit 0 family inet has an input filter (`input` or
 * `input-list`), however the path is split across stanzas: `interfaces { lo0
 * { ... } }`, `interfaces lo0 { ... }`, `family { inet { ... } }`, one-line
 * braces, or set format (`filter input X`).
 */
const hasLo0InputFilter = (stanzas: ConfigNode[]): boolean => {
  const walk = (node: ConfigNode, path: string[]): boolean => {
    const tokens = [...path, ...node.id.trim().replace(/;$/, '').toLowerCase().split(/\s+/)];
    const shared = Math.min(tokens.length, LO0_FILTER_PATH.length);
    for (let i = 0; i < shared; i++) {
      if (tokens[i] !== LO0_FILTER_PATH[i]) return false;
    }
    if (tokens[LO0_FILTER_PATH.length]?.startsWith('input')) return true;
    return node.children.some((child) => walk(child, tokens));
  };
  return stanzas.some((stanza) => walk(stanza, []));
};

/**
 * JUN-RE-001: Protect-RE filter should be applied to loopback
 */
export const JunosProtectRe: IRule = {
  id: 'JUN-RE-001',
  selector: 'interfaces',
  vendor: 'juniper-junos',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Apply a firewall filter to lo0 unit 0 family inet to protect the Routing Engine.',
    security: {
      cwe: ['CWE-284'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    },
    tags: generalTags('protect-re', 'firewall', 'hardening'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-RE-001', node, 'Interface references, not definitions.');
    }
    // Interfaces may be written as one container or as one top-level stanza
    // per interface; judge them together, once, on the first stanza.
    const stanzas = context.getAst?.()?.filter((n) => INTERFACES_STANZA.test(n.id.trim())) ?? [node];
    if (stanzas[0] !== node) {
      return passResult('JUN-RE-001', node, 'Judged with the first top-level interfaces stanza.');
    }
    if (!hasLo0InputFilter(stanzas)) {
      return failResult(
        'JUN-RE-001',
        node,
        'No Protect-RE filter applied to lo0. Apply a firewall filter input to lo0 unit 0 family inet.',
        'warning'
      );
    }
    return passResult('JUN-RE-001', node, 'Protect-RE filter is applied to loopback interface.');
  },
};

/** Zones facing untrusted networks, by name (JUN-ZONE-003 and JUN-ZONE-004). */
const UNTRUSTED_ZONE = /untrust|external|internet/i;

/**
 * JUN-ZONE-003: Security screens should be enabled on untrust zones (SRX)
 */
export const JunosZoneScreens: IRule = {
  id: 'JUN-ZONE-003',
  selector: 'security',
  vendor: 'juniper-junos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable security screens on untrust/external zones for attack protection.',
    security: {
      cwe: ['CWE-400', 'CWE-770'],
    },
    tags: generalTags('ids', 'ddos', 'screen'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (inGroup(node, context)) {
      return passResult('JUN-ZONE-003', node, GROUP_CONTENT);
    }
    const zones = findStanza(node, 'zones');
    if (!zones) {
      return passResult('JUN-ZONE-003', node, 'Security zones not configured.');
    }
    const findings: RuleResult[] = [];
    for (const zone of findStanzas(zones, /^security-zone\s/i)) {
      const zoneName = zone.id.replace(/^security-zone\s+/i, '').trim();
      const untrusted = UNTRUSTED_ZONE.test(zoneName);
      if (untrusted && !hasZoneScreen(zone)) {
        findings.push(offenderResult('JUN-ZONE-003', zone, `Zone "${zoneName}" should have a security screen configured.`, 'warning'));
      }
    }
    if (findings.length > 0) return findings;
    return passResult('JUN-ZONE-003', node, 'Security screens configured on appropriate zones.');
  },
};

type HostInboundKind = 'system-services' | 'protocols';
const HOST_INBOUND_KINDS: readonly HostInboundKind[] = ['system-services', 'protocols'];

/** The JUN-ZONE-004 message for one `all` under `host-inbound-traffic`. */
const hostInboundMessage = (scope: string, kind: HostInboundKind, exceptions: boolean): string => {
  const x = exceptions ? ' except those marked "except"' : '';
  return kind === 'system-services'
    ? `${scope} accepts every host-inbound system service${x} ("system-services all"). List only the services it needs, such as ssh and ping.`
    : `${scope} accepts every host-inbound routing protocol${x} ("protocols all"). List only the protocols that run on it, such as bgp and ospf.`;
};

const paramIs = (node: ConfigNode, index: number, word: string): boolean => {
  const param = node.params[index];
  return param !== undefined && equalsIgnoreCase(param, word);
};

/** `ssh except` (set form, or one brace line) or `ssh { except; }`. */
const isExcepted = (node: ConfigNode): boolean =>
  node.params.slice(1).some((p) => equalsIgnoreCase(p, 'except')) ||
  node.children.some((child) => paramIs(child, 0, 'except'));

/**
 * The `all` entries under one `host-inbound-traffic`. A single value in set
 * form is the statement `system-services all`; brace form, or several set
 * values, is a section `system-services` with an `all` child. Exceptions are
 * siblings of that `all` marked `except`.
 */
const hostInboundAlls = (
  hostInbound: ConfigNode
): Array<{ kind: HostInboundKind; entry: ConfigNode; exceptions: boolean }> => {
  const found: Array<{ kind: HostInboundKind; entry: ConfigNode; exceptions: boolean }> = [];
  for (const child of hostInbound.children) {
    const kind = HOST_INBOUND_KINDS.find((k) => paramIs(child, 0, k));
    if (!kind) continue;
    if (child.params.length === 2 && paramIs(child, 1, 'all')) {
      found.push({ kind, entry: child, exceptions: false });
      continue;
    }
    const all = child.children.find((c) => paramIs(c, 0, 'all'));
    if (!all) continue;
    const exceptions = child.children.some((c) => c !== all && isExcepted(c));
    found.push({ kind, entry: all, exceptions });
  }
  return found;
};

/**
 * Each `host-inbound-traffic` of a zone, with the scope its message names and
 * the zone's name: the zone's own, then each interface's (interface
 * configuration overrides the zone's, so both are judged).
 */
const hostInboundScopes = (zones: ConfigNode): Array<{ scope: string; zoneName: string; hostInbound: ConfigNode }> => {
  const scopes: Array<{ scope: string; zoneName: string; hostInbound: ConfigNode }> = [];
  for (const zone of findStanzas(zones, /^(security-zone\s+\S|functional-zone\s+management\s*$)/i)) {
    const functional = /^functional-zone\s/i.test(zone.id);
    const name = functional ? 'management' : zone.id.replace(/^security-zone\s+/i, '').trim();
    const zoneScope = functional ? `Functional zone "${name}"` : `Zone "${name}"`;
    const inZone = functional ? `in functional zone "${name}"` : `in zone "${name}"`;
    const own = findStanza(zone, 'host-inbound-traffic');
    if (own) scopes.push({ scope: zoneScope, zoneName: name, hostInbound: own });
    for (const ifl of findStanza(zone, 'interfaces')?.children ?? []) {
      const hostInbound = findStanza(ifl, 'host-inbound-traffic');
      if (hostInbound) scopes.push({ scope: `Interface ${ifl.id.trim()} ${inZone}`, zoneName: name, hostInbound });
    }
  }
  return scopes;
};

/**
 * JUN-ZONE-004: Security zones should not accept all host-inbound services or protocols (SRX)
 *
 * A finding is a `warning` on a zone named as JUN-ZONE-003 picks untrusted
 * zones (untrust, external, internet), and `info` on every other zone, such as
 * the factory `trust` zone; an interface's finding takes its zone's level.
 */
export const JunosHostInboundAll: IRule = {
  id: 'JUN-ZONE-004',
  junosView: 'physical',
  selector: 'security',
  vendor: 'juniper-junos',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Replace "host-inbound-traffic system-services all" and "protocols all" with the services and protocols each zone or interface needs (for example "system-services ssh", "protocols bgp").',
    security: {
      cwe: ['CWE-284'],
    },
    tags: generalTags('host-inbound', 'hardening'),
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const zones = findStanza(node, 'zones');
    if (!zones) {
      return passResult('JUN-ZONE-004', node, 'Security zones not configured.');
    }
    const findings: RuleResult[] = [];
    for (const { scope, zoneName, hostInbound } of hostInboundScopes(zones)) {
      const level = UNTRUSTED_ZONE.test(zoneName) ? 'warning' : 'info';
      for (const { kind, entry, exceptions } of hostInboundAlls(hostInbound)) {
        findings.push({
          ...offenderResult('JUN-ZONE-004', entry, hostInboundMessage(scope, kind, exceptions), level),
          // One id in both forms: brace "all" and set "system-services all" (C1).
          nodeId: `${kind} all`,
        });
      }
    }
    if (findings.length > 0) return findings;
    return passResult('JUN-ZONE-004', node, 'No zone accepts all host-inbound services or protocols.');
  },
};

/**
 * Predefined proposal sets that use weak algorithms: IKE basic/compatible/
 * standard use DH group 1 or 2, IPsec basic/compatible/standard include DES or 3DES.
 */
const WEAK_PROPOSAL_SET = /^proposal-set\s+(basic|compatible|standard)\b/i;

/**
 * JUN-VPN-001: IKE proposals should use strong DH groups
 */
export const JunosIkeDhGroup: IRule = {
  id: 'JUN-VPN-001',
  junosView: 'physical',
  selector: 'security',
  vendor: 'juniper-junos',
  category: 'VPN',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Use DH group14 or higher in IKE proposals. Avoid group1, group2, group5 and the basic/compatible/standard proposal sets.',
    security: {
      cwe: ['CWE-327'],
    },
    tags: generalTags('ipsec', 'encryption', 'dh-group'),
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const ike = findStanza(node, 'ike');
    if (!ike) {
      return passResult('JUN-VPN-001', node, 'IKE not configured.');
    }
    const findings: RuleResult[] = [];
    for (const proposal of findStanzas(ike, /^proposal\s/i)) {
      const proposalName = proposal.id.replace(/^proposal\s+/i, '').trim();
      const weak = getChildCommands(proposal, 'dh-group').some((child) => {
        const group = child.id.match(/\bgroup(\d+)\b/i)?.[1];
        return group !== undefined && ['1', '2', '5'].includes(group);
      });
      if (weak) findings.push(offenderResult('JUN-VPN-001', proposal, `IKE proposal "${proposalName}" uses weak DH group.`, 'warning'));
    }
    for (const policy of findStanzas(ike, /^policy\s/i)) {
      const set = policy.children.find((c) => WEAK_PROPOSAL_SET.test(c.id.trim()));
      if (set) {
        const policyName = policy.id.replace(/^policy\s+/i, '').trim();
        findings.push(offenderResult('JUN-VPN-001', set, `IKE policy "${policyName}" uses "${set.id.trim()}" (DH group 1 or 2).`, 'warning'));
      }
    }
    if (findings.length > 0) return findings;
    return passResult('JUN-VPN-001', node, 'IKE proposals use acceptable DH groups.');
  },
};

/**
 * Proposal sets that hold DES or 3DES proposals, with what their proposal
 * names say (Junos OS 12.1X47 reference, proposal-set (Security IPsec)).
 */
const WEAK_IPSEC_SETS: ReadonlyMap<string, string> = new Map([
  ['basic', 'whose proposals by name use DES (nopfs-esp-des-sha, nopfs-esp-des-md5)'],
  [
    'compatible',
    'whose proposals by name use 3DES or DES (nopfs-esp-3des-sha, nopfs-esp-3des-md5, nopfs-esp-des-sha, nopfs-esp-des-md5)',
  ],
  ['standard', 'which by name includes a 3DES proposal (g2-esp-3des-sha) beside an AES-128 one (g2-esp-aes128-sha)'],
]);
const WEAK_IPSEC_ALGORITHMS: ReadonlyMap<string, string> = new Map([
  ['des-cbc', 'DES'],
  ['3des-cbc', '3DES'],
]);

/**
 * JUN-VPN-002: IPsec proposals must not use DES or 3DES
 */
export const JunosIpsecEncryption: IRule = {
  id: 'JUN-VPN-002',
  junosView: 'physical',
  selector: 'security',
  vendor: 'juniper-junos',
  category: 'VPN',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Use AES (CBC or GCM) in IPsec proposals instead of DES or 3DES, and do not use the basic, compatible or standard proposal sets.',
    security: {
      cwe: ['CWE-327'],
    },
    tags: generalTags('ipsec', 'encryption'),
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const ipsec = statementsNamed(node.children, 'ipsec');
    if (ipsec.length === 0) {
      return passResult('JUN-VPN-002', node, 'IPsec not configured.');
    }
    // Blocks, one-line statements and set lines alike; for each proposal the
    // last encryption-algorithm wins, for each policy the last proposal-set.
    const algorithms = new Map<string, { algorithm: string; anchor: ConfigNode }>();
    const sets = new Map<string, { set: string; anchor: ConfigNode }>();
    for (const statement of junosStatements(ipsec)) {
      // A name may be quoted ("my p"); the message shows it without quotes.
      const algorithm = statement.path.match(/^ipsec proposal ("[^"]*"|\S+) encryption-algorithm (\S+)$/i);
      if (algorithm?.[1] && algorithm[2]) {
        const at = statement.prefixes.findIndex((prefix) => /^ipsec proposal ("[^"]*"|\S+)/i.test(prefix));
        const anchor = statement.nodes[at] ?? statement.nodes[0] ?? node;
        algorithms.set(algorithm[1], { algorithm: algorithm[2].toLowerCase(), anchor });
        continue;
      }
      const set = statement.path.match(/^ipsec policy ("[^"]*"|\S+) proposal-set (\S+)$/i);
      if (set?.[1] && set[2]) sets.set(set[1], { set: set[2].toLowerCase(), anchor: statement.nodes.at(-1) ?? node });
    }
    // One finding per offending proposal or proposal set, at its own line.
    const advice = 'Use AES (CBC or GCM).';
    const findings: RuleResult[] = [];
    for (const [name, { algorithm, anchor }] of algorithms) {
      const label = WEAK_IPSEC_ALGORITHMS.get(algorithm);
      if (label) {
        findings.push(offenderResult('JUN-VPN-002', anchor, `IPsec proposal "${unquote(name)}" uses ${algorithm} (${label}). ${advice}`, 'warning'));
      }
    }
    for (const [name, { set, anchor }] of sets) {
      const holds = WEAK_IPSEC_SETS.get(set);
      if (holds) {
        findings.push(offenderResult('JUN-VPN-002', anchor, `IPsec policy "${unquote(name)}" uses "proposal-set ${set}", ${holds}. ${advice}`, 'warning'));
      }
    }
    if (findings.length > 0) return findings;
    return passResult('JUN-VPN-002', node, 'No IPsec proposal or proposal set uses DES or 3DES.');
  },
};

/**
 * JUN-VPN-003: IKE gateways should have DPD enabled
 */
export const JunosIkeDpd: IRule = {
  id: 'JUN-VPN-003',
  selector: 'security',
  vendor: 'juniper-junos',
  category: 'High-Availability',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Enable dead-peer-detection on IKE gateways for tunnel health monitoring.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (inGroup(node, context)) {
      return passResult('JUN-VPN-003', node, GROUP_CONTENT);
    }
    const ike = findStanza(node, 'ike');
    if (!ike) {
      return passResult('JUN-VPN-003', node, 'IKE not configured.');
    }
    // One finding per gateway, at its own line.
    const findings = findStanzas(ike, /^gateway\s/i)
      .filter((gateway) => !hasDpdEnabled(gateway))
      .map((gateway) =>
        offenderResult(
          'JUN-VPN-003',
          gateway,
          `IKE gateway "${gateway.id.replace(/^gateway\s+/i, '').trim()}" has no dead-peer-detection configured.`,
          'info'
        )
      );
    if (findings.length > 0) return findings;
    return passResult('JUN-VPN-003', node, 'IKE gateways have DPD configured.');
  },
};

/**
 * JUN-LOG-003: J-Flow/NetFlow should be configured for traffic analysis
 */
export const JunosFlowMonitoring: IRule = {
  id: 'JUN-LOG-003',
  selector: 'forwarding-options',
  vendor: 'juniper-junos',
  category: 'Logging',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Configure sampling under forwarding-options for flow monitoring.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-LOG-003', node, 'Not the top-level forwarding-options stanza.');
    }
    if (!hasFlowMonitoring(node)) {
      return failResult(
        'JUN-LOG-003',
        node,
        'J-Flow/NetFlow sampling not configured. Consider enabling for traffic analysis.',
        'info'
      );
    }
    return passResult('JUN-LOG-003', node, 'Flow monitoring is configured.');
  },
};

/**
 * JUN-HA-001: NSR should be enabled on routers with redundant Routing Engines
 */
export const JunosNonstopRouting: IRule = {
  id: 'JUN-HA-001',
  selector: 'routing-options',
  vendor: 'juniper-junos',
  category: 'High-Availability',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure nonstop-routing under routing-options for protocol state sync.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-HA-001', node, 'Not the top-level routing-options stanza.');
    }
    // NSR needs a second Routing Engine with graceful switchover (GRES).
    const chassis = topLevelStanza(context, 'chassis');
    if (!chassis || !hasGres(chassis)) {
      return passResult('JUN-HA-001', node, 'Graceful Routing Engine switchover not configured (single Routing Engine).');
    }
    if (!hasNsr(node)) {
      return failResult(
        'JUN-HA-001',
        node,
        'Nonstop-routing (NSR) not configured. Consider enabling for protocol state synchronization.',
        'info'
      );
    }
    return passResult('JUN-HA-001', node, 'Nonstop-routing is configured.');
  },
};

// ============================================================================
// Secret storage
// ============================================================================

/** Leaves whose single value is a secret. */
const JUNOS_SECRET_LEAVES: ReadonlySet<string> = new Set([
  'secret',
  'shared-secret',
  'chap-secret',
  'default-chap-secret',
  'pap-password',
  'default-pap-password',
  'authentication-key',
  'hello-authentication-key',
  'simple-password',
  'authentication-password',
  'privacy-password',
  'privacy-key',
  'cak',
]);

/**
 * Keywords whose next word names an object, or is free text: a secret
 * keyword right after one is a name ("user secret", "term secret",
 * "description secret"), not a leaf.
 */
const JUNOS_NAMING: ReadonlySet<string> = new Set([
  'user',
  'group',
  'groups',
  'apply-groups',
  'term',
  'file',
  'host',
  'filter',
  'class',
  'policy-statement',
  'prefix-list',
  'community',
  'as-path',
  'as-path-group',
  'key-chain',
  'routing-instances',
  'instance',
  'profile',
  'policy',
  'policer',
  'rule',
  'rule-set',
  'address',
  'address-set',
  'application',
  'application-set',
  'security-zone',
  'zone',
  'template',
  'view',
  'trap-group',
  'condition',
  'description',
  'message',
  'announcement',
  'match',
]);

/** Words a secret value may be followed by on the same line. */
const JUNOS_TRAILERS: readonly Trailer[] = [['start-time', ANY_WORD]];

/** True when `t[k]` names an object: it follows a naming keyword that is not itself a name. */
const junosNamed = (t: readonly string[], k: number): boolean =>
  JUNOS_NAMING.has(t[k - 1] ?? '') && !JUNOS_NAMING.has(t[k - 2] ?? '');

/** A secret value: index `index` of the path, ending before `end` (exclusive; a finding masks to the end of the line). */
interface SecretSpan {
  index: number;
  end: number;
}

/**
 * The secret value in `t` (the statement's full path, ancestors first) that
 * belongs to the statement's own words (index >= `own`), or null. Paths are
 * compared rather than single lines because the brace and set displays split
 * some statements differently (`md5 1 key "..."` is one line in braces and
 * `md5` > `1` > `key` in a set display).
 *
 * The keyword must be the leaf being set: not an object's name (`user
 * secret`), and with its value last on the statement, apart from trailing
 * options. More words after an unquoted value mean the keyword names
 * something; after a quoted one they are the rest of a value split by an
 * escaped quote (`"ab\" cd"`), and are masked with it.
 */
const junosSecretSpan = (t: readonly string[], own: number, quoted: (i: number) => boolean): SecretSpan | null => {
  // A list ("permissions [ secret ... ]") holds flags, not values
  if (t.slice(own).some((w) => w === '[' || w === ']')) return null;
  const leaf = (v: number): SecretSpan | null => {
    if (junosNamed(t, v - 1)) return null;
    const end = secretValueEnd(t, v, JUNOS_TRAILERS);
    return end === v + 1 || quoted(v) ? { index: v, end } : null;
  };
  for (let v = Math.max(own, 1); v < t.length; v++) {
    const kw = t[v - 1];
    if (kw === undefined) continue;
    let span: SecretSpan | null = null;
    if (JUNOS_SECRET_LEAVES.has(kw)) {
      // NTP: "authentication-key <id> [type <alg>] value ..." names a key id first
      if (kw === 'authentication-key' && (t[v + 1] === 'type' || t[v + 1] === 'value')) continue;
      span = leaf(v);
    } else if (kw === 'value') {
      const ak = t.lastIndexOf('authentication-key', v);
      if (ak >= 0 && ak >= v - 5) span = leaf(v); // NTP "authentication-key <id> [type <alg>] value ..."
    } else if (kw === 'key' && t[v - 3] === 'md5') {
      span = leaf(v); // OSPF "md5 N key ..."
    } else if ((kw === 'ascii-text' || kw === 'hexadecimal') && (t[v - 2] === 'pre-shared-key' || t[v - 2] === 'key')) {
      span = leaf(v);
    }
    if (span) return span;
  }
  return null;
};

/**
 * JUN-SEC-002: secrets must not be in plain text, and $9$ secrets need a
 * master password.
 *
 * Junos converts every secret to $9$ (reversible obfuscation) on commit, or
 * to $8$ (AES-256-GCM) when "system master-password" is configured. A value
 * in neither form is a plain-text secret in the file (a template or a file
 * for "load"): error. $9$ secrets in a configuration without a master
 * password get one warning for the whole file.
 */
export const JunosSecretStorage: IRule = {
  id: 'JUN-SEC-002',
  junosView: 'physical',
  scope: 'config',
  vendor: 'juniper-junos',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Secrets must not be in plain text; $9$ secrets need a master password so they are stored as $8$',
    remediation:
      'A plain-text secret in the file is exposed even though Junos encrypts it on commit: use the committed $9$/$8$ value or inject the secret at deploy time. $9$ is a reversible obfuscation, not encryption: configure "set system master-password plain-text-password" (on TPM platforms "request security tpm master-encryption-password set plain-text-password") so secrets are stored as $8$ (AES-256-GCM). $8$ secrets load only on devices with the same master password; check that the platform and release support it.',
    security: {
      cwe: ['CWE-256', 'CWE-261'],
    },
    tags: [
      { type: 'general', label: 'password-storage' },
      { type: 'general', label: 'cleartext' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: judgeWholeConfig('JUN-SEC-002', 'No secret is in plain text or in $9$ form without a master password.', (ast, scope, context) => {
    const findings: SecretFinding[] = [];
    const obfuscated: { node: ConfigNode; masked: string }[] = [];
    let masterPassword = false;
    walkStatements(ast, (node, ancestors) => {
      if (startsWithIgnoreCase(node.id, 'master-password')) masterPassword = true;
      const words = [...ancestors.flatMap((a) => a.params), ...node.params];
      const own = words.length - node.params.length;
      const span = junosSecretSpan(
        words.map((w) => w.toLowerCase()),
        own,
        quotedOwnWords(node, own)
      );
      const value = span ? words[span.index] : undefined;
      if (!span || value === undefined || (span.end === span.index + 1 && isPlaceholderSecret(value))) return;
      if (value.startsWith('$8$')) {
        masterPassword = true;
        return;
      }
      // Each statement of the path masked by its own reading, the offending one from its value
      const masked = maskedFindingPath([...ancestors, node], 0, span.index, context);
      if (value.startsWith('$9$')) {
        obfuscated.push({ node, masked });
        return;
      }
      findings.push({
        node,
        level: 'error',
        message: `Secret in plain text: "${masked}". Junos stores a committed secret as $9$ or $8$; this file exposes it. Use the committed value or inject the secret at deploy time.`,
        masked,
      });
    });
    const first = obfuscated[0];
    if (first && !masterPassword && !scope.snippet) {
      const examples = obfuscated.slice(0, 3).map((o) => `"${o.masked}"`).join(', ');
      const more = obfuscated.length > 3 ? ` and ${obfuscated.length - 3} more` : '';
      const count = obfuscated.length === 1 ? '1 secret is' : `${obfuscated.length} secrets are`;
      findings.push({
        node: first.node,
        level: 'warning',
        message: `${count} stored as $9$, a reversible encoding, and no "system master-password" is configured: ${examples}${more}. Configure a master password so secrets are stored as $8$ (AES-256-GCM).`,
        masked: first.masked,
      });
    }
    return findings;
  }),
};

// ============================================================================
// More ported rules
// ============================================================================

/**
 * Statements that only an SRX puts directly under a top-level `security`
 * stanza. Routers and switches can have a `security` stanza too (for example
 * `authentication-key-chains`, `ike` or `ipsec`), so its presence alone does
 * not make the device an SRX. `forwarding-options` is not an SRX statement
 * either: an MX or other router in packet mode has
 * `security forwarding-options family mpls mode packet-based`.
 */
const SRX_SECURITY_STATEMENT =
  /^(zones|policies|screen|nat|flow|address-book|utm|alg|idp|application-firewall|log)\b/i;

/**
 * True for the `security` stanza of a logical system:
 * `logical-systems <name> { security { ... } }` at the top level.
 */
const isLogicalSystemSecurity = (node: ConfigNode, context: Context): boolean => {
  const logicalSystems = topLevelStanza(context, 'logical-systems');
  return (
    logicalSystems?.children.some((system) => system.children.some((child) => child === node)) ?? false
  );
};

/**
 * True for a `security` stanza that holds SRX statements and that the SRX rules
 * judge on its own: the top-level one, or the one of a logical system. Each
 * logical system is judged by its own stanza, never by the top-level one.
 */
const isSrxSecurityStanza = (node: ConfigNode, context: Context): boolean =>
  (isTopLevel(node, context) || isLogicalSystemSecurity(node, context)) &&
  node.children.some((child) => SRX_SECURITY_STATEMENT.test(child.id.trim()));

/**
 * JUN-CTRL-001: Every OSPF interface should have authentication
 *
 * Reports each interface without `authentication` in an area where other
 * interfaces have it. An area with no authenticated interface at all is
 * JSON-JUNOS-004's finding, so it is skipped here. Loopback, passive and
 * disabled interfaces form no adjacency and need none. OSPFv3 (`ospf3`) is
 * not judged.
 */
export const JunosOspfInterfaceAuth: IRule = {
  id: 'JUN-CTRL-001',
  selector: 'protocols',
  vendor: 'juniper-junos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation:
      'Configure OSPF authentication (MD5) on every non-passive OSPF interface in the area.',
    security: {
      cwe: ['CWE-287'],
    },
    tags: generalTags('routing', 'authentication', 'ospf'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-CTRL-001', node, 'Not the top-level protocols stanza.');
    }
    const ospf = findStanza(node, 'ospf');
    if (!ospf) {
      return passResult('JUN-CTRL-001', node, 'OSPF not configured.');
    }
    const findings: RuleResult[] = [];
    for (const area of findStanzas(ospf, /^area\s/i)) {
      const interfaces = findStanzas(area, /^interface\s/i);
      // No authenticated interface in the area: JSON-JUNOS-004 reports the area.
      if (!interfaces.some((iface) => hasOspfInterfaceAuth(iface))) continue;
      for (const iface of interfaces) {
        const ifaceName = iface.id.replace(/^interface\s+/i, '').trim();
        // Loopback and passive interfaces form no adjacency.
        if (isLoopback(ifaceName) || hasOspfInterfaceAuth(iface) || hasChildCommand(iface, 'passive') || isDisabled(iface)) continue;
        findings.push(
          offenderResult(
            'JUN-CTRL-001',
            iface,
            `OSPF interface ${ifaceName} in ${area.id.trim()} has no authentication while other interfaces in the area do.`,
            'warning'
          )
        );
      }
    }
    if (findings.length > 0) return findings;
    return passResult('JUN-CTRL-001', node, 'OSPF interfaces are authenticated.');
  },
};

/**
 * JUN-CTRL-004: ICMP rate limiting should be configured
 */
export const JunosIcmpRateLimit: IRule = {
  id: 'JUN-CTRL-004',
  selector: 'system',
  vendor: 'juniper-junos',
  category: 'Protocol-Security',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure ICMP rate limiting under "system internet-options" (icmpv4-rate-limit, icmpv6-rate-limit).',
    security: {
      cwe: ['CWE-770'],
    },
    tags: generalTags('ddos', 'rate-limiting', 'icmp'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-CTRL-004', node, 'Not the top-level system stanza.');
    }
    const internetOptions = findStanza(node, 'internet-options');
    if (!internetOptions) {
      return failResult(
        'JUN-CTRL-004',
        node,
        'System internet-options not configured. Configure ICMP rate limiting.',
        'info'
      );
    }
    if (!hasChildCommand(internetOptions, 'icmpv4-rate-limit') && !hasChildCommand(internetOptions, 'icmpv6-rate-limit')) {
      return failResult(
        'JUN-CTRL-004',
        internetOptions,
        'ICMP rate limiting not configured in internet-options.',
        'info'
      );
    }
    return passResult('JUN-CTRL-004', node, 'ICMP rate limiting is configured.');
  },
};

/** True when a peer has `multihop` at any level (neighbor, group or bgp). */
const isMultihopPeer = (peer: JunosBgpPeer): boolean =>
  peer.levels.some((level) => level.children.some((child) => /^multihop\b/i.test(child.id.trim())));

/** True when a peer has `ttl 255` or `apply-macro ttl-security` at any level. */
const hasGtsmTtl = (peer: JunosBgpPeer): boolean =>
  peer.levels.some((level) =>
    level.children.some((child) => /^ttl\s+255\s*;?$|^apply-macro\s+ttl-security\b/i.test(child.id.trim()))
  );

/**
 * JUN-BGP-004: eBGP groups should use TTL security (GTSM)
 *
 * Junos GTSM is `ttl 255` on the eBGP group plus an inbound firewall filter
 * that discards BGP packets with a lower TTL (`ttl-except 255`). An external
 * group passes when `ttl 255` or `apply-macro ttl-security` is set at the
 * neighbor, group or bgp level; a single-hop one without either is a
 * `warning`. GTSM does not apply to a multihop session (`multihop` at any
 * level), so such a peer is reported at `info` with its own advice instead.
 * The firewall filter is not checked.
 */
export const JunosBgpTtlSecurity: IRule = {
  id: 'JUN-BGP-004',
  selector: 'protocols',
  vendor: 'juniper-junos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation:
      'Set "ttl 255" on the eBGP group and apply an inbound firewall filter that discards BGP packets with a TTL below 255 (ttl-except 255).',
    security: {
      cwe: ['CWE-346'],
    },
    tags: generalTags('bgp', 'spoofing', 'routing'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-BGP-004', node, 'Not the top-level protocols stanza.');
    }
    const bgp = findStanza(node, 'bgp');
    if (!bgp) {
      return passResult('JUN-BGP-004', node, 'BGP not configured.');
    }
    const external = activeBgpPeers(bgp).filter((p) => p.external);
    const failing = external.filter((peer) => !hasGtsmTtl(peer));
    const multihop = failing.filter((peer) => isMultihopPeer(peer));
    const singleHop = failing.filter((peer) => !isMultihopPeer(peer));
    const findings = [
      ...groupPeerFindings('JUN-BGP-004', external, singleHop, 'no TTL security (ttl 255) configured'),
      ...groupPeerFindings(
        'JUN-BGP-004',
        external,
        multihop,
        'multihop: TTL security (GTSM) does not apply to multihop sessions; restrict BGP with a TTL-aware firewall filter or suppress',
        'info'
      ),
    ];
    if (findings.length > 0) return findings;
    return passResult('JUN-BGP-004', node, 'eBGP groups have TTL security configured.');
  },
};

/**
 * JUN-ZONE-001: Security zones should be configured (SRX)
 *
 * SRX only: evaluated on a `security` stanza that holds SRX statements (see
 * SRX_SECURITY_STATEMENT), at the top level or inside a logical system. Routers
 * and switches pass.
 */
export const JunosSecurityZonesRequired: IRule = {
  id: 'JUN-ZONE-001',
  selector: 'security',
  vendor: 'juniper-junos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure security zones for traffic segmentation on SRX devices.',
    tags: generalTags('segmentation', 'zones'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isSrxSecurityStanza(node, context)) {
      return passResult('JUN-ZONE-001', node, 'Not an SRX security stanza.');
    }
    if (!hasSecurityZones(node)) {
      return failResult(
        'JUN-ZONE-001',
        node,
        'Security zones not configured. Configure zones for traffic segmentation.',
        'warning'
      );
    }
    return passResult('JUN-ZONE-001', node, 'Security zones are configured.');
  },
};

/**
 * JUN-ZONE-002: Security policies should be configured (SRX)
 *
 * SRX only, gated the same way as JUN-ZONE-001.
 */
export const JunosSecurityPoliciesRequired: IRule = {
  id: 'JUN-ZONE-002',
  selector: 'security',
  vendor: 'juniper-junos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure security policies for inter-zone traffic control.',
    tags: generalTags('segmentation', 'policies'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isSrxSecurityStanza(node, context)) {
      return passResult('JUN-ZONE-002', node, 'Not an SRX security stanza.');
    }
    if (!hasSecurityPolicies(node)) {
      return failResult(
        'JUN-ZONE-002',
        node,
        'Security policies not configured. Configure policies for inter-zone traffic.',
        'warning'
      );
    }
    return passResult('JUN-ZONE-002', node, 'Security policies are configured.');
  },
};

/**
 * JUN-LOG-001: Syslog should keep a local file when it sends to a remote host
 *
 * Applies only when `syslog` exists. A missing syslog stanza is JUN-SYS-003's
 * finding and a missing remote host is JSON-JUNOS-005's, so neither is reported
 * here; a syslog with neither host nor file is also JUN-SYS-003's. A missing
 * `archive` statement is not reported: Junos archives syslog files by default
 * (see docs/vendor-defaults.md).
 */
export const JunosSyslogLocalFile: IRule = {
  id: 'JUN-LOG-001',
  selector: 'system',
  vendor: 'juniper-junos',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure at least one local syslog "file" in addition to the remote host.',
    security: {
      cwe: ['CWE-778'],
    },
    tags: generalTags('logging', 'monitoring'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isTopLevel(node, context)) {
      return passResult('JUN-LOG-001', node, 'Not the top-level system stanza.');
    }
    const syslog = findStanza(node, 'syslog');
    if (!syslog) {
      return passResult('JUN-LOG-001', node, 'No syslog stanza (reported by JUN-SYS-003).');
    }
    const hasFile = findStanzas(syslog, /^file\b/i).length > 0 || hasChildCommand(syslog, 'file');
    // No host and no file: JUN-SYS-003 reports the missing destinations.
    if (!hasFile && hasRemoteSyslog(syslog)) {
      return failResult(
        'JUN-LOG-001',
        syslog,
        'No local syslog file configured; logs go only to the remote host.',
        'warning'
      );
    }
    return passResult('JUN-LOG-001', node, 'Syslog keeps a local file.');
  },
};

/** Syslog severities, as a facility's level in `system syslog host <h> <facility> <severity>`. */
const SYSLOG_SEVERITY = /^\S+ (any|emergency|alert|critical|error|warning|notice|info|none)$/i;

/**
 * The top-level `system syslog host` destinations, each with its filters:
 * `<facility> <severity>` and `match` statements, in order.
 */
const syslogHosts = (context: Context): Map<string, string[]> => {
  const hosts = new Map<string, string[]>();
  for (const statement of junosStatements(statementsNamed(topLevelNodes(context), 'system'))) {
    const match = statement.path.match(/^system syslog host ("[^"]*"|\S+)(?: (.*))?$/i);
    if (!match?.[1]) continue;
    const filters = hosts.get(match[1]) ?? [];
    hosts.set(match[1], filters);
    const rest = match[2] ?? '';
    if (SYSLOG_SEVERITY.test(rest) || /^match\s/i.test(rest)) filters.push(rest);
  }
  return hosts;
};

/**
 * JUN-LOG-002: SRX security logs should be sent to a log host
 *
 * SRX only, gated the same way as JUN-ZONE-001.
 *
 * Juniper: security logs "can be saved locally (event mode) or sent to an
 * external server (stream mode)", and stream mode is the default (Configure
 * System Logging for Security Devices). A stream sends to a file or a host.
 * In event mode the logs also go to the external system log destinations
 * ("security logs are also sent to that destination even if you are using
 * event-mode security logging"); Juniper's eventd setup uses
 * `host <address> any any`, and a host with another filter gets the logs its
 * filter selects.
 */
export const JunosSecurityLogging: IRule = {
  id: 'JUN-LOG-002',
  selector: 'security',
  vendor: 'juniper-junos',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure "security log mode stream" with a "stream" that has a "host". Event-mode security logs stay on the device unless a system syslog host receives them through eventd.',
    tags: generalTags('logging', 'monitoring'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isSrxSecurityStanza(node, context)) {
      return passResult('JUN-LOG-002', node, 'Not an SRX security stanza.');
    }
    const log = getSecurityLog(node);
    if (!log.configured) {
      return failResult(
        'JUN-LOG-002',
        node,
        'No security log stanza: no security log stream to a log host is configured.',
        'warning'
      );
    }
    if (log.disable) {
      return offenderResult('JUN-LOG-002', log.disable, 'Security logging is disabled for the device ("log disable").', 'warning');
    }
    if (log.mode === 'event') {
      const anchor = log.modeNode ?? node;
      if (!isTopLevel(node, context)) {
        return offenderResult(
          'JUN-LOG-002',
          anchor,
          "Security logs are in event mode: event mode keeps security logs on the device (stream hosts apply in stream mode). The device's system syslog hosts are not read for a logical system.",
          'warning'
        );
      }
      // Juniper: with system logs sent to an external destination, security
      // logs go there too, also in event mode; the eventd setup uses `any any`.
      const hosts = syslogHosts(context);
      const everything = [...hosts].find(([, filters]) => filters.some((filter) => /^any any$/i.test(filter)))?.[0];
      if (everything) {
        return passResult(
          'JUN-LOG-002',
          node,
          `Security logs are in event mode and system syslog host ${everything} logs "any any", so eventd sends them to that host.`
        );
      }
      if (hosts.size > 0) {
        const named = [...hosts].map(([host, filters]) => `${host} (${filters.length > 0 ? filters.join(', ') : 'no facility and severity'})`).join('; ');
        return offenderResult(
          'JUN-LOG-002',
          anchor,
          `Security logs are in event mode. Juniper also sends them to external system log destinations, so they reach system syslog host ${named} only if its filter includes them.`,
          'info'
        );
      }
      return offenderResult(
        'JUN-LOG-002',
        anchor,
        'Security logs are in event mode: event mode keeps security logs on the device (stream hosts apply in stream mode), and no system syslog host is configured to receive them.',
        'warning'
      );
    }
    const stream = log.streamHosts[0];
    if (!stream) {
      return offenderResult(
        'JUN-LOG-002',
        log.logNode ?? node,
        'No security log stream sends to a host, so no security log stream to a log host is configured.',
        'warning'
      );
    }
    if (log.mode === undefined) {
      // The `mode` reference names event mode as the default on some SRX
      // models and vSRX, stream mode on others (docs/vendor-defaults.md).
      return passResult(
        'JUN-LOG-002',
        node,
        `A security log stream has a host (stream ${stream.stream}, host ${stream.host}). No mode is set, so the platform's default mode applies; Juniper names event mode as the default on some SRX models and vSRX.`
      );
    }
    return passResult('JUN-LOG-002', node, `Security logs are streamed to a host (stream ${stream.stream}, host ${stream.host}).`);
  },
};

// ============================================================================
// Export all Juniper JunOS rules
// ============================================================================

export const allJuniperRules: IRule[] = [
  RootAuthRequired,
  SshServiceRequired,
  SyslogRequired,
  NtpRequired,
  JunosInterfaceDescription,
  JunosBgpRouterId,
  JunosBgpAsNumber,
  JunosOspfAreaInterfaces,
  JunosPolicyAction,
  JunosFirewallDefaultDeny,
  JunosSnmpNoCommunity,
  // Ported rules
  JunosInsecureServices,
  JunosSshRootLogin,
  JunosAaaRequired,
  JunosSnmpV3Required,
  JunosNtpAuthentication,
  JunosConsoleSecurity,
  JunosLoginRetryOptions,
  JunosIsisAuthentication,
  JunosBfdRecommended,
  JunosUrpfRecommended,
  JunosTcpIpOptions,
  JunosBgpAuthentication,
  JunosBgpPrefixLimit,
  JunosBgpPolicies,
  JunosRpkiValidation,
  JunosGracefulRestart,
  JunosProtectRe,
  JunosZoneScreens,
  JunosHostInboundAll,
  JunosIkeDhGroup,
  JunosIpsecEncryption,
  JunosIkeDpd,
  JunosFlowMonitoring,
  JunosNonstopRouting,
  JunosSecretStorage,
  // More ported rules
  JunosOspfInterfaceAuth,
  JunosIcmpRateLimit,
  JunosBgpTtlSecurity,
  JunosSecurityZonesRequired,
  JunosSecurityPoliciesRequired,
  JunosSyslogLocalFile,
  JunosSecurityLogging,
];
