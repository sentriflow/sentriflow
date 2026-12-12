// packages/rule-helpers/src/juniper/helpers.ts
// Juniper JunOS-specific helper functions
// Based on Juniper Best Practices: docs/Juniper-best-practices.md

import type { ConfigNode } from '../../types/ConfigNode';
import {
  hasChildCommand,
  getChildCommand,
  getChildCommands,
  parseIp,
  prefixToMask,
  equalsIgnoreCase,
  includesIgnoreCase,
  startsWithIgnoreCase,
  parseInteger,
} from '../common/helpers';

// Re-export common helpers for convenience
export { hasChildCommand, getChildCommand, getChildCommands, parseIp } from '../common/helpers';

/**
 * Check if a JunOS interface is disabled (has "disable" statement)
 */
export const isDisabled = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => child?.id && equalsIgnoreCase(child.id.trim(), 'disable'));
};

/**
 * Check if interface is a physical port (not lo0, irb, etc.)
 */
export const isPhysicalJunosPort = (interfaceName: string): boolean => {
  // Physical interfaces in JunOS: ge-, xe-, et-, ae- (aggregated), etc.
  return (
    startsWithIgnoreCase(interfaceName, 'ge-') ||
    startsWithIgnoreCase(interfaceName, 'xe-') ||
    startsWithIgnoreCase(interfaceName, 'et-') ||
    startsWithIgnoreCase(interfaceName, 'ae') ||
    startsWithIgnoreCase(interfaceName, 'em') ||
    startsWithIgnoreCase(interfaceName, 'fxp')
  );
};

/**
 * Check if interface is a loopback
 */
export const isLoopback = (interfaceName: string): boolean => {
  return startsWithIgnoreCase(interfaceName, 'lo') || equalsIgnoreCase(interfaceName, 'lo0');
};

/**
 * Check if interface is an IRB (Integrated Routing and Bridging) interface
 */
export const isIrbInterface = (interfaceName: string): boolean => {
  return startsWithIgnoreCase(interfaceName, 'irb');
};

/**
 * Parse JunOS address format (e.g., "10.0.0.1/24")
 * @param address The address string with CIDR notation
 * @returns Object with ip number, prefix length, and mask, or null if invalid
 */
export const parseJunosAddress = (
  address: string
): { ip: number; prefix: number; mask: number } | null => {
  const parts = address.split('/');
  if (parts.length !== 2) return null;

  const ipPart = parts[0];
  const prefixPart = parts[1];
  if (!ipPart || !prefixPart) return null;

  const ip = parseIp(ipPart);
  const prefix = parseInteger(prefixPart);

  if (ip === null || prefix === null || prefix < 0 || prefix > 32) {
    return null;
  }

  return {
    ip,
    prefix,
    mask: prefixToMask(prefix),
  };
};

/**
 * Find a stanza by name within a node's children
 * @param node The parent ConfigNode
 * @param stanzaName The stanza name to find
 * @returns The matching child node, or undefined
 */
export const findStanza = (
  node: ConfigNode,
  stanzaName: string
): ConfigNode | undefined => {
  if (!node?.children) return undefined;
  return node.children.find(
    (child) => child?.id && equalsIgnoreCase(child.id, stanzaName)
  );
};

/**
 * Find all stanzas matching a pattern within a node's children
 * @param node The parent ConfigNode
 * @param pattern The regex pattern to match
 * @returns Array of matching child nodes
 */
export const findStanzas = (node: ConfigNode, pattern: RegExp): ConfigNode[] => {
  if (!node?.children) return [];
  // Note: Pattern is expected to have 'i' flag for case-insensitive matching
  return node.children.filter((child) => child?.id && pattern.test(child.id));
};

/**
 * A leaf statement of a Junos configuration subtree, written out with the
 * statements that enclose it.
 */
export interface JunosStatement {
  /**
   * The statement's words from the subtree root down, joined by single
   * spaces, as `display set` prints them without `set` and the hierarchy
   * above the roots: `stream SIEM host 192.0.2.50`. A `protect:` prefix
   * (printed on protected statements) and a trailing `;` are left out.
   */
  path: string;
  /** The nodes from the root to the leaf, outermost first. */
  nodes: ConfigNode[];
  /** For each node in `nodes`, the path up to and including it. */
  prefixes: string[];
}

/** A statement's text without a `protect:` prefix or a trailing `;`, spaces collapsed. */
const statementText = (id: string): string =>
  id.trim().replace(/^protect:\s+/i, '').replace(/\s*;$/, '').replace(/\s+/g, ' ');

/**
 * Every leaf statement under `roots` (the roots included), in document
 * order. A block, a one-line statement (`stream SIEM host 192.0.2.50;`) and
 * the `set` form, which the parser may split at other words, give the same
 * paths, so a caller matches statements by path rather than by tree shape.
 * Repeated `set` lines for a one-value statement stay in file order, so the
 * last path wins. `inactive:` statements and `deactivate`d ones are not in
 * the tree. Comments are skipped.
 */
export const junosStatements = (roots: readonly ConfigNode[]): JunosStatement[] => {
  const out: JunosStatement[] = [];
  const visit = (node: ConfigNode, nodes: ConfigNode[], prefixes: string[]): void => {
    if (node.type === 'comment') return;
    if (node.type === 'virtual_root') {
      for (const child of node.children) visit(child, nodes, prefixes);
      return;
    }
    const text = statementText(node.id);
    const before = prefixes.at(-1);
    const path = before ? `${before} ${text}` : text;
    const here = [...nodes, node];
    const herePrefixes = [...prefixes, path];
    if (node.children.length === 0) {
      out.push({ path, nodes: here, prefixes: herePrefixes });
      return;
    }
    for (const child of node.children) visit(child, here, herePrefixes);
  };
  for (const root of roots) visit(root, [], []);
  return out;
};

/**
 * Get all interface units from a JunOS interface node
 * @param interfaceNode The interface ConfigNode
 * @returns Array of unit nodes
 */
export const getInterfaceUnits = (interfaceNode: ConfigNode): ConfigNode[] => {
  if (!interfaceNode?.children) return [];
  return interfaceNode.children.filter((child) =>
    child?.id && startsWithIgnoreCase(child.id, 'unit')
  );
};

/**
 * Check if a policy-statement has a "then reject" or "then accept" action
 * @param termNode The term ConfigNode
 * @returns 'accept' | 'reject' | 'next' | undefined
 */
export const getTermAction = (
  termNode: ConfigNode
): 'accept' | 'reject' | 'next' | undefined => {
  if (!termNode?.children) return undefined;
  // First check for inline "then action" commands (e.g., "then reject;")
  for (const child of termNode.children) {
    const id = child?.id?.trim();
    if (!id) continue;
    if (equalsIgnoreCase(id, 'then accept') || equalsIgnoreCase(id, 'then accept;')) return 'accept';
    if (equalsIgnoreCase(id, 'then reject') || equalsIgnoreCase(id, 'then reject;')) return 'reject';
    if (startsWithIgnoreCase(id, 'then next')) return 'next';
  }

  // Then check for nested "then" stanza with children
  const thenStanza = findStanza(termNode, 'then');
  if (!thenStanza?.children) return undefined;

  for (const child of thenStanza.children) {
    const id = child?.id?.trim();
    if (!id) continue;
    if (equalsIgnoreCase(id, 'accept') || equalsIgnoreCase(id, 'accept;')) return 'accept';
    if (equalsIgnoreCase(id, 'reject') || equalsIgnoreCase(id, 'reject;')) return 'reject';
    if (startsWithIgnoreCase(id, 'next')) return 'next';
  }

  return undefined;
};

/**
 * Check if a firewall filter term has a "then discard" or "then reject" action
 * @param termNode The term ConfigNode
 * @returns true if the term discards/rejects traffic
 */
export const isFilterTermDrop = (termNode: ConfigNode): boolean => {
  if (!termNode?.children) return false;
  // First check for inline "then action" commands (e.g., "then discard;")
  for (const child of termNode.children) {
    const id = child?.id?.trim();
    if (!id) continue;
    if (
      equalsIgnoreCase(id, 'then discard') ||
      equalsIgnoreCase(id, 'then discard;') ||
      equalsIgnoreCase(id, 'then reject') ||
      equalsIgnoreCase(id, 'then reject;')
    ) {
      return true;
    }
  }

  // Then check for nested "then" stanza with children
  const thenStanza = findStanza(termNode, 'then');
  if (!thenStanza?.children) return false;

  for (const child of thenStanza.children) {
    const id = child?.id?.trim();
    if (!id) continue;
    if (equalsIgnoreCase(id, 'discard') || equalsIgnoreCase(id, 'discard;') || equalsIgnoreCase(id, 'reject') || equalsIgnoreCase(id, 'reject;')) {
      return true;
    }
  }

  return false;
};

// ============================================================================
// JUNOS-MGMT: Management Plane Security Helpers
// ============================================================================

/**
 * Check that the SSH service accepts protocol version 2 only.
 * True when "ssh" is configured under the services node and no
 * "protocol-version" statement lists v1: v2 only is the Junos OS default since
 * 11.4, and v1 was removed on SRX Series in 19.3R1 and 18.3R3 (see
 * docs/vendor-defaults.md). False when SSH is not configured.
 * Reads "protocol-version v1;", "protocol-version [ v1 v2 ];" and the set-format
 * form where several "protocol-version" lines become one stanza.
 */
export const isSshV2Only = (servicesNode: ConfigNode): boolean => {
  const ssh = findStanza(servicesNode, 'ssh');
  if (!ssh) return false;

  // Bracket lists split over physical lines are represented by sibling nodes.
  let continuation: 'open' | 'values' | undefined;
  let blockComment = false;
  for (const statement of ssh.children ?? []) {
    if (statement.type === 'comment') continue;
    let value = statement.id.trim();
    const start = /^protocol-version\b/i.exec(value);
    if (!blockComment && start) {
      if (statement.children?.some((child) => child.id.toLowerCase() === 'v1')) return false;
      value = value.slice(start[0].length);
      continuation = 'open';
    }
    if (!continuation) continue;
    // The SSH list grammar only admits version keywords. Stop at another
    // statement, even if the preceding list was clipped before its terminator.
    for (const token of value.match(/\/\*|\*\/|[#\[\];]|[^\s#\[\];/*]+|[/*]/g) ?? []) {
      if (blockComment) {
        if (token === '*/') blockComment = false;
      } else if (token === '#') {
        break;
      } else if (token === '/*') {
        blockComment = true;
      } else if (token === '[' && continuation === 'open') {
        continuation = 'values';
      } else if (token.toLowerCase() === 'v1') {
        return false;
      } else if (token.toLowerCase() !== 'v2' || continuation !== 'values') {
        continuation = undefined;
        break;
      }
    }
  }
  return true;
};

/**
 * Check if SSH root login is denied
 * JUNOS-MGMT-003: SSH root-login must be deny
 */
export const isSshRootLoginDenied = (servicesNode: ConfigNode): boolean => {
  const ssh = findStanza(servicesNode, 'ssh');
  if (!ssh?.children) return false;

  for (const child of ssh.children) {
    if (child?.id && includesIgnoreCase(child.id, 'root-login') && includesIgnoreCase(child.id, 'deny')) {
      return true;
    }
  }
  return false;
};

/**
 * Get the "root-login" value under system services ssh ("allow", "deny" or
 * "deny-password"), lower-cased; undefined when not set. When unset JunOS uses
 * deny-password on most systems, deny on MX Series from 17.4R1, and allow on
 * MX240/MX480/MX960/MX2010/MX2020 before 17.4R1 (see docs/vendor-defaults.md).
 */
export const getSshRootLogin = (servicesNode: ConfigNode): string | undefined => {
  const ssh = findStanza(servicesNode, 'ssh');
  for (const child of ssh?.children ?? []) {
    const value = child?.id?.trim().match(/^root-login\s+([\w-]+)/i)?.[1];
    if (value) return value.toLowerCase();
  }
  return undefined;
};

/**
 * Check if telnet service is configured (insecure)
 * JUNOS-MGMT-002: Telnet should be disabled
 */
export const hasTelnetService = (servicesNode: ConfigNode): boolean => {
  return hasChildCommand(servicesNode, 'telnet');
};

/**
 * Check if finger service is configured (insecure)
 * JUNOS-MGMT-002: Finger should be disabled
 */
export const hasFingerService = (servicesNode: ConfigNode): boolean => {
  return hasChildCommand(servicesNode, 'finger');
};

/**
 * Check if FTP service is configured (insecure)
 * JUNOS-MGMT-002: FTP should be disabled
 */
export const hasFtpService = (servicesNode: ConfigNode): boolean => {
  return hasChildCommand(servicesNode, 'ftp');
};

/**
 * Check if xnm-clear-text service is configured (insecure)
 * JUNOS-MGMT-002: xnm-clear-text should be disabled
 */
export const hasXnmClearText = (servicesNode: ConfigNode): boolean => {
  return hasChildCommand(servicesNode, 'xnm-clear-text');
};

/**
 * Check if HTTP web management is configured (insecure)
 * JUNOS-MGMT-002: HTTP web management should be disabled
 */
export const hasHttpWebManagement = (servicesNode: ConfigNode): boolean => {
  const webMgmt = findStanza(servicesNode, 'web-management');
  if (!webMgmt?.children) return false;
  // "http", not "https"
  return webMgmt.children.some((child) => /^http(\s|;|$)/i.test(child?.id?.trim() ?? ''));
};

/**
 * Get insecure services list from a services node
 */
export const getInsecureServices = (servicesNode: ConfigNode): string[] => {
  const insecure: string[] = [];
  if (hasTelnetService(servicesNode)) insecure.push('telnet');
  if (hasFingerService(servicesNode)) insecure.push('finger');
  if (hasFtpService(servicesNode)) insecure.push('ftp');
  if (hasXnmClearText(servicesNode)) insecure.push('xnm-clear-text');
  if (hasHttpWebManagement(servicesNode)) insecure.push('web-management http');
  return insecure;
};

/**
 * Check if TACACS+ is configured
 * JUNOS-MGMT-004: AAA should use TACACS+ or RADIUS
 */
export const hasTacacsServer = (systemNode: ConfigNode): boolean => {
  return hasChildCommand(systemNode, 'tacplus-server');
};

/**
 * Check if RADIUS is configured
 * JUNOS-MGMT-004: AAA should use TACACS+ or RADIUS
 */
export const hasRadiusServer = (systemNode: ConfigNode): boolean => {
  return hasChildCommand(systemNode, 'radius-server');
};

/**
 * Check if authentication-order is configured
 * JUNOS-MGMT-004: Authentication order should be configured
 */
export const hasAuthenticationOrder = (systemNode: ConfigNode): boolean => {
  return hasChildCommand(systemNode, 'authentication-order');
};

/**
 * Check if SNMPv3 is configured (preferred over v1/v2c)
 * JUNOS-MGMT-005: SNMPv3 with authPriv is recommended
 */
export const hasSnmpV3 = (snmpNode: ConfigNode): boolean => {
  return hasChildCommand(snmpNode, 'v3');
};

/**
 * Check if NTP authentication is configured
 * JUNOS-MGMT-006: NTP should have authentication
 */
export const hasNtpAuthentication = (ntpNode: ConfigNode): boolean => {
  return (
    hasChildCommand(ntpNode, 'authentication-key') && hasChildCommand(ntpNode, 'trusted-key')
  );
};

/**
 * Check if login banner is configured
 * JUNOS-MGMT-007: Login banner should be configured
 */
export const hasLoginBanner = (systemNode: ConfigNode): boolean => {
  const login = findStanza(systemNode, 'login');
  if (!login) return false;
  return hasChildCommand(login, 'message');
};

/**
 * Check if console log-out-on-disconnect is configured
 * JUNOS-MGMT-008: Console security
 */
export const hasConsoleLogoutOnDisconnect = (systemNode: ConfigNode): boolean => {
  return junosStatements([systemNode]).some(({ path }) =>
    /^system ports console log-out-on-disconnect$/i.test(path)
  );
};

/**
 * Check if auxiliary port is disabled
 * JUNOS-MGMT-008: Auxiliary port should be disabled
 */
export const isAuxPortDisabled = (systemNode: ConfigNode): boolean => {
  const ports = junosStatements([systemNode]);
  return !ports.some(({ path }) => /^system ports auxiliary(?: |$)/i.test(path)) ||
    ports.some(({ path }) => /^system ports auxiliary disable$/i.test(path));
};

/**
 * Get the methods in "authentication-order" ("authentication-order [ tacplus password ]"
 * or "authentication-order radius"), lower-cased, in order. Empty when not configured.
 */
export const getAuthenticationOrder = (systemNode: ConfigNode): string[] => {
  const order = getChildCommand(systemNode, 'authentication-order');
  if (!order) return [];
  return order.id
    .replace(/^authentication-order\s*/i, '')
    .replace(/[[\];]/g, ' ')
    .split(/\s+/)
    .filter(Boolean)
    .map((method) => method.toLowerCase());
};

/**
 * Get the addresses of NTP servers that do not reference an authentication key.
 * Accepts the one-line form ("server 192.0.2.1 key 1 prefer") and a block
 * ("server 192.0.2.1 { key 1; }").
 */
export const getNtpServersWithoutKey = (ntpNode: ConfigNode): string[] => {
  // A server's options can be split over several statements in set format
  // ("server X key 1" and "server X prefer"): judge each address once.
  const keyed = new Map<string, boolean>();
  for (const server of getChildCommands(ntpNode, 'server')) {
    const words = server.id.trim().split(/\s+/);
    if (!equalsIgnoreCase(words[0] ?? '', 'server')) continue;
    const address = words[1];
    if (!address) continue;
    const hasKey = words.slice(2).some((w) => equalsIgnoreCase(w, 'key')) || hasChildCommand(server, 'key ');
    keyed.set(address, (keyed.get(address) ?? false) || hasKey);
  }
  return [...keyed].filter(([, hasKey]) => !hasKey).map(([address]) => address);
};

/**
 * Check login retry options configuration
 * JUNOS-MGMT-003: Login retry limits should be configured
 */
export const hasLoginRetryOptions = (systemNode: ConfigNode): boolean => {
  const login = findStanza(systemNode, 'login');
  if (!login) return false;
  return hasChildCommand(login, 'retry-options');
};

/**
 * Check if failed logins lock the account: "retry-options lockout-period".
 * Without it JunOS only disconnects the session after tries-before-disconnect
 * failures (default 3) and locks no account.
 */
export const hasLoginLockout = (systemNode: ConfigNode): boolean => {
  const login = findStanza(systemNode, 'login');
  if (!login) return false;
  return getChildCommands(login, 'retry-options').some(
    (options) => /^retry-options\s+lockout-period\b/i.test(options.id.trim()) || hasChildCommand(options, 'lockout-period')
  );
};

// ============================================================================
// JUNOS-CTRL: Control Plane Security Helpers
// ============================================================================

/**
 * Check if OSPF interface has authentication configured
 * JUNOS-CTRL-001: OSPF authentication
 */
export const hasOspfInterfaceAuth = (interfaceNode: ConfigNode): boolean => {
  return hasChildCommand(interfaceNode, 'authentication');
};

/**
 * Check if OSPF area has any authenticated interfaces
 */
export const hasOspfAreaAuth = (areaNode: ConfigNode): boolean => {
  const interfaces = findStanzas(areaNode, /^interface/i);
  return interfaces.some((iface) => hasOspfInterfaceAuth(iface));
};

/**
 * Check that every area under an OSPF node has authentication configured.
 * Intended for a node whose id is exactly "ospf" (OSPFv3 uses IPsec, not this
 * interface-level authentication, so "ospf3" is not evaluated). Vacuously true
 * when the node has no areas.
 */
export const allOspfAreasAuthenticated = (ospfNode: ConfigNode): boolean => {
  const areas = findStanzas(ospfNode, /^area\b/i);
  return areas.every((area) => hasOspfAreaAuth(area));
};

/**
 * Check if IS-IS interface has hello authentication
 * JUNOS-CTRL-001: IS-IS authentication
 */
export const hasIsisInterfaceAuth = (interfaceNode: ConfigNode): boolean => {
  if (hasChildCommand(interfaceNode, 'hello-authentication')) return true;
  // JunOS places it per level: "interface ge-0/0/0.0 { level 2 { hello-authentication-key ...; } }"
  return getChildCommands(interfaceNode, 'level').some(
    (level) =>
      /^level\s+\d+\s+hello-authentication/i.test(level.id) ||
      hasChildCommand(level, 'hello-authentication')
  );
};

/**
 * Check if an IS-IS level authenticates hellos for every interface: "level N
 * { authentication-key ...; }" under protocols isis covers hellos too, unless
 * "no-hello-authentication" is set.
 */
export const hasIsisLevelHelloAuth = (isisNode: ConfigNode): boolean => {
  return getChildCommands(isisNode, 'level').some((level) => {
    const oneLine = level.id.toLowerCase();
    const hasKey =
      /^level\s+\d+\s+authentication-key/.test(oneLine) || hasChildCommand(level, 'authentication-key');
    return hasKey && !hasChildCommand(level, 'no-hello-authentication');
  });
};

/**
 * Check if VRRP group has authentication
 * JUNOS-CTRL-002: VRRP authentication
 */
export const hasVrrpAuth = (vrrpGroupNode: ConfigNode): boolean => {
  return hasChildCommand(vrrpGroupNode, 'authentication');
};

/**
 * Check if BFD is configured for an interface or neighbor
 * JUNOS-CTRL-003: BFD should be enabled for fast failure detection
 */
export const hasBfd = (node: ConfigNode): boolean => {
  return hasChildCommand(node, 'bfd-liveness-detection');
};

// ============================================================================
// JUNOS-DATA: Data Plane Security Helpers
// ============================================================================

/**
 * Check if interface has rpf-check (uRPF) enabled
 * JUNOS-DATA-002: uRPF should be enabled
 */
export const hasRpfCheck = (unitNode: ConfigNode): boolean => {
  // Check under family inet / inet6
  const families = [findStanza(unitNode, 'family inet'), findStanza(unitNode, 'family inet6')];
  if (families.some((family) => family && hasChildCommand(family, 'rpf-check'))) {
    return true;
  }
  return hasChildCommand(unitNode, 'rpf-check');
};

/**
 * Check if interface has no-redirects configured
 * JUNOS-DATA-001: ICMP redirects should be disabled
 */
export const hasNoRedirects = (unitNode: ConfigNode): boolean => {
  const familyInet = findStanza(unitNode, 'family inet');
  if (familyInet) {
    return hasChildCommand(familyInet, 'no-redirects');
  }
  return hasChildCommand(unitNode, 'no-redirects');
};

// ============================================================================
// JUNOS-BGP: BGP Security Helpers
// ============================================================================

/**
 * Check if BGP neighbor has authentication-key configured
 * JUNOS-BGP-001: BGP peers should have MD5 authentication
 */
export const hasBgpNeighborAuth = (neighborNode: ConfigNode): boolean => {
  return (
    hasChildCommand(neighborNode, 'authentication-key') ||
    hasChildCommand(neighborNode, 'authentication-key-chain')
  );
};

/**
 * Check if BGP group has authentication configured
 */
export const hasBgpGroupAuth = (groupNode: ConfigNode): boolean => {
  return (
    hasChildCommand(groupNode, 'authentication-key') ||
    hasChildCommand(groupNode, 'authentication-key-chain')
  );
};

/**
 * Check if BGP group has TTL security configured (GTSM)
 * JUNOS-BGP-002: TTL security for eBGP peers
 */
export const hasBgpTtlSecurity = (groupNode: ConfigNode): boolean => {
  return hasChildCommand(groupNode, 'ttl') || hasChildCommand(groupNode, 'multihop');
};

/**
 * Check if BGP group has prefix-limit configured
 * JUNOS-BGP-003: Maximum prefix limits
 */
export const hasBgpPrefixLimit = (groupNode: ConfigNode): boolean => {
  if (!groupNode?.children) return false;
  // "family inet { unicast { prefix-limit { maximum N; } } }", also
  // accepted-prefix-limit, and the one-line forms of both.
  const isLimit = (id: string): boolean => /^(accepted-)?prefix-limit\b/i.test(id.trim());
  const search = (node: ConfigNode, depth: number): boolean =>
    node.children.some(
      (child) =>
        isLimit(child.id) ||
        /\s(accepted-)?prefix-limit\b/i.test(child.id) ||
        (depth > 0 && search(child, depth - 1))
    );
  return groupNode.children.some(
    (child) =>
      child?.id &&
      startsWithIgnoreCase(child.id, 'family') &&
      (/\s(accepted-)?prefix-limit\b/i.test(child.id) || search(child, 1))
  );
};

/**
 * True when a BGP level (bgp, group or neighbor) configures at least one
 * address family ("family inet { ... }"). JunOS family statements do not merge
 * across levels: the most specific level that has any replaces the others.
 */
export const hasBgpFamily = (levelNode: ConfigNode): boolean => {
  return hasChildCommand(levelNode, 'family ');
};

/**
 * A BGP peer with the configuration levels that apply to it, most specific
 * first: [neighbor, group, bgp], or [group, bgp] for a group without neighbors
 * (dynamic peers via "allow").
 */
export interface JunosBgpPeer {
  /** Group name. */
  group: string;
  /** Neighbor address, undefined for a group without neighbors. */
  neighbor?: string;
  groupNode: ConfigNode;
  neighborNode?: ConfigNode;
  /** Levels that apply, most specific first. */
  levels: ConfigNode[];
  /** "type external" on the group. */
  external: boolean;
}

/**
 * List the peers of a "bgp" node: every neighbor of every group, and groups
 * without neighbors as one entry.
 */
export const getBgpPeers = (bgpNode: ConfigNode): JunosBgpPeer[] => {
  const peers: JunosBgpPeer[] = [];
  for (const groupNode of findStanzas(bgpNode, /^group\s/i)) {
    const group = groupNode.id.replace(/^group\s+/i, '').trim();
    const external = isBgpGroupExternal(groupNode);
    const neighbors = findStanzas(groupNode, /^neighbor\s/i);
    if (neighbors.length === 0) {
      peers.push({ group, groupNode, levels: [groupNode, bgpNode], external });
      continue;
    }
    for (const neighborNode of neighbors) {
      const neighbor = neighborNode.id.trim().split(/\s+/)[1] ?? '';
      peers.push({ group, neighbor, groupNode, neighborNode, levels: [neighborNode, groupNode, bgpNode], external });
    }
  }
  return peers;
};

/**
 * True when a statement id starts with the prefix. A prefix ending in a space
 * names a whole keyword: "import " matches "import X", "import [ X Y ]" and a
 * bare "import", the node set format builds when several "import" lines are
 * merged under it.
 */
const statementStartsWith = (id: string, prefix: string): boolean => {
  const keyword = prefix.trimEnd().toLowerCase();
  const statement = id.trim().toLowerCase();
  if (keyword.length === prefix.length) return statement.startsWith(keyword);
  return statement === keyword || (statement.startsWith(keyword) && /[\s;[]/.test(statement.charAt(keyword.length)));
};

/**
 * True when any level that applies to a peer configures a statement starting
 * with one of the prefixes (JunOS inherits bgp -> group -> neighbor). A prefix
 * ending in a space matches the whole keyword (see statementStartsWith).
 */
export const bgpPeerHas = (peer: JunosBgpPeer, ...prefixes: string[]): boolean => {
  return peer.levels.some((level) =>
    level.children.some((child) => prefixes.some((prefix) => prefix.trim() !== '' && statementStartsWith(child.id, prefix)))
  );
};

/**
 * Check if BGP group has import/export policies configured
 * JUNOS-BGP-004: Prefix filtering
 */
export const hasBgpPolicies = (groupNode: ConfigNode): boolean => {
  return hasChildCommand(groupNode, 'import') || hasChildCommand(groupNode, 'export');
};

/**
 * Check if BGP group type is external (eBGP): the group's own `type`
 * statement says `external`. The last `type` wins (repeated `set` lines);
 * the words "type external" elsewhere, such as in a description, do not count.
 */
export const isBgpGroupExternal = (groupNode: ConfigNode): boolean => {
  if (!groupNode?.children) return false;
  let type: string | undefined;
  for (const statement of junosStatements(groupNode.children.filter((child) => /^(protect:\s+)?type(\s|$)/i.test(child.id.trim())))) {
    const match = statement.path.match(/^type (\S+)$/i)?.[1];
    if (match) type = match.toLowerCase();
  }
  return type === 'external';
};

/**
 * Check if graceful-restart is configured
 * JUNOS-BGP-007: Graceful restart for non-disruptive failover
 */
export const hasGracefulRestart = (routingOptionsNode: ConfigNode): boolean => {
  return hasChildCommand(routingOptionsNode, 'graceful-restart');
};

// ============================================================================
// JUNOS-RE: Routing Engine Protection Helpers
// ============================================================================

/**
 * Check if loopback interface has input filter
 * JUNOS-RE-001: Protect-RE filter should be applied to lo0
 */
export const hasLoopbackInputFilter = (interfacesNode: ConfigNode): boolean => {
  const lo0 = findStanza(interfacesNode, 'lo0');
  if (!lo0) return false;

  // Check unit 0
  const unit0 = findStanza(lo0, 'unit 0');
  if (!unit0) return false;

  // Check family inet for filter input
  const familyInet = findStanza(unit0, 'family inet');
  if (!familyInet) return false;

  if (hasChildCommand(familyInet, 'filter input')) {
    return true;
  }

  const filterSection = findStanza(familyInet, 'filter');
  if (!filterSection) return false;

  return hasChildCommand(filterSection, 'input');
};

// ============================================================================
// JUNOS-ZONE: Zone-Based Security Helpers (SRX)
// ============================================================================

/**
 * Check if security zones are configured
 * JUNOS-ZONE-001: Security zones should be configured
 */
export const hasSecurityZones = (securityNode: ConfigNode): boolean => {
  return hasChildCommand(securityNode, 'zones');
};

/**
 * Check if zone has screen configured
 * JUNOS-ZONE-003: Security screens should be enabled
 */
export const hasZoneScreen = (zoneNode: ConfigNode): boolean => {
  return hasChildCommand(zoneNode, 'screen');
};

/**
 * Get zone name from a security-zone node
 */
export const getZoneName = (zoneNode: ConfigNode): string | undefined => {
  const match = zoneNode.id.match(/security-zone\s+(\S+)/i);
  return match?.[1];
};

/**
 * Check if security policies are configured
 * JUNOS-ZONE-002: Security policies should be configured
 */
export const hasSecurityPolicies = (securityNode: ConfigNode): boolean => {
  return hasChildCommand(securityNode, 'policies');
};

/**
 * Check if policy has logging enabled
 */
export const hasPolicyLogging = (policyNode: ConfigNode): boolean => {
  const thenStanza = findStanza(policyNode, 'then');
  if (!thenStanza) return false;
  return hasChildCommand(thenStanza, 'log');
};

// ============================================================================
// JUNOS-VPN: IPsec VPN Helpers
// ============================================================================

/**
 * Check if IKE proposal uses strong DH group (group14 or higher)
 * JUNOS-VPN-001: Use strong DH groups
 */
export const hasStrongDhGroup = (proposalNode: ConfigNode): boolean => {
  if (!proposalNode?.children) return false;
  for (const child of proposalNode.children) {
    if (child?.id && includesIgnoreCase(child.id, 'dh-group')) {
      // Weak groups: group1, group2, group5
      if (includesIgnoreCase(child.id, 'group1') && !includesIgnoreCase(child.id, 'group14')) return false;
      if (includesIgnoreCase(child.id, 'group2') && !includesIgnoreCase(child.id, 'group21')) return false;
      if (includesIgnoreCase(child.id, 'group5')) return false;
      // Strong groups: group14, group15, group16, group19, group20, group21
      if (
        includesIgnoreCase(child.id, 'group14') ||
        includesIgnoreCase(child.id, 'group15') ||
        includesIgnoreCase(child.id, 'group16') ||
        includesIgnoreCase(child.id, 'group19') ||
        includesIgnoreCase(child.id, 'group20') ||
        includesIgnoreCase(child.id, 'group21')
      ) {
        return true;
      }
    }
  }
  return false;
};

/**
 * Check if IPsec proposal uses strong encryption (AES-256)
 * JUNOS-VPN-001: Use strong encryption
 */
export const hasStrongEncryption = (proposalNode: ConfigNode): boolean => {
  if (!proposalNode?.children) return false;
  for (const child of proposalNode.children) {
    if (child?.id && includesIgnoreCase(child.id, 'encryption-algorithm')) {
      if (includesIgnoreCase(child.id, 'aes-256') || includesIgnoreCase(child.id, 'aes-gcm-256')) {
        return true;
      }
    }
  }
  return false;
};

/**
 * Check if IKE gateway has dead-peer-detection
 */
export const hasDpdEnabled = (gatewayNode: ConfigNode): boolean => {
  return hasChildCommand(gatewayNode, 'dead-peer-detection');
};

// ============================================================================
// JUNOS-DDOS: DDoS Protection Helpers
// ============================================================================

/**
 * Check if DDoS protection is configured
 * JUNOS-DDOS-001: Control plane DDoS protection
 */
export const hasDdosProtection = (systemNode: ConfigNode): boolean => {
  return hasChildCommand(systemNode, 'ddos-protection');
};

// ============================================================================
// JUNOS-HA: High Availability Helpers
// ============================================================================

/**
 * Check if GRES (Graceful Routing Engine Switchover) is configured
 * JUNOS-HA-002: GRES for dual-RE systems
 */
export const hasGres = (chassisNode: ConfigNode): boolean => {
  const redundancy = findStanza(chassisNode, 'redundancy');
  if (!redundancy) return false;
  return hasChildCommand(redundancy, 'graceful-switchover');
};

/**
 * Check if NSR (Nonstop Active Routing) is configured
 * JUNOS-HA-003: NSR for protocol state synchronization
 */
export const hasNsr = (routingOptionsNode: ConfigNode): boolean => {
  return hasChildCommand(routingOptionsNode, 'nonstop-routing');
};

/**
 * Check if chassis cluster is configured (SRX HA)
 * JUNOS-HA-001: Chassis cluster for SRX
 */
export const hasChassisCluster = (chassisNode: ConfigNode): boolean => {
  return hasChildCommand(chassisNode, 'cluster');
};

// ============================================================================
// JUNOS-LOG: Logging Helpers
// ============================================================================

/**
 * Check if remote syslog host is configured
 * JUNOS-LOG-001: Remote syslog should be configured
 */
export const hasRemoteSyslog = (syslogNode: ConfigNode): boolean => {
  return hasChildCommand(syslogNode, 'host');
};

/**
 * Check if syslog file archiving is configured
 */
export const hasSyslogArchive = (syslogNode: ConfigNode): boolean => {
  return hasChildCommand(syslogNode, 'archive');
};

/**
 * The security log settings of a `security` stanza (SRX), from its `log`
 * statements: a block, one-line statements or `set` lines.
 */
export interface JunosSecurityLog {
  /** At least one `log` statement under `security`. */
  configured: boolean;
  /** The `disable` statement ("Disable the security logging for the device"). */
  disable?: ConfigNode;
  /**
   * The last `mode` (event, stream or stream-event), lower-cased; undefined
   * when no `mode` is set, so the platform's default applies: the `mode`
   * reference gives event mode on some SRX models and vSRX, stream mode on
   * others.
   */
  mode?: string;
  /** The node of the last `mode` statement. */
  modeNode?: ConfigNode;
  /** Streams with a host address, in order: stream name (as written, quotes kept) and host. */
  streamHosts: { stream: string; host: string }[];
  /** The first `log` statement. */
  logNode?: ConfigNode;
}

/** Read the `log` statements of a `security` stanza. */
export const getSecurityLog = (securityNode: ConfigNode): JunosSecurityLog => {
  const logs = (securityNode.children ?? []).filter((child) => /^(protect:\s+)?log(\s|;|$)/i.test(child.id.trim()));
  const result: JunosSecurityLog = { configured: logs.length > 0, streamHosts: [], logNode: logs[0] };
  for (const statement of junosStatements(logs)) {
    const leaf = statement.nodes.at(-1);
    if (/^log disable$/i.test(statement.path)) {
      result.disable ??= leaf;
      continue;
    }
    const mode = statement.path.match(/^log mode (\S+)$/i)?.[1];
    if (mode) {
      result.mode = mode.toLowerCase();
      result.modeNode = leaf;
      continue;
    }
    // stream <name> host { <address>; port <n>; routing-instance <name>; }:
    // the address is the one word after `host`. A name may be quoted.
    const host = statement.path.match(/^log stream ("[^"]*"|\S+) host (\S+)$/i);
    if (host?.[1] && host[2]) result.streamHosts.push({ stream: host[1], host: host[2] });
  }
  return result;
};

/**
 * Check if a security log stream sends to a log host (SRX): a `log` stream
 * with a host, logging not disabled, and the mode not `event` (event mode
 * saves security logs on the device). Without a `mode` statement the
 * platform's default applies, which depends on the model; this helper does
 * not tell the two apart.
 * JUNOS-LOG-002: Security logging
 */
export const hasSecurityLogging = (securityNode: ConfigNode): boolean => {
  const log = getSecurityLog(securityNode);
  return !log.disable && log.mode !== 'event' && log.streamHosts.length > 0;
};

/**
 * Check if J-Flow/NetFlow sampling is configured
 * JUNOS-LOG-003: Flow monitoring
 */
export const hasFlowMonitoring = (forwardingOptionsNode: ConfigNode): boolean => {
  return hasChildCommand(forwardingOptionsNode, 'sampling');
};

// ============================================================================
// RPKI Helpers
// ============================================================================

/** An IPv4 or IPv6 address, as a validation session names its cache server. */
const SERVER_ADDRESS = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]*:[0-9a-f:.]*)$/i;

/**
 * The origin validation settings of a `routing-options` stanza: whether it
 * has a `validation` statement, its first cache server session
 * (`validation group <g> session <address>`) and whether it has static
 * records in the default database (`validation static record <prefix>
 * maximum-length <n> origin-autonomous-system <as>`). Records in a named
 * `database` are not counted.
 */
export interface JunosOriginValidation {
  configured: boolean;
  session?: { group: string; address: string };
  staticRecords: boolean;
}

/** Read the `validation` statements of a `routing-options` stanza. */
export const getRpkiValidation = (routingOptionsNode: ConfigNode): JunosOriginValidation => {
  const statements = (routingOptionsNode.children ?? []).filter((child) => /^(protect:\s+)?validation(\s|;|$)/i.test(child.id.trim()));
  const result: JunosOriginValidation = { configured: statements.length > 0, staticRecords: false };
  for (const statement of junosStatements(statements)) {
    const session = statement.path.match(/^validation group ("[^"]*"|\S+) session (\S+)(?:\s|$)/i);
    if (!result.session && session?.[1] && session[2] && SERVER_ADDRESS.test(session[2])) {
      result.session = { group: session[1], address: session[2] };
    }
    if (/^validation static record \S+ maximum-length \d+ origin-autonomous-system \S+/i.test(statement.path)) {
      result.staticRecords = true;
    }
  }
  return result;
};

/**
 * Check if RPKI origin validation has data to validate against: a session
 * to a cache server or static records (see getRpkiValidation). A
 * `validation` statement with only `traceoptions` does not count.
 * JUNOS-BGP-007: RPKI origin validation
 */
export const hasRpkiValidation = (routingOptionsNode: ConfigNode): boolean => {
  const validation = getRpkiValidation(routingOptionsNode);
  return validation.session !== undefined || validation.staticRecords;
};

// ============================================================================
// Security Screens Helpers
// ============================================================================

/**
 * Check if screen has TCP protections
 */
export const hasScreenTcpProtection = (screenNode: ConfigNode): boolean => {
  return hasChildCommand(screenNode, 'tcp');
};

/**
 * Check if screen has IP protections
 */
export const hasScreenIpProtection = (screenNode: ConfigNode): boolean => {
  return hasChildCommand(screenNode, 'ip');
};

/**
 * Check if screen has ICMP protections
 */
export const hasScreenIcmpProtection = (screenNode: ConfigNode): boolean => {
  return hasChildCommand(screenNode, 'icmp');
};
