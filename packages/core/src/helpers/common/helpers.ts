// packages/rule-helpers/src/common/helpers.ts
// Common helper functions used across vendor-specific rules

import type { ConfigNode } from '../../types/ConfigNode';
import { selectorText } from '../../engine/selector';

// Re-export validation helpers for convenience
export {
  equalsIgnoreCase,
  includesIgnoreCase,
  startsWithIgnoreCase,
  parseInteger,
  isInRange,
  parsePort,
  isValidPort,
  parsePortRange,
  parseVlanId,
  isValidVlanId,
  isDefaultVlan,
  isReservedVlan,
  isFeatureEnabled,
  isFeatureDisabled,
  isValidMacAddress,
  normalizeMacAddress,
  parseCidr,
  isIpInNetwork,
  isIpInCidr,
  type CidrInfo,
} from './validation';

/**
 * Parse an IP address string to a 32-bit unsigned integer.
 * @param addr The IP address string (e.g., "10.0.0.1")
 * @returns The IP as a 32-bit unsigned number, or null if invalid
 */
export const parseIp = (addr: string): number | null => {
  const parts = addr.split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => isNaN(p) || p < 0 || p > 255)) {
    return null;
  }
  // Safe: we verified parts.length === 4 above
  const [p0, p1, p2, p3] = parts as [number, number, number, number];
  return ((p0 << 24) | (p1 << 16) | (p2 << 8) | p3) >>> 0;
};

/**
 * Convert a 32-bit unsigned integer to an IP address string.
 * @param num The IP as a 32-bit unsigned number
 * @returns The IP address string
 */
export const numToIp = (num: number): string => {
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255,
  ].join('.');
};

/**
 * Parse a CIDR prefix length to a subnet mask number.
 * @param prefix The prefix length (e.g., 24)
 * @returns The subnet mask as a 32-bit unsigned number
 */
export const prefixToMask = (prefix: number): number => {
  if (prefix < 0 || prefix > 32) return 0;
  return prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
};

/**
 * Convert a subnet mask to CIDR prefix length.
 * @param mask The subnet mask as a 32-bit unsigned number
 * @returns The prefix length
 */
export const maskToPrefix = (mask: number): number => {
  let count = 0;
  let m = mask;
  while (m & 0x80000000) {
    count++;
    m <<= 1;
  }
  return count;
};

/**
 * Check if a node has a specific child command (case-insensitive prefix match,
 * compared like a rule selector: a run of whitespace counts as one space).
 * @param node The parent ConfigNode
 * @param prefix The command prefix to search for
 * @returns true if a matching child exists, false if node/children is nullish
 */
export const hasChildCommand = (node: ConfigNode, prefix: string): boolean => {
  if (!node?.children || !prefix) return false;
  const want = selectorText(prefix);
  return node.children.some((child) =>
    child?.id !== undefined && selectorText(child.id).startsWith(want)
  );
};

/**
 * Get a child command's node if it exists (matched like {@link hasChildCommand}).
 * @param node The parent ConfigNode
 * @param prefix The command prefix to search for
 * @returns The matching child node, or undefined if not found or node is nullish
 */
export const getChildCommand = (
  node: ConfigNode,
  prefix: string
): ConfigNode | undefined => {
  if (!node?.children || !prefix) return undefined;
  const want = selectorText(prefix);
  return node.children.find((child) =>
    child?.id !== undefined && selectorText(child.id).startsWith(want)
  );
};

/**
 * Get all child commands matching a prefix (matched like {@link hasChildCommand}).
 * @param node The parent ConfigNode
 * @param prefix The command prefix to search for
 * @returns Array of matching child nodes, empty array if node is nullish
 */
export const getChildCommands = (
  node: ConfigNode,
  prefix: string
): ConfigNode[] => {
  if (!node?.children || !prefix) return [];
  const want = selectorText(prefix);
  return node.children.filter((child) =>
    child?.id !== undefined && selectorText(child.id).startsWith(want)
  );
};

/**
 * Check if a value is a valid IP address string.
 * @param value The string to check
 * @returns true if it's a valid IP address
 */
export const isValidIpAddress = (value: string): boolean => {
  return parseIp(value) !== null;
};

/**
 * Check if an IP is in the multicast range (224.0.0.0 - 239.255.255.255).
 * @param ipNum The IP as a 32-bit unsigned number
 * @returns true if it's a multicast address
 */
export const isMulticastAddress = (ipNum: number): boolean => {
  const firstOctet = ipNum >>> 24;
  return firstOctet >= 224 && firstOctet <= 239;
};

/**
 * Check if an IP is the global broadcast address (255.255.255.255).
 * @param ipNum The IP as a 32-bit unsigned number
 * @returns true if it's the broadcast address
 */
export const isBroadcastAddress = (ipNum: number): boolean => {
  return ipNum === 0xffffffff;
};

/**
 * Check if an IP is a private address (RFC 1918).
 * @param ipNum The IP as a 32-bit unsigned number
 * @returns true if it's a private address
 */
export const isPrivateAddress = (ipNum: number): boolean => {
  // 10.0.0.0/8
  if ((ipNum & 0xff000000) >>> 0 === 0x0a000000) return true;
  // 172.16.0.0/12
  if ((ipNum & 0xfff00000) >>> 0 === 0xac100000) return true;
  // 192.168.0.0/16
  if ((ipNum & 0xffff0000) >>> 0 === 0xc0a80000) return true;
  return false;
};

/**
 * Extract a parameter value from a node's params array.
 * @param node The ConfigNode
 * @param keyword The keyword to find
 * @returns The value after the keyword, or undefined
 */
export const getParamValue = (
  node: ConfigNode,
  keyword: string
): string | undefined => {
  const idx = node.params.findIndex(
    (p) => p.toLowerCase() === keyword.toLowerCase()
  );
  if (idx >= 0 && idx < node.params.length - 1) {
    return node.params[idx + 1];
  }
  return undefined;
};

/**
 * Check if an interface is administratively shutdown.
 * Works for both Cisco ("shutdown") and Juniper ("disable") syntax.
 * @param node The interface ConfigNode
 * @returns true if the interface is shutdown/disabled, false if node is nullish
 */
export const isShutdown = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => {
    const id = child?.id?.toLowerCase().trim();
    return id === 'shutdown' || id === 'disable';
  });
};

/**
 * Find the parent section of a node in the AST.
 * Traverses the AST to locate the parent section containing the target node.
 * Useful for context-aware rules that need to check parent context.
 *
 * @param ast The full AST (array of ConfigNode)
 * @param targetNode The node to find the parent for
 * @returns The parent section node, or undefined if not found
 */
export const findParentSection = (
  ast: ConfigNode[],
  targetNode: ConfigNode
): ConfigNode | undefined => {
  for (const node of ast) {
    if (node.type === 'section') {
      // Check if target is a direct child (by line number match)
      if (node.children.some(child =>
        child.loc.startLine === targetNode.loc.startLine
      )) {
        return node;
      }
      // Recurse into children
      const found = findParentSection(node.children, targetNode);
      if (found) return found;
    }
  }
  return undefined;
};

/**
 * Check if a node is an actual interface definition (not a reference or sub-command).
 * Interface definitions are top-level sections that define physical/logical interfaces.
 *
 * This helper distinguishes real interface definitions from:
 * - Interface references inside protocol blocks (OSPF, LLDP, etc.)
 * - Sub-commands like "interface-type", "interface-mode"
 * - Generic references like "interface all"
 *
 * @param node The ConfigNode to check
 * @returns true if this is an actual interface definition, false if node is nullish
 */
export const isInterfaceDefinition = (node: ConfigNode): boolean => {
  if (!node?.id) return false;
  // Compared like a selector: `interface\tGi1` is an interface header too.
  const id = selectorText(node.id);

  // Must be a section type (has children or is a block)
  if (node.type !== 'section') {
    return false;
  }

  // Must start with exactly "interface " followed by interface name
  if (!id.startsWith('interface ')) {
    return false;
  }

  // Skip "interface-type", "interface-mode", etc. (compound words)
  if (id.startsWith('interface-')) {
    return false;
  }

  // Get the interface name part
  const ifName = id.slice('interface '.length).trim();

  // Skip generic references like "interface all" (LLDP/CDP config)
  if (ifName === 'all' || ifName === 'default') {
    return false;
  }

  // For Juniper: interface references inside protocols/routing don't have meaningful children
  // Real interface definitions in "interfaces { }" block have unit, family, etc.
  // References inside ospf/lldp/etc. typically have no children or just simple options
  // Check if this looks like a Juniper interface reference (inside protocols block)
  // These typically have 0-1 children with simple options like "passive" or "interface-type"
  const childrenLength = node.children?.length ?? 0;
  if (childrenLength <= 1) {
    const hasOnlySimpleChild = (node.children ?? []).every((child) => {
      const childId = child?.id?.toLowerCase() ?? '';
      return (
        childId === 'passive' ||
        childId.startsWith('interface-type') ||
        childId.startsWith('metric') ||
        childId.startsWith('hello-interval') ||
        childId.startsWith('dead-interval') ||
        childId.startsWith('priority') ||
        childId.startsWith('authentication') ||
        childId.startsWith('bfd-liveness')
      );
    });
    // If only simple OSPF/routing options, this is likely a reference, not a definition
    if (hasOnlySimpleChild && childrenLength > 0) {
      return false;
    }
  }

  return true;
};

/**
 * BGP neighbors of a "router bgp" section and the configuration lines that apply to each.
 */
export interface BgpNeighborTable {
  /** Neighbor (address or name) -> its own lines plus the lines of its peer group and peer templates. */
  neighbors: Map<string, ConfigNode[]>;
  /** Peer-group name -> its own lines. */
  peerGroups: Map<string, ConfigNode[]>;
  /** Neighbor -> the peer group it joins. */
  peerGroupOf: Map<string, string>;
}

/**
 * Canonical (RFC 5952) text of an IPv6 address: lowercase, leading zeros
 * dropped, the longest run of two or more zero groups written as "::".
 * Returns undefined when `text` is not a plain IPv6 address (forms with an
 * embedded IPv4 address or a zone id are not normalised).
 */
const canonicalIpv6 = (text: string): string | undefined => {
  const lower = text.toLowerCase();
  if (!lower.includes(':') || !/^[0-9a-f:]+$/.test(lower)) return undefined;
  const halves = lower.split('::');
  if (halves.length > 2) return undefined;
  const compressed = halves.length === 2;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = compressed && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (compressed ? missing < 1 : missing !== 0) return undefined;
  const groups = [...head, ...new Array<string>(compressed ? missing : 0).fill('0'), ...tail];
  if (groups.some((g) => g.length === 0 || g.length > 4)) return undefined;
  const words = groups.map((g) => parseInt(g, 16).toString(16));

  let best = -1;
  let bestLen = 0;
  for (let i = 0; i < words.length; ) {
    if (words[i] !== '0') {
      i++;
      continue;
    }
    let j = i;
    while (j < words.length && words[j] === '0') j++;
    if (j - i > bestLen) {
      best = i;
      bestLen = j - i;
    }
    i = j;
  }
  if (bestLen < 2) return words.join(':');
  return `${words.slice(0, best).join(':')}::${words.slice(best + bestLen).join(':')}`;
};

/** Neighbor key: IPv6 addresses in canonical form, anything else (IPv4, peer-group names) as written. */
const bgpNeighborKey = (id: string): string => canonicalIpv6(id) ?? id;

type BgpTemplateKind = 'peer' | 'peer-session' | 'peer-policy';
const isBgpTemplateKind = (word: string | undefined): word is BgpTemplateKind =>
  word === 'peer' || word === 'peer-session' || word === 'peer-policy';

/** Every line below `node`, at any depth, in config order. */
const descendantsOf = (node: ConfigNode): ConfigNode[] =>
  (node.children ?? []).flatMap((child) => [child, ...descendantsOf(child)]);

/** `line` as if written "neighbor <id> <line>", keeping its location. */
const asNeighborLine = (id: string, line: ConfigNode): ConfigNode => ({
  ...line,
  id: `neighbor ${id} ${line.id}`,
  params: ['neighbor', id, ...line.params],
  children: [],
});

/**
 * Resolve the neighbors of a Cisco IOS, Cisco NX-OS or Arista EOS "router bgp" section.
 *
 * "neighbor <id> ..." lines are collected at any depth (address-family and vrf
 * sub-sections included). A neighbor that joins a peer group (IOS
 * "neighbor X peer-group PG", EOS "neighbor X peer group PG") also gets the
 * group's lines, so settings made on the group count for its members.
 * Groups ("neighbor PG peer-group" / "neighbor PG peer group") are listed
 * separately in `peerGroups`, not in `neighbors`. Negated ("no neighbor ...")
 * lines are ignored.
 *
 * Cisco IOS peer templates are resolved too: a neighbor with
 * "neighbor X inherit peer-session T" / "inherit peer-policy T" gets the lines
 * of template T and of the templates T inherits from ("inherit peer-session U"
 * inside the template, at any depth). Template lines are presented in neighbor
 * form ("password 7 K" in a template becomes "neighbor X password 7 K") and keep
 * the template line's location, so `findBgpNeighborCommand` finds them.
 *
 * Cisco NX-OS writes a neighbor as a section: "neighbor X" (or
 * "neighbor X remote-as AS") with its settings indented below it, address-family
 * sub-sections included. Such a neighbor keeps its header as its first line and
 * gets every line below it, at any depth, in neighbor form ("password 3 K" under
 * "neighbor X" becomes "neighbor X password 3 K"). NX-OS "template peer T"
 * sections ("inherit peer T" on the neighbor) are resolved like the IOS
 * templates, including the "inherit peer-session U" inside them; template lines
 * are read at any depth too.
 *
 * IPv6 neighbor addresses are keyed in canonical form (lowercase, compressed),
 * so "2001:DB8::2" and "2001:db8:0::2" are the same neighbor.
 */
export const resolveBgpNeighbors = (routerBgp: ConfigNode): BgpNeighborTable => {
  const own = new Map<string, ConfigNode[]>();
  const groupNames = new Set<string>();
  const memberOf = new Map<string, string>();
  const templates = new Map<string, ConfigNode[]>();

  const visit = (node: ConfigNode): void => {
    for (const child of node.children ?? []) {
      const params = child.params ?? [];
      const head = params[0]?.toLowerCase();
      const raw = params[1];
      if (head === 'neighbor' && raw) {
        const id = bgpNeighborKey(raw);
        const section = child.children?.length ? descendantsOf(child).map((line) => asNeighborLine(id, line)) : [];
        own.set(id, [...(own.get(id) ?? []), child, ...section]);
        const k2 = params[2]?.toLowerCase();
        const k3 = params[3]?.toLowerCase();
        if (k2 === 'peer-group') {
          const group = params[3];
          if (group) memberOf.set(id, group);
          else groupNames.add(id);
        } else if (k2 === 'peer' && k3 === 'group') {
          const group = params[4];
          if (group) memberOf.set(id, group);
          else groupNames.add(id);
        }
      } else if (head === 'template') {
        const kind = params[1]?.toLowerCase();
        const name = params[2];
        if (isBgpTemplateKind(kind) && name) templates.set(`${kind} ${name}`, descendantsOf(child));
      }
      if (child.children?.length) visit(child);
    }
  };
  visit(routerBgp);

  // Lines of a template and of the templates it inherits from; `seen` stops cycles.
  const expandTemplate = (kind: BgpTemplateKind, name: string, seen: Set<string>): ConfigNode[] => {
    const key = `${kind} ${name}`;
    if (seen.has(key)) return [];
    seen.add(key);
    const lines: ConfigNode[] = [];
    for (const line of templates.get(key) ?? []) {
      const head = line.params[0]?.toLowerCase();
      if (head === 'inherit') {
        const subKind = line.params[1]?.toLowerCase();
        const subName = line.params[2];
        if (isBgpTemplateKind(subKind) && subName) lines.push(...expandTemplate(subKind, subName, seen));
      } else if (head !== undefined && head !== 'no') {
        lines.push(line);
      }
    }
    return lines;
  };

  // A neighbor's own lines plus the lines of the templates it inherits, in neighbor form.
  const withTemplates = (id: string, lines: ConfigNode[]): ConfigNode[] => {
    const inherited: ConfigNode[] = [];
    for (const line of lines) {
      if (line.params[2]?.toLowerCase() !== 'inherit') continue;
      const kind = line.params[3]?.toLowerCase();
      const name = line.params[4];
      if (!isBgpTemplateKind(kind) || !name) continue;
      for (const t of expandTemplate(kind, name, new Set())) inherited.push(asNeighborLine(id, t));
    }
    return inherited.length > 0 ? [...lines, ...inherited] : lines;
  };

  const resolved = new Map<string, ConfigNode[]>();
  for (const [id, lines] of own) resolved.set(id, withTemplates(id, lines));

  const neighbors = new Map<string, ConfigNode[]>();
  const peerGroups = new Map<string, ConfigNode[]>();
  for (const [id, lines] of resolved) {
    if (groupNames.has(id)) {
      peerGroups.set(id, lines);
      continue;
    }
    const group = memberOf.get(id);
    const inherited = group !== undefined ? resolved.get(group) ?? [] : [];
    neighbors.set(id, [...lines, ...inherited]);
  }
  return { neighbors, peerGroups, peerGroupOf: memberOf };
};

/**
 * Find the "neighbor <id> <keyword...>" line among a neighbor's lines, matching
 * the keywords after the neighbor id word by word (case-insensitive).
 * @example findBgpNeighborCommand(lines, 'ttl', 'maximum-hops')
 */
export const findBgpNeighborCommand = (
  lines: readonly ConfigNode[],
  ...keywords: string[]
): ConfigNode | undefined => {
  if (keywords.length === 0) return undefined;
  return lines.find((line) =>
    keywords.every((kw, i) => line.params?.[i + 2]?.toLowerCase() === kw.toLowerCase())
  );
};
