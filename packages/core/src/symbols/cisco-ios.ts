// packages/core/src/symbols/cisco-ios.ts
//
// Cisco IOS / IOS XE symbol resolver (gecko#59, EXPERIMENTAL): finds the
// named objects a configuration defines and the commands that refer to them.
//
// Names are kept exactly as written: IOS object names are case-sensitive.
// Keywords are matched case-insensitively. Lines starting with `no` (which a
// running configuration only shows for defaults turned off) define and
// reference nothing.

import type { ConfigNode } from '../types/ConfigNode';
import { createSymbolTable } from './table';
import type {
  SymbolDefinition,
  SymbolKind,
  SymbolReference,
  SymbolTable,
  SymbolUsage,
} from './types';

/** A reference found on one line, before it gets its node and location. */
interface Found {
  kinds: readonly SymbolKind[];
  name: string;
  usage: SymbolUsage;
}

/** Where a line sits: its non-synthetic ancestors, nearest last. */
interface Scope {
  /** Lower-cased ids of the enclosing sections, outermost first. */
  ancestors: readonly string[];
}

const ACL: readonly SymbolKind[] = ['acl'];
const IPV6_ACL: readonly SymbolKind[] = ['ipv6-acl'];
const ANY_ACL: readonly SymbolKind[] = ['acl', 'ipv6-acl'];
/** A class-map `match access-group name X` can name an IPv4, IPv6 or MAC ACL. */
const CLASS_ACL: readonly SymbolKind[] = ['acl', 'ipv6-acl', 'mac-acl'];
const PREFIX_LIST: readonly SymbolKind[] = ['prefix-list'];
const IPV6_PREFIX_LIST: readonly SymbolKind[] = ['ipv6-prefix-list'];
const ANY_PREFIX_LIST: readonly SymbolKind[] = ['prefix-list', 'ipv6-prefix-list'];
const V6_OR_V4_PREFIX_LIST: readonly SymbolKind[] = ['ipv6-prefix-list', 'prefix-list'];
const ROUTE_MAP: readonly SymbolKind[] = ['route-map'];

const DIRECTIONS = new Set(['in', 'out']);

/** IPv4 numbered ACL ranges: 1-99/1300-1999 standard, 100-199/2000-2699 extended. */
const isIpv4AclNumber = (token: string): boolean => {
  if (!/^\d{1,4}$/.test(token)) return false;
  const n = Number(token);
  return (n >= 1 && n <= 199) || (n >= 1300 && n <= 2699);
};

const parentOf = (scope: Scope): string => scope.ancestors[scope.ancestors.length - 1] ?? '';
const within = (scope: Scope, prefix: string): boolean => scope.ancestors.some((a) => a.startsWith(prefix));

/** Tokens and their lower-cased forms. */
interface Line {
  t: readonly string[];
  lc: readonly string[];
}

const at = (line: Line, i: number): string | undefined => line.t[i];
const kw = (line: Line, i: number): string => line.lc[i] ?? '';

// ---------------------------------------------------------------------------
// Definitions
// ---------------------------------------------------------------------------

/** Kinds whose definition lines have entry children (ACL entries, remarks). */
const ENTRY_KINDS = new Set<SymbolKind>(['acl', 'ipv6-acl', 'mac-acl', 'prefix-list', 'ipv6-prefix-list']);

const IPV6_ACL_KEYWORDS = new Set(['log-update', 'cache', 'match-local-traffic', 'resequence', 'role-based']);
const PREFIX_LIST_ACTIONS = new Set(['seq', 'permit', 'deny', 'description']);
const IP_ACL_KEYWORDS = new Set([
  'standard',
  'extended',
  'logging',
  'log-update',
  'persistent',
  'resequence',
  'role-based',
  'match-local-traffic',
  'helper',
  'compiled',
  'counters',
]);

/**
 * `ip|ipv6 prefix-list NAME seq|permit|deny|description ...`, or the bare
 * `ip prefix-list NAME` header some exports use (NX-OS/EOS style).
 */
const isPrefixListLine = (line: Line): boolean =>
  kw(line, 2) !== 'sequence-number' && (line.t.length === 3 || PREFIX_LIST_ACTIONS.has(kw(line, 3)));

/**
 * The object a line defines, or undefined. `route-map NAME in|out` inside a
 * BGP peer-policy template is a reference, not a definition.
 */
const definitionOf = (line: Line, scope: Scope): { kind: SymbolKind; name: string } | undefined => {
  const name2 = at(line, 2);
  switch (kw(line, 0)) {
    case 'access-list': {
      // access-list N ... (IOS numbered); access-list NAME standard|extended|remark ...
      // is the named form some parsers and platforms (ASA, mixed exports) use.
      const name = at(line, 1);
      if (!name) return undefined;
      if (isIpv4AclNumber(name) || ['standard', 'extended', 'remark'].includes(kw(line, 2))) {
        return { kind: 'acl', name };
      }
      return undefined;
    }
    case 'ip':
      if (kw(line, 1) === 'access-list') {
        if (['standard', 'extended'].includes(kw(line, 2))) {
          const name = at(line, 3);
          return name ? { kind: 'acl', name } : undefined;
        }
        // "ip access-list NAME" (NX-OS/EOS style, seen in mixed exports)
        return name2 && line.t.length === 3 && !IP_ACL_KEYWORDS.has(kw(line, 2)) ? { kind: 'acl', name: name2 } : undefined;
      }
      if (kw(line, 1) === 'prefix-list' && name2 && isPrefixListLine(line)) {
        return { kind: 'prefix-list', name: name2 };
      }
      if (kw(line, 1) === 'community-list' || kw(line, 1) === 'extcommunity-list') {
        const kind: SymbolKind = kw(line, 1) === 'community-list' ? 'community-list' : 'extcommunity-list';
        const name = ['standard', 'expanded'].includes(kw(line, 2)) ? at(line, 3) : name2;
        return name ? { kind, name } : undefined;
      }
      if (kw(line, 1) === 'as-path' && kw(line, 2) === 'access-list') {
        const name = at(line, 3);
        return name ? { kind: 'as-path-list', name } : undefined;
      }
      return undefined;
    case 'ipv6':
      if (kw(line, 1) === 'access-list' && name2 && !IPV6_ACL_KEYWORDS.has(kw(line, 2))) {
        // ipv6 access-list NAME; "ipv6 access-list standard|extended NAME" in some exports
        const typed = ['standard', 'extended'].includes(kw(line, 2)) && at(line, 3);
        return { kind: 'ipv6-acl', name: typed || name2 };
      }
      if (kw(line, 1) === 'prefix-list' && name2 && isPrefixListLine(line)) {
        return { kind: 'ipv6-prefix-list', name: name2 };
      }
      return undefined;
    case 'mac':
      // mac access-list extended NAME (IOS); mac access-list NAME (NX-OS)
      if (kw(line, 1) === 'access-list') {
        const name = kw(line, 2) === 'extended' ? at(line, 3) : name2;
        return name ? { kind: 'mac-acl', name } : undefined;
      }
      return undefined;
    case 'route-map': {
      const name = at(line, 1);
      if (!name) return undefined;
      if (DIRECTIONS.has(kw(line, 2)) && scope.ancestors.length > 0) return undefined;
      return { kind: 'route-map', name };
    }
    case 'class-map':
    case 'policy-map': {
      // class-map [type T] [match-any|match-all] NAME; policy-map [type T [sub]] NAME
      const name = line.t.length >= 2 ? line.t[line.t.length - 1] : undefined;
      if (!name || ['match-any', 'match-all', 'type'].includes(name.toLowerCase())) return undefined;
      return { kind: kw(line, 0) === 'class-map' ? 'class-map' : 'policy-map', name };
    }
    default:
      return undefined;
  }
};

// ---------------------------------------------------------------------------
// References
// ---------------------------------------------------------------------------

const ref = (kinds: readonly SymbolKind[], name: string | undefined, usage: SymbolUsage): Found[] =>
  name ? [{ kinds, name, usage }] : [];

/** Every token from `from` to the end, except the keywords in `skip`. */
const namesFrom = (line: Line, from: number, skip: readonly string[] = []): string[] =>
  line.t.slice(from).filter((_, i) => !skip.includes(line.lc[from + i] ?? ''));

/**
 * `... [ipv6 NAME] [ACL]` at the end of an SNMP command, from `from`: an
 * optional IPv6 ACL and an optional trailing IPv4 ACL.
 */
const snmpAcls = (line: Line, from: number): Found[] => {
  const found: Found[] = [];
  let i = from;
  if (kw(line, i) === 'ipv6') {
    found.push(...ref(IPV6_ACL, at(line, i + 1), 'management-filter'));
    i += 2;
  }
  // The IPv4 ACL is the last word, alone.
  if (i === line.t.length - 1) found.push(...ref(ACL, at(line, i), 'management-filter'));
  return found;
};

const SNMP_ACCESS_WORDS = new Set(['ro', 'rw', 'sdrowner', 'systemowner']);

const snmpReferences = (line: Line): Found[] => {
  switch (kw(line, 1)) {
    case 'community': {
      // snmp-server community STRING [view V] [RO|RW] [ipv6 NAME] [ACL]
      let i = 3;
      for (;;) {
        if (kw(line, i) === 'view') i += 2;
        else if (SNMP_ACCESS_WORDS.has(kw(line, i))) i += 1;
        else break;
      }
      return i < line.t.length ? snmpAcls(line, i) : [];
    }
    case 'group':
    case 'user': {
      // snmp-server group|user ... access [ipv6 NAME] [ACL]
      const access = line.lc.indexOf('access', 3);
      return access === -1 ? [] : snmpAcls(line, access + 1);
    }
    default:
      return [];
  }
};

/** `match ip|ipv6 address|next-hop|route-source [prefix-list] NAME...` */
const matchIpReferences = (line: Line, usage: SymbolUsage): Found[] => {
  const v6 = kw(line, 1) === 'ipv6';
  if (!['address', 'next-hop', 'route-source'].includes(kw(line, 2))) return [];
  const prefixList = kw(line, 3) === 'prefix-list';
  const kinds = prefixList ? (v6 ? IPV6_PREFIX_LIST : PREFIX_LIST) : v6 ? IPV6_ACL : ACL;
  return namesFrom(line, prefixList ? 4 : 3).map((name) => ({ kinds, name, usage }));
};

/**
 * `match address ...` names an ACL only in a crypto map or dynamic-map entry
 * (`match address ACL`) and in a GETVPN key server's `sa ipsec`
 * (`match address ipv4|ipv6 ACL`). IKEv2 policies and profiles use
 * `match address local IP|interface IF`, an address, not an ACL.
 */
const matchAddressReferences = (line: Line, scope: Scope): Found[] => {
  const parent = parentOf(scope);
  if (parent.startsWith('crypto map') || parent.startsWith('crypto dynamic-map')) {
    return ref(ANY_ACL, at(line, 2), 'crypto-match');
  }
  if (parent.startsWith('sa ipsec') && within(scope, 'crypto gdoi')) {
    if (kw(line, 2) === 'ipv4') return ref(ACL, at(line, 3), 'crypto-match');
    if (kw(line, 2) === 'ipv6') return ref(IPV6_ACL, at(line, 3), 'crypto-match');
  }
  return [];
};

const matchReferences = (line: Line, scope: Scope): Found[] => {
  const parent = parentOf(scope);
  const usage: SymbolUsage = parent.startsWith('route-map')
    ? 'route-map-match'
    : parent.startsWith('class-map')
      ? 'class-map-match'
      : 'other';
  const first = kw(line, 1) === 'not' ? 2 : 1; // class-map "match not ..."
  switch (kw(line, first)) {
    case 'ip':
    case 'ipv6':
      return first === 1 ? matchIpReferences(line, usage) : [];
    case 'address':
      return first === 1 ? matchAddressReferences(line, scope) : [];
    case 'access-group': {
      // class-map "match access-group N" / "match access-group name NAME"
      let i = first + 1;
      if (kw(line, i) === 'ipv4' || kw(line, i) === 'ipv6') i += 1;
      if (kw(line, i) === 'name') return ref(CLASS_ACL, at(line, i + 1), usage);
      const name = at(line, i);
      return name && /^\d+$/.test(name) ? ref(ACL, name, usage) : [];
    }
    case 'community':
      return namesFrom(line, first + 1, ['exact-match']).map((name) => ({ kinds: ['community-list'], name, usage }));
    case 'extcommunity':
      return namesFrom(line, first + 1).map((name) => ({ kinds: ['extcommunity-list'], name, usage }));
    case 'as-path':
      return namesFrom(line, first + 1).map((name) => ({ kinds: ['as-path-list'], name, usage }));
    case 'class-map':
      return ref(['class-map'], at(line, first + 1), usage);
    default:
      return [];
  }
};

/** `neighbor X ...` (BGP). Route-maps on the line are found by routeMapWords(). */
const neighborReferences = (line: Line): Found[] => {
  const name = at(line, 3);
  const direction = DIRECTIONS.has(kw(line, 4));
  switch (kw(line, 2)) {
    case 'prefix-list':
      return direction ? ref(ANY_PREFIX_LIST, name, 'bgp-neighbor') : [];
    case 'distribute-list':
      return direction ? ref(ANY_ACL, name, 'bgp-neighbor') : [];
    case 'filter-list':
      return direction ? ref(['as-path-list'], name, 'bgp-neighbor') : [];
    default:
      return [];
  }
};

/** `distribute-list ...` under a routing process. */
const distributeListReferences = (line: Line): Found[] => {
  const found: Found[] = [];
  const first = kw(line, 1);
  if (first === 'prefix' || first === 'prefix-list') {
    found.push(...ref(ANY_PREFIX_LIST, at(line, 2), 'distribute-list'));
    if (kw(line, 3) === 'gateway') found.push(...ref(ANY_PREFIX_LIST, at(line, 4), 'distribute-list'));
  } else if (first === 'gateway') {
    found.push(...ref(ANY_PREFIX_LIST, at(line, 2), 'distribute-list'));
  } else if (first !== 'route-map' && DIRECTIONS.has(kw(line, 2))) {
    found.push(...ref(ANY_ACL, at(line, 1), 'distribute-list'));
  }
  return found;
};

/**
 * Words after which the next word names a route-map inside `router bgp`.
 * Elsewhere they name other objects: a top-level `table-map NAME` defines a
 * QoS table-map, `ldap attribute-map NAME` an LDAP attribute map.
 */
const BGP_ROUTE_MAP_WORDS = new Set([
  'table-map',
  'unsuppress-map',
  'advertise-map',
  'exist-map',
  'non-exist-map',
  'attribute-map',
  'suppress-map',
  'inject-map',
]);

/** Usage of a route-map named on a line, by the line's command. */
const routeMapUsage = (line: Line, scope: Scope): SymbolUsage => {
  switch (kw(line, 0)) {
    case 'neighbor':
      return 'bgp-neighbor';
    case 'redistribute':
    case 'default-information':
      return 'redistribute';
    case 'distribute-list':
      return 'distribute-list';
    case 'ip':
    case 'ipv6':
      if (kw(line, 1) === 'nat') return 'nat';
      if (kw(line, 1) === 'policy' || (kw(line, 1) === 'local' && kw(line, 2) === 'policy')) return 'policy-routing';
      return 'other';
    case 'route-map':
      return within(scope, 'router bgp') ? 'bgp-neighbor' : 'other';
    default:
      return 'other';
  }
};

/**
 * Route-maps named anywhere on a line (`... route-map NAME`, and in BGP
 * `table-map NAME`, `advertise-map NAME`, ...).
 */
const routeMapWords = (line: Line, scope: Scope): Found[] => {
  const found: Found[] = [];
  const usage = routeMapUsage(line, scope);
  const inBgp = within(scope, 'router bgp');
  for (let i = 0; i < line.lc.length; i++) {
    const word = line.lc[i] ?? '';
    if (word !== 'route-map' && !(inBgp && BGP_ROUTE_MAP_WORDS.has(word))) continue;
    // "route-map NAME ..." at the start of a line is a definition, except a
    // peer-policy template's "route-map NAME in|out" (handled by the caller).
    if (i === 0 && word === 'route-map') continue;
    found.push(...ref(ROUTE_MAP, at(line, i + 1), usage));
  }
  return found;
};

/** VRF `import map NAME`, `export map NAME`, `import ipv4 unicast [limit] map NAME`. */
const vrfMapReferences = (line: Line): Found[] => {
  const map = line.lc.indexOf('map', 1);
  return map === -1 ? [] : ref(ROUTE_MAP, at(line, map + 1), 'vrf-import-export');
};

const SERVICE_POLICY_KEYWORDS = new Set(['service-policy', 'type', 'input', 'output', 'in', 'out']);

/** `service-policy [type T [subtype]] [input|output] NAME`: the name is the last word. */
const servicePolicyReferences = (line: Line): Found[] => {
  const last = line.t.length - 1;
  const name = at(line, last);
  return last >= 1 && name && !SERVICE_POLICY_KEYWORDS.has(kw(line, last))
    ? ref(['policy-map'], name, 'service-policy')
    : [];
};

/** `class [type T] NAME` inside a policy-map. */
const policyClassReferences = (line: Line, scope: Scope): Found[] => {
  if (!parentOf(scope).startsWith('policy-map')) return [];
  let i = 1;
  if (kw(line, i) === 'type') i += 2;
  const name = at(line, i);
  if (!name || name.toLowerCase() === 'class-default') return [];
  return ref(['class-map'], name, 'policy-map-class');
};

/**
 * The prefix-list kinds an OSPF `area N filter-list prefix NAME` accepts:
 * IPv6 under `ipv6 router ospf` and an OSPFv3 IPv6 address family, IPv4 under
 * `router ospf` and an OSPFv3 IPv4 address family.
 */
const areaFilterKinds = (scope: Scope): readonly SymbolKind[] => {
  if (within(scope, 'router ospfv3')) {
    if (within(scope, 'address-family ipv4')) return PREFIX_LIST;
    if (within(scope, 'address-family ipv6')) return IPV6_PREFIX_LIST;
    return V6_OR_V4_PREFIX_LIST;
  }
  if (within(scope, 'ipv6 router ospf')) return IPV6_PREFIX_LIST;
  if (within(scope, 'router ospf')) return PREFIX_LIST;
  return ANY_PREFIX_LIST;
};

/** The references on one (non-definition) line. */
const referencesOf = (line: Line, scope: Scope): Found[] => {
  const parent = parentOf(scope);
  const found: Found[] = [];
  switch (kw(line, 0)) {
    case 'ip':
      if (kw(line, 1) === 'access-group') {
        found.push(...ref(ACL, at(line, 2), parent.startsWith('interface') ? 'interface-filter' : 'other'));
      } else if (kw(line, 1) === 'http' && kw(line, 2) === 'access-class') {
        // ip http access-class [ipv4|ipv6] ACL
        const family = kw(line, 3);
        if (family === 'ipv6') found.push(...ref(IPV6_ACL, at(line, 4), 'management-filter'));
        else found.push(...ref(ACL, at(line, family === 'ipv4' ? 4 : 3), 'management-filter'));
      } else if (kw(line, 1) === 'nat') {
        const list = line.lc.indexOf('list', 2);
        if (list !== -1) found.push(...ref(ACL, at(line, list + 1), 'nat'));
      }
      break;
    case 'ipv6':
      if (kw(line, 1) === 'traffic-filter') {
        found.push(...ref(IPV6_ACL, at(line, 2), parent.startsWith('interface') ? 'interface-filter' : 'other'));
      } else if (kw(line, 1) === 'access-class') {
        found.push(...ref(IPV6_ACL, at(line, 2), 'line-filter'));
      }
      break;
    case 'mac':
      if (kw(line, 1) === 'access-group') {
        found.push(...ref(['mac-acl'], at(line, 2), parent.startsWith('interface') ? 'interface-filter' : 'other'));
      }
      break;
    case 'access-class':
      found.push(...ref(ACL, at(line, 1), parent.startsWith('line') ? 'line-filter' : 'other'));
      break;
    case 'snmp-server':
      found.push(...snmpReferences(line));
      break;
    case 'ntp':
      // ntp access-group [ipv4|ipv6] peer|serve|serve-only|query-only ACL [kod]
      if (kw(line, 1) === 'access-group') {
        const v6 = kw(line, 2) === 'ipv6';
        const i = kw(line, 2) === 'ipv4' || v6 ? 3 : 2;
        if (['peer', 'serve', 'serve-only', 'query-only'].includes(kw(line, i))) {
          found.push(...ref(v6 ? IPV6_ACL : ACL, at(line, i + 1), 'management-filter'));
        }
      }
      break;
    case 'match':
      found.push(...matchReferences(line, scope));
      break;
    case 'neighbor':
      found.push(...neighborReferences(line));
      break;
    case 'route-map':
      // BGP peer-policy template: route-map NAME in|out
      if (DIRECTIONS.has(kw(line, 2))) found.push(...ref(ROUTE_MAP, at(line, 1), 'bgp-neighbor'));
      break;
    case 'prefix-list':
      // BGP peer-policy template: prefix-list NAME in|out
      if (DIRECTIONS.has(kw(line, 2))) found.push(...ref(ANY_PREFIX_LIST, at(line, 1), 'bgp-neighbor'));
      break;
    case 'filter-list':
      if (DIRECTIONS.has(kw(line, 2)) && within(scope, 'router bgp')) {
        found.push(...ref(['as-path-list'], at(line, 1), 'bgp-neighbor'));
      }
      break;
    case 'distribute-list':
      found.push(...distributeListReferences(line));
      break;
    case 'area':
      // OSPF / OSPFv3: area N filter-list prefix NAME in|out
      if (kw(line, 2) === 'filter-list' && kw(line, 3) === 'prefix') {
        found.push(...ref(areaFilterKinds(scope), at(line, 4), 'distribute-list'));
      }
      break;
    case 'import':
    case 'export':
      found.push(...vrfMapReferences(line));
      break;
    case 'service-policy':
      found.push(...servicePolicyReferences(line));
      break;
    case 'class':
      found.push(...policyClassReferences(line, scope));
      break;
    default:
      break;
  }
  if (kw(line, 0) !== 'import' && kw(line, 0) !== 'export') found.push(...routeMapWords(line, scope));
  return found;
};

// ---------------------------------------------------------------------------
// Walk
// ---------------------------------------------------------------------------

const NOT_MENTIONS = new Set(['description', 'remark']);

/** Commands whose words are free text, never references. */
const FREE_TEXT = new Set(['description', 'remark', 'alias', 'banner']);

/**
 * True for a line of free text or of a quoted command: descriptions, ACL
 * remarks (also `10 remark ...`, `sequence 10 remark ...`), aliases,
 * banners, SNMP location and contact, EEM applet `action` and kron `cli`
 * lines. A name in them is not a reference.
 */
const isFreeText = (line: Line, scope: Scope): boolean => {
  const command = /^\d+$/.test(kw(line, 0)) ? kw(line, 1) : kw(line, 0) === 'sequence' ? kw(line, 2) : kw(line, 0);
  if (FREE_TEXT.has(command)) return true;
  if (command === 'snmp-server') return kw(line, 1) === 'location' || kw(line, 1) === 'contact';
  const parent = parentOf(scope);
  return (
    (command === 'action' && parent.startsWith('event manager applet')) ||
    (command === 'cli' && parent.startsWith('kron policy-list'))
  );
};

/**
 * Builds the Cisco IOS / IOS XE symbol table of a parsed configuration.
 * The engine calls this through `context.getSymbols()`; call it directly to
 * use the table outside a rule run.
 */
export const buildCiscoIosSymbolTable = (ast: readonly ConfigNode[]): SymbolTable => {
  const definitions: SymbolDefinition[] = [];
  const references: SymbolReference[] = [];
  const mentions = new Set<string>();

  const visit = (node: ConfigNode, ancestors: string[], inEntries: boolean): void => {
    if (node.type === 'virtual_root') {
      for (const child of node.children) visit(child, ancestors, inEntries);
      return;
    }
    if (node.type === 'comment') return;

    const tokens = node.params.length > 0 ? node.params : node.id.trim().split(/\s+/);
    const line: Line = { t: tokens, lc: tokens.map((w) => w.toLowerCase()) };
    const scope: Scope = { ancestors };
    const first = kw(line, 0);
    let childrenAreEntries = inEntries;

    if (first !== 'no' && first !== '' && !first.startsWith('!')) {
      const def = definitionOf(line, scope);
      if (def) {
        definitions.push({ kind: def.kind, name: def.name, node, loc: { ...node.loc } });
        childrenAreEntries = ENTRY_KINDS.has(def.kind);
      } else {
        // ACL and prefix-list entries and free text refer to nothing.
        const lineRefs = inEntries || isFreeText(line, scope) ? [] : referencesOf(line, scope);
        for (const found of lineRefs) {
          references.push({
            kind: found.kinds[0] ?? 'acl',
            kinds: Object.freeze([...found.kinds]),
            name: found.name,
            node,
            loc: { ...node.loc },
            usage: found.usage,
          });
        }
        if (!inEntries && !NOT_MENTIONS.has(first)) {
          for (const word of tokens) mentions.add(word);
        }
      }
    }

    if (node.children.length === 0) return;
    const nested = [...ancestors, node.id.trim().toLowerCase()];
    for (const child of node.children) {
      // Only indented lines are entries of an ACL or prefix-list; the parser
      // can nest an unindented line that follows an empty ACL under it.
      visit(child, nested, childrenAreEntries && child.indent > node.indent);
    }
  };

  for (const node of ast) visit(node, [], false);
  return createSymbolTable('cisco-ios', { definitions, references, mentions });
};
