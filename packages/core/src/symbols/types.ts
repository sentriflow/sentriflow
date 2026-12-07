// packages/core/src/symbols/types.ts
//
// Symbol table: the named objects a configuration defines (ACLs, prefix-lists,
// route-maps, ...) and the places that refer to them by name.
//
// EXPERIMENTAL. Only Cisco IOS / IOS XE has a resolver so far; the shape of
// these types may still change in a minor release.

import type { ConfigNode } from '../types/ConfigNode';

/**
 * Vendors with a symbol resolver. Rules ask for one explicitly with
 * `context.getSymbols(vendor)`; more vendors widen this union.
 */
export type SymbolTableVendor = 'cisco-ios';

/**
 * Kind of a named object.
 *
 * - `acl`: IPv4 access list, numbered (`access-list 10 ...`,
 *   `access-list 101 ...`) or named (`ip access-list standard|extended NAME`).
 *   A numbered ACL may also be edited as `ip access-list standard 10`; both
 *   forms define the same ACL `10`.
 * - `ipv6-acl`: `ipv6 access-list NAME`.
 * - `mac-acl`: `mac access-list extended NAME`.
 * - `prefix-list` / `ipv6-prefix-list`: `ip prefix-list NAME ...` /
 *   `ipv6 prefix-list NAME ...`.
 * - `route-map`: `route-map NAME [permit|deny] [seq]`.
 * - `community-list`, `extcommunity-list`: `ip community-list ...`,
 *   `ip extcommunity-list ...` (standard, expanded or numbered).
 * - `as-path-list`: `ip as-path access-list N ...`.
 * - `class-map`, `policy-map`: MQC class and policy maps of any `type`.
 */
export type SymbolKind =
  | 'acl'
  | 'ipv6-acl'
  | 'mac-acl'
  | 'prefix-list'
  | 'ipv6-prefix-list'
  | 'route-map'
  | 'community-list'
  | 'extcommunity-list'
  | 'as-path-list'
  | 'class-map'
  | 'policy-map';

/**
 * What a reference uses the object for. Rules use it to judge how much a
 * broken reference matters.
 *
 * - `interface-filter`: `ip access-group` / `ipv6 traffic-filter` / `mac access-group` on an interface
 * - `line-filter`: `access-class` / `ipv6 access-class` on a `line`
 * - `management-filter`: SNMP community/group/user, NTP and HTTP server ACLs
 * - `route-map-match`: `match ...` inside a route-map
 * - `class-map-match`: `match ...` inside a class-map
 * - `crypto-match`: `match address` inside a crypto map or dynamic map, or a GETVPN `sa ipsec`
 * - `policy-map-class`: `class NAME` inside a policy-map
 * - `service-policy`: `service-policy [input|output] NAME`
 * - `bgp-neighbor`: `neighbor X route-map|prefix-list|distribute-list|filter-list ...`
 *   and the same commands inside a BGP peer-policy template
 * - `redistribute`: `redistribute ... route-map`, `default-information originate route-map`
 * - `distribute-list`: `distribute-list ...` under a routing process, OSPF `area filter-list`
 * - `policy-routing`: `ip policy route-map`, `ip local policy route-map`
 * - `nat`: `ip nat ... list|route-map`
 * - `vrf-import-export`: `import map` / `export map` in a VRF
 * - `other`: any other recognised reference (e.g. `table-map`, `bgp dampening route-map`)
 */
export type SymbolUsage =
  | 'interface-filter'
  | 'line-filter'
  | 'management-filter'
  | 'route-map-match'
  | 'class-map-match'
  | 'crypto-match'
  | 'policy-map-class'
  | 'service-policy'
  | 'bgp-neighbor'
  | 'redistribute'
  | 'distribute-list'
  | 'policy-routing'
  | 'nat'
  | 'vrf-import-export'
  | 'other';

/** Source location of an entry (the node's own lines). */
export interface SymbolLocation {
  readonly startLine: number;
  readonly endLine: number;
}

/**
 * One defining statement of a named object. An object defined over several
 * statements (a numbered ACL's `access-list 10 ...` lines, a prefix-list's
 * `seq` lines, a route-map's sequences) has one definition per statement.
 */
export interface SymbolDefinition {
  readonly kind: SymbolKind;
  /** The object's name, exactly as written (IOS names are case-sensitive). */
  readonly name: string;
  /** The defining node (an ACL/prefix-list line, a route-map or ACL header). */
  readonly node: ConfigNode;
  readonly loc: SymbolLocation;
}

/** One place that refers to a named object. */
export interface SymbolReference {
  /** The most likely kind of the referenced object. */
  readonly kind: SymbolKind;
  /**
   * Every kind the reference can resolve to, `kind` first. Usually just
   * `[kind]`; a class-map `match access-group name X` accepts an IPv4, IPv6
   * or MAC ACL, a BGP `neighbor ... prefix-list X` an IPv4 or IPv6 prefix-list.
   */
  readonly kinds: readonly SymbolKind[];
  /** The referenced name, exactly as written. */
  readonly name: string;
  /** The referring node (e.g. `ip access-group WEB in`). */
  readonly node: ConfigNode;
  readonly loc: SymbolLocation;
  readonly usage: SymbolUsage;
}

/**
 * Definitions and references of named objects in one configuration.
 *
 * Built lazily by the engine (`context.getSymbols()`), once per document.
 * Names are compared exactly: on Cisco IOS `mgmt` and `MGMT` are different ACLs.
 */
export interface SymbolTable {
  readonly vendor: SymbolTableVendor;
  /** Every definition, in document order. */
  readonly definitions: readonly SymbolDefinition[];
  /** Every recognised reference, in document order. */
  readonly references: readonly SymbolReference[];
  /**
   * Definitions of `kind` (only those named `name` when given), in document
   * order. The list is the table's own index, frozen: lookups do not copy.
   */
  definitionsOf(kind: SymbolKind, name?: string): readonly SymbolDefinition[];
  /**
   * References that can resolve to `kind` (only to `name` when given), in
   * document order. The list is the table's own index, frozen: lookups do not copy.
   */
  referencesTo(kind: SymbolKind, name?: string): readonly SymbolReference[];
  /** True when an object of `kind` named `name` is defined. */
  isDefined(kind: SymbolKind, name: string): boolean;
  /**
   * References that resolve to no definition of any kind they accept,
   * optionally only those whose primary `kind` is in `kinds`.
   */
  undefinedReferences(kinds?: readonly SymbolKind[]): SymbolReference[];
  /**
   * Objects that nothing uses: one entry per object (its first definition),
   * optionally only of `kinds`. Conservative: an object counts as used when a
   * recognised reference resolves to it, and also when its name appears as a
   * word on any configuration line other than its own definitions, comments,
   * `description` and `remark` lines, because a reference the resolver does
   * not recognise must not make an object look unused.
   */
  unusedDefinitions(kinds?: readonly SymbolKind[]): SymbolDefinition[];
}
