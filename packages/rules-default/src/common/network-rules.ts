// packages/rules-default/src/common/network-rules.ts
// Vendor-agnostic network configuration rules

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context } from '@sentriflow/core';
import {
  parseIp,
  parseCidr,
  isMulticastAddress,
  isBroadcastAddress,
  isShutdown,
  isInterfaceDefinition,
  startsWithIgnoreCase,
  includesIgnoreCase,
} from '@sentriflow/core';

/** A subnet mask must be contiguous 1-bits followed by 0-bits. */
const isContiguousMask = (mask: number | null): boolean =>
  mask !== null && (((~mask >>> 0) + 1) & (~mask >>> 0)) === 0;

/** The address of one statement, as NET-IP-001 judges it. */
interface AddressForm {
  /** The address token: `A.B.C.D`, or `A.B.C.D/N` and `A.B.C.D/M.M.M.M` for the slash forms. */
  ipStr: string;
  /** The dotted mask token after the address (`ip address A M`). */
  maskStr?: string;
  /** A mask written as a length: VRP `ip address A 24`, SR OS MD-CLI `prefix-length 24`. */
  prefixLength?: number;
}

const DOTTED_QUAD = /^\d+(?:\.\d+){3}$/;

/** Interface names whose own addresses may be in 127.0.0.0/8: Junos `lo0`, Linux `lo`, `Loopback0`. */
const LOOPBACK_NAME = /^(?:lo\d*|loopback\d*(?:[/.]\d+)*)$/i;

/** Whether `node` is inside a loopback interface. */
const onLoopbackInterface = (context: Context | undefined, node: ConfigNode): boolean => {
  for (let at = parsedParentOf(context, node); at; at = parsedParentOf(context, at)) {
    if (at.params.some((word) => LOOPBACK_NAME.test(word))) return true;
  }
  return false;
};

/**
 * The address of an `address ...` statement that gives an interface its IPv4
 * address, or undefined for any other `address` (policy and NAT address
 * books, RADIUS servers, address groups, IPv6, `dhcp`).
 *
 * - `address A.B.C.D/N` under a Junos `family inet`, anywhere under a
 *   top-level `interfaces` (Junos and VyOS, brace and set forms), or directly
 *   under an SR OS `interface "name"` of a routing instance (classic) or a
 *   Cumulus Linux `iface name`;
 * - SR OS MD-CLI: `address A.B.C.D` with `prefix-length N` next to it in
 *   `ipv4 > primary`.
 */
const interfaceAddress = (node: ConfigNode, context: Context | undefined): AddressForm | undefined => {
  const ipStr = node.params[1];
  if (!ipStr || !/^\d/.test(ipStr) || ipStr.includes(':')) return undefined;
  const parent = parsedParentOf(context, node);
  if (!ipStr.includes('/')) {
    if (node.params.length !== 2 || parent?.params.length !== 1 || parent.params[0] !== 'primary') return undefined;
    if (parsedParentOf(context, parent)?.params[0] !== 'ipv4') return undefined;
    const length = parent.children.find((c) => c.params[0] === 'prefix-length' && c.params.length === 2)?.params[1];
    return length !== undefined && /^\d+$/.test(length) ? { ipStr, prefixLength: Number(length) } : undefined;
  }
  const parentWord = parent?.params[0]?.toLowerCase();
  // `interface` names an interface to configure only in SR OS (under a routing
  // instance); elsewhere it is a reference (Junos `security nat proxy-arp
  // interface ge-0/0/2.0 address 192.0.2.0/24` is a prefix, not an address).
  let inScope = (parentWord === 'interface' && parent && interfaceScope(context, parent) === 'nokia') || parentWord === 'iface';
  if (!inScope && parentWord === 'family' && parent?.params[1]?.toLowerCase() === 'inet') inScope = true;
  if (!inScope) {
    let top = parent;
    for (let up = top && parsedParentOf(context, top); up; up = parsedParentOf(context, up)) top = up;
    inScope = top?.params[0]?.toLowerCase() === 'interfaces';
  }
  return inScope ? { ipStr } : undefined;
};

/** `ip address ...`: the address token and what follows it, per vendor form. */
const ipAddressLine = (node: ConfigNode): AddressForm | undefined => {
  // Standard Cisco format: "ip address <IP> <MASK>". Arista EOS VARP adds a
  // keyword: "ip address virtual <IP>/<N> [secondary]", and EOS VRF source
  // NAT names the address after one: "ip address virtual source-nat
  // [vrf <name>] address <IP>".
  let at = 2;
  if (node.params[2]?.toLowerCase() === 'virtual') {
    at = 3;
    if (node.params[3]?.toLowerCase() === 'source-nat') {
      at = node.params[4]?.toLowerCase() === 'vrf' ? 6 : 4;
      at = node.params[at]?.toLowerCase() === 'address' ? at + 1 : node.params.length;
    }
  } else if (/^\d+$/.test(node.params[2] ?? '') && node.params[3] !== undefined) {
    // Extreme VOSS loopback: "ip address <index> <IP>/<MASK>".
    at = 3;
  }
  const ipStr = node.params[at];
  if (ipStr === undefined) return undefined;
  const maskStr = node.params[at + 1];
  // Huawei VRP writes the mask as a length: "ip address 192.0.2.1 24" ("sub" is secondary).
  if (maskStr !== undefined && /^\d{1,3}$/.test(maskStr) && DOTTED_QUAD.test(ipStr)) {
    return { ipStr, prefixLength: Number(maskStr) };
  }
  return { ipStr, maskStr };
};

/**
 * NET-IP-001: Ensure IP addresses are not Multicast, Global Broadcast, Class E,
 * loopback, or the Subnet Broadcast/Network ID addresses.
 *
 * Reads the IPv4 address of an interface in these forms:
 * - `ip address A.B.C.D M.M.M.M` (Cisco IOS and NX-OS, Arista EOS, AOS-CX,
 *   AOS-Switch, Aruba WLC), `ip address A.B.C.D/N`, VOSS
 *   `ip address [index] A.B.C.D/M.M.M.M`, EOS `ip address virtual ...`;
 * - Huawei VRP `ip address A.B.C.D N` (mask length);
 * - `address A.B.C.D/N` in Junos (`family inet`, brace and set forms), VyOS
 *   (under `interfaces`), SR OS classic and Cumulus Linux, and SR OS MD-CLI
 *   `primary` `address` with `prefix-length`.
 * FortiOS, PAN-OS, RouterOS and EXOS write addresses in other forms, which it
 * does not read, so it is not registered for them. The Aruba platforms are
 * listed: a directory scan with automatic vendor detection runs every rule that
 * applies to the detected vendor, so it judges AOS-CX, AOS-Switch and Aruba WLC
 * files (their single-file rule sets do not include common rules).
 */
export const NoMulticastBroadcastIp: IRule = {
  id: 'NET-IP-001',
  vendor: [
    'cisco-ios',
    'cisco-nxos',
    'juniper-junos',
    'arista-eos',
    'vyos',
    'aruba-aoscx',
    'aruba-aosswitch',
    'aruba-wlc',
    'extreme-voss',
    'huawei-vrp',
    'nokia-sros',
    'cumulus-linux',
  ],
  category: 'IP-Addressing',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'Ensure IP addresses are not Multicast, Broadcast, Class E, loopback or Network ID addresses.',
    remediation:
      'Configure a valid unicast IP address. Do not use Multicast, Broadcast, Class E, loopback or Network ID addresses.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const first = node.params[0]?.toLowerCase();
    if (first === 'ip' && node.params[1]?.toLowerCase() === 'address') {
      const form = ipAddressLine(node);
      if (!form) {
        return {
          passed: true,
          message: 'Incomplete ip address command.',
          ruleId: 'NET-IP-001',
          nodeId: node.id,
          level: 'info',
          loc: node.loc,
        };
      }
      return judgeAddress(node, context, form);
    }
    if (first === 'address') {
      const form = interfaceAddress(node, context);
      return form ? judgeAddress(node, context, form) : [];
    }
    return [];
  },
};

/** The checks on one address, shared by every form. */
const judgeAddress = (node: ConfigNode, context: Context, form: AddressForm): RuleResult => {
  const { ipStr, maskStr } = form;
  // Skip validation for dynamic IP assignment commands
  // These don't have actual IP addresses to validate
  const ipStrLower = ipStr.toLowerCase();
  const dynamicKeywords = ['dhcp', 'negotiated', 'ppp-negotiated', 'pool', 'auto'];
  if (dynamicKeywords.some((kw) => ipStrLower === kw || ipStrLower.startsWith(kw))) {
    return {
      passed: true,
      message: `Dynamic IP assignment (${ipStr}) - validation skipped.`,
      ruleId: 'NET-IP-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  }

  // Other keyword forms ("unnumbered <interface>", Huawei "ppp-negotiate")
  // carry no address. An address always starts with a digit.
  if (/^[a-z]/i.test(ipStr)) {
    return {
      passed: true,
      message: `"ip address ${ipStr}" carries no address - validation skipped.`,
      ruleId: 'NET-IP-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  }

  // Address forms: "A.B.C.D" + dotted mask (IOS), "A.B.C.D/N" (CIDR: EOS,
  // NX-OS, JunOS-style), "A.B.C.D/M.M.M.M" (VOSS), or "A.B.C.D" + a mask
  // length (VRP, SR OS MD-CLI). For CIDR the prefix supplies the mask.
  let ipNum: number | null;
  let maskNum: number | null = null;
  let maskLabel = maskStr ?? '';
  let maskInvalid = false;
  const slashMask = ipStr.match(/^(\d+(?:\.\d+){3})\/(\d+(?:\.\d+){3})$/);

  if (slashMask?.[1] && slashMask[2]) {
    ipNum = parseIp(slashMask[1]);
    maskNum = parseIp(slashMask[2]);
    maskLabel = slashMask[2];
    maskInvalid = !isContiguousMask(maskNum);
  } else if (ipStr.includes('/')) {
    const cidr = parseCidr(ipStr);
    ipNum = cidr ? parseIp(ipStr.slice(0, ipStr.indexOf('/'))) : null;
    if (cidr) {
      maskNum = cidr.mask;
      maskLabel = `/${cidr.prefix}`;
    }
  } else {
    ipNum = parseIp(ipStr);
    if (form.prefixLength !== undefined) {
      const length = form.prefixLength;
      maskLabel = `/${length}`;
      if (length > 32) {
        maskInvalid = true;
        maskLabel = String(length);
      } else {
        maskNum = length === 0 ? 0 : (0xffffffff << (32 - length)) >>> 0;
      }
    } else if (maskStr && /^\d+(\.\d+){3}$/.test(maskStr)) {
      // Only a dotted-quad token is a mask; later tokens may be keywords (e.g. "secondary").
      maskNum = parseIp(maskStr);
      maskInvalid = !isContiguousMask(maskNum);
    }
  }

  if (ipNum === null) {
    return {
      passed: false,
      message: `Invalid IP address format: ${ipStr}`,
      ruleId: 'NET-IP-001',
      nodeId: node.id,
      level: 'error',
      loc: node.loc,
    };
  }

  // Check Multicast (224.0.0.0 - 239.255.255.255)
  if (isMulticastAddress(ipNum)) {
    return {
      passed: false,
      message: `Invalid assignment: ${ipStr} is a Multicast address.`,
      ruleId: 'NET-IP-001',
      nodeId: node.id,
      level: 'error',
      loc: node.loc,
    };
  }

  // Check Global Broadcast (255.255.255.255)
  if (isBroadcastAddress(ipNum)) {
    return {
      passed: false,
      message: `Invalid assignment: ${ipStr} is the Global Broadcast address.`,
      ruleId: 'NET-IP-001',
      nodeId: node.id,
      level: 'error',
      loc: node.loc,
    };
  }

  // Class E (240.0.0.0/4) is reserved for experimental use (RFC 1112, RFC 1812).
  if (ipNum >>> 28 === 0xf) {
    return {
      passed: false,
      message: `Invalid assignment: ${ipStr} is a Class E (reserved, 240.0.0.0/4) address.`,
      ruleId: 'NET-IP-001',
      nodeId: node.id,
      level: 'error',
      loc: node.loc,
    };
  }

  // 127.0.0.0/8 is the host's own loopback and must not be assigned to a network
  // interface (RFC 1122 3.2.1.3); a loopback interface itself keeps it (Junos lo0
  // carries 127.0.0.1/32 in real exports).
  if (ipNum >>> 24 === 127 && !onLoopbackInterface(context, node)) {
    return {
      passed: false,
      message: `Invalid assignment: ${ipStr} is in the loopback range 127.0.0.0/8.`,
      ruleId: 'NET-IP-001',
      nodeId: node.id,
      level: 'error',
      loc: node.loc,
    };
  }

  if (maskInvalid) {
    return {
      passed: false,
      message: `Invalid subnet mask: ${maskLabel}`,
      ruleId: 'NET-IP-001',
      nodeId: node.id,
      level: 'error',
      loc: node.loc,
    };
  }

  // Check Subnet Validity if a mask or prefix is provided
  if (maskNum !== null) {
    // /32 (host route/loopback) and /31 (RFC 3021 point-to-point) have no
    // network or broadcast address, so both addresses are valid hosts.
    if (maskNum >>> 0 >= 0xfffffffe) {
      return {
        passed: true,
        message: `IP address ${ipStr} with ${maskNum === 0xffffffff ? '/32' : '/31'} mask is valid (${
          maskNum === 0xffffffff ? 'host route/loopback' : 'RFC 3021 point-to-point'
        }).`,
        ruleId: 'NET-IP-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const networkAddr = (ipNum & maskNum) >>> 0;
    const broadcastAddr = (networkAddr | (~maskNum >>> 0)) >>> 0;

    if (ipNum === networkAddr) {
      return {
        passed: false,
        message: `Invalid assignment: ${ipStr} is the Network ID for subnet ${maskLabel}.`,
        ruleId: 'NET-IP-001',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    if (ipNum === broadcastAddr) {
      return {
        passed: false,
        message: `Invalid assignment: ${ipStr} is the Broadcast address for subnet ${maskLabel}.`,
        ruleId: 'NET-IP-001',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }
  }

  return {
    passed: true,
    message: `IP address ${ipStr} is valid.`,
    ruleId: 'NET-IP-001',
    nodeId: node.id,
    level: 'info',
    loc: node.loc,
  };
};

const parentMaps = new WeakMap<ConfigNode[], Map<ConfigNode, ConfigNode>>();

/** A node's parent in the parsed configuration (undefined at the top level or without an AST). */
const parsedParentOf = (context: Context | undefined, node: ConfigNode): ConfigNode | undefined => {
  const ast = context?.getAst?.();
  if (!ast) return undefined;
  let parents = parentMaps.get(ast);
  if (!parents) {
    const map = new Map<ConfigNode, ConfigNode>();
    const walk = (n: ConfigNode): void => {
      for (const child of n.children) {
        if (n.type !== 'virtual_root') map.set(child, n);
        walk(child);
      }
    };
    ast.forEach(walk);
    parentMaps.set(ast, map);
    parents = map;
  }
  return parents.get(node);
};

/**
 * Where an `interface` node sits. Cisco-like vendors define interfaces at the
 * top level ('definition'). Nokia SR OS defines them under a routing instance
 * (`router ["Base"]`, `vprn`, `ies`): 'nokia', left to NOKIA-IF-001, which
 * knows that the `system` interface and disabled interfaces need no
 * description. Everywhere else (OSPF areas, PIM, LDP, LLDP, VRRP groups, IOS
 * XR `router isis`, JunOS and VyOS protocol and service blocks) `interface`
 * names an interface defined elsewhere ('reference'); JunOS and VyOS define
 * theirs under `interfaces`.
 */
const interfaceScope = (
  context: Context | undefined,
  node: ConfigNode
): 'definition' | 'nokia' | 'reference' => {
  const parent = parsedParentOf(context, node);
  if (!parent) return 'definition';
  const [word = '', instance, ...rest] = parent.id.trim().toLowerCase().split(/\s+/);
  if (word === 'vprn' || word === 'ies') return 'nokia';
  // Nokia `router`, `router Base`, `router "Base"`; not IOS XR `router isis 1`, `router hsrp`.
  const nokiaRouter =
    word === 'router' &&
    rest.length === 0 &&
    (instance === undefined || instance.startsWith('"') || instance === 'base' || instance === 'management');
  return nokiaRouter ? 'nokia' : 'reference';
};

/**
 * NET-DOC-001: Ensure interfaces have a description configured.
 * Judges interface definitions only, not references inside protocol or
 * service blocks. Nokia SR OS router and service interfaces are judged by
 * NOKIA-IF-001 instead, so an interface is reported once.
 */
export const InterfaceDescriptionRequired: IRule = {
  id: 'NET-DOC-001',
  selector: 'interface',
  vendor: 'common',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'Ensure interfaces have descriptive labels for operational clarity.',
    remediation:
      'Add a description to the interface using the "description" command.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const interfaceName = node.id;

    // Skip nodes that aren't actual interface definitions
    const scope = interfaceScope(context, node);
    if (scope === 'nokia') {
      return {
        passed: true,
        message: 'Nokia SR OS interface, judged by NOKIA-IF-001.',
        ruleId: 'NET-DOC-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }
    if (!isInterfaceDefinition(node) || scope === 'reference') {
      return {
        passed: true,
        message: 'Not an interface definition.',
        ruleId: 'NET-DOC-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Skip administratively shutdown interfaces - we don't care about descriptions on disabled interfaces
    if (isShutdown(node)) {
      return {
        passed: true,
        message: 'Shutdown interface - description not required.',
        ruleId: 'NET-DOC-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Skip Null and Loopback interfaces - descriptions often optional
    if (includesIgnoreCase(interfaceName, 'null') || includesIgnoreCase(interfaceName, 'loopback')) {
      return {
        passed: true,
        message: 'Loopback/Null interface - description optional.',
        ruleId: 'NET-DOC-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Skip Juniper lo0 (loopback)
    if (includesIgnoreCase(interfaceName, 'lo0')) {
      return {
        passed: true,
        message: 'Loopback interface - description optional.',
        ruleId: 'NET-DOC-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const hasDescription = node.children.some((child) =>
      startsWithIgnoreCase(child.id, 'description')
    );

    if (!hasDescription) {
      return {
        passed: false,
        message: `Interface "${node.params.slice(1).join(' ')}" is missing a description.`,
        ruleId: 'NET-DOC-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Interface has a description.',
      ruleId: 'NET-DOC-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// NOTE: NET-SEC-001 moved to cisco/ios-rules.ts (CiscoNoPlaintextPasswords)

/** All common network rules */
export const allCommonRules: IRule[] = [
  NoMulticastBroadcastIp,
  InterfaceDescriptionRequired,
];
