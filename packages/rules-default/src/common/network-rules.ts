// packages/rules-default/src/common/network-rules.ts
// Vendor-agnostic network configuration rules

import type { IRule, ConfigNode, RuleResult, Context } from '@sentriflow/core';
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

/**
 * NET-IP-001: Ensure IP addresses are not Multicast, Global Broadcast,
 * or the Subnet Broadcast/Network ID addresses.
 *
 * Works with both Cisco "ip address X.X.X.X Y.Y.Y.Y" format
 * and Juniper "address X.X.X.X/Y" format.
 */
export const NoMulticastBroadcastIp: IRule = {
  id: 'NET-IP-001',
  selector: 'ip address',
  vendor: 'common',
  category: 'IP-Addressing',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'Ensure IP addresses are not Multicast, Broadcast, or Network ID addresses.',
    remediation:
      'Configure a valid unicast IP address. Do not use Multicast, Broadcast, or Network ID addresses.',
  },
  check: (node: ConfigNode): RuleResult => {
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
    const maskStr = node.params[at + 1];

    if (!ipStr) {
      return {
        passed: true,
        message: 'Incomplete ip address command.',
        ruleId: 'NET-IP-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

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
    // NX-OS, JunOS-style), or "A.B.C.D/M.M.M.M" (VOSS). For CIDR the prefix
    // supplies the mask.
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
      // Only a dotted-quad token is a mask; later tokens may be keywords (e.g. "secondary").
      if (maskStr && /^\d+(\.\d+){3}$/.test(maskStr)) {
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
  },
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
