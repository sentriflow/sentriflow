// packages/rules-default/src/aruba/aoscx-rules.ts
// Aruba AOS-CX specific rules for CX series switches

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context } from '@sentriflow/core';
import { parseInteger, isDefaultVlan } from '@sentriflow/core';
import {
  hasChildCommand,
  getChildCommand,
  getInterfaceName,
  isAosCxPhysicalPort,
  isAosCxTrunk,
  isAosCxAccess,
  getAosCxVlanAccess,
  getAosCxTrunkAllowed,
  hasAosCxBpduGuard,
  isAosCxEdgePort,
  isAosCxLag,
  isAosCxVlanInterface,
  hasDescription,
  isShutdown,
  hasAosCxPortSecurity,
  hasAosCxDot1x,
  hasAosCxMacAuth,
  hasAosCxRootGuard,
  hasAosCxLoopProtect,
  hasAosCxStormControl,
} from '@sentriflow/core/helpers/aruba';
import {
  configWide,
  failAbsent,
  failAt,
  generalTags,
  indexOf,
  isAosCxRemoteLogin,
  passAt,
  textOf,
  wordsOf,
} from './ported-shared';

// =============================================================================
// Interface Rules
// =============================================================================

/**
 * AOSCX-IF-001: Physical interfaces should have descriptions.
 */
export const AosCxInterfaceDescription: IRule = {
  id: 'AOSCX-IF-001',
  selector: 'interface',
  vendor: 'aruba-aoscx',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add a description to physical interfaces for documentation.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifName = getInterfaceName(node);
    if (!ifName) {
      return { passed: true, message: 'Not an interface.', ruleId: 'AOSCX-IF-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // Only check physical ports and LAGs
    if (!isAosCxPhysicalPort(ifName) && !isAosCxLag(ifName)) {
      return { passed: true, message: 'Not a physical interface.', ruleId: 'AOSCX-IF-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // Skip shutdown interfaces
    if (isShutdown(node)) {
      return { passed: true, message: 'Interface is shutdown.', ruleId: 'AOSCX-IF-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    if (!hasDescription(node)) {
      return {
        passed: false,
        message: `Interface ${ifName} missing description.`,
        ruleId: 'AOSCX-IF-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Interface has description.',
      ruleId: 'AOSCX-IF-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// =============================================================================
// Layer 2 Rules
// =============================================================================

/**
 * AOSCX-L2-001: Trunk ports must have allowed VLANs explicitly configured.
 */
export const AosCxTrunkAllowedVlans: IRule = {
  id: 'AOSCX-L2-001',
  selector: 'interface',
  vendor: 'aruba-aoscx',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "vlan trunk allowed <vlans>" on trunk interfaces.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifName = getInterfaceName(node);
    if (!ifName) {
      return { passed: true, message: 'Not an interface.', ruleId: 'AOSCX-L2-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // Only check physical ports and LAGs
    if (!isAosCxPhysicalPort(ifName) && !isAosCxLag(ifName)) {
      return { passed: true, message: 'Not a switchport interface.', ruleId: 'AOSCX-L2-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // Check if it's a trunk
    if (!isAosCxTrunk(node)) {
      return { passed: true, message: 'Not a trunk port.', ruleId: 'AOSCX-L2-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // `vlan trunk allowed all` is an explicit choice, not an empty list
    if (node.children.some((child) => /^vlan\s+trunk\s+allowed\s+all$/i.test(child.id.trim()))) {
      return { passed: true, message: `Trunk interface ${ifName} allows all VLANs.`, ruleId: 'AOSCX-L2-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const allowedVlans = getAosCxTrunkAllowed(node);
    if (allowedVlans.length === 0) {
      return {
        passed: false,
        message: `Trunk interface ${ifName} has no allowed VLANs configured.`,
        ruleId: 'AOSCX-L2-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Trunk interface has ${allowedVlans.length} VLANs allowed.`,
      ruleId: 'AOSCX-L2-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * AOSCX-L2-002: Access ports must have a VLAN assigned (not default VLAN 1).
 *
 * Physical ports and LAG interfaces ("interface lag N", including
 * "multi-chassis") are judged; a LAG member port ("lag N" under the port) takes
 * its VLAN from the LAG interface and passes. Only layer 2 ports are judged. A port with "routing" or an IP address is
 * routed and passes. Whether a port is routed by default depends on the
 * platform (layer 3 on 83xx, 9300 and 10000; layer 2 on 6300 and 6400), so a
 * port with no "routing", "no routing" or "vlan access" line gets an info
 * hint, marked absent, instead of a warning (docs/vendor-defaults.md).
 */
export const AosCxAccessVlanAssigned: IRule = {
  id: 'AOSCX-L2-002',
  selector: 'interface',
  vendor: 'aruba-aoscx',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "vlan access <vlan-id>" with a non-default VLAN.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const ifName = getInterfaceName(node);
    if (!ifName) {
      return { passed: true, message: 'Not an interface.', ruleId: 'AOSCX-L2-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // Only check physical ports and LAG interfaces
    const physical = isAosCxPhysicalPort(ifName);
    // Strip a trailing "multi-chassis" without a backtracking regex: `\s+...$`
    // is quadratic on a long run of spaces (lines may be 16 KB)
    const trimmedName = ifName.trimEnd();
    const lagName = /\smulti-chassis$/i.test(trimmedName.slice(-14))
      ? trimmedName.slice(0, -13).trimEnd()
      : trimmedName;
    if (!physical && !isAosCxLag(lagName)) {
      return { passed: true, message: 'Not a physical switchport or LAG.', ruleId: 'AOSCX-L2-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // A LAG member port takes its VLAN from the "interface lag"
    const lagMember = physical ? node.children.map(textOf).find((l) => /^lag\s+\d+$/i.test(l)) : undefined;
    if (lagMember) {
      return { passed: true, message: `${ifName} is a member of ${lagMember}; its VLAN is set on the LAG interface.`, ruleId: 'AOSCX-L2-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // Skip trunk ports
    if (isAosCxTrunk(node)) {
      return { passed: true, message: 'Port is a trunk.', ruleId: 'AOSCX-L2-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // Skip shutdown interfaces
    if (isShutdown(node)) {
      return { passed: true, message: 'Interface is shutdown.', ruleId: 'AOSCX-L2-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const lines = node.children.map(textOf);
    const layer2 = lines.includes('no routing');
    if (!layer2 && lines.some((l) => l === 'routing' || /^(ip|ipv6) address\b/.test(l))) {
      return { passed: true, message: `${ifName} is a routed port.`, ruleId: 'AOSCX-L2-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const vlanId = getAosCxVlanAccess(node);
    if (vlanId === null && !layer2) {
      return failAbsent(
        'AOSCX-L2-002',
        node,
        `Port ${ifName} has no "routing", "no routing" or "vlan access" line; its mode is the platform default (layer 2 on 6300/6400, routed on 83xx/9300/10000). Set "no routing" with "vlan access <vlan-id>", or "routing".`,
        'info', context
      );
    }
    if (vlanId === null) {
      return {
        passed: false,
        message: `Access port ${ifName} has no VLAN assigned.`,
        ruleId: 'AOSCX-L2-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    if (vlanId === 1) {
      return {
        passed: false,
        message: `Access port ${ifName} is on default VLAN 1. Consider using a dedicated VLAN.`,
        ruleId: 'AOSCX-L2-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Access port is assigned to VLAN ${vlanId}.`,
      ruleId: 'AOSCX-L2-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * AOSCX-L2-003: Native VLAN on trunks should not be VLAN 1.
 */
export const AosCxNativeVlanNotDefault: IRule = {
  id: 'AOSCX-L2-003',
  selector: 'interface',
  vendor: 'aruba-aoscx',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Set the intended native VLAN on both ends of the trunk using a VLAN other than 1.',
    security: {
      cwe: ['CWE-284'],
    },
    tags: [
      { type: 'general', label: 'vlan-hopping' },
      { type: 'general', label: 'layer2-security' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    const ifName = getInterfaceName(node);
    if (!ifName) {
      return { passed: true, message: 'Not an interface.', ruleId: 'AOSCX-L2-003', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // Multi-chassis LAGs also support trunk VLAN commands.
    if (!isAosCxPhysicalPort(ifName) && !isAosCxLag(ifName.replace(/\s+multi-chassis$/i, ''))) {
      return { passed: true, message: 'Not a switchport interface.', ruleId: 'AOSCX-L2-003', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const commands = node.children.map(textOf);
    const native = commands.map((command) => /^vlan trunk native (\d+)(?: tag)?$/.exec(command)).find(Boolean);
    const allowed = commands.some((command) => /^vlan trunk allowed (?:all|\d+(?:-\d+)?(?:,\s*\d+(?:-\d+)?)*)$/.test(command));
    if (commands.includes('routing') || (!native && !allowed)) {
      return { passed: true, message: 'Not a trunk port.', ruleId: 'AOSCX-L2-003', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const nativeVlan = Number(native?.[1] ?? 1);
    if (nativeVlan === 1) {
      return {
        passed: false,
        message: `Trunk interface ${ifName} uses default native VLAN 1.`,
        ruleId: 'AOSCX-L2-003',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Native VLAN is ${nativeVlan}.`,
      ruleId: 'AOSCX-L2-003',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// =============================================================================
// Spanning Tree Rules
// =============================================================================

/**
 * AOSCX-STP-001: Edge ports should have BPDU guard enabled.
 */
export const AosCxBpduGuardOnEdge: IRule = {
  id: 'AOSCX-STP-001',
  selector: 'interface',
  vendor: 'aruba-aoscx',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Enable "spanning-tree bpdu-guard" on edge ports to prevent rogue switches.',
    security: {
      cwe: ['CWE-284'],
    },
    tags: [
      { type: 'general', label: 'layer2-security' },
      { type: 'general', label: 'spanning-tree' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    const ifName = getInterfaceName(node);
    if (!ifName) {
      return { passed: true, message: 'Not an interface.', ruleId: 'AOSCX-STP-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // Only check physical ports
    if (!isAosCxPhysicalPort(ifName)) {
      return { passed: true, message: 'Not a physical switchport.', ruleId: 'AOSCX-STP-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // Check if it's an edge port
    if (!isAosCxEdgePort(node)) {
      return { passed: true, message: 'Not an edge port.', ruleId: 'AOSCX-STP-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // Edge port should have BPDU guard
    if (!hasAosCxBpduGuard(node)) {
      return {
        passed: false,
        message: `Edge port ${ifName} does not have BPDU guard enabled.`,
        ruleId: 'AOSCX-STP-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Edge port has BPDU guard enabled.',
      ruleId: 'AOSCX-STP-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * AOSCX-STP-002: Access ports should be edge ports.
 */
export const AosCxAccessPortEdge: IRule = {
  id: 'AOSCX-STP-002',
  selector: 'interface',
  vendor: 'aruba-aoscx',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "spanning-tree port-type admin-edge" on access ports for faster convergence.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifName = getInterfaceName(node);
    if (!ifName) {
      return { passed: true, message: 'Not an interface.', ruleId: 'AOSCX-STP-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // Only check physical ports
    if (!isAosCxPhysicalPort(ifName)) {
      return { passed: true, message: 'Not a physical switchport.', ruleId: 'AOSCX-STP-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // Check if it's an access port
    if (!isAosCxAccess(node)) {
      return { passed: true, message: 'Not an access port.', ruleId: 'AOSCX-STP-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // Skip shutdown interfaces
    if (isShutdown(node)) {
      return { passed: true, message: 'Interface is shutdown.', ruleId: 'AOSCX-STP-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    if (!isAosCxEdgePort(node)) {
      return {
        passed: false,
        message: `Access port ${ifName} should be configured as edge port.`,
        ruleId: 'AOSCX-STP-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Access port is configured as edge.',
      ruleId: 'AOSCX-STP-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// =============================================================================
// VLAN Rules
// =============================================================================

/**
 * AOSCX-VLAN-001: VLANs should have names.
 */
export const AosCxVlanName: IRule = {
  id: 'AOSCX-VLAN-001',
  selector: 'vlan',
  vendor: 'aruba-aoscx',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add a name to VLANs for documentation.',
  },
  check: (node: ConfigNode): RuleResult => {
    const match = node.id.match(/vlan\s+(\d+)/i);
    const vlanIdStr = match?.[1];
    if (!vlanIdStr) {
      return { passed: true, message: 'Not a VLAN definition.', ruleId: 'AOSCX-VLAN-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const vlanId = parseInteger(vlanIdStr);

    // Skip VLAN 1 (default)
    if (vlanId === null || isDefaultVlan(vlanId)) {
      return { passed: true, message: 'Default VLAN 1.', ruleId: 'AOSCX-VLAN-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    if (!hasChildCommand(node, 'name')) {
      return {
        passed: false,
        message: `VLAN ${vlanId} has no name configured.`,
        ruleId: 'AOSCX-VLAN-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'VLAN has a name.',
      ruleId: 'AOSCX-VLAN-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// =============================================================================
// Routing Rules
// =============================================================================

/**
 * AOSCX-ROUTE-001: OSPF must have router-id configured.
 */
export const AosCxOspfRouterId: IRule = {
  id: 'AOSCX-ROUTE-001',
  selector: 'router ospf',
  vendor: 'aruba-aoscx',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure an explicit router-id under the OSPF process.',
  },
  check: (node: ConfigNode): RuleResult => {
    if (!hasChildCommand(node, 'router-id')) {
      return {
        passed: false,
        message: 'OSPF process missing explicit router-id.',
        ruleId: 'AOSCX-ROUTE-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'OSPF has router-id configured.',
      ruleId: 'AOSCX-ROUTE-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * AOSCX-ROUTE-002: BGP must have router-id configured.
 */
export const AosCxBgpRouterId: IRule = {
  id: 'AOSCX-ROUTE-002',
  selector: 'router bgp',
  vendor: 'aruba-aoscx',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure an explicit router-id under the BGP process.',
  },
  check: (node: ConfigNode): RuleResult => {
    // AOS-CX writes "bgp router-id <id>" under router bgp.
    if (!hasChildCommand(node, 'router-id') && !hasChildCommand(node, 'bgp router-id')) {
      return {
        passed: false,
        message: 'BGP process missing explicit router-id.',
        ruleId: 'AOSCX-ROUTE-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'BGP has router-id configured.',
      ruleId: 'AOSCX-ROUTE-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// =============================================================================
// LAG Rules
// =============================================================================

/**
 * AOSCX-LAG-001: LAG interfaces should use LACP.
 */
export const AosCxLagLacp: IRule = {
  id: 'AOSCX-LAG-001',
  selector: 'interface lag',
  vendor: 'aruba-aoscx',
  category: 'Link-Aggregation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "lacp mode active" or "lacp mode passive" on LAG interfaces.',
  },
  check: (node: ConfigNode): RuleResult => {
    if (!hasChildCommand(node, 'lacp mode')) {
      return {
        passed: false,
        message: 'LAG interface not using LACP. Consider enabling LACP for dynamic aggregation.',
        ruleId: 'AOSCX-LAG-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'LAG is using LACP.',
      ruleId: 'AOSCX-LAG-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// =============================================================================
// Ported rules
// =============================================================================
//
// Absent settings are judged by their AOS-CX default (docs/vendor-defaults.md):
// `show running-config` lists only what was configured. Checks that judge a
// setting for the whole configuration report once, at its first statement.

const isActive = (node: ConfigNode): boolean => !isShutdown(node);

/** Active physical access port: N/N/N with `vlan access`, not shut down. */
const isActiveAccessPort = (node: ConfigNode): boolean => {
  const ifName = getInterfaceName(node);
  return ifName !== undefined && isAosCxPhysicalPort(ifName) && isAosCxAccess(node) && !isAosCxTrunk(node) && isActive(node);
};

/** VLAN ids used by active access ports (physical ports and LAGs). */
const accessVlansOf = (statements: ConfigNode[]): Map<number, ConfigNode> => {
  const vlans = new Map<number, ConfigNode>();
  for (const s of statements) {
    const ifName = getInterfaceName(s);
    if (!ifName || !(isAosCxPhysicalPort(ifName) || isAosCxLag(ifName)) || isAosCxTrunk(s) || !isActive(s)) continue;
    const vlan = getAosCxVlanAccess(s);
    if (vlan !== null && !vlans.has(vlan)) vlans.set(vlan, s);
  }
  return vlans;
};

/** The `vlan N` block of a VLAN id. */
const vlanBlockOf = (statements: ConfigNode[], vlan: number): ConfigNode | undefined =>
  statements.find((s) => textOf(s) === `vlan ${vlan}`);

/** A child statement equal to `text` or starting with it as whole words. */
const childStarting = (node: ConfigNode, text: string): ConfigNode | undefined =>
  node.children.find((c) => {
    const t = textOf(c);
    return t === text || t.startsWith(`${text} `);
  });

/**
 * ARU-HARD-001: USB auxiliary port should be disabled.
 *
 * The USB port is enabled on a factory-default switch; only `no usb` disables it.
 */
export const AosCxUsbDisabled: IRule = {
  id: 'ARU-HARD-001',
  vendor: 'aruba-aoscx',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable USB auxiliary port with "no usb" when not in use.',
    security: {
      cwe: ['CWE-1299'],
    },
    tags: generalTags('physical-security', 'hardening'),
  },
  scope: 'config',
  check: configWide('aoscx', (statements, anchor, context: Context) => {
    const disabled = statements.find((s) => textOf(s) === 'no usb');
    if (disabled) return passAt('ARU-HARD-001', disabled, 'USB auxiliary port is disabled.', context);
    const enabled = statements.find((s) => textOf(s) === 'usb');
    if (enabled) {
      return failAt('ARU-HARD-001', enabled, 'USB auxiliary port is enabled. Disable with "no usb" when not in use.', 'warning');
    }
    return failAbsent(
      'ARU-HARD-001',
      anchor,
      'USB auxiliary port is enabled (the default; no "no usb" in the configuration). Disable it when not in use.',
      'warning', context
    );
  }),
};

/** Character-class subcommands of `password complexity` set to 0 (no requirement). */
const COMPLEXITY_CLASS = /^(?:minimum-)?(?:lowercase|uppercase|numeric|special)\S* 0$/;

/**
 * ARU-HARD-002: Password complexity must be enabled.
 *
 * `password complexity` is a context; complexity is off until `enable` is set
 * in it. minimum-length defaults to 8 and each character class to 1.
 */
export const AosCxPasswordComplexity: IRule = {
  id: 'ARU-HARD-002',
  vendor: 'aruba-aoscx',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable password complexity with minimum-length 12, mixed case, numeric, and special characters.',
    security: {
      cwe: ['CWE-521'],
      cvssScore: 5.3,
    },
    tags: generalTags('authentication', 'password-policy'),
  },
  scope: 'config',
  check: configWide('aoscx', (statements, anchor, context: Context) => {
    const block = statements.find((s) => textOf(s) === 'password complexity');
    if (!block) {
      return failAbsent(
        'ARU-HARD-002',
        anchor,
        'Password complexity is not configured; it is disabled by default. Configure "password complexity" with "enable".',
        'error', context
      );
    }
    if (!block.children.some((c) => textOf(c) === 'enable')) {
      return failAt(
        'ARU-HARD-002',
        block,
        'Password complexity is not enabled: add "enable" in the password complexity context.',
        'error'
      );
    }

    const results: RuleResult[] = [];
    const lengthCmd = childStarting(block, 'minimum-length');
    const lengthValue = lengthCmd?.params[1];
    const minLength = lengthValue === undefined ? 8 : parseInteger(lengthValue);
    if (minLength === null || minLength < 12) {
      const shown = lengthValue === undefined ? '8 (the default)' : lengthValue;
      results.push(
        failAt(
          'ARU-HARD-002',
          lengthCmd ?? block,
          `Password minimum length is ${shown}. Recommended minimum is 12 characters.`,
          'warning'
        )
      );
    }
    for (const child of block.children) {
      if (COMPLEXITY_CLASS.test(textOf(child))) {
        results.push(
          failAt(
            'ARU-HARD-002',
            child,
            `"${child.id.trim()}" removes a character-class requirement. Require uppercase, lowercase, numeric, and special characters.`,
            'warning'
          )
        );
      }
    }
    return results.length > 0 ? results : passAt('ARU-HARD-002', block, 'Password complexity is properly configured.', context);
  }),
};

const GENERIC_HOSTNAME = /^(?:switch|aruba|cx\d*)$/i;

/**
 * ARU-HARD-003: Hostname should be configured.
 *
 * Without a `hostname` statement the switch uses the default name "switch".
 */
export const AosCxHostname: IRule = {
  id: 'ARU-HARD-003',
  vendor: 'aruba-aoscx',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure a descriptive hostname for identification.',
  },
  scope: 'config',
  check: configWide('aoscx', (statements, anchor, context: Context) => {
    const statement = statements.find((s) => wordsOf(s)[0] === 'hostname');
    const hostname = statement?.params[1];
    if (!statement || hostname === undefined) {
      return failAbsent('ARU-HARD-003', anchor, 'Hostname is not configured; the switch uses the default name "switch".', 'warning', context);
    }
    if (GENERIC_HOSTNAME.test(hostname)) {
      return failAt('ARU-HARD-003', statement, `Generic hostname "${hostname}" detected. Use a descriptive hostname.`, 'warning');
    }
    return passAt('ARU-HARD-003', statement, `Hostname "${hostname}" is configured.`, context);
  }),
};

/**
 * ARU-HARD-004: NTP must be configured with authentication.
 *
 * Each `ntp server` needs `key <id>`; the keys are used only with
 * `ntp authentication` enabled.
 */
export const AosCxNtpAuthentication: IRule = {
  id: 'ARU-HARD-004',
  selector: 'ntp server',
  vendor: 'aruba-aoscx',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure NTP with authentication using "ntp authentication" and "ntp authentication-key".',
    security: {
      cwe: ['CWE-319'],
    },
    tags: generalTags('time-sync', 'authentication'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const words = wordsOf(node);
    if (words[1] !== 'server' || words[2] === undefined) return [];
    if (!words.slice(3).includes('key')) {
      return failAt(
        'ARU-HARD-004',
        node,
        `NTP server ${node.params[2] ?? ''} configured without authentication key. Use "ntp server <ip> key <id>".`,
        'warning'
      );
    }
    const statements = indexOf(context)?.statements;
    if (statements && !statements.some((s) => textOf(s) === 'ntp authentication')) {
      return failAt(
        'ARU-HARD-004',
        node,
        'NTP server has a key, but "ntp authentication" is not in the configuration. Enable it so the key is checked.',
        'info'
      );
    }
    return passAt('ARU-HARD-004', node, 'NTP server uses an authentication key.', context);
  },
};

/**
 * ARU-HARD-006: Login banner must be configured.
 */
export const AosCxBanner: IRule = {
  id: 'ARU-HARD-006',
  vendor: 'aruba-aoscx',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure login banner with legal warning using "banner motd".',
    tags: generalTags('compliance', 'legal'),
  },
  scope: 'config',
  check: configWide('aoscx', (statements, anchor, context: Context) => {
    const banner = statements.find((s) => /^banner (motd|exec)\b/.test(textOf(s)));
    if (banner) return passAt('ARU-HARD-006', banner, 'Login banner is configured.', context);
    return failAbsent(
      'ARU-HARD-006',
      anchor,
      'No login banner is configured ("banner motd" or "banner exec"). Add a legal warning banner.',
      'info', context
    );
  }),
};

/**
 * ARU-MGMT-001: SSH should be restricted to management VRF.
 */
export const AosCxSshVrfMgmt: IRule = {
  id: 'ARU-MGMT-001',
  selector: 'ssh server vrf',
  vendor: 'aruba-aoscx',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Restrict SSH to management VRF: "ssh server vrf mgmt" instead of "ssh server vrf default".',
    security: {
      cwe: ['CWE-284'],
    },
    tags: generalTags('access-control', 'network-segmentation'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const vrf = wordsOf(node)[3];
    if (vrf === undefined) return [];
    if (vrf === 'default') {
      return failAt('ARU-MGMT-001', node, 'SSH is enabled on default VRF. Restrict to management VRF for security.', 'warning');
    }
    return passAt('ARU-MGMT-001', node, `SSH is enabled on VRF ${node.params[3] ?? vrf}.`, context);
  },
};

/**
 * ARU-MGMT-004: Limit login attempts when the switch uses local authentication.
 *
 * AOS-CX disables this feature by default and makes it unavailable with
 * remote AAA, including configurations with a local fallback.
 */
export const AosCxLoginLockout: IRule = {
  id: 'ARU-MGMT-004',
  vendor: 'aruba-aoscx',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'For local authentication, set "aaa authentication limit-login-attempts 3 lockout-time 300". With remote AAA, remove the local login limit.',
    security: {
      cwe: ['CWE-307'],
    },
    tags: generalTags('brute-force', 'authentication'),
  },
  scope: 'config',
  check: configWide('aoscx', (statements, anchor, context: Context) => {
    const statement = statements.find((s) => wordsOf(s).slice(0, 3).join(' ') === 'aaa authentication limit-login-attempts');
    if (statements.some(isAosCxRemoteLogin)) {
      return statement
        ? failAt('ARU-MGMT-004', statement, 'Local login attempt limiting is incompatible with remote AAA authentication.', 'warning')
        : [];
    }
    if (!statement) {
      return failAbsent(
        'ARU-MGMT-004',
        anchor,
        'Login attempts are not limited (aaa authentication limit-login-attempts is not set by default).',
        'warning', context
      );
    }
    const configuredAttempts = statement.params[3];
    const attempts = Number(configuredAttempts);
    if (!/^\d+$/.test(configuredAttempts ?? '') || attempts < 1 || attempts > 5) {
      return failAt(
        'ARU-MGMT-004',
        statement,
        `Max login attempts is ${configuredAttempts ?? 'unset'}. Set a limit from 1 to 5.`,
        'warning'
      );
    }
    return passAt('ARU-MGMT-004', statement, `Login attempt limit set to ${attempts}.`, context);
  }),
};

/**
 * ARU-MGMT-005: Session timeout must be configured.
 *
 * The CLI idle timeout is `timeout <minutes>` in the `cli-session` context
 * (the older `session-timeout <minutes>` before it); the default is 30.
 */
export const AosCxSessionTimeout: IRule = {
  id: 'ARU-MGMT-005',
  vendor: 'aruba-aoscx',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure an idle timeout of 10-15 minutes: "cli-session" > "timeout 15" (older releases: "session-timeout 15").',
    security: {
      cwe: ['CWE-613'],
    },
    tags: generalTags('session-management'),
  },
  scope: 'config',
  check: configWide('aoscx', (statements, anchor, context: Context) => {
    const cliSession = statements.find((s) => textOf(s) === 'cli-session');
    const timeoutCmd =
      (cliSession && childStarting(cliSession, 'timeout')) ?? statements.find((s) => wordsOf(s)[0] === 'session-timeout');
    if (!timeoutCmd) {
      return passAt('ARU-MGMT-005', anchor, 'CLI session idle timeout is the default of 30 minutes.', context);
    }
    const timeout = parseInteger(timeoutCmd.params[1] ?? '');
    if (timeout === 0) {
      return failAt('ARU-MGMT-005', timeoutCmd, 'Session timeout is disabled (0). Configure a reasonable timeout.', 'warning');
    }
    if (timeout !== null && timeout > 30) {
      return failAt(
        'ARU-MGMT-005',
        timeoutCmd,
        `Session timeout is ${timeout} minutes. Recommended is 10-15 minutes.`,
        'warning'
      );
    }
    return passAt('ARU-MGMT-005', timeoutCmd, 'Session timeout is configured.', context);
  }),
};

const isDhcpSnoopingOn = (text: string): boolean => text === 'dhcpv4-snooping' || text === 'dhcp-snooping';

/**
 * ARU-L2-001: DHCP snooping must be enabled on VLANs.
 *
 * Needs the global `dhcpv4-snooping` (10.14+: `dhcp-snooping`) and the same
 * command in each access VLAN; both are off by default. Judged only when the
 * switch has active access ports.
 */
export const AosCxDhcpSnooping: IRule = {
  id: 'ARU-L2-001',
  vendor: 'aruba-aoscx',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable DHCP snooping: "dhcpv4-snooping" (10.14+: "dhcp-snooping") globally and in each access VLAN.',
    security: {
      cwe: ['CWE-290'],
    },
    tags: generalTags('layer2-security', 'spoofing'),
  },
  scope: 'config',
  check: configWide('aoscx', (statements, anchor, context: Context) => {
    const vlans = accessVlansOf(statements);
    if (vlans.size === 0) return passAt('ARU-L2-001', anchor, 'No active access ports.', context);
    const global = statements.find((s) => isDhcpSnoopingOn(textOf(s)));
    if (!global) {
      return failAbsent(
        'ARU-L2-001',
        anchor,
        'DHCP snooping is not enabled ("dhcpv4-snooping" / "dhcp-snooping"; off by default) on a switch with access ports.',
        'warning', context
      );
    }
    const results: RuleResult[] = [];
    for (const [vlan, port] of vlans) {
      const block = vlanBlockOf(statements, vlan);
      if (block?.children.some((c) => isDhcpSnoopingOn(textOf(c)))) continue;
      results.push(
        failAt('ARU-L2-001', block ?? port, `DHCP snooping is not enabled in access VLAN ${vlan}.`, 'warning')
      );
    }
    return results.length > 0 ? results : passAt('ARU-L2-001', global, 'DHCP snooping is enabled on every access VLAN.', context);
  }),
};

/**
 * ARU-L2-002: Dynamic ARP inspection must be enabled.
 *
 * `arp inspection` in each access VLAN's context; reported as a hint, since
 * the documentation does not state its default outright.
 */
export const AosCxArpInspection: IRule = {
  id: 'ARU-L2-002',
  vendor: 'aruba-aoscx',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable Dynamic ARP Inspection: "arp inspection" in each access VLAN, with DHCP snooping for the bindings.',
    security: {
      cwe: ['CWE-290'],
    },
    tags: generalTags('layer2-security', 'arp-spoofing'),
  },
  scope: 'config',
  check: configWide('aoscx', (statements, anchor, context: Context) => {
    const vlans = accessVlansOf(statements);
    if (vlans.size === 0) return passAt('ARU-L2-002', anchor, 'No active access ports.', context);
    const results: RuleResult[] = [];
    for (const [vlan, port] of vlans) {
      const block = vlanBlockOf(statements, vlan);
      if (block?.children.some((c) => textOf(c) === 'arp inspection')) continue;
      results.push(
        failAt('ARU-L2-002', block ?? port, `Dynamic ARP inspection is not enabled in access VLAN ${vlan} ("arp inspection").`, 'info')
      );
    }
    return results.length > 0 ? results : passAt('ARU-L2-002', anchor, 'ARP inspection is enabled on every access VLAN.', context);
  }),
};

/**
 * ARU-L2-003: Access ports should have port security enabled.
 *
 * Port security and MAC authentication are mutually exclusive on a port, so a
 * port that authenticates its clients (802.1X or MAC auth) is accepted.
 */
export const AosCxPortSecurity: IRule = {
  id: 'ARU-L2-003',
  selector: 'interface',
  vendor: 'aruba-aoscx',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable port security: "port-access port-security" and "port-access port-security mac-limit <n>".',
    security: {
      cwe: ['CWE-284'],
    },
    tags: generalTags('layer2-security', 'mac-flooding'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isActiveAccessPort(node)) return passAt('ARU-L2-003', node, 'Not an active access port.', context);
    if (hasAosCxPortSecurity(node) || hasAosCxDot1x(node) || hasAosCxMacAuth(node)) {
      return passAt('ARU-L2-003', node, 'Port security or port-access authentication is enabled.', context);
    }
    return failAt('ARU-L2-003', node, `Access port ${getInterfaceName(node) ?? ''} should have port security enabled.`, 'warning');
  },
};

/**
 * ARU-STP-001: MSTP region should be configured.
 *
 * The default region name is the switch's MAC address, so switches left at
 * the default are each in their own region. Judged with spanning tree enabled
 * in MSTP mode.
 */
export const AosCxMstpRegion: IRule = {
  id: 'ARU-STP-001',
  vendor: 'aruba-aoscx',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure MSTP region: "spanning-tree config-name <name>" and "spanning-tree config-revision <num>".',
  },
  scope: 'config',
  check: configWide('aoscx', (statements, anchor, context: Context) => {
    const enabled = statements.find((s) => textOf(s) === 'spanning-tree');
    if (!enabled) return passAt('ARU-STP-001', anchor, 'Spanning tree is not enabled.', context);
    const mode = statements.find((s) => wordsOf(s).slice(0, 2).join(' ') === 'spanning-tree mode')?.params[2]?.toLowerCase();
    if (mode !== undefined && mode !== 'mstp') return passAt('ARU-STP-001', enabled, `Spanning tree runs in ${mode} mode.`, context);
    const name = statements.find((s) => wordsOf(s).slice(0, 2).join(' ') === 'spanning-tree config-name');
    if (name) return passAt('ARU-STP-001', name, 'MSTP region name is configured.', context);
    return failAt(
      'ARU-STP-001',
      enabled,
      'MSTP region name is not configured; the default (the switch MAC address) puts each switch in its own region.',
      mode === 'mstp' ? 'warning' : 'info'
    );
  }),
};

/**
 * ARU-STP-003: Root guard should be enabled on designated ports.
 */
export const AosCxRootGuard: IRule = {
  id: 'ARU-STP-003',
  selector: 'interface',
  vendor: 'aruba-aoscx',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Enable "spanning-tree root-guard enable" on downstream ports to prevent root bridge takeover.',
    security: {
      cwe: ['CWE-284'],
    },
    tags: generalTags('layer2-security', 'spanning-tree'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const ifName = getInterfaceName(node);
    if (!ifName || !(isAosCxPhysicalPort(ifName) || isAosCxLag(ifName)) || !isAosCxTrunk(node) || !isActive(node)) {
      return passAt('ARU-STP-003', node, 'Not an active trunk port.', context);
    }
    if (hasAosCxRootGuard(node)) return passAt('ARU-STP-003', node, 'Root guard is enabled.', context);
    return failAt('ARU-STP-003', node, `Trunk port ${ifName} should consider root-guard for downstream switch protection.`, 'info');
  },
};

/**
 * ARU-STP-004: Loop protection should be enabled on access ports.
 */
export const AosCxLoopProtect: IRule = {
  id: 'ARU-STP-004',
  selector: 'interface',
  vendor: 'aruba-aoscx',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Enable "loop-protect" on access ports to prevent loops from unmanaged switches.',
    security: {
      cwe: ['CWE-400'],
    },
    tags: generalTags('layer2-security', 'loop-prevention'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isActiveAccessPort(node)) return passAt('ARU-STP-004', node, 'Not an active access port.', context);
    if (hasAosCxLoopProtect(node)) return passAt('ARU-STP-004', node, 'Loop protection is enabled.', context);
    return failAt('ARU-STP-004', node, `Access port ${getInterfaceName(node) ?? ''} should have loop-protect enabled.`, 'warning');
  },
};

/**
 * ARU-STP-005: Storm control should be configured.
 *
 * AOS-CX limits broadcast, multicast and unknown-unicast floods with
 * `rate-limit <type> <rate> ...` on the interface. Judged on active layer 2
 * physical ports (access or trunk).
 */
export const AosCxStormControl: IRule = {
  id: 'ARU-STP-005',
  selector: 'interface',
  vendor: 'aruba-aoscx',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Configure storm control: "rate-limit broadcast <rate> kbps" (and multicast / unknown-unicast) on switchports.',
    security: {
      cwe: ['CWE-400'],
    },
    tags: generalTags('layer2-security', 'dos-prevention'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const ifName = getInterfaceName(node);
    if (!ifName || !isAosCxPhysicalPort(ifName) || !(isAosCxAccess(node) || isAosCxTrunk(node)) || !isActive(node)) {
      return passAt('ARU-STP-005', node, 'Not an active layer 2 port.', context);
    }
    if (hasAosCxStormControl(node)) return passAt('ARU-STP-005', node, 'Storm control is configured.', context);
    return failAt('ARU-STP-005', node, `Interface ${ifName} should have storm control (rate-limit) configured.`, 'warning');
  },
};

/**
 * ARU-DOT1X-001: Access ports should have 802.1X enabled.
 */
export const AosCxDot1xOnAccess: IRule = {
  id: 'ARU-DOT1X-001',
  selector: 'interface',
  vendor: 'aruba-aoscx',
  category: 'Authentication',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable 802.1X authentication: "aaa authentication port-access dot1x authenticator".',
    security: {
      cwe: ['CWE-287'],
    },
    tags: generalTags('authentication', 'network-access-control'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isActiveAccessPort(node)) return passAt('ARU-DOT1X-001', node, 'Not an active access port.', context);
    if (hasAosCxDot1x(node) || hasAosCxMacAuth(node)) {
      return passAt('ARU-DOT1X-001', node, 'Port access authentication is enabled.', context);
    }
    return failAt(
      'ARU-DOT1X-001',
      node,
      `Access port ${getInterfaceName(node) ?? ''} should have 802.1X or MAC authentication enabled.`,
      'info'
    );
  },
};

/** OSPF area id in dotted form ("0" and "0.0.0.0" are the same area). */
const normalizeArea = (area: string): string => {
  if (!/^\d+$/.test(area)) return area.toLowerCase();
  const n = Number(area);
  return [24, 16, 8, 0].map((shift) => Math.floor(n / 2 ** shift) % 256).join('.');
};

/** Authentication type of an `ip ospf authentication <type>` or `area <id> authentication <type>` line. */
const ospfAuthType = (words: string[], at: number): string | undefined =>
  words[at] === 'authentication' ? (words[at + 1] ?? 'simple-text') : undefined;

/**
 * The interface line that holds the key of each OSPFv2 digest type, with the
 * text the finding shows (AOS-CX 10.13 CLI guide for the 9300: `ip ospf
 * message-digest-key` and `ip ospf keychain`, pp. 1288-1289; `ip ospf
 * sha-key`, p. 1293). The line needs a word after the command.
 */
const OSPF_KEY_LINE: ReadonlyMap<string, { command: string; missing: string }> = new Map([
  ['message-digest', { command: 'message-digest-key', missing: 'has no key. Add one with "ip ospf message-digest-key"' }],
  ['keychain', { command: 'keychain', missing: 'names no key chain. Name one with "ip ospf keychain <name>"' }],
  ...['hmac-sha-1', 'hmac-sha-256', 'hmac-sha-384', 'hmac-sha-512'].map(
    (type) => [type, { command: 'sha-key', missing: 'has no key. Add one with "ip ospf sha-key"' }] as const
  ),
]);

/**
 * Whether an interface still holds a key of an OSPF key line after its lines
 * in order: `ip ospf <command> <id> ...` adds the key with that id (a key
 * chain has one slot), `no ip ospf <command> <id>` removes it, and a `no`
 * line without an id, or any `no ip ospf keychain`, removes every key.
 */
const hasOspfKeyLeft = (lines: readonly string[][], command: string): boolean => {
  const keys = new Set<string>();
  for (const line of lines) {
    const off = line[0] === 'no';
    const [ip, ospf, setting, id] = off ? line.slice(1) : line;
    if (ip !== 'ip' || ospf !== 'ospf' || setting !== command) continue;
    const slot = command === 'keychain' ? '' : id;
    if (off) {
      if (slot === undefined || command === 'keychain') keys.clear();
      else keys.delete(slot);
    } else if (id !== undefined && slot !== undefined) {
      keys.add(slot);
    }
  }
  return keys.size > 0;
};

/**
 * ARU-RTG-001: OSPF must use authentication.
 *
 * Judged on every interface that runs OSPF (`ip ospf <process> area <area>`),
 * except loopbacks and passive interfaces. The interface's own
 * `ip ospf authentication <type>` sets the type, the last such line winning
 * and `no ip ospf authentication` removing it: the AOS-CX CLI guide gives no
 * OSPFv2 area authentication command, so an `area <id> authentication` line
 * in `router ospf` (or `router ospf <process> vrf <vrf>` for an interface
 * with `vrf attach <vrf>`) is not counted. Simple-text sends the key in clear
 * text, `null` turns authentication off, and a digest type needs its key or
 * key chain on the interface (hasOspfKeyLeft).
 */
export const AosCxOspfAuth: IRule = {
  id: 'ARU-RTG-001',
  selector: 'interface',
  vendor: 'aruba-aoscx',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation:
      'Enable OSPF authentication on the interface: "ip ospf authentication message-digest" with a key ("ip ospf message-digest-key ..."), or "ip ospf authentication keychain" with "ip ospf keychain <name>".',
    security: {
      cwe: ['CWE-319'],
    },
    tags: generalTags('routing-security', 'authentication'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const ifName = getInterfaceName(node) ?? '';
    const lines = node.children.map(wordsOf);
    const ospf = lines.find((w) => w[0] === 'ip' && w[1] === 'ospf' && /^\d+$/.test(w[2] ?? '') && w[3] === 'area');
    if (!ospf || /^loopback/i.test(ifName) || node.children.some((c) => textOf(c) === 'ip ospf passive')) {
      return passAt('ARU-RTG-001', node, 'No active OSPF adjacency on this interface.', context);
    }

    // The last type line wins; "no ip ospf authentication" removes it.
    let type: string | undefined;
    for (const w of lines) {
      if (w[0] === 'ip' && w[1] === 'ospf') type = ospfAuthType(w, 2) ?? type;
      else if (w[0] === 'no' && w[1] === 'ip' && w[2] === 'ospf' && w[3] === 'authentication') type = undefined;
    }
    if (type === undefined || type === 'null') {
      // An area authentication line in the interface's process (in its VRF) is not counted; say so when there is one.
      const area = normalizeArea(ospf[4] ?? '');
      const vrf = lines.find((w) => w[0] === 'vrf' && w[1] === 'attach')?.[2];
      const process = `router ospf ${ospf[2] ?? ''}`;
      const routers = new Set(vrf === undefined || vrf === 'default' ? [process, `${process} vrf default`] : [`${process} vrf ${vrf}`]);
      const router = indexOf(context)?.statements.find((s) => routers.has(textOf(s)));
      const areaLine = router?.children.map(wordsOf).some((w) => w[0] === 'area' && normalizeArea(w[1] ?? '') === area && w[2] === 'authentication');
      return failAt(
        'ARU-RTG-001',
        node,
        areaLine && type === undefined
          ? `OSPF interface has no authentication type of its own. The "area ${ospf[4] ?? ''} authentication" line under router ospf is not counted: the AOS-CX CLI guide documents the OSPFv2 type only on the interface. Enable message-digest or keychain authentication on the interface.`
          : 'OSPF interface has no authentication configured. Enable message-digest or keychain authentication.',
        'warning'
      );
    }
    if (type === 'simple-text') {
      return failAt('ARU-RTG-001', node, 'OSPF uses simple-text authentication, which sends the key in clear text. Use message-digest or keychain.', 'warning');
    }
    const key = OSPF_KEY_LINE.get(type);
    if (key && !hasOspfKeyLeft(lines, key.command)) {
      return failAt('ARU-RTG-001', node, `OSPF interface uses ${type} authentication but ${key.missing}.`, 'warning');
    }
    return passAt('ARU-RTG-001', node, 'OSPF authentication is configured.', context);
  },
};

interface BgpNeighbor {
  /** Statement that makes it a peer (remote-as or peer-group membership). */
  peer?: ConfigNode;
  password: boolean;
  peerGroup?: string;
  isGroup: boolean;
}

/**
 * ARU-RTG-002: BGP must use authentication.
 *
 * Each peer (a neighbor with remote-as or a peer-group) needs a password of
 * its own or from its peer group. Neighbors are scoped by VRF; address-family
 * lines are not peer definitions.
 */
export const AosCxBgpAuth: IRule = {
  id: 'ARU-RTG-002',
  selector: 'router bgp',
  vendor: 'aruba-aoscx',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'NetOps',
    remediation: 'Configure BGP neighbor authentication: "neighbor <ip> password <key>" and consider TTL security.',
    security: {
      cwe: ['CWE-319'],
    },
    tags: generalTags('routing-security', 'authentication'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const neighbors = new Map<string, BgpNeighbor>();
    const visit = (list: ConfigNode[], vrf: string): void => {
      for (const child of list) {
        const words = wordsOf(child);
        if (words[0] === 'address-family') continue;
        const scope = words[0] === 'vrf' && words[1] ? words[1] : vrf;
        const name = words[1];
        if (words[0] === 'neighbor' && name) {
          const key = `${scope} ${name}`;
          const entry = neighbors.get(key) ?? { password: false, isGroup: false };
          if (words[2] === 'remote-as') entry.peer ??= child;
          if (words[2] === 'password') entry.password = true;
          if (words[2] === 'peer-group' && words[3] === undefined) entry.isGroup = true;
          if (words[2] === 'peer-group' && words[3] !== undefined) {
            entry.peerGroup = `${scope} ${words[3]}`;
            entry.peer ??= child;
          }
          neighbors.set(key, entry);
        }
        visit(child.children, scope);
      }
    };
    visit(node.children, 'default');

    const results: RuleResult[] = [];
    for (const [key, entry] of neighbors) {
      if (entry.isGroup || !entry.peer) continue;
      const group = entry.peerGroup ? neighbors.get(entry.peerGroup) : undefined;
      if (entry.password || group?.password) continue;
      const name = key.split(' ')[1] ?? key;
      results.push(failAt('ARU-RTG-002', entry.peer, `BGP neighbor ${name} has no password configured.`, 'warning'));
    }
    return results.length > 0 ? results : passAt('ARU-RTG-002', node, 'BGP authentication is configured.', context);
  },
};

/**
 * ARU-HA-001: VSX should have a keepalive peer.
 *
 * `keepalive peer <ip> source <ip> [vrf <name>]`; without `vrf` the keepalive
 * runs in the default VRF.
 */
export const AosCxVsxKeepaliveVrf: IRule = {
  id: 'ARU-HA-001',
  selector: 'vsx',
  vendor: 'aruba-aoscx',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "keepalive peer <ip> source <ip> [vrf <name>]" over a path that stays available if the inter-switch link fails.',
    tags: generalTags('high-availability', 'vsx'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (textOf(node) !== 'vsx') return [];
    const keepalive = node.children.find((child) => /^keepalive peer \S+ source \S+(?: vrf \S+)?$/.test(textOf(child)));
    if (!keepalive) return failAt('ARU-HA-001', node, 'VSX keepalive is not configured.', 'warning');
    const vrf = keepalive.params[6] ?? 'default';
    return passAt('ARU-HA-001', keepalive, `VSX keepalive is configured in VRF ${vrf}.`, context);
  },
};

/**
 * ARU-MACSEC-001: MACsec should use secure cipher suites.
 *
 * Without `cipher-suite` AOS-CX negotiates gcm-aes-xpn-256.
 */
export const AosCxMacsecCipher: IRule = {
  id: 'ARU-MACSEC-001',
  selector: 'macsec policy',
  vendor: 'aruba-aoscx',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure MACsec with secure cipher: "cipher-suite gcm-aes-256" for best security.',
    security: {
      cwe: ['CWE-327'],
    },
    tags: generalTags('encryption', 'layer2-security'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const cipher = childStarting(node, 'cipher-suite');
    if (!cipher) return passAt('ARU-MACSEC-001', node, 'MACsec uses the default cipher suite gcm-aes-xpn-256.', context);
    const weak = wordsOf(cipher).slice(1).filter((suite) => suite.endsWith('-128'));
    if (weak.length > 0) {
      return failAt(
        'ARU-MACSEC-001',
        cipher,
        `MACsec policy allows ${weak.join(', ')}. Consider using gcm-aes-256 (or gcm-aes-xpn-256) for strongest MACsec encryption.`,
        'warning'
      );
    }
    return passAt('ARU-MACSEC-001', cipher, 'MACsec is using 256-bit encryption.', context);
  },
};

const DEFAULT_COMMUNITIES = new Set(['public', 'private']);

/**
 * ARU-LOG-003: SNMPv3 must be used instead of SNMPv2c.
 *
 * Ported from the AOS-CX rule "ARU-LOG-001" (that id
 * is the common syslog rule here). SNMP runs once `snmp-server vrf <vrf>` is
 * set; with no `snmp-server community` the default community "public" is in
 * effect. Explicit public/private communities are ARU-SEC-002's finding.
 */
export const AosCxSnmpv3Required: IRule = {
  id: 'ARU-LOG-003',
  vendor: 'aruba-aoscx',
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Use SNMPv3 with auth and priv: "snmpv3 user <name> auth sha auth-pass <pass> priv aes priv-pass <pass>", and replace the default community.',
    security: {
      cwe: ['CWE-319'],
      cvssScore: 5.9,
    },
    tags: generalTags('snmp', 'cleartext'),
  },
  scope: 'config',
  check: configWide('aoscx', (statements, anchor, context: Context) => {
    const agent = statements.find((s) => wordsOf(s).slice(0, 2).join(' ') === 'snmp-server vrf');
    if (!agent) return passAt('ARU-LOG-003', anchor, 'SNMP is not enabled (no snmp-server vrf).', context);
    const communities = statements.filter((s) => wordsOf(s).slice(0, 2).join(' ') === 'snmp-server community');
    if (communities.length === 0) {
      return failAbsent(
        'ARU-LOG-003',
        anchor,
        'SNMP is enabled with no community configured, so the default SNMPv2c community "public" is in effect. Configure SNMPv3 and replace the community.',
        'error', context
      );
    }
    const results = communities
      .filter((c) => !DEFAULT_COMMUNITIES.has((c.params[2] ?? '').toLowerCase()))
      .map((c) =>
        failAt(
          'ARU-LOG-003',
          c,
          'SNMPv2c community string detected. Consider using SNMPv3 with authentication and privacy.',
          'warning'
        )
      );
    return results.length > 0 ? results : passAt('ARU-LOG-003', agent, 'Only default-named communities, reported by ARU-SEC-002.', context);
  }),
};

/**
 * ARU-LOG-002: SNMPv3 user must have auth and priv.
 */
export const AosCxSnmpv3AuthPriv: IRule = {
  id: 'ARU-LOG-002',
  selector: 'snmpv3 user',
  vendor: 'aruba-aoscx',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure SNMPv3 with both authentication and privacy (authPriv).',
    security: {
      cwe: ['CWE-319'],
    },
    tags: generalTags('snmp', 'authentication', 'encryption'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const words = wordsOf(node).slice(3);
    if (!words.includes('auth')) return failAt('ARU-LOG-002', node, 'SNMPv3 user has no authentication configured.', 'warning');
    if (!words.includes('priv')) {
      return failAt('ARU-LOG-002', node, 'SNMPv3 user has authentication but no privacy (encryption).', 'warning');
    }
    return passAt('ARU-LOG-002', node, 'SNMPv3 user has authentication and privacy enabled.', context);
  },
};

// =============================================================================
// Export all AOS-CX rules
// =============================================================================

export const allAosCxRules: IRule[] = [
  AosCxInterfaceDescription,
  AosCxTrunkAllowedVlans,
  AosCxAccessVlanAssigned,
  AosCxNativeVlanNotDefault,
  AosCxBpduGuardOnEdge,
  AosCxAccessPortEdge,
  AosCxVlanName,
  AosCxOspfRouterId,
  AosCxBgpRouterId,
  AosCxLagLacp,
  // Ported rules
  AosCxUsbDisabled,
  AosCxPasswordComplexity,
  AosCxHostname,
  AosCxNtpAuthentication,
  AosCxBanner,
  AosCxSshVrfMgmt,
  AosCxLoginLockout,
  AosCxSessionTimeout,
  AosCxDhcpSnooping,
  AosCxArpInspection,
  AosCxPortSecurity,
  AosCxMstpRegion,
  AosCxRootGuard,
  AosCxLoopProtect,
  AosCxStormControl,
  AosCxDot1xOnAccess,
  AosCxOspfAuth,
  AosCxBgpAuth,
  AosCxVsxKeepaliveVrf,
  AosCxMacsecCipher,
  AosCxSnmpv3Required,
  AosCxSnmpv3AuthPriv,
];
