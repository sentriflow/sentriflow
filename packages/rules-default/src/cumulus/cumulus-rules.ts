// packages/rules-default/src/cumulus/cumulus-rules.ts
// NVIDIA Cumulus Linux specific rules

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context, Tag } from '@sentriflow/core';
import {
  documentOf,
  SECRET_MASK,
  startsWithIgnoreCase,
  parseInteger,
  locOf,
} from '@sentriflow/core';
import {
  hasChildCommand,
  isIfaceStanza,
  isSwitchPort,
  isBondInterface,
  isBridgeInterface,
  isVlanInterface,
  isLoopback,
  isPeerlink,
  isVlanAwareBridge,
  getInterfaceName,
  hasAddress,
  hasDescription,
  hasBridgePorts,
  hasBridgeVids,
  hasMtu,
  hasBondSlaves,
  hasClagId,
  hasBpduGuard,
  hasPortAdminEdge,
  findStanza,
  findStanzasByPrefix,
  hasBgpRouterId,
  hasBgpNeighbors,
  getBgpNeighborAddress,
  isVniInterface,
} from '@sentriflow/core/helpers/cumulus';
import { judgeWholeConfig, maskSecretLine, walkStatements, type SecretFinding } from '../common/secret-storage';

/**
 * A VLAN device is a sub-interface (`bond1.100`, `bridge.10`) or an SVI that names its
 * parent with `vlan-raw-device` or `vlan-id`. Its name can look like a bond or a bridge,
 * but it is neither and takes no `bond-slaves` or `bridge-ports` line.
 */
const isVlanDevice = (node: ConfigNode, name: string): boolean =>
  /\.\d+$/.test(name) || hasChildCommand(node, 'vlan-raw-device') || hasChildCommand(node, 'vlan-id');

// ============================================================================
// Interface Configuration Rules
// ============================================================================

/**
 * CUM-IF-001: Switch port interfaces should have descriptions
 */
export const CumulusInterfaceDescription: IRule = {
  id: 'CUM-IF-001',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "alias <description>" under the interface stanza.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifaceName = getInterfaceName(node);

    // Only check switch ports
    if (!isSwitchPort(ifaceName)) {
      return {
        passed: true,
        message: 'Not a switch port interface.',
        ruleId: 'CUM-IF-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!hasDescription(node)) {
      return {
        passed: false,
        message: `Switch port "${ifaceName}" missing description (alias).`,
        ruleId: 'CUM-IF-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Switch port "${ifaceName}" has description.`,
      ruleId: 'CUM-IF-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * CUM-IF-002: Access ports should have BPDU guard enabled
 */
export const CumulusBpduGuard: IRule = {
  id: 'CUM-IF-002',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "mstpctl-bpduguard yes" for access/edge ports.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifaceName = getInterfaceName(node);

    // Only check switch ports that have bridge-access (access ports)
    if (!isSwitchPort(ifaceName)) {
      return {
        passed: true,
        message: 'Not a switch port interface.',
        ruleId: 'CUM-IF-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Check if this is an access port
    const isAccessPort = node.children.some((child) =>
      startsWithIgnoreCase(child.id, 'bridge-access ')
    );

    if (!isAccessPort) {
      return {
        passed: true,
        message: 'Not an access port.',
        ruleId: 'CUM-IF-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!hasBpduGuard(node)) {
      return {
        passed: false,
        message: `Access port "${ifaceName}" should have BPDU guard enabled.`,
        ruleId: 'CUM-IF-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Access port "${ifaceName}" has BPDU guard enabled.`,
      ruleId: 'CUM-IF-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * CUM-IF-003: Access ports should have portadminedge (portfast) enabled
 */
export const CumulusPortAdminEdge: IRule = {
  id: 'CUM-IF-003',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "mstpctl-portadminedge yes" for access/edge ports.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifaceName = getInterfaceName(node);

    if (!isSwitchPort(ifaceName)) {
      return {
        passed: true,
        message: 'Not a switch port interface.',
        ruleId: 'CUM-IF-003',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Check if this is an access port
    const isAccessPort = node.children.some((child) =>
      startsWithIgnoreCase(child.id, 'bridge-access ')
    );

    if (!isAccessPort) {
      return {
        passed: true,
        message: 'Not an access port.',
        ruleId: 'CUM-IF-003',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!hasPortAdminEdge(node)) {
      return {
        passed: false,
        message: `Access port "${ifaceName}" should have portadminedge enabled for faster convergence.`,
        ruleId: 'CUM-IF-003',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Access port "${ifaceName}" has portadminedge enabled.`,
      ruleId: 'CUM-IF-003',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Bridge Configuration Rules
// ============================================================================

/**
 * CUM-BR-001: VLAN-aware bridge should have VLANs configured
 */
export const CumulusBridgeVlans: IRule = {
  id: 'CUM-BR-001',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "bridge-vids <vlan-ids>" to define allowed VLANs on the bridge.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifaceName = getInterfaceName(node);

    if (!isBridgeInterface(ifaceName) || isVlanDevice(node, ifaceName)) {
      return {
        passed: true,
        message: 'Not a bridge interface.',
        ruleId: 'CUM-BR-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!isVlanAwareBridge(node)) {
      return {
        passed: true,
        message: 'Not a VLAN-aware bridge.',
        ruleId: 'CUM-BR-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!hasBridgeVids(node)) {
      return {
        passed: false,
        message: `VLAN-aware bridge "${ifaceName}" has no VLANs (bridge-vids) configured.`,
        ruleId: 'CUM-BR-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Bridge "${ifaceName}" has VLANs configured.`,
      ruleId: 'CUM-BR-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * CUM-BR-002: Bridge should have member ports configured
 */
export const CumulusBridgePorts: IRule = {
  id: 'CUM-BR-002',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'Network-Segmentation',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "bridge-ports <interfaces>" to define bridge members.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifaceName = getInterfaceName(node);

    if (!isBridgeInterface(ifaceName) || isVlanDevice(node, ifaceName)) {
      return {
        passed: true,
        message: 'Not a bridge interface.',
        ruleId: 'CUM-BR-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!hasBridgePorts(node)) {
      return {
        passed: false,
        message: `Bridge "${ifaceName}" has no member ports (bridge-ports) configured.`,
        ruleId: 'CUM-BR-002',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Bridge "${ifaceName}" has member ports configured.`,
      ruleId: 'CUM-BR-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Bond/LAG Configuration Rules
// ============================================================================

/**
 * CUM-BOND-001: Bond interfaces should have slave members
 */
export const CumulusBondSlaves: IRule = {
  id: 'CUM-BOND-001',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'Link-Aggregation',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "bond-slaves <interfaces>" to define bond members.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifaceName = getInterfaceName(node);

    if (!isBondInterface(ifaceName) || isVlanDevice(node, ifaceName)) {
      return {
        passed: true,
        message: 'Not a bond interface.',
        ruleId: 'CUM-BOND-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!hasBondSlaves(node)) {
      return {
        passed: false,
        message: `Bond "${ifaceName}" has no slave members (bond-slaves) configured.`,
        ruleId: 'CUM-BOND-001',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Bond "${ifaceName}" has slave members configured.`,
      ruleId: 'CUM-BOND-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * CUM-BOND-002: MLAG bonds should have clag-id configured
 */
export const CumulusBondClagId: IRule = {
  id: 'CUM-BOND-002',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "clag-id <id>" for MLAG bonds to enable dual-homing.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifaceName = getInterfaceName(node);

    if (!isBondInterface(ifaceName) || isVlanDevice(node, ifaceName)) {
      return {
        passed: true,
        message: 'Not a bond interface.',
        ruleId: 'CUM-BOND-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Check if this appears to be in an MLAG environment
    // (has peerlink or clagd configuration elsewhere)
    // For now, just check if it has clag-id when bond-slaves is present
    if (hasBondSlaves(node) && !hasClagId(node)) {
      return {
        passed: false,
        message: `Bond "${ifaceName}" may need clag-id for MLAG dual-homing.`,
        ruleId: 'CUM-BOND-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Bond "${ifaceName}" MLAG configuration is acceptable.`,
      ruleId: 'CUM-BOND-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// VLAN/SVI Configuration Rules
// ============================================================================

/**
 * CUM-VLAN-001: VLAN SVIs should have IP addresses
 */
export const CumulusVlanAddress: IRule = {
  id: 'CUM-VLAN-001',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'IP-Addressing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "address <ip/prefix>" for Layer 3 VLAN interfaces.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifaceName = getInterfaceName(node);

    if (!isVlanInterface(ifaceName)) {
      return {
        passed: true,
        message: 'Not a VLAN interface.',
        ruleId: 'CUM-VLAN-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!hasAddress(node)) {
      return {
        passed: false,
        message: `VLAN interface "${ifaceName}" has no IP address configured.`,
        ruleId: 'CUM-VLAN-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `VLAN interface "${ifaceName}" has IP address configured.`,
      ruleId: 'CUM-VLAN-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * CUM-VLAN-002: VLAN SVIs should have vlan-raw-device specified
 */
export const CumulusVlanRawDevice: IRule = {
  id: 'CUM-VLAN-002',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "vlan-raw-device <bridge>" to associate VLAN with bridge.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifaceName = getInterfaceName(node);

    if (!isVlanInterface(ifaceName)) {
      return {
        passed: true,
        message: 'Not a VLAN interface.',
        ruleId: 'CUM-VLAN-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const hasVlanRawDevice = node.children.some((child) =>
      startsWithIgnoreCase(child.id, 'vlan-raw-device ')
    );

    if (!hasVlanRawDevice) {
      return {
        passed: false,
        message: `VLAN interface "${ifaceName}" missing vlan-raw-device association.`,
        ruleId: 'CUM-VLAN-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `VLAN interface "${ifaceName}" has vlan-raw-device configured.`,
      ruleId: 'CUM-VLAN-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// BGP Configuration Rules (FRR)
// ============================================================================

/**
 * CUM-BGP-001: BGP should have router-id configured
 */
export const CumulusBgpRouterId: IRule = {
  id: 'CUM-BGP-001',
  selector: 'router bgp',
  vendor: 'cumulus-linux',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "bgp router-id <ip>" to explicitly set router ID.',
  },
  check: (node: ConfigNode): RuleResult => {
    if (!hasBgpRouterId(node)) {
      return {
        passed: false,
        message: 'BGP missing explicit router-id configuration.',
        ruleId: 'CUM-BGP-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'BGP router-id is configured.',
      ruleId: 'CUM-BGP-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * CUM-BGP-002: BGP should have neighbors configured
 */
export const CumulusBgpNeighbors: IRule = {
  id: 'CUM-BGP-002',
  selector: 'router bgp',
  vendor: 'cumulus-linux',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add BGP neighbors using "neighbor <addr|interface> remote-as <asn>".',
  },
  check: (node: ConfigNode): RuleResult => {
    if (!hasBgpNeighbors(node)) {
      return {
        passed: false,
        message: 'BGP has no neighbors configured.',
        ruleId: 'CUM-BGP-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'BGP has neighbors configured.',
      ruleId: 'CUM-BGP-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * CUM-BGP-003: BGP unnumbered should use interface names
 */
export const CumulusBgpUnnumbered: IRule = {
  id: 'CUM-BGP-003',
  selector: 'router bgp',
  vendor: 'cumulus-linux',
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Consider using BGP unnumbered with interface names (e.g., "neighbor swp51 interface remote-as external").',
  },
  check: (node: ConfigNode): RuleResult => {
    const neighbors = node.children.filter((child) =>
      startsWithIgnoreCase(child.id, 'neighbor ')
    );

    if (neighbors.length === 0) {
      return {
        passed: true,
        message: 'No BGP neighbors configured.',
        ruleId: 'CUM-BGP-003',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Check if any neighbors use interface names (unnumbered)
    const hasUnnumbered = neighbors.some((n) => {
      const addr = getBgpNeighborAddress(n.id);
      return isSwitchPort(addr) || addr.includes('interface');
    });

    if (!hasUnnumbered) {
      return {
        passed: false,
        message: 'Consider using BGP unnumbered for simplified peering.',
        ruleId: 'CUM-BGP-003',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'BGP unnumbered is in use.',
      ruleId: 'CUM-BGP-003',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// MLAG (CLAG) Configuration Rules
// ============================================================================

/**
 * CUM-MLAG-001: Peerlink should have appropriate MTU
 * An absent `mtu` line takes the ifupdown2 default of 9216 and passes.
 */
export const CumulusPeerlinkMtu: IRule = {
  id: 'CUM-MLAG-001',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Set MTU 9216 on peerlink for MLAG traffic.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifaceName = getInterfaceName(node);

    if (!isPeerlink(ifaceName)) {
      return {
        passed: true,
        message: 'Not a peerlink interface.',
        ruleId: 'CUM-MLAG-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // ifupdown2 assigns 9216 when no `mtu` line is present (Cumulus Linux
    // user guide, Switch Port Attributes), so an absent MTU is the default.
    if (!hasMtu(node)) {
      return {
        passed: true,
        message: `Peerlink "${ifaceName}" uses the ifupdown2 default MTU (9216).`,
        ruleId: 'CUM-MLAG-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Check if MTU is at least 9000
    const mtuCmd = node.children.find((child) =>
      startsWithIgnoreCase(child.id, 'mtu ')
    );
    if (mtuCmd) {
      const mtuMatch = mtuCmd.id.match(/mtu\s+(\d+)/i);
      const mtuValue = mtuMatch?.[1];
      if (mtuValue) {
        const mtu = parseInteger(mtuValue);
        if (mtu !== null && mtu < 9000) {
          return {
            passed: false,
            message: `Peerlink "${ifaceName}" MTU ${mtu} is below recommended 9216.`,
            ruleId: 'CUM-MLAG-001',
            nodeId: node.id,
            level: 'warning',
            loc: node.loc,
          };
        }
      }
    }

    return {
      passed: true,
      message: `Peerlink "${ifaceName}" has appropriate MTU.`,
      ruleId: 'CUM-MLAG-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// NCLU/NVUE Command Rules
// ============================================================================

// Both tools can export a configuration as a list of staging commands.
// Require evidence of a transaction before reporting an unfinished batch.
function commandTranscript(ruleId: string, stage: RegExp, review: RegExp, boundary: RegExp, message: string) {
  return (anchor: ConfigNode, context: Context): RuleCheckResult => {
    const doc = documentOf(context);
    if (!doc || doc.firstStatement() !== anchor || anchor.source === 'snippet') return [];
    let firstStage: ConfigNode | undefined;
    let reviewed = false;
    let pending: ConfigNode | undefined;
    for (const node of doc.statements()) {
      const command = node.id.trim();
      const apply = /^nv\s+config\s+apply(?:\s|$)/i.test(command);
      let messageValue = false;
      const words = node.words ?? node.params.map((text) => ({ text, quoted: false }));
      const ignored = words.some(({ text, quoted }) => {
        if (messageValue) {
          messageValue = false;
          return false;
        }
        if (quoted) return false;
        messageValue = apply && text === '-m';
        return /^(?:--help|-h|\?|--complete)$/.test(text) ||
          (apply && (text === '--confirm-status' || text === '--assume-no'));
      });
      if (ignored) continue;
      if (stage.test(command)) {
        firstStage ??= node;
        pending ??= node;
      } else if (boundary.test(command)) {
        // A new export or revision also ends what we can infer about this batch.
        reviewed = false;
        pending = undefined;
      } else if (pending && review.test(command)) {
        reviewed = true;
      }
    }
    if (!firstStage) return [];
    const finding = reviewed ? pending : undefined;
    const target = finding ?? firstStage;
    return {
      passed: !finding,
      ruleId,
      nodeId: maskSecretLine(target, context).replace(/^(\S+\s+\S+)\s+.*$/, '$1 ' + SECRET_MASK),
      level: 'info',
      loc: locOf(target),
      message: finding ? message : 'No unfinished reviewed batch detected.',
    };
  };
}

export const CumulusNcluCommit: IRule = {
  id: 'CUM-CMD-001',
  scope: 'config',
  vendor: 'cumulus-linux',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Review "net pending" before committing or discarding the changes.',
  },
  check: commandTranscript(
    'CUM-CMD-001',
    /^net\s+(?:add|del)\s+[a-z]/i,
    /^net\s+pending(?:\s+json)?$/i,
    /^net\s+(?:commit|abort|show\s+configuration\s+commands)(?:\s|$)/i,
    'This NCLU change was reviewed. Check whether it was committed or discarded.',
  ),
};

export const CumulusNvueApply: IRule = {
  id: 'CUM-CMD-002',
  scope: 'config',
  vendor: 'cumulus-linux',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Review "nv config diff" before applying or discarding the changes.',
  },
  check: commandTranscript(
    'CUM-CMD-002',
    /^nv\s+(?:set|unset)\s+[a-z]/i,
    /^nv\s+config\s+(?:diff|verify(?:\s+--verbose)?)$/i,
    /^nv\s+config\s+(?:apply|detach|attach|replace|show)(?:\s|$)/i,
    'This NVUE change was reviewed. Check whether it was applied or discarded.',
  ),
};

// ============================================================================
// Loopback Configuration Rules
// ============================================================================

/**
 * CUM-LO-001: Loopback should have IP address for router-id
 */
export const CumulusLoopbackAddress: IRule = {
  id: 'CUM-LO-001',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'IP-Addressing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "address <ip/32>" to loopback for use as router-id.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifaceName = getInterfaceName(node);

    if (!isLoopback(ifaceName)) {
      return {
        passed: true,
        message: 'Not a loopback interface.',
        ruleId: 'CUM-LO-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!hasAddress(node)) {
      return {
        passed: false,
        message: 'Loopback missing IP address. Required for BGP/OSPF router-id.',
        ruleId: 'CUM-LO-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Loopback has IP address configured.',
      ruleId: 'CUM-LO-001',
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
// These read the ifupdown2 file (/etc/network/interfaces: `iface` stanzas),
// the FRR file (/etc/frr/frr.conf: `router bgp`), and, for storm control,
// NVUE `nv set` commands and /etc/cumulus/switchd.conf lines, which is where
// Cumulus Linux keeps that setting. An absent setting is judged by the
// Cumulus Linux default recorded in docs/vendor-defaults.md; where no default
// is documented, the absent case is an info hint.

const CUMULUS_TAGS = (...labels: string[]): Tag[] => labels.map((label) => ({ type: 'general', label }));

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
  level: RuleResult['level'],
  message: string,
  at: ConfigNode,
  absent = false
): RuleResult => ({
  passed: false,
  message,
  ruleId,
  nodeId: node.id,
  level,
  loc: locOf(at),
  ...(absent ? { absent: true } : {}),
});

/** First child whose command keyword is `keyword` (whole word). */
const settingNode = (node: ConfigNode, keyword: string): ConfigNode | undefined => {
  const lower = keyword.toLowerCase();
  return node.children.find((child) => {
    const first = child.id.trim().split(/\s+/)[0];
    return first !== undefined && first.toLowerCase() === lower;
  });
};

/** Value tokens after the keyword of `keyword <value...>`. */
const settingArgs = (setting: ConfigNode | undefined): string[] =>
  setting ? setting.id.trim().split(/\s+/).slice(1) : [];

/** Lower-cased first value of `keyword <value>`, or undefined when absent. */
const settingValue = (node: ConfigNode, keyword: string): string | undefined =>
  settingArgs(settingNode(node, keyword))[0]?.toLowerCase();

const isYes = (value: string | undefined): boolean =>
  value === 'yes' || value === 'on' || value === '1' || value === 'true';

const isNo = (value: string | undefined): boolean =>
  value === 'no' || value === 'off' || value === '0' || value === 'false';

/** Every node below `node` (the parser can nest FRR lines more deeply than FRR does). */
const descendants = (node: ConfigNode): ConfigNode[] => {
  const out: ConfigNode[] = [];
  const walk = (n: ConfigNode): void => {
    for (const child of n.children) {
      out.push(child);
      walk(child);
    }
  };
  walk(node);
  return out;
};

/** All nodes of the configuration, when the engine provides it. */
const allNodes = (context: Context | undefined): ConfigNode[] => {
  const roots = context?.getAst?.() ?? [];
  return roots.flatMap((root) => [root, ...descendants(root)]);
};

const ifaceStanzas = (context: Context | undefined): ConfigNode[] => allNodes(context).filter(isIfaceStanza);

const isSwitchPortName = (name: string): boolean => /^swp\d+(s\d+)?$/i.test(name);

const isAccessPort = (node: ConfigNode): boolean => settingNode(node, 'bridge-access') !== undefined;

/**
 * A VXLAN device: a traditional VNI stanza (`vxlan-id`), a single VXLAN
 * device (`bridge-vlan-vni-map`), or a stanza named like a VNI.
 */
const isVxlanDevice = (node: ConfigNode): boolean =>
  settingNode(node, 'vxlan-id') !== undefined ||
  settingNode(node, 'bridge-vlan-vni-map') !== undefined ||
  isVniInterface(getInterfaceName(node));

/** MLAG is configured when some stanza (normally peerlink.4094) sets clagd-peer-ip. */
const configHasMlag = (context: Context | undefined): boolean =>
  ifaceStanzas(context).some((n) => settingNode(n, 'clagd-peer-ip') !== undefined);

const configVxlanDevices = (context: Context | undefined): ConfigNode[] =>
  ifaceStanzas(context).filter(isVxlanDevice);

/**
 * CUM-MGMT-001: Management interface should be in management VRF
 *
 * Cumulus Linux enables the management VRF by default: the shipped
 * /etc/network/interfaces puts eth0 in `vrf mgmt`, and the VRF must be named
 * mgmt. An eth0 stanza without that line has been taken out of it.
 */
export const CumulusManagementVrf: IRule = {
  id: 'CUM-MGMT-001',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Security',
    owner: 'SecOps',
    remediation: 'Add "vrf mgmt" under the eth0 interface stanza to isolate management traffic.',
    security: {
      cwe: ['CWE-653'],
    },
    tags: CUMULUS_TAGS('management-plane', 'segmentation'),
  },
  check: (node: ConfigNode): RuleResult => {
    const ifaceName = getInterfaceName(node);
    if (ifaceName.toLowerCase() !== 'eth0') {
      return passResult('CUM-MGMT-001', node, 'Not the management interface.');
    }

    const vrf = settingNode(node, 'vrf');
    const vrfName = settingArgs(vrf)[0];
    if (!vrf || vrfName === undefined) {
      return failResult(
        'CUM-MGMT-001',
        node,
        'warning',
        'Management interface eth0 is not in the management VRF (vrf mgmt).',
        node,
        true
      );
    }
    if (vrfName.toLowerCase() !== 'mgmt') {
      return failResult(
        'CUM-MGMT-001',
        node,
        'warning',
        `Management interface eth0 is in VRF "${vrfName}", not the management VRF "mgmt".`,
        vrf
      );
    }

    return passResult('CUM-MGMT-001', node, 'Management interface eth0 is in the management VRF.');
  },
};

/**
 * CUM-IF-004: Uplink interfaces should keep a jumbo MTU
 *
 * Uplinks are recognised by the swp51-swp59 naming of NVIDIA reference
 * leaf/spine designs. ifupdown2 assigns MTU 9216 by default, so only an
 * explicit lower MTU is reported.
 */
export const CumulusUplinkMtu: IRule = {
  id: 'CUM-IF-004',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Use "mtu 9216" (the ifupdown2 default) on uplink interfaces so they carry VXLAN and jumbo frames.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifaceName = getInterfaceName(node);
    if (!/^swp5\d(s\d+)?$/i.test(ifaceName)) {
      return passResult('CUM-IF-004', node, 'Not an uplink interface.');
    }

    const mtuNode = settingNode(node, 'mtu');
    const mtuText = settingArgs(mtuNode)[0];
    if (!mtuNode || mtuText === undefined) {
      return passResult('CUM-IF-004', node, `Uplink "${ifaceName}" uses the default MTU 9216.`);
    }

    const mtu = parseInteger(mtuText);
    if (mtu === null || mtu < 9000) {
      return failResult(
        'CUM-IF-004',
        node,
        'warning',
        `Uplink "${ifaceName}" MTU ${mtuText} is below the recommended 9216 for VXLAN traffic.`,
        mtuNode
      );
    }

    return passResult('CUM-IF-004', node, `Uplink "${ifaceName}" has MTU ${mtu}.`);
  },
};

/**
 * CUM-IF-005: Root guard on access ports
 *
 * Root guard is the STP restricted role (`mstpctl-portrestrrole yes`); it is
 * off unless set. An access port with BPDU guard already shuts down on any
 * BPDU, so it needs no root guard.
 */
export const CumulusRootGuard: IRule = {
  id: 'CUM-IF-005',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "mstpctl-portrestrrole yes" (root guard) on access ports, or enable BPDU guard ("mstpctl-bpduguard yes").',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifaceName = getInterfaceName(node);
    if (!isSwitchPortName(ifaceName) || !isAccessPort(node)) {
      return passResult('CUM-IF-005', node, 'Not an access switch port.');
    }

    if (isYes(settingValue(node, 'mstpctl-bpduguard'))) {
      return passResult('CUM-IF-005', node, `Access port "${ifaceName}" has BPDU guard enabled.`);
    }

    const restrRole = settingNode(node, 'mstpctl-portrestrrole');
    const value = settingArgs(restrRole)[0]?.toLowerCase();
    if (isYes(value)) {
      return passResult('CUM-IF-005', node, `Access port "${ifaceName}" has root guard configured.`);
    }

    return failResult(
      'CUM-IF-005',
      node,
      'info',
      `Access port "${ifaceName}" has neither root guard (mstpctl-portrestrrole yes) nor BPDU guard.`,
      restrRole ?? node,
      restrRole === undefined
    );
  },
};

/** VLAN ids listed by `bridge-vids` / `bridge-access` values (ranges like 10-20 expanded lazily). */
const vlanListContains = (values: string[], vlan: number): boolean =>
  values.some((value) => {
    const range = value.match(/^(\d+)-(\d+)$/);
    if (range?.[1] && range[2]) {
      return Number(range[1]) <= vlan && vlan <= Number(range[2]);
    }
    return /^\d+$/.test(value) && Number(value) === vlan;
  });

/**
 * CUM-VLAN-003: Avoid VLAN 1 for production traffic
 *
 * Reports `bridge-access 1` and VLAN 1 in `bridge-vids`, each at its line.
 * The bridge PVID defaults to 1; a PVID of 1 alone only sets the native VLAN
 * and is not reported.
 */
export const CumulusAvoidDefaultVlan: IRule = {
  id: 'CUM-VLAN-003',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Security',
    owner: 'SecOps',
    remediation: 'Use custom VLAN IDs (not VLAN 1) for production traffic.',
    security: {
      cwe: ['CWE-1188'],
    },
    tags: CUMULUS_TAGS('vlan-security', 'default-config'),
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const ifaceName = getInterfaceName(node);
    const results: RuleResult[] = [];

    const access = settingNode(node, 'bridge-access');
    if (access && vlanListContains(settingArgs(access), 1)) {
      results.push(
        failResult('CUM-VLAN-003', node, 'warning', `Interface "${ifaceName}" is an access port in default VLAN 1.`, access)
      );
    }

    const vids = settingNode(node, 'bridge-vids');
    if (vids && vlanListContains(settingArgs(vids), 1)) {
      results.push(
        failResult('CUM-VLAN-003', node, 'warning', `Interface "${ifaceName}" carries default VLAN 1 (bridge-vids).`, vids)
      );
    }

    return results.length > 0
      ? results
      : passResult('CUM-VLAN-003', node, 'Interface does not use default VLAN 1 for production traffic.');
  },
};

const isPeerlink4094 = (node: ConfigNode): boolean => getInterfaceName(node).toLowerCase() === 'peerlink.4094';

/**
 * CUM-MLAG-002: MLAG peerlink.4094 should have the required clagd settings
 *
 * The MLAG guide requires the peer link IP, the system MAC and the backup IP
 * (the backup IP's VRF is optional).
 */
export const CumulusMlagPeerConfig: IRule = {
  id: 'CUM-MLAG-002',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'High-Availability',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure clagd-peer-ip, clagd-backup-ip and clagd-sys-mac on the peerlink.4094 interface.',
  },
  check: (node: ConfigNode): RuleResult => {
    if (!isPeerlink4094(node)) {
      return passResult('CUM-MLAG-002', node, 'Not a peerlink.4094 interface.');
    }

    const missing = ['clagd-peer-ip', 'clagd-backup-ip', 'clagd-sys-mac'].filter(
      (keyword) => settingArgs(settingNode(node, keyword)).length === 0
    );
    if (missing.length > 0) {
      return failResult(
        'CUM-MLAG-002',
        node,
        'error',
        `MLAG peerlink.4094 missing required parameters: ${missing.join(', ')}.`,
        node,
        true
      );
    }

    return passResult('CUM-MLAG-002', node, 'MLAG peerlink.4094 has all required clagd parameters.');
  },
};

/**
 * CUM-MLAG-003: MLAG clagd-sys-mac should come from the reserved range
 * 44:38:39:ff:00:00 - 44:38:39:ff:ff:ff.
 */
export const CumulusMlagSysMacRange: IRule = {
  id: 'CUM-MLAG-003',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Use a clagd-sys-mac from the reserved range 44:38:39:ff:00:00 - 44:38:39:ff:ff:ff, unique per MLAG pair.',
  },
  check: (node: ConfigNode): RuleResult => {
    if (!isPeerlink4094(node)) {
      return passResult('CUM-MLAG-003', node, 'Not a peerlink.4094 interface.');
    }

    const sysMac = settingNode(node, 'clagd-sys-mac');
    const mac = settingArgs(sysMac)[0]?.toLowerCase();
    if (!sysMac || mac === undefined) {
      return passResult('CUM-MLAG-003', node, 'clagd-sys-mac not configured (see CUM-MLAG-002).');
    }

    if (!/^44:38:39:ff(:[0-9a-f]{2}){2}$/.test(mac)) {
      return failResult(
        'CUM-MLAG-003',
        node,
        'warning',
        `clagd-sys-mac ${mac} is outside the reserved MLAG range 44:38:39:ff:00:00 - 44:38:39:ff:ff:ff.`,
        sysMac
      );
    }

    return passResult('CUM-MLAG-003', node, 'clagd-sys-mac uses the reserved MLAG MAC range.');
  },
};

/**
 * CUM-MLAG-004: MLAG bonds should have a valid clag-id
 *
 * clag-id takes 1-65535 and must match on both peers; 0 disables MLAG on the
 * bond. Judged on any stanza that sets clag-id, whatever the bond is named.
 */
export const CumulusMlagBondClagId: IRule = {
  id: 'CUM-MLAG-004',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'High-Availability',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure clag-id between 1 and 65535 (0 disables MLAG on the bond). clag-id must match on both MLAG peers.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifaceName = getInterfaceName(node);
    const clagIdNode = settingNode(node, 'clag-id');
    const value = settingArgs(clagIdNode)[0];
    if (!clagIdNode || value === undefined) {
      return passResult('CUM-MLAG-004', node, `Interface "${ifaceName}" has no clag-id.`);
    }

    const clagId = /^\d+$/.test(value) ? Number(value) : null;
    if (clagId === null || clagId > 65535) {
      return failResult(
        'CUM-MLAG-004',
        node,
        'error',
        `Bond "${ifaceName}" has invalid clag-id ${value}. Must be 1-65535 (0 disables MLAG).`,
        clagIdNode
      );
    }

    return passResult('CUM-MLAG-004', node, `Bond "${ifaceName}" clag-id ${clagId} is valid.`);
  },
};

/**
 * CUM-MLAG-005: SVIs on an MLAG pair should use VRR for an active-active gateway
 *
 * Judged only when the configuration has MLAG peering. VRRP is accepted too.
 */
export const CumulusMlagVrr: IRule = {
  id: 'CUM-MLAG-005',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'High-Availability',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "address-virtual <mac> <ip/prefix>" (VRR) for an active-active gateway on the MLAG pair.',
  },
  check: (node: ConfigNode, context?: Context): RuleResult => {
    const ifaceName = getInterfaceName(node);
    if (!isVlanInterface(ifaceName) || !hasAddress(node)) {
      return passResult('CUM-MLAG-005', node, 'Not a VLAN interface with an IP address.');
    }
    if (!configHasMlag(context)) {
      return passResult('CUM-MLAG-005', node, 'No MLAG peering in this configuration.');
    }
    if (settingNode(node, 'address-virtual') || settingNode(node, 'vrrp')) {
      return passResult('CUM-MLAG-005', node, `VLAN SVI "${ifaceName}" has a redundant gateway address.`);
    }

    return failResult(
      'CUM-MLAG-005',
      node,
      'info',
      `VLAN SVI "${ifaceName}" on an MLAG pair has no VRR (address-virtual) for an active-active gateway.`,
      node,
      true
    );
  },
};

interface BgpNeighbor {
  name: string;
  declaredAt: ConfigNode;
  peerGroup?: string;
  ebgp: boolean;
}

// FRR accepts a 32-bit AS in plain form or two 16-bit components in dotted form.
const frrAsNumber = (text: string | undefined): number | undefined => {
  if (!text) return undefined;
  const match = /^(0|[1-9]\d{0,9})(?:\.(0|[1-9]\d{0,4}))?$/.exec(text);
  if (!match?.[1]) return undefined;
  const high = Number(match[1]);
  const low = match[2] === undefined ? undefined : Number(match[2]);
  if (low !== undefined && (high > 65535 || low > 65535)) return undefined;
  const value = low === undefined ? high : high * 65536 + low;
  return value > 0 && value <= 4294967295 ? value : undefined;
};

/** Neighbors (not peer groups) of a router bgp block, with peer-group membership. */
const bgpNeighbors = (node: ConfigNode): { neighbors: BgpNeighbor[]; groups: Set<string>; bfd: Set<string> } => {
  const groups = new Set<string>();
  const bfd = new Set<string>();
  const byName = new Map<string, BgpNeighbor>();
  const localAs = frrAsNumber(node.id.match(/^router\s+bgp\s+(\S+)/i)?.[1]);
  const groupEbgp = new Map<string, boolean>();

  for (const child of node.children) {
    const id = child.id.trim();
    const group = id.match(/^neighbor\s+(\S+)\s+peer-group$/i);
    if (group?.[1]) {
      groups.add(group[1]);
      continue;
    }
    const bfdMatch = id.match(/^neighbor\s+(\S+)\s+bfd(\s|$)/i);
    if (bfdMatch?.[1]) {
      bfd.add(bfdMatch[1]);
      continue;
    }
    const member = id.match(/^neighbor\s+(\S+)\s+(?:interface\s+(?:v6only\s+)?)?peer-group\s+(\S+)/i);
    const remote = id.match(/^neighbor\s+(\S+)\s+(?:interface\s+(?:v6only\s+)?)?remote-as\s+(\S+)/i);
    const name = member?.[1] ?? remote?.[1];
    if (!name) continue;

    const remoteAs = remote?.[2]?.toLowerCase();
    const remoteNumber = frrAsNumber(remoteAs);
    const ebgp = remoteAs === 'external' || (localAs !== undefined && remoteNumber !== undefined && remoteNumber !== localAs);
    if (groups.has(name)) {
      if (remote) groupEbgp.set(name, ebgp);
      continue;
    }
    const existing = byName.get(name);
    const entry: BgpNeighbor = existing ?? { name, declaredAt: child, ebgp: false };
    if (member?.[2]) entry.peerGroup = member[2];
    if (remote) entry.ebgp = ebgp;
    byName.set(name, entry);
  }

  const neighbors = [...byName.values()].map((n) => ({
    ...n,
    ebgp: n.ebgp || (n.peerGroup !== undefined && groupEbgp.get(n.peerGroup) === true),
  }));
  return { neighbors, groups, bfd };
};

/**
 * CUM-BGP-004: BGP neighbors should use BFD for fast failure detection
 *
 * BFD is opt-in per neighbor or peer group (`neighbor <name> bfd`). Reports
 * each neighbor that has BFD neither itself nor through its peer group.
 */
export const CumulusBgpBfd: IRule = {
  id: 'CUM-BGP-004',
  selector: 'router bgp',
  vendor: 'cumulus-linux',
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "neighbor <neighbor|peer-group> bfd" for fast failure detection.',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const { neighbors, bfd } = bgpNeighbors(node);
    if (neighbors.length === 0) {
      return passResult('CUM-BGP-004', node, 'No BGP neighbors configured.');
    }

    const results = neighbors
      .filter((n) => !bfd.has(n.name) && !(n.peerGroup !== undefined && bfd.has(n.peerGroup)))
      .map((n) =>
        failResult('CUM-BGP-004', node, 'info', `BGP neighbor ${n.name} has no BFD for fast failure detection.`, n.declaredAt)
      );

    return results.length > 0 ? results : passResult('CUM-BGP-004', node, 'All BGP neighbors have BFD enabled.');
  },
};

/**
 * CUM-BGP-005: BGP multipath should stay enabled for ECMP
 *
 * Cumulus Linux enables BGP multipath with 64 paths by default; `maximum-paths
 * 1` disables it and is reported at its line. Paths from different neighbor
 * ASes are only combined with `bgp bestpath as-path multipath-relax`, whose
 * default the Cumulus guide does not state, so its absence with eBGP
 * neighbors is an info hint.
 */
export const CumulusBgpMultipath: IRule = {
  id: 'CUM-BGP-005',
  selector: 'router bgp',
  vendor: 'cumulus-linux',
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation:
      'Keep BGP multipath enabled (remove "maximum-paths 1") and add "bgp bestpath as-path multipath-relax" to load balance across eBGP neighbors in different ASes.',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const { neighbors } = bgpNeighbors(node);
    if (neighbors.length === 0) {
      return passResult('CUM-BGP-005', node, 'No BGP neighbors configured.');
    }

    const results: RuleResult[] = descendants(node)
      .filter((child) => /^maximum-paths\s+(ibgp\s+)?1$/i.test(child.id.trim()))
      .map((child) =>
        failResult('CUM-BGP-005', node, 'info', `"${child.id.trim()}" disables BGP multipath (ECMP).`, child)
      );

    const relax = node.children.some((child) => /^bgp\s+bestpath\s+as-path\s+multipath-relax\b/i.test(child.id.trim()));
    if (!relax && neighbors.some((n) => n.ebgp)) {
      results.push(
        failResult(
          'CUM-BGP-005',
          node,
          'info',
          'BGP has eBGP neighbors but no "bgp bestpath as-path multipath-relax"; paths from different neighbor ASes are not load balanced.',
          node,
          true
        )
      );
    }

    return results.length > 0 ? results : passResult('CUM-BGP-005', node, 'BGP multipath is enabled for load balancing.');
  },
};

/**
 * CUM-EVPN-001: VXLAN needs a local tunnel IP
 *
 * Judged on the loopback when the configuration has VXLAN devices. The tunnel
 * IP may sit on the loopback or on the VXLAN devices.
 */
export const CumulusEvpnLoopbackTunnelip: IRule = {
  id: 'CUM-EVPN-001',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "vxlan-local-tunnelip <loopback-ip>" on the lo interface for VXLAN.',
  },
  check: (node: ConfigNode, context?: Context): RuleResult => {
    if (!isLoopback(getInterfaceName(node))) {
      return passResult('CUM-EVPN-001', node, 'Not a loopback interface.');
    }
    const vxlanDevices = configVxlanDevices(context);
    if (vxlanDevices.length === 0) {
      return passResult('CUM-EVPN-001', node, 'No VXLAN devices in this configuration.');
    }
    if ([node, ...vxlanDevices].some((n) => settingNode(n, 'vxlan-local-tunnelip'))) {
      return passResult('CUM-EVPN-001', node, 'VXLAN local tunnel IP is configured.');
    }

    return failResult(
      'CUM-EVPN-001',
      node,
      'warning',
      'VXLAN devices are configured but the loopback has no vxlan-local-tunnelip.',
      node,
      true
    );
  },
};

/**
 * CUM-EVPN-002: VXLAN devices should suppress ARP/ND, not learn MACs, and use BPDU guard
 *
 * ARP suppression is on by default, so only an explicit "off" is reported.
 * The defaults of bridge-learning and BPDU guard on VXLAN devices are not
 * documented (ifupdown2 policy can set the latter), so their absence is an
 * info hint. Static VXLAN (vxlan-remoteip) relies on data-plane learning and
 * is not asked to turn it off.
 */
export const CumulusVniSecuritySettings: IRule = {
  id: 'CUM-EVPN-002',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation:
      'Set bridge-arp-nd-suppress on, bridge-learning off and mstpctl-bpduguard yes on EVPN VXLAN interfaces.',
    security: {
      cwe: ['CWE-284'],
    },
    tags: CUMULUS_TAGS('vxlan-security', 'evpn'),
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const ifaceName = getInterfaceName(node);
    if (!isVxlanDevice(node)) {
      return passResult('CUM-EVPN-002', node, 'Not a VXLAN interface.');
    }

    const results: RuleResult[] = [];
    const absent: string[] = [];

    const suppress = settingNode(node, 'bridge-arp-nd-suppress');
    if (suppress && isNo(settingArgs(suppress)[0]?.toLowerCase())) {
      results.push(failResult('CUM-EVPN-002', node, 'warning', `VNI "${ifaceName}" has ARP/ND suppression turned off.`, suppress));
    }

    if (!settingNode(node, 'vxlan-remoteip')) {
      const learning = settingNode(node, 'bridge-learning');
      const value = settingArgs(learning)[0]?.toLowerCase();
      if (!learning || value === undefined) {
        absent.push('bridge-learning off');
      } else if (!isNo(value)) {
        results.push(failResult('CUM-EVPN-002', node, 'warning', `VNI "${ifaceName}" has MAC learning on (bridge-learning ${value}).`, learning));
      }
    }

    const guard = settingNode(node, 'mstpctl-bpduguard');
    const guardValue = settingArgs(guard)[0]?.toLowerCase();
    if (!guard || guardValue === undefined) {
      absent.push('mstpctl-bpduguard yes');
    } else if (!isYes(guardValue)) {
      results.push(failResult('CUM-EVPN-002', node, 'warning', `VNI "${ifaceName}" has BPDU guard disabled.`, guard));
    }

    if (absent.length > 0) {
      results.push(
        failResult('CUM-EVPN-002', node, 'info', `VNI "${ifaceName}" does not set ${absent.join(', ')}; set them explicitly.`, node, true)
      );
    }

    return results.length > 0 ? results : passResult('CUM-EVPN-002', node, `VNI "${ifaceName}" has proper security settings.`);
  },
};

/**
 * CUM-EVPN-003: VXLAN devices should filter BPDUs
 *
 * The default is not documented (ifupdown2 policy can set it), so an absent
 * mstpctl-portbpdufilter is an info hint; an explicit "no" is reported at its line.
 */
export const CumulusVniBpduFilter: IRule = {
  id: 'CUM-EVPN-003',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "mstpctl-portbpdufilter yes" on VXLAN interfaces so BPDUs do not cross the overlay.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifaceName = getInterfaceName(node);
    if (!isVxlanDevice(node)) {
      return passResult('CUM-EVPN-003', node, 'Not a VXLAN interface.');
    }

    const filter = settingNode(node, 'mstpctl-portbpdufilter');
    const value = settingArgs(filter)[0]?.toLowerCase();
    if (isYes(value)) {
      return passResult('CUM-EVPN-003', node, `VNI "${ifaceName}" has BPDU filter enabled.`);
    }

    return failResult(
      'CUM-EVPN-003',
      node,
      'info',
      filter
        ? `VNI "${ifaceName}" has BPDU filter disabled; BPDUs can cross the VXLAN overlay.`
        : `VNI "${ifaceName}" does not set mstpctl-portbpdufilter yes; set it explicitly.`,
      filter ?? node,
      filter === undefined
    );
  },
};

/**
 * CUM-EVPN-004: VNI interfaces should have vxlan-id configured
 */
export const CumulusVniVxlanId: IRule = {
  id: 'CUM-EVPN-004',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'Network-Segmentation',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "vxlan-id <id>" on VNI interfaces.',
  },
  check: (node: ConfigNode): RuleResult => {
    const ifaceName = getInterfaceName(node);
    if (!isVniInterface(ifaceName)) {
      return passResult('CUM-EVPN-004', node, 'Not a VNI interface.');
    }
    if (settingNode(node, 'vxlan-id') || settingNode(node, 'bridge-vlan-vni-map')) {
      return passResult('CUM-EVPN-004', node, `VNI "${ifaceName}" has a VXLAN id.`);
    }

    return failResult('CUM-EVPN-004', node, 'error', `VNI "${ifaceName}" missing vxlan-id configuration.`, node, true);
  },
};

/**
 * CUM-EVPN-005: MLAG with VXLAN needs an anycast VTEP IP
 *
 * Judged on the loopback when the configuration has both MLAG peering and
 * VXLAN devices (VXLAN active-active mode).
 */
export const CumulusEvpnAnycastIp: IRule = {
  id: 'CUM-EVPN-005',
  selector: 'iface',
  vendor: 'cumulus-linux',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "clagd-vxlan-anycast-ip <ip>" on the loopback for MLAG with VXLAN (active-active mode).',
  },
  check: (node: ConfigNode, context?: Context): RuleResult => {
    if (!isLoopback(getInterfaceName(node))) {
      return passResult('CUM-EVPN-005', node, 'Not a loopback interface.');
    }
    if (configVxlanDevices(context).length === 0 || !configHasMlag(context)) {
      return passResult('CUM-EVPN-005', node, 'Not an MLAG pair with VXLAN.');
    }
    if (settingNode(node, 'clagd-vxlan-anycast-ip')) {
      return passResult('CUM-EVPN-005', node, 'Loopback has the MLAG VXLAN anycast IP.');
    }

    return failResult(
      'CUM-EVPN-005',
      node,
      'info',
      'MLAG with VXLAN is configured but the loopback has no clagd-vxlan-anycast-ip.',
      node,
      true
    );
  },
};

const MAX_EXPANDED_INTERFACES = 4096;

/** Expand an NVUE interface list such as "swp1-4,swp6" into lower-case names. */
const expandInterfaceList = (list: string): string[] => {
  const names: string[] = [];
  for (const part of list.toLowerCase().split(',')) {
    const range = part.match(/^([a-z_]+)(\d+)-(\d+)$/);
    if (range?.[1] && range[2] && range[3]) {
      const start = Number(range[2]);
      const end = Number(range[3]);
      for (let i = start; i <= end && names.length < MAX_EXPANDED_INTERFACES; i++) {
        names.push(`${range[1]}${i}`);
      }
    } else if (part !== '') {
      names.push(part);
    }
  }
  return names;
};

/** Interfaces with storm control set by NVUE or in switchd.conf (a value of 0 disables it). */
const stormControlInterfaces = (context: Context | undefined): Set<string> => {
  const names = new Set<string>();
  for (const n of allNodes(context)) {
    const id = n.id.trim();
    const nvue = id.match(/^nv\s+set\s+interface\s+(\S+)\s+storm-control\s+(?:broadcast|multicast|unknown-unicast)\s+(\d+)(?=\s|$)/i);
    const switchd = id.match(/^interface\.([^.\s]+)\.storm_control\.(?:broadcast|multicast|unknown_unicast)\s*=\s*(\d+)(?=\s|$)/i);
    const list = nvue?.[1] ?? switchd?.[1];
    const rate = nvue?.[2] ?? switchd?.[2];
    if (list && rate && Number(rate) > 0) {
      for (const name of expandInterfaceList(list)) names.add(name);
    }
  }
  return names;
};

/**
 * CUM-DATA-001: Access ports should have storm control
 *
 * Storm control is set with NVUE (`nv set interface <if> storm-control ...`)
 * or in /etc/cumulus/switchd.conf, never in /etc/network/interfaces, so the
 * rule reads NVUE access-port assignments and looks for those settings.
 */
export const CumulusStormControl: IRule = {
  id: 'CUM-DATA-001',
  selector: 'nv set interface',
  vendor: 'cumulus-linux',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Network Security',
    owner: 'SecOps',
    remediation:
      'Configure storm control on access ports, e.g. "nv set interface <port> storm-control broadcast 400" (or interface.<port>.storm_control.* in /etc/cumulus/switchd.conf).',
    security: {
      cwe: ['CWE-400'],
    },
    tags: CUMULUS_TAGS('dos-protection', 'storm-control'),
  },
  check: (node: ConfigNode, context?: Context): RuleResult => {
    const access = node.id.trim().match(/^nv\s+set\s+interface\s+(\S+)\s+bridge\s+domain\s+\S+\s+access\s+\d+/i);
    if (!access?.[1]) {
      return passResult('CUM-DATA-001', node, 'Not an access-port assignment.');
    }

    const covered = stormControlInterfaces(context);
    const missing = expandInterfaceList(access[1]).filter((name) => !covered.has(name));
    if (missing.length > 0) {
      return failResult(
        'CUM-DATA-001',
        node,
        'info',
        `Access port(s) ${missing.join(', ')} have no storm control configured.`,
        node,
        true
      );
    }

    return passResult('CUM-DATA-001', node, 'Access port(s) have storm control configured.');
  },
};

// ============================================================================
// Secret storage
// ============================================================================

/**
 * CUM-SEC-001: NVUE secret encryption must not be disabled (Cumulus Linux).
 *
 * From Cumulus Linux 5.10 NVUE encrypts the RADIUS and TACACS+ secrets, BGP
 * peer passwords, OSPF MD5 keys and SNMP strings it saves in startup.yaml.
 * "nv set system security encryption db state disabled" turns that off.
 * Secrets in FRR and Linux files have no encrypted form and are not judged.
 */
export const CumulusSecretEncryption: IRule = {
  id: 'CUM-SEC-001',
  vendor: 'cumulus-linux',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'NVUE secret encryption ("system security encryption db") must not be disabled',
    remediation:
      'Run "nv set system security encryption db state enabled" and "nv config apply", so NVUE stores RADIUS/TACACS+ secrets, BGP peer passwords, OSPF MD5 keys and SNMP strings encrypted in startup.yaml (Cumulus Linux 5.10 and later).',
    security: {
      cwe: ['CWE-256'],
    },
    tags: [
      { type: 'general', label: 'password-storage' },
      { type: 'general', label: 'cleartext' },
      { type: 'general', label: 'encryption' },
    ],
  },
  scope: 'config',
  check: judgeWholeConfig('CUM-SEC-001', 'NVUE secret encryption is not disabled.', (ast) => {
    const findings: SecretFinding[] = [];
    walkStatements(ast, (node) => {
      if (/^nv\s+set\s+system\s+security\s+encryption\s+db\s+state\s+disabled\b/i.test(node.id)) {
        findings.push({
          node,
          level: 'warning',
          message:
            'NVUE secret encryption is disabled: secrets are saved in plain text in startup.yaml. Run "nv set system security encryption db state enabled".',
          masked: node.id,
        });
      }
    });
    return findings;
  }),
};

// ============================================================================
// SNMP
// ============================================================================

/**
 * NVUE read-only community command; group 1 is the community as written.
 * `service snmp-server` up to Cumulus Linux 5.10, `system snmp-server` from 5.11.
 */
const NVUE_READONLY_COMMUNITY = /^nv\s+set\s+(?:system|service)\s+snmp-server\s+readonly-community(?:-v6)?\s+(\S+)/i;

/**
 * CUM-SNMP-001: An SNMP community must not be named `public` or `private`.
 *
 * Reads NVUE commands only (`nv config show -o commands`); NCLU and
 * startup.yaml are not read. One finding per community, at its line. The
 * message is built from the name as written so the engine's secret mask
 * applies to it.
 */
export const CumulusSnmpDefaultCommunity: IRule = {
  id: 'CUM-SNMP-001',
  vendor: 'cumulus-linux',
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Remove the community ("nv unset system snmp-server readonly-community <name>"), set a unique one restricted with "access <prefix>" (not "any"), or use SNMPv3 users ("nv set system snmp-server username ...").',
    security: {
      cwe: ['CWE-798'],
    },
    tags: [
      { type: 'general', label: 'cleartext' },
      { type: 'general', label: 'snmp' },
    ],
  },
  scope: 'config',
  check: judgeWholeConfig('CUM-SNMP-001', 'No SNMP community uses a well-known name.', (ast, _scope, context) => {
    const findings: SecretFinding[] = [];
    walkStatements(ast, (node) => {
      const value = NVUE_READONLY_COMMUNITY.exec(node.id)?.[1];
      if (!value) return;
      const name = value.replace(/^(['"])(.*)\1$/, '$2');
      const lower = name.toLowerCase();
      if (lower !== 'public' && lower !== 'private') return;
      findings.push({
        node,
        level: 'error',
        message: `SNMP community "${name}" is a well-known default (NVUE "readonly-community"). Use a unique string restricted with "access <prefix>", or SNMPv3.`,
        masked: maskSecretLine(node, context),
      });
    });
    return findings;
  }),
};

// ============================================================================
// Export all Cumulus rules
// ============================================================================

export const allCumulusRules: IRule[] = [
  CumulusInterfaceDescription,
  CumulusBpduGuard,
  CumulusPortAdminEdge,
  CumulusBridgeVlans,
  CumulusBridgePorts,
  CumulusBondSlaves,
  CumulusBondClagId,
  CumulusVlanAddress,
  CumulusVlanRawDevice,
  CumulusBgpRouterId,
  CumulusBgpNeighbors,
  CumulusBgpUnnumbered,
  CumulusPeerlinkMtu,
  CumulusNcluCommit,
  CumulusNvueApply,
  CumulusLoopbackAddress,
  // Ported rules
  CumulusManagementVrf,
  CumulusUplinkMtu,
  CumulusRootGuard,
  CumulusAvoidDefaultVlan,
  CumulusMlagPeerConfig,
  CumulusMlagSysMacRange,
  CumulusMlagBondClagId,
  CumulusMlagVrr,
  CumulusBgpBfd,
  CumulusBgpMultipath,
  CumulusEvpnLoopbackTunnelip,
  CumulusVniSecuritySettings,
  CumulusVniBpduFilter,
  CumulusVniVxlanId,
  CumulusEvpnAnycastIp,
  CumulusStormControl,
  CumulusSecretEncryption,
  CumulusSnmpDefaultCommunity,
];
