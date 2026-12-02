// packages/rules-default/src/extreme/voss-rules.ts
// Extreme Networks VOSS (VSP Operating System Software) specific rules

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context, Tag } from '@sentriflow/core';
import { equalsIgnoreCase, parseInteger, locOf } from '@sentriflow/core';
import {
  hasChildCommand,
  getChildCommand,
  isVossVlanCreate,
  getVossVlanId,
  hasVossSpbm,
  hasVossIsis,
  hasVossVlanIsid,
  getVossVlanIsid,
  isVossGigabitEthernet,
  isVossMlt,
  getVossMltId,
  isVossShutdown,
  hasVossSnmpName,
  getVossSnmpName,
  hasVossNtp,
  hasVossLogging,
  hasVossSsh,
  hasVossLacp,
  hasVossDvr,
  hasVossCfm,
  getVossDefaultVlan,
} from '@sentriflow/core/helpers/extreme';

// ============================================================================
// System Configuration Rules
// ============================================================================

/**
 * VOSS-SYS-001: SNMP server name must be configured
 */
export const VossSysNameRequired: IRule = {
  id: 'VOSS-SYS-001',
  selector: 'snmp-server name',
  vendor: 'extreme-voss',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure system name: snmp-server name "<name>"',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (/^snmp-server\s+name\s+/i.test(node.id)) {
      const match = node.id.match(/name\s+["']?([^"'\s]+)["']?/i);
      const sysname = match ? match[1] : 'configured';
      return {
        passed: true,
        message: `System name is configured: ${sysname}`,
        ruleId: 'VOSS-SYS-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: false,
      message: 'System name is not configured. Device identification is important.',
      ruleId: 'VOSS-SYS-001',
      nodeId: node.id,
      level: 'warning',
      loc: node.loc,
    };
  },
};

/**
 * VOSS-SYS-002: NTP must be configured for time synchronization
 */
export const VossNtpRequired: IRule = {
  id: 'VOSS-SYS-002',
  selector: 'ntp server',
  vendor: 'extreme-voss',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure NTP server: ntp server <ip-address>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (/^ntp\s+server\s+/i.test(node.id)) {
      return {
        passed: true,
        message: 'NTP server is configured.',
        ruleId: 'VOSS-SYS-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: false,
      message: 'NTP server is not configured. Time synchronization is critical.',
      ruleId: 'VOSS-SYS-002',
      nodeId: node.id,
      level: 'warning',
      loc: node.loc,
    };
  },
};

/**
 * VOSS-SYS-003: Logging should be configured
 */
export const VossLoggingRequired: IRule = {
  id: 'VOSS-SYS-003',
  selector: 'logging',
  vendor: 'extreme-voss',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure logging: logging host <ip-address>',
    security: {
      cwe: ['CWE-778'],
    },
    tags: [
      { type: 'general', label: 'logging' },
      { type: 'general', label: 'monitoring' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (/^logging\s+(host|server)\s+/i.test(node.id)) {
      return {
        passed: true,
        message: 'Remote logging is configured.',
        ruleId: 'VOSS-SYS-003',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: false,
      message: 'Remote logging is not configured. Centralized logging is recommended.',
      ruleId: 'VOSS-SYS-003',
      nodeId: node.id,
      level: 'warning',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Security Rules
// ============================================================================

/**
 * VOSS-SEC-001: SSH should be enabled
 */
export const VossSshEnabled: IRule = {
  id: 'VOSS-SEC-001',
  selector: 'ssh',
  vendor: 'extreme-voss',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable SSH: ssh / no shutdown',
    security: {
      cwe: ['CWE-319'],
    },
    tags: [
      { type: 'general', label: 'encryption' },
      { type: 'general', label: 'management-plane' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (/^ssh\s+/i.test(node.id) || equalsIgnoreCase(node.id, 'ssh')) {
      // Check for explicit shutdown
      const isShut = node.children.some((child) =>
        equalsIgnoreCase(child.id, 'shutdown')
      );
      const hasNoShut = node.children.some((child) =>
        equalsIgnoreCase(child.id, 'no shutdown')
      );

      if (isShut && !hasNoShut) {
        return {
          passed: false,
          message: 'SSH is configured but shutdown.',
          ruleId: 'VOSS-SEC-001',
          nodeId: node.id,
          level: 'warning',
          loc: node.loc,
        };
      }

      return {
        passed: true,
        message: 'SSH is configured.',
        ruleId: 'VOSS-SEC-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: false,
      message: 'SSH is not configured. Secure management is recommended.',
      ruleId: 'VOSS-SEC-001',
      nodeId: node.id,
      level: 'warning',
      loc: node.loc,
    };
  },
};

// ============================================================================
// VLAN Rules
// ============================================================================

/**
 * VOSS-VLAN-001: VLAN should have I-SID for Fabric Connect
 */
export const VossVlanIsidRequired: IRule = {
  id: 'VOSS-VLAN-001',
  selector: 'vlan create',
  vendor: 'extreme-voss',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure I-SID for VLAN: vlan i-sid <vlan-id> <isid>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isVossVlanCreate(node)) {
      return {
        passed: true,
        message: 'Not a VLAN create command.',
        ruleId: 'VOSS-VLAN-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const vlanId = getVossVlanId(node);
    if (!vlanId) {
      return {
        passed: false,
        message: 'Unable to determine VLAN ID.',
        ruleId: 'VOSS-VLAN-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    // Check if SPBM VLAN (b-vid) - these don't need I-SID
    if (/type\s+spbm-bvlan/i.test(node.id)) {
      return {
        passed: true,
        message: `VLAN ${vlanId} is a SPBM B-VID (I-SID not required).`,
        ruleId: 'VOSS-VLAN-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // For Fabric Connect, VLANs should have I-SID
    // This is informational since I-SID might be configured elsewhere
    return {
      passed: true,
      message: `VLAN ${vlanId} created. Ensure I-SID is configured for Fabric Connect.`,
      ruleId: 'VOSS-VLAN-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * VOSS-VLAN-002: VLAN I-SID should be within valid range
 */
export const VossVlanIsidRange: IRule = {
  id: 'VOSS-VLAN-002',
  selector: 'vlan i-sid',
  vendor: 'extreme-voss',
  category: 'Network-Segmentation',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Use I-SID within valid range (256 - 16777214)',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const match = node.id.match(/vlan\s+i-sid\s+\d+\s+(\d+)/i);
    const isidStr = match?.[1];
    if (!isidStr) {
      return {
        passed: true,
        message: 'Not a VLAN I-SID command.',
        ruleId: 'VOSS-VLAN-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const isid = parseInteger(isidStr);
    // I-SID range: 256 to 16777214 (0x100 to 0xFFFFFE)
    if (isid === null || isid < 256 || isid > 16777214) {
      return {
        passed: false,
        message: `I-SID ${isid} is outside valid range (256-16777214).`,
        ruleId: 'VOSS-VLAN-002',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `I-SID ${isid} is within valid range.`,
      ruleId: 'VOSS-VLAN-002',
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
 * VOSS-INT-001: GigabitEthernet interfaces should have default-vlan-id
 */
export const VossInterfaceDefaultVlan: IRule = {
  id: 'VOSS-INT-001',
  selector: 'interface GigabitEthernet',
  vendor: 'extreme-voss',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure default VLAN: default-vlan-id <vlan-id>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isVossGigabitEthernet(node)) {
      return {
        passed: true,
        message: 'Not a GigabitEthernet interface.',
        ruleId: 'VOSS-INT-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Skip shutdown interfaces
    if (isVossShutdown(node)) {
      return {
        passed: true,
        message: 'Interface is shutdown.',
        ruleId: 'VOSS-INT-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const defaultVlan = getVossDefaultVlan(node);
    if (!defaultVlan) {
      return {
        passed: false,
        message: 'Interface has no default-vlan-id configured.',
        ruleId: 'VOSS-INT-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Interface has default-vlan-id ${defaultVlan}.`,
      ruleId: 'VOSS-INT-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * VOSS-INT-002: Active interfaces should not be shutdown
 */
export const VossInterfaceNoShutdown: IRule = {
  id: 'VOSS-INT-002',
  selector: 'interface GigabitEthernet',
  vendor: 'extreme-voss',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable interface: no shutdown',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isVossGigabitEthernet(node)) {
      return {
        passed: true,
        message: 'Not a GigabitEthernet interface.',
        ruleId: 'VOSS-INT-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (isVossShutdown(node)) {
      return {
        passed: false,
        message: 'Interface is administratively shutdown.',
        ruleId: 'VOSS-INT-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Interface is not shutdown.',
      ruleId: 'VOSS-INT-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// MLT (Multi-Link Trunk) Rules
// ============================================================================

/**
 * VOSS-MLT-001: MLT should have LACP enabled
 */
export const VossMltLacp: IRule = {
  id: 'VOSS-MLT-001',
  selector: 'interface mlt',
  vendor: 'extreme-voss',
  category: 'Link-Aggregation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable LACP on MLT: lacp enable',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isVossMlt(node)) {
      return {
        passed: true,
        message: 'Not an MLT interface.',
        ruleId: 'VOSS-MLT-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const mltId = getVossMltId(node);
    if (!hasVossLacp(node)) {
      return {
        passed: false,
        message: `MLT ${mltId} does not have LACP enabled. Dynamic LACP is recommended.`,
        ruleId: 'VOSS-MLT-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `MLT ${mltId} has LACP enabled.`,
      ruleId: 'VOSS-MLT-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// SPBM / Fabric Connect Rules
// ============================================================================

/**
 * VOSS-SPBM-001: SPBM should have B-VIDs configured
 */
export const VossSpbmBvid: IRule = {
  id: 'VOSS-SPBM-001',
  selector: 'spbm',
  vendor: 'extreme-voss',
  category: 'Routing',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure SPBM B-VIDs: spbm <instance> b-vid <primary>-<secondary> primary <primary>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!/^spbm\s+\d+\s+b-vid\s+/i.test(node.id)) {
      return {
        passed: true,
        message: 'Not an SPBM B-VID configuration.',
        ruleId: 'VOSS-SPBM-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'SPBM B-VIDs are configured.',
      ruleId: 'VOSS-SPBM-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * VOSS-SPBM-002: SPBM should have nick-name configured
 */
export const VossSpbmNickname: IRule = {
  id: 'VOSS-SPBM-002',
  selector: 'spbm',
  vendor: 'extreme-voss',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure SPBM nick-name: spbm <instance> nick-name <x.xx.xx>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!/^spbm\s+\d+\s+nick-name\s+/i.test(node.id)) {
      return {
        passed: true,
        message: 'Not an SPBM nick-name configuration.',
        ruleId: 'VOSS-SPBM-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Validate nick-name format (x.xx.xx where x is 1-15, xx is 00-ff)
    const match = node.id.match(/nick-name\s+(\d+)\.([0-9a-f]{2})\.([0-9a-f]{2})/i);
    if (!match) {
      return {
        passed: false,
        message: 'SPBM nick-name format is invalid. Use format: x.xx.xx',
        ruleId: 'VOSS-SPBM-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `SPBM nick-name is configured: ${match[0]}`,
      ruleId: 'VOSS-SPBM-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// ISIS Rules
// ============================================================================

/**
 * VOSS-ISIS-001: ISIS should not be shutdown for Fabric Connect
 */
export const VossIsisEnabled: IRule = {
  id: 'VOSS-ISIS-001',
  selector: 'router isis',
  vendor: 'extreme-voss',
  category: 'Routing',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable ISIS: router isis / no shutdown',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!/^router\s+isis/i.test(node.id)) {
      return {
        passed: true,
        message: 'Not an ISIS router configuration.',
        ruleId: 'VOSS-ISIS-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const isShut = node.children.some((child) =>
      equalsIgnoreCase(child.id, 'shutdown')
    );
    const hasNoShut = node.children.some((child) =>
      equalsIgnoreCase(child.id, 'no shutdown')
    );

    if (isShut && !hasNoShut) {
      return {
        passed: false,
        message: 'ISIS is shutdown. Enable for Fabric Connect operation.',
        ruleId: 'VOSS-ISIS-001',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'ISIS is enabled.',
      ruleId: 'VOSS-ISIS-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * VOSS-ISIS-002: ISIS should have SPBM configuration
 */
export const VossIsisSpbm: IRule = {
  id: 'VOSS-ISIS-002',
  selector: 'router isis',
  vendor: 'extreme-voss',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure SPBM under ISIS: spbm <instance> b-vid <vids> primary <vid>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!/^router\s+isis/i.test(node.id)) {
      return {
        passed: true,
        message: 'Not an ISIS router configuration.',
        ruleId: 'VOSS-ISIS-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const hasSpbm = node.children.some((child) =>
      /^spbm\s+\d+/i.test(child.id)
    );

    if (!hasSpbm) {
      return {
        passed: false,
        message: 'ISIS does not have SPBM configuration. Required for Fabric Connect.',
        ruleId: 'VOSS-ISIS-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'ISIS has SPBM configuration.',
      ruleId: 'VOSS-ISIS-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// DVR Rules
// ============================================================================

/**
 * VOSS-DVR-001: DVR domain-id should be configured for DVR nodes
 */
export const VossDvrDomainId: IRule = {
  id: 'VOSS-DVR-001',
  selector: 'dvr',
  vendor: 'extreme-voss',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure DVR domain-id: dvr domain-id <id>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!/^dvr\s+(leaf|controller)/i.test(node.id)) {
      // Only check DVR leaf/controller nodes
      return {
        passed: true,
        message: 'Not a DVR node configuration.',
        ruleId: 'VOSS-DVR-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'DVR node is configured. Ensure domain-id is set.',
      ruleId: 'VOSS-DVR-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Rules ported from the former commercial set (decision 0001 S3b)
// ============================================================================
//
// These read a VOSS / Fabric Engine running configuration: global commands are
// flat lines, and `interface ...` / `router ...` blocks run until `exit`
// (`show running-config` does not indent them). The parser nests flat lines
// under the preceding block starter, and some lines inside a block (`ip vrrp`)
// start blocks of their own, so these rules read the lines in file order and
// rebuild the blocks from the `exit` lines instead of relying on the tree.
//
// Settings that are absent are judged by the VOSS default recorded in
// docs/vendor-defaults.md (VOSS 9.1 command reference). Whole-configuration
// checks report once, at the first line of the file; such findings are
// marked `absent` because that line does not identify them.

const VOSS_TAGS = (...labels: string[]): Tag[] => labels.map((label) => ({ type: 'general', label }));

/** One `interface ...` or `router ...` block, header line first. */
interface VossBlock {
  header: ConfigNode;
  lines: ConfigNode[];
}

interface VossIndex {
  /** Every configuration line in file order (no virtual roots). */
  lines: ConfigNode[];
  /** Lines outside interface/router blocks. */
  global: ConfigNode[];
  blocks: VossBlock[];
  /** The first configuration line: the anchor of whole-configuration findings. */
  first: ConfigNode | undefined;
}

const vossIndexCache = new WeakMap<ConfigNode[], VossIndex>();

const cmdOf = (node: ConfigNode): string => node.id.trim();

/**
 * Lines that enter a configuration mode closed by `exit`. `router isis enable`
 * and the like are global commands, not mode entries.
 */
const isBlockHeader = (text: string): boolean =>
  /^(interface|logical-intf|route-map)\s+\S+/i.test(text) ||
  /^mgmt\s+(clip|oob|vlan)\b/i.test(text) ||
  /^i-sid\s+\d+/i.test(text) ||
  (/^router\s+\S+/i.test(text) && !/\s+enable$/i.test(text));

const isBlockEnd = (text: string): boolean => /^(exit|end|back)$/i.test(text);

const buildVossIndex = (roots: ConfigNode[]): VossIndex => {
  const lines: ConfigNode[] = [];
  const walk = (node: ConfigNode): void => {
    if (node.type !== 'virtual_root') lines.push(node);
    for (const child of node.children) walk(child);
  };
  for (const root of roots) walk(root);
  lines.sort((a, b) => a.loc.startLine - b.loc.startLine);

  const global: ConfigNode[] = [];
  const blocks: VossBlock[] = [];
  let current: VossBlock | undefined;
  for (const line of lines) {
    const text = cmdOf(line);
    if (isBlockHeader(text)) {
      current = { header: line, lines: [] };
      blocks.push(current);
    } else if (isBlockEnd(text)) {
      current = undefined;
    } else if (current) {
      current.lines.push(line);
    } else {
      global.push(line);
    }
  }
  return { lines, global, blocks, first: lines[0] };
};

const vossIndexOf = (context: Context | undefined): VossIndex | undefined => {
  const roots = context?.getAst?.();
  if (!roots) return undefined;
  let index = vossIndexCache.get(roots);
  if (!index) {
    index = buildVossIndex(roots);
    vossIndexCache.set(roots, index);
  }
  return index;
};

/** Splits a VOSS line into words, keeping a double-quoted string as one word. */
const vossWords = (node: ConfigNode): string[] =>
  (cmdOf(node).match(/"[^"]*"|\S+/g) ?? []).map((w) => w.replace(/^"(.*)"$/, '$1'));

/** Lines matching `pattern`, in file order. */
const linesMatching = (lines: readonly ConfigNode[], pattern: RegExp): ConfigNode[] =>
  lines.filter((line) => pattern.test(cmdOf(line)));

/**
 * State of an on/off command: the last of `<cmd>`, `no <cmd>` and
 * `default <cmd>` wins. Returns that line, or undefined when absent.
 */
const lastToggle = (lines: readonly ConfigNode[], cmd: string): { on: boolean; node: ConfigNode } | undefined => {
  const words = cmd.trim().split(/\s+/).join('\\s+');
  const pattern = new RegExp(`^(no\\s+|default\\s+)?${words}(\\s|$)`, 'i');
  let state: { on: boolean; node: ConfigNode } | undefined;
  for (const line of lines) {
    const m = cmdOf(line).match(pattern);
    if (m) state = { on: m[1] === undefined, node: line };
  }
  return state;
};

const isOn = (lines: readonly ConfigNode[], cmd: string): boolean => lastToggle(lines, cmd)?.on === true;

const blocksOf = (index: VossIndex, kind: RegExp): VossBlock[] =>
  index.blocks.filter((b) => kind.test(cmdOf(b.header)));

const vossPass = (ruleId: string, node: ConfigNode, message: string): RuleResult => ({
  passed: true,
  message,
  ruleId,
  nodeId: node.id,
  level: 'info',
  loc: node.loc,
});

const vossFail = (
  ruleId: string,
  level: RuleResult['level'],
  message: string,
  at: ConfigNode,
  absent = false
): RuleResult => ({
  passed: false,
  message,
  ruleId,
  nodeId: at.id,
  level,
  loc: locOf(at),
  ...(absent ? { absent: true } : {}),
});

/**
 * Check of a rule that judges the whole configuration. Such rules have no
 * selector and run on every node; only the first configuration line reports,
 * so the rule reports once. `judge` returns the failures; when there are none
 * the rule passes with `okMessage`.
 */
const wholeConfig = (
  ruleId: string,
  okMessage: string | ((index: VossIndex) => string),
  judge: (index: VossIndex, anchor: ConfigNode) => RuleResult[]
) =>
  (node: ConfigNode, context: Context): RuleCheckResult => {
    const index = vossIndexOf(context);
    if (!index || index.first !== node) return [];
    const failures = judge(index, node);
    if (failures.length > 0) return failures;
    return vossPass(ruleId, node, typeof okMessage === 'string' ? okMessage : okMessage(index));
  };

// ---------------------------------------------------------------------------
// Management plane
// ---------------------------------------------------------------------------

/**
 * VOSS-MGMT-001: Telnet server should be disabled
 *
 * VOSS turns the Telnet server on with `boot config flags telnetd`; it is
 * disabled by default. (The commercial rule read `telnet-server enable`,
 * which is not a VOSS command.)
 */
export const VossTelnetDisabled: IRule = {
  id: 'VOSS-MGMT-001',
  vendor: 'extreme-voss',
  category: 'Service-Hardening',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'The Telnet server (boot config flags telnetd) sends credentials in cleartext.',
    remediation: 'Disable the Telnet server: no boot config flags telnetd (use SSH: boot config flags sshd)',
    security: {
      cwe: ['CWE-319'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: VOSS_TAGS('cleartext-transmission', 'management-plane'),
  },
  check: wholeConfig('VOSS-MGMT-001', 'The Telnet server is disabled (VOSS default).', (index) => {
    const telnet = lastToggle(index.global, 'boot config flags telnetd');
    return telnet?.on
      ? [
          vossFail(
            'VOSS-MGMT-001',
            'error',
            'The Telnet server is enabled (boot config flags telnetd). Disable it and use SSH.',
            telnet.node
          ),
        ]
      : [];
  }),
};

const MAX_CLI_TIMEOUT = 600;
const DEFAULT_CLI_TIMEOUT = 900;

/**
 * VOSS-MGMT-003: Idle CLI sessions should time out within 600 seconds
 *
 * `cli timeout <30-65535>` is the idle logoff for CLI sessions (console,
 * Telnet, SSH); the default is 900 seconds. The commercial rule read
 * `ssh timeout`, which is the SSH authentication timeout (1-120 seconds,
 * default 60), so its 600-second limit could never be exceeded.
 */
export const VossCliTimeout: IRule = {
  id: 'VOSS-MGMT-003',
  vendor: 'extreme-voss',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Idle CLI sessions should be logged off within 600 seconds (cli timeout).',
    remediation: 'Configure the CLI idle timeout: cli timeout 600 (or less)',
    security: {
      cwe: ['CWE-613'],
    },
    tags: VOSS_TAGS('session-management', 'management-plane'),
  },
  check: wholeConfig('VOSS-MGMT-003', 'CLI idle timeout is 600 seconds or less.', (index, anchor) => {
    const lines = linesMatching(index.global, /^cli\s+timeout\s+\d+/i);
    const last = lines[lines.length - 1];
    if (!last) {
      return [
        vossFail(
          'VOSS-MGMT-003',
          'warning',
          `CLI idle timeout is not configured; the VOSS default of ${DEFAULT_CLI_TIMEOUT} seconds exceeds ${MAX_CLI_TIMEOUT} seconds.`,
          anchor,
          true
        ),
      ];
    }
    const seconds = parseInteger(vossWords(last)[2] ?? '');
    if (seconds !== null && seconds > MAX_CLI_TIMEOUT) {
      return [
        vossFail(
          'VOSS-MGMT-003',
          'warning',
          `CLI idle timeout (${seconds} seconds) exceeds ${MAX_CLI_TIMEOUT} seconds.`,
          last
        ),
      ];
    }
    return [];
  }),
};

/**
 * VOSS-MGMT-004: Web management should be HTTPS only
 *
 * `web-server secure-only` is on by default and the web server is off by
 * default, so only `no web-server secure-only` on an enabled web server is
 * reported. (The commercial rule read `no web-server secure-only enable`,
 * which is not the VOSS syntax.)
 */
export const VossWebServerSecure: IRule = {
  id: 'VOSS-MGMT-004',
  vendor: 'extreme-voss',
  category: 'Service-Hardening',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'An enabled web server (EDM) must not accept plain HTTP.',
    remediation: 'Restore HTTPS-only web management: web-server secure-only',
    security: {
      cwe: ['CWE-319'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: VOSS_TAGS('https', 'management-plane'),
  },
  check: wholeConfig(
    'VOSS-MGMT-004',
    (index) =>
      isOn(index.global, 'web-server enable')
        ? 'Web server accepts HTTPS only (secure-only is on by default).'
        : 'Web server is disabled (VOSS default).',
    (index) => {
      const secureOnly = lastToggle(index.global, 'web-server secure-only');
      if (!isOn(index.global, 'web-server enable') || !secureOnly || secureOnly.on) return [];
      return [
        vossFail(
          'VOSS-MGMT-004',
          'error',
          'Web server secure-only is disabled, so the web interface accepts plain HTTP. Enable it: web-server secure-only.',
          secureOnly.node
        ),
      ];
    }
  ),
};

/** `radius server host` lines that authenticate CLI users. */
const isCliRadiusServer = (node: ConfigNode): boolean => {
  const words = vossWords(node).map((w) => w.toLowerCase());
  const usedBy = words.indexOf('used-by');
  // The reference states no default for used-by; a line without it is accepted.
  return usedBy === -1 || words[usedBy + 1] === 'cli';
};

/**
 * VOSS-MGMT-005: CLI logins should use a RADIUS or TACACS+ server
 *
 * Either protocol satisfies the rule (the commercial VOSS-MGMT-006 asked for
 * TACACS+ separately and is folded in here). RADIUS needs `radius enable` and
 * a server used by cli; TACACS+ needs a server and `tacacs protocol enable`.
 * Both are disabled by default.
 */
export const VossCentralAuth: IRule = {
  id: 'VOSS-MGMT-005',
  vendor: 'extreme-voss',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'CLI logins should be authenticated by a RADIUS or TACACS+ server.',
    remediation:
      'Configure RADIUS (radius server host <ip> key <key> used-by cli; radius enable) or TACACS+ (tacacs server host <ip> key <key>; tacacs protocol enable)',
    security: {
      cwe: ['CWE-287'],
    },
    tags: VOSS_TAGS('authentication', 'aaa'),
  },
  check: wholeConfig('VOSS-MGMT-005', 'CLI logins use a RADIUS or TACACS+ server.', (index, anchor) => {
    const radiusServers = linesMatching(index.global, /^radius\s+server\s+host\s+\S+/i).filter(isCliRadiusServer);
    const tacacsServers = linesMatching(index.global, /^tacacs\s+server\s+host\s+\S+/i);
    const radiusOn = isOn(index.global, 'radius enable');
    const tacacsOn = isOn(index.global, 'tacacs protocol enable');

    if ((radiusOn && radiusServers.length > 0) || (tacacsOn && tacacsServers.length > 0)) return [];

    const failures: RuleResult[] = [];
    const radius = radiusServers[0];
    if (radius) {
      failures.push(
        vossFail(
          'VOSS-MGMT-005',
          'warning',
          'A RADIUS server is configured but RADIUS is disabled (radius enable is missing; VOSS default is disabled).',
          radius
        )
      );
    }
    const tacacs = tacacsServers[0];
    if (tacacs) {
      failures.push(
        vossFail(
          'VOSS-MGMT-005',
          'warning',
          'A TACACS+ server is configured but TACACS+ is disabled (tacacs protocol enable is missing; VOSS default is disabled).',
          tacacs
        )
      );
    }
    if (failures.length === 0) {
      failures.push(
        vossFail(
          'VOSS-MGMT-005',
          'warning',
          'No RADIUS (used by cli) or TACACS+ server authenticates CLI logins. Centralized authentication is recommended.',
          anchor,
          true
        )
      );
    }
    return failures;
  }),
};

const SNMP_VIEW_OPTIONS = new Set(['group', 'read-view', 'write-view', 'notify-view']);

/** Authentication and privacy protocols named on a `snmp-server user` line. */
const snmpUserProtocols = (node: ConfigNode): { auth?: string; priv?: string } => {
  const words = vossWords(node).map((w) => w.toLowerCase());
  // snmp-server user [engine-id <id>] <name> [options]
  let i = words[2] === 'engine-id' ? 5 : 3;
  const found: { auth?: string; priv?: string } = {};
  while (i < words.length) {
    const word = words[i] ?? '';
    if (SNMP_VIEW_OPTIONS.has(word)) {
      i += 2;
      continue;
    }
    if (word === 'md5' || word === 'sha') found.auth = word;
    else if (word === 'aes' || word === 'des' || word === '3des') found.priv = word;
    i += 1;
  }
  return found;
};

/**
 * VOSS-MGMT-008: SNMPv3 users should use authentication and privacy
 *
 * One finding per `snmp-server user` line that names no authentication
 * protocol (md5/sha) or no privacy protocol (aes/des). The commercial rule
 * expected `group <g> <auth> <password> <priv> <password>`; VOSS does not
 * take the passwords on that line.
 */
export const VossSnmpv3Required: IRule = {
  id: 'VOSS-MGMT-008',
  vendor: 'extreme-voss',
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'SNMPv3 users should use authentication and privacy (authPriv).',
    remediation: 'Recreate the user with authentication and privacy: snmp-server user <user> group <group> sha aes',
    security: {
      cwe: ['CWE-319'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: VOSS_TAGS('snmp', 'encryption', 'management-plane'),
  },
  check: wholeConfig('VOSS-MGMT-008', 'SNMPv3 users use authentication and privacy.', (index) =>
    linesMatching(index.global, /^snmp-server\s+user\s+\S+/i).flatMap((line) => {
      const { auth, priv } = snmpUserProtocols(line);
      const user = vossWords(line)[vossWords(line)[2]?.toLowerCase() === 'engine-id' ? 4 : 2] ?? '';
      if (!auth) {
        return [
          vossFail('VOSS-MGMT-008', 'error', `SNMPv3 user "${user}" has no authentication or privacy (noAuthNoPriv).`, line),
        ];
      }
      if (!priv) {
        return [
          vossFail('VOSS-MGMT-008', 'error', `SNMPv3 user "${user}" has authentication but no privacy (authNoPriv).`, line),
        ];
      }
      return [];
    })
  ),
};

/**
 * VOSS-MGMT-009: SNMPv1/v2c community access should be removed
 *
 * VOSS has no snmpv1/snmpv2c switch (the commercial rule read `snmpv1` and
 * `snmpv2c` lines, which do not exist). It ships the communities public and
 * private (public:512 and private:512 in the management VRF), and community
 * strings are not stored in the configuration file, so their removal cannot
 * be seen in it. The rule passes when SNMP is blocked or enhanced secure mode
 * (which does not support the default communities) is on, fails each visible
 * community line, and otherwise reports an info hint.
 */
export const VossSnmpv1v2cDisabled: IRule = {
  id: 'VOSS-MGMT-009',
  vendor: 'extreme-voss',
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'SNMPv1/v2c communities send credentials in cleartext; use SNMPv3 only.',
    remediation:
      'Delete the SNMPv1/v2c communities (no snmp-server community <string>) and use SNMPv3 users, or block SNMP: boot config flags block-snmp',
    security: {
      cwe: ['CWE-319'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: VOSS_TAGS('snmp', 'cleartext-transmission'),
  },
  check: wholeConfig(
    'VOSS-MGMT-009',
    (index) =>
      isOn(index.global, 'boot config flags block-snmp')
        ? 'SNMP is blocked (boot config flags block-snmp).'
        : 'Enhanced secure mode is on; the default SNMPv1/v2c communities are not supported.',
    (index, anchor) => {
      if (isOn(index.global, 'boot config flags block-snmp')) return [];
      const communities = linesMatching(index.global, /^snmp-server\s+community\s+\S+/i);
      if (communities.length > 0) {
        return communities.map((line) =>
          vossFail(
            'VOSS-MGMT-009',
            'error',
            'An SNMPv1/v2c community is configured. Delete it and use SNMPv3 with authentication and privacy.',
            line
          )
        );
      }
      if (isOn(index.global, 'boot config flags enhancedsecure-mode')) return [];
      return [
        vossFail(
          'VOSS-MGMT-009',
          'info',
          'VOSS ships the SNMPv1/v2c communities public and private (public:512 and private:512 in the management VRF), and community strings are not saved in the configuration file. Confirm on the switch (show snmp-server community) that they were deleted, or block SNMP.',
          anchor,
          true
        ),
      ];
    }
  ),
};

const MAX_LOCKOUT_RETRIES = 5;

/**
 * VOSS-MGMT-010: Failed logins should lock out after at most 5 attempts
 *
 * VOSS always locks out a host after `password default-lockout-retries`
 * failed logins (default 3) for `password default-lockout-time` (default 60
 * seconds), so an absent setting passes. (The commercial rule read
 * `cli password lockout`, which is not a VOSS command, and failed whenever it
 * was absent.)
 */
export const VossPasswordLockout: IRule = {
  id: 'VOSS-MGMT-010',
  vendor: 'extreme-voss',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Failed CLI logins should lock out the host after at most 5 attempts.',
    remediation: 'Limit login attempts: password default-lockout-retries 5 (VOSS default: 3)',
    security: {
      cwe: ['CWE-307'],
    },
    tags: VOSS_TAGS('authentication', 'brute-force-protection'),
  },
  check: wholeConfig(
    'VOSS-MGMT-010',
    'Login lockout applies after at most 5 failed attempts (VOSS default: 3).',
    (index) => {
      const lines = linesMatching(index.global, /^password\s+default-lockout-retries\s+\d+/i);
      const last = lines[lines.length - 1];
      if (!last) return [];
      const retries = parseInteger(vossWords(last)[2] ?? '');
      if (retries === null || retries <= MAX_LOCKOUT_RETRIES) return [];
      return [
        vossFail(
          'VOSS-MGMT-010',
          'warning',
          `Login lockout allows ${retries} failed attempts; use ${MAX_LOCKOUT_RETRIES} or fewer.`,
          last
        ),
      ];
    }
  ),
};

const BANNER_KEYWORDS = new Set(['custom', 'static', 'displaymotd', 'motd']);

/**
 * VOSS-MGMT-011: A logon warning banner should be configured
 *
 * The default VOSS banner shows the platform and software release and no
 * warning. A custom banner needs `banner custom` plus `banner <text>` lines;
 * a message of the day needs `banner motd <text>` plus `banner displaymotd`.
 */
export const VossLoginBanner: IRule = {
  id: 'VOSS-MGMT-011',
  vendor: 'extreme-voss',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'A logon banner should warn users that access is restricted and monitored.',
    remediation: 'Configure a custom banner: banner custom; banner "<warning text>" (or banner motd "<text>"; banner displaymotd)',
    security: {
      cwe: ['CWE-778'],
    },
    tags: VOSS_TAGS('compliance', 'legal'),
  },
  check: wholeConfig('VOSS-MGMT-011', 'A custom logon banner or message of the day is displayed.', (index, anchor) => {
    const banners = linesMatching(index.global, /^banner\s+\S+/i);
    const firstWord = (line: ConfigNode): string => (vossWords(line)[1] ?? '').toLowerCase();
    const text = banners.filter((line) => !BANNER_KEYWORDS.has(firstWord(line)));
    const motd = banners.filter((line) => firstWord(line) === 'motd' && vossWords(line).length > 2);

    const customOn = lastToggle(index.global, 'banner custom')?.on === true;
    const motdOn = lastToggle(index.global, 'banner displaymotd')?.on === true;
    if ((customOn && text.length > 0) || (motdOn && motd.length > 0)) return [];

    const firstMotd = motd[0];
    if (firstMotd) {
      return [
        vossFail(
          'VOSS-MGMT-011',
          'warning',
          'A message of the day is configured but not displayed (banner displaymotd is missing).',
          firstMotd
        ),
      ];
    }
    const firstText = text[0];
    if (firstText) {
      return [
        vossFail(
          'VOSS-MGMT-011',
          'warning',
          'Banner text is configured but the default banner is in use (banner custom is missing).',
          firstText
        ),
      ];
    }
    return [
      vossFail(
        'VOSS-MGMT-011',
        'warning',
        'No logon warning banner is configured; the default banner shows the platform and software release only.',
        anchor,
        true
      ),
    ];
  }),
};

// ---------------------------------------------------------------------------
// Data plane
// ---------------------------------------------------------------------------

const vlanInterfaces = (index: VossIndex): VossBlock[] => blocksOf(index, /^interface\s+vlan\s+\d+/i);
const portInterfaces = (index: VossIndex): VossBlock[] => blocksOf(index, /^interface\s+gigabitethernet\s+\S+/i);

/** DHCP snooping is on globally and on at least one VLAN. */
const dhcpSnoopingActive = (index: VossIndex): boolean =>
  isOn(index.global, 'ip dhcp-snooping enable') &&
  vlanInterfaces(index).some((b) => isOn(b.lines, 'ip dhcp-snooping enable'));

/**
 * VOSS-DATA-002: DHCP snooping should be enabled
 *
 * DHCP snooping is disabled by default and must be enabled globally
 * (`ip dhcp-snooping enable`) and on each VLAN (`ip dhcp-snooping enable`
 * under `interface Vlan <id>`).
 */
export const VossDhcpSnooping: IRule = {
  id: 'VOSS-DATA-002',
  vendor: 'extreme-voss',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'DHCP snooping blocks rogue DHCP servers on untrusted ports.',
    remediation: 'Enable DHCP snooping: ip dhcp-snooping enable; interface Vlan <id>; ip dhcp-snooping enable; exit',
    security: {
      cwe: ['CWE-290'],
    },
    tags: VOSS_TAGS('dhcp-snooping', 'data-plane', 'spoofing-prevention'),
  },
  check: wholeConfig('VOSS-DATA-002', 'DHCP snooping is enabled globally and on VLANs.', (index, anchor) => {
    const global = lastToggle(index.global, 'ip dhcp-snooping enable');
    if (!global?.on) {
      return [
        vossFail(
          'VOSS-DATA-002',
          'warning',
          'DHCP snooping is not enabled globally (VOSS default: disabled). Enable it to block rogue DHCP servers.',
          anchor,
          true
        ),
      ];
    }
    if (!vlanInterfaces(index).some((b) => isOn(b.lines, 'ip dhcp-snooping enable'))) {
      return [
        vossFail(
          'VOSS-DATA-002',
          'warning',
          'DHCP snooping is enabled globally but on no VLAN, so it inspects nothing.',
          global.node
        ),
      ];
    }
    return [];
  }),
};

/**
 * VOSS-DATA-003: IP Source Guard should protect access ports
 *
 * IP Source Guard (`ip source verify enable` on a port; disabled by default)
 * filters on the DHCP snooping bindings, so the rule applies only where DHCP
 * snooping is active (VOSS-DATA-002 reports where it is not). The commercial
 * rule read `ip verify source`, which is not the VOSS syntax.
 */
export const VossIpSourceGuard: IRule = {
  id: 'VOSS-DATA-003',
  vendor: 'extreme-voss',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'IP Source Guard drops traffic from addresses that DHCP snooping has not bound to the port.',
    remediation: 'Enable IP Source Guard on access ports: interface GigabitEthernet <slot/port>; ip source verify enable; exit',
    security: {
      cwe: ['CWE-290'],
    },
    tags: VOSS_TAGS('ip-source-guard', 'data-plane', 'spoofing-prevention'),
  },
  check: wholeConfig(
    'VOSS-DATA-003',
    (index) =>
      dhcpSnoopingActive(index)
        ? 'IP Source Guard is enabled on ports.'
        : 'Not applicable: DHCP snooping is not active (see VOSS-DATA-002).',
    (index) => {
      if (!dhcpSnoopingActive(index)) return [];
      if (portInterfaces(index).some((b) => isOn(b.lines, 'ip source verify'))) return [];
      const anchor = lastToggle(index.global, 'ip dhcp-snooping enable')?.node;
      if (!anchor) return [];
      return [
        vossFail(
          'VOSS-DATA-003',
          'warning',
          'DHCP snooping is active but no port enables IP Source Guard (ip source verify enable), so spoofed source addresses are forwarded.',
          anchor,
          true
        ),
      ];
    }
  ),
};

/**
 * VOSS-DATA-004: MAC learning should be limited on ports
 *
 * VOSS has no `mac-security enable` (the commercial syntax); its port MAC
 * security is `mac-security limit-learning enable`, which some platforms do
 * not support. Info level.
 */
export const VossMacLimitLearning: IRule = {
  id: 'VOSS-DATA-004',
  vendor: 'extreme-voss',
  category: 'Service-Hardening',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Limiting MAC learning per port protects the forwarding database from MAC flooding.',
    remediation:
      'Limit MAC learning on access ports where the platform supports it: interface GigabitEthernet <slot/port>; mac-security limit-learning max-addrs <n>; mac-security limit-learning enable; exit',
    security: {
      cwe: ['CWE-284'],
    },
    tags: VOSS_TAGS('mac-security', 'port-security'),
  },
  check: wholeConfig('VOSS-DATA-004', 'MAC learning is limited on ports.', (index, anchor) => {
    const limited = portInterfaces(index).some((b) => isOn(b.lines, 'mac-security limit-learning enable'));
    return limited
      ? []
      : [
          vossFail(
            'VOSS-DATA-004',
            'info',
            'No port limits MAC learning (mac-security limit-learning enable). Consider it on access ports if the platform supports it.',
            anchor,
            true
          ),
        ];
  }),
};

// ---------------------------------------------------------------------------
// IS-IS / Fabric
// ---------------------------------------------------------------------------

const HMAC_AUTH = new Set(['hmac-md5', 'hmac-sha-256']);

/** Authentication type of the last `<prefix> hello-auth type <t>` line, lower-cased. */
const helloAuthType = (lines: readonly ConfigNode[], prefix: RegExp): { type: string; node: ConfigNode } | undefined => {
  let found: { type: string; node: ConfigNode } | undefined;
  for (const line of lines) {
    const text = cmdOf(line);
    if (/^(no|default)\s+/i.test(text) && prefix.test(text.replace(/^(no|default)\s+/i, ''))) {
      found = { type: 'none', node: line };
      continue;
    }
    if (!prefix.test(text)) continue;
    const m = text.match(/\bhello-auth\s+type\s+(\S+)/i);
    if (m?.[1]) found = { type: m[1].toLowerCase(), node: line };
  }
  return found;
};

/**
 * VOSS-ISIS-003: IS-IS interfaces should authenticate hellos with HMAC
 *
 * One finding per port or MLT that enables IS-IS (`isis enable`) without
 * `isis hello-auth type hmac-md5|hmac-sha-256`; the default type is none,
 * and `simple` sends the key in cleartext. The commercial rule read
 * `isis authentication-type md5`, which is not a VOSS command.
 */
export const VossIsisHelloAuth: IRule = {
  id: 'VOSS-ISIS-003',
  vendor: 'extreme-voss',
  category: 'Routing',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'IS-IS adjacencies should be authenticated with HMAC so rogue devices cannot join the fabric.',
    remediation:
      'Authenticate IS-IS hellos on the interface: isis hello-auth type hmac-sha-256 key <key> (the same key on both ends)',
    security: {
      cwe: ['CWE-306'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
    },
    tags: VOSS_TAGS('isis', 'authentication', 'fabric-security'),
  },
  check: wholeConfig('VOSS-ISIS-003', 'IS-IS interfaces authenticate hellos with HMAC.', (index) =>
    index.blocks.flatMap((block) => {
      const enable = lastToggle(block.lines, 'isis enable');
      if (!enable?.on) return [];
      const name = cmdOf(block.header).replace(/^interface\s+/i, '');
      const auth = helloAuthType(block.lines, /^isis\s+hello-auth\b/i);
      if (auth && HMAC_AUTH.has(auth.type)) return [];
      if (auth?.type === 'simple') {
        return [
          vossFail(
            'VOSS-ISIS-003',
            'error',
            `IS-IS on ${name} uses simple (cleartext) hello authentication. Use hmac-sha-256.`,
            auth.node
          ),
        ];
      }
      return [
        vossFail(
          'VOSS-ISIS-003',
          'error',
          `IS-IS is enabled on ${name} without hello authentication (default type: none).`,
          enable.node
        ),
      ];
    })
  ),
};

/**
 * VOSS-ISIS-005: Auto-sense ports should authenticate IS-IS
 *
 * Auto-sense (`auto-sense enable` on a port; disabled by default outside the
 * zero-touch factory configuration) forms IS-IS adjacencies by itself. They
 * are authenticated only by the global `auto-sense isis hello-auth type ...`
 * (default none). Before VOSS / Fabric Engine 9.3, Auto-sense could also form
 * fabric connectivity without validating IS-IS authentication
 * (CVE-2025-11192, SA-2025-115).
 */
export const VossAutoSenseSecure: IRule = {
  id: 'VOSS-ISIS-005',
  vendor: 'extreme-voss',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Auto-sense ports form IS-IS adjacencies automatically and must authenticate them.',
    remediation:
      'Authenticate Auto-sense IS-IS: auto-sense isis hello-auth type hmac-sha-256 key <key>; run 9.3 or later; or disable Auto-sense on untrusted ports: no auto-sense enable',
    security: {
      cwe: ['CWE-287'],
      cvssScore: 6.5,
    },
    tags: VOSS_TAGS('autosense', 'fabric-security', 'authentication-bypass'),
  },
  check: wholeConfig('VOSS-ISIS-005', 'Auto-sense ports authenticate IS-IS with HMAC, or Auto-sense is off.', (index) => {
    const auth = helloAuthType(index.global, /^auto-sense\s+isis\s+hello-auth\b/i);
    if (auth && HMAC_AUTH.has(auth.type)) return [];
    const authText = auth?.type === 'simple' ? 'simple (cleartext) authentication' : 'no authentication';
    return portInterfaces(index).flatMap((block) => {
      const autoSense = lastToggle(block.lines, 'auto-sense enable');
      if (!autoSense?.on) return [];
      const port = cmdOf(block.header).replace(/^interface\s+/i, '');
      return [
        vossFail(
          'VOSS-ISIS-005',
          'warning',
          `Auto-sense is enabled on ${port} and Auto-sense IS-IS uses ${authText}, so any IS-IS device can join the fabric here. Before 9.3, Auto-sense may also skip the IS-IS authentication check (CVE-2025-11192, SA-2025-115).`,
          autoSense.node
        ),
      ];
    });
  }),
};

// ---------------------------------------------------------------------------
// High availability
// ---------------------------------------------------------------------------

/**
 * VOSS-HA-001: VRRP virtual routers should track a critical IP
 *
 * VOSS tracks an uplink with `ip vrrp <id> critical-ip-addr` and
 * `ip vrrp <id> critical-ip enable` (disabled by default). With backup-master
 * (SMLT) critical IP must not be used, so such routers pass. Info level.
 */
export const VossVrrpCriticalIp: IRule = {
  id: 'VOSS-HA-001',
  vendor: 'extreme-voss',
  category: 'High-Availability',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'A VRRP master should give up mastership when its critical uplink fails.',
    remediation:
      'Track a critical IP: ip vrrp <id> critical-ip-addr <ip>; ip vrrp <id> critical-ip enable (not with backup-master)',
    tags: VOSS_TAGS('vrrp', 'high-availability'),
  },
  check: wholeConfig('VOSS-HA-001', 'VRRP virtual routers track a critical IP or use backup-master.', (index) =>
    index.blocks.flatMap((block) =>
      linesMatching(block.lines, /^ip\s+vrrp\s+\d+\s+enable$/i).flatMap((line) => {
        const vrid = vossWords(line)[2] ?? '';
        if (
          isOn(block.lines, `ip vrrp ${vrid} critical-ip enable`) ||
          isOn(block.lines, `ip vrrp ${vrid} backup-master enable`)
        ) {
          return [];
        }
        return [
          vossFail(
            'VOSS-HA-001',
            'info',
            `VRRP virtual router ${vrid} does not track a critical IP (ip vrrp ${vrid} critical-ip enable).`,
            line
          ),
        ];
      })
    )
  ),
};

/**
 * VOSS-HA-002: SMLT needs a virtual IST peer
 *
 * VOSS pairs SMLT switches over a virtual IST (`virtual-ist peer-ip <ip>
 * vlan <vid>`). The commercial rule read `ist peer-ip`, which VOSS does not
 * have, and never failed. One finding per MLT with `smlt` when no virtual
 * IST is configured.
 */
export const VossSmltVirtualIst: IRule = {
  id: 'VOSS-HA-002',
  vendor: 'extreme-voss',
  category: 'High-Availability',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'SMLT links need a virtual IST to the peer switch.',
    remediation: 'Configure the virtual IST: virtual-ist peer-ip <peer-ip> vlan <vid>',
  },
  check: wholeConfig('VOSS-HA-002', 'SMLT links have a virtual IST peer, or no SMLT is configured.', (index) => {
    if (linesMatching(index.global, /^virtual-ist\s+peer-ip\s+\S+\s+vlan\s+\d+/i).length > 0) return [];
    return blocksOf(index, /^interface\s+mlt\s+\d+/i).flatMap((block) => {
      const smlt = lastToggle(block.lines, 'smlt');
      if (!smlt?.on) return [];
      const mlt = cmdOf(block.header).replace(/^interface\s+/i, '');
      return [
        vossFail(
          'VOSS-HA-002',
          'error',
          `${mlt} is an SMLT but no virtual IST is configured (virtual-ist peer-ip <ip> vlan <vid>).`,
          smlt.node
        ),
      ];
    });
  }),
};

// ---------------------------------------------------------------------------
// Logging and monitoring
// ---------------------------------------------------------------------------

/**
 * VOSS-LOG-002: sFlow should be enabled with a collector
 *
 * Info level: `sflow enable` and an `sflow collector <n> address <ip>`.
 */
export const VossSflowEnabled: IRule = {
  id: 'VOSS-LOG-002',
  vendor: 'extreme-voss',
  category: 'Logging',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    description: 'sFlow sampling supports traffic analysis and anomaly detection.',
    remediation: 'Enable sFlow: sflow enable; sflow collector 1 address <ip>',
    tags: VOSS_TAGS('monitoring', 'traffic-analysis'),
  },
  check: wholeConfig('VOSS-LOG-002', 'sFlow is enabled with a collector.', (index, anchor) => {
    const sflow = lastToggle(index.global, 'sflow enable');
    if (!sflow?.on) {
      return [
        vossFail('VOSS-LOG-002', 'info', 'sFlow is not enabled. Enable it for traffic analysis and anomaly detection.', anchor, true),
      ];
    }
    if (linesMatching(index.global, /^sflow\s+collector\s+\d+\s+address\s+\S+/i).length === 0) {
      return [vossFail('VOSS-LOG-002', 'info', 'sFlow is enabled but no collector address is configured.', sflow.node)];
    }
    return [];
  }),
};

/**
 * VOSS-LOG-003: CLI command logging should be enabled
 *
 * `clilog enable` (disabled by default). The commercial rule read
 * `cli log enable`, which is not a VOSS command.
 */
export const VossCliLogging: IRule = {
  id: 'VOSS-LOG-003',
  vendor: 'extreme-voss',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'CLI command logging keeps an audit trail of configuration changes.',
    remediation: 'Enable CLI logging: clilog enable',
    security: {
      cwe: ['CWE-778'],
    },
    tags: VOSS_TAGS('logging', 'audit-trail'),
  },
  check: wholeConfig('VOSS-LOG-003', 'CLI command logging is enabled.', (index, anchor) =>
    isOn(index.global, 'clilog enable')
      ? []
      : [
          vossFail(
            'VOSS-LOG-003',
            'warning',
            'CLI command logging is not enabled (VOSS default: disabled). Enable it with clilog enable for a command audit trail.',
            anchor,
            true
          ),
        ]
  ),
};

/**
 * VOSS-LOG-004: SNMP trap logging should be enabled
 *
 * `snmplog enable` (disabled by default) copies traps to the system log.
 * Info level.
 */
export const VossSnmpLogging: IRule = {
  id: 'VOSS-LOG-004',
  vendor: 'extreme-voss',
  category: 'Logging',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    description: 'SNMP trap logging copies traps to the system log and syslog servers.',
    remediation: 'Enable SNMP trap logging: snmplog enable',
    security: {
      cwe: ['CWE-778'],
    },
    tags: VOSS_TAGS('logging', 'audit-trail'),
  },
  check: wholeConfig('VOSS-LOG-004', 'SNMP trap logging is enabled.', (index, anchor) =>
    isOn(index.global, 'snmplog enable')
      ? []
      : [vossFail('VOSS-LOG-004', 'info', 'SNMP trap logging is not enabled (VOSS default: disabled).', anchor, true)]
  ),
};

// ---------------------------------------------------------------------------
// Network access control
// ---------------------------------------------------------------------------

/**
 * VOSS-NAC-001: EAPoL (802.1X) should be enabled
 *
 * Info level. VOSS enables 802.1X globally with `eapol enable` and per port
 * with `eapol status auto`; ports set to auto authenticate nobody while the
 * global switch is off, and are reported one by one. The commercial rule read
 * `eap enable`, which is not a VOSS command.
 */
export const VossEapolEnabled: IRule = {
  id: 'VOSS-NAC-001',
  vendor: 'extreme-voss',
  category: 'Authentication',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    description: '802.1X (EAPoL) port authentication keeps unknown devices off access ports.',
    remediation: 'Enable EAPoL: eapol enable; then on access ports: eapol status auto',
    security: {
      cwe: ['CWE-287'],
    },
    tags: VOSS_TAGS('802.1x', 'network-access-control'),
  },
  check: wholeConfig('VOSS-NAC-001', 'EAPoL (802.1X) is enabled.', (index, anchor) => {
    if (isOn(index.global, 'eapol enable')) return [];
    const autoPorts = portInterfaces(index).flatMap((block) =>
      linesMatching(block.lines, /^eapol\s+status\s+auto$/i)
    );
    if (autoPorts.length > 0) {
      return autoPorts.map((line) =>
        vossFail(
          'VOSS-NAC-001',
          'info',
          'Port is set to eapol status auto but EAPoL is not enabled globally (eapol enable), so it authenticates nobody.',
          line
        )
      );
    }
    return [vossFail('VOSS-NAC-001', 'info', 'EAPoL (802.1X) is not enabled.', anchor, true)];
  }),
};

// ============================================================================
// Export all VOSS rules
// ============================================================================

export const allVossRules: IRule[] = [
  VossSysNameRequired,
  VossNtpRequired,
  VossLoggingRequired,
  VossSshEnabled,
  VossVlanIsidRequired,
  VossVlanIsidRange,
  VossInterfaceDefaultVlan,
  VossInterfaceNoShutdown,
  VossMltLacp,
  VossSpbmBvid,
  VossSpbmNickname,
  VossIsisEnabled,
  VossIsisSpbm,
  VossDvrDomainId,
  // Ported from the former commercial set (decision 0001 S3b)
  VossTelnetDisabled,
  VossCliTimeout,
  VossWebServerSecure,
  VossCentralAuth,
  VossSnmpv3Required,
  VossSnmpv1v2cDisabled,
  VossPasswordLockout,
  VossLoginBanner,
  VossDhcpSnooping,
  VossIpSourceGuard,
  VossMacLimitLearning,
  VossIsisHelloAuth,
  VossAutoSenseSecure,
  VossVrrpCriticalIp,
  VossSmltVirtualIst,
  VossSflowEnabled,
  VossCliLogging,
  VossSnmpLogging,
  VossEapolEnabled,
];
