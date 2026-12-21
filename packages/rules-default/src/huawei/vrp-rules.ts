// packages/rules-default/src/huawei/vrp-rules.ts
// Huawei VRP specific rules

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context } from '@sentriflow/core';
import {
  defineFact,
  documentOf,
  equalsIgnoreCase,
  includesIgnoreCase,
  startsWithIgnoreCase,
  locOf,
} from '@sentriflow/core';
import {
  hasChildCommand,
  getChildCommand,
  isEnabled,
  isPhysicalPort,
  isTrunkPort,
  isAccessPort,
  hasDescription,
  hasStpEdgedPort,
  hasPortSecurity,
  isSshEnabled,
  isTelnetEnabled,
  hasAaaAuthentication,
  hasPasswordAuthentication,
  getIdleTimeoutParts,
  hasAclInbound,
  hasEncryptedPassword,
  hasPlaintextPassword,
  getPrivilegeLevel,
  getTrunkAllowedVlans,
  isVlanInterface,
  isLoopbackInterface,
} from '@sentriflow/core/helpers/huawei';
import {
  isPlaceholderSecret,
  judgeWholeConfig,
  maskSecretLine,
  maskSecretParams,
  walkStatements,
  type SecretFinding,
} from '../common/secret-storage';
import { absentFinding, judgeOnce } from '../common/whole-config';

/**
 * `display current-configuration` indents its global lines after a version
 * banner, and the parser nests them under the line before: `sysname` can be
 * nested, so the whole-configuration marker is searched at any depth. Only
 * `sysname` marks a whole file: `version` also stands inside `rip` and
 * `ike peer` blocks, so a fragment would pass for a whole configuration.
 */
const VRP_EXPORT_HEADER = /^\[V\d+R\d+[^\]]*\]$/i;
const WHOLE_VRP = { wholeMarker: /^sysname\s+\S/i, searchNested: true } as const;

// ============================================================================
// System Security Rules
// ============================================================================

/**
 * HUAWEI-SYS-001: System name must be configured
 */
export const SysnameRequired: IRule = {
  id: 'HUAWEI-SYS-001',
  scope: 'config',
  vendor: 'huawei-vrp',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure system name using "sysname <hostname>" command.',
  },
  check: judgeOnce((statements, anchor, context) => {
    const names = statements.flatMap(node => VRP_EXPORT_HEADER.test(node.id) ? node.children : [node])
      .filter(node => /^(?:sysname(?: |$)|undo sysname$)/i.test(node.id));
    const last = names[names.length - 1];
    if (!last) {
      if (VRP_EXPORT_HEADER.test(anchor.id)) {
        return fail('HUAWEI-SYS-001', anchor, 'warning', 'Configuration has no system name.', context, true);
      }
      return [];
    }
    if (/^undo sysname$|^sysname huawei$/i.test(last.id)) {
      return fail('HUAWEI-SYS-001', last, 'warning', 'System name is set to the device default.', context);
    }
    const name = last.id.replace(/^sysname\b/i, '').trim();
    if (!name) return fail('HUAWEI-SYS-001', last, 'warning', 'System name is empty.', context);
    return pass('HUAWEI-SYS-001', last, `System name is configured: ${name}`, context);
  }, { wholeMarker: VRP_EXPORT_HEADER }),
};

/**
 * HUAWEI-SYS-002: NTP must be configured
 *
 * VRP writes NTP as one-line `ntp-service ...` commands. The configuration is
 * judged once: it needs an `ntp-service [ipv6] unicast-server <address>` line
 * (also with `vpn-instance`); a later `undo` line takes that server away.
 */
export const NtpRequired: IRule = {
  id: 'HUAWEI-SYS-002',
  vendor: 'huawei-vrp',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure NTP using "ntp-service unicast-server <ip-address>" command.',
  },
  scope: 'config',
  check: judgeOnce((_statements, anchor, context) => {
    // `ntp-service disable` switches NTP off, `undo ntp-service disable` back on (Huawei S9300 configuration
    // guide: NTP is enabled by default; run `ntp-service disable` to not use NTP). The last line decides.
    const toggles = globalLines(context, anchor).filter((n) => /^(?:undo\s+)?ntp-service\s+disable$/i.test(lineOf(n)));
    const lastToggle = toggles[toggles.length - 1];
    if (lastToggle && !/^undo\s/i.test(lineOf(lastToggle))) {
      return fail(
        'HUAWEI-SYS-002',
        lastToggle,
        'warning',
        'NTP service is disabled ("ntp-service disable"), so no NTP server is used. Re-enable it with "undo ntp-service disable".', context
      );
    }
    // `ntp-service ...` on VRP, `ntp ...` on YunShan OS; a bare `unicast-server` is nested under `ntp-service`.
    const server = '(?:(?:ntp-service|ntp)\\s+)?(?:ipv6\\s+)?unicast-server\\s+(?:ipv6\\s+)?(\\S+)(?:\\s+.*?\\bvpn-instance\\s+(\\S+))?';
    const first = configuredServers(
      context,
      anchor,
      new RegExp(`^${server}`, 'i'),
      new RegExp(`^undo\\s+${server}`, 'i')
    )[0];
    if (!first) {
      const peers = globalLines(context, anchor).some((n) =>
        /^(?:(?:ntp-service|ntp)\s+)?(?:ipv6\s+)?unicast-peer\s+\S/i.test(lineOf(n))
      );
      return absentFinding(
        'HUAWEI-SYS-002',
        anchor,
        'warning',
        peers
          ? 'No NTP server is configured ("ntp-service unicast-server <address>"): only "unicast-peer" lines are present, and a peer is not a server. Time synchronization is critical for logging.'
          : 'No NTP server is configured ("ntp-service unicast-server <address>"). Time synchronization is critical for logging.', context
      );
    }
    return pass('HUAWEI-SYS-002', first, 'NTP server is configured.', context);
  }, WHOLE_VRP),
};

/**
 * HUAWEI-SYS-003: SNMP community strings should not use defaults
 */
export const SnmpCommunityNotDefault: IRule = {
  id: 'HUAWEI-SYS-003',
  selector: 'snmp-agent',
  vendor: 'huawei-vrp',
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Change SNMP community strings from default values like "public" or "private".',
    security: {
      cwe: ['CWE-798'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const defaultCommunities = ['public', 'private'];
    // "community read|write [cipher] <name>", nested under "snmp-agent" or on a
    // flat "snmp-agent community ..." line. Names are compared whole.
    const communityName = (text: string): string | undefined =>
      /\bcommunity\s+(?:read|write)\s+(?:cipher\s+)?(\S+)/i.exec(text)?.[1];
    const communityCommands = [node, ...node.children].filter((cmd) => communityName(cmd.id) !== undefined);

    // One finding per community command.
    const findings: RuleResult[] = [];
    for (const cmd of communityCommands) {
      const name = communityName(cmd.id)?.toLowerCase();
      const defaultComm = defaultCommunities.find((c) => c === name);
      if (defaultComm) {
        findings.push({
          passed: false,
          message: `SNMP using default community string "${defaultComm}". Use a strong, unique community string.`,
          ruleId: 'HUAWEI-SYS-003',
          nodeId: maskSecretLine(cmd, context),
          level: 'error',
          loc: locOf(cmd),
        });
      }
    }
    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'SNMP community strings are not using default values.',
      ruleId: 'HUAWEI-SYS-003',
      nodeId: maskSecretLine(node, context),
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * HUAWEI-SYS-004: SNMPv3 should be preferred over v1/v2c
 *
 * Judged once over the global `snmp-agent` lines (flat, or nested under a bare
 * `snmp-agent` line): every `community read|write` line is a finding; a later
 * `undo` of the same community takes it away. The community is never shown.
 */
export const SnmpV3Recommended: IRule = {
  id: 'HUAWEI-SYS-004',
  vendor: 'huawei-vrp',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Use SNMPv3 with authentication and encryption instead of v1/v2c.',
    security: {
      cwe: ['CWE-319'],
    },
  },
  scope: 'config',
  check: judgeOnce((_statements, anchor, context) => {
    const community = /^(?:snmp-agent\s+)?community\s+(read|write)\s+(?:(?:irreversible-)?cipher\s+)?(\S+)/i;
    // `undo ... community [read|write] [cipher] <name>`: without read or write it removes the name in both.
    const undoCommunity = /^undo\s+(?:snmp-agent\s+)?community\s+(?:(read|write)\s+)?(?:(?:irreversible-)?cipher\s+)?(\S+)/i;
    const v3User = /^(?:snmp-agent\s+)?usm-user\s+v3\b/i;
    const version = /^(?:snmp-agent\s+)?sys-info\s+version\s+(.+)$/i;
    const undoVersion = /^undo\s+(?:snmp-agent\s+)?sys-info\s+version\b/i;
    const active = new Map<string, { node: ConfigNode; access: string }>();
    let hasV3User = false;
    // `undo snmp-agent` disables the agent and keeps its configuration; the last bare `snmp-agent` or
    // `undo snmp-agent` line decides (Huawei CloudEngine S-series SNMP command reference, `snmp-agent`).
    let agentOff = false;
    // Tokens of the last `snmp-agent sys-info version` line; none means the platform default (SNMPv3, per Huawei's S9300 manual).
    let versions: string[] | undefined;
    for (const n of globalLines(context, anchor)) {
      const text = lineOf(n);
      if (/^undo\s+snmp-agent$/i.test(text)) {
        agentOff = true;
        continue;
      }
      if (/^snmp-agent$/i.test(text)) {
        agentOff = false;
        continue;
      }
      if (undoVersion.test(text)) {
        versions = undefined;
        continue;
      }
      const undone = undoCommunity.exec(text);
      if (undone?.[2] && !community.test(text)) {
        const name = undone[2];
        for (const access of undone[1] ? [undone[1].toLowerCase()] : ['read', 'write']) active.delete(`${access}|${name}`);
        continue;
      }
      const added = community.exec(text);
      if (added?.[1] && added[2]) {
        const access = added[1].toLowerCase() === 'write' ? 'read-write' : 'read-only';
        active.set(`${added[1].toLowerCase()}|${added[2]}`, { node: n, access });
        continue;
      }
      const ver = version.exec(text);
      if (ver?.[1]) versions = ver[1].toLowerCase().split(/\s+/);
      else if (v3User.test(text)) hasV3User = true;
    }
    if (active.size === 0) {
      return pass('HUAWEI-SYS-004', anchor, 'No SNMPv1/v2c community string is configured.', context);
    }
    const clearText = versions?.some((v) => v === 'v1' || v === 'v2c' || v === 'all') === true;
    const v3Also = hasV3User || versions?.includes('v3') === true;
    return [...active.values()].map(({ node, access }) => {
      if (agentOff) {
        return fail(
          'HUAWEI-SYS-004',
          node,
          'info',
          `SNMPv1/v2c community configured (${access}) but "undo snmp-agent" disables the SNMP agent, so it is not served. Remove it: community strings are sent in clear text if the agent is enabled later.`, context
        );
      }
      if (versions && !clearText) {
        return fail(
          'HUAWEI-SYS-004',
          node,
          'info',
          `SNMPv1/v2c community configured (${access}) but "snmp-agent sys-info version" enables SNMPv3 only, so it is not served. Remove it: community strings are sent in clear text if SNMPv1/v2c is enabled later.`, context
        );
      }
      if (!versions) {
        return fail(
          'HUAWEI-SYS-004',
          node,
          'warning',
          `SNMPv1/v2c community configured (${access}). Community strings are sent in clear text whenever SNMPv1/v2c is enabled; use SNMPv3 with authentication and encryption.`, context
        );
      }
      return fail(
        'HUAWEI-SYS-004',
        node,
        'warning',
        v3Also
          ? `SNMPv1/v2c community configured (${access}). SNMPv3 is also configured; the communities still travel in clear. Remove them.`
          : `SNMPv1/v2c community configured (${access}). Community strings travel in clear text; use SNMPv3 with authentication and encryption.`, context
      );
    });
  }, WHOLE_VRP),
};

// ============================================================================
// Interface Rules
// ============================================================================

/**
 * HUAWEI-IF-001: Physical interfaces must have descriptions
 */
export const InterfaceDescriptionRequired: IRule = {
  id: 'HUAWEI-IF-001',
  selector: 'interface',
  vendor: 'huawei-vrp',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add a description to the interface using "description <text>" command.',
  },
  check: (node: ConfigNode): RuleResult => {
    const interfaceName = node.id.replace(/^interface\s+/i, '').trim();

    // Skip non-physical interfaces
    if (!isPhysicalPort(interfaceName)) {
      return {
        passed: true,
        message: 'Non-physical interface, description optional.',
        ruleId: 'HUAWEI-IF-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Skip shutdown interfaces
    if (!isEnabled(node)) {
      return {
        passed: true,
        message: 'Interface is shutdown, description optional.',
        ruleId: 'HUAWEI-IF-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!hasDescription(node)) {
      return {
        passed: false,
        message: `Interface ${interfaceName} is enabled but has no description.`,
        ruleId: 'HUAWEI-IF-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Interface has a description.',
      ruleId: 'HUAWEI-IF-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * HUAWEI-IF-002: Access ports should have STP edge-port enabled
 */
export const AccessPortStpEdgeRequired: IRule = {
  id: 'HUAWEI-IF-002',
  selector: 'interface',
  vendor: 'huawei-vrp',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable STP edge-port on access ports using "stp edged-port enable".',
  },
  check: (node: ConfigNode): RuleResult => {
    const interfaceName = node.id.replace(/^interface\s+/i, '').trim();

    // Only check physical access ports
    if (!isPhysicalPort(interfaceName) || !isAccessPort(node) || !isEnabled(node)) {
      return {
        passed: true,
        message: 'Not an active access port.',
        ruleId: 'HUAWEI-IF-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!hasStpEdgedPort(node)) {
      return {
        passed: false,
        message: `Access port ${interfaceName} should have "stp edged-port enable" for faster convergence.`,
        ruleId: 'HUAWEI-IF-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'STP edge-port is enabled on access port.',
      ruleId: 'HUAWEI-IF-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * HUAWEI-IF-003: Trunk ports should not allow all VLANs
 */
export const TrunkVlanRestriction: IRule = {
  id: 'HUAWEI-IF-003',
  selector: 'interface',
  vendor: 'huawei-vrp',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Restrict allowed VLANs on trunk ports to only required VLANs.',
  },
  check: (node: ConfigNode): RuleResult => {
    const interfaceName = node.id.replace(/^interface\s+/i, '').trim();

    // Only check trunk ports
    if (!isTrunkPort(node) || !isEnabled(node)) {
      return {
        passed: true,
        message: 'Not an active trunk port.',
        ruleId: 'HUAWEI-IF-003',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const allowedVlans = getTrunkAllowedVlans(node);
    if (allowedVlans && (equalsIgnoreCase(allowedVlans, 'all') || allowedVlans.includes('1 to 4094'))) {
      return {
        passed: false,
        message: `Trunk port ${interfaceName} allows all VLANs. Restrict to only required VLANs.`,
        ruleId: 'HUAWEI-IF-003',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Trunk port has VLAN restrictions.',
      ruleId: 'HUAWEI-IF-003',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * HUAWEI-IF-004: User-facing ports should have port security enabled
 */
export const PortSecurityRequired: IRule = {
  id: 'HUAWEI-IF-004',
  selector: 'interface',
  vendor: 'huawei-vrp',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable port security on user-facing ports using "port-security enable".',
  },
  check: (node: ConfigNode): RuleResult => {
    const interfaceName = node.id.replace(/^interface\s+/i, '').trim();

    // Only check physical access ports that are enabled
    if (!isPhysicalPort(interfaceName) || !isAccessPort(node) || !isEnabled(node)) {
      return {
        passed: true,
        message: 'Not an active access port.',
        ruleId: 'HUAWEI-IF-004',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!hasPortSecurity(node)) {
      return {
        passed: false,
        message: `Access port ${interfaceName} does not have port security enabled.`,
        ruleId: 'HUAWEI-IF-004',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Port security is enabled.',
      ruleId: 'HUAWEI-IF-004',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// User Interface / Management Rules
// ============================================================================

/**
 * HUAWEI-VTY-001: VTY lines should use AAA authentication
 */
export const VtyAaaRequired: IRule = {
  id: 'HUAWEI-VTY-001',
  selector: 'user-interface vty',
  vendor: 'huawei-vrp',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure AAA authentication on VTY lines using "authentication-mode aaa".',
    security: {
      cwe: ['CWE-287'],
    },
  },
  check: (node: ConfigNode): RuleResult => {
    if (!hasAaaAuthentication(node)) {
      if (hasPasswordAuthentication(node)) {
        return {
          passed: false,
          message: 'VTY using password authentication. Use AAA authentication instead.',
          ruleId: 'HUAWEI-VTY-001',
          nodeId: node.id,
          level: 'error',
          loc: node.loc,
        };
      }
      return {
        passed: false,
        message: 'VTY lines do not have AAA authentication configured.',
        ruleId: 'HUAWEI-VTY-001',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'VTY lines have AAA authentication configured.',
      ruleId: 'HUAWEI-VTY-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * HUAWEI-VTY-002: VTY lines should use SSH instead of Telnet
 */
export const VtySshRequired: IRule = {
  id: 'HUAWEI-VTY-002',
  selector: 'user-interface vty',
  vendor: 'huawei-vrp',
  category: 'Session-Management',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure SSH-only access on VTY lines using "protocol inbound ssh".',
    security: {
      cwe: ['CWE-319'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    let telnet: ConfigNode | undefined;
    for (const child of node.children) {
      if (/^protocol inbound (?:telnet|all)$/i.test(child.id)) telnet = child;
      else if (/^(?:protocol inbound ssh|undo protocol inbound)$/i.test(child.id)) telnet = undefined;
    }
    if (telnet) return fail('HUAWEI-VTY-002', telnet, 'error', 'Telnet is allowed on VTY lines. Use SSH only for secure management.', context);
    return pass('HUAWEI-VTY-002', node, 'No explicit Telnet access on these VTY lines.', context);
  },
};

/**
 * HUAWEI-VTY-003: User-interface idle timeout should not be disabled or too long
 */
export const VtyIdleTimeoutRequired: IRule = {
  id: 'HUAWEI-VTY-003',
  selector: 'user-interface',
  vendor: 'huawei-vrp',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure idle timeout on user-interface using "idle-timeout <minutes> <seconds>".',
    security: {
      cwe: ['CWE-613'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    // A single-line command, not a line to time out.
    if (/^user-interface\s+maximum-vty\b/i.test(lineOf(node))) return [];
    // The last `idle-timeout` or `undo idle-timeout` line decides.
    let last: ConfigNode | undefined;
    for (const child of node.children) {
      if (/^(?:undo\s+)?idle-timeout\b/i.test(lineOf(child))) last = child;
    }
    if (!last) {
      return pass('HUAWEI-VTY-003', node, "No idle-timeout is configured: VRP's default timeout applies.", context);
    }
    if (/^undo\s/i.test(lineOf(last))) {
      return pass('HUAWEI-VTY-003', node, 'idle-timeout is reset by "undo idle-timeout": VRP\'s default timeout applies.', context);
    }
    const parts = getIdleTimeoutParts(node);
    if (parts) {
      if (parts.minutes === 0 && parts.seconds === 0) {
        return fail(
          'HUAWEI-VTY-003',
          last,
          'warning',
          'An idle timeout of 0 disables the timeout, so an idle session is never closed. Set 30 minutes or less.', context
        );
      }
      if (parts.minutes * 60 + parts.seconds > 30 * 60) {
        const written =
          parts.seconds === 0
            ? `${parts.minutes} minutes`
            : `${parts.minutes} minutes ${parts.seconds} ${parts.seconds === 1 ? 'second' : 'seconds'}`;
        return fail('HUAWEI-VTY-003', last, 'warning', `Idle timeout is ${written}. Consider reducing to 30 minutes or less.`, context);
      }
    }
    return pass('HUAWEI-VTY-003', node, 'Idle timeout is configured.', context);
  },
};

/**
 * HUAWEI-VTY-004: VTY lines should have ACL applied
 */
export const VtyAclRequired: IRule = {
  id: 'HUAWEI-VTY-004',
  selector: 'user-interface vty',
  vendor: 'huawei-vrp',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Apply ACL to VTY lines using "acl <number> inbound" to restrict management access.',
    security: {
      cwe: ['CWE-284'],
    },
  },
  check: (node: ConfigNode): RuleResult => {
    if (!hasAclInbound(node)) {
      return {
        passed: false,
        message: 'VTY lines do not have an ACL applied to restrict access.',
        ruleId: 'HUAWEI-VTY-004',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'VTY lines have ACL applied.',
      ruleId: 'HUAWEI-VTY-004',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// AAA / Local User Rules
// ============================================================================

/**
 * HUAWEI-AAA-001: Local users should use encrypted passwords
 *
 * VRP writes each user attribute as its own line (`local-user admin password
 * irreversible-cipher ...`, `local-user admin privilege level 15`): a
 * password line is judged itself, and a user without one is reported once,
 * at its first line.
 */
export const LocalUserEncryptedPassword: IRule = {
  id: 'HUAWEI-AAA-001',
  selector: 'local-user',
  vendor: 'huawei-vrp',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Use "local-user <name> password irreversible-cipher <password>": a reversible "cipher" password can be recovered by a privileged user (HUAWEI-SEC-001 warns on it).',
    security: {
      cwe: ['CWE-256'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const line = lineOf(node);
    const plaintextLine = (text: string): boolean => /\bpassword\s+simple\b/i.test(text);
    const encryptedLine = (text: string): boolean => /\bpassword\s+(?:cipher|irreversible-cipher)\b/i.test(text);
    const user = /^local-user\s+(\S+)/i.exec(line)?.[1];
    if (user && node.children.length === 0 && !/\bpassword\b/i.test(line)) {
      const userLines = allNodesOf(context, node).filter(
        (n) => n.children.length === 0 && /^local-user\s+(\S+)/i.exec(lineOf(n))?.[1] === user
      );
      if (userLines.some((n) => /\bpassword\b/i.test(lineOf(n)))) return [];
      if (userLines.length > 0 && userLines[0] !== node) return [];
    }

    if (hasPlaintextPassword(node) || plaintextLine(line)) {
      return {
        passed: false,
        message: 'Local user has plaintext password. Use "password irreversible-cipher".',
        ruleId: 'HUAWEI-AAA-001',
        nodeId: maskSecretLine(node, context),
        level: 'error',
        loc: node.loc,
      };
    }

    if (!hasEncryptedPassword(node) && !encryptedLine(line)) {
      return {
        passed: false,
        message: 'Local user does not have a password configured.',
        ruleId: 'HUAWEI-AAA-001',
        nodeId: maskSecretLine(node, context),
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Local user has encrypted password.',
      ruleId: 'HUAWEI-AAA-001',
      nodeId: maskSecretLine(node, context),
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Routing Protocol Rules
// ============================================================================

/**
 * HUAWEI-BGP-001: BGP should have router-id configured
 */
export const BgpRouterIdRequired: IRule = {
  id: 'HUAWEI-BGP-001',
  selector: 'bgp',
  vendor: 'huawei-vrp',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure BGP router-id using "router-id <ip-address>" command.',
  },
  check: (node: ConfigNode): RuleResult => {
    const hasRouterId = hasChildCommand(node, 'router-id');

    if (!hasRouterId) {
      return {
        passed: false,
        message: 'BGP does not have explicit router-id configured. Configure a stable router-id.',
        ruleId: 'HUAWEI-BGP-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'BGP router-id is configured.',
      ruleId: 'HUAWEI-BGP-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * HUAWEI-BGP-002: BGP peers should have description
 */
export const BgpPeerDescriptionRequired: IRule = {
  id: 'HUAWEI-BGP-002',
  selector: 'bgp',
  vendor: 'huawei-vrp',
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add description to BGP peers using "peer <ip> description <text>" command.',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    // Find peer commands without descriptions
    const peers = node.children.filter((child) =>
      startsWithIgnoreCase(child.id, 'peer') &&
      includesIgnoreCase(child.id, 'as-number')
    );

    // One finding per peer.
    const findings: RuleResult[] = [];
    for (const peer of peers) {
      // Check if there's a corresponding description command
      const peerIp = peer.id.match(/peer\s+([\d.]+)/)?.[1];
      if (peerIp) {
        const hasDesc = node.children.some((child) =>
          includesIgnoreCase(child.id, `peer ${peerIp}`) &&
          includesIgnoreCase(child.id, 'description')
        );

        if (!hasDesc) {
          findings.push({
            passed: false,
            message: `BGP peer ${peerIp} does not have a description.`,
            ruleId: 'HUAWEI-BGP-002',
            nodeId: peer.id,
            level: 'info',
            loc: locOf(peer),
          });
        }
      }
    }
    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'BGP peers have descriptions.',
      ruleId: 'HUAWEI-BGP-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * HUAWEI-OSPF-001: OSPF should have router-id configured
 */
export const OspfRouterIdRequired: IRule = {
  id: 'HUAWEI-OSPF-001',
  selector: 'ospf',
  vendor: 'huawei-vrp',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure OSPF router-id in the process definition: "ospf <process-id> router-id <ip>".',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    // Only an OSPF process (`ospf`, `ospf 1 ...`), not interface commands
    // such as `ospf enable 1 area 0` or `ospf authentication-mode ...`
    if (!/^ospf(?:\s+\d+(?:\s|$)|$)/i.test(node.id.trim())) return [];

    // Check if router-id is in the ospf command line itself
    const hasRouterId = includesIgnoreCase(node.id, 'router-id');

    if (!hasRouterId) {
      return {
        passed: false,
        message: 'OSPF does not have explicit router-id configured. Configure a stable router-id.',
        ruleId: 'HUAWEI-OSPF-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'OSPF router-id is configured.',
      ruleId: 'HUAWEI-OSPF-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Logging and Monitoring Rules
// ============================================================================

/**
 * HUAWEI-LOG-001: Info-center (logging) should be enabled
 *
 * Info-center is on unless `undo info-center enable` turns it off; the last
 * `info-center enable` / `undo info-center enable` line decides. Only the
 * disabling line is reported, so a configuration without either passes.
 */
export const InfoCenterEnabled: IRule = {
  id: 'HUAWEI-LOG-001',
  selector: 'undo info-center enable',
  vendor: 'huawei-vrp',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable info-center using "info-center enable" command.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const toggles = globalMatching(context, node, 'info-center toggle', (n) =>
      /^(?:undo\s+)?info-center\s+enable$/i.test(lineOf(n))
    );
    const last = toggles[toggles.length - 1];
    if (last === node || last === undefined) {
      return fail(
        'HUAWEI-LOG-001',
        node,
        'warning',
        'Info-center (logging) is disabled by "undo info-center enable". Enable it with "info-center enable".', context
      );
    }
    if (/^undo\s/i.test(lineOf(last))) return [];
    return pass(
      'HUAWEI-LOG-001',
      node,
      'Info-center (logging) is enabled: a later "info-center enable" line overrides this "undo info-center enable".', context
    );
  },
};

/**
 * HUAWEI-LOG-002: Remote syslog server should be configured
 *
 * Judged once: it needs an `info-center loghost <address>` line (also IPv6 and
 * `vpn-instance` forms); the `source`, `transport` and `ssl-policy` options are
 * not hosts, and a later `undo info-center loghost <address>` removes one.
 */
export const SyslogServerRequired: IRule = {
  id: 'HUAWEI-LOG-002',
  vendor: 'huawei-vrp',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure remote syslog server using "info-center loghost <ip-address>" command.',
  },
  scope: 'config',
  check: judgeOnce((_statements, anchor, context) => {
    const host = '(?!(?:source|transport|ssl-policy)\\b)(?:(?:ipv6|domain)\\s+)?(\\S+)(?:\\s+.*?\\bvpn-instance\\s+(\\S+))?';
    const first = configuredServers(
      context,
      anchor,
      new RegExp(`^info-center\\s+loghost\\s+${host}`, 'i'),
      new RegExp(`^undo\\s+info-center\\s+loghost\\s+${host}`, 'i')
    )[0];
    if (!first) {
      return absentFinding(
        'HUAWEI-LOG-002',
        anchor,
        'warning',
        'No remote log host is configured ("info-center loghost <address>"). Centralized logging is recommended.', context
      );
    }
    return pass('HUAWEI-LOG-002', first, 'Remote syslog server is configured.', context);
  }, WHOLE_VRP),
};

// ============================================================================
// SSH Server Rules
// ============================================================================

/**
 * HUAWEI-SSH-002: Telnet should be disabled
 *
 * Reports the line that enables the Telnet server (`telnet server enable`, or
 * `telnet ipv6 server enable` for IPv6). IPv4 and IPv6 are separate switches;
 * for each the last enable / `undo` line decides. A configuration without such
 * a line is not reported: no source gives VRP's default.
 */
export const TelnetDisabled: IRule = {
  id: 'HUAWEI-SSH-002',
  selector: 'telnet server enable',
  selectors: ['telnet ipv6 server enable'],
  vendor: 'huawei-vrp',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable Telnet server using "undo telnet server enable" command.',
    security: {
      cwe: ['CWE-319'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const ipv6 = /^telnet\s+ipv6\s+server\s+enable$/i.test(lineOf(node));
    if (!ipv6 && !/^telnet\s+server\s+enable$/i.test(lineOf(node))) return [];
    const family = ipv6 ? 'ipv6 ' : '';
    const label = ipv6 ? 'Telnet IPv6 server' : 'Telnet server';
    const toggles = globalMatching(context, node, ipv6 ? 'telnet ipv6 toggle' : 'telnet toggle', (n) =>
      ipv6
        ? /^(?:undo\s+)?telnet\s+ipv6\s+server\s+enable$/i.test(lineOf(n))
        : /^(?:undo\s+)?telnet\s+server\s+enable$/i.test(lineOf(n))
    );
    const last = toggles[toggles.length - 1];
    if (last === node || last === undefined) {
      return fail(
        'HUAWEI-SSH-002',
        node,
        'warning',
        `${label} is enabled ("telnet ${family}server enable"): Telnet sends passwords and sessions in clear text. Use SSH and disable Telnet with "undo telnet ${family}server enable".`, context
      );
    }
    if (!/^undo\s/i.test(lineOf(last))) return [];
    return pass(
      'HUAWEI-SSH-002',
      node,
      `${label} is disabled: a later "undo telnet ${family}server enable" line overrides this line.`, context
    );
  },
};

// ============================================================================
// Ported rules
// ============================================================================
//
// `display current-configuration` writes most global settings as flat lines
// (`ntp-service unicast-server ...`, `header login ...`). The VRP schema can
// nest such a line under the block before it, so rules that judge global
// settings look for them anywhere in the configuration (`allNodesOf`).
//
// Defaults: support.huawei.com could not be read (HTTP 403 to automated
// requests), so a setting whose default would decide a failure is reported
// as an `info` hint when it is absent (docs/vendor-defaults.md, Huawei VRP).

/**
 * The statement: its id, where each run of spaces and tabs outside quoted
 * strings is one space and control characters are removed, so a line written
 * with two spaces or a tab reads as the line written with one (`rawText`
 * keeps the line as written).
 */
const lineOf = (node: ConfigNode): string => node.id;

/** The node and everything below it, in configuration order. */
const subtreeOf = (node: ConfigNode): ConfigNode[] => {
  const out: ConfigNode[] = [];
  const visit = (n: ConfigNode): void => {
    out.push(n);
    for (const child of n.children) visit(child);
  };
  visit(node);
  return out;
};

/** Every statement of the configuration (or of `fallback` without an AST). */
const allNodesOf = (context: Context | undefined, fallback: ConfigNode): readonly ConfigNode[] => {
  const doc = documentOf(context);
  return doc ? doc.statements() : subtreeOf(fallback);
};

const matchingFact = defineFact('huawei-vrp/matching', () => new Map<string, ConfigNode[]>());

/**
 * Every node that passes `test`, found once per configuration and `key` (one
 * key per test): searching again for each matched line made rules quadratic.
 */
const nodesMatching = (
  context: Context | undefined,
  fallback: ConfigNode,
  key: string,
  test: (node: ConfigNode) => boolean
): ConfigNode[] => {
  const doc = documentOf(context);
  if (!doc) return allNodesOf(context, fallback).filter(test);
  const byKey = doc.memo(matchingFact);
  let nodes = byKey.get(key);
  if (!nodes) {
    nodes = allNodesOf(context, fallback).filter(test);
    byKey.set(key, nodes);
  }
  return nodes;
};

/** Interface name from `interface <name>`. */
const interfaceNameOf = (node: ConfigNode): string => node.id.replace(/^interface\s+/i, '').trim();

/** An interface that has an IPv4 address and is not explicitly shut down. */
const isActiveL3Interface = (node: ConfigNode): boolean =>
  node.children.some((c) => /^ip\s+address\s+\S/i.test(lineOf(c))) &&
  !node.children.some((c) => equalsIgnoreCase(lineOf(c), 'shutdown'));

/** Final administrative state for the IPv4 forwarding and proxy checks. */
const isEnabledIpv4Interface = (node: ConfigNode): boolean => {
  let enabled = true;
  let addressed = false;
  for (const child of node.children) {
    if (/^ip address \S/i.test(child.id)) addressed = true;
    else if (equalsIgnoreCase(child.id, 'shutdown')) enabled = false;
    else if (equalsIgnoreCase(child.id, 'undo shutdown')) enabled = true;
  }
  return addressed && enabled;
};

/** Lines that are direct children of a non-interface node or roots (global settings). */
const globalLines = (context: Context | undefined, fallback: ConfigNode): ConfigNode[] =>
  globalLinesIn(context?.getAst?.() ?? [fallback]);

const globalLinesIn = (ast: readonly ConfigNode[]): ConfigNode[] => {
  const out: ConfigNode[] = [];
  const visit = (n: ConfigNode, inInterface: boolean): void => {
    if (!inInterface) out.push(n);
    const isInterface = startsWithIgnoreCase(n.id, 'interface ');
    for (const child of n.children) visit(child, isInterface);
  };
  for (const root of ast) visit(root, false);
  return out;
};

const globalMatchingFact = defineFact('huawei-vrp/global-matching', () => new Map<string, ConfigNode[]>());

/**
 * Global lines (see `globalLines`) that pass `test`, in configuration order,
 * found once per configuration and `key` (one key per test).
 */
const globalMatching = (
  context: Context | undefined,
  fallback: ConfigNode,
  key: string,
  test: (node: ConfigNode) => boolean
): ConfigNode[] => {
  const byKey = documentOf(context)?.memo(globalMatchingFact);
  let nodes = byKey?.get(key);
  if (!nodes) {
    nodes = globalLines(context, fallback).filter(test);
    byKey?.set(key, nodes);
  }
  return nodes;
};

/**
 * The servers a configuration still has after its `undo` lines, in order:
 * `add` matches a line that configures one (group 1 its address, group 2 its
 * VPN instance), `undo` a line that removes it (same key). One pass over the
 * global lines, so call it once per configuration.
 */
const configuredServers = (
  context: Context | undefined,
  fallback: ConfigNode,
  add: RegExp,
  undo: RegExp
): ConfigNode[] => {
  const servers = new Map<string, ConfigNode>();
  const keyOf = (m: RegExpExecArray): string | undefined =>
    m[1] ? `${m[1].toLowerCase()}|${(m[2] ?? '').toLowerCase()}` : undefined;
  for (const n of globalLines(context, fallback)) {
    const text = lineOf(n);
    const removed = undo.exec(text);
    const removedKey = removed ? keyOf(removed) : undefined;
    if (removedKey !== undefined) {
      servers.delete(removedKey);
      continue;
    }
    const added = add.exec(text);
    const addedKey = added ? keyOf(added) : undefined;
    if (addedKey !== undefined && !servers.has(addedKey)) servers.set(addedKey, n);
  }
  return [...servers.values()];
};

const globalTextFact = defineFact(
  'huawei-vrp/global-text',
  (doc) => new Set(globalLinesIn(doc.roots).map((n) => lineOf(n).toLowerCase()))
);

/** Whether a global line reads `text` (any case); the lines are read once per configuration. */
const hasGlobalLine = (context: Context | undefined, fallback: ConfigNode, text: string): boolean => {
  const doc = documentOf(context);
  const texts = doc
    ? doc.memo(globalTextFact)
    : new Set(globalLines(context, fallback).map((n) => lineOf(n).toLowerCase()));
  return texts.has(text.toLowerCase());
};

const fail = (
  ruleId: string,
  node: ConfigNode,
  level: 'error' | 'warning' | 'info',
  message: string,
  context: Context | undefined,
  absent?: boolean
): RuleResult => ({
  passed: false,
  message,
  ruleId,
  nodeId: maskSecretLine(node, context),
  level,
  loc: locOf(node),
  ...(absent ? { absent: true } : {}),
});

const pass = (ruleId: string, node: ConfigNode, message: string, context: Context | undefined): RuleResult => ({
  passed: true,
  message,
  ruleId,
  nodeId: maskSecretLine(node, context),
  level: 'info',
  loc: node.loc,
});

// ----------------------------------------------------------------------------
// BGP peers
// ----------------------------------------------------------------------------

interface BgpPeer {
  /** Peer address as written. */
  address: string;
  /** First line that defines the peer (`peer X as-number` or `peer X group`). */
  line: ConfigNode;
  group?: string;
  asNumber?: string;
}

interface BgpModel {
  localAs: string | undefined;
  peers: BgpPeer[];
  /** `peer <address|group> ...` settings (text after the name), by lower-cased name. */
  settings: Map<string, string[]>;
  /** Peer groups: declared type and AS number. */
  groups: Map<string, { type?: string; asNumber?: string }>;
}

const isPeerAddress = (name: string): boolean => /^\d{1,3}(\.\d{1,3}){3}$/.test(name) || name.includes(':');

/**
 * Peers and their settings anywhere under `bgp <as>`, including the address
 * family views (`ipv4-family unicast`), where VRP keeps route-limit and
 * import/export policies. A peer inherits the settings of its group.
 */
const bgpModelOf = (bgp: ConfigNode): BgpModel => {
  const localAs = /^bgp\s+(\S+)/i.exec(bgp.id)?.[1];
  const peers = new Map<string, BgpPeer>();
  const settings = new Map<string, string[]>();
  const groups = new Map<string, { type?: string; asNumber?: string }>();
  for (const node of subtreeOf(bgp).slice(1)) {
    const text = lineOf(node);
    const group = /^group\s+(\S+)(?:\s+(external|internal))?\s*$/i.exec(text);
    if (group?.[1]) {
      const entry = groups.get(group[1].toLowerCase()) ?? {};
      if (group[2]) entry.type = group[2].toLowerCase();
      groups.set(group[1].toLowerCase(), entry);
      continue;
    }
    const peer = /^peer\s+(\S+)\s+(.+)$/i.exec(text);
    if (!peer?.[1] || !peer[2]) continue;
    const name = peer[1];
    const rest = peer[2].trim();
    const key = name.toLowerCase();
    settings.set(key, [...(settings.get(key) ?? []), rest]);
    const asNumber = /^as-number\s+(\S+)/i.exec(rest)?.[1];
    const groupName = /^group\s+(\S+)/i.exec(rest)?.[1];
    if (!isPeerAddress(name)) {
      if (asNumber) {
        const entry = groups.get(key) ?? {};
        entry.asNumber = asNumber;
        groups.set(key, entry);
      }
      continue;
    }
    if (!asNumber && !groupName) continue;
    const existing = peers.get(key);
    if (existing) {
      existing.asNumber ??= asNumber;
      existing.group ??= groupName?.toLowerCase();
    } else {
      peers.set(key, { address: name, line: node, asNumber, group: groupName?.toLowerCase() });
    }
  }
  return { localAs, peers: [...peers.values()], settings, groups };
};

/** The peer, or its group, has a setting matching `pattern` (text after the name). */
const peerHas = (model: BgpModel, peer: BgpPeer, pattern: RegExp): boolean =>
  [peer.address.toLowerCase(), ...(peer.group ? [peer.group] : [])].some((name) =>
    (model.settings.get(name) ?? []).some((s) => pattern.test(s))
  );

/** External peer: its group is `external`, or its AS (own or group's) differs from the local AS. */
const isEbgpPeer = (model: BgpModel, peer: BgpPeer): boolean => {
  const group = peer.group ? model.groups.get(peer.group) : undefined;
  if (group?.type === 'external') return true;
  if (group?.type === 'internal') return false;
  const asNumber = peer.asNumber ?? group?.asNumber;
  return asNumber !== undefined && model.localAs !== undefined && asNumber !== model.localAs;
};

const isBgpProcess = (node: ConfigNode): boolean => /^bgp\s+\d/i.test(node.id);

/**
 * Check of a per-peer BGP rule: one finding per peer that `ok` rejects.
 * `ebgpOnly` limits it to external peers.
 */
const perBgpPeer = (
  ruleId: string,
  level: 'error' | 'warning',
  ebgpOnly: boolean,
  ok: (model: BgpModel, peer: BgpPeer) => boolean,
  message: (peer: BgpPeer) => string,
  passMessage: string
) => (node: ConfigNode, context: Context): RuleCheckResult => {
  if (!isBgpProcess(node)) return [];
  const model = bgpModelOf(node);
  const findings = model.peers
    .filter((peer) => !ebgpOnly || isEbgpPeer(model, peer))
    .filter((peer) => !ok(model, peer))
    .map((peer) => fail(ruleId, peer.line, level, message(peer), context));
  return findings.length > 0 ? findings : pass(ruleId, node, passMessage, context);
};

/**
 * HUAWEI-BGP-003: BGP peers should have authentication configured
 */
export const BgpPeerAuthenticationRequired: IRule = {
  id: 'HUAWEI-BGP-003',
  selector: 'bgp',
  vendor: 'huawei-vrp',
  category: 'Routing',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure BGP peer authentication using "peer <ip> password cipher <password>" or "peer <ip> keychain <name>".',
    security: {
      cwe: ['CWE-287'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'bgp' },
      { type: 'general', label: 'routing' },
    ],
  },
  check: perBgpPeer(
    'HUAWEI-BGP-003',
    'error',
    false,
    (model, peer) => peerHas(model, peer, /^(password|keychain|tcp-ao)\s+\S/i),
    (peer) => `BGP peer ${peer.address} does not have authentication configured. Use an MD5 password, keychain or TCP-AO.`,
    'All BGP peers have authentication configured.'
  ),
};

/**
 * HUAWEI-BGP-004: External BGP peers should have GTSM (TTL security) configured
 */
export const BgpPeerGtsmRequired: IRule = {
  id: 'HUAWEI-BGP-004',
  selector: 'bgp',
  vendor: 'huawei-vrp',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure GTSM for BGP peers using "peer <ip> valid-ttl-hops <value>".',
    security: {
      cwe: ['CWE-290'],
    },
    tags: [
      { type: 'general', label: 'spoofing' },
      { type: 'general', label: 'bgp' },
      { type: 'general', label: 'routing' },
    ],
  },
  check: perBgpPeer(
    'HUAWEI-BGP-004',
    'warning',
    true,
    (model, peer) => peerHas(model, peer, /^valid-ttl-hops(\s|$)/i),
    (peer) => `External BGP peer ${peer.address} does not have GTSM (valid-ttl-hops) configured. This protects against remote spoofing.`,
    'All external BGP peers have GTSM configured.'
  ),
};

/**
 * HUAWEI-BGP-005: External BGP peers should have maximum prefix limits configured
 */
export const BgpPeerMaxPrefixRequired: IRule = {
  id: 'HUAWEI-BGP-005',
  selector: 'bgp',
  vendor: 'huawei-vrp',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure maximum prefix limits using "peer <ip> route-limit <max> [<threshold>] [alert-only]".',
    security: {
      cwe: ['CWE-770'],
    },
    tags: [
      { type: 'general', label: 'dos' },
      { type: 'general', label: 'bgp' },
      { type: 'general', label: 'routing' },
    ],
  },
  check: perBgpPeer(
    'HUAWEI-BGP-005',
    'warning',
    true,
    (model, peer) => peerHas(model, peer, /^route-limit\s+\d/i),
    (peer) => `External BGP peer ${peer.address} does not have route-limit configured. This protects against route table exhaustion.`,
    'All external BGP peers have route-limit configured.'
  ),
};

/**
 * HUAWEI-BGP-006: External BGP peers should have prefix filtering configured
 */
export const BgpPeerPrefixFilterRequired: IRule = {
  id: 'HUAWEI-BGP-006',
  selector: 'bgp',
  vendor: 'huawei-vrp',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure prefix filtering using "peer <ip> ip-prefix <name> import/export" or "peer <ip> route-policy <name>".',
    security: {
      cwe: ['CWE-284'],
    },
    tags: [
      { type: 'general', label: 'access-control' },
      { type: 'general', label: 'bgp' },
      { type: 'general', label: 'routing' },
    ],
  },
  check: perBgpPeer(
    'HUAWEI-BGP-006',
    'warning',
    true,
    (model, peer) => peerHas(model, peer, /^(ip-prefix|route-policy|filter-policy)\s+\S+\s+(import|export)\b/i),
    (peer) => `External BGP peer ${peer.address} does not have prefix filtering configured. Filter bogons and unwanted prefixes.`,
    'All external BGP peers have prefix filtering configured.'
  ),
};

/**
 * HUAWEI-BGP-007: BGP should have graceful restart enabled
 */
export const BgpGracefulRestartRequired: IRule = {
  id: 'HUAWEI-BGP-007',
  selector: 'bgp',
  vendor: 'huawei-vrp',
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable graceful restart using "graceful-restart" command in BGP configuration.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isBgpProcess(node)) return [];
    const enabled = subtreeOf(node).some((n) => /^graceful-restart(\s|$)/i.test(lineOf(n)));
    if (!enabled) {
      return fail('HUAWEI-BGP-007', node, 'info', 'BGP graceful restart is not enabled. Enable for non-disruptive failover.', context, true);
    }
    return pass('HUAWEI-BGP-007', node, 'BGP graceful restart is enabled.', context);
  },
};

// ----------------------------------------------------------------------------
// OSPF / IS-IS authentication
// ----------------------------------------------------------------------------

/** Authentication mode after `keyword` on a line (`md5`, `hmac-sha256`, `keychain`, `simple`, `null`). */
const authModeOf = (text: string, keyword: string): string | undefined => {
  const match = new RegExp(`^${keyword}\\s+(\\S+)`, 'i').exec(text);
  return match?.[1]?.toLowerCase();
};

/** A mode that authenticates with a digest or keychain (not plain text, not none). */
const isStrongAuthMode = (mode: string | undefined): boolean =>
  mode !== undefined && mode !== 'simple' && mode !== 'null';

const ipToInt = (ip: string): number | undefined => {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) return undefined;
  return parts.reduce((acc, p) => acc * 256 + p, 0);
};

/** Area id as dotted quad (`0` and `0.0.0.0` are the same area). */
const normaliseAreaId = (area: string): string => {
  if (/^\d+$/.test(area)) {
    const n = Number(area);
    return [24, 16, 8, 0].map((shift) => Math.floor(n / 2 ** shift) % 256).join('.');
  }
  return area;
};

interface OspfAuthentication {
  mode?: string;
  ipsec?: true;
}

/** Authentication settings in a process, area or interface view. */
const ospfAuthentication = (node: ConfigNode, prefix: '' | 'ospf ' | 'ospfv3 ', ipsec: boolean): OspfAuthentication => {
  const auth: OspfAuthentication = {};
  for (const child of node.children) {
    const line = lineOf(child);
    if (new RegExp(`^undo ${prefix}authentication-mode(?: |$)`, 'i').test(line)) {
      delete auth.mode;
    } else {
      auth.mode = authModeOf(line, `${prefix}authentication-mode`) ?? auth.mode;
    }
    if (!ipsec) continue;
    if (new RegExp(`^undo ${prefix}ipsec sa(?: |$)`, 'i').test(line)) delete auth.ipsec;
    else if (new RegExp(`^${prefix}ipsec sa \\S+`, 'i').test(line)) auth.ipsec = true;
  }
  return auth;
};

interface OspfProcess {
  version: 'ospf' | 'ospfv3';
  id: string;
  auth: OspfAuthentication;
}

interface OspfInterface {
  addresses: number[];
  v2Area?: { process: string; area: string };
  v3Areas: Map<string, string>;
  v2Auth: OspfAuthentication;
  v3Auth: OspfAuthentication;
}

interface OspfIndex {
  processOfArea: Map<ConfigNode, OspfProcess>;
  interfaces: OspfInterface[];
}

const buildOspfIndex = (nodes: readonly ConfigNode[]): OspfIndex => {
  const processOfArea = new Map<ConfigNode, OspfProcess>();
  const interfaces: OspfInterface[] = [];
  for (const node of nodes) {
    const process = /^(ospfv3|ospf)\s+(\d+)(?:\s|$)/i.exec(node.id);
    if (process?.[2]) {
      const version = process[1]?.toLowerCase() === 'ospfv3' ? 'ospfv3' : 'ospf';
      const entry = { version, id: process[2], auth: version === 'ospfv3' ? ospfAuthentication(node, '', true) : {} } as const;
      for (const child of node.children) {
        if (/^area\s+\S+/i.test(child.id)) processOfArea.set(child, entry);
      }
    }
    if (!startsWithIgnoreCase(node.id, 'interface ')) continue;
    const intf: OspfInterface = {
      addresses: [],
      v3Areas: new Map(),
      v2Auth: ospfAuthentication(node, 'ospf ', false),
      v3Auth: ospfAuthentication(node, 'ospfv3 ', true),
    };
    for (const child of node.children) {
      const text = lineOf(child);
      const address = /^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s/i.exec(text)?.[1];
      const addressInt = address ? ipToInt(address) : undefined;
      if (addressInt !== undefined) intf.addresses.push(addressInt);
      const v2 = /^ospf enable (\d+) area (\S+)/i.exec(text);
      if (v2?.[1] && v2[2]) intf.v2Area = { process: v2[1], area: normaliseAreaId(v2[2]) };
      if (/^undo ospf enable(?: |$)/i.test(text)) delete intf.v2Area;
      const v3 = /^(undo )?ospfv3 (\d+)(?: area (\S+))?/i.exec(text);
      if (!v3?.[2]) continue;
      if (v3[1]) intf.v3Areas.delete(v3[2]);
      else if (v3[3]) intf.v3Areas.set(v3[2], normaliseAreaId(v3[3]));
    }
    interfaces.push(intf);
  }
  return { processOfArea, interfaces };
};

const ospfIndexFact = defineFact('huawei-vrp/ospf-index', (doc) => buildOspfIndex(doc.statements()));

const ospfIndexOf = (context: Context | undefined, fallback: ConfigNode): OspfIndex => {
  const doc = documentOf(context);
  return doc ? doc.memo(ospfIndexFact) : buildOspfIndex(subtreeOf(fallback));
};

/** OSPFv2 interfaces in this area, by explicit membership or an IPv4 network. */
const ospfV2InterfacesInArea = (area: ConfigNode, areaId: string, index: OspfIndex, process?: string): OspfInterface[] => {
  const networks = area.children
    .map((c) => /^network\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)/i.exec(lineOf(c)))
    .map((m) => (m?.[1] && m[2] ? { net: ipToInt(m[1]), wildcard: ipToInt(m[2]) } : undefined))
    .filter((n): n is { net: number; wildcard: number } => n?.net !== undefined && n.wildcard !== undefined);
  const covers = (address: number): boolean =>
    networks.some(({ net, wildcard }) => {
      const mask = ~wildcard >>> 0;
      return ((address & mask) >>> 0) === ((net & mask) >>> 0);
    });
  return index.interfaces.filter((i) =>
    i.v2Area ? i.v2Area.process === process && i.v2Area.area === areaId : i.addresses.some(covers)
  );
};

/**
 * HUAWEI-OSPF-003: OSPF area should have authentication configured.
 *
 * Interface authentication takes precedence over area authentication.
 * OSPFv3 also supports process authentication and IPsec SAs.
 */
export const OspfAreaAuthenticationRequired: IRule = {
  id: 'HUAWEI-OSPF-003',
  selector: 'area',
  vendor: 'huawei-vrp',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure HMAC-SHA256 authentication for the OSPF area or its interfaces. For OSPFv3, process authentication and IPsec SAs can also protect the area. Check for interface settings that override area authentication.',
    security: {
      cwe: ['CWE-287'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'ospf' },
      { type: 'general', label: 'routing' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const areaId = /^area (\S+)$/i.exec(node.id)?.[1];
    if (!areaId) return [];
    const index = ospfIndexOf(context, node);
    const process = index.processOfArea.get(node);
    const v3 = process?.version === 'ospfv3';
    const protocol = v3 ? 'OSPFv3' : 'OSPF';
    const areaAuth = ospfAuthentication(node, '', v3);
    const areaMode = areaAuth.mode ?? process?.auth.mode;
    const areaIpsec = areaAuth.ipsec ?? process?.auth.ipsec;
    const normalisedArea = normaliseAreaId(areaId);
    const members = v3
      ? index.interfaces.filter((i) => i.v3Areas.get(process.id) === normalisedArea)
      : ospfV2InterfacesInArea(node, normalisedArea, index, process?.id);
    const memberModes = members.map((i) => (v3 ? i.v3Auth.mode : i.v2Auth.mode) ?? areaMode);
    const covered = members.length > 0
      ? members.every((i, at) => areaIpsec || (v3 && i.v3Auth.ipsec) || isStrongAuthMode(memberModes[at]))
      : areaIpsec || isStrongAuthMode(areaMode);
    const name = `${protocol} area ${areaId}`;
    if (covered) return pass('HUAWEI-OSPF-003', node, `${name} has authentication configured.`, context);

    const advice = v3 ? 'Enable HMAC-SHA256 authentication or configure an IPsec SA.' : 'Enable HMAC-SHA256 authentication.';
    const plain = members.length > 0 ? memberModes.includes('simple') : areaMode === 'simple';
    const message = plain
      ? `${name} uses plain-text (simple) authentication on at least one link or as the area setting. ${advice}`
      : `${name} lacks authentication for the area or at least one participating interface. ${advice}`;
    return fail('HUAWEI-OSPF-003', node, 'warning', message, context);
  },
};

const isIsisProcess = (node: ConfigNode): boolean => /^isis\s+\d+\b/i.test(node.id);

/** `is-level` of an IS-IS process (`level-1-2` when not set). */
const isisLevelOf = (node: ConfigNode): string =>
  node.children.map((c) => /^is-level\s+(\S+)/i.exec(lineOf(c))?.[1]?.toLowerCase()).find((l) => l !== undefined) ??
  'level-1-2';

const isisAuthCheck = (ruleId: string, keyword: string, kind: string, skipLevel: string) =>
  (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isIsisProcess(node)) return [];
    if (isisLevelOf(node) === skipLevel) {
      return pass(ruleId, node, `IS-IS runs at ${skipLevel} only; ${kind} authentication does not apply.`, context);
    }
    // The last mode line decides; `undo` takes it away.
    let mode: string | undefined;
    let sendOnly = false;
    let snp: string | undefined;
    for (const c of node.children) {
      const text = lineOf(c);
      if (new RegExp(`^undo\\s+${keyword}\\b`, 'i').test(text)) {
        mode = undefined;
        sendOnly = false;
        snp = undefined;
        continue;
      }
      const found = authModeOf(text, keyword);
      if (found !== undefined) {
        mode = found;
        sendOnly = /\sall-send-only(?:\s|$)/i.test(text);
        snp = /\ssnp-packet\s+(send-only|authentication-avoid)(?:\s|$)/i.exec(text)?.[1]?.toLowerCase();
      }
    }
    if (mode === 'simple') {
      return fail(ruleId, node, 'warning', `IS-IS ${kind} authentication is plain text (simple). Use MD5, HMAC-SHA256 or a keychain.`, context);
    }
    if (!isStrongAuthMode(mode)) {
      return fail(ruleId, node, 'warning', `IS-IS does not have ${kind} authentication configured. Enable MD5 authentication.`, context);
    }
    if (sendOnly) {
      return fail(
        ruleId,
        node,
        'warning',
        `IS-IS ${kind} authentication authenticates sent packets only ("all-send-only"); received LSPs and SNPs are not checked. Remove "all-send-only".`, context
      );
    }
    if (snp) {
      return pass(ruleId, node, `IS-IS has ${kind} authentication configured; received SNPs are not checked ("snp-packet ${snp}").`, context);
    }
    return pass(ruleId, node, `IS-IS has ${kind} authentication configured.`, context);
  };

/**
 * HUAWEI-ISIS-001: IS-IS should have area authentication configured
 * (Level-1 LSPs; not needed when the process runs at level-2 only).
 */
export const IsisAreaAuthenticationRequired: IRule = {
  id: 'HUAWEI-ISIS-001',
  selector: 'isis',
  vendor: 'huawei-vrp',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure IS-IS area authentication using "area-authentication-mode md5 cipher <key>".',
    security: {
      cwe: ['CWE-287'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'isis' },
      { type: 'general', label: 'routing' },
    ],
  },
  check: isisAuthCheck('HUAWEI-ISIS-001', 'area-authentication-mode', 'area', 'level-2'),
};

/**
 * HUAWEI-ISIS-002: IS-IS should have domain authentication configured
 * (Level-2 LSPs; not needed when the process runs at level-1 only).
 */
export const IsisDomainAuthenticationRequired: IRule = {
  id: 'HUAWEI-ISIS-002',
  selector: 'isis',
  vendor: 'huawei-vrp',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure IS-IS domain authentication using "domain-authentication-mode md5 cipher <key>".',
    security: {
      cwe: ['CWE-287'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'isis' },
      { type: 'general', label: 'routing' },
    ],
  },
  check: isisAuthCheck('HUAWEI-ISIS-002', 'domain-authentication-mode', 'domain', 'level-1'),
};

// ----------------------------------------------------------------------------
// VRRP
// ----------------------------------------------------------------------------

/**
 * HUAWEI-VRRP-001: VRRP should have authentication configured
 *
 * One finding per VRRP group (VRID) on the interface without MD5 or
 * HMAC-SHA256 authentication; plain-text (`simple`) does not count.
 */
export const VrrpAuthenticationRequired: IRule = {
  id: 'HUAWEI-VRRP-001',
  selector: 'interface',
  vendor: 'huawei-vrp',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure VRRP authentication using "vrrp vrid <id> authentication-mode md5 <key>".',
    security: {
      cwe: ['CWE-287'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'vrrp' },
      { type: 'general', label: 'gateway' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const groups = new Map<string, ConfigNode>();
    const modes = new Map<string, string>();
    for (const child of node.children) {
      const text = lineOf(child);
      const vrid = /^vrrp\s+vrid\s+(\d+)\s+(\S+)(?:\s+(\S+))?/i.exec(text);
      if (!vrid?.[1] || !vrid[2]) continue;
      if (!groups.has(vrid[1])) groups.set(vrid[1], child);
      if (equalsIgnoreCase(vrid[2], 'authentication-mode') && vrid[3]) modes.set(vrid[1], vrid[3].toLowerCase());
    }
    if (groups.size === 0) return pass('HUAWEI-VRRP-001', node, 'No VRRP configured on this interface.', context);

    const findings: RuleResult[] = [];
    for (const [vrid, line] of groups) {
      const mode = modes.get(vrid);
      if (mode === 'simple') {
        findings.push(fail('HUAWEI-VRRP-001', line, 'warning', `VRRP VRID ${vrid} uses plain-text (simple) authentication. Use MD5 or HMAC-SHA256.`, context));
      } else if (mode === undefined) {
        findings.push(fail('HUAWEI-VRRP-001', line, 'warning', `VRRP VRID ${vrid} does not have authentication configured. Enable MD5 authentication.`, context));
      }
    }
    return findings.length > 0 ? findings : pass('HUAWEI-VRRP-001', node, 'VRRP groups have authentication configured.', context);
  },
};

// ----------------------------------------------------------------------------
// Interface hardening
// ----------------------------------------------------------------------------

/**
 * HUAWEI-IF-005: Layer 3 physical interfaces should not send ICMP redirects
 *
 * `undo icmp redirect send` in the interface or system view disables them.
 * The VRP default could not be checked, so an interface without either line
 * gets an `info` hint; an explicit `icmp redirect send` is a warning.
 */
export const InterfaceIcmpRedirectDisabled: IRule = {
  id: 'HUAWEI-IF-005',
  selector: 'interface',
  vendor: 'huawei-vrp',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable ICMP redirect on external interfaces using "undo icmp redirect send".',
    security: {
      cwe: ['CWE-940'],
    },
    tags: [
      { type: 'general', label: 'icmp' },
      { type: 'general', label: 'redirect' },
      { type: 'general', label: 'mitm' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const name = interfaceNameOf(node);
    if (!isPhysicalPort(name) || !isActiveL3Interface(node)) {
      return pass('HUAWEI-IF-005', node, 'Not an active Layer 3 physical interface.', context);
    }
    const own = node.children.map(lineOf);
    if (own.some((t) => equalsIgnoreCase(t, 'icmp redirect send'))) {
      return fail('HUAWEI-IF-005', node, 'warning', `Interface ${name} sends ICMP redirects. Add "undo icmp redirect send".`, context);
    }
    if (own.some((t) => equalsIgnoreCase(t, 'undo icmp redirect send')) || hasGlobalLine(context, node, 'undo icmp redirect send')) {
      return pass('HUAWEI-IF-005', node, 'ICMP redirect is disabled.', context);
    }
    return fail(
      'HUAWEI-IF-005',
      node,
      'info',
      `Interface ${name} does not disable ICMP redirects ("undo icmp redirect send" is not configured; the VRP default is not verified). Disable them explicitly.`, context,
      true
    );
  },
};

/**
 * HUAWEI-IF-006: Interfaces should not forward directed broadcasts
 *
 */
export const InterfaceDirectedBroadcastDisabled: IRule = {
  id: 'HUAWEI-IF-006',
  selector: 'interface',
  vendor: 'huawei-vrp',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable directed broadcast forwarding with "undo ip forward-broadcast".',
    security: {
      cwe: ['CWE-406'],
    },
    tags: [
      { type: 'general', label: 'smurf' },
      { type: 'general', label: 'amplification' },
      { type: 'general', label: 'dos' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const name = interfaceNameOf(node);
    if (isLoopbackInterface(name) || !isEnabledIpv4Interface(node)) {
      return pass('HUAWEI-IF-006', node, 'Not an active Layer 3 interface.', context);
    }
    let enabled: ConfigNode | undefined;
    for (const child of node.children) {
      const line = lineOf(child);
      if (/^ip forward-broadcast(?: acl \d+)?$/i.test(line)) enabled = child;
      else if (/^undo ip forward-broadcast$/i.test(line)) enabled = undefined;
    }
    if (enabled) {
      return fail('HUAWEI-IF-006', enabled, 'warning', `Interface ${name} is configured to forward directed broadcasts.`, context);
    }
    return pass('HUAWEI-IF-006', node, 'No explicit directed broadcast forwarding on this interface.', context);
  },
};

/**
 * HUAWEI-IF-007: Layer 3 interfaces should have ARP proxy disabled
 *
 * Tracks routed, intra-VLAN and inter-VLAN proxy ARP independently.
 */
export const InterfaceArpProxyDisabled: IRule = {
  id: 'HUAWEI-IF-007',
  selector: 'interface',
  vendor: 'huawei-vrp',
  category: 'Service-Hardening',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Review the enabled proxy ARP mode and disable it if the interface does not require it.',
    security: {
      cwe: ['CWE-290'],
    },
    tags: [
      { type: 'general', label: 'arp' },
      { type: 'general', label: 'spoofing' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const name = interfaceNameOf(node);
    if ((!isVlanInterface(name) && !isPhysicalPort(name)) || !isEnabledIpv4Interface(node)) {
      return pass('HUAWEI-IF-007', node, 'Not an active Layer 3 interface.', context);
    }
    const enabled = new Map<string, ConfigNode>();
    for (const child of node.children) {
      const match = /^(undo )?arp[ -]proxy (?:((?:inter|inner)-sub-vlan-proxy) )?enable$/i.exec(child.id);
      if (!match) continue;
      const mode = (match[2] ?? 'routed').toLowerCase();
      if (match[1]) enabled.delete(mode);
      else enabled.set(mode, child);
    }
    for (const child of enabled.values()) {
      return fail('HUAWEI-IF-007', child, 'info', `Interface ${name} has ARP proxy enabled.`, context);
    }
    return pass('HUAWEI-IF-007', node, 'No explicit ARP proxy setting enables this interface.', context);
  },
};

/**
 * HUAWEI-IF-008: Layer 3 physical interfaces should have uRPF enabled
 */
export const InterfaceUrpfRequired: IRule = {
  id: 'HUAWEI-IF-008',
  selector: 'interface',
  vendor: 'huawei-vrp',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable uRPF on edge interfaces using "urpf strict" or "urpf loose".',
    security: {
      cwe: ['CWE-290'],
    },
    tags: [
      { type: 'general', label: 'spoofing' },
      { type: 'general', label: 'urpf' },
      { type: 'general', label: 'anti-spoofing' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const name = interfaceNameOf(node);
    if (!isPhysicalPort(name) || !isActiveL3Interface(node)) {
      return pass('HUAWEI-IF-008', node, 'Not an active Layer 3 physical interface.', context);
    }
    if (!node.children.some((c) => /^(ip\s+)?urpf\s+(strict|loose)\b/i.test(lineOf(c)))) {
      return fail('HUAWEI-IF-008', node, 'info', `Interface ${name} does not have uRPF enabled. Consider adding "urpf strict" or "urpf loose".`, context);
    }
    return pass('HUAWEI-IF-008', node, 'uRPF is enabled.', context);
  },
};

/** Words in an interface description that mark an external link. */
const EXTERNAL_DESCRIPTION = /\b(wan|isp|external|uplink|internet)\b/i;

/** The message of an interface HUAWEI-IF-009 does not judge, with the words it reads (keep in step with EXTERNAL_DESCRIPTION). */
const NOT_JUDGED_MESSAGE =
  'Not judged: the description does not mark this interface as WAN or external (words: wan, isp, external, uplink, internet)';

/**
 * HUAWEI-IF-009: Interfaces described as WAN or external should have LLDP disabled
 *
 * Interfaces whose description names an external link (WAN, ISP, external,
 * uplink, Internet as whole words) should run `undo lldp enable` unless LLDP
 * is disabled globally.
 */
export const InterfaceLldpDisabled: IRule = {
  id: 'HUAWEI-IF-009',
  selector: 'interface',
  vendor: 'huawei-vrp',
  category: 'Service-Hardening',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable LLDP on external interfaces using "undo lldp enable".',
    security: {
      cwe: ['CWE-200'],
    },
    tags: [
      { type: 'general', label: 'information-disclosure' },
      { type: 'general', label: 'lldp' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const name = interfaceNameOf(node);
    if (!isPhysicalPort(name) || node.children.some((c) => equalsIgnoreCase(lineOf(c), 'shutdown'))) {
      return pass('HUAWEI-IF-009', node, 'Not an active physical interface.', context);
    }
    const external = node.children.some((c) => {
      const description = /^description\s+(.+)$/i.exec(lineOf(c))?.[1];
      return description !== undefined && EXTERNAL_DESCRIPTION.test(description.replace(/[-_]/g, ' '));
    });
    if (!external) return pass('HUAWEI-IF-009', node, NOT_JUDGED_MESSAGE, context);

    const lldpOff = node.children.some((c) => /^(undo\s+lldp\s+enable|lldp\s+disable|lldp\s+admin-status\s+disable)$/i.test(lineOf(c)));
    if (lldpOff || hasGlobalLine(context, node, 'undo lldp enable')) {
      return pass('HUAWEI-IF-009', node, 'LLDP is disabled on this interface.', context);
    }
    return fail('HUAWEI-IF-009', node, 'info', `External interface ${name} does not have LLDP disabled. Add "undo lldp enable".`, context);
  },
};

// ----------------------------------------------------------------------------
// NTP authentication
// ----------------------------------------------------------------------------

interface NtpStatement {
  node: ConfigNode;
  /** Statement without the `ntp-service` prefix. */
  text: string;
}

/** `ntp-service` statements, flat (`ntp-service unicast-server ...`) or nested under `ntp-service`. */
const ntpStatementsOf = (nodes: ConfigNode[]): NtpStatement[] => {
  const out: NtpStatement[] = [];
  for (const node of nodes) {
    if (!/^ntp-service(\s|$)/i.test(node.id)) continue;
    const own = lineOf(node).replace(/^ntp-service\s*/i, '');
    if (own) out.push({ node, text: own });
    for (const child of node.children) out.push({ node: child, text: lineOf(child) });
  }
  return out;
};

/**
 * HUAWEI-NTP-001: NTP should have authentication enabled
 *
 * Reported once per configuration, at the first `ntp-service` line: NTP
 * authentication must be enabled with at least one key, and each unicast
 * server or peer must name a key.
 */
export const NtpAuthenticationRequired: IRule = {
  id: 'HUAWEI-NTP-001',
  selector: 'ntp-service',
  vendor: 'huawei-vrp',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Enable NTP authentication using "ntp-service authentication enable", configure keys with "ntp-service authentication-keyid <id> authentication-mode hmac-sha256 cipher <key>" and reference a key on each server.',
    security: {
      cwe: ['CWE-287'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'ntp' },
      { type: 'general', label: 'time' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const ntpNodes = nodesMatching(context, node, 'ntp-service id', (n) => /^ntp-service(\s|$)/i.test(n.id));
    if (ntpNodes[0] !== undefined && ntpNodes[0] !== node) return [];
    const statements = ntpStatementsOf(ntpNodes.length > 0 ? ntpNodes : [node]);
    const servers = statements.filter((s) => /^unicast-(server|peer)\s+\S/i.test(s.text));
    if (servers.length === 0) return pass('HUAWEI-NTP-001', node, 'No NTP unicast server or peer to authenticate.', context);

    const enabled = statements.some((s) => /^authentication\s+enable$/i.test(s.text));
    const hasKey = statements.some((s) => /^authentication-keyid\s+\d+\s+authentication-mode\s/i.test(s.text));
    if (!enabled || !hasKey) {
      const missing = [!enabled ? '"ntp-service authentication enable"' : '', !hasKey ? 'an authentication key' : '']
        .filter(Boolean)
        .join(' and ');
      return fail('HUAWEI-NTP-001', node, 'warning', `NTP authentication is not configured: ${missing} missing.`, context, true);
    }
    const findings = servers
      .filter((s) => !/\bauthentication-keyid\s+\d+/i.test(s.text))
      .map((s) => fail('HUAWEI-NTP-001', s.node, 'warning', `NTP ${s.text.split(/\s+/).slice(0, 2).join(' ')} does not use an authentication key.`, context));
    return findings.length > 0 ? findings : pass('HUAWEI-NTP-001', node, 'NTP authentication is configured.', context);
  },
};

// ----------------------------------------------------------------------------
// CPU-defend, HWTACACS, banner, SNMPv3
// ----------------------------------------------------------------------------

/**
 * HUAWEI-CTRL-001: CPU-defend policy should have auto-defend enabled
 *
 * Only an explicit disable is reported.
 */
export const CpuDefendAutoDefendEnabled: IRule = {
  id: 'HUAWEI-CTRL-001',
  selector: 'cpu-defend policy',
  vendor: 'huawei-vrp',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable auto-defend in CPU-defend policy using "auto-defend enable".',
    security: {
      cwe: ['CWE-770'],
    },
    tags: [
      { type: 'general', label: 'dos' },
      { type: 'general', label: 'control-plane' },
      { type: 'general', label: 'protection' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    let disabled: ConfigNode | undefined;
    for (const child of node.children) {
      if (equalsIgnoreCase(child.id, 'undo auto-defend enable')) disabled = child;
      else if (equalsIgnoreCase(child.id, 'auto-defend enable')) disabled = undefined;
    }
    if (disabled) return fail('HUAWEI-CTRL-001', disabled, 'warning', 'CPU-defend policy explicitly disables attack source tracing.', context);
    return pass('HUAWEI-CTRL-001', node, 'No explicit disable of attack source tracing.', context);
  },
};

/**
 * HUAWEI-AAA-003: HWTACACS server template should have an encrypted shared key
 *
 * A key on the template (`hwtacacs-server shared-key cipher ...`) or on each
 * server line. A plain-text key, or no key at all, is reported.
 */
export const HwtacacsSharedKeyEncrypted: IRule = {
  id: 'HUAWEI-AAA-003',
  selector: 'hwtacacs-server template',
  vendor: 'huawei-vrp',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure encrypted shared-key using "hwtacacs-server shared-key cipher <key>".',
    security: {
      cwe: ['CWE-256'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'tacacs' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const findings: RuleResult[] = [];
    let templateKey = false;
    const servers: { node: ConfigNode; ownKey: boolean }[] = [];
    for (const child of node.children) {
      const text = lineOf(child);
      const key = /\bshared-key\s+(\S+)/i.exec(text);
      if (key?.[1] && !equalsIgnoreCase(key[1], 'cipher')) {
        findings.push(fail('HUAWEI-AAA-003', child, 'error', 'HWTACACS shared key is in plain text. Use "shared-key cipher".', context));
      }
      if (/^hwtacacs-server\s+shared-key\s+cipher\s+\S/i.test(text)) templateKey = true;
      if (/^hwtacacs-server\s+(authentication|authorization|accounting)\s+\S/i.test(text)) {
        servers.push({ node: child, ownKey: /\bshared-key\s+cipher\s+\S/i.test(text) });
      }
    }
    if (!templateKey) {
      const unkeyed = servers.filter((s) => !s.ownKey);
      if (servers.length === 0 || unkeyed.length === servers.length) {
        findings.push(fail('HUAWEI-AAA-003', node, 'error', 'HWTACACS server template does not have an encrypted shared key configured.', context));
      } else {
        for (const s of unkeyed) {
          findings.push(fail('HUAWEI-AAA-003', s.node, 'error', 'HWTACACS server has no shared key and the template has none.', context));
        }
      }
    }
    return findings.length > 0 ? findings : pass('HUAWEI-AAA-003', node, 'HWTACACS server template has encrypted shared-key.', context);
  },
};

/**
 * HUAWEI-AAA-004: HWTACACS should have a secondary server configured
 */
export const HwtacacsSecondaryServer: IRule = {
  id: 'HUAWEI-AAA-004',
  selector: 'hwtacacs-server template',
  vendor: 'huawei-vrp',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure secondary HWTACACS server for redundancy.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const hasSecondary = node.children.some((c) =>
      /^hwtacacs-server\s+(authentication|authorization|accounting)\s+\S.*\bsecondary\b/i.test(lineOf(c))
    );
    if (!hasSecondary) {
      return fail('HUAWEI-AAA-004', node, 'warning', 'HWTACACS server template does not have secondary server configured. Add redundancy.', context);
    }
    return pass('HUAWEI-AAA-004', node, 'HWTACACS server template has secondary server configured.', context);
  },
};

/**
 * HUAWEI-SYS-005: Login banner should be configured
 *
 * Judged once per configuration at `sysname`: a configuration without
 * `header login` gets an `info` finding.
 */
export const LoginBannerRequired: IRule = {
  id: 'HUAWEI-SYS-005',
  selector: 'sysname',
  vendor: 'huawei-vrp',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure login banner using "header login" command with legal warning text.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const banner = nodesMatching(context, node, 'header login', (n) => /^header\s+login\s+\S/i.test(n.id)).length > 0;
    if (!banner) {
      return fail('HUAWEI-SYS-005', node, 'info', 'Login banner is not configured. Add "header login information" with a legal warning.', context, true);
    }
    return pass('HUAWEI-SYS-005', node, 'Login banner is configured.', context);
  },
};

const WEAK_SNMP_AUTH = new Set(['md5', 'sha']);
const WEAK_SNMP_PRIVACY = new Set(['des56', 'des', '3des', '3des168']);

/**
 * HUAWEI-SYS-006: SNMPv3 users should use strong authentication and privacy
 *
 * Reads the algorithm after `authentication-mode` and `privacy-mode` on each
 * `snmp-agent usm-user` line: MD5 and SHA-1 (`sha`) authentication, DES and
 * 3DES privacy are weak.
 */
export const SnmpV3StrongAuth: IRule = {
  id: 'HUAWEI-SYS-006',
  selector: 'snmp-agent usm-user',
  vendor: 'huawei-vrp',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Use strong authentication for SNMPv3 users: "authentication-mode sha2-256" and "privacy-mode aes256".',
    security: {
      cwe: ['CWE-327'],
    },
    tags: [
      { type: 'general', label: 'cryptography' },
      { type: 'general', label: 'snmp' },
      { type: 'general', label: 'authentication' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const text = lineOf(node);
    const auth = /\bauthentication-mode\s+(\S+)/i.exec(text)?.[1]?.toLowerCase();
    const privacy = /\bprivacy-mode\s+(\S+)/i.exec(text)?.[1]?.toLowerCase();
    if (auth !== undefined && WEAK_SNMP_AUTH.has(auth)) {
      return fail('HUAWEI-SYS-006', node, 'warning', `SNMPv3 user uses weak authentication algorithm ${auth.toUpperCase()}. Use SHA2-256 or SHA2-512.`, context);
    }
    if (privacy !== undefined && WEAK_SNMP_PRIVACY.has(privacy)) {
      return fail('HUAWEI-SYS-006', node, 'warning', `SNMPv3 user uses weak privacy algorithm ${privacy.toUpperCase()}. Use AES128 or AES256.`, context);
    }
    return pass('HUAWEI-SYS-006', node, 'SNMPv3 user has acceptable security configuration.', context);
  },
};

// ============================================================================
// Secret storage
// ============================================================================

/** Keywords after which "simple <value>" stores a plain-text secret. */
const HUAWEI_SIMPLE_AFTER: ReadonlySet<string> = new Set(['password', 'shared-key', 'pre-shared-key']);

/** Words after which the rest of a line is free text, not a command. */
const HUAWEI_FREE_TEXT: ReadonlySet<string> = new Set(['description', 'remark', 'alias']);
/** Words followed by a secret value: a free-text word there is the value ("password simple alias"). */
const HUAWEI_VALUE_AFTER: ReadonlySet<string> = new Set(['simple', 'plain', 'cipher', 'read', 'write', 'shared-key']);
/** Commands whose whole line is free text or a name. */
const HUAWEI_TEXT_COMMANDS: ReadonlySet<string> = new Set(['header', 'sysname', 'description', 'remark', 'alias']);

/** VRP cipher text: %^%#...%^%#, %$%$...%$%$, %@%@...%@%@, %#%#...%#%#, @%@%...@%@%. */
const HUAWEI_CIPHERTEXT = /^(%\^%#|%\$%\$|%@%@|%#%#|@%@%)/;

interface HuaweiSecret {
  level: RuleResult['level'];
  index: number;
  problem: string;
  fix: string;
}

const HUAWEI_CIPHER_FIX = 'Re-enter it with the "cipher" keyword (for example "peer <ip> password cipher <key>", "radius-server shared-key cipher <key>", "authentication-mode md5 1 cipher <key>").';

/** The secret a VRP line stores in a weak form, if any. */
const huaweiSecret = (node: ConfigNode): HuaweiSecret | null => {
  const lower = node.params.map((w) => w.toLowerCase());
  // Free text ("description uplink password simple x") is not a command
  const text = lower.findIndex((w, i) => HUAWEI_FREE_TEXT.has(w) && !HUAWEI_VALUE_AFTER.has(lower[i - 1] ?? ''));
  const p = text < 0 ? lower : lower.slice(0, text);
  const [p0, p1, p2] = p;
  if (p0 === undefined || HUAWEI_TEXT_COMMANDS.has(p0)) return null;
  // HUAWEI-AAA-003 owns HWTACACS keys
  if (p0.startsWith('hwtacacs-server')) return null;
  if (p0 === 'local-user') {
    // "password simple" is HUAWEI-AAA-001; reversible "cipher" is judged here
    const pw = p.indexOf('password', 2);
    if (pw > 0 && p[pw + 1] === 'cipher' && p[pw + 2] !== undefined) {
      return {
        level: 'warning',
        index: pw + 2,
        problem: 'Local user password is stored with the reversible "cipher" form',
        fix: 'Use "local-user <name> password irreversible-cipher <password>": a reversible password can be recovered by a privileged user (CVE-2015-8085).',
      };
    }
    return null;
  }
  if (p0 === 'snmp-agent' && p1 === 'community' && (p2 === 'read' || p2 === 'write')) {
    const name = p[3];
    if (name === undefined || name === 'cipher' || HUAWEI_CIPHERTEXT.test(name)) return null;
    return {
      level: 'warning',
      index: 3,
      problem: 'SNMP community is stored without "cipher"',
      fix: `Re-enter it as "snmp-agent community ${p2} cipher <name>", or move to SNMPv3.`,
    };
  }
  for (let j = 1; j + 1 < p.length; j++) {
    const word = p[j];
    // "... password|shared-key|pre-shared-key ... simple <value>"
    if (word === 'simple' && p.slice(0, j).some((w) => HUAWEI_SIMPLE_AFTER.has(w))) {
      return { level: 'error', index: j + 1, problem: 'Secret is stored in plain text ("simple")', fix: HUAWEI_CIPHER_FIX };
    }
    // "... authentication-mode <alg> [key-id] plain <value>" (OSPF, IS-IS, NTP, VRRP)
    if (word === 'plain' && p.slice(0, j).some((w) => w.endsWith('authentication-mode'))) {
      return { level: 'error', index: j + 1, problem: 'Secret is stored in plain text ("plain")', fix: HUAWEI_CIPHER_FIX };
    }
  }
  // radius-server ... shared-key <value> with no storage keyword (older VRP)
  if (p0 === 'radius-server') {
    const k = p.indexOf('shared-key');
    const value = k < 0 ? undefined : p[k + 1];
    if (value !== undefined && value !== 'cipher' && value !== 'simple' && !HUAWEI_CIPHERTEXT.test(value)) {
      return {
        level: 'warning',
        index: k + 1,
        problem: 'RADIUS shared key has no "cipher" keyword and may be stored in plain text',
        fix: 'Re-enter it as "radius-server shared-key cipher <key>".',
      };
    }
  }
  return null;
};

/**
 * HUAWEI-SEC-001: secrets must not be stored with "simple" / "plain", SNMP
 * communities without "cipher", or local-user passwords with reversible
 * "cipher" (Huawei VRP).
 *
 * "local-user ... password simple" belongs to HUAWEI-AAA-001 and HWTACACS
 * keys to HUAWEI-AAA-003.
 */
export const HuaweiSecretStorage: IRule = {
  id: 'HUAWEI-SEC-001',
  vendor: 'huawei-vrp',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Secrets must not be stored with "simple"/"plain"; SNMP communities need "cipher", local users "irreversible-cipher"',
    remediation:
      'Re-enter each key with the "cipher" keyword (for example "peer 10.1.1.1 password cipher <key>", "radius-server shared-key cipher <key>", "ospf authentication-mode md5 1 cipher <key>", "snmp-agent community read cipher <name>"). For local users use "local-user <name> password irreversible-cipher <password>": a reversible "cipher" password can be recovered by a privileged user (CVE-2015-8085).',
    security: {
      cwe: ['CWE-256', 'CWE-261'],
    },
    tags: [
      { type: 'general', label: 'password-storage' },
      { type: 'general', label: 'cleartext' },
      { type: 'general', label: 'encryption' },
    ],
  },
  scope: 'config',
  check: judgeWholeConfig('HUAWEI-SEC-001', 'No secret is stored in plain text or in a weak form.', (ast) => {
    const findings: SecretFinding[] = [];
    walkStatements(ast, (node) => {
      const secret = huaweiSecret(node);
      const value = secret ? node.params[secret.index] : undefined;
      if (!secret || value === undefined || isPlaceholderSecret(value)) return;
      // Fail closed: the mask runs from the value to the end of the line
      const masked = maskSecretParams(node.params, secret.index);
      findings.push({ node, level: secret.level, message: `${secret.problem}: "${masked}". ${secret.fix}`, masked });
    });
    return findings;
  }),
};

// ============================================================================
// Export all rules
// ============================================================================

export const allHuaweiRules: IRule[] = [
  SysnameRequired,
  NtpRequired,
  SnmpCommunityNotDefault,
  SnmpV3Recommended,
  InterfaceDescriptionRequired,
  AccessPortStpEdgeRequired,
  TrunkVlanRestriction,
  PortSecurityRequired,
  VtyAaaRequired,
  VtySshRequired,
  VtyIdleTimeoutRequired,
  VtyAclRequired,
  LocalUserEncryptedPassword,
  BgpRouterIdRequired,
  BgpPeerDescriptionRequired,
  OspfRouterIdRequired,
  InfoCenterEnabled,
  SyslogServerRequired,
  TelnetDisabled,
  // Ported rules
  BgpPeerAuthenticationRequired,
  BgpPeerGtsmRequired,
  BgpPeerMaxPrefixRequired,
  BgpPeerPrefixFilterRequired,
  BgpGracefulRestartRequired,
  OspfAreaAuthenticationRequired,
  IsisAreaAuthenticationRequired,
  IsisDomainAuthenticationRequired,
  VrrpAuthenticationRequired,
  InterfaceIcmpRedirectDisabled,
  InterfaceDirectedBroadcastDisabled,
  InterfaceArpProxyDisabled,
  InterfaceUrpfRequired,
  InterfaceLldpDisabled,
  NtpAuthenticationRequired,
  CpuDefendAutoDefendEnabled,
  HwtacacsSharedKeyEncrypted,
  HwtacacsSecondaryServer,
  LoginBannerRequired,
  SnmpV3StrongAuth,
  HuaweiSecretStorage,
];
