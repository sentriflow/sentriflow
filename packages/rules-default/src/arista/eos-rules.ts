// packages/rules-default/src/arista/eos-rules.ts
// Arista EOS specific rules

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context } from '@sentriflow/core';
import {
  ConfigDocument,
  defineFact,
  documentOf,
  equalsIgnoreCase,
  freeTextOf,
  startsWithIgnoreCase,
  includesIgnoreCase,
  parseInteger,
  locOf,
} from '@sentriflow/core';
import {
  hasChildCommand,
  getChildCommand,
  hasMlagConfiguration,
  getMlagConfiguration,
  checkMlagRequirements,
  hasManagementApi,
  getManagementApiNodes,
  hasHttpsTransport,
  isVxlanInterface,
  hasVxlanSourceInterface,
  getVxlanVniMappings,
  isPortChannel,
  hasVirtualRouterAddress,
  hasIpAddress,
  isShutdown,
  hasNtpServer,
  hasLoggingHost,
  hasAaa,
  hasSpanningTree,
  getSpanningTreeMode,
  isLoopback,
  isSvi,
  getInterfaceVrf,
  hasEvpnAddressFamily,
  localPasswordStorage,
  isManagementInterface,
  isExternalInterface,
  hasNoIpRedirects,
  getStormControlStatus,
  hasPortSecurity,
  hasBgpGracefulRestart,
  hasRpkiConfiguration,
  hasRpkiOriginValidation,
  getUrpfMode,
  hasMlagDualPrimaryDetection,
  getMlagReloadDelays,
  hasVrrpAuthentication,
  hasVirtualRouterMac,
  resolveBgpNeighbors,
  findBgpNeighborCommand,
} from '@sentriflow/core/helpers/arista';
import {
  isPlaceholderSecret,
  judgeWholeConfig,
  maskSecretLine,
  maskSecretParams,
  walkStatements,
  type SecretFinding,
} from '../common/secret-storage';
import { absentFinding, judgeOnce, statementsMatching, type WholeConfigJudge } from '../common/whole-config';

// A flat RIP version can appear at the root of a mixed layout. A full EOS
// release string remains a marker even when its placement is uncertain.
const judgeEosOnce = (judge: WholeConfigJudge) => judgeOnce(judge, {
  acceptMarker: (line, doc) => !/^version\s+[12]$/i.test(line.id.trim()) ||
    !doc.uncertainTopLevel(line) || doc.hasGlobalBoundary?.(line) === true,
});

/** The document of a rule's context; a bare call reads the tree it was given (the node, or nothing). */
const docOf = (context: Context, node?: ConfigNode): ConfigDocument =>
  documentOf(context) ?? ConfigDocument.of(node ? [node] : []);

// ============================================================================
// System Configuration Rules
// ============================================================================

/**
 * ARI-SYS-001: Hostname must be configured
 */
export const HostnameRequired: IRule = {
  id: 'ARI-SYS-001',
  selector: 'hostname',
  vendor: 'arista-eos',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure hostname using: hostname <device-name>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    // If hostname command exists, it passes
    if (startsWithIgnoreCase(node.id, 'hostname ')) {
      const hostname = node.id.replace(/^hostname\s+/i, '').trim();
      if (hostname.length > 0) {
        return {
          passed: true,
          message: `Hostname is configured: ${hostname}`,
          ruleId: 'ARI-SYS-001',
          nodeId: node.id,
          level: 'info',
          loc: node.loc,
        };
      }
    }

    return {
      passed: false,
      message: 'Hostname is not properly configured.',
      ruleId: 'ARI-SYS-001',
      nodeId: node.id,
      level: 'warning',
      loc: node.loc,
    };
  },
};

/**
 * ARI-SYS-002: NTP must be configured for time synchronization
 * EOS synchronizes its clock only when running-config holds at least one NTP
 * server (https://www.arista.com/assets/data/docs/Manuals/EOS-4.20.1F-Manual.pdf):
 * a configuration without an "ntp server" line, in any VRF form, has no time
 * source. Judged once for the whole configuration.
 */
export const NtpRequired: IRule = {
  id: 'ARI-SYS-002',
  vendor: 'arista-eos',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure NTP server: ntp server <ip-address>',
  },
  scope: 'config',
  check: judgeEosOnce((statements, anchor, context: Context) => {
    // "ntp server <host>" or "ntp server vrf <name> <host>"
    const first = statementsMatching(statements, /^ntp\s+server\s/i)[0];
    if (!first) {
      return absentFinding(
        'ARI-SYS-002',
        anchor,
        'warning',
        'No NTP server is configured: EOS synchronizes its clock only when the configuration has an "ntp server" line. Time synchronization is critical for logging and certificates.', context
      );
    }
    return passResult('ARI-SYS-002', first, 'NTP server is configured.', context);
  }),
};

/**
 * ARI-SYS-003: Logging server should be configured
 * Without a "logging host" line (or "logging vrf <name> host") EOS sends its
 * syslog messages to no remote host. Judged once for the whole configuration.
 */
export const LoggingRequired: IRule = {
  id: 'ARI-SYS-003',
  vendor: 'arista-eos',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure "logging host <ip-address>" and enable "logging on".',
  },
  scope: 'config',
  check: judgeEosOnce((statements, anchor, context: Context) => {
    // "logging host <ip>" or "logging vrf <name> host <ip>"
    const first = statementsMatching(statements, /^logging\s+(vrf\s+\S+\s+)?host\s/i)[0];
    if (!first) {
      return absentFinding(
        'ARI-SYS-003',
        anchor,
        'warning',
        'No remote logging host is configured ("logging host" or "logging vrf <name> host"): EOS sends its syslog messages to no remote host. Centralized logging is recommended.', context
      );
    }
    // EOS treats both "no" and "default" as disabling system logging.
    // https://www.arista.com/en/um-eos/eos-system-event-logging
    // In flat input the parser can place an unindented toggle under the host.
    const doc = docOf(context);
    const last = doc.statements().findLast((line) =>
      /^(?:(?:no|default) )?logging on$/i.test(line.id) && (doc.isTopLevel(line) || doc.uncertainTopLevel(line))
    );
    if (last?.params.length === 3) {
      return failResult('ARI-SYS-003', last, 'System logging is disabled. Enable it with "logging on".', 'warning', context);
    }
    return passResult('ARI-SYS-003', first, 'Logging host is configured.', context);
  }),
};

/**
 * ARI-SYS-004: Login banner should be configured
 * At least one login or MOTD banner must contain text. Judged once for the
 * whole configuration.
 */
export const BannerRequired: IRule = {
  id: 'ARI-SYS-004',
  vendor: 'arista-eos',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure login banner: banner login / banner motd',
  },
  scope: 'config',
  check: judgeEosOnce((statements, anchor, context: Context) => {
    const first = statements.find((s) => /^banner\s+(login|motd)\s*$/i.test(s.id) && freeTextOf(s)?.trim());
    if (!first) {
      return absentFinding(
        'ARI-SYS-004',
        anchor,
        'info',
        'No login or MOTD banner is configured: EOS shows none unless "banner login" or "banner motd" is set. Consider adding a legal warning banner.', context
      );
    }
    return passResult('ARI-SYS-004', first, 'Banner is configured.', context);
  }),
};

// ============================================================================
// MLAG Rules
// ============================================================================

/**
 * ARI-MLAG-001: MLAG configuration completeness
 */
export const MlagConfigComplete: IRule = {
  id: 'ARI-MLAG-001',
  selector: 'mlag configuration',
  vendor: 'arista-eos',
  category: 'High-Availability',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'MLAG configuration requires: domain-id, peer-link, peer-address, and local-interface.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const requirements = checkMlagRequirements(node);
    const issues: string[] = [];

    if (!requirements.hasDomainId) {
      issues.push('domain-id');
    }
    if (!requirements.hasPeerLink) {
      issues.push('peer-link');
    }
    if (!requirements.hasPeerAddress) {
      issues.push('peer-address');
    }
    if (!requirements.hasLocalInterface) {
      issues.push('local-interface');
    }

    if (issues.length > 0) {
      return {
        passed: false,
        message: `MLAG configuration is incomplete. Missing: ${issues.join(', ')}`,
        ruleId: 'ARI-MLAG-001',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'MLAG configuration is complete.',
      ruleId: 'ARI-MLAG-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// VXLAN Rules
// ============================================================================

/**
 * ARI-VXLAN-001: VXLAN interface should have source-interface configured
 */
export const VxlanSourceInterface: IRule = {
  id: 'ARI-VXLAN-001',
  selector: 'interface Vxlan',
  vendor: 'arista-eos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure VXLAN source-interface: vxlan source-interface Loopback<N>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isVxlanInterface(node)) {
      return {
        passed: true,
        message: 'Not a VXLAN interface.',
        ruleId: 'ARI-VXLAN-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    if (!hasVxlanSourceInterface(node)) {
      return {
        passed: false,
        message: 'VXLAN interface missing source-interface configuration. This is required for VTEP operation.',
        ruleId: 'ARI-VXLAN-001',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'VXLAN source-interface is configured.',
      ruleId: 'ARI-VXLAN-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * ARI-VXLAN-002: VXLAN interface should have VNI mappings
 */
export const VxlanVniMappings: IRule = {
  id: 'ARI-VXLAN-002',
  selector: 'interface Vxlan',
  vendor: 'arista-eos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure VNI to VLAN mappings: vxlan vni <vni> vlan <vlan>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isVxlanInterface(node)) {
      return {
        passed: true,
        message: 'Not a VXLAN interface.',
        ruleId: 'ARI-VXLAN-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // "vxlan vni <vni> vlan <vlan>" (getVxlanVniMappings), plus the forms EOS
    // writes itself: "vxlan vlan <vlan> vni <vni>" and "vxlan vrf <vrf> vni <vni>".
    const otherForms = node.children.filter((child) =>
      /^vxlan\s+(vlan|vrf)\s+\S+\s+vni\s/i.test(child.id)
    );
    const mappings = [...getVxlanVniMappings(node), ...otherForms];
    if (mappings.length === 0) {
      return {
        passed: false,
        message: 'VXLAN interface has no VNI mappings configured.',
        ruleId: 'ARI-VXLAN-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `VXLAN has ${mappings.length} VNI mapping(s) configured.`,
      ruleId: 'ARI-VXLAN-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Management API Rules
// ============================================================================

/**
 * The eAPI line that serves plain HTTP on every address, shared by ARI-API-001
 * and ARISTA-MGMT-014: `protocol http` or `protocol http port <n>`. A form
 * with `localhost` (`protocol http localhost [port <n>]`) is loopback only and
 * does not count, and `no protocol http` switches HTTP off.
 * @returns the `protocol http` line, or undefined when HTTP is not served
 */
const eapiPlainHttpLine = (node: ConfigNode): ConfigNode | undefined => {
  if (node.children.some((child) => /^no\s+protocol\s+http$/i.test(child.id.trim()))) return undefined;
  return node.children.find((child) => /^protocol\s+http(?:\s+port\s+\d+)?$/i.test(child.id.trim()));
};

/**
 * ARI-API-001: Management API should use HTTPS
 */
export const ManagementApiHttps: IRule = {
  id: 'ARI-API-001',
  selector: 'management api',
  vendor: 'arista-eos',
  category: 'Service-Hardening',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable HTTPS for management API: protocol https',
    security: {
      cwe: ['CWE-319'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: [
      { type: 'general', label: 'api' },
      { type: 'general', label: 'unencrypted-transport' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    // Only check http-commands API
    if (!includesIgnoreCase(node.id, 'http-commands')) {
      return {
        passed: true,
        message: 'Not HTTP API configuration.',
        ruleId: 'ARI-API-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Check if HTTP (insecure) protocol is enabled without HTTPS
    const hasHttp = eapiPlainHttpLine(node) !== undefined;
    const hasHttps = hasHttpsTransport(node);

    if (hasHttp && !hasHttps) {
      return {
        passed: false,
        message: 'Management API is using HTTP without HTTPS. Enable HTTPS for secure management.',
        ruleId: 'ARI-API-001',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    if (!hasHttp && !hasHttps) {
      // No "protocol" line: eAPI uses its default transport, HTTPS.
      return {
        passed: true,
        message: 'Management API uses the default HTTPS transport.',
        ruleId: 'ARI-API-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Management API is using HTTPS.',
      ruleId: 'ARI-API-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * ARI-API-002: Management API should not be disabled
 */
export const ManagementApiEnabled: IRule = {
  id: 'ARI-API-002',
  selector: 'management api',
  vendor: 'arista-eos',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable management API with: no shutdown',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!includesIgnoreCase(node.id, 'http-commands')) {
      return {
        passed: true,
        message: 'Not HTTP API configuration.',
        ruleId: 'ARI-API-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const isApiShutdown = node.children.some((child) =>
      equalsIgnoreCase(child.id, 'shutdown')
    );
    const hasNoShutdown = node.children.some((child) =>
      equalsIgnoreCase(child.id, 'no shutdown')
    );

    if (isApiShutdown && !hasNoShutdown) {
      return {
        passed: false,
        message: 'Management API (eAPI) is shutdown. Enable if automation is needed.',
        ruleId: 'ARI-API-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Management API is enabled.',
      ruleId: 'ARI-API-002',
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
 * ARI-INT-002: L3 interfaces should have IP address
 */
export const L3InterfaceIpAddress: IRule = {
  id: 'ARI-INT-002',
  selector: 'interface',
  vendor: 'arista-eos',
  category: 'IP-Addressing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure IP address on L3 interface: ip address <ip>/<mask>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    // Only check Loopback and SVI interfaces (always L3)
    if (!isLoopback(node) && !isSvi(node)) {
      return {
        passed: true,
        message: 'Not an SVI or Loopback interface.',
        ruleId: 'ARI-INT-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Skip shutdown interfaces
    if (isShutdown(node)) {
      return {
        passed: true,
        message: 'Interface is shutdown.',
        ruleId: 'ARI-INT-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Check for IP address or virtual-router address
    // Also: "ip address virtual <ip>" (anycast gateway of an EVPN SVI),
    // "ip address unnumbered <intf>" and IPv6-only interfaces.
    const hasIp =
      hasIpAddress(node) ||
      hasChildCommand(node, 'ip address virtual ') ||
      hasChildCommand(node, 'ip address unnumbered ') ||
      hasChildCommand(node, 'ipv6 address ');
    const hasVarp = hasVirtualRouterAddress(node);

    if (!hasIp && !hasVarp) {
      return {
        passed: false,
        message: 'L3 interface has no IP address configured.',
        ruleId: 'ARI-INT-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'L3 interface has IP address configured.',
      ruleId: 'ARI-INT-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// BGP / EVPN Rules
// ============================================================================

/**
 * ARI-BGP-001: BGP should have router-id configured
 */
export const BgpRouterId: IRule = {
  id: 'ARI-BGP-001',
  selector: 'router bgp',
  vendor: 'arista-eos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure BGP router-id: router-id <ip-address>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const hasRouterId = hasChildCommand(node, 'router-id');

    if (!hasRouterId) {
      return {
        passed: false,
        message: 'BGP router-id is not explicitly configured. Recommend setting it explicitly.',
        ruleId: 'ARI-BGP-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'BGP router-id is configured.',
      ruleId: 'ARI-BGP-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * ARI-BGP-002: EVPN should be configured for VXLAN environments
 */
export const EvpnConfigured: IRule = {
  id: 'ARI-BGP-002',
  selector: 'router bgp',
  vendor: 'arista-eos',
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure EVPN address-family for VXLAN control-plane: address-family evpn',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    // EVPN is the control plane for VXLAN; BGP without VXLAN does not need it.
    const ast = context.getAst?.() ?? [];
    const hasVxlan = ast.some((n) => isVxlanInterface(n));
    if (!hasVxlan) {
      return {
        passed: true,
        message: 'No VXLAN interface configured; EVPN not required.',
        ruleId: 'ARI-BGP-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Also search the whole tree: in flattened (unindented) text the parser can
    // lift BGP sub-blocks to top level after a "vlan" line inside "vlan-aware-bundle".
    const containsEvpn = (n: ConfigNode): boolean =>
      /^address-family\s+evpn/i.test(n.id) || n.children.some(containsEvpn);
    const hasEvpn = hasEvpnAddressFamily(node) || ast.some(containsEvpn);

    if (!hasEvpn) {
      return {
        passed: false,
        message: 'BGP EVPN address-family is not configured. Required for VXLAN control-plane.',
        ruleId: 'ARI-BGP-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'BGP EVPN address-family is configured.',
      ruleId: 'ARI-BGP-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Spanning Tree Rules
// ============================================================================

/** Top-level spanning-tree lines and the configured mode. */
const spanningTreeFact = defineFact('arista-eos/spanning-tree', ({ roots: ast }) => {
  const lines = ast.filter((n) => startsWithIgnoreCase(n.id, 'spanning-tree '));
  return { globalStp: new Set(lines), first: lines[0], mode: getSpanningTreeMode(ast) };
});

/**
 * ARI-STP-001: Spanning-tree mode should be configured
 */
export const SpanningTreeMode: IRule = {
  id: 'ARI-STP-001',
  selector: 'spanning-tree',
  vendor: 'arista-eos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure spanning-tree mode: spanning-tree mode <mstp|rapid-pvst|none>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const pass = (message: string): RuleResult => ({
      passed: true,
      message,
      ruleId: 'ARI-STP-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    });

    // Only global (top-level) spanning-tree lines describe the STP configuration;
    // interface-level lines such as "spanning-tree portfast" do not.
    const { globalStp, first, mode } = docOf(context, node).memo(spanningTreeFact);
    if (!globalStp.has(node)) {
      return pass('Interface-level spanning-tree command.');
    }

    if (mode) {
      return pass(`Spanning-tree mode is set to: ${mode}`);
    }

    // Report the missing mode once per configuration, on the first global line.
    if (first !== node) {
      return pass('Missing spanning-tree mode already reported.');
    }

    return {
      passed: false,
      message: 'Spanning-tree is configured but the mode is not set explicitly.',
      ruleId: 'ARI-STP-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Security Rules
// ============================================================================

/**
 * ARI-SEC-002: Management SSH should be enabled
 */
export const ManagementSshEnabled: IRule = {
  id: 'ARI-SEC-002',
  selector: 'management ssh',
  vendor: 'arista-eos',
  category: 'Session-Management',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable SSH management: management ssh / no shutdown',
    security: {
      cwe: ['CWE-319'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    // Check if SSH is shutdown
    const isApiShutdown = node.children.some((child) =>
      equalsIgnoreCase(child.id, 'shutdown')
    );
    const hasNoShutdown = node.children.some((child) =>
      equalsIgnoreCase(child.id, 'no shutdown')
    );

    if (isApiShutdown && !hasNoShutdown) {
      return {
        passed: false,
        message: 'Management SSH is shutdown.',
        ruleId: 'ARI-SEC-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Management SSH is enabled.',
      ruleId: 'ARI-SEC-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// VRF Rules
// ============================================================================

/**
 * ARI-VRF-001: VRF instance should have description
 */
export const VrfDescription: IRule = {
  id: 'ARI-VRF-001',
  selector: 'vrf instance',
  vendor: 'arista-eos',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add description to VRF: description <text>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    // Extract VRF name
    const vrfMatch = node.id.match(/vrf\s+instance\s+(\S+)/i);
    const vrfName = vrfMatch?.[1]?.trim() ?? 'unknown';

    // Skip default/management VRFs
    if (equalsIgnoreCase(vrfName, 'default') || equalsIgnoreCase(vrfName, 'management')) {
      return {
        passed: true,
        message: `System VRF ${vrfName} does not require description.`,
        ruleId: 'ARI-VRF-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const hasDescription = hasChildCommand(node, 'description');
    if (!hasDescription) {
      return {
        passed: false,
        message: `VRF instance ${vrfName} is missing description.`,
        ruleId: 'ARI-VRF-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `VRF instance ${vrfName} has description.`,
      ruleId: 'ARI-VRF-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Ported rules
// They keep their original ids. Rules carry no framework control mappings.
// ============================================================================

const passResult = (ruleId: string, node: ConfigNode, message: string, context: Context | undefined): RuleResult => ({
  passed: true,
  message,
  ruleId,
  nodeId: maskSecretLine(node, context),
  level: 'info',
  loc: node.loc,
});

const failResult = (
  ruleId: string,
  node: ConfigNode,
  message: string,
  level: RuleResult['level'],
  context: Context | undefined
): RuleResult => ({
  passed: false,
  message,
  ruleId,
  nodeId: maskSecretLine(node, context),
  level,
  loc: node.loc,
});

/**
 * A failed result for one BGP neighbor or peer group, at its own first line
 * (not a line inherited from its peer group). Rules about many neighbors
 * return one of these per offender.
 */
const neighborResult = (
  ruleId: string,
  routerBgp: ConfigNode,
  id: string,
  lines: ConfigNode[],
  message: string,
  level: RuleResult['level']
): RuleResult => {
  const line = lines.find((l) => l.params[1] === id) ?? lines[0] ?? routerBgp;
  return { passed: false, message, ruleId, nodeId: line.id, level, loc: locOf(line) };
};

interface BgpPeer {
  id: string;
  lines: ConfigNode[];
  remoteAs: string;
  /** Peer group the neighbor joins, if any. */
  group: string | undefined;
}

/** BGP neighbors (not peer groups) that have a remote AS, own or inherited from their peer group. */
const bgpPeers = (node: ConfigNode): BgpPeer[] => {
  const peers: BgpPeer[] = [];
  const table = resolveBgpNeighbors(node);
  for (const [id, lines] of table.neighbors) {
    const remoteAs = findBgpNeighborCommand(lines, 'remote-as')?.params[3];
    if (!remoteAs) continue;
    peers.push({ id, lines, remoteAs, group: table.peerGroupOf.get(id) });
  }
  return peers;
};

/** An AS number in asplain form (asdot "1.10" is "65546"); undefined when `text` is not one. */
const asPlain = (text: string | undefined): string | undefined => {
  if (text === undefined) return undefined;
  if (/^\d+$/.test(text)) return String(Number(text));
  const dot = /^(\d+)\.(\d+)$/.exec(text);
  if (!dot?.[1] || !dot[2]) return undefined;
  const high = Number(dot[1]);
  const low = Number(dot[2]);
  return high < 65536 && low < 65536 ? String(high * 65536 + low) : undefined;
};

/** Member-AS ranges listed by "bgp confederation peers" (single ASes or "a-b" ranges). */
const confederationPeers = (routerBgp: ConfigNode): Array<[number, number]> => {
  const ranges: Array<[number, number]> = [];
  for (const line of routerBgp.children) {
    const words = line.params.map((w) => w.toLowerCase());
    if (words[0] !== 'bgp' || words[1] !== 'confederation' || words[2] !== 'peers') continue;
    for (const word of words.slice(3)) {
      const bounds = word.split('-');
      if (bounds.length > 2) continue;
      const low = asPlain(bounds[0]);
      const high = bounds.length === 2 ? asPlain(bounds[1]) : low;
      if (low !== undefined && high !== undefined) ranges.push([Number(low), Number(high)]);
    }
  }
  return ranges;
};

/** iBGP, eBGP, eBGP to another member AS of a confederation, or not determinable. */
type BgpSessionKind = 'ibgp' | 'ebgp' | 'confederation' | 'unknown';

const vrfLocalAsCache = new WeakMap<ConfigNode, Map<ConfigNode, string>>();

/**
 * The lines inside each "vrf <name>" of a "router bgp" section whose VRF sets its
 * own AS ("local-as <asn>" in router-BGP VRF mode), mapped to that AS.
 */
const vrfLocalAsOf = (routerBgp: ConfigNode): Map<ConfigNode, string> => {
  const cached = vrfLocalAsCache.get(routerBgp);
  if (cached) return cached;
  const map = new Map<ConfigNode, string>();
  const mark = (node: ConfigNode, as: string): void => {
    for (const child of node.children) {
      map.set(child, as);
      mark(child, as);
    }
  };
  for (const vrf of routerBgp.children) {
    if (vrf.params[0]?.toLowerCase() !== 'vrf' || !vrf.params[1]) continue;
    const line = vrf.children.find((c) => c.params[0]?.toLowerCase() === 'local-as' && c.params.length === 2);
    const as = line?.params[1];
    if (as !== undefined) mark(vrf, as);
  }
  vrfLocalAsCache.set(routerBgp, map);
  return map;
};

/**
 * The session type of a BGP neighbor: its remote AS (its own, else its peer group's)
 * against its "local-as", else its VRF's "local-as", else the "router bgp" AS. Same
 * AS: iBGP. A remote AS listed in "bgp confederation peers" is another member AS of
 * the confederation.
 */
const bgpSessionKind = (routerBgp: ConfigNode, peer: { lines: ConfigNode[]; remoteAs: string }): BgpSessionKind => {
  const remote = asPlain(peer.remoteAs);
  const vrfAs = vrfLocalAsOf(routerBgp);
  const vrfLine = peer.lines.find((l) => vrfAs.has(l));
  const local =
    asPlain(findBgpNeighborCommand(peer.lines, 'local-as')?.params[3]) ??
    asPlain(vrfLine && vrfAs.get(vrfLine)) ??
    asPlain(routerBgp.params[2]);
  if (remote === undefined || local === undefined) return 'unknown';
  if (remote === local) return 'ibgp';
  const as = Number(remote);
  return confederationPeers(routerBgp).some(([low, high]) => as >= low && as <= high) ? 'confederation' : 'ebgp';
};

/**
 * The finding for a BGP neighbor without session authentication. eBGP sessions (and
 * sessions whose type cannot be determined) are warnings: BCP 194 (RFC 7454 section 5.1)
 * asks operators to protect them with TCP-AO (RFC 5925), or TCP MD5 (RFC 2385) where
 * TCP-AO is not available. iBGP inside one AS commonly runs without it: an info hint.
 */
const bgpAuthFinding = (
  kind: BgpSessionKind,
  id: string,
  remoteAs: string,
  fix: string,
  where: string,
  noun = 'neighbor'
): { level: RuleResult['level']; message: string } => {
  const missing = 'has no session authentication.';
  switch (kind) {
    case 'ibgp':
      return { level: 'info', message: `iBGP ${noun} ${id} ${missing} Optional inside one AS; consider ${fix}.` };
    case 'confederation':
      return {
        level: 'warning',
        message: `Confederation eBGP ${noun} ${id} (member AS ${remoteAs}) ${missing} Configure ${fix} ${where}.`,
      };
    case 'ebgp':
      return { level: 'warning', message: `eBGP ${noun} ${id} (AS ${remoteAs}) ${missing} Configure ${fix} ${where}.` };
    case 'unknown':
      return {
        level: 'warning',
        message: `BGP ${noun} ${id} (session type unknown, treated as eBGP) ${missing} Configure ${fix} ${where}.`,
      };
  }
};

/**
 * Neighbors and peer groups activated under an address family whose name matches
 * `family` (e.g. /^evpn$/).
 *
 * Works on source line order, not tree shape, so it does not depend on how the
 * parser nests address-family lines: an activation line is attributed to the
 * last "address-family" header above it. An unindented line ends the section.
 */
const activatedNeighbors = (name: string, family: RegExp): ((node: ConfigNode, context: Context) => ReadonlySet<string>) => {
  // The whole configuration is read, once per configuration
  const activated = defineFact(`arista-eos/${name}`, (doc) => {
    const all: ConfigNode[] = [];
    const collect = (n: ConfigNode): void => {
      all.push(n);
      n.children.forEach(collect);
    };
    doc.roots.forEach(collect);
    all.sort((a, b) => a.loc.startLine - b.loc.startLine);

    const ids = new Set<string>();
    let inFamily = false;
    for (const n of all) {
      if (!/^\s/.test(n.rawText)) inFamily = false;
      if (/^address-family\s/i.test(n.id)) {
        inFamily = family.test(n.params[1] ?? '');
        continue;
      }
      const id = n.params[1];
      if (inFamily && n.params[0]?.toLowerCase() === 'neighbor' && id && n.params[2]?.toLowerCase() === 'activate') {
        ids.add(id);
      }
    }
    return ids;
  });
  return (node, context) => docOf(context, node).memo(activated);
};
const overlayActivated = activatedNeighbors('overlay-activated', /^(evpn|vpn-ipv4|vpn-ipv6)$/i);
const evpnActivated = activatedNeighbors('evpn-activated', /^evpn$/i);

const generalTags = (...labels: string[]) => labels.map((label) => ({ type: 'general' as const, label }));

/**
 * ARISTA-MGMT-001: Local user passwords must use SHA-512
 */
export const EosUsernamePasswordEncryption: IRule = {
  id: 'ARISTA-MGMT-001',
  selector: 'username',
  vendor: 'arista-eos',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Use SHA-512 password encryption: username <name> secret sha512 $6$...',
    security: {
      cwe: ['CWE-261', 'CWE-916'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: generalTags('authentication', 'password-storage'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const storage = node.params[0]?.toLowerCase() === 'username' ? localPasswordStorage(node) : 'none';
    if (storage === 'none') {
      return passResult('ARISTA-MGMT-001', node, 'No password on this username line.', context);
    }
    if (storage === 'cleartext') {
      return failResult(
        'ARISTA-MGMT-001',
        node,
        'Username has plaintext or weakly encrypted password. Use SHA-512 encryption.',
        'error', context
      );
    }
    if (storage !== 'sha512') {
      return failResult(
        'ARISTA-MGMT-001',
        node,
        'Username password should use SHA-512 encryption for maximum security.',
        'warning', context
      );
    }
    return passResult('ARISTA-MGMT-001', node, 'Username uses SHA-512 password encryption.', context);
  },
};

/**
 * ARISTA-MGMT-002: Enable password must use SHA-512
 */
export const EosEnableSecretEncryption: IRule = {
  id: 'ARISTA-MGMT-002',
  selector: 'enable',
  vendor: 'arista-eos',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Use SHA-512 for the enable password: enable password sha512 $6$... (or enable secret sha512 $6$...)',
    security: {
      cwe: ['CWE-261', 'CWE-916'],
      cvssScore: 9.8,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    },
    tags: generalTags('authentication', 'privilege-escalation'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!/^enable\s+(secret|password)\s/i.test(node.id)) {
      return passResult('ARISTA-MGMT-002', node, 'Not enable password configuration.', context);
    }
    const storage = localPasswordStorage(node);
    // EOS stores "enable password" hashed ("enable password sha512 $6$..."), so the
    // keyword alone is not a weakness; the stored form is.
    if (storage === 'cleartext') {
      return failResult('ARISTA-MGMT-002', node, 'Enable password is stored in plaintext. Use SHA-512.', 'error', context);
    }
    if (storage !== 'sha512') {
      return failResult('ARISTA-MGMT-002', node, 'Enable password should use SHA-512 encryption.', 'error', context);
    }
    return passResult('ARISTA-MGMT-002', node, 'Enable password uses SHA-512 encryption.', context);
  },
};

/**
 * ARISTA-MGMT-003: Plain HTTP server must be disabled
 */
export const EosHttpServerDisabled: IRule = {
  id: 'ARISTA-MGMT-003',
  selector: 'ip http',
  vendor: 'arista-eos',
  category: 'Service-Hardening',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable insecure HTTP server: no ip http server',
    security: {
      cwe: ['CWE-319'],
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
    },
    tags: generalTags('network-services', 'unencrypted-transport'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (/^ip\s+http\s+server(\s|$)/i.test(node.id)) {
      return failResult(
        'ARISTA-MGMT-003',
        node,
        'HTTP server is enabled. Disable it or use HTTPS only: no ip http server',
        'error', context
      );
    }
    return passResult('ARISTA-MGMT-003', node, 'HTTP server configuration is acceptable.', context);
  },
};

const WEAK_SSH_CIPHERS = ['3des-cbc', 'aes128-cbc', 'aes192-cbc', 'aes256-cbc', 'blowfish-cbc'];

/**
 * ARISTA-MGMT-005: No weak SSH ciphers
 */
export const EosSshStrongCiphers: IRule = {
  id: 'ARISTA-MGMT-005',
  selector: 'management ssh',
  vendor: 'arista-eos',
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Use strong ciphers: management ssh / cipher aes256-ctr aes192-ctr aes128-ctr aes256-gcm@openssh.com aes128-gcm@openssh.com',
    security: {
      cwe: ['CWE-327', 'CWE-326'],
      cvssScore: 5.9,
      cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: generalTags('ssh', 'cryptography', 'weak-cipher'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    // EOS sets SSH ciphers with "cipher ..." under "management ssh".
    const words = node.children
      .filter((child) => /^cipher\s/i.test(child.id))
      .flatMap((child) => child.params.slice(1).map((p) => p.toLowerCase()));
    const weak = WEAK_SSH_CIPHERS.filter((cipher) => words.includes(cipher));
    if (weak.length > 0) {
      return failResult(
        'ARISTA-MGMT-005',
        node,
        `Weak SSH ciphers detected: ${weak.join(', ')}. Use CTR or GCM mode ciphers.`,
        'error', context
      );
    }
    return passResult('ARISTA-MGMT-005', node, 'SSH ciphers are acceptable.', context);
  },
};

/**
 * ARISTA-MGMT-006: Telnet must be disabled
 */
export const EosTelnetDisabled: IRule = {
  id: 'ARISTA-MGMT-006',
  selector: 'management telnet',
  vendor: 'arista-eos',
  category: 'Session-Management',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable telnet: management telnet / shutdown',
    security: {
      cwe: ['CWE-319'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: generalTags('telnet', 'unencrypted-transport'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    // Telnet is shut down by default on EOS; only "no shutdown" turns it on, under
    // "management telnet" itself or inside a "vrf <name>" sub-section.
    const enabled: Array<{ line: ConfigNode; vrf: string | undefined }> = [];
    const scan = (block: ConfigNode, vrf: string | undefined): void => {
      let last: ConfigNode | undefined;
      for (const child of block.children) {
        const words = child.params.map((p) => p.toLowerCase());
        const text = words.join(' ');
        if (text === 'no shutdown') last = child;
        else if (text === 'shutdown') last = undefined;
        else if (words[0] === 'vrf' && child.params[1] !== undefined) scan(child, child.params[1]);
        else scan(child, vrf);
      }
      if (last) enabled.push({ line: last, vrf });
    };
    scan(node, undefined);
    if (enabled.length === 0) {
      return passResult('ARISTA-MGMT-006', node, 'No "no shutdown" under management telnet: Telnet stays disabled.', context);
    }
    return enabled
      .sort((a, b) => a.line.loc.startLine - b.line.loc.startLine)
      .map(({ line, vrf }) =>
        failResult(
          'ARISTA-MGMT-006',
          line,
          vrf === undefined
            ? 'Telnet management is enabled. Disable it for security.'
            : `Telnet management is enabled in VRF ${vrf}. Disable it for security.`,
          'error', context
        )
      );
  },
};

/**
 * ARISTA-MGMT-007: Login authentication should not be local-only or fall back to none
 * When the default login list is not configured, EOS sets it to local
 * (https://www.arista.com/assets/data/docs/Manuals/EOS-4.20.1F-Manual.pdf):
 * a configuration without an "aaa authentication login default" line
 * authenticates locally only, like an explicit local-only list. The manual
 * says of the method "none" that all access attempts succeed, so a default
 * list that starts with "none" (or is only "none") lets every login in, and
 * "none" after a server group does so when the servers do not answer. A
 * later default list replaces an earlier one, so the last line is judged.
 * Judged once for the whole configuration.
 */
export const EosAaaCentralAuthentication: IRule = {
  id: 'ARISTA-MGMT-007',
  vendor: 'arista-eos',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure AAA: aaa authentication login default group tacacs+ local',
    security: {
      cwe: ['CWE-287'],
      cvssScore: 8.1,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
    },
    tags: generalTags('authentication', 'aaa'),
  },
  scope: 'config',
  check: judgeEosOnce((statements, anchor, context: Context) => {
    const id = 'ARISTA-MGMT-007';
    const lists = statementsMatching(statements, /^aaa\s+authentication\s+login\s+default\s/i);
    const list = lists[lists.length - 1];
    if (!list) {
      return absentFinding(
        id,
        anchor,
        'warning',
        'No "aaa authentication login default" line: EOS then authenticates logins against local accounts only. Configure centralized authentication (TACACS+/RADIUS).', context
      );
    }
    const words = list.params.slice(4).map((p) => p.toLowerCase());
    if (words[0] === 'none') {
      return failResult(
        id,
        list,
        'The default login list is "none", which EOS counts as success for every access attempt: any user gets in without credentials being checked. Name a real method first, for example "group tacacs+ local".',
        'error', context
      );
    }
    const central = words.some((w) => w === 'tacacs+' || w === 'radius' || w === 'group');
    const noneFallback = words.includes('none');
    if (noneFallback && central) {
      return failResult(
        id,
        list,
        'The default login list has "none" after a server group: when the servers do not answer, EOS lets every login attempt in without checking credentials. Remove "none" and keep "local" as the fallback.',
        'warning', context
      );
    }
    if (words.includes('local') && !central) {
      return failResult(
        id,
        list,
        noneFallback
          ? 'AAA uses local-only authentication and ends in "none", a method that lets every login attempt in once the earlier methods are passed over. Configure centralized authentication (TACACS+/RADIUS) and remove "none".'
          : 'AAA uses local-only authentication. Configure centralized authentication (TACACS+/RADIUS).',
        'warning', context
      );
    }
    return passResult(id, list, 'The default login authentication list is not local-only.', context);
  }),
};

/** Top-level "aaa" lines: server-based login or exec AAA, and command or exec accounting. */
const aaaLinesFact = defineFact('arista-eos/aaa-lines', (doc) => {
  const lines = doc.roots.filter((n) => /^aaa\s/i.test(n.id));
  return {
    lines: new Set(lines),
    first: lines[0],
    centralAaa: lines.some(
      (n) =>
        /^aaa\s+(authentication\s+login|authorization\s+(exec|commands))\s/i.test(n.id) &&
        n.params.some((p) => p.toLowerCase() === 'group')
    ),
    accounting: lines.some((n) => /^aaa\s+accounting\s+(commands|exec)\s/i.test(n.id)),
  };
});

/**
 * ARISTA-MGMT-008: AAA accounting must be configured
 */
export const EosAaaAccounting: IRule = {
  id: 'ARISTA-MGMT-008',
  selector: 'aaa',
  vendor: 'arista-eos',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure AAA accounting: aaa accounting commands all default start-stop group tacacs+',
    security: {
      cwe: ['CWE-778'],
      cvssScore: 3.7,
      cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N',
    },
    tags: generalTags('logging', 'audit', 'aaa'),
  },
  // Reported once per configuration, on its first top-level "aaa" line, when login
  // or exec AAA uses a server group (TACACS+/RADIUS) but no command or exec
  // accounting is configured. Local-only AAA and dot1x RADIUS do not trigger it.
  check: (node: ConfigNode, context: Context): RuleResult => {
    const { lines, first, centralAaa, accounting } = docOf(context, node).memo(aaaLinesFact);
    if (!lines.has(node)) return passResult('ARISTA-MGMT-008', node, 'Not a global command.', context);
    if (!centralAaa) return passResult('ARISTA-MGMT-008', node, 'No server-based login AAA configured.', context);
    if (accounting) return passResult('ARISTA-MGMT-008', node, 'AAA accounting is configured.', context);
    if (first !== node) return passResult('ARISTA-MGMT-008', node, 'Already reported for this configuration.', context);
    return failResult(
      'ARISTA-MGMT-008',
      node,
      'AAA uses a TACACS+/RADIUS server group without command or exec accounting. Configure "aaa accounting commands ...".',
      'warning', context
    );
  },
};

/**
 * "snmp-server host <host> [vrf <v>] [informs|traps] [version 1|2c|3 [auth|noauth|priv]] <community|user>":
 * a host with version 1, 2c or no version sends with a community string; version 3 needs "priv".
 * Returns the failure, or a pass for a host the line does not make unsafe.
 */
// EOS 4.20.1F manual, snmp-server host: "VERSION ... <no parameter> SNMPv2c (default)".
const snmpHostResult = (node: ConfigNode, words: string[], context: Context): RuleResult => {
  const host = node.params[2] ?? '';
  let version: string | undefined;
  let level: string | undefined;
  let i = 3;
  while (i < words.length) {
    const word = words[i];
    if (word === 'vrf') {
      i += 2;
    } else if (word === 'informs' || word === 'traps') {
      i += 1;
    } else if (word === 'version') {
      version = words[i + 1]?.replace(/^v/, '');
      i += 2;
      const next = words[i];
      if (version === '3' && (next === 'auth' || next === 'noauth' || next === 'priv')) {
        level = next;
        i += 1;
      }
    } else {
      break;
    }
  }
  if (version === '3') {
    if (level === 'priv') return passResult('ARISTA-MGMT-009', node, 'SNMP configuration checked.', context);
    return failResult(
      'ARISTA-MGMT-009',
      node,
      `SNMP host ${host} uses SNMPv3 without privacy ("version 3${level ? ` ${level}` : ''}"). Use "version 3 priv".`,
      'error', context
    );
  }
  if (version !== undefined && version !== '1' && version !== '2' && version !== '2c') {
    return passResult('ARISTA-MGMT-009', node, 'SNMP configuration checked.', context);
  }
  const community = words[i];
  if (community === 'public' || community === 'private') {
    return failResult(
      'ARISTA-MGMT-009',
      node,
      `Default SNMP community "${community}" detected on host ${host}. Use SNMPv3 with auth and priv.`,
      'error', context
    );
  }
  const sends =
    version === undefined
      ? 'names no "version", so it sends SNMPv2c (the default) with a community string'
      : `sends SNMPv${version === '1' ? '1' : '2c'} with a community string`;
  return failResult(
    'ARISTA-MGMT-009',
    node,
    `SNMP host ${host} ${sends}. Migrate to SNMPv3 with authentication and privacy.`,
    'error', context
  );
};

/**
 * ARISTA-MGMT-009: SNMPv1/v2c communities should be replaced by SNMPv3 auth-priv
 */
export const EosSnmpV3Required: IRule = {
  id: 'ARISTA-MGMT-009',
  selector: 'snmp-server',
  vendor: 'arista-eos',
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Use SNMPv3 with authentication and privacy: snmp-server group <name> v3 priv',
    security: {
      cwe: ['CWE-319'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: generalTags('snmp', 'unencrypted-transport'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const words = node.params.map((p) => p.toLowerCase());
    if (words[1] === 'community') {
      const community = words[2];
      if (community === 'public' || community === 'private') {
        return failResult(
          'ARISTA-MGMT-009',
          node,
          `Default SNMP community "${community}" detected. Use SNMPv3 with auth and priv.`,
          'error', context
        );
      }
      return failResult(
        'ARISTA-MGMT-009',
        node,
        'SNMPv1/v2c community string detected. Migrate to SNMPv3 with authentication and privacy.',
        'error', context
      );
    }
    if (words[1] === 'host' && node.params[2] !== undefined) {
      return snmpHostResult(node, words, context);
    }
    if (words[1] === 'group' && words[3] === 'v3' && !words.slice(4).includes('priv')) {
      return failResult(
        'ARISTA-MGMT-009',
        node,
        'SNMPv3 group should use "priv" mode for encryption. Current configuration lacks privacy.',
        'error', context
      );
    }
    return passResult('ARISTA-MGMT-009', node, 'SNMP configuration checked.', context);
  },
};

/**
 * ARISTA-MGMT-010: NTP servers should use authentication
 */
export const EosNtpAuthentication: IRule = {
  id: 'ARISTA-MGMT-010',
  selector: 'ntp server',
  vendor: 'arista-eos',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure NTP authentication: ntp authenticate / ntp trusted-key <id> / ntp server <ip> key <id>',
    security: {
      cwe: ['CWE-294'],
      cvssScore: 5.9,
      cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N',
    },
    tags: generalTags('ntp', 'time-synchronization'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const words = node.params.map((p) => p.toLowerCase());
    const keyAt = words.indexOf('key');
    if (keyAt < 2 || !/^\d+$/.test(words[keyAt + 1] ?? '')) {
      return failResult(
        'ARISTA-MGMT-010',
        node,
        'NTP server configured without authentication key. Add "key <id>" for authenticated NTP.',
        'warning', context
      );
    }
    return passResult('ARISTA-MGMT-010', node, 'NTP server has authentication key configured.', context);
  },
};

/**
 * ARISTA-MGMT-011: Management interface should be in a management VRF
 */
export const EosManagementVrf: IRule = {
  id: 'ARISTA-MGMT-011',
  selector: 'interface Management',
  vendor: 'arista-eos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure management interface in VRF: vrf MGMT',
    security: {
      cwe: ['CWE-653'],
      cvssScore: 4.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N',
    },
    tags: generalTags('network-segmentation', 'management-plane'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isManagementInterface(node)) {
      return passResult('ARISTA-MGMT-011', node, 'Not a management interface.', context);
    }
    const vrf = getInterfaceVrf(node);
    if (!vrf) {
      return failResult(
        'ARISTA-MGMT-011',
        node,
        'Management interface should be in a dedicated VRF for isolation.',
        'warning', context
      );
    }
    return passResult('ARISTA-MGMT-011', node, `Management interface is in VRF ${vrf}.`, context);
  },
};

/**
 * ARISTA-MGMT-012: Banner should not reveal system information
 */
export const EosBannerNoInfoDisclosure: IRule = {
  id: 'ARISTA-MGMT-012',
  selector: 'banner',
  vendor: 'arista-eos',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Remove system information from banner. Use generic legal warning only.',
    security: {
      cwe: ['CWE-200'],
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
    },
    tags: generalTags('information-disclosure'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!/^banner\s+(login|motd)/i.test(node.id)) {
      return passResult('ARISTA-MGMT-012', node, 'Not a banner configuration.', context);
    }
    const text = node.rawText || node.id;
    const disclosures: string[] = [];
    if (/\barista\b/i.test(text)) disclosures.push('vendor name');
    // Whole words: "eos" must not match "videos".
    if (/\beos\b|\bversion\s+\d/i.test(text)) disclosures.push('OS/version info');
    if (/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/.test(text)) disclosures.push('IP address');
    if (/@\S+\.\S+/.test(text)) disclosures.push('email address');
    if (disclosures.length > 0) {
      return failResult(
        'ARISTA-MGMT-012',
        node,
        `Banner reveals sensitive information: ${disclosures.join(', ')}. Use generic warning only.`,
        'warning', context
      );
    }
    return passResult('ARISTA-MGMT-012', node, 'Banner does not reveal sensitive system information.', context);
  },
};

/**
 * ARISTA-MGMT-013: Console idle timeout must be configured
 * The console idle timeout defaults to zero, which disables it
 * (https://www.arista.com/assets/data/docs/Manuals/EOS-4.20.1F-Manual.pdf):
 * a configuration without a "management console" section never closes an
 * idle console session. Judged once for the whole configuration.
 */
export const EosConsoleIdleTimeout: IRule = {
  id: 'ARISTA-MGMT-013',
  vendor: 'arista-eos',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure console idle timeout: management console / idle-timeout 5',
    security: {
      cwe: ['CWE-613'],
      cvssScore: 4.6,
      cvssVector: 'CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: generalTags('session-management'),
  },
  scope: 'config',
  check: judgeEosOnce((statements, anchor, context: Context) => {
    const id = 'ARISTA-MGMT-013';
    const sections = statements.filter((s) => /^management\s+console$/i.test(s.id.trim()));
    if (sections.length === 0) {
      return absentFinding(
        id,
        anchor,
        'warning',
        'No "management console" section: the console idle timeout keeps its default of 0, which never closes an idle session. Set a timeout (e.g., 5 minutes).', context
      );
    }
    return sections.map((node) => {
      const timeouts = node.children
        .map((child) => child.id.match(/^idle-timeout\s+(\d+)/i)?.[1])
        .filter((v): v is string => v !== undefined)
        .map((v) => parseInteger(v));
      if (timeouts.length === 0) {
        return failResult(
          id,
          node,
          'Console idle timeout is not configured: it keeps its default of 0, which never closes an idle session. Set a timeout (e.g., 5 minutes).',
          'warning', context
        );
      }
      for (const timeout of timeouts) {
        if (timeout === 0) {
          return failResult(id, node, 'Console idle timeout is disabled (0). Set a timeout.', 'warning', context);
        }
        if (timeout !== null && timeout > 15) {
          return failResult(
            id,
            node,
            `Console idle timeout of ${timeout} minutes is too long. Recommend 5-10 minutes.`,
            'warning', context
          );
        }
      }
      return passResult(id, node, 'Console idle timeout is configured.', context);
    });
  }),
};

/** The read-only ACL EOS applies to a control plane that has no ACL assigned. */
const DEFAULT_CP_ACL = 'default-control-plane-acl';

/**
 * ARISTA-CTRL-001: Control-plane ACL should be configured
 * Without an `ip access-group <acl> in` line (no "vrf", which sets a
 * user-defined VRF's ACL; "ipv6 access-group" sets the IPv6 one) the default
 * VRF's IPv4 control plane uses the read-only default-control-plane-acl,
 * which permits SSH, Telnet, HTTP(S), SNMP and BGP from any source; a custom
 * ACL limits them to management networks. The ACL sits in a
 * "system control-plane" section, or a "control-plane" section on older
 * releases (https://www.arista.com/assets/data/docs/Manuals/EOS-4.20.1F-Manual.pdf).
 * Judged once for the whole configuration.
 */
export const EosControlPlaneAcl: IRule = {
  id: 'ARISTA-CTRL-001',
  vendor: 'arista-eos',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure a control-plane ACL that limits management protocols to trusted sources (start from a copy of default-control-plane-acl): system control-plane / ip access-group <ACL-NAME> in',
    security: {
      cwe: ['CWE-284'],
      cvssScore: 6.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',
    },
    tags: generalTags('access-control', 'control-plane'),
  },
  scope: 'config',
  check: judgeEosOnce((statements, anchor, context: Context) => {
    const id = 'ARISTA-CTRL-001';
    // The section can nest under a preceding empty section ("system
    // control-plane" is not a parser block starter), so look at any depth.
    const sections: ConfigNode[] = [];
    walkStatements(statements, (node) => {
      if (/^(system\s+)?control-plane$/i.test(node.id.trim())) sections.push(node);
    });
    const lines = sections.flatMap((section) =>
      section.children.map((line) => ({ section, line, text: line.id.trim().replace(/\s+/g, ' ') }))
    );
    // "ip access-group <acl> in" without "vrf" sets the default VRF's IPv4
    // control-plane ACL; the "vrf <name>" form sets a user-defined VRF's, and
    // "ipv6 access-group" the IPv6 one.
    const defaultVrf = lines.filter((l) => /^ip access-group \S+ in$/i.test(l.text));
    const named = (l: { text: string }) => l.text.split(' ')[2]?.toLowerCase();
    const custom = defaultVrf.find((l) => named(l) !== DEFAULT_CP_ACL);
    if (custom) {
      return passResult(id, custom.line, 'A custom IPv4 control-plane ACL is applied in the default VRF.', context);
    }
    const risk = 'which permits SSH, Telnet, HTTP(S), SNMP and BGP from any source. Apply an ACL that limits them to trusted sources.';
    const explicitDefault = defaultVrf[0];
    if (explicitDefault) {
      return failResult(
        id,
        explicitDefault.line,
        `"${explicitDefault.text}" applies the default ACL: the default VRF's IPv4 control plane uses default-control-plane-acl, ${risk}`,
        'warning', context
      );
    }
    const vrfOnly = lines.filter((l) => /^ip access-group \S+ vrf \S+ in$/i.test(l.text));
    const firstVrf = vrfOnly[0];
    if (firstVrf) {
      const vrfs = [...new Set(vrfOnly.map((l) => l.text.split(' ')[4] ?? ''))].join(', ');
      return failResult(
        id,
        firstVrf.section,
        `The IPv4 control-plane ACL is applied only in VRF ${vrfs}: the default VRF's IPv4 control plane uses default-control-plane-acl, ${risk}`,
        'warning', context
      );
    }
    const ipv6 = lines.find((l) => /^ipv6 access-group \S+ (vrf \S+ )?in$/i.test(l.text));
    if (ipv6) {
      return failResult(
        id,
        ipv6.section,
        `Only an IPv6 control-plane ACL is applied: the default VRF's IPv4 control plane uses default-control-plane-acl, ${risk}`,
        'warning', context
      );
    }
    const message = `No custom control-plane ACL: EOS applies default-control-plane-acl, ${risk}`;
    const section = sections[0];
    if (section) return failResult(id, section, message, 'warning', context);
    return absentFinding(id, anchor, 'warning', message, context);
  }),
};

/** Description words that mark an interface as external (see isExternalInterface in the core helpers). */
const EXTERNAL_DESCRIPTION_WORDS = ['wan', 'internet', 'isp', 'external', 'peering'] as const;

/** The message of an interface the description-based rules do not judge, with the words they read. */
const NOT_JUDGED_MESSAGE = `Not judged: the description does not mark this interface as WAN or external (words: ${EXTERNAL_DESCRIPTION_WORDS.join(', ')})`;

/**
 * ARISTA-CTRL-002: Interfaces described as WAN or external should disable ICMP redirects
 */
export const EosNoIcmpRedirects: IRule = {
  id: 'ARISTA-CTRL-002',
  selector: 'interface Ethernet',
  vendor: 'arista-eos',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable ICMP redirects on external interfaces: no ip redirects',
    security: {
      cwe: ['CWE-940'],
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N',
    },
    tags: generalTags('icmp', 'routing-manipulation'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (isShutdown(node)) {
      return passResult('ARISTA-CTRL-002', node, 'Interface is shutdown.', context);
    }
    if (!isExternalInterface(node)) {
      return passResult('ARISTA-CTRL-002', node, NOT_JUDGED_MESSAGE, context);
    }
    if (!hasNoIpRedirects(node)) {
      return failResult(
        'ARISTA-CTRL-002',
        node,
        'External interface should have ICMP redirects disabled: no ip redirects',
        'warning', context
      );
    }
    return passResult('ARISTA-CTRL-002', node, 'ICMP redirects are disabled.', context);
  },
};

/** Every `interface` section of the configuration, in order, computed once per configuration. */
const interfaceSectionsFact = defineFact('arista-eos/interface-sections', (doc) => {
  const list: ConfigNode[] = [];
  const visit = (n: ConfigNode): void => {
    if (n.params[0]?.toLowerCase() === 'interface' && n.params[1] !== undefined) list.push(n);
    else n.children.forEach(visit);
  };
  doc.roots.forEach(visit);
  return { list };
});

const lowerWords = (node: ConfigNode): string[] => node.params.map((p) => p.toLowerCase());

/** True when `words` start with `prefix`. */
const startsWords = (words: readonly string[], prefix: readonly string[]): boolean =>
  prefix.every((w, i) => words[i] === w);

/** The VRF an interface belongs to ("vrf <name>" or "vrf forwarding <name>"); '' for the default VRF. */
const interfaceVrf = (iface: ConfigNode): string => {
  for (const child of iface.children) {
    const words = lowerWords(child);
    if (words[0] !== 'vrf') continue;
    const name = words[1] === 'forwarding' ? child.params[2] : child.params[1];
    if (name !== undefined) return name;
  }
  return '';
};

/** An IPv4 address in dotted form as a number; undefined when `text` is not one. */
const ipv4Number = (text: string): number | undefined => {
  const parts = text.split('.');
  if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) return undefined;
  return parts.reduce((acc, p) => acc * 256 + Number(p), 0);
};

/** Network mask for a prefix length (0 to 32). */
const maskOf = (length: number): number => (length === 0 ? 0 : (0xffffffff << (32 - length)) >>> 0);

/** An address range as [network, mask]: "a.b.c.d/len", or "a.b.c.d" with a dotted mask or (leading 0) wildcard. */
const ipv4Range = (first: string, second: string | undefined): [number, number] | undefined => {
  const slash = first.split('/');
  const net = ipv4Number(slash[0] ?? '');
  if (net === undefined) return undefined;
  if (slash.length === 2) {
    const length = Number(slash[1]);
    return Number.isInteger(length) && length >= 0 && length <= 32 ? [net, maskOf(length)] : undefined;
  }
  const other = second === undefined ? undefined : ipv4Number(second);
  if (other === undefined) return undefined;
  const wildcard = second?.startsWith('0.') === true || second === '0.0.0.0';
  return [net, wildcard ? (~other >>> 0) : other];
};

/** How a line sets a protocol's authentication: message-digest, plain text, off ("null"), another type, or not at all. */
type OspfAuthKind = 'strong' | 'plain' | 'off' | 'other' | 'none';
interface OspfAuth {
  kind: OspfAuthKind;
  /** The line that set it, as written. */
  via: string;
}

/**
 * Reads the authentication mode in order. A later mode replaces an earlier
 * one, and "no ip ospf authentication" or "default ip ospf authentication" clears it.
 */
const ospfAuthFrom = (lines: readonly ConfigNode[], prefix: readonly string[]): OspfAuth => {
  let auth: OspfAuth = { kind: 'none', via: '' };
  for (const line of lines) {
    const words = lowerWords(line);
    const resetsToDefault = words[0] === 'default' && line.words.length === prefix.length + 1;
    if ((words[0] === 'no' || resetsToDefault) && startsWords(words.slice(1), prefix)) {
      auth = { kind: 'none', via: '' };
    } else if (startsWords(words, prefix) && words.length >= prefix.length) {
      const arg = words[prefix.length];
      const kind: OspfAuthKind =
        arg === undefined ? 'plain' : arg === 'message-digest' ? 'strong' : arg === 'null' ? 'off' : 'other';
      auth = { kind, via: line.params.join(' ') };
    }
  }
  return auth;
};

/** Reads installed OSPF keys in order. EOS removes a key by ID, leaving other IDs in place. */
const hasOspfDigestKey = (lines: readonly ConfigNode[]): boolean => {
  const keys = new Set<number>();
  for (const line of lines) {
    const command = /^(?:(no|default)\s+)?ip\s+ospf\s+message-digest-key\s+(\d+)(?=\s|$)/i.exec(line.id);
    if (!command) continue;
    const id = Number(command[2]);
    if (id < 1 || id > 255) continue;
    if (command[1]) {
      if (line.words.length === 5) keys.delete(id);
      continue;
    }
    const algorithm = line.words[4]?.text;
    if (!algorithm || !/^(?:md5|sha1|sha256|sha384|sha512)$/i.test(algorithm)) continue;
    // Read words to retain quoted empty values and distinguish a quoted key from a type marker.
    const first = line.words[5];
    const typed = first && !first.quoted && EOS_TYPES.has(first.text.toLowerCase());
    const key = typed ? line.words[6] : first;
    if (!key?.text.trim() || line.words.length !== (typed ? 7 : 6)) continue;
    if (key.quoted) {
      // The lexer keeps unfinished words, so check where the raw quote closes.
      const raw = line.rawText.slice(key.start, key.end);
      if (raw.indexOf(raw.charAt(0), 1) !== raw.length - 1) continue;
    }
    keys.add(id);
  }
  return keys.size > 0;
};

/** The interfaces a process makes passive: a predicate read from its "passive-interface" lines once. */
const ospfPassiveOf = (process: ConfigNode): ((name: string) => boolean) => {
  let byDefault = false;
  const passive = new Set<string>();
  const active = new Set<string>();
  for (const line of process.children) {
    const words = lowerWords(line);
    if (startsWords(words, ['passive-interface'])) {
      if (words[1] === 'default') byDefault = true;
      else if (words[1] !== undefined) passive.add(words[1]);
    } else if (startsWords(words, ['no', 'passive-interface']) && words[2] !== undefined) {
      active.add(words[2]);
    }
  }
  return (name) => passive.has(name) || (byDefault && !active.has(name));
};

/**
 * One finding for every interface of one "router ospf" process that is not authenticated with
 * message-digest. An interface is in the process when it has "ip ospf area" or an address inside a
 * "network" range, and is in the process's VRF. It needs both the message-digest mode and a key
 * on the interface. The EOS manual configures OSPFv2 authentication per interface and lists no "area <id>
 * authentication" command (EOS 4.20.1F "Configuring Authentication"; the OSPFv2 pages of the
 * current manual on arista.com describe the same per-interface commands), so an area line is not read.
 * Loopbacks and passive interfaces form no adjacency and are not judged. The process lines are read
 * once, and a "network" range is looked up by mask length, so the work is linear in the
 * interfaces plus the process lines.
 */
const ospfFindings = (process: ConfigNode, context: Context): RuleResult[] => {
  const label = process.params.slice(2).join(' ');
  const vrfAt = process.params.findIndex((p, i) => i >= 2 && p.toLowerCase() === 'vrf');
  const processVrf = vrfAt < 0 ? '' : (process.params[vrfAt + 1] ?? '');
  const isPassive = ospfPassiveOf(process);
  // network ranges by mask: mask -> set of masked network addresses
  const networks = new Map<number, Set<number>>();
  for (const line of process.children) {
    const words = lowerWords(line);
    const at = words.indexOf('area');
    if (words[0] !== 'network' || at < 0 || line.params[at + 1] === undefined) continue;
    const range = ipv4Range(line.params[1] ?? '', at > 2 ? line.params[2] : undefined);
    if (!range) continue;
    const [net, mask] = range;
    const set = networks.get(mask) ?? new Set<number>();
    set.add((net & mask) >>> 0);
    networks.set(mask, set);
  }
  const inNetworks = (address: number): boolean => {
    for (const [mask, set] of networks) if (set.has((address & mask) >>> 0)) return true;
    return false;
  };
  const results: RuleResult[] = [];
  let judged = 0;
  for (const iface of docOf(context).memo(interfaceSectionsFact).list) {
    const name = (iface.params[1] ?? '').toLowerCase();
    if (/^loopback/.test(name) || interfaceVrf(iface) !== processVrf || isPassive(name)) continue;
    let member = false;
    for (const child of iface.children) {
      const words = lowerWords(child);
      if (startsWords(words, ['ip', 'ospf', 'area']) && child.params[3] !== undefined) member = true;
      else if (!member && startsWords(words, ['ip', 'address'])) {
        const number = ipv4Number((child.params[2] ?? '').split('/')[0] ?? '');
        if (number !== undefined && inNetworks(number)) member = true;
      }
    }
    if (!member) continue;
    judged += 1;
    const auth = ospfAuthFrom(iface.children, ['ip', 'ospf', 'authentication']);
    const where = `OSPF interface ${iface.params[1]} (process ${label})`;
    const fix = 'Use "ip ospf authentication message-digest" with "ip ospf message-digest-key".';
    const message =
      auth.kind === 'strong'
        ? hasOspfDigestKey(iface.children)
          ? undefined
          : `${where} uses message-digest authentication without a configured key. Configure "ip ospf message-digest-key <id> md5 <key>" on the interface.`
        : auth.kind === 'plain'
          ? `${where} uses plain text (simple) authentication ("${auth.via}"): the key is sent unprotected. ${fix}`
          : auth.kind === 'off'
            ? `${where} has authentication switched off ("${auth.via}"). ${fix}`
            : auth.kind === 'other'
              ? `${where} does not use message-digest authentication ("${auth.via}"). ${fix}`
              : `${where} has no authentication. Configure "ip ospf authentication message-digest" with "ip ospf message-digest-key <id> md5 <key>" on the interface.`;
    if (message !== undefined) results.push(failResult('ARISTA-CTRL-003', iface, message, 'error', context));
  }
  if (results.length > 0) return results;
  if (judged === 0) {
    return [
      passResult(
        'ARISTA-CTRL-003',
        process,
        `No non-passive interface joins OSPF process ${label} ("ip ospf area" or a matching "network" statement), so there is nothing to authenticate.`, context
      ),
    ];
  }
  return [passResult('ARISTA-CTRL-003', process, `All ${judged} OSPF interface(s) of process ${label} use message-digest authentication.`, context)];
};

/** IS-IS authentication per level. A mode with a missing key still overrides an inherited mode. */
type IsisKind = 'none' | 'text' | 'strong' | 'missing-key';
interface IsisAuth {
  kinds: [IsisKind, IsisKind];
  /** The text mode and its recognized options, for findings. */
  via: [string, string];
  lines: [ConfigNode | undefined, ConfigNode | undefined];
}

const isisWords = (line: ConfigNode): string[] =>
  line.words?.length ? line.words.map((word) => word.text) : line.params;

const isisKeyId = (word: string | undefined): number | undefined => {
  if (!/^\d+$/.test(word ?? '')) return undefined;
  const id = Number(word);
  return id >= 1 && id <= 65535 ? id : undefined;
};

/**
 * Read the authentication mode and keys in one scope. The unnumbered key is for MD5;
 * SHA selects a numbered key. A trailing level restricts either setting to that level.
 */
const isisAuthFrom = (lines: readonly ConfigNode[], prefix: readonly string[]): IsisAuth => {
  const auth: IsisAuth = { kinds: ['none', 'none'], via: ['', ''], lines: [undefined, undefined] };
  const keys = [new Set<number>(), new Set<number>()] as const;
  const offset = prefix.length;
  for (const line of lines) {
    const original = isisWords(line);
    const words = original.map((word) => word.toLowerCase());
    const negated = words[0] === 'no' || words[0] === 'default';
    const head = negated ? words.slice(1) : words;
    if (!startsWords(head, prefix)) continue;
    const command = head[offset];
    const argument = head[offset + 1];
    const last = line.words?.at(-1)?.quoted ? undefined : head.at(-1);
    const levels = isisLevels(last);
    if (command === 'mode') {
      if (!negated && !argument) continue;
      const via = !negated && argument === 'text'
        ? original.filter((word, index) => index < offset + 2 || /^(?:level-[12]|rx-disabled)$/i.test(word)).join(' ')
        : '';
      for (const level of [0, 1] as const) {
        if (!levels[level]) continue;
        auth.kinds[level] = negated ? 'none' : argument === 'text' ? 'text' : 'strong';
        auth.via[level] = via;
        auth.lines[level] = negated ? undefined : line;
      }
      continue;
    }

    const numbered = command === 'key-id';
    if (command !== 'key' && !numbered) continue;
    const id = numbered ? isisKeyId(argument) : 0;
    if (id === undefined) continue;
    if (!negated) {
      let value = offset + 1;
      if (numbered) {
        const key = offset + (head[offset + 4] === 'rfc-5310' ? 5 : 4);
        if (head[offset + 2] !== 'algorithm' || !/^sha-(?:1|224|256|384|512)$/.test(head[offset + 3] ?? '') || head[key] !== 'key') continue;
        value = key + 1;
      }
      if (!line.words?.[value]?.quoted && (head[value] === '0' || head[value] === '7' || head[value] === '8a')) value += 1;
      const end = levels[0] && levels[1] ? head.length : head.length - 1;
      const key = line.words?.[value];
      if (value !== end - 1 || !head[value]?.trim()) continue;
      if (key?.quoted) {
        const raw = line.rawText.slice(key.start, key.end);
        if (raw.indexOf(raw.charAt(0), 1) !== raw.length - 1) continue;
      }
    }
    for (const level of [0, 1] as const) {
      if (!levels[level]) continue;
      if (negated) keys[level].delete(id);
      else keys[level].add(id);
    }
  }

  for (const level of [0, 1] as const) {
    const line = auth.lines[level];
    if (!line) continue;
    const words = isisWords(line).map((word) => word.toLowerCase());
    const mode = words[offset + 1];
    if (mode !== 'md5' && mode !== 'sha') continue;
    const id = mode === 'md5' ? 0 : words[offset + 2] === 'key-id' ? isisKeyId(words[offset + 3]) : undefined;
    if (id === undefined || !keys[level].has(id)) auth.kinds[level] = 'missing-key';
  }
  return auth;
};

/** The levels a "level-1" / "level-2" / "level-1-2" word stands for, as [level-1, level-2]. */
const isisLevels = (word: string | undefined): [boolean, boolean] =>
  word === 'level-1' ? [true, false] : word === 'level-2' ? [false, true] : [true, true];

/** The last "<prefix> level-..." line of `lines` as levels; both levels when there is none ("no <prefix>" resets). */
const isisLevelsFrom = (lines: readonly ConfigNode[], prefix: readonly string[]): [boolean, boolean] => {
  let levels: [boolean, boolean] = [true, true];
  for (const line of lines) {
    const words = lowerWords(line);
    if (startsWords(words, prefix)) levels = isisLevels(words[prefix.length]);
    else if (words[0] === 'no' && startsWords(words.slice(1), prefix)) levels = [true, true];
  }
  return levels;
};

/**
 * One finding for every interface that enables one "router isis" instance without keyed
 * authentication. An interface's own "isis authentication mode" decides, per level; where it
 * sets none, the instance's "authentication mode" does. Loopbacks and "isis passive" interfaces
 * form no adjacency and are not judged. Only the levels the instance ("is-type") and the interface
 * ("isis circuit-type") both run are required to be authenticated; with no common level the
 * interface forms no adjacency and is not judged. An instance with plain text authentication and
 * no interface is reported at that line.
 */
const isisFindings = (instance: ConfigNode, context: Context): RuleResult[] => {
  const name = instance.params[2] ?? '';
  const inherited = isisAuthFrom(instance.children, ['authentication']);
  const instanceLevels = isisLevelsFrom(instance.children, ['is-type']);
  const results: RuleResult[] = [];
  let judged = 0;
  for (const iface of docOf(context).memo(interfaceSectionsFact).list) {
    const enable = iface.children.find((child) => {
      const words = lowerWords(child);
      return startsWords(words, ['isis', 'enable']) && words[2] === name.toLowerCase();
    });
    if (!enable) continue;
    if (/^loopback/i.test(iface.params[1] ?? '') || iface.children.some((c) => lowerWords(c).join(' ') === 'isis passive')) continue;
    const circuit = isisLevelsFrom(iface.children, ['isis', 'circuit-type']);
    const run = [instanceLevels[0] && circuit[0], instanceLevels[1] && circuit[1]];
    if (!run[0] && !run[1]) continue;
    judged += 1;
    const own = isisAuthFrom(iface.children, ['isis', 'authentication']);
    const levels = ([0, 1] as const).filter((l) => run[l]);
    const kinds = levels.map((l) => (own.kinds[l] !== 'none' ? own.kinds[l] : inherited.kinds[l]));
    const vias = levels.map((l) => (own.kinds[l] !== 'none' ? own.via[l] : inherited.via[l]));
    const missingAt = kinds.findIndex((k) => k === 'none');
    const missing = missingAt < 0 ? -1 : (levels[missingAt] ?? 0);
    const where = `IS-IS interface ${iface.params[1]}`;
    let message: string | undefined;
    const missingKeyAt = kinds.indexOf('missing-key');
    if (missingKeyAt >= 0) {
      const level = (levels[missingKeyAt] ?? 0) + 1;
      message = `${where} has an authentication mode without a matching key for level ${level}. Configure a matching MD5 key or SHA key-ID entry in the same scope as the mode.`;
    } else if (missing >= 0 && kinds.some((k) => k !== 'none')) {
      message = `${where} is authenticated for one level only: level-${missing + 1} has no authentication. Set the mode without a level, or for both levels.`;
    } else if (missing >= 0) {
      message = `${where} has no authentication: instance ${name} sets no "authentication mode" and the interface sets no "isis authentication mode". Configure "isis authentication mode sha key-id <id>" on the interface or "authentication mode sha key-id <id>" under "router isis ${name}".`;
    } else if (kinds.includes('text')) {
      message = `${where} uses plain text authentication ("${vias[kinds.indexOf('text')]}"): the key is sent unprotected. Use "isis authentication mode sha key-id <id>" or md5.`;
    }
    if (message !== undefined) results.push(failResult('ARISTA-CTRL-004', iface, message, 'error', context));
  }
  if (results.length > 0) return results;
  if (judged === 0) {
    const text = inherited.kinds.indexOf('text');
    const line = text < 0 ? undefined : inherited.lines[text as 0 | 1];
    if (line) {
      const via = inherited.via[text as 0 | 1];
      const result = failResult(
        'ARISTA-CTRL-004',
        line,
        `IS-IS instance ${name} uses plain text authentication ("${via}"): the key is sent unprotected. Use "authentication mode sha key-id <id>" or md5.`,
        'error', context
      );
      return [{ ...result, nodeId: via }];
    }
    return [passResult('ARISTA-CTRL-004', instance, `No non-passive interface enables IS-IS instance ${name}, so there is nothing to authenticate.`, context)];
  }
  return [passResult('ARISTA-CTRL-004', instance, `All ${judged} IS-IS interface(s) of instance ${name} have "authentication mode" set, on the interface or on the instance.`, context)];
};

/**
 * ARISTA-CTRL-003: OSPF must use authentication
 */
export const EosOspfAuthentication: IRule = {
  id: 'ARISTA-CTRL-003',
  selector: 'router ospf',
  vendor: 'arista-eos',
  category: 'Routing',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'On each OSPF interface, configure "ip ospf authentication message-digest" and "ip ospf message-digest-key <id> md5 <key>".',
    security: {
      cwe: ['CWE-287'],
      cvssScore: 8.1,
      cvssVector: 'CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
    },
    tags: generalTags('routing', 'authentication', 'ospf'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    // "router ospfv3" shares the selector prefix; OSPFv3 authenticates with IPsec and is not judged here.
    if (node.params[1]?.toLowerCase() !== 'ospf') return [];
    return ospfFindings(node, context);
  },
};

/**
 * ARISTA-CTRL-004: IS-IS must use authentication
 */
export const EosIsisAuthentication: IRule = {
  id: 'ARISTA-CTRL-004',
  selector: 'router isis',
  vendor: 'arista-eos',
  category: 'Routing',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure IS-IS authentication: authentication mode sha key-id <id> (router isis), or per interface: isis authentication mode sha key-id <id>',
    security: {
      cwe: ['CWE-287'],
      cvssScore: 8.1,
      cvssVector: 'CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
    },
    tags: generalTags('routing', 'authentication', 'isis'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => isisFindings(node, context),
};

/**
 * ARISTA-CTRL-005: BFD should be configured for BGP neighbors
 */
export const EosBgpBfd: IRule = {
  id: 'ARISTA-CTRL-005',
  selector: 'router bgp',
  vendor: 'arista-eos',
  category: 'High-Availability',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable BFD for BGP neighbors: neighbor <ip|peer-group> bfd',
    tags: generalTags('availability', 'failover'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const hasBfd = node.children.some((child) => /^neighbor\s+\S+\s+(fall-over\s+)?bfd\b/i.test(child.id));
    if (!hasBfd) {
      return failResult('ARISTA-CTRL-005', node, 'Consider enabling BFD for BGP neighbors for faster convergence.', 'info', context);
    }
    return passResult('ARISTA-CTRL-005', node, 'BFD is configured for BGP.', context);
  },
};

/**
 * ARISTA-DATA-001: Storm control should be configured on access ports
 */
export const EosStormControl: IRule = {
  id: 'ARISTA-DATA-001',
  selector: 'interface Ethernet',
  vendor: 'arista-eos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure storm control: storm-control broadcast level <percent> / storm-control multicast level <percent>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (isShutdown(node) || switchportMode(node, docOf(context).memo(routedDefaultFact).value) !== 'access') {
      return passResult('ARISTA-DATA-001', node, 'Not an active access port.', context);
    }
    const storm = getStormControlStatus(node);
    const missing: string[] = [];
    if (!storm.broadcast) missing.push('broadcast');
    if (!storm.multicast) missing.push('multicast');
    if (missing.length > 0) {
      return failResult('ARISTA-DATA-001', node, `Access port missing storm control for: ${missing.join(', ')}`, 'warning', context);
    }
    return passResult('ARISTA-DATA-001', node, 'Storm control is configured.', context);
  },
};

/**
 * The switchport mode of an "interface Ethernet" section. A port prints no "switchport mode"
 * line in the default access mode, so a port without one is an access port unless it is
 * routed ("no switchport"), a subinterface, addressed ("ip address"), or a channel-group
 * member (its mode comes from the Port-Channel), or the configuration sets
 * "switchport default mode routed" (EOS 4.18 and later). A "switchport mode" line decides on its own:
 * "access" is an access port, any other mode (trunk, routed, dot1q-tunnel, tap, tool) is not.
 */
const switchportMode = (node: ConfigNode, routedDefault: boolean): 'access' | 'member' | 'other' => {
  let explicit: string | undefined;
  for (const child of node.children) {
    const words = child.params.map((p) => p.toLowerCase());
    if (words[0] === 'switchport' && words[1] === 'mode' && words[2] !== undefined) explicit = words[2];
  }
  if (explicit !== undefined) return explicit === 'access' ? 'access' : 'other';
  const words = node.children.map((child) => child.params.map((p) => p.toLowerCase()));
  // "switchport default mode routed" makes a port routed unless it carries a bare "switchport".
  if (routedDefault && !words.some((w) => w.length === 1 && w[0] === 'switchport')) return 'other';
  if (/\.\d+$/.test(node.params[1] ?? '')) return 'other';
  if (words.some((w) => w[0] === 'no' && w[1] === 'switchport' && w.length === 2)) return 'other';
  if (words.some((w) => w[0] === 'ip' && w[1] === 'address')) return 'other';
  return words.some((w) => w[0] === 'channel-group') ? 'member' : 'access';
};

/** Whether the configuration sets "switchport default mode routed" (the last default line wins), once per configuration. */
const routedDefaultFact = defineFact('arista-eos/routed-default', (doc) => {
  let routed = false;
  const visit = (n: ConfigNode): void => {
    const words = n.params.map((p) => p.toLowerCase());
    if (words[0] === 'switchport' && words[1] === 'default' && words[2] === 'mode') routed = words[3] === 'routed';
    n.children.forEach(visit);
  };
  doc.roots.forEach(visit);
  return { value: routed };
});

/**
 * ARISTA-DATA-004: Port security on access ports
 */
export const EosPortSecurity: IRule = {
  id: 'ARISTA-DATA-004',
  selector: 'interface Ethernet',
  vendor: 'arista-eos',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable port security: switchport port-security / switchport port-security mac-address maximum <count>',
    security: {
      cwe: ['CWE-284'],
    },
    tags: generalTags('mac-flooding', 'access-control'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const mode = switchportMode(node, docOf(context).memo(routedDefaultFact).value);
    if (mode === 'other') return passResult('ARISTA-DATA-004', node, 'Not an access port.', context);
    if (isShutdown(node)) return passResult('ARISTA-DATA-004', node, 'Interface is shut down.', context);
    if (mode === 'member') {
      return passResult('ARISTA-DATA-004', node, 'Channel-group member: its switchport mode comes from the Port-Channel.', context);
    }
    if (!hasPortSecurity(node)) {
      return failResult(
        'ARISTA-DATA-004',
        node,
        'Consider enabling port security on access port to prevent MAC flooding.',
        'info', context
      );
    }
    return passResult('ARISTA-DATA-004', node, 'Port security is configured.', context);
  },
};

/** A peer group that accepts sessions from a listen range or from interfaces, so it has no "neighbor <address>" line. */
interface DynamicPeerGroup {
  /** The "bgp listen range" or "neighbor interface" line. */
  line: ConfigNode;
  group: string;
  noun: string;
  /** What the line accepts, as written: "listen range 10.0.0.0/24" or "interfaces Ethernet1-4". */
  scope: string;
  /** The remote AS on the line, if it names one ("peer-filter" names none). */
  remoteAs: string | undefined;
}

/**
 * Peer groups created by "bgp listen range <prefix> [peer-id include router-id] peer-group <g>
 * (remote-as <n> | peer-filter <f>)" and "neighbor interface <range> peer-group <g> [remote-as <n>]",
 * at any depth (vrf sections included). Negated lines are not peers.
 */
const dynamicPeerGroups = (routerBgp: ConfigNode): DynamicPeerGroup[] => {
  const found: DynamicPeerGroup[] = [];
  const visit = (section: ConfigNode): void => {
    for (const line of section.children) {
      const words = line.params.map((p) => p.toLowerCase());
      const group = (from: number): string | undefined => {
        const at = words.indexOf('peer-group', from);
        return at < 0 ? undefined : line.params[at + 1];
      };
      const remoteAs = (): string | undefined => {
        const at = words.indexOf('remote-as');
        return at < 0 ? undefined : line.params[at + 1];
      };
      const cancel = (scope: string): void => {
        for (let i = found.length - 1; i >= 0; i--) if (found[i]?.scope === scope) found.splice(i, 1);
      };
      if (words[0] === 'no' && words[1] === 'bgp' && words[2] === 'listen' && words[3] === 'range' && line.params[4] !== undefined) {
        cancel(`listen range ${line.params[4]}`);
      } else if (words[0] === 'no' && words[1] === 'neighbor' && words[2] === 'interface' && line.params[3] !== undefined) {
        cancel(`interfaces ${line.params[3]}`);
      } else if (words[0] === 'bgp' && words[1] === 'listen' && words[2] === 'range' && line.params[3] !== undefined) {
        const g = group(4);
        if (g !== undefined) {
          found.push({ line, group: g, noun: 'listen-range peer group', scope: `listen range ${line.params[3]}`, remoteAs: remoteAs() });
        }
      } else if (words[0] === 'neighbor' && words[1] === 'interface' && line.params[2] !== undefined) {
        const g = group(3);
        if (g !== undefined) {
          found.push({ line, group: g, noun: 'interface peer group', scope: `interfaces ${line.params[2]}`, remoteAs: remoteAs() });
        }
      }
      visit(line);
    }
  };
  visit(routerBgp);
  return found;
};

/**
 * ARISTA-BGP-001: BGP sessions must be authenticated (TCP MD5 or TCP-AO).
 * eBGP neighbors without it are warnings, iBGP neighbors info hints.
 */
export const EosBgpNeighborAuthentication: IRule = {
  id: 'ARISTA-BGP-001',
  selector: 'router bgp',
  vendor: 'arista-eos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Authenticate every eBGP session: neighbor <ip|peer-group> password <key> (TCP MD5), or neighbor <ip|peer-group> password shared-secret profile <profile> algorithm aes-128-cmac-96 (TCP-AO, EOS 4.28.2F and later; the profile is defined under "management security"). iBGP neighbors without authentication are reported as info.',
    security: {
      cwe: ['CWE-287'],
      cvssScore: 8.1,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H',
    },
    tags: generalTags('bgp', 'authentication', 'routing'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    // "password <key>" (TCP MD5) or "password shared-secret profile <p> algorithm <a>" (TCP-AO);
    // a password set on the peer group covers its members.
    const peers = bgpPeers(node);
    const findings = peers
      .filter((p) => !findBgpNeighborCommand(p.lines, 'password'))
      .map((p) => {
        const { level, message } = bgpAuthFinding(
          bgpSessionKind(node, p),
          p.id,
          p.remoteAs,
          `TCP MD5 ("neighbor ${p.id} password <key>") or TCP-AO ("neighbor ${p.id} password shared-secret profile <profile> algorithm aes-128-cmac-96")`,
          'on the neighbor or its peer group'
        );
        return neighborResult('ARISTA-BGP-001', node, p.id, p.lines, message, level);
      });
    // Dynamic peer groups have no neighbor line: the group's own lines are the session's settings.
    const table = resolveBgpNeighbors(node);
    const dynamic = dynamicPeerGroups(node);
    for (const d of dynamic) {
      const groupLines = table.peerGroups.get(d.group) ?? table.neighbors.get(d.group) ?? [];
      if (findBgpNeighborCommand(groupLines, 'password')) continue;
      const remoteAs = d.remoteAs ?? findBgpNeighborCommand(groupLines, 'remote-as')?.params[3] ?? '';
      const { level, message } = bgpAuthFinding(
        bgpSessionKind(node, { lines: [d.line, ...groupLines], remoteAs }),
        d.group,
        remoteAs,
        `TCP MD5 ("neighbor ${d.group} password <key>") or TCP-AO ("neighbor ${d.group} password shared-secret profile <profile> algorithm aes-128-cmac-96")`,
        `on the peer group (${d.scope})`,
        d.noun
      );
      findings.push({ passed: false, message, ruleId: 'ARISTA-BGP-001', nodeId: d.line.id, level, loc: locOf(d.line) });
    }
    if (findings.length > 0) return findings;
    const judged = peers.length + dynamic.length;
    if (judged === 0) {
      return passResult('ARISTA-BGP-001', node, 'No BGP neighbor with a remote AS, listen range or interface peer to judge.', context);
    }
    return passResult(
      'ARISTA-BGP-001',
      node,
      `Authentication is configured on all ${judged} BGP peer(s) judged (neighbors, listen ranges and interface peers).`, context
    );
  },
};

/**
 * ARISTA-BGP-002: eBGP neighbors should have TTL security (GTSM)
 */
export const EosBgpTtlSecurity: IRule = {
  id: 'ARISTA-BGP-002',
  selector: 'router bgp',
  vendor: 'arista-eos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure TTL security: neighbor <ip|peer-group> ttl maximum-hops 1',
    security: {
      cwe: ['CWE-290'],
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N',
    },
    tags: generalTags('bgp', 'spoofing', 'gtsm'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    // Single-hop eBGP only: iBGP and "ebgp-multihop" sessions (such as an EVPN overlay
    // between loopbacks) cannot use a one-hop TTL check.
    const findings = bgpPeers(node)
      .filter((p) => bgpSessionKind(node, p) !== 'ibgp' && !findBgpNeighborCommand(p.lines, 'ebgp-multihop'))
      .filter((p) => !findBgpNeighborCommand(p.lines, 'ttl', 'maximum-hops'))
      .map((p) =>
        neighborResult('ARISTA-BGP-002', node, p.id, p.lines, `eBGP neighbor ${p.id} has no TTL security (GTSM).`, 'warning')
      );
    if (findings.length > 0) return findings;
    return passResult('ARISTA-BGP-002', node, 'eBGP neighbors have TTL security configured.', context);
  },
};

/**
 * ARISTA-BGP-003: BGP neighbors must keep a maximum-routes limit
 */
export const EosBgpMaxRoutes: IRule = {
  id: 'ARISTA-BGP-003',
  selector: 'router bgp',
  vendor: 'arista-eos',
  category: 'Routing',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure a route limit: neighbor <ip|peer-group> maximum-routes <limit> warning-limit <percent>',
    security: {
      cwe: ['CWE-400'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    },
    tags: generalTags('bgp', 'resource-exhaustion', 'dos'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    // EOS applies a default limit of 12,000 routes per neighbor; "maximum-routes 0" removes it.
    // Overlay sessions (EVPN, VPN-IPv4/IPv6) are exempt: they carry the fabric's or the
    // VPNs' own routes, which outgrow the default, and "maximum-routes 0" is the
    // recommended setting there.
    const overlay = overlayActivated(node, context);
    const findings = bgpPeers(node)
      .filter((p) => !overlay.has(p.id) && !(p.group !== undefined && overlay.has(p.group)))
      .filter((p) => findBgpNeighborCommand(p.lines, 'maximum-routes')?.params[3] === '0')
      .map((p) =>
        neighborResult(
          'ARISTA-BGP-003',
          node,
          p.id,
          p.lines,
          `BGP neighbor ${p.id} has no maximum-routes limit (maximum-routes 0).`,
          'error'
        )
      );
    if (findings.length > 0) return findings;
    return passResult('ARISTA-BGP-003', node, 'All BGP neighbors have a maximum-routes limit.', context);
  },
};

/**
 * ARISTA-BGP-005: BGP should log neighbor changes
 */
export const EosBgpLogNeighborChanges: IRule = {
  id: 'ARISTA-BGP-005',
  selector: 'router bgp',
  vendor: 'arista-eos',
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Remove "no bgp log-neighbor-changes" (EOS logs BGP neighbor changes by default) or configure "bgp log-neighbor-changes".',
    security: {
      cwe: ['CWE-778'],
    },
    tags: generalTags('logging', 'bgp'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    // EOS logs neighbor changes by default and leaves the default out of
    // running-config, so only an explicit "no bgp log-neighbor-changes" turns it off.
    if (node.children.some((child) => /^no\s+bgp\s+log-neighbor-changes\b/i.test(child.id))) {
      return failResult(
        'ARISTA-BGP-005',
        node,
        'BGP neighbor change logging is disabled ("no bgp log-neighbor-changes"). Re-enable it for visibility.',
        'info', context
      );
    }
    return passResult('ARISTA-BGP-005', node, 'BGP log-neighbor-changes is enabled (EOS default).', context);
  },
};

/**
 * ARISTA-BGP-006: BGP graceful restart recommended
 */
export const EosBgpGracefulRestart: IRule = {
  id: 'ARISTA-BGP-006',
  selector: 'router bgp',
  vendor: 'arista-eos',
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable graceful restart: graceful-restart',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!hasBgpGracefulRestart(node)) {
      return failResult('ARISTA-BGP-006', node, 'Consider enabling BGP graceful restart for hitless failover.', 'info', context);
    }
    return passResult('ARISTA-BGP-006', node, 'BGP graceful restart is enabled.', context);
  },
};

/**
 * True for a public AS number. Private (RFC 6996), documentation (RFC 5398) and
 * reserved numbers are not public. Accepts asplain and asdot ("1.10").
 */
const isPublicAsn = (asn: string): boolean => {
  const dot = asn.match(/^(\d+)\.(\d+)$/);
  const value = dot?.[1] && dot[2] ? Number(dot[1]) * 65536 + Number(dot[2]) : Number(asn);
  if (!Number.isInteger(value) || value <= 0) return false;
  if (value === 23456 || (value >= 64496 && value <= 131071)) return false; // AS_TRANS, doc, private, reserved
  if (value >= 4200000000) return false; // 4-byte private and reserved
  return value <= 4294967295;
};

/**
 * ARISTA-RPKI-001: RPKI should be configured for origin validation
 */
export const EosRpkiOriginValidation: IRule = {
  id: 'ARISTA-RPKI-001',
  selector: 'router bgp',
  vendor: 'arista-eos',
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure RPKI: rpki cache <name> / rpki origin-validation',
    security: {
      cwe: ['CWE-290'],
    },
    tags: generalTags('bgp', 'rpki', 'route-hijacking'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    // Origin validation matters for routes learned from the Internet: only routers
    // with an eBGP peer in a public AS are checked (not private-AS fabrics).
    const localAs = node.params[2];
    if (!bgpPeers(node).some((p) => p.remoteAs !== localAs && isPublicAsn(p.remoteAs))) {
      return passResult('ARISTA-RPKI-001', node, 'No eBGP peer in a public AS.', context);
    }
    if (!hasRpkiConfiguration(node)) {
      return failResult(
        'ARISTA-RPKI-001',
        node,
        'Consider configuring RPKI for BGP route origin validation (MANRS).',
        'info', context
      );
    }
    if (!hasRpkiOriginValidation(node)) {
      return failResult('ARISTA-RPKI-001', node, 'RPKI cache configured but origin validation not enabled.', 'warning', context);
    }
    return passResult('ARISTA-RPKI-001', node, 'RPKI origin validation is configured.', context);
  },
};

/**
 * ARISTA-SPOOF-001: Interfaces described as WAN or external should have uRPF configured
 */
export const EosExternalUrpf: IRule = {
  id: 'ARISTA-SPOOF-001',
  selector: 'interface Ethernet',
  vendor: 'arista-eos',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable uRPF: ip verify unicast source reachable-via rx (strict) or any (loose)',
    security: {
      cwe: ['CWE-290'],
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N',
    },
    tags: generalTags('spoofing', 'urpf'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (isShutdown(node)) {
      return passResult('ARISTA-SPOOF-001', node, 'Interface is shutdown.', context);
    }
    if (!isExternalInterface(node)) {
      return passResult('ARISTA-SPOOF-001', node, NOT_JUDGED_MESSAGE, context);
    }
    const urpf = getUrpfMode(node);
    if (!urpf.enabled) {
      return failResult(
        'ARISTA-SPOOF-001',
        node,
        'External interface should have uRPF (unicast RPF) configured for anti-spoofing.',
        'warning', context
      );
    }
    return passResult('ARISTA-SPOOF-001', node, `uRPF is enabled in ${urpf.mode ?? 'unknown'} mode.`, context);
  },
};

/**
 * ARISTA-MLAG-002: MLAG dual-primary detection should be configured
 */
export const EosMlagDualPrimaryDetection: IRule = {
  id: 'ARISTA-MLAG-002',
  selector: 'mlag configuration',
  vendor: 'arista-eos',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation:
      'Configure a heartbeat and dual-primary detection: peer-address heartbeat <ip> vrf <vrf> / dual-primary detection delay <seconds> action errdisable all-interfaces',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!hasMlagDualPrimaryDetection(node)) {
      // Detection needs a heartbeat path ("peer-address heartbeat"). Without one the
      // finding is advice (info); with one, enabling detection is a one-line fix (warning).
      const hasHeartbeat = hasChildCommand(node, 'peer-address heartbeat');
      return failResult(
        'ARISTA-MLAG-002',
        node,
        hasHeartbeat
          ? 'MLAG dual-primary detection is not configured although a heartbeat peer-address is. This protects against split-brain scenarios.'
          : 'MLAG dual-primary detection is not configured (it needs "peer-address heartbeat"). This protects against split-brain scenarios.',
        hasHeartbeat ? 'warning' : 'info', context
      );
    }
    return passResult('ARISTA-MLAG-002', node, 'MLAG dual-primary detection is configured.', context);
  },
};

/**
 * ARISTA-MLAG-003: MLAG reload delays should be configured
 * EOS defaults `reload-delay mlag` to a platform-dependent recommended value
 * (300 s on fixed switches, longer on modular ones) and uses it for non-MLAG
 * links when `reload-delay non-mlag` is absent. An absent delay is therefore
 * the platform default and reported at info level, with the hint to set both
 * explicitly (non-mlag at least the mlag value).
 */
export const EosMlagReloadDelays: IRule = {
  id: 'ARISTA-MLAG-003',
  selector: 'mlag configuration',
  vendor: 'arista-eos',
  category: 'High-Availability',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Set reload delays for the platform (non-mlag at least the mlag value), e.g. on fixed switches: reload-delay mlag 300 / reload-delay non-mlag 330',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const delays = getMlagReloadDelays(node);
    const missing: string[] = [];
    if (!delays.mlag) missing.push('reload-delay mlag');
    if (!delays.nonMlag) missing.push('reload-delay non-mlag');
    if (missing.length > 0) {
      return failResult(
        'ARISTA-MLAG-003',
        node,
        `MLAG reload delay not configured: ${missing.join(', ')}. EOS uses the platform default (reload-delay mlag: 300 s on fixed switches, longer on modular ones; non-MLAG links use the mlag delay). Set both explicitly for your platform.`,
        'info', context
      );
    }
    return passResult('ARISTA-MLAG-003', node, 'MLAG reload delays are configured.', context);
  },
};

/**
 * ARISTA-VXLAN-002: EVPN BGP sessions should have authentication
 */
export const EosEvpnPeerAuthentication: IRule = {
  id: 'ARISTA-VXLAN-002',
  selector: 'router bgp',
  vendor: 'arista-eos',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure EVPN peer authentication: neighbor <peer-group> password <key>',
    security: {
      cwe: ['CWE-287'],
    },
    tags: generalTags('bgp', 'evpn', 'authentication'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const activated = evpnActivated(node, context);
    if (!hasEvpnAddressFamily(node) && activated.size === 0) {
      return passResult('ARISTA-VXLAN-002', node, 'EVPN not configured.', context);
    }
    const table = resolveBgpNeighbors(node);
    const findings: RuleResult[] = [];
    for (const id of activated) {
      const lines = table.peerGroups.get(id) ?? table.neighbors.get(id);
      if (lines !== undefined && !findBgpNeighborCommand(lines, 'password')) {
        findings.push(
          neighborResult('ARISTA-VXLAN-002', node, id, lines, `EVPN overlay peer ${id} should have authentication configured.`, 'warning')
        );
      }
    }
    if (findings.length > 0) return findings;
    return passResult('ARISTA-VXLAN-002', node, 'EVPN peers have authentication configured.', context);
  },
};

const LOGGING_SEVERITIES = [
  'emergencies',
  'alerts',
  'critical',
  'errors',
  'warnings',
  'notifications',
  'informational',
  'debugging',
];
/** "notifications" or more verbose. */
const VERBOSE_ENOUGH = new Set(['notifications', 'informational', 'debugging']);

/**
 * ARISTA-LOG-002: Logging level should be at least informational
 */
export const EosLoggingLevel: IRule = {
  id: 'ARISTA-LOG-002',
  selector: 'logging',
  vendor: 'arista-eos',
  category: 'Logging',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure logging level: logging buffered informational / logging trap informational',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const words = node.params.map((p) => p.toLowerCase());
    if (words[1] === 'buffered' || words[1] === 'trap') {
      // "logging buffered [size] [severity]": the size is not a severity.
      const severity = words.slice(2).find((w) => LOGGING_SEVERITIES.includes(w));
      if (severity && !VERBOSE_ENOUGH.has(severity)) {
        return failResult(
          'ARISTA-LOG-002',
          node,
          `Logging level "${severity}" may miss important events. Use "informational" or more verbose.`,
          'info', context
        );
      }
    }
    return passResult('ARISTA-LOG-002', node, 'Logging level is acceptable.', context);
  },
};

/** Top-level "logging" lines: a remote host and a source interface. */
const loggingLinesFact = defineFact('arista-eos/logging-lines', (doc) => {
  const lines = doc.roots.filter((n) => /^logging\s/i.test(n.id));
  return {
    lines: new Set(lines),
    first: lines[0],
    host: lines.some((n) => /^logging\s+(vrf\s+\S+\s+)?host\s/i.test(n.id)),
    sourceInterface: lines.some((n) => /^logging\s+(vrf\s+\S+\s+)?source-interface\s/i.test(n.id)),
  };
});

/**
 * ARISTA-LOG-003: Logging source-interface should be configured
 */
export const EosLoggingSourceInterface: IRule = {
  id: 'ARISTA-LOG-003',
  selector: 'logging',
  vendor: 'arista-eos',
  category: 'Logging',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure logging source: logging source-interface <interface> (or logging vrf <vrf> source-interface <interface>)',
  },
  // Reported once per configuration, on its first top-level "logging" line,
  // when a remote logging host is configured without a source interface.
  check: (node: ConfigNode, context: Context): RuleResult => {
    const { lines, first, host, sourceInterface } = docOf(context, node).memo(loggingLinesFact);
    if (!lines.has(node)) return passResult('ARISTA-LOG-003', node, 'Not a global command.', context);
    if (!host) return passResult('ARISTA-LOG-003', node, 'No remote logging host configured.', context);
    if (sourceInterface) return passResult('ARISTA-LOG-003', node, 'Logging source-interface is configured.', context);
    if (first !== node) return passResult('ARISTA-LOG-003', node, 'Already reported for this configuration.', context);
    return failResult(
      'ARISTA-LOG-003',
      node,
      'Remote logging is configured without a source interface; syslog messages may leave from any interface address.',
      'info', context
    );
  },
};

/**
 * ARISTA-HA-001: VRRP should have authentication
 */
export const EosVrrpAuthentication: IRule = {
  id: 'ARISTA-HA-001',
  selector: 'interface Vlan',
  vendor: 'arista-eos',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure VRRP authentication: vrrp <id> peer authentication text <password>',
    security: {
      cwe: ['CWE-287'],
    },
    tags: generalTags('vrrp', 'authentication', 'ha'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!node.children.some((child) => /^vrrp\s+\d+/i.test(child.id))) {
      return passResult('ARISTA-HA-001', node, 'No VRRP configured on interface.', context);
    }
    if (!hasVrrpAuthentication(node)) {
      return failResult('ARISTA-HA-001', node, 'VRRP is configured without authentication. Enable authentication.', 'warning', context);
    }
    return passResult('ARISTA-HA-001', node, 'VRRP authentication is configured.', context);
  },
};

/**
 * ARISTA-HA-002: Virtual-router MAC must be configured where VARP is used
 */
export const EosVirtualRouterMac: IRule = {
  id: 'ARISTA-HA-002',
  selector: 'interface',
  vendor: 'arista-eos',
  category: 'High-Availability',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure virtual-router MAC: ip virtual-router mac-address <mac>',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const usesVarp =
      hasVirtualRouterAddress(node) || node.children.some((child) => /^ip\s+address\s+virtual\s/i.test(child.id));
    if (!usesVarp) {
      return passResult('ARISTA-HA-002', node, 'No virtual-router address on interface.', context);
    }
    if (!hasVirtualRouterMac(context.getAst?.() ?? [])) {
      return failResult(
        'ARISTA-HA-002',
        node,
        'Interface uses a virtual-router address but "ip virtual-router mac-address" is not configured.',
        'info', context
      );
    }
    return passResult('ARISTA-HA-002', node, 'Virtual-router MAC is configured.', context);
  },
};

// ============================================================================
// Secret storage
// ============================================================================

/** EOS secret types: 0 (clear text), 7 (reversible), 8a (AES with the common key). */
const EOS_TYPES: ReadonlySet<string> = new Set(['0', '7', '8a']);

/** Storage and index of the secret value that starts at `params[at]`, if any. */
const eosTypedValue = (params: readonly string[], at: number): { type: string; index: number } | null => {
  const first = params[at];
  if (first === undefined) return null;
  const second = params[at + 1];
  if (EOS_TYPES.has(first.toLowerCase()) && second !== undefined) return { type: first.toLowerCase(), index: at + 1 };
  return { type: 'none', index: at };
};

/** The secret an EOS line stores, if any. "username" and "enable" lines belong to ARISTA-MGMT-001/002. */
const eosSecret = (node: ConfigNode, ancestors: readonly ConfigNode[]): { label: string; type: string; index: number } | null => {
  const p = node.params.map((w) => w.toLowerCase());
  const [p0, p1, p2] = p;
  const at = (label: string, i: number) => {
    const v = i < 0 ? null : eosTypedValue(node.params, i);
    return v ? { label, ...v } : null;
  };
  if (p0 === 'tacacs-server' || p0 === 'radius-server') {
    const label = p0 === 'tacacs-server' ? 'TACACS+ key' : 'RADIUS key';
    if (p1 === 'key') return at(label, 2);
    if (p1 === 'host') {
      const k = p.indexOf('key', 3);
      return k < 0 ? null : at(label, k + 1);
    }
    return null;
  }
  if (p0 === 'ntp' && p1 === 'authentication-key' && p.length >= 5) return at('NTP authentication key', 4);
  if (p0 === 'neighbor' && p2 === 'password' && ancestors.some((a) => startsWithIgnoreCase(a.id, 'router bgp'))) {
    // TCP-AO: "password shared-secret profile <name> algorithm <alg>" names a profile; its secrets are judged there
    if (p[3] === 'shared-secret' && p[4] === 'profile') return null;
    return at('BGP neighbor password', 3);
  }
  // management security -> session shared-secret profile <name> -> secret <id> [0|7|8a] <value> <lifetimes>
  if (p0 === 'secret' && p.length >= 3 && ancestors.some((a) => /^session\s+shared-secret\s+profile\s/i.test(a.id))) {
    return at('Shared-secret profile secret', 2);
  }
  if (p0 === 'ip' && p1 === 'ospf') {
    if (p2 === 'authentication-key') return at('OSPF authentication key', 3);
    if (p2 === 'message-digest-key' && p[4] === 'md5') return at('OSPF message-digest key', 5);
    return null;
  }
  if (p0 === 'isis' && p1 === 'authentication' && p2 === 'key') return at('IS-IS authentication key', 3);
  if (p0 === 'authentication' && p1 === 'key' && ancestors.some((a) => startsWithIgnoreCase(a.id, 'router isis'))) {
    return at('IS-IS authentication key', 2);
  }
  return null;
};

/**
 * ARISTA-SEC-001: secrets must not be stored in clear text (Arista EOS).
 *
 * A BGP neighbor using TCP-AO ("password shared-secret profile <name> ...")
 * names a profile; the profile's own "secret" lines under "management
 * security" are judged instead.
 *
 * EOS saves a key entered without a type as type 7, so "key 0 ..." or a bare
 * value in a file is clear text: error. Type 7 is a reversible encoding and
 * is reported at info level: type 8a (AES with the common key) exists, but
 * which features accept it is not confirmed for every release.
 */
export const EosSecretStorage: IRule = {
  id: 'ARISTA-SEC-001',
  vendor: 'arista-eos',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'AAA, NTP, BGP, OSPF and IS-IS secrets must not be stored in clear text (type 0)',
    remediation:
      'Re-enter the secret without the "0" type, or with its encrypted value, so EOS stores it encrypted. Type 7 is a reversible encoding: where the feature supports it, use type 8a with the common encryption key ("management security" / "password encryption-key common"), and check CVE-2025-3456 if a custom key is configured.',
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
  check: judgeWholeConfig('ARISTA-SEC-001', 'No secret is stored in clear text.', (ast) => {
    const findings: SecretFinding[] = [];
    walkStatements(ast, (node, ancestors) => {
      const secret = eosSecret(node, ancestors);
      const value = secret ? node.params[secret.index] : undefined;
      if (!secret || value === undefined || secret.type === '8a') return;
      if (secret.type !== '7' && isPlaceholderSecret(value)) return;
      // Fail closed: the mask runs from the value to the end of the line
      const masked = maskSecretParams(node.params, secret.index);
      if (secret.type === '7') {
        findings.push({
          node,
          level: 'info',
          message: `${secret.label} is stored as type 7, a reversible encoding: "${masked}". Use type 8a where the feature supports it.`,
          masked,
        });
        return;
      }
      findings.push({
        node,
        level: 'error',
        message: `${secret.label} is stored in clear text: "${masked}". Re-enter it so EOS stores it encrypted.`,
        masked,
      });
    });
    return findings;
  }),
};

// ============================================================================
// More ported rules
// ============================================================================

/**
 * ARISTA-MGMT-014: eAPI should not serve plain HTTP alongside HTTPS
 *
 * Reports only the case where `protocol http` (or `protocol http port <n>`)
 * is enabled while HTTPS is too (same `eapiPlainHttpLine` and
 * `hasHttpsTransport` tests as ARI-API-001, so the two rules are exact
 * complements). `protocol http localhost [port <n>]` is loopback-only and passes.
 * HTTP without HTTPS is ARI-API-001's finding. No `protocol` line at all
 * means the default transport, HTTPS, so it passes. `no protocol http`
 * switches HTTP off.
 */
export const EosEapiHttpWithHttps: IRule = {
  id: 'ARISTA-MGMT-014',
  selector: 'management api http-commands',
  vendor: 'arista-eos',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure eAPI with HTTPS only: protocol https / no protocol http',
    security: {
      cwe: ['CWE-319'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: generalTags('api', 'unencrypted-transport'),
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const httpNode = eapiPlainHttpLine(node);
    if (httpNode && hasHttpsTransport(node)) {
      return failResult(
        'ARISTA-MGMT-014',
        httpNode,
        'eAPI HTTP (insecure) is enabled alongside HTTPS. Disable with "no protocol http" and use HTTPS only.',
        'error', context
      );
    }
    return passResult('ARISTA-MGMT-014', node, 'eAPI does not serve HTTP alongside HTTPS.', context);
  },
};

// ============================================================================
// Export all Arista EOS rules
// ============================================================================

export const allAristaRules: IRule[] = [
  HostnameRequired,
  NtpRequired,
  LoggingRequired,
  BannerRequired,
  MlagConfigComplete,
  VxlanSourceInterface,
  VxlanVniMappings,
  ManagementApiHttps,
  ManagementApiEnabled,
  L3InterfaceIpAddress,
  BgpRouterId,
  EvpnConfigured,
  SpanningTreeMode,
  ManagementSshEnabled,
  VrfDescription,
  // Ported rules
  EosUsernamePasswordEncryption,
  EosEnableSecretEncryption,
  EosHttpServerDisabled,
  EosSshStrongCiphers,
  EosTelnetDisabled,
  EosAaaCentralAuthentication,
  EosAaaAccounting,
  EosSnmpV3Required,
  EosNtpAuthentication,
  EosManagementVrf,
  EosBannerNoInfoDisclosure,
  EosConsoleIdleTimeout,
  EosControlPlaneAcl,
  EosNoIcmpRedirects,
  EosOspfAuthentication,
  EosIsisAuthentication,
  EosBgpBfd,
  EosStormControl,
  EosPortSecurity,
  EosBgpNeighborAuthentication,
  EosBgpTtlSecurity,
  EosBgpMaxRoutes,
  EosBgpLogNeighborChanges,
  EosBgpGracefulRestart,
  EosRpkiOriginValidation,
  EosExternalUrpf,
  EosMlagDualPrimaryDetection,
  EosMlagReloadDelays,
  EosEvpnPeerAuthentication,
  EosLoggingLevel,
  EosLoggingSourceInterface,
  EosVrrpAuthentication,
  EosVirtualRouterMac,
  EosSecretStorage,
  // More ported rules
  EosEapiHttpWithHttps,
];
