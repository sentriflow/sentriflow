// packages/rules-default/src/arista/eos-rules.ts
// Arista EOS specific rules

import type { IRule, ConfigNode, RuleResult, Context } from '@sentriflow/core';
import {
  equalsIgnoreCase,
  startsWithIgnoreCase,
  includesIgnoreCase,
  parseInteger,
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
} from '@sentriflow/core/helpers/arista';

/**
 * For a rule about one global setting whose selector also matches unrelated
 * lines (e.g. "ntp local-interface" for an NTP-server rule): only top-level
 * lines are considered, and a missing setting is reported once per
 * configuration, on the first such line.
 */
const checkGlobalSetting = (
  node: ConfigNode,
  context: Context,
  opts: { ruleId: string; prefix: RegExp; present: RegExp; ok: string; missing: string; level: RuleResult['level'] }
): RuleResult => {
  const pass = (message: string): RuleResult => ({
    passed: true,
    message,
    ruleId: opts.ruleId,
    nodeId: node.id,
    level: 'info',
    loc: node.loc,
  });
  const ast = context.getAst?.() ?? [node];
  const lines = ast.filter((n) => opts.prefix.test(n.id));
  if (!lines.includes(node)) return pass('Not a global command.');
  if (lines.some((n) => opts.present.test(n.id))) return pass(opts.ok);
  if (lines[0] !== node) return pass('Already reported for this configuration.');
  return {
    passed: false,
    message: opts.missing,
    ruleId: opts.ruleId,
    nodeId: node.id,
    level: opts.level,
    loc: node.loc,
  };
};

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
 */
export const NtpRequired: IRule = {
  id: 'ARI-SYS-002',
  selector: 'ntp',
  vendor: 'arista-eos',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure NTP server: ntp server <ip-address>',
  },
  check: (node: ConfigNode, context: Context): RuleResult =>
    checkGlobalSetting(node, context, {
      ruleId: 'ARI-SYS-002',
      prefix: /^ntp\s/i,
      present: /^ntp\s+server\s/i,
      ok: 'NTP server is configured.',
      missing: 'NTP server is not configured. Time synchronization is critical for logging and certificates.',
      level: 'warning',
    }),
};

/**
 * ARI-SYS-003: Logging server should be configured
 */
export const LoggingRequired: IRule = {
  id: 'ARI-SYS-003',
  selector: 'logging',
  vendor: 'arista-eos',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure logging host: logging host <ip-address>',
  },
  check: (node: ConfigNode, context: Context): RuleResult =>
    checkGlobalSetting(node, context, {
      ruleId: 'ARI-SYS-003',
      prefix: /^logging\s/i,
      // "logging host <ip>" or "logging vrf <name> host <ip>"
      present: /^logging\s+(vrf\s+\S+\s+)?host\s/i,
      ok: 'Logging host is configured.',
      missing: 'Remote logging host is not configured. Centralized logging is recommended.',
      level: 'warning',
    }),
};

/**
 * ARI-SYS-004: Login banner should be configured
 */
export const BannerRequired: IRule = {
  id: 'ARI-SYS-004',
  selector: 'banner',
  vendor: 'arista-eos',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure login banner: banner login / banner motd',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (/^banner\s+(login|motd)/i.test(node.id)) {
      return {
        passed: true,
        message: 'Banner is configured.',
        ruleId: 'ARI-SYS-004',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: false,
      message: 'Login/MOTD banner is not configured. Consider adding a legal warning banner.',
      ruleId: 'ARI-SYS-004',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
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
    const hasHttp = node.children.some((child) =>
      /protocol\s+http(?!s)/i.test(child.id)
    );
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

    // Also search the whole tree: the parser can lift BGP sub-blocks to top level
    // after a "vlan" line inside "vlan-aware-bundle".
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
    // interface-level lines such as "spanning-tree portfast" do not (gecko#79).
    const ast = context.getAst?.() ?? [node];
    const globalStp = ast.filter((n) => startsWithIgnoreCase(n.id, 'spanning-tree '));
    if (!globalStp.includes(node)) {
      return pass('Interface-level spanning-tree command.');
    }

    const mode = getSpanningTreeMode(ast);
    if (mode) {
      return pass(`Spanning-tree mode is set to: ${mode}`);
    }

    // Report the missing mode once per configuration, on the first global line.
    if (globalStp[0] !== node) {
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
 * ARI-SEC-001: AAA should be configured
 */
export const AaaConfigured: IRule = {
  id: 'ARI-SEC-001',
  selector: 'aaa',
  vendor: 'arista-eos',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure AAA authentication: aaa authentication login default ...',
    security: {
      cwe: ['CWE-287'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (startsWithIgnoreCase(node.id, 'aaa ')) {
      return {
        passed: true,
        message: 'AAA is configured.',
        ruleId: 'ARI-SEC-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return {
      passed: false,
      message: 'AAA configuration not found.',
      ruleId: 'ARI-SEC-001',
      nodeId: node.id,
      level: 'warning',
      loc: node.loc,
    };
  },
};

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
  AaaConfigured,
  ManagementSshEnabled,
  VrfDescription,
];
