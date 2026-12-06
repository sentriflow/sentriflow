// packages/core/src/parser/vendors/index.ts

import type { VendorSchema } from '../VendorSchema';
import { CiscoIOSSchema } from './cisco-ios';
import { CiscoNXOSSchema } from './cisco-nxos';
import { JuniperJunOSSchema } from './juniper-junos';
import { ArubaAOSCXSchema } from './aruba-aoscx';
import { ArubaAOSSwitchSchema } from './aruba-aosswitch';
import { ArubaWLCSchema } from './aruba-wlc';
import { PaloAltoPANOSSchema } from './paloalto-panos';
import { AristaEOSSchema } from './arista-eos';
import { VyOSSchema } from './vyos-vyos';
import { FortinetFortiGateSchema } from './fortinet-fortigate';
import { ExtremeEXOSSchema } from './extreme-exos';
import { ExtremeVOSSSchema } from './extreme-voss';
import { HuaweiVRPSchema } from './huawei-vrp';
import { MikroTikRouterOSSchema } from './mikrotik-routeros';
import { NokiaSROSSchema } from './nokia-sros';
import { CumulusLinuxSchema, NVUE_STARTUP_YAML } from './cumulus-linux';
import { looksLikeXml } from '../xmlFormat';

// ============================================================================
// SEC-002: ReDoS-safe helper functions
// These replace potentially dangerous multiline regex patterns with
// line-by-line processing to prevent catastrophic backtracking.
// ============================================================================

/**
 * SEC-002: Safe detection for FortiOS edit/next pattern.
 * Replaces: /^config\s+\S+[\s\S]*?^\s+edit\s+/m with /^\s+next$/m
 * which could cause ReDoS with crafted input.
 */
function hasFortiOSEditPattern(lines: string[]): boolean {
  let inConfig = false;
  let hasEdit = false;
  for (const line of lines) {
    if (/^config\s+\S+/.test(line)) {
      inConfig = true;
    }
    if (inConfig && /^\s+edit\s+/.test(line)) {
      hasEdit = true;
    }
    if (/^\s+next$/.test(line) && hasEdit) {
      return true;
    }
    if (/^end$/.test(line)) {
      inConfig = false;
      hasEdit = false;
    }
  }
  return false;
}

/**
 * SEC-002: Safe detection for FortiOS config/set/end pattern.
 * Replaces: /^config\s+\S+[\s\S]*?^\s+set\s+\S+/m with /^end$/m
 */
function hasFortiOSSetPattern(lines: string[]): boolean {
  let inConfig = false;
  for (const line of lines) {
    if (/^config\s+\S+/.test(line)) {
      inConfig = true;
    }
    if (inConfig && /^\s+set\s+\S+/.test(line)) {
      return true;
    }
    if (/^end$/.test(line)) {
      inConfig = false;
    }
  }
  return false;
}

/**
 * SEC-002: Safe detection for Palo Alto network block with specific content.
 * Replaces: /^\s*network\s*\{[\s\S]*?(ethernet\d+\/\d+|zone|virtual-router)/m
 */
function hasPaloAltoNetworkBlock(lines: string[]): boolean {
  let inNetworkBlock = false;
  let braceDepth = 0;
  for (const line of lines) {
    if (/^\s*network\s*\{/.test(line)) {
      inNetworkBlock = true;
      braceDepth = 1;
      continue;
    }
    if (inNetworkBlock) {
      braceDepth += (line.match(/\{/g) || []).length;
      braceDepth -= (line.match(/\}/g) || []).length;
      if (/(ethernet\d+\/\d+|zone|virtual-router)/.test(line)) {
        return true;
      }
      if (braceDepth <= 0) {
        inNetworkBlock = false;
      }
    }
  }
  return false;
}

/**
 * SEC-002: Safe detection for Palo Alto security/nat rules block.
 * Replaces: /^\s*(security|nat)\s*\{[\s\S]*?rules\s*\{/m
 */
function hasPaloAltoRulesBlock(lines: string[]): boolean {
  let inSecurityOrNat = false;
  let braceDepth = 0;
  for (const line of lines) {
    if (/^\s*(security|nat)\s*\{/.test(line)) {
      inSecurityOrNat = true;
      braceDepth = 1;
      continue;
    }
    if (inSecurityOrNat) {
      braceDepth += (line.match(/\{/g) || []).length;
      braceDepth -= (line.match(/\}/g) || []).length;
      if (/rules\s*\{/.test(line)) {
        return true;
      }
      if (braceDepth <= 0) {
        inSecurityOrNat = false;
      }
    }
  }
  return false;
}

/**
 * SEC-002: Safe detection for Palo Alto threat profiles block.
 * Replaces: /^\s*profiles\s*\{[\s\S]*?(virus|spyware|vulnerability|url-filtering|wildfire-analysis)/m
 */
function hasPaloAltoProfilesBlock(lines: string[]): boolean {
  let inProfiles = false;
  let braceDepth = 0;
  for (const line of lines) {
    if (/^\s*profiles\s*\{/.test(line)) {
      inProfiles = true;
      braceDepth = 1;
      continue;
    }
    if (inProfiles) {
      braceDepth += (line.match(/\{/g) || []).length;
      braceDepth -= (line.match(/\}/g) || []).length;
      if (/(virus|spyware|vulnerability|url-filtering|wildfire-analysis)/.test(line)) {
        return true;
      }
      if (braceDepth <= 0) {
        inProfiles = false;
      }
    }
  }
  return false;
}

/**
 * SEC-002: Safe detection for VyOS service block with specific services.
 * Replaces: /^\s*service\s*\{[\s\S]*?(ssh|dhcp-server|dns|https|lldp)/m
 */
function hasVyOSServiceBlock(lines: string[]): boolean {
  let inService = false;
  let braceDepth = 0;
  for (const line of lines) {
    if (/^\s*service\s*\{/.test(line)) {
      inService = true;
      braceDepth = 1;
      continue;
    }
    if (inService) {
      braceDepth += (line.match(/\{/g) || []).length;
      braceDepth -= (line.match(/\}/g) || []).length;
      if (/(ssh|dhcp-server|dns|https|lldp)/.test(line)) {
        return true;
      }
      if (braceDepth <= 0) {
        inService = false;
      }
    }
  }
  return false;
}

/**
 * SEC-002: Safe detection for VyOS NAT with source/destination rules.
 * Replaces: /^\s*nat\s*\{[\s\S]*?(source|destination)\s*\{[\s\S]*?rule\s+\d+/m
 */
function hasVyOSNatRuleBlock(lines: string[]): boolean {
  let inNat = false;
  let inSourceOrDest = false;
  let braceDepth = 0;
  for (const line of lines) {
    if (/^\s*nat\s*\{/.test(line)) {
      inNat = true;
      braceDepth = 1;
      continue;
    }
    if (inNat) {
      braceDepth += (line.match(/\{/g) || []).length;
      braceDepth -= (line.match(/\}/g) || []).length;
      if (/(source|destination)\s*\{/.test(line)) {
        inSourceOrDest = true;
      }
      if (inSourceOrDest && /rule\s+\d+/.test(line)) {
        return true;
      }
      if (braceDepth <= 0) {
        inNat = false;
        inSourceOrDest = false;
      }
    }
  }
  return false;
}

/**
 * SEC-002: Safe detection for VyOS ethernet interface block.
 * Replaces: /^\s*interfaces\s*\{[\s\S]*?ethernet\s+eth\d+\s*\{/m
 */
function hasVyOSEthernetBlock(lines: string[]): boolean {
  let inInterfaces = false;
  let braceDepth = 0;
  for (const line of lines) {
    if (/^\s*interfaces\s*\{/.test(line)) {
      inInterfaces = true;
      braceDepth = 1;
      continue;
    }
    if (inInterfaces) {
      braceDepth += (line.match(/\{/g) || []).length;
      braceDepth -= (line.match(/\}/g) || []).length;
      if (/ethernet\s+eth\d+\s*\{/.test(line)) {
        return true;
      }
      if (braceDepth <= 0) {
        inInterfaces = false;
      }
    }
  }
  return false;
}

/** VyOS-only statements inside `firewall {` (see hasVyOSFirewallRuleBlock) */
const VYOS_FIREWALL_STATEMENT =
  /^\s*(rule\s+\d+|(address|network|port|interface|mac|domain|ipv6-address|ipv6-network)-group\s+\S+)\s*\{/;

/**
 * SEC-002: Safe detection for VyOS firewall rulesets and groups.
 * Replaces: /^\s*firewall\s*\{[\s\S]*?name\s+\S+\s*\{[\s\S]*?rule\s+\d+/m
 * Also matches, anywhere inside `firewall {`, a numbered `rule N {` (VyOS 1.4
 * `ipv4 { forward { filter { rule 1 {`) and VyOS firewall groups
 * (`address-group X {`). A JunOS firewall has filters, terms and policers.
 */
function hasVyOSFirewallRuleBlock(lines: string[]): boolean {
  let inFirewall = false;
  let inName = false;
  let braceDepth = 0;
  for (const line of lines) {
    if (/^\s*firewall\s*\{/.test(line)) {
      inFirewall = true;
      braceDepth = 1;
      continue;
    }
    if (inFirewall) {
      braceDepth += (line.match(/\{/g) || []).length;
      braceDepth -= (line.match(/\}/g) || []).length;
      if (/name\s+\S+\s*\{/.test(line)) {
        inName = true;
      }
      if (inName && /rule\s+\d+/.test(line)) {
        return true;
      }
      if (VYOS_FIREWALL_STATEMENT.test(line)) {
        return true;
      }
      if (braceDepth <= 0) {
        inFirewall = false;
        inName = false;
      }
    }
  }
  return false;
}

/**
 * SEC-002: Safe detection for VyOS high-availability/VRRP block.
 * Replaces: /^\s*high-availability\s*\{[\s\S]*?vrrp\s*\{/m
 */
function hasVyOSHighAvailabilityBlock(lines: string[]): boolean {
  let inHA = false;
  let braceDepth = 0;
  for (const line of lines) {
    if (/^\s*high-availability\s*\{/.test(line)) {
      inHA = true;
      braceDepth = 1;
      continue;
    }
    if (inHA) {
      braceDepth += (line.match(/\{/g) || []).length;
      braceDepth -= (line.match(/\}/g) || []).length;
      if (/vrrp\s*\{/.test(line)) {
        return true;
      }
      if (braceDepth <= 0) {
        inHA = false;
      }
    }
  }
  return false;
}

/**
 * SEC-002: Safe detection for VyOS VPN IPsec site-to-site.
 * Replaces: /^\s*vpn\s*\{[\s\S]*?ipsec\s*\{[\s\S]*?site-to-site/m
 */
function hasVyOSVpnIpsecBlock(lines: string[]): boolean {
  let inVpn = false;
  let inIpsec = false;
  let braceDepth = 0;
  for (const line of lines) {
    if (/^\s*vpn\s*\{/.test(line)) {
      inVpn = true;
      braceDepth = 1;
      continue;
    }
    if (inVpn) {
      braceDepth += (line.match(/\{/g) || []).length;
      braceDepth -= (line.match(/\}/g) || []).length;
      if (/ipsec\s*\{/.test(line)) {
        inIpsec = true;
      }
      if (inIpsec && /site-to-site/.test(line)) {
        return true;
      }
      if (braceDepth <= 0) {
        inVpn = false;
        inIpsec = false;
      }
    }
  }
  return false;
}

/**
 * SEC-002: Safe detection for VyOS protocols static routes.
 * Replaces: /^\s*protocols\s*\{[\s\S]*?static\s*\{[\s\S]*?route\s+[\d.\/]+\s*\{/m
 */
function hasVyOSStaticRouteBlock(lines: string[]): boolean {
  let inProtocols = false;
  let inStatic = false;
  let braceDepth = 0;
  for (const line of lines) {
    if (/^\s*protocols\s*\{/.test(line)) {
      inProtocols = true;
      braceDepth = 1;
      continue;
    }
    if (inProtocols) {
      braceDepth += (line.match(/\{/g) || []).length;
      braceDepth -= (line.match(/\}/g) || []).length;
      if (/static\s*\{/.test(line)) {
        inStatic = true;
      }
      if (inStatic && /route\s+[\d.\/]+\s*\{/.test(line)) {
        return true;
      }
      if (braceDepth <= 0) {
        inProtocols = false;
        inStatic = false;
      }
    }
  }
  return false;
}

/**
 * SEC-002: Safe detection for Nokia SR OS router block with interface.
 * Replaces: /^\s+router\s*[\s\S]*?interface\s+"[^"]+"/m
 */
function hasNokiaRouterInterfaceBlock(lines: string[]): boolean {
  let inRouter = false;
  for (const line of lines) {
    if (/^\s+router\s*(".*")?$/.test(line)) {
      inRouter = true;
      continue;
    }
    if (inRouter) {
      if (/interface\s+"[^"]+"/.test(line)) {
        return true;
      }
      // Exit router block on unindented line (excluding blank lines)
      if (line.trim() && !/^\s/.test(line)) {
        inRouter = false;
      }
    }
  }
  return false;
}

/**
 * SEC-002: Safe detection for Nokia SR OS system name.
 * Replaces: /^\s+system[\s\S]*?name\s+"[^"]+"/m
 */
function hasNokiaSystemNameBlock(lines: string[]): boolean {
  let inSystem = false;
  for (const line of lines) {
    if (/^\s+system\s*$/.test(line)) {
      inSystem = true;
      continue;
    }
    if (inSystem) {
      if (/name\s+"[^"]+"/.test(line)) {
        return true;
      }
      if (line.trim() && !/^\s/.test(line)) {
        inSystem = false;
      }
    }
  }
  return false;
}

/**
 * SEC-002: Safe detection for Nokia SR OS BGP group.
 * Replaces: /^\s+bgp[\s\S]*?group\s+"[^"]+"/m
 */
function hasNokiaBgpGroupBlock(lines: string[]): boolean {
  let inBgp = false;
  for (const line of lines) {
    if (/^\s+bgp\s*$/.test(line)) {
      inBgp = true;
      continue;
    }
    if (inBgp) {
      if (/group\s+"[^"]+"/.test(line)) {
        return true;
      }
      if (line.trim() && !/^\s/.test(line)) {
        inBgp = false;
      }
    }
  }
  return false;
}

/**
 * SEC-002: Safe detection for Nokia SR OS port with admin-state.
 * Replaces: /^port\s+\d+\/\d+\/\d+[\s\S]*?admin-state/m
 */
function hasNokiaPortAdminState(lines: string[]): boolean {
  let inPort = false;
  for (const line of lines) {
    if (/^port\s+\d+\/\d+\/\d+/.test(line)) {
      inPort = true;
      continue;
    }
    if (inPort) {
      if (/admin-state/.test(line)) {
        return true;
      }
      // Exit port block on non-indented line
      if (line.trim() && !/^\s/.test(line)) {
        inPort = false;
      }
    }
  }
  return false;
}

/**
 * SEC-002: Safe detection for Nokia SR OS card/MDA.
 * Replaces: /^card\s+\d+[\s\S]*?mda\s+\d+/m
 */
function hasNokiaCardMdaBlock(lines: string[]): boolean {
  let inCard = false;
  for (const line of lines) {
    if (/^card\s+\d+/.test(line)) {
      inCard = true;
      continue;
    }
    if (inCard) {
      if (/mda\s+\d+/.test(line)) {
        return true;
      }
      if (line.trim() && !/^\s/.test(line)) {
        inCard = false;
      }
    }
  }
  return false;
}

/**
 * SEC-002: Safe detection for VOSS router isis with SPBM.
 * Replaces: /^router\s+isis[\s\S]*?spbm\s+\d+/m
 */
function hasVossRouterIsisSpbm(lines: string[]): boolean {
  let inIsis = false;
  for (const line of lines) {
    if (/^router\s+isis/.test(line)) {
      inIsis = true;
      continue;
    }
    if (inIsis) {
      if (/spbm\s+\d+/.test(line)) {
        return true;
      }
      // Exit on another top-level command
      if (line.trim() && !/^\s/.test(line) && !/^!/.test(line)) {
        inIsis = false;
      }
    }
  }
  return false;
}

/**
 * SEC-002: Safe detection for Huawei AAA block.
 * Replaces: /^aaa\s*$/m with /^\s+(authentication-scheme|authorization-scheme|local-user)/m
 */
function hasHuaweiAaaBlock(lines: string[]): boolean {
  let inAaa = false;
  for (const line of lines) {
    if (/^aaa\s*$/.test(line)) {
      inAaa = true;
      continue;
    }
    if (inAaa) {
      if (/^\s+(authentication-scheme|authorization-scheme|local-user)/.test(line)) {
        return true;
      }
      if (line.trim() && !/^\s/.test(line) && !/^#/.test(line)) {
        inAaa = false;
      }
    }
  }
  return false;
}

/** All registered vendor schemas */
export const vendorSchemas: VendorSchema[] = [
  CiscoIOSSchema,
  CiscoNXOSSchema,
  JuniperJunOSSchema,
  ArubaAOSCXSchema,
  ArubaAOSSwitchSchema,
  ArubaWLCSchema,
  PaloAltoPANOSSchema,
  AristaEOSSchema,
  VyOSSchema,
  FortinetFortiGateSchema,
  ExtremeEXOSSchema,
  ExtremeVOSSSchema,
  HuaweiVRPSchema,
  MikroTikRouterOSSchema,
  NokiaSROSSchema,
  CumulusLinuxSchema,
];

/** Default vendor when none specified or detection fails */
export const defaultVendor = CiscoIOSSchema;

/**
 * Get vendor schema by ID.
 * @param vendorId The vendor identifier (e.g., 'cisco-ios', 'juniper-junos')
 * @returns The matching VendorSchema
 * @throws Error if vendor not found
 */
export function getVendor(vendorId: string): VendorSchema {
  const vendor = vendorSchemas.find((v) => v.id === vendorId);
  if (!vendor) {
    const available = vendorSchemas.map((v) => v.id).join(', ');
    throw new Error(`Unknown vendor: ${vendorId}. Available: ${available}`);
  }
  return vendor;
}

/**
 * Check if a vendor ID is valid.
 * @param vendorId The vendor identifier to check
 * @returns true if the vendor exists
 */
export function isValidVendor(vendorId: string): boolean {
  return vendorSchemas.some((v) => v.id === vendorId);
}

/**
 * Get all available vendor IDs.
 * @returns Array of vendor identifiers
 */
export function getAvailableVendors(): string[] {
  return vendorSchemas.map((v) => v.id);
}

/**
 * Vendor info for display purposes.
 */
export interface VendorInfo {
  id: string;
  name: string;
}

/**
 * Get all available vendors with their display names.
 * @returns Array of vendor info objects
 */
export function getAvailableVendorInfo(): VendorInfo[] {
  return vendorSchemas.map((v) => ({ id: v.id, name: v.name }));
}

/** Statements in Nokia SR OS MD-CLI brace text that JunOS never has */
const NOKIA_MD_CLI_MARKERS: readonly RegExp[] = [
  /^configure\s*\{\s*$/,
  /^#\s*Configuration format version\b/,
  /^\s*admin-state\s+(enable|disable)\s*$/,
  /^\s*router\s+"[^"]+"\s*\{/,
  /^\s*(service\s+)?(vprn|vpls|epipe|ies)\s+"[^"]+"\s*\{/,
  /^\s*port\s+\d+\/\d+\/(c\d+\/)?\d+\s*\{/,
  /^\s*(card|mda)\s+\d+\s*\{/,
  /^\s*sap\s+(\d+\/\d+\/\S+|lag-\d+):\d+/,
];

/**
 * MD-CLI block opener with a quoted key (`interface "system" {`,
 * `group "ebgp" {`), common in `info` output taken below the root. JunOS and
 * VyOS leave keys unquoted.
 */
const NOKIA_MD_CLI_QUOTED_OPENER = /^\s*[a-z][a-z0-9-]*\s+"[^"]+"\s*\{\s*$/;

/** `system {` opener; under it, MD-CLI has `name "pe1"` (JunOS `host-name r1;`) */
const SYSTEM_OPENER = /^(\s*)system\s*\{\s*$/;
const NOKIA_MD_CLI_SYSTEM_NAME = /^\s*name\s+"[^"]*"\s*$/;

/** JunOS statements: `;`-terminated lines, commit header, units and families */
const JUNOS_MARKERS: readonly RegExp[] = [
  /;\s*$/,
  /^##\s*Last (commit|changed)\b/,
  /^\s*unit\s+\d+\s*\{/,
  /^\s*family\s+(inet6?|iso|mpls|ethernet-switching)\b/,
];

/**
 * True when the lines have more Nokia SR OS MD-CLI markers than JunOS ones.
 * Both use brace blocks with the same top-level names (`system`,
 * `policy-options`); JunOS ends statements with `;`, MD-CLI does not.
 */
function looksLikeNokiaMdCli(lines: string[]): boolean {
  let nokia = 0;
  let junos = 0;
  // Indentation of the enclosing `system {` line, or -1 outside one
  let systemIndent = -1;
  for (const line of lines) {
    const indent = line.length - line.trimStart().length;
    if (systemIndent >= 0 && line.trim() && indent <= systemIndent) systemIndent = -1;
    const system = SYSTEM_OPENER.exec(line);
    if (system) systemIndent = system[1]?.length ?? 0;

    if (
      NOKIA_MD_CLI_MARKERS.some((re) => re.test(line)) ||
      NOKIA_MD_CLI_QUOTED_OPENER.test(line) ||
      (systemIndent >= 0 && NOKIA_MD_CLI_SYSTEM_NAME.test(line))
    ) {
      nokia++;
    } else if (JUNOS_MARKERS.some((re) => re.test(line))) {
      junos++;
    }
  }
  return nokia > junos;
}

/** Unindented top-level VyOS block opener (`interfaces {`, `system {`, ...) */
const VYOS_BRACE_OPENER =
  /^(interfaces|system|service|protocols|firewall|nat|policy|vpn|high-availability|vrf|qos|container|load-balancing|pki)\s*\{\s*$/;

/** Comment line in brace text: starts with a slash-star, a star, `#` or `//` */
const BRACE_COMMENT = /^(\/\*|\*|#|\/\/)/;

/**
 * Statement ending in `;`, alone or before a trailing comment: `#` (JunOS
 * writes `...; ## SECRET-DATA`), slash-star or `//`
 */
const SEMICOLON_STATEMENT = /;\s*(#.*|\/\*.*|\/\/.*)?$/;

/**
 * True for VyOS brace text: an unindented VyOS top-level opener, at least one
 * leaf statement (a line ending in neither `{` nor `}`), and no statement
 * ending in `;` (before any trailing comment). JunOS ends every leaf
 * statement with `;`; VyOS never does. The last line never counts as the
 * leaf: it is empty after a final newline, or it may be a statement the
 * detection sample cut before its `;`.
 * Nokia SR OS MD-CLI brace text has no `;` either, so this runs after
 * looksLikeNokiaMdCli. Line-by-line scan (SEC-002: no `[\s\S]*?`).
 */
function looksLikeVyosBrace(lines: readonly string[]): boolean {
  let opener = false;
  let leaf = false;
  const last = lines.length - 1;
  for (let i = 0; i <= last; i++) {
    const line = lines[i] ?? '';
    const text = line.trim();
    if (!text || BRACE_COMMENT.test(text)) continue;
    if (SEMICOLON_STATEMENT.test(text)) return false;
    if (VYOS_BRACE_OPENER.test(line)) opener = true;
    else if (i < last && !text.endsWith('{') && !text.endsWith('}')) leaf = true;
  }
  return opener && leaf;
}

/**
 * PAN-OS XML (running-config.xml, `show config running` in XML, XML API
 * output): the `<config ... urldb=...>` root, the firewall's own device entry,
 * or elements no other platform's XML uses.
 */
const PANOS_XML_MARKERS: readonly RegExp[] = [
  /<config\s[^>]*\b(urldb|detail-version)=/,
  /<entry\s+name=["']localhost\.localdomain["']/,
  /<(deviceconfig|mgt-config|rulebase|pre-rulebase|post-rulebase|device-group|template-stack)[\s/>]/,
];

/** Version footer of a saved VyOS, Vyatta or EdgeOS config */
const VYOS_VERSION_FOOTER = /^(\/\/|\/\*)\s*(===\s*)?(vyos|vyatta)-config-version:/m;

/** How much of the end of the text is searched for {@link VYOS_VERSION_FOOTER} */
const VYOS_FOOTER_SAMPLE = 4000;

/** Characters of configuration the detection patterns read (SEC-002: bounds regex work). */
const DETECTION_SAMPLE = 2000;

/**
 * VyOS, Vyatta and EdgeOS set-form statements that JunOS does not have.
 * JunOS also writes `set system`, `set interfaces`, `set protocols` and
 * `set firewall` (`family`, `filter`, `policer`), so no marker is a bare
 * top-level word. An alphabetical EdgeOS `show configuration commands` export
 * starts with the firewall globals and groups. PAN-OS service
 * objects (`set service <name> protocol ...`) are excluded and also matched
 * earlier. Each pattern is anchored and has no nested quantifier (SEC-002).
 */
const VYOS_SET_MARKERS: readonly RegExp[] = [
  /^set\s+(interfaces\s+ethernet|service\s+ssh(?!\s+(protocol|description|tag)\s)|nat\s+(source|destination|static)|nat66\s+(source|destination)|firewall\s+name|high-availability|vpn\s+ipsec|traffic-policy|container\s+name|port-forward)\s+/m,
  /^set\s+firewall\s+(all-ping|broadcast-ping|global-options|group|ip-src-route|ipv6-name|ipv6-receive-redirects|ipv6-src-route|log-martians|modify|receive-redirects|send-redirects|source-validation|syn-cookies|twa-hazards-protection|zone|options\s+mss-clamp|(ipv4|ipv6)\s+(forward|input|output|prerouting|name))\s/m,
  /^set\s+service\s+((gui|ubnt-discover|unms|snmp|dhcp-server|dhcpv6-server|dhcp-relay|dhcpv6-relay|dns|lldp|ntp|https|mdns|upnp|router-advert|console-server|conntrack-sync|webproxy|tftp-server|pppoe-server|broadcast-relay|telnet)\s+(?!(protocol|description|tag)\s)|nat\s+rule\s)/m,
  /^set\s+interfaces\s+(switch\s+switch\d|(loopback|dummy|tunnel|vti|openvpn|pppoe|pseudo-ethernet|vxlan|l2tpv3|wirelessmodem|macsec|geneve|sstpc|virtual-ethernet|ipv6-tunnel)\s)/m,
  /^set\s+system\s+(offload|analytics-handler|crash-handler|traffic-analysis|config-management|syslog\s+global|login\s+user\s+\S+\s+authentication\s+plaintext-password)\s/m,
  // Routing (JunOS uses routing-options and policy-options)
  /^set\s+(protocols\s+static\s+route6?|protocols\s+bgp\s+system-as|policy\s+(route-map|prefix-list6?|access-list6?|as-path-list|community-list|large-community-list))\s+/m,
  /^set\s+interfaces\s+(bonding\s+bond\d+|bridge\s+br\d+|wireguard\s+wg\d+)/m,
];

/**
 * JunOS set-form statements that VyOS and EdgeOS do not have: the version,
 * JunOS-only top-level stanzas, JunOS interface names (`ge-0/0/0`, `ae0`,
 * `lo0`, `irb`), and JunOS-only `system`, `firewall` and `protocols`
 * statements. `set snmp` is left out: Check Point Gaia writes it.
 * Anchored, no nested quantifier (SEC-002).
 */
const JUNOS_SET_MARKER =
  /^set\s+(version\s|(access|access-profile|accounting-options|applications|apply-groups|bridge-domains|chassis|class-of-service|dynamic-profiles|ethernet-switching-options|event-options|forwarding-options|groups|logical-systems|multi-chassis|multicast-snooping-options|poe|policy-options|routing-instances|routing-options|security|services|switch-options|virtual-chassis|virtual-network-functions|vlans|vmhost)\s|system\s+(root-authentication|services|extensions|management-instance)\s|firewall\s+(family|filter|policer|interface-set|three-color-policer|hierarchical-policer|load-balance-group|atm-policer)\s|interfaces\s+((ge|xe|et|fe|mge|sxe|xt|lt|gr|ip|ae)-\d|(ae|lo|fxp|em|me|reth|st|eth|re|fti|demux|pp|vme|bme|jsrv)\d|(irb|vlan|dsc|interface-range)[\s.])|protocols\s+(bgp\s+group|ospf3|evpn|igmp-snooping|lldp|lldp-med|rstp|vstp|mstp|dot1x|rsvp|ldp|l2circuit|router-advertisement|layer2-control|oam)\s)/m;

/**
 * Top-level set statements JunOS and VyOS share (with the JunOS-only words
 * that used to be read the same way). Text with these and no marker for
 * either vendor is JunOS, as before.
 */
const SHARED_SET_STATEMENT =
  /^set\s+(system|chassis|interfaces|protocols|policy-options|routing-options|routing-instances|security|firewall)/m;

/** Characters of a set-form text that {@link setFormVendor} reads */
const SET_FORM_SCAN = 1024 * 1024;

/** Characters of each `set` line that {@link setFormVendor} tests */
const SET_FORM_LINE = 256;

/**
 * VyOS or JunOS, from the first line in the first SET_FORM_SCAN characters
 * that a VyOS or JunOS set-form marker matches; null when none does. Only
 * lines starting with `set` are tested, and only their first SET_FORM_LINE
 * characters, so the work is linear in SET_FORM_SCAN (SEC-002). Used when the
 * detection sample has no marker: an alphabetical EdgeOS export can open
 * with a `set firewall` block longer than the sample.
 */
function setFormVendor(configText: string): VendorSchema | null {
  const text = configText.length > SET_FORM_SCAN ? configText.slice(0, SET_FORM_SCAN) : configText;
  const end = text.length;
  let offset = 0;
  while (offset < end) {
    const newline = text.indexOf('\n', offset);
    const lineEnd = newline === -1 || newline > end ? end : newline;
    if (text.startsWith('set', offset)) {
      const line = text.slice(offset, Math.min(lineEnd, offset + SET_FORM_LINE));
      if (VYOS_SET_MARKERS.some((re) => re.test(line))) return VyOSSchema;
      if (JUNOS_SET_MARKER.test(line)) return JuniperJunOSSchema;
    }
    if (newline === -1) break;
    offset = newline + 1;
  }
  return null;
}

/**
 * Most leading comment text skipped to reach the configuration. Oxidized
 * backups put `show version` and inventory output (16 KB on a modular switch)
 * as comments before it.
 */
const MAX_COMMENT_PREAMBLE = 256 * 1024;

/** A blank line, or a whole-line comment in one of the supported CLIs (`!`, `#`, `;`, `//`). */
const PREAMBLE_LINE = /^[ \t]*(?:!|#|;|\/\/|\r?$)/;

/**
 * Offset of the first line that is neither blank nor a comment, or -1 when
 * none starts within the first MAX_COMMENT_PREAMBLE characters.
 */
function configurationStart(configText: string): number {
  let offset = 0;
  while (offset < configText.length && offset <= MAX_COMMENT_PREAMBLE) {
    const newline = configText.indexOf('\n', offset);
    const end = newline === -1 ? configText.length : newline;
    if (!PREAMBLE_LINE.test(configText.slice(offset, end))) return offset;
    if (newline === -1) break;
    offset = newline + 1;
  }
  return -1;
}

/**
 * The text the detection patterns read: the first DETECTION_SAMPLE
 * characters of configuration, with the comment lines before them (a
 * leading comment preamble is skipped, up to MAX_COMMENT_PREAMBLE). When the
 * preamble is longer than DETECTION_SAMPLE, only its first DETECTION_SAMPLE
 * characters are kept, so the sample stays under 2 * DETECTION_SAMPLE + 1.
 * Version headers in the first comments (`# TiMOS-...`) are still seen; a
 * text that starts with configuration reads the same sample as before.
 */
function detectionSample(configText: string): string {
  const start = configurationStart(configText);
  if (start <= 0) return wholeLines(configText, 0, DETECTION_SAMPLE);
  if (start <= DETECTION_SAMPLE) return wholeLines(configText, 0, start + DETECTION_SAMPLE);
  return `${wholeLines(configText, 0, DETECTION_SAMPLE)}\n${wholeLines(configText, start, DETECTION_SAMPLE)}`;
}

/** Longest partial last line that is left out of the detection sample. */
const MAX_PARTIAL_LINE = 256;

/**
 * `length` characters of `text` from `from`, without a last line the cut
 * would leave partial. Half a line is not what the device wrote: `interface
 * Ethernet1/0` cut to `interface Ethernet1` reads as another platform, so the
 * answer would depend on where the cut falls. Only a short tail is
 * left out: when the line the cut falls in started more than
 * MAX_PARTIAL_LINE characters before it (minified XML, a long `config` or
 * `comment=` line), the sample is cut as before, so the platform's markers
 * on that line are still read.
 */
function wholeLines(text: string, from: number, length: number): string {
  const end = from + length;
  if (end >= text.length) return text.slice(from);
  if (text[end] === '\n' || text[end] === '\r' || text[end - 1] === '\n') return text.slice(from, end);
  const lastBreak = text.lastIndexOf('\n', end - 1);
  return lastBreak <= from || lastBreak < end - MAX_PARTIAL_LINE ? text.slice(from, end) : text.slice(from, lastBreak + 1);
}

/**
 * Top-level statements that identify Cisco NX-OS: a `version n.n(n)` line and
 * statements that exist only on NX-OS among the supported vendors. Anchored at
 * line start (multiline), so they match a whole configuration or one statement.
 * Shared with the NX-OS inference in the rules.
 */
export const NXOS_STATEMENT_MARKERS: readonly RegExp[] = [
  /^version\s+\d+\.\d+\(\d+[^)\s]*\)/m,
  /^switchname\s+\S+/m,
  /^copp\s+profile\s+\S+/m,
  /^nxapi\s+(?:http|https|ssl)\b/m,
  /^userpassphrase\s+\S+/m,
  /^(?:no\s+)?password\s+strength-check\b/m,
];

/**
 * Auto-detect vendor from configuration text.
 * Uses heuristics based on syntax patterns unique to each vendor.
 *
 * Detection priority:
 * 1. Juniper JunOS - brace-based hierarchy, set commands
 * 2. Aruba WLC - profile-based WLAN configuration
 * 3. Aruba AOS-CX - modern switch syntax
 * 4. Aruba AOS-Switch - legacy ProCurve syntax
 * 5. Cisco NX-OS - feature commands, VDC
 * 6. Cisco IOS - default fallback
 *
 * SEC-002: ReDoS protection implemented via:
 * - Reduced sample size (2000 chars of configuration, see detectionSample())
 * - set-form text with no marker in the sample is scanned by setFormVendor(),
 *   bounded to SET_FORM_SCAN characters and SET_FORM_LINE characters per line
 * - Line-by-line processing for complex pattern detection
 * - Replaced dangerous [\s\S]*? patterns with safe helper functions
 *
 * @param configText The configuration text to analyze
 * @returns The matching VendorSchema, or null when no vendor pattern matched
 */
function matchVendorPatterns(
  configText: string,
  notes?: { sharedSetOnly: boolean }
): VendorSchema | null {
  // SEC-002: Analyze first portion of config for detection patterns
  // (2000 chars of configuration after any comment preamble)
  const sampleText = detectionSample(configText);

  // SEC-002: Pre-split lines for safe helper functions
  // This is done once and reused by multiple detection functions
  const lines = sampleText.split('\n');

  // ============ XML exports ============
  // Only PAN-OS XML is supported. Other XML (JunOS `| display xml`, NETCONF)
  // must not fall through to the line-based checks below.
  if (looksLikeXml(sampleText)) {
    return PANOS_XML_MARKERS.some((re) => re.test(sampleText)) ? PaloAltoPANOSSchema : null;
  }

  // ============ Nokia SR OS markers no other vendor uses ============
  // MD-CLI full-context flat lines (`/configure system name "pe1"`, indented
  // as the CLI shows them or not) and the TiMOS version header. Checked first: the rest of an SR OS file can look
  // like other CLIs. The main SR OS checks come later.
  if (/^[ \t]*\/configure\s+\S/m.test(sampleText) || /^#\s*TiMOS-/m.test(sampleText)) {
    return NokiaSROSSchema;
  }

  // VyOS / Vyatta / EdgeOS write a version footer at the end of a saved
  // config (`// vyos-config-version: "..."`, `/* === vyatta-config-version:`).
  // The start of the file may be a long `firewall {` block that also reads as
  // JunOS or SR OS MD-CLI, so check the tail too.
  if (VYOS_VERSION_FOOTER.test(configText.slice(-VYOS_FOOTER_SAMPLE))) {
    return VyOSSchema;
  }

  // MD-CLI brace text without the TiMOS header (`info` output, or a config
  // with its comments removed) also uses `system {` and `policy-options {`.
  // Score SR OS-only statements against JunOS ones before the JunOS checks.
  if (looksLikeNokiaMdCli(lines)) {
    return NokiaSROSSchema;
  }

  // ============ NVIDIA Cumulus Linux Detection ============
  // Cumulus uses NCLU (net add/del), NVUE (nv set/unset), or Debian-style ifupdown2
  // Must be checked early due to unique command prefixes

  // NCLU commands: net add interface, net add bgp, net add vlan
  if (/^net\s+(add|del)\s+(interface|bgp|ospf|vlan|bond|bridge|clag|routing|loopback)\s+/m.test(sampleText)) {
    return CumulusLinuxSchema;
  }

  // NVUE commands: nv set interface, nv set router bgp, nv set bridge
  if (/^nv\s+(set|unset)\s+(interface|router|bridge|vrf|system|service|evpn|nve|qos)\s+/m.test(sampleText)) {
    return CumulusLinuxSchema;
  }

  // NVUE config commands: nv config apply, nv config save
  if (/^nv\s+config\s+(apply|save|diff|patch|replace)/m.test(sampleText)) {
    return CumulusLinuxSchema;
  }

  // Cumulus-specific interface naming: swpN (switch ports)
  // Combined with Debian ifupdown2 syntax
  if (/^auto\s+swp\d+/m.test(sampleText) || /^iface\s+swp\d+/m.test(sampleText)) {
    return CumulusLinuxSchema;
  }

  // Cumulus MLAG (CLAG) configuration
  if (/^net\s+add\s+clag\s+peer/m.test(sampleText) || /^clagd-/m.test(sampleText)) {
    return CumulusLinuxSchema;
  }

  // Cumulus bridge configuration with bridge-vids, bridge-pvid (VLAN-aware bridge)
  if (/^\s+bridge-vids\s+/m.test(sampleText) && /^\s+bridge-pvid\s+/m.test(sampleText)) {
    return CumulusLinuxSchema;
  }

  // Cumulus bridge-vlan-aware directive (distinctive)
  if (/^\s+bridge-vlan-aware\s+yes/m.test(sampleText)) {
    return CumulusLinuxSchema;
  }

  // Cumulus peerlink interface (MLAG)
  if (/^auto\s+peerlink/m.test(sampleText) || /^iface\s+peerlink/m.test(sampleText)) {
    return CumulusLinuxSchema;
  }

  // Cumulus bond with clag-id
  if (/^\s+clag-id\s+\d+/m.test(sampleText)) {
    return CumulusLinuxSchema;
  }

  // Cumulus vlan-raw-device directive
  if (/^\s+vlan-raw-device\s+/m.test(sampleText)) {
    return CumulusLinuxSchema;
  }

  // FRR configuration (frr.conf) used by Cumulus Linux
  if (/^frr\s+(version|defaults)\b/m.test(sampleText) || /^service\s+integrated-vtysh-config/m.test(sampleText)) {
    return CumulusLinuxSchema;
  }

  // ============ MikroTik RouterOS Detection ============
  // RouterOS uses distinctive path-based syntax with forward slashes
  // Must be checked early as paths like /ip could be confused with comments

  // MikroTik interface paths: /interface ethernet, /interface vlan, /interface bridge
  if (/^\/interface\s+(ethernet|vlan|bridge|wireless|bonding|wireguard)/m.test(sampleText)) {
    return MikroTikRouterOSSchema;
  }

  // MikroTik IP configuration: /ip address, /ip firewall, /ip route, /ip dns
  if (/^\/ip\s+(address|firewall|route|dns|pool|dhcp-server|dhcp-client|service)/m.test(sampleText)) {
    return MikroTikRouterOSSchema;
  }

  // MikroTik system identity (hostname equivalent)
  if (/^\/system\s+identity/m.test(sampleText)) {
    return MikroTikRouterOSSchema;
  }

  // MikroTik routing protocols
  if (/^\/routing\s+(bgp|ospf|filter|bfd|id)/m.test(sampleText)) {
    return MikroTikRouterOSSchema;
  }

  // MikroTik user management
  if (/^\/user\s*$/m.test(sampleText) || /^\/user\s+group/m.test(sampleText)) {
    return MikroTikRouterOSSchema;
  }

  // MikroTik queue configuration
  if (/^\/queue\s+(simple|tree|type)/m.test(sampleText)) {
    return MikroTikRouterOSSchema;
  }

  // MikroTik tools
  if (/^\/tool\s+(bandwidth-server|netwatch|mac-server|e-mail|graphing)/m.test(sampleText)) {
    return MikroTikRouterOSSchema;
  }

  // MikroTik CAPsMAN (wireless controller)
  if (/^\/caps-man\s/m.test(sampleText)) {
    return MikroTikRouterOSSchema;
  }

  // MikroTik distinctive find expression syntax: [ find default-name=ether1 ]
  if (/\[\s*find\s+[a-z-]+=["']?[^\]]+["']?\s*\]/m.test(sampleText)) {
    return MikroTikRouterOSSchema;
  }

  // MikroTik add/set commands with property=value syntax under path blocks
  // Distinctive pattern: add chain=input action=accept
  if (/^add\s+[a-z-]+=\S+.*[a-z-]+=\S+/m.test(sampleText) && /^\/[a-z]/m.test(sampleText)) {
    return MikroTikRouterOSSchema;
  }

  // MikroTik SNMP and certificates
  if (/^\/snmp\s*$/m.test(sampleText) || /^\/certificate\s*$/m.test(sampleText)) {
    return MikroTikRouterOSSchema;
  }

  // MikroTik PPP configuration
  if (/^\/ppp\s+(profile|secret|aaa)/m.test(sampleText)) {
    return MikroTikRouterOSSchema;
  }

  // MikroTik system logging, NTP, scheduler
  if (/^\/system\s+(logging|ntp|scheduler|script|clock)/m.test(sampleText)) {
    return MikroTikRouterOSSchema;
  }

  // ============ Fortinet FortiGate (FortiOS) Detection ============
  // FortiOS uses distinctive config/edit/next/end syntax

  // FortiOS config blocks: "config system global", "config firewall policy"
  if (/^config\s+system\s+(global|interface|admin|dns|ntp|ha|settings)/m.test(sampleText)) {
    return FortinetFortiGateSchema;
  }

  // FortiOS firewall config: "config firewall policy", "config firewall address"
  if (/^config\s+firewall\s+(policy|address|addrgrp|service|vip|ippool)/m.test(sampleText)) {
    return FortinetFortiGateSchema;
  }

  // FortiOS VPN config: "config vpn ipsec phase1-interface"
  if (/^config\s+vpn\s+(ipsec|ssl)/m.test(sampleText)) {
    return FortinetFortiGateSchema;
  }

  // FortiOS router config: "config router static", "config router bgp"
  if (/^config\s+router\s+(static|bgp|ospf|policy|rip|access-list|prefix-list|route-map)/m.test(sampleText)) {
    return FortinetFortiGateSchema;
  }

  // FortiOS security profiles: "config antivirus profile", "config webfilter profile"
  if (/^config\s+(antivirus|webfilter|ips|application|dlp|spamfilter|emailfilter|dnsfilter|waf|voip)\s+/m.test(sampleText)) {
    return FortinetFortiGateSchema;
  }

  // FortiOS user config: "config user local", "config user ldap"
  if (/^config\s+user\s+(local|group|ldap|radius|tacacs|fsso)/m.test(sampleText)) {
    return FortinetFortiGateSchema;
  }

  // FortiOS log config: "config log syslogd setting"
  if (/^config\s+log\s+(syslogd|fortianalyzer|disk|memory)/m.test(sampleText)) {
    return FortinetFortiGateSchema;
  }

  // FortiOS edit with next pattern (very distinctive)
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasFortiOSEditPattern(lines)) {
    return FortinetFortiGateSchema;
  }

  // FortiOS set commands within config blocks
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasFortiOSSetPattern(lines) && /^end$/m.test(sampleText)) {
    return FortinetFortiGateSchema;
  }

  // ============ Palo Alto PAN-OS Detection ============
  // PAN-OS uses distinctive top-level stanzas and set commands

  // Palo Alto hierarchical format: "deviceconfig {", "rulebase {"
  if (/^\s*(deviceconfig|rulebase|mgt-config|vsys\d*)\s*\{/m.test(sampleText)) {
    return PaloAltoPANOSSchema;
  }

  // Palo Alto network config with zone or interface naming
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasPaloAltoNetworkBlock(lines)) {
    return PaloAltoPANOSSchema;
  }

  // Palo Alto set commands format
  // Note: 'service' in Palo Alto refers to service objects (HTTP, HTTPS, etc.)
  // NOT service daemons like VyOS (service ssh, service dhcp-server)
  // Palo Alto service objects: "set service <name> protocol tcp port <port>"
  if (/^set\s+(deviceconfig|rulebase|network\s+interface\s+ethernet|address|zone)\s+/m.test(sampleText)) {
    return PaloAltoPANOSSchema;
  }

  // Palo Alto service objects (more specific pattern)
  if (/^set\s+service\s+\S+\s+protocol\s+(tcp|udp)/m.test(sampleText)) {
    return PaloAltoPANOSSchema;
  }

  // Palo Alto set commands for profiles, management and Panorama constructs
  if (/^set\s+(profiles|mgt-config|vsys\d*|device-group|template|template-stack|shared)\s+/m.test(sampleText)) {
    return PaloAltoPANOSSchema;
  }

  // Palo Alto security rules format
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasPaloAltoRulesBlock(lines)) {
    return PaloAltoPANOSSchema;
  }

  // Palo Alto threat profiles
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasPaloAltoProfilesBlock(lines)) {
    return PaloAltoPANOSSchema;
  }

  // Palo Alto GlobalProtect
  if (/^\s*global-protect\s*\{/m.test(sampleText)) {
    return PaloAltoPANOSSchema;
  }

  // Panorama specific constructs
  if (/^\s*(device-group|template|template-stack|shared)\s*\{/m.test(sampleText)) {
    return PaloAltoPANOSSchema;
  }

  // ============ VyOS/EdgeOS Detection ============
  // VyOS uses brace-based hierarchy with distinctive top-level stanzas
  // Must be checked before JunOS since both use braces and 'set' commands

  // VyOS set commands with distinctive paths
  // VyOS uses 'set interfaces ethernet' (not 'set interfaces ge-'); EdgeOS
  // exports start with the firewall globals and groups
  if (VYOS_SET_MARKERS.some((re) => re.test(sampleText))) {
    return VyOSSchema;
  }

  // VyOS hierarchical format with distinctive stanzas
  // 'service' and 'nat' as top-level are VyOS-specific (not JunOS)
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasVyOSServiceBlock(lines)) {
    return VyOSSchema;
  }

  // VyOS NAT structure (source/destination rules)
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasVyOSNatRuleBlock(lines)) {
    return VyOSSchema;
  }

  // VyOS ethernet interface naming (eth0, eth1, etc.)
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasVyOSEthernetBlock(lines)) {
    return VyOSSchema;
  }

  // VyOS firewall name ruleset (vs JunOS filter)
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasVyOSFirewallRuleBlock(lines)) {
    return VyOSSchema;
  }

  // VyOS high-availability/VRRP structure
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasVyOSHighAvailabilityBlock(lines)) {
    return VyOSSchema;
  }

  // VyOS VPN IPsec site-to-site
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasVyOSVpnIpsecBlock(lines)) {
    return VyOSSchema;
  }

  // VyOS protocols static routes structure
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasVyOSStaticRouteBlock(lines)) {
    return VyOSSchema;
  }

  // VyOS/EdgeOS comment format /* comment */
  if (/^\/\*\s*.+\s*\*\/$/m.test(sampleText) && /^\s*(interfaces|firewall|nat|service|protocols)\s*\{/m.test(sampleText)) {
    return VyOSSchema;
  }

  // VyOS brace text with no `;`-terminated statement (JunOS ends each
  // leaf statement with `;`), whatever its top-level blocks
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (looksLikeVyosBrace(lines)) {
    return VyOSSchema;
  }

  // ============ Juniper JunOS Detection ============
  // JunOS uses brace-based hierarchy and has distinctive top-level stanzas

  // Hierarchical format with braces: "system {", "interfaces {"
  // These patterns are unique to JunOS display format
  if (/^\s*(system|chassis|interfaces|protocols|policy-options|routing-options|routing-instances|security|firewall|class-of-service|vlans|bridge-domains)\s*\{/m.test(sampleText)) {
    return JuniperJunOSSchema;
  }

  // Set commands format: "set interfaces ge-0/0/0"
  // JunOS flat configuration format, from a JunOS-only statement
  if (JUNOS_SET_MARKER.test(sampleText)) {
    return JuniperJunOSSchema;
  }

  // VyOS and EdgeOS also write `set system`, `set interfaces` and
  // `set firewall`. With only those in the sample, a marker further on
  // decides; with no marker for either vendor, JunOS, which
  // detectVendorWithConfidence reports as a low-confidence guess.
  if (SHARED_SET_STATEMENT.test(sampleText)) {
    const marked = setFormVendor(configText);
    if (!marked && notes) notes.sharedSetOnly = true;
    return marked ?? JuniperJunOSSchema;
  }

  // JunOS-style interface names (ge-, xe-, et-, ae-, lo0, etc.)
  // Combined with brace on same line or next line
  if (/^\s*(ge|xe|et|ae|lo|irb|vlan|em|fxp)-[\d\/:.]+\s*\{/m.test(sampleText)) {
    return JuniperJunOSSchema;
  }

  // JunOS version statement
  if (/^version\s+[\d.]+[A-Z]\d+/m.test(sampleText)) {
    return JuniperJunOSSchema;
  }

  // ============ Aruba WLC Detection ============
  // ArubaOS WLC uses profile-based WLAN configuration

  // WLAN SSID profiles and virtual-AP (most distinctive)
  if (/^wlan\s+(ssid-profile|virtual-ap)\s+["']?[^"'\n]+["']?/m.test(sampleText)) {
    return ArubaWLCSchema;
  }

  // AP groups (wireless controller specific)
  if (/^ap-group\s+["']?[^"'\n]+["']?/m.test(sampleText)) {
    return ArubaWLCSchema;
  }

  // AAA authentication-server radius with quoted name (WLC style)
  if (/^aaa\s+authentication-server\s+radius\s+["'][^"']+["']/m.test(sampleText)) {
    return ArubaWLCSchema;
  }

  // RF profiles (ARM, dot11a, dot11g)
  if (/^rf\s+(arm-profile|dot11[ag]-radio-profile)\s+["']?[^"'\n]+["']?/m.test(sampleText)) {
    return ArubaWLCSchema;
  }

  // AAA profile with quoted name (WLC style)
  if (/^aaa\s+profile\s+["'][^"']+["']/m.test(sampleText)) {
    return ArubaWLCSchema;
  }

  // Firewall service aliases (`netservice svc-http tcp 80`), which a
  // controller configuration can open with for its first 2000 characters
  if (/^netservice\s+\S+\s+(tcp|udp|\d+)\b/m.test(sampleText)) {
    return ArubaWLCSchema;
  }

  // ArubaOS 6.x and 8.x controllers open with a bare `version 6.5` or
  // `version 8.10` line; IOS versions start at 10, NX-OS adds `(n)`
  if (/^version\s+[68]\.\d{1,2}\s*$/m.test(sampleText)) {
    return ArubaWLCSchema;
  }

  // ============ Aruba AOS-CX Detection ============
  // AOS-CX uses Cisco-like syntax but with distinctive patterns

  // AOS-CX version string
  if (/^!Version\s+ArubaOS-CX/m.test(sampleText)) {
    return ArubaAOSCXSchema;
  }

  // AOS-CX interface naming: slot/member/port format (1/1/1)
  if (/^interface\s+\d+\/\d+\/\d+/m.test(sampleText)) {
    return ArubaAOSCXSchema;
  }

  // AOS-CX specific VLAN commands under interface
  if (/^\s+vlan\s+(access|trunk\s+(native|allowed))\s+\d+/m.test(sampleText)) {
    return ArubaAOSCXSchema;
  }

  // AOS-CX LAG interface
  if (/^interface\s+lag\s+\d+/m.test(sampleText)) {
    return ArubaAOSCXSchema;
  }

  // AOS-CX VSX configuration
  if (/^vsx\s*$/m.test(sampleText) || /^vsx-sync\s+/m.test(sampleText)) {
    return ArubaAOSCXSchema;
  }

  // ============ Aruba AOS-Switch Detection ============
  // AOS-Switch (ProVision) uses VLAN-centric configuration

  // ProCurve/ProVision configuration editor header, with a one- or
  // two-letter part number (`; J9729A Configuration Editor`, `; JL322A ...`)
  if (/^;\s*[A-Z]{1,2}\d+[A-Z0-9]*\s+Configuration\s+Editor/m.test(sampleText)) {
    return ArubaAOSSwitchSchema;
  }

  // AOS-Switch VLAN with tagged/untagged port lists
  // Match either: vlan X\n   tagged/untagged OR just indented tagged/untagged commands
  if (/^vlan\s+\d+[\s\S]*?^\s+(tagged|untagged)\s+[\dA-Za-z][\d,-]*/m.test(sampleText)) {
    return ArubaAOSSwitchSchema;
  }

  // Also detect if we see indented tagged/untagged patterns (AOS-Switch specific)
  if (/^\s+(tagged|untagged)\s+[\dA-Za-z,-]+\s*$/m.test(sampleText)) {
    return ArubaAOSSwitchSchema;
  }

  // AOS-Switch hostname with ProCurve or Aruba prefix
  if (/^hostname\s+["']?(ProCurve|Aruba)/m.test(sampleText)) {
    return ArubaAOSSwitchSchema;
  }

  // AOS-Switch specific: trunk command for LAG (not Cisco trunk)
  // Distinguished by port numbers following trunk name
  if (/^trunk\s+[\dA-Za-z][\d,-]+\s+\w+/m.test(sampleText)) {
    return ArubaAOSSwitchSchema;
  }

  // AOS-Switch specific: timesync sntp
  if (/^timesync\s+sntp/m.test(sampleText)) {
    return ArubaAOSSwitchSchema;
  }

  // ============ Cisco NX-OS Detection ============
  // NX-OS has feature activation commands and VDC support

  // Feature commands at the start of config
  if (/^feature\s+\w+/m.test(sampleText)) {
    return CiscoNXOSSchema;
  }

  // NX-OS specific: VDC (Virtual Device Context)
  if (/^vdc\s+\w+/m.test(sampleText)) {
    return CiscoNXOSSchema;
  }

  // Install feature-set (NX-OS)
  if (/^install\s+feature-set/m.test(sampleText)) {
    return CiscoNXOSSchema;
  }

  // NX-OS specific: vrf context (vs IOS: ip vrf or vrf definition)
  if (/^vrf\s+context\s+\S+/m.test(sampleText)) {
    return CiscoNXOSSchema;
  }

  // NX-OS specific: vpc domain
  if (/^vpc\s+domain\s+\d+/m.test(sampleText)) {
    return CiscoNXOSSchema;
  }

  // NX-OS version statement (`version 10.4(5) Bios:version 01.11`; IOS writes
  // `version 15.2`, which must not catch NX-OS 10.x) and statements that exist
  // only on NX-OS among the supported vendors, so short configurations without
  // `feature` or `vrf context` are still recognised.
  if (NXOS_STATEMENT_MARKERS.some((marker) => marker.test(sampleText))) {
    return CiscoNXOSSchema;
  }

  // ============ Arista EOS Detection ============
  // EOS is similar to IOS but has unique patterns

  // MLAG configuration (most distinctive Arista feature)
  if (/^mlag\s+configuration/m.test(sampleText)) {
    return AristaEOSSchema;
  }

  // Management API (eAPI) - Arista specific
  if (/^management\s+api\s+(http-commands|gnmi|netconf|restconf)/m.test(sampleText)) {
    return AristaEOSSchema;
  }

  // Arista daemon configuration
  if (/^daemon\s+\S+/m.test(sampleText)) {
    return AristaEOSSchema;
  }

  // Arista event-handler
  if (/^event-handler\s+\S+/m.test(sampleText)) {
    return AristaEOSSchema;
  }

  // CVX (CloudVision Exchange) - Arista specific
  if (/^cvx$/m.test(sampleText) || /^management\s+cvx/m.test(sampleText)) {
    return AristaEOSSchema;
  }

  // Arista VRF instance syntax (vs Cisco vrf definition or vrf context)
  if (/^vrf\s+instance\s+\S+/m.test(sampleText)) {
    return AristaEOSSchema;
  }

  // Arista interface Vxlan (VXLAN VTEP interface)
  if (/^interface\s+Vxlan\d*/m.test(sampleText)) {
    return AristaEOSSchema;
  }

  // Arista-style VXLAN flood vtep
  if (/^\s+vxlan\s+(vni|flood\s+vtep|source-interface)/m.test(sampleText)) {
    return AristaEOSSchema;
  }

  // Arista peer-filter (BGP)
  if (/^peer-filter\s+\S+/m.test(sampleText)) {
    return AristaEOSSchema;
  }

  // Arista tap aggregation
  if (/^tap\s+aggregation/m.test(sampleText)) {
    return AristaEOSSchema;
  }

  // Arista queue-monitor
  if (/^queue-monitor\s+(streaming|length)/m.test(sampleText)) {
    return AristaEOSSchema;
  }

  // Arista traffic-policy
  if (/^traffic-policy\s+\S+/m.test(sampleText)) {
    return AristaEOSSchema;
  }

  // Arista hardware counter feature
  if (/^hardware\s+counter\s+feature/m.test(sampleText)) {
    return AristaEOSSchema;
  }

  // Arista-specific management interface, roles and platform markers
  if (
    /^interface\s+Management\d+\s*$/m.test(sampleText) ||
    /^interface\s+Ethernet\d+\s*$/m.test(sampleText) ||
    /^username\s+\S+.*\brole\s+network-(admin|operator)/m.test(sampleText) ||
    /^ip\s+virtual-router\s+mac-address/m.test(sampleText) ||
    /^transceiver\s+qsfp\s+default-mode/m.test(sampleText) ||
    /^no\s+aaa\s+root\s*$/m.test(sampleText) ||
    /^!\s*device:\s+\S+\s+\(.*EOS/m.test(sampleText)
  ) {
    return AristaEOSSchema;
  }

  // Arista version string in show commands output or config
  if (/Arista\s+(DCS|vEOS|CCS)/m.test(sampleText)) {
    return AristaEOSSchema;
  }

  // Arista EOS software version format
  if (/^!\s*Software\s+image\s+version:\s+\d+\.\d+\.\d+/m.test(sampleText)) {
    return AristaEOSSchema;
  }

  // ============ Extreme Networks EXOS Detection ============
  // ExtremeXOS uses distinctive create/configure/enable command patterns
  // Must be checked before Cisco IOS as some patterns overlap

  // EXOS distinctive "create vlan" command with named VLANs
  if (/^create\s+vlan\s+["']?\w+["']?\s*(tag\s+\d+)?/m.test(sampleText)) {
    return ExtremeEXOSSchema;
  }

  // EXOS "configure vlan" commands (distinctive because VLANs are named)
  if (/^configure\s+vlan\s+["']?\w+["']?\s+(ipaddress|add\s+ports|tag)/m.test(sampleText)) {
    return ExtremeEXOSSchema;
  }

  // EXOS SNMP sysname configuration (distinctive from Cisco hostname)
  if (/^configure\s+snmp\s+sysname\s+/m.test(sampleText)) {
    return ExtremeEXOSSchema;
  }

  // EXOS "enable sharing" for LAG (EXOS-specific syntax)
  if (/^enable\s+sharing\s+\d+:\d+\s+grouping\s+/m.test(sampleText)) {
    return ExtremeEXOSSchema;
  }

  // EXOS "create eaps" for Ethernet Automatic Protection Switching
  if (/^create\s+eaps\s+\S+/m.test(sampleText)) {
    return ExtremeEXOSSchema;
  }

  // EXOS "configure sntp-client" (vs Cisco ntp server)
  if (/^configure\s+sntp-client\s+/m.test(sampleText)) {
    return ExtremeEXOSSchema;
  }

  // EXOS "enable sntp-client" (distinctive EXOS enable pattern)
  if (/^enable\s+sntp-client/m.test(sampleText)) {
    return ExtremeEXOSSchema;
  }

  // EXOS port format: slot:port (1:1, 2:24, etc.)
  // Combined with EXOS-specific commands
  if (/^configure\s+ports?\s+\d+:\d+/m.test(sampleText)) {
    return ExtremeEXOSSchema;
  }

  // EXOS "enable jumbo-frame ports" (EXOS-specific)
  if (/^enable\s+jumbo-frame\s+ports\s+/m.test(sampleText)) {
    return ExtremeEXOSSchema;
  }

  // EXOS "configure ip-mtu" (vs Cisco mtu)
  if (/^configure\s+ip-mtu\s+\d+\s+vlan\s+/m.test(sampleText)) {
    return ExtremeEXOSSchema;
  }

  // EXOS Virtual Router (VR) configuration
  if (/^(create|configure)\s+vr\s+\S+/m.test(sampleText)) {
    return ExtremeEXOSSchema;
  }

  // EXOS MLAG peer configuration
  if (/^(create|configure)\s+mlag\s+peer\s+/m.test(sampleText)) {
    return ExtremeEXOSSchema;
  }

  // EXOS stacking configuration
  if (/^enable\s+stacking$/m.test(sampleText) || /^configure\s+stacking\s+node-address/m.test(sampleText)) {
    return ExtremeEXOSSchema;
  }

  // EXOS ELRP (Extreme Loop Recovery Protocol)
  if (/^enable\s+elrp-client/m.test(sampleText)) {
    return ExtremeEXOSSchema;
  }

  // EXOS distinctive "configure vlan Default delete ports"
  if (/^configure\s+vlan\s+Default\s+delete\s+ports/m.test(sampleText)) {
    return ExtremeEXOSSchema;
  }

  // ============ Extreme Networks VOSS Detection ============
  // VOSS uses Cisco-like syntax but with distinctive VSP/Fabric Connect patterns

  // VOSS "vlan create" command (vs EXOS "create vlan")
  if (/^vlan\s+create\s+\d+\s+type\s+(port-mstprstp|spbm-bvlan)/m.test(sampleText)) {
    return ExtremeVOSSSchema;
  }

  // VOSS "vlan members" command (distinctive VOSS syntax)
  if (/^vlan\s+members\s+\d+\s+\d+\/\d+/m.test(sampleText)) {
    return ExtremeVOSSSchema;
  }

  // VOSS "vlan i-sid" command (I-SID for SPBM/Fabric Connect)
  if (/^vlan\s+i-sid\s+\d+\s+\d+/m.test(sampleText)) {
    return ExtremeVOSSSchema;
  }

  // VOSS "router isis" with SPBM configuration
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasVossRouterIsisSpbm(lines)) {
    return ExtremeVOSSSchema;
  }

  // VOSS "spbm" command (Shortest Path Bridging MAC)
  if (/^spbm\s+\d+\s+(b-vid|nick-name|sys-id)/m.test(sampleText)) {
    return ExtremeVOSSSchema;
  }

  // VOSS "i-sid" command (Instance Service ID)
  if (/^i-sid\s+\d+\s+(vlan|elan-transparent)/m.test(sampleText)) {
    return ExtremeVOSSSchema;
  }

  // VOSS "interface GigabitEthernet" with slot/port format
  if (/^interface\s+GigabitEthernet\s+\d+\/\d+$/m.test(sampleText)) {
    return ExtremeVOSSSchema;
  }

  // VOSS "interface mlt" (Multi-Link Trunk)
  if (/^interface\s+mlt\s+\d+/m.test(sampleText)) {
    return ExtremeVOSSSchema;
  }

  // VOSS "mlt" command for MLT configuration
  if (/^mlt\s+\d+\s+(enable|name|member)/m.test(sampleText)) {
    return ExtremeVOSSSchema;
  }

  // VOSS "lacp enable" under interface or MLT
  if (/^lacp\s+(enable|key|aggregation-wait-time)/m.test(sampleText)) {
    return ExtremeVOSSSchema;
  }

  // VOSS "dvr" command (Distributed Virtual Routing)
  if (/^dvr\s+(leaf|controller|domain-id)/m.test(sampleText)) {
    return ExtremeVOSSSchema;
  }

  // VOSS "cfm" command (Connectivity Fault Management)
  if (/^cfm\s+(spbm\s+mip|spbm\s+level|enable)/m.test(sampleText)) {
    return ExtremeVOSSSchema;
  }

  // VOSS "snmp-server name" (vs Cisco hostname)
  if (/^snmp-server\s+name\s+["']?\S+["']?/m.test(sampleText)) {
    return ExtremeVOSSSchema;
  }

  // VOSS "boot config flags" command
  if (/^boot\s+config\s+flags\s+/m.test(sampleText)) {
    return ExtremeVOSSSchema;
  }

  // VOSS "sys name" command
  if (/^sys\s+name\s+["']?\S+["']?/m.test(sampleText)) {
    return ExtremeVOSSSchema;
  }

  // ============ Nokia SR OS Detection ============
  // SR OS uses hierarchical CLI with configure/router/system blocks
  // and distinctive port notation (slot/mda/port) and admin-state commands
  // Must be checked before Huawei and Cisco as some patterns overlap

  // Nokia SR OS distinctive "configure" followed by "router" block structure
  if (/^configure$/m.test(sampleText) && /^\s+router\s+"?[^"]*"?\s*$/m.test(sampleText)) {
    return NokiaSROSSchema;
  }

  // Nokia SR OS distinctive port notation with admin-state
  // Port format: port X/Y/Z (slot/mda/port)
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasNokiaPortAdminState(lines)) {
    return NokiaSROSSchema;
  }

  // Nokia SR OS router with named interfaces using quotes
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasNokiaRouterInterfaceBlock(lines)) {
    return NokiaSROSSchema;
  }

  // Nokia SR OS system name configuration (system > name "...")
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasNokiaSystemNameBlock(lines)) {
    return NokiaSROSSchema;
  }

  // Nokia SR OS service types (vpls, vprn, epipe, ies)
  if (/^\s+(vpls|vprn|epipe|ies)\s+\d+\s+(name|customer)/m.test(sampleText)) {
    return NokiaSROSSchema;
  }

  // Nokia SR OS SAP (Service Access Point) configuration
  if (/^\s+sap\s+\d+\/\d+\/\d+:\d+/m.test(sampleText)) {
    return NokiaSROSSchema;
  }

  // Nokia SR OS MPLS LSP configuration
  if (/^\s+lsp\s+"[^"]+"\s*$/m.test(sampleText)) {
    return NokiaSROSSchema;
  }

  // Nokia SR OS echo command for comments
  if (/^echo\s+"[^"]*"$/m.test(sampleText)) {
    return NokiaSROSSchema;
  }

  // Nokia SR OS admin-state enable/disable pattern (very distinctive)
  if (/^\s+admin-state\s+(enable|disable)/m.test(sampleText)) {
    return NokiaSROSSchema;
  }

  // Nokia SR OS policy-options block
  if (/^policy-options$/m.test(sampleText) && /^\s+policy-statement\s+"[^"]+"/m.test(sampleText)) {
    return NokiaSROSSchema;
  }

  // Nokia SR OS filter configuration
  if (/^\s*filter\s*$/m.test(sampleText) && /^\s+ip-filter\s+\d+/m.test(sampleText)) {
    return NokiaSROSSchema;
  }

  // Nokia SR OS exit all pattern (distinctive from other vendors)
  if (/^exit\s+all$/m.test(sampleText)) {
    return NokiaSROSSchema;
  }

  // Nokia SR OS card and MDA configuration
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasNokiaCardMdaBlock(lines)) {
    return NokiaSROSSchema;
  }

  // Nokia SR OS log configuration
  if (/^log$/m.test(sampleText) && /^\s+(log-id|syslog|snmp-trap-group)\s+\d+/m.test(sampleText)) {
    return NokiaSROSSchema;
  }

  // Nokia SR OS BGP with group and neighbor using quoted names
  // SEC-002: Use safe line-by-line helper instead of dangerous [\s\S]*? regex
  if (hasNokiaBgpGroupBlock(lines)) {
    return NokiaSROSSchema;
  }

  // ============ Huawei VRP Detection ============
  // VRP uses distinctive sysname, interface naming, and undo commands
  // Must be checked before Cisco IOS as some patterns overlap

  // Huawei sysname command (most distinctive - vs Cisco's hostname)
  if (/^sysname\s+\S+/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei VRP version/header comment
  if (/^#\s*(HuaWei|huawei|Huawei)/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei interface naming: GigabitEthernet X/Y/Z format (slot/card/port)
  // Note: Must be before Cisco detection since Cisco also uses GigabitEthernet
  // Huawei uses space before numbers: "GigabitEthernet 0/0/1" vs Cisco "GigabitEthernet0/0/1"
  if (/^interface\s+GigabitEthernet\s+\d+\/\d+\/\d+/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei high-speed interface naming: XGigabitEthernet, 40GE, 100GE
  if (/^interface\s+(XGigabitEthernet|40GE|100GE|25GE|10GE|Eth-Trunk)\s*/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei Vlanif interface (vs Cisco's Vlan or interface Vlan)
  if (/^interface\s+Vlanif\s*\d+/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei VRP undo command (negation - very distinctive)
  if (/^\s*undo\s+(info-center|shutdown|portswitch|stp|lldp|ntdp)/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei protocol configuration with process ID directly after keyword
  // ospf 1, bgp 65000, isis 1 (vs Cisco's router ospf 1, router bgp 65000)
  if (/^ospf\s+\d+\s*$/m.test(sampleText) || /^bgp\s+\d+\s*$/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei isis configuration
  if (/^isis\s+\d+\s*$/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei AAA configuration block
  // SEC-002: Use safe line-by-line helper instead of dangerous combined regex
  if (hasHuaweiAaaBlock(lines)) {
    return HuaweiVRPSchema;
  }

  // Huawei user-interface configuration (vs Cisco's line vty)
  if (/^user-interface\s+(vty|console|current)\s*/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei local-user configuration
  if (/^local-user\s+\S+\s+(password|privilege|service-type)/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei VPN instance (vs Cisco's ip vrf or vrf definition)
  if (/^ip\s+vpn-instance\s+\S+/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei HWTACACS (Huawei's TACACS implementation)
  if (/^hwtacacs-server\s+(template|shared-key)/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei info-center (logging configuration)
  if (/^info-center\s+(enable|source|loghost)/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei drop-profile or queue-profile
  if (/^(drop-profile|qos\s+queue-profile)\s+\S+/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei port link-type in interface context
  if (/^\s*port\s+link-type\s+(access|trunk|hybrid)/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei port default vlan (vs Cisco switchport access vlan)
  if (/^\s*port\s+default\s+vlan\s+\d+/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei port trunk allow-pass vlan
  if (/^\s*port\s+trunk\s+allow-pass\s+vlan\s+/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei display commands in comments or header
  if (/^#\s*display\s+current-configuration/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Huawei return command (exits to user view)
  if (/^return\s*$/m.test(sampleText)) {
    return HuaweiVRPSchema;
  }

  // Other set-form text with no VyOS or JunOS marker in the sample: read further
  return /^set\s/m.test(sampleText) ? setFormVendor(configText) : null;
}

/** Confidence level of a vendor detection result */
export type DetectionConfidence = 'high' | 'low' | 'none';

/** Result of {@link detectVendorWithConfidence} */
export interface VendorDetectionResult {
  /** Detected schema, or null when nothing matched (or the vendor is unsupported) */
  vendor: VendorSchema | null;
  /** 'high' = vendor-specific syntax; 'low' = only generic IOS-like signals; 'none' = no match */
  confidence: DetectionConfidence;
  /** Human-readable explanation of the result */
  reason: string;
}

/**
 * Platforms that are recognised but have no schema yet. They must never be
 * silently parsed as Cisco IOS.
 */
const UNSUPPORTED_PLATFORMS: ReadonlyArray<{ name: string; patterns: readonly RegExp[] }> = [
  {
    name: 'Cisco ASA',
    patterns: [
      /^:?\s*ASA\s+Version\s+\d/m,
      /^\s*nameif\s+\S+\s*$/m,
      /^\s*security-level\s+\d+\s*$/m,
      /^\s*(same-security-traffic|object-group\s+(network|service|protocol|icmp-type)\s+\S+)/m,
    ],
  },
  {
    name: 'Juniper JunOS XML',
    patterns: [/^\s*(<\?xml[^>]*>\s*)?<(rpc-reply|configuration)[\s>]/, /\bxmlns:junos=/],
  },
  {
    name: 'Cisco IOS-XR',
    patterns: [
      /^!!\s*IOS\s+XR/m,
      /^\s*interface\s+(Hu|Te|Fo|TenGigE|HundredGigE|FortyGigE|TwentyFiveGigE|GigabitEthernet|MgmtEth|Bundle-Ether)\S*\d+\/\d+\/\d+\/\d+/m,
      /^\s*end-policy\s*$/m,
      /^\s*end-set\s*$/m,
      /^\s*(xml agent|netconf-yang agent)\b/m,
      // Headers and prompts: RANCID content type, `!!` change header, RP/0/RSP0/CPU0: prompt
      /^!RANCID-CONTENT-TYPE:\s*cisco-xr\b/im,
      /^!!\s*Last configuration change\b/m,
      /^RP\/\d+\/R?S?P\d+\/CPU\d+:/m,
      // Statements IOS spells differently (`ip route`, `ip access-list`, `ip address`)
      /^router\s+static\s*$/m,
      /^ipv4\s+access-list\s+\S+/m,
      /^\s+ipv4\s+address\s+\d/m,
      // Routing policy language: a route-policy has no permit/deny (unlike Huawei VRP)
      /^route-policy\s+[^\s(]+(\(.*\))?\s*$/m,
      /^\s+route-policy\s+\S+\s+(in|out)\s*$/m,
      /^((prefix|community|large-community|as-path|rd)-set|extcommunity-set\s+(rt|soo|opaque))\s+\S+\s*$/m,
      /^interface\s+(MgmtEth\d+\/R?S?P\d+\/CPU\d+\/\d+|Bundle-Ether\d+)/m,
      /^ssh\s+server\s+v2\b/m, // not `ssh server vrf` (also AOS-CX)
      /^\s+group\s+(root-lr|root-system|cisco-support)\s*$/m,
      // `import route-target` with the values on the following lines (IOS: `route-target import 1:1`)
      /^\s+(import|export)\s+route-target\s*$/m,
    ],
  },
  {
    // Dell Networking OS9 (Force10 FTOS) statements; its other statements
    // read as IOS. Source: Dell Command Line Reference Guide for the S4048-ON
    // System, release 9.14.2.6 (June 2020): `boot system stack-unit
    // {stack-unit-number | all}` (p. 58, and the `show running-config`
    // example on p. 78), `stack-unit [stack-number] provision
    // {model-identifier}` (p. 1548) and `interface fortyGigE 1/49`, with a
    // space before slot/port (p. 692).
    name: 'Dell EMC Networking OS9',
    patterns: [
      /^boot\s+system\s+stack-unit\s+(?:\d+|all)\b/m,
      /^stack-unit\s+\d+\s+provision\b/m,
      /^interface\s+fortyGigE\s+\d+\/\d+/m,
    ],
  },
  {
    name: 'Cumulus Linux NVUE startup.yaml (export it with "nv config show -o commands")',
    patterns: [NVUE_STARTUP_YAML],
  },
];

/** Strong Cisco IOS / IOS-XE markers (not shared with other supported vendors) */
const IOS_STRONG_PATTERNS: readonly RegExp[] = [
  /^Building configuration\.\.\./m,
  /^Current configuration\s*:/m,
  /^service\s+(timestamps|password-encryption|call-home|compress-config)\b/m,
  /^version\s+1[0-7]\.\d+/m,
  /^boot-start-marker/m,
  /^license\s+(udi|boot)\b/m,
  /^line\s+(vty|con|aux)\s+\d+/m,
  /^interface\s+(GigabitEthernet|FastEthernet|TenGigabitEthernet|Loopback|Serial|Port-channel)\d+/m,
  /^router\s+(ospf|eigrp|bgp|rip)\s+\d+/m,
];

/** Weak, generic IOS-like markers (also common in other CLIs) */
const IOS_WEAK_PATTERNS: readonly RegExp[] = [
  /^hostname\s+\S+/m,
  /^interface\s+\S+/m,
  /^ip\s+(route|address|routing|access-list|domain|name-server)\b/m,
  /^(enable\s+(secret|password)|no\s+ip\s+domain|access-list\s+\d+)/m,
  /^\s*(switchport|no\s+shutdown|shutdown)\s*$/m,
];

/**
 * Auto-detect vendor and report how trustworthy the answer is.
 *
 * Unlike {@link detectVendor}, this never falls back silently: when nothing
 * matches (or only an unsupported platform such as Cisco ASA / IOS-XR is
 * recognised) the result has `vendor: null` and `confidence: 'none'`.
 */
export function detectVendorWithConfidence(configText: string): VendorDetectionResult {
  const sampleText = detectionSample(configText);

  for (const platform of UNSUPPORTED_PLATFORMS) {
    if (platform.patterns.some((re) => re.test(sampleText))) {
      return {
        vendor: null,
        confidence: 'none',
        reason: `Looks like ${platform.name}, which is not yet supported`,
      };
    }
  }

  const notes = { sharedSetOnly: false };
  const matched = matchVendorPatterns(configText, notes);
  if (matched && notes.sharedSetOnly) {
    return {
      vendor: matched,
      confidence: 'low',
      reason:
        'Set-form statements that both JunOS and VyOS/EdgeOS write, with no marker for either; assuming JunOS, but it may be VyOS',
    };
  }
  if (matched) {
    return {
      vendor: matched,
      confidence: 'high',
      reason: `Matched ${matched.name} syntax patterns`,
    };
  }

  // XML other than PAN-OS: never guessed as a line-based CLI
  if (looksLikeXml(sampleText)) {
    return {
      vendor: null,
      confidence: 'none',
      reason: 'XML configuration not recognised; only PAN-OS XML is supported',
    };
  }

  if (IOS_STRONG_PATTERNS.some((re) => re.test(sampleText))) {
    return {
      vendor: CiscoIOSSchema,
      confidence: 'high',
      reason: 'Matched Cisco IOS syntax patterns',
    };
  }

  if (IOS_WEAK_PATTERNS.some((re) => re.test(sampleText))) {
    return {
      vendor: CiscoIOSSchema,
      confidence: 'low',
      reason: 'Only generic IOS-like commands found; vendor may be wrong',
    };
  }

  return {
    vendor: null,
    confidence: 'none',
    reason: 'No vendor-specific syntax recognised',
  };
}

/**
 * Auto-detect vendor, falling back to Cisco IOS when nothing matches.
 *
 * Kept for backward compatibility; prefer {@link detectVendorWithConfidence},
 * which reports when the fallback would have been a guess.
 *
 * @param configText The configuration text to analyze
 * @returns The detected VendorSchema (defaults to Cisco IOS)
 */
export function detectVendor(configText: string): VendorSchema {
  return matchVendorPatterns(configText) ?? CiscoIOSSchema;
}

// Re-export all vendor schemas for direct access
export { CiscoIOSSchema } from './cisco-ios';
export { CiscoNXOSSchema } from './cisco-nxos';
export { JuniperJunOSSchema } from './juniper-junos';
export { ArubaAOSCXSchema } from './aruba-aoscx';
export { ArubaAOSSwitchSchema } from './aruba-aosswitch';
export { ArubaWLCSchema } from './aruba-wlc';
export { PaloAltoPANOSSchema } from './paloalto-panos';
export { AristaEOSSchema } from './arista-eos';
export { VyOSSchema } from './vyos-vyos';
export { FortinetFortiGateSchema } from './fortinet-fortigate';
export { ExtremeEXOSSchema } from './extreme-exos';
export { ExtremeVOSSSchema } from './extreme-voss';
export { HuaweiVRPSchema } from './huawei-vrp';
export { MikroTikRouterOSSchema } from './mikrotik-routeros';
export { NokiaSROSSchema } from './nokia-sros';
export { CumulusLinuxSchema } from './cumulus-linux';
