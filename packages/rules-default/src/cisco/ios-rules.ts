// packages/rules-default/src/cisco/ios-rules.ts
// Cisco IOS/IOS-XE specific rules

import type {
  IRule,
  ConfigNode,
  RuleResult,
  RuleCheckResult,
  Context,
  SymbolDefinition,
  SymbolKind,
  SymbolReference,
  SymbolTable,
} from '@sentriflow/core';
import {
  parseIp,
  numToIp,
  parseInteger,
  isDefaultVlan,
  includesIgnoreCase,
  startsWithIgnoreCase,
  locOf,
  defineFact,
  documentOf,
  NXOS_STATEMENT_MARKERS,
} from '@sentriflow/core';
import {
  hasChildCommand,
  getChildCommand,
  isShutdown,
  isNxosInterfaceEnabled,
  isPhysicalPort,
  isTrunkPort,
  isExternalFacing,
  isEndpointPort,
  isPhoneOrAP,
  isTrunkToNonCisco,
  isLineConfigPassword,
  isDangerousService,
  hasBgpLogNeighborChanges,
  isLoopbackInterface,
  isTunnelInterface,
  isWanInterface,
  hasUrpf,
  hasNoIpRedirects,
  hasNoIpUnreachables,
  hasNoProxyArp,
  hasNoDirectedBroadcast,
  isDefaultSnmpCommunity,
  resolveBgpNeighbors,
  findBgpNeighborCommand,
} from '@sentriflow/core/helpers/cisco';
import {
  ANY_WORD,
  isPlaceholderSecret,
  judgeWholeConfig,
  maskSecretLine,
  maskSecretParams,
  NUMBER,
  secretValueEnd,
  walkStatements,
  type SecretFinding,
  type Trailer,
} from '../common/secret-storage';
import { absentFinding, judgeOnce, statementsMatching } from '../common/whole-config';

/**
 * A failed result for one offending entry, anchored on its header line.
 * Aggregate rules return one of these per offender.
 */
const offenderResult = (
  ruleId: string,
  offender: ConfigNode,
  message: string,
  level: RuleResult['level']
): RuleResult => ({
  passed: false,
  message,
  ruleId,
  nodeId: offender.id,
  level,
  loc: locOf(offender),
});

// ============================================================================
// Layer 2 Trunk Port Rules
// ============================================================================

/**
 * NET-TRUNK-001: DTP must be disabled on trunk ports connected to non-Cisco devices
 */
export const TrunkNoDTP: IRule = {
  id: 'NET-TRUNK-001',
  selector: 'interface',
  vendor: 'cisco-ios',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation:
      'Add "switchport nonegotiate" to disable DTP on trunk ports connected to non-Cisco devices.',
  },
  check: (node: ConfigNode): RuleResult => {
    if (!isPhysicalPort(node.id) || isShutdown(node)) {
      return { passed: true, message: 'Not applicable.', ruleId: 'NET-TRUNK-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    if (!isTrunkPort(node)) {
      return { passed: true, message: 'Not a trunk port.', ruleId: 'NET-TRUNK-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    if (!isTrunkToNonCisco(node)) {
      return { passed: true, message: 'Trunk to Cisco device - DTP acceptable.', ruleId: 'NET-TRUNK-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    if (!hasChildCommand(node, 'switchport nonegotiate')) {
      return {
        passed: false,
        message: `Trunk port "${node.params.slice(1).join(' ')}" connected to non-Cisco device needs "switchport nonegotiate".`,
        ruleId: 'NET-TRUNK-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return { passed: true, message: 'DTP disabled on trunk to non-Cisco device.', ruleId: 'NET-TRUNK-001', nodeId: node.id, level: 'info', loc: node.loc };
  },
};

// ============================================================================
// Layer 2 statement readers
// ============================================================================
//
// The Layer 2 rules below read a statement by its words: split on any run of
// spaces or tabs and compared without regard to case, so
// `Spanning-Tree  PortFast` reads as `spanning-tree portfast`. A prefix match
// would also take `spanning-tree portfast disable` for PortFast.

/** The lower-case words of a statement. */
const wordsOf = (node: ConfigNode): string[] => node.params.map((p) => p.toLowerCase());

/** Whether `words` begins with the words of `lead`. */
const startsWithWords = (words: readonly string[], lead: readonly string[]): boolean =>
  lead.every((word, i) => words[i] === word);

/**
 * The words after `lead` in the last child of `node` that begins with `lead`,
 * or undefined when no child does. IOS keeps one line for each of these
 * settings; in a hand-edited file the last line wins.
 */
const lastChildArgs = (node: ConfigNode, lead: readonly string[]): string[] | undefined => {
  let found: string[] | undefined;
  for (const child of node.children) {
    const words = wordsOf(child);
    if (startsWithWords(words, lead)) found = words.slice(lead.length);
  }
  return found;
};

/** The words after `switchport mode` (for example `['dynamic', 'auto']`), or undefined without a mode line. */
const switchportModeOf = (node: ConfigNode): string[] | undefined => lastChildArgs(node, ['switchport', 'mode']);

/**
 * The top-level statements of the configuration as lower-case words, in order
 * (read with the CDP and LLDP state by globalStatementsFact); empty without a syntax tree.
 */
const globalWordsOf = (context: Context | undefined): readonly (readonly string[])[] =>
  documentOf(context)?.memo(globalStatementsFact).words ?? [];

/** Whether a top-level statement is exactly one of `forms`. */
const hasGlobalStatement = (context: Context | undefined, forms: readonly (readonly string[])[]): boolean =>
  globalWordsOf(context).some((words) => forms.some((form) => words.length === form.length && startsWithWords(words, form)));

/**
 * NET-TRUNK-002: Native VLAN must not be VLAN 1
 *
 * The last `switchport trunk native vlan <number>` line gives the native
 * VLAN. `switchport trunk native vlan tag` only tags native VLAN traffic; it
 * does not change the VLAN ID, so it is not read.
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/lyr2-fwd/vlan/vlan-configuration-guide.pdf
 */
export const TrunkNativeVlanNotOne: IRule = {
  id: 'NET-TRUNK-002',
  selector: 'interface',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Network-Segmentation',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "switchport trunk native vlan <non-1-vlan>" (e.g., vlan 999).',
  },
  check: (node: ConfigNode): RuleResult => {
    if (!isPhysicalPort(node.id) || isShutdown(node)) {
      return { passed: true, message: 'Not applicable.', ruleId: 'NET-TRUNK-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    if (switchportModeOf(node)?.[0] !== 'trunk') {
      return { passed: true, message: 'Not a trunk port.', ruleId: 'NET-TRUNK-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    let nativeVlan: string | undefined;
    for (const child of node.children) {
      const words = wordsOf(child);
      const vlan = words[4];
      if (words.length === 5 && startsWithWords(words, ['switchport', 'trunk', 'native', 'vlan']) && vlan !== undefined && /^\d+$/.test(vlan)) {
        nativeVlan = vlan;
      }
    }

    if (nativeVlan === undefined) {
      return {
        passed: false,
        message: `Trunk port "${node.params.slice(1).join(' ')}" uses default native VLAN 1. Configure explicit native VLAN.`,
        ruleId: 'NET-TRUNK-002',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    if (isDefaultVlan(nativeVlan)) {
      return {
        passed: false,
        message: `Trunk port "${node.params.slice(1).join(' ')}" explicitly uses native VLAN 1. Use a different VLAN.`,
        ruleId: 'NET-TRUNK-002',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return { passed: true, message: 'Native VLAN is not VLAN 1.', ruleId: 'NET-TRUNK-002', nodeId: node.id, level: 'info', loc: node.loc };
  },
};

/**
 * NET-TRUNK-003: Trunk must have explicit allowed VLAN list
 */
export const TrunkAllowedVlans: IRule = {
  id: 'NET-TRUNK-003',
  selector: 'interface',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "switchport trunk allowed vlan <list>" to restrict VLANs on trunk.',
  },
  check: (node: ConfigNode): RuleResult => {
    if (!isPhysicalPort(node.id) || isShutdown(node)) {
      return { passed: true, message: 'Not applicable.', ruleId: 'NET-TRUNK-003', nodeId: node.id, level: 'info', loc: node.loc };
    }

    if (!isTrunkPort(node)) {
      return { passed: true, message: 'Not a trunk port.', ruleId: 'NET-TRUNK-003', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const allowedVlanCmd = getChildCommand(node, 'switchport trunk allowed vlan');
    if (!allowedVlanCmd) {
      return {
        passed: false,
        message: `Trunk port "${node.params.slice(1).join(' ')}" allows all VLANs (default). Restrict with explicit VLAN list.`,
        ruleId: 'NET-TRUNK-003',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    if (includesIgnoreCase(allowedVlanCmd.rawText, 'allowed vlan all')) {
      return {
        passed: false,
        message: `Trunk port "${node.params.slice(1).join(' ')}" explicitly allows all VLANs. Restrict to required VLANs only.`,
        ruleId: 'NET-TRUNK-003',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return { passed: true, message: 'Trunk has explicit allowed VLAN list.', ruleId: 'NET-TRUNK-003', nodeId: node.id, level: 'info', loc: node.loc };
  },
};

// ============================================================================
// Layer 2 Access Port Rules
// ============================================================================

/**
 * NET-ACCESS-001: A port with an access VLAN must set a fixed switchport mode
 *
 * The default mode of a Catalyst Ethernet port is dynamic auto, which becomes
 * a trunk when the other end asks for one; dynamic desirable asks for one
 * itself. So a port with an access VLAN passes only with a mode that does not
 * negotiate: access, trunk, or another fixed mode such as dot1q-tunnel, whose
 * ports also carry a `switchport access vlan` line.
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/lyr2-fwd/vlan/vlan-configuration-guide.pdf
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/lyr2/b_1712_lyr2_9300_cg/configuring_ieee_802_1q_tunneling.html
 */
export const AccessExplicitMode: IRule = {
  id: 'NET-ACCESS-001',
  selector: 'interface',
  vendor: 'cisco-ios',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "switchport mode access" to explicitly configure access mode.',
  },
  check: (node: ConfigNode): RuleResult => {
    if (!isPhysicalPort(node.id) || isShutdown(node)) {
      return { passed: true, message: 'Not applicable.', ruleId: 'NET-ACCESS-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    if (lastChildArgs(node, ['switchport', 'access', 'vlan']) === undefined) {
      return { passed: true, message: 'No access VLAN is configured.', ruleId: 'NET-ACCESS-001', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const name = node.params.slice(1).join(' ');
    const mode = switchportModeOf(node);
    if (mode === undefined || mode.length === 0) {
      return {
        passed: false,
        message: `Interface "${name}" has access VLAN but no explicit mode. Add "switchport mode access".`,
        ruleId: 'NET-ACCESS-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    if (mode[0] === 'dynamic') {
      return {
        passed: false,
        message: `Interface "${name}" has an access VLAN but "switchport mode ${mode.join(' ')}", which can become a trunk. Use "switchport mode access".`,
        ruleId: 'NET-ACCESS-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return { passed: true, message: `Switchport mode is fixed (${mode.join(' ')}).`, ruleId: 'NET-ACCESS-001', nodeId: node.id, level: 'info', loc: node.loc };
  },
};

/**
 * NET-ACCESS-002: Ports set to access mode must use a VLAN other than VLAN 1
 *
 * Judges only ports with `switchport mode access`. A port in the default
 * dynamic mode is NET-ACCESS-001's finding.
 */
export const AccessVlanNotOne: IRule = {
  id: 'NET-ACCESS-002',
  selector: 'interface',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Network-Segmentation',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "switchport access vlan <non-1-vlan>" to assign proper VLAN.',
  },
  check: (node: ConfigNode): RuleResult => {
    if (!isPhysicalPort(node.id) || isShutdown(node)) {
      return { passed: true, message: 'Not applicable.', ruleId: 'NET-ACCESS-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    if (switchportModeOf(node)?.[0] !== 'access') {
      return { passed: true, message: 'Not set to access mode.', ruleId: 'NET-ACCESS-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const accessVlan = lastChildArgs(node, ['switchport', 'access', 'vlan']);
    const vlanNum = accessVlan?.[0];
    if (vlanNum === undefined) {
      return {
        passed: false,
        message: `Access port "${node.params.slice(1).join(' ')}" uses default VLAN 1. Configure explicit VLAN assignment.`,
        ruleId: 'NET-ACCESS-002',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    if (isDefaultVlan(vlanNum)) {
      return {
        passed: false,
        message: `Access port "${node.params.slice(1).join(' ')}" explicitly uses VLAN 1. Use a different VLAN.`,
        ruleId: 'NET-ACCESS-002',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return { passed: true, message: 'Access VLAN is not VLAN 1.', ruleId: 'NET-ACCESS-002', nodeId: node.id, level: 'info', loc: node.loc };
  },
};

/** Global lines that turn PortFast on for every nontrunking port. */
const PORTFAST_DEFAULT_FORMS = [
  ['spanning-tree', 'portfast', 'default'],
  ['spanning-tree', 'portfast', 'edge', 'default'],
] as const;

/** Global lines that turn BPDU guard on for every port in the PortFast state. */
const BPDUGUARD_DEFAULT_FORMS = [
  ['spanning-tree', 'portfast', 'bpduguard', 'default'],
  ['spanning-tree', 'portfast', 'edge', 'bpduguard', 'default'],
] as const;

/** Whether a `switchport mode` (the words after it) makes a trunk: `trunk` or `private-vlan trunk ...`. */
const isTrunkMode = (mode: readonly string[] | undefined): boolean =>
  mode?.[0] === 'trunk' || (mode?.[0] === 'private-vlan' && mode[1] === 'trunk');

/**
 * Whether a `switchport mode` is fixed and nontrunking: `access`,
 * `dot1q-tunnel`, `private-vlan host` or `promiscuous`. A port with no mode
 * line or a dynamic mode may or may not be trunking, so it is not.
 */
const isFixedNontrunkingMode = (mode: readonly string[] | undefined): boolean =>
  mode !== undefined && mode.length > 0 && mode[0] !== 'dynamic' && !isTrunkMode(mode);

/**
 * Where a port gets PortFast from, or undefined when it does not have it.
 *
 * Interface forms that turn it on: `spanning-tree portfast`, `... edge` and,
 * on any port, `... trunk` or `... edge trunk`; on a trunk port only the
 * `trunk` forms work. Any other `spanning-tree portfast` interface line
 * (`disable`, `network`) leaves it off. Without an interface line, a port in
 * a fixed nontrunking mode (see isFixedNontrunkingMode) gets PortFast from a
 * global `spanning-tree portfast [edge] default`, which covers nontrunking
 * ports.
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/lyr2/b_1712_lyr2_9300_cg/configuring_optional_spanning_tree_features.html
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960x/software/15-2_4_e/command_reference/b_1524e_consolidated_2960x_cr/b_1524e_consolidated_2960x_cr_chapter_0101.html
 */
const portfastSourceOf = (node: ConfigNode, context: Context | undefined): 'interface' | 'global' | undefined => {
  const mode = switchportModeOf(node);
  const args = lastChildArgs(node, ['spanning-tree', 'portfast']);
  if (args !== undefined) {
    const rest = args[0] === 'edge' ? args.slice(1) : args;
    const on = rest.length === 0 ? !isTrunkMode(mode) : rest.length === 1 && rest[0] === 'trunk';
    return on ? 'interface' : undefined;
  }
  return isFixedNontrunkingMode(mode) && hasGlobalStatement(context, PORTFAST_DEFAULT_FORMS) ? 'global' : undefined;
};

/**
 * NET-ACCESS-004: PortFast ports must have BPDU Guard
 *
 * BPDU guard is on with `spanning-tree bpduguard enable`, or, without an
 * interface line, from a global `spanning-tree portfast [edge] bpduguard
 * default`. `spanning-tree bpduguard disable` turns it off whatever the
 * global line says.
 */
export const AccessBpduGuard: IRule = {
  id: 'NET-ACCESS-004',
  selector: 'interface',
  vendor: 'cisco-ios',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "spanning-tree bpduguard enable" on PortFast-enabled ports.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isPhysicalPort(node.id) || isShutdown(node)) {
      return { passed: true, message: 'Not applicable.', ruleId: 'NET-ACCESS-004', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const portfast = portfastSourceOf(node, context);
    if (portfast === undefined) {
      return { passed: true, message: 'PortFast not enabled.', ruleId: 'NET-ACCESS-004', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const guard = lastChildArgs(node, ['spanning-tree', 'bpduguard'])?.[0];
    if (guard === 'enable') {
      return { passed: true, message: 'BPDU Guard enabled on PortFast port.', ruleId: 'NET-ACCESS-004', nodeId: node.id, level: 'info', loc: node.loc };
    }
    if (guard !== 'disable' && hasGlobalStatement(context, BPDUGUARD_DEFAULT_FORMS)) {
      return { passed: true, message: 'BPDU Guard applies from the global "spanning-tree portfast bpduguard default".', ruleId: 'NET-ACCESS-004', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const name = node.params.slice(1).join(' ');
    const from = portfast === 'global' ? ' (from the global "spanning-tree portfast default")' : '';
    const message =
      guard === 'disable'
        ? `Interface "${name}" has PortFast${from} but "spanning-tree bpduguard disable" turns BPDU Guard off. Use "spanning-tree bpduguard enable".`
        : `Interface "${name}" has PortFast${from} but no BPDU Guard. Add "spanning-tree bpduguard enable".`;
    return { passed: false, message, ruleId: 'NET-ACCESS-004', nodeId: node.id, level: 'warning', loc: node.loc };
  },
};

/**
 * NET-ACCESS-005: Access ports should have spanning-tree portfast enabled
 *
 * Judges ports whose last `switchport mode` line is `access`. PortFast is read
 * as NET-ACCESS-004 reads it (portfastSourceOf): an interface line that turns
 * it on, or the global `spanning-tree portfast [edge] default`.
 * `spanning-tree portfast disable` and `network` leave it off.
 *
 * Until 0.14.0 this was the JSON rule JSON-CISCO-002. A JSON rule's check
 * reads only the interface, so it could not see the global default; as a
 * TypeScript rule it was renamed (content/removed-rules.yaml records the old
 * id with this one as its replacement).
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/lyr2/b_1712_lyr2_9300_cg/configuring_optional_spanning_tree_features.html
 */
export const AccessPortfast: IRule = {
  id: 'NET-ACCESS-005',
  selector: 'interface',
  vendor: 'cisco-ios',
  category: 'Network-Segmentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'Access ports should have spanning-tree portfast enabled',
    remediation: "Add 'spanning-tree portfast' to access ports connected to end devices",
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isPhysicalPort(node.id) || isShutdown(node)) {
      return { passed: true, message: 'Not applicable.', ruleId: 'NET-ACCESS-005', nodeId: node.id, level: 'info', loc: node.loc };
    }

    if (switchportModeOf(node)?.[0] !== 'access') {
      return { passed: true, message: 'Not set to access mode.', ruleId: 'NET-ACCESS-005', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const portfast = portfastSourceOf(node, context);
    if (portfast === 'interface') {
      return { passed: true, message: 'PortFast is enabled on the interface.', ruleId: 'NET-ACCESS-005', nodeId: node.id, level: 'info', loc: node.loc };
    }
    if (portfast === 'global') {
      return { passed: true, message: 'PortFast applies from the global "spanning-tree portfast default".', ruleId: 'NET-ACCESS-005', nodeId: node.id, level: 'info', loc: node.loc };
    }

    return {
      passed: false,
      message: `Access port ${node.id} should have spanning-tree portfast enabled`,
      ruleId: 'NET-ACCESS-005',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
      remediation: "Add 'spanning-tree portfast' to access ports connected to end devices",
    };
  },
};

// ============================================================================
// VTP Rules
// ============================================================================

/**
 * NET-VLAN-004: VTP versions 1 and 2 only in transparent or off mode
 *
 * With VTP versions 1 and 2, a device that joins the domain with a higher
 * configuration revision number can erase the domain's VLANs; version 3 does
 * not erase them. Transparent and off modes disable VTP on the device, so a
 * `vtp version 1` or `2` line fails unless the last `vtp mode` line is
 * `transparent` or `off` (for VLANs). Without a `vtp version` line the rule
 * gives no finding. On NX-OS the default mode is not settled by Cisco's
 * guides: the Nexus 9000 10.5(x) default table gives transparent, and the
 * Nexus 7000 8.x page gives transparent in its table but server (for the VLAN
 * instance) in its text. So on NX-OS a missing `vtp mode` line is an `info`
 * finding that asks for an explicit mode; an explicit `server` or `client`
 * line is judged as on IOS.
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/lyr2-fwd/vlan/vlan-configuration-guide.pdf
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/105x/configuration/layer-2-switching/cisco-nexus-9000-series-nx-os-layer-2-switching-configuration-guide-105x/m-configuring-vtp.html
 * Source: https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus7000/sw/layer2/config/cisco_nexus7000_layer2switching_config_guide_8x/config_vtp.html
 */
export const VtpConfiguration: IRule = {
  id: 'NET-VLAN-004',
  selector: 'vtp',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Use VTP version 3 or transparent mode.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const words = wordsOf(node);
    if (words.length !== 3 || !startsWithWords(words, ['vtp', 'version'])) {
      return { passed: true, message: 'Not a VTP version line.', ruleId: 'NET-VLAN-004', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const version = words[2];
    if (version !== '1' && version !== '2') {
      return { passed: true, message: `VTP version ${version ?? ''} does not erase VLANs on a revision mismatch.`, ruleId: 'NET-VLAN-004', nodeId: node.id, level: 'info', loc: node.loc };
    }

    let mode: string[] | undefined;
    for (const statement of globalWordsOf(context)) {
      if (startsWithWords(statement, ['vtp', 'mode'])) mode = statement.slice(2);
    }
    if (mode === undefined && isNxosConfiguration(context)) {
      return {
        passed: false,
        message: `VTP version ${version} with no vtp mode line on NX-OS: Cisco's Nexus guides disagree on the default VTP mode (transparent on some platforms and releases, server on others), so whether the device takes VLAN updates is not known. Set "vtp mode transparent" (or "vtp mode off") explicitly.`,
        ruleId: 'NET-VLAN-004',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }
    const vtpOff = (mode?.[0] === 'transparent' || mode?.[0] === 'off') && (mode.length === 1 || (mode.length === 2 && mode[1] === 'vlan'));
    if (vtpOff) {
      return { passed: true, message: `VTP version ${version} with VTP mode ${mode?.[0] ?? ''}: the device does not take VLAN updates.`, ruleId: 'NET-VLAN-004', nodeId: node.id, level: 'info', loc: node.loc };
    }

    return {
      passed: false,
      message: `VTP version ${version} outside transparent or off mode: a device that joins with a higher revision number can erase the domain's VLANs. Use VTP version 3 or transparent mode.`,
      ruleId: 'NET-VLAN-004',
      nodeId: node.id,
      level: 'warning',
      loc: node.loc,
    };
  },
};

// ============================================================================
// Management Plane Rules
// ============================================================================

/**
 * NET-MGMT-001: VTY must use SSH only, no Telnet
 */
export const VtyNoTelnet: IRule = {
  id: 'NET-MGMT-001',
  selector: 'line vty',
  vendor: 'cisco-ios',
  category: 'Session-Management',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure "transport input ssh" under VTY lines.',
    security: {
      cwe: ['CWE-319'],
      cvssScore: 7.5,
    },
    tags: [
      { type: 'general', label: 'management' },
      { type: 'general', label: 'encryption' },
      { type: 'general', label: 'authentication' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    const transportCmd = getChildCommand(node, 'transport input');
    if (!transportCmd) {
      // The documented default differs by platform and release: Telnet on IOS XE
      // routers (ISR 4000, Catalyst 8500 guides), none on IOS XE SD-WAN. A missing
      // line is a warning; an explicit Telnet/all transport is an error.
      return {
        passed: false,
        message: 'VTY lines have no transport input; the default allows Telnet on many IOS/IOS XE releases. Configure "transport input ssh".',
        ruleId: 'NET-MGMT-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    const transportText = transportCmd.rawText;
    if (includesIgnoreCase(transportText, 'telnet') || includesIgnoreCase(transportText, 'all')) {
      return {
        passed: false,
        message: 'VTY allows Telnet. Configure "transport input ssh" only.',
        ruleId: 'NET-MGMT-001',
        nodeId: node.id,
        level: 'error',
        loc: transportCmd.loc,
      };
    }

    if (!includesIgnoreCase(transportText, 'ssh')) {
      return {
        passed: false,
        message: 'VTY transport does not include SSH. Configure "transport input ssh".',
        ruleId: 'NET-MGMT-001',
        nodeId: node.id,
        level: 'error',
        loc: transportCmd.loc,
      };
    }

    return { passed: true, message: 'VTY configured for SSH only.', ruleId: 'NET-MGMT-001', nodeId: node.id, level: 'info', loc: node.loc };
  },
};

/**
 * NET-MGMT-003: Exec-timeout must be configured (max 15 minutes)
 * An absent exec-timeout is the platform default: 10 minutes on IOS/IOS-XE
 * (passes), 30 minutes on NX-OS (fails). NX-OS writes `line vty` without a
 * line range, IOS always with one (`line vty 0 4`).
 */
export const VtyExecTimeout: IRule = {
  id: 'NET-MGMT-003',
  selector: 'line vty',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure "exec-timeout <minutes> <seconds>" with maximum 15 minutes.',
    security: {
      cwe: ['CWE-613'],
    },
    tags: [
      { type: 'general', label: 'session-management' },
      { type: 'general', label: 'timeout' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    const timeoutCmd = getChildCommand(node, 'exec-timeout');
    if (!timeoutCmd) {
      // Not shown in the running config when left at the default.
      if (/^line\s+vty\s*$/i.test(node.id)) {
        return {
          passed: false,
          message: 'VTY exec-timeout is not set; the NX-OS default is 30 minutes, which exceeds the maximum of 15 minutes.',
          ruleId: 'NET-MGMT-003',
          nodeId: node.id,
          level: 'warning',
          loc: node.loc,
        };
      }
      return { passed: true, message: 'Exec-timeout at the IOS default (10 minutes).', ruleId: 'NET-MGMT-003', nodeId: node.id, level: 'info', loc: node.loc };
    }

    // "exec-timeout <minutes> [<seconds>]": "exec-timeout 0 30" is a 30-second timeout.
    const minutes = parseInteger(timeoutCmd.params[1] ?? '');
    if (minutes === null) {
      return { passed: true, message: 'Exec-timeout configured.', ruleId: 'NET-MGMT-003', nodeId: node.id, level: 'info', loc: node.loc };
    }
    const seconds = parseInteger(timeoutCmd.params[2] ?? '0') ?? 0;
    const total = minutes * 60 + seconds;

    // A present but wrong exec-timeout is reported on its own line.
    if (total === 0) {
      return {
        passed: false,
        message: 'VTY exec-timeout is disabled (0). Configure a timeout (max 15 minutes).',
        ruleId: 'NET-MGMT-003',
        nodeId: timeoutCmd.id,
        level: 'warning',
        loc: timeoutCmd.loc,
      };
    }

    if (total > 15 * 60) {
      const unit = (n: number, word: string): string => `${n} ${word}${n === 1 ? '' : 's'}`;
      const value = seconds > 0 ? `${unit(minutes, 'minute')} ${unit(seconds, 'second')}` : unit(minutes, 'minute');
      return {
        passed: false,
        message: `VTY exec-timeout of ${value} exceeds maximum 15 minutes.`,
        ruleId: 'NET-MGMT-003',
        nodeId: timeoutCmd.id,
        level: 'warning',
        loc: timeoutCmd.loc,
      };
    }

    return { passed: true, message: 'Exec-timeout configured within limits.', ruleId: 'NET-MGMT-003', nodeId: node.id, level: 'info', loc: node.loc };
  },
};

/**
 * NET-MGMT-005: HTTP/HTTPS server must be disabled
 */
export const NoHttpServer: IRule = {
  id: 'NET-MGMT-005',
  selector: 'ip http',
  vendor: 'cisco-ios',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure "no ip http server" and "no ip http secure-server".',
    security: {
      cwe: ['CWE-284'],
    },
    tags: [
      { type: 'general', label: 'management' },
      { type: 'general', label: 'web-interface' },
      { type: 'general', label: 'hardening' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const cmd = node.id;

    if (cmd.toLowerCase() === 'ip http server') {
      return {
        passed: false,
        message: 'HTTP server is enabled. Disable with "no ip http server".',
        ruleId: 'NET-MGMT-005',
        nodeId: maskSecretLine(node, context),
        level: 'warning',
        loc: node.loc,
      };
    }

    if (cmd.toLowerCase() === 'ip http secure-server') {
      return {
        passed: false,
        message: 'HTTPS server is enabled. Disable with "no ip http secure-server".',
        ruleId: 'NET-MGMT-005',
        nodeId: maskSecretLine(node, context),
        level: 'warning',
        loc: node.loc,
      };
    }

    return { passed: true, message: 'HTTP check passed.', ruleId: 'NET-MGMT-005', nodeId: maskSecretLine(node, context), level: 'info', loc: node.loc };
  },
};

// ============================================================================
// Routing Protocol Rules
// ============================================================================

// ---- OSPF readers -----------------------------------------------------------
//
// Cisco's OSPF command reference: a `network <address> <wildcard> area <id>`
// statement enables OSPF on an interface whose primary address it covers (the
// wildcard bits are ignored); a statement that covers only a secondary address
// does not. An interface type set with `ip ospf authentication ...` overrides
// the area's `area <id> authentication [message-digest]`; without one, the
// area's type applies, and the area default is no authentication.

/** An interface's IPv4 addresses: the primary (the last `ip address` line without `secondary`) and the secondaries. */
interface InterfaceAddresses {
  primary: number | null;
  secondaries: number[];
}

const interfaceAddresses = (iface: ConfigNode): InterfaceAddresses => {
  let primary: number | null = null;
  const secondaries: number[] = [];
  for (const child of iface.children) {
    const words = wordsOf(child);
    if (words[0] !== 'ip' || words[1] !== 'address') continue;
    const text = child.params[2];
    const ip = text ? parseIp(text) : null;
    if (ip === null) continue;
    if (words.includes('secondary')) secondaries.push(ip);
    else primary = ip;
  }
  return { primary, secondaries };
};

/** Whether `network <address> <wildcard>` covers `ip`: equal in every bit the wildcard does not set. */
const networkCovers = (address: number, wildcard: number, ip: number): boolean =>
  ((ip | wildcard) >>> 0) === ((address | wildcard) >>> 0);

/** An OSPF area id in dotted form: `0` and `0.0.0.0` are the same area. */
const ospfAreaId = (text: string): string => {
  if (!/^\d+$/.test(text)) return text.toLowerCase();
  return numToIp(Number(text) >>> 0);
};

/** How an area authenticates (`area <id> authentication [message-digest]`). */
type OspfAreaAuth = 'plain' | 'message-digest';

/**
 * One `router ospf <process>` section: its `network` statements, area
 * authentication and passive interfaces (`passive-interface <name>`, or
 * `passive-interface default` with `no passive-interface <name>` for the
 * interfaces that form adjacencies). Interface names are lower case.
 */
interface OspfProcess {
  process: string;
  /** The VRF of `router ospf <process> vrf <name>`, or '' for the global routing table. */
  vrf: string;
  networks: { address: number; wildcard: number; area: string }[];
  areaAuth: Map<string, OspfAreaAuth>;
  passiveDefault: boolean;
  passive: Set<string>;
  notPassive: Set<string>;
}

/** Whether `iface` is passive in `process`: OSPF sends no hellos on it, so it forms no adjacency. */
const isOspfPassive = (process: OspfProcess, iface: ConfigNode): boolean => {
  const name = interfaceLabel(iface).toLowerCase();
  return process.passiveDefault ? !process.notPassive.has(name) : process.passive.has(name);
};

/** What the OSPF readers need from a whole configuration. */
interface OspfIndex {
  /** The top-level `router ospf` (OSPFv2) sections, in order. */
  processes: OspfProcess[];
  /** Whether any top-level OSPF section exists: `router ospf`, `router ospfv3` or `ipv6 router ospf`. */
  anyOspfSection: boolean;
  /** Top-level interfaces by lower-case name, for `ip unnumbered <name>`. */
  interfaces: Map<string, ConfigNode>;
}

const ospfFact = defineFact('cisco-ios/ospf', (doc): OspfIndex => {
  const top = doc.topLevel();
  const index: OspfIndex = { processes: [], anyOspfSection: false, interfaces: new Map() };
  for (const section of top) {
    const header = wordsOf(section);
    if (header[0] === 'interface' && header[1]) {
      index.interfaces.set(interfaceLabel(section).toLowerCase(), section);
      continue;
    }
    if (
      (header[0] === 'router' && (header[1] === 'ospf' || header[1] === 'ospfv3')) ||
      (header[0] === 'ipv6' && header[1] === 'router' && header[2] === 'ospf')
    ) {
      index.anyOspfSection = true;
    }
    const process = header[2];
    if (header[0] !== 'router' || header[1] !== 'ospf' || !process) continue;
    const vrf = header[3] === 'vrf' ? (section.params[4] ?? '') : '';
    const entry: OspfProcess = { process, vrf, networks: [], areaAuth: new Map(), passiveDefault: false, passive: new Set(), notPassive: new Set() };
    for (const child of section.children) {
      const words = wordsOf(child);
      if (words[0] === 'network' && words[3] === 'area' && words[4]) {
        const address = parseIp(child.params[1] ?? '');
        const wildcard = parseIp(child.params[2] ?? '');
        if (address !== null && wildcard !== null) {
          entry.networks.push({ address, wildcard, area: ospfAreaId(words[4]) });
        }
      } else if (words[0] === 'area' && words[1] && words[2] === 'authentication') {
        entry.areaAuth.set(ospfAreaId(words[1]), words[3] === 'message-digest' ? 'message-digest' : 'plain');
      } else if (words[0] === 'passive-interface' && words[1]) {
        if (words[1] === 'default') entry.passiveDefault = true;
        else entry.passive.add(words.slice(1).join(' '));
      } else if (words[0] === 'no' && words[1] === 'passive-interface' && words[2]) {
        entry.notPassive.add(words.slice(2).join(' '));
      }
    }
    index.processes.push(entry);
  }
  return index;
});

/** The OSPF index of the configuration; an empty one without a syntax tree. */
const ospfIndexOf = (context: Context | undefined): OspfIndex =>
  documentOf(context)?.memo(ospfFact) ?? { processes: [], anyOspfSection: false, interfaces: new Map() };

/**
 * The address a `network` statement is matched against: the interface's
 * primary address, or for `ip unnumbered <name>` the primary address of the
 * named interface, which the unnumbered interface borrows (Cisco's OSPF
 * database example 47860 runs OSPF over such a serial link).
 */
const ospfMatchAddress = (iface: ConfigNode, index: OspfIndex): number | null => {
  const { primary } = interfaceAddresses(iface);
  if (primary !== null) return primary;
  for (const child of iface.children) {
    const words = wordsOf(child);
    if (words[0] !== 'ip' || words[1] !== 'unnumbered' || !words[2]) continue;
    const lender = index.interfaces.get(child.params.slice(2).join(' ').toLowerCase());
    return lender ? interfaceAddresses(lender).primary : null;
  }
  return null;
};

/**
 * The VRF an interface forwards in: the name of its `vrf forwarding <name>`
 * or `ip vrf forwarding <name>` line (VRF names are case-sensitive), or ''
 * for the global routing table. An `ip unnumbered` interface is in the VRF of
 * its own line, whatever the VRF of the interface it borrows the address from.
 */
const interfaceVrf = (iface: ConfigNode): string => {
  let vrf = '';
  for (const child of iface.children) {
    const words = wordsOf(child);
    if (words[0] === 'vrf' && words[1] === 'forwarding' && child.params[2]) vrf = child.params[2];
    else if (words[0] === 'ip' && words[1] === 'vrf' && words[2] === 'forwarding' && child.params[3]) vrf = child.params[3];
  }
  return vrf;
};

/**
 * The OSPF process and area an interface is in: `ip ospf <process> area <id>`
 * on the interface (which supersedes `network` statements), else the
 * `network` statement that covers its address (see ospfMatchAddress).
 * Undefined when it is in neither.
 *
 * A `network` statement only reaches interfaces of its process's routing
 * table. Cisco's OSPF command reference gives `router ospf <id> vrf <name>`
 * to tie a process to one VRF, and the MPLS Multi-VRF (VRF-Lite) guide gives
 * each VRF its own interfaces and its own routing tables, with the interface
 * put in a VRF by `ip vrf forwarding`. So a process without `vrf` matches
 * only interfaces in the global table, and a process with `vrf <name>` only
 * interfaces with that VRF's forwarding line.
 *
 * Where statements overlap, the OSPF command reference says the earliest
 * statement in the list decides the area. IOS is reported to sort that list
 * from the most specific statement down (ipspace.net; no Cisco page says so),
 * which makes the earliest match the narrowest wildcard. Taking the narrowest
 * (the first one on a tie) gives that answer for text in any order.
 */
const ospfMembership = (
  iface: ConfigNode,
  index: OspfIndex
): { process: string; area: string } | undefined => {
  for (const child of iface.children) {
    const words = wordsOf(child);
    if (words[0] === 'ip' && words[1] === 'ospf' && words[2] && /^\d+$/.test(words[2]) && words[3] === 'area' && words[4]) {
      return { process: words[2], area: ospfAreaId(words[4]) };
    }
  }
  const primary = ospfMatchAddress(iface, index);
  if (primary === null) return undefined;
  const vrf = interfaceVrf(iface);
  let best: { process: string; area: string; hostBits: number } | undefined;
  for (const p of index.processes) {
    if (p.vrf !== vrf) continue;
    for (const n of p.networks) {
      if (!networkCovers(n.address, n.wildcard, primary)) continue;
      const hostBits = n.wildcard.toString(2).replace(/0/g, '').length;
      if (!best || hostBits < best.hostBits) best = { process: p.process, area: n.area, hostBits };
    }
  }
  return best && { process: best.process, area: best.area };
};

/**
 * NET-ROUTE-001: OSPF must have router-id configured
 *
 * Judges `router ospf`, `router ospfv3` and `ipv6 router ospf` sections. On
 * NX-OS, each `vrf <name>` section inside a process sets its routing
 * parameters on its own, so it is judged for its own `router-id`.
 */
export const OspfRouterId: IRule = {
  id: 'NET-ROUTE-001',
  selector: 'router ospf',
  selectors: ['ipv6 router ospf'],
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "router-id <ip-address>" under the OSPF process, and under each of its NX-OS "vrf" sections.',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const header = wordsOf(node);
    const ipv6 = header[0] === 'ipv6';
    // The `ipv6 router ospf` selector also meets the NX-OS interface command
    // `ipv6 router ospfv3 <tag> area <id>`, which is not a process.
    if (ipv6 && (header[1] !== 'router' || header[2] !== 'ospf')) return [];
    const process = `${ipv6 ? 'IPv6 ' : ''}OSPF process "${node.params.slice(ipv6 ? 3 : 2).join(' ')}"`;
    const findings: RuleResult[] = [];
    if (!hasChildCommand(node, 'router-id')) {
      findings.push(offenderResult('NET-ROUTE-001', node, `${process} missing explicit router-id.`, 'warning'));
    }
    for (const child of node.children) {
      const words = wordsOf(child);
      const vrf = child.params[1];
      if (words[0] !== 'vrf' || !vrf) continue;
      if (!hasChildCommand(child, 'router-id')) {
        findings.push(offenderResult('NET-ROUTE-001', child, `${process} VRF "${vrf}" missing explicit router-id.`, 'warning'));
      }
    }
    if (findings.length > 0) return findings;

    return { passed: true, message: 'OSPF router-id is configured.', ruleId: 'NET-ROUTE-001', nodeId: node.id, level: 'info', loc: node.loc };
  },
};

/**
 * NET-ROUTE-006: BGP must have router-id configured
 */
export const BgpRouterId: IRule = {
  id: 'NET-ROUTE-006',
  selector: 'router bgp',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "bgp router-id <ip-address>" (IOS) or "router-id <ip-address>" (NX-OS) under the BGP process.',
  },
  check: (node: ConfigNode): RuleResult => {
    // IOS: "bgp router-id <ip>"; NX-OS: "router-id <ip>".
    if (!hasChildCommand(node, 'bgp router-id') && !hasChildCommand(node, 'router-id')) {
      return {
        passed: false,
        message: `BGP AS "${node.params.slice(2).join(' ')}" missing explicit router-id.`,
        ruleId: 'NET-ROUTE-006',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return { passed: true, message: 'BGP router-id is configured.', ruleId: 'NET-ROUTE-006', nodeId: node.id, level: 'info', loc: node.loc };
  },
};

/**
 * NET-ROUTE-005: BGP all neighbors shutdown detection
 */
export const BgpAllNeighborsShutdown: IRule = {
  id: 'NET-ROUTE-005',
  selector: 'router bgp',
  vendor: 'cisco-ios',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable at least one BGP neighbor or remove unused BGP configuration.',
  },
  check: (node: ConfigNode): RuleResult => {
    // Statements by their words: `neighbor <x> remote-as <as>` and
    // `neighbor <x> shutdown`. `neighbor <x> shutdown graceful <seconds> ...`
    // keeps the session up while it drains; IOS XE writes the plain
    // `neighbor <x> shutdown` when the timer expires, so only that counts.
    const neighborIps = new Set<string>();
    const shutdownNeighbors = new Set<string>();

    for (const child of node.children) {
      const words = wordsOf(child);
      const neighborIp = child.params[1];
      if (words[0] !== 'neighbor' || !neighborIp) continue;
      if (words[2] === 'remote-as') neighborIps.add(neighborIp);
      if (words[2] === 'shutdown' && words[3] !== 'graceful') shutdownNeighbors.add(neighborIp);
    }

    if (neighborIps.size === 0) {
      return { passed: true, message: 'No BGP neighbors configured.', ruleId: 'NET-ROUTE-005', nodeId: node.id, level: 'info', loc: node.loc };
    }

    let allShutdown = true;
    for (const ip of neighborIps) {
      if (!shutdownNeighbors.has(ip)) {
        allShutdown = false;
        break;
      }
    }

    if (allShutdown && neighborIps.size > 0) {
      return {
        passed: false,
        message: `BGP AS "${node.params.slice(2).join(' ')}" has all ${neighborIps.size} neighbor(s) shutdown. BGP is effectively inactive.`,
        ruleId: 'NET-ROUTE-005',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return { passed: true, message: 'BGP has active neighbors.', ruleId: 'NET-ROUTE-005', nodeId: node.id, level: 'info', loc: node.loc };
  },
};

/**
 * NET-OSPF-001: OSPF network statements must match a configured interface
 */
export const OspfNetworkBestPractice: IRule = {
  id: 'NET-OSPF-001',
  selector: 'router ospf',
  vendor: 'cisco-ios',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation:
      'Remove or correct network statements that match no interface address. A 0.0.0.0 wildcard on the interface IP (e.g., "network 10.0.0.1 0.0.0.0 area 0") makes the intent explicit.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    // Only a primary address enables OSPF on an interface; secondaries are
    // kept to name them in the message.
    const interfaceIps = new Set<number>();
    const secondaryIps = new Set<number>();
    const collectInterfaceIps = (nodes: ConfigNode[]) => {
      for (const n of nodes) {
        if (startsWithIgnoreCase(n.id, 'interface')) {
          const { primary, secondaries } = interfaceAddresses(n);
          if (primary !== null) interfaceIps.add(primary);
          for (const ip of secondaries) secondaryIps.add(ip);
        }
        if (n.children.length > 0) {
          collectInterfaceIps(n.children);
        }
      }
    };

    const ast = context.getAst?.();
    if (ast) {
      collectInterfaceIps(ast);
    }

    const networkStatements = node.children.filter((child) =>
      startsWithIgnoreCase(child.id.trim(), 'network')
    );

    if (networkStatements.length === 0) {
      return {
        passed: true,
        message: 'No network statements found in OSPF configuration.',
        ruleId: 'NET-OSPF-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    const findings: RuleResult[] = [];

    for (const netStmt of networkStatements) {
      const params = netStmt.params;
      const networkIpStr = params[1];
      const wildcardStr = params[2];

      if (!networkIpStr || !wildcardStr) {
        findings.push(offenderResult('NET-OSPF-001', netStmt, `Incomplete network statement "${netStmt.rawText.trim()}".`, 'warning'));
        continue;
      }

      const networkIp = parseIp(networkIpStr);
      const wildcard = parseIp(wildcardStr);

      if (networkIp === null) {
        findings.push(offenderResult('NET-OSPF-001', netStmt, `Invalid IP address "${networkIpStr}".`, 'warning'));
        continue;
      }

      if (wildcard === null) {
        findings.push(offenderResult('NET-OSPF-001', netStmt, `Invalid wildcard mask "${wildcardStr}".`, 'warning'));
        continue;
      }

      // A wildcard wider than 0.0.0.0 is a normal design choice and is not
      // reported; only statements that match no primary address are.
      if (interfaceIps.size + secondaryIps.size === 0) continue;
      const matchesPrimary = [...interfaceIps].some((ip) => networkCovers(networkIp, wildcard, ip));
      if (matchesPrimary) continue;
      const secondary = [...secondaryIps].find((ip) => networkCovers(networkIp, wildcard, ip));
      if (secondary !== undefined) {
        findings.push(offenderResult('NET-OSPF-001', netStmt, `Network "${networkIpStr} ${wildcardStr}" covers only the secondary address ${numToIp(secondary)}, which does not enable OSPF on its interface.`, 'warning'));
      } else if (wildcard === 0) {
        findings.push(offenderResult('NET-OSPF-001', netStmt, `Network IP "${networkIpStr}" does not match any configured interface IP address.`, 'warning'));
      } else {
        findings.push(offenderResult('NET-OSPF-001', netStmt, `Network "${networkIpStr} ${wildcardStr}" does not match any configured interface subnet.`, 'warning'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'OSPF network statements follow best practices.',
      ruleId: 'NET-OSPF-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// ============================================================================
// SNMP Security Rules
// ============================================================================

/**
 * NET-SNMP-002: No default SNMP community strings (public/private)
 */
export const SnmpNoDefaultCommunity: IRule = {
  id: 'NET-SNMP-002',
  selector: 'snmp-server community',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Use complex, non-default SNMP community strings. Preferably migrate to SNMPv3.',
    security: {
      cwe: ['CWE-798'],
      cvssScore: 9.8,
    },
    tags: [
      { type: 'general', label: 'snmp' },
      { type: 'general', label: 'default-credentials' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    const community = node.params[2]?.toLowerCase();

    if (community === 'public' || community === 'private') {
      return {
        passed: false,
        message: `Default SNMP community string "${community}" detected. Use a complex string.`,
        ruleId: 'NET-SNMP-002',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return { passed: true, message: 'SNMP community is not default.', ruleId: 'NET-SNMP-002', nodeId: node.id, level: 'info', loc: node.loc };
  },
};

/**
 * True when an `snmp-server community <name> ...` line is read-write. The access keyword is the first `ro` or `rw` word; the values of
 * `view`, `group`, `ipv6` and the NX-OS ACL keywords are names (a view or ACL
 * called `rw` is not the access), and the community name is skipped. A
 * community named `rwsnmpcom` is no longer reported, as the earlier substring
 * test did.
 */
const isSnmpReadWrite = (node: ConfigNode): boolean => {
  const words = node.params.slice(3).map((w) => w.toLowerCase());
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    if (w === 'rw') return true;
    if (w === 'ro') return false;
    if (w === 'view' || w === 'group' || w === 'ipv6' || w === 'use-acl' || w === 'use-ipv4acl' || w === 'use-ipv6acl') i++;
  }
  return false;
};

/**
 * NET-SNMP-004: SNMP RW access should be avoided
 *
 * Read-write means the word `rw` after the community name (IOS and NX-OS
 * `snmp-server community <name> [ro | rw]`); NX-OS `group network-admin` is not judged.
 */
export const SnmpNoRwAccess: IRule = {
  id: 'NET-SNMP-004',
  selector: 'snmp-server community',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Remove SNMP RW access unless specifically required. Use RO for monitoring. On NX-OS, use "ro" or "group network-operator".',
    security: {
      cwe: ['CWE-284'],
      cvssScore: 7.5,
    },
    tags: [
      { type: 'general', label: 'snmp' },
      { type: 'general', label: 'access-control' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    if (isSnmpReadWrite(node)) {
      return {
        passed: false,
        message: 'SNMP RW (write) access is configured. This is a security risk.',
        ruleId: 'NET-SNMP-004',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return { passed: true, message: 'This SNMP community line does not use the "rw" keyword.', ruleId: 'NET-SNMP-004', nodeId: node.id, level: 'info', loc: node.loc };
  },
};

// ============================================================================
// CDP/LLDP Rules
// ============================================================================

/**
 * Global CDP/LLDP state, read from the top-level statements (looking through
 * the synthetic virtual_root wrapper). IOS and NX-OS spell it differently, and
 * the rules cover both, so the platform is inferred from NX-OS-only top-level
 * statements (`feature <name>`, `vrf context`, `vdc`, and the markers shared
 * with vendor detection: `switchname`, `copp profile`, `nxapi`, `userpassphrase`,
 * `password strength-check`, a `version n.n(n)` line). Sources:
 * docs/vendor-defaults.md.
 */
interface GlobalStatements {
  /** Trimmed, lower-case statement text, as the CDP, LLDP and NX-OS readers compare it. */
  statements: Set<string>;
  /** The same statements as lower-case words, in order (spaces and tabs collapsed; see globalWordsOf). */
  words: string[][];
  nxos: boolean;
}
const globalStatementsFact = defineFact('cisco-ios/global-statements', (doc): GlobalStatements => {
  const statements = new Set<string>();
  const words: string[][] = [];
  let nxos = false;
  for (const n of doc.topLevel()) {
    words.push(wordsOf(n));
    const id = n.id.trim().toLowerCase();
    statements.add(id);
    if (/^(feature\s|vrf context\s|vdc\s)/.test(id) || NXOS_STATEMENT_MARKERS.some((m) => m.test(id))) nxos = true;
  }
  // Explicit IOS statements win: "cdp run" / "lldp run" (with or without "no")
  // do not exist on NX-OS, so a top-level "feature <x>" line on such a config
  // does not make it NX-OS.
  if (
    statements.has('lldp run') ||
    statements.has('no lldp run') ||
    statements.has('cdp run') ||
    statements.has('no cdp run')
  ) {
    nxos = false;
  }
  return { statements, words, nxos };
});

/**
 * Whether an interface is administratively down, for rules that judge only
 * interfaces in service. IOS: a `shutdown` line. NX-OS (read from the
 * configuration, see globalStatementsFact): an Ethernet or Vlan interface is down
 * unless it has `no shutdown` (isNxosInterfaceEnabled). Without a syntax tree
 * it is the IOS reading.
 */
const isAdminDown = (node: ConfigNode, context: Context | undefined): boolean =>
  isNxosConfiguration(context) ? !isNxosInterfaceEnabled(node) : isShutdown(node);

/** Whether the configuration is NX-OS (see globalStatementsFact); without a syntax tree it is not. */
const isNxosConfiguration = (context: Context | undefined): boolean =>
  documentOf(context)?.memo(globalStatementsFact).nxos ?? false;

/** IOS: top-level "no cdp run". NX-OS: top-level "no cdp enable". */
const isCdpDisabledGlobally = (context: Context | undefined): boolean => {
  const doc = documentOf(context);
  if (!doc) return false;
  const { statements, nxos } = doc.memo(globalStatementsFact);
  return statements.has(nxos ? 'no cdp enable' : 'no cdp run');
};

/**
 * 'off': certain (IOS "no lldp run"; NX-OS without "feature lldp").
 * 'on': IOS "lldp run"; NX-OS "feature lldp".
 * 'unknown': IOS with neither line. The default is off on some platforms and
 * on on others (Catalyst 9500 vs IE3500), so the state cannot be inferred.
 */
const lldpGlobalState = (context: Context | undefined): 'on' | 'off' | 'unknown' => {
  const doc = documentOf(context);
  if (!doc) return 'unknown';
  const { statements, nxos } = doc.memo(globalStatementsFact);
  if (nxos) return statements.has('feature lldp') ? 'on' : 'off';
  if (statements.has('no lldp run')) return 'off';
  return statements.has('lldp run') ? 'on' : 'unknown';
};

const LLDP_UNKNOWN_NOTE =
  ' LLDP is not configured globally ("lldp run" or "no lldp run" is absent), and whether it is on by default depends on the platform (off on the Catalyst 9500, on on the Cisco IE3500): check your platform.';

/**
 * NET-SVC-005: CDP should be disabled on external-facing and endpoint ports
 */
export const CdpDisabledOnExternal: IRule = {
  id: 'NET-SVC-005',
  selector: 'interface',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Add "no cdp enable" on external-facing and user endpoint interfaces.',
    security: {
      cwe: ['CWE-200'],
    },
    tags: [
      { type: 'general', label: 'information-disclosure' },
      { type: 'general', label: 'cdp' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isPhysicalPort(node.id) || isShutdown(node)) {
      return { passed: true, message: 'Not applicable.', ruleId: 'NET-SVC-005', nodeId: node.id, level: 'info', loc: node.loc };
    }

    if (isCdpDisabledGlobally(context)) {
      return { passed: true, message: 'CDP is disabled globally.', ruleId: 'NET-SVC-005', nodeId: node.id, level: 'info', loc: node.loc };
    }

    if (isPhoneOrAP(node)) {
      const desc = getChildCommand(node, 'description');
      const descText = desc?.rawText.toLowerCase() || '';
      if (descText.includes('aruba')) {
        if (!hasChildCommand(node, 'no cdp enable')) {
          return {
            passed: false,
            message: `Aruba AP port "${node.params.slice(1).join(' ')}" should have CDP disabled. Add "no cdp enable".`,
            ruleId: 'NET-SVC-005',
            nodeId: node.id,
            level: 'warning',
            loc: node.loc,
          };
        }
      }
      return { passed: true, message: 'CDP allowed for phone/Cisco AP.', ruleId: 'NET-SVC-005', nodeId: node.id, level: 'info', loc: node.loc };
    }

    if (isExternalFacing(node)) {
      if (!hasChildCommand(node, 'no cdp enable')) {
        return {
          passed: false,
          message: `External interface "${node.params.slice(1).join(' ')}" should have CDP disabled. Add "no cdp enable".`,
          ruleId: 'NET-SVC-005',
          nodeId: node.id,
          level: 'warning',
          loc: node.loc,
        };
      }
    }

    if (isEndpointPort(node) && !isPhoneOrAP(node)) {
      if (!hasChildCommand(node, 'no cdp enable')) {
        return {
          passed: false,
          message: `Endpoint port "${node.params.slice(1).join(' ')}" should have CDP disabled. Add "no cdp enable".`,
          ruleId: 'NET-SVC-005',
          nodeId: node.id,
          level: 'warning',
          loc: node.loc,
        };
      }
    }

    return { passed: true, message: 'CDP configuration is appropriate.', ruleId: 'NET-SVC-005', nodeId: node.id, level: 'info', loc: node.loc };
  },
};

/** The message of an interface the description-based rules do not judge, with the words they read. */
const notJudgedMessage = (words: readonly string[]): string =>
  `Not judged: the description does not mark this interface as WAN or external (words: ${words.join(', ')})`;

/** Description words that mark an external-facing port for NET-SVC-006 (see isExternalFacing in the core helpers). */
const LLDP_EXTERNAL_WORDS = ['wan', 'external', 'internet', 'isp', 'dmz', 'perimeter'] as const;

/**
 * NET-SVC-006: LLDP should be disabled on interfaces described as external-facing and on endpoint ports
 */
export const LldpDisabledOnExternal: IRule = {
  id: 'NET-SVC-006',
  selector: 'interface',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Add "no lldp transmit" and "no lldp receive" on external-facing and user endpoint interfaces.',
    security: {
      cwe: ['CWE-200'],
    },
    tags: [
      { type: 'general', label: 'information-disclosure' },
      { type: 'general', label: 'lldp' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (!isPhysicalPort(node.id) || isShutdown(node)) {
      return { passed: true, message: 'Not applicable.', ruleId: 'NET-SVC-006', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const globalState = lldpGlobalState(context);
    if (globalState === 'off') {
      return { passed: true, message: 'LLDP is disabled globally.', ruleId: 'NET-SVC-006', nodeId: node.id, level: 'info', loc: node.loc };
    }
    const unknown = globalState === 'unknown';
    const level = unknown ? 'info' : 'warning';
    const note = unknown ? LLDP_UNKNOWN_NOTE : '';

    if (isPhoneOrAP(node)) {
      const desc = getChildCommand(node, 'description');
      const descText = desc?.rawText.toLowerCase() || '';
      if (descText.includes('cisco-ap')) {
        const noLldpTx = hasChildCommand(node, 'no lldp transmit');
        const noLldpRx = hasChildCommand(node, 'no lldp receive');
        if (!noLldpTx || !noLldpRx) {
          return {
            passed: false,
            message: `Cisco AP port "${node.params.slice(1).join(' ')}" should have LLDP disabled. Add "no lldp transmit" and "no lldp receive".${note}`,
            ruleId: 'NET-SVC-006',
            nodeId: node.id,
            level,
            loc: node.loc,
          };
        }
      }
      return { passed: true, message: 'LLDP allowed for phone/Aruba AP.', ruleId: 'NET-SVC-006', nodeId: node.id, level: 'info', loc: node.loc };
    }

    if (isExternalFacing(node)) {
      const noLldpTx = hasChildCommand(node, 'no lldp transmit');
      const noLldpRx = hasChildCommand(node, 'no lldp receive');
      if (!noLldpTx || !noLldpRx) {
        return {
          passed: false,
          message: `External interface "${node.params.slice(1).join(' ')}" should have LLDP disabled.${note}`,
          ruleId: 'NET-SVC-006',
          nodeId: node.id,
          level,
          loc: node.loc,
        };
      }
    }

    if (isEndpointPort(node) && !isPhoneOrAP(node)) {
      const noLldpTx = hasChildCommand(node, 'no lldp transmit');
      const noLldpRx = hasChildCommand(node, 'no lldp receive');
      if (!noLldpTx || !noLldpRx) {
        return {
          passed: false,
          message: `Endpoint port "${node.params.slice(1).join(' ')}" should have LLDP disabled.${note}`,
          ruleId: 'NET-SVC-006',
          nodeId: node.id,
          level,
          loc: node.loc,
        };
      }
    }

    if (!isExternalFacing(node) && !isEndpointPort(node)) {
      return {
        passed: true,
        message: `${notJudgedMessage(LLDP_EXTERNAL_WORDS)} and it is not an endpoint port.`,
        ruleId: 'NET-SVC-006',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    return { passed: true, message: 'LLDP configuration is appropriate.', ruleId: 'NET-SVC-006', nodeId: node.id, level: 'info', loc: node.loc };
  },
};

// ============================================================================
// FHRP Rules
// ============================================================================

/** `standby` keywords that set the interface, not a group (`standby version 2`, `standby use-bia`, ...). */
const HSRP_INTERFACE_WORDS = new Set(['version', 'use-bia', 'delay', 'redirect', 'redirects', 'bfd', 'mac-refresh']);

/**
 * NET-FHRP-002: HSRP/VRRP must have authentication configured
 *
 * Judges each HSRP group on an interface for its own authentication line.
 * A group is `standby [<n>] <keyword> ...` (no number is group 0); it is
 * active once it has a `standby [<n>] ip [<address>]` or `standby [<n>] ipv6`
 * line. Each active group without a `standby [<n>] authentication` line is a
 * finding at the group's first line. Whether the authentication is MD5 is
 * CISCO-CTRL-003's finding.
 */
export const FhrpAuthentication: IRule = {
  id: 'NET-FHRP-002',
  selector: 'interface',
  vendor: 'cisco-ios',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "standby <group> authentication md5 key-string <key>" for HSRP.',
    security: {
      cwe: ['CWE-306'],
    },
    tags: [
      { type: 'general', label: 'fhrp' },
      { type: 'general', label: 'authentication' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const groups = new Map<number, { first: ConfigNode; active: boolean; authenticated: boolean }>();
    for (const child of node.children) {
      const words = wordsOf(child);
      if (words[0] !== 'standby' || !words[1]) continue;
      const numbered = /^\d+$/.test(words[1]);
      const keyword = numbered ? words[2] : words[1];
      if (!keyword || HSRP_INTERFACE_WORDS.has(keyword)) continue;
      const number = numbered ? Number(words[1]) : 0;
      const group = groups.get(number) ?? { first: child, active: false, authenticated: false };
      if (keyword === 'ip' || keyword === 'ipv6') group.active = true;
      if (keyword === 'authentication') group.authenticated = true;
      groups.set(number, group);
    }

    const active = [...groups].filter(([, g]) => g.active);
    if (active.length === 0) {
      return { passed: true, message: 'No HSRP configured.', ruleId: 'NET-FHRP-002', nodeId: node.id, level: 'info', loc: node.loc };
    }

    const findings = active
      .filter(([, g]) => !g.authenticated)
      .map(([number, g]) =>
        offenderResult(
          'NET-FHRP-002',
          g.first,
          `HSRP group ${number} on interface "${interfaceLabel(node)}" has no authentication line, so it uses the default text string. Configure "standby ${number} authentication md5 key-string <key>".`,
          'warning'
        )
      );
    if (findings.length > 0) return findings;

    return { passed: true, message: 'HSRP has authentication configured.', ruleId: 'NET-FHRP-002', nodeId: node.id, level: 'info', loc: node.loc };
  },
};

// ============================================================================
// Service Hardening Rules
// ============================================================================

/**
 * A top-level line that Cisco IOS and IOS XE print in a running
 * configuration and the IOS-like dialects do not: `version <major>.<minor>`
 * (NX-OS adds a release in parentheses, ASA writes `ASA Version`),
 * `boot-start-marker`, or `service timestamps`. Rules that report an IOS
 * default the configuration does not print need one, so that a file only
 * guessed to be IOS (an ASA, IOS XR or other export detected with low
 * confidence) is not reported for a default it does not have.
 */
const IOS_MARKER = /^(?:version\s+\d{1,2}\.\d{1,2}\s*$|boot-start-marker\s*$|service\s+timestamps\b)/i;
const IOS_NOT_JUDGED =
  'Not judged for the missing line: no "version", "boot-start-marker" or "service timestamps" line shows a whole Cisco IOS configuration, so the IOS default is not assumed.';

/**
 * NET-SVC-002: IP source routing must be disabled
 *
 * The last explicit command wins. For an omitted setting, check IP options
 * filtering and the release-specific defaults documented in docs/vendor-defaults.md.
 * IOS XE 17.x does not declare a universal default in its native IP model.
 */
export const NoIpSourceRoute: IRule = {
  id: 'NET-SVC-002',
  scope: 'config',
  vendor: 'cisco-ios',
  category: 'Service-Hardening',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure "no ip source-route" to disable IP source routing.',
    security: {
      cwe: ['CWE-284'],
    },
    tags: [
      { type: 'general', label: 'hardening' },
      { type: 'general', label: 'routing' },
    ],
  },
  check: judgeOnce(
    (statements, anchor, context: Context) => {
      const last = statementsMatching(statements, /^(?:no\s+)?ip\s+source-route$/i).pop();
      if (last && !/^no\s/i.test(last.id.trim())) {
        return {
          passed: false,
          message: 'IP source-route is enabled. Disable with "no ip source-route".',
          ruleId: 'NET-SVC-002',
          nodeId: last.id,
          level: 'error',
          loc: locOf(last),
        };
      }
      if (last) return passResult('NET-SVC-002', last, 'IP source routing is disabled ("no ip source-route").');
      // IP Options Selective Drop: "ip options drop" drops every packet that
      // carries IP options, source-routed packets included.
      const optionsDrop = statementsMatching(statements, /^ip\s+options\s+drop$/i)[0];
      if (optionsDrop) {
        return passResult('NET-SVC-002', optionsDrop, 'Packets with IP options, source routes included, are dropped ("ip options drop").');
      }
      const version = statements.find(s => /^version\s+(?:17|26)\.\d{1,2}$/i.test(s.id.trim()));
      if (version) {
        const release = version.id.trim();
        const knownOff = /^version\s+26\.[12]$/i.test(release) ||
          (/^version\s+17\.(?:12|18)$/i.test(release) &&
            statements.some(s => /^switch\s+\d+\s+provision\s+c9300-/i.test(s.id.trim())));
        if (knownOff) {
          return passResult('NET-SVC-002', version, 'IP source routing is disabled by default on this IOS XE platform and release.');
        }
        return absentFinding(
          'NET-SVC-002',
          anchor,
          'info',
          'The IOS XE default is uncertain. Verify with "show running-config all | include ip source-route" and configure "no ip source-route" if enabled.',
          context
        );
      }
      return absentFinding(
        'NET-SVC-002',
        anchor,
        'warning',
        'No "no ip source-route" line: IOS enables IP source routing by default, so the device forwards packets that carry a source route. Configure "no ip source-route".', context
      );
    },
    {
      wholeMarker: IOS_MARKER,
      notWholeMessage: IOS_NOT_JUDGED,
    }
  ),
};

/**
 * The hash type of an `enable [algorithm-type <a>] secret [level <n>] [<type>] <value>`
 * line: the algorithm named by `algorithm-type` (md5 5, sha256 8, scrypt 9),
 * else the digit before the value. A value alone, or type 0, is a cleartext
 * value the device hashes when it reads the line: '0'. No `secret` word:
 * `undefined`.
 */
const enableSecretType = (params: readonly string[]): string | undefined => {
  const words = params.map((p) => p.toLowerCase());
  const at = words.indexOf('algorithm-type');
  if (at !== -1) {
    const algorithm = words[at + 1];
    if (algorithm === 'md5') return '5';
    if (algorithm === 'sha256') return '8';
    if (algorithm === 'scrypt') return '9';
  }
  let i = words.indexOf('secret') + 1;
  if (i === 0) return undefined;
  if (words[i] === 'level') i += 2;
  const type = words[i];
  // A type digit is always followed by its value; a single word is the value.
  if (type === undefined || words[i + 1] === undefined || !/^\d$/.test(type)) return '0';
  return type;
};

/**
 * NET-AAA-003: Enable secret must use strong encryption (not type 7 or plaintext)
 *
 * `enable password` is an error. On `enable secret`, type 4 (one unsalted
 * SHA-256 iteration, deprecated by Cisco) is an error and type 5 (MD5) a
 * warning; types 8 and 9, and the `algorithm-type sha256 | scrypt` forms, pass.
 */
export const EnableSecretStrong: IRule = {
  id: 'NET-AAA-003',
  selector: 'enable',
  vendor: 'cisco-ios',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Use "enable algorithm-type scrypt secret <password>" for strong encryption.',
    security: {
      cwe: ['CWE-327', 'CWE-916'],
      cvssScore: 8.1,
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'password' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const cmd = node.id;

    if (startsWithIgnoreCase(cmd, 'enable password')) {
      const params = node.params;
      if (params[2] === '7') {
        return {
          passed: false,
          message: 'Enable password uses weak type 7 encryption. Use "enable secret" with strong algorithm.',
          ruleId: 'NET-AAA-003',
          nodeId: maskSecretLine(node, context),
          level: 'error',
          loc: node.loc,
        };
      }
      return {
        passed: false,
        message: 'Enable password is configured. Use "enable secret" instead.',
        ruleId: 'NET-AAA-003',
        nodeId: maskSecretLine(node, context),
        level: 'error',
        loc: node.loc,
      };
    }

    const type = node.params.some((p) => p.toLowerCase() === 'secret') ? enableSecretType(node.params) : undefined;
    if (type === '4') {
      return {
        passed: false,
        message:
          'Enable secret uses type 4, a single unsalted SHA-256 pass that Cisco has deprecated. Use type 9 ("enable algorithm-type scrypt secret") or type 8.',
        ruleId: 'NET-AAA-003',
        nodeId: maskSecretLine(node, context),
        level: 'error',
        loc: node.loc,
      };
    }
    if (type === '5') {
      return {
        passed: false,
        message:
          'Enable secret uses type 5 (MD5). Use type 9 ("enable algorithm-type scrypt secret") or type 8 ("enable algorithm-type sha256 secret").',
        ruleId: 'NET-AAA-003',
        nodeId: maskSecretLine(node, context),
        level: 'warning',
        loc: node.loc,
      };
    }

    const pass = (message: string): RuleResult => ({ passed: true, message, ruleId: 'NET-AAA-003', nodeId: maskSecretLine(node, context), level: 'info', loc: node.loc });
    if (type === '0') {
      return pass(
        'Enable secret is written in clear text (no type, or type 0): the device keeps only a hash of it, but which hash type it stores depends on the release. Use "enable algorithm-type scrypt secret" to get type 9.'
      );
    }
    if (type === undefined) return pass('Not an enable password or enable secret line.');
    return pass(`Enable secret uses type ${type}.`);
  },
};

/**
 * Password storage classification for a Cisco "password" argument list.
 *
 * - 'cleartext': no type keyword, or explicit type 0
 * - 'type7':     Vigenere obfuscation, trivially reversible (NOT encryption)
 * - 'ok':        type 5/6/8/9 (hashed or key-protected)
 *
 * A single remaining token is always the password itself, even when numeric
 * (e.g. "password 1234"); a type keyword is always followed by a value.
 */
type PasswordStorage = 'cleartext' | 'type7' | 'ok';

const classifyPasswordArgs = (args: string[]): PasswordStorage | null => {
  const first = args[0];
  if (!first) return null; // "password" with no argument - nothing to evaluate
  if (args.length === 1) return 'cleartext';
  if (first === '0') return 'cleartext';
  if (first === '7') return 'type7';
  if (['5', '6', '8', '9'].includes(first)) return 'ok';
  return 'cleartext';
};

const STRONG_STORAGE_HINT =
  'type 8/9 ("algorithm-type scrypt")';
const TYPE7_NOTE =
  'Type 7 is reversible obfuscation, not encryption, and "service password-encryption" only produces type 7.';

interface PasswordContext {
  ruleId: string;
  node: ConfigNode;
  /** Human label of the command, e.g. 'username "admin"'. */
  label: string;
  /** Remediation sentence appended to failures. */
  fix: string;
  args: string[];
}

const evaluatePasswordStorage = (
  { ruleId, node, label, fix, args }: PasswordContext,
  context: Context | undefined
): RuleResult => {
  const storage = classifyPasswordArgs(args);
  if (storage === 'cleartext' || storage === 'type7') {
    const problem =
      storage === 'cleartext'
        ? `Plaintext password detected in ${label}.`
        : `Type 7 password in ${label} can be trivially decoded. ${TYPE7_NOTE}`;
    return {
      passed: false,
      message: `${problem} ${fix}`,
      ruleId,
      nodeId: maskSecretLine(node, context),
      level: 'error',
      loc: node.loc,
    };
  }
  return {
    passed: true,
    message: storage === 'ok' ? `Password in ${label} is hashed.` : 'No password to evaluate.',
    ruleId,
    nodeId: maskSecretLine(node, context),
    level: 'info',
    loc: node.loc,
  };
};

/**
 * True for a BGP neighbor key that NX-OS stores as type 3 or 7, its strongest
 * form for BGP keys: "password 3 ..." anywhere under "router bgp", and
 * "password 7 ..." under a "neighbor <id>" section or a "template peer <T>"
 * (shapes only NX-OS writes; IOS stores BGP keys as type 6).
 */
const bgpKeyNotJudged = (ast: readonly ConfigNode[], node: ConfigNode): boolean => {
  const type = node.params[1];
  if (type !== '3' && type !== '7') return false;
  let ancestors: readonly ConfigNode[] = [];
  walkStatements(ast, (statement, path) => {
    if (statement === node) ancestors = [...path];
  });
  const words = (n: ConfigNode): string[] => n.params.map((w) => w.toLowerCase());
  if (!ancestors.some((a) => words(a)[0] === 'router' && words(a)[1] === 'bgp')) return false;
  if (type === '3') return true;
  return ancestors.some((a) => {
    const [head, kind, name] = words(a);
    return (head === 'neighbor' && kind !== undefined) || (head === 'template' && kind === 'peer' && name !== undefined);
  });
};

/** The NX-OS password policy commands, exactly: global statements that set no password. */
const NXOS_PASSWORD_POLICIES: ReadonlySet<string> = new Set(['strength-check', 'secure-mode', 'prompt username']);

/**
 * NET-SEC-001: Line / bare "password" commands must not be cleartext or type 7
 *
 * Covers "password ..." commands such as those under "line vty/console/aux".
 * Line passwords can only be stored as cleartext or type 7, both of which are
 * recoverable, so they are flagged. Use "login local" with
 * "username <name> secret ..." (or AAA) instead.
 *
 * NX-OS BGP neighbor keys stored as type 3 or 7 are not judged: NX-OS has no
 * stronger form for them (see bgpKeyNotJudged).
 *
 * Related: NET-SEC-004 (username ... password). "enable password" is covered
 * by NET-AAA-003.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/config/b_n9k_config_commands_1063/m_p_cmds.html
 */
export const CiscoNoPlaintextPasswords: IRule = {
  id: 'NET-SEC-001',
  selector: 'password',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Replace line passwords with "login local" and "username <name> algorithm-type scrypt secret <password>" (or AAA). Where a password command must remain, avoid type 0 and type 7; "service password-encryption" only produces reversible type 7. "enable password" is covered by NET-AAA-003.',
    security: {
      cwe: ['CWE-798', 'CWE-259'],
      cvssScore: 9,
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'password' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const params = node.params;
    const notApplicable: RuleResult = {
      passed: true,
      message: 'Global password configuration.',
      ruleId: 'NET-SEC-001',
      nodeId: maskSecretLine(node, context),
      level: 'info',
      loc: node.loc,
    };

    // Only the bare "password" command; skip "password encryption aes",
    // "password-policy ...", etc.
    if (params[0]?.toLowerCase() !== 'password' || params[1]?.toLowerCase() === 'encryption') {
      return notApplicable;
    }

    const ast = context.getAst?.();
    if (ast && bgpKeyNotJudged(ast, node)) {
      return {
        ...notApplicable,
        message: 'BGP neighbor key stored as type 3 or 7 is not judged: NX-OS has no stronger form for BGP keys.',
      };
    }
    const onLine = ast ? isLineConfigPassword(ast, node) : false;
    // The NX-OS password policy commands ("password strength-check", "password
    // secure-mode", "password prompt username") set no password; under a line
    // section the same words are a line password.
    if (!onLine && NXOS_PASSWORD_POLICIES.has(params.slice(1).join(' ').toLowerCase())) {
      return notApplicable;
    }
    const result = evaluatePasswordStorage({
      ruleId: 'NET-SEC-001',
      node,
      label: onLine ? 'line password' : '"password" command',
      fix: onLine
        ? 'Line passwords cannot use strong storage: use "login local" with "username <name> secret" (type 8/9) or AAA instead.'
        : `Use "secret" with ${STRONG_STORAGE_HINT} where the platform supports it.`,
      args: params.slice(1),
    }, context);
    // The shared mask leaves a policy phrase as it is; under a line section it is a password, so mask it here.
    if (onLine && NXOS_PASSWORD_POLICIES.has(params.slice(1).join(' ').toLowerCase())) {
      return { ...result, nodeId: 'password ****' };
    }
    return result;
  },
};

/**
 * `username` attributes that take values, with how many words follow them
 * (Cisco IOS Security Command Reference, `username`; NX-OS `role`). Any other
 * word, such as `noescape`, `nohangup`, `dnis`, `mac`, `nocallback-verify`,
 * `one-time` or `callback-line` and its `tty` and line numbers, is read as a
 * one-word flag.
 */
const USERNAME_VALUE_WORDS: ReadonlyMap<string, number> = new Map([
  ['privilege', 1],
  ['view', 1],
  ['access-class', 1],
  ['algorithm-type', 1],
  ['common-criteria-policy', 1],
  ['role', 1],
  ['user-maxlinks', 1],
  ['callback-dialstring', 1],
  ['callback-rotary', 1],
  ['aaa', 3], // aaa attribute list <name>
]);

const CREDENTIAL_KEYWORDS: ReadonlySet<string> = new Set(['secret', 'password', 'nopassword', 'sshkey']);

/**
 * Whether the word at `i`, where a value or a user name could stand, is a
 * credential keyword instead: `nopassword` always is; `secret`, `password` and
 * `sshkey` are when a value follows them, that is a word that is neither
 * another credential keyword nor an attribute. So `privilege password 0 x`
 * (privilege level missing) still shows its password, while a view named
 * `secret` followed by `password 0 x`, or ending the line, is a name.
 */
const readsAsCredential = (params: readonly string[], i: number): boolean => {
  const word = params[i]?.toLowerCase() ?? '';
  if (!CREDENTIAL_KEYWORDS.has(word)) return false;
  if (word === 'nopassword') return true;
  const next = params[i + 1]?.toLowerCase();
  return (
    next !== undefined && !CREDENTIAL_KEYWORDS.has(next) && !USERNAME_VALUE_WORDS.has(next) && next !== 'autocommand'
  );
};

/**
 * The user name of a `username [lawful-intercept] <name> ...` line, and the
 * index of the word after it. A user named `lawful-intercept` is read as the
 * name when a credential follows it directly.
 */
const usernameOf = (params: readonly string[]): { name: string | undefined; next: number } =>
  params[1]?.toLowerCase() === 'lawful-intercept' && params[2] !== undefined && !readsAsCredential(params, 2)
    ? { name: params[2], next: 3 }
    : { name: params[1], next: 2 };

/**
 * The credential keyword of a `username` line and its index: the first
 * `secret`, `password`, `nopassword` or NX-OS `sshkey` met when walking the
 * words after the user name. Attributes that take values skip them, but never
 * a word that reads as a credential (see readsAsCredential), so a missing
 * value cannot hide the credential after it. `autocommand` takes the rest of
 * the line, so the walk stops there. Any other word is a flag, so an unknown
 * attribute never hides a credential after it.
 */
const usernameCredential = (params: readonly string[]): { keyword: string; index: number } | undefined => {
  let i = usernameOf(params).next;
  while (i < params.length) {
    const word = params[i]?.toLowerCase() ?? '';
    if (CREDENTIAL_KEYWORDS.has(word)) return { keyword: word, index: i };
    if (word === 'autocommand') return undefined;
    i++;
    for (let left = USERNAME_VALUE_WORDS.get(word) ?? 0; left > 0 && i < params.length; left--) {
      if (readsAsCredential(params, i)) break;
      i++;
    }
  }
  return undefined;
};

/**
 * NET-SEC-004: "username ... password" must not be cleartext or type 7
 *
 * "username <name> password ..." stores cleartext (or reversible type 7).
 * Use "username <name> secret" with type 8/9 ("algorithm-type scrypt").
 */
export const CiscoNoPlaintextUsernamePasswords: IRule = {
  id: 'NET-SEC-004',
  selector: 'username',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Use "username <name> algorithm-type scrypt secret <password>" (type 9) or "algorithm-type sha256 secret" (type 8) instead of "username <name> password". "service password-encryption" only produces reversible type 7 and is not a fix.',
    security: {
      cwe: ['CWE-327', 'CWE-916'],
      cvssScore: 8.1,
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'password' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const params = node.params;
    const userName = usernameOf(params).name;
    if (params[0]?.toLowerCase() !== 'username' || userName === undefined) {
      return { passed: true, message: 'Not a username line.', ruleId: 'NET-SEC-004', nodeId: maskSecretLine(node, context), level: 'info', loc: node.loc };
    }
    const pass = (message: string): RuleResult => ({ passed: true, message, ruleId: 'NET-SEC-004', nodeId: maskSecretLine(node, context), level: 'info', loc: node.loc });
    const credential = usernameCredential(params);
    if (credential?.keyword === 'nopassword') {
      return {
        passed: false,
        message: `Local user "${userName}" is configured with "nopassword": it logs in without any password. Give it "algorithm-type scrypt secret <password>" (${STRONG_STORAGE_HINT}).`,
        ruleId: 'NET-SEC-004',
        nodeId: maskSecretLine(node, context),
        level: 'error',
        loc: node.loc,
      };
    }
    if (credential?.keyword === 'secret') return pass('Username uses "secret", not "password".');
    if (credential?.keyword === 'sshkey') return pass(`Local user "${userName}" logs in with an SSH key ("sshkey").`);
    if (credential === undefined) {
      // A user's attributes can sit on several top-level lines; judge the
      // user once, at its first line, from all of them. A `username` entry
      // nested in another section (an SSH public-key chain) is not an account line.
      const top = documentOf(context)?.topLevel() ?? [node];
      if (!top.includes(node)) return pass('Not a local account line.');
      const lines = top.filter((n) => n.params[0]?.toLowerCase() === 'username' && usernameOf(n.params).name === userName);
      if (lines.some((l) => usernameCredential(l.params) !== undefined)) {
        return pass(`Local user "${userName}" has its credential on another line.`);
      }
      if (lines[0] !== node) return pass(`Local user "${userName}" has no credential; reported at its first line.`);
      return {
        passed: false,
        message: `Local user "${userName}" has neither a "secret" nor a "password" on any of its lines. Give it "algorithm-type scrypt secret <password>" (${STRONG_STORAGE_HINT}).`,
        ruleId: 'NET-SEC-004',
        nodeId: maskSecretLine(node, context),
        level: 'warning',
        loc: node.loc,
      };
    }
    const idx = credential.index;
    return evaluatePasswordStorage({
      ruleId: 'NET-SEC-004',
      node,
      label: `username "${userName}"`,
      fix: `Use "username ${userName} algorithm-type scrypt secret <password>" (${STRONG_STORAGE_HINT}).`,
      args: params.slice(idx + 1),
    }, context);
  },
};

// ============================================================================
// Ported rules
// They keep their original ids. Rules carry no framework control mappings.
// ============================================================================

const passResult = (ruleId: string, node: ConfigNode, message: string): RuleResult => ({
  passed: true,
  message,
  ruleId,
  nodeId: node.id,
  level: 'info',
  loc: node.loc,
});

const interfaceLabel = (node: ConfigNode): string => node.params.slice(1).join(' ');

/** BGP neighbors (not peer groups) that have a remote AS, own or inherited from their peer group. */
const bgpPeers = (node: ConfigNode): Array<{ id: string; lines: ConfigNode[]; remoteAs: string }> => {
  const peers: Array<{ id: string; lines: ConfigNode[]; remoteAs: string }> = [];
  for (const [id, lines] of resolveBgpNeighbors(node).neighbors) {
    const remoteAs = findBgpNeighborCommand(lines, 'remote-as')?.params[3];
    if (remoteAs) peers.push({ id, lines, remoteAs });
  }
  return peers;
};

/** The line a BGP neighbor finding points at: the neighbor's own first line (not its peer group's). */
const peerLine = (peer: { id: string; lines: ConfigNode[] }, fallback: ConfigNode): ConfigNode =>
  peer.lines.find((l) => l.params[1] === peer.id) ?? peer.lines[0] ?? fallback;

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

/**
 * The session type of a BGP neighbor: its remote AS (its own, else its peer group's or
 * template's) against its "local-as", else the "router bgp" AS. Same AS: iBGP. A remote
 * AS listed in "bgp confederation peers" is another member AS of the confederation.
 * IOS and IOS XE have no VRF-wide local AS: a VRF neighbor's own "local-as" is the form.
 */
const bgpSessionKind = (routerBgp: ConfigNode, peer: { lines: ConfigNode[]; remoteAs: string }): BgpSessionKind => {
  const remote = asPlain(peer.remoteAs);
  const local = asPlain(findBgpNeighborCommand(peer.lines, 'local-as')?.params[3]) ?? asPlain(routerBgp.params[2]);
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
  where: string
): { level: RuleResult['level']; message: string } => {
  const missing = 'has no session authentication.';
  switch (kind) {
    case 'ibgp':
      return { level: 'info', message: `iBGP neighbor ${id} ${missing} Optional inside one AS; consider ${fix}.` };
    case 'confederation':
      return {
        level: 'warning',
        message: `Confederation eBGP neighbor ${id} (member AS ${remoteAs}) ${missing} Configure ${fix} ${where}.`,
      };
    case 'ebgp':
      return { level: 'warning', message: `eBGP neighbor ${id} (AS ${remoteAs}) ${missing} Configure ${fix} ${where}.` };
    case 'unknown':
      return {
        level: 'warning',
        message: `BGP neighbor ${id} (session type unknown, treated as eBGP) ${missing} Configure ${fix} ${where}.`,
      };
  }
};

/**
 * A `line vty` section with a `transport input` line that names `ssh`, in any
 * position, or `all` (Cisco's terminal services reference: "Selects all
 * protocols", SSH among them).
 */
const vtyAcceptsSsh = (statement: ConfigNode): boolean =>
  /^line\s+vty\b/i.test(statement.id.trim()) &&
  statement.children.some((c) => {
    const words = c.params.map((p) => p.toLowerCase());
    return words[0] === 'transport' && words[1] === 'input' && words.slice(2).some((w) => w === 'ssh' || w === 'all');
  });

/** True for a `version <major>.<minor>` line of IOS XE 17.10 or later. */
const isIosXe1710OrLater = (statement: ConfigNode): boolean => {
  const m = statement.id.trim().match(/^version\s+(\d+)\.(\d+)\b/i);
  if (!m?.[1] || !m[2]) return false;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  return major > 17 || (major === 17 && minor >= 10);
};

/**
 * CISCO-MGMT-004: SSH must be set to version 2
 *
 * Judged once for the whole configuration. Without `ip ssh version 2`, IOS
 * runs SSH 1.99 and accepts SSHv1 too, so when SSH is in use (an `ip ssh`
 * line, `crypto key generate`, or a VTY line whose `transport input` names
 * `ssh`) a missing line is an absent error. `ip ssh version 1` is an error at
 * that line. IOS XE 17.10 and later do not support SSH 1.99, so a
 * configuration whose `version` line is 17.10 or later passes without the line.
 * The missing line is reported only when the configuration carries an IOS
 * marker (see IOS_MARKER).
 */
export const CiscoSshVersion2: IRule = {
  id: 'CISCO-MGMT-004',
  scope: 'config',
  vendor: 'cisco-ios',
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure "ip ssh version 2" to enforce SSHv2 only.',
    security: {
      cwe: ['CWE-327'],
      cvssScore: 7.5,
    },
    tags: [
      { type: 'general', label: 'ssh' },
      { type: 'general', label: 'encryption' },
      { type: 'general', label: 'protocol' },
    ],
  },
  check: judgeOnce((statements, anchor, context: Context) => {
    const versions = statementsMatching(statements, /^ip\s+ssh\s+version\s/i);
    const v1 = versions.filter((v) => v.params[3] === '1');
    if (v1.length > 0) {
      return v1.map((node) => ({
        passed: false,
        message: 'SSH version 1 is insecure and deprecated. Configure "ip ssh version 2".',
        ruleId: 'CISCO-MGMT-004',
        nodeId: node.id,
        level: 'error' as const,
        loc: locOf(node),
      }));
    }
    const v2 = versions.find((v) => v.params[3] === '2');
    if (v2) return passResult('CISCO-MGMT-004', v2, 'SSH version 2 is configured.');
    const inUse = statements.some(
      (s) => /^ip\s+ssh\b/i.test(s.id.trim()) || /^crypto\s+key\s+generate\b/i.test(s.id.trim()) || vtyAcceptsSsh(s)
    );
    if (!inUse) return [];
    const release = statements.find(isIosXe1710OrLater);
    if (release) {
      return passResult(
        'CISCO-MGMT-004',
        release,
        'No "ip ssh version 2" line, but IOS XE 17.10 and later do not support SSH 1.99, so the device accepts SSH version 2 only.'
      );
    }
    return absentFinding(
      'CISCO-MGMT-004',
      anchor,
      'error',
      'SSH is in use and there is no "ip ssh version 2" line: IOS then runs SSH 1.99, which also accepts SSH version 1 connections. Configure "ip ssh version 2".', context
    );
  }, {
    wholeMarker: IOS_MARKER,
    notWholeMessage: IOS_NOT_JUDGED,
  }),
};

/**
 * CISCO-MGMT-009: NX-OS must not enable the Telnet server
 *
 * NX-OS turns Telnet on with the `feature telnet` statement (there is no
 * `transport input`; NET-MGMT-001 covers IOS `line vty`). Other `feature`
 * statements pass, so a device with `feature ssh` or `feature bgp` is evaluated.
 */
export const NxosTelnetFeature: IRule = {
  id: 'CISCO-MGMT-009',
  selector: 'feature',
  vendor: 'cisco-nxos',
  category: 'Service-Hardening',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Run "no feature telnet" and manage the switch over SSH ("feature ssh").',
    security: {
      cwe: ['CWE-319'],
    },
    tags: [
      { type: 'general', label: 'telnet' },
      { type: 'general', label: 'management' },
      { type: 'general', label: 'cleartext' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    if (node.params.length === 2 && node.params[1]?.toLowerCase() === 'telnet') {
      return {
        passed: false,
        message:
          'The Telnet server is enabled ("feature telnet"). Telnet sends credentials in clear text: run "no feature telnet" and use SSH ("feature ssh").',
        ruleId: 'CISCO-MGMT-009',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }
    return passResult('CISCO-MGMT-009', node, 'Not the Telnet feature.');
  },
};

/**
 * Words in a login banner that identify the platform, or a software version
 * number ("Version 15.2(4)M3", "version 17.3.4"). The word "version" alone is
 * not disclosure ("see policy version 3").
 */
const BANNER_DISCLOSURE = /\b(cisco|ios|ios-xe)\b|\bversion\s+\d+\.\d+/i;

/**
 * The text of a `banner <kind> <d>text<d>` statement between its delimiters.
 * The delimiter is `^C` (how IOS prints the Ctrl-C character) when the
 * statement starts and ends with those two characters, or starts with them
 * and has no other `^` (an unterminated banner); otherwise it is the
 * first character after the banner kind, so in `banner login ^Cisco router^`
 * it is `^`. The text ends at the next delimiter, or at the end of the
 * statement. Without this, a word written straight after `^C` ("^CIOS-XE")
 * has no word boundary before it.
 */
const bannerBody = (rawText: string): string => {
  const m = rawText.match(/^\s*banner\s+\S+\s*/i);
  const rest = m ? rawText.slice(m[0].length) : rawText;
  // `^C` delimits when the text is closed by `^C`, or when it is not closed
  // at all (no other `^` follows: an unterminated banner as printed).
  const caretC = /^\^c/i.test(rest) && (/\^c\s*$/i.test(rest.slice(2)) || !rest.slice(1).includes('^'));
  const delimiter = caretC ? rest.slice(0, 2) : rest.slice(0, 1);
  if (delimiter === '') return '';
  const body = rest.slice(delimiter.length);
  const end = caretC ? body.search(/\^c/i) : body.indexOf(delimiter);
  return end === -1 ? body : body.slice(0, end);
};

/**
 * CISCO-MGMT-008: Login banner must not reveal system information
 */
export const CiscoLoginBannerNoDisclosure: IRule = {
  id: 'CISCO-MGMT-008',
  selector: 'banner login',
  vendor: 'cisco-ios',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure a login banner with legal warning text without revealing system information.',
    security: {
      cwe: ['CWE-200'],
    },
    tags: [{ type: 'general', label: 'information-disclosure' }],
  },
  check: (node: ConfigNode): RuleResult => {
    // Whole words only: "ios" must not match "previous" or "various".
    if (BANNER_DISCLOSURE.test(bannerBody(node.rawText))) {
      return {
        passed: false,
        message: 'Login banner reveals system information. Remove vendor/version details from banner.',
        ruleId: 'CISCO-MGMT-008',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }
    return passResult('CISCO-MGMT-008', node, 'Login banner does not reveal system information.');
  },
};

/**
 * The words after the version keyword of an `snmp-server user <user> <group>
 * [remote <host> [udp-port <port>] [vrf <vrf>]] {v1 | v2c | v3 ...}` line,
 * with the version: the user and group names and the remote engine's values
 * are skipped, so a group named `v3` or `priv` is not read as a keyword.
 */
const snmpUserVersion = (params: readonly string[]): { version: string; after: string[] } | undefined => {
  const words = params.map((p) => p.toLowerCase());
  let i = 4;
  if (words[i] === 'remote') {
    i += 2;
    while (words[i] === 'udp-port' || words[i] === 'vrf') i += 2;
  }
  const version = words[i];
  if (version === undefined) return undefined;
  return { version, after: words.slice(i + 1) };
};

/**
 * Whether the words after `v3` on a user line set auth-priv: `[encrypted]
 * auth <algorithm> <password> priv ...`. The keywords are read at their
 * positions, so a password spelled `priv` is not the priv keyword.
 */
const snmpUserIsAuthPriv = (after: readonly string[]): boolean => {
  const i = after[0] === 'encrypted' ? 1 : 0;
  return after[i] === 'auth' && after[i + 3] === 'priv';
};

/**
 * CISCO-SNMP-003: SNMPv3 users must use authentication and privacy (auth-priv)
 *
 * Reads `snmp-server group <group> v3 {noauth | auth | priv}` (the level is
 * the word after `v3`; IOS prints group lines in full but hides most of a
 * user line) and `snmp-server user` lines, whose level is read only from the
 * words after `v3`.
 */
export const CiscoSnmpv3AuthPriv: IRule = {
  id: 'CISCO-SNMP-003',
  selectors: ['snmp-server user', 'snmp-server group'],
  vendor: 'cisco-ios',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure SNMPv3 users with "auth sha <auth-password> priv aes 256 <priv-password>".',
    security: {
      cwe: ['CWE-319'],
    },
    tags: [
      { type: 'general', label: 'snmp' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const kind = node.params[1]?.toLowerCase();
    if (kind === 'group') {
      // snmp-server group <group> {v1 | v2c | v3 {noauth | auth | priv}} ...
      if (node.params[3]?.toLowerCase() !== 'v3') return passResult('CISCO-SNMP-003', node, 'Not an SNMPv3 group.');
      const level = node.params[4]?.toLowerCase();
      if (level === 'priv') return passResult('CISCO-SNMP-003', node, 'SNMPv3 group uses the priv (auth-priv) security level.');
      return {
        passed: false,
        message: `SNMPv3 group "${node.params[2] ?? ''}" uses the ${level ?? 'missing'} security level: its users are not both authenticated and encrypted. Use "snmp-server group ${node.params[2] ?? '<group>'} v3 priv".`,
        ruleId: 'CISCO-SNMP-003',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }
    if (kind !== 'user') return [];
    // The level is read only after the version keyword: the user and group
    // names, such as a group called "priv", are not keywords.
    const parsed = snmpUserVersion(node.params);
    // v1 and v2c user lines have no security level to judge.
    if (parsed?.version !== 'v3') {
      return passResult('CISCO-SNMP-003', node, 'Not an SNMPv3 user.');
    }
    if (!snmpUserIsAuthPriv(parsed.after)) {
      return {
        passed: false,
        message: `SNMPv3 user "${node.params[2] ?? ''}" should use auth-priv security level for authentication and encryption.`,
        ruleId: 'CISCO-SNMP-003',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }
    return passResult('CISCO-SNMP-003', node, 'SNMPv3 user has auth-priv configured.');
  },
};

/**
 * CISCO-SVC-002: Listed services must not be turned on by a configuration line
 *
 * Judges the lines that turn a listed service on. A service that is on by the
 * release's default, with no line, is not judged: the defaults differ by
 * release, so a configuration line is the only evidence.
 */
export const CiscoNoDangerousServices: IRule = {
  id: 'CISCO-SVC-002',
  // The services isDangerousService checks ("ip http server" is NET-MGMT-005's).
  selectors: ['service', 'ip finger', 'ip bootp server'],
  vendor: 'cisco-ios',
  category: 'Service-Hardening',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable unnecessary services: no service tcp-small-servers, no service udp-small-servers, etc.',
    security: {
      cwe: ['CWE-284'],
    },
    tags: [
      { type: 'general', label: 'hardening' },
      { type: 'general', label: 'services' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    // "ip http server" is reported by NET-MGMT-005 (one rule per concern).
    if (/^ip\s+http\s/i.test(node.id)) return [];
    if (isDangerousService(node)) {
      return {
        passed: false,
        message: `Dangerous service "${node.id}" is enabled. Disable with "no ${node.id}".`,
        ruleId: 'CISCO-SVC-002',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }
    // Other lines are not services: no result, as with a selector that does not match.
    if (!/^service\s/i.test(node.id)) return [];
    return passResult('CISCO-SVC-002', node, 'Service check passed.');
  },
};

/** How an interface's OSPF packets are authenticated, from its own `ip ospf authentication` line. */
type OspfInterfaceAuth = 'null' | 'plain' | 'message-digest' | 'key-chain' | 'no-key-chain';

/** The interface's own authentication type (the last `ip ospf authentication ...` line), if any. */
const ospfInterfaceAuth = (iface: ConfigNode): OspfInterfaceAuth | undefined => {
  let auth: OspfInterfaceAuth | undefined;
  for (const child of iface.children) {
    const words = wordsOf(child);
    if (words[0] !== 'ip' || words[1] !== 'ospf' || words[2] !== 'authentication') continue;
    const kind = words[3];
    if (kind === undefined) auth = 'plain';
    else if (kind === 'null') auth = 'null';
    else if (kind === 'message-digest') auth = 'message-digest';
    else if (kind === 'key-chain') auth = words[4] ? 'key-chain' : 'no-key-chain';
  }
  return auth;
};

/** Whether the interface has an `ip ospf message-digest-key` line. */
const hasOspfMessageDigestKey = (iface: ConfigNode): boolean =>
  iface.children.some((child) => {
    const words = wordsOf(child);
    return words[0] === 'ip' && words[1] === 'ospf' && words[2] === 'message-digest-key';
  });

/** Whether the interface has an OSPF authentication line (`ip ospf authentication...` or `ip ospf message-digest-key`). */
const hasOspfAuthLine = (iface: ConfigNode): boolean =>
  iface.children.some((child) => {
    const words = wordsOf(child);
    return words[0] === 'ip' && words[1] === 'ospf' && (words[2]?.startsWith('authentication') === true || words[2] === 'message-digest-key');
  });

/**
 * CISCO-CTRL-002: OSPF interfaces must have authentication
 *
 * An interface is in OSPF by `ip ospf <process> area <id>` or by a `network`
 * statement of a process in the interface's VRF that covers its primary
 * address. Loopback, shut-down and passive interfaces pass. When the configuration has no
 * `router ospf` section (one interface linted on its own), an interface with
 * its own OSPF authentication lines is judged on them. The interface's
 * `ip ospf authentication` type overrides its area's; message-digest needs an
 * `ip ospf message-digest-key`, and key-chain authentication passes. Null,
 * plain text and no authentication are findings.
 */
export const CiscoOspfInterfaceAuthentication: IRule = {
  id: 'CISCO-CTRL-002',
  selector: 'interface',
  vendor: 'cisco-ios',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure OSPF cryptographic authentication: "ip ospf authentication message-digest" with "ip ospf message-digest-key <id> md5 <key>", or "ip ospf authentication key-chain <name>" (IOS XE), on the interface or with "area <id> authentication message-digest" for its area.',
    security: {
      cwe: ['CWE-306'],
    },
    tags: [
      { type: 'general', label: 'routing' },
      { type: 'general', label: 'authentication' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const index = ospfIndexOf(context);
    const membership = ospfMembership(node, index);
    // A configuration with no OSPF section at all is a fragment (one interface
    // linted on its own): judge the interface on its own authentication lines.
    if (!membership && !(!index.anyOspfSection && hasOspfAuthLine(node))) {
      return passResult('CISCO-CTRL-002', node, 'OSPF version 2 is not configured on the interface (OSPFv3 authentication is not judged).');
    }
    // A loopback never forms an adjacency, so there is nothing to authenticate.
    if (isLoopbackInterface(node.id)) {
      return passResult('CISCO-CTRL-002', node, 'Loopback interface forms no OSPF adjacency.');
    }
    // Nor does an interface that is administratively down.
    if (isShutdown(node)) {
      return passResult('CISCO-CTRL-002', node, 'Shut-down interface forms no OSPF adjacency.');
    }
    // `ip ospf shutdown`: OSPF neither advertises the interface nor forms
    // adjacencies over it.
    if (node.children.some((child) => wordsOf(child).join(' ') === 'ip ospf shutdown')) {
      return passResult('CISCO-CTRL-002', node, 'OSPF is shut down on the interface.');
    }
    // Nor does a passive interface: OSPF sends no hellos on it.
    const process = membership ? index.processes.find((p) => p.process === membership.process) : undefined;
    if (process && isOspfPassive(process, node)) {
      return passResult('CISCO-CTRL-002', node, 'Passive OSPF interface forms no adjacency.');
    }

    const label = interfaceLabel(node);
    const own = ospfInterfaceAuth(node);
    const areaAuth = membership ? process?.areaAuth.get(membership.area) : undefined;
    const from = own ? 'the interface' : `area ${membership?.area ?? ''}`;
    const fail = (message: string): RuleResult => ({
      passed: false,
      message,
      ruleId: 'CISCO-CTRL-002',
      nodeId: node.id,
      level: 'warning',
      loc: node.loc,
    });

    switch (own ?? areaAuth) {
      case 'key-chain':
        return passResult('CISCO-CTRL-002', node, 'OSPF authentication is configured (key chain).');
      case 'message-digest':
        if (hasOspfMessageDigestKey(node)) {
          return passResult('CISCO-CTRL-002', node, 'OSPF authentication is configured (message digest).');
        }
        return fail(`Interface "${label}" has OSPF message-digest authentication (set on ${from}) but no message-digest-key. Configure "ip ospf message-digest-key <id> md5 <key>".`);
      case 'null':
        return fail(`Interface "${label}" turns OSPF authentication off with "ip ospf authentication null". Configure message-digest or key-chain authentication.`);
      case 'plain':
        return fail(`Interface "${label}" uses plain-text OSPF authentication (set on ${from}), which sends the key in clear text. Configure message-digest or key-chain authentication.`);
      case 'no-key-chain':
        return fail(`Interface "${label}" has "ip ospf authentication key-chain" without a key chain name. Name the key chain.`);
      default:
        if (hasOspfMessageDigestKey(node)) {
          return fail(`Interface "${label}" has an OSPF message-digest-key but no message-digest authentication on the interface or its area. Configure "ip ospf authentication message-digest".`);
        }
        return fail(`Interface "${label}" has OSPF enabled but no authentication. Configure message-digest or key-chain authentication.`);
    }
  },
};

/**
 * CISCO-BGP-002: BGP sessions must be authenticated (TCP-AO or TCP MD5).
 * eBGP neighbors without it are warnings, iBGP neighbors info hints.
 * NX-OS neighbor sections ("neighbor <ip>" with its settings below it) are told
 * to configure "password <key>" there or in a "template peer" / "template peer-session".
 */
export const CiscoBgpNeighborAuthentication: IRule = {
  id: 'CISCO-BGP-002',
  selector: 'router bgp',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Authenticate every eBGP session with TCP-AO ("neighbor <ip> ao <key-chain>", IOS XE) or TCP MD5 ("neighbor <ip> password <key>"), on the neighbor, its peer-group or peer-session template. On NX-OS, configure "password <key>" under "neighbor <ip>", its "template peer" or "template peer-session". iBGP neighbors without authentication are reported as info.',
    security: {
      cwe: ['CWE-306'],
      cvssScore: 8.1,
    },
    tags: [
      { type: 'general', label: 'bgp' },
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'routing' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const peers = bgpPeers(node);
    if (peers.length === 0) {
      return passResult('CISCO-BGP-002', node, 'No BGP neighbors configured.');
    }
    // TCP-AO ("ao <key-chain>") or TCP MD5 ("password"), own or from a peer-group or template.
    const findings = peers
      .filter((p) => !findBgpNeighborCommand(p.lines, 'password') && !findBgpNeighborCommand(p.lines, 'ao'))
      .map((p) => {
        const line = peerLine(p, node);
        // An NX-OS neighbor section: its settings are written below "neighbor <ip>".
        const section = line.children.length > 0;
        const { level, message } = bgpAuthFinding(
          bgpSessionKind(node, p),
          p.id,
          p.remoteAs,
          section
            ? 'TCP MD5 ("password <key>")'
            : `TCP-AO ("neighbor ${p.id} ao <key-chain>") or TCP MD5 ("neighbor ${p.id} password <key>")`,
          section
            ? `under "neighbor ${p.id}", its "template peer" or "template peer-session"`
            : 'on the neighbor, its peer-group or peer-session template'
        );
        return offenderResult('CISCO-BGP-002', line, message, level);
      });
    if (findings.length > 0) return findings;
    return passResult('CISCO-BGP-002', node, 'All BGP neighbors have authentication.');
  },
};

/**
 * A NX-OS prefix peer with a dynamic AS list ("neighbor <prefix> remote-as route-map <name>"): the
 * BGP configuration guide says its sessions "ignore any configured eBGP multihop time-to-live (TTL)
 * value", so "ebgp-multihop" does not exempt it from TTL security.
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/unicast-routing-configuration/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide/configuring-bgp.html
 */
const isDynamicAsPrefixPeer = (peer: { id: string; remoteAs: string }): boolean =>
  peer.id.includes('/') && peer.remoteAs.toLowerCase() === 'route-map';

/**
 * CISCO-BGP-003: eBGP neighbors should have TTL security (GTSM)
 * On NX-OS the setting is "ttl-security hops <n>" under the neighbor section or its "template peer".
 */
export const CiscoBgpTtlSecurity: IRule = {
  id: 'CISCO-BGP-003',
  selector: 'router bgp',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure "neighbor <ip> ttl-security hops <1-254>" for eBGP peers. On NX-OS, configure "ttl-security hops <1-254>" under "neighbor <ip>" or its "template peer".',
    security: {
      cwe: ['CWE-290'],
    },
    tags: [
      { type: 'general', label: 'bgp' },
      { type: 'general', label: 'spoofing-protection' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    // GTSM protects single-hop eBGP sessions: iBGP peers (same AS) are not checked, nor
    // multihop peers ("ttl-security" and "ebgp-multihop" are mutually exclusive on IOS).
    const ebgp = bgpPeers(node).filter(
      (p) =>
        bgpSessionKind(node, p) !== 'ibgp' &&
        (isDynamicAsPrefixPeer(p) || !findBgpNeighborCommand(p.lines, 'ebgp-multihop'))
    );
    if (ebgp.length === 0) {
      return passResult('CISCO-BGP-003', node, 'No eBGP neighbors configured.');
    }
    const findings = ebgp
      .filter((p) => !findBgpNeighborCommand(p.lines, 'ttl-security'))
      .map((p) => {
        const line = peerLine(p, node);
        // An NX-OS neighbor section: its settings are written below "neighbor <ip>".
        return offenderResult(
          'CISCO-BGP-003',
          line,
          `eBGP peer ${p.id} has no TTL security (GTSM). Configure ${
            line.children.length > 0
              ? `"ttl-security hops 1" under "neighbor ${p.id}" or its "template peer"`
              : `"neighbor ${p.id} ttl-security hops 1"`
          }.`,
          'warning'
        );
      });
    if (findings.length > 0) return findings;
    return passResult('CISCO-BGP-003', node, 'eBGP peers have TTL security configured.');
  },
};

/**
 * CISCO-BGP-004: BGP neighbors should have maximum-prefix limits
 * On NX-OS the setting is "maximum-prefix <limit>" under the neighbor's address family or its "template peer-policy".
 */
export const CiscoBgpMaxPrefix: IRule = {
  id: 'CISCO-BGP-004',
  selector: 'router bgp',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation:
      'Configure "neighbor <ip> maximum-prefix <limit> <threshold> restart <minutes>" to prevent route table exhaustion. On NX-OS, configure "maximum-prefix <limit>" under the neighbor\'s address family or its "template peer-policy".',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const peers = bgpPeers(node);
    if (peers.length === 0) {
      return passResult('CISCO-BGP-004', node, 'No BGP neighbors configured.');
    }
    // maximum-prefix is usually set under "address-family"; resolveBgpNeighbors includes those lines.
    const findings = peers
      .filter((p) => !findBgpNeighborCommand(p.lines, 'maximum-prefix'))
      .map((p) => {
        const line = peerLine(p, node);
        return offenderResult(
          'CISCO-BGP-004',
          line,
          `BGP peer ${p.id} has no maximum-prefix limit. Configure ${
            line.children.length > 0
              ? '"maximum-prefix <limit>" under the neighbor\'s address family or its "template peer-policy"'
              : 'one to prevent route table exhaustion'
          }.`,
          'warning'
        );
      });
    if (findings.length > 0) return findings;
    return passResult('CISCO-BGP-004', node, 'BGP peers have maximum-prefix configured.');
  },
};

/** NX-OS writes the router setting without "bgp": "log-neighbor-changes" (the per-neighbor form has "disable"). */
const NXOS_LOG_NEIGHBOR_CHANGES = /^(?:no\s+)?log-neighbor-changes\s*$/i;
/** Children only NX-OS has under "router bgp": a "vrf <name>" or "template peer <name>" section (a neighbor with settings below it counts too). */
const NXOS_BGP_CHILD = /^(?:vrf\s+\S|template\s+peer\s+\S)/i;

/** IOS syslog severity names and their numbers (ESM command reference, `logging trap`). */
const IOS_SEVERITY: ReadonlyMap<string, number> = new Map([
  ['emergencies', 0], ['alerts', 1], ['critical', 2], ['errors', 3],
  ['warnings', 4], ['notifications', 5], ['informational', 6], ['debugging', 7],
]);

/** A severity written as a number 0 to 7 or as its name; undefined for anything else (a buffer size). */
const iosSeverity = (word: string | undefined): number | undefined =>
  word === undefined ? undefined : /^[0-7]$/.test(word) ? Number(word) : IOS_SEVERITY.get(word);

/** The severity of the BGP neighbour-change message, %BGP-5-ADJCHANGE (notifications). */
const BGP_ADJCHANGE_SEVERITY = 5;

/** The second words of the top-level `logging` commands in the ESM command reference (A to Z list). */
const IOS_LOGGING_KEYWORDS: ReadonlySet<string> = new Set([
  'alarm', 'buffered', 'cns-events', 'console', 'count', 'discriminator', 'facility', 'filter', 'history', 'host',
  'linecard', 'message-counter', 'monitor', 'on', 'origin-id', 'persistent', 'queue-limit', 'rate-limit',
  'source-interface', 'synchronous', 'trap', 'userinfo',
]);

/**
 * The host of the older `logging <host>` form: an IPv4 or IPv6 address, or a
 * dotted host name with a letter in it, and never a `logging` keyword. A
 * single-label word is not read as a host, since IOS releases add keywords.
 */
const olderLoggingHost = (word: string): string | undefined => {
  if (IOS_LOGGING_KEYWORDS.has(word)) return undefined;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(word)) return word;
  if (/^[\da-f:.]+$/.test(word) && word.split(':').length >= 3) return word;
  return /[a-z]/.test(word) && /^[a-z\d](?:[a-z\d-]*[a-z\d])?(?:\.[a-z\d](?:[a-z\d-]*[a-z\d])?)+\.?$/.test(word) ? word : undefined;
};

/**
 * The unspecified address in any spelling: 0.0.0.0, or an IPv6 address of
 * zeros such as `::` (RFC 1122 3.2.1.3; RFC 4291 2.5.2: it "must not be used
 * as the destination address"). A `logging host` line with it names no host.
 */
const isUnspecifiedAddress = (word: string): boolean =>
  /^0{1,3}(?:\.0{1,3}){3}$/.test(word) || (word.includes(':') && /^[0:.]+$/.test(word));

/**
 * Where IOS keeps system messages, from the top-level `logging` lines, the
 * last line of each setting winning. Defaults (ESM command reference):
 * `logging on` is on; the buffer is off on most platforms and its level is
 * generally 7; no remote host; the trap level for hosts is 6. The console and
 * terminal lines are displays and keep nothing, and `logging persistent`
 * stores only what the buffer admits, so neither is read.
 *
 * `no logging trap`: the ESM command reference says the no form returns the
 * host level to its default, while the Catalyst 2960 (12.2(55)SE) and
 * ME 3800X/3600X configuration guides say it disables logging to syslog
 * servers. The documents disagree, so the line is read as the hosts not
 * keeping the messages (`trapOff`).
 */
interface IosLogFilter {
  discriminator?: string;
  filtered?: boolean;
  vrf?: string;
}

/** Destination options from the IOS ESM command reference. */
const iosLogFilter = (args: readonly string[]): IosLogFilter => {
  const options: IosLogFilter = {};
  for (let i = 0; i < args.length; i++) {
    const word = args[i]?.toLowerCase();
    if (word === 'discriminator') options.discriminator = args[++i];
    else if (word === 'vrf') options.vrf = args[++i];
    else if (word === 'filtered') options.filtered = true;
    else if (word === 'stream' || word === 'port' || word === 'transport' || word === 'session-id') i++;
  }
  return options;
};

/**
 * Read the parts of an IOS discriminator that can be decided from the
 * %BGP-5-ADJCHANGE header. Complex regexes and message-body conditions can
 * depend on device behavior or the individual event.
 */
const iosDiscriminatorDecision = (terms: ReadonlyMap<string, { action: string; pattern: string }>): 'allows' | 'drops' | 'unknown' => {
  const headers: Readonly<Record<string, string>> = { facility: 'BGP', mnemonics: 'ADJCHANGE', severity: String(BGP_ADJCHANGE_SEVERITY) };
  let unresolved = false;
  for (const [field, { action, pattern }] of terms) {
    const header = headers[field];
    const patterns = pattern.split('|');
    if (!header || !patterns.every((value) => /^\^?[A-Za-z0-9_]+\$?$/.test(value))) {
      unresolved = true;
      continue;
    }
    const matches = patterns.some((value) => new RegExp(value).test(header));
    if (matches === (action === 'drops')) return 'drops';
  }
  return unresolved ? 'unknown' : 'allows';
};

interface IosLogDestinations {
  /** False after `no logging on`: only the console receives messages. */
  on: boolean;
  /** The buffer's level, undefined when the buffer is off. */
  buffered: number | undefined;
  /** Whether the buffer is off because of `no logging buffered`. */
  bufferedOff: boolean;
  bufferFilter: IosLogFilter;
  /** Remote hosts: `logging host <host>` and the older `logging <host>` (olderLoggingHost), without the unspecified address. */
  hosts: Map<string, IosLogFilter>;
  discriminators: Map<string, Map<string, { action: string; pattern: string }>>;
  /** Host lines that name the unspecified address (isUnspecifiedAddress): no host. */
  unspecifiedHosts: Set<string>;
  /** The level sent to the hosts (`logging trap`). */
  trap: number;
  /** Whether the last `logging trap` line is `no logging trap`. */
  trapOff: boolean;
}

const iosLogDestinationsFact = defineFact('cisco-ios/log-destinations', (doc): IosLogDestinations => {
  const out: IosLogDestinations = {
    on: true,
    buffered: undefined,
    bufferedOff: false,
    bufferFilter: {},
    hosts: new Map(),
    discriminators: new Map(),
    unspecifiedHosts: new Set(),
    trap: 6,
    trapOff: false,
  };
  for (const node of doc.topLevel()) {
    const words = wordsOf(node);
    const off = words[0] === 'no';
    const [command, setting, ...rest] = off ? words.slice(1) : words;
    if (command !== 'logging' || setting === undefined) continue;
    if (setting === 'on') {
      out.on = !off;
    } else if (setting === 'buffered') {
      if (rest[0] === 'xml') continue;
      if (rest[0] === 'filtered') {
        out.bufferFilter.filtered = !off;
      } else if (off) {
        out.buffered = undefined;
        out.bufferedOff = true;
        out.bufferFilter = {};
      } else {
        const args = rest[0] === 'discriminator' ? rest.slice(2) : rest;
        out.buffered = args.map(iosSeverity).find((level) => level !== undefined) ?? 7;
        const filter = iosLogFilter(node.params.slice(2));
        out.bufferFilter = { ...filter, filtered: out.bufferFilter.filtered || filter.filtered };
        out.bufferedOff = false;
      }
    } else if (setting === 'discriminator') {
      const [name, ...criteria] = node.params.slice(off ? 3 : 2);
      if (!name) continue;
      if (off) {
        out.discriminators.delete(name);
        continue;
      }
      const terms = out.discriminators.get(name) ?? new Map();
      for (let i = 0; i < criteria.length; i += 3) {
        const field = criteria[i]?.toLowerCase();
        const action = criteria[i + 1]?.toLowerCase();
        const pattern = criteria[i + 2];
        if (field && (action === 'drops' || action === 'includes') && pattern) terms.set(field, { action, pattern });
        else {
          terms.set('unresolved', { action: '', pattern: '' });
          break;
        }
      }
      out.discriminators.set(name, terms);
    } else if (setting === 'trap') {
      out.trap = (off ? undefined : iosSeverity(rest[0])) ?? 6;
      out.trapOff = off;
    } else {
      const host = setting === 'host' ? (rest[0] === 'ipv6' ? rest[1] : rest[0]) : olderLoggingHost(setting);
      if (host === undefined) continue;
      if (isUnspecifiedAddress(host)) {
        if (off) out.unspecifiedHosts.delete(host);
        else out.unspecifiedHosts.add(host);
      } else {
        const afterHost = setting === 'host' ? (rest[0] === 'ipv6' ? 4 : 3) : 2;
        const options = iosLogFilter(node.params.slice(afterHost + Number(off)));
        const destination = `${host} ${options.vrf ?? ''}`;
        if (off) out.hosts.delete(destination);
        else out.hosts.set(destination, options);
      }
    }
  }
  return out;
});

/**
 * Whether the IOS log destinations keep the neighbour-change message: the
 * destinations that keep it, or why none does.
 */
const iosAdjchangeKept = (
  d: IosLogDestinations
): { kept: true; by: string } | { kept: false; why: string; trapOff?: boolean; filtered?: boolean } => {
  if (!d.on) return { kept: false, why: '"no logging on" sends messages to the console only' };
  const filterWhy = (filter: IosLogFilter): string | undefined => {
    if (filter.discriminator) {
      const terms = d.discriminators.get(filter.discriminator);
      const decision = terms ? iosDiscriminatorDecision(terms) : 'unknown';
      if (decision === 'drops') return `logging discriminator "${filter.discriminator}" filters %BGP-5-ADJCHANGE`;
      if (decision === 'unknown') return `logging discriminator "${filter.discriminator}" leaves %BGP-5-ADJCHANGE delivery unverified`;
    }
    if (filter.filtered) return 'an Embedded Syslog Manager filter leaves message delivery unverified';
    return undefined;
  };
  const bufferLevel = d.buffered !== undefined && d.buffered >= BGP_ADJCHANGE_SEVERITY;
  const bufferFilterWhy = bufferLevel ? filterWhy(d.bufferFilter) : undefined;
  const buffer = bufferLevel && bufferFilterWhy === undefined;
  const hostLevel = d.hosts.size > 0 && !d.trapOff && d.trap >= BGP_ADJCHANGE_SEVERITY;
  const hostFilters = hostLevel ? [...d.hosts.values()].map(filterWhy) : [];
  const hosts = hostLevel && hostFilters.some((why) => why === undefined);
  if (buffer && hosts) return { kept: true, by: 'the logging buffer and a syslog host keep' };
  if (buffer) return { kept: true, by: 'the logging buffer keeps' };
  if (hosts) return { kept: true, by: 'a syslog host keeps' };
  const unspecified = [...d.unspecifiedHosts][0];
  const why = [
    bufferFilterWhy ?? (d.buffered !== undefined
      ? `"logging buffered" keeps messages up to level ${d.buffered} only`
      : d.bufferedOff
        ? '"no logging buffered" turns the buffer off'
        : 'there is no "logging buffered" line, and whether the buffer is on by default varies by platform (off on most)'),
    d.hosts.size === 0
      ? unspecified !== undefined
        ? `the only syslog host given is the unspecified address ${unspecified}, which names no host`
        : 'no "logging host" is configured'
      : d.trapOff
        ? '"no logging trap" is read as turning logging to the syslog hosts off: Cisco\'s Catalyst switch configuration guides say it disables logging to syslog servers, while the ESM command reference says it returns the host level to its default'
        : hostLevel
          ? [...new Set(hostFilters)].join(', and ')
          : `"logging trap" sends messages up to level ${d.trap} only`,
  ];
  return {
    kept: false,
    why: why.join(', and '),
    trapOff: d.hosts.size > 0 && d.trapOff,
    filtered: bufferFilterWhy !== undefined || hostFilters.length > 0,
  };
};

/** The level at which NX-OS logs to its log file by default (NX-OS 10.6(x) system message logging, default settings). */
const NXOS_LOGFILE_DEFAULT_LEVEL = 5;

/**
 * Where NX-OS keeps system messages and the level the BGP facility logs at,
 * from the top-level `logging` lines, the last line of each setting winning
 * (Nexus 9000 NX-OS System Management Configuration Guide 10.6(x), system
 * message logging). Defaults there: the log file logs messages at level 5;
 * there is no syslog server; a `logging server` line without a level forwards
 * every message. The guide gives no default level for a facility (it refers
 * to `show logging level`), so BGP's default level is unverified. The console and terminal lines
 * display messages, and the NVRAM log keeps levels 0 to 2 only, so neither is read.
 */
interface NxosLogDestinations {
  /** The last `logging level bgp|all <n>` line and its level; undefined at the default. */
  bgpLevel: { level: number; line: string } | undefined;
  /** The log file's level; undefined after `no logging logfile`. */
  logfile: number | undefined;
  /** Whether a `logging logfile` or `no logging logfile` line is written. */
  logfileWritten: boolean;
  /** Syslog servers and the level each forwards up to (undefined: every message). */
  servers: Map<string, number | undefined>;
}

const nxosLogDestinationsFact = defineFact('cisco-nxos/log-destinations', (doc): NxosLogDestinations => {
  const out: NxosLogDestinations = { bgpLevel: undefined, logfile: NXOS_LOGFILE_DEFAULT_LEVEL, logfileWritten: false, servers: new Map() };
  for (const node of doc.topLevel()) {
    const words = wordsOf(node);
    const off = words[0] === 'no';
    const [command, setting, ...rest] = off ? words.slice(1) : words;
    if (command !== 'logging' || setting === undefined) continue;
    if (setting === 'logfile') {
      out.logfile = off ? undefined : (iosSeverity(rest[1]) ?? NXOS_LOGFILE_DEFAULT_LEVEL);
      out.logfileWritten = true;
    } else if (setting === 'server') {
      const host = rest[0];
      if (host === undefined || host === 'dns-refresh-interval' || isUnspecifiedAddress(host)) continue;
      if (off) out.servers.delete(host);
      else out.servers.set(host, /^[0-7]$/.test(rest[1] ?? '') ? Number(rest[1]) : undefined);
    } else if (setting === 'level') {
      // "no logging level" without a facility resets every facility
      const facility = rest[0];
      if (facility !== undefined && facility !== 'bgp' && facility !== 'all') continue;
      const level = off ? undefined : iosSeverity(rest[1]);
      out.bgpLevel = level === undefined ? undefined : { level, line: `logging level ${facility ?? 'bgp'} ${level}` };
    }
  }
  return out;
});

/**
 * Whether NX-OS logs the neighbour-change message and keeps it: the
 * destinations that keep it, or why it is not logged or not kept.
 */
const nxosAdjchangeKept = (d: NxosLogDestinations): { kept: true; by: string } | { kept: false; logged: boolean | undefined; why: string } => {
  if (d.bgpLevel && d.bgpLevel.level < BGP_ADJCHANGE_SEVERITY) {
    return { kept: false, logged: false, why: `"${d.bgpLevel.line}" logs BGP messages up to level ${d.bgpLevel.level} only` };
  }
  const file = d.logfile !== undefined && d.logfile >= BGP_ADJCHANGE_SEVERITY;
  const serverLevels = [...d.servers.values()];
  const server = serverLevels.some((level) => level === undefined || level >= BGP_ADJCHANGE_SEVERITY);
  const fileName = d.logfileWritten ? 'the log file' : `the log file (on at level ${NXOS_LOGFILE_DEFAULT_LEVEL} by default)`;
  if (file && server) return { kept: true, by: `${fileName} and a syslog server keep` };
  if (file) return { kept: true, by: `${fileName} keeps` };
  if (server) return { kept: true, by: 'a syslog server keeps' };
  const highest = Math.max(...serverLevels.filter((level): level is number => level !== undefined));
  const why = [
    d.logfile === undefined ? '"no logging logfile" turns the log file off' : `"logging logfile" keeps messages up to level ${d.logfile} only`,
    d.servers.size === 0 ? 'no "logging server" is configured' : `every "logging server" forwards messages up to level ${highest} only`,
  ];
  return { kept: false, logged: d.bgpLevel === undefined ? undefined : true, why: why.join(', and ') };
};

/** A neighbour's own or inherited NX-OS `log-neighbor-changes` setting, and the template it comes from. */
interface NxosNeighborLog {
  state: 'on' | 'disable';
  /** The template that sets it ("template peer-session S"), undefined when the neighbour sets it itself. */
  template: string | undefined;
}

/**
 * One NX-OS neighbour-level `log-neighbor-changes` line: `log-neighbor-changes`
 * logs the neighbour's changes and `log-neighbor-changes disable` stops it
 * (Nexus 9000 command reference 10.2(x), neighbour session mode); the 10.6(x)
 * BGP guide's example writes the disable form as `disable log-neighbor-changes`.
 * `no` and `default` forms remove the neighbour's own setting ("default":
 * "Inherit values from a peer template").
 */
const nxosNeighborLogLine = (line: ConfigNode): NxosNeighborLog['state'] | 'clear' | undefined => {
  const w = wordsOf(line);
  if (w[0] === 'log-neighbor-changes') return w.length === 1 ? 'on' : w.length === 2 && w[1] === 'disable' ? 'disable' : undefined;
  if (w.length === 2 && w[0] === 'disable' && w[1] === 'log-neighbor-changes') return 'disable';
  return (w[0] === 'no' || w[0] === 'default') && w[1] === 'log-neighbor-changes' ? 'clear' : undefined;
};

/** Every line below `node`, at any depth, in configuration order. */
const nxosLinesBelow = (node: ConfigNode): ConfigNode[] => node.children.flatMap((c) => [c, ...nxosLinesBelow(c)]);

/** The last neighbour-level setting among `lines` ('clear' removes an earlier one). */
const nxosOwnNeighborLog = (lines: readonly ConfigNode[]): NxosNeighborLog['state'] | undefined => {
  let state: NxosNeighborLog['state'] | undefined;
  for (const line of lines) {
    const read = nxosNeighborLogLine(line);
    if (read !== undefined) state = read === 'clear' ? undefined : read;
  }
  return state;
};

/** The `inherit peer <name>` and `inherit peer-session <name>` lines among `lines`, as template keys. */
const nxosSessionInherits = (lines: readonly ConfigNode[]): string[] =>
  lines.flatMap((line) => {
    const w = wordsOf(line);
    const name = line.params[2];
    return w[0] === 'inherit' && (w[1] === 'peer' || w[1] === 'peer-session') && name ? [`${w[1]} ${name}`] : [];
  });

/** A `router bgp` level or a `vrf <name>` section under it, with its own setting and neighbours. */
interface NxosBgpContext {
  /** The `vrf <name>` section; undefined for the router level (the default VRF). */
  vrf: ConfigNode | undefined;
  /** The last `log-neighbor-changes` or `no log-neighbor-changes` line of the context. */
  setting: ConfigNode | undefined;
  neighbors: Map<string, { node: ConfigNode; lines: ConfigNode[] }>;
}

const nxosIndent = (node: ConfigNode): number => /^[ \t]*/.exec(node.rawText)?.[0].length ?? 0;

/**
 * The router level and each `vrf <name>` section of an NX-OS `router bgp`,
 * and the lines of its `template peer` and `template peer-session` sections
 * by key. Sections with the same VRF or template name are one VRF or one
 * template, their lines read in order.
 *
 * NX-OS writes the `vrf` sections last; in text that lost its indentation the
 * parser places a VRF's neighbours after the `vrf` line instead of under it,
 * so there every line after an unindented `vrf` line belongs to that VRF. In
 * such text a section-level line written after an `address-family` line is
 * parsed into the address family; `log-neighbor-changes` is not an
 * address-family command (Nexus 9000 command reference 10.2(x): VRF and
 * neighbour modes only), so there it is read as the section's.
 */
const nxosBgpContexts = (
  routers: readonly ConfigNode[]
): { base: NxosBgpContext; contexts: NxosBgpContext[]; templates: Map<string, ConfigNode[]> } => {
  const base: NxosBgpContext = { vrf: undefined, setting: undefined, neighbors: new Map() };
  const contexts = [base];
  const vrfs = new Map<string, NxosBgpContext>();
  const templates = new Map<string, ConfigNode[]>();
  const take = (ctx: NxosBgpContext, line: ConfigNode, routerIndent: number): void => {
    const w = wordsOf(line);
    const name = line.params[1];
    if (NXOS_LOG_NEIGHBOR_CHANGES.test(line.id.trim())) ctx.setting = line;
    else if (w[0] === 'neighbor' && name) {
      const peer = ctx.neighbors.get(name) ?? { node: line, lines: [] };
      for (const child of nxosLinesBelow(line)) peer.lines.push(child);
      ctx.neighbors.set(name, peer);
    } else if (w[0] === 'address-family' && nxosIndent(line) <= routerIndent) {
      for (const below of nxosLinesBelow(line)) if (NXOS_LOG_NEIGHBOR_CHANGES.test(below.id.trim())) ctx.setting = below;
    }
  };
  for (const router of routers) {
    let flatVrf: NxosBgpContext | undefined;
    const routerIndent = nxosIndent(router);
    for (const child of router.children) {
      const w = wordsOf(child);
      const name = child.params[1];
      if (w[0] === 'vrf' && name !== undefined && w[1] !== 'member') {
        let ctx = vrfs.get(name);
        if (!ctx) {
          ctx = { vrf: child, setting: undefined, neighbors: new Map() };
          vrfs.set(name, ctx);
          contexts.push(ctx);
        }
        for (const line of child.children) take(ctx, line, routerIndent);
        flatVrf = nxosIndent(child) <= routerIndent ? ctx : undefined;
      } else if (w[0] === 'template' && (w[1] === 'peer' || w[1] === 'peer-session') && child.params[2]) {
        const key = `${w[1]} ${child.params[2]}`;
        templates.set(key, [...(templates.get(key) ?? []), ...nxosLinesBelow(child)]);
      } else {
        take(flatVrf ?? base, child, routerIndent);
      }
    }
  }
  return { base, contexts, templates };
};

/**
 * The `log-neighbor-changes` setting a neighbour has: its own line (in its
 * section or its address families, the last one winning), else the first
 * template it inherits that sets one (a template's own line before the
 * templates it inherits). Undefined when neither sets it: the context's line
 * then decides.
 */
const nxosNeighborLog = (lines: readonly ConfigNode[], templates: ReadonlyMap<string, readonly ConfigNode[]>): NxosNeighborLog | undefined => {
  const own = nxosOwnNeighborLog(lines);
  if (own) return { state: own, template: undefined };
  const seen = new Set<string>();
  const fromTemplate = (key: string): NxosNeighborLog | undefined => {
    const below = templates.get(key);
    if (!below || seen.has(key)) return undefined;
    seen.add(key);
    const state = nxosOwnNeighborLog(below);
    if (state) return { state, template: `template ${key}` };
    for (const next of nxosSessionInherits(below)) {
      const found = fromTemplate(next);
      if (found) return found;
    }
    return undefined;
  };
  for (const key of nxosSessionInherits(lines)) {
    const found = fromTemplate(key);
    if (found) return found;
  }
  return undefined;
};

/** At most three names, then how many more. */
const someNames = (names: readonly string[]): string =>
  names.length <= 3 ? names.join(', ') : `${names.slice(0, 3).join(', ')} and ${names.length - 3} more`;

const NXOS_NOT_CONFIGURED = 'BGP neighbor-change logging is not configured. Configure "log-neighbor-changes" under "router bgp".';

/**
 * CISCO-BGP-005 on NX-OS. The router level and each `vrf` section are judged
 * on their own `log-neighbor-changes`: the Nexus 9000 command reference lists
 * the command among the per-VRF commands, and no Cisco document read says
 * that the router-level line reaches neighbours under a `vrf`. A neighbour's
 * own or inherited `log-neighbor-changes [disable]` decides for that
 * neighbour. When something is logged, the logging level and destinations are
 * judged (nxosLogDestinationsFact).
 */
const nxosNeighborChangeResults = (router: ConfigNode, routers: readonly ConfigNode[], context: Context | undefined): RuleCheckResult => {
  const { base, contexts, templates } = nxosBgpContexts(routers);
  const findings: RuleResult[] = [];
  const isOn = (ctx: NxosBgpContext): boolean => ctx.setting !== undefined && !/^no\s/i.test(ctx.setting.id.trim());
  const anyNeighbor = contexts.some((ctx) => ctx.neighbors.size > 0);
  let logged = false;
  for (const ctx of contexts) {
    const on = isOn(ctx);
    const where = ctx.vrf ? ` in VRF ${ctx.vrf.params[1] ?? ''}` : '';
    const unlogged: string[] = [];
    for (const [id, { node: neighbor, lines }] of ctx.neighbors) {
      const own = nxosNeighborLog(lines, templates);
      if (own?.state === 'on' || (on && own === undefined)) {
        logged = true;
      } else if (on && own?.state === 'disable') {
        findings.push(
          offenderResult(
            'CISCO-BGP-005',
            neighbor,
            own.template
              ? `BGP neighbor ${id}${where} inherits "log-neighbor-changes disable" from "${own.template}", so its state changes are not logged. Remove the line from the template, or configure "log-neighbor-changes" under "neighbor ${id}".`
              : `BGP neighbor ${id}${where} has "log-neighbor-changes disable", so its state changes are not logged. Remove that line.`,
            'info'
          )
        );
      } else {
        unlogged.push(id);
      }
    }
    if (!ctx.vrf && on && !anyNeighbor) logged = true;
    if (!ctx.vrf) {
      // the router level: reported when its own neighbours are not logged, or
      // when no section has a neighbour (the router line is then what is judged)
      if (unlogged.length > 0 || (!anyNeighbor && !on)) {
        findings.push({ passed: false, message: NXOS_NOT_CONFIGURED, ruleId: 'CISCO-BGP-005', nodeId: router.id, level: 'info', loc: router.loc });
      }
    } else if (unlogged.length > 0) {
      const name = ctx.vrf.params[1] ?? '';
      findings.push(
        offenderResult(
          'CISCO-BGP-005',
          ctx.vrf,
          `BGP neighbor-change logging is not configured for VRF ${name}, so changes of its neighbors (${someNames(unlogged)}) are not logged${
            isOn(base) ? '; the line under "router bgp" is not read as reaching VRF neighbors' : ''
          }. Configure "log-neighbor-changes" under "vrf ${name}" in "router bgp".`,
          'info'
        )
      );
    }
  }
  const anchor = base.setting && isOn(base) ? base.setting : router;
  if (!logged) return findings;
  const doc = documentOf(context);
  if (!doc) return findings.length > 0 ? findings : passResult('CISCO-BGP-005', anchor, 'BGP log-neighbor-changes is enabled.');
  const destinations = doc.memo(nxosLogDestinationsFact);
  const kept = nxosAdjchangeKept(destinations);
  if (kept.kept) {
    if (destinations.bgpLevel === undefined) {
      findings.push(offenderResult(
        'CISCO-BGP-005',
        router,
        'BGP log-neighbor-changes is enabled, but the BGP facility level is unverified. Check "show logging level bgp" on this switch for level 5 or higher, or configure "logging level bgp 5" explicitly.',
        'info'
      ));
      return findings;
    }
    return findings.length > 0 ? findings : passResult('CISCO-BGP-005', anchor, `BGP log-neighbor-changes is enabled, and ${kept.by} the messages.`);
  }
  const enabled = kept.logged === true
    ? 'BGP neighbor changes are logged ("log-neighbor-changes")'
    : 'BGP neighbor-change logging is enabled ("log-neighbor-changes")';
  findings.push(offenderResult(
    'CISCO-BGP-005',
    router,
    kept.logged === false
      ? `"log-neighbor-changes" is configured, but ${kept.why}, so the neighbor-change messages (level ${BGP_ADJCHANGE_SEVERITY}) are not logged. Set "logging level bgp ${BGP_ADJCHANGE_SEVERITY}" or higher.`
      : `${enabled}, but the configuration has no log file or syslog server line that keeps the messages (level ${BGP_ADJCHANGE_SEVERITY}): ${kept.why}. Keep the log file at level ${BGP_ADJCHANGE_SEVERITY} or above ("logging logfile messages ${BGP_ADJCHANGE_SEVERITY}") or configure "logging server <address>" with a level of at least ${BGP_ADJCHANGE_SEVERITY}.`,
    'info'
  ));
  return findings;
};

/** The sections of a BGP process, keyed by the local AS. */
const bgpRouterSectionsFact = defineFact('cisco/bgp-router-sections', (doc) => {
  const groups = new Map<string, ConfigNode[]>();
  for (const node of doc.topLevel()) {
    const [router, bgp, as] = wordsOf(node);
    if (router !== 'router' || bgp !== 'bgp' || !as) continue;
    const sections = groups.get(as) ?? [];
    sections.push(node);
    groups.set(as, sections);
  }
  return groups;
});

const hasNxosRouterLog = (node: ConfigNode): boolean =>
  node.children.some((child) =>
    NXOS_LOG_NEIGHBOR_CHANGES.test(child.id.trim()) ||
    (wordsOf(child)[0] === 'address-family' && nxosIndent(child) <= nxosIndent(node) &&
      nxosLinesBelow(child).some((line) => NXOS_LOG_NEIGHBOR_CHANGES.test(line.id.trim())))
  );

/**
 * CISCO-BGP-005: BGP must have log-neighbor-changes enabled
 * IOS: "bgp log-neighbor-changes", and a destination that keeps the messages
 * (iosLogDestinationsFact). NX-OS (nxosNeighborChangeResults):
 * "log-neighbor-changes" under "router bgp" and under each "vrf" with
 * neighbours, no neighbour with "log-neighbor-changes disable", a BGP logging
 * level that logs the messages and a destination that keeps them
 * (nxosLogDestinationsFact).
 */
export const CiscoBgpLogNeighborChanges: IRule = {
  id: 'CISCO-BGP-005',
  selector: 'router bgp',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Routing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation:
      'Configure "bgp log-neighbor-changes" under BGP process, and keep the messages with "logging buffered" or "logging host <address>" at level 5 (notifications) or above. On NX-OS, configure "log-neighbor-changes" under "router bgp" and under each "vrf" that has neighbors, remove "log-neighbor-changes disable" from neighbors and their templates, verify that "show logging level bgp" reports 5 or above or configure "logging level bgp 5" explicitly, and keep the messages in the log file or a "logging server" at level 5 or above.',
  },
  check: (node: ConfigNode, context?: Context): RuleCheckResult => {
    const doc = documentOf(context);
    const as = node.params[2];
    const group = as ? doc?.memo(bgpRouterSectionsFact).get(as.toLowerCase()) : undefined;
    const routers = group?.includes(node) ? group : [node];
    const nxos = routers.some(hasNxosRouterLog) || (!routers.some(hasBgpLogNeighborChanges) && (
      doc?.vendor?.id === 'cisco-nxos' || isNxosConfiguration(context) ||
      routers.some((router) => router.children.some((c) =>
        NXOS_BGP_CHILD.test(c.id.trim()) || (/^neighbor\s/i.test(c.id.trim()) && c.children.length > 0)))
    ));
    if (nxos) return routers[0] === node ? nxosNeighborChangeResults(node, routers, context) : [];
    if (!hasBgpLogNeighborChanges(node)) {
      // Cisco documents two defaults: the command reference says logging of
      // neighbor resets "is not enabled", the IOS XE 17.x basic BGP guide says
      // it is enabled by default. Without an explicit "no ..." line the state
      // is unknown, so say so (docs/vendor-defaults.md).
      const explicitOff = hasChildCommand(node, 'no bgp log-neighbor-changes');
      return {
        passed: false,
        message: explicitOff
          ? 'BGP neighbor changes are not logged. Configure "bgp log-neighbor-changes" for visibility.'
          : 'BGP neighbor-change logging is not configured. Cisco documentation is not consistent on whether this is logged by default, so set "bgp log-neighbor-changes" explicitly.',
        ruleId: 'CISCO-BGP-005',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }
    // IOS: the messages must also reach a destination that keeps them.
    if (doc && !isNxosConfiguration(context) && doc.vendor?.id !== 'cisco-nxos') {
      const destination = iosAdjchangeKept(doc.memo(iosLogDestinationsFact));
      if (!destination.kept) {
        return {
          passed: false,
          message: `BGP neighbor changes are logged ("bgp log-neighbor-changes"), but the configuration has no logging buffer or syslog host line that keeps the messages (%BGP-5-ADJCHANGE, level ${BGP_ADJCHANGE_SEVERITY}): ${destination.why}. ${
            destination.trapOff
              ? `Configure "logging buffered" with a level of at least ${BGP_ADJCHANGE_SEVERITY} (notifications), or replace "no logging trap" with "logging trap notifications" or a less severe level.`
              : destination.filtered
                ? 'Review the filters on the logging destinations or configure a destination that admits BGP neighbor changes.'
                : `Configure "logging buffered" or "logging host <address>" with a level of at least ${BGP_ADJCHANGE_SEVERITY} (notifications).`
          }`,
          ruleId: 'CISCO-BGP-005',
          nodeId: node.id,
          level: 'info',
          loc: node.loc,
        };
      }
      return passResult('CISCO-BGP-005', node, `BGP log-neighbor-changes is enabled, and ${destination.by} the messages.`);
    }
    return passResult('CISCO-BGP-005', node, 'BGP log-neighbor-changes is enabled.');
  },
};

/**
 * Whether the last top-level `system default switchport` or `no system default
 * switchport` line is the positive one (NX-OS: interfaces default to Layer 2).
 */
const systemDefaultSwitchport = (top: readonly ConfigNode[]): boolean => {
  let on = false;
  for (const n of top) {
    const id = n.id.trim().toLowerCase();
    if (id === 'system default switchport') on = true;
    else if (id === 'no system default switchport') on = false;
  }
  return on;
};

/** Description words that mark a WAN interface for CISCO-DATA-001 (see isWanInterface in the core helpers). */
const URPF_WAN_WORDS = ['wan', 'internet', 'isp', 'external', 'outside', 'border', 'edge'] as const;

/** Description words that mark an external interface for CISCO-DATA-002..004 (isWanInterface or isExternalFacing). */
const EXTERNAL_INTERFACE_WORDS = [...URPF_WAN_WORDS, 'dmz', 'perimeter'] as const;

/**
 * CISCO-DATA-001: Interfaces described as WAN or external should have uRPF enabled
 */
export const CiscoWanUrpf: IRule = {
  id: 'CISCO-DATA-001',
  selector: 'interface',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure "ip verify unicast source reachable-via rx" (strict) or "ip verify unicast source reachable-via any" (loose).',
    security: {
      cwe: ['CWE-290'],
    },
    tags: [
      { type: 'general', label: 'anti-spoofing' },
      { type: 'general', label: 'urpf' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    // uRPF is an interface command of Layer 3 interfaces: an NX-OS switchport (a trunk to an "edge" switch) has none.
    // Layer 2 by a switchport line, or by "system default switchport" with no "no switchport" line.
    const top = documentOf(context)?.topLevel();
    const nxosSwitchport =
      isNxosConfiguration(context) &&
      !hasChildCommand(node, 'no switchport') &&
      (node.children.some((c) => /^switchport(?:\s|$)/i.test(c.id.trim())) ||
        (top !== undefined && systemDefaultSwitchport(top)));
    if (isAdminDown(node, context) || isLoopbackInterface(node.id) || isTunnelInterface(node.id) || nxosSwitchport) {
      return passResult('CISCO-DATA-001', node, 'Not applicable.');
    }
    if (!isWanInterface(node)) {
      return passResult('CISCO-DATA-001', node, notJudgedMessage(URPF_WAN_WORDS));
    }
    if (!hasUrpf(node)) {
      return {
        passed: false,
        message: `WAN interface "${interfaceLabel(node)}" should have uRPF enabled for anti-spoofing protection.`,
        ruleId: 'CISCO-DATA-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }
    return passResult('CISCO-DATA-001', node, 'uRPF is enabled on WAN interface.');
  },
};

interface ExternalInterfaceCheck {
  ruleId: string;
  /** The "no ..." command the interface must carry. */
  command: string;
  present: (node: ConfigNode) => boolean;
  ok: string;
  failureMessage?: (label: string) => string;
}

/** Shared check of CISCO-DATA-002..004: inspect how an interface described as external handles a feature. */
const checkExternalInterface = (node: ConfigNode, opts: ExternalInterfaceCheck): RuleResult => {
  if (isShutdown(node) || isLoopbackInterface(node.id)) {
    return passResult(opts.ruleId, node, 'Not applicable.');
  }
  if (!isWanInterface(node) && !isExternalFacing(node)) {
    return passResult(opts.ruleId, node, notJudgedMessage(EXTERNAL_INTERFACE_WORDS));
  }
  if (!opts.present(node)) {
    const label = interfaceLabel(node);
    return {
      passed: false,
      message: opts.failureMessage?.(label) ?? `External interface "${label}" should have "${opts.command}" configured.`,
      ruleId: opts.ruleId,
      nodeId: node.id,
      level: 'warning',
      loc: node.loc,
    };
  }
  return passResult(opts.ruleId, node, opts.ok);
};

/**
 * CISCO-DATA-002: Interfaces described as WAN or external should have IP redirects disabled
 */
export const CiscoWanNoIpRedirects: IRule = {
  id: 'CISCO-DATA-002',
  selector: 'interface',
  vendor: 'cisco-ios',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure "no ip redirects" on WAN interfaces.',
    security: {
      cwe: ['CWE-284'],
    },
    tags: [
      { type: 'general', label: 'hardening' },
      { type: 'general', label: 'icmp' },
    ],
  },
  check: (node: ConfigNode): RuleResult =>
    checkExternalInterface(node, {
      ruleId: 'CISCO-DATA-002',
      command: 'no ip redirects',
      present: hasNoIpRedirects,
      ok: 'IP redirects disabled.',
    }),
};

/**
 * CISCO-DATA-003: Review ICMP unreachables on interfaces described as WAN or external
 */
export const CiscoWanNoIpUnreachables: IRule = {
  id: 'CISCO-DATA-003',
  selector: 'interface',
  vendor: 'cisco-ios',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Review the interface policy and keep ICMP unreachables enabled by default. On Cisco IOS, "no ip unreachables" suppresses the fragmentation-needed messages used by IPv4 Path MTU Discovery and can cause traffic to stall on paths with a smaller MTU.',
    security: {
      cwe: ['CWE-200'],
    },
    tags: [
      { type: 'general', label: 'hardening' },
      { type: 'general', label: 'icmp' },
      { type: 'general', label: 'information-disclosure' },
    ],
  },
  check: (node: ConfigNode): RuleResult =>
    checkExternalInterface(node, {
      ruleId: 'CISCO-DATA-003',
      command: 'no ip unreachables',
      present: hasNoIpUnreachables,
      ok: 'IP unreachables disabled.',
      failureMessage: (label) =>
        `External interface "${label}" does not explicitly disable ICMP unreachables. Review the interface policy and keep the default unless the impact on IPv4 Path MTU Discovery has been assessed.`,
    }),
};

/**
 * CISCO-DATA-004: Interfaces described as WAN or external should have proxy-arp disabled
 */
export const CiscoWanNoProxyArp: IRule = {
  id: 'CISCO-DATA-004',
  selector: 'interface',
  vendor: 'cisco-ios',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure "no ip proxy-arp" on WAN interfaces.',
    security: {
      cwe: ['CWE-290'],
    },
    tags: [
      { type: 'general', label: 'hardening' },
      { type: 'general', label: 'arp' },
    ],
  },
  check: (node: ConfigNode): RuleResult =>
    checkExternalInterface(node, {
      ruleId: 'CISCO-DATA-004',
      command: 'no ip proxy-arp',
      present: hasNoProxyArp,
      ok: 'Proxy ARP disabled.',
    }),
};

/**
 * CISCO-DATA-005: Interfaces must not enable directed broadcast
 */
export const CiscoNoDirectedBroadcast: IRule = {
  id: 'CISCO-DATA-005',
  selector: 'interface',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Service-Hardening',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure "no ip directed-broadcast" on all interfaces.',
    security: {
      cwe: ['CWE-400'],
      cvssScore: 7.5,
    },
    tags: [
      { type: 'general', label: 'hardening' },
      { type: 'general', label: 'smurf-attack' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    if (isAdminDown(node, context) || isLoopbackInterface(node.id)) {
      return passResult('CISCO-DATA-005', node, 'Not applicable.');
    }
    // Disabled by default since IOS 12.0; only an explicit "ip directed-broadcast" enables it.
    const line = node.children.find((child) => {
      const words = wordsOf(child);
      return words[0] === 'ip' && words[1] === 'directed-broadcast';
    });
    if (line && !hasNoDirectedBroadcast(node)) {
      // The form with an access list (IOS `ip directed-broadcast 110`, NX-OS
      // `ip directed-broadcast <acl-name>`) forwards only what the list
      // permits: the controlled use Cisco's hardening guide describes.
      const acl = line.params[2];
      if (acl && acl.toLowerCase() !== 'hw-assist') {
        return {
          passed: false,
          message: `Interface "${interfaceLabel(node)}" forwards directed broadcasts that access list ${acl} permits. Keep it only where the network needs directed broadcasts.`,
          ruleId: 'CISCO-DATA-005',
          nodeId: node.id,
          level: 'info',
          loc: node.loc,
        };
      }
      return {
        passed: false,
        message: `Interface "${interfaceLabel(node)}" has ip directed-broadcast enabled. Disable with "no ip directed-broadcast".`,
        ruleId: 'CISCO-DATA-005',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }
    return passResult('CISCO-DATA-005', node, 'Directed broadcast is disabled (default).');
  },
};

/**
 * CISCO-SNMP-001: No default SNMP community strings beyond public/private
 *
 * NET-SNMP-002 already reports `public` and `private` on the same line, so
 * this rule reports only the other well-known names (community, snmp, admin,
 * cisco, secret, test, default).
 */
export const CiscoSnmpNoDefaultCommunity: IRule = {
  id: 'CISCO-SNMP-001',
  selector: 'snmp-server community',
  vendor: ['cisco-ios', 'cisco-nxos'],
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Use complex, non-default SNMP community strings. Preferably migrate to SNMPv3.',
    security: {
      cwe: ['CWE-798'],
      cvssScore: 9.8,
    },
    tags: [
      { type: 'general', label: 'snmp' },
      { type: 'general', label: 'default-credentials' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    const community = node.params[2]?.toLowerCase();

    // public/private: reported by NET-SNMP-002 on this same line.
    if (
      community &&
      community !== 'public' &&
      community !== 'private' &&
      isDefaultSnmpCommunity(community)
    ) {
      return {
        passed: false,
        message: `Default SNMP community string "${community}" detected. Use a complex string or migrate to SNMPv3.`,
        ruleId: 'CISCO-SNMP-001',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return passResult('CISCO-SNMP-001', node, 'SNMP community is not a default name.');
  },
};

/**
 * CISCO-CTRL-003: HSRP authentication must be MD5
 *
 * Reports each HSRP group whose authentication exists but is not `md5` (for
 * example `authentication text`), on that group's `standby ... authentication`
 * line. A line without a group number belongs to group 0. A group with no
 * authentication line is NET-FHRP-002's finding, so it passes here.
 */
export const CiscoHsrpMd5Authentication: IRule = {
  id: 'CISCO-CTRL-003',
  selector: 'interface',
  vendor: 'cisco-ios',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "standby <group> authentication md5 key-string <key>" for HSRP.',
    security: {
      cwe: ['CWE-306'],
    },
    tags: [
      { type: 'general', label: 'fhrp' },
      { type: 'general', label: 'authentication' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    // `standby [group] ip [address]`: the address is optional (learned from
    // the active router), so `standby 1 ip` alone is an HSRP group too.
    const hasHsrp = node.children.some((child) => /^standby(?:\s+\d+)?\s+ip(?:\s|$)/i.test(child.id.trim()));
    if (!hasHsrp) {
      return passResult('CISCO-CTRL-003', node, 'No HSRP configured.');
    }

    // `standby [group] authentication ...`: a line without a group number is
    // group 0. A later line for the same group replaces an earlier one.
    const authByGroup = new Map<number, { line: ConfigNode; md5: boolean }>();
    for (const child of node.children) {
      const match = /^standby(?:\s+(\d+))?\s+authentication(?:\s+(\S+))?/i.exec(child.id.trim());
      if (!match) continue;
      authByGroup.set(Number(match[1] ?? 0), { line: child, md5: match[2]?.toLowerCase() === 'md5' });
    }
    if (authByGroup.size === 0) {
      // No authentication at all: NET-FHRP-002 reports it.
      return passResult('CISCO-CTRL-003', node, 'No HSRP authentication (reported by NET-FHRP-002).');
    }

    // A group with no authentication line is NET-FHRP-002's finding, not this rule's.
    const findings: RuleResult[] = [];
    for (const [group, { line, md5 }] of authByGroup) {
      if (md5) continue;
      findings.push({
        passed: false,
        message: `HSRP group ${group} on interface "${node.params.slice(1).join(' ')}" has authentication that is not MD5. Configure "standby ${group} authentication md5 key-string <key>".`,
        ruleId: 'CISCO-CTRL-003',
        nodeId: line.id,
        level: 'warning',
        loc: line.loc,
      });
    }
    if (findings.length > 0) return findings;

    return passResult('CISCO-CTRL-003', node, 'HSRP has MD5 authentication configured.');
  },
};

// ============================================================================
// Reference rules: objects referred to but not defined, or defined but unused
//. They read the symbol table from
// context.getSymbols(), judge the whole configuration once at its first
// statement, and report one result per offender at the offender's own line.
// IOS behaviour for each case is recorded in docs/vendor-defaults.md.
// ============================================================================

/**
 * Check of a reference rule: runs on every node (no selector), judges the
 * symbol table once at the first statement, and returns one result per
 * finding, or a single pass at the first statement. A snippet (for example
 * an editor selection, parsed with source 'snippet') is not judged: the
 * objects it uses are usually defined outside it.
 */
const judgedOnSymbols =
  (ruleId: string, passMessage: string, judge: (symbols: SymbolTable) => RuleResult[]) =>
  (node: ConfigNode, context: Context): RuleCheckResult => {
    if (documentOf(context)?.firstStatement() !== node || node.source === 'snippet') return [];
    const symbols = context.getSymbols?.('cisco-ios');
    if (!symbols) return [];
    const findings = judge(symbols);
    // The anchor is the first statement, which can be a secret line
    return findings.length > 0 ? findings : { ...passResult(ruleId, node, passMessage), nodeId: maskSecretLine(node, context) };
  };

const SYMBOL_KIND_LABELS: Record<SymbolKind, string> = {
  acl: 'ACL',
  'ipv6-acl': 'IPv6 ACL',
  'mac-acl': 'MAC ACL',
  'prefix-list': 'prefix-list',
  'ipv6-prefix-list': 'IPv6 prefix-list',
  'route-map': 'route-map',
  'community-list': 'community-list',
  'extcommunity-list': 'extcommunity-list',
  'as-path-list': 'as-path access-list',
  'class-map': 'class-map',
  'policy-map': 'policy-map',
};

/** "an IPv4 or IPv6 ACL" style label for the kinds a reference accepts. */
const referenceKindLabel = (ref: SymbolReference): string => {
  const kinds = new Set(ref.kinds);
  if (kinds.has('acl') && kinds.has('ipv6-acl')) return kinds.has('mac-acl') ? 'ACL (IPv4, IPv6 or MAC)' : 'ACL (IPv4 or IPv6)';
  if (kinds.has('prefix-list') && kinds.has('ipv6-prefix-list')) return 'prefix-list (IPv4 or IPv6)';
  return SYMBOL_KIND_LABELS[ref.kind];
};

/** First definition of each kind and lower-cased name, built once per table. */
const caseFoldedIndexes = new WeakMap<SymbolTable, Map<string, SymbolDefinition>>();

const caseFoldedKey = (kind: SymbolKind, name: string): string => `${kind}\u0000${name.toLowerCase()}`;

const caseFoldedIndexOf = (symbols: SymbolTable): Map<string, SymbolDefinition> => {
  let index = caseFoldedIndexes.get(symbols);
  if (!index) {
    index = new Map();
    for (const def of symbols.definitions) {
      const key = caseFoldedKey(def.kind, def.name);
      if (!index.has(key)) index.set(key, def);
    }
    caseFoldedIndexes.set(symbols, index);
  }
  return index;
};

/** A note when an object of an accepted kind differs from the name only in case. */
const caseHint = (symbols: SymbolTable, ref: SymbolReference): string => {
  const index = caseFoldedIndexOf(symbols);
  for (const kind of ref.kinds) {
    const near = index.get(caseFoldedKey(kind, ref.name));
    if (near) return ` ${SYMBOL_KIND_LABELS[kind]} "${near.name}" differs only in case; IOS names are case-sensitive.`;
  }
  return '';
};

const undefinedReferenceResult = (
  ruleId: string,
  symbols: SymbolTable,
  ref: SymbolReference,
  level: RuleResult['level'],
  effect: string
): RuleResult =>
  offenderResult(
    ruleId,
    ref.node,
    `"${ref.node.id.trim()}" refers to ${referenceKindLabel(ref)} "${ref.name}", which is not defined. ${effect}${caseHint(symbols, ref)}`,
    level
  );

const isFilterUsage = (ref: SymbolReference): boolean => ref.usage === 'interface-filter' || ref.usage === 'line-filter';

/**
 * CISCO-REF-001: An interface or line filter must not name an undefined ACL
 *
 * `ip access-group`, `ipv6 traffic-filter`, `access-class` and
 * `ipv6 access-class` naming an ACL that does not exist. Cisco documents that
 * IOS passes all packets when the referenced ACL does not exist, so the
 * filter is silently open.
 */
export const CiscoUndefinedFilterAcl: IRule = {
  id: 'CISCO-REF-001',
  scope: 'config',
  vendor: 'cisco-ios',
  category: 'Network-Segmentation',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description:
      'An interface or line filter (ip access-group, ipv6 traffic-filter, access-class) must name an ACL that is defined; IOS passes all traffic through a missing ACL.',
    remediation:
      'Define the ACL the filter names (check the spelling and case: IOS ACL names are case-sensitive), or point the filter at the intended ACL.',
    security: {
      cwe: ['CWE-284'],
      cvssScore: 7.5,
    },
    tags: [
      { type: 'general', label: 'acl' },
      { type: 'general', label: 'reference' },
      { type: 'general', label: 'experimental' },
    ],
  },
  check: judgedOnSymbols('CISCO-REF-001', 'Every interface and line filter names a defined ACL.', (symbols) =>
    symbols
      .undefinedReferences(['acl', 'ipv6-acl'])
      .filter(isFilterUsage)
      .map((ref) =>
        undefinedReferenceResult(
          'CISCO-REF-001',
          symbols,
          ref,
          'error',
          'IOS filters nothing when the ACL does not exist: all traffic passes.'
        )
      )
  ),
};

const ACL_USAGE_EFFECTS: Partial<Record<SymbolReference['usage'], string>> = {
  'management-filter':
    "Cisco's ACL guide says all packets pass when an access list referenced by name does not exist. It does not say so for this command or for numbered ACLs, so assume this filter admits every host.",
  'route-map-match': 'The route-map entry does not match what was intended.',
  'class-map-match': 'The class does not classify the intended traffic.',
  'crypto-match': 'The crypto map (or GETVPN group) protects no traffic, or not the intended traffic.',
  nat: 'The NAT rule does not translate the intended traffic.',
  'distribute-list': 'The routing filter does not filter as intended.',
  'bgp-neighbor': 'The BGP filter does not filter as intended.',
};

/**
 * CISCO-REF-002: ACL references outside interface and line filters must resolve
 *
 * SNMP, NTP and HTTP server ACLs, route-map and class-map matches, crypto map
 * `match address`, NAT `list`, and routing distribute-lists that name an ACL
 * that does not exist. Cisco's ACL guide says all packets pass when an access
 * list referenced by name does not exist; it says nothing specific about SNMP,
 * NTP or HTTP server filters or numbered ACLs, so the message applies that
 * general rule and assumes the filter admits every host. Elsewhere the command
 * does not filter or match as intended. The rule reports a warning.
 */
export const CiscoUndefinedAclReference: IRule = {
  id: 'CISCO-REF-002',
  scope: 'config',
  vendor: 'cisco-ios',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description:
      'Commands that name an ACL (SNMP, NTP, route-map and class-map matches, crypto maps, NAT, distribute-lists) must name an ACL that is defined.',
    remediation:
      'Define the ACL the command names (check the spelling and case: IOS ACL names are case-sensitive), or remove the reference.',
    tags: [
      { type: 'general', label: 'acl' },
      { type: 'general', label: 'reference' },
      { type: 'general', label: 'experimental' },
    ],
  },
  check: judgedOnSymbols('CISCO-REF-002', 'Every ACL reference resolves to a defined ACL.', (symbols) =>
    symbols
      .undefinedReferences(['acl', 'ipv6-acl'])
      .filter((ref) => !isFilterUsage(ref))
      .map((ref) =>
        undefinedReferenceResult(
          'CISCO-REF-002',
          symbols,
          ref,
          'warning',
          ACL_USAGE_EFFECTS[ref.usage] ?? 'The command does not work as intended.'
        )
      )
  ),
};

/**
 * CISCO-REF-003: Route-map references must resolve
 *
 * BGP neighbor and template policies, redistribution, default-information,
 * distribute-lists, policy routing, NAT and VRF import/export maps that name a
 * route-map that does not exist. A BGP policy naming a missing route-map is
 * reported to deny every route; redistribution redistributes nothing; policy
 * routing does not apply.
 */
export const CiscoUndefinedRouteMap: IRule = {
  id: 'CISCO-REF-003',
  scope: 'config',
  vendor: 'cisco-ios',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'Commands that name a route-map (BGP policies, redistribution, policy routing, NAT) must name a route-map that is defined.',
    remediation:
      'Define the route-map the command names (check the spelling and case: IOS names are case-sensitive), or remove the reference.',
    tags: [
      { type: 'general', label: 'route-map' },
      { type: 'general', label: 'reference' },
      { type: 'general', label: 'experimental' },
    ],
  },
  check: judgedOnSymbols('CISCO-REF-003', 'Every route-map reference resolves to a defined route-map.', (symbols) =>
    symbols
      .undefinedReferences(['route-map'])
      .map((ref) =>
        undefinedReferenceResult(
          'CISCO-REF-003',
          symbols,
          ref,
          'warning',
          'Routing policy does not apply as intended (a BGP policy naming a missing route-map is reported to deny every route).'
        )
      )
  ),
};

/**
 * CISCO-REF-004: Prefix-list references must resolve
 *
 * BGP `neighbor ... prefix-list`, route-map `match ... prefix-list`,
 * `distribute-list prefix` and OSPF `area filter-list prefix` naming a
 * prefix-list that does not exist. IOS releases differ on whether a missing
 * prefix-list matches everything or nothing; either way the filter is not the
 * one intended.
 */
export const CiscoUndefinedPrefixList: IRule = {
  id: 'CISCO-REF-004',
  scope: 'config',
  vendor: 'cisco-ios',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'Commands that name a prefix-list (BGP neighbors, route-map matches, distribute-lists) must name a prefix-list that is defined.',
    remediation:
      'Define the prefix-list the command names (check the spelling and case: IOS names are case-sensitive), or remove the reference.',
    tags: [
      { type: 'general', label: 'prefix-list' },
      { type: 'general', label: 'reference' },
      { type: 'general', label: 'experimental' },
    ],
  },
  check: judgedOnSymbols('CISCO-REF-004', 'Every prefix-list reference resolves to a defined prefix-list.', (symbols) =>
    symbols
      .undefinedReferences(['prefix-list', 'ipv6-prefix-list'])
      .map((ref) =>
        undefinedReferenceResult(
          'CISCO-REF-004',
          symbols,
          ref,
          'warning',
          'Route filtering does not apply as intended (IOS releases differ on whether a missing prefix-list matches every route or none).'
        )
      )
  ),
};

const UNUSED_KINDS: readonly SymbolKind[] = ['acl', 'ipv6-acl', 'prefix-list', 'ipv6-prefix-list', 'route-map'];

/**
 * CISCO-REF-005: ACLs, prefix-lists and route-maps should be used
 *
 * An object that nothing refers to is dead configuration, or a filter someone
 * meant to apply and did not. Conservative: an object whose name appears on
 * any other configuration line (except descriptions, remarks and comments)
 * counts as used, even when the resolver does not know that command.
 */
export const CiscoUnusedObject: IRule = {
  id: 'CISCO-REF-005',
  scope: 'config',
  vendor: 'cisco-ios',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'ACLs, prefix-lists and route-maps should be referenced somewhere; an unused one is dead configuration or a filter that was never applied.',
    remediation:
      'Apply the object where it was meant to be used, or remove it ("no ip access-list ...", "no ip prefix-list ...", "no route-map ...").',
    tags: [
      { type: 'general', label: 'reference' },
      { type: 'general', label: 'hygiene' },
      { type: 'general', label: 'experimental' },
    ],
  },
  check: judgedOnSymbols('CISCO-REF-005', 'Every ACL, prefix-list and route-map is referenced.', (symbols) =>
    symbols.unusedDefinitions(UNUSED_KINDS).map((def) => {
      const lines = symbols.definitionsOf(def.kind, def.name).length;
      const count = lines > 1 ? ` (${lines} definition lines)` : '';
      return offenderResult(
        'CISCO-REF-005',
        def.node,
        `${SYMBOL_KIND_LABELS[def.kind]} "${def.name}"${count} is defined but nothing refers to it.`,
        'info'
      );
    })
  ),
};

// ============================================================================
// Secret storage: secrets kept in plain text, or as reversible
// type 7, where the platform can store them as type 6 (AES). The research
// behind the commands and levels is in docs/vendor-defaults.md.
// ============================================================================

type CiscoKeyStorage = 'plain' | 'type7' | 'ok';

/** How a secret is written on a line: its storage and the index range of the value. */
interface CiscoKeyValue {
  storage: CiscoKeyStorage;
  from: number;
  to: number;
}

/**
 * Reads `[type] value` from `params[at..end)`. A leading type keyword counts
 * only when a value follows it; a single token is the secret itself.
 */
const ciscoTypedValue = (
  params: readonly string[],
  at: number,
  types: readonly string[],
  end: number = params.length
): CiscoKeyValue | null => {
  const first = params[at];
  if (first === undefined || at >= end) return null;
  if (end - at >= 2 && types.includes(first)) {
    return { storage: first === '0' ? 'plain' : first === '7' ? 'type7' : 'ok', from: at + 1, to: end };
  }
  return { storage: 'plain', from: at, to: end };
};

/** Kinds of secret, for the fix the finding names. */
type CiscoKeyFamily = 'aaa' | 'keychain' | 'ntp' | 'ike' | 'bgp' | 'ospf' | 'isis' | 'other';

interface CiscoKeyMatch {
  label: string;
  family: CiscoKeyFamily;
  value: CiscoKeyValue | null;
}

const lowerParams = (node: ConfigNode): string[] => node.params.map((p) => p.toLowerCase());

const hasAncestor = (ancestors: readonly ConfigNode[], prefix: string): boolean =>
  ancestors.some((a) => startsWithIgnoreCase(a.id, prefix));

/** Index of `word` in `p` at or after `from`, or -1. */
const indexFrom = (p: readonly string[], word: string, from: number): number => {
  for (let i = from; i < p.length; i++) if (p[i] === word) return i;
  return -1;
};

const AAA_LABEL: Record<string, string> = { 'radius-server': 'RADIUS key', 'tacacs-server': 'TACACS+ key' };

/** IPv4 or IPv6 address, with an optional prefix length. */
const IP_ADDRESS = /^[0-9a-f:.]+(?:\/\d+)?$/i;
/** Words an IS-IS password may be followed by. */
const ISIS_TRAILERS: readonly Trailer[] = [['authenticate', 'snp', 'validate'], ['authenticate', 'snp', 'send-only'], ['level-1'], ['level-2']];
/** Words a "crypto isakmp key" value may be followed by. */
const ISAKMP_TRAILERS: readonly Trailer[] = [['address', IP_ADDRESS], ['address', IP_ADDRESS, IP_ADDRESS], ['hostname', ANY_WORD], ['no-xauth']];
/** Words an NX-OS RADIUS or TACACS+ key may be followed by. */
const NXOS_AAA_TRAILERS: readonly Trailer[] = [
  ['authentication'],
  ['accounting'],
  ['auth-port', NUMBER],
  ['acct-port', NUMBER],
  ['port', NUMBER],
  ['timeout', NUMBER],
  ['retransmit', NUMBER],
  ['single-connection'],
  ['pac'],
];
const T067 = ['0', '6', '7'] as const;
const T06 = ['0', '6'] as const;
const T07 = ['0', '7'] as const;

/** The secret a Cisco IOS / IOS XE line stores, if any. */
const ciscoIosSecret = (node: ConfigNode, ancestors: readonly ConfigNode[]): CiscoKeyMatch | null => {
  const raw = node.params;
  const p = lowerParams(node);
  const [p0, p1, p2] = p;
  if (p0 === undefined) return null;
  const parent = ancestors[ancestors.length - 1];

  // radius-server key / tacacs-server key, and the per-host form
  const aaaLabel = AAA_LABEL[p0];
  if (aaaLabel) {
    if (p1 === 'key') return { label: aaaLabel, family: 'aaa', value: ciscoTypedValue(raw, 2, T067) };
    if (p1 === 'host') {
      const k = indexFrom(p, 'key', 3);
      return k < 0 ? null : { label: aaaLabel, family: 'aaa', value: ciscoTypedValue(raw, k + 1, T067) };
    }
    return null;
  }
  // radius server NAME / tacacs server NAME -> key, pac key
  if (parent && (startsWithIgnoreCase(parent.id, 'radius server ') || startsWithIgnoreCase(parent.id, 'tacacs server '))) {
    const label = startsWithIgnoreCase(parent.id, 'radius') ? 'RADIUS key' : 'TACACS+ key';
    if (p0 === 'key') return { label, family: 'aaa', value: ciscoTypedValue(raw, 1, T067) };
    if (p0 === 'pac' && p1 === 'key') return { label: `${label} (PAC)`, family: 'aaa', value: ciscoTypedValue(raw, 2, T067) };
    return null;
  }
  // aaa group server ... -> server-private ADDR ... key
  if (p0 === 'server-private') {
    const k = indexFrom(p, 'key', 2);
    return k < 0 ? null : { label: 'AAA server-private key', family: 'aaa', value: ciscoTypedValue(raw, k + 1, T067) };
  }
  // aaa server radius dynamic-author -> [client X ...] server-key
  if (hasAncestor(ancestors, 'aaa server radius dynamic-author')) {
    const k = p0 === 'server-key' ? 0 : p0 === 'client' ? indexFrom(p, 'server-key', 2) : -1;
    return k < 0 ? null : { label: 'RADIUS dynamic-author key', family: 'aaa', value: ciscoTypedValue(raw, k + 1, T067) };
  }
  // router bgp -> neighbor X password
  if (p0 === 'neighbor' && p2 === 'password' && hasAncestor(ancestors, 'router bgp')) {
    return { label: 'BGP neighbor password', family: 'bgp', value: ciscoTypedValue(raw, 3, T067) };
  }
  // interface -> ip ospf message-digest-key N md5 / ip ospf authentication-key
  if (p0 === 'ip' && p1 === 'ospf') {
    if (p2 === 'message-digest-key' && p[4] === 'md5') {
      return { label: 'OSPF message-digest key', family: 'ospf', value: ciscoTypedValue(raw, 5, T07) };
    }
    if (p2 === 'authentication-key') return { label: 'OSPF authentication key', family: 'ospf', value: ciscoTypedValue(raw, 3, T07) };
    return null;
  }
  // router ospf -> area X virtual-link Y ... message-digest-key N md5 | authentication-key
  if (p0 === 'area' && p2 === 'virtual-link') {
    const md = indexFrom(p, 'message-digest-key', 4);
    if (md >= 0 && p[md + 2] === 'md5') {
      return { label: 'OSPF virtual-link key', family: 'ospf', value: ciscoTypedValue(raw, md + 3, T07) };
    }
    const ak = indexFrom(p, 'authentication-key', 4);
    return ak < 0 ? null : { label: 'OSPF virtual-link key', family: 'ospf', value: ciscoTypedValue(raw, ak + 1, T07) };
  }
  // IS-IS passwords have no encrypted form: the value is the next token only
  if ((p0 === 'area-password' || p0 === 'domain-password') && hasAncestor(ancestors, 'router isis')) {
    return { label: `IS-IS ${p0}`, family: 'isis', value: ciscoTypedValue(raw, 1, [], secretValueEnd(raw, 1, ISIS_TRAILERS)) };
  }
  if (p0 === 'isis' && p1 === 'password') {
    return { label: 'IS-IS password', family: 'isis', value: ciscoTypedValue(raw, 2, [], secretValueEnd(raw, 2, ISIS_TRAILERS)) };
  }
  // key chain -> key N -> key-string
  if (p0 === 'key-string' && hasAncestor(ancestors, 'key chain')) {
    return { label: 'Key chain key-string', family: 'keychain', value: ciscoTypedValue(raw, 1, T067) };
  }
  // ntp authentication-key N ALG VALUE [type]: the type comes last
  if (p0 === 'ntp' && p1 === 'authentication-key') {
    if (raw.length < 5) return null;
    const last = raw[raw.length - 1] ?? '';
    if (raw.length >= 6 && (T067 as readonly string[]).includes(last)) {
      const storage: CiscoKeyStorage = last === '0' ? 'plain' : last === '7' ? 'type7' : 'ok';
      return { label: 'NTP authentication key', family: 'ntp', value: { storage, from: 4, to: raw.length - 1 } };
    }
    return { label: 'NTP authentication key', family: 'ntp', value: { storage: 'plain', from: 4, to: raw.length } };
  }
  // crypto isakmp key [0|6] VALUE address|hostname X
  if (p0 === 'crypto' && p1 === 'isakmp' && p2 === 'key') {
    return { label: 'IKE pre-shared key', family: 'ike', value: ciscoTypedValue(raw, 3, T06, secretValueEnd(raw, 3, ISAKMP_TRAILERS)) };
  }
  if (p0 === 'pre-shared-key') {
    // crypto keyring -> pre-shared-key address|hostname X [mask] key [0|6] VALUE
    if ((p1 === 'address' || p1 === 'hostname') && hasAncestor(ancestors, 'crypto keyring')) {
      const k = indexFrom(p, 'key', 3);
      return k < 0 ? null : { label: 'IKE pre-shared key', family: 'ike', value: ciscoTypedValue(raw, k + 1, T06) };
    }
    // crypto ikev2 keyring -> peer -> pre-shared-key [local|remote] [0|6] VALUE
    if (hasAncestor(ancestors, 'crypto ikev2 keyring')) {
      const at = p1 === 'local' || p1 === 'remote' ? 2 : 1;
      return { label: 'IKEv2 pre-shared key', family: 'ike', value: ciscoTypedValue(raw, at, T06) };
    }
    return null;
  }
  // crypto ikev2 profile -> authentication local|remote pre-share key [0|6] VALUE
  if (p0 === 'authentication' && (p1 === 'local' || p1 === 'remote') && p2 === 'pre-share' && p[3] === 'key') {
    return { label: 'IKEv2 pre-shared key', family: 'ike', value: ciscoTypedValue(raw, 4, T06) };
  }
  // Other commands that take [0|7] VALUE
  if (p0 === 'ppp' && p1 === 'chap' && p2 === 'password') {
    return { label: 'PPP CHAP password', family: 'other', value: ciscoTypedValue(raw, 3, T07) };
  }
  if (p0 === 'ip' && p1 === 'ftp' && p2 === 'password') return { label: 'FTP client password', family: 'other', value: ciscoTypedValue(raw, 3, T07) };
  if (p0 === 'ip' && p1 === 'http' && p2 === 'client' && p[3] === 'password') {
    return { label: 'HTTP client password', family: 'other', value: ciscoTypedValue(raw, 4, T07) };
  }
  if (p0 === 'mpls' && p1 === 'ldp' && p2 === 'neighbor' && p[4] === 'password') {
    return { label: 'LDP neighbor password', family: 'other', value: ciscoTypedValue(raw, 5, T07) };
  }
  return null;
};

const CISCO_TYPE6 = 'Store it as type 6 (AES): configure "key config-key password-encrypt" and "password encryption aes", then re-enter it.';
const CISCO_FIX: Record<CiscoKeyFamily, { plain: string; type7: string }> = {
  aaa: { plain: CISCO_TYPE6, type7: `Type 7 can be decoded by anyone who reads the configuration. ${CISCO_TYPE6}` },
  keychain: { plain: CISCO_TYPE6, type7: `Type 7 can be decoded by anyone who reads the configuration. ${CISCO_TYPE6}` },
  ntp: { plain: CISCO_TYPE6, type7: `Type 7 can be decoded by anyone who reads the configuration. ${CISCO_TYPE6}` },
  ike: { plain: `"service password-encryption" does not cover pre-shared keys. ${CISCO_TYPE6}`, type7: CISCO_TYPE6 },
  bgp: {
    plain:
      'Move the key to a key chain used with TCP-AO ("neighbor <ip> ao <key-chain>") and store its key-string as type 6; at the least enable "service password-encryption".',
    type7:
      'Type 7 can be decoded by anyone who reads the configuration. "neighbor ... password" has no type 6 form: move the key to a key chain used with TCP-AO and store its key-string as type 6.',
  },
  ospf: {
    plain:
      'Move the key to a key chain ("ip ospf authentication key-chain <name>") and store its key-string as type 6; at the least enable "service password-encryption".',
    type7:
      'Type 7 can be decoded by anyone who reads the configuration. The OSPF key commands have no type 6 form: move the key to a key chain ("ip ospf authentication key-chain") with a type 6 key-string.',
  },
  isis: {
    plain: 'IS-IS passwords cannot be encrypted: use a key chain ("isis authentication key-chain" / "authentication key-chain") with a type 6 key-string.',
    type7: '',
  },
  other: { plain: 'Enable "service password-encryption" at the least, and store it as type 6 where the command accepts it.', type7: '' },
};

const CISCO_NO_AES = ' This configuration has no "password encryption aes".';

/**
 * CISCO-SEC-001: secrets must not be stored in plain text, or as type 7 where
 * type 6 exists (Cisco IOS / IOS XE).
 *
 * Judges RADIUS/TACACS+ keys, BGP and OSPF keys, IS-IS passwords, key chain
 * key-strings, NTP keys, IKE pre-shared keys and a few client passwords.
 * "enable", "username" and bare "password" lines belong to NET-AAA-003,
 * NET-SEC-004 and NET-SEC-001; SNMP communities have no encrypted form.
 */
export const CiscoSecretStorage: IRule = {
  id: 'CISCO-SEC-001',
  scope: 'config',
  vendor: 'cisco-ios',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Secrets (AAA, routing, key chain, NTP and IKE keys) must not be stored in plain text or as type 7',
    remediation:
      'Configure a master key with "key config-key password-encrypt <master-key>" and enable "password encryption aes", then re-enter each secret so it is saved as type 6 (for example "key 0 <secret>" becomes "key 6 ..."). Keep the master key outside the configuration. Type 7 ("service password-encryption") is a reversible encoding, not protection. For BGP, OSPF and IS-IS authentication use a key chain so the key can be stored as type 6. Cisco IOS XE 26.x deprecates type 0 and type 7 secrets.',
    security: {
      cwe: ['CWE-256', 'CWE-261'],
    },
    tags: [
      { type: 'general', label: 'password-storage' },
      { type: 'general', label: 'cleartext' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: judgeWholeConfig('CISCO-SEC-001', 'No secret is stored in plain text or as type 7.', (ast, scope) => {
    const findings: SecretFinding[] = [];
    const needsAes: SecretFinding[] = [];
    let aes = false;
    walkStatements(ast, (node, ancestors) => {
      if (/^password\s+encryption\s+aes\b/i.test(node.id)) aes = true;
      const match = ciscoIosSecret(node, ancestors);
      const value = match?.value;
      if (!match || !value || value.storage === 'ok') return;
      // A sanitised or templated value says nothing about plain-text storage; a type 7 marker still does
      if (value.storage === 'plain' && isPlaceholderSecret(node.params.slice(value.from, value.to).join(' '))) return;
      const fix = CISCO_FIX[match.family][value.storage === 'plain' ? 'plain' : 'type7'];
      if (fix === '') return; // type 7 is the strongest form this command is known to take
      const masked = maskSecretParams(node.params, value.from);
      const problem =
        value.storage === 'plain'
          ? `${match.label} is stored in plain text: "${masked}".`
          : `${match.label} is stored as type 7, a reversible encoding: "${masked}".`;
      const finding: SecretFinding = { node, level: value.storage === 'plain' ? 'error' : 'warning', message: `${problem} ${fix}`, masked };
      findings.push(finding);
      if (match.family !== 'other') needsAes.push(finding);
    });
    if (!aes && !scope.snippet) {
      for (const f of needsAes) f.message += CISCO_NO_AES;
    }
    return findings;
  }),
};

/** "radius-server|tacacs-server [host X] key [0|6|7] VALUE [options]" on NX-OS. */
const nxosAaaSecret = (node: ConfigNode): { label: string; value: CiscoKeyValue | null } | null => {
  const p = lowerParams(node);
  const label = p[0] === undefined ? undefined : AAA_LABEL[p[0]];
  if (!label) return null;
  const k = p[1] === 'key' ? 1 : p[1] === 'host' ? indexFrom(p, 'key', 3) : -1;
  if (k < 0) return null;
  const first = node.params[k + 1];
  if (first === undefined) return null;
  // Where the value ends (for the placeholder check): the end of the line, apart from known trailing options
  if ((T067 as readonly string[]).includes(first) && node.params[k + 2] !== undefined) {
    const to = secretValueEnd(node.params, k + 2, NXOS_AAA_TRAILERS);
    return { label, value: { storage: first === '0' ? 'plain' : first === '7' ? 'type7' : 'ok', from: k + 2, to } };
  }
  return { label, value: { storage: 'plain', from: k + 1, to: secretValueEnd(node.params, k + 1, NXOS_AAA_TRAILERS) } };
};

const NXOS_TYPE6 =
  'Enable type 6 (AES) encryption: "key config-key ascii" (the master key stays outside the configuration), then "feature password encryption aes", and re-enter the key.';

/**
 * CISCO-SEC-002: RADIUS and TACACS+ keys must not be stored in plain text, or
 * as type 7 where type 6 exists (Cisco NX-OS).
 *
 * NX-OS stores BGP and OSPF keys as type 3 or 7 with no stronger form, so
 * only the AAA keys, which take type 6, are judged.
 *
 * Cisco documents the fixed tokens "radsec" for RadSec and "radius/dtls" for
 * DTLS with Cisco ISE. Exempt each token only for RADIUS with its matching
 * secure transport enabled.
 *
 * Source: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-radius.html
 */
export const NxosSecretStorage: IRule = {
  id: 'CISCO-SEC-002',
  scope: 'config',
  vendor: 'cisco-nxos',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'RADIUS and TACACS+ keys must not be stored in plain text or as type 7 (NX-OS)',
    remediation:
      'Configure a master key with "key config-key ascii" and enable "feature password encryption aes", so RADIUS and TACACS+ keys are stored as type 6 (AES). Then re-enter each key so it is saved as type 6.',
    security: {
      cwe: ['CWE-256', 'CWE-261'],
    },
    tags: [
      { type: 'general', label: 'password-storage' },
      { type: 'general', label: 'cleartext' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: judgeWholeConfig('CISCO-SEC-002', 'No RADIUS or TACACS+ key in scope is stored in plain text or as type 7.', (ast, scope) => {
    const findings: SecretFinding[] = [];
    const secureRadius = new Set<string>();
    let aes = false;
    walkStatements(ast, (node, ancestors) => {
      if (/^feature\s+password\s+encryption\s+aes\b/i.test(node.id)) aes = true;
      if (ancestors.length > 0) return;
      const secure = /^(no )?radius-server secure (tls|dtls)$/i.exec(node.id);
      if (!secure?.[2]) return;
      const transport = secure[2].toLowerCase();
      if (secure[1]) secureRadius.delete(transport);
      else secureRadius.add(transport);
    });
    walkStatements(ast, (node) => {
      const match = nxosAaaSecret(node);
      const value = match?.value;
      if (!match || !value || value.storage === 'ok') return;
      if (value.storage === 'plain' && isPlaceholderSecret(node.params.slice(value.from, value.to).join(' '))) return;
      if (node.params[0]?.toLowerCase() === 'radius-server' && value.storage === 'plain' && value.to === value.from + 1) {
        const token = node.params[value.from];
        if ((token === 'radsec' && secureRadius.has('tls')) || (token === 'radius/dtls' && secureRadius.has('dtls'))) return;
      }
      const masked = maskSecretParams(node.params, value.from);
      const plain = value.storage === 'plain';
      const finding: SecretFinding = {
        node,
        level: plain ? 'error' : 'warning',
        message: plain
          ? `${match.label} is stored in plain text: "${masked}". ${NXOS_TYPE6}`
          : `${match.label} is stored as type 7: "${masked}". ${NXOS_TYPE6}`,
        masked,
      };
      findings.push(finding);
    });
    if (!aes && !scope.snippet) {
      for (const f of findings) f.message += ' This configuration has no "feature password encryption aes".';
    }
    return findings;
  }),
};

// ============================================================================
// Export all Cisco IOS rules
// ============================================================================

export const allCiscoRules: IRule[] = [
  TrunkNoDTP,
  TrunkNativeVlanNotOne,
  TrunkAllowedVlans,
  AccessExplicitMode,
  AccessVlanNotOne,
  AccessBpduGuard,
  AccessPortfast,
  VtpConfiguration,
  VtyNoTelnet,
  VtyExecTimeout,
  NoHttpServer,
  OspfRouterId,
  BgpRouterId,
  BgpAllNeighborsShutdown,
  OspfNetworkBestPractice,
  SnmpNoDefaultCommunity,
  SnmpNoRwAccess,
  CdpDisabledOnExternal,
  LldpDisabledOnExternal,
  FhrpAuthentication,
  NoIpSourceRoute,
  EnableSecretStrong,
  CiscoNoPlaintextPasswords,
  CiscoNoPlaintextUsernamePasswords,
  // Ported rules
  CiscoSshVersion2,
  NxosTelnetFeature,
  CiscoLoginBannerNoDisclosure,
  CiscoSnmpv3AuthPriv,
  CiscoNoDangerousServices,
  CiscoOspfInterfaceAuthentication,
  CiscoBgpNeighborAuthentication,
  CiscoBgpTtlSecurity,
  CiscoBgpMaxPrefix,
  CiscoBgpLogNeighborChanges,
  CiscoWanUrpf,
  CiscoWanNoIpRedirects,
  CiscoWanNoIpUnreachables,
  CiscoWanNoProxyArp,
  CiscoNoDirectedBroadcast,
  // More ported rules
  CiscoSnmpNoDefaultCommunity,
  CiscoHsrpMd5Authentication,
  // Reference rules on the symbol table
  CiscoUndefinedFilterAcl,
  CiscoUndefinedAclReference,
  CiscoUndefinedRouteMap,
  CiscoUndefinedPrefixList,
  CiscoUnusedObject,
  // Secret storage
  CiscoSecretStorage,
  NxosSecretStorage,
];
