// packages/rules-default/src/aruba/wlc-rules.ts
// Aruba ArubaOS WLC specific rules for wireless LAN controllers

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context } from '@sentriflow/core';
import {
  hasChildCommand,
  getChildCommand,
  getMaxClients,
  getEssid,
  getApGroupVirtualAps,
  extractProfileName,
  findStanzas,
} from '@sentriflow/core/helpers/aruba';
import { defineFact, documentOf } from '@sentriflow/core';
import { failAt, generalTags, indexOf, passAt, textOf, wordsOf } from './ported-shared';

// =============================================================================
// WLAN Security Rules
// =============================================================================

const openOpmodes = new Set(['open', 'opensystem']);
const legacyOpmodes = new Set([
  'static-wep',
  'dynamic-wep',
  'wpa-aes',
  'wpa-psk-aes',
  'wpa-tkip',
  'wpa-psk-tkip',
  'wpa2-tkip',
  'wpa2-psk-tkip',
]);
const supportedEncryptionOpmodes = new Set([
  'bsec-128',
  'bsec-256',
  'enhanced-open',
  'mpsk-aes',
  'wpa2-aes',
  'wpa2-psk-aes',
  'wpa3-aes-ccm-128',
  'wpa3-aes-gcm-256',
  'wpa3-cnsa',
  'wpa3-sae-aes',
]);

/**
 * ARUWLC-WLAN-001: SSID profiles must specify a supported encryption mode.
 */
export const WlcSsidEncryption: IRule = {
  id: 'ARUWLC-WLAN-001',
  selector: 'wlan ssid-profile',
  vendor: 'aruba-wlc',
  category: 'Wireless',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Select a WPA2 or WPA3 mode that uses AES. For an intentionally unauthenticated network, use Enhanced Open and verify whether transition mode permits unencrypted clients.',
    security: {
      cwe: ['CWE-311'],
      cvssScore: 7.5,
    },
    tags: [
      { type: 'general', label: 'wireless-security' },
      { type: 'general', label: 'encryption' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const profile = `SSID profile "${extractProfileName(node.id)}"`;
    const modes = effectiveOpmodesOf(node);

    if (modes.length === 0) {
      return failAt('ARUWLC-WLAN-001', node, `${profile} has no explicit encryption mode. Verify the effective opmode.`, 'warning');
    }

    const insecureModes = modes.filter((mode) => openOpmodes.has(mode) || legacyOpmodes.has(mode));
    if (insecureModes.length > 0) {
      return failAt('ARUWLC-WLAN-001', node, `${profile} allows open or legacy modes (${insecureModes.join(', ')}).`, 'error');
    }

    const unknownModes = modes.filter((mode) => !supportedEncryptionOpmodes.has(mode));
    if (unknownModes.length > 0) {
      return failAt('ARUWLC-WLAN-001', node, `${profile} has encryption modes this rule could not verify (${unknownModes.join(', ')}). Review the configured opmode.`, 'warning');
    }

    return passAt('ARUWLC-WLAN-001', node, `${profile} specifies supported encryption modes (${modes.join(', ')}).`, context);
  },
};

/**
 * ARUWLC-WLAN-003: SSID profiles should have ESSID configured.
 */
export const WlcSsidEssid: IRule = {
  id: 'ARUWLC-WLAN-003',
  selector: 'wlan ssid-profile',
  vendor: 'aruba-wlc',
  category: 'Wireless',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "essid <network-name>" in the SSID profile.',
  },
  check: (node: ConfigNode): RuleResult => {
    const profileName = extractProfileName(node.id);
    const essid = getEssid(node);

    if (!essid) {
      return {
        passed: false,
        message: `SSID profile "${profileName}" has no ESSID configured.`,
        ruleId: 'ARUWLC-WLAN-003',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `SSID profile has ESSID "${essid}".`,
      ruleId: 'ARUWLC-WLAN-003',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// =============================================================================
// Virtual-AP Rules
// =============================================================================

type WlcAssignment =
  | { kind: 'default' }
  | { kind: 'invalid'; node: ConfigNode }
  | { kind: 'value'; node: ConfigNode; value: string };

const matchesWlcAssignment = (node: ConfigNode, command: string): boolean => {
  const text = node.id.toLowerCase();
  return text === command || text.startsWith(`${command} `) ||
    text === `no ${command}` || text.startsWith(`no ${command} `);
};

/** Read the last exact setting. An explicit reset has the same effect as an omitted setting. */
const wlcAssignment = (statements: readonly ConfigNode[], command: string): WlcAssignment => {
  const node = statements.findLast((statement) => matchesWlcAssignment(statement, command));
  if (!node || node.id.toLowerCase() === `no ${command}`) return { kind: 'default' };

  const [keyword, value] = node.words;
  if (keyword?.text.toLowerCase() !== command || node.words.length !== 2 || !value?.text.trim()) {
    return { kind: 'invalid', node };
  }
  if (value.quoted && !/^(?:"[^"]+"|'[^']+')$/.test(node.id.slice(command.length + 1))) {
    return { kind: 'invalid', node };
  }
  return { kind: 'value', node, value: value.text };
};

const virtualApName = (node: ConfigNode): string | undefined =>
  /^wlan virtual-ap /i.test(node.id) && node.words.length === 3 ? node.params[2] : undefined;

const vapProfileBinding = (ruleId: string, command: 'aaa-profile' | 'ssid-profile', kind: 'AAA' | 'SSID') =>
  (node: ConfigNode, context: Context): RuleCheckResult => {
    const profileName = virtualApName(node);
    if (!profileName) return [];
    const assignment = wlcAssignment(node.children, command);
    const profile = `Virtual AP "${profileName}"`;
    if (assignment.kind === 'invalid') {
      return failAt(ruleId, assignment.node, `${profile} must name one ${kind} profile in its ${command} setting.`, 'error');
    }
    const binding = assignment.kind === 'default' ? '"default" (implicit)' : `"${assignment.value}"`;
    return passAt(ruleId, node, `${profile} uses ${kind} profile ${binding}.`, context);
  };

/**
 * ARUWLC-VAP-001: Virtual APs must have a valid AAA profile assignment.
 */
export const WlcVapAaaProfile: IRule = {
  id: 'ARUWLC-VAP-001',
  selector: 'wlan virtual-ap',
  vendor: 'aruba-wlc',
  category: 'Wireless',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Set "aaa-profile <name>" to the intended AAA profile, or remove the setting to use the default AAA profile.',
  },
  check: vapProfileBinding('ARUWLC-VAP-001', 'aaa-profile', 'AAA'),
};

/**
 * ARUWLC-VAP-002: Virtual APs must have a valid SSID profile assignment.
 */
export const WlcVapSsidProfile: IRule = {
  id: 'ARUWLC-VAP-002',
  selector: 'wlan virtual-ap',
  vendor: 'aruba-wlc',
  category: 'Wireless',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Set "ssid-profile <name>" to the SSID profile for the intended WLAN.',
  },
  check: vapProfileBinding('ARUWLC-VAP-002', 'ssid-profile', 'SSID'),
};

const wlcStatementPositions = defineFact('aruba/wlc-statement-positions', (doc) =>
  new Map(doc.statements().map((statement, index) => [statement, index])));

const validVapVlanList = (value: string): boolean => {
  const entries = value.split(',').map((entry) => entry.trim());
  if (entries.some((entry) => entry.length === 0)) return false;
  const numeric = entries.filter((entry) => /^\d+$/.test(entry));
  return numeric.length === 0 ||
    (numeric.length === entries.length && numeric.every((id) => Number(id) >= 1 && Number(id) <= 4094));
};

/**
 * ARUWLC-VAP-003: Virtual APs should have a valid VLAN assignment.
 */
export const WlcVapVlan: IRule = {
  id: 'ARUWLC-VAP-003',
  selector: 'wlan virtual-ap',
  vendor: 'aruba-wlc',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Set "vlan" to an existing VLAN ID or name, or a comma-separated list of all IDs or all names. Confirm VLAN 1 is intended when using the default.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const profileName = virtualApName(node);
    if (!profileName) return [];
    const profile = `Virtual AP "${profileName}"`;
    const assignment = wlcAssignment(node.children, 'vlan');
    if (assignment.kind === 'default') {
      // An adjacent unindented vlan can be a global declaration or a
      // flattened profile assignment. A delimiter or outdent ends the profile.
      const last = node.children.at(-1) ?? node;
      const doc = documentOf(context);
      const position = doc?.memo(wlcStatementPositions).get(last);
      const next = position === undefined ? undefined : doc?.statements()[position + 1];
      if (next && !last.indent && !next.indent && next.loc.startLine === last.loc.endLine + 1 && matchesWlcAssignment(next, 'vlan')) {
        return failAt('ARUWLC-VAP-003', next, `${profile} is followed by an unindented VLAN command. Verify whether it belongs to the profile or the global configuration.`, 'info');
      }
      return passAt('ARUWLC-VAP-003', node, `${profile} uses default VLAN 1.`, context);
    }
    if (assignment.kind === 'invalid' || !validVapVlanList(assignment.value)) {
      return failAt('ARUWLC-VAP-003', assignment.node, `${profile} must specify VLAN IDs from 1 to 4094 or VLAN names. Separate multiple entries with commas and use one type.`, 'warning');
    }
    return passAt('ARUWLC-VAP-003', node, `${profile} specifies VLAN assignment "${assignment.value}".`, context);
  },
};

// =============================================================================
// AAA Rules
// =============================================================================

/** An AOS 8 RADIUS server profile header, `aaa authentication-server radius <name>`, from its `textOf`. */
const RADIUS_PROFILE = /^aaa authentication-server radius \S/;

/** The last line of a statement and of everything below it. */
const lastLineOf = (node: ConfigNode): number =>
  node.children.reduce((last, child) => Math.max(last, lastLineOf(child)), node.loc.endLine);

/** A statement and everything below it, in order. */
const withDescendants = (node: ConfigNode): ConfigNode[] => [node, ...node.children.flatMap(withDescendants)];

/**
 * The lines of each RADIUS server profile, by its header: the lines indented
 * below the header, and the unindented lines that follow it without a break.
 * Some AOS 8 exports print a profile's lines without indentation (the oxidized
 * ArubaOS 8.10 sample); the parser then places them below the header or reads
 * them as top-level statements after it. An unindented run ends at the first
 * line that is not a statement (the profile's closing `!`, a blank line) and
 * at a section. An unindented statement with indented lines below it is taken
 * with those lines, and the run goes on after them.
 */
const radiusProfileLinesFact = defineFact('aruba-wlc/radius-profile-lines', (doc): Map<ConfigNode, ConfigNode[]> => {
  const profiles = new Map<ConfigNode, ConfigNode[]>();
  const top = doc.topLevel();
  top.forEach((header, at) => {
    if (header.type !== 'section' || !RADIUS_PROFILE.test(textOf(header))) return;
    const lines: ConfigNode[] = [];
    let next = header.loc.endLine + 1;
    let open = true;
    const take = (line: ConfigNode): void => {
      if (line.indent > 0) {
        lines.push(line);
        next = lastLineOf(line) + 1;
      } else if (open && line.type !== 'section' && line.loc.startLine === next) {
        lines.push(...withDescendants(line));
        next = lastLineOf(line) + 1;
      } else {
        open = false;
      }
    };
    header.children.forEach(take);
    for (let i = at + 1; open && i < top.length; i++) {
      const line = top[i];
      if (!line || line.indent > 0) break;
      take(line);
    }
    profiles.set(header, lines);
  });
  return profiles;
});

/** The lines of a RADIUS server profile (see `radiusProfileLinesFact`); its child lines when there is no document. */
const radiusProfileLines = (node: ConfigNode, context: Context): ConfigNode[] =>
  documentOf(context)?.memo(radiusProfileLinesFact).get(node) ?? node.children;

/**
 * ARUWLC-AAA-001: AAA RADIUS server must have host configured.
 */
export const WlcRadiusHost: IRule = {
  id: 'ARUWLC-AAA-001',
  selector: 'aaa authentication-server radius',
  vendor: 'aruba-wlc',
  category: 'Wireless',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure "host <ip-address>" for the RADIUS server.',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const name = node.params[3] ?? '';
    // The last host line wins; "no host" removes it.
    let host: string | undefined;
    for (const line of radiusProfileLines(node, context)) {
      const words = wordsOf(line);
      if (words[0] === 'host') host = line.params[1] === '' ? undefined : line.params[1];
      else if (words[0] === 'no' && words[1] === 'host') host = undefined;
    }

    if (!host) return failAt('ARUWLC-AAA-001', node, `RADIUS server "${name}" has no host configured.`, 'error');
    return passAt('ARUWLC-AAA-001', node, `RADIUS server "${name}" has host "${host}".`, context);
  },
};

/** The RadSec trust settings of a RADIUS server profile: a trusted CA certificate, or a trusted server certificate. */
const RADSEC_TRUST = new Set(['radsec-trusted-cacert-name', 'radsec-trusted-servercert-name']);

/**
 * ARUWLC-AAA-002: AAA RADIUS server must have key configured.
 *
 * A profile with RadSec turned on (`enable-radsec`) is judged on its RadSec
 * trust settings instead: RadSec authenticates the server in TLS, and its
 * RADIUS secret is fixed to "radsec" (RFC 6614, section 2.3).
 */
export const WlcRadiusKey: IRule = {
  id: 'ARUWLC-AAA-002',
  selector: 'aaa authentication-server radius',
  vendor: 'aruba-wlc',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Configure "key <shared-secret>" for the RADIUS server. For a RadSec server (enable-radsec), name the CA that signs its certificate with "radsec-trusted-cacert-name <name>", or its certificate with "radsec-trusted-servercert-name <name>".',
    security: {
      cwe: ['CWE-798'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
      { type: 'general', label: 'radius' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const name = node.params[3] ?? '';
    const lines = radiusProfileLines(node, context);
    // The last line of each setting wins; a `no` form turns it off.
    let radsec = false;
    let key = false;
    const trust = new Map<string, boolean>();
    for (const line of lines) {
      const words = wordsOf(line);
      const off = words[0] === 'no';
      const setting = words[off ? 1 : 0];
      if (setting === 'enable-radsec') radsec = !off;
      else if (setting === 'key') key = !off;
      else if (setting !== undefined && RADSEC_TRUST.has(setting)) trust.set(setting, !off && words.length > 1);
    }

    if (radsec) {
      if ([...trust.values()].some(Boolean)) {
        return passAt('ARUWLC-AAA-002', node, `RADIUS server "${name}" uses RadSec with a trusted CA or server certificate.`, context);
      }
      return failAt(
        'ARUWLC-AAA-002',
        node,
        `RADIUS server "${name}" uses RadSec (enable-radsec) but names no trusted CA certificate (radsec-trusted-cacert-name) or server certificate (radsec-trusted-servercert-name), so the profile does not show how the server's identity is checked. Under RadSec the shared key does not authenticate the server.`,
        'info'
      );
    }
    if (!key) return failAt('ARUWLC-AAA-002', node, `RADIUS server "${name}" has no shared secret key.`, 'error');
    return passAt('ARUWLC-AAA-002', node, `RADIUS server "${name}" has a shared secret key.`, context);
  },
};

/**
 * ARUWLC-AAA-003: AAA server group should have at least one server.
 */
export const WlcServerGroupHasServers: IRule = {
  id: 'ARUWLC-AAA-003',
  selector: 'aaa server-group',
  vendor: 'aruba-wlc',
  category: 'Wireless',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Add "auth-server <name>" to the server group.',
  },
  check: (node: ConfigNode): RuleResult => {
    const profileName = extractProfileName(node.id);

    if (!hasChildCommand(node, 'auth-server')) {
      return {
        passed: false,
        message: `Server group "${profileName}" has no authentication servers.`,
        ruleId: 'ARUWLC-AAA-003',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Server group has authentication servers configured.',
      ruleId: 'ARUWLC-AAA-003',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// =============================================================================
// AP Group Rules
// =============================================================================

/**
 * ARUWLC-AP-001: AP groups should have virtual-APs assigned.
 */
export const WlcApGroupVaps: IRule = {
  id: 'ARUWLC-AP-001',
  selector: 'ap-group',
  vendor: 'aruba-wlc',
  category: 'Wireless',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "virtual-ap <name>" entries to the AP group.',
  },
  check: (node: ConfigNode): RuleResult => {
    const profileName = extractProfileName(node.id);
    const vaps = getApGroupVirtualAps(node);

    if (vaps.length === 0) {
      return {
        passed: false,
        message: `AP group "${profileName}" has no virtual-APs assigned.`,
        ruleId: 'ARUWLC-AP-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `AP group has ${vaps.length} virtual-AP(s) assigned.`,
      ruleId: 'ARUWLC-AP-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

/**
 * ARUWLC-AP-002: AP groups should have regulatory domain configured.
 */
export const WlcApGroupRegDomain: IRule = {
  id: 'ARUWLC-AP-002',
  selector: 'ap-group',
  vendor: 'aruba-wlc',
  category: 'Wireless',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Add "regulatory-domain-profile <name>" to the AP group.',
  },
  check: (node: ConfigNode): RuleResult => {
    const profileName = extractProfileName(node.id);

    if (!hasChildCommand(node, 'regulatory-domain-profile')) {
      return {
        passed: false,
        message: `AP group "${profileName}" has no regulatory domain profile.`,
        ruleId: 'ARUWLC-AP-002',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'AP group has regulatory domain configured.',
      ruleId: 'ARUWLC-AP-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// =============================================================================
// RF Profile Rules
// =============================================================================

// The four AOS 8 radio commands list these options. In a flat export only
// radio settings can connect a header to a later ARM assignment.
const flatRadioOptions = new Set([
  '6ghz-advertise-ap-name', '6ghz-dot11k-enable', '6ghz-mbo-enable', '6ghz-rrm-ie-profile',
  'advertise-location-6ghz', 'airmatch-mode-aware', 'am-scan-profile', 'am-tx-mute', 'assoc-boost',
  'basic-rates-6ghz', 'beacon-period', 'beacon-rate-6ghz', 'beacon-regulate', 'cap-reg-eirp',
  'cell-size-reduction', 'channel', 'channel-reuse', 'channel-reuse-threshold', 'clone', 'csa', 'csa-count',
  'deploy-hour', 'disable-arm-wids-functions', 'disable-probe-retry-6ghz', 'dot11b-protection', 'dot11h',
  'dynamic-frag-level-6ghz', 'eirp-max', 'eirp-min', 'eirp-offset', 'energy-detect-threshold',
  'frame-bursting-mode', 'he-duration-based-rts-6ghz', 'he-guard-interval-6ghz', 'he-mu-mimo-6ghz',
  'he-mu-ofdma-6ghz', 'he-supported-mcs-map-6ghz', 'he-txbf-6ghz', 'he-ul-mu-mimo-6ghz',
  'high-efficiency-enable', 'high-throughput-enable', 'ht-radio-profile', 'individual-twt-6ghz',
  'init-scan-mode', 'interference-immunity', 'iot-coex-enable', 'max-channel-bandwidth',
  'max-mpdu-size-6ghz', 'max-rx-a-mpdu-size-6ghz', 'max-tx-a-mpdu-size-6ghz', 'max-vht-mpdu-size-6ghz',
  'maximum-distance', 'mgmt-frame-throttle-interval', 'mgmt-frame-throttle-limit', 'min-channel-bandwidth',
  'min-mpdu-start-spacing-6ghz', 'mode', 'psc-channel-assignment-only', 'radar-test-mode', 'radio-enable',
  'rts-mode', 'scheduler-mode', 'slb-mode', 'slb-threshold', 'slb-update-interval', 'smart-antenna',
  'spectrum-load-bal-domain', 'spectrum-load-balancing', 'spectrum-monitoring', 'spectrum-profile',
  'spur-immunity', 'transmit', 'tx-power', 'tx-rates-6ghz', 'very-high-throughput-enable', 'zero-wait-dfs',
]);

const rfHeader = /^rf (arm-profile|dot11(?:a|g|a-secondary|-6ghz)-radio-profile) (?:"[^"]+"|'[^']+'|[^\s"']+)$/i;
const armAssignment = /^arm-profile (?:"[^"]+"|'[^']+'|[^\s"']+)$/i;

/**
 * ARUWLC-RF-001: ARM profiles should be referenced by radio profiles.
 */
export const WlcArmProfile: IRule = {
  id: 'ARUWLC-RF-001',
  scope: 'config',
  vendor: 'aruba-wlc',
  category: 'Wireless',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'ARM profiles should be referenced in radio profiles for optimal RF management.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const index = indexOf(context);
    if (!index || index.statements[0] !== node || (index.platform && index.platform !== 'wlc')) return [];
    const assignments = new Map<string, string>();
    const profiles = new Map<string, ConfigNode>();
    const doc = documentOf(context);
    if (!doc) return [];
    // Flat secondary and 6 GHz headers may be siblings of their settings,
    // even inside another profile. Read statements in physical order without
    // moving nodes out of their original scope for secret masking.
    let radio: { key: string; header: ConfigNode; next: number } | undefined;
    for (const statement of doc.statements()) {
      const text = textOf(statement);
      const kind = !statement.indent && rfHeader.exec(text)?.[1];
      const name = statement.params[2];
      if (kind && name) {
        if (kind === 'arm-profile') {
          radio = undefined;
          if (!/^default(?:-a|-g|-6ghz)?$/i.test(name) && !profiles.has(name)) profiles.set(name, statement);
        } else {
          radio = { key: kind + ' ' + name, header: statement, next: statement.loc.endLine + 1 };
        }
        continue;
      }
      if (!radio) continue;
      // Flat settings need adjacent lines. Direct indented children may
      // follow blank lines. A roots-only document has no separator text,
      // so it can rely only on the parser's parent link for those children.
      const gap = statement.loc.startLine !== radio.next;
      const outside = statement.indent ? doc.parentOf(statement) !== radio.header : gap;
      const separated = gap && doc.lines().slice(radio.next - doc.startLine, statement.loc.startLine - doc.startLine)
        .some((line) => line.trim() !== '');
      if (outside || separated) {
        radio = undefined;
        continue;
      }
      radio.next = statement.loc.endLine + 1;
      const ref = statement.params[1];
      if (text === 'no arm-profile') assignments.delete(radio.key);
      else if (ref && armAssignment.test(text)) assignments.set(radio.key, ref);
      else if (!statement.indent && !flatRadioOptions.has(text.replace(/^no /, '').split(' ')[0] ?? '')) radio = undefined;
    }
    const references = new Set(assignments.values());
    return [...profiles].map(([name, profile]) => {
      return references.has(name)
        ? passAt('ARUWLC-RF-001', profile, 'Radio profile references this ARM profile.', context)
        : failAt('ARUWLC-RF-001', profile, 'No radio profile explicitly references this ARM profile in this configuration.', 'info');
    });
  },
};

/** Recover radio settings from contiguous flat exports, including unmodeled radio headers. */
const radioProfileStatements = (node: ConfigNode, context: Context): readonly ConfigNode[] => {
  const doc = documentOf(context);
  if (!doc) return node.children;
  const start = doc.memo(wlcStatementPositions).get(node);
  if (start === undefined) return node.children;

  const statements: ConfigNode[] = [];
  const ordered = doc.statements();
  let nextLine = node.loc.endLine + 1;
  for (let index = start + 1; index < ordered.length; index++) {
    const child = ordered[index]!;
    const gap = child.loc.startLine !== nextLine;
    if (child.indent) {
      if (doc.parentOf(child) !== node) break;
      const separated = gap && doc.lines().slice(nextLine - doc.startLine, child.loc.startLine - doc.startLine)
        .some((line) => line.trim() !== '');
      if (separated) break;
    } else {
      const option = textOf(child).replace(/^no /, '').split(' ')[0];
      if (gap || (!matchesWlcAssignment(child, 'arm-profile') && !flatRadioOptions.has(option ?? ''))) break;
    }
    statements.push(child);
    nextLine = child.loc.endLine + 1;
  }
  return statements;
};

/**
 * ARUWLC-RF-002: Check ARM assignments on AOS 8 radio profiles that support them.
 */
export const WlcRadioArmProfile: IRule = {
  id: 'ARUWLC-RF-002',
  selector: 'rf dot11',
  vendor: 'aruba-wlc',
  category: 'Wireless',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Verify the effective ARM profile on the controller. Use "arm-profile <name>" in the radio profile when an explicit assignment is needed.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const kind = rfHeader.exec(textOf(node))?.[1];
    if (node.indent || !kind || kind === 'arm-profile') return [];

    const assignment = wlcAssignment(radioProfileStatements(node, context), 'arm-profile');
    if (assignment.kind === 'invalid') {
      return failAt('ARUWLC-RF-002', assignment.node, 'The arm-profile setting must name one ARM profile.', 'info');
    }
    if (assignment.kind === 'value') {
      return passAt('ARUWLC-RF-002', node, `Radio profile specifies ARM profile "${assignment.value}".`, context);
    }
    if (kind === 'dot11-6ghz-radio-profile') {
      return failAt('ARUWLC-RF-002', node, '6 GHz radio profile has no explicit ARM assignment. Verify the effective ARM profile on the controller.', 'info');
    }
    return passAt('ARUWLC-RF-002', node, 'Radio profile uses the documented default ARM assignment.', context);
  },
};

// =============================================================================
// Ported rules
// =============================================================================

/** Quoted or bare profile name of a block (`wlan ssid-profile "corp"` gives corp). */
const profileNameOf = (node: ConfigNode): string => extractProfileName(node.id) ?? node.params.slice(1).join(' ');

/**
 * ARU-WLC-001: Control Plane Security (CPsec) should be enabled.
 *
 * CPsec is enabled by default (ArubaOS 8); only `no cpsec-enable` in the
 * `control-plane-security` context turns it off.
 */
export const WlcCpsecEnabled: IRule = {
  id: 'ARU-WLC-001',
  selector: 'control-plane-security',
  vendor: 'aruba-wlc',
  category: 'Wireless',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'CPsec should be enabled to protect control/management messages between controllers and APs using IPsec.',
    security: {
      cwe: ['CWE-319'],
    },
    tags: generalTags('wireless-security', 'cpsec'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (textOf(node) !== 'control-plane-security') return [];
    const disabled = node.children.find((c) => textOf(c) === 'no cpsec-enable');
    if (disabled) {
      return failAt('ARU-WLC-001', disabled, 'Control Plane Security (CPsec) is disabled. Enable for secure AP communication.', 'warning');
    }
    return passAt('ARU-WLC-001', node, 'Control Plane Security (CPsec) is enabled.', context);
  },
};

/**
 * ARU-WLC-004: User roles must have firewall policies.
 *
 * ArubaOS attaches policies to a role with `access-list session|eth|mac <acl>`.
 */
export const WlcUserRoleFirewall: IRule = {
  id: 'ARU-WLC-004',
  selector: 'user-role',
  vendor: 'aruba-wlc',
  category: 'Wireless',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure "access-list session <acl-name>" for each user role.',
    security: {
      cwe: ['CWE-284'],
    },
    tags: generalTags('wireless-security', 'access-control'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (node.type !== 'section') return [];
    const name = profileNameOf(node);
    const hasPolicy = node.children.some((c) => {
      const words = wordsOf(c);
      return words[0] === 'access-list' && ['session', 'eth', 'mac'].includes(words[1] ?? '') && words[2] !== undefined;
    });
    if (!hasPolicy) {
      return failAt('ARU-WLC-004', node, `User role "${name}" has no firewall policy (access-list session) configured.`, 'warning');
    }
    return passAt('ARU-WLC-004', node, `User role "${name}" has firewall policy configured.`, context);
  },
};

/**
 * ARU-WLC-005: Limit number of SSIDs per radio.
 */
export const WlcSsidLimit: IRule = {
  id: 'ARU-WLC-005',
  selector: 'ap-group',
  vendor: 'aruba-wlc',
  category: 'Wireless',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Limit SSIDs to 4 or fewer per radio to preserve airtime and reduce complexity.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (node.type !== 'section') return [];
    const name = profileNameOf(node);
    const vaps = new Set(getApGroupVirtualAps(node).map((v) => v.trim().toLowerCase()));
    if (vaps.size > 4) {
      return failAt(
        'ARU-WLC-005',
        node,
        `AP group "${name}" has ${vaps.size} virtual-APs. Best practice is 4 or fewer.`,
        'warning'
      );
    }
    return passAt('ARU-WLC-005', node, `AP group "${name}" has ${vaps.size} virtual-AP(s).`, context);
  },
};

/** Values of the last explicit opmode, unless cleared by a later `no opmode`. */
const effectiveOpmodesOf = (node: ConfigNode): string[] => {
  const statement = node.children.findLast((child) => {
    const [command, argument] = wordsOf(child);
    return command === 'opmode' || (command === 'no' && argument === 'opmode');
  });
  if (!statement) return [];

  const [command, ...modes] = wordsOf(statement);
  return command === 'opmode' ? modes.join(' ').split(/[\s,]+/).filter((mode) => mode.length > 0) : [];
};

/**
 * ARU-WIFI-001: SSID profiles should use WPA3-Enterprise for corporate.
 *
 * Reports modes other than WPA3 and Enhanced Open. Leaves explicit open modes
 * and profiles without an explicit mode to ARUWLC-WLAN-001.
 */
export const WlcWpa3Enterprise: IRule = {
  id: 'ARU-WIFI-001',
  selector: 'wlan ssid-profile',
  vendor: 'aruba-wlc',
  category: 'Wireless',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Consider WPA3-Enterprise: "opmode wpa3-aes-ccm-128" or "opmode wpa3-aes-gcm-256" for enhanced security.',
    security: {
      cwe: ['CWE-327'],
    },
    tags: generalTags('wireless-security', 'wpa3', 'encryption'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const name = profileNameOf(node);
    const modes = effectiveOpmodesOf(node);
    if (modes.length === 0) {
      return passAt('ARU-WIFI-001', node, `SSID profile "${name}" has no explicit opmode. See ARUWLC-WLAN-001.`, context);
    }
    if (modes.every((mode) => openOpmodes.has(mode))) {
      return passAt('ARU-WIFI-001', node, `SSID profile "${name}" is open; reported by ARUWLC-WLAN-001.`, context);
    }
    const offersWpa3 = modes.some((mode) => mode.startsWith('wpa3'));
    if (offersWpa3 || modes.includes('enhanced-open')) {
      const option = offersWpa3 ? 'WPA3' : 'Enhanced Open';
      return passAt('ARU-WIFI-001', node, `SSID profile "${name}" offers ${option} (${modes.join(', ')}).`, context);
    }
    return failAt(
      'ARU-WIFI-001',
      node,
      `SSID profile "${name}" uses ${modes.join(', ')} without WPA3. Consider WPA3-Enterprise for enhanced security.`,
      'info'
    );
  },
};

/**
 * ARU-WIFI-002: a WPA3-SAE SSID must have a passphrase.
 *
 * SAE (`opmode wpa3-sae-aes`) authenticates with the SSID profile's
 * `wpa-passphrase`. Reports a profile that offers an SAE opmode but has no
 * `wpa-passphrase` statement. The passphrase is stored encrypted in the
 * configuration, so its length or strength cannot be judged and its value is
 * never shown.
 */
export const WlcWpa3SaePassphrase: IRule = {
  id: 'ARU-WIFI-002',
  selector: 'wlan ssid-profile',
  vendor: 'aruba-wlc',
  category: 'Wireless',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation:
      'Set the SAE passphrase on the SSID profile with "wpa-passphrase <passphrase>". Choose a long, random passphrase; its strength cannot be checked from the configuration.',
    security: {
      cwe: ['CWE-521'],
    },
    tags: generalTags('wireless-security', 'wpa3', 'password-policy'),
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (node.type !== 'section') return [];
    if (!effectiveOpmodesOf(node).some((m) => m.startsWith('wpa3') && m.includes('sae'))) return [];
    const name = profileNameOf(node);
    const hasPassphrase = node.children.some((c) => wordsOf(c)[0] === 'wpa-passphrase' && c.params.length > 1);
    if (!hasPassphrase) {
      return failAt('ARU-WIFI-002', node, `WPA3-SAE SSID profile "${name}" has no wpa-passphrase configured.`, 'warning');
    }
    return passAt('ARU-WIFI-002', node, `WPA3-SAE SSID profile "${name}" has a passphrase configured.`, context);
  },
};

/**
 * ARUWLC-WLAN-004: SSID profiles should have max-clients configured.
 *
 * Without `max-clients` the limit is the AP's maximum in current ArubaOS 8
 * (older releases documented 64).
 */
export const WlcSsidMaxClients: IRule = {
  id: 'ARUWLC-WLAN-004',
  selector: 'wlan ssid-profile',
  vendor: 'aruba-wlc',
  category: 'Wireless',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure "max-clients <number>" to limit clients per SSID.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const name = profileNameOf(node);
    const maxClients = getMaxClients(node);
    if (maxClients === null) {
      return failAt(
        'ARUWLC-WLAN-004',
        node,
        `SSID profile "${name}" has no max-clients limit (the default is the AP maximum). Consider setting one.`,
        'info'
      );
    }
    return passAt('ARUWLC-WLAN-004', node, `SSID profile "${name}" has max-clients ${maxClients}.`, context);
  },
};

// =============================================================================
// Export all WLC rules
// =============================================================================

export const allWlcRules: IRule[] = [
  WlcSsidEncryption,
  WlcSsidEssid,
  WlcVapAaaProfile,
  WlcVapSsidProfile,
  WlcVapVlan,
  WlcRadiusHost,
  WlcRadiusKey,
  WlcServerGroupHasServers,
  WlcApGroupVaps,
  WlcApGroupRegDomain,
  WlcArmProfile,
  WlcRadioArmProfile,
  // Ported rules
  WlcCpsecEnabled,
  WlcUserRoleFirewall,
  WlcSsidLimit,
  WlcWpa3Enterprise,
  WlcWpa3SaePassphrase,
  WlcSsidMaxClients,
];
