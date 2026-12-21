// packages/rules-default/src/extreme/voss-rules.ts
// Extreme Networks VOSS (VSP Operating System Software) specific rules

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context, Tag } from '@sentriflow/core';
import { defineFact, documentOf, parseInteger, locOf } from '@sentriflow/core';
import {
  isVossVlanCreate,
  getVossVlanId,
  isVossGigabitEthernet,
  isVossMlt,
  getVossMltId,
} from '@sentriflow/core/helpers/extreme';

// ============================================================================
// Shared helpers
// ============================================================================
//
// These rules read a VOSS / Fabric Engine running configuration. `show
// running-config` does not indent: global commands are flat lines, and
// configuration modes (`interface ...`, `router ...`, `mgmt ...`, `i-sid ...`,
// `route-map ...`) run until `exit`. The rules read the lines in file order
// and rebuild the blocks from the `exit` lines (VossIndex) rather than rely
// on the parse tree. The running configuration writes the same port in several blocks
// (PORT CONFIGURATION - PHASE I and PHASE II), so per-port rules judge every
// block with the same header together.
//
// Settings that are absent are judged by the VOSS default recorded in
// docs/vendor-defaults.md (VOSS 9.1 command reference). Whole-configuration
// checks report once, at the first line of the file, or at the line that
// decides the result; findings at the first line are marked `absent` because
// that line does not identify them.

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

const vossIndexFact = defineFact('extreme-voss/index', (doc): VossIndex => {
  const lines: ConfigNode[] = [...doc.statements()];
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
});

const vossIndexOf = (context: Context | undefined): VossIndex | undefined => documentOf(context)?.memo(vossIndexFact);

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
 * Check of a rule that judges the whole configuration. Such rules have
 * `scope: 'config'`, so the engine calls them once, at the first configuration
 * line; the check also reports only there, so a direct call on another node
 * answers nothing. `judge` returns the failures; when there are none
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

/**
 * Check of a rule that judges the whole configuration and words its own
 * results (passes included). Like wholeConfig, the rule has
 * `scope: 'config'` and only the first configuration line reports.
 */
const judgedOnce = (judge: (index: VossIndex, anchor: ConfigNode) => RuleResult[]) =>
  (node: ConfigNode, context: Context): RuleCheckResult => {
    const index = vossIndexOf(context);
    if (!index || index.first !== node) return [];
    return judge(index, node);
  };

/** A line's text, lower-cased with single spaces. */
const normalized = (node: ConfigNode): string => cmdOf(node).toLowerCase().replace(/\s+/g, ' ');

/** A line's words, lower-cased, with a leading `no` / `default` split off. */
const negatedWords = (node: ConfigNode): { neg?: 'no' | 'default'; words: string[] } => {
  const words = vossWords(node).map((w) => w.toLowerCase());
  const first = words[0];
  if (first === 'no' || first === 'default') return { neg: first, words: words.slice(1) };
  return { words };
};

/**
 * State of a command without arguments: the last of `<cmd>`, `no <cmd>` and
 * `default <cmd>` wins. `default` restores the setting's VOSS default.
 */
const lastExactToggle = (
  lines: readonly ConfigNode[],
  cmd: string,
  defaultOn = false
): { on: boolean; node: ConfigNode } | undefined => {
  const on = cmd.toLowerCase();
  let state: { on: boolean; node: ConfigNode } | undefined;
  for (const line of lines) {
    const text = normalized(line);
    if (text === on) state = { on: true, node: line };
    else if (text === `no ${on}`) state = { on: false, node: line };
    else if (text === `default ${on}`) state = { on: defaultOn, node: line };
  }
  return state;
};

/**
 * The lines of every block whose header reads like `header` (a block node of
 * the parsed configuration), and whether `header` is the first of them, which
 * reports for all.
 */
const sameHeaderLines = (header: ConfigNode, context: Context): { lines: ConfigNode[]; first: boolean } => {
  const index = vossIndexOf(context);
  const blocks = index ? index.blocks.filter((b) => normalized(b.header) === normalized(header)) : [];
  const firstBlock = blocks[0];
  if (!firstBlock) return { lines: header.children, first: true };
  return { lines: blocks.flatMap((b) => b.lines), first: firstBlock.header === header };
};

const isisBlocks = (index: VossIndex): VossBlock[] => blocksOf(index, /^router\s+isis$/i);

/** `spbm <n>` lines (SPBM instances) in router isis blocks. */
const spbmInstances = (index: VossIndex): ConfigNode[] =>
  linesMatching(
    isisBlocks(index).flatMap((b) => b.lines),
    /^spbm\s+\d+$/i
  );

// ============================================================================
// System Configuration Rules
// ============================================================================

/**
 * VOSS-SYS-001: SNMP server name must be configured
 *
 * `snmp-server name` sets the sysName; VOSS sets none by default.
 */
export const VossSysNameRequired: IRule = {
  id: 'VOSS-SYS-001',
  vendor: 'extreme-voss',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure system name: snmp-server name "<name>"',
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const lines = index.global.filter((l) => {
      const { words } = negatedWords(l);
      return words[0] === 'snmp-server' && words[1] === 'name';
    });
    const last = lines[lines.length - 1];
    if (!last) {
      return [
        vossFail(
          'VOSS-SYS-001',
          'warning',
          'System name is not configured (snmp-server name); VOSS sets none by default. Device identification is important.',
          anchor,
          true
        ),
      ];
    }
    const { neg, words } = negatedWords(last);
    const name = vossWords(last)[2] ?? '';
    if (neg || words.length < 3 || name.trim() === '') {
      return [vossFail('VOSS-SYS-001', 'warning', 'System name is removed or empty (snmp-server name).', last)];
    }
    return [vossPass('VOSS-SYS-001', last, `System name is configured: ${name}`)];
  }),
};

/**
 * VOSS-SYS-002: NTP must be configured for time synchronization
 *
 * NTP needs a server (`ntp server <addr>`, enabled by default) and the global
 * `ntp` command (NTP is disabled by default).
 */
export const VossNtpRequired: IRule = {
  id: 'VOSS-SYS-002',
  vendor: 'extreme-voss',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure an NTP server and enable NTP: ntp server <ip-address> enable; ntp',
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const servers = new Map<string, { on: boolean; node: ConfigNode }>();
    for (const line of index.global) {
      const { neg, words } = negatedWords(line);
      const addr = words[2];
      if (words[0] !== 'ntp' || words[1] !== 'server' || !addr) continue;
      const known = servers.get(addr);
      if (neg === 'no') {
        if (words.length === 3) servers.delete(addr);
        else if (known && words.includes('enable')) servers.set(addr, { on: false, node: known.node });
        continue;
      }
      // A server is enabled when added, and `default ... enable` restores that
      servers.set(addr, { on: true, node: known?.node ?? line });
    }
    const all = [...servers.values()];
    const active = all.filter((s) => s.on);
    const firstActive = active[0];
    if (!firstActive) {
      const disabled = all[0];
      return disabled
        ? [vossFail('VOSS-SYS-002', 'warning', 'NTP servers are configured but disabled.', disabled.node)]
        : [
            vossFail(
              'VOSS-SYS-002',
              'warning',
              'NTP server is not configured. Time synchronization is critical.',
              anchor,
              true
            ),
          ];
    }
    const ntp = lastExactToggle(index.global, 'ntp');
    if (!ntp?.on) {
      return [
        vossFail(
          'VOSS-SYS-002',
          'warning',
          'NTP servers are configured but NTP is not enabled globally (ntp); VOSS disables NTP by default.',
          ntp?.node ?? firstActive.node,
          ntp === undefined
        ),
      ];
    }
    return [vossPass('VOSS-SYS-002', firstActive.node, `NTP is enabled with ${active.length} server(s).`)];
  }),
};

/**
 * VOSS-SYS-003: Logging should be configured
 *
 * Remote logging needs a syslog host with an address that is enabled
 * (`syslog host <n> address <ip>`, `syslog host <n> enable`; hosts are
 * disabled by default). `no syslog enable` stops sending syslog messages.
 * (The rule used to read `logging host`, which is not a VOSS command.)
 */
export const VossLoggingRequired: IRule = {
  id: 'VOSS-SYS-003',
  vendor: 'extreme-voss',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Configure a syslog host: syslog host <1-10> address <ip-address>; syslog host <1-10> enable',
    security: {
      cwe: ['CWE-778'],
    },
    tags: [
      { type: 'general', label: 'logging' },
      { type: 'general', label: 'monitoring' },
    ],
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    let sending: { on: boolean; node: ConfigNode } | undefined;
    const hosts = new Map<string, { address?: ConfigNode; enable?: { on: boolean; node: ConfigNode } }>();
    for (const line of index.global) {
      const { neg, words } = negatedWords(line);
      if (words[0] !== 'syslog') continue;
      if (words[1] === 'enable' && words.length === 2) {
        // `default syslog enable` restores the default (enabled, VOSS 9.1 User Guide)
        sending = { on: neg !== 'no', node: line };
        continue;
      }
      const id = words[2];
      if (words[1] !== 'host' || !id || !/^\d+$/.test(id)) continue;
      if (neg === 'no' && words.length === 3) {
        hosts.delete(id);
        continue;
      }
      const host = hosts.get(id) ?? {};
      if (words[3] === 'address' && words[4] && !neg) host.address = line;
      if (words[3] === 'enable' && words.length === 4) host.enable = { on: neg === undefined, node: line };
      hosts.set(id, host);
    }
    if (sending && !sending.on) {
      return [
        vossFail('VOSS-SYS-003', 'warning', 'Sending syslog messages is disabled (no syslog enable).', sending.node),
      ];
    }
    const withAddress = [...hosts.entries()].filter(([, h]) => h.address !== undefined);
    const active = withAddress.find(([, h]) => h.enable?.on === true);
    if (active?.[1].address) {
      return [vossPass('VOSS-SYS-003', active[1].address, 'Remote logging is configured.')];
    }
    const idle = withAddress[0];
    if (idle?.[1].address) {
      const [id, host] = idle;
      return [
        vossFail(
          'VOSS-SYS-003',
          'warning',
          `Syslog host ${id} is not enabled (syslog host ${id} enable); VOSS syslog hosts are disabled by default.`,
          host.enable?.node ?? idle[1].address,
          host.enable === undefined
        ),
      ];
    }
    return [
      vossFail(
        'VOSS-SYS-003',
        'warning',
        'Remote logging is not configured (syslog host). Centralized logging is recommended.',
        anchor,
        true
      ),
    ];
  }),
};

// ============================================================================
// Security Rules
// ============================================================================

/**
 * VOSS-SEC-001: SSH should be enabled
 *
 * The SSH server is enabled by `ssh` (and kept across reboots by
 * `boot config flags sshd`); both are disabled by default.
 */
export const VossSshEnabled: IRule = {
  id: 'VOSS-SEC-001',
  vendor: 'extreme-voss',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Enable SSH: ssh (and boot config flags sshd)',
    security: {
      cwe: ['CWE-319'],
    },
    tags: [
      { type: 'general', label: 'encryption' },
      { type: 'general', label: 'management-plane' },
    ],
  },
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const ssh = lastExactToggle(index.global, 'ssh');
    if (ssh?.on) return [vossPass('VOSS-SEC-001', ssh.node, 'SSH is enabled.')];
    if (ssh) return [vossFail('VOSS-SEC-001', 'warning', 'The SSH server is disabled (no ssh).', ssh.node)];
    const sshd = lastExactToggle(index.global, 'boot config flags sshd');
    if (sshd?.on) return [vossPass('VOSS-SEC-001', sshd.node, 'SSH is enabled (boot config flags sshd).')];
    if (sshd) {
      return [vossFail('VOSS-SEC-001', 'warning', 'The SSH server is disabled (no boot config flags sshd).', sshd.node)];
    }
    return [
      vossFail(
        'VOSS-SEC-001',
        'warning',
        'SSH is not enabled (ssh); VOSS disables the SSH server by default. Secure management is recommended.',
        anchor,
        true
      ),
    ];
  }),
};

// ============================================================================
// VLAN Rules
// ============================================================================

/**
 * VOSS-VLAN-001: VLAN should have I-SID for Fabric Connect
 *
 * When SPBM is configured, a customer VLAN reaches the fabric only through
 * its I-SID (`vlan i-sid <vlan> <i-sid>`; the default I-SID 0 means none).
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
      return vossPass('VOSS-VLAN-001', node, 'Not a VLAN create command.');
    }

    const vlanId = getVossVlanId(node);
    if (!vlanId) {
      return vossFail('VOSS-VLAN-001', 'warning', 'Unable to determine VLAN ID.', node);
    }

    // SPBM backbone VLANs (B-VIDs) carry no I-SID
    if (/type\s+spbm-bvlan/i.test(node.id)) {
      return vossPass('VOSS-VLAN-001', node, `VLAN ${vlanId} is a SPBM B-VID (I-SID not required).`);
    }

    const index = vossIndexOf(context);
    if (!index || spbmInstances(index).length === 0) {
      return vossPass('VOSS-VLAN-001', node, `VLAN ${vlanId}: SPBM is not configured, so no I-SID is needed.`);
    }

    let isid: number | null = null;
    for (const line of index.global) {
      const words = vossWords(line).map((w) => w.toLowerCase());
      if (words[0] === 'vlan' && words[1] === 'i-sid' && parseInteger(words[2] ?? '') === vlanId) {
        isid = parseInteger(words[3] ?? '');
      } else if ((words[0] === 'no' || words[0] === 'default') && words[1] === 'vlan' && words[2] === 'i-sid') {
        if (parseInteger(words[3] ?? '') === vlanId) isid = null;
      }
    }
    if (isid === null || isid === 0) {
      return vossFail(
        'VOSS-VLAN-001',
        'info',
        `VLAN ${vlanId} has no I-SID (vlan i-sid ${vlanId} <i-sid>), so it is not extended over the SPBM fabric.`,
        node
      );
    }
    return vossPass('VOSS-VLAN-001', node, `VLAN ${vlanId} is mapped to I-SID ${isid}.`);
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
    remediation: 'Use an I-SID from 1 to 16777214 (0 removes the mapping; 16777215 is reserved)',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const match = node.id.match(/vlan\s+i-sid\s+\d+\s+(\d+)/i);
    const isidStr = match?.[1];
    if (!isidStr) {
      return vossPass('VOSS-VLAN-002', node, 'Not a VLAN I-SID command.');
    }

    const isid = parseInteger(isidStr);
    // VOSS 9.1 CR `vlan i-sid`: 0 to 16777215; 0 removes the mapping and
    // 16777215 (0xFFFFFF) is reserved, so 0 to 16777214 is valid.
    if (isid === null || isid > 16777214) {
      return vossFail('VOSS-VLAN-002', 'error', `I-SID ${isid ?? isidStr} is outside the valid range (0-16777214).`, node);
    }

    return vossPass('VOSS-VLAN-002', node, `I-SID ${isid} is within valid range.`);
  },
};

// ============================================================================
// Interface Rules
// ============================================================================

/**
 * VOSS-INT-001: GigabitEthernet interfaces should have default-vlan-id
 *
 * Judged once per port over all of its blocks. Tagged ports
 * (`encapsulation dot1q`) and Fabric (IS-IS) ports are not access ports.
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
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isVossGigabitEthernet(node)) {
      return vossPass('VOSS-INT-001', node, 'Not a GigabitEthernet interface.');
    }
    const { lines, first } = sameHeaderLines(node, context);
    if (!first) return [];

    if (lastExactToggle(lines, 'shutdown')?.on) {
      return vossPass('VOSS-INT-001', node, 'Interface is shutdown.');
    }
    if (lines.some((l) => /^encapsulation\s+dot1q$/i.test(cmdOf(l)))) {
      return vossPass('VOSS-INT-001', node, 'Interface is a tagged port (encapsulation dot1q).');
    }
    if (lines.some((l) => /^isis(\s|$)/i.test(cmdOf(l)))) {
      return vossPass('VOSS-INT-001', node, 'Interface is a Fabric (IS-IS) port.');
    }

    const defaults = linesMatching(lines, /^default-vlan-id\s+\d+$/i);
    const last = defaults[defaults.length - 1];
    if (!last) {
      return vossFail('VOSS-INT-001', 'info', 'Interface has no default-vlan-id configured.', node);
    }
    return vossPass('VOSS-INT-001', node, `Interface has default-vlan-id ${vossWords(last)[1] ?? ''}.`);
  },
};

/**
 * VOSS-INT-002: Active interfaces should not be shutdown
 *
 * Judged once per port over all of its blocks; the last of `shutdown` and
 * `no shutdown` wins.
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
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isVossGigabitEthernet(node)) {
      return vossPass('VOSS-INT-002', node, 'Not a GigabitEthernet interface.');
    }
    const { lines, first } = sameHeaderLines(node, context);
    if (!first) return [];

    if (lastExactToggle(lines, 'shutdown')?.on) {
      return vossFail('VOSS-INT-002', 'info', 'Interface is administratively shutdown.', node);
    }
    return vossPass('VOSS-INT-002', node, 'Interface is not shutdown.');
  },
};

// ============================================================================
// MLT (Multi-Link Trunk) Rules
// ============================================================================

/**
 * VOSS-MLT-001: MLT should have LACP enabled
 *
 * Judged once per MLT over all of its blocks. `lacp enable [key <n>]` turns
 * LACP on (disabled by default); `lacp key` alone does not.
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
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    if (!isVossMlt(node)) {
      return vossPass('VOSS-MLT-001', node, 'Not an MLT interface.');
    }
    const { lines, first } = sameHeaderLines(node, context);
    if (!first) return [];

    const mltId = getVossMltId(node);
    if (!isOn(lines, 'lacp enable')) {
      return vossFail(
        'VOSS-MLT-001',
        'info',
        `MLT ${mltId} does not have LACP enabled. Dynamic LACP is recommended.`,
        node
      );
    }
    return vossPass('VOSS-MLT-001', node, `MLT ${mltId} has LACP enabled.`);
  },
};

// ============================================================================
// SPBM / Fabric Connect Rules
// ============================================================================

/**
 * VOSS-SPBM-001: SPBM should have B-VIDs configured
 *
 * Every SPBM instance (`spbm <n>` under router isis) needs its backbone VLANs
 * (`spbm <n> b-vid ...`); there are none by default.
 */
export const VossSpbmBvid: IRule = {
  id: 'VOSS-SPBM-001',
  vendor: 'extreme-voss',
  category: 'Routing',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure SPBM B-VIDs: spbm <instance> b-vid <primary>-<secondary> primary <primary>',
  },
  scope: 'config',
  check: wholeConfig(
    'VOSS-SPBM-001',
    (index) =>
      spbmInstances(index).length > 0 ? 'SPBM B-VIDs are configured.' : 'SPBM is not configured.',
    (index) => {
      const isisLines = isisBlocks(index).flatMap((b) => b.lines);
      return spbmInstances(index)
        .filter((instance) => {
          const id = vossWords(instance)[1];
          return !isisLines.some((l) => {
            const words = vossWords(l).map((w) => w.toLowerCase());
            return words[0] === 'spbm' && words[1] === id && words[2] === 'b-vid';
          });
        })
        .map((instance) =>
          vossFail(
            'VOSS-SPBM-001',
            'error',
            `SPBM instance ${vossWords(instance)[1] ?? ''} has no B-VIDs (spbm <n> b-vid ...).`,
            instance
          )
        );
    }
  ),
};

/**
 * VOSS-SPBM-002: SPBM should have nick-name configured
 *
 * The nickname is 2.5 bytes written in hexadecimal as x.xx.xx (f.30.13).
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
      return vossPass('VOSS-SPBM-002', node, 'Not an SPBM nick-name configuration.');
    }

    // x.xx.xx in hexadecimal: 2.5 bytes
    const match = node.id.match(/nick-name\s+([0-9a-f]\.[0-9a-f]{2}\.[0-9a-f]{2})(\s|$)/i);
    if (!match?.[1]) {
      return vossFail('VOSS-SPBM-002', 'warning', 'SPBM nick-name format is invalid. Use format: x.xx.xx', node);
    }

    return vossPass('VOSS-SPBM-002', node, `SPBM nick-name is configured: ${match[1]}`);
  },
};

// ============================================================================
// ISIS Rules
// ============================================================================

/**
 * VOSS-ISIS-001: IS-IS must be enabled for Fabric Connect
 *
 * IS-IS runs only after `router isis enable`, a global command (disabled by
 * default). (The rule used to look for `shutdown` inside router isis, which
 * VOSS does not use.)
 */
export const VossIsisEnabled: IRule = {
  id: 'VOSS-ISIS-001',
  vendor: 'extreme-voss',
  category: 'Routing',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Enable IS-IS globally: router isis enable',
  },
  scope: 'config',
  check: wholeConfig(
    'VOSS-ISIS-001',
    (index) => (isisBlocks(index).length > 0 ? 'IS-IS is enabled.' : 'IS-IS is not configured.'),
    (index) => {
      const first = isisBlocks(index)[0];
      if (!first) return [];
      const enable = lastExactToggle(index.global, 'router isis enable');
      if (enable?.on) return [];
      if (enable) {
        return [
          vossFail(
            'VOSS-ISIS-001',
            'error',
            'IS-IS is disabled globally (no router isis enable). Enable it for Fabric Connect operation.',
            enable.node
          ),
        ];
      }
      return [
        vossFail(
          'VOSS-ISIS-001',
          'error',
          'IS-IS is configured but not enabled (router isis enable); VOSS disables IS-IS by default.',
          first.header,
          true
        ),
      ];
    }
  ),
};

/**
 * VOSS-ISIS-002: ISIS should have SPBM configuration
 *
 * The running configuration splits IS-IS into several router isis blocks, so
 * an SPBM instance in any of them counts.
 */
export const VossIsisSpbm: IRule = {
  id: 'VOSS-ISIS-002',
  vendor: 'extreme-voss',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure SPBM under ISIS: spbm <instance> b-vid <vids> primary <vid>',
  },
  scope: 'config',
  check: wholeConfig(
    'VOSS-ISIS-002',
    (index) => (isisBlocks(index).length > 0 ? 'ISIS has SPBM configuration.' : 'IS-IS is not configured.'),
    (index) => {
      const first = isisBlocks(index)[0];
      if (!first || spbmInstances(index).length > 0) return [];
      return [
        vossFail(
          'VOSS-ISIS-002',
          'warning',
          'ISIS does not have SPBM configuration. Required for Fabric Connect.',
          first.header
        ),
      ];
    }
  ),
};

// ============================================================================
// DVR Rules
// ============================================================================

/**
 * VOSS-DVR-001: DVR domain-id should be configured for DVR nodes
 *
 * A DvR role names its domain: `dvr leaf <1-255>` / `dvr controller <1-255>`.
 * A switch booted with `boot config flags dvr-leaf-mode` needs `dvr leaf`.
 */
export const VossDvrDomainId: IRule = {
  id: 'VOSS-DVR-001',
  vendor: 'extreme-voss',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure DVR domain-id: dvr leaf <domain-id> or dvr controller <domain-id>',
  },
  scope: 'config',
  check: wholeConfig(
    'VOSS-DVR-001',
    (index) =>
      linesMatching(index.global, /^dvr\s+(leaf|controller)\s+\d+/i).length > 0
        ? 'DvR domain ID is configured.'
        : 'DvR is not configured.',
    (index) => {
      const roles = linesMatching(index.global, /^dvr\s+(leaf|controller)(\s|$)/i);
      const failures = roles
        .filter((l) => vossWords(l).length === 2)
        .map((l) =>
          vossFail('VOSS-DVR-001', 'warning', `DvR role has no domain ID (${cmdOf(l)} <1-255>).`, l)
        );
      const leafMode = lastExactToggle(index.global, 'boot config flags dvr-leaf-mode');
      const hasLeaf = roles.some((l) => /^dvr\s+leaf\s+\d+/i.test(cmdOf(l)));
      if (leafMode?.on && !hasLeaf && failures.length === 0) {
        failures.push(
          vossFail(
            'VOSS-DVR-001',
            'warning',
            'The switch boots in DvR leaf mode (boot config flags dvr-leaf-mode) but joins no DvR domain (dvr leaf <domain-id>).',
            leafMode.node
          )
        );
      }
      return failures;
    }
  ),
};

// ============================================================================
// Ported rules
// ============================================================================

// ---------------------------------------------------------------------------
// Management plane
// ---------------------------------------------------------------------------

/**
 * VOSS-MGMT-001: Telnet server should be disabled
 *
 * VOSS turns the Telnet server on with `boot config flags telnetd`; it is
 * disabled by default. (The earlier rule read `telnet-server enable`,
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
  scope: 'config',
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

/** Last explicit value or reset of a global numeric setting. A reset has a null value. */
const lastGlobalNumber = (
  index: VossIndex,
  command: string
): { value: number | null; node: ConfigNode } | undefined => {
  const prefix = `${command} `;
  let setting: { value: number | null; node: ConfigNode } | undefined;
  for (const node of index.global) {
    const text = normalized(node);
    if (text === `default ${command}`) {
      setting = { value: null, node };
    } else if (text.startsWith(prefix)) {
      const argument = text.slice(prefix.length);
      if (/^\d+$/.test(argument)) setting = { value: Number(argument), node };
    }
  }
  return setting;
};

const MAX_CLI_TIMEOUT = 600;
const DEFAULT_CLI_TIMEOUT = 900;

/**
 * VOSS-MGMT-003: Idle CLI sessions should time out within 600 seconds
 *
 * `cli timeout <30-65535>` configures idle logoff. The VOSS 9.1 default
 * is 900 seconds.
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
  scope: 'config',
  check: wholeConfig('VOSS-MGMT-003', 'CLI idle timeout is 600 seconds or less.', (index, anchor) => {
    const setting = lastGlobalNumber(index, 'cli timeout');
    if (!setting) {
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
    const seconds = setting.value ?? DEFAULT_CLI_TIMEOUT;
    if (seconds > MAX_CLI_TIMEOUT) {
      return [
        vossFail(
          'VOSS-MGMT-003',
          'warning',
          setting.value === null
            ? `CLI idle timeout is reset to the VOSS default of ${seconds} seconds, which exceeds ${MAX_CLI_TIMEOUT} seconds.`
            : `CLI idle timeout (${seconds} seconds) exceeds ${MAX_CLI_TIMEOUT} seconds.`,
          setting.node
        ),
      ];
    }
    return [];
  }),
};

/**
 * VOSS-MGMT-004: Web management should be HTTPS only
 *
 * VOSS 9.1 enables secure-only and disables the web server by default.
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
  scope: 'config',
  check: judgedOnce((index, anchor) => {
    const webServer = lastExactToggle(index.global, 'web-server enable');
    if (!webServer?.on) {
      return [vossPass('VOSS-MGMT-004', anchor, 'Web server is disabled.')];
    }
    const secureOnly = lastExactToggle(index.global, 'web-server secure-only', true);
    if (!secureOnly || secureOnly.on) {
      return [vossPass('VOSS-MGMT-004', anchor, 'Web server is configured for HTTPS only.')];
    }
    return [
      vossFail(
        'VOSS-MGMT-004',
        'error',
        'The web server is enabled and secure-only is disabled, permitting plain HTTP. Configure web-server secure-only.',
        secureOnly.node
      ),
    ];
  }),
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
 * Either protocol satisfies the rule (the earlier VOSS-MGMT-006 asked for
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
  scope: 'config',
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
 * protocol (md5/sha) or no privacy protocol (aes/des). The earlier rule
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
  scope: 'config',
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
 * VOSS has no snmpv1/snmpv2c switch (the earlier rule read `snmpv1` and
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
  scope: 'config',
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
 * VOSS-MGMT-010: The default login lockout threshold should be at most 5 attempts
 *
 * The VOSS 9.1 default threshold is 3. Lockout duration is configured separately.
 */
export const VossPasswordLockout: IRule = {
  id: 'VOSS-MGMT-010',
  vendor: 'extreme-voss',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'The default login lockout threshold should be 5 failed attempts or fewer.',
    remediation: 'Limit login attempts: password default-lockout-retries 5 (VOSS default: 3)',
    security: {
      cwe: ['CWE-307'],
    },
    tags: VOSS_TAGS('authentication', 'brute-force-protection'),
  },
  scope: 'config',
  check: wholeConfig(
    'VOSS-MGMT-010',
    'The default login lockout threshold is 5 failed attempts or fewer.',
    (index) => {
      const setting = lastGlobalNumber(index, 'password default-lockout-retries');
      if (!setting || setting.value === null || setting.value <= MAX_LOCKOUT_RETRIES) return [];
      return [
        vossFail(
          'VOSS-MGMT-010',
          'warning',
          `The default login lockout threshold is ${setting.value} failed attempts. Configure ${MAX_LOCKOUT_RETRIES} or fewer.`,
          setting.node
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
  scope: 'config',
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
  scope: 'config',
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
 * snooping is active (VOSS-DATA-002 reports where it is not). The earlier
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
  scope: 'config',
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
 * VOSS has no `mac-security enable` (the earlier rule's syntax); its port MAC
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
  scope: 'config',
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
 * and `simple` sends the key in cleartext. The earlier rule read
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
  scope: 'config',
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
  scope: 'config',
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
  scope: 'config',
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
 * vlan <vid>`). The earlier rule read `ist peer-ip`, which VOSS does not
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
  scope: 'config',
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
  scope: 'config',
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
 * `clilog enable` (disabled by default). The earlier rule read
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
  scope: 'config',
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
  scope: 'config',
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
 * global switch is off, and are reported one by one. The earlier rule read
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
  scope: 'config',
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
  // Ported rules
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
