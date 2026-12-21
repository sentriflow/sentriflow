// packages/rules-default/src/mikrotik/routeros-rules.ts
// MikroTik RouterOS rules

import type { IRule, ConfigNode, RuleResult, RuleCheckResult, Context } from '@sentriflow/core';
import {
  defineFact,
  documentOf,
  equalsIgnoreCase,
  isFeatureDisabled,
  locOf,
  toRuleResults,
} from '@sentriflow/core';
import {
  parseProperty,
  getCommandText,
  maskQuotedValues,
} from '@sentriflow/core/helpers/mikrotik';

// ============================================================================
// RouterOS export model
//
// RouterOS prints a configuration in three shapes, and the rules below accept
// all of them:
// - `/export` (compact): a path line followed by add/set commands; only values
//   that differ from the default are printed.
// - `/export verbose`: the same, with every value printed.
// - `/export terse`: every command on one line with its path
//   (`/ip service set telnet disabled=yes`).
// Long commands are wrapped with a trailing backslash; getCommandText joins
// them. A property that is absent therefore means "RouterOS default", and the
// rules judge it by that default rather than by its absence. A whole path can
// be absent too (no `/ip service` when no service was changed): the rules that
// judge such defaults (judgedByDefaults) then report once, at the first path
// line of the configuration.
// ============================================================================

type Level = RuleResult['level'];

/** One add/set command under a RouterOS path. */
interface RosCommand {
  /** The node that holds the command (used for nothing but identity). */
  node: ConfigNode;
  /** Command text starting with its verb, wrapped lines joined. */
  text: string;
}

const VERBS = new Set(['add', 'set', 'remove', 'enable', 'disable', 'move', 'print', 'export', 'unset', 'reset']);
const PATH_HEAD = /^\/[a-z][a-z0-9-]*$/i;
const PATH_WORD = /^[a-z][a-z0-9-]*$/i;
const ADD_OR_SET = /^(?:add|set)\s/i;

/** Split `/ip service set telnet disabled=yes` into `/ip service` and `set telnet disabled=yes`. */
const splitPath = (text: string): { path: string; command: string } | undefined => {
  let rest = text.trim();
  const words: string[] = [];
  for (;;) {
    const m = /^(\S+)\s*/.exec(rest);
    const word = m?.[1];
    if (!m || word === undefined) break;
    if (words.length === 0) {
      if (!PATH_HEAD.test(word)) return undefined;
    } else if (VERBS.has(word.toLowerCase()) || !PATH_WORD.test(word)) {
      break;
    }
    words.push(word.toLowerCase());
    rest = rest.slice(m[0].length);
  }
  return words.length === 0 ? undefined : { path: words.join(' '), command: rest };
};

interface PathIndex {
  commands: Map<string, RosCommand[]>;
  /** First node of each path, which reports for the whole path. */
  owners: Map<string, ConfigNode>;
  /** First path line of the configuration, which reports for absent paths. */
  first: ConfigNode | undefined;
}

const pathsFact = defineFact('mikrotik-routeros/paths', (doc): PathIndex => {
  const commands = new Map<string, RosCommand[]>();
  const owners = new Map<string, ConfigNode>();
  let first: ConfigNode | undefined;
  const push = (path: string, cmd: RosCommand): void => {
    const list = commands.get(path);
    if (list) list.push(cmd);
    else commands.set(path, [cmd]);
  };
  const visit = (node: ConfigNode): void => {
    const split = splitPath(getCommandText(node));
    if (!split) {
      for (const child of node.children) visit(child);
      return;
    }
    first ??= node;
    if (!owners.has(split.path)) owners.set(split.path, node);
    if (split.command !== '') {
      // Terse line; its children are wrapped continuation lines.
      if (ADD_OR_SET.test(split.command)) push(split.path, { node, text: split.command });
      return;
    }
    for (const child of node.children) {
      if (child.id.trim().startsWith('/')) {
        visit(child);
      } else if (ADD_OR_SET.test(child.id)) {
        push(split.path, { node: child, text: getCommandText(child) });
      }
    }
  };
  for (const node of doc.roots) visit(node);
  return { commands, owners, first };
});

const indexOf = (context: Context): PathIndex | undefined => documentOf(context)?.memo(pathsFact);

/**
 * The add/set commands of this node when it is exactly `path` (a path block or
 * a terse line), or undefined when the selector only matched a longer path
 * (`/interface bridge` vs `/interface bridge port`).
 */
const ownCommands = (node: ConfigNode, path: string): RosCommand[] | undefined => {
  const split = splitPath(getCommandText(node));
  if (!split || split.path !== path) return undefined;
  if (split.command !== '') return ADD_OR_SET.test(split.command) ? [{ node, text: split.command }] : [];
  return node.children
    .filter((child) => ADD_OR_SET.test(child.id))
    .map((child) => ({ node: child, text: getCommandText(child) }));
};

/**
 * Every add/set command of `path` in the configuration, for settings that may
 * be split over several lines or blocks. Only the first node of the path gets
 * them; the others get undefined so the path is reported once.
 */
const scopedCommands = (node: ConfigNode, context: Context, path: string): RosCommand[] | undefined => {
  const own = ownCommands(node, path);
  if (!own) return undefined;
  const index = indexOf(context);
  if (!index) return own;
  if (index.owners.get(path) !== node) return undefined;
  return index.commands.get(path) ?? [];
};

/** Every add/set command of another path, for cross-references (empty without an AST). */
const commandsAt = (context: Context, path: string): RosCommand[] => indexOf(context)?.commands.get(path) ?? [];

const isAdd = (cmd: RosCommand): boolean => /^add\s/i.test(cmd.text);
const isSet = (cmd: RosCommand): boolean => /^set\s/i.test(cmd.text);

const FIND_EXPR = /\[\s*find\b([^\]]*)\]/i;

/** Command text without its `[ find ... ]` selector. */
const withoutFind = (text: string): string => text.replace(FIND_EXPR, ' ');

/** A property set by the command (not one inside its `[ find ... ]`). */
const prop = (cmd: RosCommand, name: string): string | undefined => parseProperty(withoutFind(cmd.text), name);

/** A property inside the command's `[ find ... ]` selector. */
const findProp = (cmd: RosCommand, name: string): string | undefined => {
  const inner = FIND_EXPR.exec(cmd.text)?.[1];
  return inner === undefined ? undefined : parseProperty(inner, name);
};

/** The item a `set` targets: `set telnet ...`, `set 3 ...`, `set [ find name=x ] ...`. */
const setTarget = (cmd: RosCommand): string | undefined => {
  const byFind = findProp(cmd, 'name') ?? findProp(cmd, 'default-name');
  if (byFind !== undefined) return byFind;
  const word = /^set\s+([^\s=[]+)(?:\s|$)/i.exec(cmd.text)?.[1];
  return word;
};

/** Named changes also accept quoted targets, including names with spaces. */
const namedSetTarget = (cmd: RosCommand): string | undefined =>
  /^set\s+"((?:[^"\\]|\\.)*)"(?:\s|$)/i.exec(cmd.text)?.[1] ?? setTarget(cmd);

/** True when `set [ find default=yes ] ...` changes the factory default item. */
const targetsDefault = (cmd: RosCommand): boolean => equalsIgnoreCase(findProp(cmd, 'default') ?? '', 'yes');

/** Name of the item an add/set command creates or changes. */
const itemName = (cmd: RosCommand): string | undefined => prop(cmd, 'name') ?? (isSet(cmd) ? setTarget(cmd) : undefined);

const isDisabledCmd = (cmd: RosCommand): boolean => equalsIgnoreCase(prop(cmd, 'disabled') ?? '', 'yes');

/** The value of a singleton setting after all `set` commands (last one wins). */
const lastSet = (cmds: RosCommand[], name: string): string | undefined => {
  let value: string | undefined;
  for (const cmd of cmds) {
    if (!isSet(cmd)) continue;
    const v = prop(cmd, name);
    if (v !== undefined) value = v;
  }
  return value;
};

/** Last value set for any of `names` (aliases of one property), in command order. */
const lastSetOf = (cmds: RosCommand[], names: readonly string[]): string | undefined => {
  let value: string | undefined;
  for (const cmd of cmds) {
    if (!isSet(cmd)) continue;
    for (const name of names) {
      const v = prop(cmd, name);
      if (v !== undefined) value = v;
    }
  }
  return value;
};

const is = (value: string | undefined, expected: string): boolean => value !== undefined && equalsIgnoreCase(value, expected);

const listOf = (value: string | undefined): string[] =>
  value === undefined ? [] : value.split(',').map((v) => v.trim().toLowerCase()).filter((v) => v !== '');

const result = (ruleId: string, node: ConfigNode, passed: boolean, message: string, level: Level): RuleResult => ({
  passed,
  message,
  ruleId,
  nodeId: node.id,
  level: passed ? 'info' : level,
  loc: node.loc,
});

/**
 * A failed result anchored on one command's line. Rules that inspect many
 * commands return one of these per offending command.
 */
const failAt = (ruleId: string, cmd: RosCommand, message: string, level: Level): RuleResult => ({
  passed: false,
  message,
  ruleId,
  nodeId: cmd.node.id,
  level,
  loc: locOf(cmd.node),
});

const notApplicable = (ruleId: string, node: ConfigNode): RuleResult =>
  result(ruleId, node, true, 'Not applicable.', 'info');

type Judge = (node: ConfigNode, cmds: RosCommand[], context: Context) => RuleCheckResult;

/**
 * Check of a rule that judges `path` by its RouterOS defaults, so it must also
 * run when the path is not in the configuration at all (compact `/export`
 * prints no `/ip service` when no service was changed). Such rules have no
 * selector and see every node: the first node of `path` judges every command
 * of the path; when the path is absent, the first path line of the
 * configuration judges no commands (all defaults) and says so in its failures,
 * which are marked `absent` (the anchor line is unrelated to them).
 * Every other node gets no result, so the rule reports once per configuration.
 */
const judgedByDefaults = (path: string, judge: Judge): Pick<IRule, 'scope' | 'anchor' | 'check'> => ({
  scope: 'config',
  anchor: (doc) => {
    const index = doc.memo(pathsFact);
    return index.owners.get(path) ?? index.first;
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const index = indexOf(context);
    if (index && !index.owners.has(path)) {
      if (index.first !== node) return [];
      const note = `(${path} is not configured; RouterOS defaults apply.)`;
      return toRuleResults(judge(node, [], context)).map((r) =>
        r.passed ? r : { ...r, message: `${r.message}\n${note}`, absent: true }
      );
    }
    const cmds = scopedCommands(node, context, path);
    return cmds ? judge(node, cmds, context) : [];
  },
});

/** Enabled firewall rules (add commands without disabled=yes). */
const activeRules = (cmds: RosCommand[]): RosCommand[] => cmds.filter((c) => isAdd(c) && !isDisabledCmd(c));

const isDropAction = (cmd: RosCommand): boolean => {
  const action = prop(cmd, 'action');
  return is(action, 'drop') || is(action, 'reject') || is(action, 'tarpit');
};

const connectionStates = (cmd: RosCommand): string[] => listOf(prop(cmd, 'connection-state'));

/** A drop that matches only connection-state=invalid. */
const isInvalidOnlyDrop = (cmd: RosCommand): boolean => {
  const states = connectionStates(cmd);
  return isDropAction(cmd) && states.length > 0 && states.every((s) => s === 'invalid');
};

/** Properties that narrow a drop rule to some traffic only. */
const NARROWING_MATCHERS = [
  'protocol', 'dst-port', 'src-port', 'port', 'src-address', 'src-address-list', 'dst-address',
  'dst-address-list', 'src-address-type', 'dst-address-type', 'icmp-options', 'tcp-flags',
  'layer7-protocol', 'content', 'packet-size', 'limit', 'dst-limit', 'connection-limit', 'psd',
];

/**
 * A drop that applies to all traffic, or to all new traffic from an interface
 * (defconf: `drop all not coming from LAN`), i.e. a default deny. Targeted
 * drops (a port, an address list) do not count.
 */
const isDefaultDrop = (cmd: RosCommand): boolean => {
  if (!isDropAction(cmd)) return false;
  if (NARROWING_MATCHERS.some((m) => prop(cmd, m) !== undefined)) return false;
  const states = connectionStates(cmd);
  return states.length === 0 || (states.includes('new') && !states.includes('invalid'));
};

const isInputDefaultDrop = (cmd: RosCommand): boolean => is(prop(cmd, 'chain'), 'input') && isDefaultDrop(cmd);

const NON_MATCHING_DROP_PROPERTIES = new Set(['action', 'chain', 'comment', 'disabled', 'log', 'log-prefix', 'reject-with']);

/** A drop or reject entry with no explicit packet match properties. */
const hasNoDropMatchers = (cmd: RosCommand): boolean =>
  !is(prop(cmd, 'action'), 'tarpit') &&
  [...maskQuotedValues(cmd.text).matchAll(/(?:^|\s)([a-z][a-z0-9-]*)=/gi)]
    .every(([, name]) => name !== undefined && NON_MATCHING_DROP_PROPERTIES.has(name.toLowerCase()));

const dropPresenceMessage = (chain: 'input' | 'forward', drops: RosCommand[]): string =>
  drops.some(hasNoDropMatchers)
    ? `The IPv4 ${chain} chain has a drop or reject entry without explicit packet match conditions. Verify which traffic reaches it in rule order.`
    : `The IPv4 ${chain} chain has a selective blocking entry. Verify what happens to other unmatched traffic.`;

const RULE_PATH = {
  filter: '/ip firewall filter',
  nat: '/ip firewall nat',
  raw: '/ip firewall raw',
} as const;

// ============================================================================
// System Rules (MIK-SYS-*)
// ============================================================================

/**
 * MIK-SYS-001: System identity (hostname) must be configured
 * The default identity is MikroTik (RouterOS 7.23+: based on the board name),
 * and compact export omits it, so an absent identity is the default.
 */
export const MikrotikSystemIdentity: IRule = {
  id: 'MIK-SYS-001',
  vendor: 'mikrotik-routeros',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    remediation: 'Configure system identity: /system identity set name=MyRouter',
  },
  ...judgedByDefaults('/system identity', (node, cmds) => {
    const identity = lastSet(cmds, 'name');

    if (!identity || equalsIgnoreCase(identity, 'mikrotik') || equalsIgnoreCase(identity, 'routerboard')) {
      return {
        passed: false,
        message: 'System identity should be changed from default. Configure a meaningful hostname.',
        ruleId: 'MIK-SYS-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `System identity is configured: ${identity}`,
      ruleId: 'MIK-SYS-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  }),
};

/**
 * MIK-SYS-002: NTP client should be enabled
 * RouterOS ships with the NTP client disabled.
 */
export const MikrotikNtpRequired: IRule = {
  id: 'MIK-SYS-002',
  vendor: 'mikrotik-routeros',
  category: 'Time-Synchronization',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'The NTP client should be enabled so logs and certificates use the correct time.',
    remediation: 'Enable the NTP client: /system ntp client set enabled=yes (RouterOS 7: add servers under /system ntp client servers).',
  },
  ...judgedByDefaults('/system ntp client', (node, cmds) => {
    if (is(lastSet(cmds, 'enabled'), 'yes')) {
      return result('MIK-SYS-002', node, true, 'NTP client is enabled.', 'info');
    }
    return result(
      'MIK-SYS-002',
      node,
      false,
      'NTP client is not enabled. Time synchronization is important for logging and certificates.',
      'warning'
    );
  }),
};

/**
 * MIK-SYS-003: A source of upstream DNS should be configured.
 */
/** Parses with `new URL`: `URL.canParse` is missing from the Node runtime of VS Code 1.80-1.85. */
const parsesAsUrl = (text: string): boolean => {
  try {
    return Boolean(new URL(text));
  } catch {
    return false;
  }
};

export const MikrotikDnsRequired: IRule = {
  id: 'MIK-SYS-003',
  vendor: 'mikrotik-routeros',
  category: 'IP-Addressing',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'The router should have a configured upstream DNS source.',
    remediation: 'Configure DNS servers, a DNS-over-HTTPS endpoint with working bootstrap resolution, or a client that can learn peer DNS.',
  },
  ...judgedByDefaults('/ip dns', (node, cmds, context) => {
    const dohServer = lastSet(cmds, 'use-doh-server')?.trim();
    if (dohServer && /^https:\/\//i.test(dohServer) && parsesAsUrl(dohServer)) {
      return result(
        'MIK-SYS-003', node, true,
        'A DNS-over-HTTPS endpoint is configured. Verify that the router can resolve and reach it.',
        'info'
      );
    }

    const servers = lastSet(cmds, 'servers');
    if (servers !== undefined && servers.trim() !== '') {
      return result('MIK-SYS-003', node, true, `DNS servers configured: ${servers}`, 'info');
    }

    // use-peer-dns defaults to yes on DHCP clients and to no on PPPoE clients.
    const dhcpPeerDns = commandsAt(context, '/ip dhcp-client').some(
      (c) => isAdd(c) && normalizeRosBoolean(prop(c, 'disabled')) !== 'yes' && normalizeRosBoolean(prop(c, 'use-peer-dns')) !== 'no'
    );
    const pppoePeerDns = commandsAt(context, '/interface pppoe-client').some(
      (c) => isAdd(c) && normalizeRosBoolean(prop(c, 'disabled')) !== 'yes' && normalizeRosBoolean(prop(c, 'use-peer-dns')) === 'yes'
    );
    if (dhcpPeerDns || pppoePeerDns) {
      return result('MIK-SYS-003', node, true, 'A DHCP or PPPoE client is configured to learn DNS servers.', 'info');
    }

    return result('MIK-SYS-003', node, false, 'No supported upstream DNS source is visible in the configuration.', 'info');
  }),
};

// ============================================================================
// Security Rules (MIK-SEC-*)
// ============================================================================

/** `/ip service` commands for one service: `set ssh port=2222`, `set telnet,ftp disabled=yes`. */
const serviceCommands = (cmds: RosCommand[], service: string): RosCommand[] =>
  cmds.filter((c) => isSet(c) && listOf(setTarget(c)).includes(service));

/**
 * MIK-SEC-001: Disable unused services
 * telnet, ftp, www and api are enabled by default on RouterOS 6 and 7, so a
 * service without a `set` line (compact export) is enabled; it is reported at
 * the path line.
 */
export const MikrotikDisableUnusedServices: IRule = {
  id: 'MIK-SEC-001',
  vendor: 'mikrotik-routeros',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Disable unused services: /ip service set telnet,ftp,www,api disabled=yes',
    security: {
      cwe: ['CWE-319'],
    },
  },
  ...judgedByDefaults('/ip service', (node, cmds) => {
    const findings: RuleResult[] = [];
    const dangerousServices = ['telnet', 'ftp', 'api', 'www'];

    // Exact service names: api-ssl and www-ssl are separate services.
    for (const service of dangerousServices) {
      const lines = serviceCommands(cmds, service);
      const last = lines[lines.length - 1];
      if (!last) {
        findings.push(
          result('MIK-SEC-001', node, false, `Service '${service}' is enabled (RouterOS default). Consider disabling it.`, 'warning')
        );
      } else if (!is(lastSet(lines, 'disabled'), 'yes')) {
        findings.push(failAt('MIK-SEC-001', last, `Service '${service}' is enabled. Consider disabling it.`, 'warning'));
      }
    }

    if (findings.length > 0) return findings;

    return {
      passed: true,
      message: 'Dangerous services appear to be managed.',
      ruleId: 'MIK-SEC-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  }),
};

/**
 * MIK-SEC-002: SSH should use a non-default port
 * A service without a `set` line keeps its defaults (enabled, port 22).
 */
export const MikrotikSshNonDefaultPort: IRule = {
  id: 'MIK-SEC-002',
  vendor: 'mikrotik-routeros',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    description: 'SSH on a non-standard port reduces automated login attempts.',
    remediation: 'Change SSH port: /ip service set ssh port=2222',
  },
  ...judgedByDefaults('/ip service', (node, cmds) => {
    const ssh = serviceCommands(cmds, 'ssh');
    if (is(lastSet(ssh, 'disabled'), 'yes')) {
      return result('MIK-SEC-002', node, true, 'SSH service is disabled.', 'info');
    }
    const port = lastSet(ssh, 'port');
    if (port === undefined || port === '22') {
      return result(
        'MIK-SEC-002',
        node,
        false,
        'SSH is using default port 22. Consider using a non-standard port.',
        'info'
      );
    }
    return result('MIK-SEC-002', node, true, `SSH uses port ${port}.`, 'info');
  }),
};

/**
 * MIK-SEC-003: Winbox should be restricted to management addresses
 * Winbox is enabled for any address by default. RouterOS 7.24 renamed the
 * service property `address` to `available-from` (the old name still works),
 * so both names restrict the service.
 */
export const MikrotikWinboxRestricted: IRule = {
  id: 'MIK-SEC-003',
  vendor: 'mikrotik-routeros',
  category: 'Session-Management',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'The Winbox service should accept connections only from management networks.',
    remediation: 'Restrict Winbox to specific addresses: /ip service set winbox available-from=192.168.1.0/24 (RouterOS before 7.24: address=192.168.1.0/24)',
    security: {
      cwe: ['CWE-284'],
    },
    tags: [
      { type: 'general', label: 'access-control' },
      { type: 'general', label: 'management' },
    ],
  },
  ...judgedByDefaults('/ip service', (node, cmds) => {
    const winbox = serviceCommands(cmds, 'winbox');
    if (is(lastSet(winbox, 'disabled'), 'yes')) {
      return result('MIK-SEC-003', node, true, 'Winbox service is disabled.', 'info');
    }
    const addresses = listOf(lastSetOf(winbox, ['available-from', 'address']));
    if (addresses.length === 0 || addresses.includes('0.0.0.0/0') || addresses.includes('::/0')) {
      return result(
        'MIK-SEC-003',
        node,
        false,
        'Winbox is accessible from any address. Restrict to management networks.',
        'warning'
      );
    }
    return result('MIK-SEC-003', node, true, `Winbox is restricted to ${addresses.join(',')}.`, 'info');
  }),
};

/**
 * MIK-SEC-004: The default admin user should be renamed or other users created
 */
export const MikrotikAdminUser: IRule = {
  id: 'MIK-SEC-004',
  scope: 'config',
  anchor: (doc) => {
    const index = doc.memo(pathsFact);
    return index.owners.get('/user') ?? index.first;
  },
  vendor: 'mikrotik-routeros',
  category: 'Authentication',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Logins should not rely on the well-known default "admin" account alone.',
    remediation: 'Review the account list on the router with /user print. Verify a named account has the necessary privileges and can sign in before disabling or renaming admin.',
    security: {
      cwe: ['CWE-1392'],
    },
    tags: [
      { type: 'general', label: 'authentication' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const index = indexOf(context);
    const owner = index?.owners.get('/user') ?? index?.first;
    if (index && owner !== node) return [];
    const cmds = index ? index.commands.get('/user') ?? [] : ownCommands(node, '/user');
    if (!cmds) return [];
    if (cmds.length === 0) {
      return result(
        'MIK-SEC-004', node, false,
        'User account configuration is unavailable. RouterOS can omit user accounts from its export. Review the account list on the router with /user print.',
        'info'
      );
    }

    const accounts = new Map<string, boolean>();
    for (const cmd of cmds) {
      const target = isSet(cmd) ? namedSetTarget(cmd) : undefined;
      if (isSet(cmd) && (!target || (!is(target, 'admin') && !accounts.has(target)))) continue;
      const name = prop(cmd, 'name') ?? target;
      if (!name) continue;
      const disabled = prop(cmd, 'disabled');
      const enabled = disabled === undefined ? (target ? accounts.get(target) ?? true : true) :
        normalizeRosBoolean(disabled) !== 'yes';
      if (target && target !== name) accounts.delete(target);
      accounts.set(name, enabled);
    }
    if (![...accounts].some(([name, enabled]) => enabled && !is(name, 'admin'))) {
      return result(
        'MIK-SEC-004', node, false,
        'No enabled account addition or rename away from admin is visible. Review the account list on the router with /user print.',
        'warning'
      );
    }
    return result(
      'MIK-SEC-004', node, true,
      'The user commands show an enabled account addition or rename away from admin. Verify account access on the router.',
      'info'
    );
  },
};

/**
 * MIK-SEC-005: SSH should use strong cryptography
 * strong-crypto defaults to no.
 */
export const MikrotikSshStrongCrypto: IRule = {
  id: 'MIK-SEC-005',
  vendor: 'mikrotik-routeros',
  category: 'Protocol-Security',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'SSH should disable weak ciphers, MACs and key exchange (strong-crypto).',
    remediation: 'Enable strong crypto: /ip ssh set strong-crypto=yes host-key-type=ed25519',
    security: {
      cwe: ['CWE-327'],
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
    },
    tags: [
      { type: 'general', label: 'cryptography' },
      { type: 'general', label: 'ssh' },
    ],
  },
  ...judgedByDefaults('/ip ssh', (node, cmds) => {
    if (is(lastSet(cmds, 'strong-crypto'), 'yes')) {
      return result('MIK-SEC-005', node, true, 'SSH strong-crypto is enabled.', 'info');
    }
    return result(
      'MIK-SEC-005',
      node,
      false,
      'SSH strong-crypto is not enabled. Enable with: /ip ssh set strong-crypto=yes',
      'warning'
    );
  }),
};

interface SnmpCommunity {
  cmd: RosCommand;
  name: string | undefined;
  security: string | undefined;
  readAccess: string | undefined;
  writeAccess: string | undefined;
  disabled: string | undefined;
}

/**
 * MIK-SEC-006: SNMP communities should use SNMPv3 with encryption
 * Only judged when SNMP is enabled (it is disabled by default). The factory
 * community "public" counts until a command disables or changes it.
 */
export const MikrotikSnmpV3Required: IRule = {
  id: 'MIK-SEC-006',
  vendor: 'mikrotik-routeros',
  category: 'Protocol-Security',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'SNMP communities should require SNMPv3 authentication and encryption and avoid default names.',
    remediation: 'Disable unused communities and remove default names. For communities with read or write access, require SNMPv3 authentication and privacy with security=private.',
    security: {
      cwe: ['CWE-319'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: [
      { type: 'general', label: 'snmp' },
      { type: 'general', label: 'authentication' },
    ],
  },
  ...judgedByDefaults('/snmp community', (node, cmds, context) => {
    // Without the full configuration, assume SNMP may be enabled.
    const snmpEnabled = !indexOf(context) || normalizeRosBoolean(lastSet(commandsAt(context, '/snmp'), 'enabled')) === 'yes';
    if (!snmpEnabled) {
      return result('MIK-SEC-006', node, true, 'SNMP is disabled (RouterOS default).', 'info');
    }

    const communities = new Map<string | RosCommand, SnmpCommunity>();
    let factoryName = 'public';
    let factoryTouched = false;
    for (const cmd of cmds) {
      const target = isSet(cmd) ? (targetsDefault(cmd) ? factoryName : namedSetTarget(cmd)) : undefined;
      const previous = target ? communities.get(target) : undefined;
      const name = prop(cmd, 'name') ?? target;
      if (target && target !== name) communities.delete(target);
      if (target === factoryName || name === factoryName) factoryTouched = true;
      if (target === factoryName && name) factoryName = name;
      communities.set(name ?? cmd, {
        cmd,
        name,
        security: prop(cmd, 'security') ?? previous?.security,
        readAccess: prop(cmd, 'read-access') ?? previous?.readAccess,
        writeAccess: prop(cmd, 'write-access') ?? previous?.writeAccess,
        disabled: prop(cmd, 'disabled') ?? previous?.disabled,
      });
    }

    const findings: RuleResult[] = [];
    const weakCommunities = ['public', 'private'];
    for (const { cmd, name, security, readAccess, writeAccess, disabled } of communities.values()) {
      if (normalizeRosBoolean(disabled) === 'yes') continue;
      const label = name ?? 'unnamed';
      // read-access defaults to yes and write-access to no; a compact export omits defaults.
      const accessOff = normalizeRosBoolean(readAccess) === 'no' && normalizeRosBoolean(writeAccess ?? 'no') === 'no';
      const issues: string[] = [];
      let level: Level = 'warning';

      if (name && weakCommunities.includes(name.toLowerCase())) {
        issues.push(`SNMP community "${name}" uses default community string.`);
      }
      if (!accessOff && (security === undefined || is(security, 'none'))) {
        issues.push(`SNMP community "${label}" uses insecure SNMPv1/v2c.`);
        level = 'error';
      } else if (!accessOff && is(security, 'authorized')) {
        issues.push(`SNMP community "${label}" uses SNMPv3 without encryption (security=authorized).`);
        level = 'error';
      }
      if (issues.length > 0) {
        if (accessOff) issues.push('Read and write access are both disabled.');
        findings.push(failAt('MIK-SEC-006', cmd, issues.join(' '), level));
      }
    }
    // The factory community "public" (v1/v2c, any address) is not exported
    // until it is changed: it is active unless a command sets or names it.
    if (!factoryTouched && indexOf(context)) {
      findings.push(
        result(
          'MIK-SEC-006',
          node,
          false,
          'SNMP community "public" uses default community string. SNMP community "public" uses insecure SNMPv1/v2c (RouterOS default community; disable it with set [ find default=yes ] disabled=yes).',
          'error'
        )
      );
    }

    if (findings.length > 0) return findings;
    return result('MIK-SEC-006', node, true, 'The checked SNMP communities meet the naming and read/write security checks.', 'info');
  }),
};

/**
 * MIK-SEC-007: MAC-Winbox should be disabled or restricted
 * allowed-interface-list defaults to all.
 */
export const MikrotikMacWinboxDisabled: IRule = {
  id: 'MIK-SEC-007',
  vendor: 'mikrotik-routeros',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'MAC-Winbox (layer-2 Winbox access) should be disabled or limited to an interface list.',
    remediation: 'Disable MAC-Winbox: /tool mac-server mac-winbox set allowed-interface-list=none (or a management interface list)',
    security: {
      cwe: ['CWE-284'],
      cvssScore: 6.5,
      cvssVector: 'CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: [
      { type: 'general', label: 'access-control' },
      { type: 'general', label: 'management' },
    ],
  },
  ...judgedByDefaults('/tool mac-server mac-winbox', (node, cmds) => {
    const allowed = lastSet(cmds, 'allowed-interface-list');
    if (allowed === undefined || allowed === '' || is(allowed, 'all')) {
      return result(
        'MIK-SEC-007',
        node,
        false,
        'MAC-WinBox is enabled on all interfaces. Disable with: /tool mac-server mac-winbox set allowed-interface-list=none',
        'warning'
      );
    }
    if (is(allowed, 'none')) {
      return result('MIK-SEC-007', node, true, 'MAC-WinBox is disabled.', 'info');
    }
    return result('MIK-SEC-007', node, true, `MAC-WinBox is restricted to interface list "${allowed}".`, 'info');
  }),
};

/**
 * MIK-SEC-008: MAC-Ping should be disabled
 * MAC-Ping is enabled by default.
 */
export const MikrotikMacPingDisabled: IRule = {
  id: 'MIK-SEC-008',
  vendor: 'mikrotik-routeros',
  category: 'Service-Hardening',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    description: 'MAC-Ping lets layer-2 neighbours discover the router; disable it when not needed.',
    remediation: 'Disable MAC-Ping: /tool mac-server ping set enabled=no',
    security: {
      cwe: ['CWE-200'],
    },
  },
  ...judgedByDefaults('/tool mac-server ping', (node, cmds) => {
    if (is(lastSet(cmds, 'enabled'), 'no')) {
      return result('MIK-SEC-008', node, true, 'MAC-Ping is disabled.', 'info');
    }
    return result(
      'MIK-SEC-008',
      node,
      false,
      'MAC-Ping should be disabled for security. Disable with: /tool mac-server ping set enabled=no',
      'info'
    );
  }),
};

/** Interface lists that cover every configured interface. */
const UNRESTRICTED_DISCOVERY_LISTS: ReadonlySet<string> = new Set(['static', '!dynamic', 'all']);

/** Whether a `discover-interface-list` value names the `WAN` list (the Internet-facing list of the default configuration). */
const namesWanList = (list: string): boolean =>
  list.split(',').some((part) => part.trim().toLowerCase() === 'wan');

/**
 * MIK-SEC-009: Neighbor discovery should be restricted
 * discover-interface-list defaults to `static` (every configured interface);
 * `static`, `!dynamic` and `all` are no restriction, and a list named `WAN`
 * (the Internet-facing list of the default configuration) exposes discovery
 * to the Internet side. `none` or a list such as `LAN` restricts it.
 */
export const MikrotikNeighborDiscoveryRestricted: IRule = {
  id: 'MIK-SEC-009',
  vendor: 'mikrotik-routeros',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Neighbor discovery (MNDP/CDP/LLDP) should not run on every interface or on the WAN list.',
    remediation: 'Restrict neighbor discovery to a trusted interface list, or turn it off: /ip neighbor discovery-settings set discover-interface-list=LAN (or none)',
    security: {
      cwe: ['CWE-200'],
      cvssScore: 4.3,
      cvssVector: 'CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
    },
    tags: [
      { type: 'general', label: 'information-disclosure' },
    ],
  },
  ...judgedByDefaults('/ip neighbor discovery-settings', (node, cmds) => {
    const list = lastSet(cmds, 'discover-interface-list');
    if (list !== undefined && list !== '' && namesWanList(list)) {
      return result(
        'MIK-SEC-009',
        node,
        false,
        `Neighbor discovery runs on the "${list}" interface list (discover-interface-list=${list}), which names the Internet-facing WAN list. Restrict it to a trusted list or set none.`,
        'warning'
      );
    }
    if (list !== undefined && list !== '' && !UNRESTRICTED_DISCOVERY_LISTS.has(list.toLowerCase())) {
      return result(
        'MIK-SEC-009',
        node,
        true,
        is(list, 'none') ? 'Neighbor discovery is turned off (discover-interface-list=none).' : `Neighbor discovery is restricted to the ${list} interface list.`,
        'info'
      );
    }
    return result(
      'MIK-SEC-009',
      node,
      false,
      `Neighbor discovery runs on every configured interface (discover-interface-list=${list || 'static'}${list ? '' : ', the RouterOS default'}). Restrict it to a trusted interface list or set none.`,
      'warning'
    );
  }),
};

/** A singleton service that is disabled by default; flag it when enabled. */
const enabledServiceRule = (
  id: string,
  path: string,
  flag: string,
  enabledMessage: string,
  disabledMessage: string,
  level: Level
) => (node: ConfigNode, context: Context): RuleResult => {
  const cmds = scopedCommands(node, context, path);
  if (!cmds) return notApplicable(id, node);
  if (is(lastSet(cmds, flag), 'yes')) return result(id, node, false, enabledMessage, level);
  return result(id, node, true, disabledMessage, 'info');
};

/**
 * MIK-SEC-010: IP Cloud DDNS should be disabled
 *
 * `ddns-enabled=yes` publishes the address. `auto` (the default from RouterOS
 * 7.17; earlier releases defaulted to `no`) enables DDNS only while Back To
 * Home is enabled, which `back-to-home-vpn=enabled` in `/ip cloud` does.
 * Sources: help.mikrotik.com Cloud page ("Before 7.17, the default value for
 * ddns-enabled was no"; "If set to auto, ddns will only be enabled if Back To
 * Home is enabled") and Back To Home page (help.mikrotik.com/docs/spaces/ROS/pages/197984280:
 * `/ip/cloud/set back-to-home-vpn=enabled`, values `enabled | revoked-and-disabled`,
 * default `revoked-and-disabled`, "ddns-enabled has to be set to yes, for BTH to function").
 */
export const MikrotikCloudDdnsDisabled: IRule = {
  id: 'MIK-SEC-010',
  selector: '/ip cloud',
  vendor: 'mikrotik-routeros',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'IP Cloud DDNS publishes the router address under a MikroTik hostname; disable it unless needed.',
    remediation: 'Disable IP Cloud DDNS: /ip cloud set ddns-enabled=no update-time=no (RouterOS 7.17+: disable Back To Home and set ddns-enabled=auto, the default).',
    security: {
      cwe: ['CWE-200'],
    },
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const cmds = scopedCommands(node, context, '/ip cloud');
    if (!cmds) return notApplicable('MIK-SEC-010', node);
    const ddns = lastSet(cmds, 'ddns-enabled');
    const backToHome = is(lastSet(cmds, 'back-to-home-vpn'), 'enabled');
    if (is(ddns, 'yes')) {
      return result('MIK-SEC-010', node, false, 'IP Cloud DDNS is enabled. This exposes router information externally.', 'warning');
    }
    if (is(ddns, 'auto')) {
      if (backToHome) {
        return result(
          'MIK-SEC-010',
          node,
          false,
          'IP Cloud DDNS is enabled: ddns-enabled=auto enables DDNS while Back To Home is enabled (back-to-home-vpn=enabled). This exposes router information externally.',
          'warning'
        );
      }
      return result(
        'MIK-SEC-010',
        node,
        true,
        'ddns-enabled=auto enables IP Cloud DDNS only while Back To Home is enabled, and back-to-home-vpn=enabled is not set in /ip cloud.',
        'info'
      );
    }
    if (ddns === undefined && backToHome) {
      // A compact /export leaves out defaults, and from RouterOS 7.17 the default is auto. Before 7.17 Back To Home
      // needs ddns-enabled=yes, which an export prints, so this shape is a 7.17+ export with DDNS on.
      return result(
        'MIK-SEC-010',
        node,
        false,
        'IP Cloud DDNS is enabled: ddns-enabled is not set, and RouterOS 7.17 and later default it to auto, which enables DDNS while Back To Home is enabled (back-to-home-vpn=enabled). Earlier releases need ddns-enabled=yes for Back To Home, and an export prints it. This exposes router information externally.',
        'warning'
      );
    }
    return result('MIK-SEC-010', node, true, 'IP Cloud DDNS is disabled.', 'info');
  },
};

/**
 * MIK-SEC-011: IP Proxy should be disabled
 */
export const MikrotikProxyDisabled: IRule = {
  id: 'MIK-SEC-011',
  selector: '/ip proxy',
  vendor: 'mikrotik-routeros',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'The web proxy should be disabled unless it is required and access-controlled.',
    remediation: 'Disable proxy: /ip proxy set enabled=no',
    security: {
      cwe: ['CWE-441'],
    },
  },
  check: enabledServiceRule(
    'MIK-SEC-011',
    '/ip proxy',
    'enabled',
    'IP Proxy is enabled. Disable unless explicitly required.',
    'IP Proxy is disabled.',
    'warning'
  ),
};

/**
 * MIK-SEC-012: IP SOCKS should be disabled
 */
export const MikrotikSocksDisabled: IRule = {
  id: 'MIK-SEC-012',
  selector: '/ip socks',
  vendor: 'mikrotik-routeros',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'The SOCKS proxy should be disabled unless it is required and access-controlled.',
    remediation: 'Disable SOCKS: /ip socks set enabled=no',
    security: {
      cwe: ['CWE-441'],
    },
  },
  check: enabledServiceRule(
    'MIK-SEC-012',
    '/ip socks',
    'enabled',
    'IP SOCKS is enabled. Disable unless explicitly required.',
    'IP SOCKS is disabled.',
    'warning'
  ),
};

/**
 * MIK-SEC-013: UPnP should be disabled
 */
export const MikrotikUpnpDisabled: IRule = {
  id: 'MIK-SEC-013',
  selector: '/ip upnp',
  vendor: 'mikrotik-routeros',
  category: 'Service-Hardening',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'UPnP lets internal hosts open inbound port forwards without review.',
    remediation: 'Disable UPnP: /ip upnp set enabled=no',
    security: {
      cwe: ['CWE-284'],
      cvssScore: 8.8,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
    },
    tags: [
      { type: 'general', label: 'access-control' },
      { type: 'general', label: 'upnp' },
    ],
  },
  check: enabledServiceRule(
    'MIK-SEC-013',
    '/ip upnp',
    'enabled',
    'UPnP is enabled. This is a significant security risk. Disable immediately.',
    'UPnP is disabled.',
    'error'
  ),
};

/**
 * MIK-SEC-014: DNS should not answer remote requests unless the input chain drops them
 * allow-remote-requests=yes is normal on a LAN resolver when the input chain
 * ends in a default drop (as in the RouterOS default configuration).
 */
export const MikrotikDnsRemoteRequests: IRule = {
  id: 'MIK-SEC-014',
  selector: '/ip dns',
  vendor: 'mikrotik-routeros',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'A resolver that accepts remote requests without an input-chain default drop can be used for DNS amplification.',
    remediation: 'Disable remote DNS requests (/ip dns set allow-remote-requests=no) or drop input from untrusted interfaces: /ip firewall filter add chain=input action=drop in-interface-list=!LAN',
    security: {
      cwe: ['CWE-406'],
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L',
    },
    tags: [
      { type: 'general', label: 'dns' },
      { type: 'general', label: 'amplification' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const cmds = scopedCommands(node, context, '/ip dns');
    if (!cmds) return notApplicable('MIK-SEC-014', node);

    if (!is(lastSet(cmds, 'allow-remote-requests'), 'yes')) {
      return result('MIK-SEC-014', node, true, 'DNS does not allow remote requests.', 'info');
    }
    if (activeRules(commandsAt(context, RULE_PATH.filter)).some(isInputDefaultDrop)) {
      return result(
        'MIK-SEC-014',
        node,
        true,
        'DNS allows remote requests; the input chain has a default drop rule.',
        'info'
      );
    }
    return result(
      'MIK-SEC-014',
      node,
      false,
      'DNS allows remote requests and the input chain has no default drop rule. This can be used for DNS amplification attacks.',
      'warning'
    );
  },
};

/**
 * MIK-SEC-015: A login banner should be configured
 * show-at-login defaults to yes.
 */
export const MikrotikLoginBanner: IRule = {
  id: 'MIK-SEC-015',
  vendor: 'mikrotik-routeros',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    description: 'A login banner should warn against unauthorized use without revealing the platform or version.',
    remediation: 'Configure login banner: /system note set show-at-login=yes note="AUTHORIZED ACCESS ONLY..."',
  },
  ...judgedByDefaults('/system note', (node, cmds) => {
    const note = lastSet(cmds, 'note');
    const shown = !is(lastSet(cmds, 'show-at-login'), 'no');
    if (note === undefined || note.trim() === '' || !shown) {
      return result(
        'MIK-SEC-015',
        node,
        false,
        'No login banner configured. Configure a security warning banner.',
        'info'
      );
    }

    const lower = note.toLowerCase();
    if (lower.includes('routeros') || lower.includes('mikrotik') || lower.includes('version')) {
      return result(
        'MIK-SEC-015',
        node,
        false,
        'Login banner reveals system information (RouterOS/MikroTik/version). Use a generic security warning.',
        'info'
      );
    }
    return result('MIK-SEC-015', node, true, 'Login banner is configured.', 'info');
  }),
};

// ============================================================================
// Firewall Rules (MIK-FW-*)
// ============================================================================

/**
 * MIK-FW-001: Input chain should have drop rule
 * Presence check. An export with no filter rules at all stays a warning;
 * a configured filter without an input drop stays an error.
 */
export const MikrotikInputChainDrop: IRule = {
  id: 'MIK-FW-001',
  vendor: 'mikrotik-routeros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    remediation: 'Add drop rule for input chain: add chain=input action=drop',
  },
  ...judgedByDefaults(RULE_PATH.filter, (node, cmds) => {
    if (cmds.length === 0) {
      return result(
        'MIK-FW-001',
        node,
        false,
        'No firewall filter rules are configured, so the input chain accepts all traffic. Add a default drop if this device is reachable from untrusted networks.',
        'warning'
      );
    }

    const inputDrops = enabledFilterAdds(cmds).filter(
      (c) => is(prop(c, 'chain'), 'input') && is(prop(c, 'action'), 'drop')
    );

    if (inputDrops.length === 0) {
      return result('MIK-FW-001', node, false, 'The IPv4 input chain has no enabled drop entry.', 'error');
    }

    return result('MIK-FW-001', node, true, dropPresenceMessage('input', inputDrops), 'info');
  }),
};

/**
 * MIK-FW-002: Forward chain should be configured
 */
export const MikrotikForwardChain: IRule = {
  id: 'MIK-FW-002',
  vendor: 'mikrotik-routeros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'A router with a firewall should also filter forwarded traffic.',
    remediation: 'Configure forward chain rules: add chain=forward action=accept connection-state=established,related',
  },
  ...judgedByDefaults(RULE_PATH.filter, (node, cmds) => {
    if (activeRules(cmds).some((c) => is(prop(c, 'chain'), 'forward'))) {
      return result('MIK-FW-002', node, true, 'Forward chain rules are configured.', 'info');
    }
    return result(
      'MIK-FW-002',
      node,
      false,
      'No forward chain rules configured. Traffic forwarding may be uncontrolled.',
      'warning'
    );
  }),
};

/**
 * MIK-FW-003: Firewall rules should have explicit actions
 * A rule without action= accepts (the default action).
 */
export const MikrotikFirewallRuleActions: IRule = {
  id: 'MIK-FW-003',
  selector: '/ip firewall filter',
  vendor: 'mikrotik-routeros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Every filter rule should state its action; a rule without one silently accepts.',
    remediation: 'Ensure all firewall rules have explicit actions: action=accept, action=drop, or action=reject',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const cmds = ownCommands(node, RULE_PATH.filter);
    if (!cmds) return notApplicable('MIK-FW-003', node);

    const findings: RuleResult[] = [];
    cmds.filter(isAdd).forEach((cmd, i) => {
      if (prop(cmd, 'action') === undefined) {
        const chain = prop(cmd, 'chain') ?? 'unknown';
        findings.push(failAt('MIK-FW-003', cmd, `Firewall rule ${i + 1} (chain=${chain}) has no explicit action (defaults to accept).`, 'error'));
      }
    });

    if (findings.length > 0) return findings;
    return result('MIK-FW-003', node, true, 'All firewall rules have explicit actions.', 'info');
  },
};

const normalizeRosBoolean = (value = ''): string => {
  const lower = value.toLowerCase();
  if (lower === 'true') return 'yes';
  if (lower === 'false') return 'no';
  return lower;
};

const enabledFilterAdds = (cmds: RosCommand[]): RosCommand[] =>
  cmds.filter((c) => isAdd(c) && normalizeRosBoolean(prop(c, 'disabled')) !== 'yes');

const TRACKED_STATES = ['established', 'related'] as const;
const NON_MATCHING_ACCEPT_PROPERTIES = new Set(['action', 'chain', 'comment', 'connection-state', 'disabled', 'log', 'log-prefix']);

/** States explicitly accepted without another packet matcher. */
const unrestrictedAcceptedStates = (cmd: RosCommand): string[] => {
  if (!is(prop(cmd, 'action') ?? 'accept', 'accept')) return [];
  const properties = maskQuotedValues(cmd.text).matchAll(/(?:^|\s)([a-z][a-z0-9-]*)=/gi);
  for (const [, key] of properties) {
    if (!key || !NON_MATCHING_ACCEPT_PROPERTIES.has(key.toLowerCase())) return [];
  }
  const states = connectionStates(cmd);
  return states.some((state) => state.startsWith('!')) ? [] : states;
};

/**
 * MIK-FW-004: Look for unrestricted established and related accepts before
 * the first default-deny drop in each checked chain. Targeted drops may come first.
 */
export const MikrotikStatefulFirst: IRule = {
  id: 'MIK-FW-004',
  selector: '/ip firewall filter',
  vendor: 'mikrotik-routeros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Each filtering chain should accept established and related connections before its default drop rule.',
    remediation: 'In each affected chain, place an unrestricted accept for connection-state=established,related before the default drop. In forward, keep the accept even when using FastTrack.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const cmds = scopedCommands(node, context, RULE_PATH.filter);
    if (!cmds) return notApplicable('MIK-FW-004', node);

    const rules = enabledFilterAdds(cmds);
    const findings: RuleResult[] = [];
    let checkedDrop = false;
    for (const chain of ['input', 'forward']) {
      const inChain = rules.filter((c) => is(prop(c, 'chain'), chain));
      const firstDrop = inChain.findIndex(isDefaultDrop);
      const drop = inChain[firstDrop];
      if (!drop) continue;
      checkedDrop = true;
      const accepted = new Set(inChain.slice(0, firstDrop).flatMap(unrestrictedAcceptedStates));
      const missing = TRACKED_STATES.filter((state) => !accepted.has(state));
      if (missing.length > 0) {
        findings.push(failAt('MIK-FW-004', drop, `The ${chain} chain has no unrestricted accept for ${missing.join(' and ')} connections before its default drop.`, 'warning'));
      }
    }

    if (findings.length > 0) return findings;
    return result(
      'MIK-FW-004',
      node,
      true,
      checkedDrop
        ? 'Unrestricted accepts for established and related connections appear before the checked default drop rules.'
        : 'No qualifying default drop in the input or forward chain.',
      'info'
    );
  },
};

/**
 * MIK-FW-005: Invalid connection state should be dropped
 */
export const MikrotikDropInvalidState: IRule = {
  id: 'MIK-FW-005',
  vendor: 'mikrotik-routeros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Packets in the invalid connection state should be dropped.',
    remediation: 'Add rule to drop invalid connections: add chain=input action=drop connection-state=invalid',
    security: {
      cwe: ['CWE-754'],
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L',
    },
    tags: [
      { type: 'general', label: 'firewall' },
      { type: 'general', label: 'state-tracking' },
    ],
  },
  ...judgedByDefaults(RULE_PATH.filter, (node, cmds) => {
    if (activeRules(cmds).some((c) => isDropAction(c) && connectionStates(c).includes('invalid'))) {
      return result('MIK-FW-005', node, true, 'Invalid connection states are dropped.', 'info');
    }
    return result(
      'MIK-FW-005',
      node,
      false,
      'No rule to drop invalid connection states. Add: add chain=input action=drop connection-state=invalid',
      'warning'
    );
  }),
};

/**
 * MIK-FW-006: RAW firewall should drop spoofed (bogon) sources
 * Any prerouting drop on a source address or address list counts; list names
 * vary (MikroTik's own examples use bad_ipv4 / not_global_ipv4).
 */
export const MikrotikRawBogonFiltering: IRule = {
  id: 'MIK-FW-006',
  selector: '/ip firewall raw',
  vendor: 'mikrotik-routeros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'A RAW table in use should drop bogon or spoofed source addresses in prerouting, before connection tracking.',
    remediation: 'Add RAW firewall rules to drop bogon source addresses before connection tracking: add chain=prerouting action=drop src-address-list=bogons',
    security: {
      cwe: ['CWE-20'],
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N',
    },
    tags: [
      { type: 'general', label: 'firewall' },
      { type: 'general', label: 'anti-spoofing' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const cmds = scopedCommands(node, context, RULE_PATH.raw);
    if (!cmds) return notApplicable('MIK-FW-006', node);

    const filtersSources = activeRules(cmds).some(
      (c) =>
        is(prop(c, 'chain'), 'prerouting') &&
        is(prop(c, 'action'), 'drop') &&
        (prop(c, 'src-address-list') !== undefined || prop(c, 'src-address') !== undefined)
    );
    if (filtersSources) {
      return result('MIK-FW-006', node, true, 'RAW firewall drops listed source addresses in prerouting.', 'info');
    }
    return result(
      'MIK-FW-006',
      node,
      false,
      'RAW firewall does not have bogon filtering. Add rules to drop bogon source addresses in prerouting chain.',
      'warning'
    );
  },
};

/**
 * MIK-FW-007: Forward chain should have a drop rule
 * Only judged when the forward chain is used (MIK-FW-002 reports an unused one).
 */
export const MikrotikForwardChainDrop: IRule = {
  id: 'MIK-FW-007',
  selector: '/ip firewall filter',
  vendor: 'mikrotik-routeros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'A configured IPv4 forward chain should have a blocking entry beyond an invalid-state drop.',
    remediation: 'Add default drop rule for forward chain: add chain=forward action=drop',
  },
  check: (node: ConfigNode, context: Context): RuleResult => {
    const cmds = scopedCommands(node, context, RULE_PATH.filter);
    if (!cmds) return notApplicable('MIK-FW-007', node);

    const forward = enabledFilterAdds(cmds).filter((c) => is(prop(c, 'chain'), 'forward'));
    if (forward.length === 0) {
      return result('MIK-FW-007', node, true, 'No forward chain rules (see MIK-FW-002).', 'info');
    }
    const drops = forward.filter((c) => isDropAction(c) && !isInvalidOnlyDrop(c));
    if (drops.length > 0) {
      return result('MIK-FW-007', node, true, dropPresenceMessage('forward', drops), 'info');
    }
    return result(
      'MIK-FW-007',
      node,
      false,
      'The IPv4 forward chain has no enabled drop, reject or tarpit beyond an invalid-state drop.',
      'error'
    );
  },
};

// ----------------------------------------------------------------------------
// Where firewall log entries go (/system logging), for MIK-FW-008
//
// The RouterOS manual (Log; CLI reference /system/logging and its action):
// four default rules pass `info`, `error` and `warning` to the `memory` action
// and `critical` to `echo`; the default actions are memory, disk, echo and
// remote, and remote has no server (0.0.0.0). A rule matches an entry that has
// every topic it lists and none it lists with `!`; a rule without topics
// matches every entry. Firewall entries carry the `firewall` topic; the manual
// does not say which importance topic they carry, only (Filter page) that with
// the default rules `/log/print` shows them, so it is one the default memory
// rules pass: info, error or warning.
// ----------------------------------------------------------------------------

const LOGGING_PATH = '/system logging';
const LOGGING_ACTION_PATH = '/system logging action';

/** The importance topics a firewall entry may carry (see above). */
const FIREWALL_IMPORTANCE = ['info', 'error', 'warning'] as const;

/** Whether something holds: yes, no, or not known. */
type Tri = 'yes' | 'no' | 'maybe';
const TRI_ORDER: Record<Tri, number> = { no: 0, maybe: 1, yes: 2 };
const triMin = (a: Tri, b: Tri): Tri => (TRI_ORDER[a] <= TRI_ORDER[b] ? a : b);
const triMax = (a: Tri, b: Tri): Tri => (TRI_ORDER[a] >= TRI_ORDER[b] ? a : b);

interface LogRule {
  topics: string[];
  action: string;
  disabled: boolean;
  regex: boolean;
  isDefault: boolean;
}

interface LogAction {
  name: string;
  target: string;
  remote: string;
  isDefault: boolean;
}

interface LoggingCommands {
  /** Every command of `/system logging` and `/system logging action`, by path, in configuration order. */
  commands: Map<string, RosCommand[]>;
  /** The first node of `/system logging`, else of `/system logging action`. */
  owner: ConfigNode | undefined;
}

/** All commands of the two logging paths, whatever their verb (the path index keeps only add and set). */
const loggingCommandsFact = defineFact('mikrotik-routeros/logging-commands', (doc): LoggingCommands => {
  const commands = new Map<string, RosCommand[]>();
  const owners = new Map<string, ConfigNode>();
  const push = (path: string, cmd: RosCommand): void => {
    const list = commands.get(path);
    if (list) list.push(cmd);
    else commands.set(path, [cmd]);
  };
  const visit = (node: ConfigNode): void => {
    const split = splitPath(getCommandText(node));
    if (!split) {
      for (const child of node.children) visit(child);
      return;
    }
    const logging = split.path === LOGGING_PATH || split.path === LOGGING_ACTION_PATH;
    if (logging && !owners.has(split.path)) owners.set(split.path, node);
    if (split.command !== '') {
      if (logging) push(split.path, { node, text: split.command });
      return;
    }
    for (const child of node.children) {
      if (child.id.trim().startsWith('/')) visit(child);
      else if (logging && /^[a-z]/i.test(child.id.trim())) push(split.path, { node: child, text: getCommandText(child) });
    }
  };
  for (const node of doc.roots) visit(node);
  return { commands, owner: owners.get(LOGGING_PATH) ?? owners.get(LOGGING_ACTION_PATH) };
});

/** A `[ find ... ]` selector the rule evaluates: nothing, or `key=value` pairs; undefined for anything else. */
const findFilter = (cmd: RosCommand): Array<[string, string]> | undefined => {
  const inner = FIND_EXPR.exec(cmd.text)?.[1]?.trim().replace(/^where\s+/i, '') ?? '';
  const pairs: Array<[string, string]> = [];
  const pair = /([a-z-]+)=(?:"((?:[^"\\]|\\.)*)"|([^\s"]+))(?:\s+|$)/iy;
  while (pair.lastIndex < inner.length) {
    const match = pair.exec(inner);
    const key = match?.[1]?.toLowerCase();
    const value = match?.[2] ?? match?.[3];
    if (key === undefined || value === undefined) return undefined;
    pairs.push([key, value]);
  }
  return pairs;
};

/**
 * The items a set, remove, enable or disable command names: `[ find ... ]`
 * with keys from `keys` (read by `value`), a list of numbers (the default
 * items, in the order the manual lists them), or a name when `named` reads
 * names. Undefined when the command names its items in another way.
 */
const selectedItems = <T>(
  cmd: RosCommand,
  live: T[],
  defaults: readonly T[],
  keys: ReadonlySet<string>,
  value: (item: T, key: string) => string,
  named?: (item: T, name: string) => boolean
): T[] | undefined => {
  if (FIND_EXPR.test(cmd.text)) {
    const filter = findFilter(cmd);
    if (!filter || filter.some(([key]) => !keys.has(key))) return undefined;
    return live.filter((item) =>
      filter.every(([key, want]) => {
        if (key === 'name' || key === 'action') return value(item, key) === want;
        if (key === 'topics') return value(item, key) === listOf(want).sort().join(',');
        const expected = key === 'disabled' || key === 'default' ? normalizeRosBoolean(want) : want.toLowerCase();
        return value(item, key) === expected;
      })
    );
  }
  const target = /^\S+\s+(?:"((?:[^"\\]|\\.)*)"|([^\s=[]+))(?:\s|$)/.exec(cmd.text);
  const word = target?.[1] ?? target?.[2];
  if (word === undefined) return undefined;
  if (/^\d+(?:,\d+)*$/.test(word)) {
    const picked = word.split(',').map((n) => defaults[Number(n)]);
    return picked.every((item): item is T => item !== undefined && live.includes(item)) ? picked : undefined;
  }
  if (!named) return undefined;
  const byName = live.filter((item) => named(item, word));
  return byName.length > 0 ? byName : undefined;
};

const hasRemoteDestination = (action: LogAction): boolean =>
  action.target === 'remote' && action.remote !== '' && action.remote !== '0.0.0.0' && action.remote !== '::';

/** Whether entries an action receives are kept: memory and disk keep them, echo shows them, remote needs a server. */
const keepsEntries = (action: LogAction | undefined): Tri => {
  if (!action) return 'maybe';
  if (action.target === 'memory' || action.target === 'disk') return 'yes';
  if (action.target === 'echo') return 'no';
  if (action.target === 'remote') return hasRemoteDestination(action) ? 'yes' : 'no';
  return 'maybe';
};

/** Whether a rule passes a firewall entry that has the importance topic `importance`. */
const passesFirewallEntry = (rule: LogRule, importance: string): Tri => {
  const topics = new Set(['firewall', importance]);
  for (const topic of rule.topics) {
    if (topic.startsWith('!') ? topics.has(topic.slice(1)) : !topics.has(topic)) return 'no';
  }
  return rule.regex ? 'maybe' : 'yes';
};

type LoggingVerdict =
  | { kind: 'kept' }
  | { kind: 'lost'; at: ConfigNode }
  | { kind: 'unknown'; at: ConfigNode; why: string };

/** Evaluate the logging export against the factory action and topic defaults. */
const loggingConfigurationFact = defineFact('mikrotik-routeros/logging-configuration', (doc) => {
  const { commands, owner } = doc.memo(loggingCommandsFact);

  const defaultActions: LogAction[] = ['memory', 'disk', 'echo', 'remote'].map((name) => ({ name, target: name, remote: '0.0.0.0', isDefault: true }));
  const actions = [...defaultActions];
  const actionKeys = new Set(['name', 'target', 'default']);
  const actionValue = (a: LogAction, key: string): string => (key === 'name' ? a.name : key === 'target' ? a.target : a.isDefault ? 'yes' : 'no');
  const update = (a: LogAction, cmd: RosCommand): void => {
    a.name = prop(cmd, 'name') ?? a.name;
    a.target = prop(cmd, 'target')?.toLowerCase() ?? a.target;
    a.remote = prop(cmd, 'remote') ?? a.remote;
  };
  let unresolved: RosCommand | undefined;
  for (const cmd of commands.get(LOGGING_ACTION_PATH) ?? []) {
    const verb = /^\S+/.exec(cmd.text)?.[0]?.toLowerCase();
    if (verb === 'add') {
      actions.push({ name: prop(cmd, 'name') ?? '', target: prop(cmd, 'target')?.toLowerCase() ?? '', remote: prop(cmd, 'remote') ?? '0.0.0.0', isDefault: false });
      continue;
    }
    const picked = verb === 'set' || verb === 'remove' ? selectedItems(cmd, actions, defaultActions, actionKeys, actionValue, (a, name) => a.name === name) : undefined;
    if (!picked) {
      unresolved ??= cmd;
      continue;
    }
    for (const a of picked) {
      if (verb === 'remove') actions.splice(actions.indexOf(a), 1);
      else update(a, cmd);
    }
  }

  const defaultRules: LogRule[] = [['info', 'memory'], ['error', 'memory'], ['warning', 'memory'], ['critical', 'echo']].map(
    ([topic, action]) => ({ topics: [topic ?? ''], action: action ?? '', disabled: false, regex: false, isDefault: true })
  );
  const rules = [...defaultRules];
  const ruleKeys = new Set(['topics', 'action', 'disabled', 'default']);
  const ruleValue = (r: LogRule, key: string): string =>
    key === 'topics' ? [...r.topics].sort().join(',') : key === 'action' ? r.action : key === 'disabled' ? (r.disabled ? 'yes' : 'no') : r.isDefault ? 'yes' : 'no';
  const set = (r: LogRule, cmd: RosCommand): void => {
    const topics = prop(cmd, 'topics');
    if (topics !== undefined) r.topics = listOf(topics);
    r.action = prop(cmd, 'action') ?? r.action;
    const disabled = prop(cmd, 'disabled');
    if (disabled !== undefined) r.disabled = normalizeRosBoolean(disabled) === 'yes';
    const regex = prop(cmd, 'regex');
    if (regex !== undefined) r.regex = regex !== '';
  };
  for (const cmd of commands.get(LOGGING_PATH) ?? []) {
    const verb = /^\S+/.exec(cmd.text)?.[0]?.toLowerCase();
    if (verb === 'add') {
      const rule: LogRule = { topics: [], action: 'memory', disabled: false, regex: false, isDefault: false };
      set(rule, cmd);
      rules.push(rule);
      continue;
    }
    const picked = verb === 'set' || verb === 'remove' || verb === 'enable' || verb === 'disable' ? selectedItems(cmd, rules, defaultRules, ruleKeys, ruleValue) : undefined;
    if (!picked) {
      unresolved ??= cmd;
      continue;
    }
    for (const r of picked) {
      if (verb === 'remove') rules.splice(rules.indexOf(r), 1);
      else if (verb === 'set') set(r, cmd);
      else r.disabled = verb === 'disable';
    }
  }

  return { actions, rules, owner, unresolved };
});

/**
 * Whether `/system logging` passes firewall entries to an action that keeps
 * them, after every logging command of the export. Undefined when the export
 * changes no logging (the defaults keep them).
 */
const firewallLogVerdict = (context: Context): LoggingVerdict | undefined => {
  const config = documentOf(context)?.memo(loggingConfigurationFact);
  if (!config?.owner) return undefined;
  const { actions, rules, owner, unresolved } = config;
  if (unresolved) {
    return { kind: 'unknown', at: unresolved.node, why: 'the rule does not evaluate this logging command (only add, set, remove, enable and disable naming numbered default items, an action name, or a [ find ] selector of key=value pairs)' };
  }
  const reach = FIREWALL_IMPORTANCE.map((importance) =>
    rules
      .filter((r) => !r.disabled)
      .map((r) => triMin(passesFirewallEntry(r, importance), keepsEntries(actions.find((a) => a.name === r.action))))
      .reduce<Tri>(triMax, 'no')
  );
  if (reach.every((r) => r === 'yes')) return { kind: 'kept' };
  if (reach.every((r) => r === 'no')) return { kind: 'lost', at: owner };
  if (reach.includes('maybe')) {
    return {
      kind: 'unknown',
      at: owner,
      why: 'the rules that could pass firewall entries use a regex, or an action whose target the rule does not judge (email, script, or one the export does not define)',
    };
  }
  const sure = FIREWALL_IMPORTANCE.filter((_, i) => reach[i] === 'yes');
  return {
    kind: 'unknown',
    at: owner,
    why: `only firewall entries with the ${sure.join(' or ')} topic reach an action that keeps them, and the RouterOS manual does not say which of info, error and warning firewall entries carry`,
  };
};

/**
 * MIK-FW-008: Firewall drop rules should log
 * Drops of invalid connections are not counted; logging them is mostly noise.
 * When the export changes `/system logging` so that firewall entries reach no
 * action that keeps them, that is reported too, once, for the whole filter table.
 */
export const MikrotikFirewallLogging: IRule = {
  id: 'MIK-FW-008',
  selector: '/ip firewall filter',
  vendor: 'mikrotik-routeros',
  category: 'Logging',
  metadata: {
    level: 'info',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Drop rules should log so blocked traffic can be investigated.',
    remediation:
      'Enable logging on drop rules: add chain=input action=drop log=yes log-prefix="INPUT-DROP:". Keep a /system logging rule that passes the firewall topic to memory, disk or a remote syslog server.',
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const cmds = ownCommands(node, RULE_PATH.filter);
    if (!cmds) return notApplicable('MIK-FW-008', node);

    const judged = (list: RosCommand[]): RosCommand[] => enabledFilterAdds(list).filter((c) => isDropAction(c) && !isInvalidOnlyDrop(c));
    const findings: RuleResult[] = judged(cmds)
      .filter((c) => normalizeRosBoolean(prop(c, 'log')) !== 'yes')
      .map((c) => failAt('MIK-FW-008', c, `Drop rule in ${prop(c, 'chain') ?? 'unknown'} chain has no logging enabled.`, 'info'));

    // Where the entries go: judged once, at the first node of the filter table, when it has a drop rule.
    const index = indexOf(context);
    if (index?.owners.get(RULE_PATH.filter) === node && judged(commandsAt(context, RULE_PATH.filter)).length > 0) {
      const verdict = firewallLogVerdict(context);
      if (verdict?.kind === 'lost') {
        const message =
          'No enabled /system logging rule passes firewall log entries to an action that keeps them (memory, disk, or remote with a server address), so what log=yes drop rules write is not kept.';
        findings.push(failAt('MIK-FW-008', { node: verdict.at, text: '' }, message, 'info'));
      } else if (verdict?.kind === 'unknown') {
        const message = `Could not tell whether /system logging keeps firewall log entries: ${verdict.why}.`;
        findings.push(failAt('MIK-FW-008', { node: verdict.at, text: '' }, message, 'info'));
      }
    }

    if (findings.length > 0) return findings;
    if (judged(cmds).length > 0) return result('MIK-FW-008', node, true, 'Firewall drop rules have logging enabled.', 'info');
    // Nothing here to judge: say so rather than claim that drop rules log.
    const elsewhere = index !== undefined && judged(commandsAt(context, RULE_PATH.filter)).length > 0;
    return result(
      'MIK-FW-008',
      node,
      true,
      elsewhere
        ? 'No drop rule here to judge; the drop rules of the filter table are judged at their own lines.'
        : 'No drop rule to judge: the filter table has no enabled drop, reject or tarpit rule (a rule that drops only invalid connections is not judged).',
      'info'
    );
  },
};

// ============================================================================
// NAT Rules (MIK-NAT-*)
// ============================================================================

/**
 * MIK-NAT-001: Masquerade should be limited to an outgoing interface
 */
export const MikrotikNatOutInterface: IRule = {
  id: 'MIK-NAT-001',
  selector: '/ip firewall nat',
  vendor: 'mikrotik-routeros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'A masquerade rule should name its WAN interface or interface list.',
    remediation: 'Specify the WAN for masquerade: add chain=srcnat action=masquerade out-interface-list=WAN',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const cmds = ownCommands(node, RULE_PATH.nat);
    if (!cmds) return notApplicable('MIK-NAT-001', node);

    const findings: RuleResult[] = activeRules(cmds)
      .filter(
        (c) =>
          is(prop(c, 'chain'), 'srcnat') &&
          is(prop(c, 'action'), 'masquerade') &&
          prop(c, 'out-interface') === undefined &&
          prop(c, 'out-interface-list') === undefined
      )
      .map((c) => failAt('MIK-NAT-001', c, 'Masquerade NAT rule without out-interface or out-interface-list may NAT traffic incorrectly.', 'warning'));

    if (findings.length > 0) return findings;
    return result('MIK-NAT-001', node, true, 'NAT rules have appropriate interface specifications.', 'info');
  },
};

/**
 * MIK-NAT-002: Destination NAT should be narrowed by address, port or interface
 */
export const MikrotikDstNatConfig: IRule = {
  id: 'MIK-NAT-002',
  selector: '/ip firewall nat',
  vendor: 'mikrotik-routeros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'A dst-nat rule should match a destination address, port or inbound interface, not all traffic.',
    remediation: 'Specify dst-address, dst-port or in-interface(-list) for DNAT rules to limit scope.',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const cmds = ownCommands(node, RULE_PATH.nat);
    if (!cmds) return notApplicable('MIK-NAT-002', node);

    const scope = ['dst-address', 'dst-address-list', 'dst-address-type', 'dst-port', 'in-interface', 'in-interface-list'];
    const findings: RuleResult[] = activeRules(cmds)
      .filter(
        (c) =>
          is(prop(c, 'chain'), 'dstnat') &&
          is(prop(c, 'action'), 'dst-nat') &&
          scope.every((p) => prop(c, p) === undefined)
      )
      .map((c) => failAt('MIK-NAT-002', c, 'DNAT rule without dst-address, dst-port, or in-interface is too broad.', 'warning'));

    if (findings.length > 0) return findings;
    return result('MIK-NAT-002', node, true, 'DNAT rules have appropriate match criteria.', 'info');
  },
};

// ============================================================================
// Interface Rules (MIK-IF-*)
// ============================================================================

/**
 * MIK-IF-001: Interfaces should have comments
 */
export const MikrotikInterfaceComments: IRule = {
  id: 'MIK-IF-001',
  selector: '/interface ethernet',
  vendor: 'mikrotik-routeros',
  category: 'Documentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'Configured Ethernet interfaces should carry a comment describing their purpose.',
    remediation: 'Add comments to interfaces: set [ find default-name=ether1 ] comment="WAN - ISP Uplink"',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const cmds = ownCommands(node, '/interface ethernet');
    if (!cmds) return notApplicable('MIK-IF-001', node);

    const findings: RuleResult[] = [];
    for (const cmd of cmds) {
      if (!isSet(cmd) || isDisabledCmd(cmd)) continue;
      const name = itemName(cmd);
      if (name !== undefined && !prop(cmd, 'comment')) {
        findings.push(failAt('MIK-IF-001', cmd, `Interface "${name}" has no comment/description.`, 'warning'));
      }
    }

    if (findings.length > 0) return findings;
    return result('MIK-IF-001', node, true, 'Interfaces have comments.', 'info');
  },
};

/**
 * MIK-IF-002: Bridges should run spanning tree
 * protocol-mode defaults to rstp; only an explicit none is reported.
 */
export const MikrotikBridgeStp: IRule = {
  id: 'MIK-IF-002',
  selector: '/interface bridge',
  vendor: 'mikrotik-routeros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'Bridges should keep spanning tree (RSTP, the default, or MSTP) enabled to prevent loops.',
    remediation: 'Enable STP on bridges: set [ find name=bridge1 ] protocol-mode=rstp',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const cmds = ownCommands(node, '/interface bridge');
    if (!cmds) return notApplicable('MIK-IF-002', node);

    const findings: RuleResult[] = cmds
      .filter((c) => !isDisabledCmd(c) && is(prop(c, 'protocol-mode'), 'none'))
      .map((c) => failAt('MIK-IF-002', c, `Bridge "${itemName(c) ?? 'unnamed'}" has STP disabled. Consider enabling RSTP.`, 'warning'));

    if (findings.length > 0) return findings;
    return result('MIK-IF-002', node, true, 'Bridge STP configuration is acceptable.', 'info');
  },
};

// ============================================================================
// Routing Rules (MIK-RTR-*)
// ============================================================================

/**
 * MIK-RTR-001: Static routes should have comments
 */
export const MikrotikStaticRouteComments: IRule = {
  id: 'MIK-RTR-001',
  selector: '/ip route',
  vendor: 'mikrotik-routeros',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'Static routes should carry a comment describing their purpose.',
    remediation: 'Add comments to static routes: add dst-address=0.0.0.0/0 gateway=10.0.0.1 comment="Default route"',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const cmds = ownCommands(node, '/ip route');
    if (!cmds) return notApplicable('MIK-RTR-001', node);

    const findings: RuleResult[] = [];
    for (const cmd of cmds) {
      if (!isAdd(cmd)) continue;
      const dst = prop(cmd, 'dst-address');
      if (dst !== undefined && !prop(cmd, 'comment')) {
        findings.push(failAt('MIK-RTR-001', cmd, `Static route to "${dst}" has no comment.`, 'info'));
      }
    }

    if (findings.length > 0) return findings;
    return result('MIK-RTR-001', node, true, 'Static routes have comments.', 'info');
  },
};

/** Name, remote address or remote AS of a BGP connection, for messages. */
const bgpLabel = (cmd: RosCommand): string => {
  const remoteAs = prop(cmd, 'remote.as') ?? prop(cmd, 'remote-as');
  return prop(cmd, 'name') ?? prop(cmd, 'remote.address') ?? (remoteAs ? `AS${remoteAs}` : 'unnamed');
};

/**
 * MIK-RTR-002: BGP connections should have comments
 */
export const MikrotikBgpDescription: IRule = {
  id: 'MIK-RTR-002',
  selector: '/routing bgp connection',
  vendor: 'mikrotik-routeros',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'BGP connections should carry a comment naming the peer.',
    remediation: 'Add comments to BGP connections: set [ find name=peer1 ] comment="ISP-A transit"',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const cmds = ownCommands(node, '/routing bgp connection');
    if (!cmds) return notApplicable('MIK-RTR-002', node);

    const findings: RuleResult[] = cmds
      .filter((c) => isAdd(c) && !prop(c, 'comment'))
      .map((c) => failAt('MIK-RTR-002', c, `BGP connection "${bgpLabel(c)}" has no comment.`, 'info'));

    if (findings.length > 0) return findings;
    return result('MIK-RTR-002', node, true, 'BGP connections have comments.', 'info');
  },
};

/**
 * MIK-RTR-003: OSPF instances should have an explicit router-id
 */
export const MikrotikOspfRouterId: IRule = {
  id: 'MIK-RTR-003',
  selector: '/routing ospf instance',
  vendor: 'mikrotik-routeros',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'Each OSPF instance should set its router-id instead of letting RouterOS pick one.',
    remediation: 'Configure explicit router-id: RouterOS 7: add name=default-v2 router-id=10.0.0.1; RouterOS 6: set [ find default=yes ] router-id=10.0.0.1',
  },
  check: (node: ConfigNode): RuleResult => {
    const cmds = ownCommands(node, '/routing ospf instance');
    if (!cmds) return notApplicable('MIK-RTR-003', node);

    const missing = cmds.filter((c) => !isDisabledCmd(c) && !prop(c, 'router-id'));
    if (missing.length > 0) {
      const names = missing.map((c) => itemName(c) ?? (targetsDefault(c) ? 'default' : 'unnamed'));
      return result(
        'MIK-RTR-003',
        node,
        false,
        `OSPF instance ${names.map((n) => `"${n}"`).join(', ')} has no explicit router-id. It will be auto-selected which may cause issues.`,
        'warning'
      );
    }
    return result('MIK-RTR-003', node, true, 'OSPF router-id is configured.', 'info');
  },
};

// ============================================================================
// Address Rules (MIK-ADDR-*)
// ============================================================================

/**
 * MIK-ADDR-001: IP addresses should have comments
 */
export const MikrotikAddressComments: IRule = {
  id: 'MIK-ADDR-001',
  selector: '/ip address',
  vendor: 'mikrotik-routeros',
  category: 'Documentation',
  metadata: {
    level: 'info',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'IP addresses should carry a comment describing their purpose.',
    remediation: 'Add comments to IP addresses: add address=192.168.1.1/24 interface=LAN comment="LAN gateway"',
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const cmds = ownCommands(node, '/ip address');
    if (!cmds) return notApplicable('MIK-ADDR-001', node);

    const findings: RuleResult[] = [];
    for (const cmd of cmds) {
      if (!isAdd(cmd)) continue;
      const address = prop(cmd, 'address');
      if (address !== undefined && !prop(cmd, 'comment')) {
        findings.push(failAt('MIK-ADDR-001', cmd, `IP address "${address}" on "${prop(cmd, 'interface') ?? 'unknown'}" has no comment.`, 'info'));
      }
    }

    if (findings.length > 0) return findings;
    return result('MIK-ADDR-001', node, true, 'IP addresses have comments.', 'info');
  },
};

// ============================================================================
// Tool Rules (MIK-TOOL-*)
// ============================================================================

/**
 * MIK-TOOL-001: Bandwidth test server should be disabled
 * The bandwidth server is enabled by default.
 */
export const MikrotikBandwidthServer: IRule = {
  id: 'MIK-TOOL-001',
  vendor: 'mikrotik-routeros',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'The bandwidth test server can be used to load links and probe the router; disable it when not testing.',
    remediation: 'Disable bandwidth server: /tool bandwidth-server set enabled=no',
    security: {
      cwe: ['CWE-400'],
    },
  },
  ...judgedByDefaults('/tool bandwidth-server', (node, cmds) => {
    if (is(lastSet(cmds, 'enabled'), 'no')) {
      return result('MIK-TOOL-001', node, true, 'Bandwidth server is disabled.', 'info');
    }
    return result(
      'MIK-TOOL-001',
      node,
      false,
      'Bandwidth server is enabled. This can be used for reconnaissance.',
      'warning'
    );
  }),
};

/**
 * MIK-TOOL-002: MAC-Telnet server should be restricted
 * allowed-interface-list defaults to all.
 */
export const MikrotikMacServer: IRule = {
  id: 'MIK-TOOL-002',
  vendor: 'mikrotik-routeros',
  category: 'Service-Hardening',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'The MAC-Telnet server should be disabled or limited to management interfaces.',
    remediation: 'Restrict MAC server to specific interfaces: /tool mac-server set allowed-interface-list=LAN',
    security: {
      cwe: ['CWE-284'],
    },
  },
  ...judgedByDefaults('/tool mac-server', (node, cmds) => {
    const allowed = lastSet(cmds, 'allowed-interface-list');
    // RouterOS before 6.41: set [ find default=yes ] disabled=yes turns off the all-interfaces entry.
    const legacyDisabled = cmds.some((c) => isSet(c) && targetsDefault(c) && isDisabledCmd(c));
    if ((allowed !== undefined && allowed !== '' && !is(allowed, 'all')) || legacyDisabled) {
      return result('MIK-TOOL-002', node, true, 'MAC server is restricted to specific interfaces.', 'info');
    }
    return result(
      'MIK-TOOL-002',
      node,
      false,
      'MAC server is accessible on all interfaces. Restrict to management interfaces.',
      'warning'
    );
  }),
};

// ============================================================================
// BGP Security Rules (MIK-BGP-*)
// ============================================================================

const BGP_CONNECTION = '/routing bgp connection';
const BGP_PEER = '/routing bgp peer';
const BGP_TEMPLATE = '/routing bgp template';

const bgpConnections = (node: ConfigNode): RosCommand[] | undefined =>
  (ownCommands(node, BGP_CONNECTION) ?? ownCommands(node, BGP_PEER))
    ?.filter((cmd) => isAdd(cmd) && normalizeRosBoolean(prop(cmd, 'disabled')) !== 'yes');

const BGP_PROPERTY_ALIASES = new Map([
  ['template', 'templates'],
  ['address-families', 'afi'],
  ['in-filter', 'input.filter'],
  ['out-filter', 'output.filter-chain'],
  ['output.filter', 'output.filter-chain'],
]);

type BgpSettings = Map<string, string>;

/** Expand compact property groups such as "input.filter=foo .filter-nlri=bar". */
const bgpSettings = (cmd: RosCommand): BgpSettings => {
  const settings: BgpSettings = new Map();
  const assignments = /(?:^|\s)([.a-z][a-z0-9.-]*)=(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|([^\s]*))/gi;
  let group = '';
  for (const [, key, doubleQuoted, singleQuoted, bare] of withoutFind(cmd.text).matchAll(assignments)) {
    if (!key) continue;
    const name = key.toLowerCase();
    if (!name.startsWith('.')) group = name.slice(0, Math.max(0, name.lastIndexOf('.')));
    if (name.startsWith('.') && !group) continue;
    const expanded = name.startsWith('.') ? group + name : name;
    settings.set(BGP_PROPERTY_ALIASES.get(expanded) ?? expanded, doubleQuoted ?? singleQuoted ?? bare ?? '');
  }
  return settings;
};

const bgpTemplatesFact = defineFact('mikrotik-routeros/bgp-templates', (doc) => {
  const templates = new Map<string, BgpSettings>();
  let unresolved = false;
  for (const cmd of doc.memo(pathsFact).commands.get(BGP_TEMPLATE) ?? []) {
    const settings = bgpSettings(cmd);
    const name = settings.get('name');
    if (isAdd(cmd)) {
      if (name) templates.set(name, settings);
      continue;
    }

    const target = targetsDefault(cmd) ? 'default' : namedSetTarget(cmd);
    if (!target || /^\d+$/.test(target)) {
      unresolved = true;
      continue;
    }
    const existing = templates.get(target) ?? new Map<string, string>();
    for (const [key, value] of settings) existing.set(key, value);
    templates.delete(target);
    templates.set(name ?? target, existing);
  }
  return { templates, unresolved };
});

type BgpValue = string | undefined | null;

/** Local values win, including empty ones. Null means inheritance is unresolved. */
const effectiveBgpSetting = (local: BgpSettings, context: Context, key: string): BgpValue => {
  const index = documentOf(context)?.memo(bgpTemplatesFact);
  const active = new Set<string>();
  const resolved = new Map<string, BgpValue>();
  const read = (settings: BgpSettings): BgpValue => {
    const explicit = settings.get(key);
    if (explicit !== undefined) return explicit;

    const refs = settings.get('templates');
    if (!refs) return undefined;
    let inherited: string | undefined;
    for (const ref of refs.split(',').map((name) => name.trim()).filter(Boolean)) {
      const template = index?.templates.get(ref);
      if (!template || index?.unresolved || normalizeRosBoolean(template.get('disabled')) === 'yes' ||
          active.has(ref) || active.size >= 32) return null;
      if (!resolved.has(ref)) {
        active.add(ref);
        resolved.set(ref, read(template));
        active.delete(ref);
      }
      const value = resolved.get(ref);
      if (value === null || (inherited !== undefined && value !== undefined && value !== inherited)) return null;
      inherited ??= value;
    }
    return inherited;
  };
  return read(local);
};

const isRedactedSecret = (value: string): boolean => /^(?:\*+|<redacted>|<hidden>|\[redacted\])$/i.test(value.trim());
const isPositiveRouteLimit = (value: BgpValue): boolean => typeof value === 'string' && /^[1-9]\d*$/.test(value);

/**
 * MIK-BGP-001: BGP connections should use TCP MD5 authentication
 */
export const MikrotikBgpMd5Auth: IRule = {
  id: 'MIK-BGP-001',
  selector: BGP_CONNECTION,
  selectors: [BGP_PEER],
  vendor: 'mikrotik-routeros',
  category: 'Routing',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'BGP sessions should be authenticated with a TCP MD5 key.',
    remediation: 'Verify the TCP MD5 key locally on each BGP peer. Set matching keys on the peers when needed and confirm the session establishes.',
    security: {
      cwe: ['CWE-306'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
    },
    tags: [
      { type: 'general', label: 'bgp' },
      { type: 'general', label: 'authentication' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const cmds = bgpConnections(node);
    if (!cmds) return notApplicable('MIK-BGP-001', node);

    const findings: RuleResult[] = [];
    for (const cmd of cmds) {
      const key = bgpSettings(cmd).get('tcp-md5-key');
      const label = 'BGP peer "' + bgpLabel(cmd) + '"';
      if (key === '') {
        findings.push(failAt('MIK-BGP-001', cmd, label + ' explicitly sets an empty TCP MD5 key.', 'error'));
      } else if (key === undefined || isRedactedSecret(key)) {
        findings.push(failAt(
          'MIK-BGP-001', cmd,
          label + ' has no visible TCP MD5 key. RouterOS exports can hide the key. Verify the setting locally on each peer without exporting the key.',
          'info'
        ));
      }
    }

    if (findings.length > 0) return findings;
    const message = cmds.length > 0 ? 'TCP MD5 keys are visible for the checked BGP peers.' : 'No enabled BGP peers are shown.';
    return result('MIK-BGP-001', node, true, message, 'info');
  },
};

/**
 * MIK-BGP-002: BGP connections should limit received prefixes
 */
export const MikrotikBgpMaxPrefix: IRule = {
  id: 'MIK-BGP-002',
  selector: BGP_CONNECTION,
  selectors: [BGP_PEER],
  vendor: 'mikrotik-routeros',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'BGP sessions should cap the number of received prefixes.',
    remediation: 'Configure max-prefix limits: input.limit-process-routes-ipv4=100000 (input.limit-process-routes-ipv6 for IPv6)',
    security: {
      cwe: ['CWE-400'],
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L',
    },
    tags: [
      { type: 'general', label: 'bgp' },
      { type: 'general', label: 'dos-protection' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const cmds = bgpConnections(node);
    if (!cmds) return notApplicable('MIK-BGP-002', node);

    const legacy = ownCommands(node, BGP_PEER) !== undefined;
    const findings: RuleResult[] = [];
    for (const cmd of cmds) {
      const settings = bgpSettings(cmd);
      const label = 'BGP peer "' + bgpLabel(cmd) + '"';
      const read = (key: string) => effectiveBgpSetting(settings, context, key);
      const legacyLimit = settings.get('max-prefix-limit');
      const afi = legacy ? undefined : read('afi');
      const families = listOf(afi ?? undefined);
      const limits = [
        { family: 'IPv4', used: families.includes('ip') || families.includes('ipv4'), value: read('input.limit-process-routes-ipv4') },
        { family: 'IPv6', used: families.includes('ipv6'), value: read('input.limit-process-routes-ipv6') },
      ];
      const required = limits.filter((limit) => limit.used);

      if (!legacy && afi === null) {
        findings.push(failAt('MIK-BGP-002', cmd, label + ' has unresolved BGP template settings. Verify its effective address families and received-route limits locally.', 'info'));
      } else if (required.length > 0) {
        const missing = required.filter(({ value }) => value !== null && !isPositiveRouteLimit(value)).map(({ family }) => family);
        const unknown = required.filter(({ value }) => value === null).map(({ family }) => family);
        const issues: string[] = [];
        if (missing.length > 0) issues.push(label + ' has no positive received-route limit for ' + missing.join(' or ') + '.');
        if (unknown.length > 0) issues.push(label + ' has unresolved template settings for the ' + unknown.join(' and ') + ' received-route limit. Verify those limits locally.');
        if (issues.length > 0) findings.push(failAt('MIK-BGP-002', cmd, issues.join(' '), missing.length > 0 ? 'warning' : 'info'));
      } else if (!legacy && families.length > 0) {
        findings.push(failAt('MIK-BGP-002', cmd, label + ' lists no IPv4 or IPv6 unicast address family. Verify limits for its configured families locally.', 'info'));
      } else if (legacy ? !isPositiveRouteLimit(legacyLimit) : ![legacyLimit, ...limits.map(({ value }) => value)].some(isPositiveRouteLimit)) {
        const unknown = !legacy && limits.some(({ value }) => value === null);
        findings.push(failAt(
          'MIK-BGP-002', cmd,
          unknown
            ? label + ' has unresolved BGP template settings. Verify its effective received-route limits locally.'
            : label + ' has no visible positive received-route limit.',
          unknown ? 'info' : 'warning'
        ));
      }
    }

    if (findings.length > 0) return findings;
    const message = cmds.length > 0
      ? 'The checked BGP peers show positive received-route limits. Verify limits for any address families the export leaves implicit.'
      : 'No enabled BGP peers are shown.';
    return result('MIK-BGP-002', node, true, message, 'info');
  },
};

/**
 * MIK-BGP-003: BGP connections should filter received and advertised prefixes
 */
export const MikrotikBgpPrefixFiltering: IRule = {
  id: 'MIK-BGP-003',
  selector: BGP_CONNECTION,
  selectors: [BGP_PEER],
  vendor: 'mikrotik-routeros',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'BGP sessions should apply routing filters in both directions.',
    remediation: 'Configure input and output filters: input.filter=bgp-in output.filter-chain=bgp-out',
    security: {
      cwe: ['CWE-20'],
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N',
    },
    tags: [
      { type: 'general', label: 'bgp' },
      { type: 'general', label: 'filtering' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const cmds = bgpConnections(node);
    if (!cmds) return notApplicable('MIK-BGP-003', node);

    const directions = [
      { name: 'input', properties: ['input.filter', 'input.accept-nlri', 'input.filter-nlri'] },
      { name: 'output', properties: ['output.filter-chain', 'output.filter-select'] },
    ];
    const findings: RuleResult[] = [];
    for (const cmd of cmds) {
      const settings = bgpSettings(cmd);
      const label = 'BGP peer "' + bgpLabel(cmd) + '"';
      const issues: string[] = [];
      let level: Level = 'info';
      for (const { name, properties } of directions) {
        const values = properties.map((property) => effectiveBgpSetting(settings, context, property));
        if (values.some((value) => value?.trim())) continue;
        if (values.includes(null)) {
          issues.push(label + ' has unresolved template settings for its ' + name + ' filter. Verify the effective filter locally.');
        } else {
          issues.push(label + ' has no visible ' + name + ' filter.');
          level = 'warning';
        }
      }
      if (issues.length > 0) findings.push(failAt('MIK-BGP-003', cmd, issues.join(' '), level));
    }

    if (findings.length > 0) return findings;
    const message = cmds.length > 0
      ? 'Input and output filter references are visible for the checked BGP peers. Verify the referenced routing policies.'
      : 'No enabled BGP peers are shown.';
    return result('MIK-BGP-003', node, true, message, 'info');
  },
};

// ============================================================================
// VPN Security Rules (MIK-VPN-*)
// ============================================================================

const WEAK_IPSEC_CIPHERS = new Set(['des', '3des', 'null']);
const WEAK_IPSEC_HASHES = new Set(['md5']);

/** Weak algorithms in an IPsec profile or proposal (lists are comma-separated). */
const ipsecWeaknesses = (cmd: RosCommand, kind: string): string[] => {
  const name = prop(cmd, 'name') ?? (targetsDefault(cmd) ? 'default' : setTarget(cmd)) ?? 'unnamed';
  const issues: string[] = [];
  const enc = prop(cmd, 'enc-algorithm') ?? prop(cmd, 'enc-algorithms');
  const weakEnc = listOf(enc).filter((a) => WEAK_IPSEC_CIPHERS.has(a));
  if (weakEnc.length > 0) issues.push(`IPsec ${kind} "${name}" uses weak encryption: ${weakEnc.join(',')}`);
  const hash = prop(cmd, 'hash-algorithm') ?? prop(cmd, 'auth-algorithms');
  const weakHash = listOf(hash).filter((a) => WEAK_IPSEC_HASHES.has(a));
  if (weakHash.length > 0) issues.push(`IPsec ${kind} "${name}" uses weak hash: ${weakHash.join(',')}`);
  return issues;
};

/**
 * MIK-VPN-001: IPsec profiles (phase 1) should use strong algorithms
 */
export const MikrotikIpsecStrongEncryption: IRule = {
  id: 'MIK-VPN-001',
  selector: '/ip ipsec profile',
  vendor: 'mikrotik-routeros',
  category: 'VPN',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'IPsec phase 1 profiles should not offer DES, 3DES or MD5.',
    remediation: 'Use strong encryption: enc-algorithm=aes-256 hash-algorithm=sha256',
    security: {
      cwe: ['CWE-327'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: [
      { type: 'general', label: 'ipsec' },
      { type: 'general', label: 'cryptography' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const cmds = ownCommands(node, '/ip ipsec profile');
    if (!cmds) return notApplicable('MIK-VPN-001', node);

    const findings: RuleResult[] = [];
    for (const cmd of cmds) {
      if (isDisabledCmd(cmd)) continue;
      const weaknesses = ipsecWeaknesses(cmd, 'profile');
      if (weaknesses.length > 0) findings.push(failAt('MIK-VPN-001', cmd, weaknesses.join('. '), 'error'));
    }
    if (findings.length > 0) return findings;
    return result('MIK-VPN-001', node, true, 'IPsec profiles use strong encryption.', 'info');
  },
};

/**
 * MIK-VPN-002: IPsec proposals (phase 2) should use strong algorithms
 */
export const MikrotikIpsecProposalStrong: IRule = {
  id: 'MIK-VPN-002',
  selector: '/ip ipsec proposal',
  vendor: 'mikrotik-routeros',
  category: 'VPN',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'IPsec phase 2 proposals should not offer DES, 3DES, null encryption or MD5.',
    remediation: 'Use strong algorithms: enc-algorithms=aes-256-cbc auth-algorithms=sha256',
    security: {
      cwe: ['CWE-327'],
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    tags: [
      { type: 'general', label: 'ipsec' },
      { type: 'general', label: 'cryptography' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const cmds = ownCommands(node, '/ip ipsec proposal');
    if (!cmds) return notApplicable('MIK-VPN-002', node);

    const findings: RuleResult[] = [];
    for (const cmd of cmds) {
      if (isDisabledCmd(cmd)) continue;
      const weaknesses = ipsecWeaknesses(cmd, 'proposal');
      if (weaknesses.length > 0) findings.push(failAt('MIK-VPN-002', cmd, weaknesses.join('. '), 'error'));
    }
    if (findings.length > 0) return findings;
    return result('MIK-VPN-002', node, true, 'IPsec proposals use strong encryption.', 'info');
  },
};

// ============================================================================
// VLAN Security Rules (MIK-VLAN-*)
// ============================================================================

/**
 * Bridges that carry VLANs: named in /interface bridge vlan, given a port
 * pvid, or used as the parent of a VLAN interface. Undefined without an AST.
 */
const bridgesWithVlans = (context: Context): Set<string> | undefined => {
  if (!context.getAst) return undefined;
  const names = new Set<string>();
  const addName = (value: string | undefined): void => {
    if (value) names.add(value.toLowerCase());
  };
  for (const c of commandsAt(context, '/interface bridge vlan')) {
    if (isAdd(c)) addName(prop(c, 'bridge'));
  }
  for (const c of commandsAt(context, '/interface bridge port')) {
    const pvid = prop(c, 'pvid');
    if (isAdd(c) && pvid !== undefined && pvid !== '1') addName(prop(c, 'bridge'));
  }
  for (const c of commandsAt(context, '/interface vlan')) {
    if (isAdd(c)) addName(prop(c, 'interface'));
  }
  return names;
};

/**
 * MIK-VLAN-001: Bridges that carry VLANs should have VLAN filtering enabled
 * A bridge without VLANs has nothing to filter and is not reported.
 */
export const MikrotikBridgeVlanFiltering: IRule = {
  id: 'MIK-VLAN-001',
  selector: '/interface bridge',
  vendor: 'mikrotik-routeros',
  category: 'Network-Segmentation',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'A bridge that carries VLANs should enforce them with vlan-filtering=yes.',
    remediation: 'Enable VLAN filtering on bridge: set [ find name=bridge1 ] vlan-filtering=yes',
    security: {
      cwe: ['CWE-284'],
      cvssScore: 4.3,
      cvssVector: 'CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
    },
    tags: [
      { type: 'general', label: 'vlan' },
      { type: 'general', label: 'segmentation' },
    ],
  },
  check: (node: ConfigNode, context: Context): RuleCheckResult => {
    const cmds = ownCommands(node, '/interface bridge');
    if (!cmds) return notApplicable('MIK-VLAN-001', node);

    const withVlans = bridgesWithVlans(context);
    const findings: RuleResult[] = [];
    for (const cmd of cmds) {
      const name = itemName(cmd);
      if (name === undefined || isDisabledCmd(cmd) || is(prop(cmd, 'vlan-filtering'), 'yes')) continue;
      // A set that does not touch vlan-filtering says nothing about it.
      if (isSet(cmd) && prop(cmd, 'vlan-filtering') === undefined) continue;
      if (withVlans && !withVlans.has(name.toLowerCase())) continue;
      findings.push(failAt('MIK-VLAN-001', cmd, `Bridge "${name}" carries VLANs but does not have VLAN filtering enabled.`, 'warning'));
    }

    if (findings.length > 0) return findings;
    return result('MIK-VLAN-001', node, true, 'Bridges that carry VLANs have VLAN filtering enabled.', 'info');
  },
};

// ============================================================================
// High Availability Rules (MIK-HA-*)
// ============================================================================

/**
 * MIK-HA-001: VRRPv2 instances should authenticate
 * VRRPv3 (the RouterOS default version) has no authentication (RFC 5798), so
 * only version=2 instances are judged.
 */
export const MikrotikVrrpAuthentication: IRule = {
  id: 'MIK-HA-001',
  selector: '/interface vrrp',
  vendor: 'mikrotik-routeros',
  category: 'High-Availability',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'VRRPv2 instances should use authentication so a rogue router cannot take over the virtual address.',
    remediation: 'Verify the authentication mode and password on each VRRPv2 peer. Configure matching settings locally and check that both peers accept advertisements.',
    security: {
      cwe: ['CWE-306'],
      cvssScore: 6.5,
      cvssVector: 'CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
    },
    tags: [
      { type: 'general', label: 'vrrp' },
      { type: 'general', label: 'authentication' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const cmds = ownCommands(node, '/interface vrrp');
    if (!cmds) return notApplicable('MIK-HA-001', node);

    const v2 = cmds.filter((cmd) => isAdd(cmd) && normalizeRosBoolean(prop(cmd, 'disabled')) !== 'yes' && is(prop(cmd, 'version'), '2'));
    const findings: RuleResult[] = [];
    for (const cmd of v2) {
      const label = `VRRPv2 instance "${prop(cmd, 'name') ?? 'unnamed'}"`;
      const auth = prop(cmd, 'authentication');
      const password = prop(cmd, 'password');
      if (!is(auth, 'ah') && !is(auth, 'simple')) {
        findings.push(failAt('MIK-HA-001', cmd, `${label} has no recognized authentication mode configured.`, 'warning'));
      } else if (password === '') {
        findings.push(failAt('MIK-HA-001', cmd, `${label} explicitly sets an empty authentication password.`, 'warning'));
      } else if (password === undefined || isRedactedSecret(password)) {
        findings.push(failAt(
          'MIK-HA-001', cmd,
          `${label} has an authentication mode, but its password is unavailable in this export. Verify the setting locally on each peer without exporting the password.`,
          'info'
        ));
      }
    }

    if (findings.length > 0) return findings;
    const message = v2.length > 0
      ? 'The checked VRRPv2 instances have an authentication mode and a visible password.'
      : 'No enabled VRRPv2 instances are shown.';
    return result('MIK-HA-001', node, true, message, 'info');
  },
};

/** RouterOS 7 prints the passive flag as a bare word; RouterOS 6 as passive=yes. */
const isPassive = (cmd: RosCommand): boolean =>
  /(?:^|\s)passive(?:\s|$|=yes(?:\s|$))/i.test(maskQuotedValues(withoutFind(cmd.text)));

/**
 * MIK-HA-002: OSPF interfaces should authenticate
 * Passive interfaces form no adjacency and are skipped.
 */
export const MikrotikOspfAuthentication: IRule = {
  id: 'MIK-HA-002',
  selector: '/routing ospf interface-template',
  vendor: 'mikrotik-routeros',
  category: 'Routing',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'OSPF interface templates that form adjacencies should use authentication.',
    remediation: 'Configure OSPF authentication: auth=sha256 auth-id=1 auth-key="<key>"',
    security: {
      cwe: ['CWE-306'],
      cvssScore: 6.5,
      cvssVector: 'CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
    },
    tags: [
      { type: 'general', label: 'ospf' },
      { type: 'general', label: 'authentication' },
    ],
  },
  check: (node: ConfigNode): RuleCheckResult => {
    const cmds = ownCommands(node, '/routing ospf interface-template');
    if (!cmds) return notApplicable('MIK-HA-002', node);

    const findings: RuleResult[] = [];
    for (const cmd of cmds) {
      if (!isAdd(cmd) || isDisabledCmd(cmd) || isPassive(cmd)) continue;
      const auth = prop(cmd, 'auth');
      if (auth === undefined || is(auth, 'none')) {
        findings.push(failAt('MIK-HA-002', cmd, `OSPF interface-template for "${prop(cmd, 'interfaces') ?? prop(cmd, 'networks') ?? 'unnamed'}" has no authentication.`, 'warning'));
      }
    }

    if (findings.length > 0) return findings;
    return result('MIK-HA-002', node, true, 'OSPF interface-templates have authentication configured.', 'info');
  },
};

// ============================================================================
// Logging Rules (MIK-LOG-*)
// ============================================================================

/**
 * MIK-LOG-001: Remote syslog should be configured
 * The factory action "remote" (number 3) is usually configured with set.
 */
export const MikrotikRemoteSyslog: IRule = {
  id: 'MIK-LOG-001',
  vendor: 'mikrotik-routeros',
  category: 'Logging',
  metadata: {
    level: 'warning',
    obu: 'Security',
    owner: 'SecOps',
    description: 'Logs should be sent to a central syslog server.',
    remediation: 'Configure remote syslog: /system logging action set [ find name=remote ] remote=10.1.100.50 (or add name=siem target=remote remote=10.1.100.50) and add a /system logging rule using it',
    security: {
      cwe: ['CWE-778'],
    },
  },
  ...judgedByDefaults(LOGGING_ACTION_PATH, (node, _cmds, context) => {
    const config = documentOf(context)?.memo(loggingConfigurationFact);
    if (config?.unresolved) {
      return result('MIK-LOG-001', node, false, 'Could not verify remote logging assignments because a logging command or selector could not be evaluated.', 'warning');
    }
    if (config) {
      const enabledActions = new Set<string>();
      for (const rule of config.rules) {
        if (!rule.disabled) enabledActions.add(rule.action);
      }
      if (config.actions.some((action) => action.name !== '' && enabledActions.has(action.name) && hasRemoteDestination(action))) {
        return result('MIK-LOG-001', node, true, 'An enabled logging rule uses a remote action with a configured destination.', 'info');
      }
    }
    return result(
      'MIK-LOG-001',
      node,
      false,
      'No enabled logging rule uses a remote action with a configured destination.',
      'warning'
    );
  }),
};

// ============================================================================
// Export all MikroTik RouterOS rules
// ============================================================================

export const allMikroTikRules: IRule[] = [
  // System (MIK-SYS-*)
  MikrotikSystemIdentity,
  MikrotikNtpRequired,
  MikrotikDnsRequired,
  // Security (MIK-SEC-*)
  MikrotikDisableUnusedServices,
  MikrotikSshNonDefaultPort,
  MikrotikWinboxRestricted,
  MikrotikAdminUser,
  MikrotikSshStrongCrypto,
  MikrotikSnmpV3Required,
  MikrotikMacWinboxDisabled,
  MikrotikMacPingDisabled,
  MikrotikNeighborDiscoveryRestricted,
  MikrotikCloudDdnsDisabled,
  MikrotikProxyDisabled,
  MikrotikSocksDisabled,
  MikrotikUpnpDisabled,
  MikrotikDnsRemoteRequests,
  MikrotikLoginBanner,
  // Firewall (MIK-FW-*)
  MikrotikInputChainDrop,
  MikrotikForwardChain,
  MikrotikFirewallRuleActions,
  MikrotikStatefulFirst,
  MikrotikDropInvalidState,
  MikrotikRawBogonFiltering,
  MikrotikForwardChainDrop,
  MikrotikFirewallLogging,
  // NAT (MIK-NAT-*)
  MikrotikNatOutInterface,
  MikrotikDstNatConfig,
  // Interface (MIK-IF-*)
  MikrotikInterfaceComments,
  MikrotikBridgeStp,
  // Routing (MIK-RTR-*)
  MikrotikStaticRouteComments,
  MikrotikBgpDescription,
  MikrotikOspfRouterId,
  // Address (MIK-ADDR-*)
  MikrotikAddressComments,
  // Tools (MIK-TOOL-*)
  MikrotikBandwidthServer,
  MikrotikMacServer,
  // BGP security (MIK-BGP-*)
  MikrotikBgpMd5Auth,
  MikrotikBgpMaxPrefix,
  MikrotikBgpPrefixFiltering,
  // VPN (MIK-VPN-*)
  MikrotikIpsecStrongEncryption,
  MikrotikIpsecProposalStrong,
  // VLAN (MIK-VLAN-*)
  MikrotikBridgeVlanFiltering,
  // High availability (MIK-HA-*)
  MikrotikVrrpAuthentication,
  MikrotikOspfAuthentication,
  // Logging (MIK-LOG-*)
  MikrotikRemoteSyslog,
];
