import type { ConfigDocument } from '../engine/document';
import { hasControlChar } from '../parser/controlChars';
import type { ConfigNode } from '../types/ConfigNode';
import { quotedNotice, sshCipherName, sshMacName } from './access-values';
import { host, identifier, ipAddress, numberIn, unspecifiedAddress } from './endpoints';
import type { FleetEvidence } from './evidence';
import type { ConsistencyDimension } from './types';

type Dimension = 'ntp' | 'dns' | 'syslog' | 'aaa';
type Scope = 'global' | 'vdom' | 'nested';
type Block = { node: ConfigNode; verb: 'config' | 'edit'; name: string; parent?: Block; blocks: Block[]; commands: ConfigNode[] };
type Field = { node: ConfigNode; value?: string };

const hostnamePattern = /^[a-z\d](?:[a-z\d._-]{0,61}[a-z\d])?$/i;
const resetVerbs = /^(unset|append|unselect|clear|delete|purge|rename)$/;
const dnsFields = ['primary', 'secondary', 'alt-primary', 'alt-secondary', 'ip6-primary', 'ip6-secondary'];
const syslogSections = ['', '2', '3', '4'].map(suffix => `log syslogd${suffix} setting`);
export const fortiosEndpointLimits = {
  ipv4: dnsFields.filter(key => !key.startsWith('ip6')).length,
  ipv6: dnsFields.filter(key => key.startsWith('ip6')).length,
  syslog: syslogSections.length,
};

const adminDisclaimer = new Map<string, 'loginBanner' | 'execBanner'>([
  ['system replacemsg admin pre_admin-disclaimer-text', 'loginBanner'],
  ['system replacemsg admin post_admin-disclaimer-text', 'execBanner'],
]);
const globalAccess = ['bannerDisplay', 'sshVersion', 'sshCiphers', 'sshMacs', 'sessionTimeout'] as const;
const adminAccess = ['aaaAuthentication', 'aaaAuthorization'] as const;

function syntaxWord(node: ConfigNode, index: number): string {
  const word = node.words[index];
  return word?.quoted ? '' : word?.text.toLowerCase() ?? '';
}

function terminalQuote(line: string, quote: string): string {
  for (let index = 0; index < line.length; index++) {
    const char = line[index]!;
    if (char === '\\') index++;
    else if (quote) {
      if (char === quote) quote = '';
    } else if ((char === '"' || char === "'") && /[\s='"]/.test(line[index - 1] ?? ' ')) {
      quote = char;
    }
  }
  return quote;
}

/** FortiOS syntax supplies the hierarchy even if an export loses its indentation. */
function blocksOf(document: ConfigDocument, evidence: FleetEvidence): Block[] | undefined {
  const blocks: Block[] = [];
  const stack: Block[] = [];
  const statements = [...document.statements()].sort((left, right) => left.loc.startLine - right.loc.startLine);
  const source = document.lines();
  let quote = '';
  let quoteStart: ConfigNode | undefined;
  let previousLine = document.startLine;

  for (const node of statements) {
    const line = node.loc.startLine;
    while (quote && previousLine < line) {
      quote = terminalQuote(source[previousLine - document.startLine] ?? '', quote);
      previousLine++;
    }
    previousLine = line + 1;
    const raw = node.rawText.split('\n', 1)[0]!.replace(/\r$/, '');
    if (quote) {
      quote = terminalQuote(raw, quote);
      continue;
    }
    if (!node.block) {
      quote = terminalQuote(raw, '');
      if (!quote && /\\\s*$/.test(raw)) {
        evidence.unassessed('FortiOS line continuation prevents reliable scope assessment.', node);
        return undefined;
      }
      if (quote) quoteStart = node;
    }

    const parent = stack.at(-1);
    const verb = syntaxWord(node, 0);
    if (verb === 'config' || verb === 'edit') {
      const args = node.words.slice(1);
      // Replacement messages use a final quoted message name in native exports.
      const replacement = args.length === 4 && syntaxWord(node, 1) === 'system' && syntaxWord(node, 2) === 'replacemsg';
      const malformed = !args.length || quote || node.block || hasControlChar(raw) ||
        (verb === 'config' ? args.some((word, index) => word.quoted &&
          !(replacement && index === 3 && /^[\w-]+$/.test(word.text) && raw[word.start] === raw[word.end - 1]))
          : args.length !== 1 || parent?.verb !== 'config');
      if (malformed) {
        evidence.unassessed('Malformed FortiOS configuration block header.', node);
        return undefined;
      }
      const name = verb === 'config'
        ? args.map((word) => word.text.toLowerCase()).join(' ')
        : args[0]!.text;
      const block = { node, verb, name, parent, blocks: [], commands: [] } satisfies Block;
      stack.push(block);
      blocks.push(block);
      parent?.blocks.push(block);
    } else if (verb === 'next' || verb === 'end') {
      if (node.words.length !== 1 || hasControlChar(raw) || (verb === 'next' ? 'edit' : 'config') !== parent?.verb) {
        evidence.unassessed('Unbalanced FortiOS config, edit, next, or end statements.', node);
        return undefined;
      }
      stack.pop();
    } else if (parent) {
      parent.commands.push(node);
    } else if (!/^[\w.-]+ +#(?: *(?:show|show full-configuration))? *$/i.test(node.id)) {
      evidence.unassessed('FortiOS statement appears outside a verified configuration block.', node);
      return undefined;
    }
  }

  while (quote && previousLine - document.startLine < source.length) {
    quote = terminalQuote(source[previousLine - document.startLine]!, quote);
    previousLine++;
  }
  if (quote || stack.length) {
    const nodes = [...stack.map((block) => block.node), ...(quote && quoteStart ? [quoteStart] : [])];
    evidence.unassessed('Unterminated FortiOS configuration block or quoted value.', ...nodes);
    return undefined;
  }
  return blocks;
}

function blockScope(block: Block): Scope {
  if (!block.parent || !block.parent.parent && block.parent.name === 'global') return 'global';
  for (let parent: Block | undefined = block.parent; parent; parent = parent.parent) {
    if (!parent.parent && parent.name === 'vdom') return 'vdom';
  }
  return 'nested';
}

function field(
  block: Block,
  names: string[],
  issue: (reason: string, ...nodes: ConfigNode[]) => void,
  validate: (value: string) => boolean = Boolean,
): Field | undefined {
  const matches = block.commands.filter((node) => names.includes(node.words[1]?.text.toLowerCase() ?? ''));
  if (!matches.length) return undefined;
  const first = matches[0]!;
  if (matches.length > 1) {
    issue('Repeated FortiOS setting.', ...matches);
    return { node: first };
  }
  const value = first.words[2];
  const raw = first.rawText;
  if (resetVerbs.test(syntaxWord(first, 0))) {
    issue('FortiOS setting is reset or modified by a relative command.', first);
  } else if (syntaxWord(first, 0) !== 'set' || first.words[1]?.quoted || first.words.length !== 3 || !value || first.block ||
      hasControlChar(raw.slice(0, value.end)) ||
      value.quoted && (value.end <= value.start + 1 || raw[value.start] !== raw[value.end - 1]) ||
      !validate(value.text)) {
    issue('Malformed or unsupported FortiOS setting value.', first);
  } else {
    return { node: first, value: value.text };
  }
  return { node: first };
}

function checkTable(
  table: Block,
  issue: (reason: string, ...nodes: ConfigNode[]) => void,
): Block[] {
  const entries = new Map<string, Block>();
  for (const command of table.commands) issue('Unexpected FortiOS command outside a server entry.', command);
  for (const block of table.blocks) {
    if (block.verb !== 'edit' || !block.name) {
      issue('Malformed FortiOS server entry.', block.node);
      continue;
    }
    const previous = entries.get(block.name);
    if (previous) issue('Repeated FortiOS server entry.', previous.node, block.node);
    entries.set(block.name, block);
  }
  return [...entries.values()];
}

function dimensionOf(block: Block): Dimension | undefined {
  if (/^system (?:vdom-)?dns(?: |$)/.test(block.name)) return 'dns';
  if (/^(?:system ntp|ntpserver)(?: |$)/.test(block.name)) return 'ntp';
  if (/^log syslogd\d*(?: (?:override-)?setting(?: |$)|$)/.test(block.name)) return 'syslog';
  if (/^user (?:radius|tacacs\+)(?: |$)/.test(block.name)) return 'aaa';
  return undefined;
}

export function extractFortios(document: ConfigDocument, evidence: FleetEvidence): void {
  if (document.inputFormat && document.inputFormat !== 'indent') {
    evidence.unassessed('Capture format is unsupported for FortiOS consistency analysis.');
    return;
  }
  const blocks = blocksOf(document, evidence);
  if (!blocks) return;

  const global = blocks.filter((block) => !block.parent && block.name === 'global');
  const vdom = blocks.find((block) => !block.parent && block.name === 'vdom');
  if (vdom && !global.length) {
    evidence.unassessed('FortiOS VDOM configuration has no device-global context.', vdom.node);
    return;
  }
  if (global.length > 1 || global.some((block) => block.commands.length)) {
    evidence.unassessed('Ambiguous FortiOS device-global configuration context.', ...global.map((block) => block.node));
    return;
  }
  extractFortiosAccess(document, evidence, blocks, global.length > 0);

  const issueFor = (dimension: Dimension) =>
    (reason: string, ...nodes: ConfigNode[]) => evidence.issue(dimension, reason, ...nodes);
  const sections = new Map<string, Block>();
  let ambiguousGlobalSettings = false;
  for (const block of blocks) {
    if (block.verb !== 'config') continue;
    if (block.name === 'log setting' && blockScope(block) === 'vdom') {
      const override = field(block, ['syslog-override'], issueFor('syslog'), (value) => /^(enable|disable)$/.test(value));
      if (override?.value === 'enable') {
        evidence.issue('syslog', 'FortiOS VDOM syslog override affects the destination scope.', override.node);
      }
    }
    const dimension = dimensionOf(block);
    if (!dimension && !/^system global(?: |$)/.test(block.name)) continue;
    if (block.name === 'ntpserver' && block.parent?.name === 'system ntp') continue;
    const scope = blockScope(block);
    if (scope !== 'global' || global.length && !block.parent || block.name === 'system vdom-dns' || /override-setting/.test(block.name)) {
      if (dimension) evidence.issue(dimension, 'FortiOS setting has an unsupported or ambiguous configuration scope.', block.node);
      else ambiguousGlobalSettings = true;
      continue;
    }
    if (!syslogSections.includes(block.name) && !/^(system (?:global|dns|ntp)|user (?:radius|tacacs\+))$/.test(block.name)) {
      if (dimension) evidence.issue(dimension, 'Unsupported FortiOS setting section.', block.node);
      else ambiguousGlobalSettings = true;
      continue;
    }
    const earlier = sections.get(block.name);
    if (earlier) {
      if (dimension) evidence.issue(dimension, 'Repeated FortiOS setting section.', earlier.node, block.node);
      else ambiguousGlobalSettings = true;
    }
    sections.set(block.name, block);
  }

  const system = sections.get('system global');
  let radiusPort: Field | undefined;
  if (system?.blocks.length) ambiguousGlobalSettings = true;
  if (system && !ambiguousGlobalSettings) {
    const hostname = field(system, ['hostname'], () => {}, (value) => hostnamePattern.test(value) && !value.includes('..'));
    if (hostname?.value) evidence.hostname(hostname.value);
    radiusPort = field(system, ['radius-port'], issueFor('aaa'), (value) => numberIn(value, 1, 65535));
  } else if (ambiguousGlobalSettings && blocks.some((block) => block.name === 'user radius')) {
    evidence.issue('aaa', 'Ambiguous FortiOS global RADIUS settings.', ...(system ? [system.node] : []));
  }

  for (const [name, block] of sections) {
    if (name === 'system dns') {
      const issue = issueFor('dns');
      for (const nested of block.blocks) issue('Unsupported nested FortiOS DNS settings.', nested.node);
      for (const key of dnsFields) {
        const ipv6 = key.startsWith('ip6');
        const address = field(block, [key], issue, (value) => {
          const normalized = ipAddress(value);
          return !!normalized && normalized.includes(':') === ipv6;
        });
        if (!address?.value) continue;
        const normalized = ipAddress(address.value)!;
        if (!unspecifiedAddress(normalized)) evidence.add('dns', address.node, normalized);
      }
    } else if (name === 'system ntp') {
      const issue = issueFor('ntp');
      const sync = field(block, ['ntpsync'], issue, (value) => /^(enable|disable)$/.test(value));
      const type = field(block, ['type'], issue, (value) => /^(custom|fortiguard)$/.test(value));
      if (sync?.value === 'disable' || type?.value === 'fortiguard') continue;
      const tables = block.blocks.filter((nested) => nested.name === 'ntpserver');
      for (const nested of block.blocks) {
        if (nested.name !== 'ntpserver') issue('Unsupported nested FortiOS NTP settings.', nested.node);
      }
      if (tables.length > 1) issue('Repeated FortiOS NTP server table.', ...tables.map((table) => table.node));
      const table = tables[0];
      if (!table && type?.value === 'custom') issue('FortiOS custom NTP settings lack a server table.', block.node);
      if (!table) continue;
      for (const entry of checkTable(table, issue)) {
        for (const nested of entry.blocks) issue('Unsupported nested FortiOS NTP server settings.', nested.node);
        const server = field(entry, ['server'], issue, validHost);
        if (server?.value) evidence.add('ntp', server.node, host(server.value)!);
        else if (!server) issue('FortiOS NTP server entry lacks a server address.', entry.node);
      }
    } else if (name.startsWith('log ')) {
      const issue = issueFor('syslog');
      const status = field(block, ['status'], issue, (value) => /^(enable|disable)$/.test(value));
      if (status?.value === 'disable') continue;
      for (const nested of block.blocks) issue('Unsupported nested FortiOS syslog settings.', nested.node);
      const server = field(block, ['server'], issue, validHost);
      const mode = field(block, ['mode'], issue, (value) => /^(udp|reliable|legacy-reliable)$/.test(value));
      const port = field(block, ['port'], issue, (value) => numberIn(value, 1, 65535));
      if (!server?.value) {
        if (!server && (status?.value === 'enable' || mode || port)) {
          issue('FortiOS syslog settings lack a destination.', block.node);
        }
        continue;
      }
      const transport = mode?.value && mode.value !== 'udp' ? 'tcp' : 'udp';
      const portNumber = port?.value === undefined ? undefined : Number(port.value);
      const values = [host(server.value)!];
      if (transport === 'tcp' || portNumber !== undefined && portNumber !== 514) {
        values.push(transport);
        if (portNumber !== undefined) values.push(String(portNumber));
      }
      const destination = values.join(' ');
      evidence.add('syslog', server.node, destination);
      if (mode?.value) evidence.add('syslog', mode.node, destination);
      if (port?.value) evidence.add('syslog', port.node, destination);
    } else if (name === 'user radius' || name === 'user tacacs+') {
      const issue = issueFor('aaa');
      const radius = name === 'user radius';
      const protocol = radius ? 'radius' : 'tacacs+';
      const portName = radius ? 'auth-port' : 'port';
      for (const entry of checkTable(block, issue)) {
        for (const nested of entry.blocks) issue('Unsupported nested FortiOS AAA server settings.', nested.node);
        const port = field(entry, radius ? ['port', 'radius-port'] : ['port'], issue,
          (value) => numberIn(value, 1, 65535)) ?? (radius ? radiusPort : undefined);
        for (const key of ['server', 'secondary-server', 'tertiary-server']) {
          const server = field(entry, [key], issue, validHost);
          if (!server?.value) {
            if (key === 'server' && !server) issue('FortiOS AAA server entry lacks a primary server address.', entry.node);
            continue;
          }
          const value = [protocol, host(server.value)!];
          if (port?.value) value.push(portName, String(Number(port.value)));
          const destination = value.join(' ');
          evidence.add('aaa', server.node, destination);
          if (port?.value) evidence.add('aaa', port.node, destination);
        }
      }
    }
  }
}

function validHost(value: string): boolean {
  const normalized = host(value);
  return !!normalized && !unspecifiedAddress(normalized);
}

const enabled = (value: string) => /^(?:enable|disable)$/i.test(value);
const isEnabled = (value?: string) => value?.toLowerCase() === 'enable';

function extractFortiosAccess(
  document: ConfigDocument,
  evidence: FleetEvidence,
  blocks: readonly Block[],
  hasGlobal: boolean,
): void {
  const sections = new Map<string, Block>();
  const ambiguous = new Set<string>();

  function affected(name: string): readonly ConsistencyDimension[] {
    const disclaimer = adminDisclaimer.get(name.split(' ', 4).join(' '));
    if (disclaimer) return [disclaimer];
    if (name === 'system replacemsg admin') return ['loginBanner', 'execBanner'];
    if (/^system global(?: |$)/.test(name)) return globalAccess;
    if (/^system admin(?: |$)/.test(name)) return adminAccess;
    if (/^system accprofile(?: |$)/.test(name)) return ['sessionTimeout'];
    if (/^system snmp(?: |$)/.test(name)) return ['snmpSecurity'];
    return [];
  }

  for (const block of blocks) {
    if (block.verb !== 'config') continue;
    const dimensions = affected(block.name);
    if (!dimensions.length) continue;
    const previous = sections.get(block.name);
    const supported = /^(?:system (?:global|admin|accprofile)|system snmp (?:user|community|sysinfo))$/.test(block.name) ||
      adminDisclaimer.has(block.name);
    if (!supported || blockScope(block) !== 'global' || hasGlobal && !block.parent || previous) {
      for (const dimension of dimensions) {
        evidence.issue(dimension, 'Unsupported, repeated, or ambiguous FortiOS management configuration section.',
          ...(previous ? [previous.node, block.node] : [block.node]));
      }
      ambiguous.add(block.name);
    } else {
      sections.set(block.name, block);
    }
  }

  const issueFor = (dimension: ConsistencyDimension) =>
    (reason: string, ...nodes: ConfigNode[]) => evidence.issue(dimension, reason, ...nodes);

  function scalar(block: Block, dimension: ConsistencyDimension, name: string, validate = enabled): Field | undefined {
    return field(block, [name], issueFor(dimension), validate);
  }

  function direct(block: Block, dimensions: readonly ConsistencyDimension[]): boolean {
    for (const child of block.blocks) {
      for (const dimension of dimensions) {
        evidence.issue(dimension, 'Unsupported nested FortiOS management settings.', child.node);
      }
    }
    return block.blocks.length === 0;
  }

  function list(block: Block, dimension: ConsistencyDimension, key: string, allowed: (value: string) => boolean): void {
    const commands = block.commands.filter((node) => node.words[1]?.text.toLowerCase() === key);
    if (!commands.length) return;
    const node = commands[0]!;
    const tokens = node.words.slice(2);
    const values = tokens.map((word) => word.text.toLowerCase());
    if (commands.length !== 1 || syntaxWord(node, 0) !== 'set' || syntaxWord(node, 1) !== key ||
        node.block || hasControlChar(node.rawText) || !values.length || tokens.some((word) => word.quoted) ||
        new Set(values).size !== values.length || !values.every(allowed)) {
      evidence.issue(dimension, 'Malformed, repeated, or relative FortiOS SSH algorithm setting.', ...commands);
    } else {
      evidence.add(dimension, node, `server ${values.join(' ')}`);
    }
  }

  for (const [name, block] of sections) {
    if (ambiguous.has(name)) continue;
    if (name === 'system global') {
      if (!direct(block, globalAccess)) continue;
      for (const label of ['pre-login', 'post-login']) {
        const display = scalar(block, 'bannerDisplay', label + '-banner');
        if (display?.value) evidence.add('bannerDisplay', display.node, `${label} ${isEnabled(display.value) ? 'enabled' : 'disabled'}`);
      }
      const legacySsh = scalar(block, 'sshVersion', 'admin-ssh-v1');
      if (legacySsh?.value) evidence.add('sshVersion', legacySsh.node, isEnabled(legacySsh.value) ? 'server 1 2' : 'server 2');
      list(block, 'sshCiphers', 'ssh-enc-algo', sshCipherName);
      list(block, 'sshMacs', 'ssh-mac-algo', sshMacName);
      for (const [name, dimension, feature] of [
        ['ssh-cbc-cipher', 'sshCiphers', 'cbc'],
        ['ssh-hmac-md5', 'sshMacs', 'hmac-md5'],
      ] as const) {
        const legacy = scalar(block, dimension, name);
        if (legacy?.value) evidence.add(dimension, legacy.node, `server ${feature} ${isEnabled(legacy.value) ? 'enabled' : 'disabled'}`);
      }
      const timeout = scalar(block, 'sessionTimeout', 'admintimeout', (value) => numberIn(value, 0, 480));
      if (timeout?.value) evidence.add('sessionTimeout', timeout.node, `admin ${Number(timeout.value) * 60}s`);
    } else if (name.startsWith('system replacemsg admin ')) {
      const dimension = adminDisclaimer.get(name)!;
      if (!direct(block, [dimension])) continue;
      const matches = block.commands.filter((node) => node.words[1]?.text.toLowerCase() === 'buffer');
      if (!matches.length) continue;
      const node = matches[0]!;
      const start = node.loc.startLine - document.startLine;
      const source = document.lines().slice(start).join('\n');
      const prefix = /^\s*set\s+buffer[^\S\r\n]+/i.exec(source);
      const quoted = prefix && quotedNotice(source, prefix[0].length, 'fortios');
      const tail = quoted ? source.slice(quoted.end).split('\n', 1)[0] : undefined;
      if (matches.length !== 1 || syntaxWord(node, 0) !== 'set' || syntaxWord(node, 1) !== 'buffer' ||
          !quoted || tail?.trim() || hasControlChar(source.slice(0, quoted.end))) {
        evidence.issue(dimension, 'Malformed, repeated, or relative FortiOS administrator disclaimer.', ...matches);
      } else {
        evidence.notice(dimension, node, quoted.body);
      }
    } else if (name === 'system admin') {
      const issue = (reason: string, ...nodes: ConfigNode[]) => {
        for (const dimension of adminAccess) evidence.issue(dimension, reason, ...nodes);
      };
      for (const entry of checkTable(block, issue)) {
        const remote = scalar(entry, 'aaaAuthentication', 'remote-auth');
        if (remote?.value) evidence.add('aaaAuthentication', remote.node, isEnabled(remote.value) ? 'login remote' : 'login local');
        const override = scalar(entry, 'aaaAuthorization', 'accprofile-override');
        if (override?.value) {
          if (isEnabled(override.value) && remote?.value && !isEnabled(remote.value)) {
            evidence.issue('aaaAuthorization', 'FortiOS local administrator has a remote authorization override.', remote.node, override.node);
          } else {
            evidence.add('aaaAuthorization', override.node, isEnabled(override.value) ? 'exec remote' : 'exec local');
          }
        }
      }
    } else if (name === 'system accprofile') {
      const dimension = 'sessionTimeout';
      for (const entry of checkTable(block, issueFor(dimension))) {
        // Other profile sub-blocks describe feature permissions, independently of the timeout.
        const override = scalar(entry, dimension, 'admintimeout-override');
        const timeout = scalar(entry, dimension, 'admintimeout', (value) => numberIn(value, 0, 480));
        if (override?.value && !isEnabled(override.value)) continue;
        if (!override && !timeout) continue;
        if (!override?.value || !timeout?.value || !identifier.test(entry.name)) {
          evidence.issue(dimension, 'FortiOS administrator profile timeout or activation is ambiguous.', entry.node);
        } else {
          evidence.add(dimension, timeout.node, `admin-profile ${entry.name} ${Number(timeout.value) * 60}s`);
          evidence.add(dimension, override.node, `admin-profile ${entry.name} ${Number(timeout.value) * 60}s`);
        }
      }
    } else {
      const dimension = 'snmpSecurity';
      if (name === 'system snmp sysinfo') {
        if (!direct(block, [dimension])) continue;
        const status = scalar(block, dimension, 'status');
        if (status?.value) evidence.add(dimension, status.node, isEnabled(status.value) ? 'agent enabled' : 'agent disabled');
        continue;
      }
      for (const entry of checkTable(block, issueFor(dimension))) {
        const status = scalar(entry, dimension, 'status');
        if (status?.value && !isEnabled(status.value)) continue;
        if (name === 'system snmp user') {
          if (!direct(entry, [dimension])) continue;
          const level = scalar(entry, dimension, 'security-level', (value) => /^(?:no-auth-no-priv|auth-no-priv|auth-priv)$/i.test(value));
          if (level?.value) evidence.add(dimension, level.node, `v3 ${level.value.toLowerCase()}`);
          else if (!level) evidence.add(dimension, entry.node, 'v3');
        } else {
          for (const child of entry.blocks) {
            if (!['hosts', 'hosts6'].includes(child.name) || child.verb !== 'config') {
              evidence.issue(dimension, 'Unsupported nested FortiOS SNMP community settings.', child.node);
            }
          }
          for (const version of ['v1', 'v2c']) {
            const query = scalar(entry, dimension, `query-${version}-status`);
            const trap = scalar(entry, dimension, `trap-${version}-status`);
            // The named community is itself the declaration of support. An
            // explicit disable on both operations removes that protocol.
            if (query?.value && trap?.value && !isEnabled(query.value) && !isEnabled(trap.value)) continue;
            for (const setting of [query, trap]) {
              if (setting?.value && isEnabled(setting.value)) evidence.add(dimension, setting.node, version);
            }
            evidence.add(dimension, entry.node, version);
          }
        }
      }
    }
  }
}
