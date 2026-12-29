import type { ConfigDocument } from '../engine/document';
import { hasControlChar } from '../parser/controlChars';
import type { ConfigNode } from '../types/ConfigNode';
import { host, ipAddress, numberIn } from './endpoints';
import type { FleetEvidence } from './evidence';

type Dimension = 'ntp' | 'dns' | 'syslog' | 'aaa';
type Scope = 'global' | 'vdom' | 'nested';
type Block = { node: ConfigNode; verb: 'config' | 'edit'; name: string; parent?: Block; blocks: Block[]; commands: ConfigNode[] };
type Field = { node: ConfigNode; value?: string };

const hostnamePattern = /^[a-z\d](?:[a-z\d._-]{0,61}[a-z\d])?$/i;
const resetVerbs = /^(unset|append|unselect|clear|delete|purge|rename)$/;
const unspecifiedAddress = (address: string) => address === '0.0.0.0' || address === '0:0:0:0:0:0:0:0';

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
      if (/\\\s*$/.test(raw)) {
        evidence.unassessed('FortiOS line continuation prevents reliable scope assessment.', node);
        return undefined;
      }
      quote = terminalQuote(raw, '');
      if (quote) quoteStart = node;
    }

    const parent = stack.at(-1);
    const verb = syntaxWord(node, 0);
    if (verb === 'config' || verb === 'edit') {
      const args = node.words.slice(1);
      const malformed = !args.length || quote || node.block || hasControlChar(raw) ||
        (verb === 'config' ? args.some((word) => word.quoted) : args.length !== 1 || parent?.verb !== 'config');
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
    if (!/^(system (?:global|dns|ntp)|log syslogd[2-4]? setting|user (?:radius|tacacs\+))$/.test(block.name)) {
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
      for (const key of ['primary', 'secondary', 'alt-primary', 'alt-secondary', 'ip6-primary', 'ip6-secondary']) {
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
