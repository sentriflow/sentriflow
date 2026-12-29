import type { ConfigDocument } from '../engine/document';
import { getCommandText } from '../helpers/mikrotik/helpers';
import { hasControlChar } from '../parser/controlChars';
import type { ConfigNode } from '../types/ConfigNode';
import type { FleetEvidence } from './evidence';
import { host, identifier, ipAddress, numberIn } from './endpoints';
import { consistencyDimensions } from './types';

const paths = {
  '/system identity': 'hostname',
  '/system ntp client': 'ntp',
  '/system ntp client servers': 'ntp',
  '/ip dns': 'dns',
  '/system logging action': 'syslog',
  '/radius': 'aaa',
} as const;
type ServicePath = keyof typeof paths;
type Properties = Map<string, string>;
type Setting = { value: string; node: ConfigNode };
type Settings = Map<string, Setting>;

const pathPrefix = /^\/[a-z][a-z\d-]*/i;
const pathWord = /(?:[ \t]+|\/)([a-z][a-z\d-]*)(?=[ \t/]|$)/iy;
const verb = /^(set|add|remove|enable|disable|move|unset|reset|print|export)(?:[ \t]|$)/i;

function splitPath(text: string): { path: string; command: string } | undefined {
  const first = pathPrefix.exec(text)?.[0];
  if (!first) return undefined;
  let path = first.toLowerCase();
  let offset = first.length;
  pathWord.lastIndex = offset;
  for (let part = pathWord.exec(text); part; part = pathWord.exec(text)) {
    if (verb.test(text.slice(pathWord.lastIndex - part[1]!.length))) break;
    path += ` ${part[1]!.toLowerCase()}`;
    offset = pathWord.lastIndex;
  }
  return { path, command: text.slice(offset).replace(/^(?:[ \t]+|\/)/, '') };
}

function servicePath(path: string): path is ServicePath {
  return Object.hasOwn(paths, path);
}

/** The tree can promote an absolute path written inside a RouterOS script or string. */
function enclosedPath(document: ConfigDocument): ConfigNode | undefined {
  let quoted = false;
  let braces = 0;
  const table = document.lineTable();
  const lines = table ? document.lines() : document.statements().map((node) => node.rawText);
  for (const [index, line] of lines.entries()) {
    if (!quoted && line.trimStart().startsWith('#')) continue;
    if ((quoted || braces) && pathPrefix.test(line.trimStart())) {
      return table?.statementAt(index + document.startLine) ?? document.firstStatement();
    }
    for (let offset = 0; offset < line.length; offset++) {
      const char = line[offset];
      if (char === '\\') offset++;
      else if (char === '"') quoted = !quoted;
      else if (!quoted && char === '{') braces++;
      else if (!quoted && char === '}' && braces) braces--;
    }
  }
  return undefined;
}

/** The parser leaves ROS export continuations under the command that owns them. */
function commandText(node: ConfigNode): string | undefined {
  let raw = node.rawText.replace(/\r$/, '');
  let line = node.loc.startLine;
  if (hasControlChar(raw) || /[\n\r]/.test(raw)) return undefined;
  for (const child of node.children) {
    const next = child.rawText.replace(/\r$/, '');
    if (!raw.endsWith('\\') || !child.indent || child.children.length || child.loc.startLine !== ++line ||
        hasControlChar(next) || /[\n\r]/.test(next)) return undefined;
    raw = next;
  }
  return raw.endsWith('\\') ? undefined : getCommandText(node);
}

const property = /([a-z][a-z\d.-]*)=(?:"((?:[^"\\]|\\.)*)"|([^ \t";[\]{}$\\]*))(?=[ \t]|$)[ \t]*/iy;

function properties(text: string): Properties | undefined {
  const result: Properties = new Map();
  property.lastIndex = 0;
  while (property.lastIndex < text.length) {
    const match = property.exec(text);
    const name = match?.[1]?.toLowerCase();
    if (!name || result.has(name)) return undefined;
    result.set(name, match![2] ?? match![3]!);
  }
  return result;
}

function keep(settings: Settings, props: Properties, node: ConfigNode, keys: readonly string[]): void {
  for (const key of keys) {
    const value = props.get(key);
    if (value !== undefined) settings.set(key, { value, node });
  }
}

function boolean(value: string | undefined): boolean | undefined {
  if (/^(?:yes|true)$/i.test(value ?? '')) return true;
  if (/^(?:no|false)$/i.test(value ?? '')) return false;
  return undefined;
}

function endpoint(value: string, parse: (value: string) => string | undefined, vrf?: string): string | undefined {
  const [name, explicitVrf, ...rest] = value.split('@');
  if (rest.length || explicitVrf !== undefined && (!identifier.test(explicitVrf) || vrf && vrf !== explicitVrf)) return undefined;
  const address = parse(name!);
  if (!address) return undefined;
  const scope = explicitVrf ?? vrf;
  return scope ? `${address} vrf ${scope}` : address;
}

function addList(evidence: FleetEvidence, dim: 'dns' | 'ntp', setting: Setting | undefined, vrf: string | undefined): void {
  if (!setting?.value) return;
  const items = setting.value.split(',');
  const values = items.map((item) => endpoint(item, dim === 'dns' ? ipAddress : host, vrf));
  if (values.some((value) => value === undefined)) {
    evidence.issue(dim, 'Malformed or unsupported RouterOS server list.', setting.node);
  } else {
    evidence.add(dim, setting.node, ...values as string[]);
  }
}

function vrfSetting(evidence: FleetEvidence, dim: 'ntp' | 'dns' | 'syslog', settings: Settings): string | undefined {
  const entry = settings.get('vrf');
  if (!entry) return undefined;
  if (identifier.test(entry.value)) return entry.value;
  evidence.issue(dim, 'Malformed or unsupported RouterOS VRF.', entry.node);
  return undefined;
}

function addRadius(evidence: FleetEvidence, node: ConfigNode, props: Properties): void {
  const disabled = props.get('disabled');
  const protocol = props.get('protocol');
  const auth = props.get('authentication-port');
  const acct = props.get('accounting-port');
  const vrf = props.get('vrf');
  const address = endpoint(props.get('address') ?? '', ipAddress, vrf);
  if (boolean(disabled) === true) return;
  if (!address || disabled !== undefined && boolean(disabled) === undefined ||
      protocol !== undefined && protocol.toLowerCase() !== 'udp' ||
      auth !== undefined && !numberIn(auth, 1, 65535) || acct !== undefined && !numberIn(acct, 1, 65535) ||
      vrf !== undefined && !identifier.test(vrf)) {
    evidence.issue('aaa', 'Malformed or unsupported RouterOS RADIUS server.', node);
    return;
  }
  const [target, ...scope] = address.split(' ');
  const ports = [
    ...(auth === undefined ? [] : ['auth-port', String(Number(auth))]),
    ...(acct === undefined ? [] : ['acct-port', String(Number(acct))]),
  ];
  evidence.add('aaa', node, ['radius', target, ...ports, ...scope].join(' '));
}

const loggingTarget = /^(?:\[[ \t]*find[ \t]+(?:where[ \t]+)?name=(?:"([a-z\d_.-]+)"|([a-z\d_.-]+))[ \t]*\]|"([a-z\d_.-]+)"|([a-z\d_.-]+))(?=[ \t]|$)[ \t]*/i;
const actionKeys = ['target', 'remote', 'remote-port', 'remote-protocol', 'vrf'] as const;
const actionTypes = /^(?:disk|echo|email|memory|remote)$/i;

function loggingAction(
  evidence: FleetEvidence, actions: Map<string, Settings>, node: ConfigNode, operation: string, args: string,
): void {
  const target = operation === 'set' ? loggingTarget.exec(args) : undefined;
  const named = target?.[1] ?? target?.[2] ?? target?.[3] ?? target?.[4];
  const props = properties(args.slice(target?.[0].length ?? 0));
  const name = (named === '3' ? 'remote' : named) ?? props?.get('name');
  const initial = name && actions.get(name);
  const actionType = props?.get('target');
  if (!props?.size || !name || !identifier.test(name) || operation === 'set' && (!named || !initial) ||
      operation === 'add' && initial || props.has('name') && props.get('name') !== name ||
      actionType !== undefined && !actionTypes.test(actionType)) {
    evidence.issue('syslog', 'Malformed or unsupported RouterOS logging action.', node);
    return;
  }
  const settings: Settings = initial || new Map();
  keep(settings, props, node, actionKeys);
  actions.set(name, settings);
}

function addLogging(evidence: FleetEvidence, actions: Map<string, Settings>): void {
  for (const [action, settings] of actions) {
    const remote = settings.get('remote');
    const target = settings.get('target')?.value.toLowerCase() ?? (actionTypes.test(action) ? action : undefined);
    if (remote?.value && target === undefined) {
      evidence.issue('syslog', 'Cannot resolve the type of a RouterOS remote logging action.', remote.node);
      continue;
    }
    if (!remote || !remote.value || target !== 'remote' ||
        ['0.0.0.0', '0:0:0:0:0:0:0:0'].includes(ipAddress(remote.value) ?? '')) continue;
    const vrf = vrfSetting(evidence, 'syslog', settings);
    const address = endpoint(remote.value, host, vrf);
    const protocol = settings.get('remote-protocol');
    const port = settings.get('remote-port');
    if (!address || protocol && !/^(?:udp|tcp)$/i.test(protocol.value) || port && !numberIn(port.value, 1, 65535)) {
      evidence.issue('syslog', 'Malformed or unsupported RouterOS remote logging destination.', remote.node,
        ...[protocol, port].flatMap((setting) => setting ? [setting.node] : []));
      continue;
    }
    const [name, ...scope] = address.split(' ');
    const transport = protocol?.value.toLowerCase() ?? 'udp';
    const nonDefault = transport !== 'udp' || port && Number(port.value) !== 514;
    const value = [name, ...(nonDefault ? [transport, ...(port ? [String(Number(port.value))] : [])] : []), ...scope].join(' ');
    for (const node of new Set([...settings.values()].map((entry) => entry.node))) evidence.add('syslog', node, value);
  }
}

/** Reads explicit RouterOS export declarations. Dynamic defaults and logging topic bindings are outside the comparison. */
export function extractRouterOS(document: ConfigDocument, evidence: FleetEvidence): void {
  const exportErrors = document.lines().flatMap((line, index) =>
    /^\uFEFF?[ \t]*#error exporting(?:[ \t]|$)/i.test(line) ? [document.startLine + index + 1] : []);
  if (exportErrors.length) {
    for (const dimension of consistencyDimensions(evidence.vendor)) {
      evidence.record(dimension, 'RouterOS reported an incomplete configuration export.', exportErrors);
    }
    return;
  }
  const enclosed = enclosedPath(document);
  if (enclosed) {
    evidence.unassessed('Capture contains a RouterOS path inside a script or multiline string.', enclosed);
    return;
  }
  const dns: Settings = new Map();
  const ntp: Settings = new Map();
  const ntpServers: Setting[] = [];
  const actions = new Map<string, Settings>([
    ['disk', new Map()], ['echo', new Map()], ['memory', new Map()], ['remote', new Map()],
  ]);
  let deviceHostname: string | undefined;
  let hostnameReliable = true;
  let hasPath = false;
  const orphaned: ConfigNode[] = [];

  for (const node of document.statements()) {
    const parent = document.enclosing(node);
    const absolute = splitPath(node.id);
    const parentPath = parent && splitPath(parent.id);
    const absoluteScope = absolute && !node.indent && (document.isTopLevel(node) ||
      parent && parentPath && !parentPath.command && document.isTopLevel(parent));
    if (absoluteScope) {
      hasPath = true;
      if (!absolute.command) continue;
    } else if (!absolute && document.isTopLevel(node) && /^(?::|(?:set|add|remove|enable|disable|unset|reset)\b)/i.test(node.id)) {
      orphaned.push(node);
    }
    const service = absolute?.path ?? (!parentPath?.command ? parentPath?.path : undefined);
    if (!service || !servicePath(service)) continue;

    const dimension = paths[service];
    const text = node.block || absolute && !absoluteScope || !absolute && (!parent || !document.isTopLevel(parent) || parent.indent)
      ? undefined : commandText(node);
    const command = text && (absolute ? splitPath(text)?.command : text);
    const match = command && verb.exec(command);
    const operation = match && match[1]!.toLowerCase();
    if (operation === 'print' || operation === 'export') continue;
    const args = match ? command!.slice(match[0].length).trimStart() : '';
    if (dimension === 'syslog' && (operation === 'add' || operation === 'set')) {
      loggingAction(evidence, actions, node, operation, args);
      continue;
    }
    const props = properties(args);
    const singleton = service === '/system identity' || service === '/ip dns' || service === '/system ntp client';
    if (!props?.size || operation !== (singleton ? 'set' : 'add')) {
      if (dimension === 'hostname') hostnameReliable = false;
      else evidence.issue(dimension, 'Malformed, misplaced or unsupported RouterOS service command.', node);
      continue;
    }

    if (service === '/system identity') {
      const value = props.get('name');
      if (!value || !/^[a-z\d](?:[a-z\d._-]{0,61}[a-z\d])?$/i.test(value) || value.includes('..') ||
          deviceHostname !== undefined && deviceHostname !== value) hostnameReliable = false;
      else deviceHostname = value;
    } else if (service === '/ip dns') {
      keep(dns, props, node, ['servers', 'use-doh-server', 'vrf']);
    } else if (service === '/system ntp client') {
      keep(ntp, props, node, ['servers', 'primary-ntp', 'secondary-ntp', 'server-dns-names', 'vrf']);
    } else if (service === '/system ntp client servers') {
      const address = props.get('address');
      const disabled = props.get('disabled');
      if (boolean(disabled) === true) continue;
      if (!address || disabled !== undefined && boolean(disabled) === undefined || props.has('vrf')) {
        evidence.issue('ntp', 'Malformed or unsupported RouterOS NTP server.', node);
      } else {
        ntpServers.push({ value: address, node });
      }
    } else if (service === '/radius') {
      addRadius(evidence, node, props);
    }
  }

  if (!hasPath) {
    evidence.unassessed('Capture contains no absolute RouterOS configuration paths.', document.firstStatement()!);
    return;
  }
  if (orphaned.length) {
    evidence.unassessed('Capture contains RouterOS commands with no reliable configuration path.', ...orphaned);
    return;
  }
  if (hostnameReliable && deviceHostname) evidence.hostname(deviceHostname);

  const doh = dns.get('use-doh-server');
  if (doh?.value) evidence.issue('dns', 'RouterOS DNS-over-HTTPS is outside the DNS endpoint format.', doh.node);
  addList(evidence, 'dns', dns.get('servers'), vrfSetting(evidence, 'dns', dns));

  const ntpVrf = vrfSetting(evidence, 'ntp', ntp);
  for (const key of ['servers', 'server-dns-names']) addList(evidence, 'ntp', ntp.get(key), ntpVrf);
  for (const key of ['primary-ntp', 'secondary-ntp']) {
    const setting = ntp.get(key);
    if (!setting?.value || setting.value === '0.0.0.0') continue;
    const value = endpoint(setting.value, ipAddress, ntpVrf);
    if (value) evidence.add('ntp', setting.node, value);
    else evidence.issue('ntp', 'Malformed or unsupported RouterOS NTP server.', setting.node);
  }
  for (const server of ntpServers) {
    const value = endpoint(server.value, host, ntpVrf);
    if (value) evidence.add('ntp', server.node, value);
    else evidence.issue('ntp', 'Malformed or unsupported RouterOS NTP server.', server.node);
  }
  addLogging(evidence, actions);
}
