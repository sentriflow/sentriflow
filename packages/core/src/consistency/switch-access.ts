import type { ConfigDocument } from '../engine/document';
import { hasControlChar } from '../parser/controlChars';
import { freeTextOf } from '../parser/freeText';
import { isEosLeaf } from '../parser/vendors/arista-eos';
import type { ConfigNode } from '../types/ConfigNode';
import { sshCipherName, sshMacName } from './access-values';
import { host, identifier, numberIn } from './endpoints';
import type { FleetEvidence } from './evidence';
import type { ConsistencyDimension, NoticeDimension } from './types';
import { lastSupportedVty } from './vty-issues';

type SwitchVendor = 'cisco-ios' | 'cisco-nxos' | 'arista-eos';
type Setting = { key: string; value: string };
type TimeoutScope = { label: string; first?: number; last?: number };

const banners: Record<SwitchVendor, Partial<Record<string, NoticeDimension>>> = {
  'cisco-ios': { login: 'loginBanner', motd: 'motdBanner', exec: 'execBanner' },
  'cisco-nxos': { motd: 'motdBanner' },
  'arista-eos': { login: 'loginBanner', motd: 'motdBanner' },
};

const authMethods = new Set(['enable', 'line', 'local', 'local-case', 'none']);
const authorizationMethods = new Set(['if-authenticated', 'local', 'local-case', 'none']);
const roles = /^(?:server|client)$/;
const snmpLevel = /^(?:noauth|auth|priv)$/;
const snmpAuth = /^(?:md5|sha|sha-?1|sha-?(?:224|256|384|512)|sha2-?(?:224|256|384|512))$/;
const snmpPrivacy = /^(?:des|3des|aes(?:-?(?:128|192|256))?)$/;

function boundedNotice(node: ConfigNode): boolean {
  const block = node.block;
  if (!block?.terminated || block.guessed || !block.delimiter || block.content !== 'text') return false;
  // The lexer retries an unclosed ^C delimiter as a lone caret. That
  // fallback cannot establish where the notice ends for consistency.
  return block.delimiter !== '^' || (node.rawText.slice(block.head.start - 1, block.head.start + 1) !== '^C' &&
    node.rawText[block.head.start] !== '\u0003');
}

function bannerBody(node: ConfigNode, vendor: SwitchVendor): string | undefined {
  const block = node.block;
  if (!block || !boundedNotice(node)) return undefined;
  const lines = node.rawText.split('\n');
  if (vendor === 'arista-eos') {
    if (block.end !== 'terminator' || block.delimiter !== 'EOF' || !/^[ \t]*EOF[ \t]*\r?$/.test(lines.at(-1) ?? '')) return undefined;
  } else {
    if (block.end !== 'delimiter') return undefined;
    const rest = (lines.at(-1) ?? '').slice(block.tailEnd ?? block.head.end);
    const delimiter = block.delimiter === '^C' && rest.startsWith('\u0003') ? '\u0003' : block.delimiter;
    if (!rest.startsWith(delimiter) || !/^[ \t]*\r?$/.test(rest.slice(delimiter.length))) return undefined;
  }
  const body = freeTextOf(node);
  return body === undefined || hasControlChar(body) ? undefined : body;
}

/** Verify the lexer did not discard syntax or merge a quoted and unquoted word. */
function statementWords(node: ConfigNode, allowQuoted: boolean): string[] | undefined {
  const raw = node.rawText.replace(/\r$/, '');
  let previous = 0;
  for (const word of node.words) {
    const gap = raw.slice(previous, word.start);
    const spelling = raw.slice(word.start, word.end);
    if ((previous === 0 ? !/^[ \t]*$/.test(gap) : !/^[ \t]+$/.test(gap)) || !word.text) return undefined;
    if (word.quoted ? !allowQuoted || !/^(?:"[^"\\]+"|'[^'\\]+')$/.test(spelling)
      : spelling !== word.text || /[\\'"]/.test(spelling) || /^[!#]/.test(spelling)) return undefined;
    previous = word.end;
  }
  if (hasControlChar(raw) || /[\r\n]/.test(raw) || !/^[ \t]*$/.test(raw.slice(previous))) return undefined;
  // Quoted SNMP tokens may be credentials or names, never syntax keywords.
  return node.words.map((word) => word.quoted ? `\0${word.text}` : word.text);
}

function sshSetting(vendor: SwitchVendor, dimension: ConsistencyDimension, words: string[]): Setting | undefined {
  const args = words.map((word) => word.toLowerCase());
  if (dimension === 'sshVersion') {
    const version = args[3];
    return args.length === 4 && (version === '1' || version === '2')
      ? { key: 'server', value: `server ${version}` } : undefined;
  }
  if (vendor === 'cisco-nxos' && args[1] === 'cipher-mode') {
    const mode = args[2];
    return args.length === 3 && (mode === 'weak' || mode === 'strong')
      ? { key: 'server mode', value: `server mode ${mode}` } : undefined;
  }
  const role = vendor === 'cisco-ios' ? args[2]! : 'server';
  const algorithms = args.slice(vendor === 'cisco-ios' ? 5 : vendor === 'cisco-nxos' ? 2 : 1);
  const supported = dimension === 'sshCiphers' ? sshCipherName : sshMacName;
  const all = vendor === 'cisco-nxos' && algorithms.length === 1 && algorithms[0] === 'all';
  if (!roles.test(role) || !algorithms.length || new Set(algorithms).size !== algorithms.length ||
      (!all && !algorithms.every(supported))) return undefined;
  return { key: role, value: [role, ...algorithms].join(' ') };
}

function aaaSetting(vendor: SwitchVendor, words: string[]): Setting | undefined {
  const authentication = words[1]?.toLowerCase() === 'authentication';
  const context = words[2]?.toLowerCase();
  if (!context) return undefined;
  if (!authentication && vendor === 'cisco-ios' && context === 'config-commands') return undefined;
  let at = 3;
  const scope = [context];
  if (!authentication && context === 'commands' && vendor !== 'cisco-nxos') {
    const level = words[at]?.toLowerCase();
    if (numberIn(level, 0, 15)) scope.push(String(Number(words[at++])));
    else if (vendor === 'arista-eos' && level === 'all') scope.push(words[at++]!.toLowerCase());
    else if (vendor === 'cisco-ios') return undefined;
  }
  const list = words[at++];
  if (!list || !identifier.test(list)) return undefined;
  const listKeyword = list.toLowerCase();
  if (vendor === 'cisco-nxos' && listKeyword !== 'default' && listKeyword !== 'console') return undefined;
  scope.push(listKeyword === 'default' || vendor !== 'cisco-ios' && listKeyword === 'console' ? listKeyword : list);
  if (at === words.length) return undefined;
  const methods: string[] = [];
  for (; at < words.length; at++) {
    const method = words[at]!.toLowerCase();
    if (method === 'group') {
      const group = words[++at];
      if (!group || (!identifier.test(group) && group.toLowerCase() !== 'tacacs+')) return undefined;
      methods.push(`group ${/^(?:radius|tacacs\+)$/i.test(group) ? group.toLowerCase() : group}`);
    } else if ((authentication ? authMethods : authorizationMethods).has(method)) {
      methods.push(method);
    } else return undefined;
  }
  const key = scope.join(' ');
  return { key, value: `${key} ${methods.join(' ')}` };
}

function lineScope(header: string, vendor: SwitchVendor): TimeoutScope | undefined {
  const match = /^line (vty|con(?:sole)?)(?: (\d+)(?: (\d+))?)?$/i.exec(header);
  if (!match) return undefined;
  const label = match[1]!.toLowerCase() === 'vty' ? 'vty' : 'console';
  if (vendor === 'cisco-nxos') return match[1]?.toLowerCase() !== 'con' && !match[2] ? { label } : undefined;
  const last = match[3] ?? match[2];
  if (!numberIn(match[2], 0, lastSupportedVty) || !numberIn(last, Number(match[2]), lastSupportedVty) ||
      (label === 'console' && match[3] !== undefined)) return undefined;
  return { label, first: Number(match[2]), last: Number(last) };
}

function timeout(vendor: SwitchVendor, words: string[]): string | undefined {
  const [command, minutes, extra] = words.map((word) => word.toLowerCase());
  if (!numberIn(minutes, 0, 525600) || words.length > 3) return undefined;
  let seconds = Number(minutes) * 60;
  if (extra !== undefined) {
    if (command === 'session-timeout' && vendor === 'cisco-ios' && extra === 'output') return `${seconds}s output`;
    if (command !== 'exec-timeout' || vendor === 'cisco-nxos' || !numberIn(extra, 0, 59)) return undefined;
    seconds += Number(extra);
  }
  return `${seconds}s`;
}

function snmpVersion(value: string | undefined): string | undefined {
  switch (value?.toLowerCase()) {
    case '1': case 'v1': return 'v1';
    case '2c': case 'v2c': return 'v2c';
    case '3': case 'v3': return 'v3';
    default: return undefined;
  }
}

function snmpOptions(args: string[], allowed: RegExp, vendor: SwitchVendor): boolean {
  for (let i = 0; i < args.length; i++) {
    const option = args[i]!.toLowerCase();
    if (!allowed.test(option)) return false;
    let value = args[++i];
    if (option === 'access' && value?.toLowerCase() === 'ipv6') {
      value = args[++i];
      // IOS may append a final IPv4 ACL after the IPv6 ACL (as in snmpReferences).
      const ipv4 = args[i + 1];
      if (vendor === 'cisco-ios' && i + 2 === args.length && ipv4 && !allowed.test(ipv4.toLowerCase())) {
        if (!identifier.test(ipv4)) return false;
        i++;
      }
    }
    if (!value || !identifier.test(value)) return false;
  }
  return true;
}

function snmpUser(vendor: SwitchVendor, identity: string, args: string[]): Setting | undefined {
  const key = `user ${identity}`;
  if (vendor === 'cisco-nxos' && args.length === 1 && args[0]?.toLowerCase() === 'enforcepriv') {
    return { key: `privacy ${identity}`, value: 'user v3 enforce-privacy' };
  }
  if (!identifier.test(args.shift() ?? '')) return undefined;
  if (vendor !== 'cisco-nxos') {
    if (args[0]?.toLowerCase() === 'remote') {
      if (!host(args.splice(0, 2)[1] ?? '')) return undefined;
      if (args[0]?.toLowerCase() === 'udp-port' && !numberIn(args.splice(0, 2)[1], 1, 65535)) return undefined;
    }
    if (args.shift()?.toLowerCase() !== 'v3') return undefined;
  }
  if (args[0]?.toLowerCase() === 'encrypted') args.shift();
  let level = 'noauth';
  if (args[0]?.toLowerCase() === 'auth') {
    const [, algorithm, secret] = args.splice(0, 3);
    if (!snmpAuth.test(algorithm?.toLowerCase() ?? '') || secret === undefined) return undefined;
    level = 'auth';
  }
  if (level === 'auth' && args[0]?.toLowerCase() === 'priv') {
    const [, algorithm] = args.splice(0, 2);
    if (!snmpPrivacy.test(algorithm?.toLowerCase() ?? '')) return undefined;
    if (algorithm?.toLowerCase() === 'aes' && /^(?:128|192|256)$/.test(args[0] ?? '')) args.shift();
    if (args.shift() === undefined) return undefined;
    level = 'priv';
  }
  if (vendor === 'cisco-nxos' && args[0]?.toLowerCase() === 'localizedkey') args.shift();
  if (!snmpOptions(args, /^(?:access|use-acl|use-ipv4acl|use-ipv6acl)$/, vendor)) return undefined;
  return { key, value: `user v3 ${level}` };
}

function snmpSetting(vendor: SwitchVendor, words: string[]): Setting | undefined {
  const option = words[1]?.toLowerCase();
  if (option === 'globalenforcepriv') {
    return vendor === 'cisco-nxos' && words.length === 2 ? { key: option, value: 'v3 enforce-privacy' } : undefined;
  }
  const [, , identity, ...args] = words;
  if (!identity) return undefined;
  const key = `${option} ${identity}`;
  if (option === 'community') {
    if (vendor === 'cisco-nxos') {
      if (!snmpOptions(args, /^(?:group|use-acl|use-ipv4acl|use-ipv6acl)$/, vendor)) return undefined;
    } else {
      if (args[0]?.toLowerCase() === 'view' && !identifier.test(args.splice(0, 2)[1] ?? '')) return undefined;
      if (/^(?:ro|rw)$/i.test(args[0] ?? '')) args.shift();
      if (args[0]?.toLowerCase() === 'ipv6' && !identifier.test(args.splice(0, 2)[1] ?? '')) return undefined;
      if (args.length > 1 || (args[0] && !identifier.test(args[0]))) return undefined;
    }
    return { key, value: 'community v1/v2c' };
  }
  if (option === 'group') {
    const version = snmpVersion(args.shift());
    const level = version === 'v3' ? args.shift()?.toLowerCase() : undefined;
    if (!version || (version === 'v3' && !snmpLevel.test(level ?? '')) ||
        !snmpOptions(args, /^(?:read|write|notify|access|context|match)$/, vendor)) return undefined;
    return { key, value: `group ${version}${level ? ` ${level}` : ''}` };
  }
  if (option === 'user') return snmpUser(vendor, identity, args);
  if (option !== 'host' || !host(identity)) return undefined;
  if (args[0]?.toLowerCase() === 'vrf' && !identifier.test(args.splice(0, 2)[1] ?? '')) return undefined;
  const delivery = /^(?:traps|informs)$/i.test(args[0] ?? '') ? args.shift()!.toLowerCase() : '';
  if (args.shift()?.toLowerCase() !== 'version') return undefined;
  const version = snmpVersion(args.shift());
  const level = version === 'v3' ? args.shift()?.toLowerCase() : undefined;
  if (!version || (version === 'v3' && !snmpLevel.test(level ?? '')) || args.shift() === undefined) return undefined;
  if (args[0]?.toLowerCase() === 'udp-port' && !numberIn(args.splice(0, 2)[1], 1, 65535)) return undefined;
  if (!args.every((notification) => identifier.test(notification))) return undefined;
  return { key: `${key} ${delivery}`, value: `host ${version}${level ? ` ${level}` : ''}` };
}

function globalSetting(vendor: SwitchVendor, command: string, reset: boolean): ConsistencyDimension | undefined {
  if (vendor === 'cisco-ios') {
    if (/^ip ssh version(?: |$)/.test(command)) return 'sshVersion';
    if (/^ip ssh (?:client|server) algorithm encryption(?: |$)/.test(command)) return 'sshCiphers';
    if (/^ip ssh (?:client|server) algorithm mac(?: |$)/.test(command)) return 'sshMacs';
  }
  if (vendor === 'cisco-nxos') {
    if (/^ssh (?:ciphers|cipher-mode)(?: |$)/.test(command)) return 'sshCiphers';
    if (/^ssh macs(?: |$)/.test(command)) return 'sshMacs';
  }
  if (/^aaa authentication (?:login|enable)(?: |$)/.test(command)) return 'aaaAuthentication';
  if (/^aaa authorization (?:exec|commands|config-commands)(?: |$)/.test(command)) return 'aaaAuthorization';
  if (/^snmp-server(?:$| (?:community|group|user|globalenforcepriv)(?: |$))/.test(command) ||
      /^snmp-server host \S+(?: vrf \S+)?(?: (?:informs|traps))? version(?: |$)/.test(command) ||
      reset && /^snmp-server host(?: |$)/.test(command)) return 'snmpSecurity';
  return undefined;
}

/** A literal section delimiter can disambiguate a root projected from a flat stanza. */
function separated(document: ConfigDocument, previous: ConfigNode | undefined, node: ConfigNode): boolean {
  if (!previous || node.indent || previous.loc.endLine + 1 >= node.loc.startLine) return false;
  const table = document.lineTable();
  if (!table) return false;
  const lines = document.lines();
  for (let line = node.loc.startLine - 1; line > previous.loc.endLine && line >= table.first; line--) {
    const kind = table.kind(line);
    if (kind !== 'comment' && kind !== 'blank') return false;
    if (kind === 'comment' && /^!\r?$/.test(lines[line - table.first] ?? '')) return true;
  }
  return false;
}

/** EOS can place a following root under a one-line AAA declaration. */
function leafSection(document: ConfigDocument, node: ConfigNode): boolean {
  return document.vendor?.id === 'arista-eos' && node.type === 'section' &&
    (isEosLeaf(node.id, document.vendor) || /^aaa (?:authentication|authorization) /i.test(node.id)) &&
    node.children.every((child) => !child.indent && child.placedBy === 'schema' && !child.block);
}

function timeoutScope(document: ConfigDocument, node: ConfigNode, vendor: SwitchVendor): TimeoutScope | undefined {
  const parent = document.enclosing(node);
  if (!parent || !document.isTopLevel(parent) || parent.indent || parent.lexicalScope !== undefined ||
      parent.placedBy || !statementWords(parent, false) || node.block || node.children.length ||
      node.lexicalScope !== undefined || node.indent <= parent.indent || node.placedBy) return undefined;
  const mode = parent.id.toLowerCase();
  if (node.words[0]?.text.toLowerCase() === 'idle-timeout' || /^(?:no|default) idle-timeout\b/i.test(node.id)) {
    return vendor === 'arista-eos' && /^management (?:console|ssh)$/.test(mode)
      ? { label: mode.slice('management '.length) } : undefined;
  }
  return lineScope(mode, vendor);
}

function validTimeoutValue(vendor: SwitchVendor, value: string): boolean {
  const match = /^(vty|console|ssh)(?: (0|[1-9]\d?)(?:-([1-9]\d?))?)? (exec-timeout|session-timeout|absolute-timeout|idle-timeout) (0|[1-9]\d{0,7})s( output)?$/.exec(value);
  if (!match) return false;
  const [, mode, first, last, command, rawSeconds, output] = match;
  const seconds = Number(rawSeconds);
  const subminute = vendor !== 'cisco-nxos' && command === 'exec-timeout';
  if (seconds > 525600 * 60 + (subminute ? 59 : 0) || !subminute && seconds % 60 !== 0 ||
      output && !(vendor === 'cisco-ios' && command === 'session-timeout')) return false;
  if (command === 'idle-timeout') return vendor === 'arista-eos' && !first && (mode === 'ssh' || mode === 'console');
  if (mode === 'ssh' || last && Number(last) <= Number(first)) return false;
  const header = ['line', mode, first, last].filter(Boolean).join(' ');
  return lineScope(header, vendor) !== undefined;
}

/** Use exactly the same scope as the capture reader, including level and named lists. */
export function switchAaaScope(
  vendor: SwitchVendor, dimension: 'aaaAuthentication' | 'aaaAuthorization', value: string,
): string | undefined {
  if (vendor === 'cisco-ios' && dimension === 'aaaAuthorization' && /^config-commands (?:enabled|disabled)$/.test(value)) {
    return 'config-commands';
  }
  const kind = dimension === 'aaaAuthentication' ? 'authentication' : 'authorization';
  const words = ['aaa', kind, ...value.split(' ')];
  if (globalSetting(vendor, words.join(' ').toLowerCase(), false) !== dimension) return undefined;
  const setting = aaaSetting(vendor, words);
  return setting?.value === value ? setting.key : undefined;
}

/** Checks the canonical, credential-free values accepted in fleet policy. */
export function validSwitchAccessValue(vendor: SwitchVendor, dimension: ConsistencyDimension, value: string): boolean {
  if (dimension === 'sshVersion') return vendor === 'cisco-ios' && /^(?:server 1|server 2)$/.test(value);
  if (dimension === 'sshCiphers' || dimension === 'sshMacs') {
    const [role, ...algorithms] = value.split(' ');
    if (!role) return false;
    const kind = dimension === 'sshCiphers' ? 'encryption' : 'mac';
    const words = vendor === 'cisco-ios' ? ['ip', 'ssh', role, 'algorithm', kind, ...algorithms]
      : vendor === 'arista-eos' ? [kind, ...algorithms]
        : kind === 'encryption' && algorithms[0] === 'mode' ? ['ssh', 'cipher-mode', ...algorithms.slice(1)]
          : ['ssh', kind === 'encryption' ? 'ciphers' : 'macs', ...algorithms];
    return sshSetting(vendor, dimension, words)?.value === value;
  }
  if (dimension === 'aaaAuthentication' || dimension === 'aaaAuthorization') {
    return switchAaaScope(vendor, dimension, value) !== undefined;
  }
  if (dimension === 'sessionTimeout') return validTimeoutValue(vendor, value);
  if (dimension === 'snmpSecurity') {
    return /^(?:community v1\/v2c|(?:group|host) (?:v1|v2c)|(?:group|host|user) v3 (?:noauth|auth|priv))$/.test(value) ||
      vendor === 'cisco-nxos' && /^(?:user )?v3 enforce-privacy$/.test(value);
  }
  return false;
}

/** Reads native management settings. True means legacy extractors must skip the obscured capture. */
export function extractSwitchAccess(document: ConfigDocument, evidence: FleetEvidence): boolean {
  const vendor = evidence.vendor;
  if (vendor !== 'cisco-ios' && vendor !== 'cisco-nxos' && vendor !== 'arista-eos') return false;
  const recorded = new Map<string, { value: string; node: ConfigNode }>();
  const confirmedLeaves = new Set<ConfigNode>();
  let previous: ConfigNode | undefined;
  let closedScope = false;
  let unbounded: ConfigNode | undefined;
  let legacyObscured = false;

  const record = (dimension: ConsistencyDimension, node: ConfigNode, setting: Setting): void => {
    const key = `${dimension} ${setting.key}`;
    const earlier = recorded.get(key);
    if (earlier && earlier.value !== setting.value) {
      evidence.issue(dimension, 'Conflicting management settings for the same scope.', earlier.node, node);
    } else if (!earlier) recorded.set(key, { value: setting.value, node });
    evidence.add(dimension, node, setting.value);
  };

  for (const node of document.statements()) {
    if (unbounded && !legacyObscured) {
      // The endpoint extractors also receive this parse, where the lexer may
      // have returned a notice body as apparent configuration statements.
      for (const dimension of ['ntp', 'dns', 'syslog', 'aaa', 'managementAcl'] as const) {
        evidence.issue(dimension, 'An unbounded notice obscures the remaining configuration.', unbounded, node);
      }
      legacyObscured = true;
    }
    if (separated(document, previous, node)) closedScope = true;
    const top = document.isTopLevel(node);
    const parent = document.enclosing(node);
    const detached = parent && confirmedLeaves.has(parent) && node.placedBy === 'schema' &&
      (previous === parent || previous && confirmedLeaves.has(previous));
    const lexical = node.lexicalScope;
    const lexicalLeaf = typeof lexical === 'number' && previous && confirmedLeaves.has(previous) &&
      node.loc.startLine + lexical === previous.loc.startLine;
    const global = !node.indent && (lexical === undefined || lexicalLeaf) && (detached || top &&
      (!document.uncertainTopLevel(node) || closedScope && !node.placedBy || document.hasGlobalBoundary(node) ||
        previous && confirmedLeaves.has(previous) && !node.placedBy));
    if (top && (node.type === 'section' || node.placedBy)) closedScope = false;
    const id = node.id.toLowerCase();
    const command = id.replace(/^(?:no|default) /, '');
    const reset = command !== id;
    const bannerKind = /^banner ([^ ]+)(?: |$)/.exec(command)?.[1];
    const banner = bannerKind && Object.hasOwn(banners[vendor], bannerKind) ? banners[vendor][bannerKind] : undefined;
    if (banner) {
      if (unbounded) evidence.issue(banner, 'A previous unbounded notice obscures this declaration.', unbounded, node);
      else if (!global || node.children.length) evidence.issue(banner, 'Ambiguous notice placement.', node);
      else if (reset) evidence.issue(banner, 'The notice declaration is negated or reset.', node);
      else {
        const body = bannerBody(node, vendor);
        if (body === undefined) evidence.issue(banner, 'Malformed or unterminated notice declaration.', node);
        else evidence.notice(banner, node, body);
      }
    }
    if (!reset && !unbounded && (banner || node.block && /^banner(?: |$)/.test(command)) && !boundedNotice(node)) unbounded = node;
    previous = node;
    if (banner || node.block) continue;

    if (reset && command === 'aaa new-model' && vendor === 'cisco-ios') {
      evidence.issue('aaaAuthentication', 'AAA is negated or reset.', node);
      evidence.issue('aaaAuthorization', 'AAA is negated or reset.', node);
      continue;
    }
    if (reset && vendor === 'arista-eos' && /^management (?:ssh|console)$/.test(command)) {
      if (command === 'management ssh') {
        evidence.issue('sshCiphers', 'SSH management is negated or reset.', node);
        evidence.issue('sshMacs', 'SSH management is negated or reset.', node);
      }
      evidence.issue('sessionTimeout', 'Management session settings are negated or reset.', node);
      continue;
    }
    const inEosSsh = vendor === 'arista-eos' && document.ancestors(node)?.some((ancestor) => /^management ssh(?: |$)/i.test(ancestor.id));
    const eosCipher = inEosSsh && /^cipher(?: |$)/.test(command);
    const eosMac = inEosSsh && /^mac(?: |$)/.test(command);
    const lineTime = /^(?:exec-timeout|session-timeout|absolute-timeout)(?: |$)/.test(command) &&
      (!parent || !node.indent || document.ancestors(node)?.some((ancestor) => /^line (?:vty|con(?:sole)?)(?: |$)/i.test(ancestor.id)));
    const time = lineTime ||
      vendor === 'arista-eos' && /^idle-timeout(?: |$)/.test(command) &&
      document.ancestors(node)?.some((ancestor) => /^management (?:ssh|console)(?: |$)/i.test(ancestor.id));
    const lineReset = reset && /^line (?:vty|con(?:sole)?)(?: |$)/.test(command);
    const dimension = eosCipher ? 'sshCiphers' : eosMac ? 'sshMacs' : time || lineReset ? 'sessionTimeout'
      : globalSetting(vendor, command, reset);
    const leaf = leafSection(document, node);
    if (global && leaf) {
      confirmedLeaves.add(node);
      closedScope = true;
    }
    if (!dimension) continue;
    if (!time && !eosCipher && !eosMac && !top && node.indent) continue;
    if (unbounded) {
      evidence.issue(dimension, 'An unbounded notice obscures this declaration.', unbounded, node);
      continue;
    }
    const scope = time ? timeoutScope(document, node, vendor) : undefined;
    const insideSsh = (eosCipher || eosMac) && parent && /^management ssh$/i.test(parent.id) &&
      document.isTopLevel(parent) && !parent.indent && !parent.placedBy && parent.lexicalScope === undefined &&
      node.indent > parent.indent && !node.placedBy && node.lexicalScope === undefined;
    if (!(time ? scope : eosCipher || eosMac ? insideSsh : global) || node.children.length && !leaf && !lineReset) {
      evidence.issue(dimension, 'Ambiguous placement of a management setting.', node);
      continue;
    }
    // IOS has an independent configuration-command authorization toggle.
    if (vendor === 'cisco-ios' && command === 'aaa authorization config-commands' && !id.startsWith('default ')) {
      if (!statementWords(node, false)) evidence.issue(dimension, 'Malformed configuration-command authorization toggle.', node);
      else record(dimension, node, { key: 'config-commands', value: `config-commands ${reset ? 'disabled' : 'enabled'}` });
      continue;
    }
    if (reset) {
      evidence.issue(dimension, 'A management setting is negated or reset.', node);
      continue;
    }
    const words = statementWords(node, dimension === 'snmpSecurity');
    let setting: Setting | undefined;
    if (words) {
      if (scope) {
        const value = timeout(vendor, words);
        if (value !== undefined) {
          const commandName = words[0]!.toLowerCase();
          const range = scope.first === undefined ? '' : scope.first === scope.last
            ? ` ${scope.first}` : ` ${scope.first}-${scope.last}`;
          const key = `${scope.label}${range} ${commandName}`;
          setting = { key, value: `${key} ${value}` };
          if (scope.first !== undefined) {
            for (let line = scope.first; line <= scope.last!; line++) {
              const lineKey = `timeout ${scope.label} ${line} ${commandName}`;
              const earlier = recorded.get(lineKey);
              if (earlier && earlier.value !== value) {
                evidence.issue(dimension, 'Conflicting management timeouts for overlapping line ranges.', earlier.node, node);
              } else if (!earlier) recorded.set(lineKey, { value, node });
            }
          }
        }
      } else if (dimension === 'snmpSecurity') setting = snmpSetting(vendor, words);
      else if (dimension === 'aaaAuthentication' || dimension === 'aaaAuthorization') setting = aaaSetting(vendor, words);
      else setting = sshSetting(vendor, dimension, words);
    }
    if (setting) record(dimension, node, setting);
    else evidence.issue(dimension, 'Malformed or unsupported management setting.', node);
  }
  return legacyObscured;
}
