import type { ConfigDocument } from '../engine/document';
import { isValidIPv4, isValidIPv6, normalizeIPv6 } from '../ip/extractor';
import type { ConfigNode } from '../types/ConfigNode';
import type { ConsistencyDimension, ConsistencyProfile } from './types';
import { collectVtyIssues, lastSupportedVty, type VtyEvidence, type VtySpan } from './vty-issues';

type Evidence = { values: Set<string>; lines: Set<number> };
type AddEvidence = (node: ConfigNode, values: string[]) => void;
type AddIssue = (reason: string, ...nodes: ConfigNode[]) => void;

export const identifier = /^[a-z\d_][a-z\d_.-]{0,127}$/i;
const hostLabel = /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i;
const interfaceName = /^[a-z][a-z\d./_-]{0,63}$/i;

export function ipAddress(value: string): string | undefined {
  if (isValidIPv4(value)) return value;
  if (/^[a-f\d:]+$/i.test(value) && isValidIPv6(value)) return normalizeIPv6(value);
  return undefined;
}

export function host(value: string): string | undefined {
  const address = ipAddress(value);
  if (address) return address;
  const name = value.toLowerCase().replace(/\.$/, '');
  if (name.length > 253 || !/[a-z]/.test(name) || !name.split('.').every((part) => hostLabel.test(part))) return undefined;
  return name;
}

export function numberIn(value: string | undefined, minimum: number, maximum: number): boolean {
  return value !== undefined && /^\d{1,10}$/.test(value) && +value >= minimum && +value <= maximum;
}

function scoped(endpoint: string, vrf: string | undefined): string {
  return vrf ? `${endpoint} vrf ${vrf}` : endpoint;
}

function ntp(args: string[]): string[] | undefined {
  let vrf: string | undefined;
  if (args[0]?.toLowerCase() === 'vrf') {
    [, vrf] = args.splice(0, 2);
    if (!vrf || !identifier.test(vrf)) return undefined;
  }
  const endpoint = host(args.shift() ?? '');
  if (!endpoint) return undefined;
  const seen = new Set<string>();
  for (let i = 0; i < args.length; i++) {
    const option = args[i]!.toLowerCase();
    if (seen.has(option)) return undefined;
    seen.add(option);
    if (option === 'prefer' || option === 'burst' || option === 'iburst') continue;
    const value = args[++i];
    if (option === 'version' && numberIn(value, 1, 4)) continue;
    if (option === 'key' && numberIn(value, 1, 65535)) continue;
    if (option === 'source' && value && interfaceName.test(value)) continue;
    return undefined;
  }
  return [scoped(endpoint, vrf)];
}

function dns(args: string[]): string[] | undefined {
  let vrf: string | undefined;
  if (args[0]?.toLowerCase() === 'vrf') {
    [, vrf] = args.splice(0, 2);
    if (!vrf || !identifier.test(vrf)) return undefined;
  }
  const endpoints = args.map(ipAddress);
  return endpoints.length && endpoints.every((endpoint): endpoint is string => endpoint !== undefined)
    ? endpoints.map((endpoint) => scoped(endpoint, vrf))
    : undefined;
}

function syslog(args: string[], classic: boolean): string[] | undefined {
  const ipv6 = !classic && args[0]?.toLowerCase() === 'ipv6';
  if (ipv6) args.shift();
  const endpoint = host(args.shift() ?? '');
  if (!endpoint || (ipv6 && !endpoint.includes(':'))) return undefined;
  if (endpoint === '0.0.0.0' || endpoint === '0:0:0:0:0:0:0:0') return undefined;
  if (classic) return args.length ? undefined : [endpoint];
  let vrf: string | undefined;
  let transport: string | undefined;
  let port: number | undefined;
  for (let i = 0; i < args.length; i++) {
    const option = args[i]!.toLowerCase();
    const value = args[++i];
    if (option === 'vrf' && !vrf && value && identifier.test(value)) {
      vrf = value;
    } else if (option === 'transport' && !transport && /^(tcp|udp)$/i.test(value ?? '')) {
      transport = value!.toLowerCase();
      if (args[i + 1]?.toLowerCase() === 'port') {
        const configuredPort = args[i + 2];
        if (!numberIn(configuredPort, 1, 65535)) return undefined;
        port = Number(configuredPort);
        i += 2;
      }
    } else {
      return undefined;
    }
  }
  const destination = !transport || (transport === 'udp' && (port === undefined || port === 514))
    ? endpoint
    : [endpoint, transport, port].filter((part) => part !== undefined).join(' ');
  return [scoped(destination, vrf)];
}

function inlineAaaEndpoint(protocol: string, endpoint: string, options: ConfigNode['words']): string[] | undefined {
  const keyIndex = options.findIndex((option) => !option.quoted && option.text.toLowerCase() === 'key');
  if (keyIndex !== -1) {
    const key = options[keyIndex + 1];
    if (!key?.text) return undefined;
    const secretIndex = keyIndex + (!key.quoted && /^[067]$/.test(key.text) ? 2 : 1);
    if (secretIndex !== options.length - 1 || !options[secretIndex]?.text) return undefined;
    options = options.slice(0, keyIndex);
  }
  if (options.some((option) => option.quoted)) return undefined;
  return aaaEndpoint(protocol, endpoint, options.map((option) => option.text), true);
}

/** Only port values enter evidence. Inline key suffixes are handled before this step. */
export function aaaEndpoint(protocol: string, endpoint: string, options: string[], inline: boolean): string[] | undefined {
  const numeric = new Map<string, number>();
  let singleConnection = false;
  for (let i = 0; i < options.length; i++) {
    const option = options[i]!.toLowerCase();
    if (inline && protocol === 'tacacs+' && option === 'single-connection' && !singleConnection) {
      singleConnection = true;
      continue;
    }
    const value = options[++i];
    const port = protocol === 'radius' ? option === 'auth-port' || option === 'acct-port' : option === 'port';
    const tuning = inline && (option === 'timeout' || (protocol === 'radius' && option === 'retransmit'));
    if ((!port && !tuning) || numeric.has(option) || !numberIn(value, port ? 1 : 0, 65535)) return undefined;
    numeric.set(option, Number(value));
  }
  const suffix = ['port', 'auth-port', 'acct-port'].flatMap((name) => {
    const value = numeric.get(name);
    return value === undefined ? [] : [name, String(value)];
  });
  return [[protocol, endpoint, ...suffix].join(' ')];
}

const ntpPrefix = /^ntp server(?: |$)/i;
const dnsPrefix = /^ip name-server(?: |$)/i;
const syslogHostPrefix = /^logging host(?: |$)/i;
const legacyAaaPrefix = /^(tacacs|radius)-server host(?: |$)/i;
const namedAddressPrefix = /^(?:(?:no|default) )?address(?: |$)/i;
const namedAaaPrefix = /^(tacacs|radius) server(?: |$)/i;
const aaaGroupPrefix = /^aaa group server (?:tacacs\+|radius)(?: |$)/i;
const anyAaaGroup = /^(?:(?:no|default) )?aaa group server(?: |$)/i;
const serverPrivatePrefix = /^server-private(?: |$)/i;
const hostnamePrefix = /^(?:(?:no|default) )?hostname(?: |$)/i;
const hostnameLine = /^hostname[ \t]+([a-z\d](?:[a-z\d._-]{0,61}[a-z\d])?)[ \t]*\r?$/i;
const vtyPrefix = /^line vty(?: |$)/i;
const accessClassPrefix = /^(?:ipv6 |ip )?access-class(?: |$)/i;
const outboundAccessClass = /^(?:ipv6 |ip )?access-class [^ ]+ out(?: |$)/i;

function classicSyslog(command: string): boolean {
  // The address-only spelling overlaps other logging commands. Restrict it to
  // IP addresses and dotted DNS names so commands such as "logging buffered"
  // cannot become endpoints.
  const first = /^logging ([^ ]+)/i.exec(command)?.[1];
  return !!first && (first.includes('.') || first.includes(':') || /^\d/.test(first));
}

function dimensionOf(command: string): ConsistencyDimension | undefined {
  if (ntpPrefix.test(command)) return 'ntp';
  if (dnsPrefix.test(command)) return 'dns';
  if (syslogHostPrefix.test(command) || classicSyslog(command)) return 'syslog';
  if (legacyAaaPrefix.test(command) || namedAaaPrefix.test(command) ||
      aaaGroupPrefix.test(command) || serverPrivatePrefix.test(command)) return 'aaa';
  if (vtyPrefix.test(command)) return 'managementAcl';
  return undefined;
}

function explicitChild(parent: ConfigNode, child: ConfigNode): boolean {
  return child.placedBy === undefined && child.indent > parent.indent && !child.block;
}

function privateAaa(document: ConfigDocument, node: ConfigNode, add: AddEvidence, issue: AddIssue): void {
  const ancestors = document.ancestors(node);
  const group = ancestors?.find(parent => anyAaaGroup.test(parent.id));
  // Ignore lookalikes in unrelated blocks. Never infer a protocol from a nearby group.
  if (!group && !document.isTopLevel(node) &&
      !ancestors?.some(parent => /^(?:(?:no|default) )?aaa(?: |$)/i.test(parent.id))) return;
  if (!group || !document.isTopLevel(group) || document.enclosing(node) !== group ||
      !explicitChild(group, node) || node.children.length) {
    issue('Ambiguous placement of server-private. Check indentation under the AAA group.', node);
    return;
  }
  const match = /^aaa group server (tacacs\+|radius) [a-z\d_][a-z\d_+.-]{0,127}$/i.exec(group.id);
  if (!match || group.type !== 'section' || group.indent || document.uncertainTopLevel(group) ||
      group.words.length !== 5 || group.words.some(word => word.quoted)) {
    issue('Unsupported or ambiguous AAA group for server-private.', node);
    return;
  }
  if (/^(?:no|default) /i.test(node.id)) {
    issue('AAA server-private is negated or reset.', node);
    return;
  }
  const [, address, ...options] = node.words;
  const endpoint = address && !address.quoted && ipAddress(address.text);
  if (!endpoint) {
    issue('Malformed server-private address. Check the IP address under the AAA group.', node);
    return;
  }
  const values = inlineAaaEndpoint(match[1]!.toLowerCase(), endpoint, options);
  if (values) add(node, values);
  else issue('Malformed or unsupported server-private option.', node);
}

function namedAaa(node: ConfigNode, protocol: string, add: AddEvidence, issue: AddIssue): void {
  if (node.type !== 'section' || node.words.length !== 3 || !identifier.test(node.words[2]?.text ?? '') ||
      node.words[2]?.quoted) {
    issue('Unsupported named AAA server declaration.', node);
    return;
  }
  const addresses = node.children.filter((child) => namedAddressPrefix.test(child.id));
  const address = addresses[0];
  if (!address) {
    issue('Named AAA server has no address declaration.', node);
    return;
  }
  if (addresses.length > 1) {
    for (const repeated of addresses) issue('Named AAA server has repeated address declarations.', repeated);
    return;
  }
  if (!explicitChild(node, address) || address.children.length) {
    issue('Ambiguous placement of a named AAA server address.', address);
    return;
  }
  if (/^(?:no|default) /i.test(address.id)) {
    issue('Named AAA server address is negated or reset.', address);
    return;
  }
  const match = /^address (ipv4|ipv6) ([^ ]+)(?: (.*))?$/i.exec(address.id);
  const endpoint = match && ipAddress(match[2]!);
  if (!match || !endpoint || (match[1]!.toLowerCase() === 'ipv6') !== endpoint.includes(':')) {
    issue('Malformed named AAA server address.', address);
    return;
  }
  const values = aaaEndpoint(protocol, endpoint, match[3]?.split(' ') ?? [], false);
  if (values) add(address, values);
  else issue('Unsupported named AAA server address option.', address);
}

function uncertainVtyRange(header: ConfigNode): VtySpan {
  const match = /^(?:(?:no|default) )?line vty (\d+)(?: (\d+))?$/i.exec(header.id);
  const first = Number(match?.[1]);
  const last = Number(match?.[2] ?? match?.[1]);
  return first <= last ? { first, last } : { first: 0, last: lastSupportedVty };
}

function uncertainVtyBinding(evidence: VtyEvidence, header: ConfigNode, command: string): void {
  if (outboundAccessClass.test(command)) return;
  const span = evidence.headers.get(header) ?? uncertainVtyRange(header);
  evidence.uncertain.push({ ...span, family: /^ipv6 /i.test(command) ? 'ipv6' : 'ipv4' });
}

function vtyAccessClasses(
  node: ConfigNode,
  bindings: Map<string, string>,
  bindingSources: Map<string, ConfigNode>,
  add: AddEvidence,
  issue: AddIssue,
  evidence: VtyEvidence,
): void {
  const range = /^line vty (\d+)(?: (\d+))?$/i.exec(node.id);
  if (node.type !== 'section' || !range || !numberIn(range[1], 0, lastSupportedVty) ||
      !numberIn(range[2] ?? range[1], Number(range[1]), lastSupportedVty)) {
    issue('Malformed or unsupported VTY range.', node);
    return;
  }
  const span = { first: Number(range[1]), last: Number(range[2] ?? range[1]) };
  evidence.headers.set(node, span);
  for (const child of node.children) {
    const command = child.id.replace(/^(?:no|default) /i, '');
    if (!accessClassPrefix.test(command)) continue;
    const match = /^(ipv6 )?access-class ([^ ]+) (in|out)(?: (vrf-also|vrfname)(?: ([^ ]+))?)?$/i.exec(command);
    const option = match?.[4]?.toLowerCase();
    const vrf = match?.[5];
    if (!explicitChild(node, child) || child.children.length) {
      issue('Ambiguous placement of a VTY access-class declaration.', child);
      uncertainVtyBinding(evidence, node, command);
      continue;
    }
    if (command !== child.id && match?.[3]?.toLowerCase() !== 'out') {
      issue('Inbound VTY access-class is negated or reset.', child);
      uncertainVtyBinding(evidence, node, command);
      continue;
    }
    if (!match || !identifier.test(match[2]!) ||
        (option === 'vrfname' ? !vrf || !identifier.test(vrf) : vrf !== undefined)) {
      issue('Malformed VTY access-class declaration or unsupported option.', child);
      uncertainVtyBinding(evidence, node, command);
      continue;
    }
    if (match[3]!.toLowerCase() === 'out') continue;
    const family = match[1] ? 'ipv6' : 'ipv4';
    const acl = match[2]!;
    const value = [acl, option, vrf].filter(Boolean).join(' ');
    evidence.bindings.push({ ...span, family, acl, value, line: child.loc.startLine + 1 });
    for (let line = span.first; line <= span.last; line++) {
      const key = `vty ${line} ${family}`;
      const previous = bindings.get(key);
      if (previous !== undefined && previous !== value) {
        issue('Conflicting inbound access-class bindings for the same VTY line and address family.',
          bindingSources.get(key)!, child);
      } else if (previous === undefined) {
        bindings.set(key, value);
        bindingSources.set(key, child);
      }
    }
    add(child, []);
  }
}

export function compactVtyBindings(bindings: Map<string, string>): string[] {
  const values: string[] = [];
  for (const family of ['ipv4', 'ipv6']) {
    for (let first = 0; first <= lastSupportedVty; first++) {
      const acl = bindings.get(`vty ${first} ${family}`);
      if (acl === undefined) continue;
      let last = first;
      while (last < lastSupportedVty && bindings.get(`vty ${last + 1} ${family}`) === acl) last++;
      values.push(`vty ${first === last ? first : `${first}-${last}`} ${family} ${acl}`);
      first = last;
    }
  }
  return values;
}

function uncertainGlobalScope(document: ConfigDocument, node: ConfigNode): boolean {
  if (!document.uncertainTopLevel(node)) return false;
  // Only an explicit global command can benefit from a verified IOS boundary.
  if (node.type !== 'command' || node.indent || node.placedBy || !document.isTopLevel(node)) return true;
  return !document.hasGlobalBoundary(node);
}

function configuredHostname(document: ConfigDocument): string | undefined {
  let hostname: string | undefined;
  for (const node of document.statements()) {
    if (node.source === 'snippet') return undefined;
    if (!hostnamePrefix.test(node.id)) continue;
    if (uncertainGlobalScope(document, node)) return undefined;
    if (!document.isTopLevel(node)) continue;
    if (node.type !== 'command' || node.indent || node.block || node.children.length) return undefined;
    // The lexer strips controls and normalizes whitespace. Require a complete literal command.
    const name = hostnameLine.exec(node.rawText)?.[1];
    if (!name || name.includes('..') || (hostname !== undefined && hostname !== name)) return undefined;
    hostname = name;
  }
  return hostname;
}

/** Reads the configured hostname, explicit endpoints, and inbound VTY ACL bindings from IOS/IOS-XE configs. */
export function extractConsistency(document: ConfigDocument, vendorId: string): ConsistencyProfile | undefined {
  if (vendorId !== 'cisco-ios' || (document.vendor && document.vendor.id !== vendorId)) return undefined;
  const profile: ConsistencyProfile = { ntp: null, dns: null, syslog: null, aaa: null, managementAcl: null };
  const evidence: Record<ConsistencyDimension, Evidence> = {
    ntp: { values: new Set(), lines: new Set() },
    dns: { values: new Set(), lines: new Set() },
    syslog: { values: new Set(), lines: new Set() },
    aaa: { values: new Set(), lines: new Set() },
    managementAcl: { values: new Set(), lines: new Set() },
  };
  const dimensions = Object.keys(evidence) as ConsistencyDimension[];
  const first = document.firstStatement();
  const coverageReason = first?.source === 'snippet' || document.startLine
    ? 'Capture is a snippet or starts after the first configuration line.'
    : document.warnings.length
      ? 'Parser warnings prevent reliable assessment of the capture.'
      : document.inputFormat && document.inputFormat !== 'indent'
        ? 'Capture format is unsupported for IOS consistency analysis.'
        : !first ? 'Capture contains no parsed configuration statements.' : undefined;
  if (coverageReason) {
    const warningLines = new Set<number>();
    for (const warning of document.warnings) {
      for (const line of warning.lines) warningLines.add(line + 1);
    }
    if (!warningLines.size && first) warningLines.add(first.loc.startLine + 1);
    const lines = [...warningLines].sort((a, b) => a - b);
    const issues: NonNullable<ConsistencyProfile['issues']> = {};
    for (const dimension of dimensions) issues[dimension] = { reason: coverageReason, lines };
    profile.issues = issues;
    return profile;
  }
  const deviceHostname = configuredHostname(document);
  if (deviceHostname !== undefined) profile.hostname = deviceHostname;

  const issues = new Map<ConsistencyDimension, { reasons: Set<string>; lines: Set<number> }>();
  function recordIssue(dimension: ConsistencyDimension, reason: string, ...nodes: ConfigNode[]): void {
    const recorded = issues.get(dimension) ?? { reasons: new Set(), lines: new Set() };
    recorded.reasons.add(reason);
    for (const node of nodes) recorded.lines.add(node.loc.startLine + 1);
    issues.set(dimension, recorded);
  }
  const vtyBindings = new Map<string, string>();
  const bindingSources = new Map<string, ConfigNode>();
  const vtyEvidence: VtyEvidence = { headers: new Map(), bindings: [], uncertain: [] };
  let precedingSection: ConfigNode | undefined;
  for (const node of document.statements()) {
    const topLevel = document.isTopLevel(node);
    const command = node.id.replace(/^(?:no|default) /i, '');
    const isAccessClass = accessClassPrefix.test(command);
    if (topLevel && (node.type === 'section' || node.block)) precedingSection = node;
    if (!node.indent && /^(?:exit|end)$/i.test(node.id)) precedingSection = undefined;
    if (node.block) continue;
    if (!topLevel && namedAddressPrefix.test(node.id)) {
      // namedAaa checks direct children. A deeper address or reset conflicts with that evidence.
      const server = document.ancestors(node)?.find(parent => namedAaaPrefix.test(parent.id));
      if (server && document.enclosing(node) !== server) {
        recordIssue('aaa', 'Ambiguous placement of a named AAA server address.', node);
      }
      continue;
    }
    if (isAccessClass) {
      if (topLevel) {
        recordIssue('managementAcl', 'VTY access-class declaration appears outside a VTY section.', node);
        if (precedingSection && vtyPrefix.test(precedingSection.id.replace(/^(?:no|default) /i, ''))) {
          uncertainVtyBinding(vtyEvidence, precedingSection, command);
        }
      } else {
        const top = document.ancestors(node)?.find((ancestor) => ancestor.type !== 'virtual_root');
        if (top && vtyPrefix.test(top.id.replace(/^(?:no|default) /i, ''))) {
          const direct = document.enclosing(node) === top;
          if (!direct) recordIssue('managementAcl', 'Ambiguous placement of a VTY access-class declaration.', node);
          if (!direct || !vtyEvidence.headers.has(top)) uncertainVtyBinding(vtyEvidence, top, command);
        }
      }
      continue;
    }
    const dimension = dimensionOf(command);
    if (!dimension) continue;
    const issue: AddIssue = (reason, ...nodes) => recordIssue(dimension, reason, ...nodes);
    const add: AddEvidence = (source, values) => {
      for (const value of values) evidence[dimension].values.add(value);
      evidence[dimension].lines.add(source.loc.startLine + 1);
    };

    if (serverPrivatePrefix.test(command)) {
      privateAaa(document, node, add, issue);
      continue;
    }
    const placement = dimension === 'aaa'
      ? 'Ambiguous placement of an AAA declaration. Check the global command and section indentation.'
      : 'Ambiguous placement of the setting.';
    if (!topLevel) {
      const parent = document.enclosing(node);
      const nestedInGroup = dimension === 'aaa' && document.ancestors(node)?.some(ancestor => anyAaaGroup.test(ancestor.id));
      if (nestedInGroup || (parent && !explicitChild(parent, node))) issue(placement, node);
      if (dimension === 'managementAcl' && document.uncertainTopLevel(node)) {
        vtyEvidence.uncertain.push(uncertainVtyRange(node));
      }
      continue;
    }
    if (command !== node.id) {
      issue('Setting is negated or reset.', node);
      if (dimension === 'managementAcl') vtyEvidence.uncertain.push(uncertainVtyRange(node));
      continue;
    }
    if (node.indent || uncertainGlobalScope(document, node)) {
      issue(placement, node);
      if (dimension === 'managementAcl') vtyEvidence.uncertain.push(uncertainVtyRange(node));
      continue;
    }

    if (dimension === 'managementAcl') {
      vtyAccessClasses(node, vtyBindings, bindingSources, add, issue, vtyEvidence);
    } else if (namedAaaPrefix.test(command)) {
      namedAaa(node, /^tacacs /i.test(command) ? 'tacacs+' : 'radius', add, issue);
    } else if (aaaGroupPrefix.test(command)) {
      // The group header itself does not declare an endpoint.
      continue;
    } else if (node.children.length) {
      issue('Ambiguous placement of the setting or unexpected subcommands.', node);
    } else if (dimension === 'ntp') {
      const values = ntp(command.split(' ').slice(2));
      if (values) add(node, values);
      else issue('Malformed NTP server address or unsupported option.', node);
    } else if (dimension === 'dns') {
      const values = dns(command.split(' ').slice(2));
      if (values) add(node, values);
      else issue('Malformed DNS server address list or unsupported option.', node);
    } else if (dimension === 'syslog') {
      const classic = !syslogHostPrefix.test(command);
      const values = syslog(command.split(' ').slice(classic ? 1 : 2), classic);
      if (values) add(node, values);
      else issue('Malformed syslog destination or unsupported option.', node);
    } else {
      const [, keyword, ...args] = node.words;
      const hostname = args.shift();
      const endpoint = hostname && !hostname.quoted && host(hostname.text);
      if (keyword?.quoted || keyword?.text.toLowerCase() !== 'host' || !endpoint) {
        issue('Malformed legacy AAA server address.', node);
        continue;
      }
      const values = inlineAaaEndpoint(/^tacacs-/i.test(command) ? 'tacacs+' : 'radius', endpoint, args);
      if (values) add(node, values);
      else issue('Unsupported legacy AAA server option.', node);
    }
  }
  for (const dimension of dimensions) {
    const issue = issues.get(dimension);
    if (issue) {
      profile.issues ??= {};
      profile.issues[dimension] = {
        reason: [...issue.reasons].join(' '),
        lines: [...issue.lines].sort((a, b) => a - b),
      };
      continue;
    }
    const { values, lines } = evidence[dimension];
    const normalized = dimension === 'managementAcl' ? compactVtyBindings(vtyBindings) : [...values];
    profile[dimension] = { values: normalized.sort(), lines: [...lines].sort((a, b) => a - b) };
  }
  const vtyIssues = collectVtyIssues(document, vtyEvidence);
  if (vtyIssues.length) profile.vtyIssues = vtyIssues;
  return profile;
}
