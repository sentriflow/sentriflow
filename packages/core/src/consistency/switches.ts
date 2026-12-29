import type { ConfigDocument } from '../engine/document';
import { hasControlChar } from '../parser/controlChars';
import type { ConfigNode } from '../types/ConfigNode';
import type { FleetEvidence } from './evidence';
import { host, identifier, ipAddress, numberIn } from './endpoints';

type SwitchVendor = 'cisco-nxos' | 'arista-eos';
type EndpointDimension = 'ntp' | 'dns' | 'syslog' | 'aaa';

const hostname = /^(?:hostname|switchname)[ \t]+([a-z\d](?:[a-z\d._-]{0,61}[a-z\d])?)[ \t]*\r?$/i;
const vrfContext = /^(?:(?:no|default) )?vrf context(?: |$)/i;
const endpointCommands: [EndpointDimension, RegExp][] = [
  ['ntp', /^ntp (?:server|peer)(?: |$)/i],
  ['dns', /^ip name-server(?: |$)/i],
  ['syslog', /^logging (?:(?:host|server)(?: |$)|vrf \S+ host(?: |$))/i],
  ['aaa', /^(?:radius|tacacs)-server host(?: |$)/i],
];
const quotedKey = /^(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')$/;

function scoped(address: string, vrf: string | undefined): string {
  return vrf ? `${address} vrf ${vrf}` : address;
}

function ntp(args: string[], nx: boolean): string[] | undefined {
  let vrf: string | undefined;
  if (!nx && args[0]?.toLowerCase() === 'vrf') {
    vrf = args.splice(0, 2)[1];
    if (!vrf || !identifier.test(vrf)) return undefined;
  }
  const address = host(args.shift() ?? '');
  if (!address) return undefined;
  const seen = new Set<string>();
  let minPoll = 4;
  let maxPoll = 17;
  for (let i = 0; i < args.length; i++) {
    const option = args[i]!.toLowerCase();
    if (seen.has(option)) return undefined;
    seen.add(option);
    if (option === 'prefer' || !nx && option === 'iburst') continue;
    const value = args[++i];
    if (nx && option === 'use-vrf' && value && identifier.test(value)) vrf = value;
    else if (option === 'key' && numberIn(value, 1, 65535)) continue;
    else if (option === 'version' && !nx && numberIn(value, 1, 4)) continue;
    else if (option === 'minpoll' && numberIn(value, 4, 17)) minPoll = Number(value);
    else if (option === 'maxpoll' && numberIn(value, 4, 17)) maxPoll = Number(value);
    else return undefined;
  }
  return minPoll <= maxPoll ? [scoped(address, vrf)] : undefined;
}

function dns(args: string[], nx: boolean, context: string | undefined): string[] | undefined {
  let vrf = context;
  if ((nx ? args.at(-2) : args[0])?.toLowerCase() === (nx ? 'use-vrf' : 'vrf')) {
    if (context) return undefined;
    vrf = nx ? args.splice(-2)[1] : args.splice(0, 2)[1];
    if (!vrf || !identifier.test(vrf)) return undefined;
  }
  const addresses = args.map(ipAddress);
  if (!addresses.length || addresses.some((address) => address === undefined)) return undefined;
  return addresses.map((address) => scoped(address!, vrf));
}

function syslog(args: string[], nx: boolean): string[] | undefined {
  let vrf: string | undefined;
  if (!nx && args[0]?.toLowerCase() === 'vrf') {
    vrf = args[1];
    if (!vrf || !identifier.test(vrf) || args[2]?.toLowerCase() !== 'host') return undefined;
    args.splice(0, 3);
  } else if (args.shift()?.toLowerCase() !== (nx ? 'server' : 'host')) {
    return undefined;
  }
  const address = host(args.shift() ?? '');
  if (!address || address === '0.0.0.0' || address === '0:0:0:0:0:0:0:0') return undefined;
  let port: number | undefined;
  let transport = 'udp';
  if (nx && numberIn(args[0], 0, 7)) args.shift();
  if (!nx && numberIn(args[0], 1, 65535)) port = Number(args.shift());
  if (nx && args[0]?.toLowerCase() === 'use-vrf') {
    vrf = args.splice(0, 2)[1];
    if (!vrf || !identifier.test(vrf)) return undefined;
  }
  if (nx && args[0]?.toLowerCase() === 'facility' && /^(?:auth|authpriv|cron|daemon|kern|local[0-7]|lpr|mail|news|syslog|user|uucp)$/i.test(args[1] ?? '')) {
    args.splice(0, 2);
  }
  if (!nx && args[0]?.toLowerCase() === 'protocol' && /^(?:tcp|udp)$/i.test(args[1] ?? '')) {
    transport = args.splice(0, 2)[1]!.toLowerCase();
    if (args[0]?.toLowerCase() === 'port' && port === undefined && numberIn(args[1], 1, 65535)) {
      port = Number(args.splice(0, 2)[1]);
    }
  }
  const target = transport === 'udp' && (port === undefined || port === 514)
    ? address
    : [address, transport, port].filter((part) => part !== undefined).join(' ');
  return args.length ? undefined : [scoped(target, vrf)];
}

interface AaaHost {
  protocol: 'radius' | 'tacacs+';
  address: string;
  vrf: string | undefined;
  ports: Map<string, number>;
  nodes: ConfigNode[];
}

function aaa(node: ConfigNode, nx: boolean): AaaHost | undefined {
  const [server, , addressWord, ...options] = node.words;
  const protocol = server!.text.toLowerCase() === 'radius-server' ? 'radius' : 'tacacs+';
  const address = addressWord && !addressWord.quoted && host(addressWord.text);
  if (!address) return undefined;
  const ports = new Map<string, number>();
  const seen = new Set<string>();
  let vrf: string | undefined;
  for (let i = 0; i < options.length; i++) {
    const option = options[i]!.text.toLowerCase();
    if (options[i]!.quoted || seen.has(option)) return undefined;
    seen.add(option);
    if (option === 'key') {
      // The next token is secret material, possibly preceded by its storage type.
      let value = options[++i];
      if (value && !value.quoted && /^[067]$/.test(value.text)) value = options[++i];
      if (!value?.text) return undefined;
      const raw = node.rawText.slice(value.start, value.end);
      if (value.quoted ? !quotedKey.test(raw) : /[\\'"]/.test(raw)) return undefined;
      const next = options[i + 1];
      if (next && !/^[ \t]+$/.test(node.rawText.slice(value.end, next.start))) return undefined;
      continue;
    }
    if (protocol === 'tacacs+' && option === 'single-connection' ||
        nx && protocol === 'radius' && (option === 'authentication' || option === 'accounting')) continue;
    const value = options[++i];
    if (!value || value.quoted) return undefined;
    if (option === (nx ? 'use-vrf' : 'vrf') && identifier.test(value.text)) {
      vrf = value.text;
    } else if (protocol === 'radius' ? option === 'auth-port' || option === 'acct-port' : option === 'port') {
      if (!numberIn(value.text, 1, 65535)) return undefined;
      ports.set(option, Number(value.text));
    } else if ((option !== 'timeout' && (option !== 'retransmit' || protocol !== 'radius')) ||
        !numberIn(value.text, 0, 65535)) {
      return undefined;
    }
  }
  return { protocol, address, vrf, ports, nodes: [node] };
}

/** An exact CLI delimiter is independent evidence that the next command is global. */
function afterSeparator(document: ConfigDocument, previous: ConfigNode | undefined, node: ConfigNode): boolean {
  if (!previous) return false;
  const lines = document.lines();
  let delimiter = false;
  for (let at = previous.loc.endLine + 1; at < node.loc.startLine; at++) {
    const line = lines[at - document.startLine];
    if (line === undefined || !/^(?:!.*|[ \t]*)\r?$/.test(line)) return false;
    if (/^!\r?$/.test(line)) delimiter = true;
  }
  return delimiter;
}

/** Reads explicit NX-OS and EOS endpoint declarations in their native command scopes. */
export function extractSwitch(document: ConfigDocument, evidence: FleetEvidence, vendor: SwitchVendor): void {
  const nx = vendor === 'cisco-nxos';
  const hosts = new Map<string, AaaHost>();
  const dnsVrfs = new Set<string>();
  const resetVrfs: ConfigNode[] = [];
  let deviceHostname: string | undefined;
  let hostnameReliable = true;
  let previous: ConfigNode | undefined;
  let closedScope = false;
  const confirmedLeaves = new Set<number>();
  for (const node of document.statements()) {
    const separated = afterSeparator(document, previous, node);
    if (separated) closedScope = true;
    const prior = previous;
    previous = node;
    if (node.block) continue;
    const topLevel = document.isTopLevel(node);
    const parent = document.enclosing(node);
    const canBeLeaf = !node.children.length || !nx && node.type === 'section' &&
      node.children.every((child) => !child.indent && child.placedBy === 'schema' && !child.block);
    const detached = parent && confirmedLeaves.has(parent.loc.startLine) && node.placedBy === 'schema' &&
      (prior === parent || prior && confirmedLeaves.has(prior.loc.startLine));
    const eosDns = !nx && /^ip name-server(?: |$)/i.test(node.id);
    const afterEosLeaf = eosDns && typeof node.lexicalScope === 'number' &&
      confirmedLeaves.has(node.loc.startLine + node.lexicalScope);
    const eosSeparatedDns = eosDns && topLevel && !node.placedBy && separated &&
      (node.lexicalScope === 'possible' || typeof node.lexicalScope === 'number');
    const global = !node.indent && canBeLeaf && (node.lexicalScope === undefined || afterEosLeaf || eosSeparatedDns) &&
      (topLevel && (!document.uncertainTopLevel(node) || closedScope && !node.placedBy || document.hasGlobalBoundary(node)) ||
        detached);
    if (topLevel && (node.type === 'section' || node.placedBy)) closedScope = false;
    const command = node.id.replace(/^(?:no|default) /i, '');
    const negated = command !== node.id;
    if (nx && topLevel && !node.indent && negated && vrfContext.test(command)) {
      resetVrfs.push(node);
      continue;
    }
    if (/^hostname(?: |$)/i.test(command) || nx && /^switchname(?: |$)/i.test(command)) {
      if (!topLevel && node.indent) continue;
      const name = global && !negated && hostname.exec(node.rawText)?.[1];
      if (!name || name.includes('..') || nx && name.toLowerCase() === 'dynamic' ||
          deviceHostname !== undefined && deviceHostname !== name) hostnameReliable = false;
      else deviceHostname = name;
      continue;
    }
    if (nx && /^logging server dns-refresh-interval(?: |$)/i.test(command)) continue;
    const dimension = endpointCommands.find(([, prefix]) => prefix.test(command))?.[0];
    if (!dimension) continue;

    const vrf = nx && dimension === 'dns' && parent && vrfContext.test(parent.id) ? parent : undefined;
    if (!topLevel && node.indent && !vrf &&
        !(nx && dimension === 'dns' && document.ancestors(node)?.some((ancestor) => vrfContext.test(ancestor.id)))) continue;
    const context = vrf && document.isTopLevel(vrf) && !vrf.indent && !vrf.placedBy &&
      node.indent > vrf.indent && !node.placedBy && !node.children.length
      ? /^vrf context ([^ ]+)$/i.exec(vrf.id)?.[1] : undefined;
    if (!global && !(context && identifier.test(context))) {
      evidence.issue(dimension, 'Ambiguous placement of an endpoint declaration.', node);
      continue;
    }
    if (negated) {
      evidence.issue(dimension, 'An endpoint declaration is negated or reset.', node);
      continue;
    }
    if (hasControlChar(node.rawText) || /[\n\r]/.test(node.rawText.replace(/\r$/, ''))) {
      evidence.issue(dimension, 'An endpoint declaration contains unsupported characters.', node);
      continue;
    }

    if (dimension === 'aaa') {
      const next = aaa(node, nx);
      if (!next) {
        evidence.issue(dimension, 'Malformed or unsupported AAA server declaration.', node);
        continue;
      }
      const key = [next.protocol, next.address, next.vrf].join(' ');
      const prior = hosts.get(key);
      if (!prior) hosts.set(key, next);
      else {
        if ([...next.ports].some(([port, value]) => prior.ports.has(port) && prior.ports.get(port) !== value)) {
          evidence.issue(dimension, 'Conflicting ports for a repeated AAA server.', ...prior.nodes, node);
        }
        for (const [port, value] of next.ports) prior.ports.set(port, value);
        prior.nodes.push(node);
      }
    } else {
      const args = node.words.slice(dimension === 'syslog' ? 1 : 2);
      const values = args.map((word) => word.text);
      const unsupported = args.some((word) => word.quoted) || !nx && /^ntp peer(?: |$)/i.test(command);
      const read = unsupported ? undefined
        : dimension === 'ntp' ? ntp(values, nx)
        : dimension === 'dns' ? dns(values, nx, context)
        : syslog(values, nx);
      if (!read) {
        evidence.issue(dimension, 'Malformed or unsupported endpoint declaration.', node);
        continue;
      }
      evidence.add(dimension, node, ...read);
      if (nx && dimension === 'dns') {
        for (const value of read) {
          const vrfName = / vrf ([^ ]+)$/.exec(value)?.[1];
          if (vrfName) dnsVrfs.add(vrfName);
        }
      }
    }
    // EOS represents certain single-line settings as sections even though
    // those statements cannot own commands that follow them.
    if (global) {
      confirmedLeaves.add(node.loc.startLine);
      if (topLevel && !node.placedBy) closedScope = true;
    }
  }
  if (hostnameReliable && deviceHostname) evidence.hostname(deviceHostname);
  for (const reset of resetVrfs) {
    const name = /^(?:no|default) vrf context ([^ ]+)$/i.exec(reset.id)?.[1];
    if (name ? dnsVrfs.has(name) : dnsVrfs.size) {
      evidence.issue('dns', 'An endpoint VRF context is removed or reset.', reset);
    }
  }
  for (const entry of hosts.values()) {
    const suffix = ['port', 'auth-port', 'acct-port'].flatMap((name) => entry.ports.has(name)
      ? [name, String(entry.ports.get(name))]
      : []);
    const value = scoped([entry.protocol, entry.address, ...suffix].join(' '), entry.vrf);
    for (const node of entry.nodes) evidence.add('aaa', node, value);
  }
}
