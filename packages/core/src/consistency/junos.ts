import type { ConfigDocument } from '../engine/document';
import { hasControlChar } from '../parser/controlChars';
import { emptyJunosValue } from '../parser/junosMembers';
import { scanParameters, type Word } from '../parser/lexLine';
import type { ConfigNode } from '../types/ConfigNode';
import { host, identifier, ipAddress, numberIn } from './endpoints';
import type { FleetEvidence } from './evidence';
import { extractJunosAccess, junosAccessDimensions } from './junos-access';

type Dimension = 'ntp' | 'dns' | 'syslog' | 'aaa';
type EndpointKind = Exclude<Dimension, 'aaa'> | 'radius' | 'tacacs+';
type Location = { node: ConfigNode; words: readonly Word[] };
type Destination = {
  kind: EndpointKind;
  address: string;
  sources: Set<ConfigNode>;
  qualifiers: Map<string, { value: string; node: ConfigNode }>;
};

const dimensions = { ntp: 'ntp', 'name-server': 'dns', syslog: 'syslog', 'radius-server': 'aaa', 'tacplus-server': 'aaa' } as const;
const hostnamePattern = /^[a-z\d](?:[a-z\d._-]{0,61}[a-z\d])?$/i;
const syslogFacilities = /^(any|authorization|change-log|conflict-log|daemon|dfc|external|firewall|ftp|interactive-commands|kernel|pfe|security|user)$/;
const syslogLevels = /^(any|alert|critical|debug|emergency|error|info|notice|none|warning)$/;
const groupDirective = (word: string) => word === 'apply-groups' || word === 'apply-groups-except';
const unsetAddress = (address: string) => address === '0.0.0.0' || address === '0:0:0:0:0:0:0:0';
const affectedDimensions: Dimension[] = ['ntp', 'dns', 'syslog', 'aaa'];

function wordAt(words: readonly Word[], index: number): string {
  const word = words[index];
  return word?.quoted ? '' : word?.text ?? '';
}

function endpointDimension(setting: string): Dimension | undefined {
  return Object.hasOwn(dimensions, setting) ? dimensions[setting as keyof typeof dimensions] : undefined;
}

function dimensionOf(kind: EndpointKind): Dimension {
  return kind === 'radius' || kind === 'tacacs+' ? 'aaa' : kind;
}

function shape(node: ConfigNode): string {
  const last = node.words.at(-1);
  return last ? node.rawText.slice(last.end).trimStart()[0] ?? '' : '';
}

function literal(node: ConfigNode, setFormat: boolean): boolean {
  const source = setFormat ? node.id : node.rawText;
  const first = node.words[0];
  const last = node.words.at(-1);
  return !!first && !!last && !hasControlChar(setFormat ? node.rawText : source.slice(first.start, last.end)) &&
    node.words.every(({ quoted, start, end }) => !quoted || end > start + 1 && source[start] === source[end - 1] &&
      source[end - 2] !== '\\');
}

function emptyContainer(node: ConfigNode, setFormat: boolean): boolean {
  if (node.children.length) return false;
  if (!setFormat) return shape(node) === '{';
  // Rebuilt set paths can retain an empty container after deactivation. Its
  // introducing line held a child that no longer appears in the active tree.
  return emptyJunosValue(node);
}

function childOptions(node: ConfigNode, setFormat: boolean): Location[] {
  return node.children.filter((child) => child.type !== 'comment').map((child) => {
    // Several set-format keywords put a single scalar in a synthetic child.
    const scalar = setFormat && child.words.length === 1 &&
      /^(source-address|match|log-prefix|structured-data|transport|routing-instance|port|accounting-port|secret)$/.test(child.id) &&
      child.children.length === 1 ? child.children[0] : undefined;
    if (scalar?.words.length === 1 && scalar.children.length === 0) {
      return { node: scalar, words: [...child.words, ...scalar.words] };
    }
    return { node: child, words: child.words };
  });
}

export function extractJunos(document: ConfigDocument, evidence: FleetEvidence): void {
  const setFormat = document.inputFormat === 'set';
  if (!setFormat && document.inputFormat !== 'brace') {
    evidence.unassessed('Capture format is unsupported for Junos consistency analysis.');
    return;
  }

  let hostname: string | undefined;
  let uncertainHostname = false;
  const destinations = new Map<string, Destination>();

  const scopedPrompt = document.lines().slice(0, document.firstStatement()?.loc.startLine).findIndex((line) =>
    /^\s*(?:\{[a-z][a-z\d:-]*\})?\[edit\s+[^\]]+\]\s*$/i.test(line));
  if (scopedPrompt !== -1) {
    for (const dimension of [...affectedDimensions, ...junosAccessDimensions]) {
      evidence.record(dimension, 'Junos capture was taken from a nested configuration context.', [scopedPrompt + 1]);
    }
    return;
  }

  if (setFormat) {
    for (const [index, raw] of document.lines().entries()) {
      if (!/^\s*(?:set|delete)\s+system(?:\s|$)/i.test(raw)) continue;
      const words = scanParameters(raw);
      const verb = wordAt(words, 0);
      const setting = wordAt(words, 2);
      const dimension = setting === 'accounting' && (words.length === 3 || wordAt(words, 3) === 'destination')
        ? 'aaa' : endpointDimension(setting);
      const line = index + 1;
      if (verb === 'delete') {
        const reason = 'Junos setting is deleted in the capture.';
        if (words.length === 2) {
          for (const affected of affectedDimensions) evidence.record(affected, reason, [line]);
        } else if (dimension) {
          evidence.record(dimension, reason, [line]);
        }
        if (words.length === 2 || setting === 'host-name') uncertainHostname = true;
      } else if (dimension && (words.length === 3 ||
          words.length === 4 && (setting === 'ntp' && wordAt(words, 3) === 'server' ||
            setting === 'syslog' && wordAt(words, 3) === 'host'))) {
        // A later complete path can hide the malformed prefix in the set tree.
        evidence.record(dimension, 'Junos declaration lacks an endpoint or setting.', [line]);
      }
    }
  }

  function inherit(dimension: Dimension | undefined, node: ConfigNode): void {
    if (emptyJunosValue(node)) return;
    const reason = 'Junos group inheritance may affect the configured settings.';
    if (dimension) {
      evidence.issue(dimension, reason, node);
    } else {
      uncertainHostname = true;
      for (const affected of affectedDimensions) evidence.issue(affected, reason, node);
    }
  }

  function qualify(destination: Destination, key: string, value: string, node: ConfigNode): void {
    const previous = destination.qualifiers.get(key);
    if (previous && previous.value !== value) {
      evidence.issue(dimensionOf(destination.kind), 'Conflicting Junos endpoint options.', previous.node, node);
      return;
    }
    destination.qualifiers.set(key, { value, node });
    destination.sources.add(node);
  }

  function readOptions(destination: Destination, { node, words }: Location): void {
    const { kind } = destination;
    const dimension = dimensionOf(kind);
    const issue = () => evidence.issue(dimension, 'Malformed or unsupported Junos endpoint option.', node);
    if (!literal(node, setFormat)) {
      issue();
      return;
    }
    if (groupDirective(wordAt(words, 0))) {
      inherit(dimension, node);
      return;
    }
    for (let index = 0; index < words.length; index++) {
      const option = wordAt(words, index);
      const next = wordAt(words, index + 1);
      if (option === 'routing-instance' && identifier.test(next)) {
        qualify(destination, option, next, node);
      } else if (kind === 'syslog' && option === 'transport' && /^(tcp|udp)$/.test(next)) {
        qualify(destination, option, next, node);
      } else if ((kind === 'syslog' || dimension === 'aaa') &&
          (option === 'port' || kind === 'radius' && option === 'accounting-port') && numberIn(next, 1, 65535)) {
        const key = kind === 'radius' ? (option === 'port' ? 'auth-port' : 'acct-port') : 'port';
        qualify(destination, key, String(Number(next)), node);
      } else if (option === 'source-address' && ipAddress(next)) {
        // A local source address is not a destination.
      } else if (kind === 'ntp' && option === 'key' && numberIn(next, 1, 65535)) {
        // Key references never enter evidence.
      } else if (kind === 'ntp' && option === 'version' && numberIn(next, 1, 4)) {
        // NTP version does not change the destination.
      } else if (kind === 'ntp' && /^(prefer|burst|iburst)$/.test(option)) {
        continue;
      } else if (dimension === 'aaa' && option === 'secret' && index + 2 === words.length && words[index + 1]?.text) {
        // Never interpret text after a secret as another configuration option.
      } else if (dimension === 'aaa' && /^(timeout|retry)$/.test(option) && numberIn(next, 0, 65535)) {
        // AAA tuning does not change the destination.
      } else if (dimension === 'aaa' && /^(single-connection|accounting|no-accounting)$/.test(option)) {
        continue;
      } else if (kind === 'syslog' && syslogFacilities.test(option) && syslogLevels.test(next)) {
        // Facility/severity selectors do not change the destination.
      } else if (kind === 'syslog' && /^(facility-override|log-prefix|match)$/.test(option) &&
          words[index + 1]?.text) {
        // These logging options do not change the destination.
      } else if (kind === 'syslog' && /^(explicit-priority|structured-data|allow-duplicates|exclude-hostname)$/.test(option)) {
        if (option === 'structured-data' && next === 'brief') index++;
        continue;
      } else {
        issue();
        return;
      }
      index++;
    }
  }

  function endpoint(kind: EndpointKind, node: ConfigNode, words: readonly Word[]): void {
    const dimension = dimensionOf(kind);
    if (groupDirective(wordAt(words, 0))) {
      inherit(dimension, node);
      return;
    }
    const addressText = words[0]?.text ?? '';
    const address = (kind === 'dns' ? ipAddress : host)(addressText);
    if (!address || unsetAddress(address) || !literal(node, setFormat) ||
        kind === 'syslog' && /^(other-routing-engine|scc-master)$/.test(address) ||
        !setFormat && shape(node) !== ';' && shape(node) !== '{') {
      evidence.issue(dimension, 'Malformed or unsupported Junos endpoint declaration.', node);
      return;
    }
    const key = `${kind} ${address}`;
    const destination: Destination = destinations.get(key) ??
      { kind, address, sources: new Set(), qualifiers: new Map() };
    destinations.set(key, destination);
    destination.sources.add(node);
    readOptions(destination, { node, words: words.slice(1) });
    for (const option of childOptions(node, setFormat)) {
      if (!setFormat && shape(option.node) !== ';' && !(option.node.id === 'structured-data' && shape(option.node) === '{')) {
        evidence.issue(dimension, 'Malformed Junos endpoint option block.', option.node);
      } else if (option.node.children.length && option.node.id !== 'structured-data') {
        evidence.issue(dimension, 'Unsupported Junos endpoint option block.', option.node);
      } else {
        readOptions(destination, option);
      }
    }
  }

  function accountingDestination(node: ConfigNode, words: readonly Word[]): void {
    const protocol = words[0]?.text ?? '';
    if (/^(radius|tacplus|tacacs\+)$/.test(protocol)) {
      evidence.issue('aaa', 'Junos accounting server destinations require separate assessment.', node);
    } else if (groupDirective(protocol)) {
      inherit('aaa', node);
    }
  }

  function accounting(node: ConfigNode, words: readonly Word[]): void {
    const keyword = words[0]?.text ?? '';
    if (keyword === 'destination') {
      if (words.length > 1) accountingDestination(node, words.slice(1));
      else for (const child of node.children) accountingDestination(child, child.words);
    } else if (!words.length) {
      for (const child of node.children) accounting(child, child.words);
    } else if (groupDirective(keyword)) {
      inherit('aaa', node);
    }
  }

  function setting(node: ConfigNode, words: readonly Word[]): void {
    const name = words[0]?.text ?? '';
    if (words[0]?.quoted) {
      const dimension = endpointDimension(name);
      if (dimension) evidence.issue(dimension, 'Malformed Junos management setting keyword.', node);
      if (name === 'host-name' || groupDirective(name)) uncertainHostname = true;
      if (groupDirective(name)) inherit(undefined, node);
      return;
    }
    if (groupDirective(name)) {
      inherit(undefined, node);
      return;
    }
    if (name === 'host-name') {
      const value = words[1]?.text;
      if (words.length !== 2 || !value || !hostnamePattern.test(value) || value.includes('..') ||
          node.children.length || !literal(node, setFormat) || !setFormat && shape(node) !== ';' ||
          hostname !== undefined && hostname !== value) {
        uncertainHostname = true;
      } else {
        hostname = value;
      }
      return;
    }
    if (name === 'accounting') {
      accounting(node, words.slice(1));
      return;
    }
    const dimension = endpointDimension(name);
    if (!dimension) return;
    if (name === 'ntp' || name === 'syslog') {
      const commands = words.length > 1
        ? [{ node, words: words.slice(1) }]
        : node.children.filter((child) => child.type !== 'comment').map((child) => ({ node: child, words: child.words }));
      if (!commands.length && !emptyContainer(node, setFormat)) {
        evidence.issue(dimension, 'Malformed Junos endpoint section.', node);
      }
      const expected = name === 'ntp' ? 'server' : 'host';
      for (const command of commands) {
        const first = wordAt(command.words, 0);
        const rawKeyword = command.words[0]?.text ?? '';
        if (first === '' && (rawKeyword === expected || groupDirective(rawKeyword))) {
          evidence.issue(dimension, 'Malformed Junos endpoint keyword.', command.node);
        } else if (first === expected) {
          if (command.words.length === 1 && emptyContainer(command.node, setFormat)) {
            continue;
          }
          endpoint(name, command.node, command.words.slice(1));
        } else if (groupDirective(first)) {
          inherit(dimension, command.node);
        } else if (name === 'ntp' && /^(boot-server|peer|pool)$/.test(first)) {
          evidence.issue(dimension, 'Unsupported Junos NTP association.', command.node);
        }
      }
      return;
    }
    const kind = name === 'name-server' ? 'dns' : name === 'radius-server' ? 'radius' : 'tacacs+';
    if (words.length > 1) {
      endpoint(kind, node, words.slice(1));
    } else if (node.children.length) {
      for (const child of node.children) {
        if (child.type !== 'comment') endpoint(kind, child, child.words);
      }
    } else if (!emptyContainer(node, setFormat)) {
      evidence.issue(dimension, 'Malformed Junos server list.', node);
    }
  }

  for (const node of document.topLevel()) {
    const first = wordAt(node.words, 0);
    if (first === 'system') {
      const delimiter = node.words.length > 1 ? /^[{;]$/ : /^\{$/;
      if (!literal(node, setFormat) || !setFormat && !delimiter.test(shape(node))) {
        evidence.unassessed('Malformed Junos system configuration.', node);
        return;
      }
      if (node.words.length > 1) setting(node, node.words.slice(1));
      else for (const child of node.children) setting(child, child.words);
    } else if (groupDirective(first)) {
      inherit(undefined, node);
    } else if (first === '' && node.words[0]?.text === 'system' || endpointDimension(first) || first === 'host-name' ||
        !setFormat && /^(set|delete|deactivate|activate)$/.test(first)) {
      evidence.unassessed('Junos management settings appear without a complete system hierarchy.', node);
      return;
    }
  }

  if (!extractJunosAccess(document, evidence, setFormat)) return;
  if (!uncertainHostname && hostname) evidence.hostname(hostname);
  for (const { kind, address, qualifiers, sources } of destinations.values()) {
    const dimension = dimensionOf(kind);
    const value = [];
    if (dimension === 'aaa') value.push(kind);
    value.push(address);
    const port = qualifiers.get('port')?.value;
    const transport = qualifiers.get('transport')?.value ?? 'udp';
    const routingInstance = qualifiers.get('routing-instance')?.value;
    if (kind === 'syslog' && (transport !== 'udp' || port !== undefined && port !== '514')) {
      value.push(transport);
      if (port) value.push(port);
    }
    if (dimension === 'aaa') {
      for (const option of ['port', 'auth-port', 'acct-port']) {
        const configured = qualifiers.get(option)?.value;
        if (configured) value.push(option, configured);
      }
    }
    if (routingInstance) value.push('vrf', routingInstance);
    for (const source of sources) evidence.add(dimension, source, value.join(' '));
  }
}
