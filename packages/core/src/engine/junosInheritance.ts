// Resolve only paths with known Junos merge semantics. Group declarations and
// application directives remain available on the physical document.
import type { ConfigNode } from '../types/ConfigNode';
import { emptyJunosValue, junosListWords, junosMemberSpans, type MemberSpan } from '../parser/junosMembers';
import { scanParameters } from '../parser/lexLine';
import { ConfigDocument } from './document';

export interface JunosMember extends MemberSpan {
  readonly node: ConfigNode;
  readonly memberIndex: number;
}

export interface JunosSource extends JunosMember {
  readonly applications: readonly JunosMember[];
}

type Reason = 'missing-group' | 'conditional' | 'logical-system' | 'unsupported-path'
  | 'nested-group' | 'wildcard' | 'exclusion';

export interface JunosResolution {
  readonly effective: ConfigDocument;
  readonly sources: WeakMap<ConfigNode, readonly JunosSource[]>;
  readonly unresolved: readonly { line: number; reason: Reason }[];
}

type Entry = { node: ConfigNode; applications: readonly JunosMember[]; source?: JunosMember };
type Path = readonly (readonly string[])[];
type Kind = 'container' | 'named' | 'singleton' | 'list';

// Keys describe the schema path, never an argument or a guessed token count.
// In particular, "interface" here is a list only under snmp.
const kinds = new Map<string, Kind>([
  ['system', 'container'], ['system host-name', 'singleton'], ['system domain-name', 'singleton'],
  ['system internet-options', 'container'], ['system internet-options no-source-quench', 'singleton'],
  ['system internet-options tcp-drop-synfin-set', 'singleton'],
  ['system radius-server', 'container'], ['system radius-server *', 'named'], ['system radius-server * secret', 'singleton'],
  ['system tacplus-server', 'container'], ['system tacplus-server *', 'named'], ['system tacplus-server * secret', 'singleton'],
  ['system name-server', 'container'], ['system name-server *', 'named'], ['system authentication-order', 'list'],
  ['system root-authentication', 'container'], ['system root-authentication encrypted-password', 'singleton'],
  ['system login', 'container'], ['system login message', 'singleton'], ['system login announcement', 'singleton'],
  ['system ports', 'container'], ['system ports console', 'container'], ['system ports auxiliary', 'container'],
  ['system ports console log-out-on-disconnect', 'singleton'], ['system ports auxiliary log-out-on-disconnect', 'singleton'],
  ['system services', 'container'], ['system services ssh', 'container'], ['system services ssh root-login', 'singleton'],
  ['system services telnet', 'container'], ['snmp', 'container'], ['snmp interface', 'list'],
  ['snmp location', 'singleton'], ['snmp contact', 'singleton'], ['snmp community', 'named'],
  ['snmp community authorization', 'singleton'], ['interfaces', 'container'], ['interfaces *', 'named'],
  ['interfaces * unit', 'named'], ['interfaces * unit family', 'named'],
  ['interfaces * unit family mtu', 'singleton'], ['interfaces * unit family address', 'named'],
]);

const serverLists = new Set(['system name-server', 'system radius-server', 'system tacplus-server']);
const params = (n: ConfigNode) => n.params[0] === 'protect:' ? n.params.slice(1) : n.params;
const keyword = (n: ConfigNode) => params(n)[0] ?? '';
const active = (n: ConfigNode) => n.type !== 'comment' && keyword(n) !== 'inactive:';
const local = (node: ConfigNode): Entry => ({ node, applications: [] });
const body = (entry: Entry): Entry[] => entry.node.children.filter(active)
  .map((node) => ({ node, applications: entry.applications }));

function copy(node: ConfigNode, children: ConfigNode[], id = node.id.replace(/^protect:\s+/, '')): ConfigNode {
  const words = id === node.id ? node.words.map((w) => ({ ...w })) : scanParameters(id);
  return { ...node, id, type: children.length ? 'section' : node.type,
    words, params: words.map((w) => w.text).filter(Boolean), loc: { ...node.loc }, children };
}

export function resolveJunosGroups(doc: ConfigDocument): JunosResolution {
  const sources: JunosResolution['sources'] = new WeakMap();
  const unresolved: { line: number; reason: Reason }[] = [];
  const unchanged = { effective: doc, sources, unresolved };
  if (doc.vendor?.id !== 'juniper-junos') return unchanged;
  const roots = doc.topLevel().filter(active);
  const declarations = roots.filter((n) => keyword(n) === 'groups');
  const configuration = roots.filter((n) => !['groups', 'protect', 'unprotect'].includes(keyword(n)));
  const hasApplication = (node: ConfigNode): boolean => active(node) &&
    ((keyword(node) === 'apply-groups' && !emptyJunosValue(node)) || node.children.some(hasApplication));
  if (!configuration.some(hasApplication)) return unchanged;

  // Set nodes index their reconstructed id. Recover the physical span from
  // the path, excluding the leading set verb and parent words. Aggregated
  // members have their own line and span recorded before reconstruction.
  function physicalWords(node: ConfigNode) {
    if (doc.inputFormat !== 'set') return node.words;
    let offset = 1;
    for (const parent of doc.ancestors(node) ?? []) {
      if (parent.type !== 'virtual_root') offset += parent.words.length;
    }
    return scanParameters(node.rawText).slice(offset, offset + node.words.length);
  }

  function members(node: ConfigNode): { value: string; member: JunosMember }[] {
    const spans = junosMemberSpans(node);
    if (spans && 'unresolvedLine' in spans) {
      issue(spans.unresolvedLine, 'unsupported-path');
      return [];
    }
    let words = (spans ? node.words : physicalWords(node)).slice(node.params[0] === 'protect:' ? 2 : 1);
    const first = words[0];
    const last = words.at(-1);
    if (!spans && first && last && node.rawText[first.start] === '[' && node.rawText[last.end - 1] === ']') {
      words = junosListWords(node.rawText, first.start + 1, last.end - 1);
    } else {
      words = words.filter((w) => w.quoted || (w.text !== '[' && w.text !== ']'));
    }
    if (spans && spans.length !== words.length) {
      issue(node.loc.startLine, 'unsupported-path');
      return [];
    }
    if (!words.length) return node.children.filter(active).map((child, memberIndex) => ({
      value: keyword(child), member: { ...origin(local(child)), memberIndex },
    }));
    return words.map((word, memberIndex) => ({
      value: word.text,
      member: { node, memberIndex, line: node.loc.startLine, start: word.start, end: word.end, ...spans?.[memberIndex] },
    }));
  }

  function origin({ node, applications, source }: Entry): JunosSource {
    if (source) return { ...source, applications };
    const words = physicalWords(node);
    const first = words[node.params[0] === 'protect:' ? 1 : 0];
    const last = words.at(-1);
    return { node, applications, memberIndex: 0, line: node.loc.startLine,
      start: first?.start ?? 0, end: last?.end ?? node.id.length };
  }

  // A single server may be written inline. Give it the same scope as a
  // named child so that applications and exclusions also run at this level.
  function serverBody(entry: Entry): Entry[] {
    if (params(entry.node).length === 1) return body(entry);
    const index = entry.node.params[0] === 'protect:' ? 2 : 1;
    const words = scanParameters(entry.node.id);
    const address = words[index];
    if (!address) return [];
    if (entry.node.id[address.start] === '[') {
      return members(entry.node).map(({ value, member }) => ({
        node: copy(entry.node, [], value), applications: entry.applications, source: member,
      }));
    }
    const source = origin(entry);
    const start = physicalWords(entry.node)[index]?.start ?? source.start;
    return [{
      node: copy(entry.node, entry.node.children, entry.node.id.slice(address.start)),
      applications: entry.applications, source: { ...source, start },
    }];
  }

  // Brace syntax also permits "address secret value" on a single line.
  // Split the option from the address without losing its physical origin.
  function serverOptions(entry: Entry): Entry[] {
    const { node, applications } = entry;
    const index = node.params[0] === 'protect:' ? 2 : 1;
    const option = scanParameters(node.id)[index];
    const start = entry.source ? physicalWords(entry.source.node)[index + 1]?.start : physicalWords(node)[index]?.start;
    if (!option || start === undefined) return body(entry);
    return [{
      node: copy(node, [], node.id.slice(option.start)), applications,
      source: { ...origin(entry), start },
    }, ...body(entry)];
  }

  const groups = new Map<string, ConfigNode[]>();
  for (const declaration of declarations) {
    for (const group of declaration.children.filter(active)) {
      const name = keyword(group);
      const existing = groups.get(name);
      if (existing) existing.push(group);
      else groups.set(name, [group]);
    }
  }

  const reported = new Set<string>();
  function issue(line: number, reason: Reason): void {
    const key = line + '/' + reason;
    if (reported.has(key)) return;
    reported.add(key);
    unresolved.push({ line, reason });
  }

  function project(application: ConfigNode, path: Path): Entry[] {
    const result: Entry[] = [];
    for (const { value: name, member } of members(application)) {
      const group = groups.get(name);
      if (path[0]?.[0] === 'logical-systems') issue(member.line, 'logical-system');
      else if (!group) issue(member.line, 'missing-group');
      else if (/^re[01]$/.test(name) || group.some((g) => g.children.some((n) => keyword(n) === 'when'))) {
        issue(member.line, 'conditional');
      } else {
        let candidates = group.flatMap((node) => body({ node, applications: [member] }));
        for (const [depth, step] of path.entries()) {
          candidates = candidates.flatMap((entry) => {
            const tokens = params(entry.node);
            if (tokens[0] === 'apply-groups') issue(member.line, 'nested-group');
            if (tokens[0] === 'apply-groups-except') issue(member.line, 'exclusion');
            if (tokens.some((p) => p.startsWith('<') && p.endsWith('>'))) issue(member.line, 'wildcard');
            if (depth === 1 && path[0]?.[0] === 'system' && tokens[0] === step[0] && serverLists.has('system ' + step[0])) {
              return serverBody(entry);
            }
            if (depth === 2 && path[0]?.[0] === 'system' && tokens[0] === step[0] &&
                serverLists.has('system ' + path[1]?.[0])) {
              return serverOptions(entry);
            }
            const match = tokens.length === step.length && tokens.every((token, i) => token === step[i]);
            return match ? body(entry) : [];
          });
        }
        for (const candidate of candidates) result.push(candidate);
      }
    }
    return result;
  }

  function list(entries: Entry[], first: Entry): ConfigNode | undefined {
    const records: JunosSource[] = [];
    const items: string[] = [];
    const seen = new Set<string>();
    const order = keyword(first.node) === 'authentication-order';
    for (const entry of entries) {
      const app = entry.applications[0];
      // Distinct SNMP interfaces are additive. Authentication method
      // precedence across separate sources has no verified merge rule.
      if (app && order && entries.length > 1) {
        issue(app.line, 'unsupported-path');
        continue;
      }
      for (const { value, member } of members(entry.node)) {
        if (app && value.startsWith('<')) {
          issue(app.line, 'wildcard');
          continue;
        }
        if (app && seen.has(value)) {
          issue(app.line, 'unsupported-path');
          continue;
        }
        seen.add(value);
        items.push(value);
        records.push({ ...member, applications: entry.applications });
      }
    }
    if (!items.length) return undefined;
    const id = keyword(first.node) + ' ' + (items.length === 1 ? items[0] : '[ ' + items.join(' ') + ' ]');
    const node = copy(first.node, [], id);
    sources.set(node, records);
    return node;
  }

  function merge(entries: Entry[], parent: string, path: Path): ConfigNode[] {
    const explicit: Entry[] = [];
    const applied: Entry[] = [];
    const outer: Entry[] = [];
    let excluded = false;
    for (const entry of entries) {
      const { node, applications } = entry;
      const app = applications[0];
      if (emptyJunosValue(node) && (keyword(node) === 'apply-groups' || keyword(node) === 'apply-groups-except')) continue;
      if (keyword(node) === 'apply-groups') {
        if (app) issue(app.line, 'nested-group');
        else for (const item of project(node, path)) applied.push(item);
      } else if (keyword(node) === 'apply-groups-except') {
        issue(node.loc.startLine, 'exclusion');
        // Do not promote excluded settings while selective exclusion is unresolved.
        excluded = true;
      } else if (app) outer.push(entry);
      else explicit.push(entry);
    }

    const slots = new Map<string, { schema: string; kind: Kind | undefined; entries: Entry[] }>();
    for (const entry of excluded ? explicit : [...explicit, ...applied, ...outer]) {
      const { node, applications } = entry;
      const app = applications[0];
      const collection = parent === 'interfaces' || serverLists.has(parent);
      const schema = (parent + ' ' + (collection ? '*' : keyword(node))).trim();
      const kind = kinds.get(schema);
      if ((kind === 'singleton' || kind === 'list') && emptyJunosValue(node)) continue;
      if (app && keyword(node) === 'apply-groups') {
        issue(app.line, 'nested-group');
        continue;
      }
      if (app && (kind === 'named' || !kind) && params(node).some((v) => v.startsWith('<'))) {
        issue(app.line, 'wildcard');
        continue;
      }
      if (app && !kind) {
        issue(app.line, keyword(node) === 'logical-systems' ? 'logical-system' : 'unsupported-path');
        continue;
      }
      const key = kind === 'named' ? JSON.stringify(collection ? [keyword(node)] : params(node)) : kind ? schema : String(slots.size);
      const slot = slots.get(key);
      if (slot) slot.entries.push(entry);
      else slots.set(key, { schema, kind, entries: [entry] });
    }

    const output: ConfigNode[] = [];
    const localServers: ConfigNode[] = [];
    for (const { schema, kind, entries: group } of slots.values()) {
      const first = group[0];
      if (!first) continue;
      if (kind === 'list') {
        const node = list(group, first);
        if (node) output.push(node);
        continue;
      }

      let chosen = kind === 'singleton' ? [first] : group;
      if (schema === 'system name-server *' && group.length > 1) {
        for (const entry of group) {
          const app = entry.applications[0];
          if (app) issue(app.line, 'unsupported-path');
        }
        // The same local address can be followed by a block of its options.
        // Ignore uncertain inherited duplicates without dropping those options.
        chosen = first.applications.length ? [first] : group.filter((entry) => !entry.applications.length);
      }
      const servers = serverLists.has(schema);
      const address = serverLists.has(parent);
      const descendants = servers ? serverBody : address ? serverOptions : body;
      const id = servers || address ? keyword(first.node) : undefined;
      const children = merge(chosen.flatMap(descendants), schema, [...path, id ? [id] : params(first.node)]);
      const node = copy(first.node, children, id);
      sources.set(node, chosen.map(origin));
      // Junos displays distinct inherited servers before those set locally.
      if (parent === 'system name-server' && !first.applications.length) localServers.push(node);
      else output.push(node);
    }
    for (const node of localServers) output.push(node);
    return output;
  }

  const effective = ConfigDocument.from({ roots: merge(configuration.map(local), '', []),
    vendor: doc.vendor, inputFormat: doc.inputFormat, startLine: doc.startLine });
  return { effective, sources, unresolved };
}
