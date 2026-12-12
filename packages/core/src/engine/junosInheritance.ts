// Resolve only paths with known Junos merge semantics. Group declarations and
// application directives remain available on the physical document.
import type { ConfigNode } from '../types/ConfigNode';
import { emptyJunosValue, junosListWords, junosMemberSpans, type MemberSpan } from '../parser/junosMembers';
import { scanParameters } from '../parser/lexLine';
import { junosWildcard } from './junosWildcard';
import { ConfigDocument } from './document';

export interface JunosMember extends MemberSpan {
  readonly node: ConfigNode;
  readonly memberIndex: number;
}

export interface JunosSource extends JunosMember {
  readonly applications: readonly JunosMember[];
}

type Reason = 'missing-group' | 'conditional' | 'logical-system' | 'unsupported-path'
  | 'cycle' | 'work-limit' | 'output-limit' | 'depth-limit' | 'wildcard' | 'exclusion';

export interface JunosResolution {
  readonly effective: ConfigDocument;
  readonly advice?: string;
  readonly sources: WeakMap<ConfigNode, readonly JunosSource[]>;
  readonly unresolved: readonly { line: number; reason: Reason }[];
}

type Entry = { node: ConfigNode; applications: readonly JunosMember[]; source?: JunosMember };
type Path = readonly { schema: string; words: readonly string[]; nameIndex: number | undefined }[];
type Kind = 'container' | 'named' | 'singleton' | 'list';

// Keys describe the schema path, never an argument or a guessed token count.
// In particular, "interface" here is a list only under snmp.
const kinds = new Map<string, Kind>([
  ['system', 'container'], ['system host-name', 'singleton'], ['system domain-name', 'singleton'],
  ['system internet-options', 'container'], ['system internet-options no-source-quench', 'singleton'],
  ['system internet-options source-quench', 'singleton'], ['system internet-options tcp-drop-synfin-set', 'singleton'],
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
  ['interfaces * mtu', 'singleton'], ['interfaces * description', 'singleton'], ['interfaces * link-mode', 'singleton'],
  ['interfaces * hold-time', 'container'], ['interfaces * hold-time up', 'singleton'], ['interfaces * hold-time down', 'singleton'],
  ['interfaces * gigether-options', 'container'], ['interfaces * gigether-options flow-control', 'singleton'],
  ['interfaces * t3-options', 'container'], ['interfaces * t3-options compatibility-mode', 'singleton'],
  ['interfaces * t3-options idle-cycle-flag', 'singleton'], ['interfaces * t3-options long-buildout', 'singleton'],
  ['interfaces * unit vci', 'singleton'], ['interfaces * unit encapsulation', 'singleton'], ['interfaces * unit point-to-point', 'singleton'],
  ['interfaces * atm-options', 'container'], ['interfaces * atm-options vpi', 'container'],
  ['interfaces * atm-options vpi *', 'named'], ['interfaces * atm-options vpi * maximum-vcs', 'singleton'],
  ['protocols', 'container'], ['protocols bgp', 'container'], ['protocols bgp group', 'named'],
  ['protocols bgp group preference', 'singleton'], ['protocols bgp group out-delay', 'singleton'],
  ['protocols bgp group hold-time', 'singleton'], ['protocols bgp group neighbor', 'named'],
  ['protocols bgp group neighbor remove-private', 'singleton'], ['protocols pim', 'container'],
  ['protocols pim interface', 'named'], ['protocols pim interface version', 'singleton'],
  ['protocols mpls', 'container'], ['protocols mpls label-switched-path', 'container'],
  ['protocols mpls label-switched-path *', 'named'], ['protocols mpls label-switched-path * retry-timer', 'singleton'],
  ['protocols mpls label-switched-path * bandwidth', 'singleton'], ['protocols mpls label-switched-path * optimize-timer', 'singleton'],
]);

// Set exports can split these keys from their names, while brace exports
// use a single header. Both representations share the named object's schema.
const splitNames = new Set(['protocols mpls label-switched-path', 'interfaces * atm-options vpi']);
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
    ((keyword(node) === 'apply-groups' && !emptyJunosValue(node)) ||
      (doc.inputFormat !== 'set' && node.words.some((word, i) =>
        i > 0 && i + 1 < node.words.length && !word.quoted && word.text === 'apply-groups')) ||
      node.children.some(hasApplication));
  if (!configuration.some(hasApplication)) return unchanged;
  // A word in a compact statement can also be part of an unrelated value.
  // Only a directive at a hierarchy boundary opts the document into merging.
  let sawApplication = false;

  // A brace statement can write several hierarchy levels on one line.
  // Split only known containers and named objects. Leave scalar values,
  // quoted strings and the special server/list layouts to their own readers.
  const originals = new WeakMap<ConfigNode, ConfigNode>();
  const physicalNode = (node: ConfigNode) => originals.get(node) ?? node;
  function expand(entry: Entry, parent: string): Entry {
    const { node, applications } = entry;
    const tokens = params(node);
    if (doc.inputFormat === 'set' || tokens.length < 2 || serverLists.has(parent)) return entry;
    const collection = parent === 'interfaces' || splitNames.has(parent);
    const schema = (parent + ' ' + (collection ? '*' : keyword(node))).trim();
    const kind = kinds.get(schema);
    if (serverLists.has(schema)) return entry;
    let width = (kind === 'named' && !collection) || splitNames.has(schema) ? 2 : 1;
    if (kind !== 'container' && kind !== 'named') {
      // Recognise a directive at these boundaries without treating the
      // settings below them as supported or matching words in free text.
      if (schema === 'logical-systems') width = tokens[2] === 'system' ? 3 : 2;
      else if (schema === 'system login user') width = 2;
      else if (schema !== 'system ntp' && schema !== 'system syslog') return entry;
      const directive = node.words[width + (node.params[0] === 'protect:' ? 1 : 0)];
      if (directive?.quoted || directive?.text !== 'apply-groups' || tokens.length <= width + 1) return entry;
    }
    if (tokens.length <= width) return entry;
    const offset = node.params[0] === 'protect:' ? 1 : 0;
    const cut = offset + width;
    const words = scanParameters(node.id);
    const head = words[offset];
    const last = words[cut - 1];
    const tail = words[cut];
    if (!head || !last || !tail) return entry;
    const child = copy(node, node.children, node.id.slice(tail.start));
    const header = copy(node, [child], node.id.slice(head.start, last.end));
    // The ids are shorter, but the source spans still address the full line.
    child.words = node.words.slice(cut);
    header.words = node.words.slice(offset, cut);
    originals.set(child, physicalNode(node));
    originals.set(header, physicalNode(node));
    return { node: header, applications };
  }

  // Set nodes index their reconstructed id. Recover the physical span from
  // the path, excluding the leading set verb and parent words. Aggregated
  // members have their own line and span recorded before reconstruction.
  const captured = new WeakMap<ConfigNode, ConfigNode['words']>();
  const setLines = new Map<number, ConfigNode['words']>();
  function physicalWords(node: ConfigNode) {
    const cached = captured.get(node);
    if (cached) return cached;
    if (doc.inputFormat !== 'set') return node.words;
    let offset = 1;
    for (const parent of doc.ancestors(node) ?? []) {
      if (parent.type !== 'virtual_root') offset += parent.words.length;
    }
    const line = node.loc.startLine;
    const physical = setLines.get(line) ?? scanParameters(node.rawText);
    setLines.set(line, physical);
    const words = physical.slice(offset, offset + node.words.length);
    captured.set(node, words);
    return words;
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
    if (!words.length) {
      // At collection boundaries the set trie can put an entire bracketed
      // value under the directive. Split the physical text, including [A B]
      // whose reconstructed id has extra spaces around the brackets.
      const result: { value: string; member: JunosMember }[] = [];
      const survivors = new Map<number, Map<string, MemberSpan>>();
      for (const child of node.children.filter(active)) {
        const source = origin(local(child));
        const { rawText } = child;
        const { start, end, line } = source;
        if (rawText[start] === '[' && child.id.startsWith('[') && rawText[end - 1] === ']') {
          for (const word of junosListWords(rawText, start + 1, end - 1)) {
            result.push({ value: word.text, member: {
              node: child, line, memberIndex: result.length, start: word.start, end: word.end,
            } });
          }
          continue;
        }
        const value = keyword(child);
        let span: MemberSpan = source;
        if (doc.inputFormat === 'set' && rawText[start] === '[') {
          // Editing one member leaves individual children sharing the
          // original bracketed line. Index that line once for all survivors.
          let index = survivors.get(line);
          if (!index) {
            index = new Map();
            const close = rawText.lastIndexOf(']');
            for (const w of junosListWords(rawText, start + 1, close)) {
              index.set(w.text, { line, start: w.start, end: w.end });
            }
            survivors.set(line, index);
          }
          const original = index.get(value);
          if (!original) {
            issue(line, 'unsupported-path');
            continue;
          }
          span = original;
        }
        result.push({ value, member: { ...span, node: child, memberIndex: result.length } });
      }
      return result;
    }
    return words.map((word, memberIndex) => ({
      value: word.text,
      member: { node: physicalNode(node), memberIndex, line: node.loc.startLine, start: word.start, end: word.end, ...spans?.[memberIndex] },
    }));
  }

  function origin({ node, applications, source }: Entry): JunosSource {
    if (source) return { ...source, applications };
    const words = physicalWords(node);
    const first = words[node.params[0] === 'protect:' ? 1 : 0];
    const last = words.at(-1);
    return { node: physicalNode(node), applications, memberIndex: 0, line: node.loc.startLine,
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
    const node = copy(entry.node, entry.node.children, entry.node.id.slice(address.start));
    node.words = physicalWords(entry.node).slice(index);
    const start = node.words[0]?.start ?? source.start;
    return [{ node, applications: entry.applications, source: { ...source, start } }];
  }

  // Brace syntax also permits "address secret value" on a single line.
  // Split the option from the address without losing its physical origin.
  function serverOptions(entry: Entry): Entry[] {
    const { node, applications } = entry;
    const index = node.params[0] === 'protect:' ? 2 : 1;
    const option = scanParameters(node.id)[index];
    const start = (entry.source ? node.words : physicalWords(node))[index]?.start;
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

  // The measured corpus has at most 801 statements in a Junos input with
  // applications (10,001 without), and at most four application statements.
  // Bound generated nodes separately from work, including failed matches,
  // repeated references, and inherited statements discarded by priority.
  const names = new WeakMap<JunosMember, string>();
  let work = 1_000_000;
  let remaining = 20_000;
  let explicitOnly = false;
  const exhausted = Symbol();
  function charge(app: JunosMember, amount: number): void {
    work -= amount;
    if (work < 0) {
      issue(app.line, 'work-limit');
      throw exhausted;
    }
  }

  function children(entry: Entry, read = body): Entry[] {
    const app = entry.applications.at(-1);
    if (app) charge(app, 1 + entry.node.children.length + entry.node.id.length);
    return read(entry);
  }

  function matches(token: string, value: string, app: JunosMember): boolean {
    if (!token.startsWith('<')) return token === value;
    if (!token.endsWith('>') || token.includes('\\')) {
      issue(app.line, 'wildcard');
      return false;
    }
    charge(app, token.length * (value.length + 1));
    return junosWildcard(token.slice(1, -1), value);
  }

  function project(application: Entry, path: Path, excluded: ReadonlySet<string>): Entry[] {
    const result: Entry[] = [];
    const chain = application.applications;
    const previous = chain.at(-1);
    if (previous) charge(previous, application.node.id.length + application.node.children.length + 1);
    applicationMember: for (const { value: name, member } of members(application.node)) {
      if (excluded.has(name)) continue;
      charge(member, 32 + name.length);
      if (chain.some((a) => names.get(a) === name)) {
        issue(member.line, 'cycle');
        continue;
      }
      if (chain.length >= 32) {
        issue(member.line, 'depth-limit');
        throw exhausted;
      }
      const group = groups.get(name);
      if (path[0]?.words[0] === 'logical-systems') issue(member.line, 'logical-system');
      else if (!group) issue(member.line, 'missing-group');
      else {
        names.set(member, name);
        const applications = [...chain, member];
        charge(member, group.length);
        let candidates = group.flatMap((node) => children({ node, applications }));
        // Junos conditions are conjunctive. No device state is available,
        // so require a display inheritance export for any active condition.
        if (/^re[01]$/.test(name) || candidates.some((e) => keyword(e.node) === 'when')) {
          issue(member.line, 'conditional');
          continue;
        }
        const nested: Entry[][] = [];
        for (let depth = 0; depth <= path.length; depth++) {
          // A group-supplied exception has no verified merge semantics.
          // Withhold this contribution before queuing any nested reference.
          const exception = candidates.find((e) => keyword(e.node) === 'apply-groups-except' && !emptyJunosValue(e.node));
          if (exception) {
            issue(exception.node.loc.startLine, 'exclusion');
            continue applicationMember;
          }
          const step = path[depth]?.words;
          const next: Entry[] = [];
          const references: Entry[] = [];
          for (const candidate of candidates) {
            charge(member, 1 + candidate.node.id.length);
            const entry = step ? expand(candidate, path[depth - 1]?.schema ?? '') : candidate;
            const tokens = params(entry.node);
            if (tokens[0] === 'apply-groups') {
              if (!emptyJunosValue(entry.node)) references.push(entry);
            } else if (tokens[0] === 'apply-groups-except') continue;
            else if (!step) result.push(entry);
            else if (depth === 1 && path[0]?.words[0] === 'system' && tokens[0] === step[0] && serverLists.has('system ' + step[0])) {
              for (const child of children(entry, serverBody)) next.push(child);
            } else if (depth === 2 && path[0]?.words[0] === 'system' && serverLists.has('system ' + path[1]?.words[0])) {
              // Match the same concrete server addresses as merge(). An
              // inline option after a wildcard does not make it concrete.
              if (tokens[0]?.startsWith('<')) issue(member.line, 'wildcard');
              else if (tokens[0] === step[0]) {
                for (const child of children(entry, serverOptions)) next.push(child);
              }
            } else if (tokens.some((token, i) => token.startsWith('<') && i !== path[depth]?.nameIndex && (i === 0 || tokens[0] === step[0]))) {
              // Only a named object can match a pattern. Hierarchy keywords
              // such as system, services and unit must always match exactly.
              issue(member.line, 'wildcard');
            } else if (tokens.length === step.length && tokens.every((token, i) => matches(token, step[i] ?? '', member))) {
              for (const child of children(entry)) next.push(child);
            }
          }
          nested.push(references);
          candidates = next;
          if (!candidates.length) break;
        }
        // A nested reference projects the full target path, even if it was
        // encountered above the target. Direct fields take precedence.
        for (const refs of nested.reverse()) {
          for (const ref of refs) for (const item of project(ref, path, excluded)) result.push(item);
        }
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

  function merge(entries: Entry[], parent: string, path: Path, excluded = new Set<string>()): ConfigNode[] {
    // Share a stack of exclusions across the walk. On leaving this scope
    // remove only newly added names, retaining duplicates from ancestors.
    const additions: string[] = [];
    const blocked = new Set<JunosMember>();
    let invalidRoot = false;
    for (const entry of entries) {
      const node = entry.node;
      if (keyword(node) !== 'apply-groups-except' || emptyJunosValue(node)) continue;
      const owner = entry.applications.at(-1);
      if (owner || !path.length) {
        issue(node.loc.startLine, 'exclusion');
        if (owner) blocked.add(owner);
        else invalidRoot = true;
        continue;
      }
      for (const { value } of members(node)) {
        if (excluded.has(value)) continue;
        excluded.add(value);
        additions.push(value);
      }
    }
    const explicit: Entry[] = [];
    const applied: Entry[] = [];
    // Defer references until the direct settings of that application
    // have been considered. A later group may fill only remaining fields.
    const scopes = new Map<JunosMember, { fields: Entry[]; references: Entry[] }>();
    for (const entry of entries) {
      const { node, applications } = entry;
      if (keyword(node) === 'apply-groups-except') continue;
      if (!applications.length && keyword(node) === 'apply-groups' && !emptyJunosValue(node)) sawApplication = true;
      if (!applications.length && keyword(node) !== 'apply-groups') {
        explicit.push(entry);
        continue;
      }
      if (explicitOnly || invalidRoot || applications.some((a) => blocked.has(a) || excluded.has(names.get(a) ?? ''))) continue;
      const app = applications.at(-1);
      if (keyword(node) === 'apply-groups' && emptyJunosValue(node)) continue;
      if (!app) {
        if (parent && !kinds.has(parent)) {
          // The set trie may combine separate application lines into one node.
          const reason = path[0]?.words[0] === 'logical-systems' ? 'logical-system' : 'unsupported-path';
          const references = members(node);
          if (!references.length) issue(node.loc.startLine, reason);
          for (const { value, member } of references) {
            if (!excluded.has(value)) issue(member.line, reason);
          }
          continue;
        }
        for (const item of project(entry, path, excluded)) applied.push(item);
        continue;
      }
      let scope = scopes.get(app);
      if (!scope) {
        scope = { fields: [], references: [] };
        scopes.set(app, scope);
      }
      if (keyword(node) === 'apply-groups') scope.references.push(entry);
      else scope.fields.push(entry);
    }
    for (const { fields, references } of scopes.values()) {
      for (const item of fields) applied.push(item);
      for (const ref of references) for (const item of project(ref, path, excluded)) applied.push(item);
    }

    // Collect concrete names first, then replay matches in declaration
    // order. A wildcard never supplies an object name, even if it is the
    // first definition to supply a field for an existing object.
    type Slot = { schema: string; kind: Kind | undefined; concrete: Entry; entries: Entry[] };
    const slots = new Map<string, Slot>();
    type Match = { entry: Entry; slot: Slot } | { entry: Entry; pattern: string; schema: string; app: JunosMember };
    const ordered: Match[] = [];
    const collection = parent === 'interfaces' || serverLists.has(parent) || splitNames.has(parent);
    for (const candidate of [...explicit, ...applied]) {
      const app = candidate.applications.at(-1);
      if (app) charge(app, candidate.node.params.length + candidate.node.id.length);
      const entry = expand(candidate, parent);
      const { node } = entry;
      const tokens = params(node);
      let schema = (parent + ' ' + (collection ? '*' : keyword(node))).trim();
      if (splitNames.has(schema) && tokens.length === 2) schema += ' *';
      const kind = kinds.get(schema);
      if ((kind === 'singleton' || kind === 'list') && emptyJunosValue(node)) continue;
      if (app && (!kind || (kind === 'named' && !collection && tokens.length < 2))) {
        issue(app.line, keyword(node) === 'logical-systems' ? 'logical-system' : 'unsupported-path');
        continue;
      }
      const name = tokens[collection ? 0 : 1];
      if (app && kind === 'named' && name?.startsWith('<')) {
        if (serverLists.has(parent) || !name.endsWith('>') || name.includes('\\') || tokens.length !== (collection ? 1 : 2)) {
          issue(app.line, 'wildcard');
        } else ordered.push({ entry, pattern: name, schema, app });
        continue;
      }
      // A rule may need the last written local scalar. Keep each explicit
      // occurrence in file order while the first still shadows group values.
      const repeated = !app && kind === 'singleton' && slots.has(schema);
      const key = kind === 'named' ? JSON.stringify(collection ? [keyword(node)] : tokens) : kind && !repeated ? schema : String(slots.size);
      let slot = slots.get(key);
      if (!slot) {
        slot = { schema, kind, concrete: entry, entries: [] };
        slots.set(key, slot);
      }
      ordered.push({ entry, slot });
    }
    for (const match of ordered) {
      if ('slot' in match) match.slot.entries.push(match.entry);
      else {
        const { entry, pattern, schema, app } = match;
        charge(app, slots.size);
        for (const target of slots.values()) {
          if (target.schema !== schema) continue;
          const name = params(target.concrete.node)[collection ? 0 : 1];
          if (name && matches(pattern, name, app)) target.entries.push(entry);
        }
      }
    }

    const output: ConfigNode[] = [];
    const localServers: ConfigNode[] = [];
    for (const { schema, kind, entries: group, concrete: first } of slots.values()) {
      const app = first.applications.at(-1);
      if (app && --remaining < 0) {
        issue(app.line, 'output-limit');
        throw exhausted;
      }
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
      const nameIndex = kind === 'named' ? (collection ? 0 : 1) : undefined;
      const step = { schema, words: id ? [id] : params(first.node), nameIndex };
      const merged = merge(chosen.flatMap((entry) => children(entry, descendants)), schema, [...path, step], excluded);
      // An unmatched pattern or an unsupported child does not constitute
      // an inherited setting. Preserve explicit empty sections and flags.
      if (app && !merged.length && first.node.children.some((child) => !emptyJunosValue(child))) continue;
      const node = copy(first.node, merged, id);
      sources.set(node, chosen.map(origin));
      // Junos displays distinct inherited servers before those set locally.
      if (parent === 'system name-server' && !first.applications.length) localServers.push(node);
      else output.push(node);
    }
    for (const name of additions) excluded.delete(name);
    for (const node of localServers) output.push(node);
    return output;
  }

  let resolved: ConfigNode[];
  try {
    resolved = merge(configuration.map(local), '', []);
  } catch (error) {
    if (error !== exhausted) throw error;
    // Discard partial inherited results. Keep all explicit statements.
    explicitOnly = true;
    resolved = merge(configuration.map(local), '', []);
  }
  if (!sawApplication) return unchanged;
  const effective = ConfigDocument.from({ roots: resolved,
    vendor: doc.vendor, inputFormat: doc.inputFormat, startLine: doc.startLine });
  const advice = unresolved.length
    ? 'Partial Junos inheritance. Review the device configuration with show configuration | display inheritance.'
    : undefined;
  return { effective, sources, unresolved, advice };
}
