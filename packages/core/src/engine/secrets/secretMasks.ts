// packages/core/src/engine/secrets/secretMasks.ts
//
// What the secret index masks: a statement's pieces, its masked node id, the words of a node that hold a
// secret, and a result's message, node id and remediation, each read from the index's walk and line spans
// (`SecretLines`) and kept once worked out. `SecretIndex` answers with it; the config sanitiser reads the
// walk and the spans only, so none of this is in its module.

import type { ConfigNode } from '../../types/ConfigNode';
import { MAX_LINE_LENGTH } from '../../constants';
import type { RuleResult } from '../../types/IRule';
import { quotedStrings } from '../../parser/lexLine';
import { AristaEOSSchema, isEosLeaf } from '../../parser/vendors/arista-eos';
import { type SecretLineContext, type SecretSpan, addLonePieces, blobSpans, classicSrosAlgorithmOf, isSeparatorAt, isXmlSecretName, lineSecrets, mayHoldSecret, urlSpans } from './spans';
import { isXmlText, lexicalParentLineOf, readContextOf, readIdContextOf } from './contexts';
import { SECRET_MASK, maskAnywhere, maskIdPieces, maskMessage, maskPieces, maskSecretParams, maskSecretText, maskSecretWordsIn, maskTextOf, maskUrls, spanPieces } from './project';
import { rememberUnmasked } from './results';
import { asciiLower } from './tokens';
import type { SecretLines } from './secretIndex';

const NO_PIECES: ReadonlySet<string> = /* @__PURE__ */ new Set();
const NO_WORDS: readonly string[] = /* @__PURE__ */ Object.freeze([]);

/** A hash of the three characters of `text` at `at`, one of 65,536. */
const trigram = (text: string, at: number): number =>
  (text.charCodeAt(at) * 961 + text.charCodeAt(at + 1) * 31 + text.charCodeAt(at + 2)) & 0xffff;

/** The `pieces` (lower case) that `id` holds: what masking the id by its pieces hides. */
const idPieces = (id: string, pieces: ReadonlySet<string>): ReadonlySet<string> => {
  if (pieces.size === 0) return NO_PIECES;
  const lower = asciiLower(id);
  let own: Set<string> | undefined;
  for (const piece of pieces) if (lower.includes(piece)) (own ??= new Set()).add(piece);
  return own ?? NO_PIECES;
};

/** The hash of a node that no message lists (a virtual root, a line without an id): no text marks it. */
const UNLISTED = 65536;

/** Up to this many lines, each id is looked for in the text directly. */
const SHORT_RUN = 16;

/** Both readers need matching quotes with room for content. The lexer can pair them across lines. */
const mayQuote = (text: string, quote: string): boolean => {
  const first = text.indexOf(quote);
  return first >= 0 && text.lastIndexOf(quote) - first >= 2;
};

/** Text seen by the lexer and by the reader that also pairs adjacent quotes after the URL pass. */
const quoteReading = (view: string): string => {
  const first = view.search(/['"]/);
  if (first < 0) return '';
  const last = Math.max(view.lastIndexOf("'"), view.lastIndexOf('"'));
  return JSON.stringify([view.slice(first, last + 1), ...quotedStrings(view).map(({ start, end }) => view.slice(start, end))]);
};

/** The multiplier of the rolling hash `#maskListed` finds ids by. */
const ROLL = 0x01000193;

/** The rolling hash of `text[at, at + length)`. */
const rollingHash = (text: string, at: number, length: number): number => {
  let h = 0;
  for (let i = at; i < at + length; i++) h = (Math.imul(h, ROLL) + text.charCodeAt(i)) | 0;
  return h;
};

/** The length of what `id` and `masked` share at their start, back to before any `*`: where a mask may start. */
const shownLength = (id: string, masked: string): number => {
  let n = 0;
  while (n < id.length && n < masked.length && id.charCodeAt(n) === masked.charCodeAt(n)) n++;
  while (n > 0 && id.charCodeAt(n - 1) === 42) n--;
  return n;
};

/** Where an id stands in a text: its range and the id, and what of the range its masked id masks. */
interface Listed {
  start: number;
  end: number;
  id: string;
  /** Where the mask starts, when the id masks anything. */
  from?: number;
  /** The range reaches past the id over the word it stands in, which is masked whole. */
  whole?: boolean;
}

interface ListingRange {
  start: number;
  end: number;
}

interface ListingEdit extends ListingRange {
  text: string;
  urlRepair?: true;
}

/** Probe a type 7 token with a word break where a following, separate listed command begins. */
const joinedType7 = (value: string, found: readonly Listed[], edges: Uint8Array): SecretSpan[] => {
  if (!/\b7\s/.test(value)) return [];
  const commandStart = (at: Listed): boolean =>
    edges[at.start] === 3 && /[0-9a-f]/i.test(value[at.start - 1] ?? '') &&
    /^(?:[g-z_]|[a-f][a-f0-9]*[g-z_\s-])/i.test(at.id);
  let starts: Set<number> | undefined;
  for (const at of found) if (commandStart(at)) (starts ??= new Set()).add(at.start);
  if (!starts) return [];
  const ordered = [...found].sort((a, b) => a.start - b.start);
  const breaks = new Set<number>();
  let covered = 0;
  let copied = 0;
  let view = '';
  for (const { start, end } of ordered) {
    // An overlapping id can contribute edges inside a single command. Only use an actual break.
    if (covered <= start && starts.has(start)) {
      breaks.add(start);
      view += value.slice(copied, start) + ' ';
      copied = start + 1;
    }
    covered = Math.max(covered, end);
  }
  if (breaks.size === 0) return [];
  return blobSpans(view + value.slice(copied)).filter(({ start, end }) => {
    if (!breaks.has(end)) return false;
    let storage = start;
    while (storage > 0 && /\s/.test(value[storage - 1] as string)) storage--;
    return storage < start && value[storage - 1] === '7' && edges.subarray(storage, end).includes(3);
  });
};

/** Keep raw tags and the full range in which earlier masks may expose a credential element to the XML reader. */
const listingXmlRanges = (value: string): ListingRange[] => {
  const ranges: ListingRange[] = [];
  const firstOpen = new Map<string, ListingRange>();
  for (const tag of value.matchAll(/<[^<>]*>?/g)) {
    const start = tag.index ?? 0;
    const text = tag[0];
    const range = { start, end: start + text.length };
    ranges.push(range);
    // XML_SECRET allows a trailing slash in a whitespace-led suffix, but not directly after the name.
    const marker = /^<(\/?)([A-Za-z][\w.-]{0,63})[\s>]/.exec(text);
    const name = marker?.[2];
    if (!name || !isXmlSecretName(name)) continue;
    if (marker?.[1] === '/') {
      if (text !== `</${name}>`) continue;
      // An earlier mask can remove a nearer opener or closer before XML is read.
      const earliest = firstOpen.get(name);
      if (earliest) earliest.end = range.end;
    } else if (!firstOpen.has(name)) {
      firstOpen.set(name, range);
    }
  }
  return ranges;
};

/** Discard a URL repair if its full overlapping edit group covers source the XML reader may still need. */
const withoutListingUrlsInXml = (value: string, edits: ListingEdit[]): ListingEdit[] => {
  const ranges = listingXmlRanges(value);
  const discarded = new Set<ListingEdit>();
  let range = 0;
  for (let i = 0; i < edits.length; ) {
    const first = edits[i] as ListingEdit;
    let end = first.end;
    let next = i + 1;
    for (; next < edits.length && (edits[next] as ListingEdit).start < end; next++) {
      end = Math.max(end, (edits[next] as ListingEdit).end);
    }
    while (range < ranges.length && (ranges[range] as ListingRange).end <= first.start) range++;
    const xml = ranges[range];
    if (xml && xml.start < end) {
      for (let j = i; j < next; j++) {
        const edit = edits[j] as ListingEdit;
        if (edit.urlRepair) discarded.add(edit);
      }
    }
    i = next;
  }
  return discarded.size === 0 ? edits : edits.filter((edit) => !discarded.has(edit));
};

/** Apply source-offset masks along with the existing node edits. Unchanged parts of ids stay visible. */
const applyListingEdits = (value: string, edits: ListingEdit[], preserveTags = false): string => {
  edits.sort((a, b) => a.start - b.start || b.end - a.end);
  const kept = preserveTags ? withoutListingUrlsInXml(value, edits) : edits;
  let text = '';
  let last = 0;
  for (let i = 0; i < kept.length; ) {
    const edit = kept[i] as ListingEdit;
    let end = edit.end;
    let j = i + 1;
    for (; j < kept.length && (kept[j] as ListingEdit).start < end; j++) end = Math.max(end, (kept[j] as ListingEdit).end);
    text += value.slice(last, edit.start) + (j === i + 1 ? edit.text : SECRET_MASK);
    last = end;
    i = j;
  }
  return text + value.slice(last);
};

/**
 * The hashes of the three-character runs of the text `#maskListed` reads: a hash is in it when its slot
 * holds `marked`. An id can be in the text only when its first and last three characters are.
 */
let seen: Uint32Array | undefined;
let marked = 0;

/**
 * The secret words of a line's spans, for masking a message by them (`spanPieces`), and the pieces of
 * each lone value however short they are (`addLonePieces`): a rule that echoes that value alone
 * (`7 Zq`, `ENC 123`) prints a secret.
 */
const piecesOfSpans = (line: string, spans: readonly SecretSpan[], whole: boolean | undefined): readonly string[] => {
  if (spans.length === 0 && whole !== true) return NO_WORDS;
  const pieces = spanPieces(line, spans, whole === true);
  if (!spans.some((span) => span.lone)) return pieces;
  const all = new Set(pieces);
  for (const span of spans) if (span.lone) addLonePieces(line.slice(span.start, span.end), all);
  return [...all];
};

/** The masking of one document's secret index, over its walk and line spans. */
export class SecretMasks {
  readonly #lines: SecretLines;
  /** By place in the walk: the hashes of each node's id's first and last three characters (`trigram`; 0 for a shorter id). */
  #heads: number[] | undefined;
  #tails: number[] | undefined;
  /** By place in the walk: the place of the last line below a node with children (`#runOf`), -1 when it is not in the tree. */
  readonly #ends: number[] = [];
  /** The pieces of a source line in its context (`lineContext`), by `loc` number. */
  readonly #linePieces = new Map<number, ReadonlySet<string>>();
  /** The pieces of a line in a context, by the context and the text: the nodes cut from one line share them. */
  readonly #textPieces = new Map<string, readonly string[]>();
  readonly #pieceCache = new Map<ConfigNode, ReadonlySet<string>>();
  /** A node's id masked as `maskSecretText` masks it, worked out with its pieces. */
  readonly #maskedIds = new Map<ConfigNode, string>();
  /** Proved syntax in the unchanged prefix of a masked classic SR OS ID. */
  #idAlgorithms?: Map<ConfigNode, readonly [number, number]>;
  /** `maskedId` of a node. */
  readonly #maskedFull = new Map<ConfigNode, string>();
  /** The pieces of every line below a node. */
  readonly #below = new Map<ConfigNode, ReadonlySet<string>>();
  #lexicalChildren?: ConfigNode[][];

  constructor(lines: SecretLines) {
    this.#lines = lines;
  }

  /** The id hashes of every node of the walk, worked out on the first message that lists many lines. */
  #hashes(): { heads: readonly number[]; tails: readonly number[] } {
    if (!this.#heads || !this.#tails) {
      const heads: number[] = [];
      const tails: number[] = [];
      for (const node of this.#lines.nodes) {
        const id = node.id;
        const short = id.length < 3;
        heads.push(node.type === 'virtual_root' || id === '' ? UNLISTED : short ? 0 : trigram(id, 0));
        tails.push(short ? 0 : trigram(id, id.length - 3));
      }
      this.#heads = heads;
      this.#tails = tails;
    }
    return { heads: this.#heads, tails: this.#tails };
  }

  /**
   * The source line `line` with its secret words masked (`maskSecretWords` in its context, and as the line
   * reads alone, so an indented line is read as nested and `community` beside a quoted name takes it), then
   * with the secret words of each statement that starts on it masked, those its masked id hides
   * (`maskedId`): the statement reads its words in its own context, where a value may be one that the line's
   * words do not show to be (a set line's `password <v>`, read as a line password). `''` without the text.
   */
  maskedLine(line: number): string {
    const text = this.#lines.source(line);
    if (text === undefined) return '';
    const context = this.#lines.lineContext(line);
    const pieces: ReadonlySet<string>[] = [];
    for (const node of this.#lines.nodesOn(line)) {
      const own = idPieces(node.id, this.pieces(node));
      if (own.size > 0) pieces.push(own);
    }
    return maskSecretWordsIn(text, [context, {}], pieces);
  }

  /** The pieces of a source line in its context. */
  #piecesAt(line: number): ReadonlySet<string> {
    let pieces = this.#linePieces.get(line);
    if (pieces) return pieces;
    const text = this.#lines.source(line);
    const context = this.#lines.lineContext(line);
    pieces = text === undefined ? NO_PIECES : new Set(piecesOfSpans(text, this.#lines.inheritedLineSpans(line), context.whole));
    this.#linePieces.set(line, pieces);
    return pieces;
  }

  /** The pieces of a node's raw text line in the node's own context. */
  #rawPieces(line: string, context: SecretLineContext, whole: boolean): readonly string[] {
    // the finder reads no secret on such a line (`lineSecrets`)
    if (!whole && context.snmp !== true && !mayHoldSecret(line)) return NO_WORDS;
    const key = `${context.snmp === true ? 1 : 0}${context.nested === true ? 1 : 0}${whole ? 1 : 0}${context.guessed === true ? 1 : 0}${line}`;
    let pieces = this.#textPieces.get(key);
    if (!pieces) {
      const secrets = lineSecrets(line, context, false, whole);
      pieces = piecesOfSpans(line, secrets.spans, secrets.whole);
      this.#textPieces.set(key, pieces);
    }
    return pieces;
  }

  /**
   * The secret words of a statement, lower case, for masking a message by them: the span texts of its id,
   * of every line of its raw text, and of the source line it starts on, each in its context (a line the
   * id was rebuilt from, shortened or cut from).
   */
  pieces(node: ConfigNode): ReadonlySet<string> {
    const cached = this.#pieceCache.get(node);
    if (cached) return cached;
    const pieces = new Set<string>();
    // A parent-oriented finding used to be checked on the lexical header.
    // Keep its values hidden if the finding or its line repeats one.
    const child = node.type === 'virtual_root' ? node.children[0] : node;
    const header = child && lexicalParentLineOf(child);
    if (header !== undefined && header < node.loc.startLine) {
      const parent = this.#lines.nodesOn(header)[0];
      for (const p of parent ? this.pieces(parent) : this.#piecesAt(header)) pieces.add(p);
      // A filtered copy without the header or its source can still repeat
      // a header value in a sibling. A parent rule can cite it unquoted.
      if (node.type === 'virtual_root' && !parent && this.#lines.source(header) === undefined) {
        this.#addChildren(pieces, this.#childrenOf(node, header));
      }
    }
    if (node.type !== 'virtual_root') {
      const scope = this.#lines.scopeOf(node);
      const id = lineSecrets(node.id, readIdContextOf(scope));
      for (const p of piecesOfSpans(node.id, id.spans, id.whole)) pieces.add(p);
      const masked = maskTextOf(node.id, id);
      this.#maskedIds.set(node, masked);
      if (scope?.classicSrosAuth?.id.algorithm) {
        const auth = id.spans.find((span) => classicSrosAlgorithmOf(span));
        const range = auth && classicSrosAlgorithmOf(auth);
        if (range && masked.startsWith(node.id.slice(0, range[1])) &&
            !piecesOfSpans(node.id, id.spans.filter((span) => span !== auth), id.whole).includes(asciiLower(node.id.slice(...range)))) {
          (this.#idAlgorithms ??= new Map()).set(node, range);
        }
      }
      const raw = node.rawText;
      const trimmed = raw.trim();
      // XML (PAN-OS): the raw text may be a whole one-line document
      const xml = isXmlText(trimmed);
      const lines = trimmed !== node.id && !xml ? raw.split('\n') : undefined;
      if (lines) {
        // the node's raw lines in its own context: a default community name on them stays shown
        const context = readContextOf(scope);
        const whole = scope?.whole === true;
        for (const line of lines) for (const p of this.#rawPieces(line, context, whole)) pieces.add(p);
      }
      // the source line it starts on, where the id and the raw text may not be that line: a line cut into
      // several nodes or holding a one-line document, an XML statement, a line the parser shortened
      const at = node.loc?.startLine;
      if (at !== undefined && this.#lines.doc.text !== undefined && ((lines?.[0] ?? raw).length >= MAX_LINE_LENGTH || xml || this.#lines.nodesOn(at).length > 1)) {
        const source = this.#lines.source(at)?.trim();
        if (source !== undefined && source.replace(/[ \t]+/g, ' ') !== node.id && !lines?.some((line) => line.trim() === source)) {
          for (const p of this.#piecesAt(at)) pieces.add(p);
        }
      }
    }
    this.#pieceCache.set(node, pieces);
    return pieces;
  }

  /**
   * Only findings need the original sibling list. Key it by source line so
   * a filtered copy can still use it after losing a childless header.
   */
  #childrenOf(node: ConfigNode, header: number | undefined): readonly ConfigNode[] {
    if (header === undefined) {
      if (node.children.length || node.blockDepth !== 0 || !node.loc ||
          (node.lexicalScope !== 'serving' && !isEosLeaf(node.id, this.#lines.doc.vendor ?? AristaEOSSchema))) return node.children;
      header = node.loc.startLine;
    }
    if (!this.#lexicalChildren) {
      const groups: ConfigNode[][] = this.#lexicalChildren = [];
      for (const child of this.#lines.nodes) {
        const line = lexicalParentLineOf(child);
        if (line !== undefined) (groups[line] ??= []).push(child);
      }
    }
    return this.#lexicalChildren[header] ?? node.children;
  }

  /** The pieces of every line below a node. */
  #piecesBelow(node: ConfigNode, children: readonly ConfigNode[] = node.children): ReadonlySet<string> {
    const cached = this.#below.get(node);
    if (cached) return cached;
    const pieces = new Set<string>();
    this.#addChildren(pieces, children);
    this.#below.set(node, pieces);
    return pieces;
  }

  #addChildren(pieces: Set<string>, children: readonly ConfigNode[]): void {
    for (const child of children) {
      for (const p of this.pieces(child)) pieces.add(p);
      if (child.children.length > 0) for (const p of this.#piecesBelow(child)) pieces.add(p);
    }
  }

  /**
   * Where the lines below `node` stand in the walk: they follow it, up to its last line (the last line
   * below its last child, and so on). Undefined for a node that is not in the tree; read once per node.
   */
  #runOf(node: ConfigNode, last: ConfigNode): readonly [number, number] | undefined {
    const at = this.#lines.placeOf(node);
    if (at === undefined) return undefined;
    // A projected virtual root can extend its lexical header's range with
    // loose commands. Cache the final branch independently of the header.
    const branch = this.#lines.placeOf(last);
    if (branch === undefined) return undefined;
    let end = this.#ends[branch];
    if (end === undefined) {
      for (let n = last.children.length; n > 0; n = last.children.length) last = last.children[n - 1] as ConfigNode;
      end = this.#lines.placeOf(last) ?? -1;
      this.#ends[branch] = end;
    }
    return end < 0 ? undefined : [at + 1, end + 1];
  }

  /**
   * `value` with the id of each line below `node` that it holds replaced by that line's masked node id
   * (`maskedId`): a message that lists the ids of a section's lines. `run`: where those lines stand in the walk
   * (`#runOf`). Every place each id stands is found first, then the text is built in one pass: a place that
   * no other overlaps is replaced by its masked id; where places overlap (an id inside another, or two that
   * share words), or an id that masks something stands inside a longer word, the text from the first place
   * any of them masks to the end of the last is one mask, so no part of a secret is left.
   *
   * Over many lines, an id is looked for only where `value` holds its first and last three characters, and
   * then by a rolling hash of each id length, so a long listing is read in time linear in its length per
   * length of id.
   */
  #maskListed(children: readonly ConfigNode[], run: readonly [number, number] | undefined, value: string): string {
    /** The lines that may be listed, by id: a node whose masked id masks something is the one an id stands for. */
    let byId: Map<string, ConfigNode> | undefined;
    const holds = (line: ConfigNode): void => {
      const id = line.id;
      if (id === '' || id.length > value.length) return;
      const known = (byId ??= new Map()).get(id);
      if (!known || (this.maskedId(known) === id && this.maskedId(line) !== id)) byId.set(id, line);
    };
    if (!run) {
      // a node that is not in the tree
      const visit = (list: readonly ConfigNode[]): void => {
        for (const line of list) {
          if (line.type !== 'virtual_root' && value.includes(line.id)) holds(line);
          visit(line.children);
        }
      };
      visit(children);
    } else {
      const [start, end] = run;
      const nodes = this.#lines.nodes;
      if (end - start <= SHORT_RUN) {
        for (let i = start; i < end; i++) {
          const line = nodes[i] as ConfigNode;
          if (line.type !== 'virtual_root' && value.includes(line.id)) holds(line);
        }
      } else {
        const { heads, tails } = this.#hashes();
        const marks = (seen ??= new Uint32Array(UNLISTED + 1));
        if (++marked > 0xffffffff) {
          marks.fill(0);
          marked = 1;
        }
        const mark = marked;
        marks[0] = mark;
        for (let i = 0; i + 2 < value.length; i++) marks[trigram(value, i)] = mark;
        for (let i = start; i < end; i++) {
          if (marks[heads[i] as number] === mark && marks[tails[i] as number] === mark) holds(nodes[i] as ConfigNode);
        }
      }
    }
    if (!byId) return value;
    const ids = byId;
    const found: Listed[] = [];
    if (byId.size <= SHORT_RUN) {
      for (const id of byId.keys()) for (let at = value.indexOf(id); at >= 0; at = value.indexOf(id, at + 1)) found.push({ start: at, end: at + id.length, id });
    } else {
      // by length: the hash of each id, then of each run of that length in the text
      const lengths = new Map<number, Map<number, string[]>>();
      for (const id of byId.keys()) {
        let table = lengths.get(id.length);
        if (!table) lengths.set(id.length, (table = new Map()));
        const h = rollingHash(id, 0, id.length);
        const same = table.get(h);
        if (same) same.push(id);
        else table.set(h, [id]);
      }
      for (const [length, table] of lengths) {
        let out = 1;
        for (let k = 1; k < length; k++) out = Math.imul(out, ROLL);
        let h = rollingHash(value, 0, length);
        for (let at = 0; ; at++) {
          const ids = table.get(h);
          if (ids) for (const id of ids) if (value.startsWith(id, at)) found.push({ start: at, end: at + length, id });
          if (at + length >= value.length) break;
          h = (Math.imul((h - Math.imul(value.charCodeAt(at), out)) | 0, ROLL) + value.charCodeAt(at + length)) | 0;
        }
      }
    }
    if (found.length === 0) return value;
    const maskedOf = (id: string): string => this.maskedId(ids.get(id) as ConfigNode);
    // What each place masks: from where its id's mask starts to its end. Where that touches a word the id is
    // only part of (`5` in `MH5TF6UF8XH`), the word is masked whole: masking part of it would leave the rest
    // of a secret word that no piece then finds.
    const edges = new Uint8Array(value.length + 1);
    for (const at of found) {
      // 1 where an id ends, 2 where one starts, 3 where two ids meet with nothing between them
      edges[at.end] = (edges[at.end] as number) | 1;
      edges[at.start] = (edges[at.start] as number) | 2;
    }
    const precise: ListingEdit[] = joinedType7(value, found, edges).map(({ start, end }) => ({ start, end, text: SECRET_MASK }));
    let hasUrlRepairs = false;
    for (const { start, end } of urlSpans(value)) {
      if (edges.subarray(start, end + 1).includes(3)) {
        precise.push({ start, end, text: SECRET_MASK, urlRepair: true });
        hasUrlRepairs = true;
      }
    }
    for (const at of found) {
      const masked = maskedOf(at.id);
      if (masked === at.id) continue;
      const shown = shownLength(at.id, masked);
      let from = at.start + shown;
      let to = at.end;
      if (shown === 0) while (from > 0 && !isSeparatorAt(value, from - 1)) from--;
      if (masked.endsWith(SECRET_MASK)) while (to < value.length && !isSeparatorAt(value, to)) to++;
      at.from = from;
      at.whole = from < at.start + shown || to > at.end;
      at.start = Math.min(at.start, from);
      at.end = to;
    }
    // A blob the text reads across two ids is one more place, masked whole: the masks of the places alone may cut
    // it where no pattern then finds it. That is two ids that meet inside the blob with nothing between them
    // (`exec-timeout 7 0` before `40917738215` reads as one type 7 value), or an id that ends in the blob's
    // storage word with only white space after it (`password 7`, a line break, `40917738215`). A blob inside one
    // id, or one that runs on over a separator between two ids, is left to the ids' masks.
    for (const { start, end } of blobSpans(value)) {
      let s = start;
      while (s > 0 && /\s/.test(value[s - 1] as string)) s--;
      // a blob that starts with a word character follows its storage word (`7`, `ENC`): here the end of an id
      const stored = edges[s] && /\w/.test(value[start] as string);
      // The ENC reader also accepts '+' and '/' at the start of base64. Mask just its value, keeping any tail in its id.
      const base64 = edges[s] && s < start && (value[start] === '+' || value[start] === '/') && value.slice(s - 3, s) === 'ENC';
      if (stored || edges.subarray(start, end).includes(3)) found.push({ start, end, id: '', from: start, whole: true });
      else if (base64) precise.push({ start, end, text: SECRET_MASK });
    }
    found.sort((a, b) => a.start - b.start || b.end - a.end);
    const repairs = precise.length;
    const useEdits = repairs > 0;
    let text = '';
    let last = 0;
    const write = (start: number, end: number, replacement: string): void => {
      if (useEdits) precise.push({ start, end, text: replacement });
      else {
        text += value.slice(last, start) + replacement;
        last = end;
      }
    };
    for (let i = 0; i < found.length; ) {
      const first = found[i] as Listed;
      // the places that overlap it, also through one another
      let end = first.end;
      let j = i + 1;
      for (; j < found.length && (found[j] as Listed).start < end; j++) end = Math.max(end, (found[j] as Listed).end);
      if (j === i + 1 && first.whole !== true) {
        if (first.from !== undefined) {
          const masked = maskedOf(first.id);
          const prefix = first.from - first.start;
          let to = masked.length;
          // Leave identical trailing text outside the edit so a proved range can stop at its own end.
          while (useEdits && end > first.from && to > prefix &&
                 masked.charCodeAt(to - 1) !== 42 && value[end - 1] === masked[to - 1]) {
            end--;
            to--;
          }
          write(first.from, end, masked.slice(prefix, to));
        }
      } else {
        let from = end;
        for (let k = i; k < j; k++) {
          const at = found[k] as Listed;
          if (at.from !== undefined) from = Math.min(from, at.from);
        }
        if (from < end) write(from, end, SECRET_MASK);
      }
      i = j;
    }
    if (!useEdits) return text + value.slice(last);
    const prior = mayQuote(value, '"') || mayQuote(value, "'") ? applyListingEdits(value, precise.slice(repairs)) : undefined;
    const updated = applyListingEdits(value, precise, hasUrlRepairs && value.includes('</'));
    // A quote inside a repaired range can also delimit an independently masked value.
    return prior !== undefined && quoteReading(maskUrls(prior)) !== quoteReading(maskUrls(updated)) ? prior : updated;
  }

  /** Mask the id as a configuration line and omit any inline notice from the result label. */
  #maskedIdText(node: ConfigNode): string {
    this.pieces(node);
    const id = this.#maskedIds.get(node) ?? maskSecretText(node.id, readContextOf(this.#lines.scopeOf(node)));
    // Keep delimiter-only headers. Even empty or negated declarations can have trailing text.
    const banner = /^(?:(?:no|default)\s+)?banner\s+(?:motd|login|exec)\s+/i.exec(id);
    if (banner && id.slice(banner[0].length) !== node.block?.delimiter) return banner[0] + SECRET_MASK;
    // RouterOS can inline the menu and use any property order. Hide its arguments even when
    // an unrelated finding uses this command as its location in a partial configuration.
    if (!this.#lines.doc.vendor || this.#lines.doc.vendor.id === 'mikrotik-routeros') {
      const note = /^(?:\/system[ \t/]+note[ \t/]+)?set(?=[ \t])/i.exec(id);
      if (note && /[ \t]note[ \t]*=/i.test(id)) return note[0] + ' note=' + SECRET_MASK;
    }
    return id;
  }

  /** A node's id as the engine masks a result's `nodeId`: as a configuration line, then by the node's pieces. */
  maskedId(node: ConfigNode): string {
    let masked = this.#maskedFull.get(node);
    if (masked === undefined) {
      const text = this.#maskedIdText(node);
      const pieces = this.pieces(node);
      const algorithm = this.#idAlgorithms?.get(node);
      masked = algorithm ? maskIdPieces(text, pieces, algorithm) : maskPieces(text, pieces);
      this.#maskedFull.set(node, masked);
    }
    return masked;
  }

  /**
   * The indexes of `node.words` that hold any secret span: of its source line when the words were read
   * from it, else of its id (a statement rebuilt from `set` or XML input), else of both.
   */
  secretWords(node: ConfigNode): readonly number[] {
    const words = node.words;
    if (words.length === 0 || node.type === 'virtual_root') return [];
    const scope = this.#lines.scopeOf(node);
    const raw = node.rawText.split('\n')[0] ?? '';
    const fits = (text: string): boolean =>
      words.every((w) => {
        if (w.end > text.length) return false;
        const at = text.slice(w.start, w.end);
        return w.quoted ? at.includes(w.text) : at === w.text;
      });
    const spans: SecretSpan[] = [];
    const rawFits = fits(raw);
    const idFits = fits(node.id);
    // the text the offsets index; when that is unclear, both (fail closed)
    if (rawFits || !idFits) spans.push(...lineSecrets(raw, readContextOf(scope), false, scope?.whole === true).spans);
    if (idFits || !rawFits) spans.push(...lineSecrets(node.id, readIdContextOf(scope)).spans);
    const out: number[] = [];
    words.forEach((w, i) => {
      if (spans.some((s) => s.start < w.end && w.start < s.end)) out.push(i);
    });
    return out;
  }

  /** Masks text of the engine's logs about `node`: its id as `maskedId`, other text as its lines and by its pieces. */
  maskForNode(node: ConfigNode, text: string): string {
    if (text === node.id) return this.maskedId(node);
    const context = readContextOf(this.#lines.scopeOf(node));
    return maskAnywhere(maskMessage(maskSecretText(text, context), this.pieces(node)));
  }

  /**
   * `result` (produced by checking `node`) with its message, `nodeId` and remediation masked; a new object
   * when anything changed. The message and remediation are masked by the pieces of the lines the result
   * reports on (the checked node, the nodes that start on the result's line or that line itself, its
   * `nodeId`); for a node with children, also where they quote a line below it: its id, masked as that
   * line's node id is (a message that lists the children's ids), and a quoted string made of its pieces.
   * The `nodeId` is masked as a configuration line, then by the same pieces.
   */
  maskResult(result: RuleResult, node: ConfigNode): RuleResult {
    const own = this.pieces(node);
    const projected = node.type === 'virtual_root' ? node.children.find((child) => typeof child.lexicalScope === 'number') : undefined;
    const header = projected && lexicalParentLineOf(projected);
    const owner = header === undefined ? node : this.#lines.nodesOn(header)[0];
    /** The pieces of the other lines the result reports on, when there are any. */
    let more: Set<string> | undefined;
    const add = (found: Iterable<string>): void => {
      for (const p of found) if (!own.has(p)) (more ??= new Set()).add(p);
    };
    /** The node whose id is the result's nodeId. */
    let idNode: ConfigNode | undefined = result.nodeId === node.id ? node : undefined;
    const line = result.loc?.startLine;
    let others: readonly ConfigNode[] | undefined;
    let linePieces: ReadonlySet<string> | undefined;
    if (line !== undefined && (line !== node.loc?.startLine || projected)) {
      others = this.#lines.nodesOn(line);
      for (const other of others) {
        add(this.pieces(other));
        if (!idNode && other.id === result.nodeId) idNode = other;
      }
      if (others.length === 0) {
        linePieces = this.#piecesAt(line);
        add(linePieces);
      }
    }
    let ownId: string | undefined;
    if (!idNode && typeof result.nodeId === 'string') {
      // A gap at a configuration rule's anchor does not nest a separate
      // global section. Require its exact masked path before changing scope.
      let scope = this.#lines.scopeOf(node);
      const reported = others?.length === 1 ? others[0] : undefined;
      if (scope?.guessed && !scope.whole && !scope.snmp && node.lexicalScope === undefined &&
          !this.#lines.doc.uncertainTopLevel(node) && reported?.type === 'section' && reported.blockDepth === 0 &&
          reported.words?.length === reported.params.length && result.nodeId.endsWith(SECRET_MASK)) {
        const first = this.secretWords(reported)[0];
        if (first !== undefined && result.nodeId === maskSecretParams(reported.params, first)) scope = this.#lines.scopeOf(reported);
      }
      const read = lineSecrets(result.nodeId, readContextOf(scope));
      ownId = maskTextOf(result.nodeId, read);
      add(piecesOfSpans(result.nodeId, read.spans, read.whole));
    }
    const all: ReadonlySet<string> = more ? new Set([...own, ...more]) : own;
    // a rule that judges a section may list the lines below it or quote a value of one ("community "public" is a default")
    // Projected children may have siblings in a separate branch of the
    // original header. Keep both those and any loose commands in this root.
    let children = this.#childrenOf(node, header);
    if (header !== undefined) {
      const loose = node.children.filter((child) => typeof child.lexicalScope !== 'number');
      if (loose.length) children = [...children, ...loose];
    }
    const last = children.at(-1);
    const quotes = last && (node.type !== 'virtual_root' || projected);
    // Without the header the siblings need not form a contiguous run.
    const run = owner && last ? this.#runOf(owner, last) : undefined;
    const text = (value: string): string => {
      const listed = last ? this.#maskListed(children, run, value) : value;
      const below = quotes && (mayQuote(listed, '"') || mayQuote(listed, "'")) ? this.#piecesBelow(node, children) : undefined;
      return maskAnywhere(maskMessage(listed, all, below));
    };
    const message = typeof result.message === 'string' ? text(result.message) : result.message;
    let nodeId = result.nodeId;
    if (typeof nodeId === 'string') {
      const range = idNode && this.#idAlgorithms?.get(idNode);
      if (idNode && range) {
        const word = asciiLower(idNode.id.slice(...range));
        // Retain inherited masking when another reported statement independently supplies the same piece.
        const inherited = (other: ConfigNode): boolean =>
          other !== idNode && this.pieces(other).has(word) && !this.#idAlgorithms?.has(other);
        const shared = inherited(node) || linePieces?.has(word) || others?.some(inherited);
        const idText = this.#maskedIdText(idNode);
        nodeId = shared ? maskPieces(idText, all) : maskIdPieces(idText, all, range);
      } else {
        // the node's own id with its own pieces is its masked id
        nodeId = idNode === node && !more ? this.maskedId(node) : maskPieces(idNode ? this.#maskedIdText(idNode) : (ownId ?? ''), all);
      }
    }
    const remediation =
      typeof result.remediation !== 'string' ? result.remediation : result.remediation === result.message ? message : text(result.remediation);
    if (message === result.message && nodeId === result.nodeId && remediation === result.remediation) return result;
    const masked: RuleResult = { ...result, message, nodeId };
    if (remediation !== undefined) masked.remediation = remediation;
    if (message !== result.message) rememberUnmasked(masked, result);
    return masked;
  }
}
