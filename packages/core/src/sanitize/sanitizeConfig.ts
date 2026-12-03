// The config sanitiser (gecko#60, design D1-D10): replaces secrets and identity in a device
// configuration with stable placeholders, line by line. The CLI and the playground share this one
// function. It keeps every line and its ending, maps one value to one placeholder, changes nothing on
// a second run, and replaces when in doubt. Values are matched by string scanning and Map or Set
// lookup only; no pattern is built from the input, and nothing reported or thrown holds an input value.

import { MAX_LINE_LENGTH } from '../constants';
import { isBlobText, lineSecretContexts, secretSpans, tokenize } from '../engine/secretMask';
import type { SecretSpanKind } from '../engine/secretMask';
import { SchemaAwareParser } from '../parser/SchemaAwareParser';
import type { VendorSchema } from '../parser/VendorSchema';
import { defaultVendor, detectVendorWithConfidence, getVendor, isValidVendor } from '../parser/vendors';
import type { ConfigNode } from '../types/ConfigNode';
import { AddressMap } from './addresses';
import { PEM_BEGIN, PEM_END, armourEnd, bannerText, closingQuoteAt, delimiterAt, isHexDump, isPemBody, openQuoteAt } from './blocks';
import { isHexCode } from './chars';
import { LineClaims } from './claims';
import type { Claim, How } from './claims';
import { KEPT_COMMENT } from './comments';
import { isKeptName } from './names';
import { firstTokenOf, scanPatterns } from './patterns';
import { isPlaceholderValue } from './placeholder-values';
import { Placeholders, hasMarker, isOwnPlaceholder } from './placeholders';
import { NOT_A_SECRET, identityValues, isKeptCommunity } from './statements';
import { SANITIZE_CATEGORIES, SanitizeError } from './types';
import type { SanitizeCategory, SanitizeNotice } from './types';

export interface SanitizeOptions {
  /** A vendor id; omitted or 'auto' detects it as the CLI does. An unknown id throws SanitizeError. */
  vendorId?: string;
  /** Keep descriptions, remarks, comments and banners (default false). */
  keepText?: boolean;
}

/** One replacement in the output: 0-based line, UTF-16 offsets within that output line. */
export interface SanitizedSpan {
  line: number;
  start: number;
  end: number;
  category: SanitizeCategory;
}

export interface SanitizeReport {
  /** The platform whose statements were read; null when none was detected (notice `vendor-unknown`). */
  vendor: { id: string; name: string } | null;
  lines: number;
  replacedLines: number;
  /** values = distinct input values; replacements = places replaced. */
  counts: Record<SanitizeCategory, { values: number; replacements: number }>;
  notices: SanitizeNotice[];
}

export interface SanitizeResult {
  text: string;
  spans: SanitizedSpan[];
  report: SanitizeReport;
}

// ---------------------------------------------------------------------------
// What the parsed tree tells about each line

/** A line inside a free-text block of the parser (a banner, a certificate hex dump). */
interface OpaqueLine {
  /** `text`: banner text; `hex`: a certificate body; `keep`: the line that ends the block. */
  kind: 'text' | 'hex' | 'keep';
  /** The delimiter that ends the banner on this line: the text stops before it. */
  until?: string;
}

interface Structure {
  /** Per line where a statement starts: the ids of the enclosing statements, outermost first. */
  parents: Map<number, readonly string[]>;
  /** Per line: SNMP section, and whole line a secret (`lineSecretContexts`). A missing line is neither. */
  contexts: Map<number, { snmp: boolean; whole: boolean }>;
  opaque: Map<number, OpaqueLine>;
}

const NO_PARENTS: readonly string[] = [];
const KEEP: OpaqueLine = { kind: 'keep' };

const emptyStructure = (): Structure => ({ parents: new Map(), contexts: new Map(), opaque: new Map() });

/**
 * One walk of the tree, with the path to each node carried along (the same ids `ancestorsOf` gives,
 * without its per-node search, which is not linear over a flat file).
 */
const readStructure = (nodes: readonly ConfigNode[], schema: VendorSchema, texts: readonly string[], pathInLine: boolean): Structure => {
  const structure: Structure = { parents: new Map(), contexts: lineSecretContexts(nodes), opaque: new Map() };
  const blocks = schema.opaqueBlocks;
  const markOpaque = (from: number, to: number): void => {
    const first = texts[from] ?? '';
    const trimmed = first.trim();
    const def = blocks?.find((d) => d.pattern.test(trimmed));
    const hex = tokenize(trimmed)[0]?.word === 'certificate';
    for (let i = from + 1; i < to; i++) structure.opaque.set(i, { kind: hex ? 'hex' : 'text' });
    const end = def?.end;
    if (end === 'delimiter' && !hex) structure.opaque.set(to, { kind: 'text', until: bannerText(first)?.delimiter ?? '' });
    else if (end === 'delimiter-line' || (end instanceof RegExp && end.test((texts[to] ?? '').trim()))) structure.opaque.set(to, KEEP);
    else structure.opaque.set(to, { kind: hex ? 'hex' : 'text' });
  };
  const walk = (list: readonly ConfigNode[], parents: readonly string[]): void => {
    for (const node of list) {
      const real = node.type !== 'virtual_root';
      if (real && node.loc) {
        const line = node.loc.startLine;
        // a `set` or full-path line names its own path: the tree built from it is not where the line stands
        if (!pathInLine && !structure.parents.has(line)) structure.parents.set(line, parents);
        const last = Math.min(node.loc.endLine, texts.length - 1);
        if (blocks && node.children.length === 0 && last > line) markOpaque(line, last);
      }
      if (node.children.length > 0) walk(node.children, real ? [...parents, node.id] : parents);
    }
  };
  walk(nodes, NO_PARENTS);
  return structure;
};

// ---------------------------------------------------------------------------
// Small tests

type PlainCategory = Exclude<SanitizeCategory, 'ipv4' | 'ipv6' | 'mac'>;
const plainCategory = (category: SanitizeCategory): PlainCategory =>
  category === 'ipv4' || category === 'ipv6' || category === 'mac' ? 'secret' : category;

/** A value that is already a placeholder: ours, or one another tool left (D1, D4). It is kept and not counted. */
const isKept = (value: string): boolean => isPlaceholderValue(value) || isOwnPlaceholder(value) || hasMarker(value);

const isBlankAt = (text: string, i: number): boolean => {
  const c = text.charCodeAt(i);
  return c === 32 || (c >= 9 && c <= 13);
};

/** Several words that are all placeholders already: the text of a line sanitised before (D2.3). */
const isKeptWords = (value: string): boolean => {
  let words = 0;
  let start = -1;
  for (let i = 0; i <= value.length; i++) {
    if (i < value.length && !isBlankAt(value, i)) {
      if (start < 0) start = i;
    } else if (start >= 0) {
      if (!isKept(value.slice(start, i))) return false;
      words++;
      start = -1;
    }
  }
  return words > 1;
};

/** The range of the word that names the value at `start`: the token before it, or the name of its `name=value` setting. */
const wordBefore = (text: string, start: number): [number, number] => {
  let end = start;
  if (end > 0 && (text[end - 1] === '"' || text[end - 1] === "'")) end--;
  if (end > 0 && text[end - 1] === '=') end--;
  else while (end > 0 && isBlankAt(text, end - 1)) end--;
  let from = end;
  while (from > 0 && !isBlankAt(text, from - 1) && text[from - 1] !== '=') from--;
  return [from, end];
};

/** The Junos marker `## SECRET-DATA` is never a value, whatever stands before it. */
const isSecretDataMarker = (value: string): boolean => value === '##' || value.toUpperCase() === 'SECRET-DATA';

/** A number of up to three digits is a key id, a level or a type in every keyword table, as message masking reads it. */
const isSmallNumber = (value: string): boolean => {
  if (value.length > 3) return false;
  for (let i = 0; i < value.length; i++) if (value.charCodeAt(i) < 48 || value.charCodeAt(i) > 57) return false;
  return true;
};

/**
 * Comment leaders of the supported CLIs. A line that starts with one is a comment on every platform:
 * none of them writes a statement that way. A comment a platform marks without a leader (Junos
 * `inactive:`, SR OS `echo`) is read as a statement, so its secrets are found.
 */
const COMMENT_LEADERS: readonly string[] = ['!', '#', ';', '//', '/*'];
const isComment = (text: string): boolean => {
  const trimmed = text.trimStart();
  return COMMENT_LEADERS.some((leader) => trimmed.startsWith(leader));
};

/** A cheap test before `bannerText` splits the line. */
const BANNER_HINT = /banner/i;

/** Platforms whose quoted values never run over several lines (their banners are the parser's free-text blocks). */
const ONE_LINE_QUOTES: ReadonlySet<string> = new Set(['arista-eos', 'aruba-aoscx', 'aruba-aosswitch', 'aruba-wlc', 'cisco-ios', 'cisco-nxos', 'cumulus-linux']);

const SECRET_CATEGORIES: readonly SanitizeCategory[] = ['secret', 'snmp-community'];

/** A value is spread to other lines when it is long enough to be no accident (D3 rule 6). */
const isSpreadable = (value: string): boolean => {
  if (value.length >= 6) return true;
  if (value.length < 4) return false;
  let classes = 0;
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    classes |= c >= 48 && c <= 57 ? 1 : c >= 65 && c <= 90 ? 2 : c >= 97 && c <= 122 ? 4 : 8;
  }
  return (classes & (classes - 1)) !== 0;
};

/** The offset where a structured secret starts with its storage word (`7 <hex>`, `ENC <base64>`), else `start`. */
const withStorageWord = (text: string, start: number, end: number): number => {
  let word = start;
  while (word > 0 && (text[word - 1] === ' ' || text[word - 1] === '\t')) word--;
  if (word === start || word === 0) return start;
  const bodyIs = (accept: (code: number) => boolean): boolean => {
    for (let i = start; i < end; i++) if (!accept(text.charCodeAt(i))) return false;
    return true;
  };
  if (text[word - 1] === '7' && (word === 1 || isBlankAt(text, word - 2))) return bodyIs(isHexCode) ? word - 1 : start;
  if (word >= 3 && text.startsWith('ENC', word - 3) && (word === 3 || isBlankAt(text, word - 4))) {
    const isBase64 = (c: number): boolean => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 43 || c === 47 || c === 61;
    return bodyIs(isBase64) ? word - 3 : start;
  }
  return start;
};

const CDATA = '<![CDATA[';

/** The lower-case name of the XML element whose text starts at `start` ('' when it is not element text). */
const xmlNameBefore = (text: string, start: number): string => {
  let at = start;
  while (at > 0 && isBlankAt(text, at - 1)) at--;
  if (text.startsWith(CDATA, at - CDATA.length)) at -= CDATA.length;
  while (at > 0 && isBlankAt(text, at - 1)) at--;
  if (at < 2 || text[at - 1] !== '>') return '';
  const open = text.lastIndexOf('<', at - 1);
  if (open < 0) return '';
  let end = open + 1;
  while (end < at - 1 && !isBlankAt(text, end)) end++;
  return text.slice(open + 1, end).toLowerCase();
};

/**
 * An opening XML tag that ends the line with text after it (`<login-banner>Property of ...`): its name
 * and the offset of the text. Undefined for a closed element, a self-closing tag or a tag alone.
 */
const openXmlText = (line: string): { name: string; at: number } | undefined => {
  const open = line.lastIndexOf('<');
  const close = open < 0 ? -1 : line.indexOf('>', open);
  if (close < 0 || line[close - 1] === '/' || line.slice(close + 1).trim() === '') return undefined;
  let end = open + 1;
  while (end < close && !isBlankAt(line, end)) end++;
  const name = line.slice(open + 1, end);
  const first = name.charCodeAt(0);
  if (!((first >= 65 && first <= 90) || (first >= 97 && first <= 122)) || name.length > 63) return undefined;
  for (let i = 1; i < name.length; i++) {
    const c = name.charCodeAt(i);
    const ok = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 45 || c === 46 || c === 95;
    if (!ok) return undefined;
  }
  return { name, at: close + 1 };
};

/** The range of a token without its quotes, `;` and braces; undefined when nothing else is left. */
const tokenValue = (text: string, start: number, end: number): [number, number] | undefined => {
  let s = start;
  let e = end;
  const isEdge = (c: string | undefined): boolean => c === '"' || c === "'" || c === ';' || c === '{' || c === '}';
  while (e > s && isEdge(text[e - 1])) e--;
  while (s < e && (text[s] === '"' || text[s] === "'")) s++;
  return s < e ? [s, e] : undefined;
};

// ---------------------------------------------------------------------------

class Sanitiser {
  readonly #texts: readonly string[];
  readonly #structure: Structure;
  /** The platform whose identity rows apply; undefined applies every platform's rows. */
  readonly #vendorId: string | undefined;
  readonly #keepText: boolean;
  readonly #quotesRunOn: boolean;
  /** The last line that holds a `"`: an open quote after it closes nowhere. */
  readonly #lastQuoteLine: number;
  /** The last line that holds `*` `/`: a block comment opened after it closes nowhere. */
  readonly #lastCommentClose: number;
  readonly #placeholders: Placeholders;
  readonly #addresses: AddressMap;

  // pass 1
  #pem = false;
  #blockComment = false;
  /** A value left open at the end of a line: what closes it, and whether it is a secret. */
  #open: { close: string; secret: boolean } | undefined;
  readonly #long = new Set<number>();
  /** The category each collected value has everywhere in the file (D2.2). */
  readonly #canon = new Map<string, { category: SanitizeCategory; how: How }>();
  /** Words that stand as configuration in the file: the first token of each line and the word before each value. */
  readonly #configWords = new Set<string>();

  // pass 2
  readonly #domains = new Map<string, string>();
  #nextDomain: number;
  readonly #bodies = new Map<string, string>();
  readonly #seen: Record<'ipv4' | 'ipv6' | 'mac', Set<string>> = { ipv4: new Set(), ipv6: new Set(), mac: new Set() };
  /** The category of the replacement `#replacement` just made. */
  #as: SanitizeCategory = 'secret';
  readonly spans: SanitizedSpan[] = [];
  readonly replacements = new Map<SanitizeCategory, number>();
  replacedLines = 0;

  constructor(content: string, texts: readonly string[], structure: Structure, schema: VendorSchema | undefined, parsed: boolean, keepText: boolean) {
    this.#texts = texts;
    this.#structure = structure;
    this.#vendorId = parsed ? schema?.id : undefined;
    this.#keepText = keepText;
    this.#quotesRunOn = !schema || !parsed || !ONE_LINE_QUOTES.has(schema.id);
    let last = texts.length - 1;
    while (last >= 0 && !(texts[last] ?? '').includes('"')) last--;
    this.#lastQuoteLine = last;
    last = texts.length - 1;
    while (last >= 0 && !(texts[last] ?? '').includes('*/')) last--;
    this.#lastCommentClose = last;
    this.#placeholders = new Placeholders(content);
    this.#addresses = new AddressMap(content);
    // `dN.example.net` names already in the input keep their numbers (D2.3)
    let max = 0;
    const suffix = '.example.net';
    for (let at = content.indexOf(suffix); at !== -1; at = content.indexOf(suffix, at + 1)) {
      let from = at;
      while (from > 0 && at - from < 9 && content.charCodeAt(from - 1) >= 48 && content.charCodeAt(from - 1) <= 57) from--;
      if (from < at && content[from - 1] === 'd') max = Math.max(max, Number(content.slice(from, at)));
    }
    this.#nextDomain = max + 1;
  }

  /** Both passes: the output lines, in order. */
  run(): string[] {
    const texts = this.#texts;
    const claims: (readonly Claim[] | undefined)[] = new Array<readonly Claim[] | undefined>(texts.length);
    for (let i = 0; i < texts.length; i++) {
      const text = texts[i] ?? '';
      if (text === '') continue;
      const line = this.#analyse(i, text);
      const found = line.list;
      if (this.#long.has(i)) {
        claims[i] = found;
        continue;
      }
      this.#configWords.add(firstTokenOf(text));
      if (found.length === 0) continue;
      claims[i] = found;
      for (const claim of found) {
        if (claim.how !== 'domain' && (claim.how !== 'plain' || claim.category === 'text')) continue;
        const value = text.slice(claim.start, claim.end);
        if (!this.#canon.has(value) && !isKept(value)) this.#canon.set(value, { category: claim.category, how: claim.how });
        // the word that names the value is configuration, unless it is a value itself
        const [from, to] = wordBefore(text, claim.start);
        if (to > from && line.free(from, to)) this.#configWords.add(text.slice(from, to));
      }
    }

    const propagate = new Map<string, { category: SanitizeCategory; how: How }>();
    const domains = new Set<string>();
    for (const [value, known] of this.#canon) {
      if (known.how === 'domain' && value.includes('.')) domains.add((value.endsWith('.') ? value.slice(0, -1) : value).toLowerCase());
      if (isSpreadable(value) && !this.#configWords.has(value)) propagate.set(value, known);
    }
    const context = { propagate, domains, macSixSix: this.#vendorId === 'aruba-aosswitch' };

    const out: string[] = new Array<string>(texts.length);
    for (let i = 0; i < texts.length; i++) {
      const text = texts[i] ?? '';
      if (text === '') {
        out[i] = text;
        continue;
      }
      const line = new LineClaims(text, claims[i]);
      if (!this.#long.has(i)) scanPatterns(line, context);
      out[i] = this.#apply(i, line);
    }
    return out;
  }

  get slotsExhausted(): boolean {
    return this.#addresses.slotsExhausted;
  }

  /** Distinct input values replaced, per category. */
  values(): Record<SanitizeCategory, number> {
    const values = this.#placeholders.counts();
    values.name += this.#domains.size;
    values.secret += this.#bodies.size;
    values.ipv4 = this.#seen.ipv4.size;
    values.ipv6 = this.#seen.ipv6.size;
    values.mac = this.#seen.mac.size;
    return values;
  }

  // -------------------------------------------------------------------------
  // Pass 1: what rules 1 to 4 claim in a line

  #analyse(i: number, text: string): LineClaims {
    const claims = new LineClaims(text);
    if (text.length > MAX_LINE_LENGTH) {
      // too long to read: replaced whole (design: linear, and nothing of it survives)
      this.#long.add(i);
      claims.add(0, text.length, 'token', 'plain');
      return claims;
    }

    // Rule 1: PEM armour. The armour lines stay; every line between them is generated.
    let to = text.length;
    if (this.#pem) {
      const end = text.indexOf(PEM_END);
      if (end >= 0) {
        claims.add(0, end, 'secret', 'base64');
        this.#pem = false;
        if (this.#open && this.#closeOf(this.#open.close, text, armourEnd(text, end, PEM_END)) >= 0) this.#open = undefined;
        return claims;
      }
      if (isPemBody(text)) {
        claims.add(0, text.length, 'secret', 'base64');
        return claims;
      }
      this.#pem = false; // no END line: the block ends at the first line that cannot be its body
    }
    const begin = text.indexOf(PEM_BEGIN);
    if (begin >= 0) {
      const body = armourEnd(text, begin, PEM_BEGIN);
      const end = text.indexOf(PEM_END, body);
      claims.add(body, end < 0 ? text.length : end, 'secret', 'base64');
      this.#pem = end < 0;
      to = begin; // the statement is what stands before the armour
    }

    // Rules 1 and 4: lines inside the parser's free-text blocks
    const opaque = this.#structure.opaque.get(i);
    if (opaque) {
      if (opaque.kind === 'hex') claims.add(0, to, 'secret', 'hex');
      else if (opaque.kind === 'text' && !this.#keepText) {
        const until = opaque.until === undefined ? -1 : delimiterAt(text, opaque.until, 0);
        claims.add(0, until < 0 ? to : Math.min(until, to), 'text', 'plain');
      }
      return claims;
    }
    if (this.#blockComment) {
      const close = text.indexOf('*/');
      if (!this.#keepText) claims.add(0, close < 0 ? to : Math.min(close, to), 'text', 'plain');
      if (close >= 0) this.#blockComment = false;
      return claims;
    }
    if (this.#open) {
      const close = this.#closeOf(this.#open.close, text, 0);
      if (close < 0 && this.#open.close !== '"' && text.includes('<')) {
        this.#open = undefined; // other markup before the closing tag: not this element's text
      } else {
        const end = close < 0 ? to : Math.min(close, to);
        if (this.#open.secret) claims.add(0, end, 'secret', 'plain');
        else if (!this.#keepText) claims.add(0, end, 'text', 'plain');
        if (close >= 0) this.#open = undefined;
        return claims;
      }
    }
    if (isHexDump(text)) {
      claims.add(0, text.length, 'secret', 'hex');
      return claims;
    }

    const head = to < text.length ? text.slice(0, to) : text;
    const comment = isComment(head);
    const parents = this.#structure.parents.get(i) ?? NO_PARENTS;
    const values = identityValues(head, this.#vendorId, { keepText: this.#keepText, comment, parents });
    // Rule 4 first: free text is replaced whole, so a secret inside it needs no claim of its own
    for (const v of values) if (v.kind === 'text') claims.add(v.start, v.end, 'text', 'plain');
    if (comment) {
      // a kept comment may hold a commented-out statement: its secrets are still secrets
      if (this.#keepText && !head.includes('sentriflow-') && !KEPT_COMMENT.some((re) => re.test(head))) this.#secrets(claims, head, false, false);
      this.#identity(claims, values);
      if (head.trimStart().startsWith('/*') && !head.includes('*/') && this.#lastCommentClose > i) this.#blockComment = true;
      return claims;
    }
    if (!this.#keepText && BANNER_HINT.test(head)) {
      const banner = bannerText(head);
      if (banner) claims.add(banner.start, banner.end, 'text', 'plain');
    }
    // Rule 2, then rule 3
    if (!NOT_A_SECRET.some((re) => re.test(head))) {
      const scope = this.#structure.contexts.get(i);
      this.#secrets(claims, head, scope?.snmp === true, scope?.whole === true);
    }
    this.#identity(claims, values);
    if (to === text.length) this.#opens(i, text, claims);
    return claims;
  }

  /** The offset of what closes an open value (`"` or a closing tag) at or after `from`, or -1. */
  #closeOf(close: string, text: string, from: number): number {
    return close === '"' ? closingQuoteAt(text, from) : text.indexOf(close, from);
  }

  #identity(claims: LineClaims, values: ReturnType<typeof identityValues>): void {
    for (const v of values) {
      if (v.kind !== 'text') claims.add(v.start, v.end, v.category, v.kind === 'domain' ? 'domain' : v.kind === 'mac' ? 'mac' : 'plain');
    }
  }

  /** Rule 2: the secret spans of a statement; on a `whole` line every token is one (ruling A2). */
  #secrets(claims: LineClaims, text: string, snmp: boolean, whole: boolean): void {
    if (whole) {
      for (const token of tokenize(text)) {
        const value = tokenValue(text, token.start, token.end);
        if (value) this.#secret(claims, text, value[0], value[1], 'value');
      }
      return;
    }
    for (const span of secretSpans(text, snmp ? { snmp: true } : {})) this.#secret(claims, text, span.start, span.end, span.kind);
    // Junos marks a line that holds a secret itself: when the tables found none in it, the value before the marker is one
    if (!text.includes('SECRET-DATA')) return;
    const tokens = tokenize(text);
    const marker = tokens[tokens.length - 2];
    const before = tokens[tokens.length - 3];
    if (!marker || !before || text.slice(marker.start, marker.end) !== '##' || tokens[tokens.length - 1]?.word !== 'secret-data') return;
    if (claims.list.some((c) => c.end <= marker.start && SECRET_CATEGORIES.includes(c.category))) return;
    const value = tokenValue(text, before.start, before.end);
    if (value) this.#secret(claims, text, value[0], value[1], 'value');
  }

  #secret(claims: LineClaims, text: string, start: number, end: number, kind: SecretSpanKind): void {
    const value = text.slice(start, end);
    if (isKept(value) || isSecretDataMarker(value) || isSmallNumber(value)) return;
    // a structured secret keeps its scheme whatever found it (ruling A4), with its storage word
    if (kind === 'blob' || isBlobText(value)) {
      claims.add(withStorageWord(text, start, end), end, 'secret', 'blob');
      return;
    }
    const community = kind === 'community' || (kind === 'xml' && xmlNameBefore(text, start).includes('community'));
    if (community && isKeptCommunity(value)) return;
    claims.add(start, end, community ? 'snmp-community' : 'secret', 'plain');
  }

  /** A statement that leaves a value open: the lines up to its closing quote or tag are that value (rule 4). */
  #opens(i: number, text: string, claims: LineClaims): void {
    if (text.trimStart().startsWith('<')) {
      const element = openXmlText(text);
      if (!element) return;
      const secret = claims.holdsAfter(element.at, SECRET_CATEGORIES) || secretSpans(`<${element.name}>x</${element.name}>`).length > 0;
      if (secret) claims.add(element.at, text.length, 'secret', 'plain');
      else if (!this.#keepText) claims.add(element.at, text.length, 'text', 'plain');
      this.#open = { close: `</${element.name}>`, secret };
      return;
    }
    const quote = openQuoteAt(text);
    if (quote < 0) return;
    // the opening quote stays in the line (D2.1)
    claims.uncover(quote);
    // the parser's own block, or no closing quote in the rest of the file: one line
    if (!this.#quotesRunOn || this.#structure.opaque.has(i + 1) || this.#lastQuoteLine <= i) return;
    const secret = claims.holdsAfter(quote, SECRET_CATEGORIES);
    if (secret) claims.add(quote + 1, text.length, 'secret', 'plain');
    else if (!this.#keepText) {
      // one value: text a statement rule found inside it (up to an escaped quote) is part of it
      claims.release(quote, 'text');
      claims.add(quote + 1, text.length, 'text', 'plain');
    }
    this.#open = { close: '"', secret };
  }

  // -------------------------------------------------------------------------
  // Pass 2: replacements, left to right

  #apply(i: number, claims: LineClaims): string {
    const list = claims.list;
    if (list.length === 0) return claims.text;
    const text = claims.text;
    list.sort((a, b) => a.start - b.start);
    let out = '';
    let at = 0;
    for (const claim of list) {
      const value = text.slice(claim.start, claim.end);
      const replacement = this.#replacement(claim, value);
      if (replacement === value) continue;
      out += text.slice(at, claim.start);
      this.spans.push({ line: i, start: out.length, end: out.length + replacement.length, category: this.#as });
      this.replacements.set(this.#as, (this.replacements.get(this.#as) ?? 0) + 1);
      out += replacement;
      at = claim.end;
    }
    if (at === 0) return text;
    this.replacedLines++;
    return out + text.slice(at);
  }

  /** The replacement of a claimed value (the value itself when it is kept); sets `#as` to its category. */
  #replacement(claim: Claim, value: string): string {
    this.#as = claim.category;
    switch (claim.how) {
      case 'plain':
        return this.#plain(claim.category, value);
      case 'blob':
        return this.#placeholders.blob(value);
      case 'domain':
        return this.#domain(value);
      case 'email':
        return this.#email(value);
      case 'ipv4':
        return this.#address('ipv4', value, this.#addresses.ipv4(value));
      case 'ipv6':
        return this.#address('ipv6', value, this.#addresses.ipv6(value));
      case 'mac':
        return this.#mac(value);
      default:
        return this.#body(claim.how, value);
    }
  }

  /** A plain placeholder, in the category the value has everywhere in the file (D2.2). */
  #plain(category: SanitizeCategory, value: string): string {
    if (isKept(value) || isKeptWords(value)) return value;
    const known = this.#canon.get(value);
    if (known?.how === 'domain') return this.#domain(value);
    const as = plainCategory(known ? known.category : category);
    this.#as = as;
    return this.#placeholders.plain(as, value);
  }

  /** `<labels>.dN.example.net`: the last two labels map to one `dN`, each label before them to its own placeholder (D9). */
  #domain(value: string): string {
    this.#as = 'name';
    if (isKept(value) || isKeptName(value)) return value;
    const dot = value.endsWith('.') ? '.' : '';
    const labels = (dot ? value.slice(0, -1) : value).split('.');
    const cut = Math.max(0, labels.length - 2);
    const key = labels.slice(cut).join('.').toLowerCase();
    let domain = this.#domains.get(key);
    if (domain === undefined) {
      domain = `d${this.#nextDomain++}.example.net`;
      this.#domains.set(key, domain);
    }
    let out = '';
    for (let k = 0; k < cut; k++) {
      const label = labels[k] ?? '';
      const known = this.#canon.get(label);
      out += `${this.#placeholders.plain(known?.how === 'plain' ? plainCategory(known.category) : 'name', label)}.`;
    }
    return out + domain + dot;
  }

  #email(value: string): string {
    if (this.#canon.has(value)) return this.#plain('account', value);
    const at = value.lastIndexOf('@');
    if (isOwnPlaceholder(value.slice(0, at)) && isKeptName(value.slice(at + 1))) return value;
    this.#as = 'account';
    const user = this.#placeholders.plain('account', value);
    return user === value ? value : `${user}@example.net`;
  }

  #address(kind: 'ipv4' | 'ipv6' | 'mac', value: string, mapped: string): string {
    if (mapped !== value) this.#seen[kind].add(value);
    return mapped;
  }

  /** A MAC address in any notation: mapped in colon notation, written back in its own. */
  #mac(value: string): string {
    let digits = '';
    for (let i = 0; i < value.length; i++) if (isHexCode(value.charCodeAt(i))) digits += value[i] ?? '';
    if (digits.length !== 12) return value;
    let colon = '';
    for (let i = 0; i < 12; i += 2) colon += `${i > 0 ? ':' : ''}${digits.slice(i, i + 2)}`;
    const mapped = this.#addresses.mac(colon);
    if (mapped === colon) return value;
    const hex = mapped.split(':').join('');
    let out = '';
    let k = 0;
    for (let i = 0; i < value.length; i++) out += isHexCode(value.charCodeAt(i)) ? (hex[k++] ?? '0') : (value[i] ?? '');
    return this.#address('mac', value, out);
  }

  /** One line of a block body: a generated line of the same shape that starts with the marker (rule 1, ruling A19). */
  #body(how: How, value: string): string {
    this.#as = 'secret';
    if (hasMarker(value)) return value;
    const key = `${how}\u0000${value}`;
    const known = this.#bodies.get(key);
    if (known !== undefined) return known;
    let out: string;
    if (how === 'hex') {
      let digits = 0;
      let pure = true;
      for (let i = 0; i < value.length; i++) {
        if (isHexCode(value.charCodeAt(i))) digits++;
        else if (!isBlankAt(value, i)) pure = false;
      }
      if (!pure) {
        out = this.#placeholders.body('base64', Math.max(value.length, 16));
      } else {
        const body = this.#placeholders.body('hex', digits);
        out = '';
        let k = 0;
        // the layout of the groups is kept; a line too short for the marker is the marker alone
        if (digits < body.length) out = body;
        else for (let i = 0; i < value.length; i++) out += isBlankAt(value, i) ? (value[i] ?? '') : (body[k++] ?? '0');
      }
    } else {
      let pad = 0;
      while (pad < value.length && value[value.length - 1 - pad] === '=') pad++;
      out = this.#placeholders.body('base64', value.length - pad) + '='.repeat(pad);
    }
    this.#bodies.set(key, out);
    return out;
  }
}

// ---------------------------------------------------------------------------

const resolveVendor = (content: string, vendorId: string | undefined): VendorSchema | undefined => {
  if (vendorId !== undefined && vendorId !== 'auto') {
    if (!isValidVendor(vendorId)) throw new SanitizeError('unknown vendor id');
    return getVendor(vendorId);
  }
  try {
    return detectVendorWithConfidence(content).vendor ?? undefined;
  } catch {
    return undefined;
  }
};

/**
 * Replaces the secrets and the identity of a device configuration with stable placeholders.
 * The output has the same lines and line endings; a second run changes nothing. A configuration
 * whose platform is not detected is sanitised with every platform's statements (notice
 * `vendor-unknown`). Throws SanitizeError, whose message holds no input value, for an unknown
 * vendor id or when the text cannot be sanitised; the input is never returned unsanitised.
 */
export function sanitizeConfig(content: string, options: SanitizeOptions = {}): SanitizeResult {
  const schema = resolveVendor(content, options.vendorId);
  try {
    const notices: SanitizeNotice[] = [];
    if (!schema) notices.push('vendor-unknown');

    // Lines split on `\n`; a `\r` before it and a leading BOM are set aside and put back
    const bom = content.startsWith('﻿') ? '﻿' : '';
    const texts = (bom ? content.slice(1) : content).split('\n');
    const endings: string[] = new Array<string>(texts.length);
    for (let i = 0; i < texts.length; i++) {
      const text = texts[i] ?? '';
      const cr = text.endsWith('\r');
      endings[i] = cr ? '\r' : '';
      if (cr) texts[i] = text.slice(0, -1);
    }
    const lines = content === '' ? 0 : texts.length - (content.endsWith('\n') ? 1 : 0);

    // The tree only tells where a line stands. Without it (D2.4) every table applies.
    let structure: Structure;
    let parsed = true;
    try {
      const vendor = schema ?? defaultVendor;
      const parser = new SchemaAwareParser({ vendor });
      const nodes = parser.parse(content);
      const format = parser.getInputFormat();
      structure = readStructure(nodes, vendor, texts, format === 'set' || format === 'flat');
    } catch {
      structure = emptyStructure();
      parsed = false;
      notices.push('parse-failed');
    }

    const sanitiser = new Sanitiser(content, texts, structure, schema, parsed, options.keepText === true);
    const out = sanitiser.run();
    if (sanitiser.slotsExhausted) notices.push('ipv4-slots-exhausted');

    let text = bom;
    for (let i = 0; i < out.length; i++) text += `${i > 0 ? '\n' : ''}${out[i] ?? ''}${endings[i] ?? ''}`;
    if (bom) for (const span of sanitiser.spans) {
      if (span.line !== 0) break;
      span.start += bom.length;
      span.end += bom.length;
    }

    const values = sanitiser.values();
    const counts = {} as Record<SanitizeCategory, { values: number; replacements: number }>;
    for (const category of SANITIZE_CATEGORIES) counts[category] = { values: values[category], replacements: sanitiser.replacements.get(category) ?? 0 };
    return {
      text,
      spans: sanitiser.spans,
      report: { vendor: schema ? { id: schema.id, name: schema.name } : null, lines, replacedLines: sanitiser.replacedLines, counts, notices },
    };
  } catch (error) {
    if (error instanceof SanitizeError) throw error;
    // never the input, and never the cause: its message may quote the text
    throw new SanitizeError('the configuration could not be sanitised');
  }
}
