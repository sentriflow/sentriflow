// Placeholder generators of the config sanitiser (gecko#60, design D1 and D4).
// Values are only ever matched by string scanning or Map/Set lookup; nothing
// here builds a RegExp from input, and no message holds an input value.

import { isPlaceholderValue } from './placeholder-values';
import type { SanitizeCategory } from './types';
import { SANITIZE_CATEGORIES, SanitizeError } from './types';

/** Categories that have a plain `<prefix>N` form (addresses have none). */
type PlainCategory = Exclude<SanitizeCategory, 'ipv4' | 'ipv6' | 'mac'>;

const PREFIXES: Readonly<Record<PlainCategory, string>> = {
  secret: 'sfsecret-',
  'snmp-community': 'sfcommunity-',
  account: 'sfuser-',
  name: 'sfhost-',
  text: 'sftext-',
  token: 'sftoken-',
  serial: 'SFSERIAL-',
};

/** Prefixes of the `sf…-N` forms that also reserve numbers, including the block-line one. */
const PREFIX_LIST: readonly (readonly [PlainCategory, string])[] = /* @__PURE__ */ (() =>
  (Object.keys(PREFIXES) as PlainCategory[]).map((c) => [c, PREFIXES[c]] as const))();

const MARKER = 'SFsf';
const HEX_MARKER = '5f5f5f5f';
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
// plain concatenation, not templates: a bundle that does not use the sanitiser can drop these
const ALPHA_CRYPT = ALNUM + './';
const ALPHA_JUNOS = ALNUM + './-';
const ALPHA_B64 = ALNUM + '+/';
const ALPHA_HEX = '0123456789ABCDEF';
const FIXED_BODY = 16;
const MAX_ATTEMPTS = 64;
const HASH_HEX_LENGTHS: ReadonlySet<number> = new Set([32, 40, 56, 64, 96, 128]);

const isDigit = (c: string): boolean => c >= '0' && c <= '9';
const isHexChar = (c: string): boolean => isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
const isHex = (s: string): boolean => {
  if (s === '') return false;
  for (const c of s) if (!isHexChar(c)) return false;
  return true;
};
const allDigits = (s: string): boolean => {
  if (s === '') return false;
  for (const c of s) if (!isDigit(c)) return false;
  return true;
};

/**
 * The two fixed forms that stand for a secret that was itself shaped like a placeholder (`$VAR`,
 * `xxxx`, `removed`, `<anything>`: any of them can be a real password). Both match the placeholder
 * list, so a rule skips the generated value as it skipped the input, and neither shows the length
 * or a character of the input. They share the numbers of `sfsecret-N`.
 */
const SHAPED_VARIABLE = '$SF_SECRET_';
const SHAPED_ANGLE = '<sf-secret-';
const SHAPED_PREFIXES: readonly string[] = [SHAPED_VARIABLE, SHAPED_ANGLE];

/** True for `$SF_SECRET_N` and `<sf-secret-N>`. */
const isShaped = (token: string): boolean => {
  if (token.startsWith(SHAPED_VARIABLE)) {
    const rest = token.slice(SHAPED_VARIABLE.length);
    return allDigits(rest) && rest.length <= 9;
  }
  if (token.startsWith(SHAPED_ANGLE) && token.endsWith('>')) {
    const rest = token.slice(SHAPED_ANGLE.length, -1);
    return allDigits(rest) && rest.length <= 9;
  }
  return false;
};

const plainNumber = (token: string): { category: PlainCategory; n: number } | undefined => {
  for (const [category, prefix] of PREFIX_LIST) {
    if (token.startsWith(prefix)) {
      const rest = token.slice(prefix.length);
      if (allDigits(rest) && rest.length <= 9) return { category, n: Number(rest) };
    }
  }
  return undefined;
};

/** Parsed shape of a structured secret. `kind` decides how the body is regenerated. */
interface Scheme {
  /** Text kept in front of the generated part. */
  head: string;
  /** Text kept after it (Huawei closing marker). */
  tail: string;
  /** The part that is regenerated. */
  body: string;
  kind: 'crypt' | 'fixed-junos' | 'fixed-b64' | 'fixed-hex' | 'hex' | 'b64';
  /** Crypt segments after the id (`rounds=`/cost kept), salt and hash. */
  segments?: readonly string[];
}

const HUAWEI_MARKS: readonly string[] = ['%^%#', '%$%$', '@%@%'];

/** Scheme ids of a crypt value, as the engine masks them: `\d[a-z]?` (`1`, `5`, `6`, `8`, `9`, `2y`) and `sha\d*`. */
const isSchemeId = (id: string): boolean => {
  if (id.length >= 1 && id.length <= 2 && isDigit(id[0] ?? '')) return id.length === 1 || ((id[1] ?? '') >= 'a' && (id[1] ?? '') <= 'z');
  return id.startsWith('sha') && (id.length === 3 || allDigits(id.slice(3)));
};

/** The storage word (`7`, `ENC`) and its whitespace separator at the start of `value`, or undefined. */
const storageWord = (value: string, word: string): string | undefined => {
  if (!value.startsWith(word)) return undefined;
  let end = word.length;
  while (end < value.length && (value[end] === ' ' || value[end] === '\t')) end++;
  return end > word.length && end < value.length ? value.slice(0, end) : undefined;
};

const parseScheme = (value: string): Scheme | undefined => {
  for (const mark of HUAWEI_MARKS) {
    if (value.startsWith(mark) && value.length >= 2 * mark.length && value.endsWith(mark)) {
      return { head: mark, tail: mark, body: value.slice(mark.length, value.length - mark.length), kind: 'fixed-b64' };
    }
  }
  if (value.startsWith('$')) {
    const idEnd = value.indexOf('$', 1);
    if (idEnd > 1 && isSchemeId(value.slice(1, idEnd))) {
      const id = value.slice(1, idEnd);
      const rest = value.slice(idEnd + 1);
      const segments = rest.split('$');
      if ((id === '8' || id === '9') && segments.length === 1 && rest !== '') {
        return { head: `$${id}$`, tail: '', body: rest, kind: 'fixed-junos' };
      }
      if (rest !== '') return { head: `$${id}$`, tail: '', body: rest, kind: 'crypt', segments };
    }
    return undefined;
  }
  const enc = storageWord(value, 'ENC');
  if (enc) return { head: enc, tail: '', body: value.slice(enc.length), kind: 'fixed-b64' };
  if (value.startsWith('-AQ==') && value.length > 5) return { head: '-AQ==', tail: '', body: value.slice(5), kind: 'b64' };
  const seven = storageWord(value, '7');
  if (seven && isHex(value.slice(seven.length))) return { head: seven, tail: '', body: value.slice(seven.length), kind: 'fixed-hex' };
  if ((value.startsWith('0x') || value.startsWith('0X')) && isHex(value.slice(2))) {
    return { head: value.slice(0, 2), tail: '', body: value.slice(2), kind: 'hex' };
  }
  if (isHex(value)) {
    return { head: '', tail: '', body: value, kind: HASH_HEX_LENGTHS.has(value.length) ? 'hex' : 'fixed-hex' };
  }
  return undefined;
};

/** True when `s` starts with the marker of a generated body (`SFsf`, or `5f5f5f5f` in a hex alphabet): it is a placeholder (D4). */
export const hasMarker = (s: string): boolean => s.startsWith(MARKER) || s.slice(0, HEX_MARKER.length).toLowerCase() === HEX_MARKER;

/** True for a structured secret that this module generated (kept as it is, D4). */
const isOwnBlob = (value: string): boolean => {
  const scheme = parseScheme(value);
  if (!scheme) return false;
  if (scheme.kind === 'crypt') return (scheme.segments ?? []).some(hasMarker);
  return hasMarker(scheme.body);
};

/** Mulberry32: a small seeded generator; the seed is a counter, never an input value. */
const mulberry32 = (seed: number): (() => number) => {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
};

export const isOwnPlaceholder = (token: string): boolean => plainNumber(token) !== undefined || isShaped(token) || isOwnBlob(token);

/**
 * A value that is already a placeholder: ours, or one another tool left (D1, D4). It is kept and not
 * counted, except where a secret stands: there `isForeignPlaceholder` has it replaced.
 */
export const isKeptValue = (value: string): boolean => isPlaceholderValue(value) || isOwnPlaceholder(value) || hasMarker(value);

/** A value this sanitiser wrote, or nothing at all: never replaced again (D2.3). */
export const isOwnValue = (value: string): boolean => value.trim() === '' || isOwnPlaceholder(value) || hasMarker(value);

/**
 * A value shaped like a placeholder that this sanitiser did not write (`$WINTER_2024`, `xxxx`,
 * `removed`, `<anything>`, `****`). Where a secret stands it may be the real one, so it is replaced
 * by `Placeholders.shaped`.
 */
export const isForeignPlaceholder = (value: string): boolean => value.trim() !== '' && isPlaceholderValue(value) && !isOwnPlaceholder(value);

export class Placeholders {
  readonly #next = new Map<PlainCategory, number>();
  readonly #values = new Map<string, string>();
  readonly #blobs = new Map<string, string>();
  readonly #generated = new Set<string>();
  readonly #counts = new Map<SanitizeCategory, number>();
  #seed = 0;

  /** Reserves the `sf…-N` numbers already present in `text` (idempotence, D4). */
  constructor(text: string) {
    const highest = (prefix: string): number => {
      let max = 0;
      let at = text.indexOf(prefix);
      while (at !== -1) {
        let end = at + prefix.length;
        while (end < text.length && end - at - prefix.length < 9 && isDigit(text[end] ?? '')) end++;
        if (end > at + prefix.length) max = Math.max(max, Number(text.slice(at + prefix.length, end)));
        at = text.indexOf(prefix, at + prefix.length);
      }
      return max;
    };
    for (const [category, prefix] of PREFIX_LIST) {
      let max = highest(prefix);
      // the shaped forms take their numbers from the secrets
      if (category === 'secret') for (const shaped of SHAPED_PREFIXES) max = Math.max(max, highest(shaped));
      this.#next.set(category, max + 1);
    }
  }

  /**
   * The stable stand-in of a secret that was shaped like a placeholder: `<sf-secret-N>` for a value
   * in angle brackets, `$SF_SECRET_N` for every other shape. Fixed forms, so neither the length nor a
   * character of the value is shown; the rules' placeholder list matches both, as it matched the value.
   */
  shaped(category: 'secret' | 'snmp-community', value: string): string {
    if (isOwnPlaceholder(value)) return value;
    const key = `shaped\u0000${value}`;
    const known = this.#values.get(key);
    if (known !== undefined) return known;
    const n = this.#next.get('secret') ?? 1;
    this.#next.set('secret', n + 1);
    const v = value.trim();
    const out = v.startsWith('<') && v.endsWith('>') ? `${SHAPED_ANGLE}${n}>` : `${SHAPED_VARIABLE}${n}`;
    this.#values.set(key, out);
    this.#bump(category);
    return out;
  }

  /**
   * The stable placeholder of `value` in `category`; `value` itself when it is already a placeholder
   * (D1, D4), unless the caller has ruled that out (`force`: free text of several words).
   */
  plain(category: PlainCategory, value: string, force = false): string {
    if ((category as SanitizeCategory) === 'ipv4' || (category as SanitizeCategory) === 'ipv6' || (category as SanitizeCategory) === 'mac') {
      throw new SanitizeError('addresses have no plain placeholder; use AddressMap');
    }
    if (!force && (isPlaceholderValue(value) || isOwnPlaceholder(value))) return value;
    const key = `${category}\u0000${value}`;
    const known = this.#values.get(key);
    if (known !== undefined) return known;
    const n = this.#next.get(category) ?? 1;
    this.#next.set(category, n + 1);
    const out = `${PREFIXES[category]}${n}`;
    this.#values.set(key, out);
    this.#bump(category);
    return out;
  }

  /** A structured secret with its scheme kept (D4). */
  blob(value: string): string {
    if (isPlaceholderValue(value) || isOwnBlob(value)) return value;
    const known = this.#blobs.get(value);
    if (known !== undefined) return known;
    const scheme = parseScheme(value);
    if (!scheme) {
      const out = this.plain('secret', value);
      this.#blobs.set(value, out);
      return out;
    }
    let out = '';
    for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
      const candidate = this.#render(scheme);
      if (!this.#generated.has(candidate)) {
        out = candidate;
        break;
      }
    }
    if (out === '') {
      // the output space of this shape is used up: a plain secret is still distinct and stable
      const plain = this.plain('secret', value);
      this.#blobs.set(value, plain);
      return plain;
    }
    this.#generated.add(out);
    this.#blobs.set(value, out);
    this.#bump('secret');
    return out;
  }

  /**
   * A generated body of `length` characters that starts with the marker, for one line of a block body
   * (PEM armour, a certificate hex dump; D3 rule 1). Shorter than the marker, it is widened to the fixed
   * length. No input character is used.
   */
  body(alphabet: 'hex' | 'base64', length: number): string {
    if (alphabet === 'hex') return HEX_MARKER + this.#gen(ALPHA_HEX, Math.max(length, HEX_MARKER.length) - HEX_MARKER.length);
    return this.#marked(ALPHA_B64, length);
  }

  /** Distinct values replaced so far, per category. */
  counts(): Record<SanitizeCategory, number> {
    const out = {} as Record<SanitizeCategory, number>;
    for (const c of SANITIZE_CATEGORIES) out[c] = this.#counts.get(c) ?? 0;
    return out;
  }

  #bump(category: SanitizeCategory): void {
    this.#counts.set(category, (this.#counts.get(category) ?? 0) + 1);
  }

  #gen(alphabet: string, length: number): string {
    const rand = mulberry32(++this.#seed);
    let s = '';
    for (let i = 0; i < length; i++) s += alphabet[Math.floor(rand() * alphabet.length)] ?? alphabet[0] ?? '';
    return s;
  }

  /** A body of `length` characters that starts with the marker (widened to the fixed length when shorter). */
  #marked(alphabet: string, length: number, marker: string = MARKER): string {
    // a body too short to hold the marker gets the fixed length, so it is still recognisable
    const n = length < marker.length ? FIXED_BODY : length;
    return marker + this.#gen(alphabet, n - marker.length);
  }

  #render(s: Scheme): string {
    switch (s.kind) {
      case 'fixed-junos':
        return `${s.head}${this.#marked(ALPHA_JUNOS, FIXED_BODY)}${s.tail}`;
      case 'fixed-b64':
        return `${s.head}${this.#marked(ALPHA_B64, FIXED_BODY)}${s.tail}`;
      case 'fixed-hex':
        return `${s.head}${HEX_MARKER}${this.#gen(ALPHA_HEX, FIXED_BODY - HEX_MARKER.length)}${s.tail}`;
      case 'hex':
        return `${s.head}${HEX_MARKER + this.#gen(ALPHA_HEX, Math.max(s.body.length, FIXED_BODY) - HEX_MARKER.length)}`;
      case 'b64': {
        let pad = 0;
        while (pad < s.body.length && s.body[s.body.length - 1 - pad] === '=') pad++;
        return `${s.head}${this.#marked(ALPHA_B64, s.body.length - pad)}${'='.repeat(pad)}`;
      }
      case 'crypt': {
        const segs = s.segments ?? [];
        // a rounds= setting and a bcrypt cost are structure, not secret
        const isStructure = (seg: string, i: number): boolean =>
          seg.startsWith('rounds=') || (i === 0 && segs.length > 1 && allDigits(seg) && seg.length <= 2 && s.head.startsWith('$2'));
        const secretIdx: number[] = [];
        segs.forEach((seg, i) => {
          if (!isStructure(seg, i)) secretIdx.push(i);
        });
        // the marker goes on the salt (the first secret part) when it can hold it, else on the longest part;
        // when no part can, that part is widened to the fixed length
        let markIdx = secretIdx[0] ?? -1;
        if (markIdx >= 0 && (segs[markIdx] ?? '').length < MARKER.length) {
          for (const i of secretIdx) if ((segs[i] ?? '').length > (segs[markIdx] ?? '').length) markIdx = i;
        }
        const parts = segs.map((seg, i) => (isStructure(seg, i) ? seg : i === markIdx ? this.#marked(ALPHA_CRYPT, seg.length) : this.#gen(ALPHA_CRYPT, seg.length)));
        return `${s.head}${parts.join('$')}`;
      }
    }
  }
}
