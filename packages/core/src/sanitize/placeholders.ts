// Placeholder generators of the config sanitiser (gecko#60, design D1 and D4).
// Values are only ever matched by string scanning or Map/Set lookup; nothing
// here builds a RegExp from input, and no message holds an input value.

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
const PREFIX_LIST: readonly (readonly [PlainCategory, string])[] = (
  Object.keys(PREFIXES) as PlainCategory[]
).map((c) => [c, PREFIXES[c]] as const);

const MARKER = 'SFsf';
const HEX_MARKER = '5f5f5f5f';
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const ALPHA_CRYPT = `${ALNUM}./`;
const ALPHA_JUNOS = `${ALNUM}./-`;
const ALPHA_B64 = `${ALNUM}+/`;
const ALPHA_HEX = '0123456789ABCDEF';
const FIXED_BODY = 16;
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

/** Literal copy of the stable part of the rules' PLACEHOLDERS list (rules-default secret-storage.ts); a parity test keeps them in step. */
const isPlaceholderValue = (value: string): boolean => {
  const v = value.trim();
  if (v === '') return true;
  const first = v[0];
  const last = v[v.length - 1];
  // <…>, with no angle bracket inside
  if (first === '<' && last === '>' && v.length >= 2 && !v.slice(1, -1).includes('<') && !v.slice(1, -1).includes('>')) return true;
  if (v.startsWith('{{') && v.endsWith('}}')) return true;
  if (v.startsWith('{%') && v.endsWith('%}')) return true;
  if (v.startsWith('${') && v.endsWith('}') && !v.slice(2, -1).includes('}')) return true;
  if (first === '$' && v.length > 1) {
    const f = v[1] ?? '';
    if ((f >= 'A' && f <= 'Z') || f === '_') {
      let ok = true;
      for (const c of v.slice(2)) {
        if (!((c >= 'A' && c <= 'Z') || isDigit(c) || c === '_')) {
          ok = false;
          break;
        }
      }
      if (ok) return true;
    }
  }
  let stars = true;
  for (const c of v) if (c !== '*') stars = false;
  if (stars) return true;
  if (v.length >= 3) {
    let xs = true;
    for (const c of v) if (c !== 'x' && c !== 'X') xs = false;
    if (xs) return true;
  }
  const lower = v.toLowerCase();
  if (lower === 'redacted' || lower === 'removed' || lower === 'hidden' || lower === 'sanitized' || lower === 'sanitised') return true;
  if (first === '%' && last === '%' && v.length > 2) {
    let ok = true;
    for (const c of v.slice(1, -1)) if (!((c >= 'A' && c <= 'Z') || c === '_')) ok = false;
    if (ok) return true;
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

const parseScheme = (value: string): Scheme | undefined => {
  for (const mark of HUAWEI_MARKS) {
    if (value.startsWith(mark) && value.length >= 2 * mark.length && value.endsWith(mark)) {
      return { head: mark, tail: mark, body: value.slice(mark.length, value.length - mark.length), kind: 'fixed-b64' };
    }
  }
  if (value.startsWith('$')) {
    const idEnd = value.indexOf('$', 1);
    if (idEnd > 1) {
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
  if (value.startsWith('ENC ')) return { head: 'ENC ', tail: '', body: value.slice(4), kind: 'fixed-b64' };
  if (value.startsWith('-AQ==')) return { head: '-AQ==', tail: '', body: value.slice(5), kind: 'b64' };
  if (value.startsWith('7 ') && isHex(value.slice(2))) return { head: '7 ', tail: '', body: value.slice(2), kind: 'fixed-hex' };
  if ((value.startsWith('0x') || value.startsWith('0X')) && isHex(value.slice(2))) {
    return { head: value.slice(0, 2), tail: '', body: value.slice(2), kind: 'hex' };
  }
  if (isHex(value)) {
    return { head: '', tail: '', body: value, kind: HASH_HEX_LENGTHS.has(value.length) ? 'hex' : 'fixed-hex' };
  }
  return undefined;
};

const hasMarker = (s: string): boolean => s.startsWith(MARKER) || s.toLowerCase().startsWith(HEX_MARKER);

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

export const isOwnPlaceholder = (token: string): boolean => plainNumber(token) !== undefined || isOwnBlob(token);

export class Placeholders {
  readonly #next = new Map<PlainCategory, number>();
  readonly #values = new Map<string, string>();
  readonly #blobs = new Map<string, string>();
  readonly #generated = new Set<string>();
  readonly #counts = new Map<SanitizeCategory, number>();
  #seed = 0;

  /** Reserves the `sf…-N` numbers already present in `text` (idempotence, D4). */
  constructor(text: string) {
    for (const [category, prefix] of PREFIX_LIST) {
      let max = 0;
      let at = text.indexOf(prefix);
      while (at !== -1) {
        let end = at + prefix.length;
        while (end < text.length && end - at - prefix.length < 9 && isDigit(text[end] ?? '')) end++;
        if (end > at + prefix.length) max = Math.max(max, Number(text.slice(at + prefix.length, end)));
        at = text.indexOf(prefix, at + prefix.length);
      }
      this.#next.set(category, max + 1);
    }
  }

  /** The stable placeholder of `value` in `category`; `value` itself when it is already a placeholder (D1, D4). */
  plain(category: PlainCategory, value: string): string {
    if ((category as SanitizeCategory) === 'ipv4' || (category as SanitizeCategory) === 'ipv6' || (category as SanitizeCategory) === 'mac') {
      throw new SanitizeError('addresses have no plain placeholder; use AddressMap');
    }
    if (isPlaceholderValue(value) || isOwnPlaceholder(value)) return value;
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
    do {
      out = this.#render(scheme);
    } while (this.#generated.has(out) && this.#generated.size < Number.MAX_SAFE_INTEGER);
    this.#generated.add(out);
    this.#blobs.set(value, out);
    this.#bump('secret');
    return out;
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

  /** A body of `length` characters that starts with the marker when it is long enough. */
  #marked(alphabet: string, length: number, marker: string = MARKER): string {
    if (length <= marker.length) return this.#gen(alphabet, length);
    return marker + this.#gen(alphabet, length - marker.length);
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
        return `${s.head}${s.body.length <= HEX_MARKER.length ? this.#gen(ALPHA_HEX, s.body.length) : HEX_MARKER + this.#gen(ALPHA_HEX, s.body.length - HEX_MARKER.length)}`;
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
        const lastSecret = secretIdx[secretIdx.length - 1];
        const parts = segs.map((seg, i) => {
          if (isStructure(seg, i)) return seg;
          // the salt (or the only part) carries the marker; the hash is plain
          return i === lastSecret && secretIdx.length > 1 ? this.#gen(ALPHA_CRYPT, seg.length) : this.#marked(ALPHA_CRYPT, seg.length);
        });
        return `${s.head}${parts.join('$')}`;
      }
    }
  }
}
