// Pass 2 of the config sanitiser: the rewrite. Each
// line gets the claims of pass 1 plus what the pattern rules find in the rest, and the claimed
// values are replaced left to right, so placeholders are numbered in order of first appearance.
// A replacement equal to its value is no replacement: it is not a span and is not counted.

import { AddressMap } from './addresses';
import type { Analysis, Collected } from './analyse';
import { isHexCode } from './chars';
import { LineClaims } from './claims';
import type { Claim, How } from './claims';
import { isBlankAt, tokenValue } from './line-text';
import { isKeptName } from './names';
import { scanPatterns } from './patterns';
import { Placeholders, hasMarker, isForeignPlaceholder, isKeptValue, isOwnPlaceholder } from './placeholders';
import type { SanitizeCategory } from './types';

/** One replacement in the output: 0-based line, UTF-16 offsets within that output line. */
export interface SanitizedSpan {
  line: number;
  start: number;
  end: number;
  category: SanitizeCategory;
}

type PlainCategory = Exclude<SanitizeCategory, 'ipv4' | 'ipv6' | 'mac'>;
const plainCategory = (category: SanitizeCategory): PlainCategory =>
  category === 'ipv4' || category === 'ipv6' || category === 'mac' ? 'secret' : category;

const hasBlank = (value: string): boolean => {
  for (let i = 0; i < value.length; i++) if (isBlankAt(value, i)) return true;
  return false;
};

/** Several words that are all placeholders of ours: the text of a line sanitised before (D2.3). */
const isOwnWords = (value: string): boolean => {
  let words = 0;
  let start = -1;
  for (let i = 0; i <= value.length; i++) {
    if (i < value.length && !isBlankAt(value, i)) {
      if (start < 0) start = i;
    } else if (start >= 0) {
      const word = tokenValue(value, start, i);
      const text = word ? value.slice(word[0], word[1]) : '';
      if (!isOwnPlaceholder(text) && !hasMarker(text)) return false;
      words++;
      start = -1;
    }
  }
  return words > 1;
};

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

export class Rewriter {
  readonly #texts: readonly string[];
  readonly #analysis: Analysis;
  /** Established claims consulted for structured values such as domains and emails. */
  readonly #canon: ReadonlyMap<string, Collected>;
  /** Additional kept values admitted for plain replacements and whole-token propagation. */
  #keptCanon?: ReadonlyMap<string, Collected>;
  /** Host and domain names by their lower-case form: the spelling they were collected under. */
  readonly #names = new Map<string, string>();
  /** A collected value that ends in base64 padding, by the word that stands before the padding: both spellings are one value. */
  readonly #unpadded = new Map<string, string>();
  readonly #macSixSix: boolean;
  readonly #placeholders: Placeholders;
  readonly #addresses: AddressMap;
  readonly #domains = new Map<string, string>();
  #nextDomain: number;
  readonly #bodies = new Map<string, string>();
  readonly #seen: Record<'ipv4' | 'ipv6' | 'mac', Set<string>> = { ipv4: new Set(), ipv6: new Set(), mac: new Set() };
  /** The category of the replacement `#replacement` just made. */
  #as: SanitizeCategory = 'secret';
  readonly spans: SanitizedSpan[] = [];
  readonly replacements = new Map<SanitizeCategory, number>();
  replacedLines = 0;

  /** `content` is the whole input: placeholders and documentation addresses it already holds keep their numbers (D2.3). */
  constructor(content: string, texts: readonly string[], analysis: Analysis, macSixSix: boolean) {
    this.#texts = texts;
    this.#analysis = analysis;
    this.#canon = analysis.canon;
    this.#macSixSix = macSixSix;
    this.#placeholders = new Placeholders(content);
    this.#addresses = new AddressMap(content);
    let max = 0;
    const suffix = '.example.net';
    for (let at = content.indexOf(suffix); at !== -1; at = content.indexOf(suffix, at + 1)) {
      let from = at;
      while (from > 0 && at - from < 9 && content.charCodeAt(from - 1) >= 48 && content.charCodeAt(from - 1) <= 57) from--;
      if (from < at && content[from - 1] === 'd') max = Math.max(max, Number(content.slice(from, at)));
    }
    this.#nextDomain = max + 1;
    for (const [value, known] of this.#canon) {
      const lower = value.toLowerCase();
      if (known.category === 'name' && !this.#names.has(lower)) this.#names.set(lower, value);
    }
  }

  /** The output lines, in order. */
  run(xmlNames?: ReadonlyMap<number, readonly { start: number; end: number }[]>): string[] {
    const texts = this.#texts;
    const { claims, long, configWords, keptCanon, deactivationEnd, xmlCdata, routerOsPrefixes } = this.#analysis;
    // Rule 6: a collected value is replaced wherever it stands as a whole token, unless it doubles as a configuration word
    const propagate = new Map<string, Collected>();
    const names = new Map<string, string>();
    const domains = new Set<string>();
    const collect = (value: string, known: Collected, kept = false): void => {
      if (known.how === 'domain' && value.includes('.')) domains.add((value.endsWith('.') ? value.slice(0, -1) : value).toLowerCase());
      if (!isSpreadable(value) || configWords.has(value)) return;
      propagate.set(value, known);
      // `=` is a word separator, so a name that ends in padding stands in other lines as the word before it
      const bare = value.replace(/={1,2}$/, '');
      if (bare !== value && !this.#canon.has(bare) && !configWords.has(bare) && isSpreadable(bare) && !this.#unpadded.has(bare) &&
          (!kept || (!this.#keptCanon?.has(bare) && !this.#names.has(bare.toLowerCase())))) {
        propagate.set(bare, known);
        this.#unpadded.set(bare, value);
      }
      const lower = value.toLowerCase();
      if (known.category === 'name' && !names.has(lower) && !configWords.has(lower)) names.set(lower, value);
    };
    for (const [value, known] of this.#canon) collect(value, known);
    if (keptCanon) {
      // A kept spelling may already belong to an existing name or a padded value.
      const added = new Map<string, Collected>();
      for (const [value, known] of keptCanon) {
        if (this.#canon.has(value) || this.#canonical(value) !== value) continue;
        added.set(value, known);
      }
      this.#keptCanon = added;
      for (const [value, known] of added) collect(value, known, true);
    }
    const context = { propagate, names, domains, macSixSix: this.#macSixSix };

    const out: string[] = new Array<string>(texts.length);
    for (let i = 0; i < texts.length; i++) {
      const text = texts[i] ?? '';
      if (text === '') {
        out[i] = text;
        continue;
      }
      const line = new LineClaims(text, claims[i]);
      if (!long.has(i)) {
        const directiveEnd = deactivationEnd?.(i);
        if (directiveEnd !== undefined) line.protect(0, directiveEnd);
        const routerOs = routerOsPrefixes?.get(i);
        if (routerOs) line.protect(routerOs.start, routerOs.end);
        const cdata = xmlCdata?.get(i);
        if (cdata) for (const part of cdata) if (part.kind !== 'tag-attributes') line.protect(part.start, part.end);
        const names = xmlNames?.get(i);
        if (names) for (const name of names) line.protect(name.start, name.end);
        scanPatterns(line, context);
      }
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
      case 'kept-plain':
        return this.#plain(claim.category, value, true);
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
  #plain(category: SanitizeCategory, value: string, kept = false): string {
    // where a secret stands, a value shaped like a placeholder may be the real one (`$WINTER_2024`,
    // `xxxx`, `<anything>`): it gets a generated value of that shape, which the rules still skip
    if ((category === 'secret' || category === 'snmp-community') && isForeignPlaceholder(value)) return this.#placeholders.shaped(category, value);
    // a value of several words is kept only when every word is a placeholder of ours: text another
    // tool wrapped in `<...>` is still text (D2.3 holds, and nothing is kept for its shape alone), and a
    // value that starts with the marker may run on into a secret (a range both quote readings joined)
    if (isOwnWords(value) || (isKeptValue(value) && !hasBlank(value))) return value;
    const key = this.#canonical(value);
    const known = this.#canon.get(key) ?? this.#keptCanon?.get(key);
    if (known?.how === 'domain') {
      if (!kept) return this.#domain(key);
      // A generated domain remains valid input as a credential, so it cannot serve as its placeholder.
      this.#as = 'secret';
      return this.#placeholders.plain('secret', key, true);
    }
    const as = plainCategory(known ? known.category : category);
    this.#as = as;
    return this.#placeholders.plain(as, key, true);
  }

  /**
   * The spelling under which a value was collected: itself; for a host or domain name, its first spelling in
   * any letter case; for the word before the padding of a collected value that ends in `=` or `==`, that
   * value (so the word takes its placeholder and category wherever it stands).
   */
  #canonical(value: string): string {
    return this.#canon.has(value) || this.#keptCanon?.has(value) ? value :
      (this.#unpadded.get(value) ?? this.#names.get(value.toLowerCase()) ?? value);
  }

  /** As `#canonical` for a label of a name: names have no letter case, so an uncollected label maps by its lower-case form. */
  #label(value: string): string {
    return this.#canon.has(value) ? value : (this.#names.get(value.toLowerCase()) ?? value.toLowerCase());
  }

  /** `<labels>.dN.example.net`: the last two labels map to one `dN`, each label before them to its own placeholder (D9). */
  #domain(value: string): string {
    this.#as = 'name';
    if (isKeptValue(value) || isKeptName(value)) return value;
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
      const label = this.#label(labels[k] ?? '');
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
