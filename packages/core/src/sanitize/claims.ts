// What the config sanitiser replaces in one line: ranges that never
// overlap, each with the way its replacement is made. The first rule that claims a range wins.

import type { SanitizeCategory } from './types';

/**
 * How the replacement of a claim is made: a plain `sf...-N` value, a structured secret that keeps its
 * scheme, a domain name, an e-mail address, a mapped address, or one line of a block body.
 * `kept-plain` identifies a plain credential found by the additional kept-text read.
 */
export type How = 'plain' | 'kept-plain' | 'blob' | 'domain' | 'email' | 'ipv4' | 'ipv6' | 'mac' | 'hex' | 'base64';

export interface Claim {
  start: number;
  end: number;
  category: SanitizeCategory;
  how: How;
}

/** A claim cut by an earlier one is replaced as plain text; a cut address or body line is not one any more. */
const CUT: Readonly<Record<How, How | undefined>> = {
  plain: 'plain',
  'kept-plain': 'kept-plain',
  blob: 'plain',
  domain: 'plain',
  email: 'plain',
  ipv4: undefined,
  ipv6: undefined,
  mac: undefined,
  hex: 'plain',
  base64: 'plain',
};

const isBlank = (code: number): boolean => code === 32 || (code >= 9 && code <= 13);

/** The claims of one line. */
export class LineClaims {
  readonly list: Claim[] = [];
  #taken: Uint8Array | undefined;

  constructor(
    readonly text: string,
    claims?: readonly Claim[]
  ) {
    if (claims) for (const c of claims) this.#push(c.start, c.end, c.category, c.how);
  }

  #mask(): Uint8Array {
    return (this.#taken ??= new Uint8Array(this.text.length));
  }

  #push(start: number, end: number, category: SanitizeCategory, how: How): void {
    this.list.push({ start, end, category, how });
    this.#mask().fill(1, start, end);
  }

  /** True when no character of `start`..`end` is claimed or protected. */
  free(start: number, end: number): boolean {
    const taken = this.#taken;
    if (!taken) return true;
    for (let i = start; i < end; i++) if (taken[i] === 1) return false;
    return true;
  }

  /** Keeps `start`..`end` as it is: no later rule may claim it. */
  protect(start: number, end: number): void {
    if (end > start) this.#mask().fill(1, start, end);
  }

  /**
   * Claims `start`..`end` without its surrounding blanks. Where an earlier claim holds part of it, the
   * free parts are claimed on their own (fail safe: what is left of a value is still replaced).
   */
  add(start: number, end: number, category: SanitizeCategory, how: How): void {
    const text = this.text;
    let s = Math.max(0, start);
    let e = Math.min(text.length, end);
    while (s < e && isBlank(text.charCodeAt(s))) s++;
    while (e > s && isBlank(text.charCodeAt(e - 1))) e--;
    if (s >= e) return;
    if (this.free(s, e)) {
      this.#push(s, e, category, how);
      return;
    }
    const cut = CUT[how];
    if (cut === undefined) return;
    const taken = this.#mask();
    let from = -1;
    for (let i = s; i <= e; i++) {
      if (i < e && taken[i] === 0) {
        if (from < 0) from = i;
      } else if (from >= 0) {
        let a = from;
        let b = i;
        from = -1;
        while (a < b && isBlank(text.charCodeAt(a))) a++;
        while (b > a && isBlank(text.charCodeAt(b - 1))) b--;
        if (a < b) this.#push(a, b, category, cut);
      }
    }
  }

  /**
   * The claim that starts at offset `at` starts after it instead: an opening quote stays in the line
   * when its value is replaced (D2.1).
   */
  uncover(at: number): void {
    const i = this.list.findIndex((c) => c.start === at);
    const claim = this.list[i];
    if (!claim) return;
    this.#mask()[at] = 0;
    if (claim.end <= at + 1) this.list.splice(i, 1);
    else claim.start = at + 1;
  }

  /** The claim that reaches the end of the line ends at `end` instead (dropped when nothing is left); returns it. */
  shorten(end: number): Claim | undefined {
    const i = this.list.findIndex((c) => c.end === this.text.length && c.start <= end);
    const claim = this.list[i];
    if (!claim) return undefined;
    this.#mask().fill(0, end, claim.end);
    if (claim.start >= end) this.list.splice(i, 1);
    else claim.end = end;
    return claim;
  }

  /** Drops the claims of `category` that start after offset `at`, so the range can be claimed as one value. */
  release(at: number, category: SanitizeCategory): void {
    for (let i = this.list.length - 1; i >= 0; i--) {
      const c = this.list[i];
      if (!c || c.start <= at || c.category !== category) continue;
      this.#mask().fill(0, c.start, c.end);
      this.list.splice(i, 1);
    }
  }

  /** True when a claim of one of `categories` reaches past offset `at`. */
  holdsAfter(at: number, categories: readonly SanitizeCategory[]): boolean {
    return this.list.some((c) => c.end > at && categories.includes(c.category));
  }
}
