// Stable IPv4, IPv6 and MAC mapping of the config sanitiser (gecko#60, design D5-D7).
// Addresses are parsed by string scanning; nothing here builds a RegExp from input.

import { classifyIPv4, classifyIPv6 } from '../ip/classifier';

/** Public resolvers kept as they are (D9): shared by millions of devices, so they identify no one. */
export const KEPT_RESOLVERS: ReadonlySet<string> = new Set([
  '1.1.1.1',
  '1.0.0.1',
  '8.8.8.8',
  '8.8.4.4',
  '9.9.9.9',
  '149.112.112.112',
  '208.67.222.222',
  '208.67.220.220',
  '2606:4700:4700::1111',
  '2606:4700:4700::1001',
  '2001:4860:4860::8888',
  '2001:4860:4860::8844',
  '2620:fe::fe',
  '2620:fe::9',
]);

const isDigit = (c: string): boolean => c >= '0' && c <= '9';
const isHexChar = (c: string): boolean => isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');

/** Calls `visit` with each maximal run of characters that satisfy `inRun`. */
const scanRuns = (text: string, inRun: (c: string) => boolean, visit: (run: string) => void): void => {
  let start = -1;
  for (let i = 0; i <= text.length; i++) {
    const c = i < text.length ? (text[i] ?? '') : '';
    if (c !== '' && inRun(c)) {
      if (start < 0) start = i;
    } else if (start >= 0) {
      visit(text.slice(start, i));
      start = -1;
    }
  }
};

const trimChars = (s: string, ch: string): string => {
  let a = 0;
  let b = s.length;
  while (a < b && s[a] === ch) a++;
  while (b > a && s[b - 1] === ch) b--;
  return s.slice(a, b);
};

const parseOctets = (address: string): number[] | undefined => {
  const parts = address.split('.');
  if (parts.length !== 4) return undefined;
  const out: number[] = [];
  for (const p of parts) {
    if (p.length < 1 || p.length > 3) return undefined;
    for (const c of p) if (!isDigit(c)) return undefined;
    const n = Number(p);
    if (n > 255) return undefined;
    out.push(n);
  }
  return out;
};

const parseHextets = (address: string): number[] | undefined => {
  const first = address.indexOf('::');
  if (first !== address.lastIndexOf('::')) return undefined;
  const side = (s: string): number[] | undefined => {
    if (s === '') return [];
    const out: number[] = [];
    const parts = s.split(':');
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i] ?? '';
      if (p.includes('.')) {
        if (i !== parts.length - 1) return undefined;
        const o = parseOctets(p);
        if (!o) return undefined;
        out.push(((o[0] ?? 0) << 8) | (o[1] ?? 0), ((o[2] ?? 0) << 8) | (o[3] ?? 0));
        continue;
      }
      if (p.length < 1 || p.length > 4) return undefined;
      for (const c of p) if (!isHexChar(c)) return undefined;
      out.push(parseInt(p, 16));
    }
    return out;
  };
  if (first === -1) {
    const all = side(address);
    return all && all.length === 8 ? all : undefined;
  }
  const left = side(address.slice(0, first));
  const right = side(address.slice(first + 2));
  if (!left || !right) return undefined;
  const zeros = 8 - left.length - right.length;
  if (zeros < 1) return undefined;
  return [...left, ...new Array<number>(zeros).fill(0), ...right];
};

/** True for four decimal octets. */
export const isIPv4Address = (text: string): boolean => parseOctets(text) !== undefined;

/** True for an IPv6 address in any RFC 4291 text form (no zone, no prefix length). */
export const isIPv6Address = (text: string): boolean => parseHextets(text) !== undefined;

/** RFC 5952: lower case, no leading zeros, the longest run of two or more zero groups compressed. */
const formatHextets = (h: readonly number[]): string => {
  let bestAt = -1;
  let bestLen = 0;
  for (let i = 0; i < h.length; ) {
    if (h[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < h.length && h[j] === 0) j++;
    if (j - i > bestLen) {
      bestAt = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = (x: number): string => x.toString(16);
  if (bestLen < 2) return h.map(hex).join(':');
  return `${h.slice(0, bestAt).map(hex).join(':')}::${h.slice(bestAt + bestLen).map(hex).join(':')}`;
};

const isMaskLike = (n: number): boolean => {
  // contiguous netmask (ones then zeros) or its inverse (zeros then ones)
  const inv = ~n >>> 0;
  return (inv & (inv + 1)) === 0 || (n & (n + 1)) === 0;
};

/** RFC 5737 slots first, then the 512 /24s of 198.18.0.0/15 (RFC 2544): 515 in all. */
const IPV4_SLOTS: readonly string[] = /* @__PURE__ */ ((): string[] => [
  '192.0.2',
  '198.51.100',
  '203.0.113',
  ...Array.from({ length: 512 }, (_, x) => `198.${18 + (x >> 8)}.${x & 255}`),
])();
const IPV4_SLOT_SET: ReadonlySet<string> = /* @__PURE__ */ new Set(IPV4_SLOTS);

type MacNotation = { sep: string; group: 2 | 4 };

const parseMac = (address: string): { hex: string; notation: MacNotation } | undefined => {
  const tryNotation = (sep: string, group: 2 | 4): string | undefined => {
    const parts = address.split(sep);
    if (parts.length !== 12 / group) return undefined;
    for (const p of parts) {
      if (p.length !== group) return undefined;
      for (const c of p) if (!isHexChar(c)) return undefined;
    }
    return parts.join('').toLowerCase();
  };
  const candidates: [string, 2 | 4][] = [[':', 2], ['-', 2], ['.', 4], ['-', 4]];
  for (const [sep, group] of candidates) {
    const hex = tryNotation(sep, group);
    if (hex !== undefined) return { hex, notation: { sep, group } };
  }
  return undefined;
};

export class AddressMap {
  readonly #v4 = new Map<string, string>();
  readonly #v4Available: readonly string[];
  #v4Assigned = 0;
  readonly #v6Slots = new Map<string, number>();
  readonly #v6Reserved = new Set<number>();
  readonly #v6Iid = new Map<string, number>();
  #v6Next = 1;
  readonly #macs = new Map<string, number>();
  readonly #macReserved = new Set<number>();
  #macNext = 1;
  #exhausted = false;

  /**
   * `text` is the file being sanitised: the documentation /24s, `2001:db8` /48s and `02:00:00` MACs it
   * already holds are reserved, so a generated value never collides with an input value (D2.2).
   */
  constructor(text = '') {
    const reservedV4 = new Set<string>();
    scanRuns(text, (c) => isDigit(c) || c === '.', (run) => {
      const o = parseOctets(trimChars(run, '.'));
      if (!o) return;
      const key = `${o[0]}.${o[1]}.${o[2]}`;
      if (IPV4_SLOT_SET.has(key)) reservedV4.add(key);
    });
    const free = IPV4_SLOTS.filter((s) => !reservedV4.has(s));
    // every slot is in the input: use them all again and say so, never silently
    if (free.length === 0) this.#exhausted = true;
    this.#v4Available = free.length > 0 ? free : IPV4_SLOTS;

    scanRuns(text, (c) => isHexChar(c) || c === ':' || c === '.', (run) => {
      if (!run.includes(':')) return;
      const h = parseHextets(run);
      if (h && h[0] === 0x2001 && h[1] === 0x0db8 && h[2] !== undefined) this.#v6Reserved.add(h[2]);
    });
    scanRuns(text, (c) => isHexChar(c) || c === ':' || c === '.' || c === '-', (run) => {
      const m = parseMac(trimChars(trimChars(trimChars(run, '-'), ':'), '.'));
      if (m && m.hex.startsWith('020000')) this.#macReserved.add(parseInt(m.hex.slice(6), 16));
    });
  }

  /** True once more /24s were seen than there are free documentation slots (notice `ipv4-slots-exhausted`). */
  get slotsExhausted(): boolean {
    return this.#exhausted;
  }

  /** The mapped address, or `address` itself when it is kept (D5). One address, no prefix length. */
  ipv4(address: string): string {
    const o = parseOctets(address);
    if (!o) return address;
    if (KEPT_RESOLVERS.has(address)) return address;
    const [a = 0, b = 0, c = 0] = o;
    const n = ((a << 24) | (b << 16) | (c << 8) | (o[3] ?? 0)) >>> 0;
    if (isMaskLike(n)) return address; // subnet masks and wildcards keep their meaning
    if (classifyIPv4(address) !== 'public') return address;
    if (a === 198 && (b === 18 || b === 19)) return address;
    const net = `${a}.${b}.${c}`;
    let slot = this.#v4.get(net);
    if (slot === undefined) {
      const index = this.#v4Assigned++;
      if (index >= this.#v4Available.length) this.#exhausted = true;
      slot = this.#v4Available[index % this.#v4Available.length] ?? '192.0.2';
      this.#v4.set(net, slot);
    }
    return `${slot}.${address.split('.')[3] ?? '0'}`;
  }

  /** The mapped address, or `address` itself when it is kept (D6). One address, no prefix length. */
  ipv6(address: string): string {
    const h = parseHextets(address);
    if (!h) return address;
    if (KEPT_RESOLVERS.has(formatHextets(h))) return address;
    if (classifyIPv6(formatHextets(h)) !== 'public') return address;
    const prefix = `${h[0]}:${h[1]}:${h[2]}`;
    let slot = this.#v6Slots.get(prefix);
    if (slot === undefined) {
      while (this.#v6Reserved.has(this.#v6Next)) this.#v6Next++;
      slot = this.#v6Next++ & 0xffff;
      this.#v6Slots.set(prefix, slot);
    }
    const iid = h.slice(4);
    const small = (iid[0] ?? 0) === 0 && (iid[1] ?? 0) === 0 && (iid[2] ?? 0) === 0;
    let tail: number[];
    if (small) {
      tail = [0, 0, 0, iid[3] ?? 0];
    } else {
      const key = iid.join(':');
      let n = this.#v6Iid.get(key);
      if (n === undefined) {
        n = this.#v6Iid.size + 1;
        this.#v6Iid.set(key, n);
      }
      tail = [0, 0, 0xf, n & 0xffff];
    }
    return formatHextets([0x2001, 0x0db8, slot, h[3] ?? 0, ...tail]);
  }

  /** The mapped address (same notation and letter case), or `address` itself when it is kept (D7). */
  mac(address: string): string {
    const m = parseMac(address);
    if (!m) return address;
    if (m.hex === '000000000000') return address;
    if ((parseInt(m.hex.slice(0, 2), 16) & 1) === 1) return address; // group address
    if (m.hex.startsWith('020000')) return address;
    let n = this.#macs.get(m.hex);
    if (n === undefined) {
      while (this.#macReserved.has(this.#macNext)) this.#macNext++;
      n = this.#macNext++ & 0xffffff;
      this.#macs.set(m.hex, n);
    }
    let out = `020000${n.toString(16).padStart(6, '0')}`;
    if (address !== address.toLowerCase()) out = out.toUpperCase();
    const g = m.notation.group;
    const groups: string[] = [];
    for (let i = 0; i < 12; i += g) groups.push(out.slice(i, i + g));
    return groups.join(m.notation.sep);
  }
}
