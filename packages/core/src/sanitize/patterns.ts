// Values the config sanitiser finds by their shape in what the statement rules left:
// URL user-info and query strings, e-mail addresses, MAC, IPv6 and IPv4 addresses,
// host and domain names, propagated values and unknown long tokens. Every scan walks the line once by
// character; nothing here builds a RegExp, from input or otherwise.

import { tokenize } from '../engine/secrets/tokens';
import { isIPv4Address, isIPv6Address } from './addresses';
import type { How, LineClaims } from './claims';
import { isBlankAt } from './line-text';
import { isKeptName, looksLikeDomainName } from './names';
import { hasMarker, isOwnPlaceholder } from './placeholders';
import { DEFAULT_ACCOUNTS } from './statements';
import { isUnknownSecretToken } from './tokens';
import type { SanitizeCategory } from './types';

/** What the scans need to know about the file. */
export interface ScanContext {
  /** Values collected in pass 1 that are replaced wherever they stand as a whole token (D3 rule 6). */
  propagate: ReadonlyMap<string, { category: SanitizeCategory; how: How }>;
  /** Propagated host and domain names by their lower-case form: a name is found in any letter case. */
  names: ReadonlyMap<string, string>;
  /** Domains the file declares in an identity statement, in lower case. */
  domains: ReadonlySet<string>;
  /** AOS-Switch writes MAC addresses as `xxxxxx-xxxxxx`. */
  macSixSix: boolean;
}

// Character classes, by UTF-16 code
const HEX = 1;
const DIGIT = 2;
const LETTER = 4;
/** Ends a word: blanks, quotes, brackets and `; , = # : | @`. */
const SEPARATOR = 8;
/** Built in a call marked pure, so a bundle that does not use the sanitiser drops the table. */
const CLASS: Uint8Array = /* @__PURE__ */ ((): Uint8Array => {
  const table = new Uint8Array(128);
  for (let c = 48; c <= 57; c++) table[c] = HEX | DIGIT;
  for (let c = 65; c <= 90; c++) table[c] = LETTER | (c <= 70 ? HEX : 0);
  for (let c = 97; c <= 122; c++) table[c] = LETTER | (c <= 102 ? HEX : 0);
  for (const ch of ' \t\n\v\f\r"\'`;,(){}[]<>=#:|@') table[ch.charCodeAt(0)] = SEPARATOR;
  return table;
})();

const classAt = (text: string, i: number): number => {
  const c = text.charCodeAt(i);
  return c < 128 ? (CLASS[c] ?? 0) : 0;
};
const isHexAt = (text: string, i: number): boolean => (classAt(text, i) & HEX) !== 0;
const isDigitAt = (text: string, i: number): boolean => (classAt(text, i) & DIGIT) !== 0;
/** A letter, a digit or `_`: such a neighbour means the run is part of a longer word. */
const isWordAt = (text: string, i: number): boolean => i >= 0 && i < text.length && ((classAt(text, i) & (LETTER | DIGIT)) !== 0 || text.charCodeAt(i) === 95);
const isSeparatorAt = (text: string, i: number): boolean => (classAt(text, i) & SEPARATOR) !== 0;

/** Calls `visit` with each maximal run of characters `inRun` accepts. */
const eachRun = (text: string, inRun: (text: string, i: number) => boolean, visit: (start: number, end: number) => void): void => {
  let start = -1;
  for (let i = 0; i <= text.length; i++) {
    if (i < text.length && inRun(text, i)) {
      if (start < 0) start = i;
    } else if (start >= 0) {
      visit(start, i);
      start = -1;
    }
  }
};

// ---------------------------------------------------------------------------
// URLs and e-mail addresses

/** A URL ends at a blank, a quote or an angle bracket. */
const isUrlEnd = (text: string, i: number): boolean => {
  const c = text.charCodeAt(i);
  return isBlankAt(text, i) || c === 34 || c === 39 || c === 60 || c === 62;
};

/**
 * `scheme://user:password@host`: the user and the password, each one whole value. The password runs
 * to the last `@` of the word, so it may hold `@` and `/` (`ftp://u:P@ss/w0rd@host/`); a user without
 * a password ends at the first `@`. An `@` after the first `/` with no `user:` before it is part of
 * the path.
 */
export const claimUrlCredentials = (claims: LineClaims): void => {
  const text = claims.text;
  let at = text.indexOf('://');
  while (at >= 0) {
    const from = at + 3;
    let end = from;
    while (end < text.length && !isUrlEnd(text, end)) end++;
    const last = text.lastIndexOf('@', end - 1);
    if (last >= from) {
      let userEnd = from;
      while (userEnd < last && text[userEnd] !== ':' && text[userEnd] !== '/' && text[userEnd] !== '@') userEnd++;
      if (text[userEnd] !== '/') {
        if (!DEFAULT_ACCOUNTS.has(text.slice(from, userEnd).toLowerCase())) claims.add(from, userEnd, 'account', 'plain');
        if (text[userEnd] === ':') claims.add(userEnd + 1, last, 'secret', 'plain');
      }
    }
    at = text.indexOf('://', Math.max(end, from));
  }
};

/** Provider-defined webhook credentials and URL query strings. */
const scanUrlTokens = (claims: LineClaims): void => {
  const text = claims.text;
  let at = text.indexOf('://');
  while (at >= 0) {
    const from = at + 3;
    let end = from;
    while (end < text.length && !isUrlEnd(text, end)) end++;
    // These providers document a credential at a particular HTTPS path position.
    // A long segment of another URL may instead be a commit ID or an artifact name.
    if (at >= 5 && text.slice(at - 5, at).toLowerCase() === 'https' &&
        (at === 5 || !/[a-z0-9+.-]/i.test(text[at - 6] ?? ''))) {
      const url = text.slice(from, end);
      const authority = /^(hooks\.slack\.com|discord\.com|(?:sfhost-\d+\.)?d\d+\.example\.net)(?::443)?(?=\/)/i.exec(url);
      if (authority) {
        const path = url.slice(authority[0].length);
        const host = authority[1]?.toLowerCase();
        const mapped = host?.endsWith('.example.net') === true;
        const match = host === 'discord.com' || (mapped && path.startsWith('/api/'))
          ? /^\/api\/(?:v\d+\/)?webhooks\/\d+\/([A-Za-z0-9._~-]+)(?=[/?#]|[;,)]+$|$)/.exec(path)
          : /^\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/([A-Za-z0-9_-]+)(?=[?#]|[;,)]+$|$)/.exec(path);
        const credential = match?.[1];
        if (match && credential) {
          const stop = from + authority[0].length + match[0].length;
          // After host anonymisation only protect an existing placeholder on replay.
          if (isOwnPlaceholder(credential) || hasMarker(credential)) claims.protect(stop - credential.length, stop);
          else if (!mapped) claims.add(stop - credential.length, stop, 'token', 'plain');
        }
      }
    }
    const query = text.indexOf('?', Math.max(from, text.lastIndexOf('@', end - 1)));
    if (query >= 0 && query < end) {
      let queryEnd = end;
      while (queryEnd > query + 1 && (text[queryEnd - 1] === ';' || text[queryEnd - 1] === ',' || text[queryEnd - 1] === ')')) queryEnd--;
      claims.add(query + 1, queryEnd, 'token', 'plain');
    }
    at = text.indexOf('://', Math.max(end, from));
  }
};

/** A character of the local part of an e-mail address. */
const isLocalAt = (text: string, i: number): boolean => {
  const c = text.charCodeAt(i);
  return (classAt(text, i) & (LETTER | DIGIT)) !== 0 || c === 46 || c === 95 || c === 43 || c === 45;
};
/** A character of a host or domain name. */
const isNameAt = (text: string, i: number): boolean => {
  const c = text.charCodeAt(i);
  return (classAt(text, i) & (LETTER | DIGIT)) !== 0 || c === 46 || c === 45;
};

/**
 * Domains that only name an SSH algorithm (`curve25519-sha256@libssh.org`, `aes256-gcm@openssh.com`,
 * `rijndael-cbc@lysator.liu.se`): such a word is configuration, not an address.
 */
const ALGORITHM_DOMAINS: ReadonlySet<string> = new Set(['openssh.com', 'libssh.org', 'ssh.com', 'lysator.liu.se']);

/** Stands on either side of a whole word: a blank, a quote, or the end of the line. */
const isWordEdge = (text: string, i: number): boolean => {
  if (i < 0 || i >= text.length) return true;
  const c = text.charCodeAt(i);
  return isBlankAt(text, i) || c === 34 || c === 39;
};

/**
 * `local@domain`, where the domain has the D9 shape in any letter case, or, for a login without a
 * dot (`user@isp`, `ops@laptop`), where the address is a whole word that starts both parts with a
 * letter. `bgp@1:cluster@1` in a VyOS version line is neither.
 */
const scanEmails = (claims: LineClaims): void => {
  const text = claims.text;
  let at = text.indexOf('@');
  while (at >= 0) {
    let start = at;
    while (start > 0 && isLocalAt(text, start - 1)) start--;
    while (start < at && (classAt(text, start) & (LETTER | DIGIT)) === 0) start++;
    let end = at + 1;
    while (end < text.length && isNameAt(text, end)) end++;
    while (end > at + 1 && (classAt(text, end - 1) & (LETTER | DIGIT)) === 0) end--;
    const domain = text.slice(at + 1, end).toLowerCase();
    const login =
      end - at > 2 && (classAt(text, at + 1) & LETTER) !== 0 && (classAt(text, start) & LETTER) !== 0 && isWordEdge(text, start - 1) && isWordEdge(text, end);
    if (start < at && (looksLikeDomainName(domain) || login) && claims.free(start, end)) {
      if (ALGORITHM_DOMAINS.has(domain)) claims.protect(start, end);
      else claims.add(start, end, 'account', 'email');
    }
    at = text.indexOf('@', Math.max(end, at + 1));
  }
};

// ---------------------------------------------------------------------------
// Addresses

/** `count` groups of `size` hex digits joined by `separator`, starting at `i`: the length, or 0. */
const hexGroups = (text: string, i: number, count: number, size: number, separator: number): number => {
  let at = i;
  for (let g = 0; g < count; g++) {
    if (g > 0) {
      if (text.charCodeAt(at) !== separator) return 0;
      at++;
    }
    for (let k = 0; k < size; k++) {
      if (!isHexAt(text, at)) return 0;
      at++;
    }
  }
  return at - i;
};

const COLON = 58;
const HYPHEN = 45;
const DOT = 46;

/** MAC notations as [groups, digits per group, separator]: colon, hyphen, Cisco dotted, Huawei hyphen-quad. */
const MAC_SHAPES: readonly (readonly [number, number, number])[] = [
  [6, 2, COLON],
  [6, 2, HYPHEN],
  [3, 4, DOT],
  [3, 4, HYPHEN],
];
/** With the AOS-Switch `xxxxxx-xxxxxx` notation. */
const MAC_SHAPES_SIX: readonly (readonly [number, number, number])[] = [
  [6, 2, COLON],
  [6, 2, HYPHEN],
  [3, 4, DOT],
  [3, 4, HYPHEN],
  [2, 6, HYPHEN],
];

/** The length of the MAC address that starts at `i`, or 0. */
const macAt = (text: string, i: number, sixSix: boolean): number => {
  const shapes = sixSix ? MAC_SHAPES_SIX : MAC_SHAPES;
  for (const [count, size, separator] of shapes) {
    if (text.charCodeAt(i + size) !== separator) continue;
    const length = hexGroups(text, i, count, size, separator);
    if (length === 0) continue;
    const end = i + length;
    // not the start of a longer word or of a longer run of groups
    if (isWordAt(text, end) || (text.charCodeAt(end) === separator && isHexAt(text, end + 1))) continue;
    if (i >= 2 && text.charCodeAt(i - 1) === separator && isHexAt(text, i - 2)) continue;
    return length;
  }
  return 0;
};

const scanMacs = (claims: LineClaims, sixSix: boolean): void => {
  const text = claims.text;
  for (let i = 0; i + 13 <= text.length; i++) {
    if (!isHexAt(text, i) || isWordAt(text, i - 1)) continue;
    const length = macAt(text, i, sixSix);
    if (length === 0) continue;
    if (claims.free(i, i + length)) claims.add(i, i + length, 'mac', 'mac');
    i += length - 1;
  }
};

/** Eight groups of two hex digits are a WWN (NX-OS `50:06:01:60:3b:a0:12:34`), not an IPv6 address. */
const isWwn = (text: string): boolean => text.length === 23 && hexGroups(text, 0, 8, 2, COLON) === 23;

const scanIpv6 = (claims: LineClaims): void => {
  const text = claims.text;
  if (!text.includes(':')) return;
  eachRun(
    text,
    (t, i) => isHexAt(t, i) || t.charCodeAt(i) === COLON || t.charCodeAt(i) === DOT,
    (start, runEnd) => {
      let end = runEnd;
      while (end > start && text.charCodeAt(end - 1) === DOT) end--;
      if (end - start < 2 || isWordAt(text, start - 1) || isWordAt(text, end)) return;
      // two colons at least: `12:30` and `1.2.3.4:80` are not addresses
      const first = text.indexOf(':', start);
      const second = first < 0 ? -1 : text.indexOf(':', first + 1);
      if (second < 0 || second >= end) return;
      const candidate = text.slice(start, end);
      // an address that embeds an IPv4 one (`::ffff:1.2.3.4`) is left to the IPv4 scan, which maps the embedded address
      if (candidate.includes('.') || !isIPv6Address(candidate) || isWwn(candidate) || !claims.free(start, end)) return;
      claims.add(start, end, 'ipv6', 'ipv6');
    }
  );
};

/** The word before offset `at` is `version`: a software version, not an address. */
const afterVersionWord = (text: string, at: number): boolean => {
  let end = at;
  while (end > 0 && isBlankAt(text, end - 1)) end--;
  return end < at && end >= 7 && text.slice(end - 7, end).toLowerCase() === 'version' && !isWordAt(text, end - 8);
};

const scanIpv4 = (claims: LineClaims): void => {
  const text = claims.text;
  if (!text.includes('.')) return;
  eachRun(
    text,
    (t, i) => isDigitAt(t, i) || t.charCodeAt(i) === DOT,
    (runStart, runEnd) => {
      let start = runStart;
      let end = runEnd;
      while (start < end && text.charCodeAt(start) === DOT) start++;
      while (end > start && text.charCodeAt(end - 1) === DOT) end--;
      // a name glued to the address does not hide it (`H_5.6.7.8`, `NET_5.6.7.0_24`); a letter right
      // after it marks a software version (`EOS-4.21.1.1F`, `asdm-7.8.2.151.bin`)
      if (end - start < 7 || end - start > 15 || (classAt(text, runEnd) & LETTER) !== 0) return;
      if (!isIPv4Address(text.slice(start, end)) || afterVersionWord(text, start) || !claims.free(start, end)) return;
      claims.add(start, end, 'ipv4', 'ipv4');
    }
  );
};

// ---------------------------------------------------------------------------
// Names

/** One of the last two to four labels of `name` (lower case) is a domain the file declares. */
const endsInKnownDomain = (name: string, domains: ReadonlySet<string>): boolean => {
  if (domains.size === 0) return false;
  const lower = name.toLowerCase();
  let at = lower.length;
  for (let labels = 1; labels <= 4 && at > 0; labels++) {
    at = lower.lastIndexOf('.', at - 1);
    if (labels >= 2 && domains.has(lower.slice(at + 1))) return true;
    if (at < 0) break;
  }
  return false;
};

const scanNames = (claims: LineClaims, domains: ReadonlySet<string>): void => {
  const text = claims.text;
  if (!text.includes('.')) return;
  eachRun(
    text,
    (t, i) => isNameAt(t, i) || t.charCodeAt(i) === 95,
    (runStart, runEnd) => {
      let start = runStart;
      let end = runEnd;
      while (start < end && (classAt(text, start) & (LETTER | DIGIT)) === 0) start++;
      while (end > start && (classAt(text, end - 1) & (LETTER | DIGIT)) === 0) end--;
      const name = text.slice(start, end);
      if (!name.includes('.') || isKeptName(name) || !claims.free(start, end)) return;
      // a path component (`/pan-os-admin/lists.html`) is a file name unless the file declares its domain
      const inPath = text.charCodeAt(start - 1) === 47 && text.charCodeAt(start - 2) !== 47;
      // the D9 shape (lower case only, ruling C5), or a name under a domain the file declares
      if ((!inPath && looksLikeDomainName(name)) || endsInKnownDomain(name, domains)) claims.add(start, end, 'name', 'domain');
    }
  );
};

// ---------------------------------------------------------------------------
// Whole tokens: propagated values and unknown secrets

/** The text of a token without its quotes and a trailing `;` or `{`. */
const innerOf = (text: string, start: number, end: number): [number, number] => {
  let s = start;
  let e = end;
  while (e > s && (text[e - 1] === ';' || text[e - 1] === '{')) e--;
  if (e - s >= 2 && (text[s] === '"' || text[s] === "'") && text[e - 1] === text[s]) {
    s++;
    e--;
  }
  return [s, e];
};

/** The first whitespace-delimited token of a line, as `scanTokens` reads a token; '' for a blank line. */
export const firstTokenOf = (text: string): string => {
  let start = 0;
  while (start < text.length && isBlankAt(text, start)) start++;
  let end = start;
  while (end < text.length && !isBlankAt(text, end)) end++;
  const [s, e] = innerOf(text, start, end);
  return text.slice(s, e);
};

/** Sentence punctuation after a word (`edge-syd-01.`). */
const isClosingPunctuation = (c: string | undefined): boolean => c === '.' || c === '!' || c === '?';

const scanTokens = (claims: LineClaims, context: ScanContext): void => {
  const text = claims.text;
  const { propagate } = context;
  const spread = (start: number, end: number): boolean => {
    const word = text.slice(start, end);
    const known = propagate.get(word) ?? propagate.get(context.names.get(word.toLowerCase()) ?? '');
    if (!known || !claims.free(start, end)) return false;
    claims.add(start, end, known.category, known.how);
    return true;
  };
  if (propagate.size > 0) {
    // quoted values with blanks in them are one token
    for (const token of tokenize(text)) {
      const [s, e] = innerOf(text, token.start, token.end);
      if (e > s) spread(s, e);
    }
  }
  eachRun(
    text,
    (t, i) => !isSeparatorAt(t, i),
    (start, end) => {
      // the name of a `name=value` setting is never a value
      const settingName = text.charCodeAt(end) === 61 && end + 1 < text.length && !isSeparatorAt(text, end + 1);
      if (propagate.size > 0 && !settingName && (spread(start, end) || (isClosingPunctuation(text[end - 1]) && spread(start, end - 1)))) return;
      // base64 padding belongs to the token when it ends the word
      let padded = end;
      while (text[padded] === '=') padded++;
      if (padded < text.length && !isSeparatorAt(text, padded)) padded = end;
      const word = text.slice(start, padded);
      if (!isUnknownSecretToken(word) || hasMarker(word) || isOwnPlaceholder(word) || !claims.free(start, padded)) return;
      claims.add(start, padded, 'token', 'plain');
    }
  );
};

// ---------------------------------------------------------------------------

/** Claims what D3 rules 5 to 7 find in the parts of the line no earlier rule holds. */
export const scanPatterns = (claims: LineClaims, context: ScanContext): void => {
  claimUrlCredentials(claims);
  scanUrlTokens(claims);
  scanEmails(claims);
  scanMacs(claims, context.macSixSix);
  scanIpv6(claims);
  scanIpv4(claims);
  scanNames(claims, context.domains);
  scanTokens(claims, context);
};
