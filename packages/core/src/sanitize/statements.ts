// Identity statements, free text and kept comments of the config sanitiser.
// Lines are split with the masking tokenizer; values are found by comparing
// words and by string scanning. No pattern here is built from config text, every scan is linear in
// the line length, and nothing thrown or returned holds an input value except as offsets.

import { tokenize, type Tokenizer } from '../engine/secrets/tokens';
import type { Token } from '../engine/secrets/tokens';
import { closingQuoteAt } from '../parser/freeText';
import { isHexCode } from './chars';
import { commentValues } from './comments';
import { xmlLineValues } from './xml-values';
import type { FoundKind, FoundValue, Span } from './found';
import { trimSpan, value } from './found';
import { isKeptName } from './names';
import { isPlaceholderValue } from './placeholder-values';
import { isOwnPlaceholder } from './placeholders';

export { KEPT_COMMENT } from './comments';
export type { FoundKind, FoundValue } from './found';

export interface IdentityOptions {
  /** Keep free text and return scoped banners so the caller can read them for secrets. */
  keepText: boolean;
  /** The parser treats the line as a comment. */
  comment: boolean;
  /**
   * Ids of the enclosing statements (`ConfigNode.id`), outermost first. Rows for brace, XML and
   * section forms (`config user local` > `edit "u"`, `system` > `name "h"`) need them; without them
   * those rows find nothing and the flat forms still apply.
   */
  parents?: readonly string[];
  /** Splits a line into words: one reading of a quote inside a word (`tokenize` by default). */
  words?: Tokenizer;
  /**
   * The statement the line takes up, begun on a line before it, as written up to the value it left open
   * (`SecretLineContext.continues`): the line is read after it, and only values on the line are returned.
   */
  continues?: string;
  /** Actual XML banner fields on this line, in columns of the raw text passed in here. */
  xmlBanners?: readonly Span[];
  /** Receives a complete quoted free-text value that is kept but still read for secrets. */
  readQuotedText?: (span: Span) => void;
}

/**
 * What `read` finds in `line` read after `head`, the statement it takes up: each range on the line, from
 * where the line starts, at offsets of the line.
 */
const readAfter = <T extends Span>(head: string, line: string, read: (text: string) => readonly T[]): T[] => {
  const out: T[] = [];
  for (const found of read(head + line)) {
    if (found.end > head.length) out.push({ ...found, start: Math.max(found.start, head.length) - head.length, end: found.end - head.length });
  }
  return out;
};

// ---------------------------------------------------------------------------
// Kept values

/** Factory-default local accounts: they name no one, and the fixtures show them on stock devices (D8 notes). */
export const DEFAULT_ACCOUNTS: ReadonlySet<string> = new Set([
  'admin',
  'root',
  'cisco',
  'vyos',
  'ubnt',
  'cumulus',
  'arista',
  'manager',
  'operator',
  'monitor',
]);

/**
 * Factory-default host names that rules judge (preflight C4): AOS-CX `ARU-HARD-003` (`switch`,
 * `aruba`, `cx` and `cx` plus digits), RouterOS `MIK-SYS-001` (`mikrotik`, `routerboard`), and the
 * IOS default `router`. Kept in any letter case.
 */
export const DEFAULT_HOSTNAMES: ReadonlySet<string> = new Set(['switch', 'aruba', 'cx', 'router', 'mikrotik', 'routerboard']);

const allDigits = (s: string): boolean => {
  if (s === '') return false;
  for (const c of s) if (c < '0' || c > '9') return false;
  return true;
};

/** True for a factory-default host name (`cx` followed by digits included). */
export const isDefaultHostname = (name: string): boolean => {
  const n = name.toLowerCase();
  return DEFAULT_HOSTNAMES.has(n) || (n.startsWith('cx') && allDigits(n.slice(2)));
};

/**
 * SNMP communities kept in any letter case (D3 rule 2, preflight C4): built-in rules report these
 * names as weak (PAN-OS and Arista `community`, FortiGate `snmp` and `default`), and they are
 * published defaults.
 */
export const KEPT_COMMUNITIES: ReadonlySet<string> = new Set(['public', 'private', 'community', 'snmp', 'default']);

export const isKeptCommunity = (value: string): boolean => KEPT_COMMUNITIES.has(value.toLowerCase());

/** Junos routing policy in set form. */
const ROUTING_POLICY_SET = /^\s*(?:set|delete|activate|deactivate)\s+policy-options\s/i;

/** NX-OS `password strength-check`: a policy at the top level; inside a section (`line vty`) it is the password. */
const STRENGTH_CHECK = /^\s*(?:no\s+)?password\s+strength-check\b/i;

/** Huawei password policy: days, counts and the alert words. Policy on Huawei, or where the platform is not known. */
const HUAWEI_PASSWORD_POLICY = /^\s*(?:undo\s+)?password\s+(?:expire(?:\s+\d+)?|history\s+record\s+number(?:\s+\d+)?|alert\s+(?:original|before-expire(?:\s+\d+)?))\b/i;

/**
 * Statements that hold a policy word where the engine's tables expect a secret (D3 rule 2), each
 * pattern naming the words of its statement that are policy. Seeded from the corpus, and extended from
 * the corpus parity run: each word named is an option of the platform, never a value.
 */
export const NOT_A_SECRET: readonly RegExp[] = [
  STRENGTH_CHECK, // NX-OS
  /^\s*ip\s+bgp-community\s+new-format\b/i, // IOS
  /^\s*password\s+encryption\s+aes\b/i,
  /^\s*aaa\s+password\s+policy\s+\S/i,
  // Junos: method names (`password`, `radius`) and login class permission names (`secret`, `trace`), as a list or one
  /(?:^|\s)(?:authentication-order|permissions)\s+(?:\[[^\]]*\]?|\S+)/i,
  // Junos password policy, set form: a limit or format and its setting
  /(?:^|\s)login\s+password\s+(?:minimum-|maximum-|change-type\b|format\b)\S*\s*\S*/i,
  /(?:^|\s)authentication-key\s+\d+\s+type\s+\S+\s*;?\s*$/i, // Junos NTP key type
  ROUTING_POLICY_SET, // Junos routing policy, set form
  HUAWEI_PASSWORD_POLICY,
  /^\s*local-aaa-user\s+password\s+policy\b/i, // Huawei
  /^\s*mpls\s+ldp\s+password\s+(?:required|rollover)\b/i, // IOS (`option <n> for <acl> <password>` holds one)
  /^\s*crypto\s+key\s+(?:pubkey-chain|param)\b/i, // IOS, NX-OS
  /^\s*password\s+encryption-key\s+common\s*$/i, // EOS: the shared default, not a key
  /^\s*key\s+controller\s*$/i, // EOS
  /(?:^|\s)api\s+key\s+lifetime\s+\d*/i, // PAN-OS
];

/** Junos `login { password { minimum-length 8; } }`: a policy below a bare `password`. */
const isPasswordPolicy = (parents: Words): boolean => {
  const nearest = parents[parents.length - 1];
  return nearest !== undefined && nearest.length === 1 && nearest[0] === 'password' && parents[parents.length - 2]?.[0] === 'login';
};

/** A range of policy words; `routing`: a routing-policy statement, where only a community is policy (a BGP one). */
export interface PolicySpan extends Span {
  routing?: boolean;
}

const NO_SPANS: readonly PolicySpan[] = [];

/**
 * The policy words of a line's statements (D3 rule 2), as ranges of the line: what a `NOT_A_SECRET`
 * pattern matches (a list of methods, a limit and its number among them; a value is policy when the range
 * holds its start), a statement of the Junos `login` > `password` section whole, and a routing-policy
 * statement whole (`routing`: only a community there is policy, a BGP one). Any other value the tables find
 * in the statement is a secret. A line is one statement unless it is a one-line brace document, where each
 * statement is judged on its own. The Huawei password policy is policy only when `vendor` is Huawei VRP or
 * not known (every platform's statements are read then, D2.4).
 */
export const notASecretSpans = (line: string, parents: readonly string[], words: Tokenizer = tokenize, continues = '', vendor?: string): readonly PolicySpan[] => {
  if (continues !== '') return readAfter(continues, line, (text) => notASecretSpans(text, parents, words, '', vendor));
  // most lines match no pattern and stand in no such section: nothing to split
  let section = false;
  for (const parent of parents) if (parent.includes('policy-options') || parent.includes('password')) section = true;
  if (!section && !NOT_A_SECRET.some((re) => re.test(line)) && !(line.includes('{') && (line.includes('policy-options') || line.includes('password')))) return NO_SPANS;
  const out: PolicySpan[] = [];
  const above = parents.map((p) => words(p).map((t) => t.word));
  for (const { all, parents: up } of statementsOf(line, words(line), above)) {
    const first = all[0];
    const last = all[all.length - 1];
    if (!first || !last) continue;
    const text = line.slice(first.start, last.end);
    // a routing-policy statement (Junos, SR OS, at any depth), or one of the Junos `login` > `password` section, is policy whole
    const routing = up.some((p) => p[0] === 'policy-options') || ROUTING_POLICY_SET.test(text);
    if (routing || isPasswordPolicy(up)) out.push({ start: first.start, end: last.end, routing });
    for (const re of NOT_A_SECRET) {
      const m = (up.length < 1 || re !== STRENGTH_CHECK) && (re !== HUAWEI_PASSWORD_POLICY || !vendor || vendor === 'huawei-vrp') && re.exec(text);
      if (m) out.push({ start: first.start + m.index, end: first.start + m.index + m[0].length });
    }
  }
  return out;
};

/** SSH public key types: the word after a `...key` word that names the kind of key, not the key. */
const KEY_TYPES: ReadonlySet<string> = new Set(['ssh-rsa', 'ssh-dss', 'ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521']);
/** Options that end an NX-OS `snmp-server user` statement. */
const SNMP_USER_OPTIONS: ReadonlySet<string> = new Set(['localizedkey', 'localizedv2key', 'engineid']);
/** IOS-XR `snmp-server community <c> RO SystemOwner`: the owner after the access word. */
const SNMP_COMMUNITY_OWNERS: ReadonlySet<string> = new Set(['systemowner', 'lrowner']);
/** AOS-Switch `encrypted-password manager|operator|port-access ...`: the role, not the password. */
const AOS_PASSWORD_ROLES: ReadonlySet<string> = new Set(['manager', 'operator', 'port-access']);

/**
 * True for a value the engine's tables found that is an option of its statement, not a secret.
 * Each word counts only where the statement has it as an option: `value` after the word `before`, in
 * a line whose first two words are `first` and `second` (all lower case, '' when none). Anywhere
 * else the same word is a value like any other (`username bob secret 0 engineID`).
 */
export const isOptionValue = (value: string, before: string, first: string, second: string): boolean => {
  const v = value.toLowerCase();
  if (KEY_TYPES.has(v)) return before.endsWith('key');
  if (before === 'encrypted-password') return AOS_PASSWORD_ROLES.has(v);
  if (first !== 'snmp-server') return false;
  if (second === 'user') return SNMP_USER_OPTIONS.has(v) && before !== 'user';
  return second === 'community' && SNMP_COMMUNITY_OWNERS.has(v) && before !== 'community';
};

// ---------------------------------------------------------------------------
// Spans

const isQuote = (c: string | undefined): boolean => c === '"' || c === "'";

/** The value of `line[start, end)`: without trailing `;` or `{`, and inside its quotes when quoted. */
const inner = (line: string, start: number, end: number): Span => {
  let e = end;
  while (e > start && (line[e - 1] === ';' || line[e - 1] === '{')) e--;
  if (e - start >= 2 && isQuote(line[start]) && line[e - 1] === line[start]) return { start: start + 1, end: e - 1 };
  return { start, end: e };
};

// ---------------------------------------------------------------------------
// Statements

interface Statement {
  line: string;
  /** Every token of the line. */
  all: readonly Token[];
  /** Words (lower case, no quotes) of the tokens before the free-text keyword: the rows read only these. */
  words: readonly string[];
  /** Words of each parent, outermost first. */
  parents: readonly (readonly string[])[];
  /** Only RouterOS or an unknown vendor can supply a login-note range. */
  readNote?: (span: Span) => void;
  /** Raw parent of a RouterOS setting, before token punctuation is discarded. */
  noteParent?: string;
}

interface IdentityRow {
  /** Platforms the row applies to; with no detected platform every row applies. */
  vendors: readonly string[] | 'all';
  /**
   * The row applies on every platform, whatever was detected: its keyword names a host or a local
   * account on the platforms that have it and means nothing else on the others, so a line of another
   * platform in the file (a merged or mixed fragment) does not keep its identity.
   */
  always?: true;
  find(s: Statement): FoundValue[];
}

const indexOfSeq = (words: readonly string[], seq: readonly string[], from = 0): number => {
  for (let i = from; i + seq.length <= words.length; i++) {
    let ok = true;
    for (let k = 0; k < seq.length; k++) {
      if (words[i + k] !== seq[k]) {
        ok = false;
        break;
      }
    }
    if (ok) return i;
  }
  return -1;
};

const startsWithSeq = (words: readonly string[], seq: readonly string[]): boolean => indexOfSeq(words.slice(0, seq.length), seq) === 0;

/** The parent `back` levels up (1 = nearest), as words. */
const parentAt = (s: Statement, back: number): readonly string[] => s.parents[s.parents.length - back] ?? [];

const parentIs = (s: Statement, back: number, ...seq: string[]): boolean => {
  const p = parentAt(s, back);
  return p.length === seq.length && startsWithSeq(p, seq);
};

const SROS_MOTD_PATH = ['/configure', 'system', 'login-control', 'motd', 'text'] as const;
const SROS_LOCAL_USER_PATH = ['configure', 'system', 'security', 'user-params', 'local-user'] as const;

/** After an escaped quote, keep the old reader when a suffix may hold unrelated operands. */
const srosMotdTailIsBounded = (tail: string, parents: Words): boolean => {
  for (const statement of statementsOf(tail, tokenize(tail), parents, true)) {
    const [head, arg] = statement.all;
    if (!head || head.quoted || !arg) return false;
    const last = statement.all.at(-1);
    if (last && tail[last.start] === '{' && last.end === last.start + 1) {
      // The MD-CLI account hierarchy has three bare containers under configure system.
      const depth = statement.parents.length;
      if (statement.all.length === 2 && depth >= 2 && SROS_LOCAL_USER_PATH[depth] === head.word &&
          statement.parents.every((parent, i) => parent.length === 1 && parent[0] === SROS_LOCAL_USER_PATH[i])) continue;
      if (statement.all.length === 3 && head.word === 'user' && DEFAULT_ACCOUNTS.has(arg.word)) continue;
      return false;
    }
    if (statement.all.length !== 2) return false;
    const parent = statement.parents.at(-1);
    if (parent?.[0] === 'login-control' && head.word === 'idle-timeout' && !arg.quoted && /^\d+$/.test(arg.word)) continue;
    // This is the ordinary account password statement, independently masked by the secret finder.
    if (parent?.[0] === 'user' && DEFAULT_ACCOUNTS.has(parent[1] ?? '') && head.word === 'password' && arg.quoted) continue;
    return false;
  }
  return true;
};

/** The quoted text in the SR OS MD-CLI MOTD context or its absolute path. */
const srosMotd = (s: Statement): FoundValue | undefined => {
  const flat = s.words[0] === '/configure' && startsWithSeq(s.words, SROS_MOTD_PATH);
  const scoped = s.words[0] === 'text' && parentIs(s, 1, 'motd') &&
    (s.parents.length === 1 || (s.parents.length === 4 && parentIs(s, 2, 'login-control') && parentIs(s, 3, 'system') && parentIs(s, 4, 'configure')));
  if (!flat && !scoped) return undefined;
  const at = flat ? SROS_MOTD_PATH.length : 1;
  const start = s.all[at]?.start;
  if (start === undefined || s.line[start] !== '"' || s.all.slice(0, at).some((t) => t.quoted)) return undefined;
  const end = closingQuoteAt(s.line, start + 1);
  return end < 0 ? undefined : value({ start: start + 1, end }, 'banner');
};

/** The token at word index `i`, as a value. */
const tokenValue = (s: Statement, i: number, kind: FoundKind): FoundValue[] => {
  if (i < 0 || i >= s.words.length) return [];
  const t = s.all[i];
  return t ? [value(inner(s.line, t.start, t.end), kind)] : [];
};

/** The value after the first occurrence of `seq`. */
const after =
  (kind: FoundKind, ...seq: string[]) =>
  (s: Statement): FoundValue[] => {
    const i = indexOfSeq(s.words, seq);
    return i < 0 ? [] : tokenValue(s, i + seq.length, kind);
  };

/** The value after `seq` when the statement starts with it. */
const first =
  (kind: FoundKind, ...seq: string[]) =>
  (s: Statement): FoundValue[] =>
    startsWithSeq(s.words, seq) ? tokenValue(s, seq.length, kind) : [];

/**
 * One value from the token at index `i` to the end of the line: free text (D3 rule 4; preflight B6),
 * or what `kind` says when the statement names it (a street address, a chassis id of several words).
 */
const restFrom = (s: Statement, i: number, kind: FoundKind = 'text'): FoundValue[] => {
  const t = s.all[i];
  const last = s.all[s.all.length - 1];
  if (!t || !last) return [];
  if (t === last) return [value(inner(s.line, t.start, t.end), kind)];
  // a quoted value that its statement closes (`description "x"; unit 0 { … } }` in a one-line brace
  // document) is the text; what follows it is other statements
  const next = s.all[i + 1];
  if (t.quoted && (s.line[t.end - 1] === ';' || (next && s.line[next.start] === '}'))) return [value(inner(s.line, t.start, t.end), kind)];
  // the `;` or `{` that ends the statement stays (D2.1)
  let end = last.end;
  while (end > t.start + 1 && (s.line[end - 1] === ';' || s.line[end - 1] === '{')) end--;
  return [value(trimSpan(s.line, { start: t.start, end }), kind)];
};

/** The rest of the line after the statement's first word `word`, as one value of `kind`. */
const restAfterFirst =
  (kind: FoundKind, word: string) =>
  (s: Statement): FoundValue[] =>
    s.words[0] === word ? restFrom(s, 1, kind) : [];

// ---------------------------------------------------------------------------
// Distinguished names (certificate subjects, LDAP)

const isLetterOrDigit = (c: number): boolean => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
/** What may stand before an attribute of a distinguished name: `,`, `/`, `+`, `;`, a blank or a quote. */
const isDnBoundary = (c: string | undefined): boolean => c === undefined || c === ',' || c === '/' || c === '+' || c === ';' || c === ' ' || c === '\t' || c === '"' || c === "'";

/** Attributes that start a distinguished name on their own. */
const DN_START: ReadonlySet<string> = new Set(['cn', 'ou', 'dc', 'uid']);
/** Attributes that start one only when another attribute follows: one short `o=x` is a setting of some platform, not a name. */
const DN_START_WITH_MORE: ReadonlySet<string> = new Set(['o', 'c', 'l', 'st', 'e', 'emailaddress']);
/** Attributes of a distinguished name: only these end the value before them. */
const DN_ATTRIBUTES: ReadonlySet<string> = new Set([
  ...DN_START,
  ...DN_START_WITH_MORE,
  's',
  'street',
  'sn',
  'serialnumber',
  'givenname',
  'title',
  'unstructuredname',
  'unstructuredaddress',
  'postalcode',
]);
const DN_KEY_MAX = 20;

interface Rdn {
  key: string;
  /** Offset of the attribute name. */
  at: number;
  /** Offset after its `=`. */
  from: number;
}

/** The attributes (`key=`) of a distinguished name in `line[start, end)`, in order. One pass over the span. */
const rdnsOf = (line: string, start: number, end: number): Rdn[] => {
  const out: Rdn[] = [];
  let i = start;
  while (i < end) {
    if (i === start || isDnBoundary(line[i - 1])) {
      let k = i;
      while (k < end && k - i <= DN_KEY_MAX && isLetterOrDigit(line.charCodeAt(k))) k++;
      if (k > i && k - i <= DN_KEY_MAX && line[k] === '=' && k < end) {
        const key = line.slice(i, k).toLowerCase();
        if (DN_ATTRIBUTES.has(key)) {
          out.push({ key, at: i, from: k + 1 });
          i = k + 1;
          continue;
        }
      }
      // not an attribute: its letters are skipped at once, so the scan stays linear
      if (k > i) {
        i = k;
        continue;
      }
    }
    i++;
  }
  return out;
};

/** Does `line[start, end)` start a distinguished name (after a leading `/`)? */
const startsDn = (line: string, start: number, end: number): boolean => {
  const from = line[start] === '/' ? start + 1 : start;
  // the `=` within the length of an attribute name: no search of the rest of the line
  let eq = from;
  while (eq < end && eq - from <= DN_KEY_MAX && line[eq] !== '=') eq++;
  if (eq >= end || line[eq] !== '=') return false;
  const key = line.slice(from, eq).toLowerCase();
  if (DN_START.has(key)) return true;
  if (!DN_START_WITH_MORE.has(key)) return false;
  return rdnsOf(line, from, end).length > 1;
};

/**
 * The values of a distinguished name in `line[start, end)`: every attribute's value is identity
 * (an organisation, a unit, a person, a domain), except the country code. A serial number is a
 * serial, an e-mail address an account, every other value a name.
 */
const dnValues = (line: string, start: number, end: number): FoundValue[] => {
  const rdns = rdnsOf(line, start, end);
  const out: FoundValue[] = [];
  for (let k = 0; k < rdns.length; k++) {
    const rdn = rdns[k];
    if (!rdn || rdn.key === 'c') continue;
    let to = rdns[k + 1]?.at ?? end;
    // the separator before the next attribute, and blanks around the value, are not the value
    while (to > rdn.from && (line[to - 1] === ' ' || line[to - 1] === '\t')) to--;
    if (k + 1 < rdns.length && to > rdn.from && (line[to - 1] === ',' || line[to - 1] === '/' || line[to - 1] === '+' || line[to - 1] === ';')) to--;
    const span = trimSpan(line, { start: rdn.from, end: to });
    if (span.end > span.start) out.push(value(span, rdn.key === 'serialnumber' ? 'serial' : rdn.key === 'e' || rdn.key === 'emailaddress' ? 'user' : 'name'));
  }
  return out;
};

/** The end of a statement's last value: the end of the line without the `;` or `{` that closes it. */
const statementEnd = (s: Statement, from: number): number => {
  let end = s.all[s.all.length - 1]?.end ?? from;
  while (end > from && (s.line[end - 1] === ';' || s.line[end - 1] === '{')) end--;
  return end;
};

/**
 * Distinguished names anywhere in a statement (LDAP `base-dn dc=…,dc=…`, `root-dn cn=…`, FortiGate
 * `set dn "…"`, a certificate `subject "CN=…,O=…"`, PAN-OS `<base>dc=…</base>`). A quoted one is
 * what its quotes hold; a bare one runs on over the next words while it has not ended: the word
 * before closed with a comma, or the word holds another attribute.
 */
const dnsOf = (s: Statement): FoundValue[] => {
  if (!s.line.includes('=')) return [];
  const out: FoundValue[] = [];
  for (let i = 0; i < s.all.length; i++) {
    const t = s.all[i];
    if (!t) continue;
    if (s.line[t.start] === '<') {
      // the text of an XML element, up to the next tag
      let gt = t.start;
      while (gt < t.end && s.line[gt] !== '>') gt++;
      if (gt >= t.end) continue;
      const lt = s.line.indexOf('<', gt + 1);
      const end = lt < 0 ? s.line.length : lt;
      if (startsDn(s.line, gt + 1, end)) out.push(...dnValues(s.line, gt + 1, end));
      while (i + 1 < s.all.length && (s.all[i + 1]?.start ?? end) < end) i++;
      continue;
    }
    const v = inner(s.line, t.start, t.end);
    if (!startsDn(s.line, v.start, v.end)) continue;
    let end = v.end;
    if (!t.quoted) {
      while (i + 1 < s.all.length) {
        const next = s.all[i + 1];
        if (!next || next.quoted) break;
        const n = inner(s.line, next.start, next.end);
        if (s.line[end - 1] !== ',' && rdnsOf(s.line, n.start, n.end).length === 0) break;
        end = n.end;
        i++;
      }
    }
    out.push(...dnValues(s.line, v.start, end));
  }
  return out;
};

/** RouterOS menus whose `user=` is the account of a dial-out client: `/interface <kind>-client` and `/interface lte apn`. */
const isRouterosClientMenu = (menu: string): boolean => menu === '/interface lte apn' || (menu.startsWith('/interface ') && menu.endsWith('-client'));

/** Free text after the first occurrence of `seq`. */
const textAfter =
  (...seq: string[]) =>
  (s: Statement): FoundValue[] => {
    const i = indexOfSeq(s.words, seq);
    return i < 0 ? [] : restFrom(s, i + seq.length);
  };

/** The value of a `name=value` word. */
const setting = (s: Statement, name: string, kind: FoundKind, from = 0): FoundValue[] => {
  const prefix = `${name}=`;
  for (let i = from; i < s.words.length; i++) {
    const t = s.all[i];
    if (t && (s.words[i] ?? '').startsWith(prefix) && s.line.slice(t.start, t.start + prefix.length).toLowerCase() === prefix) {
      return [value(inner(s.line, t.start + prefix.length, t.end), kind)];
    }
  }
  return [];
};

const readQuoted = (line: string, at: number, read: (span: Span) => void): void => {
  if (line[at] !== '"') return;
  const end = closingQuoteAt(line, at + 1);
  if (end > at + 1) read({ start: at + 1, end });
};

/** The text of a one-line XML element `<tag>text</tag>` that starts the line. */
const xmlElement = (s: Statement, tag: string, kind: FoundKind): FoundValue[] => {
  const open = `<${tag}>`;
  const at = s.line.indexOf(open);
  if (at < 0 || s.line.slice(0, at).trim() !== '') return [];
  const from = at + open.length;
  const close = s.line.indexOf(`</${tag}>`, from);
  return close < 0 ? [] : [value({ start: from, end: close }, kind)];
};

/** The `name="…"` attribute of an XML `<entry>` element that starts the line. */
const xmlEntryName = (s: Statement, kind: FoundKind): FoundValue[] => {
  const trimmed = s.line.trimStart();
  if (!trimmed.startsWith('<entry')) return [];
  const at = s.line.indexOf('name=');
  if (at < 0) return [];
  const quote = s.line[at + 5];
  if (quote === undefined || !isQuote(quote)) return [];
  const end = s.line.indexOf(quote, at + 6);
  return end < 0 ? [] : [value({ start: at + 6, end }, kind)];
};

/** A value after `domain-name` and friends, past an IOS `vrf <name>` and a VyOS `domain` word. */
const domainAfter =
  (...seq: string[]) =>
  (s: Statement): FoundValue[] => {
    const i = indexOfSeq(s.words, seq);
    if (i < 0) return [];
    let j = i + seq.length;
    if (s.words[j] === 'vrf') j += 2;
    else if (s.words[j] === 'domain') j += 1;
    return tokenValue(s, j, 'domain');
  };

/** RouterOS menu and the index of its command word: inline (`/user add …`) or from the parent section. */
const routerosMenu = (s: Statement): { menu: string; at: number } => {
  const w0 = s.words[0] ?? '';
  if (w0.startsWith('/')) {
    let k = 1;
    while (k < s.words.length && !(s.words[k] ?? '').includes('=') && s.words[k] !== 'set' && s.words[k] !== 'add') k++;
    return { menu: s.words.slice(0, k).join(' '), at: k };
  }
  return { menu: parentAt(s, 1).join(' '), at: 0 };
};

const routeros =
  (menu: string, command: string, name: string, kind: FoundKind) =>
  (s: Statement): FoundValue[] => {
    const m = routerosMenu(s);
    return m.menu === menu && s.words[m.at] === command ? setting(s, name, kind, m.at + 1) : [];
  };

const isNoteCommand = (s: Statement): boolean => {
  const { menu, at } = routerosMenu(s);
  return s.words[0] === '/system/note/set' || ((menu === '/system note' || menu === '/system/note') && s.words[at] === 'set');
};

const noteSetting = (s: Statement): FoundValue[] => {
  const found = setting(s, 'note', 'text');
  const range = found[0];
  if (!range || !s.readNote) return found;
  const opener = s.line[range.start - 1] === '"' ? range.start - 1 : range.start;
  const separator = s.line.indexOf(';');
  if (separator >= 0 && separator < opener) return found;

  // A wrapped setting is inside the command that ends with a separate backslash.
  const above = s.parents.at(-1);
  if (isNoteCommand(s) || (s.words[0]?.includes('=') && above?.at(-1) === '\\' && s.noteParent !== undefined && !s.noteParent.includes(';') &&
      isNoteCommand({ ...s, words: above, parents: s.parents.slice(0, -1) }))) {
    readQuoted(s.line, opener, s.readNote);
  }
  return found;
};

/** The nearest parent holds SNMP system contact and location. */
const isSnmpSection = (s: Statement): boolean => parentIs(s, 1, 'snmp') || parentIs(s, 1, 'system') || parentIs(s, 1, 'snmp-system');

const ALL = 'all' as const;

/**
 * One row per cell of the D8 right column, plus the generic free text of D3 rule 4. Built in a call
 * marked pure, so a bundle that does not use the sanitiser drops the table.
 */
const IDENTITY_STATEMENTS: readonly IdentityRow[] = /* @__PURE__ */ ((): readonly IdentityRow[] => [
  // Free text everywhere (D3 rule 4)
  { vendors: ALL, find: (s) => setting(s, 'comment', 'text') },
  { vendors: ALL, find: noteSetting },
  { vendors: ALL, find: (s) => xmlElement(s, 'description', 'text') },
  { vendors: ALL, find: (s) => xmlElement(s, 'comment', 'text') },
  { vendors: ALL, find: textAfter('snmp-server', 'contact') },
  { vendors: ALL, find: textAfter('snmp-server', 'location') },
  { vendors: ALL, find: textAfter('sys-info', 'contact') },
  { vendors: ALL, find: textAfter('sys-info', 'location') },
  { vendors: ALL, find: textAfter('snmp', 'contact') },
  { vendors: ALL, find: textAfter('snmp', 'location') },
  { vendors: ALL, find: textAfter('system', 'contact') },
  { vendors: ALL, find: textAfter('system', 'location') },
  { vendors: ALL, find: textAfter('snmp-server', 'system-contact') }, // AOS-CX
  { vendors: ALL, find: textAfter('snmp-server', 'system-location') },
  { vendors: ALL, find: textAfter('snmp-system', 'contact') }, // PAN-OS set form
  { vendors: ALL, find: textAfter('snmp-system', 'location') },
  { vendors: ALL, find: textAfter('snmp', 'syscontact') }, // EXOS
  { vendors: ALL, find: textAfter('snmp', 'syslocation') },
  { vendors: ALL, find: (s) => (s.words[0] === 'syscontact' || s.words[0] === 'syslocation' ? restFrom(s, 1) : []) }, // ArubaOS controller
  {
    // FortiGate `config system snmp sysinfo` > `set contact-info "…"`, `set location "…"`
    vendors: ALL,
    find: (s) =>
      parentIs(s, 1, 'config', 'system', 'snmp', 'sysinfo') && s.words[0] === 'set' && (s.words[1] === 'contact-info' || s.words[1] === 'location')
        ? restFrom(s, 2)
        : [],
  },
  {
    // brace and section forms: `snmp { contact "…"; }`, SR OS `system` > `contact "…"`, PAN-OS `snmp-system { … }`
    vendors: ALL,
    find: (s) => ((s.words[0] === 'contact' || s.words[0] === 'location') && isSnmpSection(s) ? restFrom(s, 1) : []),
  },
  {
    // PAN-OS XML `<snmp-system><contact>…</contact>`
    vendors: ALL,
    find: (s) => (parentIs(s, 1, 'snmp-system') ? [...xmlElement(s, 'contact', 'text'), ...xmlElement(s, 'location', 'text')] : []),
  },

  // Host names
  {
    vendors: ['arista-eos', 'aruba-aoscx', 'aruba-aosswitch', 'aruba-wlc', 'cisco-ios', 'cisco-nxos', 'cumulus-linux', 'fortinet-fortigate', 'paloalto-panos'],
    find: after('host', 'hostname'),
    always: true,
  },
  { vendors: ['paloalto-panos'], find: (s) => xmlElement(s, 'hostname', 'host') },
  { vendors: ['cisco-nxos'], find: after('host', 'switchname'), always: true },
  { vendors: ['juniper-junos', 'vyos'], find: after('host', 'host-name'), always: true },
  { vendors: ['huawei-vrp', 'extreme-exos'], find: after('host', 'sysname'), always: true },
  { vendors: ['extreme-voss'], find: after('host', 'snmp-server', 'name') },
  { vendors: ['extreme-voss'], find: first('host', 'prompt') },
  { vendors: ['extreme-voss'], find: first('host', 'sys-name') },
  { vendors: ['mikrotik-routeros'], find: routeros('/system identity', 'set', 'name', 'host') },
  { vendors: ['nokia-sros'], find: after('host', 'system', 'name') },
  { vendors: ['nokia-sros'], find: (s) => (parentIs(s, 1, 'system') ? first('host', 'name')(s) : []) },
  { vendors: ['aruba-wlc'], find: after('name', 'essid') },
  {
    // a certificate subject: `subject-name cn=<name>,o=<org>,ou=<unit>` (IOS trustpoint), `/O=…/CN=…`.
    // The rest of the statement is the name, and every value of it but the country is identity.
    vendors: ALL,
    find: (s) => {
      const i = indexOfSeq(s.words, ['subject-name']);
      const t = s.all[i + 1];
      if (i < 0 || !t) return [];
      const v = inner(s.line, t.start, t.end);
      return dnValues(s.line, v.start, t.quoted ? v.end : statementEnd(s, v.start));
    },
  },
  // LDAP and certificate distinguished names wherever they stand
  { vendors: ALL, find: dnsOf },
  {
    // IOS, NX-OS and EOS static host entries: `ip host [vrf <v>] <name> <address>`
    vendors: ['cisco-ios', 'cisco-nxos', 'arista-eos'],
    find: (s) => {
      if ((s.words[0] !== 'ip' && s.words[0] !== 'ipv6') || s.words[1] !== 'host') return [];
      return tokenValue(s, s.words[2] === 'vrf' ? 4 : 2, 'host');
    },
  },

  // Domains
  {
    vendors: ['arista-eos', 'aruba-aosswitch', 'cisco-ios', 'cisco-nxos', 'juniper-junos', 'vyos'],
    find: domainAfter('domain-name'),
  },
  { vendors: ['cisco-ios'], find: domainAfter('ip', 'domain', 'name') },
  { vendors: ['vyos'], find: domainAfter('domain-search') },
  { vendors: ['fortinet-fortigate'], find: domainAfter('host-domain-name-suffix') },

  // Accounts
  { vendors: ['arista-eos', 'cisco-ios', 'cisco-nxos'], find: first('user', 'username'), always: true },
  { vendors: ['aruba-aoscx', 'nokia-sros'], find: first('user', 'user') },
  { vendors: ['aruba-aosswitch'], find: after('user', 'user-name') },
  { vendors: ['aruba-aosswitch'], find: after('user', 'aaa', 'authentication', 'local-user') },
  {
    vendors: ['aruba-aosswitch'],
    find: (s) => {
      const i = indexOfSeq(s.words, ['supplicant']);
      return i < 0 ? [] : after('user', 'identity')({ ...s, words: s.words.map((w, k) => (k <= i ? '' : w)) });
    },
  },
  {
    vendors: ['aruba-wlc'],
    find: (s) => {
      if (s.words[0] !== 'mgmt-user') return [];
      // `mgmt-user ssh-pubkey client-cert <cert> <user> <role>`
      return s.words[1] === 'ssh-pubkey' ? (s.words[2] === 'client-cert' ? tokenValue(s, 4, 'user') : []) : tokenValue(s, 1, 'user');
    },
  },
  { vendors: ['fortinet-fortigate'], find: (s) => (parentIs(s, 1, 'config', 'user', 'local') ? first('user', 'edit')(s) : []) },
  { vendors: ['fortinet-fortigate'], find: (s) => (parentIs(s, 1, 'config', 'system', 'admin') ? first('user', 'edit')(s) : []) },
  { vendors: ['cisco-ios'], find: after('user', 'ip', 'http', 'client', 'username') },
  { vendors: ['cisco-ios'], find: after('user', 'ip', 'ftp', 'username') },
  // PPPoE and dial-out logins (`ppp chap hostname <login>` is found by the host-name row)
  { vendors: ['cisco-ios'], find: after('user', 'ppp', 'pap', 'sent-username') },
  { vendors: ['fortinet-fortigate'], find: first('user', 'set', 'username') }, // PPPoE on an interface, LDAP bind, e-mail server
  { vendors: ['fortinet-fortigate'], find: first('user', 'set', 'ddns-username') },
  { vendors: ['juniper-junos', 'vyos'], find: after('user', 'full-name') }, // a person's name
  {
    // EXOS `create account admin|user <user> …`, `configure account <user> …`
    vendors: ['extreme-exos'],
    find: (s) => {
      if (startsWithSeq(s.words, ['create', 'account'])) return tokenValue(s, s.words[2] === 'admin' || s.words[2] === 'user' ? 3 : 2, 'user');
      return startsWithSeq(s.words, ['configure', 'account']) ? tokenValue(s, 2, 'user') : [];
    },
  },
  { vendors: ['cumulus-linux'], find: after('user', 'system', 'aaa', 'user') }, // NVUE `nv set system aaa user <user> ...`
  { vendors: ['huawei-vrp'], find: first('user', 'local-user') },
  { vendors: ['huawei-vrp'], find: after('user', 'ssh', 'user') },
  { vendors: ['huawei-vrp'], find: after('user', 'snmp-agent', 'usm-user', 'v3') },
  { vendors: ['juniper-junos', 'vyos'], find: after('user', 'login', 'user') },
  { vendors: ['juniper-junos', 'vyos'], find: (s) => (parentIs(s, 1, 'login') ? first('user', 'user')(s) : []) },
  {
    // `access profile <p> client <user>` (PPP and L2TP clients), set and brace form
    vendors: ['juniper-junos'],
    find: (s) => {
      const i = indexOfSeq(s.words, ['access', 'profile']);
      if (i >= 0) return s.words[i + 3] === 'client' ? tokenValue(s, i + 4, 'user') : [];
      return parentAt(s, 1)[0] === 'profile' && parentIs(s, 2, 'access') ? first('user', 'client')(s) : [];
    },
  },
  { vendors: ['vyos'], find: after('user', 'user-id') },
  { vendors: ['vyos'], find: after('user', 'authentication', 'user') },
  { vendors: ['vyos'], find: after('user', 'username') },
  { vendors: ['vyos'], find: (s) => (parentIs(s, 1, 'authentication') ? first('user', 'user')(s) : []) },
  {
    // `service dns dynamic … login <user>`
    vendors: ['vyos'],
    find: (s) => {
      const i = indexOfSeq(s.words, ['dynamic']);
      const j = i < 0 ? -1 : indexOfSeq(s.words, ['login'], i);
      if (j >= 0) return tokenValue(s, j + 1, 'user');
      // brace form: `dynamic { interface eth0 { service dyndns { login <user> } } }`
      return s.parents.some((p) => p.length === 1 && p[0] === 'dynamic') ? first('user', 'login')(s) : [];
    },
  },
  { vendors: ['mikrotik-routeros'], find: routeros('/snmp', 'set', 'contact', 'text') },
  { vendors: ['mikrotik-routeros'], find: routeros('/snmp', 'set', 'location', 'text') },
  { vendors: ['mikrotik-routeros'], find: routeros('/user', 'add', 'name', 'user') },
  { vendors: ['mikrotik-routeros'], find: routeros('/ppp secret', 'add', 'name', 'user') },
  { vendors: ['mikrotik-routeros'], find: routeros('/tool e-mail', 'set', 'user', 'user') },
  { vendors: ['mikrotik-routeros'], find: routeros('/interface pppoe-client', 'add', 'user', 'user') },
  { vendors: ['mikrotik-routeros'], find: routeros('/interface pppoe-client', 'set', 'user', 'user') },
  {
    // every other dial-out client (`ovpn-client`, `sstp-client`, `l2tp-client`, `pptp-client`) and LTE APNs
    vendors: ['mikrotik-routeros'],
    find: (s) => {
      const m = routerosMenu(s);
      return isRouterosClientMenu(m.menu) && (s.words[m.at] === 'add' || s.words[m.at] === 'set') ? setting(s, 'user', 'user', m.at + 1) : [];
    },
  },
  { vendors: ['paloalto-panos'], find: after('user', 'mgt-config', 'users') },
  { vendors: ['paloalto-panos'], find: after('user', 'local-user-database', 'user') },
  {
    // brace `mgt-config { users { <user> {` and XML `<users><entry name="<user>">`
    vendors: ['paloalto-panos'],
    find: (s) =>
      parentIs(s, 1, 'users') && parentIs(s, 2, 'mgt-config')
        ? (s.line.trimStart().startsWith('<') ? xmlEntryName(s, 'user') : tokenValue(s, 0, 'user'))
        : [],
  },

  // Serial numbers and ids
  { vendors: ['cisco-ios'], find: (s) => (startsWithSeq(s.words, ['license', 'udi']) ? after('serial', 'sn')(s) : []) },
  { vendors: ['cisco-ios'], find: (s) => (startsWithSeq(s.words, ['snmp-server', 'chassis-id']) ? restFrom(s, 2, 'serial') : []) },
  { vendors: ['fortinet-fortigate'], find: first('serial', 'set', 'serial-number') },

  // Call-home contact data (IOS `call-home`, NX-OS `callhome`): a place, a person and the customer's ids
  { vendors: ['cisco-ios'], find: restAfterFirst('personal', 'street-address') },
  { vendors: ['cisco-ios'], find: restAfterFirst('personal', 'phone-number') },
  { vendors: ['cisco-ios'], find: first('user', 'contact-email-addr') },
  { vendors: ['cisco-nxos'], find: restAfterFirst('personal', 'streetaddress') },
  { vendors: ['cisco-nxos'], find: restAfterFirst('personal', 'phone-contact') },
  { vendors: ['cisco-nxos'], find: first('user', 'email-contact') },
  { vendors: ['cisco-ios', 'cisco-nxos'], find: first('serial', 'customer-id') },
  { vendors: ['cisco-ios', 'cisco-nxos'], find: first('serial', 'site-id') },
  { vendors: ['cisco-ios', 'cisco-nxos'], find: first('serial', 'contract-id') },
  { vendors: ['aruba-aosswitch'], find: after('serial', 'snmpv3', 'engineid') },
  { vendors: ['huawei-vrp'], find: after('serial', 'snmp-agent', 'local-engineid') },

  // MAC addresses (the value must have a MAC's shape)
  { vendors: ['arista-eos', 'cisco-nxos', 'vyos'], find: after('mac', 'mac-address') },
  { vendors: ['aruba-aoscx'], find: after('mac', 'system-mac') },
  { vendors: ['aruba-aoscx'], find: after('mac', 'active-gateway', 'ip', 'mac') },
  { vendors: ['cumulus-linux'], find: after('mac', 'clagd-sys-mac') },
  { vendors: ['cumulus-linux'], find: after('mac', 'hwaddress') },
  { vendors: ['extreme-exos'], find: after('mac', 'lacp-mac') },
  { vendors: ['extreme-voss'], find: after('mac', 'gateway-mac') },
  { vendors: ['juniper-junos', 'vyos'], find: after('mac', 'mac') },
  { vendors: ['vyos'], find: after('mac', 'hw-id') },
  { vendors: ['nokia-sros'], find: after('mac', 'chassis-mac') },
  { vendors: ['mikrotik-routeros'], find: (s) => setting(s, 'admin-mac', 'mac') },

  // Public keys
  { vendors: ['juniper-junos'], find: after('key', 'ssh-rsa') },
  { vendors: ['juniper-junos'], find: after('key', 'ssh-ed25519') },
  { vendors: ['juniper-junos'], find: after('key', 'ssh-ecdsa') },
  { vendors: ['juniper-junos'], find: after('key', 'ecdsa') },
  { vendors: ['paloalto-panos', 'vyos'], find: after('key', 'public-key') },
  {
    // `public-keys <name> key <key>` and brace `public-keys <name> { key <key> }`
    vendors: ['vyos'],
    find: (s) => {
      const i = indexOfSeq(s.words, ['public-keys']);
      if (i >= 0 && s.words[i + 2] === 'key') return tokenValue(s, i + 3, 'key');
      return parentAt(s, 1)[0] === 'public-keys' ? first('key', 'key')(s) : [];
    },
  },

  // Banners on one line (multi-line bodies are Task 4's)
  { vendors: ['juniper-junos'], find: textAfter('login', 'message') },
  { vendors: ['juniper-junos'], find: textAfter('login', 'announcement') },
  {
    // brace `login { message "..."; announcement "..."; }`
    vendors: ['juniper-junos'],
    find: (s) => ((s.words[0] === 'message' || s.words[0] === 'announcement') && parentIs(s, 1, 'login') ? restFrom(s, 1) : []),
  },
  { vendors: ['huawei-vrp'], find: textAfter('header', 'login', 'information') },
  { vendors: ['huawei-vrp'], find: textAfter('header', 'shell', 'information') },
  { vendors: ['nokia-sros'], find: textAfter('pre-login-message') },
  { vendors: ['extreme-exos'], find: textAfter('description-string') },
  {
    // VOSS has no description: the `name "…"` of a port is its free-text label
    vendors: ['extreme-voss'],
    find: (s) => (s.words[0] === 'name' && parentAt(s, 1)[0] === 'interface' ? restFrom(s, 1) : []),
  },
  { vendors: ['paloalto-panos'], find: textAfter('login-banner') },
  { vendors: ['paloalto-panos'], find: (s) => xmlElement(s, 'login-banner', 'text') },
])();

/** Free-text words whose value runs to the end of the line (D3 rule 4). */
const TEXT_KEYWORDS: ReadonlySet<string> = new Set(['description', 'remark', 'comment', 'comments', 'alias']);

// ---------------------------------------------------------------------------
// Filtering

/** Twelve hex digits in any of the MAC notations (colon, hyphen, Cisco dotted, Huawei hyphen-quad, `xxxxxx-xxxxxx`). */
const isMacLike = (s: string): boolean => {
  let hex = 0;
  for (const c of s) {
    if (isHexCode(c.charCodeAt(0))) hex++;
    else if (c !== ':' && c !== '-' && c !== '.') return false;
  }
  return hex === 12;
};

const hasBlank = (s: string): boolean => s.includes(' ') || s.includes('\t');

/** Drops kept values and settles the kind of a host name; undefined drops the value. */
const settle = (line: string, v: FoundValue, keepText: boolean): FoundValue | undefined => {
  if (v.start >= v.end) return undefined;
  // A banner range bounds the regular read even when the text is already a placeholder.
  if (v.kind === 'banner') return v;
  const text = line.slice(v.start, v.end);
  if (text.trim() === '' || isOwnPlaceholder(text)) return undefined;
  // free text of several words is never a placeholder another tool left (`<Uplink to HQ, call Jane>`)
  if (isPlaceholderValue(text) && !(v.category === 'text' && hasBlank(text.trim()))) return undefined;
  switch (v.kind) {
    case 'text':
      return keepText ? undefined : v;
    case 'user':
      return DEFAULT_ACCOUNTS.has(text.toLowerCase()) ? undefined : v;
    case 'host':
      if (isKeptName(text) || isDefaultHostname(text)) return undefined;
      return text.includes('.') ? { ...v, kind: 'domain' } : v;
    case 'domain':
    case 'name':
      return isKeptName(text) ? undefined : v;
    case 'mac':
      return isMacLike(text) ? v : undefined;
    default:
      return v;
  }
};

/** Sorted by offset; a value that overlaps an earlier (or longer, same-start) one is dropped. */
const ordered = (values: FoundValue[]): FoundValue[] => {
  values.sort((a, b) => a.start - b.start || b.end - a.end);
  const out: FoundValue[] = [];
  let end = 0;
  for (const v of values) {
    if (v.start < end) continue;
    out.push(v);
    end = v.end;
  }
  return out;
};

// ---------------------------------------------------------------------------

type Words = readonly (readonly string[])[];

/** Enclosing blocks a statement of a one-line brace document is given. */
const MAX_PARENTS = 8;

/**
 * The statements of a line. One, the line itself, unless the line is a one-line brace document: a
 * block opens on it and goes on (`system { host-name r1; login { message "x"; } }`). Then each
 * statement is read on its own, below the blocks the line opened before it, so the rows find the
 * same values as in the multi-line form. Offsets stay those of the line.
 */
const statementsOf = (line: string, all: readonly Token[], parents: Words, insideBraces = false): { all: readonly Token[]; parents: Words }[] => {
  // a brace of its own, as the brace forms write it; `:(){` in free text is not one
  const opens = (t: Token): boolean => t.end - t.start === 1 && line[t.start] === '{';
  let oneLine = insideBraces;
  for (let i = 0; i + 1 < all.length && !oneLine; i++) {
    const t = all[i];
    if (!t) continue;
    // free text before the first brace runs to the end of the line, braces and all
    if (!t.quoted && TEXT_KEYWORDS.has(t.word)) break;
    if (opens(t)) oneLine = true;
  }
  if (!oneLine) return [{ all, parents }];
  const out: { all: readonly Token[]; parents: Words }[] = [];
  const stack: (readonly string[])[] = [...parents];
  let from = 0;
  const close = (to: number): void => {
    // the nearest blocks only: no row looks further up, and a copy of the whole stack for every
    // statement is quadratic in the depth of a one-line document
    if (to > from) out.push({ all: all.slice(from, to), parents: stack.length > MAX_PARENTS ? stack.slice(-MAX_PARENTS) : stack.slice() });
    from = to;
  };
  for (let i = 0; i < all.length; i++) {
    const t = all[i];
    if (!t) continue;
    if (!t.quoted && t.word === '}') {
      close(i);
      from = i + 1;
      stack.pop();
    } else if (opens(t)) {
      // the head of the block, without the brace: the id of the statement it would be in the tree
      const head = all.slice(from, i + 1).map((h) => h.word).filter((w) => w !== '');
      close(i + 1);
      stack.push(head);
    } else if (line[t.end - 1] === ';') {
      close(i + 1);
    }
  }
  close(all.length);
  return out;
};

/** Identity and free-text values of one line (D3 rules 3 and 4, D8). `vendorId` undefined applies every platform's rows. */
export const identityValues = (line: string, vendorId: string | undefined, options: IdentityOptions): FoundValue[] => {
  const { continues, xmlBanners, readQuotedText } = options;
  const finish = (values: FoundValue[]): FoundValue[] => {
    if (xmlBanners) for (const span of xmlBanners) if (span.end <= line.length) values.push(value(span, 'banner'));
    return ordered(values);
  };
  if (continues) {
    const offset = continues.length;
    const read = readQuotedText && (({ start, end }: Span) => {
      if (start >= offset) readQuotedText({ start: start - offset, end: end - offset });
    });
    const spans = readAfter(continues, line, (text) => identityValues(text, vendorId, { ...options, continues: '', xmlBanners: undefined, readQuotedText: read }));
    return xmlBanners ? finish(spans) : spans;
  }
  const settleAll = (values: readonly FoundValue[]): FoundValue[] =>
    finish(values.map((v) => settle(line, v, options.keepText)).filter((v): v is FoundValue => v !== undefined));

  if (options.comment) {
    const values = commentValues(line);
    // a comment without a leader (Junos `inactive:`, SR OS `echo`) is read as a statement
    if (values) return settleAll(values);
  }

  const words = options.words ?? tokenize;
  const all = words(line);
  const parents = (options.parents ?? []).map((p) => words(p).map((t) => t.word));
  const found: FoundValue[] = [];
  const readNote = vendorId === undefined || vendorId === 'mikrotik-routeros' ? readQuotedText : undefined;
  let lookForMotd = vendorId === undefined || vendorId === 'nokia-sros';
  for (const part of statementsOf(line, all, parents)) {
    // the first free-text word that has a value after it: what follows it is text, not statements
    let textAt = -1;
    for (let i = 0; i + 1 < part.all.length; i++) {
      const t = part.all[i];
      if (t && !t.quoted && TEXT_KEYWORDS.has(t.word)) {
        textAt = i;
        break;
      }
    }
    const words = (textAt < 0 ? part.all : part.all.slice(0, textAt)).map((t) => t.word);
    const noteParent = readNote && part.parents === parents ? options.parents?.at(-1) : undefined;
    const s: Statement = { line, all: part.all, words, parents: part.parents, readNote, noteParent };
    if (lookForMotd) {
      const motd = srosMotd(s);
      if (motd) {
        // The configuration has one MOTD field. Check its suffix only once, including on malformed input.
        lookForMotd = false;
        const escaped = line.indexOf('\\"', motd.start);
        if (escaped < 0 || escaped >= motd.end || srosMotdTailIsBounded(line.slice(motd.end + 1), part.parents)) found.push(motd);
      }
    }
    if (textAt >= 0) {
      found.push(...restFrom(s, textAt + 1));
      const body = part.all[textAt + 1];
      if (readQuotedText && body && part.all[textAt]?.word === 'description') readQuoted(line, body.start, readQuotedText);
    }
    for (const row of IDENTITY_STATEMENTS) {
      if (row.vendors !== ALL && row.always !== true && vendorId !== undefined && !row.vendors.includes(vendorId)) continue;
      found.push(...row.find(s));
    }
  }
  // an XML line may hold several elements: each is read, not only the one that starts the line
  if ((vendorId === undefined || vendorId === 'paloalto-panos') && line.trimStart().startsWith('<')) found.push(...xmlLineValues(line, options.parents ?? []));
  return settleAll(found);
};
