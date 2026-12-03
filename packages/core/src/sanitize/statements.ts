// Identity statements, free text and kept comments of the config sanitiser (gecko#60, design D3
// rules 2-4, D8 and D9). Lines are split with the masking tokenizer; values are found by comparing
// words and by string scanning. No pattern here is built from config text, every scan is linear in
// the line length, and nothing thrown or returned holds an input value except as offsets.

import { tokenize } from '../engine/secretMask';
import type { Token } from '../engine/secretMask';
import { isKeptName } from './names';
import { isPlaceholderValue } from './placeholder-values';
import { isOwnPlaceholder } from './placeholders';
import type { SanitizeCategory } from './types';

export type FoundKind = 'host' | 'domain' | 'user' | 'serial' | 'mac' | 'name' | 'text' | 'key';

/** One identity or free-text value of a line, by offsets into the line. */
export interface FoundValue {
  start: number;
  end: number;
  category: SanitizeCategory;
  kind: FoundKind;
}

export interface IdentityOptions {
  /** Keep free text (D3 rule 4): `text` values are not returned. */
  keepText: boolean;
  /** The parser treats the line as a comment. */
  comment: boolean;
  /**
   * Ids of the enclosing statements (`ConfigNode.id`), outermost first. Rows for brace, XML and
   * section forms (`config user local` > `edit "u"`, `system` > `name "h"`) need them; without them
   * those rows find nothing and the flat forms still apply.
   */
  parents?: readonly string[];
}

const CATEGORY: Readonly<Record<FoundKind, SanitizeCategory>> = {
  host: 'name',
  domain: 'name',
  name: 'name',
  user: 'account',
  serial: 'serial',
  mac: 'mac',
  text: 'text',
  key: 'token',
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

/**
 * Lines the engine masks fail-closed although they hold a policy word, not a secret (D3 rule 2).
 * Seeded from the corpus; Task 5 extends the list from the corpus run.
 */
export const NOT_A_SECRET: readonly RegExp[] = [
  /^\s*(?:no\s+)?password\s+strength-check\b/i, // NX-OS
  /^\s*ip\s+bgp-community\s+new-format\b/i, // IOS
  /^\s*password\s+encryption\s+aes\b/i,
  /^\s*aaa\s+password\s+policy\s+\S/i,
];

/**
 * Machine-written comment headers that vendor detection and readers rely on (D3 rule 4): every
 * comment-anchored pattern of `parser/vendors/index.ts` and the header shapes seen in the corpus.
 * Their host, user, id and serial fields are still identity (D8).
 */
export const KEPT_COMMENT: readonly RegExp[] = [
  /^\s*!\s*Command:/, // `! Command:` and `!Command:` (NX-OS, IOS)
  /^\s*!\s*device:\s+\S+\s+\(/, // Arista `! device: <host> (<model>, <version>)`
  /^\s*##\s*Last (?:commit|changed)\b/, // Junos
  /^\s*##\s*SECRET-DATA\s*$/, // Junos
  /^\s*(?:\/\/|\/\*)\s*(?:===\s*)?(?:vyos|vyatta)-config-version:/, // VyOS, Vyatta and EdgeOS footer
  /^\s*#config-version=/, // FortiGate
  /^\s*#.*\bby RouterOS\b/, // `# <date> by RouterOS <version>`
  /^\s*#\s*software id\s*=/, // RouterOS
  /^\s*#\s*model\s*=/, // RouterOS
  /^\s*#\s*serial number\s*=/, // RouterOS
  /^\s*#\s*display\s+current-configuration/, // Huawei
  /^\s*[!#]\s*RANCID-CONTENT-TYPE:/i,
  /^\s*#\s*TiMOS-/, // Nokia SR OS
  /^\s*#\s*Configuration format version\b/, // Nokia SR OS MD-CLI
  /^\s*!Version\s+ArubaOS-CX/, // AOS-CX
  /^\s*;\s*[A-Z]{1,2}\d\w*\s+Configuration\s+Editor/, // AOS-Switch (`J9729A`, and `JL322A` from the corpus)
  /^\s*!\s*Software\s+image\s+version:\s+\d+\.\d+\.\d+/, // Arista
  /^\s*#\s*(?:HuaWei|huawei|Huawei)/, // Huawei
  /^\s*!!\s*IOS\s+XR/, // IOS-XR
  /^\s*!!\s*Last configuration change\b/, // IOS-XR
];

// ---------------------------------------------------------------------------
// Spans

interface Span {
  start: number;
  end: number;
}

const isQuote = (c: string | undefined): boolean => c === '"' || c === "'";

/** The value of `line[start, end)`: without trailing `;` or `{`, and inside its quotes when quoted. */
const inner = (line: string, start: number, end: number): Span => {
  let e = end;
  while (e > start && (line[e - 1] === ';' || line[e - 1] === '{')) e--;
  if (e - start >= 2 && isQuote(line[start]) && line[e - 1] === line[start]) return { start: start + 1, end: e - 1 };
  return { start, end: e };
};

/** Trims spaces and tabs from both ends of a span. */
const trimSpan = (line: string, s: Span): Span => {
  let { start, end } = s;
  while (start < end && (line[start] === ' ' || line[start] === '\t')) start++;
  while (end > start && (line[end - 1] === ' ' || line[end - 1] === '\t' || line[end - 1] === '\r' || line[end - 1] === '\n')) end--;
  return { start, end };
};

const value = (span: Span, kind: FoundKind): FoundValue => ({ ...span, category: CATEGORY[kind], kind });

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
}

interface IdentityRow {
  /** Platforms the row applies to; with no detected platform every row applies. */
  vendors: readonly string[] | 'all';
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

/** Free text from the token at index `i` to the end of the line (D3 rule 4; preflight B6). */
const restFrom = (s: Statement, i: number): FoundValue[] => {
  const t = s.all[i];
  const last = s.all[s.all.length - 1];
  if (!t || !last) return [];
  if (t === last) return [value(inner(s.line, t.start, t.end), 'text')];
  return [value(trimSpan(s.line, { start: t.start, end: last.end }), 'text')];
};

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

const ALL = 'all' as const;

/** One row per cell of the D8 right column, plus the generic free text of D3 rule 4. */
const IDENTITY_STATEMENTS: readonly IdentityRow[] = [
  // Free text everywhere (D3 rule 4)
  { vendors: ALL, find: (s) => setting(s, 'comment', 'text') },
  { vendors: ALL, find: (s) => setting(s, 'note', 'text') },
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
  {
    // brace and section forms: `snmp { contact "…"; }`, SR OS `system` > `contact "…"`
    vendors: ALL,
    find: (s) =>
      (s.words[0] === 'contact' || s.words[0] === 'location') && (parentIs(s, 1, 'snmp') || parentIs(s, 1, 'system')) ? restFrom(s, 1) : [],
  },

  // Host names
  {
    vendors: ['arista-eos', 'aruba-aoscx', 'aruba-aosswitch', 'cisco-ios', 'cisco-nxos', 'cumulus-linux', 'fortinet-fortigate', 'paloalto-panos'],
    find: after('host', 'hostname'),
  },
  { vendors: ['paloalto-panos'], find: (s) => xmlElement(s, 'hostname', 'host') },
  { vendors: ['cisco-nxos'], find: after('host', 'switchname') },
  { vendors: ['juniper-junos', 'vyos'], find: after('host', 'host-name') },
  { vendors: ['huawei-vrp', 'extreme-exos'], find: after('host', 'sysname') },
  { vendors: ['extreme-voss'], find: after('host', 'snmp-server', 'name') },
  { vendors: ['extreme-voss'], find: first('host', 'prompt') },
  { vendors: ['extreme-voss'], find: first('host', 'sys-name') },
  { vendors: ['mikrotik-routeros'], find: routeros('/system identity', 'set', 'name', 'host') },
  { vendors: ['nokia-sros'], find: after('host', 'system', 'name') },
  { vendors: ['nokia-sros'], find: (s) => (parentIs(s, 1, 'system') ? first('host', 'name')(s) : []) },
  { vendors: ['aruba-wlc'], find: after('name', 'essid') },
  {
    // IOS trustpoint `subject-name cn=<name>[,ou=…]`
    vendors: ['cisco-ios'],
    find: (s) => {
      const i = indexOfSeq(s.words, ['subject-name']);
      const t = s.all[i + 1];
      if (i < 0 || !t) return [];
      const v = inner(s.line, t.start, t.end);
      const text = s.line.slice(v.start, v.end).toLowerCase();
      const at = text.startsWith('cn=') ? 0 : text.indexOf(',cn=');
      if (at < 0) return [];
      const from = v.start + (at === 0 ? 3 : at + 4);
      const comma = s.line.indexOf(',', from);
      return [value({ start: from, end: comma < 0 || comma > v.end ? v.end : comma }, 'name')];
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
  { vendors: ['arista-eos', 'cisco-ios', 'cisco-nxos'], find: first('user', 'username') },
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
  { vendors: ['huawei-vrp'], find: first('user', 'local-user') },
  { vendors: ['huawei-vrp'], find: after('user', 'ssh', 'user') },
  { vendors: ['huawei-vrp'], find: after('user', 'snmp-agent', 'usm-user', 'v3') },
  { vendors: ['juniper-junos', 'vyos'], find: after('user', 'login', 'user') },
  { vendors: ['juniper-junos', 'vyos'], find: (s) => (parentIs(s, 1, 'login') ? first('user', 'user')(s) : []) },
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
      return j < 0 ? [] : tokenValue(s, j + 1, 'user');
    },
  },
  { vendors: ['mikrotik-routeros'], find: routeros('/snmp', 'set', 'contact', 'text') },
  { vendors: ['mikrotik-routeros'], find: routeros('/snmp', 'set', 'location', 'text') },
  { vendors: ['mikrotik-routeros'], find: routeros('/user', 'add', 'name', 'user') },
  { vendors: ['mikrotik-routeros'], find: routeros('/interface pppoe-client', 'add', 'user', 'user') },
  { vendors: ['mikrotik-routeros'], find: routeros('/interface pppoe-client', 'set', 'user', 'user') },
  { vendors: ['paloalto-panos'], find: after('user', 'mgt-config', 'users') },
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
  { vendors: ['paloalto-panos'], find: textAfter('login-banner') },
  { vendors: ['paloalto-panos'], find: (s) => xmlElement(s, 'login-banner', 'text') },
];

// ---------------------------------------------------------------------------
// Comments

/** Free-text words whose value runs to the end of the line (D3 rule 4). */
const TEXT_KEYWORDS: ReadonlySet<string> = new Set(['description', 'remark', 'comment', 'comments', 'alias']);

const LEADERS: readonly string[] = ['/*', '//', '!', '#', ';'];

/** The body of a comment line: after its leader (repeated) and blanks, before a closing `*` `/`. */
const commentBody = (line: string): Span | undefined => {
  let i = 0;
  while (i < line.length && (line[i] === ' ' || line[i] === '\t')) i++;
  const leader = LEADERS.find((l) => line.startsWith(l, i));
  if (leader === undefined) return undefined;
  const repeat = leader === '/*' ? '*' : leader === '//' ? '/' : leader;
  i += leader.length;
  while (i < line.length && line[i] === repeat) i++;
  let body = trimSpan(line, { start: i, end: line.length });
  if (leader === '/*' && line.slice(body.start, body.end).endsWith('*/')) body = trimSpan(line, { start: body.start, end: body.end - 2 });
  return body;
};

const hasLetterOrDigit = (s: string): boolean => {
  for (const c of s) if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) return true;
  return false;
};

/** First whitespace-delimited word of a span. */
const firstWord = (line: string, s: Span): Span => {
  let end = s.start;
  while (end < s.end && line[end] !== ' ' && line[end] !== '\t') end++;
  return { start: s.start, end };
};

/**
 * `<label> : <value>` and `<label> = <value>` header fields (AOS-CX, RouterOS; Arista `device:` in a
 * kept header only, since Huawei writes `# Device: <model>`). Contact and location fields are free
 * text: the whole comment is text unless keepText.
 */
const labelField = (line: string, body: Span, kept: boolean): FoundValue[] => {
  let start = body.start;
  while (start < body.end && (line[start] === ':' || line[start] === ' ' || line[start] === '\t')) start++;
  let sep = -1;
  for (let i = start; i < body.end; i++) {
    if (line[i] === ':' || line[i] === '=') {
      sep = i;
      break;
    }
  }
  if (sep < 0) return [];
  const label = line
    .slice(start, sep)
    .toLowerCase()
    .split(/[ \t]+/)
    .filter((w) => w !== '')
    .join(' ')
    .replace(/\.$/, '');
  const rest = trimSpan(line, { start: sep + 1, end: body.end });
  if (rest.start >= rest.end) return [];
  if (label.includes('serial') || label === 'software id') return [value(firstWord(line, rest), 'serial')];
  if (label === 'hostname' || label === 'host name' || label === 'system name' || (kept && label === 'device')) return [value(firstWord(line, rest), 'host')];
  if (label.includes('mac address')) return [value(firstWord(line, rest), 'mac')];
  return [];
};

/** The words of a span with their offsets. */
const wordsOf = (line: string, s: Span): Span[] => {
  const out: Span[] = [];
  let i = s.start;
  while (i < s.end) {
    while (i < s.end && (line[i] === ' ' || line[i] === '\t')) i++;
    const from = i;
    while (i < s.end && line[i] !== ' ' && line[i] !== '\t') i++;
    if (i > from) out.push({ start: from, end: i });
  }
  return out;
};

/** Fields of a kept header: labelled fields, a closing `by <user>`, FortiGate's `:user=<user>`. */
const headerFields = (line: string, body: Span): FoundValue[] => {
  const out = labelField(line, body, true);
  const words = wordsOf(line, body);
  const by = words[words.length - 2];
  const user = words[words.length - 1];
  if (by && user && line.slice(by.start, by.end).toLowerCase() === 'by' && line.slice(user.start, user.end).toLowerCase() !== 'routeros') {
    out.push(value(user, 'user'));
  }
  const text = line.slice(body.start, body.end);
  if (text.startsWith('config-version=')) {
    const at = text.indexOf(':user=');
    if (at >= 0) {
      const from = body.start + at + 6;
      const colon = line.indexOf(':', from);
      out.push(value({ start: from, end: colon < 0 || colon > body.end ? body.end : colon }, 'user'));
    }
  }
  return out;
};

const DIRECTIVE = 'sentriflow-';

/** Values of a comment line, or undefined when the line has no comment leader. */
const commentValues = (line: string): FoundValue[] | undefined => {
  const body = commentBody(line);
  if (!body) return undefined;
  const text = line.slice(body.start, body.end);
  if (!hasLetterOrDigit(text)) return []; // only its marker
  if (text.toLowerCase().startsWith(DIRECTIVE)) {
    // an inline directive is kept; its `-- reason` is free text
    const sep = /(?:^|\s)--(?:\s|$)/.exec(text);
    if (!sep) return [];
    const reason = trimSpan(line, { start: body.start + sep.index + sep[0].length, end: body.end });
    return reason.start < reason.end ? [value(reason, 'text')] : [];
  }
  if (KEPT_COMMENT.some((re) => re.test(line))) return headerFields(line, body);
  // any other comment is free text; with keepText its labelled fields are still identity
  return [value(body, 'text'), ...labelField(line, body, false)];
};

// ---------------------------------------------------------------------------
// Filtering

const isHexDigit = (c: string): boolean => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');

/** Twelve hex digits in any of the MAC notations (colon, hyphen, Cisco dotted, Huawei hyphen-quad, `xxxxxx-xxxxxx`). */
const isMacLike = (s: string): boolean => {
  let hex = 0;
  for (const c of s) {
    if (isHexDigit(c)) hex++;
    else if (c !== ':' && c !== '-' && c !== '.') return false;
  }
  return hex === 12;
};

/** Drops kept values and settles the kind of a host name; undefined drops the value. */
const settle = (line: string, v: FoundValue, keepText: boolean): FoundValue | undefined => {
  if (v.start >= v.end) return undefined;
  const text = line.slice(v.start, v.end);
  if (text.trim() === '' || isPlaceholderValue(text) || isOwnPlaceholder(text)) return undefined;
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

/** Identity and free-text values of one line (D3 rules 3 and 4, D8). `vendorId` undefined applies every platform's rows. */
export const identityValues = (line: string, vendorId: string | undefined, options: IdentityOptions): FoundValue[] => {
  const settleAll = (values: readonly FoundValue[]): FoundValue[] =>
    ordered(values.map((v) => settle(line, v, options.keepText)).filter((v): v is FoundValue => v !== undefined));

  if (options.comment) {
    const values = commentValues(line);
    // a comment without a leader (Junos `inactive:`, SR OS `echo`) is read as a statement
    if (values) return settleAll(values);
  }

  const all = tokenize(line);
  // the first free-text word that has a value after it: what follows it is text, not statements
  let textAt = -1;
  for (let i = 0; i + 1 < all.length; i++) {
    const t = all[i];
    if (t && !t.quoted && TEXT_KEYWORDS.has(t.word)) {
      textAt = i;
      break;
    }
  }
  const words = (textAt < 0 ? all : all.slice(0, textAt)).map((t) => t.word);
  const parents = (options.parents ?? []).map((p) => tokenize(p).map((t) => t.word));
  const s: Statement = { line, all, words, parents };

  const found: FoundValue[] = textAt < 0 ? [] : restFrom(s, textAt + 1);
  for (const row of IDENTITY_STATEMENTS) {
    if (row.vendors !== ALL && vendorId !== undefined && !row.vendors.includes(vendorId)) continue;
    found.push(...row.find(s));
  }
  return settleAll(found);
};
