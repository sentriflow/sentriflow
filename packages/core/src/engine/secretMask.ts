// packages/core/src/engine/secretMask.ts
//
// Engine-wide secret masking. Every result of every rule leaves
// the engine with its message and nodeId masked, so a rule that is not
// secret aware cannot print a key, password or SNMP community (CWE-532).
//
// - `maskSecretText` masks a configuration line, fail closed: once a secret
//   keyword (password, secret, key ..., SNMP community, of any supported
//   vendor) is found, everything from its value to the end of the line is
//   replaced by one mask. Only storage type words right after the keyword
//   (`0`, `7`, `sha512`, `cipher`, `simple` ...) stay visible, and only while
//   a value follows them. Hashes, encrypted blobs (`$9$...`, `ENC ...`), URL
//   passwords and XML secret elements are masked anywhere. It is applied to
//   node ids and engine logs.
// - A result's message and remediation are masked by the secret values of
//   the lines the result reports on (the node the rule checked, the nodes on
//   the result's line and its node id): those values are masked wherever they
//   appear, and nothing else. Words of other lines, and the rule's own text,
//   stay as the rule wrote them.

import { quotedStrings, scanWords, scanWordsOpeningEveryQuote, type Word } from '../parser/lexLine';
import type { ConfigNode } from '../types/ConfigNode';
import type { RuleResult } from '../types/IRule';

/** Replaces a secret value in messages and node ids. */
export const SECRET_MASK = '****';

// ---------------------------------------------------------------------------
// Tokens

/**
 * A word of a line, as `tokenize` splits it.
 * @internal
 */
export interface Token {
  /** Offset of the token's first character in the line. */
  start: number;
  /** Offset after the token's last character. */
  end: number;
  /** Lower-cased word without quotes and without a trailing `;` or `{` (for comparing only: its length may differ). */
  word: string;
  /** The token starts with a quote. */
  quoted: boolean;
}

/**
 * Lower case with offsets kept: `toLowerCase` keeps the length of every
 * character but U+0130 (dotted capital I), which is lowered as ASCII only.
 */
const asciiLower = (s: string): string => (s.includes('\u0130') ? s.replace(/[A-Z]+/g, (m) => m.toLowerCase()) : s.toLowerCase());

/**
 * A word's comparison form: lower case, no quote character, no trailing run
 * of `;` and `{`. A word the lexer removed quotes from is lowered as written,
 * quotes included, and the quotes removed after: a quote changes how
 * `toLowerCase` reads its neighbours (a capital sigma before it is final; lone
 * surrogates on its two sides are not one character).
 */
const tokenWord = (line: string, w: Word): string => {
  // `text` is shorter than the word's span exactly when quotes were removed
  let word = (w.text.length === w.end - w.start ? w.text : line.slice(w.start, w.end)).toLowerCase();
  if (word.includes('"') || word.includes("'")) word = word.replace(/["']/g, '');
  // cut by index: a `[;{]+$` pattern backtracks on a long run (quadratic)
  let cut = word.length;
  while (cut > 0 && (word.charCodeAt(cut - 1) === 59 || word.charCodeAt(cut - 1) === 123)) cut--;
  return cut === word.length ? word : word.slice(0, cut);
};

/**
 * The words of a line as the line lexer's `scanWords` reads them: space,
 * tab, line feed, vertical tab, form feed and carriage return separate words,
 * a quote (`"` or `'`) at the start of a word or after punctuation groups
 * words up to the same quote, with no escapes, and a quote right after a
 * letter or digit (`l'admin`) is a character of the word. Each token keeps
 * its offsets in the line.
 * @internal
 */
export const tokenize = (line: string): Token[] =>
  scanWords(line).map((w) => ({ start: w.start, end: w.end, word: tokenWord(line, w), quoted: w.quoted }));

/** A way to split a line into tokens: `tokenize`, or `tokenizeOpeningEveryQuote`. @internal */
export type Tokenizer = (line: string) => Token[];

/**
 * The words of a line with every quote outside a quoted string opening one
 * (`scanWordsOpeningEveryQuote`): the other reading of a quote inside a word.
 * @internal
 */
export const tokenizeOpeningEveryQuote = (line: string): Token[] =>
  scanWordsOpeningEveryQuote(line).map((w) => ({ start: w.start, end: w.end, word: tokenWord(line, w), quoted: w.quoted }));

/**
 * Whether `line` holds a quote that `tokenize` keeps as a character of a
 * word (`l'admin`, `19"`). Such a quote is ambiguous: it may have been meant
 * to open a quoted string. Secrets are looked for in both readings of the
 * line, and what either finds is masked, so reading the quote as a
 * character never shows what reading it as a string start masked.
 * @internal
 */
export const hasQuoteInWord = (line: string): boolean =>
  (line.includes("'") || line.includes('"')) && scanWords(line).some((w) => w.text.includes("'") || w.text.includes('"'));

/** The earlier of two offsets, -1 standing for none. */
const earliest = (a: number, b: number): number => (a < 0 ? b : b < 0 ? a : Math.min(a, b));

// ---------------------------------------------------------------------------
// Keywords

/** Words always followed by a secret (after optional storage words). */
const KEYWORDS: ReadonlySet<string> = new Set([
  'password',
  'passwd',
  'password2',
  'password3',
  'secret',
  'psksecret',
  'phash',
  'key-string',
  'key-value',
  'key-octet-string',
  'key-hex-string',
  'set-key',
  'string-key',
  'ascii-key',
  'connectivity-association-key',
  'cak',
  'ckn',
  'securityname',
  'plaintext',
  'plain-text-password-value',
  'pass-phrase',
  'authentication-hex',
  'encryption-hex',
  // SNMPv3 users: Cumulus `auth-sha X encrypt-aes Y`, Aruba `auth-prot sha X priv-prot aes Y`, AOS-CX `auth-pass`/`priv-pass`
  'auth-md5',
  'auth-sha',
  'encrypt-aes',
  'encrypt-des',
  'auth-prot',
  'priv-prot',
  'auth-pass',
  'priv-pass',
  // FortiOS, PAN-OS SNMPv3 and keys
  'auth-pwd',
  'priv-pwd',
  'authpwd',
  'privpwd',
  'authkey',
  'enckey',
  'keypass',
  'authpasswd',
  'auth-string',
  'secondary-key',
  'tertiary-key',
  'fixed-key',
  'ddns-key',
  'inter-controller-key',
  // IOS `ip pim hello-authentication ah-md5 <v>`
  'ah-md5',
  // ArubaOS
  'wpa-hexkey',
  'ikepsk',
]);

/** Suffixes of words followed by a secret (`authentication-key`, `encrypted-password`, `trap-community`). */
const KEYWORD_SUFFIXES: readonly string[] = ['-password', '-passwd', '-secret', '-key', '-psk', '-passphrase'];

/** Words with a secret suffix that name a public key (`assign ecc-key <name>`, `peer-public-key <name>`). */
const PUBLIC_KEY_WORD = /^(?:(?:peer-)?public|rsa|dsa|ecc|ecdsa|sm2|host)-key$/;

/**
 * A `...-key` word is a secret keyword when it says so (`authentication-key`,
 * `pre-shared-key`, `md5-key`, `private-key`, SR OS `des-key`/`aes-128-cfb-key`);
 * `route-key`, `sort-key` and other options are not.
 */
const SECRET_KEY_WORD =
  /(?:auth|md5|sha|share|private|secret|crypt|priv|psk|server|master|api|wpa|pass|hmac|cak|session|digest|(?:^|-)des|(?:^|-)aes)[a-z0-9-]*-key$/;

/** Numbered keywords: ArubaOS `wep-key1 <v>`, FortiOS `passwd1 <v>`, `auth-password-l1 <v>`. */
const NUMBERED_KEYWORD = /^(?:wep-key[1-4]|passwd[1-9]|[a-z-]*-password-l[12])$/;

/** Longest word tested as a keyword: no keyword is longer, and longer words skip the suffix regexes. */
const MAX_KEYWORD_LENGTH = 64;

/** SNMP community words (`trap-community`, `readonly-community`, Cumulus `readonly-community-v6`); not BGP `send-community`. */
const COMMUNITY_SUFFIX = /-community(?:-string|-v6)?$/;
const isCommunityWord = (w: string): boolean =>
  w.length <= MAX_KEYWORD_LENGTH &&
  COMMUNITY_SUFFIX.test(w) &&
  !/^(?:send|ext|extended|large|remove|add|delete|match|set|additive)-/.test(w);

/**
 * The well-known default SNMP communities: not secrets, so a finding names
 * them. The whole value only (`public-ro`, `public1` stay secret), in any
 * case, inside one pair of quotes or before a statement's closing `;`.
 */
const DEFAULT_COMMUNITIES: ReadonlySet<string> = new Set(['public', 'private']);
const isDefaultCommunity = (value: string): boolean => {
  let v = value;
  if (v.endsWith(';')) v = v.slice(0, -1);
  if (v.length >= 2 && (v[0] === '"' || v[0] === "'") && v.endsWith(v[0])) v = v.slice(1, -1);
  return v.length <= 7 && DEFAULT_COMMUNITIES.has(v.toLowerCase());
};

/** Modes named by `authentication-mode`/`privacy-mode` that are not followed by a secret. */
const MODES_WITHOUT_SECRET: ReadonlySet<string> = new Set([
  'aaa',
  'local',
  'none',
  'hwtacacs',
  'radius',
  'tacacs',
  'ldap',
  'password',
  'scheme',
  'keychain',
  'key-chain',
]);

/** `passphrase` options that are a policy, not the passphrase (NX-OS `username u passphrase lifetime 99`). */
const PASSPHRASE_POLICY: ReadonlySet<string> = new Set(['lifetime', 'warntime', 'gracetime', 'length', 'min-length', 'max-length']);

/** Hash and authentication algorithms (`auth sha <secret>`, `authentication-mode md5 <secret>`). */
const AUTH_ALGORITHMS: ReadonlySet<string> = new Set([
  'md5',
  'sha',
  'sha1',
  'sha-1',
  'sha224',
  'sha256',
  'sha-256',
  'sha384',
  'sha512',
  'sha-512',
  'hmac-md5',
  'hmac-sha',
  'hmac-sha1',
  'hmac-sha256',
  'hmac-sha-256',
  'hmac-sha384',
  'hmac-sha512',
  'sha2-256',
  'sha2-384',
  'sha2-512',
  'hmac-sha2-256',
  'sm3',
  'hmac-sm3',
  'cmac-aes-128',
  'aes-128-cmac',
  'ietf-md5',
]);

/** Privacy algorithms (`priv aes 128 <secret>`, `privacy-mode aes128 <secret>`). */
const PRIV_ALGORITHMS: ReadonlySet<string> = new Set([
  'aes',
  'aes128',
  'aes-128',
  'aes192',
  'aes-192',
  'aes256',
  'aes-256',
  'des',
  'des56',
  '3des',
  'aes-cfb-128',
]);

/**
 * Storage type and algorithm words that may sit between a keyword and its
 * value. They stay visible while a value follows them.
 */
const STORAGE_WORDS: ReadonlySet<string> = new Set([
  '0',
  '3',
  '4',
  '5',
  '6',
  '7',
  '8',
  '9',
  '8a',
  'simple',
  'plain',
  'plaintext',
  'cipher',
  'ciphertext',
  'irreversible-cipher',
  'encrypted',
  'unencrypted',
  'ascii',
  'ascii-text',
  'hexadecimal',
  'enc',
  '128',
  '192',
  '256',
  ...AUTH_ALGORITHMS,
  ...PRIV_ALGORITHMS,
]);

/** Words after `key` that name something other than a secret (`key chain K`, `crypto key generate`, NX-OS `ssh key dsa` / `ssh key ecdsa 256`). */
const KEY_NOT_SECRET: ReadonlySet<string> = new Set(['chain', 'generate', 'zeroize', 'import', 'export', 'storage', 'pubkey', 'rsa', 'dsa', 'ec', 'ecdsa']);

/** Options of `snmp-server host` before the community (`vrf X`, `traps`, `version 2c`). */
const SNMP_HOST_FLAGS: ReadonlySet<string> = new Set(['informs', 'inform', 'traps', 'trap', 'auth', 'noauth', 'priv', 'community']);
const SNMP_HOST_OPTIONS: ReadonlySet<string> = new Set(['vrf', 'version']);
/** `snmp-server host H use-vrf X` (NX-OS) and similar lines hold no community. */
const SNMP_HOST_NO_SECRET: ReadonlySet<string> = new Set(['use-vrf', 'filter-vrf', 'source-interface']);

/** First-hop redundancy protocols: `standby 1 authentication [text|md5 key-string] <v>`, `vrrp 1 [peer] authentication text <v>`. */
const FHRP: ReadonlySet<string> = new Set(['standby', 'vrrp', 'glbp', 'hsrp']);

/** VOSS `snmp-server user U [group G] md5|sha <v> [aes|des <v>]`. */
const VOSS_SNMP_ALGORITHMS: ReadonlySet<string> = new Set(['md5', 'sha', 'aes', 'des', '3des']);

const isNumber = (w: string): boolean => /^\d+$/.test(w);

const isSnmpWord = (w: string): boolean => w.startsWith('snmp') || w.startsWith('/snmp');

/** `authentication-mode`, `ospf-authentication-mode`, `privacy-mode`: a mode word that may name an algorithm before a secret. */
const isModeWord = (w: string): boolean => w === 'authentication-mode' || w.endsWith('-authentication-mode') || w === 'privacy-mode';

/** True for a word that is always followed by a secret. */
const isKeyword = (w: string): boolean => {
  if (KEYWORDS.has(w)) return true;
  if (w.length > MAX_KEYWORD_LENGTH) return false;
  if (NUMBERED_KEYWORD.test(w)) return true;
  if (PUBLIC_KEY_WORD.test(w)) return false;
  if (w.endsWith('-key')) return SECRET_KEY_WORD.test(w);
  return KEYWORD_SUFFIXES.some((s) => w.length > s.length && w.endsWith(s));
};

/** Names of RouterOS-style `name=value` settings that hold a secret, besides the keywords. */
const isSecretSetting = (name: string): boolean =>
  isKeyword(name) || name === 'key' || name === 'passphrase' || name === 'secrets' || name === 'pin' || /^static-key-[0-3]$/.test(name);

/** SNMP access words after a community (`community "x" r version both`, `community x authorization read-only`). */
const SNMP_ACCESS: ReadonlySet<string> = new Set(['r', 'rw', 'rwa', 'ro', 'read', 'write', 'read-only', 'read-write', 'version', 'access-permissions', 'authorization', 'view', 'clients']);

/**
 * Context of a line: whether it sits in an SNMP section
 * (`snmp { community x }`). Unknown (the default), `community` is a secret
 * keyword on a line with an `snmp...` word or before a quoted value; known
 * not to be SNMP, only on a line with an `snmp...` word.
 *
 * `nested`: whether the line sits inside a section. The top-level password
 * commands (`password complexity`, `password all`, `password encryption aes`)
 * have no value; inside a section (`line vty 0 4` > `password all`) the word
 * after `password` is the password. Unknown, a line that starts with
 * whitespace is nested.
 */
export interface SecretLineContext {
  snmp?: boolean;
  nested?: boolean;
}

/**
 * The context of a node's id. `whole`: the node is all part of another secret's value (below a bare
 * secret keyword, or cut from the line of a secret's value), so a default community name in it is masked
 * like any other word (`set snmp community public community private` > `community ****`).
 */
interface NodeLineContext extends SecretLineContext {
  whole?: boolean;
}

/** RouterOS verbs: `/snmp community add name=<v>` names the community with `name=`. */
const ROUTEROS_VERBS: ReadonlySet<string> = new Set(['add', 'set', 'edit']);

/** One line being scanned: its tokens and facts worked out once. */
interface LineScan {
  tokens: readonly Token[];
  snmp: boolean | undefined;
  /** The line sits inside a section (`SecretLineContext.nested`). */
  nested: boolean;
  /** The line has an `snmp...` word (worked out on first use). */
  snmpLine?: boolean;
  /**
   * Set by `valueAfter`: where the value of the current keyword starts when read as before these rules
   * (an own skip word at any position, quoted or not; the VRP community form only on `snmp-agent` lines
   * or first in a section). When that is further on, it is a value too, so a line is never masked less
   * than before (`community cipher acl`, `password plaintext manager <v>`, `community "read" <v>`).
   */
  extra: number[];
  /**
   * Set by `valueAfter`: one more value of the current keyword, -1 when none. After `undo`/`no`, a word
   * other than the access word is the community name, as before; the name the VRP form would give
   * (`undo snmp-agent community cipher <v>`) is masked too, and never shown as a default name.
   */
  also: number;
  /**
   * Set by `valueAfter`: the arguments of `user-name`, `type`, `address`, `hostname` and `level` between the
   * word that was the value before these rules and the value now (`password all user-name <x> plaintext <v>`).
   * They were masked with that value and still are; never shown as a default name.
   */
  args: number[];
  /**
   * Set by `valueAfter`: the current keyword is a line password (`password` first, inside a section). Its
   * value may hold spaces (`line vty 0 4` > `password operator 52`), so every word from the value on is one.
   */
  rest: boolean;
  /**
   * Set by `valueAfter`: where the value of the current keyword started before these rules, -1 when it had
   * none. Scanning went on after that word, so a keyword behind it is still read (`findValues`).
   */
  before: number;
}

const hasSnmpWord = (scan: LineScan): boolean => (scan.snmpLine ??= scan.tokens.some((t) => isSnmpWord(t.word)));

/** Words with an argument that may sit before a value: `level 15`, `user-name x`, `address <ip>` (`pre-shared-key address <ip> key <v>`), `type <alg>`. */
const SKIP_PAIRS: ReadonlySet<string> = new Set(['level', 'user-name', 'address', 'hostname', 'type']);

/** Words that may sit before any value: a chained `key`/`value` (`pre-shared-key key <v>`, `type md5 value <v>`). */
const SKIP_ALWAYS: ReadonlySet<string> = new Set(['key', 'value']);
/** AOS-Switch `password manager|operator|port-access|all [user-name U] plaintext <v>`. */
const SKIP_AOS_PASSWORD: ReadonlySet<string> = new Set([...SKIP_ALWAYS, 'manager', 'operator', 'port-access', 'all']);
/** The same before `all` was a user level: it was read as the password (`LineScan.before`). */
const SKIP_AOS_PASSWORD_BEFORE: ReadonlySet<string> = new Set([...SKIP_ALWAYS, 'manager', 'operator', 'port-access']);
/** IKEv2 `pre-shared-key local|remote <v>`. */
const SKIP_IKE: ReadonlySet<string> = new Set([...SKIP_ALWAYS, 'local', 'remote']);
/** Huawei VRP `snmp-agent community read|write [cipher] <v>`. */
const SKIP_VRP_COMMUNITY: ReadonlySet<string> = new Set([...SKIP_ALWAYS, 'read', 'write']);
/** Words after a community name (`community read acl 2001`, `community read ro`): a `read|write` before one is the name. */
const COMMUNITY_OPTIONS: ReadonlySet<string> = new Set(['acl', 'mib-view', ...[...SNMP_ACCESS].filter((w) => w !== 'read' && w !== 'write')]);
/** `standby 1 authentication text <v>`, NX-OS `authentication text <v>`. */
const SKIP_TEXT: ReadonlySet<string> = new Set([...SKIP_ALWAYS, 'text']);
const SKIP_NONE: ReadonlySet<string> = new Set();

/**
 * Top-level password policy commands, the whole line after `password` (itself
 * first, or after `no`): NX-OS `password strength-check`, `password secure-mode`,
 * `password prompt username`, AOS-CX `password complexity` (a context),
 * IOS `password encryption aes`. Any other word after them, a quoted word, or
 * the same words inside a section may be a password.
 */
const PASSWORD_POLICIES: readonly string[] = ['strength-check', 'secure-mode', 'prompt username', 'complexity', 'encryption aes'];
const isPasswordPolicy = (tokens: readonly Token[], i: number): boolean => {
  const after = tokens.slice(i + 1);
  return !after.some((t) => t.quoted) && PASSWORD_POLICIES.includes(after.map((t) => t.word).join(' '));
};

/** An authentication or privacy algorithm named without quotes. */
const isAlgorithm = (token: Token | undefined): boolean =>
  token !== undefined && !token.quoted && (AUTH_ALGORITHMS.has(token.word) || PRIV_ALGORITHMS.has(token.word));

/**
 * Index of the token where the secret value starts, after the keyword at
 * `i` and its storage words; -1 when `tokens[i]` does not start a secret.
 */
const valueAfter = (scan: LineScan, i: number): number => {
  const { tokens, snmp } = scan;
  scan.before = -1;
  scan.also = -1;
  scan.args = [];
  scan.rest = false;
  const word = tokens[i]?.word ?? '';
  const next = tokens[i + 1];
  if (!next) return -1;
  const nextWord = next.word;
  const first = tokens[0]?.word ?? '';
  let from: number;
  let skip: ReadonlySet<string> = SKIP_ALWAYS;
  let storage = true;
  /** The skip words and storage reading of the earlier rules (see `LineScan.extra`); the same unless set. */
  let looseSkip: ReadonlySet<string> | undefined;
  let looseStorage: boolean | undefined;
  /** The skip words `LineScan.before` is read with, when they are not those of the loose reading. */
  let beforeSkip: ReadonlySet<string> | undefined;
  /** The keyword has no value by these rules (a mode word with only an algorithm); it had one before. */
  let none = false;
  /** `LineScan.also`, before it is known that the keyword has a value. */
  let also = -1;
  const topLevel = !scan.nested;
  if (word === 'password' && topLevel && (i === 0 || (i === 1 && first === 'no')) && isPasswordPolicy(tokens, i)) return -1;
  if (word === 'password' && i === 0) {
    // `line vty 0 4` > `password all`: inside a section the word is the password
    from = i + 1;
    skip = topLevel ? SKIP_AOS_PASSWORD : SKIP_ALWAYS;
    looseSkip = SKIP_AOS_PASSWORD;
    beforeSkip = SKIP_AOS_PASSWORD_BEFORE;
    scan.rest = !topLevel;
  } else if (word === 'pre-shared-key') {
    from = i + 1;
    skip = SKIP_IKE;
  } else if (word === 'psk') {
    // FortiOS `set psk <v>`; not VyOS `authentication psk <name> secret <v>`
    if (tokens[i - 1]?.word !== 'set') return -1;
    from = i + 1;
  } else if (isKeyword(word)) {
    from = i + 1;
  } else if (word === 'key') {
    if (KEY_NOT_SECRET.has(nextWord)) return -1;
    // `key 1` alone opens a key chain entry
    if (i === 0 && tokens.length === 2 && isNumber(nextWord)) return -1;
    from = i + 1;
  } else if (word === 'community' || isCommunityWord(word)) {
    const snmpLine = word !== 'community' || hasSnmpWord(scan);
    // Unknown context: `community "x"` or `community x r|version|authorization ...` (SR OS, Junos)
    const guess = snmp === undefined && word === 'community' && (next.quoted || SNMP_ACCESS.has(tokens[i + 2]?.word ?? ''));
    if (snmp !== true && !snmpLine && !guess) return -1;
    if (ROUTEROS_VERBS.has(nextWord)) return -1; // the value is a `name=` word
    from = i + 1;
    // Only Huawei `snmp-agent community read|write [cipher|simple] <v>` (or `community read <v>` in its
    // `snmp-agent` section) puts words before the community, also after `undo` or `no`
    const lead = first === 'undo' || first === 'no' ? 1 : 0;
    const vrp =
      lead === 0
        ? first === 'snmp-agent' || (i === 0 && snmp === true)
        : word === 'community' && ((i === 1 && snmp === true) || (i === 2 && tokens[1]?.word === 'snmp-agent'));
    // `read|write` is the name when quoted, before an option (`community read acl 2001`, `community read ro`),
    // or alone after `undo`/`no` (`undo snmp-agent community read`). Where the earlier reading took the word
    // after it as the name (`community read view`), that word is a value too (`LineScan.extra`).
    const option = COMMUNITY_OPTIONS.has(tokens[i + 2]?.word ?? '');
    const name = next.quoted || option || (lead === 1 && i + 2 >= tokens.length);
    // After `undo`/`no` the form starts with the access word. Any other word there is the name, as before
    // (`undo snmp-agent community cipher <v>`); the value the form would give is one too (`LineScan.also`).
    const accessFirst = lead === 0 || nextWord === 'read' || nextWord === 'write';
    if (vrp && !name && accessFirst) skip = SKIP_VRP_COMMUNITY;
    else {
      skip = SKIP_NONE;
      storage = false;
      if (vrp && !name) also = skipStorageWords(tokens, from, SKIP_VRP_COMMUNITY, true, false);
    }
    const looseVrp = first === 'snmp-agent' || (i === 0 && snmp === true);
    looseSkip = looseVrp ? SKIP_VRP_COMMUNITY : SKIP_NONE;
    looseStorage = looseVrp;
  } else if (word === 'encrypted') {
    // EXOS `create account admin NAME encrypted <v>`; not PEM armor (`-----BEGIN ENCRYPTED PRIVATE KEY-----`)
    if (tokens.some((t) => t.word.includes('-----'))) return -1;
    from = i + 1;
  } else if (word === 'auth') {
    if (!AUTH_ALGORITHMS.has(nextWord)) return -1;
    from = i + 2;
  } else if (word === 'priv') {
    if (!PRIV_ALGORITHMS.has(nextWord)) return -1;
    from = i + 2;
  } else if (word === 'authentication') {
    if (tokens.some((t) => t.word === 'key-chain' || t.word === 'keychain')) return -1;
    if (FHRP.has(first) || (first === 'ip' && tokens[1]?.word === 'nhrp')) {
      // `standby 1 authentication [text | md5 key-string [7]] <v>`, `ip nhrp authentication <v>`
      from = i + 1;
      skip = SKIP_TEXT;
    } else if (nextWord === 'text') {
      // NX-OS `vrrp 1` > `authentication text <v>`
      from = i + 2;
    } else {
      // EXOS/SR OS SNMPv3 `authentication [hash] sha <v>`, EXOS `authentication md5 <id> <v>`, Junos `authentication md5 1 key <v>`
      let a = i + 1;
      if (tokens[a]?.word === 'hash') a += 1;
      if (!AUTH_ALGORITHMS.has(tokens[a]?.word ?? '')) return -1;
      from = a + 1;
      if (isNumber(tokens[from]?.word ?? '') && from + 1 < tokens.length) from += 1;
    }
  } else if (word === 'privacy') {
    // EXOS `privacy aes 128 <v>`
    if (!PRIV_ALGORITHMS.has(nextWord)) return -1;
    from = i + 2;
  } else if (isModeWord(word)) {
    if (MODES_WITHOUT_SECRET.has(nextWord)) return -1;
    // VRP `authentication-mode sha` (end of line) or `authentication-mode md5 privacy-mode des56`: only an algorithm
    const after = tokens[i + 2];
    if (isAlgorithm(next) && (after === undefined || (!after.quoted && isModeWord(after.word) && isAlgorithm(tokens[i + 3])))) none = true;
    from = i + 1;
  } else if (word === 'passphrase') {
    if (PASSPHRASE_POLICY.has(nextWord)) return -1;
    from = i + 1;
  } else if (VOSS_SNMP_ALGORITHMS.has(word) && i >= 3 && first === 'snmp-server' && tokens[1]?.word === 'user') {
    from = i + 1;
  } else if (word === 'md5') {
    // `message-digest-key 1 md5 <v>`, `authentication-key 1 md5 <v>`, SR OS MD-CLI `md5 <v>` (first word)
    if (i > 0 && !isNumber(tokens[i - 1]?.word ?? '')) return -1;
    from = i + 1;
  } else {
    return -1;
  }
  const loose = skipStorageWords(tokens, from, looseSkip ?? skip, looseStorage ?? storage, true);
  scan.before = beforeSkip ? skipStorageWords(tokens, from, beforeSkip, looseStorage ?? storage, true) : loose;
  if (none) return -1;
  const v = skipStorageWords(tokens, from, skip, storage, false);
  if (v >= 0 && loose > v) scan.extra.push(loose);
  // The value as it was read before, where the loose reading passes over it (`password manager manager all <v>`)
  if (v >= 0 && scan.before > v && scan.before !== loose) scan.extra.push(scan.before);
  if (v >= 0 && also > v) scan.also = also;
  if (scan.before >= 0) for (let k = scan.before + 2; k < v; k++) if (SKIP_PAIRS.has(tokens[k - 1]?.word ?? '')) scan.args.push(k);
  return v;
};

/** A key number sits before a storage word, an algorithm or another keyword (`1 md5 <v>`, `1 7 <v>`, `1 key-string <v>`). */
const isKeyNumberBefore = (next: string): boolean => STORAGE_WORDS.has(next) || isKeyword(next) || SKIP_ALWAYS.has(next) || next === 'type';

/**
 * Skips storage words, chained keywords (`pre-shared-key key <v>`,
 * `auth-pass plaintext <v>`), `level <n>`, `user-name <x>`, the skip words
 * of the keyword and a key number before an algorithm, while a value still
 * follows. A skip word of the keyword's own (`manager`, `read`) counts only
 * right after the keyword and never quoted: after it, the same word is the
 * value (`password manager manager`, `community read read acl 2001`). -1 when
 * the keyword is followed by one skip word only (`password manager`, which
 * prompts for the password). `loose`: the earlier reading, where a skip word
 * counts at any position, quoted or not (`LineScan.extra`).
 */
const skipStorageWords = (tokens: readonly Token[], from: number, skip: ReadonlySet<string>, storage: boolean, loose: boolean): number => {
  let v = from;
  for (;;) {
    const token = tokens[v];
    if (token === undefined) return v;
    const w = token.word;
    const rest = tokens.length - v;
    const ownSkip = (loose || (v === from && !token.quoted)) && skip.has(w) && !SKIP_ALWAYS.has(w);
    if (rest === 1 && ownSkip) return -1;
    if (!storage) return v;
    if (rest >= 3 && SKIP_PAIRS.has(w) && (w !== 'level' || isNumber(tokens[v + 1]?.word ?? ''))) {
      v += 2;
    } else if (rest >= 2 && tokens[v + 1]?.word !== '' && (STORAGE_WORDS.has(w) || isKeyword(w) || ownSkip || ((loose || !token.quoted) && SKIP_ALWAYS.has(w)))) {
      v += 1;
    } else if (rest >= 3 && isNumber(w) && isKeyNumberBefore(tokens[v + 1]?.word ?? '')) {
      v += 1;
    } else {
      return v;
    }
  }
};

/** Value of `snmp-server host <h> [vrf X] [traps] [version 2c] <community>`; -1 when none. */
const snmpHostValue = (tokens: readonly Token[]): number => {
  const first = tokens[0]?.word ?? '';
  if (!isSnmpWord(first) || tokens[1]?.word !== 'host' || tokens.length < 4) return -1;
  let v = 3;
  for (;;) {
    const w = tokens[v]?.word;
    if (w === undefined) return -1;
    if (SNMP_HOST_NO_SECRET.has(w)) return -1;
    if (SNMP_HOST_OPTIONS.has(w)) v += 2;
    else if (SNMP_HOST_FLAGS.has(w)) v += 1;
    else return v;
  }
};

/** EXOS `create netlogin local-user U <v>` options that are not the password. */
const NETLOGIN_OPTIONS: ReadonlySet<string> = new Set(['vlan-vsa', 'security-profile', 'encrypted']);

/**
 * Lines whose value is positional: ArubaOS `mgmt-user <name> <role> <hash>`,
 * `localip|masterip <ip> ... ipsec <psk>`, EXOS `create account <level> <user> <pw>`
 * and `create netlogin local-user <user> <pw>`.
 */
const positionalValue = (tokens: readonly Token[]): number => {
  const first = tokens[0]?.word ?? '';
  if (first === 'mgmt-user' && tokens.length >= 4) return 3;
  if (first === 'localip' || first === 'masterip') {
    const at = tokens.findIndex((t, i) => i >= 2 && t.word === 'ipsec');
    return at > 0 && at + 1 < tokens.length ? at + 1 : -1;
  }
  if (first === 'create') {
    const second = tokens[1]?.word;
    if (second === 'account' && tokens.length >= 5 && tokens[4]?.word !== 'encrypted') return 4;
    if (second === 'netlogin' && tokens[2]?.word === 'local-user' && tokens.length >= 5 && !NETLOGIN_OPTIONS.has(tokens[4]?.word ?? '')) return 4;
  }
  return -1;
};

/** A statement that is only a secret keyword (`secret`, `community` in SNMP), whose value sits below it. */
const isBareKeyword = (text: string, snmp: boolean): boolean => {
  const tokens = tokenize(text);
  const word = tokens[0]?.word ?? '';
  return tokens.length === 1 && (isKeyword(word) || word === 'key' || (snmp && word === 'community'));
};

/** Every line with a secret keyword holds one of these (a cheap test before tokenizing). */
const SECRET_HINT = /pass|secret|key|cak|ckn|securityname|plaintext|encrypt|phash|psk|communit|auth|priv|md5|snmp|mgmt-user|ipsec|pwd|-hex|account|local-user|pin=/i;

/** A word `valueAfter` may accept (a cheap test before it). */
const mayStartSecret = (word: string): boolean => SECRET_HINT.test(word) || VOSS_SNMP_ALGORITHMS.has(word);

/** `name=` names an SNMP community: in an SNMP section, or on a RouterOS `/snmp community add|set` line. */
const snmpCommunity = (tokens: readonly Token[], snmp: boolean | undefined): boolean =>
  snmp === true || tokens.some((t, i) => t.word === 'community' && isSnmpWord(tokens[i - 1]?.word ?? ''));

/** Where a secret value starts in a line. */
interface ValueStart {
  /** Offset in the line. */
  at: number;
  /** Index of the token holding it. */
  token: number;
  /** A `name=value` setting: the value is one word, the next words are other settings. */
  setting: boolean;
  /** The value is an SNMP community. */
  community?: boolean;
  /**
   * The value is a default community name (`public`, `private`): that word alone is shown; every other
   * word of the line is masked as for any other value.
   */
  shown?: boolean;
  /**
   * The value is there so that no line is masked less than before these rules: the earlier reading's
   * value, a word of a line password. A number there is a secret, not a key number (`SecretSpan.earlier`).
   */
  earlier?: boolean;
  /** The value is a word of a line password (`LineScan.rest`): every piece of it is masked, however short or keyword-like. */
  word?: boolean;
}

/**
 * Every secret value of a line, in line order: the value of each secret
 * keyword (`snmp-server user U auth sha <v> priv aes <v>` has two).
 */
const findValues = (line: string, context: NodeLineContext, firstOnly = false, everyQuote = false): { tokens: Token[]; values: ValueStart[] } => {
  const none = { tokens: [], values: [] };
  if (context.snmp !== true && !SECRET_HINT.test(line)) return none;
  const tokens = everyQuote ? tokenizeOpeningEveryQuote(line) : tokenize(line);
  if (tokens.length === 0) return none;
  const scan: LineScan = { tokens, snmp: context.snmp, nested: context.nested ?? /^\s/.test(line), extra: [], also: -1, args: [], rest: false, before: -1 };
  const values: ValueStart[] = [];
  /**
   * A community value (from `at` to the end of its token) that is a default name, and not the index of a
   * community whose string follows (EXOS `snmpv3 add community <index> name <v>`, Junos
   * `snmp-community <index> community-name <v>`).
   */
  const isShown = (community: boolean, token: number, at: number, keyword: string): boolean =>
    community &&
    context.whole !== true &&
    keyword !== 'snmp-community' &&
    isDefaultCommunity(line.slice(at, tokens[token]?.end ?? at)) &&
    !tokens.some((t, k) => k > token && !t.quoted && (t.word === 'name' || t.word === 'community-name'));
  const add = (at: number, token: number, setting: boolean, community: boolean, keyword = '', mayShow = true, earlier = !mayShow): void => {
    const value: ValueStart = { at, token, setting, community };
    if (earlier) value.earlier = true;
    if (mayShow && isShown(community, token, at, keyword)) value.shown = true;
    values.push(value);
  };
  const host = snmpHostValue(tokens);
  const fixed = [host, positionalValue(tokens)].filter((v) => v >= 0);
  for (const v of fixed) add(tokens[v]?.start ?? 0, v, false, v === host);
  let community: boolean | undefined;
  // Scanning goes on after a keyword's value. Where the value started earlier before these rules (`password
  // all <keyword> <v>`, `undo snmp-agent community read <keyword> <v>`), scanning went on from there, and a
  // keyword it then read is still read: a word is passed over only when both ways of scanning pass over it.
  // A value found only that way is there to be masked: it is never shown as a default name.
  /** The next word to read after the value found by these rules, and after the value as it was read before. */
  let next = 0;
  let nextBefore = 0;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (!token) break;
    // Only the first value is wanted: a keyword from here on has its value further on
    if (firstOnly && values.some((v) => v.token < i)) break;
    const now = i >= next;
    const before = i >= nextBefore;
    if (!now && !before) continue;
    if (fixed.includes(i)) continue;
    // MikroTik and similar `name=value` words: `password=<v>`, `wpa2-pre-shared-key=<v>`
    const eq = token.word.indexOf('=');
    if (eq > 0 && !token.quoted) {
      const name = token.word.slice(0, eq);
      const isCommunity = name === 'community' || name === 'name' ? (community ??= snmpCommunity(tokens, scan.snmp)) : isCommunityWord(name);
      if (isCommunity || isSecretSetting(name)) {
        const at = line.indexOf('=', token.start) + 1;
        if (at > 0 && at < token.end) add(at, i, true, isCommunity, '', now);
      }
      continue;
    }
    if (scan.snmp === true && token.word === 'name' && tokens[i - 1]?.word === 'set' && tokens[i + 1]) {
      // FortiGate `config system snmp community` > `edit 1` > `set name "public"`
      add(tokens[i + 1]?.start ?? 0, i + 1, false, true, '', now);
      if (now) next = i + 2;
      if (before) nextBefore = i + 2;
      continue;
    }
    if (!mayStartSecret(token.word)) continue;
    scan.extra = [];
    const v = valueAfter(scan, i);
    if (v >= 0 && v < tokens.length) {
      // `valueAfter` reads `community` and `...-community` words as SNMP communities only (never as keywords)
      const isCommunityKeyword = token.word === 'community' || isCommunityWord(token.word);
      add(tokens[v]?.start ?? 0, v, false, isCommunityKeyword, token.word, now);
      const first = values[values.length - 1];
      if (scan.rest && first) {
        first.word = true;
        first.earlier = true;
      }
      // The earlier reading's value (`LineScan.extra`)
      for (const m of scan.extra) if (m > v && m < tokens.length) add(tokens[m]?.start ?? 0, m, false, isCommunityKeyword, token.word, now, true);
      if (scan.also < tokens.length && scan.also > v) add(tokens[scan.also]?.start ?? 0, scan.also, false, isCommunityKeyword, token.word, false);
      for (const m of scan.args) add(tokens[m]?.start ?? 0, m, false, isCommunityKeyword, token.word, false);
      // A line password: every word behind its first is part of it, never a community, an option or a key number
      if (scan.rest) {
        // from a storage word in front of it on, when that word stands in the password again (`password secret manager secret`)
        const inValue = new Set<string>();
        for (let m = v; m < tokens.length; m++) inValue.add(tokens[m]?.word ?? '');
        let from = i + 1;
        while (from < v && !inValue.has(tokens[from]?.word ?? '')) from++;
        for (let m = from; m < tokens.length; m++) {
          if (m === v) continue;
          add(tokens[m]?.start ?? 0, m, false, false, token.word, false);
          const last = values[values.length - 1];
          if (last) last.word = true;
        }
      }
      // Behind the name the VRP form would give, where the reading that took it as the name went on
      if (now) next = Math.max(v, scan.also) + 1;
    }
    if (before && scan.before >= 0 && scan.before < tokens.length) nextBefore = scan.before + 1;
  }
  // Where another reading takes the same word as a password or key (`mgmt-user admin trap-community public`,
  // ` password manager user-name community "public"`), that reading wins: the word is not a community, so it
  // is never shown as a default name
  const secretTokens = new Set(values.filter((v) => !v.community).map((v) => v.token));
  if (secretTokens.size > 0 && values.some((v) => v.community && secretTokens.has(v.token))) {
    const kept = values.filter((v) => !(v.community && secretTokens.has(v.token)));
    values.length = 0;
    values.push(...kept);
  }
  // Two community readings of one word (`snmp-server host snmp-community public`: the host's community and the
  // index of `snmp-community`): the word is shown only when every reading shows it, so all paths agree
  if (values.some((v) => v.shown)) {
    const masked = new Set(values.filter((v) => !v.shown).map((v) => v.token));
    if (masked.size > 0) for (const v of values) if (v.shown && masked.has(v.token)) delete v.shown;
  }
  // A word with such a reading is a secret in each of its readings
  if (values.some((v) => v.earlier)) {
    const earlier = new Set(values.filter((v) => v.earlier).map((v) => v.token));
    const words = new Set(values.filter((v) => v.word).map((v) => v.token));
    for (const v of values) {
      if (earlier.has(v.token)) v.earlier = true;
      if (words.has(v.token)) v.word = true;
    }
  }
  values.sort((a, b) => a.at - b.at);
  return { tokens, values };
};

/** Whether `line` holds a secret value, in either reading of a quote inside a word. */
const hasValue = (line: string, context: NodeLineContext): boolean =>
  findValues(line, context, true).values.length > 0 || (hasQuoteInWord(line) && findValues(line, context, true, true).values.length > 0);

/**
 * The values of a line by their token. Where a token has two readings (a whole word after a keyword and
 * the value of its own `name=`), the one that starts first stands, so the whole word is masked.
 */
const byToken = (values: readonly ValueStart[]): Map<number, ValueStart> => {
  const starts = new Map<number, ValueStart>();
  for (const v of values) if (!starts.has(v.token)) starts.set(v.token, v);
  return starts;
};

/**
 * Offset in `line` where its secret value starts (the value runs to the end
 * of the line), or -1 when the line holds no secret keyword.
 */
export const secretValueOffset = (line: string, context: SecretLineContext = {}): number => valueOffset(line, context);

/** Where masking to the end of `line` starts (`maskStart`): the earlier of the two readings of a quote inside a word. */
const valueOffset = (line: string, context: NodeLineContext): number => {
  const { tokens, values } = findValues(line, context, true);
  const at = maskStart(tokens, values);
  if (!hasQuoteInWord(line)) return at;
  const other = findValues(line, context, true, true);
  return earliest(at, maskStart(other.tokens, other.values));
};

/**
 * Where masking to the end of the line starts: the first value, or right after it when it is a default
 * community name (`snmp-server community public ****`); -1 when only punctuation (`{`, `;`) or nothing
 * follows a default name.
 */
const maskStart = (tokens: readonly Token[], values: readonly ValueStart[]): number => {
  const first = values[0];
  if (!first) return -1;
  if (!first.shown) return first.at;
  const rest = tokens.slice(first.token + 1);
  return rest.some((t) => t.word !== '') ? (rest[0]?.start ?? -1) : -1;
};

// ---------------------------------------------------------------------------
// Secrets masked anywhere

/**
 * Hashes and encrypted values masked wherever they appear: crypt hashes and
 * Junos `$9$`/`$8$` (`$1$`, `$5$`, `$6$`, `$8$`, `$9$`, `$2y$`, `$1a$`),
 * Huawei `%^%#...`/`%$%$...`/`@%@%...`, FortiOS `ENC <base64>`, PAN-OS
 * `-AQ==...`, Cisco type 7 hex and NX-OS `0x` localized keys.
 */
const BLOBS: readonly RegExp[] = [
  /\$(?:\d[a-z]?|2[aby]|sha\d*)\$[^\s"'`;,)\]}]{4,}/g,
  /(?:%\^%#|%\$%\$|@%@%|%#%#|%@%@)[^\s"']{4,}/g,
  /\bENC\s+[A-Za-z0-9+/=]{16,}/g,
  /-AQ==[A-Za-z0-9+/=]{4,}/g,
  /\b7\s+[0-9A-Fa-f]{8,}\b/g,
  /\b0x[0-9A-Fa-f]{16,}\b/g,
];

/** Characters one of `BLOBS` starts with (a cheap test before the regexes). */
const BLOB_HINT = /[$%@]|ENC|-AQ==|7\s|0x/;

/** The password of a URL (`ftp://user:pw@host/`), up to its `@` (a space or quote in it included). */
const URL_PASSWORD = /(\b[A-Za-z][A-Za-z0-9+.-]{0,30}:\/\/[^\s:@/"']+:)[^@/\r\n]+@/g;

/** An XML element whose name is a secret keyword (PAN-OS `<phash>...</phash>`, `<key>...</key>`). */
const XML_SECRET = /<([A-Za-z][\w.-]{0,63})(\s[^<>]*)?>([^<]+|<!\[CDATA\[[\s\S]*?\]\]>)<\/\1>/g;
const isXmlSecretName = (name: string): boolean => {
  const w = asciiLower(name);
  return isKeyword(w) || w === 'key' || w === 'passphrase' || w === 'community' || isCommunityWord(w);
};
/** An XML element whose text is a secret: not a community element holding a default community (`<snmp-community-string>public</...>`). */
const isXmlSecret = (name: string, text: string): boolean => {
  if (!isXmlSecretName(name)) return false;
  const w = asciiLower(name);
  return !((w === 'community' || isCommunityWord(w)) && isDefaultCommunity(text.trim()));
};

/** `text` with URL passwords masked. Done before anything else, which could cut a URL at its password. */
const maskUrls = (text: string): string =>
  text.includes('://') ? text.replace(URL_PASSWORD, (_m, head: string) => `${head}${SECRET_MASK}@`) : text;

const maskAnywhere = (text: string): string => {
  let out = text;
  if (BLOB_HINT.test(out)) {
    for (const re of BLOBS) {
      out = out.replace(re, (m) => {
        if (m.startsWith('ENC')) return `ENC ${SECRET_MASK}`;
        if (m.startsWith('7')) return `7 ${SECRET_MASK}`;
        return SECRET_MASK;
      });
    }
  }
  out = maskUrls(out);
  if (out.includes('</')) {
    out = out.replace(XML_SECRET, (m, name: string, attrs: string | undefined, text: string) =>
      isXmlSecret(name, text) ? `<${name}${attrs ?? ''}>${SECRET_MASK}</${name}>` : m
    );
  }
  return out;
};

// ---------------------------------------------------------------------------
// Line masking

const maskLine = (text: string, context: NodeLineContext): string => {
  const line = maskUrls(text);
  const at = valueOffset(line, context);
  const kept = at < 0 ? line : `${line.slice(0, at)}${SECRET_MASK}`;
  return maskAnywhere(kept);
};

/** `line` as `maskSecretText` masks it, given where its secret value starts (`at`, in `line`). */
const maskedFrom = (line: string, at: number, context: NodeLineContext): string => {
  if (line.includes('://')) return maskLines(line, context);
  return maskAnywhere(at < 0 ? line : `${line.slice(0, at)}${SECRET_MASK}`);
};

const eachLine = (text: string, mask: (line: string) => string): string =>
  text.includes('\n') ? text.split('\n').map(mask).join('\n') : mask(text);

/** Each line of `text` masked as `maskSecretText` masks it, also for a node's id (`NodeLineContext`). */
const maskLines = (text: string, context: NodeLineContext): string => eachLine(text, (line) => maskLine(line, context));

/**
 * `text` with every secret masked, fail closed: on each line, everything
 * from the value of the first secret keyword to the end of the line is one
 * mask (`username admin password 0 ****`, `snmp-server community ****`);
 * hashes, encrypted blobs, URL passwords and XML secret elements are masked
 * anywhere. Text without a secret is returned unchanged.
 */
export const maskSecretText = (text: string, context: SecretLineContext = {}): string => maskLines(text, context);

const shown = (param: string): string => (param === '' || /\s/.test(param) ? `"${param}"` : param);

/**
 * A command's `params` up to `from`, then one mask for `params[from]` to the
 * end: the masked form of a line whose secret value starts at `params[from]`.
 * A parameter that holds whitespace (a quoted value) is shown in quotes.
 */
export const maskSecretParams = (params: readonly string[], from: number): string =>
  [...params.slice(0, from).map(shown), SECRET_MASK].join(' ');

// ---------------------------------------------------------------------------
// Secret words of a line

/** Characters that separate the pieces of a secret value. */
const PIECE_SPLIT = /[\s"'`\\;,{}[\]()<>=]+/;

/** ASCII character classes by code: 1 separates pieces (as `PIECE_SPLIT`), 2 is a name character (`[a-z0-9_-]`, lower case). */
const CHAR_CLASS: Uint8Array = (() => {
  const table = new Uint8Array(128);
  for (const c of ' \t\n\v\f\r"\'`\\;,{}[]()<>=') table[c.charCodeAt(0)] = 1;
  for (const c of 'abcdefghijklmnopqrstuvwxyz0123456789_-') table[c.charCodeAt(0)] = 2;
  return table;
})();
const isSeparatorAt = (text: string, i: number): boolean => {
  const code = text.charCodeAt(i);
  return code < 128 ? CHAR_CLASS[code] === 1 : /\s/.test(text[i] ?? '');
};
const isNameCharAt = (text: string, i: number): boolean => {
  const code = text.charCodeAt(i);
  return code < 128 && CHAR_CLASS[code] === 2;
};

/** Shortest piece of a secret value that is masked in free text (a 3-letter community counts, a 3-digit number does not). */
const MIN_PIECE = 3;
const MIN_NUMBER_PIECE = 4;

/** PEM armor (`-----BEGIN ENCRYPTED PRIVATE KEY-----`) around a key: its words are not the secret. */
const PEM_ARMOR = /-----(?:BEGIN|END)[A-Z0-9 ]*-----/g;

/**
 * Pieces never masked as secret values: the keywords themselves and
 * placeholders left by a sanitiser (`cak "secret"; ## SECRET-DATA`,
 * `<removed>`), which would otherwise mask every "secret" in a message.
 */
const isNotSecretPiece = (piece: string): boolean =>
  isKeyword(piece) ||
  ['key', 'community', 'passphrase', 'auth', 'priv', 'redacted', 'removed', 'hidden', 'sanitized', 'sanitised'].includes(piece) ||
  /^(?:x{3,}|\*+)$/.test(piece);

/**
 * A later word of a value that reads as an option (`port`, `hash2`, `v2c`,
 * `level-1`, `1812`, `10.1.1.1`, an ACL name `MGMT-ACL`): ASCII in one case
 * as written, so a mixed-case or punctuated word after the value is still
 * taken as part of the secret.
 */
const OPTION_WORD = /^(?:[a-z0-9][a-z0-9_.:/+-]*|[A-Z0-9][A-Z0-9_.:/+-]*)$/;

/** The value's quoting is unclear (an escaped or unbalanced quote, a `;`, `{` or `#` inside it): every word is secret. */
const isAmbiguousValue = (value: string): boolean => {
  const inner = value.replace(/[\s;{]+$/, '');
  return (
    inner.includes('\\') ||
    (inner.match(/"/g) ?? []).length % 2 === 1 ||
    (inner.match(/'/g) ?? []).length % 2 === 1 ||
    /[;{}#]/.test(inner.replace(/"[^"]*"|'[^']*'/g, ''))
  );
};

/**
 * Adds the pieces of `text` that are long enough to be masked. A storage
 * word (`simple`, `cipher`) counts only as the first word of a value, where
 * nothing followed it (`enable password simple`).
 */
const addPieces = (text: string, into: Set<string>, value: boolean, every = false): void => {
  addPiecesOf(text, into, value, every);
  // a parameter is the word without the quotes that open or close a string (`C-"x y"` prints `C-x y`)
  if (text.includes('"') || text.includes("'")) addPiecesOf(text.replace(/["']/g, ''), into, value, every);
};

/** `addPieces` of `text` as it is. */
const addPiecesOf = (text: string, into: Set<string>, value: boolean, every: boolean): void => {
  for (const p of text.split(PIECE_SPLIT)) {
    const piece = asciiLower(p);
    if (every) {
      // a word of a line password: masked whatever it looks like
      if (piece !== '') into.add(piece);
      continue;
    }
    if (piece.length < MIN_PIECE || into.has(piece) || (isNumber(piece) && piece.length < MIN_NUMBER_PIECE)) continue;
    if (isNotSecretPiece(piece) || (!value && STORAGE_WORDS.has(piece))) continue;
    into.add(piece);
  }
};

/**
 * The secret words of a line, lower case: each piece of the first word of
 * every secret value on it, and the later words of a value unless they read
 * as options (every word when the quoting is ambiguous). `whole`: a line
 * with no secret keyword of its own is all secret (it sits below a bare
 * secret keyword, or was cut from a secret's line). Returns where the
 * line's first secret value starts, as `secretValueOffset` (-1 when none).
 */
const secretPiecesOf = (line: string, context: NodeLineContext, whole: boolean, into: Set<string>): number => {
  if (line.includes('://')) {
    for (const m of line.matchAll(URL_PASSWORD)) addPieces(m[0].slice((m[1] ?? '').length, -1), into, true);
  }
  const at = readingPieces(line, context, whole, into, false);
  // a quote inside a word: also the reading where it opens a quoted string
  return hasQuoteInWord(line) ? earliest(at, readingPieces(line, context, whole, into, true)) : at;
};

/** `secretPiecesOf` in one reading of the line's quotes (`findValues`). */
const readingPieces = (line: string, context: NodeLineContext, whole: boolean, into: Set<string>, everyQuote: boolean): number => {
  const { tokens, values } = findValues(line, context, false, everyQuote);
  const firstValue = values[0];
  if (!firstValue) {
    if (whole) addPieces(line.replace(PEM_ARMOR, ' '), into, false);
    return -1;
  }
  const starts = byToken(values);
  const pem = line.includes('-----');
  const ambiguous = isAmbiguousValue(pem ? line.slice(firstValue.at).replace(PEM_ARMOR, ' ') : line.slice(firstValue.at));
  const setting = firstValue.setting;
  for (let i = firstValue.token; i < tokens.length; i++) {
    const token = tokens[i];
    if (!token) break;
    const value = starts.get(i);
    if (value?.shown) continue; // a default community name is the one word shown
    const text = line.slice(value ? value.at : token.start, token.end);
    const raw = pem ? text.replace(PEM_ARMOR, ' ') : text;
    if (value || ambiguous) {
      addPieces(raw, into, value !== undefined, value?.word === true);
      continue;
    }
    // `name=value` settings: the words after the value are other settings
    if (setting && raw.includes('=')) continue;
    const bare = raw.replace(/^["']|["';{]+$/g, '');
    if (!OPTION_WORD.test(bare)) addPieces(raw, into, false);
  }
  return maskStart(tokens, values);
};

/** A word that starts or ends with punctuation (`s3cret.`). */
const PUNCTUATION = /^[.:!?/]|[.:!?/]$/;

/**
 * `text` with every listed piece masked where it stands as a whole word
 * (between characters that separate words) or as a whole run of name
 * characters (`[a-z0-9_-]`). Linear in the text length.
 */
const maskPieces = (text: string, pieces: ReadonlySet<string>): string => maskSpans(text, pieceSpans(text, pieces));

/** `text` with each of `spans` (in order, not overlapping) replaced by the mask. */
const maskSpans = (text: string, spans: ReadonlyArray<readonly [number, number]>): string => {
  if (spans.length === 0) return text;
  let out = '';
  let last = 0;
  for (const [a, b] of spans) {
    out += text.slice(last, a) + SECRET_MASK;
    last = b;
  }
  return out + text.slice(last);
};

/** What `maskAnywhere` masks in `text`: each blob, with its storage word, and each secret XML element. */
const anywhereRanges = (text: string): Array<[number, number]> => {
  const out: Array<[number, number]> = [];
  if (BLOB_HINT.test(text)) for (const re of BLOBS) for (const m of text.matchAll(re)) out.push([m.index, m.index + m[0].length]);
  if (text.includes('</')) {
    for (const m of text.matchAll(XML_SECRET)) if (isXmlSecret(m[1] ?? '', m[3] ?? '')) out.push([m.index, m.index + m[0].length]);
  }
  return out;
};

/**
 * `maskPieces`, but a piece that stands inside a blob or a secret XML element is left to
 * `maskAnywhere`, which runs after: masking part of it first would break the pattern that masks it
 * whole (`<phash>a="b</phash>` would show `b`). The part of a piece outside one is still masked.
 */
const maskPiecesBeforeAnywhere = (text: string, pieces: ReadonlySet<string>): string => {
  const spans = pieceSpans(text, pieces);
  if (spans.length === 0) return text;
  const ranges = anywhereRanges(text);
  if (ranges.length === 0) return maskSpans(text, spans);
  const inRange = new Uint8Array(text.length);
  for (const [a, b] of ranges) inRange.fill(1, a, b);
  const kept: Array<[number, number]> = [];
  for (const [a, b] of spans) {
    // the parts of the span outside every range
    let from = -1;
    for (let i = a; i <= b; i++) {
      if (i < b && inRange[i] === 0) {
        if (from < 0) from = i;
      } else if (from >= 0) {
        kept.push([from, i]);
        from = -1;
      }
    }
  }
  return maskSpans(text, kept);
};

/** Where `maskPieces` masks `text`: ranges in order, not overlapping. */
const pieceSpans = (text: string, pieces: ReadonlySet<string>): Array<[number, number]> => {
  if (pieces.size === 0 || text === '') return [];
  const lower = asciiLower(text);
  const spans: Array<[number, number]> = [];
  let s = 0;
  while (s < lower.length) {
    while (s < lower.length && isSeparatorAt(lower, s)) s++;
    if (s >= lower.length) break;
    let e = s;
    let name = true;
    while (e < lower.length && !isSeparatorAt(lower, e)) {
      if (name && !isNameCharAt(lower, e)) name = false;
      e++;
    }
    const segment = lower.slice(s, e);
    if (pieces.has(segment)) {
      spans.push([s, e]);
      s = e;
      continue;
    }
    if (name) {
      // A word of name characters only: it is its own single run
      s = e;
      continue;
    }
    const trimmed = PUNCTUATION.test(segment) ? segment.replace(/^[.:!?/]+|[.:!?/]+$/g, '') : segment;
    if (trimmed !== segment && trimmed !== '' && pieces.has(trimmed)) {
      const at = s + segment.indexOf(trimmed);
      spans.push([at, at + trimmed.length]);
    } else {
      // Each part of a word of values joined with `|`, else the runs of name characters inside it
      // (`community s3cret.` -> `s3cret`)
      let p = s;
      while (p < e) {
        let end = p;
        while (end < e && lower.charCodeAt(end) !== 124) end++;
        if (end > p && end - p < e - s && pieces.has(lower.slice(p, end))) {
          spans.push([p, end]);
        } else {
          let r = p;
          while (r < end) {
            while (r < end && !isNameCharAt(lower, r)) r++;
            let q = r;
            while (q < end && isNameCharAt(lower, q)) q++;
            if (q > r && pieces.has(lower.slice(r, q))) spans.push([r, q]);
            r = q;
          }
        }
        p = end + 1;
      }
    }
    s = e;
  }
  return spans;
};

/** Whether the text inside a quoted string is made only of `pieces` (ignoring case). */
const isPiecesOnly = (text: string, pieces: ReadonlySet<string>): boolean => {
  const inner = asciiLower(text);
  const words = inner.split(PIECE_SPLIT).filter((w) => w !== '');
  return pieces.has(inner) || (words.length > 0 && words.every((w) => pieces.has(w)));
};

/**
 * `text` with the pieces inside its quoted strings masked: a quoted string
 * made only of `pieces` (ignoring case) is masked whole inside its quotes,
 * and in any other a piece is masked where it stands as a word. A quote
 * inside a word (`19"`, `l'admin`) can shift which quotes pair up, so the
 * strings are read every way at once, on the text as given: each one the
 * line lexer reads, and the text between each two neighbouring quotes of one
 * kind on one line. The quotes stay.
 */
const maskQuotedPieces = (text: string, pieces: ReadonlySet<string>): string => {
  if (pieces.size === 0) return text;
  const masked = new Uint8Array(text.length);
  let any = false;
  const consider = (start: number, end: number): void => {
    // `start` and `end` are the offsets of the two quotes
    if (end - start < 2) return;
    const inside = text.slice(start + 1, end);
    if (isPiecesOnly(inside, pieces)) {
      masked.fill(1, start + 1, end);
      any = true;
      return;
    }
    for (const [a, b] of pieceSpans(inside, pieces)) {
      masked.fill(1, start + 1 + a, start + 1 + b);
      any = true;
    }
  };
  for (const { start, end } of quotedStrings(text)) consider(start, end - 1);
  let lastDouble = -1;
  let lastSingle = -1;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 10 || c === 13) {
      lastDouble = -1;
      lastSingle = -1;
    } else if (c === 34) {
      if (lastDouble >= 0) consider(lastDouble, i);
      lastDouble = i;
    } else if (c === 39) {
      if (lastSingle >= 0) consider(lastSingle, i);
      lastSingle = i;
    }
  }
  if (!any) return text;
  let out = '';
  let at = 0;
  for (let i = 0; i < text.length; i++) {
    if (masked[i] !== 1 || (i > 0 && masked[i - 1] === 1)) continue;
    let end = i;
    while (end < text.length && masked[end] === 1) end++;
    out += `${text.slice(at, i)}${SECRET_MASK}`;
    at = end;
  }
  return out + text.slice(at);
};

/**
 * `text` with the secret words of each of its lines masked and everything
 * else kept (`snmp-server community **** RO 99`): the first word of each
 * secret value, later words unless they read as options, and blobs. Used
 * where two lines that differ only outside their secret must stay apart,
 * such as SARIF fingerprints; `maskSecretText` is the fail-closed form.
 */
export const maskSecretWords = (text: string, context: SecretLineContext = {}): string =>
  eachLine(text, (line) => {
    const pieces = new Set<string>();
    secretPiecesOf(line, context, false, pieces);
    return maskAnywhere(maskPiecesBeforeAnywhere(maskUrls(line), pieces));
  });

// ---------------------------------------------------------------------------
// Secret spans

/** What a secret span holds. */
export type SecretSpanKind = 'value' | 'community' | 'blob' | 'url-password' | 'xml';

/**
 * Offsets in `line`; the span excludes surrounding quotes, a trailing `;` or `{`, and a `name=` prefix.
 * Kind: 'url-password' and 'xml' by where the value was found; else 'blob' when the value matches one of
 * BLOBS (the storage word such as `7` or `ENC` stays outside the span); else 'community' for an SNMP
 * community; else 'value'.
 */
export interface SecretSpan {
  start: number;
  end: number;
  kind: SecretSpanKind;
  /**
   * The span is a word of a line password, or the value of a keyword as it was read before the current
   * rules: a small number there is the secret, not a key number.
   */
  earlier?: true;
}

/** Anchored copies of the constant `BLOBS`: a value that is one blob, whole. */
const WHOLE_BLOBS: readonly RegExp[] = BLOBS.map((re) => new RegExp(`^(?:${re.source})$`));

/**
 * True when `text` is one blob, whole (`$9$...`, `%^%#...`, `-AQ==...`, `0x...`): the config sanitiser
 * keeps the scheme of such a value whatever its span kind.
 * @internal
 */
export const isBlobText = (text: string): boolean => WHOLE_BLOBS.some((re) => re.test(text));

/** The storage word a blob pattern starts with (`ENC <base64>`, `7 <hex>`); it is not part of the secret. */
const BLOB_STORAGE_WORD = /^(?:ENC|7)\s+/;

/**
 * The value at `start`..`end` is one blob: alone (`$9$...`, `%^%#...`), or
 * with the storage word before it (`ENC <base64>`, `7 <hex>`), which starts
 * at `before`.
 */
const isBlobValue = (line: string, start: number, end: number, before: number): boolean => {
  const text = line.slice(start, end);
  if (WHOLE_BLOBS.some((re) => re.test(text))) return true;
  return before >= 0 && before < start && WHOLE_BLOBS.some((re) => re.test(line.slice(before, end)));
};

const isQuoteCode = (c: number): boolean => c === 34 || c === 39;
const isSpaceCode = (c: number): boolean => c === 32 || (c >= 9 && c <= 13);

/** `start`..`end` holds a character other than braces, `;`, whitespace and quotes: a brace-only word is structure, not a secret. */
const hasSecretText = (line: string, start: number, end: number): boolean => {
  for (let i = start; i < end; i++) {
    const c = line.charCodeAt(i);
    if (c !== 123 && c !== 125 && c !== 59 && !isSpaceCode(c) && !isQuoteCode(c)) return true;
  }
  return false;
};

/**
 * The parts of `start`..`end` that are a secret: without a leading quote and
 * trailing quotes, `;` or `{` (as `secretPiecesOf` reads a word), and
 * without PEM armour, which is not the secret. None when only braces, `;`,
 * whitespace and quotes are left (`}` in a one-line brace document).
 */
const innerParts = (line: string, start: number, end: number): Array<[number, number]> => {
  let s = start;
  let e = end;
  while (e > s && (isQuoteCode(line.charCodeAt(e - 1)) || line.charCodeAt(e - 1) === 59 || line.charCodeAt(e - 1) === 123)) e--;
  if (s < e && isQuoteCode(line.charCodeAt(s))) s++;
  if (!hasSecretText(line, s, e)) return [];
  const text = line.slice(s, e);
  if (!text.includes('-----')) return [[s, e]];
  const parts: Array<[number, number]> = [];
  let from = 0;
  const keep = (a: number, b: number): void => {
    while (a < b && (isSpaceCode(text.charCodeAt(a)) || isQuoteCode(text.charCodeAt(a)))) a++;
    while (b > a && (isSpaceCode(text.charCodeAt(b - 1)) || isQuoteCode(text.charCodeAt(b - 1)))) b--;
    if (hasSecretText(text, a, b)) parts.push([s + a, s + b]);
  };
  for (const m of text.matchAll(PEM_ARMOR)) {
    keep(from, m.index);
    from = m.index + m[0].length;
  }
  keep(from, text.length);
  return parts;
};

/**
 * Index of the token that starts the Junos marker `## SECRET-DATA` (any case)
 * when it ends the line after a word ending in `;` (`"$9$..."; ## SECRET-DATA`),
 * past the token `from`. `tokens.length` when the line has no such marker: any
 * other `##` text stays part of the value.
 */
const secretDataMarkerAt = (line: string, tokens: readonly Token[], from: number): number => {
  const k = tokens.length - 2;
  const before = tokens[k - 1];
  if (k <= from || !before || line.charCodeAt(before.end - 1) !== 59) return tokens.length;
  const hashes = tokens[k];
  const marker = tokens[k + 1];
  if (!hashes || !marker || line.slice(hashes.start, hashes.end) !== '##' || line.slice(marker.start, marker.end).toLowerCase() !== 'secret-data') {
    return tokens.length;
  }
  return k;
};

/**
 * Spans of the keyword values of a line, word by word, as `secretPiecesOf`
 * finds them: the first word of each value, and the later words unless they
 * read as options (every word when the quoting is ambiguous). Unlike message
 * masking, no word is let through for looking like a keyword or placeholder.
 */
const valueSpans = (line: string, context: SecretLineContext): SecretSpan[] => {
  if (!hasQuoteInWord(line)) return readingSpans(line, context, false);
  // a quote inside a word: also the reading where it opens a quoted string (`joinSpans` joins the overlaps)
  return [...readingSpans(line, context, false), ...readingSpans(line, context, true)].sort((a, b) => a.start - b.start);
};

/** `valueSpans` in one reading of the line's quotes (`findValues`). */
const readingSpans = (line: string, context: SecretLineContext, everyQuote: boolean): SecretSpan[] => {
  const { tokens, values } = findValues(line, context, false, everyQuote);
  const first = values[0];
  if (!first) return [];
  const starts = byToken(values);
  // The Junos `## SECRET-DATA` marker is not part of the value: it would make the quoting look ambiguous
  const comment = secretDataMarkerAt(line, tokens, first.token);
  const head = line.slice(first.at, tokens[comment]?.start ?? line.length);
  const ambiguous = isAmbiguousValue(head.includes('-----') ? head.replace(PEM_ARMOR, ' ') : head);
  const spans: SecretSpan[] = [];
  let owner = first;
  for (let i = first.token; i < tokens.length; i++) {
    const token = tokens[i];
    if (!token) break;
    const value = starts.get(i);
    if (value) {
      owner = value;
      if (value.shown) continue; // a default community name is the one word shown
    } else if (i >= comment) {
      continue;
    } else if (!ambiguous) {
      // `name=value` settings: the words after the value are other settings
      if (first.setting && line.slice(token.start, token.end).includes('=')) continue;
      const bare = line.slice(token.start, token.end).replace(/^["']|["';{]+$/g, '');
      if (OPTION_WORD.test(bare)) continue;
    }
    const before = tokens[i - 1]?.start ?? -1;
    for (const [start, end] of innerParts(line, value ? value.at : token.start, token.end)) {
      const kind: SecretSpanKind = isBlobValue(line, start, end, before) ? 'blob' : owner.community ? 'community' : 'value';
      if (value?.earlier) spans.push({ start, end, kind, earlier: true });
      else spans.push({ start, end, kind });
    }
  }
  return spans;
};

/** Spans of the blobs of a line (`BLOBS`), wherever they stand, without a storage word they start with. */
/**
 * Adds the blobs of `line` (`BLOBS`, without the storage word they start
 * with) and the text of its secret XML elements to `into`: a message may
 * print a blob apart from its `7` or `ENC`, or part of an element apart from
 * its tags, where the patterns no longer see it.
 */
const blobPieces = (line: string, into: Set<string>): void => {
  for (const span of blobSpans(line)) addPieces(line.slice(span.start, span.end), into, true);
  for (const span of xmlSpans(line)) addPieces(line.slice(span.start, span.end), into, true);
};

const blobSpans = (line: string): SecretSpan[] => {
  if (!BLOB_HINT.test(line)) return [];
  const spans: SecretSpan[] = [];
  for (const re of BLOBS) {
    for (const m of line.matchAll(re)) {
      const word = BLOB_STORAGE_WORD.exec(m[0]);
      spans.push({ start: m.index + (word ? word[0].length : 0), end: m.index + m[0].length, kind: 'blob' });
    }
  }
  return spans;
};

/** Spans of URL passwords (`ftp://user:<pw>@host`). */
const urlSpans = (line: string): SecretSpan[] => {
  if (!line.includes('://')) return [];
  const spans: SecretSpan[] = [];
  for (const m of line.matchAll(URL_PASSWORD)) {
    const start = m.index + (m[1] ?? '').length;
    const end = m.index + m[0].length - 1; // before the `@`
    if (end > start) spans.push({ start, end, kind: 'url-password' });
  }
  return spans;
};

const CDATA_OPEN = '<![CDATA[';
const CDATA_CLOSE = ']]>';

/** Spans of the text of XML secret elements (`<phash>...</phash>`), inside a CDATA section, without surrounding whitespace. */
const xmlSpans = (line: string): SecretSpan[] => {
  if (!line.includes('</')) return [];
  const spans: SecretSpan[] = [];
  for (const m of line.matchAll(XML_SECRET)) {
    const name = m[1] ?? '';
    const inner = m[3] ?? '';
    if (!isXmlSecret(name, inner)) continue;
    let start = m.index + 1 + name.length + (m[2] ?? '').length + 1;
    let end = start + inner.length;
    if (inner.startsWith(CDATA_OPEN) && inner.endsWith(CDATA_CLOSE)) {
      start += CDATA_OPEN.length;
      end -= CDATA_CLOSE.length;
    }
    while (start < end && isSpaceCode(line.charCodeAt(start))) start++;
    while (end > start && isSpaceCode(line.charCodeAt(end - 1))) end--;
    if (end > start) spans.push({ start, end, kind: 'xml' });
  }
  return spans;
};

/**
 * `spans` sorted by start, without a span that overlaps one of `kept`
 * (sorted, not overlapping) or one before it in `spans`: the span found
 * first wins.
 */
const withoutOverlaps = (spans: readonly SecretSpan[], kept: readonly SecretSpan[]): SecretSpan[] => {
  const out: SecretSpan[] = [];
  let k = 0;
  let lastEnd = -1;
  for (const span of [...spans].sort((a, b) => a.start - b.start)) {
    while (k < kept.length && (kept[k]?.end ?? 0) <= span.start) k++;
    const next = kept[k];
    if ((next && next.start < span.end) || span.start < lastEnd) continue;
    out.push(span);
    lastEnd = span.end;
  }
  return out;
};

/**
 * Value spans joined with the URL and XML spans they overlap: one span over
 * all of them, with the kind of a span that covers it all (the whole value
 * word holding a URL), else of the URL or XML span. Both lists are sorted
 * and do not overlap.
 */
const joinSpans = (found: readonly SecretSpan[], values: readonly SecretSpan[]): SecretSpan[] => {
  const out: SecretSpan[] = [];
  let group: SecretSpan[] = [];
  let end = -1;
  const close = (): void => {
    const head = group[0];
    if (!head) return;
    const start = head.start;
    const kind = (group.find((s) => s.start === start && s.end === end) ?? group.find((s) => s.kind === 'url-password' || s.kind === 'xml') ?? head).kind;
    if (group.some((s) => s.earlier)) out.push({ start, end, kind, earlier: true });
    else out.push({ start, end, kind });
  };
  for (const span of [...values, ...found].sort((a, b) => a.start - b.start)) {
    if (group.length > 0 && span.start < end) {
      group.push(span);
      end = Math.max(end, span.end);
      continue;
    }
    close();
    group = [span];
    end = span.end;
  }
  close();
  return out;
};

/**
 * Every secret of a line, in line order, not overlapping: the words of each
 * keyword value (by the same tables as `maskSecretWords`, word by word, with
 * the options between and after them kept), URL passwords, XML secret
 * elements and blobs anywhere. A trailing Junos `## SECRET-DATA` marker
 * after a `;` is not part of a value. `context` as for `maskSecretText`.
 */
export const secretSpans = (line: string, context: SecretLineContext = {}): SecretSpan[] => spansWith(line, valueSpans(line, context));

/** `secretSpans` with the keyword values `values`. */
const spansWith = (line: string, values: readonly SecretSpan[]): SecretSpan[] => {
  const found = withoutOverlaps([...urlSpans(line), ...xmlSpans(line)], []);
  const spans = joinSpans(found, values);
  const blobs = withoutOverlaps(blobSpans(line), spans);
  return blobs.length === 0 ? spans : [...spans, ...blobs].sort((a, b) => a.start - b.start);
};

/**
 * One reading of the quotes of a line: how it splits into words, and the
 * secret spans found that way. The config sanitiser reads a line that holds
 * a quote inside a word (`l'admin`) both ways and keeps what either finds.
 * @internal
 */
export interface QuoteReading {
  words: Tokenizer;
  spans: (line: string, context?: SecretLineContext) => SecretSpan[];
}

/** Both readings at once: `tokenize` and `secretSpans`. @internal */
export const BOTH_READINGS: QuoteReading = { words: tokenize, spans: secretSpans };

/** A quote inside a word is a character of the word, as the line lexer reads it. @internal */
export const LEXER_READING: QuoteReading = {
  words: tokenize,
  spans: (line, context = {}) => spansWith(line, readingSpans(line, context, false)),
};

/** Every quote outside a quoted string opens one, also a quote inside a word. @internal */
export const EVERY_QUOTE_READING: QuoteReading = {
  words: tokenizeOpeningEveryQuote,
  spans: (line, context = {}) => spansWith(line, readingSpans(line, context, true)),
};

// ---------------------------------------------------------------------------
// Results

/** Whether a node sits in an SNMP section and whether all of it is a secret value. */
interface NodeScope {
  snmp: boolean;
  whole: boolean;
  /** Inside a section (`SecretLineContext.nested`). */
  nested: boolean;
}

const SNMP_SECTION = /(?:^|[\s/])snmp/i;

/**
 * Sections whose body holds a line password (`line vty 0 4` > `password <v>`). In a file that is not
 * indented a parser that nests by indentation (NX-OS) may leave the password at top level, so every
 * top-level statement after one is taken as nested: a password policy or user-level word after it
 * is masked (fail closed).
 */
const LINE_SECTION = /^(?:line\s|management\s+console\b)/i;

const contextOf = (scope: NodeScope | undefined): SecretLineContext => {
  if (!scope) return {};
  return scope.snmp ? { snmp: true, nested: scope.nested } : { nested: scope.nested };
};

/**
 * The context of a node's id: as `contextOf`, and whether the node is all part of another secret's value.
 * The node's source line is read with `contextOf`: there the first community stands in its own place.
 */
const idContextOf = (scope: NodeScope | undefined): NodeLineContext => (scope?.whole ? { ...contextOf(scope), whole: true } : contextOf(scope));

/** XML (PAN-OS): a node's raw text may be a whole one-line document, so only its id is its line. */
const isXmlText = (raw: string): boolean => raw.trimStart().startsWith('<');

/**
 * Visits every node with its scope: whether it sits in an SNMP section, and
 * whether all of it is part of a secret value (below a bare secret keyword,
 * or cut from the source line of a secret's value).
 */
const walkSecretScopes = (nodes: readonly ConfigNode[], visit: (node: ConfigNode, scope: NodeScope) => void): void => {
  const walk = (list: readonly ConfigNode[], snmp: boolean, whole: boolean, nested: boolean): void => {
    /** A top-level `line vty` was seen: the statements after it may be its body. */
    let afterLine = false;
    for (const node of list) {
      const inSnmp = snmp || (node.type !== 'comment' && SNMP_SECTION.test(node.id));
      const here = nested || afterLine;
      visit(node, { snmp: inSnmp, whole, nested: here });
      if (!nested && node.type !== 'comment' && LINE_SECTION.test(node.id)) afterLine = true;
      if (node.children.length === 0) continue;
      // Children of a real node sit inside a section; the virtual root's are top level
      const below = here || node.type !== 'virtual_root';
      if (node.type === 'comment') {
        walk(node.children, inSnmp, false, below);
      } else if (whole || isBareKeyword(node.id, inSnmp)) {
        // `secret {` > `<value>`
        walk(node.children, inSnmp, true, below);
      } else if (node.loc && hasValue(node.id, contextOf({ snmp: inSnmp, whole, nested: here }))) {
        // Children cut from the section's own source line belong to its value (SR OS `secret "a" {` > `b"`),
        // also after a default community name (Junos `set snmp community public` > `authorization read-only`)
        const line = node.loc.startLine;
        for (const child of node.children) walk([child], inSnmp, child.loc?.startLine === line, below);
      } else {
        walk(node.children, inSnmp, false, below);
      }
    }
  };
  walk(nodes, false, false, false);
};

/**
 * Per 0-based source line: whether it sits in an SNMP section, and whether
 * the whole line is a secret value (below a bare secret keyword). A line is
 * keyed by the nodes that start on it; when several do (a one-line brace
 * document, SR OS lines cut into nodes), it is in an SNMP section when any of
 * them is, and a whole secret value only when all of them are.
 */
export const lineSecretContexts = (nodes: readonly ConfigNode[]): Map<number, { snmp: boolean; whole: boolean }> => {
  const lines = new Map<number, { snmp: boolean; whole: boolean }>();
  walkSecretScopes(nodes, (node, scope) => {
    if (node.type === 'virtual_root' || !node.loc) return;
    const at = lines.get(node.loc.startLine);
    if (at) {
      at.snmp ||= scope.snmp;
      at.whole &&= scope.whole;
    } else {
      lines.set(node.loc.startLine, { snmp: scope.snmp, whole: scope.whole });
    }
  });
  return lines;
};

/**
 * The 0-based source lines that sit inside a section (`SecretLineContext.nested`), as the result masker
 * reads them: a line is nested when any node that starts on it is.
 */
export const nestedSecretLines = (nodes: readonly ConfigNode[]): Set<number> => {
  const lines = new Set<number>();
  walkSecretScopes(nodes, (node, scope) => {
    if (node.type !== 'virtual_root' && node.loc && scope.nested) lines.add(node.loc.startLine);
  });
  return lines;
};

/** Unmasked messages of masked results, for suppression matching only (never printed). */
const unmaskedMessages = new WeakMap<RuleResult, string>();

/**
 * The message a result had before masking. Suppressions match on it, so a
 * suppression written against a message keeps working.
 * @internal
 */
export const unmaskedMessageOf = (result: RuleResult): string => unmaskedMessages.get(result) ?? result.message;

/**
 * Masks the results of one run. Each result is masked by the secret values
 * of the lines it reports on: the node the rule checked, the nodes that
 * start on the result's line and its node id. Built once per run; the AST is
 * walked on first use.
 * @internal
 */
export class ResultMasker {
  private scopes: WeakMap<ConfigNode, NodeScope> | undefined;
  private byLine: Map<number, ConfigNode[]> | undefined;
  private readonly piecesByNode = new WeakMap<ConfigNode, ReadonlySet<string>>();
  /** A node's id masked as `maskSecretText` masks it, worked out with its pieces. */
  private readonly maskedIds = new WeakMap<ConfigNode, string>();
  /** Secret words of a section's descendants. */
  private readonly piecesBelow = new WeakMap<ConfigNode, ReadonlySet<string>>();

  constructor(private readonly nodes: readonly ConfigNode[]) {}

  /** Records every node's scope, and the nodes that start on each line. */
  private index(): void {
    const scopes = new WeakMap<ConfigNode, NodeScope>();
    const byLine = new Map<number, ConfigNode[]>();
    walkSecretScopes(this.nodes, (node, scope) => {
      scopes.set(node, scope);
      if (node.type !== 'virtual_root' && node.loc) {
        const at = byLine.get(node.loc.startLine);
        if (at) at.push(node);
        else byLine.set(node.loc.startLine, [node]);
      }
    });
    this.scopes = scopes;
    this.byLine = byLine;
  }

  private scopeOf(node: ConfigNode): NodeScope | undefined {
    if (!this.scopes) this.index();
    return this.scopes?.get(node);
  }

  private nodesOnLine(line: number): readonly ConfigNode[] {
    if (!this.byLine) this.index();
    return this.byLine?.get(line) ?? [];
  }

  /** Secret words of a node's own line (its id and raw text). */
  private piecesOf(node: ConfigNode): ReadonlySet<string> {
    const cached = this.piecesByNode.get(node);
    if (cached) return cached;
    const pieces = new Set<string>();
    const scope = this.scopeOf(node);
    if (node.type !== 'virtual_root') {
      const context = contextOf(scope);
      const idContext = idContextOf(scope);
      const whole = scope?.whole ?? false;
      const at = secretPiecesOf(node.id, idContext, whole, pieces);
      this.maskedIds.set(node, maskedFrom(node.id, at, idContext));
      blobPieces(node.id, pieces);
      const raw = node.rawText;
      if (raw.trim() !== node.id && !isXmlText(raw)) {
        for (const line of raw.split('\n')) {
          secretPiecesOf(line, context, whole, pieces);
          blobPieces(line, pieces);
        }
      }
    }
    this.piecesByNode.set(node, pieces);
    return pieces;
  }

  /** Secret words of every line below a section. */
  private descendantPieces(node: ConfigNode): ReadonlySet<string> {
    const cached = this.piecesBelow.get(node);
    if (cached) return cached;
    const pieces = new Set<string>();
    for (const child of node.children) {
      for (const p of this.piecesOf(child)) pieces.add(p);
      if (child.children.length > 0) for (const p of this.descendantPieces(child)) pieces.add(p);
    }
    this.piecesBelow.set(node, pieces);
    return pieces;
  }

  /** `node.id` as `maskSecretText` masks it, then its secret words. */
  private maskedIdOf(node: ConfigNode): string {
    const pieces = this.piecesOf(node);
    const id = this.maskedIds.get(node) ?? maskSecretText(node.id, contextOf(this.scopeOf(node)));
    return maskPieces(id, pieces);
  }

  /** Masks text of the engine's logs about `node` (its id, an error's message and stack). */
  maskForNode(node: ConfigNode, text: string): string {
    if (text === node.id) return this.maskedIdOf(node);
    const context = contextOf(this.scopeOf(node));
    return maskAnywhere(maskPieces(maskSecretText(text, context), this.piecesOf(node)));
  }

  /** `result` (produced by checking `node`) with its message, nodeId and remediation masked; a new object when anything changed. */
  mask(result: RuleResult, node: ConfigNode): RuleResult {
    let pieces: Set<string> | undefined;
    const add = (more: ReadonlySet<string>): void => {
      if (more.size === 0) return;
      pieces ??= new Set();
      for (const p of more) pieces.add(p);
    };
    add(this.piecesOf(node));
    /** The node whose id is the result's nodeId. */
    let idNode: ConfigNode | undefined = result.nodeId === node.id ? node : undefined;
    const line = result.loc?.startLine;
    if (line !== undefined && line !== node.loc?.startLine) {
      for (const other of this.nodesOnLine(line)) {
        add(this.piecesOf(other));
        if (!idNode && other.id === result.nodeId) idNode = other;
      }
    }
    let ownId: string | undefined;
    if (!idNode && typeof result.nodeId === 'string') {
      const own = new Set<string>();
      const context = contextOf(this.scopeOf(node));
      const at = secretPiecesOf(result.nodeId, context, false, own);
      ownId = maskedFrom(result.nodeId, at, context);
      add(own);
    }
    const all: ReadonlySet<string> = pieces ?? new Set();
    // A rule that judges a section may quote a value from a line below it ("community "public" is a default")
    const below = node.type !== 'virtual_root' && node.children.length > 0 ? node : undefined;
    const quoted = (value: string): string =>
      below && /["']/.test(value) ? maskQuotedPieces(value, this.descendantPieces(below)) : value;
    const text = (value: string): string => maskAnywhere(quoted(maskPieces(maskUrls(value), all)));
    const message = typeof result.message === 'string' ? text(result.message) : result.message;
    const nodeId =
      typeof result.nodeId !== 'string'
        ? result.nodeId
        : maskPieces(idNode ? (this.maskedIds.get(idNode) ?? maskSecretText(idNode.id, contextOf(this.scopeOf(idNode)))) : (ownId ?? ''), all);
    const remediation =
      typeof result.remediation !== 'string' ? result.remediation : result.remediation === result.message ? message : text(result.remediation);
    if (message === result.message && nodeId === result.nodeId && remediation === result.remediation) return result;
    const masked: RuleResult = { ...result, message, nodeId };
    if (remediation !== undefined) masked.remediation = remediation;
    if (message !== result.message) unmaskedMessages.set(masked, unmaskedMessageOf(result));
    return masked;
  }
}

/** A thrown value as text, each of its strings masked (an object is written as JSON). */
const stringify = (value: unknown, mask: (text: string) => string): string => {
  if (typeof value === 'string') return value;
  try {
    const json = JSON.stringify(value, (_key, v: unknown) => (typeof v === 'string' ? mask(v) : v));
    if (typeof json === 'string') return json;
  } catch {
    // a cycle or a throwing toJSON: fall back to String()
  }
  try {
    return String(value);
  } catch {
    return '[unprintable value]';
  }
};

/**
 * An error with its message and stack masked, for engine logs. A thrown
 * value that is not an `Error` (an object, a string) is turned into text and
 * masked; `null` and `undefined` are passed on as they are.
 */
export const maskError = (error: unknown, mask: (text: string) => string): unknown => {
  if (error === null || error === undefined) return error;
  if (!(error instanceof Error)) return mask(stringify(error, mask));
  const copy = new Error(mask(error.message));
  copy.name = error.name;
  if (error.stack !== undefined) copy.stack = mask(error.stack);
  return copy;
};
