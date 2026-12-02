// packages/core/src/engine/secretMask.ts
//
// Engine-wide secret masking (gecko#85). Every result of every rule leaves
// the engine with its message and nodeId masked, so a rule that is not
// secret aware cannot print a key, password or SNMP community (CWE-532).
//
// Two layers, both fail closed:
//
// - `maskSecretText` masks a configuration line: once a secret keyword
//   (password, secret, key ..., SNMP community, of any supported vendor) is
//   found, everything from its value to the end of the line is replaced by
//   one mask. Only storage type words right after the keyword (`0`, `7`,
//   `sha512`, `cipher`, `simple` ...) stay visible, and only while a value
//   follows them. Hashes, encrypted blobs (`$9$...`, `ENC ...`), URL
//   passwords and XML secret elements are masked anywhere. It is applied to node ids, engine logs and the source
//   line text that SARIF fingerprints hash.
// - `SecretRedactor` masks free text (rule messages): it collects the secret
//   values of the configuration being scanned (the words `maskSecretText`
//   masks, plus SNMP communities that only their section names) and masks
//   every occurrence of them, so prose such as "Enable secret check passed"
//   keeps its words.

import type { ConfigNode } from '../types/ConfigNode';
import type { RuleResult } from '../types/IRule';

/** Replaces a secret value in messages and node ids. */
export const SECRET_MASK = '****';

// ---------------------------------------------------------------------------
// Tokens

interface Token {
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
 * Splits a line like the parser's `parseParameters`: whitespace separates
 * words, a quote (`"` or `'`) groups words up to the same quote, with no
 * escapes. Each token keeps its offsets in the line.
 */
const tokenize = (line: string): Token[] => {
  const tokens: Token[] = [];
  let start = -1;
  let quote = 0;
  let quoted = false;
  const push = (end: number): void => {
    let word = line.slice(start, end).toLowerCase();
    if (quoted || word.includes('"') || word.includes("'")) word = word.replace(/["']/g, '');
    const last = word.charCodeAt(word.length - 1);
    if (last === 59 || last === 123) word = word.replace(/[;{]+$/, ''); // `;` or `{`
    tokens.push({ start, end, word, quoted });
    start = -1;
  };
  for (let i = 0; i < line.length; i++) {
    const c = line.charCodeAt(i);
    if (quote !== 0) {
      if (c === quote) quote = 0;
      continue;
    }
    // space, tab, line feed, vertical tab, form feed, carriage return
    if (c === 32 || (c >= 9 && c <= 13)) {
      if (start >= 0) push(i);
      continue;
    }
    const isQuote = c === 34 || c === 39; // `"` or `'`
    if (start < 0) {
      start = i;
      quoted = isQuote;
    }
    if (isQuote) quote = c;
  }
  if (start >= 0) push(line.length);
  return tokens;
};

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

/** Words after `key` that name something other than a secret (`key chain K`, `crypto key generate`). */
const KEY_NOT_SECRET: ReadonlySet<string> = new Set(['chain', 'generate', 'zeroize', 'import', 'export', 'storage', 'pubkey', 'rsa', 'ec']);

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
 */
export interface SecretLineContext {
  snmp?: boolean;
}

/** RouterOS verbs: `/snmp community add name=<v>` names the community with `name=`. */
const ROUTEROS_VERBS: ReadonlySet<string> = new Set(['add', 'set', 'edit']);

/** One line being scanned: its tokens and facts worked out once. */
interface LineScan {
  tokens: readonly Token[];
  snmp: boolean | undefined;
  /** The line has an `snmp...` word (worked out on first use). */
  snmpLine?: boolean;
}

const hasSnmpWord = (scan: LineScan): boolean => (scan.snmpLine ??= scan.tokens.some((t) => isSnmpWord(t.word)));

/** Words with an argument that may sit before a value: `level 15`, `user-name x`, `address <ip>` (`pre-shared-key address <ip> key <v>`), `type <alg>`. */
const SKIP_PAIRS: ReadonlySet<string> = new Set(['level', 'user-name', 'address', 'hostname', 'type']);

/** Words that may sit before any value: a chained `key`/`value` (`pre-shared-key key <v>`, `type md5 value <v>`). */
const SKIP_ALWAYS: ReadonlySet<string> = new Set(['key', 'value']);
/** AOS-Switch `password manager|operator|port-access [user-name U] plaintext <v>`. */
const SKIP_AOS_PASSWORD: ReadonlySet<string> = new Set([...SKIP_ALWAYS, 'manager', 'operator', 'port-access']);
/** IKEv2 `pre-shared-key local|remote <v>`. */
const SKIP_IKE: ReadonlySet<string> = new Set([...SKIP_ALWAYS, 'local', 'remote']);
/** Huawei VRP `snmp-agent community read|write [cipher] <v>`. */
const SKIP_VRP_COMMUNITY: ReadonlySet<string> = new Set([...SKIP_ALWAYS, 'read', 'write']);
/** `standby 1 authentication text <v>`, NX-OS `authentication text <v>`. */
const SKIP_TEXT: ReadonlySet<string> = new Set([...SKIP_ALWAYS, 'text']);
const SKIP_NONE: ReadonlySet<string> = new Set();

/**
 * Index of the token where the secret value starts, after the keyword at
 * `i` and its storage words; -1 when `tokens[i]` does not start a secret.
 */
const valueAfter = (scan: LineScan, i: number): number => {
  const { tokens, snmp } = scan;
  const word = tokens[i]?.word ?? '';
  const next = tokens[i + 1];
  if (!next) return -1;
  const nextWord = next.word;
  const first = tokens[0]?.word ?? '';
  let from: number;
  let skip: ReadonlySet<string> = SKIP_ALWAYS;
  let storage = true;
  if (word === 'password' && i === 0) {
    from = i + 1;
    skip = SKIP_AOS_PASSWORD;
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
    // `snmp-agent` section) puts words before the community
    if (first === 'snmp-agent' || (i === 0 && snmp === true)) skip = SKIP_VRP_COMMUNITY;
    else {
      skip = SKIP_NONE;
      storage = false;
    }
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
  } else if (word === 'authentication-mode' || word.endsWith('-authentication-mode') || word === 'privacy-mode') {
    if (MODES_WITHOUT_SECRET.has(nextWord)) return -1;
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
  return skipStorageWords(tokens, from, skip, storage);
};

/** A key number sits before a storage word, an algorithm or another keyword (`1 md5 <v>`, `1 7 <v>`, `1 key-string <v>`). */
const isKeyNumberBefore = (next: string): boolean => STORAGE_WORDS.has(next) || isKeyword(next) || SKIP_ALWAYS.has(next) || next === 'type';

/**
 * Skips storage words, chained keywords (`pre-shared-key key <v>`,
 * `auth-pass plaintext <v>`), `level <n>`, `user-name <x>`, the skip words
 * of the keyword and a key number before an algorithm, while a value still
 * follows. -1 when only a skip word is left (`password manager`, which
 * prompts for the password).
 */
const skipStorageWords = (tokens: readonly Token[], from: number, skip: ReadonlySet<string>, storage: boolean): number => {
  let v = from;
  for (;;) {
    const w = tokens[v]?.word;
    if (w === undefined) return v;
    const rest = tokens.length - v;
    if (rest === 1 && skip.has(w) && !SKIP_ALWAYS.has(w)) return -1;
    if (!storage) return v;
    if (rest >= 3 && SKIP_PAIRS.has(w) && (w !== 'level' || isNumber(tokens[v + 1]?.word ?? ''))) {
      v += 2;
    } else if (rest >= 2 && tokens[v + 1]?.word !== '' && (STORAGE_WORDS.has(w) || isKeyword(w) || skip.has(w))) {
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
}

/**
 * Every secret value of a line, in line order: the value of each secret
 * keyword (`snmp-server user U auth sha <v> priv aes <v>` has two).
 */
const findValues = (line: string, context: SecretLineContext, firstOnly = false): { tokens: Token[]; values: ValueStart[] } => {
  const none = { tokens: [], values: [] };
  if (context.snmp !== true && !SECRET_HINT.test(line)) return none;
  const tokens = tokenize(line);
  if (tokens.length === 0) return none;
  const scan: LineScan = { tokens, snmp: context.snmp };
  const fixed = [snmpHostValue(tokens), positionalValue(tokens)].filter((v) => v >= 0);
  const values: ValueStart[] = fixed.map((v) => ({ at: tokens[v]?.start ?? 0, token: v, setting: false }));
  let community: boolean | undefined;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (!token) break;
    // Only the first value is wanted: a keyword from here on has its value further on
    if (firstOnly && values.some((v) => v.token < i)) break;
    if (fixed.includes(i)) continue;
    // MikroTik and similar `name=value` words: `password=<v>`, `wpa2-pre-shared-key=<v>`
    const eq = token.word.indexOf('=');
    if (eq > 0 && !token.quoted) {
      const name = token.word.slice(0, eq);
      const secret =
        name === 'community' || name === 'name' ? (community ??= snmpCommunity(tokens, scan.snmp)) : isCommunityWord(name) || isSecretSetting(name);
      if (secret) {
        const at = line.indexOf('=', token.start) + 1;
        if (at > 0 && at < token.end) values.push({ at, token: i, setting: true });
      }
      continue;
    }
    if (scan.snmp === true && token.word === 'name' && tokens[i - 1]?.word === 'set' && tokens[i + 1]) {
      // FortiGate `config system snmp community` > `edit 1` > `set name "public"`
      const at = tokens[i + 1]?.start ?? 0;
      values.push({ at, token: i + 1, setting: false });
      i += 1;
      continue;
    }
    if (!mayStartSecret(token.word)) continue;
    const v = valueAfter(scan, i);
    if (v >= 0 && v < tokens.length) {
      values.push({ at: tokens[v]?.start ?? 0, token: v, setting: false });
      i = v;
    }
  }
  values.sort((a, b) => a.at - b.at);
  return { tokens, values };
};

/**
 * Offset in `line` where its secret value starts (the value runs to the end
 * of the line), or -1 when the line holds no secret keyword.
 */
export const secretValueOffset = (line: string, context: SecretLineContext = {}): number =>
  findValues(line, context, true).values[0]?.at ?? -1;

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
    out = out.replace(XML_SECRET, (m, name: string, attrs: string | undefined) =>
      isXmlSecretName(name) ? `<${name}${attrs ?? ''}>${SECRET_MASK}</${name}>` : m
    );
  }
  return out;
};

// ---------------------------------------------------------------------------
// Line masking

const maskLine = (text: string, context: SecretLineContext): string => {
  const line = maskUrls(text);
  const at = secretValueOffset(line, context);
  const kept = at < 0 ? line : `${line.slice(0, at)}${SECRET_MASK}`;
  return maskAnywhere(kept);
};

const eachLine = (text: string, mask: (line: string) => string): string =>
  text.includes('\n') ? text.split('\n').map(mask).join('\n') : mask(text);

/**
 * `text` with every secret masked, fail closed: on each line, everything
 * from the value of the first secret keyword to the end of the line is one
 * mask (`username admin password 0 ****`, `snmp-server community ****`);
 * hashes, encrypted blobs, URL passwords and XML secret elements are masked
 * anywhere. Text without a secret is returned unchanged.
 */
export const maskSecretText = (text: string, context: SecretLineContext = {}): string =>
  eachLine(text, (line) => maskLine(line, context));

const shown = (param: string): string => (param === '' || /\s/.test(param) ? `"${param}"` : param);

/**
 * A command's `params` up to `from`, then one mask for `params[from]` to the
 * end: the masked form of a line whose secret value starts at `params[from]`.
 * A parameter that holds whitespace (a quoted value) is shown in quotes.
 */
export const maskSecretParams = (params: readonly string[], from: number): string =>
  [...params.slice(0, from).map(shown), SECRET_MASK].join(' ');

// ---------------------------------------------------------------------------
// Value redaction

/** Characters that separate the pieces of a secret value. */
const PIECE_SPLIT = /[\s"'`\\;,{}[\]()<>=]+/;

const NAME_CHAR = /[a-z0-9_-]/;
const isNameChar = (c: string | undefined): boolean => c !== undefined && NAME_CHAR.test(c);

/** Shortest piece of a secret value that is masked in free text. */
const MIN_PIECE = 4;
/** Shortest piece of the first word of a value (a 3-letter community) that is masked. */
const MIN_FIRST_PIECE = 3;

const SNMP_SECTION = /(?:^|[\s/])snmp/i;

/** PEM armor (`-----BEGIN ENCRYPTED PRIVATE KEY-----`) around a key: its words are not the secret. */
const PEM_ARMOR = /-----(?:BEGIN|END)[A-Z0-9 ]*-----/g;

/**
 * Pieces never collected as secret values: the keywords themselves and
 * placeholders left by a sanitiser (`cak "secret"; ## SECRET-DATA`,
 * `<removed>`), which would otherwise mask every "secret" in every message.
 */
const isNotSecretPiece = (piece: string): boolean =>
  isKeyword(piece) ||
  STORAGE_WORDS.has(piece) ||
  ['key', 'community', 'passphrase', 'auth', 'priv', 'redacted', 'removed', 'hidden', 'sanitized', 'sanitised'].includes(piece) ||
  /^(?:x{3,}|\*+)$/.test(piece);

/**
 * Masks the secret values of one configuration wherever they appear in free
 * text, such as a rule message. Built once per scan from the AST.
 *
 * The values are the words that `maskSecretText` masks on each line (and
 * SNMP communities named only by their section, as in Junos
 * `snmp { community public { ... } }`). Every piece of the value's first
 * word is masked. A later word on the line (an option such as `port 1812`
 * or a second half after an escaped quote) is masked unless it also appears
 * outside a secret elsewhere in the configuration; when the value's quoting
 * is ambiguous (a backslash or an unbalanced quote), every word is masked.
 * Matching ignores ASCII case and needs a word boundary.
 */
export class SecretRedactor {
  /** First three letters of a piece -> pieces, longest first. */
  private readonly byPrefix = new Map<string, string[]>();
  /** Results of `redact` and `maskLine` (rules repeat node ids and messages). */
  private readonly redacted = new Map<string, string>();
  private readonly maskedLines = new Map<string, string>();

  private constructor(pieces: Iterable<string>) {
    const sorted = [...new Set(pieces)].sort((a, b) => b.length - a.length || (a < b ? -1 : a > b ? 1 : 0));
    for (const piece of sorted) {
      const key = piece.slice(0, MIN_FIRST_PIECE);
      const list = this.byPrefix.get(key);
      if (list) list.push(piece);
      else this.byPrefix.set(key, [piece]);
    }
  }

  /** Collects the secret values of a configuration. */
  static fromAst(nodes: readonly ConfigNode[]): SecretRedactor {
    const always = new Set<string>();
    const unlessSeen = new Set<string>();
    /** Text outside secret values on secret lines (before the value, `name=` settings after it). */
    const outside: string[] = [];
    const secretLines = new Set<string>();
    const addSeen = (text: string): void => {
      outside.push(text);
    };

    const collect = (line: string, snmp: boolean, inSecret: boolean): void => {
      // A line that names its keyword (a set path's raw line) starts its value there
      const own = secretValueOffset(line, { snmp });
      const at = own < 0 && inSecret ? line.search(/\S/) : own;
      if (at < 0) return;
      secretLines.add(line);
      addSeen(line.slice(0, at));
      const value = line.slice(at).replace(PEM_ARMOR, ' ');
      const tokens = tokenize(value);
      // `name=value` words (RouterOS): the value is one word, the rest are other settings
      const oneWord = line[at - 1] === '=';
      const quotes = (value.match(/"/g) ?? []).length;
      const ambiguous = value.includes('\\') || quotes % 2 === 1 || (value.match(/'/g) ?? []).length % 2 === 1;
      tokens.forEach((t, i) => {
        if (oneWord && i > 0 && value.slice(t.start, t.end).includes('=')) {
          addSeen(value.slice(t.start, t.end));
          return;
        }
        const first = i === 0 || ambiguous;
        for (const p of value.slice(t.start, t.end).split(PIECE_SPLIT)) {
          const piece = asciiLower(p);
          if (isNotSecretPiece(piece)) continue;
          if (first) {
            if (piece.length >= MIN_PIECE || (piece.length >= MIN_FIRST_PIECE && !isNumber(piece))) always.add(piece);
          } else if (piece.length >= MIN_PIECE) {
            unlessSeen.add(piece);
          }
        }
      });
    };

    /**
     * Visits each statement (its text and raw lines) with whether it sits in
     * an SNMP section, and whether it is part of a secret value: below a bare
     * secret keyword, or cut from the same source line as a secret (an SR OS
     * flat `... secret a b` rebuilt as `secret {` > `a b`, or
     * `secret "a" {` > `b"`). Then all of its text is the value.
     */
    const walk = (
      list: readonly ConfigNode[],
      snmp: boolean,
      inSecret: boolean,
      visit: (lines: readonly string[], snmp: boolean, inSecret: boolean) => void
    ): void => {
      for (const node of list) {
        if (node.type === 'comment') continue;
        const inSnmp = snmp || SNMP_SECTION.test(node.id);
        if (node.type !== 'virtual_root') {
          visit(node.rawText.trim() === node.id ? [node.id] : [node.id, ...node.rawText.split('\n')], inSnmp, inSecret);
        }
        if (node.children.length === 0) continue;
        if (inSecret || isBareKeyword(node.id, inSnmp)) {
          walk(node.children, inSnmp, true, visit);
        } else if (secretValueOffset(node.id, { snmp: inSnmp }) >= 0 && node.loc) {
          // Children cut from the section's own source line belong to its value
          const line = node.loc.startLine;
          for (const child of node.children) walk([child], inSnmp, child.loc?.startLine === line, visit);
        } else {
          walk(node.children, inSnmp, false, visit);
        }
      }
    };
    walk(nodes, false, false, (lines, snmp, inSecret) => {
      for (const line of lines) collect(line, snmp, inSecret);
    });

    const pieces = [...always];
    if (unlessSeen.size > 0) {
      // A later word of a value that also appears outside any secret (an option, a name) stays visible
      const seen = new Set<string>();
      const look = (text: string): void => {
        for (const p of text.split(PIECE_SPLIT)) {
          const piece = asciiLower(p);
          if (unlessSeen.has(piece)) seen.add(piece);
        }
      };
      outside.forEach(look);
      // A statement cut from a secret line (`secret a; b` in braces, a set path split at the value) is not outside
      walk(nodes, false, false, (lines) => {
        if (!lines.some((line) => secretLines.has(line))) lines.forEach(look);
      });
      for (const p of unlessSeen) if (!seen.has(p)) pieces.push(p);
    }
    return new SecretRedactor(pieces);
  }

  /** `text` with every secret value of the configuration, and every blob, masked. */
  redact(text: string): string {
    const cached = this.redacted.get(text);
    if (cached !== undefined) return cached;
    const masked = maskAnywhere(this.byPrefix.size === 0 ? text : this.redactValues(text));
    this.redacted.set(text, masked);
    return masked;
  }

  /** A node id or source line: `maskSecretText`, then `redact`. */
  maskLine(text: string): string {
    const cached = this.maskedLines.get(text);
    if (cached !== undefined) return cached;
    const masked = this.redact(maskSecretText(text));
    this.maskedLines.set(text, masked);
    return masked;
  }

  private redactValues(text: string): string {
    const lower = asciiLower(text);
    let out = '';
    let last = 0;
    let i = 0;
    while (i + MIN_FIRST_PIECE <= lower.length) {
      const candidates = this.byPrefix.get(lower.slice(i, i + MIN_FIRST_PIECE));
      const hit = candidates?.find((p) => {
        if (!lower.startsWith(p, i)) return false;
        const before = !(isNameChar(p[0]) && isNameChar(lower[i - 1]));
        const after = !(isNameChar(p[p.length - 1]) && isNameChar(lower[i + p.length]));
        return before && after;
      });
      if (hit) {
        out += text.slice(last, i) + SECRET_MASK;
        i += hit.length;
        last = i;
      } else {
        i++;
      }
    }
    return last === 0 ? text : out + text.slice(last);
  }
}

// ---------------------------------------------------------------------------
// Results

/** Unmasked messages of masked results, for suppression matching only (never printed). */
const unmaskedMessages = new WeakMap<RuleResult, string>();

/**
 * The message a result had before masking. Suppressions match on it, so a
 * suppression written against a message keeps working.
 * @internal
 */
export const unmaskedMessageOf = (result: RuleResult): string => unmaskedMessages.get(result) ?? result.message;

/** A result with its message, nodeId and remediation masked (a new object when anything changed). */
export const maskRuleResult = (result: RuleResult, redactor: SecretRedactor): RuleResult => {
  const message = typeof result.message === 'string' ? redactor.redact(result.message) : result.message;
  const nodeId = typeof result.nodeId === 'string' ? redactor.maskLine(result.nodeId) : result.nodeId;
  const remediation = typeof result.remediation === 'string' ? redactor.redact(result.remediation) : result.remediation;
  if (message === result.message && nodeId === result.nodeId && remediation === result.remediation) return result;
  const masked: RuleResult = { ...result, message, nodeId };
  if (remediation !== undefined) masked.remediation = remediation;
  if (message !== result.message) unmaskedMessages.set(masked, unmaskedMessageOf(result));
  return masked;
};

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
