// packages/core/src/engine/secrets/keywords.ts
//
// Keyword and skip-word tables, and the blob patterns, of the masking.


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
  // Where another keyword's value starts, only as syntax (`isSpelledKeyword`): EOS `password encryption-key
  // <v>`, SR OS `privacy des-key|aes-128-cfb-key <v>`
  'encryption-key',
  'des-key',
  'aes-128-cfb-key',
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

/**
 * Net-SNMP `defAuthPassphrase`, `defPrivPassphrase`, `defPassphrase <v>`: keywords where they start their line (`spans.ts`),
 * so after a value, or as one, the word reads as before.
 */
export const isNetSnmpPassphrase = (w: string): boolean => /^def(?:auth|priv)?passphrase$/.test(w);

/** Longest word tested as a keyword: no keyword is longer, and longer words skip the suffix regexes. */
const MAX_KEYWORD_LENGTH = 64;

/** SNMP community words (`trap-community`, `readonly-community`, Cumulus `readonly-community-v6`); not BGP `send-community`. */
const COMMUNITY_SUFFIX = /-community(?:-string|-v6)?$/;

/** Net-SNMP community lines (`rocommunity <v> [<source>]`, `rwcommunity6 <v>`, `trapcommunity <v>`), first on their line. */
export const isNetSnmpCommunity = (w: string): boolean => /^(?:r[ow]|trap)community6?$/.test(w);

export const isCommunityWord = (w: string): boolean =>
  w.length <= MAX_KEYWORD_LENGTH &&
  COMMUNITY_SUFFIX.test(w) &&
  !/^(?:send|ext|extended|large|remove|add|delete|match|set|additive)-/.test(w);

/**
 * The well-known default SNMP communities: not secrets, so a finding names
 * them. The whole value only (`public-ro`, `public1` stay secret), in any
 * case, inside one pair of quotes or before a statement's closing `;`.
 */
const DEFAULT_COMMUNITIES: ReadonlySet<string> = new Set(['public', 'private']);

export const isDefaultCommunity = (value: string): boolean => {
  let v = value;
  if (v.endsWith(';')) v = v.slice(0, -1);
  if (v.length >= 2 && (v[0] === '"' || v[0] === "'") && v.endsWith(v[0])) v = v.slice(1, -1);
  return v.length <= 7 && DEFAULT_COMMUNITIES.has(v.toLowerCase());
};

/** Modes named by `authentication-mode`/`privacy-mode` that are not followed by a secret. */
export const MODES_WITHOUT_SECRET: ReadonlySet<string> = new Set([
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
export const PASSPHRASE_POLICY: ReadonlySet<string> = new Set(['lifetime', 'warntime', 'gracetime', 'length', 'min-length', 'max-length']);

/** Hash and authentication algorithms (`auth sha <secret>`, `authentication-mode md5 <secret>`). */
export const AUTH_ALGORITHMS: ReadonlySet<string> = new Set([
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
export const PRIV_ALGORITHMS: ReadonlySet<string> = new Set([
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
 * An authentication or privacy algorithm, listed or by its spelling (NX-OS `sha-384`, VRP `sha2-224` and
 * `3des168`, Net-SNMP `AES-256-C` and `AES192C`; a `c` ends only an AES name with a key size, so not `desc`):
 * where one stands before a key, the key is found after it. The lists alone stay the storage words, so a
 * word only the spelling names is read as before and finds a key besides.
 */
export const isAlgorithm = (w: string): boolean =>
  AUTH_ALGORITHMS.has(w) || PRIV_ALGORITHMS.has(w) || /^(?:md5|sha|sm3|3?des|aes)[\d-]*$/.test(w) || isAesC(w);

/** Net-SNMP `AES-192-C`, `AES-256-C`, `AES192C`, `AES256C`: privacy algorithms the spelling above does not name. */
export const isAesC = (w: string): boolean => /^aes-?(?:192|256)-?c$/.test(w);

/**
 * Storage type and algorithm words that may sit between a keyword and its
 * value. They stay visible while a value follows them.
 */
export const STORAGE_WORDS: ReadonlySet<string> = new Set([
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
export const KEY_NOT_SECRET: ReadonlySet<string> = new Set(['chain', 'generate', 'zeroize', 'import', 'export', 'storage', 'pubkey', 'rsa', 'dsa', 'ec', 'ecdsa']);

/** Options of `snmp-server host` before the community (`vrf X`, `traps`, `version 2c`). */
export const SNMP_HOST_FLAGS: ReadonlySet<string> = new Set(['informs', 'inform', 'traps', 'trap', 'auth', 'noauth', 'priv', 'community']);

export const SNMP_HOST_OPTIONS: ReadonlySet<string> = new Set(['vrf', 'version']);

/** `snmp-server host H use-vrf X` (NX-OS) and similar lines hold no community. */
export const SNMP_HOST_NO_SECRET: ReadonlySet<string> = new Set(['use-vrf', 'filter-vrf', 'source-interface']);

/** First-hop redundancy protocols: `standby 1 authentication [text|md5 key-string] <v>`, `vrrp 1 [peer] authentication text <v>`. */
export const FHRP: ReadonlySet<string> = new Set(['standby', 'vrrp', 'glbp', 'hsrp']);

export const isNumber = (w: string): boolean => /^\d+$/.test(w);

export const isSnmpWord = (w: string): boolean => w.startsWith('snmp') || w.startsWith('/snmp');

/** `authentication-mode`, `ospf-authentication-mode`, `privacy-mode`: a mode word that may name an algorithm before a secret. */
export const isModeWord = (w: string): boolean => w === 'authentication-mode' || w.endsWith('-authentication-mode') || w === 'privacy-mode';

/** True for a word that is always followed by a secret. */
export const isKeyword = (w: string): boolean => {
  if (KEYWORDS.has(w)) return true;
  if (w.length > MAX_KEYWORD_LENGTH) return false;
  if (NUMBERED_KEYWORD.test(w)) return true;
  if (PUBLIC_KEY_WORD.test(w)) return false;
  if (w.endsWith('-key')) return SECRET_KEY_WORD.test(w);
  return KEYWORD_SUFFIXES.some((s) => w.length > s.length && w.endsWith(s));
};

/**
 * A keyword by its spelling only, which a value may be spelled like (`example-auth-key`, `my-secret`): not a
 * listed keyword. Where a value starts, such a word is the value (`spans.ts`), and its pieces are secret
 * pieces; a listed keyword stands there only as syntax (`auth sha auth-pass plaintext <v>`, `md5 key-string
 * <v>`, EOS `password encryption-key <v>`), as it always has.
 */
export const isSpelledKeyword = (w: string): boolean => !KEYWORDS.has(w) && isKeyword(w);

/** Names of RouterOS-style `name=value` settings that hold a secret, besides the keywords. */
export const isSecretSetting = (name: string): boolean =>
  isKeyword(name) || name === 'key' || name === 'passphrase' || name === 'secrets' || name === 'pin' || /^static-key-[0-3]$/.test(name);

/** What `isSecretKeyword` reads of a line's context (`SecretLineContext`): whether the line sits in an SNMP section. */
interface KeywordContext {
  snmp?: boolean;
}

/**
 * Whether the value that follows `word` is a secret, as the finder reads a line that holds `word` and then
 * a value: a secret keyword (`password`, `secret`, `key`, `md5`, a mode word, an SNMP community word, and
 * `community` in an SNMP section), or a `name=` setting with its value still to come (`password=`, and
 * `name=` or `community=` in an SNMP section). `word` is a word as the tokenizer gives it, in lower case. A
 * word that holds its own value (`password=x`) names nothing after it, and neither does a word whose value
 * follows another word (`auth sha <v>`, `set psk <v>`).
 */
export function isSecretKeyword(word: string, context?: KeywordContext): boolean {
  const snmp = context?.snmp === true;
  const eq = word.indexOf('=');
  if (eq >= 0) {
    if (eq === 0 || eq !== word.length - 1) return false;
    const name = word.slice(0, eq);
    return isSecretSetting(name) || isCommunityWord(name) || (snmp && (name === 'community' || name === 'name'));
  }
  if (!SECRET_HINT.test(word)) return false;
  if (word === 'password' || word === 'pre-shared-key') return true;
  if (word === 'psk') return false;
  if (isKeyword(word) || word === 'key') return true;
  if (word === 'community') return snmp;
  return isCommunityWord(word) || word === 'encrypted' || isModeWord(word) || word === 'passphrase' || word === 'md5';
}

/** SNMP access words after a community (`community "x" r version both`, `community x authorization read-only`). */
export const SNMP_ACCESS: ReadonlySet<string> = new Set(['r', 'rw', 'rwa', 'ro', 'read', 'write', 'read-only', 'read-write', 'version', 'access-permissions', 'authorization', 'view', 'clients']);

/** RouterOS verbs: `/snmp community add name=<v>` names the community with `name=`. */
export const ROUTEROS_VERBS: ReadonlySet<string> = new Set(['add', 'set', 'edit']);

/**
 * Words with an argument that may sit before a value: `level 15`, `user-name x`, `address <ip>` (`pre-shared-key address
 * <ip> key <v>`), `type <alg>`, VRP `key-id <n>` (`authentication-mode hmac-sha256 key-id 1 plain <v>`; passed over only
 * with a number, where the value is read with the type words, `skipStorageWords`).
 */
export const SKIP_PAIRS: ReadonlySet<string> = new Set(['level', 'user-name', 'address', 'hostname', 'type', 'key-id']);

/** VRP RIP key formats, passed over after an algorithm like storage words (`rip authentication-mode md5 usual plain <v>`). */
export const KEY_FORMATS: ReadonlySet<string> = new Set(['usual', 'nonstandard', 'rfc2453', 'rfc2082']);

/**
 * Type and marker words passed over as storage words after a `-password` keyword (IS-IS `lsp-password text clear <v>`),
 * besides `encrypted`, a storage word after any keyword.
 */
export const PASSWORD_TYPE_WORDS: ReadonlySet<string> = new Set(['text', 'clear']);

/** Words that may sit before any value: a chained `key`/`value` (`pre-shared-key key <v>`, `type md5 value <v>`). */
export const SKIP_ALWAYS: ReadonlySet<string> = new Set(['key', 'value']);

/** AOS-Switch `password manager|operator|port-access|all [user-name U] plaintext <v>`. */
export const SKIP_AOS_PASSWORD: ReadonlySet<string> = new Set([...SKIP_ALWAYS, 'manager', 'operator', 'port-access', 'all']);

/** The same before `all` was a user level: it was read as the password (`LineScan.before`). */
export const SKIP_AOS_PASSWORD_BEFORE: ReadonlySet<string> = new Set([...SKIP_ALWAYS, 'manager', 'operator', 'port-access']);

/** IKEv2 `pre-shared-key local|remote <v>`. */
export const SKIP_IKE: ReadonlySet<string> = new Set([...SKIP_ALWAYS, 'local', 'remote']);

/** Huawei VRP `snmp-agent community read|write [cipher] <v>`. */
export const SKIP_VRP_COMMUNITY: ReadonlySet<string> = new Set([...SKIP_ALWAYS, 'read', 'write']);

/** Words after a community name (`community read acl 2001`, `community read ro`): a `read|write` before one is the name. */
export const COMMUNITY_OPTIONS: ReadonlySet<string> = new Set(['acl', 'mib-view', ...[...SNMP_ACCESS].filter((w) => w !== 'read' && w !== 'write')]);

/** `standby 1 authentication text <v>`, NX-OS `authentication text <v>`. */
export const SKIP_TEXT: ReadonlySet<string> = new Set([...SKIP_ALWAYS, 'text']);

export const SKIP_NONE: ReadonlySet<string> = new Set();

/**
 * Top-level password policy commands, the whole line after `password` (itself
 * first, or after `no`): NX-OS `password strength-check`, `password secure-mode`,
 * `password prompt username`, AOS-CX `password complexity` (a context),
 * IOS `password encryption aes`. Any other word after them, a quoted word, or
 * the same words inside a section may be a password. The first, NX-OS
 * `strength-check`, is the command also on a line nested only because its
 * level is a guess (`SecretLineContext.guessed`).
 */
export const PASSWORD_POLICIES: readonly string[] = ['strength-check', 'secure-mode', 'prompt username', 'complexity', 'encryption aes'];

/** EXOS `create netlogin local-user U <v>` options that are not the password. */
export const NETLOGIN_OPTIONS: ReadonlySet<string> = new Set(['vlan-vsa', 'security-profile', 'encrypted']);

/** Every line with a secret keyword holds one of these (a cheap test before tokenizing). */
export const SECRET_HINT = /pass|secret|key|cak|ckn|securityname|plaintext|encrypt|phash|psk|communit|auth|priv|md5|snmp|mgmt-user|ipsec|pwd|-hex|account|local-user|pin=|createuser|trapsess|com2sec|trap2?sink|informsink/i;

/**
 * Hashes and encrypted values masked wherever they appear: crypt hashes and
 * Junos `$9$`/`$8$` (`$1$`, `$5$`, `$6$`, `$8$`, `$9$`, `$2y$`, `$1a$`),
 * Huawei `%^%#...`/`%$%$...`/`@%@%...`, FortiOS `ENC <base64>`, PAN-OS
 * `-AQ==...`, Cisco type 7 hex and NX-OS `0x` localized keys.
 */
export const BLOBS: readonly RegExp[] = [
  /\$(?:\d[a-z]?|2[aby]|sha\d*)\$[^\s"'`;,)\]}]{4,}/g,
  /(?:%\^%#|%\$%\$|@%@%|%#%#|%@%@)[^\s"']{4,}/g,
  /\bENC\s+[A-Za-z0-9+/=]{16,}/g,
  /-AQ==[A-Za-z0-9+/=]{4,}/g,
  /\b7\s+[0-9A-Fa-f]{8,}\b/g,
  /\b0x[0-9A-Fa-f]{16,}\b/g,
];

/** Characters one of `BLOBS` starts with (a cheap test before the regexes). */
export const BLOB_HINT = /[$%@]|ENC|-AQ==|7\s|0x/;

/** The password of a URL (`ftp://user:pw@host/`), up to its `@` (a space or quote in it included). */
export const URL_PASSWORD = /(\b[A-Za-z][A-Za-z0-9+.-]{0,30}:\/\/[^\s:@/"']+:)[^@/\r\n]+@/g;

/** An XML element whose name is a secret keyword (PAN-OS `<phash>...</phash>`, `<key>...</key>`). */
export const XML_SECRET = /<([A-Za-z][\w.-]{0,63})(\s[^<>]*)?>([^<]+|<!\[CDATA\[[\s\S]*?\]\]>)<\/\1>/g;

/** Characters that separate the pieces of a secret value. */
export const PIECE_SPLIT = /[\s"'`\\;,{}[\]()<>=]+/;

/** ASCII character classes by code: 1 separates pieces (as `PIECE_SPLIT`), 2 is a name character (`[a-z0-9_-]`, lower case). */
export const CHAR_CLASS: Uint8Array = (() => {
  const table = new Uint8Array(128);
  for (const c of ' \t\n\v\f\r"\'`\\;,{}[]()<>=') table[c.charCodeAt(0)] = 1;
  for (const c of 'abcdefghijklmnopqrstuvwxyz0123456789_-') table[c.charCodeAt(0)] = 2;
  return table;
})();

/** Shortest piece of a secret value that is masked in free text (a 3-letter community counts, a 3-digit number does not). */
export const MIN_PIECE = 3;

export const MIN_NUMBER_PIECE = 4;

/** PEM armor (`-----BEGIN ENCRYPTED PRIVATE KEY-----`) around a key: its words are not the secret. */
export const PEM_ARMOR = /-----(?:BEGIN|END)[A-Z0-9 ]*-----/g;

/**
 * A later word of a value that reads as an option (`port`, `hash2`, `v2c`,
 * `level-1`, `1812`, `10.1.1.1`, an ACL name `MGMT-ACL`): ASCII in one case
 * as written, so a mixed-case or punctuated word after the value is still
 * taken as part of the secret.
 */
export const OPTION_WORD = /^(?:[a-z0-9][a-z0-9_.:/+-]*|[A-Z0-9][A-Z0-9_.:/+-]*)$/;

/** Anchored copies of the constant `BLOBS`: a value that is one blob, whole. */
export const WHOLE_BLOBS: readonly RegExp[] = BLOBS.map((re) => new RegExp(`^(?:${re.source})$`));

export const CDATA_OPEN = '<![CDATA[';

export const CDATA_CLOSE = ']]>';
